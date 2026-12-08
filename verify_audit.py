#!/usr/bin/env python3
"""Standalone CLI verifier for the keyed HMAC-SHA256 tamper-evident audit log.

Usage:
    python verify_audit.py audit.jsonl

Requires SENTINEL_BROKER_TOKEN (or .sentinel/broker.token). Exits 0 if the keyed chain and head are intact.
Exits 1 and prints the first tampered line number and reason if any tampering is detected.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
REQUIRED_FIELDS = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason", "prev_hash", "hash")
VALID_DECISIONS = {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}


def canonical_payload(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _audit_key() -> bytes:
    """Derive the same domain-separated MAC key used by the broker."""
    token = os.environ.get("SENTINEL_BROKER_TOKEN")
    if not token:
        state_dir = Path(os.environ.get("SENTINEL_STATE_DIR", ".sentinel"))
        token_path = state_dir / "broker.token"
        if not token_path.is_file():
            raise RuntimeError(
                "verification requires SENTINEL_BROKER_TOKEN or the broker token file "
                f"at {token_path}"
            )
        token = token_path.read_text(encoding="utf-8").strip()
    if len(token) < 16:
        raise RuntimeError("broker token is too short to derive an audit integrity key")
    return hmac.new(token.encode("utf-8"), b"sentinel-audit-hmac-sha256-v1", hashlib.sha256).digest()


def compute_entry_hash(entry: dict[str, Any], key: bytes | None = None) -> str:
    return hmac.new(key or _audit_key(), canonical_payload(entry).encode("utf-8"), hashlib.sha256).hexdigest()


def _compute_head_mac(head: dict[str, Any], key: bytes) -> str:
    body = {k: v for k, v in head.items() if k != "mac"}
    payload = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _percentile(ordered: list[float], pct: float) -> float:
    idx = min(len(ordered) - 1, round(pct / 100.0 * (len(ordered) - 1)))
    return ordered[idx]


def _format_summary(records: list[dict[str, Any]]) -> str:
    decisions = Counter(str(r["decision"]) for r in records)
    risk_scores = [int(r["risk_score"]) for r in records if isinstance(r.get("risk_score"), (int, float))]
    risk_levels = Counter(str(r["risk_level"]) for r in records if r.get("risk_level"))
    latencies = sorted(float(r["latency_ms"]) for r in records if isinstance(r.get("latency_ms"), (int, float)))

    chains: Counter[str] = Counter()
    for r in records:
        sigs = r.get("triggered_signals")
        if isinstance(sigs, list):
            for sig in sigs:
                s = str(sig)
                if s.startswith("chain:"):
                    chains[s.split("(", 1)[0]] += 1

    lines = [
        f"VALID ({len(records)} records verified)",
        (
            "  decisions:  "
            f"ALLOW={decisions['ALLOW']} MONITOR={decisions['MONITOR']} "
            f"STEP_UP={decisions['STEP_UP']} BLOCK={decisions['BLOCK']}"
        ),
    ]
    if risk_scores:
        avg_risk = sum(risk_scores) / len(risk_scores)
        lines.append(
            "  risk_score: "
            f"min={min(risk_scores)} avg={avg_risk:.1f} max={max(risk_scores)} "
            f"(Low={risk_levels['Low']}, Medium={risk_levels['Medium']}, "
            f"High={risk_levels['High']}, Critical={risk_levels['Critical']})"
        )
    if chains:
        chain_str = ", ".join(f"{name}={count}" for name, count in sorted(chains.items()))
    else:
        chain_str = "none"
    lines.append(f"  chains:     {chain_str}")
    if latencies:
        lines.append(
            "  latency_ms: "
            f"p50={_percentile(latencies, 50):.3f} "
            f"p95={_percentile(latencies, 95):.3f} "
            f"p99={_percentile(latencies, 99):.3f}"
        )
    return "\n".join(lines)


def verify_log(log_path: Path) -> tuple[bool, str]:
    if not log_path.exists():
        return False, f"audit log not found: {log_path}"

    raw_lines = log_path.read_text(encoding="utf-8").splitlines()
    lines = [line for line in raw_lines if line.strip()]
    if not lines:
        return False, "audit log is empty"

    try:
        key = _audit_key()
    except (OSError, RuntimeError) as exc:
        return False, f"audit key unavailable: {exc}"

    expected_prev_hash = GENESIS_HASH
    last_seq = -1
    last_hash = GENESIS_HASH
    records: list[dict[str, Any]] = []

    for line_no, raw in enumerate(lines, start=1):
        expected_seq = line_no - 1
        try:
            entry = json.loads(raw)
        except json.JSONDecodeError as exc:
            return False, f"line {line_no}: invalid JSON ({exc})"

        if not isinstance(entry, dict):
            return False, f"line {line_no}: record is not a JSON object"

        missing = [field for field in REQUIRED_FIELDS if field not in entry]
        if missing:
            return False, f"line {line_no}: missing required field(s): {', '.join(missing)}"

        if entry.get("integrity") != "hmac-sha256-v1":
            return False, f"line {line_no}: unsupported or missing integrity scheme (expected hmac-sha256-v1)"

        if entry["decision"] not in VALID_DECISIONS:
            return False, f"line {line_no} (seq={entry['seq']}): invalid decision {entry['decision']!r}"

        if entry["seq"] != expected_seq:
            return (
                False,
                f"line {line_no}: sequence mismatch (expected seq={expected_seq}, found seq={entry['seq']})",
            )

        if entry["prev_hash"] != expected_prev_hash:
            msg = (
                f"line {line_no} (seq={expected_seq}): prev_hash mismatch "
                f"(expected {expected_prev_hash[:12]}..., found {str(entry['prev_hash'])[:12]}...)"
            )
            return False, msg

        recomputed = compute_entry_hash(entry, key)
        if not hmac.compare_digest(str(entry["hash"]), recomputed):
            msg = (
                f"line {line_no} (seq={expected_seq}): HMAC mismatch — record content or integrity tag was modified "
                f"(expected {recomputed[:12]}..., found {str(entry['hash'])[:12]}...)"
            )
            return False, msg

        expected_prev_hash = recomputed
        last_seq = expected_seq
        last_hash = recomputed
        records.append(entry)

    # The authenticated head is mandatory: absence must never disable truncation detection.
    head_path = Path(f"{log_path}.head")
    if not head_path.is_file():
        return False, f"line {len(lines)}: authenticated head sidecar is missing"
    try:
        head = json.loads(head_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"line {len(lines)}: unreadable anchored head file {head_path.name} ({exc})"
    if not isinstance(head, dict):
        return False, f"line {len(lines)}: anchored head is not a JSON object"
    expected_head_seq = head.get("seq")
    expected_head_hash = head.get("hash")
    expected_head_mac = _compute_head_mac(head, key)
    if not hmac.compare_digest(str(head.get("mac", "")), expected_head_mac):
        return False, f"line {len(lines)}: anchored head authentication failed"
    if head.get("count") != len(lines):
        return False, f"line {len(lines)}: anchored head count does not match the audit log"
    if last_seq != expected_head_seq or last_hash != expected_head_hash:
        msg = (
            f"line {len(lines)}: truncation or tail tampering detected "
            f"(log ends at seq={last_seq}, anchored head expects seq={expected_head_seq})"
        )
        return False, msg

    return True, _format_summary(records)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("Usage: python verify_audit.py <audit.jsonl>", file=sys.stderr)
        return 2
    ok, message = verify_log(Path(argv[1]))
    if ok:
        print(message)
        return 0
    print(f"TAMPERED: {message}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
