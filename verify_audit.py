#!/usr/bin/env python3
"""Standalone CLI verifier for the tamper-evident SHA-256 audit log.

Usage:
    python verify_audit.py audit.jsonl

Exits 0 and prints VALID if the entire hash chain (and optional .head anchor) is intact.
Exits 1 and prints the first tampered line number and reason if any tampering is detected.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
REQUIRED_FIELDS = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason", "prev_hash", "hash")
VALID_DECISIONS = {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}


def canonical_payload(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(entry: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_payload(entry).encode("utf-8")).hexdigest()


def verify_log(log_path: Path) -> tuple[bool, str]:
    if not log_path.exists():
        return False, f"audit log not found: {log_path}"

    raw_lines = log_path.read_text(encoding="utf-8").splitlines()
    lines = [line for line in raw_lines if line.strip()]
    if not lines:
        return False, "audit log is empty"

    expected_prev_hash = GENESIS_HASH
    last_seq = -1
    last_hash = GENESIS_HASH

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

        recomputed = compute_entry_hash(entry)
        if entry["hash"] != recomputed:
            msg = (
                f"line {line_no} (seq={expected_seq}): hash mismatch — record content was modified "
                f"(expected {recomputed[:12]}..., found {str(entry['hash'])[:12]}...)"
            )
            return False, msg

        expected_prev_hash = recomputed
        last_seq = expected_seq
        last_hash = recomputed

    # Check anchored chain head sidecar if present (detects tail truncation)
    head_path = Path(f"{log_path}.head")
    if head_path.exists():
        try:
            head = json.loads(head_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return False, f"line {len(lines)}: unreadable anchored head file {head_path.name} ({exc})"
        expected_head_seq = head.get("seq")
        expected_head_hash = head.get("hash")
        if last_seq != expected_head_seq or last_hash != expected_head_hash:
            msg = (
                f"line {len(lines)}: truncation or tail tampering detected "
                f"(log ends at seq={last_seq}, anchored head expects seq={expected_head_seq})"
            )
            return False, msg

    return True, f"VALID ({len(lines)} records verified)"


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
