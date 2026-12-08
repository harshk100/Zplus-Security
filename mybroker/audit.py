"""Buffered, tamper-evident HMAC-SHA256 hash-chained JSONL audit logger following docs/audit-contract.md."""

from __future__ import annotations

import atexit
import hashlib
import hmac
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

GENESIS_HASH = "0" * 64
DEFAULT_AUDIT_LOG = "audit.jsonl"
DEFAULT_BATCH_SIZE = 8
DEFAULT_FLUSH_INTERVAL_S = 0.05


def canonical_payload(entry: dict[str, Any]) -> str:
    """Deterministic canonical JSON representation of an audit record excluding its 'hash' field."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _audit_key() -> bytes:
    """Derive a domain-separated audit MAC key from the broker-only credential."""
    token = os.environ.get("SENTINEL_BROKER_TOKEN")
    if not token:
        state_dir = Path(os.environ.get("SENTINEL_STATE_DIR", ".sentinel"))
        token_path = state_dir / "broker.token"
        if not token_path.is_file():
            raise RuntimeError(
                "audit verification requires SENTINEL_BROKER_TOKEN or the broker token file "
                f"at {token_path}"
            )
        token = token_path.read_text(encoding="utf-8").strip()
    if len(token) < 16:
        raise RuntimeError("broker token is too short to derive an audit integrity key")
    return hmac.new(token.encode("utf-8"), b"sentinel-audit-hmac-sha256-v1", hashlib.sha256).digest()


def compute_entry_hash(entry: dict[str, Any], key: bytes | None = None) -> str:
    """Compute an HMAC-SHA256 over the canonical audit record payload."""
    return hmac.new(key or _audit_key(), canonical_payload(entry).encode("utf-8"), hashlib.sha256).hexdigest()


def _compute_head_mac(head: dict[str, Any], key: bytes) -> str:
    body = {k: v for k, v in head.items() if k != "mac"}
    payload = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


class AuditLogger:
    """Thread-safe buffered append-only HMAC-SHA256 hash-chained JSONL logger with authenticated head sidecar."""

    def __init__(
        self,
        path: Path | str | None = None,
        batch_size: int | None = None,
        flush_interval_s: float = DEFAULT_FLUSH_INTERVAL_S,
    ) -> None:
        self._explicit_path = Path(path) if path is not None else None
        self._batch_size = max(
            1,
            batch_size if batch_size is not None else int(os.environ.get("SENTINEL_AUDIT_BATCH_SIZE", DEFAULT_BATCH_SIZE)),
        )
        self._flush_interval_s = max(0.01, flush_interval_s)
        self._lock = threading.Lock()
        self._initialized_path: Path | None = None
        self._fh: TextIO | None = None
        self._seq: int = 0
        self._prev_hash: str = GENESIS_HASH
        self._buffer: list[str] = []
        self._pending_head: tuple[int, str] | None = None
        self._stop_event = threading.Event()
        self._flusher_started = False
        atexit.register(self.close)

    @property
    def log_path(self) -> Path:
        if self._explicit_path is not None:
            return self._explicit_path
        return Path(os.environ.get("SENTINEL_AUDIT_LOG", DEFAULT_AUDIT_LOG))

    @property
    def head_path(self) -> Path:
        return Path(f"{self.log_path}.head")

    def _start_flusher_locked(self) -> None:
        if self._flusher_started:
            return
        self._flusher_started = True
        thread = threading.Thread(target=self._flush_loop, name="sentinel-audit-flusher", daemon=True)
        thread.start()

    def _flush_loop(self) -> None:
        while not self._stop_event.wait(self._flush_interval_s):
            self.flush()

    def _ensure_initialized_locked(self) -> None:
        target = self.log_path
        if self._initialized_path == target and self._fh is not None and not self._fh.closed:
            return
        # Flush and close previous handle if log path changed
        if self._fh is not None:
            self._flush_locked()
            self._fh.close()
            self._fh = None
        target.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        if target.exists():
            lines = [line for line in target.read_text(encoding="utf-8").splitlines() if line.strip()]
            if lines:
                key = _audit_key()
                expected_prev = GENESIS_HASH
                for line_no, raw in enumerate(lines, start=1):
                    try:
                        existing = json.loads(raw)
                    except json.JSONDecodeError as exc:
                        raise RuntimeError(f"cannot append to invalid audit log at line {line_no}: {exc}") from exc
                    if not isinstance(existing, dict) or existing.get("integrity") != "hmac-sha256-v1":
                        raise RuntimeError(
                            "existing audit log uses legacy/unkeyed integrity; archive it and start a fresh log"
                        )
                    if existing.get("seq") != line_no - 1 or existing.get("prev_hash") != expected_prev:
                        raise RuntimeError(f"existing audit chain is invalid at line {line_no}")
                    supplied = str(existing.get("hash", ""))
                    expected = compute_entry_hash(existing, key)
                    if not hmac.compare_digest(supplied, expected):
                        raise RuntimeError(f"existing audit HMAC is invalid at line {line_no}")
                    expected_prev = supplied
                self._seq = len(lines)
                self._prev_hash = expected_prev
                head_path = Path(f"{target}.head")
                if not head_path.is_file():
                    raise RuntimeError("audit head sidecar is missing; refusing to append without the truncation anchor")
                try:
                    head = json.loads(head_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    raise RuntimeError(f"cannot read audit head sidecar: {exc}") from exc
                if not isinstance(head, dict):
                    raise RuntimeError("audit head sidecar is not a JSON object")
                expected_mac = _compute_head_mac(head, key)
                if not hmac.compare_digest(str(head.get("mac", "")), expected_mac):
                    raise RuntimeError("audit head sidecar authentication failed")
                if (
                    head.get("seq") != self._seq - 1
                    or head.get("hash") != self._prev_hash
                    or head.get("count") != self._seq
                ):
                    raise RuntimeError("audit log does not match its authenticated head sidecar")
        self._fh = target.open("a", encoding="utf-8", buffering=65536)
        self._initialized_path = target
        self._start_flusher_locked()

    def _flush_locked(self) -> None:
        if not self._buffer or self._fh is None or self._fh.closed:
            return
        self._fh.write("".join(self._buffer))
        self._fh.flush()
        self._buffer.clear()
        if self._pending_head is not None and self._initialized_path is not None:
            seq, entry_hash = self._pending_head
            head = {"seq": seq, "hash": entry_hash, "count": seq + 1}
            head["mac"] = _compute_head_mac(head, _audit_key())
            head_file = Path(f"{self._initialized_path}.head")
            head_file.write_text(json.dumps(head, sort_keys=True) + "\n", encoding="utf-8")
            self._pending_head = None

    def flush(self) -> None:
        """Flush any buffered audit lines and update the anchored head sidecar."""
        with self._lock:
            self._flush_locked()

    def close(self) -> None:
        """Stop the background flusher, flush remaining buffered lines, and close the log file."""
        self._stop_event.set()
        with self._lock:
            self._flush_locked()
            if self._fh is not None and not self._fh.closed:
                self._fh.close()
            self._fh = None

    def append(
        self,
        *,
        run_id: str,
        agent: str,
        tool: str,
        decision: str,
        reason: str,
        extra: dict[str, Any] | None = None,
        flush_now: bool = False,
    ) -> dict[str, Any]:
        """Append one hash-chained audit record into the lock-protected buffer."""
        with self._lock:
            self._ensure_initialized_locked()
            entry: dict[str, Any] = {
                "seq": self._seq,
                "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                "run_id": run_id or "",
                "agent": agent or "unverified",
                "tool": tool,
                "decision": decision,
                "reason": reason or "",
            }
            if extra:
                for key, value in extra.items():
                    if value is not None and key not in entry and key not in ("prev_hash", "hash"):
                        entry[key] = value

            entry["integrity"] = "hmac-sha256-v1"
            entry["prev_hash"] = self._prev_hash
            entry["hash"] = compute_entry_hash(entry)

            serialized = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            self._buffer.append(serialized + "\n")
            self._pending_head = (entry["seq"], entry["hash"])
            self._seq += 1
            self._prev_hash = entry["hash"]

            if flush_now or len(self._buffer) >= self._batch_size:
                self._flush_locked()

            return entry
