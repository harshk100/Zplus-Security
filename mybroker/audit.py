"""Buffered, tamper-evident SHA-256 hash-chained JSONL audit logger following docs/audit-contract.md."""

from __future__ import annotations

import atexit
import hashlib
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


def compute_entry_hash(entry: dict[str, Any]) -> str:
    """Compute the SHA-256 hex digest of an audit record's canonical JSON payload."""
    return hashlib.sha256(canonical_payload(entry).encode("utf-8")).hexdigest()


class AuditLogger:
    """Thread-safe buffered append-only SHA-256 hash-chained JSONL logger with anchored head sidecar."""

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
                last = json.loads(lines[-1])
                self._seq = int(last["seq"]) + 1
                self._prev_hash = str(last["hash"])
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
