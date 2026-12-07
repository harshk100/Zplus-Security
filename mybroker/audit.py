"""Tamper-evident SHA-256 hash-chained JSONL audit logger following docs/audit-contract.md."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
DEFAULT_AUDIT_LOG = "audit.jsonl"


def canonical_payload(entry: dict[str, Any]) -> str:
    """Deterministic canonical JSON representation of an audit record excluding its 'hash' field."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(entry: dict[str, Any]) -> str:
    """Compute the SHA-256 hex digest of an audit record's canonical JSON payload."""
    return hashlib.sha256(canonical_payload(entry).encode("utf-8")).hexdigest()


class AuditLogger:
    """Append-only SHA-256 hash-chained JSONL logger with an anchored head sidecar."""

    def __init__(self, path: Path | str | None = None) -> None:
        self._explicit_path = Path(path) if path is not None else None
        self._lock = threading.Lock()
        self._initialized_path: Path | None = None
        self._seq: int = 0
        self._prev_hash: str = GENESIS_HASH

    @property
    def log_path(self) -> Path:
        if self._explicit_path is not None:
            return self._explicit_path
        return Path(os.environ.get("SENTINEL_AUDIT_LOG", DEFAULT_AUDIT_LOG))

    @property
    def head_path(self) -> Path:
        return Path(f"{self.log_path}.head")

    def _ensure_initialized(self) -> None:
        target = self.log_path
        if self._initialized_path == target:
            return
        target.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        if target.exists():
            lines = [line for line in target.read_text(encoding="utf-8").splitlines() if line.strip()]
            if lines:
                last = json.loads(lines[-1])
                self._seq = int(last["seq"]) + 1
                self._prev_hash = str(last["hash"])
        self._initialized_path = target

    def append(
        self,
        *,
        run_id: str,
        agent: str,
        tool: str,
        decision: str,
        reason: str,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append one hash-chained audit record and update the anchored head sidecar."""
        with self._lock:
            self._ensure_initialized()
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
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(serialized + "\n")
                f.flush()

            # Write anchored chain head sidecar so verify_audit.py can also detect tail truncation
            head = {"seq": entry["seq"], "hash": entry["hash"], "count": entry["seq"] + 1}
            self.head_path.write_text(json.dumps(head, sort_keys=True) + "\n", encoding="utf-8")

            self._seq += 1
            self._prev_hash = entry["hash"]
            return entry
