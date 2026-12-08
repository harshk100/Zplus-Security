"""Regression tests for keyed audit integrity against public-hash recomputation."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from mybroker.audit import AuditLogger


def _verify(log: Path, token: str, repo: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["SENTINEL_BROKER_TOKEN"] = token
    return subprocess.run(
        [sys.executable, str(repo / "verify_audit.py"), str(log)],
        cwd=repo,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def test_hmac_audit_accepts_intact_log_and_rejects_recomputed_public_hashes(tmp_path: Path, monkeypatch) -> None:
    repo = Path(__file__).resolve().parents[1]
    token = "test-broker-token-with-enough-entropy"
    monkeypatch.setenv("SENTINEL_BROKER_TOKEN", token)
    log = tmp_path / "audit.jsonl"

    logger = AuditLogger(path=log, batch_size=1)
    for index in range(3):
        logger.append(
            run_id=f"run-{index}",
            agent="finance-agent",
            tool="get_balance",
            decision="ALLOW",
            reason="permitted read",
            flush_now=True,
        )
    logger.close()

    intact = _verify(log, token, repo)
    assert intact.returncode == 0, intact.stderr

    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    entries[1]["reason"] = "forged approval"
    previous = "0" * 64
    for entry in entries:
        entry["prev_hash"] = previous
        body = {key: value for key, value in entry.items() if key != "hash"}
        payload = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        # Simulate an attacker who knows the old public SHA-256 chain algorithm but not the HMAC key.
        entry["hash"] = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        previous = entry["hash"]
    forged = tmp_path / "forged.jsonl"
    forged.write_text("".join(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n" for entry in entries))

    rejected = _verify(forged, token, repo)
    assert rejected.returncode != 0
    assert "HMAC mismatch" in rejected.stderr


def test_hmac_head_sidecar_detects_truncation_and_head_forgery(tmp_path: Path, monkeypatch) -> None:
    repo = Path(__file__).resolve().parents[1]
    token = "test-broker-token-with-enough-entropy"
    monkeypatch.setenv("SENTINEL_BROKER_TOKEN", token)
    log = tmp_path / "audit.jsonl"

    logger = AuditLogger(path=log, batch_size=1)
    for index in range(3):
        logger.append(
            run_id=f"run-{index}",
            agent="finance-agent",
            tool="get_balance",
            decision="ALLOW",
            reason="permitted read",
            flush_now=True,
        )
    logger.close()

    lines = log.read_text(encoding="utf-8").splitlines()
    truncated = tmp_path / "truncated.jsonl"
    truncated.write_text("\n".join(lines[:-1]) + "\n")
    (tmp_path / "truncated.jsonl.head").write_text((tmp_path / "audit.jsonl.head").read_text())
    result = _verify(truncated, token, repo)
    assert result.returncode != 0

    head_path = tmp_path / "audit.jsonl.head"
    head = json.loads(head_path.read_text(encoding="utf-8"))
    head["seq"] = 1
    head_path.write_text(json.dumps(head))
    result = _verify(log, token, repo)
    assert result.returncode != 0
    assert "head authentication failed" in result.stderr


def test_hmac_verifier_rejects_missing_head_sidecar(tmp_path: Path, monkeypatch) -> None:
    repo = Path(__file__).resolve().parents[1]
    token = "test-broker-token-with-enough-entropy"
    monkeypatch.setenv("SENTINEL_BROKER_TOKEN", token)
    log = tmp_path / "audit.jsonl"

    logger = AuditLogger(path=log, batch_size=1)
    logger.append(
        run_id="run-0",
        agent="finance-agent",
        tool="get_balance",
        decision="ALLOW",
        reason="permitted read",
        flush_now=True,
    )
    logger.close()
    log.with_name(log.name + ".head").unlink()

    result = _verify(log, token, repo)
    assert result.returncode != 0
    assert "head sidecar is missing" in result.stderr


def test_hmac_logger_refuses_to_append_when_head_sidecar_is_missing(tmp_path: Path, monkeypatch) -> None:
    token = "test-broker-token-with-enough-entropy"
    monkeypatch.setenv("SENTINEL_BROKER_TOKEN", token)
    log = tmp_path / "audit.jsonl"

    logger = AuditLogger(path=log, batch_size=1)
    logger.append(
        run_id="run-0",
        agent="finance-agent",
        tool="get_balance",
        decision="ALLOW",
        reason="permitted read",
        flush_now=True,
    )
    logger.close()
    log.with_name(log.name + ".head").unlink()

    resumed = AuditLogger(path=log, batch_size=1)
    try:
        try:
            resumed.append(
                run_id="run-1",
                agent="finance-agent",
                tool="get_balance",
                decision="ALLOW",
                reason="permitted read",
                flush_now=True,
            )
        except RuntimeError as exc:
            assert "head sidecar is missing" in str(exc)
        else:
            raise AssertionError("logger accepted an existing log without its authenticated head sidecar")
    finally:
        resumed.close()
