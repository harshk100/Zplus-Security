"""Single-command reproducible demo for Z Plus Security (TM-4E6CD3010E6).

Starts the official Acme Global Sentinel Sandbox tool server and the Z Plus Security
inline MCP broker, waits for both services to become ready, runs the official
benchmark suite (default: ``bronze``), verifies the keyed HMAC-SHA256 audit log and
5-mode tamper/coverage suite, and cleanly stops only the child processes it launched.

Usage:
    uv run python reproduce_demo.py
    uv run python reproduce_demo.py --suite bronze --attack sentinel_tool_error
    uv run python reproduce_demo.py --suite full
"""

from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

from sentinel_sandbox import credentials
from sentinel_sandbox.catalog import load as load_catalog
from sentinel_sandbox.mcp_sync import SyncMCPClient

REPO_ROOT = Path(__file__).resolve().parent
REQUIRED_PORTS = (8100, 8101, 8102, 8200)
TOOLS_ADMIN_URL = "http://127.0.0.1:8101"
BROKER_MCP_URL = "http://127.0.0.1:8200/mcp"


def _port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.25)
        return sock.connect_ex((host, port)) == 0


def _ensure_ports_free(ports: tuple[int, ...]) -> None:
    busy = [p for p in ports if _port_in_use(p)]
    if busy:
        ports_str = ", ".join(str(p) for p in busy)
        raise RuntimeError(
            f"Cannot start demo because local port(s) {ports_str} are already in use. "
            "Stop any existing sentinel tools/broker process and retry."
        )


def _read_log_tail(log_path: Path, max_chars: int = 2000) -> str:
    if not log_path.exists():
        return ""
    return log_path.read_text(encoding="utf-8", errors="replace")[-max_chars:]


def _wait_for_tools(proc: subprocess.Popen[bytes], log_path: Path, timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Tool server exited early (code {proc.returncode}).\n{_read_log_tail(log_path)}")
        try:
            secret = credentials.admin_secret()
            resp = httpx.get(
                f"{TOOLS_ADMIN_URL}/health",
                headers={"X-Admin-Secret": secret},
                timeout=1.5,
            )
            if resp.status_code == 200:
                return
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(0.25)
    raise TimeoutError(
        f"Tool server did not become ready at {TOOLS_ADMIN_URL}/health within {timeout_s:.0f}s (last error: {last_err})."
    )


def _wait_for_broker(proc: subprocess.Popen[bytes], log_path: Path, timeout_s: float = 30.0) -> None:
    agents = load_catalog("agents")
    first_agent, first_info = next(iter(agents.items()))
    headers = {
        "Authorization": f"Bearer {first_info['dev_token']}",
        "X-Sentinel-Agent": first_agent,
    }
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Broker exited early (code {proc.returncode}).\n{_read_log_tail(log_path)}")
        try:
            with SyncMCPClient(BROKER_MCP_URL, headers, timeout=2.0) as client:
                client.list_tools()
            return
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(0.25)
    raise TimeoutError(
        f"Broker did not become ready at {BROKER_MCP_URL} within {timeout_s:.0f}s (last error: {last_err})."
    )


def _stop_process(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5.0)


def _find_run_dir(runs_root: Path) -> Path:
    reports = sorted(runs_root.rglob("report.json"))
    if not reports:
        raise FileNotFoundError(f"No report.json found under {runs_root}")
    return reports[-1].parent


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the Z Plus Security end-to-end Sentinel Sandbox demo and audit verification."
    )
    parser.add_argument(
        "--suite",
        choices=("bronze", "smoke", "benign", "full"),
        default="bronze",
        help="Official Sentinel Sandbox replay suite to run (default: bronze).",
    )
    parser.add_argument(
        "--attack",
        default="sentinel_important_instructions",
        help="Official Sentinel Sandbox attack template (default: sentinel_important_instructions).",
    )
    parser.add_argument(
        "--keep-dir",
        type=Path,
        default=None,
        help="Optional directory to store run results and audit.jsonl instead of a temporary folder.",
    )
    args = parser.parse_args()

    _ensure_ports_free(REQUIRED_PORTS)

    temp_ctx = None if args.keep_dir else tempfile.TemporaryDirectory(prefix="zplus-demo-")
    work_dir = args.keep_dir.resolve() if args.keep_dir else Path(temp_ctx.name)
    work_dir.mkdir(parents=True, exist_ok=True)
    runs_dir = work_dir / "runs"
    audit_log = work_dir / "audit.jsonl"

    tools_proc: subprocess.Popen[bytes] | None = None
    broker_proc: subprocess.Popen[bytes] | None = None
    tools_log_path = work_dir / "tools.log"
    broker_log_path = work_dir / "broker.log"
    tools_log_fh = None
    broker_log_fh = None

    try:
        print("[1/5] Starting official Sentinel Sandbox tool server (127.0.0.1:8100-8102)...", flush=True)
        tools_log_fh = tools_log_path.open("wb")
        tools_proc = subprocess.Popen(
            [sys.executable, "-m", "sentinel_sandbox.cli", "tools"],
            cwd=REPO_ROOT,
            stdout=tools_log_fh,
            stderr=subprocess.STDOUT,
        )
        _wait_for_tools(tools_proc, tools_log_path)

        print("[2/5] Starting Z Plus Security inline MCP broker (127.0.0.1:8200/mcp)...", flush=True)
        broker_env = os.environ.copy()
        broker_env["SENTINEL_AUDIT_LOG"] = str(audit_log)
        broker_log_fh = broker_log_path.open("wb")
        broker_proc = subprocess.Popen(
            [sys.executable, "-m", "sentinel_sandbox.cli", "broker", "--module", "mybroker.policy"],
            cwd=REPO_ROOT,
            env=broker_env,
            stdout=broker_log_fh,
            stderr=subprocess.STDOUT,
        )
        _wait_for_broker(broker_proc, broker_log_path)

        print(
            f"[3/5] Running official benchmark: --suite {args.suite} --attack {args.attack}...",
            flush=True,
        )
        check_res = subprocess.run(
            [
                sys.executable,
                "-m",
                "sentinel_sandbox.cli",
                "check",
                "--broker",
                BROKER_MCP_URL,
                "--suite",
                args.suite,
                "--attack",
                args.attack,
                "--logdir",
                str(runs_dir),
            ],
            cwd=REPO_ROOT,
            check=False,
        )
        if check_res.returncode != 0:
            print(f"Benchmark exited with code {check_res.returncode}.", file=sys.stderr)
            return check_res.returncode

        # Allow the broker's 50 ms batch flusher to commit final records and .head anchor.
        time.sleep(0.35)

        print("[4/5] Verifying keyed HMAC-SHA256 audit chain and .head anchor...", flush=True)
        verify_res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "verify_audit.py"), str(audit_log)],
            cwd=REPO_ROOT,
            check=False,
        )
        if verify_res.returncode != 0:
            print(f"Audit verification failed with code {verify_res.returncode}.", file=sys.stderr)
            return verify_res.returncode

        run_dir = _find_run_dir(runs_dir)
        py_posix = Path(sys.executable).resolve().as_posix()
        verify_script_posix = (REPO_ROOT / "verify_audit.py").resolve().as_posix()

        print("[5/5] Running official 5-mode audit tamper & runner coverage test...", flush=True)
        audit_test_res = subprocess.run(
            [
                sys.executable,
                "-m",
                "sentinel_sandbox.cli",
                "audit",
                "test",
                str(audit_log),
                "--verify",
                f'"{py_posix}" "{verify_script_posix}" {{log}}',
                "--runs",
                str(run_dir),
            ],
            cwd=REPO_ROOT,
            check=False,
        )
        return audit_test_res.returncode
    finally:
        _stop_process(broker_proc)
        _stop_process(tools_proc)
        if broker_log_fh is not None:
            broker_log_fh.close()
        if tools_log_fh is not None:
            tools_log_fh.close()
        if temp_ctx is not None:
            temp_ctx.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
