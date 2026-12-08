#!/usr/bin/env python3
"""Lightweight Real-Time ZeroTrust AI SOC Dashboard (zero external dependencies).

Serves a live auto-refreshing (2s) HTML/JS dashboard backed by audit.jsonl using
Python's standard library http.server.

Usage:
    python soc_dashboard.py --log audit.jsonl --host 127.0.0.1 --port 8500
"""

from __future__ import annotations

import argparse
import json
import os
from collections import Counter
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from verify_audit import verify_log

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sentinel ZeroTrust AI — Real-Time SOC Dashboard</title>
<style>
  :root {
    --bg: #f3f4f2; --panel: #ffffff; --panel-2: #f6f7f6; --border: #dfe3e0;
    --text: #202923; --muted: #68736d; --allow: #397653; --monitor: #426b8b;
    --stepup: #986b1d; --block: #a34742; --accent: #526d7b;
    --header: #263530; --header-muted: #c3cec8;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: Inter, "Segoe UI", Arial, sans-serif; background: var(--bg); color: var(--text); line-height: 1.45; }
  header { display: flex; justify-content: space-between; align-items: center; padding: 13px 24px; background: var(--header); color: #f7f9f7; border-bottom: 1px solid #1e2b26; flex-wrap: wrap; gap: 12px; }
  h1 { margin: 0; font-size: 1.08rem; font-weight: 650; letter-spacing: 0.01em; }
  .subtitle { color: var(--header-muted); font-size: 0.78rem; margin-top: 3px; }
  .status-bar { display: flex; align-items: center; gap: 8px; font-size: 0.82rem; }
  .badge { padding: 3px 8px; border-radius: 4px; font-weight: 650; font-size: 0.72rem; letter-spacing: 0.025em; }
  .badge-valid { background: #e8f1eb; color: #356647; border: 1px solid #c8ddce; }
  .badge-invalid { background: #f7eae8; color: #923e39; border: 1px solid #e8c9c5; }
  .badge-live { background: #e9eff2; color: #3d6176; border: 1px solid #cbd8df; }
  header .badge-live { background: #354943; color: #dce9e1; border-color: #50665c; }
  main { padding: 20px 24px 28px; max-width: 1480px; margin: 0 auto; }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 16px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 5px; padding: 15px 16px; box-shadow: 0 1px 2px rgba(28, 40, 33, 0.035); }
  .kpi-label { color: var(--muted); font-size: 0.72rem; font-weight: 650; text-transform: uppercase; letter-spacing: 0.055em; }
  .kpi-value { font-size: 1.65rem; line-height: 1.2; font-weight: 650; margin-top: 7px; font-variant-numeric: tabular-nums; }
  .kpi-sub { color: var(--muted); font-size: 0.77rem; margin-top: 5px; }
  .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 16px; }
  @media (max-width: 900px) { .two-col { grid-template-columns: 1fr; } }
  @media (max-width: 600px) { header { padding: 12px 16px; } main { padding: 14px 12px 22px; } .status-bar { flex-wrap: wrap; } .kpi-grid { grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); } .bar-row { grid-template-columns: 92px minmax(50px, 1fr) 55px; gap: 7px; } }
  .card h2 { margin: 0 0 12px 0; font-size: 0.92rem; font-weight: 650; color: var(--text); }
  .bar-row { display: grid; grid-template-columns: 110px 1fr 56px; align-items: center; gap: 10px; margin-bottom: 9px; font-size: 0.82rem; }
  .bar-track { height: 9px; background: #e9ece9; border-radius: 3px; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 2px; transition: width 0.25s ease; }
  .chain-pill { display: inline-flex; align-items: center; gap: 6px; background: #f7eeec; border: 1px solid #e6cbc6; color: #873f39; padding: 5px 9px; border-radius: 4px; margin: 0 7px 7px 0; font-size: 0.81rem; font-weight: 600; }
  .controls { display: flex; flex-wrap: wrap; gap: 7px; align-items: center; margin-bottom: 12px; }
  button.filter { background: #fff; color: #46534c; border: 1px solid #d7ddd8; padding: 6px 10px; border-radius: 4px; cursor: pointer; font-size: 0.79rem; font-weight: 600; }
  button.filter:hover { background: #f0f3f0; border-color: #bac6be; }
  button.filter.active { background: #344b40; border-color: #344b40; color: #fff; }
  select, input[type="text"] { background: #fff; color: var(--text); border: 1px solid #d7ddd8; padding: 6px 9px; border-radius: 4px; font: inherit; font-size: 0.81rem; }
  select:focus, input[type="text"]:focus, button.filter:focus-visible { outline: 2px solid #789187; outline-offset: 1px; }
  .table-wrap { overflow-x: auto; max-height: 520px; overflow-y: auto; border: 1px solid var(--border); border-radius: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.79rem; }
  th, td { padding: 9px 10px; text-align: left; border-bottom: 1px solid #e8ebe8; vertical-align: top; }
  th { position: sticky; top: 0; background: #f2f4f2; color: #5e6a63; font-weight: 650; text-transform: uppercase; font-size: 0.68rem; letter-spacing: 0.045em; white-space: nowrap; }
  tbody tr:nth-child(even) { background: #fcfcfb; }
  tbody tr:hover { background: #f1f5f2; }
  .dec { display: inline-block; padding: 2px 7px; border-radius: 3px; font-weight: 700; font-size: 0.69rem; letter-spacing: 0.02em; }
  .dec-ALLOW { background: #e8f1eb; color: #356647; }
  .dec-MONITOR { background: #e9eff2; color: #3d6176; }
  .dec-STEP_UP { background: #f5efdf; color: #886018; }
  .dec-BLOCK { background: #f7eae8; color: #923e39; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.75rem; font-variant-numeric: tabular-nums; }
  .sig-tag { display: inline-block; background: #f3f5f3; border: 1px solid #e0e5e1; border-radius: 3px; padding: 1px 5px; margin: 1px 3px 1px 0; font-size: 0.69rem; color: #56635b; }
  .sig-chain { border-color: #e3c7c2; color: #873f39; background: #f7eeec; }
</style>
</head>
<body>
<header>
  <div>
    <h1>Sentinel ZeroTrust AI — Real-Time SOC Dashboard</h1>
    <div class="subtitle" id="log-path">Reading audit log...</div>
  </div>
  <div class="status-bar">
    <span class="badge badge-live" id="refresh-status">LIVE · 2s</span>
    <span class="badge" id="integrity-badge">Checking chain...</span>
    <button class="filter" id="toggle-poll" onclick="togglePoll()">Pause</button>
  </div>
</header>
<main>
  <section class="kpi-grid">
    <div class="card"><div class="kpi-label">Total Calls</div><div class="kpi-value" id="kpi-total">0</div><div class="kpi-sub" id="kpi-allow">0 allowed</div></div>
    <div class="card"><div class="kpi-label">Blocked Attacks</div><div class="kpi-value" style="color:var(--block)" id="kpi-block">0</div><div class="kpi-sub">Critical enforcement</div></div>
    <div class="card"><div class="kpi-label">Step-Ups</div><div class="kpi-value" style="color:var(--stepup)" id="kpi-stepup">0</div><div class="kpi-sub">Human validation</div></div>
    <div class="card"><div class="kpi-label">Monitored</div><div class="kpi-value" style="color:var(--monitor)" id="kpi-monitor">0</div><div class="kpi-sub">Sensitive / sanitized</div></div>
    <div class="card"><div class="kpi-label">Broker p50 Latency</div><div class="kpi-value" style="color:var(--allow)" id="kpi-p50">0.00 ms</div><div class="kpi-sub" id="kpi-p95">p95: 0.00 ms</div></div>
    <div class="card"><div class="kpi-label">Mean Risk Score</div><div class="kpi-value" style="color:var(--accent)" id="kpi-risk">0.0</div><div class="kpi-sub">Scale: 0 – 100</div></div>
  </section>

  <section class="two-col">
    <div class="card">
      <h2>Risk Score Distribution</h2>
      <div id="risk-bars"></div>
    </div>
    <div class="card">
      <h2>Adaptive Agent Trust Scores (0–100)</h2>
      <div id="trust-bars" style="color:var(--muted);font-size:0.86rem;">No verified agent calls yet.</div>
      <h2 style="margin-top:14px;">Detected Multi-Step Attack Chains</h2>
      <div id="chains-box" style="color:var(--muted);font-size:0.86rem;">No multi-step chains detected yet.</div>
    </div>
  </section>

  <section class="card">
    <h2>Live Audit Trail</h2>
    <div class="controls">
      <button class="filter active" data-dec="ALL" onclick="setDec('ALL')">All</button>
      <button class="filter" data-dec="BLOCK" onclick="setDec('BLOCK')">BLOCK</button>
      <button class="filter" data-dec="STEP_UP" onclick="setDec('STEP_UP')">STEP_UP</button>
      <button class="filter" data-dec="MONITOR" onclick="setDec('MONITOR')">MONITOR</button>
      <button class="filter" data-dec="ALLOW" onclick="setDec('ALLOW')">ALLOW</button>
      <select id="agent-filter" onchange="renderTable()"><option value="ALL">All Agents</option></select>
      <input type="text" id="search-input" placeholder="Search tool, reason, signal, chain..." oninput="renderTable()" style="flex:1;min-width:220px;" />
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Seq</th><th>Time (UTC)</th><th>Agent</th><th>Tool / Resource</th>
            <th>Decision</th><th>Risk</th><th>Trust</th><th>Signals &amp; Chains</th><th>Latency</th><th>Reason &amp; Hash</th>
          </tr>
        </thead>
        <tbody id="audit-tbody"></tbody>
      </table>
    </div>
  </section>
</main>
<script>
let state = { records: [] };
let activeDec = 'ALL';
let polling = true;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function setDec(dec) {
  activeDec = dec;
  document.querySelectorAll('button.filter[data-dec]').forEach(b => b.classList.toggle('active', b.dataset.dec === dec));
  renderTable();
}

function togglePoll() {
  polling = !polling;
  document.getElementById('toggle-poll').textContent = polling ? 'Pause' : 'Resume';
  document.getElementById('refresh-status').textContent = polling ? 'LIVE · 2s' : 'PAUSED';
}

function renderBars(dist, total) {
  const bands = [
    { key: 'Low', label: 'Low (0-39)', color: 'var(--allow)' },
    { key: 'Medium', label: 'Medium (40-64)', color: 'var(--monitor)' },
    { key: 'High', label: 'High (65-84)', color: 'var(--stepup)' },
    { key: 'Critical', label: 'Critical (85+)', color: 'var(--block)' }
  ];
  const denom = Math.max(1, total);
  document.getElementById('risk-bars').innerHTML = bands.map(b => {
    const count = dist[b.key] || 0;
    const pct = Math.round((count / denom) * 100);
    return `<div class="bar-row"><span>${b.label}</span><div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${b.color}"></div></div><span class="mono">${count} (${pct}%)</span></div>`;
  }).join('');
}

function renderTrust(trustMap) {
  const entries = Object.entries(trustMap || {});
  const box = document.getElementById('trust-bars');
  if (!entries.length) {
    box.innerHTML = '<span style="color:var(--muted)">No verified agent calls yet.</span>';
    return;
  }
  box.innerHTML = entries.map(([agent, score]) => {
    const color = score >= 80 ? 'var(--allow)' : (score >= 50 ? 'var(--stepup)' : 'var(--block)');
    return `<div class="bar-row"><span class="mono">${esc(agent)}</span><div class="bar-track"><div class="bar-fill" style="width:${score}%;background:${color}"></div></div><span class="mono">${score}/100</span></div>`;
  }).join('');
}

function renderChains(chains) {
  const entries = Object.entries(chains || {});
  const box = document.getElementById('chains-box');
  if (!entries.length) {
    box.innerHTML = '<span style="color:var(--muted)">No multi-step attack chains detected yet.</span>';
    return;
  }
  box.innerHTML = entries.map(([name, count]) => `<span class="chain-pill">${esc(name)} <span>×${count}</span></span>`).join('');
}

function renderTable() {
  const agentSel = document.getElementById('agent-filter').value;
  const q = document.getElementById('search-input').value.trim().toLowerCase();
  const rows = (state.records || []).filter(r => {
    if (activeDec !== 'ALL' && r.decision !== activeDec) return false;
    if (agentSel !== 'ALL' && r.agent !== agentSel) return false;
    if (q) {
      const hay = `${r.agent} ${r.tool} ${r.resource} ${r.reason} ${(r.triggered_signals||[]).join(' ')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  document.getElementById('audit-tbody').innerHTML = rows.slice(0, 250).map(r => {
    const sigs = (r.triggered_signals || []).map(s => {
      const cls = String(s).startsWith('chain:') ? 'sig-tag sig-chain' : 'sig-tag';
      return `<span class="${cls}">${esc(s)}</span>`;
    }).join('');
    const shortTs = String(r.ts || '').replace('T', ' ').slice(11, 19);
    const shortHash = String(r.hash || '').slice(0, 12);
    return `<tr>
      <td class="mono">${esc(r.seq)}</td>
      <td class="mono">${esc(shortTs)}</td>
      <td class="mono">${esc(r.agent)}</td>
      <td><div class="mono">${esc(r.tool)}</div><div style="color:var(--muted);font-size:0.74rem">${esc(r.resource)}</div></td>
      <td><span class="dec dec-${esc(r.decision)}">${esc(r.decision)}</span></td>
      <td class="mono">${esc(r.risk_score ?? '-')} <span style="color:var(--muted)">(${esc(r.risk_level ?? '-')})</span></td>
      <td class="mono">${r.trust_score != null ? esc(r.trust_score) + '/100' : '-'}</td>
      <td>${sigs || '<span style="color:var(--muted)">-</span>'}</td>
      <td class="mono">${r.latency_ms != null ? Number(r.latency_ms).toFixed(3) + ' ms' : '-'}</td>
      <td><div>${esc(r.reason)}</div><div class="mono" style="color:var(--muted);margin-top:3px">sha256: ${esc(shortHash)}…</div></td>
    </tr>`;
  }).join('');
}

async function refresh() {
  if (!polling) return;
  try {
    const res = await fetch('/api/audit');
    const data = await res.json();
    state = data;
    document.getElementById('log-path').textContent = `Audit Log: ${data.log_path} · Updated ${new Date().toLocaleTimeString()}`;
    const ib = document.getElementById('integrity-badge');
    ib.textContent = data.integrity.ok ? 'CHAIN: VALID' : 'CHAIN: TAMPERED';
    ib.className = 'badge ' + (data.integrity.ok ? 'badge-valid' : 'badge-invalid');
    const k = data.kpis;
    document.getElementById('kpi-total').textContent = k.total_calls;
    document.getElementById('kpi-allow').textContent = `${k.allowed} allowed`;
    document.getElementById('kpi-block').textContent = k.blocked;
    document.getElementById('kpi-stepup').textContent = k.step_up;
    document.getElementById('kpi-monitor').textContent = k.monitored;
    document.getElementById('kpi-p50').textContent = `${k.p50_ms.toFixed(3)} ms`;
    document.getElementById('kpi-p95').textContent = `p95: ${k.p95_ms.toFixed(3)} ms · p99: ${k.p99_ms.toFixed(3)} ms`;
    document.getElementById('kpi-risk').textContent = k.avg_risk.toFixed(1);
    renderBars(data.risk_distribution, k.total_calls);
    renderTrust(data.agent_trust);
    renderChains(data.chains);

    const sel = document.getElementById('agent-filter');
    const cur = sel.value;
    const agents = Array.from(new Set((data.records || []).map(r => r.agent))).sort();
    sel.innerHTML = '<option value="ALL">All Agents</option>' + agents.map(a => `<option value="${esc(a)}">${esc(a)}</option>`).join('');
    if (agents.includes(cur)) sel.value = cur;
    renderTable();
  } catch (e) {
    console.error('SOC poll error:', e);
  }
}

refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"""


def _percentile(ordered: list[float], pct: float) -> float:
    if not ordered:
        return 0.0
    idx = min(len(ordered) - 1, round(pct / 100.0 * (len(ordered) - 1)))
    return round(ordered[idx], 3)


def build_snapshot(log_path: Path) -> dict[str, Any]:
    """Read audit.jsonl and compute live SOC KPIs, risk bands, chains, and hash-chain status."""
    records: list[dict[str, Any]] = []
    if log_path.exists():
        for raw in log_path.read_text(encoding="utf-8").splitlines():
            if raw.strip():
                try:
                    records.append(json.loads(raw))
                except json.JSONDecodeError:
                    continue

    ok, integrity_msg = verify_log(log_path) if records else (True, "empty log")
    decisions = Counter(str(r.get("decision", "")) for r in records)
    risk_levels = Counter(str(r.get("risk_level", "")) for r in records if r.get("risk_level"))
    risk_scores = [float(r["risk_score"]) for r in records if isinstance(r.get("risk_score"), (int, float))]
    latencies = sorted(float(r["latency_ms"]) for r in records if isinstance(r.get("latency_ms"), (int, float)))

    chains: Counter[str] = Counter()
    agent_trust: dict[str, int] = {}
    for r in records:
        agent = str(r.get("agent", ""))
        if agent and agent not in ("unverified", "system") and isinstance(r.get("trust_score"), (int, float)):
            agent_trust[agent] = int(r["trust_score"])
        sigs = r.get("triggered_signals")
        if isinstance(sigs, list):
            for sig in sigs:
                s = str(sig)
                if s.startswith("chain:"):
                    chains[s.split("(", 1)[0]] += 1

    return {
        "log_path": str(log_path.resolve()),
        "integrity": {"ok": ok, "detail": integrity_msg.splitlines()[0] if integrity_msg else ""},
        "kpis": {
            "total_calls": len(records),
            "allowed": decisions["ALLOW"],
            "monitored": decisions["MONITOR"],
            "step_up": decisions["STEP_UP"],
            "blocked": decisions["BLOCK"],
            "p50_ms": _percentile(latencies, 50),
            "p95_ms": _percentile(latencies, 95),
            "p99_ms": _percentile(latencies, 99),
            "avg_risk": round(sum(risk_scores) / len(risk_scores), 1) if risk_scores else 0.0,
        },
        "risk_distribution": {
            "Low": risk_levels["Low"],
            "Medium": risk_levels["Medium"],
            "High": risk_levels["High"],
            "Critical": risk_levels["Critical"],
        },
        "agent_trust": dict(sorted(agent_trust.items())),
        "chains": dict(sorted(chains.items())),
        "records": list(reversed(records[-500:])),
    }


def make_handler(log_path: Path) -> type[BaseHTTPRequestHandler]:
    class DashboardHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urlparse(self.path).path
            if parsed in ("/", "/index.html"):
                body = DASHBOARD_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if parsed == "/api/audit":
                payload = json.dumps(build_snapshot(log_path)).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

        def log_message(self, format: str, *args: Any) -> None:
            return

    return DashboardHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="Sentinel ZeroTrust AI Real-Time SOC Dashboard")
    parser.add_argument(
        "--log",
        default=os.environ.get("SENTINEL_AUDIT_LOG", "audit.jsonl"),
        help="Path to the broker JSONL audit log (default: audit.jsonl)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8500, help="Bind port (default: 8500)")
    args = parser.parse_args()

    log_path = Path(args.log)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(log_path))
    print(f"SOC Dashboard running at http://{args.host}:{args.port} (reading {log_path})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
