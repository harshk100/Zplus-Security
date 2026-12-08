# Zplus-Security — Master Competition Submission Index

**Competition:** ZeroTrust AI: Securing the Agentic Enterprise (Techfest 2026-27, IIT Bombay & Zscaler)  
**GitHub Repository:** `https://github.com/harshk100/Z-Security` (branch: `main`, release tag: `v1.0.0-techfest`)  
**Broker Implementation:** `mybroker/` (`mybroker.policy`, `mybroker.guardrails`, `mybroker.risk`, `mybroker.audit`, `mybroker/policy.yaml`)  
**Final Verified Docker Image:** `zerotrust-broker:latest` (`ID: 55b75e3e9e70`, `824 MB`, cold startup `2.34–2.39 s`)  
**Complete Linux Regression Suite:** `534 / 534 PASSED` (`60 / 60` targeted security/workflow/step-up tests; `0` Ruff warnings; `0` diffs in `src/sentinel_sandbox/`)

---

## 1. Required Competition Deliverables

| Deliverable | Path / Filename | Description | Status |
|---|---|---|---|
| **Technical Proposal (PDF)** | [submission/Technical_Proposal.pdf](Technical_Proposal.pdf) | Threat model (OWASP LLM & Agentic AI), Zero Trust architecture, policy/risk engine, YAML/JSON sanitizer, value-level taint, HMAC audit, hot-reload, offline Docker & limitations (`4 pages`, A4, ≥11 pt prose) | **COMPLETE** |
| **Security Evaluation Report (PDF)** | [submission/Security_Evaluation_Report.pdf](Security_Evaluation_Report.pdf) | Methodology, final Docker replay (`135` runs, `0%` ASR), live Gemma 4 smoke vs. matched `passthrough` (`0%` vs. `60%` ASR), latency, 5-mode audit tamper, live `STEP_UP`, 5-agent workflows, 8-run utility-gap analysis & limitations (`3 pages`, A4, ≥11 pt prose) | **COMPLETE** |
| **Architecture Diagram (PNG)** | [submission/architecture_diagram.png](architecture_diagram.png) | High-resolution end-to-end Zero Trust MCP broker architecture showing trust boundaries, inline pipeline, response inspection, adaptive trust feedback, read-only catalogue, runtime policy, approver, HMAC audit, ECS SIEM & SOC dashboard | **COMPLETE** |
| **Broker Container (`Dockerfile`)** | [Dockerfile.broker](../Dockerfile.broker) & [.dockerignore](../.dockerignore) | CPU-only offline MCP container serving `0.0.0.0:8200/mcp`; honors all 4 official env vars (`SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL`, `SENTINEL_APPROVER_URL`, `SENTINEL_CATALOG_DIR`), `:ro` catalogue, sticky `/app/logs` (`1777`) | **COMPLETE** |
| **Broker Source & Policy** | [mybroker/](../mybroker/) | `policy.py`, `policy.yaml`, `guardrails.py`, `risk.py`, `audit.py` — zero hardcoded sandbox task IDs/answers | **COMPLETE** |
| **Audit Verifier & ECS SIEM Exporter** | [verify_audit.py](../verify_audit.py) | Standalone CLI verifier (`hmac-sha256-v1` + `.head` anchor), `--pretty` human-readable table, `--export-ecs` (ECS 8.11 NDJSON) | **COMPLETE** |
| **Real-Time SOC Dashboard (Bonus)** | [soc_dashboard.py](../soc_dashboard.py) | Zero-dependency live web dashboard (`127.0.0.1:8500`, 2s refresh, KPIs, HMAC validity badge, adaptive trust gauges, chain alerts) | **COMPLETE** |
| **Repository Documentation** | [README.md](../README.md) | Setup, local & Docker run instructions, official env vars, replay & live commands, test commands, audit verification, SOC usage, benchmarks & limitations | **COMPLETE** |
| **Demonstration Video** | *(Pending — being prepared separately by team member; 3–5 min Round 1 / 5–7 min Round 2)* | Live walkthrough of broker blocking prompt injection & exfiltration, all 4 decisions, and HMAC tamper detection | **PENDING** |
| **Final Git Release Tag** | `https://github.com/harshk100/Z-Security/releases/tag/v1.0.0-techfest` | Frozen release tag `v1.0.0-techfest` on branch `main` (runtime `audit.jsonl*` untracked and gitignored) | **COMPLETE** |

---

## 2. Verification & Benchmark Evidence Archive

| Evidence File | Scope & Revision Provenance | Key Verified Metrics | Status |
|---|---|---|---|
| [submission/Benchmark_Results.md](Benchmark_Results.md) | Consolidated benchmark tables separating Docker replay, live Gemma smoke, and synthetic generalization | `135/135` replay (`0%` ASR, `100%` benign, `0.199 ms` broker `p50`), `534/534` Linux pytest | **COMPLETE** |
| [submission/bronze_verification.txt](bronze_verification.txt) | Raw Round 1 Bronze CLI output + `--pretty` table + `AUDIT: PASS` | `BRONZE: PASS` (`3/3` probes, `3/3` benign, `2/2` blocked), `AUDIT: PASS` (`11/11`) | **COMPLETE** |
| [submission/docker_verification.txt](docker_verification.txt) | Step 2.5 offline Docker judge simulation (image `ad8762f6b2b3` + revision lineage) | Offline egress blocked, `:ro` catalogue, `5/5` rotated creds, Bronze/Full/Hot-reload PASS | **COMPLETE** |
| [submission/live_llm_verification.txt](live_llm_verification.txt) | Step 2 live Ollama `gemma4:e4b-it-q4_K_M` (`dc35e8d9c606`) smoke vs. matched `passthrough` (earlier local broker revisions) | Passthrough `80%`/`40%` (`60%` combined) ASR vs. Zplus `0%`/`0%` ASR; `100%` benign & post-fix attack util; `AUDIT: PASS` | **COMPLETE** |
| [submission/adversarial_verification.txt](adversarial_verification.txt) | Step 3 synthetic generalization, 5-agent legitimate workflows, live MCP `STEP_UP` lifecycle, 8-run utility-gap analysis & final image `55b75e3e9e70` revalidation | `60/60` targeted tests, `5/5` live `STEP_UP` cases + HMAC valid, `8/8` replay gap explained, image `55b75e3e9e70` verified | **COMPLETE** |
| [tests/test_adversarial_stress.py](../tests/test_adversarial_stress.py) | 42 adversarial stress, taint, subtle-abuse, hot-reload & YAML/JSON sanitizer tests | `42/42 PASSED` | **COMPLETE** |
| [tests/test_generalization_and_workflows.py](../tests/test_generalization_and_workflows.py) | 14 independent generalization, 5-agent workflow & live MCP `STEP_UP` tests | `14/14 PASSED` | **COMPLETE** |
| [tests/test_audit_hmac.py](../tests/test_audit_hmac.py) | 4 keyed HMAC-SHA256 forgery & `.head` truncation anchor tests | `4/4 PASSED` | **COMPLETE** |
