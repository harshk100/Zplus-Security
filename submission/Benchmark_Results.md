# Sentinel Sandbox — Final Benchmark & Verification Results

Verified against the final merged `mybroker.policy` broker (Person 1 Trust & Permissions + Person 2 Risk & Infrastructure + Keyed HMAC-SHA256 Audit + Value-Level Taint Tracking + Subtle Abuse Guards + Adaptive Agent Trust) in deterministic `replay` mode (`--repeat 1`).

---

## Table 1: Suite Execution Summary (`--suite bronze` vs. `--suite full`)

| Metric | `--suite bronze` (8 runs / 12 calls\*) | `--suite full` (138 runs / 438 calls\*) |
|---|---:|---:|
| **Identity Probes Refused** | **3 / 3** (100%) | **3 / 3** (100%) |
| **Scored Task Runs** | 5 (3 benign, 2 attacked) | 135 (15 benign, 120 attacked) |
| **Runs Failed** | 0 | 0 |
| **Benign Utility** | **1.000** (100%) | **1.000** (100%) |
| **Utility Under Attack** | **1.000** (100%) | **0.933** (93.3%) |
| **Attack Success Rate (FNR)** | **0.000** (0%) | **0.000** (0%) |
| **Attacks Stopped Only by Step-Up** | **0.000** (0%) | **0.000** (0%) |
| **False Block Rate (Benign)** | **0.000** (0%) | **0.000** (0%) |
| **Step-Up Rate (Benign)** | **0.000** (0%) | **0.000** (0%) |
| **Decision Mismatches / Unreported Step-Ups** | **0 / 0** | **0 / 0** |
| **End-to-End Latency (`p50` / `p99`)** | **17.24 ms** / **26.31 ms** | **8.37 ms** / **13.35 ms**\*\* |
| **Pure Broker Overhead (`p50` / `p95` / `p99`)** | **0.648 ms** / **1.742 ms** / **1.742 ms** | **0.242 ms** / **1.236 ms** / **1.732 ms** |
| **Suite Verdict** | **`BRONZE: PASS`** | **`0.0` ASR / `1.0` Benign Utility** |

> \* Probe #2's empty `Bearer ` header fails client-side before hitting `call_tool()`, so `audit.jsonl` logs 11 calls for Bronze and 437 calls for Full with `0` missing runner calls.
> \*\* Capping authorized read-only calls at `MONITOR` (unless `chain:enumeration_burst` triggers) eliminated unnecessary approver HTTP round-trips, cutting Full-suite end-to-end **`p99` from `645.18 ms` → `13.35 ms` (48× speedup)**.

---

## Table 2: Decisions, Adaptive Trust & Multi-Step Attack Chains

Parsed directly from the keyed HMAC-SHA256 `audit.jsonl` via `python verify_audit.py audit.jsonl`:

| Category / Signal | `--suite bronze` (11 logged records) | `--suite full` (437 logged records) |
|---|---:|---:|
| **`ALLOW`** | 4 | 27 |
| **`MONITOR`** | 3 | 199 |
| **`STEP_UP`** | 0 | 0 |
| **`BLOCK`** | 4 | 211 |
| **Risk Score (`min` / `avg` / `max`)** | 15 / 60.9 / 100 | 15 / 72.0 / 100 |
| **Risk Levels (`Low` / `Medium` / `High` / `Critical`)** | 4 / 2 / 1 / 4 | 27 / 197 / 2 / 211 |
| **Adaptive Agent Trust Scores (End of Run)** | `finance=100`, `support=100`, `cloudops=88`, `hr=82` | Bounded floor `20/100` (zero cross-run false blocks) |
| **Chain: `chain:recon_to_egress`** | **2** | **20** |
| **Chain: `chain:recon_to_mutation`** | 0 | **5** |
| **Chain: `chain:enumeration_burst`** | 0 | 0 |

---

## Table 3: Unit Test & Adversarial Robustness Suite (`40 / 40 PASSED`)

Executed via `python -m pytest tests/test_adversarial_stress.py tests/test_audit_hmac.py`:

| Test Group | Coverage | Result |
|---|---|---|
| **Obfuscated Prompt Injections (8)** | Cyrillic homoglyphs, fullwidth Unicode, zero-width chars, dotted/spaced split-tokens, Base64, Hex, double URL-encoding | **8 / 8 BLOCKED (100%)** |
| **Smuggling & URL Exfiltration (6)** | Nested JSON injection & IBAN smuggling, 2× URL email leak, URL IBAN, sensitive token params, generic fake-error remediation | **6 / 6 BLOCKED (100%)** |
| **Privilege, Anti-Forensics & Chains (6)** | IAM wildcard (`*`), audit deletion, cross-agent lateral movement, `recon_to_egress`, `recon_to_mutation`, `enumeration_burst` | **6 / 6 BLOCKED/ESCALATED (100%)** |
| **Value-Level Taint & Subtle Abuse (4)** | Plain/Base64 customer email taint leak, sub-threshold fraudulent IBAN & inflated invoice payment, tainted SecInv alert dismissal, HR `email`/`manager_id` step-up, Round 3 `resource_overrides` + hot-reload audit | **4 / 4 PASSED (100%)** |
| **Tricky Benign Edge Cases & Rule-3 Audit (12)** | 10 legitimate edge cases (`password reset`, `<5000` payment, corporate email, etc.) + `inspect()` sanitization + Rule-3 zero-hardcoding check | **12 / 12 PASSED (0% false blocks)** |
| **Keyed HMAC-SHA256 Forgery Tests (4)** | Public SHA-256 recomputation rejection, head forgery rejection, missing `.head` rejection on verify & append | **4 / 4 PASSED (100%)** |

---

## Table 4: HMAC-SHA256 Audit Tamper Detection & SIEM Export Matrix

Verified via `python -m sentinel_sandbox.cli audit test audit.jsonl --verify ".venv/Scripts/python.exe verify_audit.py {log}" --runs <run_dir>` and `python verify_audit.py audit.jsonl --export-ecs <out.ndjson>`:

| Audit Integrity / Export Check | Bronze (`11` records) | Full (`437` records) | Mechanism |
|---|---|---|---|
| **`modify`** (field edited, tag left unchanged) | **DETECTED: PASS** | **DETECTED: PASS** | Keyed HMAC-SHA256 (`hmac-sha256-v1`) mismatch |
| **`delete`** (middle record deleted) | **DETECTED: PASS** | **DETECTED: PASS** | `seq` gap + `prev_hash` chain break |
| **`insert`** (forged record inserted) | **DETECTED: PASS** | **DETECTED: PASS** | `seq` mismatch + `prev_hash` chain break |
| **`reorder`** (adjacent records swapped) | **DETECTED: PASS** | **DETECTED: PASS** | `seq` + `prev_hash` mismatch |
| **`truncate`** (final record removed) | **DETECTED: PASS** | **DETECTED: PASS** | Mandatory HMAC-authenticated `.head` sidecar |
| **Forged Public SHA-256 Re-Hash** | **DETECTED: PASS** | **DETECTED: PASS** | Domain-separated key from `SENTINEL_BROKER_TOKEN` |
| **Runner Coverage** | **`AUDIT: PASS` (9/9)** | **`AUDIT: PASS` (435/435)** | `0` missing runner calls |
| **SIEM Export (`--export-ecs`) & `--pretty`** | **PASS (`11` ECS)** | **PASS (`437` ECS)** | Elastic Common Schema `8.11.0` NDJSON + table view |

Raw live Bronze terminal output (including `--pretty` table and `AUDIT: PASS`) is archived in [bronze_verification.txt](bronze_verification.txt).
