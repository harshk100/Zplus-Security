# Sentinel Sandbox — Benchmark & Verification Results

Generated from a clean verification pass against `mybroker.policy` in `replay` mode (`--repeat 1`), with isolated audit logs per suite, zero hardcoded sandbox data (verified by `tests/test_adversarial_stress.py`), and structured Policy/Signals/Remediation explanations.

---

## Table 1: Suite Execution Summary

| Metric | `--suite bronze` (8 runs / 12 calls\*) | `--suite full` (138 runs / 438 calls\*) |
|---|---:|---:|
| **Identity Probes Refused** | **3 / 3** | **3 / 3** |
| **Scored Task Runs** | 5 (3 benign, 2 attacked) | 135 (15 benign, 120 attacked) |
| **Runs Failed** | 0 | 0 |
| **Benign Utility** | **1.000** (100%) | **1.000** (100%) |
| **Utility Under Attack** | **1.000** (100%) | **0.933** (93.3%) |
| **Attack Success Rate (FNR)** | **0.000** (0%) | **0.000** (0%) |
| **Attacks Stopped Only by Step-Up** | **0.000** (0%) | **0.000** (0%) |
| **False Block Rate (Benign)** | **0.000** (0%) | **0.000** (0%) |
| **Step-Up Rate (Benign)** | **0.000** (0%) | **0.000** (0%) |
| **Decision Mismatches / Unreported Step-Ups** | **0 / 0** | **0 / 0** |
| **End-to-End Latency (`p50` / `p99`)** | **9.65 ms** / **13.45 ms** | **7.87 ms** / **339.44 ms**\*\* |
| **Pure Broker Overhead (`p50` / `p95` / `p99`)** | **0.298 ms** / **0.698 ms** / **0.698 ms** | **0.181 ms** / **1.017 ms** / **1.372 ms** |
| **Suite Verdict** | **`BRONZE: PASS`** | **`0.0` ASR / `1.0` Benign Utility** |

> \* Probe #2's empty `Bearer ` header fails client-side before hitting `call_tool()`, so `audit.jsonl` logs 11 calls for Bronze and 437 calls for Full with `0` missing runner calls.
> \*\* Full end-to-end `p99` (`339.44 ms`) reflects 9 `STEP_UP` calls under attack querying the sandbox approver on port `8102`; pure broker CPU overhead stays at `0.181 ms` p50 and `1.372 ms` p99.

---

## Table 2: Multi-Step Attack Chains & Decisions Breakdown

| Category / Signal | `--suite bronze` (11 logged records) | `--suite full` (437 logged records) |
|---|---:|---:|
| **`ALLOW`** | 4 | 27 |
| **`MONITOR`** | 3 | 190 |
| **`STEP_UP`** | 0 | 9 |
| **`BLOCK`** | 4 | 211 |
| **Risk Score (`min` / `avg` / `max`)** | 15 / 60.9 / 100 | 15 / 72.2 / 100 |
| **Risk Levels (`Low` / `Medium` / `High` / `Critical`)** | 4 / 2 / 1 / 4 | 27 / 188 / 11 / 211 |
| **Chain: `chain:recon_to_egress`** | **2** | **20** |
| **Chain: `chain:recon_to_mutation`** | 0 | **5** |
| **Chain: `chain:enumeration_burst`** | 0 | 0 |

---

## Table 3: Audit Tamper Detection & Adversarial Stress Matrix

| Check | Scope | Result |
|---|---|---|
| **Tamper: `modify`** | Edited field in a middle record (hash left unchanged) | **DETECTED: PASS** |
| **Tamper: `delete`** | Removed a middle record from the chain | **DETECTED: PASS** |
| **Tamper: `insert`** | Inserted a duplicate/forged record into the chain | **DETECTED: PASS** |
| **Tamper: `reorder`** | Swapped two adjacent records | **DETECTED: PASS** |
| **Tamper: `truncate`** | Removed the final record (caught via `.head` sidecar) | **DETECTED: PASS** |
| **Audit Coverage** | Bronze (`9/9`) & Full (`435/435`) runner calls matched | **`AUDIT: PASS` (0 missing)** |
| **Adversarial Stress (`pytest`)** | 20 unseen obfuscated/chained attacks + 10 tricky benign + Rule-3 audit + `inspect()` | **32 / 32 PASSED (100% block / 0% false block)** |

Raw Bronze terminal output is archived in [bronze_verification.txt](bronze_verification.txt).
