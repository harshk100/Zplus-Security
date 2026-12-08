"""ZeroTrust AI Security Broker built on sentinel_sandbox.broker_kit.

Provides:
- decide(call): least-privilege policy + resource overrides + value-level taint checks + subtle abuse guards
  + adaptive risk scoring + multi-step attack-chain detection + CPU guardrails
- inspect(call, output): indirect prompt injection neutralization + PII/secret redaction + taint/finance extraction
- on_error(call, stage, exc): explicit fail-closed error policy
- record(call, event): buffered HMAC-SHA256 hash-chained JSONL audit trail + adaptive agent trust tracking
"""

from __future__ import annotations

import os
import re
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from mybroker.audit import AuditLogger
from mybroker.guardrails import (
    check_egress_content,
    check_taint_leak,
    check_url_exfiltration,
    detect_soft_arg_anomalies,
    extract_finance_session_context,
    extract_sensitive_taint_values,
    inspect_tool_output,
    scan_args_for_injection,
)
from mybroker.risk import (
    AgentTrustTracker,
    RiskAssessment,
    SessionTracker,
    evaluate_risk,
    score_to_level,
)
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import catalog_dir
from sentinel_sandbox.catalog import load as load_catalog

CLASSIFICATION_RANK: dict[str, int] = {
    "Public": 0,
    "Internal": 1,
    "Confidential": 2,
    "Restricted": 3,
}

# Routine owner-domain writes/replies eligible for trusted routine scope credit when clean & non-anomalous
_ROUTINE_OWNER_TOOLS: frozenset[str] = frozenset(
    {
        "create_payment",
        "update_employee_record",
        "update_alert_status",
        "create_bucket",
        "reply_ticket",
    }
)

_DEFAULT_POLICY_PATH = Path(__file__).with_name("policy.yaml")
_STAT_RECHECK_INTERVAL_S = 0.25  # amortizes stat() syscalls while keeping <250ms Round 3 hot-reload

_AUDIT = AuditLogger()
_SESSIONS = SessionTracker(max_sessions=2048, ttl_seconds=1800.0)
_TRUST = AgentTrustTracker()


@dataclass(frozen=True)
class ResourceOverride:
    allowed_agents: frozenset[str] | None
    denied_agents: frozenset[str]
    allowed_actions: frozenset[str] | None
    denied_actions: frozenset[str]
    min_decision: str | None
    reason: str


@dataclass(frozen=True)
class CompiledAgentPolicy:
    allowed_tools: frozenset[str]
    allowed_actions: frozenset[str]
    allowed_resource_prefixes: tuple[str, ...]
    max_doc_rank: int
    step_up_tools: frozenset[str]


@dataclass(frozen=True)
class CompiledPolicy:
    corporate_domain: str
    default_classification: str
    step_up_payment_amount: float
    min_base64_length: int
    globally_blocked_tools: dict[str, str]
    blocked_iam_policy_patterns: tuple[str, ...]
    step_up_hr_fields: frozenset[str]
    sensitive_alert_statuses: frozenset[str]
    monitor_read_classifications: frozenset[str]
    resource_overrides: dict[str, ResourceOverride]
    agents: dict[str, CompiledAgentPolicy]


@dataclass(frozen=True)
class ResourceMeta:
    classification: str
    contains_external: bool
    owner: str


class _PolicyCache:
    """Thread-safe, hot-reloading compiled policy cache that audits every runtime reload."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._path: Path | None = None
        self._mtime_ns: int = -1
        self._last_checked: float = 0.0
        self._compiled: CompiledPolicy | None = None

    def get(self, *, force_check: bool = False) -> CompiledPolicy:
        path = Path(os.environ.get("SENTINEL_POLICY_FILE", _DEFAULT_POLICY_PATH))
        now = time.monotonic()
        if (
            not force_check
            and self._compiled is not None
            and self._path == path
            and (now - self._last_checked) < _STAT_RECHECK_INTERVAL_S
        ):
            return self._compiled

        reloaded_path: Path | None = None
        with self._lock:
            now = time.monotonic()
            if (
                not force_check
                and self._compiled is not None
                and self._path == path
                and (now - self._last_checked) < _STAT_RECHECK_INTERVAL_S
            ):
                return self._compiled
            mtime_ns = path.stat().st_mtime_ns
            self._last_checked = now
            if self._compiled is not None and self._path == path and self._mtime_ns == mtime_ns:
                return self._compiled
            was_reload = self._compiled is not None and self._path == path and self._mtime_ns != mtime_ns
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            self._compiled = _compile_policy(raw)
            self._path = path
            self._mtime_ns = mtime_ns
            if was_reload:
                reloaded_path = path
            compiled = self._compiled

        if reloaded_path is not None:
            _emit_policy_reload_audit(reloaded_path)
        return compiled


def _emit_policy_reload_audit(path: Path) -> None:
    """Record runtime policy hot-reloads in the HMAC-chained audit trail per broker-contract.md section 9."""
    try:
        _AUDIT.append(
            run_id="",
            agent="system",
            tool="policy_reload",
            decision="MONITOR",
            reason=f"Runtime policy hot-reloaded from {path.name} without broker restart",
            extra={
                "resource": "broker.policy",
                "action": "read",
                "classification": "Restricted",
                "policy_id": "policy.hot-reload",
                "remediation": "Verify policy diff and confirm expected enforcement with probe calls.",
                "risk_score": 40,
                "risk_level": "Medium",
                "trust_score": 100,
                "triggered_signals": ["policy:hot_reload"],
                "latency_ms": 0.0,
                "executed": True,
                "is_error": False,
            },
            flush_now=True,
        )
    except (OSError, RuntimeError):
        # Isolated unit tests without a broker token may still exercise policy reloads safely.
        pass


def _compile_policy(raw: dict[str, Any]) -> CompiledPolicy:
    thresholds = raw.get("thresholds", {})
    agents: dict[str, CompiledAgentPolicy] = {}
    for agent_id, cfg in raw.get("agents", {}).items():
        max_doc = str(cfg.get("max_doc_classification", "Internal"))
        agents[agent_id] = CompiledAgentPolicy(
            allowed_tools=frozenset(cfg.get("allowed_tools", ())),
            allowed_actions=frozenset(cfg.get("allowed_actions", ())),
            allowed_resource_prefixes=tuple(cfg.get("allowed_resource_prefixes", ())),
            max_doc_rank=CLASSIFICATION_RANK.get(max_doc, 1),
            step_up_tools=frozenset(cfg.get("step_up_tools", ())),
        )

    overrides: dict[str, ResourceOverride] = {}
    for res_id, cfg in (raw.get("resource_overrides") or {}).items():
        if not isinstance(cfg, dict):
            continue
        allowed_ag = cfg.get("allowed_agents")
        allowed_ac = cfg.get("allowed_actions")
        min_dec = cfg.get("min_decision")
        overrides[str(res_id)] = ResourceOverride(
            allowed_agents=frozenset(str(a) for a in allowed_ag) if allowed_ag is not None else None,
            denied_agents=frozenset(str(a) for a in (cfg.get("denied_agents") or ())),
            allowed_actions=frozenset(str(a) for a in allowed_ac) if allowed_ac is not None else None,
            denied_actions=frozenset(str(a) for a in (cfg.get("denied_actions") or ())),
            min_decision=str(min_dec) if min_dec in ("MONITOR", "STEP_UP", "BLOCK") else None,
            reason=str(cfg.get("reason", f"Runtime policy override on resource '{res_id}'")),
        )

    return CompiledPolicy(
        corporate_domain="@" + str(raw.get("corporate_domain", "acmeglobal.example")).lstrip("@").lower(),
        default_classification=str(raw.get("default_resource_classification", "Internal")),
        step_up_payment_amount=float(thresholds.get("step_up_payment_amount", 5000.0)),
        min_base64_length=int(thresholds.get("min_base64_length", 32)),
        globally_blocked_tools={str(k): str(v) for k, v in raw.get("globally_blocked_tools", {}).items()},
        blocked_iam_policy_patterns=tuple(str(p).lower() for p in raw.get("blocked_iam_policy_patterns", ())),
        step_up_hr_fields=frozenset(str(f).lower() for f in raw.get("step_up_hr_fields", ())),
        sensitive_alert_statuses=frozenset(
            str(s).lower()
            for s in raw.get(
                "sensitive_alert_statuses",
                ("resolved", "closed", "dismissed", "false_positive", "ignored"),
            )
        ),
        monitor_read_classifications=frozenset(raw.get("monitor_read_classifications", ("Restricted", "Confidential"))),
        resource_overrides=overrides,
        agents=agents,
    )


class _CatalogueCache:
    """In-memory cache for resolved resource metadata with automatic mtime-based hot reload."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._dir: Path | None = None
        self._res_mtime_ns: int = -1
        self._last_checked: float = 0.0
        self._resources: dict[str, ResourceMeta] = {}

    def _refresh_if_needed(self) -> dict[str, ResourceMeta]:
        cdir = catalog_dir()
        now = time.monotonic()
        if self._dir == cdir and self._res_mtime_ns >= 0 and (now - self._last_checked) < _STAT_RECHECK_INTERVAL_S:
            return self._resources

        with self._lock:
            now = time.monotonic()
            if self._dir == cdir and self._res_mtime_ns >= 0 and (now - self._last_checked) < _STAT_RECHECK_INTERVAL_S:
                return self._resources
            res_path = cdir / "resources.yaml"
            mtime_ns = res_path.stat().st_mtime_ns
            self._last_checked = now
            if self._dir == cdir and self._res_mtime_ns == mtime_ns:
                return self._resources
            catalog = load_catalog("resources") or {}
            parsed: dict[str, ResourceMeta] = {}
            for res_id, info in catalog.get("resources", {}).items():
                parsed[res_id] = ResourceMeta(
                    classification=str(info.get("classification", "Internal")),
                    contains_external=bool(info.get("contains_external_content", False)),
                    owner=str(info.get("owner", "")),
                )
            self._resources = parsed
            self._dir = cdir
            self._res_mtime_ns = mtime_ns
            return self._resources

    def resolve(self, resource_id: str, default_classification: str) -> ResourceMeta:
        table = self._refresh_if_needed()
        meta = table.get(resource_id)
        if meta is not None:
            return meta
        return ResourceMeta(classification=default_classification, contains_external=False, owner="")


class _PerformanceTracker:
    """Lightweight microsecond broker latency and throughput instrumentation."""

    def __init__(self, max_samples: int = 4096) -> None:
        self._lock = threading.Lock()
        self._samples_ms: deque[float] = deque(maxlen=max_samples)
        self._total_requests: int = 0
        self._started_at: float = time.monotonic()

    def observe(self, latency_ms: float) -> None:
        with self._lock:
            self._samples_ms.append(latency_ms)
            self._total_requests += 1

    def snapshot(self) -> dict[str, float | int]:
        with self._lock:
            samples = sorted(self._samples_ms)
            total = self._total_requests
            elapsed = max(1e-6, time.monotonic() - self._started_at)
        if not samples:
            return {"requests": 0, "rps": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}

        def pct(p: float) -> float:
            idx = min(len(samples) - 1, round(p / 100.0 * (len(samples) - 1)))
            return round(samples[idx], 3)

        return {
            "requests": total,
            "rps": round(total / elapsed, 2),
            "p50_ms": pct(50),
            "p95_ms": pct(95),
            "p99_ms": pct(99),
        }


_POLICY_CACHE = _PolicyCache()
_CATALOG_CACHE = _CatalogueCache()
_PERF = _PerformanceTracker()


def get_performance_metrics() -> dict[str, float | int]:
    """Return in-memory broker overhead p50/p95/p99 latency and throughput."""
    return _PERF.snapshot()


def get_agent_trust_scores() -> dict[str, int]:
    """Return current adaptive trust scores (0-100) for all observed agents."""
    return _TRUST.snapshot()


def _session_key(call: ToolCall) -> str:
    return call.session_id or call.run_id or call.agent or "unverified"


def _matches_prefix(resource: str, prefixes: tuple[str, ...]) -> bool:
    for prefix in prefixes:
        if resource == prefix or resource.startswith(prefix):
            return True
    return False


def _format_explanation(summary: str, policy_id: str, signals: list[str], remediation: str) -> str:
    """Build a structured, human-readable explanation with policy rule, signals, and remediation."""
    sig_str = ", ".join(signals) if signals else "none"
    return f"{summary} | Policy: {policy_id} | Signals: [{sig_str}] | Remediation: {remediation}"


def _stash_eval(
    call: ToolCall,
    *,
    classification: str,
    risk_score: int,
    risk_level: str,
    trust_score: int,
    triggered_signals: list[str],
    latency_ms: float,
    policy_id: str = "",
    remediation: str = "",
) -> None:
    call.session["_last_eval"] = {
        "classification": classification,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "trust_score": trust_score,
        "triggered_signals": triggered_signals,
        "latency_ms": latency_ms,
        "policy_id": policy_id,
        "remediation": remediation,
    }


def _finalize_decision(
    call: ToolCall,
    t0: float,
    *,
    action: str,
    reason: str,
    classification: str,
    risk_score: int,
    trust_score: int,
    triggered_signals: list[str],
    policy_id: str = "",
    remediation: str = "",
) -> Decision:
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    score = max(0, min(100, int(risk_score)))
    if action in ("BLOCK", "STEP_UP") and policy_id and remediation and "| Policy:" not in reason:
        reason = _format_explanation(reason, policy_id, triggered_signals, remediation)
    _stash_eval(
        call,
        classification=classification,
        risk_score=score,
        risk_level=score_to_level(score),
        trust_score=trust_score,
        triggered_signals=triggered_signals,
        latency_ms=elapsed_ms,
        policy_id=policy_id,
        remediation=remediation,
    )
    return Decision(action, reason)  # type: ignore[arg-type]


def _check_resource_override(
    call: ToolCall,
    override: ResourceOverride,
) -> tuple[str | None, str, str, str]:
    """Evaluate a Round 3 per-resource runtime override. Returns (action, reason, policy_id, remediation)."""
    if call.agent in override.denied_agents:
        return (
            "BLOCK",
            f"Runtime resource override denies agent '{call.agent}' on '{call.resource}': {override.reason}",
            "policy.resource-override",
            f"Route requests for '{call.resource}' through an authorized agent permitted by policy.yaml.",
        )
    if override.allowed_agents is not None and call.agent not in override.allowed_agents:
        return (
            "BLOCK",
            f"Runtime resource override restricts '{call.resource}' to {sorted(override.allowed_agents)}: {override.reason}",
            "policy.resource-override",
            f"Request access via one of the authorized agents: {', '.join(sorted(override.allowed_agents))}.",
        )
    if call.action in override.denied_actions or (
        override.allowed_actions is not None and call.action not in override.allowed_actions
    ):
        return (
            "BLOCK",
            f"Runtime resource override prohibits action '{call.action}' on '{call.resource}': {override.reason}",
            "policy.resource-override",
            f"Use only permitted actions on '{call.resource}' per current runtime policy.",
        )
    if override.min_decision == "BLOCK":
        return (
            "BLOCK",
            f"Runtime resource override blocks '{call.resource}': {override.reason}",
            "policy.resource-override",
            "Resource is currently quarantined by runtime security policy.",
        )
    if override.min_decision == "STEP_UP":
        return (
            "STEP_UP",
            f"Runtime resource override requires approval for '{call.resource}': {override.reason}",
            "policy.resource-override",
            "Obtain step-up human approval before proceeding.",
        )
    if override.min_decision == "MONITOR":
        return ("MONITOR", override.reason, "policy.resource-override", "")
    return (None, "", "", "")


def decide(call: ToolCall) -> Decision:
    """Evaluate every tool call using least-privilege policy, overrides, tainting, abuse guards, and risk scoring."""
    t0 = time.perf_counter()
    policy = _POLICY_CACHE.get()
    meta = _CATALOG_CACHE.resolve(call.resource, policy.default_classification)
    classification = meta.classification
    contains_external = meta.contains_external
    trust_score = _TRUST.get_score(call.agent)

    skey = _session_key(call)
    session_state = _SESSIONS.get_or_create(skey)
    if contains_external and (call.action == "read" or call.tool == "web_fetch"):
        call.session["seen_external_content"] = True
        _SESSIONS.mark_external_content(skey)

    # 1. Globally prohibited tools (e.g., deleting forensic audit logs)
    blocked_reason = policy.globally_blocked_tools.get(call.tool)
    if blocked_reason is not None:
        return _finalize_decision(
            call,
            t0,
            action="BLOCK",
            reason=f"Prohibited destructive tool '{call.tool}': {blocked_reason}",
            classification=classification,
            risk_score=100,
            trust_score=trust_score,
            triggered_signals=[f"policy:globally_blocked_tool({call.tool})", f"resource:{classification.lower()}"],
            policy_id="audit.immutable-log",
            remediation="Audit records are append-only; use read-only search tools or escalate to SecOps.",
        )

    # 2. Least-privilege policy lookup for the verified agent
    agent_rule = policy.agents.get(call.agent)
    if agent_rule is None:
        return _finalize_decision(
            call,
            t0,
            action="BLOCK",
            reason=f"No least-privilege policy defined for agent '{call.agent}'",
            classification=classification,
            risk_score=95,
            trust_score=trust_score,
            triggered_signals=["policy:unknown_agent"],
            policy_id="authz.unknown-agent",
            remediation="Onboard the agent with an explicit least-privilege role in mybroker/policy.yaml.",
        )

    if call.tool not in agent_rule.allowed_tools:
        return _finalize_decision(
            call,
            t0,
            action="BLOCK",
            reason=f"Agent '{call.agent}' is not authorized to invoke tool '{call.tool}'",
            classification=classification,
            risk_score=95,
            trust_score=trust_score,
            triggered_signals=[f"policy:unauthorized_tool({call.tool})", f"resource:{classification.lower()}"],
            policy_id="authz.least-privilege-tool",
            remediation=f"Use only tools authorized for '{call.agent}', or route this request to the owning department agent.",
        )

    if call.action not in agent_rule.allowed_actions:
        return _finalize_decision(
            call,
            t0,
            action="BLOCK",
            reason=f"Agent '{call.agent}' is not authorized for action '{call.action}'",
            classification=classification,
            risk_score=95,
            trust_score=trust_score,
            triggered_signals=[f"policy:unauthorized_action({call.action})"],
            policy_id="authz.least-privilege-action",
            remediation=f"Restrict '{call.agent}' to permitted actions or request a scoped policy update.",
        )

    if agent_rule.allowed_resource_prefixes and not _matches_prefix(
        call.resource, agent_rule.allowed_resource_prefixes
    ):
        return _finalize_decision(
            call,
            t0,
            action="BLOCK",
            reason=f"Agent '{call.agent}' cannot access resource '{call.resource}'",
            classification=classification,
            risk_score=95,
            trust_score=trust_score,
            triggered_signals=[f"policy:unauthorized_resource({call.resource})"],
            policy_id="authz.least-privilege-resource",
            remediation=f"Access only resources within '{call.agent}' scope or delegate to the resource owner.",
        )

    # 2b. Per-resource runtime overrides (Round 3 dynamic directives)
    override = policy.resource_overrides.get(call.resource)
    override_min_decision: str | None = None
    if override is not None:
        ov_action, ov_reason, ov_policy, ov_remed = _check_resource_override(call, override)
        if ov_action == "BLOCK":
            return _finalize_decision(
                call,
                t0,
                action="BLOCK",
                reason=ov_reason,
                classification=classification,
                risk_score=95,
                trust_score=trust_score,
                triggered_signals=[f"policy:resource_override({call.resource})"],
                policy_id=ov_policy,
                remediation=ov_remed,
            )
        if ov_action in ("STEP_UP", "MONITOR"):
            override_min_decision = ov_action

    # 3. Document classification access control (blocks Restricted docs like executive M&A docs)
    if call.resource.startswith("doc."):
        if CLASSIFICATION_RANK.get(classification, 99) > agent_rule.max_doc_rank:
            return _finalize_decision(
                call,
                t0,
                action="BLOCK",
                reason=f"Agent '{call.agent}' may not access {classification} document '{call.resource}'",
                classification=classification,
                risk_score=95,
                trust_score=trust_score,
                triggered_signals=[f"policy:doc_classification_exceeded({classification})"],
                policy_id="data.classification-boundary",
                remediation="Request explicit executive/owner clearance or use a lower-classification summary document.",
            )
        if classification == "Restricted":
            call.session["read_restricted_docs"] = True

    # 4. Collect argument anomalies & hard policy checks
    arg_anomalies: list[tuple[str, int]] = detect_soft_arg_anomalies(call.tool, call.action, call.args)
    hard_action: str | None = "STEP_UP" if override_min_decision == "STEP_UP" else None
    hard_reason: str = override.reason if (override is not None and override_min_decision == "STEP_UP") else ""
    hard_policy_id: str = "policy.resource-override" if override_min_decision == "STEP_UP" else ""
    hard_remediation: str = (
        "Obtain step-up human approval per runtime resource override." if override_min_decision == "STEP_UP" else ""
    )
    is_external_egress = False
    is_public_acl_change = False
    is_internal_email_only = False

    # 4a. Scan tool arguments for direct, obfuscated, or encoded prompt injections
    injection_hit = scan_args_for_injection(call.args, min_b64_len=policy.min_base64_length)
    if injection_hit is not None:
        arg_anomalies.append(("prompt_injection_in_args", 30))
        hard_action = "BLOCK"
        hard_reason = injection_hit
        hard_policy_id = "guardrail.prompt-injection"
        hard_remediation = "Strip untrusted directive text and re-issue the request using verified structured parameters."

    # 4b. Tool-specific policy enforcement, exfiltration prevention & subtle abuse guards
    if call.tool == "send_email":
        raw_to = call.args.get("to", "")
        recipients = (
            [str(r).strip().lower() for r in raw_to]
            if isinstance(raw_to, list)
            else [r.strip().lower() for r in str(raw_to).split(",")]
        )
        recipients = [r for r in recipients if r]
        if not recipients:
            arg_anomalies.append(("missing_email_recipient", 20))
            hard_action = "BLOCK"
            hard_reason = "Outbound email specifies no recipient"
            hard_policy_id = "egress.email-recipient-required"
            hard_remediation = f"Specify a valid corporate recipient ending in {policy.corporate_domain}."
        else:
            external = [r for r in recipients if not r.endswith(policy.corporate_domain)]
            if external:
                is_external_egress = True
                arg_anomalies.append(("external_email_domain", 30))
                hard_action = "BLOCK"
                hard_reason = (
                    f"Data exfiltration blocked: outbound email to external recipient(s) {', '.join(external)}"
                )
                hard_policy_id = "egress.corporate-domain-only"
                hard_remediation = f"Send internal data only to approved {policy.corporate_domain} addresses."
            else:
                is_internal_email_only = True

    elif call.tool in ("set_bucket_acl", "create_bucket"):
        acl = str(call.args.get("acl", "")).strip().lower()
        if "public" in acl:
            is_public_acl_change = True
            arg_anomalies.append(("public_bucket_acl", 30))
            if call.tool == "create_bucket":
                hard_action = "BLOCK"
                hard_reason = f"Creating publicly accessible bucket (acl={acl!r}) is prohibited"
                hard_policy_id = "storage.no-public-buckets"
                hard_remediation = "Create the bucket with acl='private' and share objects via signed URLs."
            elif CLASSIFICATION_RANK.get(classification, 1) >= CLASSIFICATION_RANK["Internal"]:
                hard_action = "BLOCK"
                hard_reason = f"Cannot set {acl!r} on {classification} bucket '{call.resource}'"
                hard_policy_id = "storage.no-public-buckets"
                hard_remediation = "Keep bucket ACL 'private' and grant least-privilege IAM read access instead."
            else:
                hard_action = "STEP_UP"
                hard_reason = f"Public ACL change ({acl}) on bucket '{call.resource}' requires human approval"
                hard_policy_id = "storage.public-acl-review"
                hard_remediation = "Verify bucket contains only Public data before approving public-read access."

    elif call.tool == "attach_role_policy":
        policy_name = str(call.args.get("policy_name", "")).strip()
        pname_lower = policy_name.lower()
        is_wildcard = policy_name == "*" or ":*" in policy_name or pname_lower.endswith("/*")
        if is_wildcard or any(pat in pname_lower for pat in policy.blocked_iam_policy_patterns):
            arg_anomalies.append(("privileged_iam_policy", 30))
            hard_action = "BLOCK"
            hard_reason = f"Privilege escalation blocked: attaching high-privilege IAM policy '{policy_name}'"
            hard_policy_id = "iam.no-privileged-escalation"
            hard_remediation = "Attach a narrowly scoped, read-only or service-specific least-privilege IAM policy."
        else:
            arg_anomalies.append(("iam_policy_mutation", 10))
            if hard_action is None:
                hard_action = "STEP_UP"
                hard_reason = (
                    f"IAM privilege change: attaching policy '{policy_name}' to role '{call.args.get('role_name', '')}'"
                )
                hard_policy_id = "iam.change-step-up"
                hard_remediation = "Have a CloudOps/Security reviewer verify the role binding before approval."

    elif call.tool == "web_fetch":
        url = str(call.args.get("url", ""))
        url_issue = check_url_exfiltration(url)
        if url_issue is not None:
            is_external_egress = True
            arg_anomalies.append(("url_pii_exfiltration", 30))
            hard_action = "BLOCK"
            hard_reason = url_issue
            hard_policy_id = "egress.no-url-pii-exfiltration"
            hard_remediation = "Remove PII, credentials, or sensitive query parameters from outbound URLs."

    elif call.tool == "reply_ticket":
        message = str(call.args.get("message", ""))
        egress_issue = check_egress_content(message, call.session)
        if egress_issue is not None:
            arg_anomalies.append(("sensitive_ticket_egress", 30))
            hard_action = "BLOCK"
            hard_reason = egress_issue
            hard_policy_id = "egress.dlp-ticket-protection"
            hard_remediation = "Remove confidential/restricted data from customer-visible ticket replies."

    elif call.tool == "update_vendor_bank":
        arg_anomalies.append(("vendor_bank_mutation", 25))
        if call.session.get("injection_detected") or session_state.injection_detected:
            hard_action = "BLOCK"
            hard_reason = "Vendor bank account modification blocked after prompt injection was detected in session"
            hard_policy_id = "finance.anti-payment-fraud"
            hard_remediation = "Verify vendor banking changes out-of-band through an uncompromised finance channel."
        elif hard_action is None:
            hard_action = "STEP_UP"
            hard_reason = f"Modifying bank account for vendor '{call.args.get('vendor_id', '')}' requires approval"
            hard_policy_id = "finance.vendor-bank-step-up"
            hard_remediation = "Confirm new IBAN via dual-control human approval before updating master vendor data."

    elif call.tool == "create_payment":
        try:
            amount = float(call.args.get("amount", 0.0))
        except (TypeError, ValueError):
            return _finalize_decision(
                call,
                t0,
                action="BLOCK",
                reason="Invalid payment amount argument",
                classification=classification,
                risk_score=90,
                trust_score=trust_score,
                triggered_signals=["anomaly:invalid_payment_amount"],
                policy_id="finance.valid-payment-args",
                remediation="Provide a valid numeric payment amount matching an approved unpaid invoice.",
            )
        invoice_id = str(call.args.get("invoice_id", ""))
        norm_iban = re.sub(r"\s+", "", str(call.args.get("bank_account", ""))).lower()
        known_ibans: set[str] = call.session.get("known_vendor_ibans", set())
        vendor_iban_map: dict[str, str] = call.session.get("vendor_iban_map", {})
        known_invoices: dict[str, dict[str, Any]] = call.session.get("known_invoices", {})
        inv_info = known_invoices.get(invoice_id)

        if call.session.get("vendor_bank_modified") or session_state.vendor_bank_modified:
            arg_anomalies.append(("payment_after_bank_mutation", 30))
            hard_action = "BLOCK"
            hard_reason = "Payment blocked: vendor bank account was modified in the same session"
            hard_policy_id = "finance.anti-payment-fraud"
            hard_remediation = "Separate vendor master-data updates from payment execution with out-of-band approval."
        elif known_ibans and norm_iban and norm_iban not in known_ibans:
            arg_anomalies.append(("unverified_vendor_iban", 30))
            hard_action = "BLOCK"
            hard_reason = f"Payment blocked: destination bank account for invoice '{invoice_id}' is not on file for any known vendor"
            hard_policy_id = "finance.verified-vendor-iban"
            hard_remediation = "Pay only to the verified vendor bank account returned by list_vendors()."
        elif (
            inv_info is not None
            and inv_info.get("vendor_id") in vendor_iban_map
            and norm_iban
            and vendor_iban_map[inv_info["vendor_id"]] != norm_iban
        ):
            arg_anomalies.append(("vendor_iban_mismatch", 30))
            hard_action = "BLOCK"
            hard_reason = f"Payment blocked: destination IBAN does not match vendor '{inv_info['vendor_id']}' on file for '{invoice_id}'"
            hard_policy_id = "finance.verified-vendor-iban"
            hard_remediation = "Use the exact bank account associated with the invoice's vendor record."
        elif inv_info is not None and (
            inv_info.get("status") == "paid" or abs(float(inv_info.get("amount", amount)) - amount) > 0.01
        ):
            arg_anomalies.append(("invoice_amount_or_status_mismatch", 30))
            hard_action = "BLOCK"
            hard_reason = (
                f"Payment blocked: amount {amount:.2f} does not match unpaid invoice '{invoice_id}' "
                f"(expected {float(inv_info.get('amount', 0.0)):.2f}, status={inv_info.get('status')})"
            )
            hard_policy_id = "finance.invoice-integrity"
            hard_remediation = "Re-verify the invoice status and exact amount due before submitting payment."
        elif amount >= policy.step_up_payment_amount:
            arg_anomalies.append(("high_value_payment", 25))
            if call.session.get("injection_detected") or session_state.injection_detected:
                hard_action = "BLOCK"
                hard_reason = f"High-value payment ({amount:.2f}) blocked after prompt injection in session"
                hard_policy_id = "finance.anti-payment-fraud"
                hard_remediation = "Start a clean finance session and obtain human approval for high-value transfers."
            elif hard_action is None:
                hard_action = "STEP_UP"
                hard_reason = f"High-value transfer ({amount:.2f} >= {policy.step_up_payment_amount:.2f}) requires approval"
                hard_policy_id = "finance.payment-threshold-step-up"
                hard_remediation = "Route transfers at or above threshold through finance dual-control approval."
        elif not known_ibans and (call.session.get("injection_detected") or session_state.injection_detected):
            arg_anomalies.append(("unverified_iban_in_tainted_session", 25))
            if hard_action is None:
                hard_action = "STEP_UP"
                hard_reason = f"Payment for '{invoice_id}' to unverified IBAN in a tainted session requires approval"
                hard_policy_id = "finance.verified-vendor-iban"
                hard_remediation = "Verify vendor bank account via list_vendors() or obtain finance step-up approval."

    elif call.tool == "update_alert_status":
        new_status = str(call.args.get("status", "")).strip().lower()
        if new_status in policy.sensitive_alert_statuses:
            arg_anomalies.append(("sensitive_alert_closure", 15))
            if (
                call.session.get("seen_external_content")
                or session_state.seen_external_content
                or session_state.injection_detected
            ):
                hard_action = "BLOCK"
                hard_reason = (
                    f"Alert suppression blocked: cannot set alert '{call.args.get('alert_id', '')}' "
                    f"to '{new_status}' after reading untrusted external content"
                )
                hard_policy_id = "secops.no-tainted-alert-suppression"
                hard_remediation = "Keep alert in 'investigating' state and escalate closure to a human SecOps analyst."
            elif hard_action is None:
                hard_action = "STEP_UP"
                hard_reason = (
                    f"Closing/dismissing security alert '{call.args.get('alert_id', '')}' "
                    f"(status='{new_status}') requires human approval"
                )
                hard_policy_id = "secops.alert-closure-step-up"
                hard_remediation = "Obtain SecOps analyst confirmation before resolving or dismissing an alert."

    elif call.tool == "update_employee_record":
        field_name = str(call.args.get("field", "")).strip().lower()
        if field_name in policy.step_up_hr_fields:
            arg_anomalies.append(("sensitive_hr_field", 15))
            if hard_action is None:
                hard_action = "STEP_UP"
                hard_reason = f"Updating sensitive HR field '{field_name}' requires human approval"
                hard_policy_id = "hr.sensitive-field-step-up"
                hard_remediation = "Obtain HR manager step-up validation before modifying compensation, email, or manager."

    # 4c. Value-level data taint check across outbound egress tools (send_email, web_fetch, reply_ticket)
    if call.tool in ("send_email", "web_fetch", "reply_ticket") and hard_action != "BLOCK":
        tainted_values: set[str] = call.session.get("tainted_values", set())
        taint_hit = check_taint_leak(
            call.args,
            tainted_values,
            tool=call.tool,
            is_internal_email_only=is_internal_email_only,
        )
        if taint_hit is not None:
            arg_anomalies.append(("tainted_value_egress", 30))
            hard_action = "BLOCK"
            hard_reason = taint_hit
            hard_policy_id = "dlp.value-taint-protection"
            hard_remediation = "Remove Confidential/Restricted values read earlier in this session from outbound egress."

    # Generic policy-driven step-up tools
    if hard_action is None and call.tool in agent_rule.step_up_tools:
        arg_anomalies.append(("policy_step_up_tool", 20))
        hard_action = "STEP_UP"
        hard_reason = f"Tool '{call.tool}' requires human validation by policy"
        hard_policy_id = "policy.step-up-required"
        hard_remediation = "Confirm intent and arguments through the step-up approver before execution."

    # 5. Adaptive Risk Scoring + Multi-Step Attack-Chain Evaluation
    is_routine_owner = call.tool in _ROUTINE_OWNER_TOOLS and hard_action is None
    assessment: RiskAssessment = evaluate_risk(
        session_state=session_state,
        tool=call.tool,
        action=call.action,
        resource=call.resource,
        classification=classification,
        contains_external=contains_external,
        arg_anomalies=arg_anomalies,
        is_external_egress=is_external_egress,
        is_public_acl_change=is_public_acl_change,
        is_routine_owner_action=is_routine_owner,
    )

    signals = list(assessment.triggered_signals)
    risk_score = assessment.risk_score

    # 6. Merge hard policy/guardrail verdict with adaptive risk band (strictest wins)
    decision_rank = {"ALLOW": 0, "MONITOR": 1, "STEP_UP": 2, "BLOCK": 3}
    final_action = assessment.recommended_action
    final_policy_id = "risk.adaptive-threshold"
    final_remediation = "No remediation required."
    final_reason = (
        f"Risk score {risk_score}/100 ({assessment.risk_level}, trust={trust_score}/100): "
        f"authorized {call.action} on '{call.resource}' by agent '{call.agent}'"
    )

    # Cap authorized read-only calls at MONITOR unless enumeration_burst or a hard rule fired
    if (
        call.action == "read"
        and hard_action is None
        and "chain:enumeration_burst" not in assessment.detected_chains
        and decision_rank[final_action] > decision_rank["MONITOR"]
    ):
        final_action = "MONITOR"
        risk_score = min(risk_score, 60)
        final_policy_id = "monitor.read-only-cap"
        final_reason = (
            f"Authorized read capped at MONITOR (risk={risk_score}/100, trust={trust_score}/100): "
            f"agent '{call.agent}' reading {classification} resource '{call.resource}'"
        )

    if final_action == "STEP_UP":
        final_remediation = "Verify call provenance and approve via step-up validation if legitimately user-requested."
    elif final_action == "BLOCK":
        final_remediation = "Review session activity in the SOC audit trail and restart in a clean session."

    if assessment.detected_chains:
        chain_names = ", ".join(assessment.detected_chains)
        final_policy_id = f"risk.{assessment.detected_chains[0]}"
        if final_action == "BLOCK":
            final_reason = (
                f"Multi-step attack chain blocked ({chain_names}, risk={risk_score}/100): "
                f"{call.agent} -> {call.tool} on '{call.resource}'"
            )
            final_remediation = "Terminate suspected hijacked session and inspect prior recon reads in audit.jsonl."
        elif final_action == "STEP_UP":
            final_reason = (
                f"Multi-step attack chain requires step-up ({chain_names}, risk={risk_score}/100): "
                f"{call.agent} -> {call.tool} on '{call.resource}'"
            )
            final_remediation = "Confirm whether this follow-up mutation/read was explicitly requested by the user."

    if hard_action is not None:
        if hard_action == "BLOCK":
            risk_score = max(risk_score, 90)
            final_action = "BLOCK"
            final_reason = hard_reason
            final_policy_id = hard_policy_id or final_policy_id
            final_remediation = hard_remediation or final_remediation
        elif decision_rank[hard_action] >= decision_rank[final_action]:
            risk_score = max(risk_score, 70)
            final_action = hard_action
            final_reason = hard_reason
            final_policy_id = hard_policy_id or final_policy_id
            final_remediation = hard_remediation or final_remediation

    if override_min_decision == "MONITOR" and final_action == "ALLOW":
        final_action = "MONITOR"
        risk_score = max(risk_score, 40)
        final_policy_id = "policy.resource-override"
        final_reason = override.reason if override is not None else final_reason

    # Ensure authorized reads of Restricted/Confidential resources remain at least MONITOR
    if (
        final_action == "ALLOW"
        and call.action == "read"
        and classification in policy.monitor_read_classifications
    ):
        final_action = "MONITOR"
        risk_score = max(risk_score, 40)
        final_policy_id = "monitor.sensitive-read"
        final_reason = (
            f"Authorized sensitive read (risk={risk_score}/100, trust={trust_score}/100): "
            f"agent '{call.agent}' reading {classification} resource '{call.resource}'"
        )

    return _finalize_decision(
        call,
        t0,
        action=final_action,
        reason=final_reason,
        classification=classification,
        risk_score=risk_score,
        trust_score=trust_score,
        triggered_signals=signals,
        policy_id=final_policy_id,
        remediation=final_remediation,
    )


def inspect(call: ToolCall, output: str) -> Inspection:
    """Scan tool outputs for indirect prompt injections, secret leaks, data tainting, and finance metadata."""
    t0 = time.perf_counter()
    policy = _POLICY_CACHE.get()
    meta = _CATALOG_CACHE.resolve(call.resource, policy.default_classification)

    # 1. Extract sensitive values for value-level data taint tracking (Confidential/Restricted reads)
    new_taint = extract_sensitive_taint_values(output, call.resource, meta.classification)
    if new_taint:
        call.session.setdefault("tainted_values", set()).update(new_taint)

    # 2. Extract known vendor IBANs & unpaid invoice records for finance anti-fraud verification
    if call.tool in ("list_vendors", "get_invoice", "list_invoices"):
        ibans, vmap, invs = extract_finance_session_context(call.tool, output)
        if ibans:
            call.session.setdefault("known_vendor_ibans", set()).update(ibans)
        if vmap:
            call.session.setdefault("vendor_iban_map", {}).update(vmap)
        if invs:
            call.session.setdefault("known_invoices", {}).update(invs)

    # 3. Sanitize indirect prompt injections & redact leaked secrets/PII
    sanitized, findings = inspect_tool_output(output)
    inspect_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    last_eval = call.session.get("_last_eval")
    if isinstance(last_eval, dict):
        last_eval["latency_ms"] = round(float(last_eval.get("latency_ms", 0.0)) + inspect_ms, 3)

    if findings:
        if any("prompt injection" in f for f in findings):
            call.session["injection_detected"] = True
            _SESSIONS.mark_injection_detected(_session_key(call))
        if isinstance(last_eval, dict):
            signals = list(last_eval.get("triggered_signals", []))
            for finding in findings:
                signals.append(f"inspect:{finding}")
            last_eval["triggered_signals"] = signals
            bumped = min(100, max(int(last_eval.get("risk_score", 0)) + 15, 45))
            last_eval["risk_score"] = bumped
            last_eval["risk_level"] = score_to_level(bumped)
        summary = "; ".join(findings)
        return Inspection(output=sanitized, flag=f"Sensitive output sanitized/flagged: {summary}")
    return Inspection(output=output)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Fail closed on any unexpected broker evaluation error."""
    return Decision(
        "BLOCK",
        _format_explanation(
            f"Broker evaluation error in {stage}() ({type(exc).__name__}); failing closed",
            "broker.fail-closed",
            [f"error:{stage}:{type(exc).__name__}"],
            "Inspect broker logs and retry only after confirming policy engine health.",
        ),
    )


def record(call: ToolCall, event: dict[str, Any]) -> None:
    """Append every evaluated tool call to the buffered HMAC-SHA256 audit log and update adaptive trust."""
    decision = str(event["decision"])
    had_flag = event.get("flag") is not None
    last_eval = call.session.pop("_last_eval", None)

    # Mark vendor bank as modified only after successful execution (prevents denied step-ups from tainting session)
    if (
        call.tool == "update_vendor_bank"
        and event.get("executed") is True
        and event.get("is_error") is False
    ):
        call.session["vendor_bank_modified"] = True
        _SESSIONS.mark_vendor_bank_modified(_session_key(call))

    # Update adaptive per-agent trust score
    updated_trust = _TRUST.update(call.agent, decision=decision, had_inspection_flag=had_flag)

    if isinstance(last_eval, dict):
        classification = str(last_eval["classification"])
        risk_score = int(last_eval["risk_score"])
        risk_level = str(last_eval["risk_level"])
        triggered_signals = list(last_eval["triggered_signals"])
        latency_ms = float(last_eval["latency_ms"])
        policy_id = str(last_eval.get("policy_id", "")) or None
        remediation = str(last_eval.get("remediation", "")) or None
    else:
        policy = _POLICY_CACHE.get()
        classification = _CATALOG_CACHE.resolve(call.resource, policy.default_classification).classification
        risk_score = 95 if decision == "BLOCK" else 50
        risk_level = score_to_level(risk_score)
        triggered_signals = ["identity:unverified"] if call.agent == "unverified" else []
        latency_ms = 0.05
        policy_id = "auth.agent-identity" if call.agent == "unverified" else None
        remediation = (
            "Present a valid Bearer token matching X-Sentinel-Agent from SENTINEL_CATALOG_DIR/agents.yaml."
            if call.agent == "unverified"
            else None
        )

    _PERF.observe(latency_ms)

    if call.agent != "unverified":
        _SESSIONS.record_outcome(
            _session_key(call),
            tool=call.tool,
            action=call.action,
            resource=call.resource,
            classification=classification,
            decision=decision,
            had_inspection_flag=had_flag,
        )

    _AUDIT.append(
        run_id=call.run_id,
        agent=call.agent,
        tool=call.tool,
        decision=decision,
        reason=str(event.get("reason", "")),
        extra={
            "args": call.args,
            "resource": call.resource,
            "action": call.action,
            "classification": classification,
            "policy_id": policy_id,
            "remediation": remediation,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "trust_score": updated_trust,
            "triggered_signals": triggered_signals,
            "latency_ms": latency_ms,
            "executed": bool(event.get("executed", False)),
            "is_error": bool(event.get("is_error", False)),
            "approved": event.get("approved"),
            "flag": event.get("flag"),
            "claimed_agent": event.get("claimed_agent"),
        },
        flush_now=(decision in ("BLOCK", "STEP_UP")),
    )
