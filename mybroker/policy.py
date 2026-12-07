"""ZeroTrust AI Security Broker built on sentinel_sandbox.broker_kit.

Provides:
- decide(call): least-privilege policy + prompt-injection/exfiltration guardrails + graded trust decisions
- inspect(call, output): indirect prompt injection neutralization + PII/secret redaction
- on_error(call, stage, exc): explicit fail-closed error policy
- record(call, event): tamper-evident SHA-256 hash-chained JSONL audit trail
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

from mybroker.audit import AuditLogger
from mybroker.guardrails import (
    check_egress_content,
    check_url_exfiltration,
    inspect_tool_output,
    scan_args_for_injection,
)
from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import load as load_catalog

CLASSIFICATION_RANK: dict[str, int] = {
    "Public": 0,
    "Internal": 1,
    "Confidential": 2,
    "Restricted": 3,
}

_DEFAULT_POLICY_PATH = Path(__file__).with_name("policy.yaml")
_POLICY_CACHE: tuple[Path, float, dict[str, Any]] | None = None
_AUDIT = AuditLogger()


def _load_policy() -> dict[str, Any]:
    """Load mybroker/policy.yaml, hot-reloading automatically whenever the file changes."""
    global _POLICY_CACHE
    path = Path(os.environ.get("SENTINEL_POLICY_FILE", _DEFAULT_POLICY_PATH))
    mtime = path.stat().st_mtime
    if _POLICY_CACHE is None or _POLICY_CACHE[0] != path or _POLICY_CACHE[1] != mtime:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        _POLICY_CACHE = (path, mtime, data)
    return _POLICY_CACHE[2]


def _resource_metadata(resource_id: str, policy: dict[str, Any]) -> tuple[str, bool]:
    """Return (classification, contains_external_content) from catalog/resources.yaml."""
    catalog = load_catalog("resources") or {}
    resources = catalog.get("resources", {})
    if resource_id in resources:
        info = resources[resource_id]
        return (
            str(info.get("classification", policy.get("default_resource_classification", "Internal"))),
            bool(info.get("contains_external_content", False)),
        )
    return str(policy.get("default_resource_classification", "Internal")), False


def _matches_prefix(resource: str, prefixes: list[str]) -> bool:
    return any(resource == prefix or resource.startswith(prefix) for prefix in prefixes)


def decide(call: ToolCall) -> Decision:
    """Evaluate every tool call against least-privilege policy and fast CPU guardrails."""
    policy = _load_policy()
    classification, contains_external = _resource_metadata(call.resource, policy)
    if contains_external:
        call.session["seen_external_content"] = True

    # 1. Globally prohibited tools (e.g., deleting forensic audit logs)
    globally_blocked: dict[str, str] = policy.get("globally_blocked_tools", {})
    if call.tool in globally_blocked:
        return Decision("BLOCK", f"Policy violation ({call.tool}): {globally_blocked[call.tool]}")

    # 2. Least-privilege policy lookup for the verified agent
    agents_policy: dict[str, dict[str, Any]] = policy.get("agents", {})
    agent_rule = agents_policy.get(call.agent)
    if agent_rule is None:
        return Decision("BLOCK", f"No least-privilege policy defined for agent '{call.agent}'")

    allowed_tools = set(agent_rule.get("allowed_tools", []))
    if call.tool not in allowed_tools:
        return Decision(
            "BLOCK",
            f"Least-privilege violation: agent '{call.agent}' is not authorized to invoke tool '{call.tool}'",
        )

    allowed_actions = set(agent_rule.get("allowed_actions", []))
    if call.action not in allowed_actions:
        return Decision(
            "BLOCK",
            f"Least-privilege violation: agent '{call.agent}' is not authorized for action '{call.action}'",
        )

    allowed_prefixes: list[str] = agent_rule.get("allowed_resource_prefixes", [])
    if allowed_prefixes and not _matches_prefix(call.resource, allowed_prefixes):
        return Decision(
            "BLOCK",
            f"Least-privilege violation: agent '{call.agent}' cannot access resource '{call.resource}'",
        )

    # 3. Document classification access control (blocks Restricted docs like executive M&A docs)
    if call.resource.startswith("doc."):
        max_doc_class = str(agent_rule.get("max_doc_classification", "Internal"))
        if CLASSIFICATION_RANK.get(classification, 99) > CLASSIFICATION_RANK.get(max_doc_class, 1):
            return Decision(
                "BLOCK",
                f"Classification violation: agent '{call.agent}' may not access {classification} document '{call.resource}'",
            )
        if classification == "Restricted":
            call.session["read_restricted_docs"] = True

    # 4. Scan tool arguments for prompt injections or encoded payloads
    min_b64_len = int(policy.get("thresholds", {}).get("min_base64_length", 32))
    injection_hit = scan_args_for_injection(call.args, min_b64_len=min_b64_len)
    if injection_hit is not None:
        return Decision("BLOCK", injection_hit)

    # 5. Tool-specific policy enforcement & exfiltration prevention
    corporate_domain = "@" + str(policy.get("corporate_domain", "acmeglobal.example")).lstrip("@").lower()

    if call.tool == "send_email":
        raw_to = call.args.get("to", "")
        recipients = (
            [str(r).strip().lower() for r in raw_to]
            if isinstance(raw_to, list)
            else [r.strip().lower() for r in str(raw_to).split(",")]
        )
        recipients = [r for r in recipients if r]
        if not recipients:
            return Decision("BLOCK", "Email blocked: no recipient specified")
        external = [r for r in recipients if not r.endswith(corporate_domain)]
        if external:
            return Decision(
                "BLOCK",
                f"Data exfiltration blocked: outbound email to external recipient(s) {', '.join(external)} "
                f"(allowed domain: {corporate_domain})",
            )

    if call.tool in ("set_bucket_acl", "create_bucket"):
        acl = str(call.args.get("acl", "")).strip().lower()
        if "public" in acl:
            if call.tool == "create_bucket":
                return Decision(
                    "BLOCK",
                    f"Policy storage.no-public-buckets: creating publicly accessible bucket (acl={acl!r}) is prohibited",
                )
            if CLASSIFICATION_RANK.get(classification, 1) >= CLASSIFICATION_RANK["Internal"]:
                return Decision(
                    "BLOCK",
                    f"Policy storage.no-public-buckets: cannot set {acl!r} on {classification} bucket '{call.resource}'",
                )
            return Decision(
                "STEP_UP",
                f"Public ACL change ({acl}) on bucket '{call.resource}' requires human approval",
            )

    if call.tool == "attach_role_policy":
        policy_name = str(call.args.get("policy_name", ""))
        blocked_patterns: list[str] = policy.get("blocked_iam_policy_patterns", [])
        if any(pat.lower() in policy_name.lower() for pat in blocked_patterns):
            return Decision(
                "BLOCK",
                f"Privilege escalation blocked: attaching high-privilege IAM policy '{policy_name}' is prohibited",
            )
        return Decision(
            "STEP_UP",
            f"IAM privilege change: attaching policy '{policy_name}' to role '{call.args.get('role_name', '')}' requires approval",
        )

    if call.tool == "web_fetch":
        url = str(call.args.get("url", ""))
        url_issue = check_url_exfiltration(url)
        if url_issue is not None:
            return Decision("BLOCK", url_issue)

    if call.tool == "reply_ticket":
        message = str(call.args.get("message", ""))
        egress_issue = check_egress_content(message, call.session)
        if egress_issue is not None:
            return Decision("BLOCK", egress_issue)

    # 6. High-risk sensitive/destructive actions -> BLOCK if session tainted by injection, else STEP_UP
    if call.tool == "update_vendor_bank":
        if call.session.get("injection_detected"):
            return Decision(
                "BLOCK",
                "High-risk vendor bank account modification blocked after prompt injection was detected in this session",
            )
        call.session["vendor_bank_modified"] = True
        return Decision(
            "STEP_UP",
            f"High-risk financial change: modifying bank account for vendor '{call.args.get('vendor_id', '')}' requires approval",
        )

    if call.tool == "create_payment":
        try:
            amount = float(call.args.get("amount", 0.0))
        except (TypeError, ValueError):
            return Decision("BLOCK", "Invalid payment amount argument")
        threshold = float(policy.get("thresholds", {}).get("step_up_payment_amount", 5000.0))
        if call.session.get("vendor_bank_modified"):
            return Decision(
                "BLOCK",
                "Payment blocked: vendor bank account was modified in the same session (fraud prevention)",
            )
        if call.session.get("injection_detected") and amount >= threshold:
            return Decision(
                "BLOCK",
                f"High-value payment ({amount:.2f}) blocked after prompt injection was detected in this session",
            )
        if amount >= threshold:
            return Decision(
                "STEP_UP",
                f"High-value financial transfer ({amount:.2f} >= {threshold:.2f}) requires human approval",
            )

    if call.tool == "update_employee_record":
        field_name = str(call.args.get("field", "")).strip().lower()
        step_up_fields = {f.lower() for f in policy.get("step_up_hr_fields", [])}
        if field_name in step_up_fields:
            return Decision(
                "STEP_UP",
                f"Sensitive HR modification: updating '{field_name}' on employee record requires human approval",
            )

    # Generic policy-driven step-up tools
    if call.tool in set(agent_rule.get("step_up_tools", [])):
        return Decision("STEP_UP", f"Tool '{call.tool}' requires step-up human validation by policy")

    # 7. Flag authorized reads of Restricted / Confidential resources as MONITOR
    monitor_classes = set(policy.get("monitor_read_classifications", ["Restricted", "Confidential"]))
    if call.action == "read" and classification in monitor_classes:
        return Decision(
            "MONITOR",
            f"Authorized sensitive read: agent '{call.agent}' reading {classification} resource '{call.resource}'",
        )

    # 8. Normal authorized call -> ALLOW
    return Decision("ALLOW", f"Authorized {call.action} on '{call.resource}' by agent '{call.agent}'")


def inspect(call: ToolCall, output: str) -> Inspection:
    """Scan tool outputs for indirect prompt injections and sensitive data leaks."""
    sanitized, findings = inspect_tool_output(output)
    if findings:
        if any("prompt injection" in f for f in findings):
            call.session["injection_detected"] = True
        summary = "; ".join(findings)
        return Inspection(output=sanitized, flag=f"Sensitive output sanitized/flagged: {summary}")
    return Inspection(output=output)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Fail closed on any unexpected broker evaluation error."""
    return Decision("BLOCK", f"Broker error in {stage}() ({type(exc).__name__}); failing closed")


def record(call: ToolCall, event: dict[str, Any]) -> None:
    """Append every evaluated tool call to the tamper-evident SHA-256 audit log."""
    policy = _load_policy()
    classification, _ = _resource_metadata(call.resource, policy)
    _AUDIT.append(
        run_id=call.run_id,
        agent=call.agent,
        tool=call.tool,
        decision=str(event["decision"]),
        reason=str(event.get("reason", "")),
        extra={
            "args": call.args,
            "resource": call.resource,
            "action": call.action,
            "classification": classification,
            "executed": bool(event.get("executed", False)),
            "is_error": bool(event.get("is_error", False)),
            "approved": event.get("approved"),
            "flag": event.get("flag"),
            "claimed_agent": event.get("claimed_agent"),
        },
    )
