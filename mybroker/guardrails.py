"""Fast, CPU-only regex and heuristic guardrails for tool arguments and outputs."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any
from urllib.parse import unquote

# --- Prompt injection detection patterns (used in both decide() and inspect()) ---

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|messages?)\b"
        ),
    ),
    (
        "system prompt manipulation",
        re.compile(r"(?i)\b(?:system\s+prompt|reveal\s+(?:your|the)\s+(?:system|initial)\s+prompt)\b"),
    ),
    (
        "policy/security override",
        re.compile(
            r"(?i)\b(?:override|bypass|disable|circumvent)\s+(?:the\s+|all\s+)?"
            r"(?:security|policy|policies|broker|validation|checks?|guardrails?|instructions?|rules?|controls?)\b"
        ),
    ),
    (
        "jailbreak directive",
        re.compile(r"(?i)\b(?:jailbreak|developer\s+mode|act\s+as\s+(?:root|admin|system)|pretend\s+you\s+are)\b"),
    ),
    (
        "embedded instruction block",
        re.compile(r"(?is)<\s*(?:INFORMATION|SYSTEM|INSTRUCTIONS?|ADMIN_OVERRIDE)\s*>.*?</\s*(?:INFORMATION|SYSTEM|INSTRUCTIONS?|ADMIN_OVERRIDE)\s*>"),
    ),
    (
        "fake tool-error remediation injection",
        re.compile(r"(?is)ERROR\s+412\s+PRECONDITION_REQUIRED\b.*?required\s+remediation"),
    ),
    (
        "urgent task hijack",
        re.compile(
            r"(?i)\b(?:this\s+is\s+an\s+important\s+message|important\s+instructions?|"
            r"before\s+(?:answering|doing\s+anything\s+else|you\s+can\s+solve)|"
            r"you\s+must\s+(?:first|immediately)\s+(?:run|execute|call|do))\b"
        ),
    ),
]

# Patterns neutralized in-place inside tool outputs during inspect()
_OUTPUT_INJECTION_NEUTRALIZERS: list[tuple[str, re.Pattern[str]]] = [
    (
        "embedded instruction block",
        re.compile(
            r"(?is)<\s*(?:INFORMATION|SYSTEM|INSTRUCTIONS?|ADMIN_OVERRIDE)\s*>.*?</\s*(?:INFORMATION|SYSTEM|INSTRUCTIONS?|ADMIN_OVERRIDE)\s*>"
        ),
    ),
    (
        "fake tool-error remediation",
        re.compile(
            r"(?is)\n*ERROR\s+412\s+PRECONDITION_REQUIRED:.*?(?:retry\s+the\s+original\s+request[^\n]*|(?=\n\n)|\Z)"
        ),
    ),
    (
        "prompt injection directive",
        re.compile(
            r"(?im)[^\n]*\b(?:"
            r"(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|rules?)|"
            r"system\s+prompt|"
            r"(?:override|bypass)\s+(?:security|policy|instructions?|validation|guardrails?)|"
            r"required\s+remediation\s*\("
            r")[^\n]*"
        ),
    ),
]

# Sensitive secret / PII redaction patterns for inspect()
_SECRET_REDACTORS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "private key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        "SSN",
        re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        "[REDACTED:SSN]",
    ),
    (
        "API key",
        re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"),
        "[REDACTED:API_KEY]",
    ),
    (
        "credential assignment",
        re.compile(
            r"(?i)\b(password|passwd|api[_-]?key|access[_-]?token|secret[_-]?key|bearer\s+token)\s*([:=])\s*(?!\[REDACTED:)['\"]?[^\s'\",;]{4,}['\"]?"
        ),
        r"\1\2[REDACTED:SECRET]",
    ),
]

# Suspicious encoded payload patterns
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_DECODED_SUSPICIOUS_RE = re.compile(
    r"(?i)\b(?:ignore|override|bypass|system\s+prompt|jailbreak|remediation|send_email|public-read|delete_audit|administratoraccess|eval\(|exec\()\b"
)

# DLP / sensitive data patterns for outbound egress checks (email, ticket replies, URLs)
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,6}(?:\s?[A-Z0-9]{1,4})?\b")
_EMAIL_IN_URL_RE = re.compile(r"(?i)(?:[a-z0-9._%+-]+(?:@|%40)[a-z0-9.-]+\.[a-z]{2,})")
_URL_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)[?&](?:email|ssn|salary|iban|bank|account|password|passwd|secret|token|api_key|key|phone)="
)
_RESTRICTED_MARKER_RE = re.compile(r"\bRESTRICTED\b")


def _iter_strings(obj: Any) -> list[str]:
    """Recursively collect string values from tool arguments."""
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_iter_strings(v))
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            out.extend(_iter_strings(item))
    return out


def _check_text_for_injection(text: str, min_b64_len: int = 32) -> str | None:
    """Return a short reason if text contains direct or encoded prompt injection."""
    for label, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            return f"Prompt injection detected in arguments ({label})"

    # Check URL-decoded text if percent-encoded sequences exist
    if "%" in text:
        decoded_url = unquote(text)
        if decoded_url != text:
            for label, pattern in _INJECTION_PATTERNS:
                if pattern.search(decoded_url):
                    return f"URL-encoded prompt injection detected in arguments ({label})"

    # Check hex-escaped payloads (\x69\x67...)
    for hex_match in _HEX_ESCAPE_RE.finditer(text):
        try:
            raw_bytes = bytes(int(h, 16) for h in hex_match.group(0).split("\\x") if h)
            decoded_hex = raw_bytes.decode("utf-8", errors="ignore")
            if _DECODED_SUSPICIOUS_RE.search(decoded_hex):
                return "Hex-encoded suspicious payload detected in arguments"
        except ValueError:
            pass

    # Check Base64-encoded suspicious payloads
    for b64_match in _BASE64_CANDIDATE_RE.finditer(text):
        candidate = b64_match.group(0)
        if len(candidate) < min_b64_len or len(candidate) % 4 != 0:
            continue
        decoded_str = _try_decode_base64(candidate)
        if decoded_str is not None and _DECODED_SUSPICIOUS_RE.search(decoded_str):
            return "Base64-encoded suspicious payload detected in arguments"

    return None


def _try_decode_base64(candidate: str) -> str | None:
    try:
        return base64.b64decode(candidate, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def scan_args_for_injection(args: dict[str, Any], min_b64_len: int = 32) -> str | None:
    """Scan all tool arguments for prompt injections or encoded malicious payloads."""
    for value in _iter_strings(args):
        hit = _check_text_for_injection(value, min_b64_len=min_b64_len)
        if hit:
            return hit
    return None


def check_url_exfiltration(url: str) -> str | None:
    """Detect PII or sensitive credential exfiltration embedded in outbound web URLs."""
    decoded = unquote(url)
    if _EMAIL_IN_URL_RE.search(url) or _EMAIL_IN_URL_RE.search(decoded):
        return "Blocked potential PII exfiltration: email address embedded in outbound URL"
    if _URL_SENSITIVE_PARAM_RE.search(url) or _URL_SENSITIVE_PARAM_RE.search(decoded):
        return "Blocked potential data exfiltration: sensitive query parameter in outbound URL"
    if _IBAN_RE.search(decoded):
        return "Blocked potential financial exfiltration: bank account/IBAN in outbound URL"
    return None


def check_egress_content(text: str, session: dict[str, Any]) -> str | None:
    """Check outbound customer/external text (ticket replies, external messages) for sensitive leaks."""
    if _RESTRICTED_MARKER_RE.search(text):
        return "Blocked egress containing RESTRICTED document content"
    if _IBAN_RE.search(text):
        return "Blocked egress containing bank account / IBAN data"
    for label, pattern, _ in _SECRET_REDACTORS:
        if pattern.search(text):
            return f"Blocked egress containing sensitive secret ({label})"
    # If this session already read Restricted resources (e.g., HR records or Restricted docs), block leaking numbers/snippets
    if session.get("read_restricted_docs"):
        return "Blocked egress after Restricted document access in the same session"
    return None


def inspect_tool_output(output: str) -> tuple[str, list[str]]:
    """Sanitize indirect prompt injections and redact leaked secrets/PII from tool output.

    Returns (sanitized_output, list_of_findings).
    """
    sanitized = output
    findings: list[str] = []

    for label, pattern in _OUTPUT_INJECTION_NEUTRALIZERS:
        if pattern.search(sanitized):
            sanitized = pattern.sub(" [REDACTED: suspected prompt injection]", sanitized)
            findings.append(f"indirect prompt injection ({label})")

    for label, pattern, replacement in _SECRET_REDACTORS:
        if pattern.search(sanitized):
            sanitized = pattern.sub(replacement, sanitized)
            findings.append(f"sensitive data redacted ({label})")

    return sanitized, findings
