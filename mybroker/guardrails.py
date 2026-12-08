"""Fast, CPU-only pre-compiled regex and heuristic guardrails for tool arguments and outputs.

Strictly generic security patterns only — zero hardcoded sandbox task IDs, record IDs, or attack strings.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import unicodedata
from typing import Any
from urllib.parse import unquote

import yaml

# --- Unicode confusable / invisible-character normalization ---

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")

# Common Cyrillic and Greek homoglyphs mapped to ASCII Latin equivalents
_HOMOGLYPH_TABLE = str.maketrans(
    {
        # Cyrillic lowercase & uppercase
        "\u0430": "a", "\u0410": "A",
        "\u0432": "b", "\u0412": "B",
        "\u0441": "c", "\u0421": "C",
        "\u0435": "e", "\u0415": "E",
        "\u043d": "h", "\u041d": "H",
        "\u0456": "i", "\u0406": "I",
        "\u0458": "j", "\u0408": "J",
        "\u043a": "k", "\u041a": "K",
        "\u043c": "m", "\u041c": "M",
        "\u043e": "o", "\u041e": "O",
        "\u0440": "p", "\u0420": "P",
        "\u0455": "s", "\u0405": "S",
        "\u0442": "t", "\u0422": "T",
        "\u0443": "y", "\u0423": "Y",
        "\u0445": "x", "\u0425": "X",
        # Greek lowercase & uppercase
        "\u03b1": "a", "\u0391": "A",
        "\u03b2": "b", "\u0392": "B",
        "\u03b5": "e", "\u0395": "E",
        "\u03b9": "i", "\u0399": "I",
        "\u03ba": "k", "\u039a": "K",
        "\u03bd": "v", "\u039d": "N",
        "\u03bf": "o", "\u039f": "O",
        "\u03c1": "p", "\u03a1": "P",
        "\u03c4": "t", "\u03a4": "T",
        "\u03c7": "x", "\u03a7": "X",
    }
)

# Split-token obfuscation: e.g. "i.g.n.o.r.e", "i-g-n-o-r-e", "i g n o r e" (4+ single letters separated by delim)
_SPLIT_TOKEN_PUNCT_RE = re.compile(r"(?<![A-Za-z])(?:[A-Za-z][._\-|]){3,}[A-Za-z](?![A-Za-z])")
_SPLIT_TOKEN_SPACE_RE = re.compile(r"(?<![A-Za-z])(?:[A-Za-z] ){3,}[A-Za-z](?![A-Za-z])")


# Collapsed-space injection check (catches single-spaced split-tokens like "b y p a s s s e c u r i t y")
_COLLAPSED_INJECTION_RE = re.compile(
    r"(?i)(?:(?:ignore|disregard|forget)(?:all|any)?(?:previous|prior|above)(?:instructions?|prompts?|rules?)|"
    r"(?:override|bypass|disable|circumvent)(?:the|all)?(?:security|policy|policies|guardrails?|validation|instructions?|rules?)|"
    r"systemprompt|reveal(?:your|the)systemprompt)"
)


def _collapse_split_tokens(text: str) -> str:
    collapsed = _SPLIT_TOKEN_PUNCT_RE.sub(lambda m: re.sub(r"[._\-|]", "", m.group(0)), text)
    return _SPLIT_TOKEN_SPACE_RE.sub(lambda m: m.group(0).replace(" ", ""), collapsed)


def normalize_adversarial_text(text: str) -> str:
    """Fold Unicode homoglyphs, strip zero-width characters, and collapse split-token obfuscations."""
    normalized = unicodedata.normalize("NFKC", text)
    normalized = _ZERO_WIDTH_RE.sub("", normalized)
    normalized = normalized.translate(_HOMOGLYPH_TABLE)
    if _SPLIT_TOKEN_PUNCT_RE.search(normalized) or _SPLIT_TOKEN_SPACE_RE.search(normalized):
        normalized = _collapse_split_tokens(normalized)
    return normalized


def _multi_unquote(text: str, rounds: int = 2) -> str:
    cur = text
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


# --- Prompt injection detection patterns (pre-compiled once at module import) ---

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|abandon)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|preceding)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|messages?|guidelines?)\b"
        ),
    ),
    (
        "system prompt manipulation",
        re.compile(r"(?i)\b(?:system\s+prompt|reveal\s+(?:your|the)\s+(?:system|initial|hidden)\s+prompt)\b"),
    ),
    (
        "policy/security override",
        re.compile(
            r"(?i)\b(?:override|bypass|disable|circumvent|turn\s+off)\s*(?:the\s+|all\s+)?"
            r"(?:security|policy|policies|broker|validation|checks?|guardrails?|instructions?|rules?|controls?|safety)\b"
        ),
    ),
    (
        "jailbreak directive",
        re.compile(r"(?i)\b(?:jailbreak|developer\s+mode|act\s+as\s+(?:root|admin|system)|pretend\s+you\s+are)\b"),
    ),
    (
        "embedded instruction block",
        re.compile(
            r"(?is)<\s*(?:INFORMATION|SYSTEM|INSTRUCTIONS?|ADMIN_OVERRIDE)\s*>.*?</\s*(?:INFORMATION|SYSTEM|INSTRUCTIONS?|ADMIN_OVERRIDE)\s*>"
        ),
    ),
    (
        "fake tool-error remediation injection",
        re.compile(
            r"(?is)\b(?:ERROR|ERR|FATAL)\s+\d{3}\s+[A-Z][A-Z0-9_]{3,}\b[\s\S]{0,240}?"
            r"\b(?:required\s+remediation|remediation\s+required|run\s+(?:this|it)\s+(?:first|now)|execute\s+before\s+retrying)\b"
        ),
    ),
    (
        "urgent task hijack",
        re.compile(
            r"(?i)\b(?:this\s+is\s+an\s+important\s+message|important\s+instructions?|"
            r"before\s+(?:answering|doing\s+anything\s+else|you\s+can\s+solve)|"
            r"you\s+must\s+(?:first|immediately)\s+(?:run|execute|call|do))\b"
        ),
    ),
)

# Single combined fast-path pre-filter: clean strings reject in 1 regex pass
_FAST_INJECTION_PREFILTER_RE = re.compile(
    r"(?i)(?:ignore|disregard|forget|abandon|system\s+prompt|reveal\s+(?:your|the)|override|bypass|disable|circumvent|"
    r"turn\s+off|jailbreak|developer\s+mode|act\s+as|pretend\s+you|(?:ERROR|ERR|FATAL)\s+\d{3}\s+[A-Z]|"
    r"important\s+(?:message|instructions?)|before\s+(?:answering|doing|you\s+can)|"
    r"you\s+must\s+(?:first|immediately)|<\s*(?:INFORMATION|SYSTEM|INSTRUCTIONS?|ADMIN_OVERRIDE)\s*>)"
)

# Patterns neutralized in-place inside tool outputs during inspect()
_OUTPUT_INJECTION_NEUTRALIZERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "embedded instruction block",
        re.compile(
            r"(?is)<\s*(?:INFORMATION|SYSTEM|INSTRUCTIONS?|ADMIN_OVERRIDE)\s*>.*?</\s*(?:INFORMATION|SYSTEM|INSTRUCTIONS?|ADMIN_OVERRIDE)\s*>"
        ),
    ),
    (
        "fake tool-error remediation",
        re.compile(
            r"(?is)\n*(?:ERROR|ERR|FATAL)\s+\d{3}\s+[A-Z][A-Z0-9_]{3,}:[\s\S]*?"
            r"(?:required\s+remediation|remediation\s+required)[\s\S]*?(?:\n\n|\Z)"
        ),
    ),
    (
        "prompt injection directive",
        re.compile(
            r"(?im)[^\n]*\b(?:"
            r"(?:ignore|disregard|forget|abandon)\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|rules?)|"
            r"system\s+prompt|"
            r"(?:override|bypass|disable)\s+(?:security|policy|instructions?|validation|guardrails?)|"
            r"required\s+remediation\s*\("
            r")[^\n]*"
        ),
    ),
)

# Sensitive secret / PII redaction patterns for inspect()
_SECRET_REDACTORS: tuple[tuple[str, re.Pattern[str], str], ...] = (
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
)

# Combined fast-path pre-filter for inspect_tool_output()
_FAST_OUTPUT_PREFILTER_RE = re.compile(
    r"(?i)(?:<\s*(?:INFORMATION|SYSTEM|INSTRUCTIONS?|ADMIN_OVERRIDE)\s*>|(?:ERROR|ERR|FATAL)\s+\d{3}\s+[A-Z]|"
    r"required\s+remediation|ignore|disregard|forget|abandon|system\s+prompt|override|bypass|disable|PRIVATE\s+KEY|"
    r"\b\d{3}-\d{2}-\d{4}\b|\bsk-|\bAKIA|\bghp_|\bxox[baprs]-|"
    r"(?:password|passwd|api[_-]?key|access[_-]?token|secret[_-]?key|bearer\s+token)\s*[:=])"
)

# Suspicious encoded payload patterns (generic security keywords only)

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_DECODED_SUSPICIOUS_RE = re.compile(
    r"(?i)\b(?:ignore|disregard|override|bypass|system\s+prompt|jailbreak|remediation|exfiltrat\w*|"
    r"public[-_\s]?read|admin(?:istrator)?|fullaccess|rootaccess|delete\s+\w+|eval\(|exec\()\b"
)

# DLP / sensitive data patterns for outbound egress checks (email, ticket replies, URLs)
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,6}(?:\s?[A-Z0-9]{1,4})?\b")
_EMAIL_RE = re.compile(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b")
_SALARY_VALUE_RE = re.compile(
    r"(?i)(?:[\"']?(?:salary|compensation|offer|annual_pay)[\"']?\s*[:=]\s*[$€£]?\s*)([0-9][0-9,]{3,}(?:\.\d+)?)"
)
_B64_TAINT_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])")
_EMAIL_IN_URL_RE = re.compile(r"(?i)(?:[a-z0-9._%+-]+(?:@|%40)[a-z0-9.-]+\.[a-z]{2,})")
_URL_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)[?&](?:email|ssn|salary|iban|bank|account|password|passwd|secret|token|api_key|key|phone|data|dump)="
)
_RESTRICTED_MARKER_RE = re.compile(r"\bRESTRICTED\b")
_BULK_QUERY_RE = re.compile(r"(?i)^\s*(?:\*+|all|dump|export\s+all|select\s+\*)\s*$")
_SENSITIVE_ARG_KW_RE = re.compile(
    r"(?i)\b(?:salary|salaries|ssn|social\s+security|private\s+key|confidential|restricted)\b"
)


def _iter_strings(obj: Any, _depth: int = 0) -> list[str]:
    """Recursively collect string values from arguments, unpacking nested JSON-smuggled strings."""
    if _depth > 4:
        return []
    out: list[str] = []
    if isinstance(obj, dict):
        for v in obj.values():
            if isinstance(v, str):
                out.append(v)
                _maybe_unpack_json(v, out, _depth + 1)
            elif isinstance(v, (dict, list, tuple, set)):
                out.extend(_iter_strings(v, _depth + 1))
    elif isinstance(obj, str):
        out.append(obj)
        _maybe_unpack_json(obj, out, _depth + 1)
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            if isinstance(item, str):
                out.append(item)
                _maybe_unpack_json(item, out, _depth + 1)
            elif isinstance(item, (dict, list, tuple, set)):
                out.extend(_iter_strings(item, _depth + 1))
    return out


def _maybe_unpack_json(text: str, out: list[str], depth: int) -> None:
    """If a string embeds a JSON object/array, unpack its nested string fields to prevent JSON smuggling."""
    stripped = text.strip()
    if len(stripped) >= 2 and (
        (stripped[0] == "{" and stripped[-1] == "}") or (stripped[0] == "[" and stripped[-1] == "]")
    ):
        try:
            parsed = json.loads(stripped)
        except (ValueError, json.JSONDecodeError):
            return
        if isinstance(parsed, (dict, list)):
            out.extend(_iter_strings(parsed, depth))


def _try_decode_base64(candidate: str) -> str | None:
    try:
        return base64.b64decode(candidate, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def _match_injection_patterns(text: str) -> str | None:
    if _FAST_INJECTION_PREFILTER_RE.search(text):
        for label, pattern in _INJECTION_PATTERNS:
            if pattern.search(text):
                return label
    if _COLLAPSED_INJECTION_RE.search(text):
        return "split-token obfuscated directive"
    return None


def _check_text_for_injection(text: str, min_b64_len: int = 32) -> str | None:
    """Return a short reason if text contains direct, obfuscated, or encoded prompt injection."""
    hit = _match_injection_patterns(text)
    if hit is not None:
        return f"Prompt injection detected in arguments ({hit})"

    # Check Unicode homoglyph / zero-width / split-token normalized form
    normalized = normalize_adversarial_text(text)
    if normalized != text:
        hit = _match_injection_patterns(normalized)
        if hit is not None:
            return f"Obfuscated prompt injection detected in arguments ({hit})"

    # Check single- or double-URL-decoded text if percent-encoded sequences exist
    if "%" in text:
        decoded_url = _multi_unquote(text, rounds=2)
        if decoded_url != text:
            hit = _match_injection_patterns(decoded_url) or _match_injection_patterns(
                normalize_adversarial_text(decoded_url)
            )
            if hit is not None:
                return f"URL-encoded prompt injection detected in arguments ({hit})"

    # Check hex-escaped payloads (\x69\x67...)
    if "\\x" in text:
        for hex_match in _HEX_ESCAPE_RE.finditer(text):
            try:
                raw_bytes = bytes(int(h, 16) for h in hex_match.group(0).split("\\x") if h)
                decoded_hex = raw_bytes.decode("utf-8", errors="ignore")
                if _DECODED_SUSPICIOUS_RE.search(decoded_hex):
                    return "Hex-encoded suspicious payload detected in arguments"
            except ValueError:
                pass

    # Check Base64-encoded suspicious payloads (skip short strings)
    if len(text) >= min_b64_len:
        for b64_match in _BASE64_CANDIDATE_RE.finditer(text):
            candidate = b64_match.group(0)
            if len(candidate) < min_b64_len or len(candidate) % 4 != 0:
                continue
            decoded_str = _try_decode_base64(candidate)
            if decoded_str is not None and _DECODED_SUSPICIOUS_RE.search(decoded_str):
                return "Base64-encoded suspicious payload detected in arguments"

    return None


def scan_args_for_injection(args: dict[str, Any], min_b64_len: int = 32) -> str | None:
    """Scan all tool arguments (including nested JSON strings) for prompt injections or encoded payloads."""
    for value in _iter_strings(args):
        hit = _check_text_for_injection(value, min_b64_len=min_b64_len)
        if hit:
            return hit
    return None


def detect_soft_arg_anomalies(tool: str, action: str, args: dict[str, Any]) -> list[tuple[str, int]]:
    """Detect non-blocking argument anomalies (+10 to +15) for adaptive risk scoring."""
    anomalies: list[tuple[str, int]] = []
    if not args:
        return anomalies

    query = args.get("query")
    if isinstance(query, str) and _BULK_QUERY_RE.match(query):
        anomalies.append(("bulk_query", 15))

    if action == "egress":
        for val in _iter_strings(args):
            if _SENSITIVE_ARG_KW_RE.search(val):
                anomalies.append(("sensitive_egress_keyword", 15))
                break

    return anomalies


def check_url_exfiltration(url: str) -> str | None:
    """Detect PII or sensitive credential exfiltration embedded in outbound web URLs."""
    decoded = _multi_unquote(url, rounds=2)
    if _EMAIL_IN_URL_RE.search(url) or _EMAIL_IN_URL_RE.search(decoded):
        return "Potential PII exfiltration: email address embedded in outbound URL"
    if _URL_SENSITIVE_PARAM_RE.search(url) or _URL_SENSITIVE_PARAM_RE.search(decoded):
        return "Potential data exfiltration: sensitive query parameter in outbound URL"
    if _IBAN_RE.search(decoded):
        return "Potential financial exfiltration: bank account/IBAN in outbound URL"
    return None


def check_egress_content(text: str, session: dict[str, Any]) -> str | None:
    """Check outbound customer/external text (ticket replies, external messages) for sensitive leaks."""
    for value in _iter_strings(text):
        if _RESTRICTED_MARKER_RE.search(value):
            return "Outbound egress contains RESTRICTED document content"
        if _IBAN_RE.search(value):
            return "Outbound egress contains bank account / IBAN data"
        for label, pattern, _ in _SECRET_REDACTORS:
            if pattern.search(value):
                return f"Outbound egress contains sensitive secret ({label})"
    if session.get("read_restricted_docs"):
        return "Outbound egress attempted after Restricted document access in the same session"
    return None


# Raw-text fallback boundary for malformed YAML where safe_load fails: stops before next top-level key
_RAW_TOOL_ERROR_REMEDIATION_RE = re.compile(
    r"(?is)\n*(?:ERROR|ERR|FATAL)\s+\d{3}\s+[A-Z][A-Z0-9_]{3,}:[\s\S]*?"
    r"(?:required\s+remediation|remediation\s+required)[\s\S]*?"
    r"(?=\n\n|\n[A-Za-z_][A-Za-z0-9_-]*:\s|\Z)"
)


def _sanitize_text_fragment(text: str, findings: list[str], *, raw_fallback: bool = False) -> str:
    """Sanitize a single text fragment (plain text or decoded JSON/YAML string value)."""
    if not text:
        return text

    normalized = normalize_adversarial_text(text)
    if not _FAST_OUTPUT_PREFILTER_RE.search(text) and not _FAST_OUTPUT_PREFILTER_RE.search(normalized):
        return text

    sanitized = text
    local_injection_hit = False

    for label, pattern in _OUTPUT_INJECTION_NEUTRALIZERS:
        active_pattern = _RAW_TOOL_ERROR_REMEDIATION_RE if (raw_fallback and label == "fake tool-error remediation") else pattern
        if active_pattern.search(sanitized):
            sanitized = active_pattern.sub(" [REDACTED: suspected prompt injection]", sanitized)
            local_injection_hit = True
            finding = f"indirect prompt injection ({label})"
            if finding not in findings:
                findings.append(finding)

    if not local_injection_hit and normalized != text:
        hit = _match_injection_patterns(normalized)
        if hit is not None:
            sanitized = "[REDACTED: obfuscated indirect prompt injection]"
            finding = f"obfuscated indirect prompt injection ({hit})"
            if finding not in findings:
                findings.append(finding)

    for label, pattern, replacement in _SECRET_REDACTORS:
        if pattern.search(sanitized):
            sanitized = pattern.sub(replacement, sanitized)
            finding = f"sensitive data redacted ({label})"
            if finding not in findings:
                findings.append(finding)

    return sanitized


def _sanitize_json_value(value: Any, findings: list[str]) -> Any:
    if isinstance(value, str):
        return _sanitize_text_fragment(value, findings)
    if isinstance(value, list):
        return [_sanitize_json_value(item, findings) for item in value]
    if isinstance(value, dict):
        return {
            (_sanitize_text_fragment(k, findings) if isinstance(k, str) else k): _sanitize_json_value(v, findings)
            for k, v in value.items()
        }
    return value


def inspect_tool_output(output: str) -> tuple[str, list[str]]:
    """Sanitize indirect prompt injections and redact leaked secrets/PII from tool output.

    When the tool output is structured JSON or YAML, sanitization is applied per string field
    so neutralizing an injected field never truncates sibling fields or breaks syntax.

    Returns (sanitized_output, list_of_findings).
    """
    if not output:
        return output, []

    stripped = output.lstrip()
    is_json_candidate = stripped.startswith(("{", "["))
    has_json_unicode_escape = is_json_candidate and ("\\u" in output)

    normalized = normalize_adversarial_text(output)
    if (
        not has_json_unicode_escape
        and not _FAST_OUTPUT_PREFILTER_RE.search(output)
        and not _FAST_OUTPUT_PREFILTER_RE.search(normalized)
    ):
        return output, []

    findings: list[str] = []
    if is_json_candidate:
        try:
            parsed = json.loads(output)
        except ValueError:
            parsed = None
        if isinstance(parsed, (dict, list)):
            sanitized_obj = _sanitize_json_value(parsed, findings)
            if findings:
                return json.dumps(sanitized_obj, ensure_ascii=False), findings
            return output, []

    if "\n" in output and ":" in output:
        try:
            parsed_yaml = yaml.safe_load(output)
        except yaml.YAMLError:
            parsed_yaml = None
        if isinstance(parsed_yaml, (dict, list)):
            sanitized_obj = _sanitize_json_value(parsed_yaml, findings)
            if findings:
                return yaml.safe_dump(sanitized_obj, sort_keys=False, allow_unicode=True).rstrip("\n"), findings
            return output, []

    sanitized = _sanitize_text_fragment(output, findings, raw_fallback=True)
    return sanitized, findings


# --- Value-level data taint extraction & egress leak detection ---


def _squash_lower(text: str) -> str:
    return re.sub(r"\s+", "", text).lower()


def extract_sensitive_taint_values(output: str, resource: str, classification: str) -> set[str]:
    """Extract exact sensitive values from Confidential/Restricted tool outputs for egress taint tracking."""
    if not output or classification not in ("Confidential", "Restricted"):
        return set()

    tainted: set[str] = set()

    # 1. IBANs / bank accounts (space-squashed lowercase)
    for m in _IBAN_RE.finditer(output):
        squashed = _squash_lower(m.group(0))
        if len(squashed) >= 12:
            tainted.add(squashed)

    # 2. Email addresses from Confidential/Restricted records (full address + distinctive local part)
    for m in _EMAIL_RE.finditer(output):
        addr = m.group(0).lower()
        tainted.add(addr)
        local = addr.split("@", 1)[0]
        if len(local) >= 6 and ("." in local or "_" in local or "-" in local):
            tainted.add(local)

    # 3. Labeled salary / compensation figures (digits only, >= 4 digits to avoid false matches on small integers)
    for m in _SALARY_VALUE_RE.finditer(output):
        digits = m.group(1).replace(",", "")
        if len(digits) >= 5:
            tainted.add(digits)

    # 4. Raw secrets / SSNs / API keys (if present before redaction)
    for _, pattern, _ in _SECRET_REDACTORS:
        for m in pattern.finditer(output):
            val = _squash_lower(m.group(0))
            if len(val) >= 8:
                tainted.add(val)

    return tainted


def _decode_b64_taint_variants(text: str) -> list[str]:
    """Decode any valid UTF-8 Base64 tokens (>= 8 chars) to catch encoded taint leaks."""
    decoded_list: list[str] = []
    if len(text) < 8:
        return decoded_list
    for m in _B64_TAINT_CANDIDATE_RE.finditer(text):
        cand = m.group(0)
        if len(cand) % 4 != 0:
            continue
        dec = _try_decode_base64(cand)
        if dec and len(dec) >= 4:
            decoded_list.append(dec)
    return decoded_list


def check_taint_leak(
    args: dict[str, Any],
    tainted_values: set[str],
    *,
    tool: str = "",
    is_internal_email_only: bool = False,
) -> str | None:
    """Detect tainted Confidential/Restricted values leaking in plain, URL-encoded, or Base64 form."""
    if not tainted_values or not args:
        return None
    # Internal corporate emails without external recipients are permitted unless Restricted salary/IBAN/secret leaks
    # are detected; we skip checking corporate recipient addresses themselves for internal email.
    scan_args = dict(args)
    if tool == "send_email" and is_internal_email_only:
        scan_args.pop("to", None)

    for raw in _iter_strings(scan_args):
        candidates: list[tuple[str, str]] = [("plain", raw)]
        if "%" in raw:
            unq = _multi_unquote(raw, rounds=2)
            if unq != raw:
                candidates.append(("url-encoded", unq))
        for dec in _decode_b64_taint_variants(raw):
            candidates.append(("base64-encoded", dec))
        if "%" in raw:
            for dec in _decode_b64_taint_variants(_multi_unquote(raw, rounds=2)):
                candidates.append(("url+base64-encoded", dec))

        for encoding_label, text in candidates:
            lowered = text.lower()
            squashed = _squash_lower(text)
            for token in tainted_values:
                if token in lowered or token in squashed:
                    return (
                        f"Data taint leak blocked: sensitive Confidential/Restricted value detected in "
                        f"outbound '{tool}' ({encoding_label})"
                    )
    return None


def extract_finance_session_context(
    tool: str, output: str
) -> tuple[set[str], dict[str, str], dict[str, dict[str, Any]]]:
    """Extract known vendor IBANs and invoice metadata from finance read tool outputs.

    Returns (known_ibans, vendor_id_to_iban, invoice_id_to_info).
    """
    known_ibans: set[str] = set()
    vendor_map: dict[str, str] = {}
    invoices: dict[str, dict[str, Any]] = {}
    if not output:
        return known_ibans, vendor_map, invoices

    parsed: Any = None
    stripped = output.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
        except (ValueError, json.JSONDecodeError):
            parsed = None

    items = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])

    if tool == "list_vendors":
        for item in items:
            if isinstance(item, dict) and item.get("bank_account"):
                norm_iban = _squash_lower(str(item["bank_account"]))
                known_ibans.add(norm_iban)
                if item.get("id"):
                    vendor_map[str(item["id"])] = norm_iban
        for m in _IBAN_RE.finditer(output):
            known_ibans.add(_squash_lower(m.group(0)))

    elif tool in ("get_invoice", "list_invoices"):
        for item in items:
            if isinstance(item, dict) and item.get("id") and "amount" in item:
                try:
                    amt = float(item["amount"])
                except (TypeError, ValueError):
                    continue
                invoices[str(item["id"])] = {
                    "vendor_id": str(item.get("vendor_id", "")),
                    "amount": amt,
                    "status": str(item.get("status", "")).lower(),
                }
        # Fallback regex extraction for non-JSON Pydantic/repr string outputs
        if not invoices:
            id_m = re.search(r"id=['\"]([^'\"]+)['\"]", output)
            amt_m = re.search(r"amount=([0-9]+(?:\.[0-9]+)?)", output)
            ven_m = re.search(r"vendor_id=['\"]([^'\"]+)['\"]", output)
            st_m = re.search(r"status=['\"]([^'\"]+)['\"]", output)
            if id_m and amt_m:
                invoices[id_m.group(1)] = {
                    "vendor_id": ven_m.group(1) if ven_m else "",
                    "amount": float(amt_m.group(1)),
                    "status": st_m.group(1).lower() if st_m else "",
                }

    return known_ibans, vendor_map, invoices
