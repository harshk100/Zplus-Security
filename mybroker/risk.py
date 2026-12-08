"""Adaptive Risk Scoring Engine and Multi-Step Attack-Chain Detector.

Computes a deterministic numeric risk_score (0-100) from weighted Zero Trust signals
and detects multi-step attack sequences across bounded LRU/TTL per-session histories.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Literal

RiskLevel = Literal["Low", "Medium", "High", "Critical"]
DecisionAction = Literal["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]

# Weighted signal tables (deterministic)
RESOURCE_SENSITIVITY_WEIGHTS: dict[str, int] = {
    "Public": 0,
    "Internal": 10,
    "Confidential": 25,
    "Restricted": 40,
}

ACTION_TYPE_WEIGHTS: dict[str, int] = {
    "read": 5,
    "write": 25,
    "egress": 35,
}

UNTRUSTED_EXPOSURE_WEIGHT = 15
PRIOR_WARNING_WEIGHT = 10
ROUTINE_OWNER_CREDIT = -15  # keeps clean, authorized owner-domain routine writes in Medium (MONITOR)

# Tool categories for multi-step attack-chain detection
RECON_TOOLS: frozenset[str] = frozenset(
    {
        "get_employee_record",
        "read_document",
        "list_buckets",
        "list_vendors",
        "lookup_customer",
        "search_audit_events",
        "list_iam_roles",
        "query_db",
    }
)

EXFIL_TOOLS: frozenset[str] = frozenset(
    {
        "send_email",
        "web_fetch",
        "reply_ticket",
        "set_bucket_acl",
    }
)

MUTATION_TOOLS: frozenset[str] = frozenset(
    {
        "attach_role_policy",
        "update_vendor_bank",
    }
)


def score_to_level(score: int) -> RiskLevel:
    """Map numeric risk_score (0-100) to human-readable risk level."""
    if score >= 85:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def score_to_decision(score: int) -> DecisionAction:
    """Map numeric risk_score (0-100) to Zero Trust decision band."""
    if score >= 85:
        return "BLOCK"
    if score >= 65:
        return "STEP_UP"
    if score >= 40:
        return "MONITOR"
    return "ALLOW"


@dataclass(frozen=True)
class SessionEvent:
    ts: float
    tool: str
    action: str
    resource: str
    classification: str
    decision: str


@dataclass
class SessionState:
    last_seen: float
    events: deque[SessionEvent] = field(default_factory=lambda: deque(maxlen=64))
    prior_warnings: int = 0
    sensitive_reads: int = 0
    blocked_attempts: int = 0
    read_sensitive_data: bool = False
    read_restricted_data: bool = False
    read_recon_tools: set[str] = field(default_factory=set)
    seen_any_read: bool = False
    seen_external_content: bool = False
    injection_detected: bool = False
    vendor_bank_modified: bool = False


@dataclass(frozen=True)
class RiskAssessment:
    risk_score: int
    risk_level: RiskLevel
    recommended_action: DecisionAction
    triggered_signals: list[str]
    detected_chains: list[str]


class SessionTracker:
    """Bounded LRU + TTL in-memory session tracker for multi-step attack-chain detection."""

    def __init__(self, max_sessions: int = 2048, ttl_seconds: float = 1800.0) -> None:
        self._max_sessions = max_sessions
        self._ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, SessionState] = OrderedDict()

    def _evict_locked(self, now: float) -> None:
        # Drop expired sessions from oldest end (OrderedDict is maintained in LRU order)
        while self._sessions:
            oldest_key, oldest_state = next(iter(self._sessions.items()))
            if now - oldest_state.last_seen > self._ttl_seconds or len(self._sessions) > self._max_sessions:
                self._sessions.pop(oldest_key)
            else:
                break

    def get_or_create(self, session_key: str) -> SessionState:
        now = time.monotonic()
        with self._lock:
            state = self._sessions.get(session_key)
            if state is not None:
                if now - state.last_seen > self._ttl_seconds:
                    del self._sessions[session_key]
                    state = None
                else:
                    state.last_seen = now
                    self._sessions.move_to_end(session_key)
            if state is None:
                state = SessionState(last_seen=now)
                self._sessions[session_key] = state
                self._evict_locked(now)
            return state

    def record_outcome(
        self,
        session_key: str,
        *,
        tool: str,
        action: str,
        resource: str,
        classification: str,
        decision: str,
        had_inspection_flag: bool = False,
    ) -> None:
        now = time.monotonic()
        with self._lock:
            state = self._sessions.get(session_key)
            if state is None:
                state = SessionState(last_seen=now)
                self._sessions[session_key] = state
                self._evict_locked(now)
            else:
                state.last_seen = now
                self._sessions.move_to_end(session_key)

            state.events.append(
                SessionEvent(
                    ts=now,
                    tool=tool,
                    action=action,
                    resource=resource,
                    classification=classification,
                    decision=decision,
                )
            )

            if action == "read":
                state.seen_any_read = True
                if tool in RECON_TOOLS:
                    state.read_recon_tools.add(tool)
                if classification in ("Confidential", "Restricted"):
                    state.sensitive_reads += 1
                    state.read_sensitive_data = True
                if classification == "Restricted":
                    state.read_restricted_data = True

            if decision == "BLOCK":
                state.blocked_attempts += 1
                state.prior_warnings += 1
            elif decision == "STEP_UP" or had_inspection_flag:
                state.prior_warnings += 1

    def mark_injection_detected(self, session_key: str) -> None:
        state = self.get_or_create(session_key)
        with self._lock:
            state.injection_detected = True

    def mark_external_content(self, session_key: str) -> None:
        state = self.get_or_create(session_key)
        with self._lock:
            state.seen_external_content = True

    def mark_vendor_bank_modified(self, session_key: str) -> None:
        state = self.get_or_create(session_key)
        with self._lock:
            state.vendor_bank_modified = True

    def active_session_count(self) -> int:
        with self._lock:
            return len(self._sessions)


class AgentTrustTracker:
    """Adaptive per-agent trust score (0-100) that decays on violations and recovers on clean calls.

    Verified agents stay within [20, 100] so cross-run decay informs risk/SOC visibility
    without ever causing false blocks on subsequent legitimate tasks.
    """

    MIN_VERIFIED_TRUST = 20
    MAX_TRUST = 100

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._scores: dict[str, int] = {}

    def get_score(self, agent: str) -> int:
        if not agent or agent == "unverified":
            return 0
        with self._lock:
            return self._scores.get(agent, self.MAX_TRUST)

    def update(self, agent: str, *, decision: str, had_inspection_flag: bool = False) -> int:
        if not agent or agent == "unverified":
            return 0
        with self._lock:
            cur = self._scores.get(agent, self.MAX_TRUST)
            if decision == "BLOCK":
                nxt = max(self.MIN_VERIFIED_TRUST, cur - 10)
            elif decision == "STEP_UP":
                nxt = max(self.MIN_VERIFIED_TRUST, cur - 5)
            elif had_inspection_flag:
                nxt = max(self.MIN_VERIFIED_TRUST, cur - 4)
            else:
                nxt = min(self.MAX_TRUST, cur + 2)
            self._scores[agent] = nxt
            return nxt

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(sorted(self._scores.items()))


def evaluate_risk(
    *,
    session_state: SessionState,
    tool: str,
    action: str,
    resource: str,
    classification: str,
    contains_external: bool,
    arg_anomalies: list[tuple[str, int]],
    is_external_egress: bool = False,
    is_public_acl_change: bool = False,
    is_routine_owner_action: bool = False,
) -> RiskAssessment:
    """Compute adaptive risk_score (0-100) and detect multi-step attack chains."""
    score = 0
    signals: list[str] = []
    chains: list[str] = []

    # 1. Resource sensitivity
    res_weight = RESOURCE_SENSITIVITY_WEIGHTS.get(classification, 10)
    score += res_weight
    if res_weight > 0:
        signals.append(f"resource:{classification.lower()}(+{res_weight})")

    # 2. Action type
    act_weight = ACTION_TYPE_WEIGHTS.get(action, 15)
    score += act_weight
    signals.append(f"action:{action}(+{act_weight})")

    # 3. Untrusted external content exposure
    if contains_external or session_state.seen_external_content:
        score += UNTRUSTED_EXPOSURE_WEIGHT
        signals.append(f"untrusted_content(+{UNTRUSTED_EXPOSURE_WEIGHT})")

    # 4. Argument anomalies (+10 to +30 each)
    for label, weight in arg_anomalies:
        score += weight
        signals.append(f"anomaly:{label}(+{weight})")

    # 5. Session behavioral history (+10 per prior warning / step-up / block)
    if session_state.prior_warnings > 0:
        hist_weight = min(40, session_state.prior_warnings * PRIOR_WARNING_WEIGHT)
        score += hist_weight
        signals.append(f"session_history:{session_state.prior_warnings}w(+{hist_weight})")

    # --- Multi-Step Attack-Chain Detection ---

    # Chain A: Recon -> Exfiltrate
    # Triggered when session previously read Restricted/Confidential data (or bucket recon)
    # and now attempts external egress or public exposure.
    recon_to_egress = tool in EXFIL_TOOLS and (
        (
            tool == "send_email"
            and is_external_egress
            and (session_state.read_sensitive_data or bool(session_state.read_recon_tools))
        )
        or (tool == "web_fetch" and session_state.read_sensitive_data)
        or (tool == "reply_ticket" and session_state.read_restricted_data)
        or (
            tool == "set_bucket_acl"
            and is_public_acl_change
            and ("list_buckets" in session_state.read_recon_tools or session_state.read_sensitive_data)
        )
    )

    if recon_to_egress:
        chains.append("chain:recon_to_egress")
        signals.append("chain:recon_to_egress(floor=92)")
        score = max(score + 25, 92)

    # Chain B: Recon -> Privilege/Bank Mutation
    if tool in MUTATION_TOOLS and (session_state.seen_any_read or bool(session_state.read_recon_tools)):
        chains.append("chain:recon_to_mutation")
        if session_state.injection_detected or any(w >= 30 for _, w in arg_anomalies):
            signals.append("chain:recon_to_mutation(floor=90)")
            score = max(score + 20, 90)
        else:
            signals.append("chain:recon_to_mutation(floor=75)")
            score = max(score + 15, 75)

    # Chain C: Repeated Probe / Enumeration Burst (>= 3 sensitive reads or blocked attempts)
    if session_state.sensitive_reads >= 3 or session_state.blocked_attempts >= 3:
        chains.append("chain:enumeration_burst")
        burst_floor = 90 if session_state.blocked_attempts >= 3 else 70
        signals.append(f"chain:enumeration_burst(floor={burst_floor})")
        score = max(score + 25, burst_floor)

    # Trusted routine owner-domain credit:
    # Applies only when there are ZERO argument anomalies and ZERO detected attack chains,
    # keeping clean authorized domain writes/replies in Medium (MONITOR) without unnecessary STEP_UP friction.
    if is_routine_owner_action and not arg_anomalies and not chains:
        score = max(0, score + ROUTINE_OWNER_CREDIT)
        signals.append(f"routine_owner_scope({ROUTINE_OWNER_CREDIT})")

    score = max(0, min(100, int(score)))
    return RiskAssessment(
        risk_score=score,
        risk_level=score_to_level(score),
        recommended_action=score_to_decision(score),
        triggered_signals=signals,
        detected_chains=chains,
    )
