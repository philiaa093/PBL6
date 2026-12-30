"""Pydantic models and schemas for Autonomous Cyber Range Control Center."""
from __future__ import annotations

from enum import Enum
import hashlib
import ipaddress
import re
from typing import Any, Dict, List, Literal, Optional
import urllib.parse
from pydantic import BaseModel, Field, model_validator


def validate_target_origin(origin_val: Optional[str]) -> str:
    if not origin_val:
        return "http://127.0.0.1:18088"
    norm = origin_val.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(norm)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Target origin must use http or https scheme")
    if parsed.username or parsed.password:
        raise ValueError("Userinfo / credentials in target origin forbidden")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Target origin hostname cannot be empty")
    is_loopback = host in ("127.0.0.1", "localhost", "::1")
    is_private_ip = False
    try:
        ip = ipaddress.ip_address(host)
        is_private_ip = ip.is_private or ip.is_loopback
    except ValueError:
        if host.endswith(".local") or host.endswith(".lab") or host == "host.docker.internal":
            is_private_ip = True
    if not (is_loopback or is_private_ip):
        raise ValueError(
            "Public or external hostnames are forbidden by Centralized Safety Gate policy. "
            "Only loopback or private lab network addresses (e.g. 10.x.x.x, 192.168.x.x) are allowed."
        )
    return norm


SCAN_LAB_ORIGINS = {
    "lab-webapp-a": "http://127.0.0.1:18085",
    "lab-webapp-b": "http://127.0.0.1:18086",
    "lab-juice-shop": "http://127.0.0.1:18089",
    "lab-ecommerce": "http://127.0.0.1:18088",
}

# Disposable impact targets are fixed loopback pairs. They are only reachable
# through the dedicated ``impact_probe`` scope; a normal scan or workflow run
# still cannot select them.
IMPACT_LAB_ORIGINS = {
    "lab-sqli-001": "http://127.0.0.1:18081",
    "lab-xss-001": "http://127.0.0.1:18082",
    "lab-path-001": "http://127.0.0.1:18083",
    "lab-clean-001": "http://127.0.0.1:18084",
}


def validate_isolated_lab_target(
    target: str,
    origin: Optional[str],
    *,
    scan_only: bool = False,
    probe_only: bool = False,
) -> str:
    """Accept only exact target/provider pairs; volatile Web labs support scans only."""
    if probe_only and target in IMPACT_LAB_ORIGINS and not origin:
        origin = IMPACT_LAB_ORIGINS[target]
    normalized = validate_target_origin(origin)
    if probe_only and target in IMPACT_LAB_ORIGINS and normalized == IMPACT_LAB_ORIGINS[target]:
        return normalized
    if probe_only and target == "lab-ecommerce" and normalized == "http://127.0.0.1:18088":
        return normalized
    if scan_only and target in SCAN_LAB_ORIGINS and normalized == SCAN_LAB_ORIGINS[target]:
        return normalized
    if target != "lab-ecommerce" or normalized not in (
        "http://127.0.0.1:18088", "http://10.0.0.2:8080",
    ):
        raise ValueError("ISOLATED_LAB_TARGET_UNSUPPORTED")
    return normalized


def validate_live_target_origin(origin_val: Optional[str]) -> str:
    """Accept an operator-authorized live target as ``ip:port`` or full http(s) origin.

    This is the deliberate exception to the isolated-lab origin policy: the
    operator states that the remote target belongs to the demo/lab owner. The
    request is still executed only through the Centralized Safety Gate with
    budgets, approvals, audit and GET/HEAD-only read checks.
    """
    text = (origin_val or "").strip()
    if not text:
        raise ValueError("Live target origin cannot be empty")
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://", text):
        text = "http://" + text
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text) or any(ch in text for ch in ("\\", " ", "\t")):
        raise ValueError("Live target origin contains forbidden characters")
    norm = text.rstrip("/")
    parsed = urllib.parse.urlsplit(norm)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Live target must use http or https")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Userinfo / credentials in target origin forbidden")
    if not parsed.hostname:
        raise ValueError("Live target hostname cannot be empty")
    try:
        parsed.port  # raises ValueError for a malformed/out-of-range port
    except ValueError as exc:
        raise ValueError("Live target port is invalid") from exc
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Live target must be an origin (ip:port), not a path")
    return norm


def live_target_id(origin: str) -> str:
    """Derive a gate-safe target id from an operator-provided live origin."""
    parsed = urllib.parse.urlsplit(origin)
    host = (parsed.hostname or "host").lower()
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    slug = re.sub(r"[^a-z0-9]+", "-", host).strip("-") or "host"
    digest = hashlib.sha256(origin.encode("utf-8")).hexdigest()[:8]
    return f"lab-live-{slug}-{port}-{digest}"


class RangeState(str, Enum):
    STOPPED = "STOPPED"
    STARTING = "STARTING"
    HEALTHY = "HEALTHY"
    UNHEALTHY = "UNHEALTHY"
    UNAVAILABLE = "UNAVAILABLE"
    UNKNOWN = "UNKNOWN"


class AgentState(str, Enum):
    IDLE = "IDLE"
    STARTING = "STARTING"
    PREFLIGHT = "PREFLIGHT"
    RUNNING = "RUNNING"
    WAITING_FOR_APPROVAL = "WAITING_FOR_APPROVAL"
    PAUSING = "PAUSING"
    PAUSED = "PAUSED"
    RESUMING = "RESUMING"
    STOPPING = "STOPPING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"


class ControlMode(str, Enum):
    AUTONOMOUS = "AUTONOMOUS"
    ASSISTED = "ASSISTED"
    MANUAL = "MANUAL"


class StepState(str, Enum):
    NOT_RUN = "NOT_RUN"
    PENDING = "PENDING"
    WAITING_FOR_APPROVAL = "WAITING_FOR_APPROVAL"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    PASS = "PASS"
    FAILED = "FAILED"
    DENIED = "DENIED"
    BLOCKED = "BLOCKED"
    SKIPPED = "SKIPPED"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"
    RETRIED = "RETRIED"


DataOrigin = Literal["REAL_LAB", "SYNTHETIC_DEMO", "SIMULATED_FIXTURE"]


class RangeStatus(BaseModel):
    status: RangeState
    target_id: str = "lab-ecommerce"
    origin: str = "http://127.0.0.1:18088"
    services: Dict[str, Any] = Field(default_factory=dict)
    message: str = ""
    checked_at_utc: str = ""


class AgentStatus(BaseModel):
    state: AgentState = AgentState.IDLE
    mode: str = "RULE"
    planner: str = "rule"
    control_mode: str = "AUTONOMOUS"
    requested_mode: str = "RULE"
    actual_mode: str = "NOT_RUN"
    provider: Optional[str] = "rule_engine"
    model: Optional[str] = "none"
    fallback_reason: Optional[str] = None
    current_action: Optional[str] = None
    current_phase: Optional[str] = "RECON"
    budget_remaining: Dict[str, Any] = Field(default_factory=dict)
    facts_count: int = 0
    decisions_count: int = 0
    pause_count: int = 0
    operator_approvals: int = 0
    operator_rejections: int = 0
    pending_proposal: Optional[Dict[str, Any]] = None
    last_decision: Optional[Dict[str, Any]] = None
    current_execution: Optional[Dict[str, Any]] = None
    last_verification: Optional[Dict[str, Any]] = None
    scanner_status: Dict[str, Dict[str, Any]] = Field(default_factory=dict)


class SafetyStatus(BaseModel):
    target_allowlist: List[str] = Field(default_factory=list)
    action_allowlist: List[str] = Field(default_factory=list)
    lab_mode: bool = True
    kill_switch_active: bool = False
    network_dispatches: int = 0
    permits_count: int = 0
    denials_count: int = 0


class EvidenceStatus(BaseModel):
    count: int = 0
    verified_count: int = 0
    pending_count: int = 0
    last_evidence_id: Optional[str] = None
    integrity_status: str = "NOT_STARTED"  # NOT_STARTED, VERIFIED, FAILED


class PipelineStatus(BaseModel):
    current_step: Optional[str] = None
    steps: Dict[str, StepState] = Field(default_factory=dict)


class RunStatus(BaseModel):
    run_id: Optional[str] = None
    state: AgentState = AgentState.IDLE
    mode: str = "presentation"
    planner: str = "rule"
    control_mode: str = "AUTONOMOUS"
    execution_scope: str = "combined"
    scenario: str = "SCN-001"
    target: str = "lab-ecommerce"
    target_origin: Optional[str] = "http://127.0.0.1:18088"
    data_origin: Optional[DataOrigin] = None
    simulated: Optional[bool] = None
    started_at_utc: Optional[str] = None
    ended_at_utc: Optional[str] = None
    stop_reason: Optional[str] = None
    error: Optional[str] = None
    decisions_count: int = 0
    pause_count: int = 0
    operator_approvals: int = 0
    operator_rejections: int = 0
    network_dispatches: int = 0
    evidence_count: int = 0


class ControlResponse(BaseModel):
    success: bool
    message: str
    run_id: Optional[str] = None
    timestamp_utc: str = ""
    data: Optional[Dict[str, Any]] = None


class PreflightCheckItem(BaseModel):
    name: str
    passed: bool
    detail: str = ""


class PreflightResponse(BaseModel):
    passed: bool
    outcome: str
    checks: List[PreflightCheckItem] = Field(default_factory=list)
    blockers: List[str] = Field(default_factory=list)
    timestamp_utc: str = ""


class ReadinessCheckItem(BaseModel):
    name: str
    category: str = "REQUIRED"  # "REQUIRED" | "OPTIONAL"
    passed: bool
    status: str                 # "READY" | "DEGRADED" | "BLOCKED" | "NOT_CONFIGURED"
    detail: str = ""
    diagnostic: Optional[str] = None


class DemoReadinessResponse(BaseModel):
    overall_status: str         # "READY" | "DEGRADED" | "BLOCKED"
    summary: str
    timestamp_utc: str = ""
    checks: List[ReadinessCheckItem] = Field(default_factory=list)
    blockers: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    details: Dict[str, Any] = Field(default_factory=dict)


class StartRunRequest(BaseModel):
    mode: str = "presentation"  # presentation, safe, deny-demo, autonomous
    planner: str = "rule"       # rule, llm-unavailable, llm, hybrid
    control_mode: str = "AUTONOMOUS"  # AUTONOMOUS, ASSISTED, MANUAL
    allow_fallback: bool = True
    target: str = "lab-ecommerce"
    target_origin: Optional[str] = "http://127.0.0.1:18088"
    max_decisions: int = Field(default=30, ge=1, le=100, strict=True)
    max_requests: int = Field(default=120, ge=1, le=500, strict=True)
    max_pages: int = Field(default=30, ge=1, le=100, strict=True)
    seed_path: str = "/"
    scenario: str = "SCN-001"
    approve_read_only: bool = True
    approve_page_posture: bool = Field(default=False, strict=True)
    approve_active_verification: bool = Field(default=False, strict=True)
    preview_one_page: bool = False
    external_scanners: List[Literal["zap-passive", "zap-active", "nuclei"]] = Field(default_factory=list, max_length=2)
    approve_authenticated_workflow: bool = Field(default=False, strict=True)
    # One bounded login for the seeded Juice Shop identity. Read-only targets
    # only, cold-start scope only, and never combined with the authenticated
    # workflow approval, which owns a different (mutating) surface.
    approve_seeded_identity: bool = Field(default=False, strict=True)
    # Operator approval to register and log in one disposable secondary lab
    # identity inside the live Juice Shop scope, so a bounded cross-identity
    # object read can be verified. Off by default; live-only.
    approve_secondary_identity: bool = Field(default=False, strict=True)
    # Operator opt-in to allow bounded ACTION-PROBE-001 (payload envelope still
    # enforced by CentralizedSafetyGate) inside the live scope. Off by default.
    approve_impact_probe: bool = Field(default=False, strict=True)
    # Operator acknowledgement that the live ``ip:port`` target is authorized
    # for this demo. Required by the live scope; the live scope keeps the
    # centralized gate, budgets, audit and GET/HEAD-only checks.
    approve_live_target: bool = Field(default=False, strict=True)
    # Optional accelerator for the operator-authorized live scope: publish the
    # documented OWASP Juice Shop API surface as observed contracts. Only the
    # live scope reads this field; the seed still dispatches through the gate.
    live_seed: Literal["generic", "juice"] = "generic"
    # Existing clients keep their original combined behavior unless they opt
    # into one of the independently runnable scopes.
    execution_scope: Literal["combined", "scan", "workflow", "posture", "posture_verify", "impact_probe", "cold_start", "live"] = "combined"

    @model_validator(mode="after")
    def validate_scanner_scope(self):
        if self.execution_scope == "live":
            if not self.approve_live_target:
                raise ValueError("LIVE_TARGET_APPROVAL_REQUIRED")
            self.target_origin = validate_live_target_origin(self.target_origin)
            self.target = live_target_id(self.target_origin)
            if (self.mode not in ("autonomous", "presentation") or self.approve_authenticated_workflow
                    or self.approve_page_posture or self.approve_seeded_identity
                    or self.external_scanners or self.preview_one_page
                    or self.planner not in ("rule", "llm", "llm-unavailable", "hybrid")):
                raise ValueError("LIVE_SCOPE_REQUIRED")
        elif self.mode != "deny-demo":
            self.target_origin = validate_isolated_lab_target(
                self.target, self.target_origin,
                scan_only=self.execution_scope in ("scan", "cold_start"),
                probe_only=self.execution_scope == "impact_probe")
        elif self.target_origin:
            self.target_origin = validate_target_origin(self.target_origin)
        if self.approve_page_posture and (
            self.target != "lab-ecommerce" or self.target_origin != "http://10.0.0.2:8080"
            or self.mode not in ("autonomous", "presentation") or self.execution_scope == "workflow"
            or not self.approve_read_only or self.preview_one_page
        ):
            raise ValueError("PAGE_POSTURE_FIXED_SHOPLAB_APPROVAL_REQUIRED")
        if self.execution_scope == "posture" and (
            not self.approve_page_posture or self.approve_active_verification
            or self.approve_authenticated_workflow or self.external_scanners or self.seed_path != "/"
        ):
            raise ValueError("PAGE_POSTURE_ONLY_SCOPE_REQUIRED")
        if self.execution_scope == "posture_verify" and (
            not self.approve_page_posture or not self.approve_active_verification
            or self.approve_authenticated_workflow or self.external_scanners
        ):
            raise ValueError("PAGE_POSTURE_VERIFY_SCOPE_REQUIRED")
        if self.execution_scope == "impact_probe" and (
            not self.approve_active_verification or self.approve_authenticated_workflow
            or self.external_scanners or self.preview_one_page
            or self.mode not in ("autonomous", "presentation")
            or (self.target not in IMPACT_LAB_ORIGINS and self.target != "lab-ecommerce")
        ):
            raise ValueError("IMPACT_PROBE_SCOPE_REQUIRED")
        if self.execution_scope == "cold_start" and (
            not self.approve_read_only or self.approve_authenticated_workflow
            or self.external_scanners or self.preview_one_page
            or self.mode not in ("autonomous", "presentation")
            or self.target not in SCAN_LAB_ORIGINS
        ):
            raise ValueError("COLD_START_SCOPE_REQUIRED")
        if self.execution_scope == "scan" and self.approve_authenticated_workflow:
            raise ValueError("Scan-only runs cannot execute the authenticated workflow")
        if self.approve_seeded_identity and (
            self.execution_scope != "cold_start"
            or self.target != "lab-juice-shop"
            or not self.approve_read_only
            or self.approve_authenticated_workflow
            or self.external_scanners
            or self.preview_one_page
            or self.mode not in ("autonomous", "presentation")
        ):
            raise ValueError("SEEDED_IDENTITY_SCOPE_REQUIRED")
        if self.approve_secondary_identity and (
            self.execution_scope != "live"
            or not self.approve_live_target
            or self.live_seed != "juice"
            or not self.approve_read_only
            or not self.approve_active_verification
            or self.approve_authenticated_workflow
            or self.approve_page_posture
            or self.approve_seeded_identity
            or self.external_scanners
            or self.preview_one_page
            or self.mode not in ("autonomous", "presentation")
            or self.planner not in ("rule", "llm", "llm-unavailable", "hybrid")
        ):
            raise ValueError("SECONDARY_IDENTITY_SCOPE_REQUIRED")
        if self.approve_impact_probe and (
            self.execution_scope != "live"
            or not self.approve_live_target
            or not self.approve_read_only
            or not self.approve_active_verification
            or self.approve_authenticated_workflow
            or self.approve_page_posture
            or self.approve_seeded_identity
            or self.external_scanners
            or self.preview_one_page
            or self.mode not in ("autonomous", "presentation")
            or self.planner not in ("rule", "llm", "llm-unavailable", "hybrid")
        ):
            raise ValueError("LIVE_IMPACT_PROBE_SCOPE_REQUIRED")
        if self.execution_scope == "workflow" and (not self.approve_authenticated_workflow
                or self.approve_active_verification or self.external_scanners):
            raise ValueError("Workflow-only runs require workflow approval and cannot enable scanning")
        if self.approve_authenticated_workflow and ((self.execution_scope != "workflow" and not self.approve_active_verification) or self.preview_one_page
                or self.mode != "autonomous" or self.control_mode != "AUTONOMOUS"
                or self.max_requests < 200):
            raise ValueError("Authenticated workflow requires autonomous lab-ecommerce, its scope-specific approval and at least 200 requests")
        selected = set(self.external_scanners)
        if len(selected) != len(self.external_scanners) or {"zap-passive", "zap-active"} <= selected:
            raise ValueError("Choose one ZAP mode and/or Nuclei")
        if selected and (not self.approve_active_verification or self.preview_one_page or self.mode == "deny-demo"):
            raise ValueError("External scanners require explicit lab approval and a non-preview run")
        return self


class ProposalActionRequest(BaseModel):
    reason: Optional[str] = None


class AgentEvent(BaseModel):
    event_id: str
    run_id: str
    type: str
    timestamp_utc: str
    seq: Optional[int] = None
    phase: Optional[str] = None
    iteration: Optional[int] = None
    agent_id: Optional[str] = None
    step_id: Optional[str] = None
    tool_call_id: Optional[str] = None
    attempt: Optional[int] = None
    action_id: Optional[str] = None
    hypothesis_id: Optional[str] = None
    resource_ref: Optional[str] = None
    parameter_name: Optional[str] = None
    evidence_id: Optional[str] = None
    finding_id: Optional[str] = None
    data_origin: Optional[str] = None
    simulated: Optional[bool] = None
    payload: Dict[str, Any] = Field(default_factory=dict)


class SystemStatus(BaseModel):
    api: str = "healthy"
    timestamp_utc: str = ""
    range: RangeStatus
    run: RunStatus
    agent: AgentStatus
    safety: SafetyStatus
    evidence: EvidenceStatus
    pipeline: PipelineStatus


class EvidenceItem(BaseModel):
    evidence_id: str
    run_id: str
    artifact_type: str
    path: str
    sha256: str
    size_bytes: int = 0
    verified: bool = False
    created_at_utc: str = ""
    observed_state: str = ""
    expected_state: str = ""


class EvidenceListResponse(BaseModel):
    run_id: str
    evidence_count: int
    verified_count: int
    integrity_status: str
    items: List[EvidenceItem] = Field(default_factory=list)


class EvidenceDetailResponse(BaseModel):
    evidence_id: str
    run_id: str
    artifact_type: str
    path: str
    sha256: str
    verified: bool
    created_at_utc: str
    size_bytes: int
    record: Dict[str, Any] = Field(default_factory=dict)
    content: Any = None


class FindingItem(BaseModel):
    finding_id: str
    run_id: str
    category: str
    severity: str  # INFO, LOW, MEDIUM, HIGH, CRITICAL
    title: str
    detail: str
    evidence_refs: List[str] = Field(default_factory=list)
    evidence_ids: List[str] = Field(default_factory=list)
    confidence: float = 1.0
    timestamp_utc: str = ""
    classification: str = "OBSERVATION"
    verification_action: str = ""
    tool: str = ""
    resource_ref: str = ""
    input_ref: str = ""
    limitations: List[str] = Field(default_factory=list)
    agent_id: Optional[str] = None
    step_id: Optional[str] = None
    tool_call_id: Optional[str] = None
    event_seq: Optional[int] = None


SECURITY_FINDING_CLASSES = frozenset({"CANDIDATE", "SIGNAL", "VERIFIED_IN_LAB", "IMPACT_PROVEN"})


class FindingsListResponse(BaseModel):
    run_id: str
    findings_count: int
    items: List[FindingItem] = Field(default_factory=list)


class FindingStateItem(BaseModel):
    finding_id: str
    state: str = "OPEN"
    updated_at_utc: Optional[str] = None


class FindingStatesResponse(BaseModel):
    run_id: str
    items: List[FindingStateItem] = Field(default_factory=list)


class VerificationSessionResponse(BaseModel):
    """One opened verification session. Nothing has run yet."""

    run_id: str
    finding_id: str
    session_id: str
    state: str = "VERIFYING"
    approval: str = "PENDING"
    budget: Dict[str, int] = Field(default_factory=dict)
    plan_schema: str
    required_fields: List[str] = Field(default_factory=list)
    created_at_utc: str
    ledger_entry_sha256: str


class AssistantToolCall(BaseModel):
    tool: str
    arguments: Dict[str, str] = Field(default_factory=dict)


class AssistantSessionResponse(BaseModel):
    session_id: str
    mode: str
    created_at_utc: str


class AssistantChatResponse(BaseModel):
    session_id: str
    mode: str
    run_id: Optional[str] = None
    answer: str
    citations: List[str] = Field(default_factory=list)
    grounded: bool = False
    withheld: bool = False
    tool_calls: List[AssistantToolCall] = Field(default_factory=list)
    model: Optional[str] = None
    requested_model: Optional[str] = None
    usage: Dict[str, int] = Field(default_factory=dict)


class AssistantTurn(BaseModel):
    utc: str
    question: str
    run_id: Optional[str] = None
    answer: str
    citations: List[str] = Field(default_factory=list)
    grounded: bool = False
    withheld: bool = False
    tool_calls: List[AssistantToolCall] = Field(default_factory=list)
    model: Optional[str] = None


class AssistantTranscriptResponse(BaseModel):
    session_id: str
    mode: str
    created_at_utc: str
    turns: List[AssistantTurn] = Field(default_factory=list)


class ExploitChatResponse(BaseModel):
    session_id: str
    answer: str
    elapsed_ms: int
    model: Optional[str] = None
    context: Optional[Dict[str, Any]] = None


class ExploitContextResponse(BaseModel):
    context: Optional[Dict[str, Any]] = None


class ExploitTurn(BaseModel):
    utc: Optional[str] = None
    question: str
    answer: str
    elapsed_ms: int = 0
    model: Optional[str] = None


class ExploitTranscriptResponse(BaseModel):
    session_id: str
    mode: str
    created_at_utc: str
    turns: List[ExploitTurn] = Field(default_factory=list)


class RunSummaryResponse(BaseModel):
    run_id: str
    status: str
    mode: str
    planner: str
    target: str
    scenario: str
    data_origin: Optional[DataOrigin] = None
    simulated: Optional[bool] = None
    started_at_utc: Optional[str] = None
    ended_at_utc: Optional[str] = None
    stop_reason: Optional[str] = None
    decisions_count: Optional[int] = None
    approved_actions: Optional[int] = None
    denied_actions: Optional[int] = None
    network_dispatches: Optional[int] = None
    evidence_count: Optional[int] = None
    verified_count: Optional[int] = None
    integrity_status: str = "NOT_STARTED"
    facts_count: Optional[int] = None
    findings_count: Optional[int] = None


class ChatResponse(BaseModel):
    """Read-only, evidence-grounded answer for one recorded run."""

    run_id: str
    answer: str
    citations: List[str] = Field(default_factory=list)
    grounded: bool = False
    withheld: bool = False
    withhold_reason: Optional[str] = None
    read_only: bool = True
    provider_mode: str = "LIVE_PROVIDER"
    model: Optional[str] = None
    requested_model: Optional[str] = None
    usage: Dict[str, int] = Field(default_factory=dict)
    context: Dict[str, int] = Field(default_factory=dict)


class PlannerVerificationStatus(str, Enum):
    UNKNOWN = "UNKNOWN"
    LLM_PROVIDER_RECORDED = "LLM_PROVIDER_RECORDED"
    RULE_EXECUTED = "RULE_EXECUTED"
    LLM_PROVIDER_EXECUTED = "LLM_PROVIDER_EXECUTED"
    LLM_FALLBACK_TO_RULE = "LLM_FALLBACK_TO_RULE"
    LLM_PROVIDER_NOT_AVAILABLE = "LLM_PROVIDER_NOT_AVAILABLE"
    HYBRID_NOT_IMPLEMENTED = "HYBRID_NOT_IMPLEMENTED"


class RunHistoryItem(BaseModel):
    run_id: str
    created_at_utc: Optional[str] = None
    started_at_utc: Optional[str] = None
    ended_at_utc: Optional[str] = None
    duration_ms: Optional[int] = None
    scenario: str = "UNKNOWN"
    target_id: str = "UNKNOWN"
    planner_requested: str = "UNKNOWN"
    planner_actual: str = "UNKNOWN"
    planner_verification: str = "UNKNOWN"
    provider: Optional[str] = None
    model: Optional[str] = None
    control_mode: str = "UNKNOWN"
    fallback_reason: Optional[str] = None
    state: str = "INCOMPLETE"
    outcome: str = "INCOMPLETE"
    stop_reason: Optional[str] = None
    iterations: Optional[int] = None
    proposals: Optional[int] = None
    permits: Optional[int] = None
    denials: Optional[int] = None
    network_dispatches: Optional[int] = None
    observations: Optional[int] = None
    evidence_count: Optional[int] = 0
    verified_evidence_count: Optional[int] = None
    evidence_integrity: str = "NOT_VERIFIED"
    integrity_scope: str = "RECORD_HASHES_AND_REFERENCES"
    findings_count: Optional[int] = None
    pause_count: Optional[int] = None
    operator_approvals: Optional[int] = None
    operator_rejections: Optional[int] = None
    data_origin: Optional[DataOrigin] = None
    simulated: Optional[bool] = None


class RunHistoryResponse(BaseModel):
    runs: List[RunHistoryItem] = Field(default_factory=list)
    total_count: int = 0


class TimelineEventItem(BaseModel):
    step_index: int
    event_id: str
    run_id: str
    type: str
    timestamp_utc: str
    seq: Optional[int] = None
    phase: Optional[str] = None
    iteration: Optional[int] = None
    agent_id: Optional[str] = None
    step_id: Optional[str] = None
    tool_call_id: Optional[str] = None
    attempt: Optional[int] = None
    action_id: Optional[str] = None
    evidence_id: Optional[str] = None
    finding_id: Optional[str] = None
    level: str = "INFO"
    title: str = ""
    description: str = ""
    payload: Dict[str, Any] = Field(default_factory=dict)


class RunTimelineResponse(BaseModel):
    run_id: str
    events: List[TimelineEventItem] = Field(default_factory=list)


class AgentExecutionNode(BaseModel):
    agent_id: str
    name: str
    role: str
    kind: Literal["orchestrator", "planner", "scanner", "workflow", "verifier", "recon"] = "orchestrator"
    state: str = "NOT_RUN"
    is_planned: bool = True
    is_executed: bool = False
    current_step_id: Optional[str] = None
    current_action: Optional[str] = None
    started_at_utc: Optional[str] = None
    ended_at_utc: Optional[str] = None
    duration_ms: Optional[int] = None
    tool_call_ids: List[str] = Field(default_factory=list)
    step_ids: List[str] = Field(default_factory=list)
    error: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class CandidateDecisionOption(BaseModel):
    action_id: str
    target_id: Optional[str] = None
    disposition: Literal["SELECTED", "REJECTED_BY_POLICY", "REJECTED_BY_PRECONDITION", "NOT_SELECTED"]
    filter_reason_code: Optional[str] = None


class StepDecisionRecord(BaseModel):
    step_id: str
    iteration: int = Field(ge=0)
    decision_origin: str
    action_id: str
    target_id: Optional[str] = None
    reason_code: str
    confidence: Optional[float] = Field(default=None, ge=0, le=1)
    latency_ms: Optional[float] = Field(default=None, ge=0, allow_inf_nan=False)
    observed_summary: Optional[str] = None
    candidates: List[CandidateDecisionOption] = Field(default_factory=list)
    input_evidence_ids: List[str] = Field(default_factory=list)
    llm_rationale: Optional[str] = Field(default=None, max_length=512)
    state_fingerprint: Optional[str] = None


class ReviewVerdictRecord(BaseModel):
    review_id: str
    step_id: str
    finding_id: Optional[str] = None
    executor_claim: str
    reviewer_verdict: str
    verdict_delta: Literal["UNCHANGED", "WEAKENED", "REJECTED"]
    rule_id: str
    rule_summary: Optional[str] = None
    guard_inputs: Dict[str, bool | int | float | str | None] = Field(default_factory=dict)
    evidence_ids: List[str] = Field(default_factory=list)
    evaluated_at_utc: Optional[str] = None


class ExecutionStepNode(BaseModel):
    step_id: str
    decision: Optional[StepDecisionRecord] = None
    review_id: Optional[str] = None
    iteration: Optional[int] = None
    agent_id: str = "autonomous-runner"
    phase: Optional[str] = None
    action_id: Optional[str] = None
    title: str = ""
    state: str = "PENDING"
    is_planned: bool = True
    is_executed: bool = False
    attempt: int = 1
    depends_on: List[str] = Field(default_factory=list)
    waiting_for: Optional[str] = None
    hypothesis_id: Optional[str] = None
    resource_ref: Optional[str] = None
    parameter_name: Optional[str] = None
    safety_decision: Optional[str] = None
    safety_reason: Optional[str] = None
    outcome: Optional[str] = None
    started_at_utc: Optional[str] = None
    ended_at_utc: Optional[str] = None
    updated_at_utc: Optional[str] = None
    duration_ms: Optional[int] = None
    tool_call_ids: List[str] = Field(default_factory=list)
    evidence_ids: List[str] = Field(default_factory=list)
    finding_ids: List[str] = Field(default_factory=list)
    error: Optional[str] = None


class ToolCallRecord(BaseModel):
    tool_call_id: str
    tool_name: str
    tool_category: Literal["nuclei", "zap", "verifier", "recon", "workflow", "llm", "scanner"] = "scanner"
    attempt: int = 1
    previous_tool_call_id: Optional[str] = None
    agent_id: str
    step_id: Optional[str] = None
    parent_step_id: Optional[str] = None
    action_id: Optional[str] = None
    target: Optional[str] = None
    config: Dict[str, Any] = Field(default_factory=dict)
    stage: Optional[str] = None
    stages_completed: List[str] = Field(default_factory=list)
    last_activity: Optional[str] = None
    started_at_utc: Optional[str] = None
    ended_at_utc: Optional[str] = None
    updated_at_utc: Optional[str] = None
    duration_ms: Optional[int] = None
    state: str = "PENDING"
    is_planned: bool = True
    is_executed: bool = False
    error: Optional[str] = None
    metrics: Dict[str, Any] = Field(default_factory=dict)
    tool_details: Dict[str, Any] = Field(default_factory=dict)
    evidence_ids: List[str] = Field(default_factory=list)
    finding_ids: List[str] = Field(default_factory=list)


class ExecutionEdge(BaseModel):
    edge_id: str
    source: str
    target: str
    kind: Literal["delegate", "invoke_tool", "depends_on", "produces_evidence", "emits_finding"]
    label: str = ""
    state: str = "IDLE"
    active: bool = False
    step_id: Optional[str] = None
    tool_call_id: Optional[str] = None


class RunExecutionResponse(BaseModel):
    run_id: str
    goal: str = ""
    state: str = "IDLE"
    mode: str = "UNKNOWN"
    control_mode: str = "UNKNOWN"
    execution_scope: str = "combined"
    target_id: str = "UNKNOWN"
    data_origin: Optional[DataOrigin] = None
    simulated: Optional[bool] = None
    started_at_utc: Optional[str] = None
    ended_at_utc: Optional[str] = None
    duration_ms: Optional[int] = None
    agents: List[AgentExecutionNode] = Field(default_factory=list)
    steps: List[ExecutionStepNode] = Field(default_factory=list)
    reviews: List[ReviewVerdictRecord] = Field(default_factory=list)
    tool_calls: List[ToolCallRecord] = Field(default_factory=list)
    edges: List[ExecutionEdge] = Field(default_factory=list)
    planned_scope: Dict[str, Any] = Field(default_factory=dict)
    summary: Dict[str, Any] = Field(default_factory=dict)


class RunLogEntry(BaseModel):
    seq: int
    event_id: str
    run_id: str
    type: str
    level: Literal["INFO", "WARN", "ERROR", "SECURITY"] = "INFO"
    timestamp_utc: str = ""
    phase: Optional[str] = None
    iteration: Optional[int] = None
    agent_id: Optional[str] = None
    step_id: Optional[str] = None
    tool_call_id: Optional[str] = None
    tool_name: Optional[str] = None
    attempt: Optional[int] = None
    action_id: Optional[str] = None
    hypothesis_id: Optional[str] = None
    evidence_id: Optional[str] = None
    finding_id: Optional[str] = None
    data_origin: Optional[str] = None
    simulated: Optional[bool] = None
    summary: str = ""
    details: Dict[str, Any] = Field(default_factory=dict)


class RunLogsResponse(BaseModel):
    run_id: str
    total_count: int = 0
    returned_count: int = 0
    last_seq: int = 0
    items: List[RunLogEntry] = Field(default_factory=list)


class ComparisonMetric(BaseModel):
    metric: str
    label: str
    run_a_value: Any
    run_b_value: Any
    delta: Optional[Any] = None
    unit: Optional[str] = None


class ActionSequenceItem(BaseModel):
    iteration: int
    action_id: str
    target_id: Optional[str] = None
    safety_decision: str
    dispatched: Optional[bool] = None
    outcome: Optional[str] = None
    resource_ref: Optional[str] = None
    parameter_name: Optional[str] = None
    reason: Optional[str] = None


class RunComparisonResponse(BaseModel):
    run_a: RunHistoryItem
    run_b: RunHistoryItem
    metrics: List[ComparisonMetric] = Field(default_factory=list)
    action_sequence_a: List[ActionSequenceItem] = Field(default_factory=list)
    action_sequence_b: List[ActionSequenceItem] = Field(default_factory=list)
    findings_overlap: Dict[str, Any] = Field(default_factory=dict)
    safety_diff: Dict[str, Any] = Field(default_factory=dict)
    summary_verdict: str = ""
    comparison_kind: str = "DESCRIPTIVE_ONLY"
    comparability_reasons: List[str] = Field(default_factory=list)


class TargetConfigRequest(BaseModel):
    target_id: str = "lab-ecommerce"
    origin: str = "http://127.0.0.1:18088"
