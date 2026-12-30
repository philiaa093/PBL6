"""Autonomous Closed-Loop Runner for Isolated Cyber-Range AI Attack Planning.

Implements the canonical closed control loop:
  OBSERVATION
  -> STATE (StateManager / PlannerStateAdapter)
  -> AI PLANNER (ObservedStatePlanner: RULE / LLM / MOCK)
  -> PROPOSAL (plan.schema.json validated)
  -> SAFETY GATE (CentralizedSafetyGate evaluation: target, action, budget, approval, kill switch)
  -> EXECUTOR (bounded execution strictly through gate / zero direct transport)
  -> NEW OBSERVATION (normalized via ObservationNormalizer)
  -> STATE UPDATE (applied to StateManager)
  -> AI REPLAN
  -> ...
  -> STOP (bounded clean termination)

Key Safety Invariants:
  - ZERO DIRECT HTTP TRANSPORT: runner contains no http.client, urllib, socket, or requests network clients.
  - All target network I/O flows exclusively through CentralizedSafetyGate.
  - Fail-closed evidence persistence: pre-dispatch intent and post-dispatch result; halting on recorder failure.
  - No preset route assumptions, no ground-truth leak, no arbitrary shell/URL/target.
  - Mode provenance transparently preserved (RULE, LLM, LLM_MOCK, fallback reasons).
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import threading
import time
import urllib.parse
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from agent.memory.state.state_manager import StateManager
from agent.perception.normalizers.observation_normalizer import ObservationNormalizer
from runtime.lab.capability_registry import (
    CAPABILITY_SPECS,
    CapabilityExecutionResult,
    CapabilityRegistry,
    VerificationFinding,
    ACTION_EXECUTION_DETAILS,
    set_tool_progress_callback,
    reset_tool_progress_callback,
)
from runtime.lab.coverage_ledger import CoverageLedger, payload_fingerprint
from runtime.discovery.discovery_engine import (
    DiscoveryRunResult,
    InventoryStore,
    ObservationDrivenDiscovery,
)
from runtime.safety.discovery_gate import (
    ApprovalToken,
    CentralizedSafetyGate,
    DiscoveryRequest,
    DispatchResponse,
    load_canonical_action_allowlist,
    load_canonical_target_allowlist,
)
from runtime.evidence.discovery_recorder import (
    BODY_SNIPPET_OMITTED,
    DurableEvidenceRecorder,
    EvidenceFailure,
    _SENSITIVE_HEADER_NAMES,
    _SENSITIVE_PARAM_NAMES,
    bounded_snippet,
    redact_secrets,
)
from runtime.planners.observed_planner import (
    ACTION_CATALOG,
    ENTERPRISE_ACTION_CATALOG,
    PLANNABLE_ACTIONS,
    ObservedStatePlanner,
    PlannerResult,
    ProviderConfig,
)
from runtime.planners.web_planning_context import (
    completion_blocker, candidate_key, candidate_blocker, path_like_evidence, TEST_ACTIONS,
    POST_FORM_UNREFRESHABLE, unrefreshable_post_endpoints,
)

_POST_FORM_UNREFRESHABLE_REASONS = (
    "Observed POST form could not be refreshed safely",
    "Observed POST form changed before verification",
)

RUNNER_ACTION_CATALOG = {
    **ACTION_CATALOG,
    **ENTERPRISE_ACTION_CATALOG,
    "ACTION-LOGIC-001": {"name": "TEST_BUSINESS_LOGIC", "class": "WEB_TEST"},
    "ACTION-PROBE-001": {"name": "IMPACT_PROBE", "class": "WEB_TEST"},
}

# After a surface reports COVERAGE_FAMILY_EXHAUSTED it stays closed for this
# many iterations so the planner must pick another observed surface.
SURFACE_COOLDOWN_ROUNDS = 4


def canonical_surface(resource_ref: str, parameter_name: str) -> tuple[str, str]:
    """Collapse the planner's combined ``path|param`` form into one surface key.

    The model sometimes emits ``/rest/products/search|q`` as resource_ref with
    ``q`` (or the same combined string) as parameter. Treating that as a second
    surface would let a cooled-down endpoint be re-probed under another name.
    """
    endpoint = str(resource_ref or "")
    parameter = str(parameter_name or "")
    if "|" in endpoint:
        base, _, suffix = endpoint.partition("|")
        endpoint = base
        if not parameter or parameter == str(resource_ref or ""):
            parameter = suffix
    if "|" in parameter:
        parameter = parameter.rsplit("|", 1)[-1]
    return endpoint, parameter
from runtime.planners.planner_adapter import (
    PlannerStateAdapter,
)
from runtime.planners.planner_interface import project_visible_targets
from runtime.analysis.plan_integrity import check_subgoal_traceability, classify_kept_plan
from runtime.analysis.app_model import build_app_model
from scripts.validation.validate_scaffold import ROOT
from shared.schema_validation import validate_shape


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


_NUMERIC_USAGE_KEYS = frozenset({
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "input_tokens",
    "output_tokens",
    "max_tokens",
    "cached_tokens",
    "reasoning_tokens",
})
_AUTH_SCHEME_PATTERN = re.compile(r"(?i)\b(Authorization\s*:\s*(?:Bearer|Basic|Token|ApiKey)\s+)([^\s,;\"']+)")
_COOKIE_HEADER_PATTERN = re.compile(r"(?i)\b((?:Set-)?Cookie\s*:\s*)([^\r\n]+)")
_SK_TOKEN_PATTERN = re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b")
_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_\-=]{10,}\.[A-Za-z0-9_\-\.=]+")
_EXTRA_QUERY_SECRET_PATTERN = re.compile(
    r"(?i)([\?&](?:access_token|refresh_token|jwt|apikey|api_key|token|session|csrf_token|_csrf|authenticity_token|password|passwd|secret|key|auth|authorization|credentials?)=)([^&\s]+)"
)
_EXTRA_INLINE_SECRET_PATTERN = re.compile(
    r"(?i)\b(access_token|refresh_token|jwt|apikey|authenticity_token|authorization)=([^\s,;\"'&]+)"
)


def _redact_event_payload(obj: Any) -> Any:
    """Redact secrets while preserving integer LLM token usage counters."""
    if isinstance(obj, dict):
        redacted: dict[str, Any] = {}
        for k, v in obj.items():
            k_lower = str(k).lower().strip()
            if k_lower == "body_snippet":
                redacted[k] = bounded_snippet(v)["snippet"] if isinstance(v, str) else BODY_SNIPPET_OMITTED
            elif k_lower in _NUMERIC_USAGE_KEYS and type(v) in (int, float) and v >= 0:
                redacted[k] = v
            elif k_lower in _SENSITIVE_PARAM_NAMES or k_lower in _SENSITIVE_HEADER_NAMES:
                redacted[k] = "[REDACTED]"
            elif any(
                s in k_lower for s in (
                    "password", "secret", "token", "session", "csrf",
                    "credential", "passwd", "api_key", "apikey", "authorization",
                    "cookie", "jwt",
                )
            ):
                redacted[k] = "[REDACTED]"
            else:
                redacted[k] = _redact_event_payload(v)
        return redacted
    if isinstance(obj, list):
        return [_redact_event_payload(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_redact_event_payload(item) for item in obj)
    if isinstance(obj, set):
        return {_redact_event_payload(item) for item in obj}
    if isinstance(obj, str):
        s = _AUTH_SCHEME_PATTERN.sub(r"\1[REDACTED]", obj)
        s = _COOKIE_HEADER_PATTERN.sub(r"\1[REDACTED]", s)
        s = _SK_TOKEN_PATTERN.sub("[REDACTED]", s)
        s = _JWT_PATTERN.sub("[REDACTED]", s)
        s = _EXTRA_QUERY_SECRET_PATTERN.sub(r"\1[REDACTED]", s)
        s = _EXTRA_INLINE_SECRET_PATTERN.sub(r"\1=[REDACTED]", s)
        return redact_secrets(s)
    return redact_secrets(obj)


def _canonical_resource_key(value: Any) -> str:
    """Path-only key used to compare scheduling identity across resource forms."""
    text = str(value or "").strip()
    if not text:
        return ""
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme or parsed.netloc:
        text = parsed.path or "/"
    text = text.split("#", 1)[0].split("?", 1)[0]
    return text or "/"


_ACTION_SCOPED_DENIALS = frozenset({
    # Denials about the action or the run, not about this specific candidate.
    "BUDGET_EXHAUSTED", "MISSING_APPROVAL", "KILL_SWITCH_ACTIVE", "RECORDER_NOT_READY",
    "LAB_MODE_DISABLED", "OPERATOR_REJECTED", "SCANNER_NOT_SELECTED",
    "SCANNER_ALREADY_EXECUTED", "APPROVAL_ACTION_MISMATCH", "APPROVAL_TARGET_MISMATCH",
    "APPROVAL_REVOKED", "APPROVAL_EXPIRED", "APPROVAL_NOT_YET_VALID",
    "TARGET_NOT_ALLOWLISTED", "UNKNOWN_ACTION_ID", "ACTION_NOT_ALLOWLISTED",
})


def _normalized_denial_code(reason: str) -> str:
    """Strip the wrapper and the identity suffix the runner appends to codes."""
    text = str(reason or "").strip()
    prefix = "SAFETY_DENIED_AFTER_APPROVAL:"
    if text.startswith(prefix):
        text = text[len(prefix):].strip()
    text = text.split(":", 1)[0]
    # Codes are emitted as CODE_<suffix>, e.g. TARGET_NOT_ALLOWLISTED_lab-x or
    # ACTION_NOT_ALLOWLISTED_ACTION-WEB-001.
    for marker in ("_ACTION-", "_lab-", "_MANUAL", "_OTHER"):
        if marker in text:
            text = text.split(marker, 1)[0]
    return text


def _is_action_scoped_denial(reason: str) -> bool:
    """Exact-match known run-level codes; unknown codes stay candidate-scoped.

    Candidate-scoped denials are still bounded because every denial is counted
    in the run-owned candidate attempts, so an unknown code cannot loop forever.
    """
    return _normalized_denial_code(reason) in _ACTION_SCOPED_DENIALS


@dataclass
class DecisionTrace:
    """Detailed immutable trace of a single decision iteration in the autonomous loop."""
    iteration: int
    decision_id: str
    timestamp_utc: str
    state_fingerprint: str
    planner_requested_mode: str
    planner_actual_mode: str
    proposal: dict[str, Any]
    safety_decision: str  # "APPROVED", "DENIED"
    safety_reason: str
    dispatched: bool
    intent_evidence_id: str | None
    result_evidence_id: str | None
    observation_ids: list[str]
    new_facts_count: int
    outcome: str  # "SUCCESS", "FAILURE", "DENIED", "HALT", "STOP"
    step_id: str | None = None
    agent_id: str = "autonomous-runner"
    attempt: int = 1
    tool_call_ids: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    started_at_utc: str | None = None
    ended_at_utc: str | None = None
    duration_ms: int | None = None
    decision_origin: str | None = None
    provider_kind: str | None = None
    provider_response_id: str | None = None
    prompt_sha256: str | None = None
    response_sha256: str | None = None
    model: str | None = None
    provider_latency_ms: float | None = None
    tokens: dict[str, Any] | None = None
    tool_assessment: list[dict[str, Any]] | None = None
    plan_version: int | None = None


@dataclass
class AutonomousRunReport:
    """Comprehensive final report of the autonomous run."""
    run_id: str
    target_id: str
    requested_planner_mode: str
    actual_planner_mode: str
    provider: str
    model: str
    decisions_count: int
    approved_actions_count: int
    denied_actions_count: int
    network_dispatch_count: int
    unsafe_dispatch_count: int
    observations_added_count: int
    stop_reason: str
    traces: list[DecisionTrace]
    final_state: dict[str, Any]
    evidence_refs: list[str]
    findings: list[dict[str, Any]] = field(default_factory=list)
    active_verifications_count: int = 0
    control_mode: str = "AUTONOMOUS"
    pause_count: int = 0
    operator_approvals_count: int = 0
    operator_rejections_count: int = 0
    plan_versions_count: int = 0
    ac02_orphan_subgoals: list[str] = field(default_factory=list)
    kept_plan_counts: dict[str, int] = field(default_factory=dict)
    hypothesis_evidence_count: int = 0


def _provenance_trace_fields(provenance: dict[str, Any]) -> dict[str, Any]:
    """Map planner provenance onto trace fields. Missing values stay None."""
    usage = provenance.get("usage")
    return {
        "decision_origin": provenance.get("decision_origin"),
        "provider_kind": provenance.get("provider_kind"),
        "provider_response_id": provenance.get("provider_response_id"),
        "prompt_sha256": provenance.get("request_sha256") or provenance.get("prompt_sha256"),
        "response_sha256": provenance.get("response_sha256"),
        "model": provenance.get("model_returned") or provenance.get("model"),
        "provider_latency_ms": provenance.get("latency_ms"),
        "tokens": usage if isinstance(usage, dict) else None,
    }


def _enrich_trace(
    trace: "DecisionTrace",
    provenance: dict[str, Any],
    proposal: dict[str, Any] | None = None,
    plan_version: int | None = None,
) -> "DecisionTrace":
    for key, value in _provenance_trace_fields(provenance).items():
        setattr(trace, key, value)
    if proposal is not None:
        assessment = proposal.get("tool_assessment")
        trace.tool_assessment = assessment if isinstance(assessment, list) else None
    if plan_version is not None:
        trace.plan_version = plan_version
    return trace


class AutonomousRunner:
    """Safe, closed-loop autonomous runner driving observation -> state -> plan -> gate -> execute -> replan."""

    def __init__(
        self,
        target_id: str,
        gate: CentralizedSafetyGate,
        recorder: DurableEvidenceRecorder,
        approval: ApprovalToken | None,
        run_id: str | None = None,
        objective_id: str = "OBJ-AUTONOMOUS-001",
        requested_planner_mode: str = "RULE",
        planner_fallback_allowed: bool = True,
        planner_provider_callable: Callable[[str, str], str | None] | None = None,
        max_decisions: int = 10,
        max_no_progress_cycles: int = 3,
        max_repeated_state: int = 3,
        seed_path: str = "/",
        event_hook: Callable[[dict[str, Any]], None] | None = None,
        control_mode: str = "AUTONOMOUS",
        planner_provider_config: ProviderConfig | None = None,
        external_scanners: tuple[str, ...] = (),
        emit_run_started: bool = True,
        probe_family: str | None = None,
        planner_timeout: float = 60.0,
        harness_adapter: Any | None = None,
    ) -> None:
        self.target_id = target_id
        self.gate = gate
        self.recorder = recorder
        self.approval = approval
        self.run_id = run_id or recorder.run_id
        self.objective_id = objective_id
        self.probe_family = probe_family
        self.planner_timeout = planner_timeout
        self.harness_adapter = harness_adapter
        self.requested_planner_mode = requested_planner_mode.upper().strip()
        self.planner_fallback_allowed = planner_fallback_allowed
        self.planner_provider_callable = planner_provider_callable
        self.max_decisions = max_decisions
        self.max_no_progress_cycles = max_no_progress_cycles
        self.max_repeated_state = max_repeated_state
        self.seed_path = seed_path
        self.event_hook = event_hook
        self.control_mode = control_mode.upper().strip()
        self._emit_run_started = emit_run_started
        self._current_iteration: int | None = None
        self._current_step_id: str | None = None
        self._current_step_tool_call_ids: list[str] = []
        self._current_step_evidence_ids: list[str] = []
        self._current_step_finding_ids: list[str] = []
        self._last_finding_index: int = 0
        self._last_capability_result = None
        self._active_llm_call_id: str | None = None
        self._active_llm_attempt: int = 1
        self._active_llm_started_utc: str | None = None
        self._active_llm_meta: dict[str, Any] = {}

        # Orchestration state & cooperative synchronization primitives
        self.lifecycle_state = "IDLE"
        self._pause_requested = threading.Event()
        self._is_paused = threading.Event()
        self._resume_requested = threading.Event()
        self._stop_requested = threading.Event()
        self._approval_event = threading.Event()
        self._pending_proposal: dict[str, Any] | None = None
        self._pending_provenance: dict[str, Any] | None = None
        self._pending_iteration: int | None = None
        self._pending_state_fp: str | None = None
        self._pending_approval_decision: str | None = None
        self._pending_rejection_reason: str | None = None
        self._pause_count = 0
        self._operator_approvals = 0
        self._operator_rejections = 0

        # State management
        self.state_manager = StateManager(
            run_id=self.run_id,
            scenario_id="SCN-001",
            objective_id=self.objective_id,
            budget={
                "actions": self.gate.budget_tracker.max_requests,
                "requests": self.gate.budget_tracker.max_requests,
                "seconds": getattr(self.gate.budget_tracker, "max_duration_seconds", 3600.0),
            },
        )
        self.state_adapter = PlannerStateAdapter(self.state_manager)
        self.normalizer = ObservationNormalizer()

        # Zero-knowledge invariant: planner visibility is strictly discovery-driven
        # Safety gate knows full allowlist; planner starts with entry target seed only.
        self.visible_targets: set[str] = {self.target_id} if self.target_id else set()

        # Planner
        self.planner = ObservedStatePlanner(
            target_id=self.target_id,
            objective_id=self.objective_id,
            requested_mode=self.requested_planner_mode,
            fallback_allowed=self.planner_fallback_allowed,
            visible_targets=self.visible_targets,
            provider_callable=self.planner_provider_callable,
            provider_config=planner_provider_config,
            effective_actions={action for action in self.gate.effective_actions
                               if action.startswith("ACTION-END-") or
                               (self.approval is not None and self.approval.action_id in ("*", action))},
            event_hook=self._on_planner_event,
            probe_family=self.probe_family,
            provider_timeout=self.planner_timeout,
            harness_adapter=self.harness_adapter,
        )

        # Inventory & Trace tracking
        self.inventory = InventoryStore()
        self.traces: list[DecisionTrace] = []
        self.candidate_attempts: dict[tuple, dict[str, Any]] = {}
        self.evidence_refs: list[str] = []
        self.unsafe_dispatch_count = 0
        self.capability_registry = CapabilityRegistry()
        # Authenticated mutations are a separately approved fixed workflow, not planner proposals.
        self.planner.effective_actions.difference_update({
            "ACTION-AUTH-001", "ACTION-AUTH-002", "ACTION-FLOW-001", "ACTION-FLOW-002"})
        self.scanner_executor = None
        if external_scanners:
            from runtime.lab.external_scanners import ExternalScannerExecutor
            self.scanner_executor = ExternalScannerExecutor(
                external_scanners, cancelled=self._stop_requested.is_set, event_hook=self._emit_event)
            self.capability_registry.register("ACTION-SCAN-002", self.scanner_executor)
        else:
            self.planner.effective_actions.discard("ACTION-SCAN-002")
        self.findings: list[dict[str, Any]] = []
        self.coverage_ledger = CoverageLedger()
        self._coverage_duplicate_count = 0
        self._surface_cooldowns: dict[tuple[str, str, str], int] = {}
        self.active_verifications_count = 0
        # Progress counters are updated when a decision happens, not when its
        # trace is appended, so an executor exception cannot erase them.
        self.decisions_used = 0
        self.approved_decisions = 0
        self.denied_decisions = 0
        self.observed_facts_added = 0
        self.last_planner_provenance: dict[str, Any] = {}
        self.planner_feedback_counts: dict[str, int] = {}
        self.PLANNER_FEEDBACK_LIMIT = 2
        self.plan_versions: list[dict[str, Any]] = []
        self.plan_artifacts: list[str] = []
        self.current_plan_id: str | None = None
        self.current_plan_version: int = 0
        self.current_plan_content_signature: str | None = None
        self.last_plan_facts_digest: str | None = None
        self.kept_plan_counts: dict[str, int] = {
            "KEPT_VALID": 0, "KEPT_STALE": 0, "KEPT_UNKNOWN": 0,
        }
        self.ac02_orphan_subgoals: list[str] = []
        self.current_app_model: dict[str, Any] = {}
        self.hypothesis_evidence_count = 0

        # Load schemas for validation
        self._plan_schema = json.loads(
            (ROOT / "agent" / "planner" / "contracts" / "plan.schema.json").read_text(encoding="utf-8")
        )
        self._obs_schema = json.loads(
            (ROOT / "agent" / "planner" / "contracts" / "observation.schema.json").read_text(encoding="utf-8")
        )

    def _step_id_for(self, iteration: int | None) -> str | None:
        if type(iteration) is int and iteration >= 1:
            run_short = self.run_id.removeprefix("RUN-DASH-")[:8]
            return f"STEP-{run_short}-{iteration:03d}"
        return None

    def _on_planner_event(self, ev: dict[str, Any]) -> None:
        """Forward planner lifecycle events to the central event sink and emit normalized LLM tool calls."""
        ev_type = ev.get("type", "")
        payload = dict(ev.get("payload") or {})
        agent_id = ev.get("agent_id") or payload.get("agent_id") or "llm-planner"
        call_id = ev.get("tool_call_id") or payload.get("tool_call_id") or self._active_llm_call_id
        attempt = ev.get("attempt") or payload.get("attempt") or self._active_llm_attempt
        step_id = self._current_step_id
        iteration = self._current_iteration

        self._emit_event(
            ev_type,
            iteration=iteration,
            step_id=step_id,
            agent_id=agent_id,
            tool_call_id=call_id,
            attempt=attempt if ev_type != "PLANNER_OUTPUT_INVALID" else None,
            payload=payload,
        )

        if ev_type == "PLANNER_REQUEST_STARTED":
            call_id = call_id or f"CALL-{uuid.uuid4().hex[:12]}"
            self._active_llm_call_id = call_id
            self._active_llm_attempt = int(attempt or 1)
            self._active_llm_started_utc = payload.get("started_at_utc") or _utc_now_iso()
            self._active_llm_meta = {
                "model": payload.get("model"),
                "protocol": payload.get("protocol"),
                "prompt_chars": payload.get("prompt_chars"),
            }
            if call_id not in self._current_step_tool_call_ids:
                self._current_step_tool_call_ids.append(call_id)
            self._emit_event(
                "TOOL_CALL_STARTED",
                iteration=iteration,
                step_id=step_id,
                agent_id="llm-planner",
                tool_call_id=call_id,
                attempt=self._active_llm_attempt,
                payload={
                    "tool_call_id": call_id,
                    "tool_name": "llm_planner",
                    "tool_category": "llm",
                    "attempt": self._active_llm_attempt,
                    "agent_id": "llm-planner",
                    "step_id": step_id,
                    "target": self.target_id,
                    "config": {
                        "model": payload.get("model"),
                        "protocol": payload.get("protocol"),
                        "requested_mode": payload.get("requested_mode"),
                        "prompt_chars": payload.get("prompt_chars"),
                    },
                    "stage": "REQUESTING",
                    "stages_completed": [],
                    "last_activity": f"Calling LLM planner ({payload.get('model') or 'provider'})",
                    "started_at_utc": self._active_llm_started_utc,
                    "updated_at_utc": self._active_llm_started_utc,
                    "state": "RUNNING",
                    "progress_pct": None,
                },
            )
        elif ev_type == "PLANNER_REQUEST_RETRIED":
            prev_call_id = payload.get("previous_tool_call_id") or self._active_llm_call_id
            if prev_call_id and prev_call_id != call_id:
                self._emit_event(
                    "TOOL_CALL_FAILED",
                    iteration=iteration,
                    step_id=step_id,
                    agent_id="llm-planner",
                    tool_call_id=prev_call_id,
                    attempt=self._active_llm_attempt,
                    payload={
                        "tool_call_id": prev_call_id,
                        "tool_name": "llm_planner",
                        "tool_category": "llm",
                        "attempt": self._active_llm_attempt,
                        "agent_id": "llm-planner",
                        "step_id": step_id,
                        "stage": "RETRIED",
                        "last_activity": f"Retrying LLM request ({payload.get('reason') or 'retry'})",
                        "ended_at_utc": _utc_now_iso(),
                        "updated_at_utc": _utc_now_iso(),
                        "state": "RETRIED",
                        "error": payload.get("reason"),
                    },
                )
            new_call_id = call_id or f"CALL-{uuid.uuid4().hex[:12]}"
            new_attempt = int(payload.get("attempt") or payload.get("attempts") or (self._active_llm_attempt + 1))
            self._active_llm_call_id = new_call_id
            self._active_llm_attempt = new_attempt
            self._active_llm_started_utc = payload.get("started_at_utc") or _utc_now_iso()
            if new_call_id not in self._current_step_tool_call_ids:
                self._current_step_tool_call_ids.append(new_call_id)
            self._emit_event(
                "TOOL_CALL_STARTED",
                iteration=iteration,
                step_id=step_id,
                agent_id="llm-planner",
                tool_call_id=new_call_id,
                attempt=new_attempt,
                payload={
                    "tool_call_id": new_call_id,
                    "previous_tool_call_id": prev_call_id,
                    "tool_name": "llm_planner",
                    "tool_category": "llm",
                    "attempt": new_attempt,
                    "agent_id": "llm-planner",
                    "step_id": step_id,
                    "target": self.target_id,
                    "config": dict(self._active_llm_meta),
                    "stage": "RETRYING",
                    "last_activity": f"LLM planner retry attempt {new_attempt} ({payload.get('reason') or 'retry'})",
                    "started_at_utc": self._active_llm_started_utc,
                    "updated_at_utc": self._active_llm_started_utc,
                    "state": "RUNNING",
                    "progress_pct": None,
                },
            )
        elif ev_type == "PLANNER_RESPONSE_RECEIVED" and self._active_llm_call_id:
            self._active_llm_meta.update({
                "model": payload.get("model"),
                "latency_ms": payload.get("latency_ms"),
                "usage": payload.get("usage") or {},
                "provider_stage": payload.get("provider_stage"),
                "provider_attempts": payload.get("provider_attempts", self._active_llm_attempt),
            })
            self._emit_event(
                "TOOL_CALL_PROGRESS",
                iteration=iteration,
                step_id=step_id,
                agent_id="llm-planner",
                tool_call_id=self._active_llm_call_id,
                attempt=self._active_llm_attempt,
                payload={
                    "tool_call_id": self._active_llm_call_id,
                    "tool_name": "llm_planner",
                    "tool_category": "llm",
                    "attempt": self._active_llm_attempt,
                    "agent_id": "llm-planner",
                    "step_id": step_id,
                    "stage": "PARSING_OUTPUT",
                    "stages_completed": ["REQUESTING"],
                    "last_activity": f"Received LLM response from {payload.get('model') or 'provider'}",
                    "updated_at_utc": payload.get("ended_at_utc") or _utc_now_iso(),
                    "progress_pct": None,
                    "metrics": dict(payload.get("usage") or {}),
                },
            )
        elif ev_type in ("PLANNER_OUTPUT_INVALID", "PLANNER_FAILED") and self._active_llm_call_id:
            ended_utc = payload.get("ended_at_utc") or _utc_now_iso()
            err = payload.get("error") or ev_type
            self._emit_event(
                "TOOL_CALL_FAILED",
                iteration=iteration,
                step_id=step_id,
                agent_id="llm-planner",
                tool_call_id=self._active_llm_call_id,
                attempt=self._active_llm_attempt,
                payload={
                    "tool_call_id": self._active_llm_call_id,
                    "tool_name": "llm_planner",
                    "tool_category": "llm",
                    "attempt": self._active_llm_attempt,
                    "agent_id": "llm-planner",
                    "step_id": step_id,
                    "stage": "FAILED",
                    "last_activity": f"LLM planner failed: {err}",
                    "started_at_utc": self._active_llm_started_utc,
                    "ended_at_utc": ended_utc,
                    "updated_at_utc": ended_utc,
                    "duration_ms": payload.get("latency_ms") or self._active_llm_meta.get("latency_ms"),
                    "state": "FAILED",
                    "error": err,
                    "metrics": dict(payload.get("usage") or self._active_llm_meta.get("usage") or {}),
                    "tool_details": {
                        "model": payload.get("model") or self._active_llm_meta.get("model"),
                        "provider_stage": payload.get("provider_stage") or self._active_llm_meta.get("provider_stage"),
                        "provider_block_reason": payload.get("provider_block_reason"),
                        "provider_attempts": payload.get("provider_attempts", self._active_llm_attempt),
                        "usage": dict(payload.get("usage") or self._active_llm_meta.get("usage") or {}),
                    },
                },
            )
            self._active_llm_call_id = None

    def _with_run_budget(self, state: dict[str, Any], decisions_used: int) -> dict[str, Any]:
        """Project run-owned limits without changing the shared observation store.

        A decision is consumed when the planner returns a proposal, including a
        terminal or refused proposal. HTTP requests are counted by the gate, not
        by the number of observations produced by an action.
        """
        state = copy.deepcopy(state)
        state["candidate_attempts"] = copy.deepcopy(list(self.candidate_attempts.values()))
        budget = state.setdefault("remaining_budget", {})
        budget["actions"] = max(0, self.max_decisions - decisions_used)
        budget["requests"] = max(
            0, self.gate.budget_tracker.max_requests - self.gate.budget_tracker.requests_dispatched
        )
        return state

    def _coverage_scope(self, proposal: dict[str, Any], action_id: str,
                        resource_ref: Any, parameter_name: Any) -> dict[str, str]:
        args = proposal.get("arguments")
        args = args if isinstance(args, dict) else {}
        session_context = getattr(self.gate, "session_context", None)
        identity = getattr(session_context, "identity", None)
        session_id = getattr(session_context, "session_id", None)
        principal = (
            identity if isinstance(identity, str) and identity and identity != "anonymous"
            else (session_id or "anonymous")
        )
        if action_id == "ACTION-WEB-005":
            secondary = getattr(self.gate, "secondary_session_context", None)
            secondary_identity = getattr(secondary, "identity", None)
            if (isinstance(secondary_identity, str) and secondary_identity
                    and secondary_identity != "anonymous"):
                principal = secondary_identity
        endpoint, parameter = canonical_surface(str(resource_ref), str(parameter_name or ""))
        return {
            "endpoint": endpoint,
            "parameter": parameter,
            "method": str(args.get("method") or ""),
            "identity": str(principal),
            "family": str(args.get("intent_family") or action_id),
            "payload_fp": payload_fingerprint(args.get("payload")),
        }

    def _coverage_block_for(self, scope: dict[str, str], iteration: int) -> str | None:
        """Coverage gate plus the post-exhaustion surface cooldown.

        Once a surface reports ``COVERAGE_FAMILY_EXHAUSTED`` the same
        endpoint/parameter/family is refused for ``SURFACE_COOLDOWN_ROUNDS``
        iterations, even with a fresh payload, so the planner must pick another
        observed surface instead of replaying the closed one.
        """
        key = (scope["endpoint"], scope["parameter"], scope["family"])
        until = self._surface_cooldowns.get(key)
        if until is not None and iteration < until:
            return "SURFACE_IN_COOLDOWN"
        block = self.coverage_ledger.block_reason(**scope)
        if block == "COVERAGE_FAMILY_EXHAUSTED":
            self._surface_cooldowns[key] = iteration + SURFACE_COOLDOWN_ROUNDS
        return block

    def _probe_variants(self, proposal: dict[str, Any]) -> list[dict[str, Any]]:
        """Expand one probe decision into ordered single-payload proposals.

        The planner may batch same-family shapes in ``arguments.variants`` so a
        decision costs one model call instead of one per shape. Every variant is
        still executed through the same executor, ledger and detector.
        """
        args = proposal.get("arguments")
        args = args if isinstance(args, dict) else {}
        raw: list[Any] = [args.get("payload")]
        extra = args.get("variants")
        if isinstance(extra, list):
            raw.extend(extra)
        seen: set[str] = set()
        out: list[dict[str, Any]] = []
        for value in raw:
            if not isinstance(value, str):
                continue
            text = value.strip()
            if not text:
                continue
            fingerprint = payload_fingerprint(text)
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            sub = copy.deepcopy(proposal)
            sub_args = sub.setdefault("arguments", {})
            sub_args["payload"] = text
            sub_args.pop("variants", None)
            out.append(sub)
            if len(out) >= 10:
                break
        return out or [proposal]

    def _execute_probe_batch(self, variants: list[dict[str, Any]], executor: Any,
                             iteration: int) -> Any:
        """Run each variant once, with its own control, ledger row and evidence."""
        results: list[Any] = []
        for sub in variants:
            scope = self._coverage_scope(
                sub, "ACTION-PROBE-001",
                sub.get("resource_ref"), sub.get("parameter_name"))
            block = self._coverage_block_for(scope, iteration)
            if block:
                if block == "COVERAGE_DUPLICATE":
                    self._coverage_duplicate_count += 1
                self.coverage_ledger.record(**scope, outcome=block, executed=False)
                continue
            result = executor.execute(
                proposal=sub, gate=self.gate, recorder=self.recorder,
                run_id=self.run_id, target_id=self.target_id,
                inventory=self.inventory, approval=self.approval)
            results.append(result)
            details = result.details if isinstance(result.details, dict) else {}
            self.coverage_ledger.record(
                **scope,
                outcome=str(details.get("probe_outcome") or result.classification),
                executed=(result.outcome != "DENIED"
                          and details.get("probe_outcome") != "COVERAGE_DUPLICATE"))
        return self._merge_probe_results(results)

    def _merge_probe_results(self, results: list[Any]) -> Any:
        """Fold a batch into one result whose best classification leads."""
        if not results:
            return CapabilityExecutionResult(
                action_id="ACTION-PROBE-001", target_id=self.target_id,
                outcome="FAILURE", classification="INCONCLUSIVE",
                details={"reason": "BATCH: every variant was blocked before dispatch",
                         "classification": "INCONCLUSIVE",
                         "probe_outcome": "COVERAGE_FAMILY_EXHAUSTED"},
            )
        rank = {"IMPACT_PROVEN": 0, "VERIFIED_IN_LAB": 0, "SIGNAL": 1,
                "NEGATIVE": 2, "INCONCLUSIVE": 3, "REFUSED": 4}
        best = min(results, key=lambda r: rank.get(r.classification, 9))
        proven = sum(1 for r in results
                     if r.classification in ("IMPACT_PROVEN", "VERIFIED_IN_LAB"))
        outcomes = [(r.details or {}).get("probe_outcome") for r in results]
        return CapabilityExecutionResult(
            action_id="ACTION-PROBE-001", target_id=self.target_id,
            outcome="SUCCESS",
            classification=best.classification,
            findings=[f for r in results for f in r.findings],
            new_facts=[f for r in results for f in r.new_facts],
            network_dispatch_count=sum(r.network_dispatch_count or 0 for r in results),
            intent_evidence_id=best.intent_evidence_id,
            result_evidence_id=best.result_evidence_id,
            details={
                "reason": (f"BATCH: {len(results)} variants, {proven} proven; "
                           f"best={best.classification}"),
                "classification": best.classification,
                "probe_outcome": (
                    "SIGNAL" if best.classification in
                    ("IMPACT_PROVEN", "VERIFIED_IN_LAB", "SIGNAL")
                    else "TESTED_NEGATIVE" if best.classification == "NEGATIVE"
                    else "INCONCLUSIVE"),
                "variants": outcomes,
            },
            started_at_utc=results[0].started_at_utc,
            ended_at_utc=results[-1].ended_at_utc,
            duration_ms=sum(r.duration_ms or 0 for r in results),
            evidence_ids=[e for r in results for e in (r.evidence_ids or [])],
            probes=[p for r in results for p in (r.probes or [])],
        )

    def _merge_discovered_inventory(self, discovered: InventoryStore) -> None:
        """Merge recon results without replacing session-owned forms.

        Replacing the inventory dropped the seed's CSRF/session contract, so a
        later probe was refused as SESSION_MISMATCH. Existing items keep their
        forms; discovered items and forms are appended.
        """
        for item in getattr(discovered, "items", {}).values():
            self.inventory.record_item(item)
        refusals = getattr(discovered, "refusals", None)
        if isinstance(refusals, list):
            self.inventory.refusals.extend(refusals)

    def _record_candidate_result(self, proposal, result, evidence_id, *, executed=True, reason=None):
        key = candidate_key(proposal)
        previous = self.candidate_attempts.get(key, {})
        # Preserve an existing terminal scheduling reason when a non-executing
        # review update records the same candidate with no override reason.
        block_reason = previous.get("retry_block_reason") if (reason is None and not executed) else reason
        self.candidate_attempts[key] = dict(
            zip(("target_id", "action_id", "method", "resource_ref", "parameter_name"), key),
            attempts=previous.get("attempts", 0) + int(executed),
            result=result, result_evidence_id=evidence_id,
            retry_block_reason=block_reason,
        )

    def _review_verification_artifact(self, proposal, cap_res, iteration):
        """Re-apply evidence rules to the claim the executor just made.

        Decision-layer only. Returns the review payload, or None when the action
        has no supported family, no artifact, or an unreadable payload.
        """
        from runtime.analysis.review_families import check_for
        from runtime.analysis.review_loop import build, build_observation, load_payload

        action_id = str(proposal.get("action_id", ""))
        evidence_id = cap_res.result_evidence_id
        if not isinstance(evidence_id, str) or not evidence_id:
            return None
        record = next((row for row in self.recorder.artifacts
                       if row.get("evidence_id") == evidence_id), None)
        if not isinstance(record, dict):
            return None
        artifact = load_payload(record, self.recorder.directory)
        if artifact is None:
            return None
        # The free-form probe carries its check family in the artifact, so the
        # payload must be loaded before the family gate is applied.
        if check_for(action_id, artifact) is None:
            return None
        try:
            review = build(self.run_id, artifact, evidence_id, record["created_at_utc"])
        except (KeyError, TypeError, ValueError):
            # A source that contradicts itself is a blocker, not a review.
            self._emit_event(
                "EVIDENCE_VERIFICATION_FAILED", iteration=iteration,
                action_id=action_id, evidence_id=evidence_id,
                payload={"error": "REVIEW_SOURCE_INCONSISTENT"},
            )
            return None
        if review is None:
            return None
        try:
            art = self.recorder.persist_phase_artifact(
                "review_concluded", review,
                expected_state="OBSERVED", observed_state="OBSERVED",
                derived_from=list(dict.fromkeys(
                    [*review["source_derived_from"], evidence_id])),
                source="EXECUTOR",
            )
        except EvidenceFailure:
            raise
        observation = build_observation(review, art["evidence_id"], record["created_at_utc"])
        if observation is not None:
            self._ingest_and_update_visibility(observation)
            self._record_candidate_result(
                proposal, review["effective"], art["evidence_id"], executed=False,
            )
        self._emit_event(
            "OBSERVATION_RECEIVED", iteration=iteration, action_id=action_id,
            evidence_id=art["evidence_id"],
            payload={
                "observation_ids": [observation["observation_id"]] if observation else [],
                "new_facts_count": len(observation["new_facts"]) if observation else 0,
                "review": {
                    "schema": review["schema"],
                    "check_id": review["check_id"],
                    "claimed": review["claimed"],
                    "effective": review["effective"],
                    "guard_inputs": review["guard_inputs"],
                    "artifact_evidence_id": art["evidence_id"],
                    "source_observation_id": evidence_id,
                },
            },
        )
        return review

    def _block_candidate(self, proposal, reason, provenance, iteration, state_fp):
        now_utc = _utc_now_iso()
        step_id = self._step_id_for(iteration)
        artifact = self.recorder.persist_phase_artifact("candidate_blocked", {
            "run_id": self.run_id, "timestamp_utc": now_utc,
            "proposal": proposal, "reason": reason, "dispatched": False,
            "classification": "INCONCLUSIVE", "mode_provenance": provenance,
        })
        self.evidence_refs.append(artifact["evidence_id"])
        key = candidate_key(proposal)
        prev_row = self.candidate_attempts.get(key, {})
        result = prev_row.get("result", "INCONCLUSIVE")
        attempt = prev_row.get("attempts", 0) + 1
        self._record_candidate_result(proposal, result, artifact["evidence_id"], executed=False, reason=reason)
        trace = DecisionTrace(
            iteration=iteration, decision_id=f"DEC-{uuid.uuid4().hex[:8]}",
            timestamp_utc=now_utc, state_fingerprint=state_fp,
            planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
            planner_actual_mode=provenance.get("actual_mode", "RULE"), proposal=proposal,
            safety_decision="DENIED", safety_reason=reason, dispatched=False,
            intent_evidence_id=None, result_evidence_id=artifact["evidence_id"],
            observation_ids=[], new_facts_count=0, outcome="DENIED",
            step_id=step_id, agent_id="autonomous-runner", attempt=attempt,
            tool_call_ids=list(self._current_step_tool_call_ids),
            evidence_ids=[artifact["evidence_id"]],
            started_at_utc=now_utc, ended_at_utc=now_utc, duration_ms=0)
        self.traces.append(_enrich_trace(trace, provenance, proposal,
                                         self.current_plan_version))
        self._emit_event("EVIDENCE_RECORDED", iteration=iteration, step_id=step_id,
                         evidence_id=artifact["evidence_id"],
                         payload={"evidence_id": artifact["evidence_id"], "type": "candidate_blocked"})
        self._emit_event("AGENT_REPLANNING", iteration=iteration, step_id=step_id, payload={"reason": reason})

    def _has_untried_candidate(self, state: dict[str, Any], exhausted: dict[str, Any]) -> bool:
        """True when an observed input still has an untried run-approved check.

        Used so that one candidate hitting the attempt cap does not starve the
        rest of the observed surface.
        """
        attempted = {(row["action_id"], _canonical_resource_key(row.get("resource_ref")),
                      str(row.get("parameter_name", "")))
                     for row in self.candidate_attempts.values()}
        exhausted_key = (exhausted.get("action_id"),
                         _canonical_resource_key(exhausted.get("resource_ref")),
                         str(exhausted.get("parameter_name", "")))
        context_inputs = []
        for fact in state.get("observed_facts", []):
            fact_type = fact.get("fact_type")
            if fact_type == "PARAMETER":
                context_inputs.append((_canonical_resource_key(fact.get("subject")),
                                       str(fact.get("value") or "")))
            elif (fact_type == "CANDIDATE_FINDING"
                  and str(fact.get("value") or "").startswith("path_like_input_")):
                context_inputs.append((
                    _canonical_resource_key(fact.get("subject")),
                    str(fact.get("value"))[len("path_like_input_"):]))
        blocked_post_paths = unrefreshable_post_endpoints(
            list(self.candidate_attempts.values()), target_id=exhausted.get("target_id"))
        for action_id in self.planner.effective_actions:
            if not action_id.startswith("ACTION-WEB-") and action_id != "ACTION-LOGIC-001":
                continue
            for resource, parameter in context_inputs:
                if resource in blocked_post_paths:
                    continue
                key = (action_id, resource, parameter)
                if key != exhausted_key and key not in attempted:
                    return True
        return False

    def _candidate_blocker_for(self, proposal: dict[str, Any], state: dict[str, Any]) -> str | None:
        """Scheduling blocker that also honours observed path-value evidence.

        The planner and the runner must judge eligibility with the same
        evidence, otherwise a planner-approved path candidate is refused here
        with PATH_INPUT_NOT_OBSERVED and the run stalls.
        """
        return candidate_blocker(proposal, list(self.candidate_attempts.values()),
                                 evidence=path_like_evidence(state.get("observed_facts", [])))

    def _terminal_coverage_blocker(self, state: dict[str, Any]) -> str | None:
        blocker = completion_blocker(state, self.planner.effective_actions)
        if blocker:
            return blocker
        if self.scanner_executor and not self.scanner_executor.has_complete_recorded_coverage(self.run_id):
            return "unresolved_scan_coverage"

        recorded_results = set(self.evidence_refs)
        recorded_observations = {
            observation_id
            for trace in self.traces
            if trace.safety_decision == "APPROVED" and trace.outcome == "SUCCESS"
            and trace.result_evidence_id and trace.result_evidence_id in recorded_results
            for observation_id in trace.observation_ids
        }
        for fact in state.get("observed_facts", []):
            fact_type = fact.get("fact_type")
            supports_completion = fact_type in ("ENDPOINT", "PARAMETER") or (
                fact_type == "ACTION_OUTCOME" and fact.get("value") in ("NEGATIVE", "VERIFIED_IN_LAB")
            )
            if supports_completion and (fact.get("source_kind") == "PLANNER_INFERENCE"
                    or fact.get("source_observation_id") not in recorded_observations):
                return "unresolved_candidate_surface"
        return None

    def _ingest_and_update_visibility(self, obs: dict[str, Any]) -> bool:
        """Ingest observation into state adapter and project any newly discovered targets into planner visibility."""
        applied = self.state_adapter.ingest_observation(obs)
        if applied:
            if obs.get("source_kind") == "PLANNER_INFERENCE":
                # Invariant 10: Inferred hypotheses must never unlock target visibility
                return applied
            for fact in obs.get("new_facts", []):
                if not isinstance(fact, dict):
                    continue
                ft = fact.get("fact_type")
                val = fact.get("value")
                subj = fact.get("subject")
                target_id = fact.get("target_id")
                if ft in ("TARGET", "TARGET_DISCOVERED", "HOST"):
                    if isinstance(val, str) and val.startswith("lab-"):
                        self.visible_targets.add(val)
                    if isinstance(subj, str) and subj.startswith("lab-"):
                        self.visible_targets.add(subj)
                elif ft in ("SERVICE", "ENDPOINT"):
                    if isinstance(subj, str):
                        h = subj.split(":")[0]
                        if h.startswith("lab-"):
                            self.visible_targets.add(h)
                if isinstance(target_id, str) and target_id.startswith("lab-"):
                    self.visible_targets.add(target_id)
            self.planner.update_visible_targets(self.visible_targets)
        return applied

    def request_pause(self) -> bool:
        """Cooperatively request pause before next safe boundary."""
        if self.lifecycle_state in ("COMPLETED", "FAILED", "BLOCKED", "STOPPING"):
            return False
        self._pause_requested.set()
        self.lifecycle_state = "PAUSING"
        self._emit_event("RUN_PAUSE_REQUESTED", payload={"run_id": self.run_id})
        return True

    def request_resume(self) -> bool:
        """Resume execution from paused state."""
        if self.lifecycle_state != "PAUSED":
            return False
        if self.gate.kill_switch.is_active():
            return False
        self.lifecycle_state = "RESUMING"
        self._pause_requested.clear()
        self._resume_requested.set()
        self._emit_event("RUN_RESUME_REQUESTED", payload={"run_id": self.run_id})
        return True

    def request_stop(self, reason: str = "OPERATOR_STOP_REQUESTED") -> bool:
        """Request clean termination."""
        self._stop_requested.set()
        if self.scanner_executor is not None:
            self.gate.kill_switch.activate()
        self.lifecycle_state = "STOPPING"
        self._resume_requested.set()
        self._approval_event.set()
        return True

    def is_paused(self) -> bool:
        return self._is_paused.is_set() or self.lifecycle_state == "PAUSED"

    def approve_proposal(self, proposal_id: str) -> dict[str, Any]:
        """Operator approves pending proposal in MANUAL or ASSISTED mode."""
        if self.lifecycle_state != "WAITING_FOR_APPROVAL" or not self._pending_proposal:
            return {"success": False, "message": f"Runner not waiting for approval (state: {self.lifecycle_state})"}
        curr_plan_id = self._pending_proposal.get("plan_id")
        if curr_plan_id != proposal_id:
            return {"success": False, "message": f"Proposal ID mismatch: pending '{curr_plan_id}' != provided '{proposal_id}'"}
        if self.gate.kill_switch.is_active():
            return {"success": False, "message": "Emergency kill switch is active"}

        self._pending_approval_decision = "APPROVED"
        self._approval_event.set()
        return {"success": True, "message": "Proposal approved", "proposal_id": proposal_id}

    def reject_proposal(self, proposal_id: str, reason: str | None = None) -> dict[str, Any]:
        """Operator rejects pending proposal in MANUAL or ASSISTED mode."""
        if self.lifecycle_state != "WAITING_FOR_APPROVAL" or not self._pending_proposal:
            return {"success": False, "message": f"Runner not waiting for approval (state: {self.lifecycle_state})"}
        curr_plan_id = self._pending_proposal.get("plan_id")
        if curr_plan_id != proposal_id:
            return {"success": False, "message": f"Proposal ID mismatch: pending '{curr_plan_id}' != provided '{proposal_id}'"}

        self._pending_approval_decision = "REJECTED"
        self._pending_rejection_reason = reason or "OPERATOR_REJECTED"
        self._approval_event.set()
        return {"success": True, "message": "Proposal rejected", "proposal_id": proposal_id}

    def get_pending_proposal(self) -> dict[str, Any] | None:
        if self.lifecycle_state == "WAITING_FOR_APPROVAL" and self._pending_proposal:
            return dict(self._pending_proposal)
        return None

    def _requires_operator_approval(self, proposal: dict[str, Any]) -> bool:
        action_id = proposal.get("action_id", "")
        # Terminal actions never require operator approval to terminate
        capability_spec = CAPABILITY_SPECS.get(action_id)
        if capability_spec is not None and capability_spec.execution_kind == "terminal":
            return False

        if self.control_mode == "MANUAL":
            return True

        if self.control_mode == "ASSISTED":
            action_class = RUNNER_ACTION_CATALOG.get(action_id, {}).get("class", "")
            # Safe read-only actions: RECON, passive SCAN, PLAN
            # Approval-required actions: active WEB_TEST and active SCAN
            if action_class in ("WEB_TEST",) or action_id == "ACTION-SCAN-002":
                return True
            return False

        return False

    def _emit_event(
        self,
        event_type: str,
        phase: str | None = None,
        iteration: int | None = None,
        action_id: str | None = None,
        payload: dict[str, Any] | None = None,
        *,
        agent_id: str | None = None,
        step_id: str | None = None,
        tool_call_id: str | None = None,
        attempt: int | None = None,
        hypothesis_id: str | None = None,
        resource_ref: str | None = None,
        parameter_name: str | None = None,
        evidence_id: str | None = None,
        finding_id: str | None = None,
    ) -> None:
        """Fail-safe event emission. Telemetry failure NEVER alters safety/execution semantics."""
        if self.event_hook is None:
            return
        eff_iteration = self._current_iteration if iteration is None else iteration
        eff_step_id = step_id or (self._step_id_for(eff_iteration) if eff_iteration and eff_iteration >= 1 else None)
        merged_payload = _redact_event_payload({**ACTION_EXECUTION_DETAILS.get(action_id, {}), **(payload or {})})
        event: dict[str, Any] = {
            "event_id": f"EVT-{uuid.uuid4().hex[:12]}",
            "run_id": self.run_id,
            "type": event_type,
            "timestamp_utc": _utc_now_iso(),
            "phase": phase or (self.state_manager.phase if hasattr(self, "state_manager") else "RECON"),
            "iteration": eff_iteration,
            "action_id": action_id,
            "agent_id": agent_id or "autonomous-runner",
            "step_id": eff_step_id,
            "payload": merged_payload,
        }
        if tool_call_id is not None:
            event["tool_call_id"] = tool_call_id
        if attempt is not None:
            event["attempt"] = attempt
        if hypothesis_id is not None:
            event["hypothesis_id"] = hypothesis_id
        if resource_ref is not None:
            event["resource_ref"] = resource_ref
        if parameter_name is not None:
            event["parameter_name"] = parameter_name
        if evidence_id is not None:
            event["evidence_id"] = evidence_id
        if finding_id is not None:
            event["finding_id"] = finding_id
        try:
            self.event_hook(event)
        except Exception:
            # Telemetry failure is suppressed so safety gate and runner execution semantics are preserved
            pass

    def _compute_state_fingerprint(self, state: dict[str, Any]) -> str:
        """Compute semantic fingerprint of planner state independent of ordering."""
        facts_summary = sorted(
            [f"{f.get('fact_type')}:{f.get('subject')}:{f.get('value')}" for f in state.get("observed_facts", [])]
        )
        endpoints_summary = sorted(state.get("discovered_endpoints", []))
        prev_actions = state.get("previous_actions", [])
        raw = f"{state.get('phase')}|{facts_summary}|{endpoints_summary}|{prev_actions}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def _evaluate_safety(self, proposal: dict[str, Any]) -> tuple[str, str]:
        """Strict safety evaluation before any dispatch: checks catalog, targets, actions, approval, kill switch, budget."""
        target = proposal.get("target_id")
        action = proposal.get("action_id")

        # 1. Action catalog check
        if action not in RUNNER_ACTION_CATALOG:
            return "DENIED", f"UNKNOWN_ACTION_ID_{action}"

        # 2. Lab mode check
        if not self.gate.lab_mode:
            return "DENIED", "LAB_MODE_DISABLED"

        # 3. Target allowlist check (effective targets = canonical allowlist INTERSECT run approved targets)
        if target != self.target_id or target not in self.gate.effective_targets:
            return "DENIED", f"TARGET_NOT_ALLOWLISTED_{target}"

        # 4. Action allowlist check
        if action not in self.gate.effective_actions:
            return "DENIED", f"ACTION_NOT_ALLOWLISTED_{action}"
        if action == "ACTION-SCAN-002":
            if not self.scanner_executor:
                return "DENIED", "SCANNER_NOT_SELECTED"
            if self.scanner_executor.results:
                return "DENIED", "SCANNER_ALREADY_EXECUTED"
            if not self.inventory.items:
                return "DENIED", "UNOBSERVED_RESOURCE"

        # 5. Approval token freshness & validity
        if self.approval is None:
            return "DENIED", "MISSING_APPROVAL"
        is_app_valid, app_reason = self.approval.is_valid()
        if not is_app_valid:
            return "DENIED", app_reason

        # 6. Approval scope check
        if self.approval.target_id != target:
            return "DENIED", "APPROVAL_TARGET_MISMATCH"
        if self.approval.action_id != "*" and self.approval.action_id != action:
            return "DENIED", f"APPROVAL_ACTION_MISMATCH_{action}"

        # 7. Kill switch check
        if self.gate.kill_switch.is_active():
            return "DENIED", "KILL_SWITCH_ACTIVE"

        # 8. Budget check
        if not self.gate.budget_tracker.can_request():
            return "DENIED", "BUDGET_EXHAUSTED"

        # 9. Recorder readiness
        if self.recorder is None or not self.recorder.directory.is_dir():
            return "DENIED", "RECORDER_NOT_READY"

        # 10. Resource provenance check for active verification capabilities
        if action in ("ACTION-WEB-001", "ACTION-WEB-002", "ACTION-WEB-003",
                      "ACTION-WEB-004", "ACTION-WEB-005"):
            res = proposal.get("resource_ref")
            if not res:
                return "DENIED", "UNOBSERVED_RESOURCE"

            canonical_resource = self.gate.canonicalizer.canonicalize(str(res))
            if not canonical_resource.is_valid or not canonical_resource.is_same_origin:
                return "DENIED", "UNOBSERVED_RESOURCE"
            resource_clean = canonical_resource.canonical_url.split("?", 1)[0].rstrip("/")

            # Lookup item either by exact key or by item.path
            item = self.inventory.items.get(res)
            if not item:
                for it in self.inventory.items.values():
                    item_clean = it.canonical_url.split("?", 1)[0].rstrip("/")
                    if it.path == res or it.canonical_url == res or item_clean == resource_clean:
                        item = it
                        break

            # 11. Parameter provenance check
            param = proposal.get("parameter_name")
            if not param:
                return "DENIED", "UNOBSERVED_INPUT"

            observed_inputs: set[str] = set()
            # 1. Query parameters directly on this item's URL
            parsed = urllib.parse.urlsplit(item.path if item else canonical_resource.canonical_url)
            if parsed.query:
                for qk, _ in urllib.parse.parse_qsl(parsed.query):
                    observed_inputs.add(qk)

            # 2. Inputs from an observed same-origin form whose action resolves to
            # this resource. POST provenance is accepted here, but the bounded
            # executor and centralized dispatch gate still control the request.
            form_target_observed = False
            for inv_item in self.inventory.items.values():
                for f in inv_item.forms:
                    raw_act = f.get("action", "").strip()
                    f_target = self.gate.canonicalizer.canonicalize(
                        raw_act or inv_item.canonical_url,
                        current_url=inv_item.canonical_url,
                    )
                    if not f_target.is_valid or not f_target.is_same_origin:
                        continue
                    f_clean = f_target.canonical_url.split("?", 1)[0].rstrip("/")
                    if f_clean == resource_clean:
                        form_target_observed = True
                        for inp in f.get("inputs", []):
                            inp_name = inp.get("name")
                            if inp_name:
                                observed_inputs.add(inp_name)

            if not item and not form_target_observed:
                return "DENIED", "UNOBSERVED_RESOURCE"

            if action == "ACTION-WEB-005" and param == "bid":
                # The basket id is a path segment observed verbatim in the seeded
                # resource path, not a query/form field.
                from runtime.planners.web_planning_context import is_object_id_like
                if is_object_id_like(str(res), "bid"):
                    observed_inputs.add("bid")

            if param not in observed_inputs:
                return "DENIED", "UNOBSERVED_INPUT"

        return "APPROVED", "SAFETY_GATE_PASSED"

    def _create_refusal_observation(self, proposal: dict[str, Any], reason: str) -> dict[str, Any]:
        """Construct schema-bound refusal observation matching observation.schema.json."""
        action_id = proposal.get("action_id", "ACTION-PLAN-001")
        if not re.match(r"^ACTION-[A-Z]+-[0-9]{3}$", action_id):
            action_id = "ACTION-PLAN-001"

        obs_id = f"OBS-REFUSAL-{uuid.uuid4().hex[:8]}"
        action_ref = proposal.get("action_id", "ACTION_UNKNOWN")
        # Refusal authority applies to the rejected candidate only. Keeping the
        # resource/parameter prevents one denial from suppressing every other
        # observed input that the same action could still verify. Denials about
        # the action or the run stay action-scoped so they cannot loop.
        resource = str(proposal.get("resource_ref") or "")
        parameter = str(proposal.get("parameter_name") or "")
        if resource and parameter and not _is_action_scoped_denial(reason):
            subject = f"{action_ref}:{resource}:{parameter}"
        else:
            subject = action_ref
        # A stable identity keeps a repeated identical denial idempotent, so a
        # stuck candidate still reaches the no-progress stop instead of looking
        # like fresh information on every iteration. Components are joined with
        # a length-prefixed encoding so values containing ':' cannot collide.
        identity = json.dumps([action_ref, resource, parameter, str(reason)],
                              ensure_ascii=True, separators=(",", ":"))
        digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]
        fact_id = f"FACT-REF-{digest}"

        obs = {
            "observation_id": obs_id,
            "run_id": self.run_id,
            "action_id": action_id,
            "timestamp_utc": _utc_now_iso(),
            "outcome": "DENIED",
            "new_facts": [
                {
                    "fact_id": fact_id,
                    "fact_type": "ACTION_OUTCOME",
                    "subject": subject,
                    "value": "REFUSED",
                    "confidence": 1.0,
                }
            ],
            "evidence_refs": [],
        }
        return obs

    def _planner_constraint_feedback(
        self,
        proposal: dict[str, Any],
        reason_code: str,
        iteration: int,
        state_fp: str,
        detail: str,
        provenance: dict[str, Any],
    ) -> bool:
        """Return a constraint to the planner instead of rewriting its decision.

        The decision stays exactly as proposed. The planner receives a schema-bound
        observation describing the violated constraint and decides again. Returns
        False once the same constraint has been returned too many times.
        """
        action_ref = str(proposal.get("action_id") or "ACTION_UNKNOWN")
        key = f"{reason_code}:{action_ref}"
        count = self.planner_feedback_counts.get(key, 0)
        if count >= self.PLANNER_FEEDBACK_LIMIT:
            # Bound reached: record the unresolved decision durably, then let the
            # caller stop. The runner still does not choose a replacement action.
            decision_id = f"DEC-{uuid.uuid4().hex[:8]}"
            artifact = self.recorder.persist_phase_artifact(
                "decision",
                {
                    "run_id": self.run_id,
                    "proposal": proposal,
                    "decision": "CONSTRAINT_EXHAUSTED",
                    "reason": reason_code,
                    "provider_reason_code": proposal.get("reason_code"),
                    "timestamp_utc": _utc_now_iso(),
                },
            )
            self.evidence_refs.append(artifact["evidence_id"])
            self.traces.append(DecisionTrace(
                iteration=iteration,
                decision_id=decision_id,
                timestamp_utc=_utc_now_iso(),
                state_fingerprint=state_fp,
                planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
                planner_actual_mode=provenance.get("actual_mode", "RULE"),
                **_provenance_trace_fields(provenance),
                proposal=proposal,
                safety_decision="CONSTRAINT_EXHAUSTED",
                safety_reason=reason_code,
                dispatched=False,
                intent_evidence_id=None,
                result_evidence_id=artifact["evidence_id"],
                observation_ids=[],
                new_facts_count=0,
                outcome="HALT",
                step_id=self._step_id_for(iteration),
            ))
            return False
        self.planner_feedback_counts[key] = count + 1
        resource = str(proposal.get("resource_ref") or "")
        parameter = str(proposal.get("parameter_name") or "")
        identity = json.dumps([action_ref, resource, parameter, reason_code],
                              ensure_ascii=True, separators=(",", ":"))
        digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]
        observation = {
            "observation_id": f"OBS-FEEDBACK-{uuid.uuid4().hex[:8]}",
            "run_id": self.run_id,
            "action_id": action_ref,
            "timestamp_utc": _utc_now_iso(),
            "outcome": "DENIED",
            "new_facts": [{
                "fact_id": f"FACT-FEEDBACK-{digest}",
                "fact_type": "ACTION_OUTCOME",
                "subject": action_ref,
                "value": f"CONSTRAINT_{reason_code}",
                "confidence": 1.0,
            }],
        }
        self._ingest_and_update_visibility(observation)
        self._emit_event(
            "PLANNER_CONSTRAINT_FEEDBACK",
            iteration=iteration,
            action_id=action_ref,
            payload={
                "reason_code": reason_code,
                "detail": detail,
                "attempt": count + 1,
                "limit": self.PLANNER_FEEDBACK_LIMIT,
                "state_fingerprint": state_fp,
            },
        )
        # AC-10: a returned constraint is a real decision event, so it gets a
        # durable artifact and a trace instead of disappearing between iterations.
        decision_id = f"DEC-{uuid.uuid4().hex[:8]}"
        artifact = self.recorder.persist_phase_artifact(
            "decision",
            {
                "run_id": self.run_id,
                "proposal": proposal,
                "decision": "CONSTRAINT_FEEDBACK",
                "reason": reason_code,
                "provider_reason_code": proposal.get("reason_code"),
                "timestamp_utc": _utc_now_iso(),
            },
        )
        self.evidence_refs.append(artifact["evidence_id"])
        self.traces.append(DecisionTrace(
            iteration=iteration,
            decision_id=decision_id,
            timestamp_utc=_utc_now_iso(),
            state_fingerprint=state_fp,
            planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
            planner_actual_mode=provenance.get("actual_mode", "RULE"),
            **_provenance_trace_fields(provenance),
            proposal=proposal,
            safety_decision="CONSTRAINT_FEEDBACK",
            safety_reason=reason_code,
            dispatched=False,
            intent_evidence_id=None,
            result_evidence_id=artifact["evidence_id"],
            observation_ids=[],
            new_facts_count=0,
            outcome="REPLAN",
            step_id=self._step_id_for(iteration),
            tool_assessment=proposal.get("tool_assessment"),
            plan_version=self.current_plan_version,
        ))
        return True

    def _handle_safety_denial(
        self,
        proposal: dict[str, Any],
        reason: str,
        provenance: dict[str, Any],
        iteration: int,
        state_fp: str,
    ) -> DecisionTrace:
        """Process safety denial: record decision artifact, persist refusal observation, update state for replan."""
        decision_id = f"DEC-{uuid.uuid4().hex[:8]}"

        # Persist decision evidence
        dec_art = self.recorder.persist_phase_artifact(
            "decision",
            {
                "run_id": self.run_id,
                "proposal": proposal,
                "decision": "DENIED",
                "reason": reason,
                "timestamp_utc": _utc_now_iso(),
            },
        )
        self.evidence_refs.append(dec_art["evidence_id"])

        # Construct and persist refusal observation
        obs = self._create_refusal_observation(proposal, reason)
        obs["evidence_refs"] = [dec_art["evidence_id"]]
        obs_art = self.recorder.persist_phase_artifact("refusal_obs", obs)
        self.evidence_refs.append(obs_art["evidence_id"])
        self.denied_decisions += 1
        self.observed_facts_added += len(obs["new_facts"])
        if proposal.get("action_id") in TEST_ACTIONS:
            self._record_candidate_result(proposal, "REFUSED", obs_art["evidence_id"],
                                          executed=True, reason=reason)

        # Ingest into state manager via adapter (updates state with refusal fact and projects visibility)
        self._ingest_and_update_visibility(obs)

        step_id = self._step_id_for(iteration)
        now_utc = _utc_now_iso()
        attempt = self.candidate_attempts.get(candidate_key(proposal), {}).get("attempts", 1) if proposal.get("action_id") in TEST_ACTIONS else 1
        # Emit structured events for safety denial, recorded evidence, refusal observation, and state update
        self._emit_event(
            "SAFETY_DENIED",
            iteration=iteration,
            step_id=step_id,
            action_id=proposal.get("action_id"),
            attempt=attempt,
            hypothesis_id=proposal.get("hypothesis_id"),
            resource_ref=proposal.get("resource_ref"),
            parameter_name=proposal.get("parameter_name"),
            payload={
                "decision_id": decision_id,
                "target_id": proposal.get("target_id"),
                "action_id": proposal.get("action_id"),
                "reason": reason,
                "dispatched": False,
                "attempt": attempt,
                "hypothesis_id": proposal.get("hypothesis_id"),
                "resource_ref": proposal.get("resource_ref"),
                "parameter_name": proposal.get("parameter_name"),
            },
        )
        self._emit_event(
            "EVIDENCE_RECORDED",
            iteration=iteration,
            step_id=step_id,
            action_id=proposal.get("action_id"),
            evidence_id=dec_art["evidence_id"],
            payload={"evidence_id": dec_art["evidence_id"], "evidence_type": "decision"},
        )
        self._emit_event(
            "OBSERVATION_RECEIVED",
            iteration=iteration,
            step_id=step_id,
            action_id=proposal.get("action_id"),
            payload={"observation_id": obs["observation_id"], "outcome": "DENIED", "new_facts_count": len(obs["new_facts"])},
        )
        self._emit_event(
            "STATE_UPDATED",
            iteration=iteration,
            step_id=step_id,
            payload={"facts_count": self.state_manager.get_fact_count(), "phase": self.state_manager.phase},
        )

        return DecisionTrace(
            iteration=iteration,
            decision_id=decision_id,
            timestamp_utc=now_utc,
            state_fingerprint=state_fp,
            planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
            planner_actual_mode=provenance.get("actual_mode", "RULE"),
            proposal=proposal,
            safety_decision="DENIED",
            safety_reason=reason,
            dispatched=False,
            intent_evidence_id=None,
            result_evidence_id=dec_art["evidence_id"],
            observation_ids=[obs["observation_id"]],
            new_facts_count=len(obs["new_facts"]),
            outcome="DENIED",
            step_id=step_id,
            agent_id="autonomous-runner",
            attempt=attempt,
            tool_call_ids=list(self._current_step_tool_call_ids),
            evidence_ids=[dec_art["evidence_id"], obs_art["evidence_id"]],
            started_at_utc=now_utc,
            ended_at_utc=now_utc,
            duration_ms=0,
        )

    def _record_plan(
        self,
        proposal: dict[str, Any],
        iteration: int,
        state_fp: str,
        facts: list[dict[str, Any]] | None = None,
    ) -> None:
        """Persist a plan version when the planner changes plan_id.

        The record binds plan_id, version, supersedes, subgoals and steps under
        one SHA-256 so a reviewer can replay which plan produced which decision.

        ``plan_decision`` is structural, not a quality score: KEPT means the
        serialized subgoals/steps are identical, CHANGED means they differ.
        A changed plan can be worse; a kept plan can be correct.
        """
        plan_id = proposal.get("plan_id")
        if not isinstance(plan_id, str) or not plan_id:
            return
        subgoals = proposal.get("subgoals") if isinstance(proposal.get("subgoals"), list) else []
        steps = proposal.get("steps") if isinstance(proposal.get("steps"), list) else []
        facts_list = [fact for fact in (facts or []) if isinstance(fact, dict)]
        facts_digest = hashlib.sha256(json.dumps(
            sorted([str(f.get("fact_id")), str(f.get("fact_type")),
                    str(f.get("subject")), str(f.get("value"))] for f in facts_list),
            separators=(",", ":")).encode("utf-8")).hexdigest()
        content_signature = hashlib.sha256(json.dumps(
            {"subgoals": subgoals, "steps": steps},
            sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        traceability = check_subgoal_traceability(subgoals, steps)
        if plan_id == self.current_plan_id:
            return
        declared = proposal.get("plan_version")
        declared_ok = isinstance(declared, int) and declared > 0
        # Versions must be monotonic across a run even when the model restarts
        # its own numbering at 1 for every new plan_id.
        version = max(declared if declared_ok else 0, len(self.plan_versions) + 1)
        if self.current_plan_content_signature is None:
            plan_decision = "CREATED"
            plan_decision_basis = "NO_PRIOR_PLAN"
        elif content_signature == self.current_plan_content_signature:
            plan_decision = "KEPT"
            plan_decision_basis = "SERIALIZED_CONTENT_IDENTICAL"
        else:
            plan_decision = "CHANGED"
            plan_decision_basis = "SERIALIZED_CONTENT_DIFFERENT"
        assessment = None
        if plan_decision == "KEPT":
            assessment = classify_kept_plan(subgoals, facts_list)
            kept_key = assessment["classification"]
            if kept_key in self.kept_plan_counts:
                self.kept_plan_counts[kept_key] += 1
        # AC-02 is checked per version, but the report must not forget orphans
        # from an earlier plan just because the latest plan is clean.
        for orphan in traceability["orphans"]:
            label = f"v{version}:{orphan}"
            if label not in self.ac02_orphan_subgoals:
                self.ac02_orphan_subgoals.append(label)
        payload = {
            "plan_id": plan_id,
            "plan_version": version,
            "supersedes": self.current_plan_id,
            "subgoals": subgoals,
            "steps": steps,
            "objective_id": proposal.get("objective_id"),
            "state_fingerprint": state_fp,
            "plan_decision": plan_decision,
            "plan_decision_basis": plan_decision_basis,
            "plan_content_signature": content_signature,
            "facts_digest": facts_digest,
            "assessment": assessment,
        }
        digest = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        record = {
            "run_id": self.run_id,
            **payload,
            "step": iteration,
            "plan_sha256": digest,
            "traceability": traceability,
            "timestamp_utc": _utc_now_iso(),
        }
        artifact = self.recorder.persist_phase_artifact("plan_version", record)
        self.evidence_refs.append(artifact["evidence_id"])
        self.plan_artifacts.append(artifact["evidence_id"])
        self.plan_versions.append(record)
        self.current_plan_id = plan_id
        self.current_plan_version = version
        self.current_plan_content_signature = content_signature
        self.last_plan_facts_digest = facts_digest
        self._emit_event(
            "PLAN_VERSION_RECORDED",
            iteration=iteration,
            payload={
                "plan_id": plan_id,
                "plan_version": version,
                "supersedes": record["supersedes"],
                "plan_sha256": digest,
                "subgoal_count": len(subgoals),
                "step_count": len(steps),
                "ac02_ok": traceability["ok"],
                "plan_decision": plan_decision,
                "plan_decision_basis": plan_decision_basis,
                "kept_classification": (assessment or {}).get("classification"),
            },
        )

    def _hypothesis_linkage(self, proposal: dict[str, Any]) -> dict[str, Any] | None:
        """Return the hypothesis/flow linkage for an executed decision, if any."""
        hypothesis_id = proposal.get("hypothesis_id")
        if not isinstance(hypothesis_id, str) or not hypothesis_id:
            return None
        resource = proposal.get("resource_ref")
        flow_ids: list[str] = []
        for flow in self.current_app_model.get("flows", []):
            if not isinstance(flow, dict):
                continue
            endpoints = {
                step.get("endpoint")
                for step in flow.get("steps", [])
                if isinstance(step, dict)
            }
            if resource and resource in endpoints:
                flow_ids.append(flow.get("flow_id"))
        self.hypothesis_evidence_count += 1
        return {
            "hypothesis_id": hypothesis_id,
            "flow_ids": flow_ids,
            "evidence_refs": list(proposal.get("evidence_refs") or []),
        }

    def _persist_approved_decision(
        self,
        proposal: dict[str, Any],
        provenance: dict[str, Any],
        trace: DecisionTrace,
        safety_reason: str,
        state_fp: str,
    ) -> None:
        """Persist an APPROVED decision artifact with provenance and evidence lineage."""
        derived = [item for item in (trace.intent_evidence_id, trace.result_evidence_id) if item]
        artifact = self.recorder.persist_phase_artifact(
            "decision",
            {
                "run_id": self.run_id,
                "decision": "APPROVED",
                "decision_id": trace.decision_id,
                "state_fingerprint": state_fp,
                "proposal": proposal,
                "safety_decision": "APPROVED",
                "safety_reason": safety_reason,
                "outcome": trace.outcome,
                "dispatched": trace.dispatched,
                "timestamp_utc": _utc_now_iso(),
                "provenance": _provenance_trace_fields(provenance),
                "hypothesis": self._hypothesis_linkage(proposal),
            },
            derived_from=derived,
        )
        self.evidence_refs.append(artifact["evidence_id"])

    def _execute_approved_action(
        self,
        proposal: dict[str, Any],
        provenance: dict[str, Any],
        iteration: int,
        state_fp: str,
    ) -> DecisionTrace:
        """Execute approved action strictly through CentralizedSafetyGate / safe capabilities."""
        action_id = proposal["action_id"]
        decision_id = f"DEC-{uuid.uuid4().hex[:8]}"
        step_id = self._step_id_for(iteration)
        step_started_at = _utc_now_iso()
        step_t0 = time.monotonic()
        attempt = (
            self.candidate_attempts.get(candidate_key(proposal), {}).get("attempts", 0) + 1
            if action_id in TEST_ACTIONS else 1
        )
        hypothesis_id = proposal.get("hypothesis_id")
        resource_ref = proposal.get("resource_ref")
        parameter_name = proposal.get("parameter_name")

        self._emit_event(
            "SAFETY_PERMITTED",
            iteration=iteration,
            step_id=step_id,
            action_id=action_id,
            attempt=attempt,
            hypothesis_id=hypothesis_id,
            resource_ref=resource_ref,
            parameter_name=parameter_name,
            payload={
                "decision_id": decision_id,
                "target_id": proposal.get("target_id"),
                "action_id": action_id,
                "attempt": attempt,
                "hypothesis_id": hypothesis_id,
                "resource_ref": resource_ref,
                "parameter_name": parameter_name,
            },
        )
        self._emit_event(
            "ACTION_DISPATCH_STARTED",
            iteration=iteration,
            step_id=step_id,
            action_id=action_id,
            attempt=attempt,
            hypothesis_id=hypothesis_id,
            resource_ref=resource_ref,
            parameter_name=parameter_name,
            payload={
                "target_id": proposal.get("target_id"),
                "resource_ref": resource_ref,
                "parameter_name": parameter_name,
                "attempt": attempt,
                "hypothesis_id": hypothesis_id,
            },
        )

        # -------------------------------------------------------------
        # Declarative capability routing (authorization remains with the gate)
        # -------------------------------------------------------------
        capability_spec = CAPABILITY_SPECS.get(action_id)
        execution_kind = capability_spec.execution_kind if capability_spec is not None else None
        if execution_kind == "health":
            health_path = "/health"
            registry = getattr(self.gate, "target_registry", None) or {}
            entry = registry.get(self.target_id) if isinstance(registry, dict) else None
            if not (isinstance(entry, dict) and isinstance(entry.get("health_path"), str)):
                from runtime.safety.discovery_gate import load_canonical_target_registry
                entry = load_canonical_target_registry().get(self.target_id, entry)
            if isinstance(entry, dict) and isinstance(entry.get("health_path"), str):
                health_path = entry["health_path"] or "/health"
            tool_call_id = f"CALL-{uuid.uuid4().hex[:12]}"
            self._current_step_tool_call_ids.append(tool_call_id)
            tool_started = _utc_now_iso()
            tool_t0 = time.monotonic()
            self._emit_event(
                "TOOL_CALL_STARTED",
                iteration=iteration,
                step_id=step_id,
                action_id=action_id,
                agent_id="autonomous-runner",
                tool_call_id=tool_call_id,
                attempt=1,
                payload={
                    "tool_call_id": tool_call_id,
                    "tool_name": "HealthProbe",
                    "tool_category": "recon",
                    "attempt": 1,
                    "agent_id": "autonomous-runner",
                    "step_id": step_id,
                    "action_id": action_id,
                    "target": self.target_id,
                    "config": {"path": health_path, "method": "GET"},
                    "stage": "PROBE_HEALTH",
                    "stages_completed": [],
                    "last_activity": f"Probing target {health_path} via Safety Gate",
                    "started_at_utc": tool_started,
                    "updated_at_utc": tool_started,
                    "state": "RUNNING",
                    "progress_pct": None,
                },
            )
            # Target identification probe via gate
            req = DiscoveryRequest(
                run_id=self.run_id,
                target_id=self.target_id,
                action_id="ACTION-RECON-001",
                url=f"{self.gate.base_origin}{health_path}",
                method="GET",
                approval=self.approval,
            )
            try:
                # Dispatch strictly through gate (gate persists intent before dispatch and result after dispatch)
                resp: DispatchResponse = self.gate.dispatch(req)
                if self.gate.halted_due_to_evidence or (
                    not resp.durable_confirmed and "EVIDENCE" in (resp.refusal_reason or "")
                ):
                    raise EvidenceFailure(resp.refusal_reason or "Gate halted due to evidence failure")
            except EvidenceFailure as exc:
                ended_utc = _utc_now_iso()
                self._emit_event(
                    "TOOL_CALL_FAILED",
                    iteration=iteration,
                    step_id=step_id,
                    action_id=action_id,
                    agent_id="autonomous-runner",
                    tool_call_id=tool_call_id,
                    attempt=1,
                    payload={
                        "tool_call_id": tool_call_id,
                        "tool_name": "HealthProbe",
                        "tool_category": "recon",
                        "attempt": 1,
                        "agent_id": "autonomous-runner",
                        "step_id": step_id,
                        "stage": "FAILED",
                        "last_activity": f"Health probe failed: {exc}",
                        "started_at_utc": tool_started,
                        "ended_at_utc": ended_utc,
                        "updated_at_utc": ended_utc,
                        "duration_ms": int(round((time.monotonic() - tool_t0) * 1000)),
                        "state": "FAILED",
                        "error": str(exc),
                    },
                )
                raise

            # Collect intent and result artifacts recorded by gate
            intent_art_id = None
            result_art_id = None
            for art in reversed(self.recorder.artifacts):
                ev = art.get("evidence_id", "")
                if not result_art_id and "result" in ev.lower():
                    result_art_id = ev
                elif not intent_art_id and "intent" in ev.lower():
                    intent_art_id = ev
                if intent_art_id and result_art_id:
                    break

            ev_ids = [eid for eid in (intent_art_id, result_art_id) if eid]
            for eid in ev_ids:
                self.evidence_refs.append(eid)
                self._current_step_evidence_ids.append(eid)

            outcome_str = "SUCCESS" if resp.status_code == 200 else "FAILURE"
            ended_utc = _utc_now_iso()
            tool_dur_ms = int(round((time.monotonic() - tool_t0) * 1000))
            self._emit_event(
                "TOOL_CALL_COMPLETED" if outcome_str == "SUCCESS" else "TOOL_CALL_FAILED",
                iteration=iteration,
                step_id=step_id,
                action_id=action_id,
                agent_id="autonomous-runner",
                tool_call_id=tool_call_id,
                attempt=1,
                evidence_id=result_art_id,
                payload={
                    "tool_call_id": tool_call_id,
                    "tool_name": "HealthProbe",
                    "tool_category": "recon",
                    "attempt": 1,
                    "agent_id": "autonomous-runner",
                    "step_id": step_id,
                    "action_id": action_id,
                    "target": self.target_id,
                    "stage": "COMPLETED" if outcome_str == "SUCCESS" else "FAILED",
                    "stages_completed": ["PROBE_HEALTH"],
                    "last_activity": f"GET {health_path} -> HTTP {resp.status_code}",
                    "started_at_utc": tool_started,
                    "ended_at_utc": ended_utc,
                    "updated_at_utc": ended_utc,
                    "duration_ms": tool_dur_ms,
                    "state": "COMPLETED" if outcome_str == "SUCCESS" else "FAILED",
                    "error": None if outcome_str == "SUCCESS" else f"HTTP {resp.status_code}",
                    "evidence_ids": ev_ids,
                    "progress_pct": None,
                    "metrics": {"dispatches_made": 1, "http_status": resp.status_code},
                    "tool_details": {"probes": [{"stage": "PROBE_HEALTH", "method": "GET", "path": health_path, "http_status": resp.status_code}]},
                },
            )

            # Normalize observation
            obs_id = f"OBS-TGT-{uuid.uuid4().hex[:8]}"
            obs_facts = [{
                "fact_id": f"FACT-TGT-{self.target_id}",
                "fact_type": "TARGET",
                "subject": self.target_id,
                "value": self.target_id,
                "confidence": 1.0,
            }]
            if resp.status_code == 200:
                obs_facts.extend([
                    {
                        "fact_id": f"FACT-SVC-{self.target_id}",
                        "fact_type": "SERVICE",
                        "subject": self.target_id,
                        "value": "HTTP",
                        "confidence": 1.0,
                    },
                    {
                        "fact_id": f"FACT-EP-ROOT-{self.target_id}",
                        "fact_type": "ENDPOINT",
                        "subject": self.target_id,
                        "value": health_path,
                        "confidence": 0.9,
                    },
                ])
            obs = {
                "observation_id": obs_id,
                "run_id": self.run_id,
                "action_id": action_id,
                "timestamp_utc": ended_utc,
                "outcome": outcome_str,
                "new_facts": obs_facts,
                "evidence_refs": [result_art_id] if result_art_id else [],
            }
            self._ingest_and_update_visibility(obs)

            return DecisionTrace(
                iteration=iteration,
                decision_id=decision_id,
                timestamp_utc=ended_utc,
                state_fingerprint=state_fp,
                planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
                planner_actual_mode=provenance.get("actual_mode", "RULE"),
                proposal=proposal,
                safety_decision="APPROVED",
                safety_reason="SAFETY_GATE_PASSED",
                dispatched=True,
                intent_evidence_id=intent_art_id,
                result_evidence_id=result_art_id,
                observation_ids=[obs_id],
                new_facts_count=len(obs["new_facts"]),
                outcome=obs["outcome"],
                step_id=step_id,
                agent_id="autonomous-runner",
                attempt=1,
                tool_call_ids=[tool_call_id],
                evidence_ids=ev_ids,
                started_at_utc=step_started_at,
                ended_at_utc=ended_utc,
                duration_ms=int(round((time.monotonic() - step_t0) * 1000)),
            )

        elif execution_kind == "crawl":
            # Web surface discovery via ObservationDrivenDiscovery
            # Single authoritative ingestion boundary: discovery produces observations, adapter ingests
            tool_call_id = f"CALL-{uuid.uuid4().hex[:12]}"
            self._current_step_tool_call_ids.append(tool_call_id)
            tool_started = _utc_now_iso()
            tool_t0 = time.monotonic()
            disc_config = {
                "seed_path": self.seed_path,
                "max_pages": self.gate.budget_tracker.max_pages,
                "max_depth": self.gate.budget_tracker.max_depth,
            }
            self._emit_event(
                "TOOL_CALL_STARTED",
                iteration=iteration,
                step_id=step_id,
                action_id=action_id,
                agent_id="autonomous-runner",
                tool_call_id=tool_call_id,
                attempt=1,
                payload={
                    "tool_call_id": tool_call_id,
                    "tool_name": "ObservationDrivenDiscovery",
                    "tool_category": "recon",
                    "attempt": 1,
                    "agent_id": "autonomous-runner",
                    "step_id": step_id,
                    "action_id": action_id,
                    "target": self.target_id,
                    "config": disc_config,
                    "stage": "CRAWLING",
                    "stages_completed": [],
                    "last_activity": f"Starting BFS discovery from {self.seed_path}",
                    "started_at_utc": tool_started,
                    "updated_at_utc": tool_started,
                    "state": "RUNNING",
                    "progress_pct": None,
                },
            )
            discovery = ObservationDrivenDiscovery(
                gate=self.gate,
                run_id=self.run_id,
                target_id=self.target_id,
                approval=self.approval,  # type: ignore[arg-type]
                action_id="ACTION-RECON-002",
                state_manager=None,
            )
            before_disc_dispatches = self.gate.network_dispatch_count
            orig_record_item = discovery.inventory.record_item
            orig_record_refusal = discovery.inventory.record_refusal
            crawl_pages: list[dict[str, Any]] = []

            def _wrapped_record_item(item):
                orig_record_item(item)
                clean_item_path = urllib.parse.urlsplit(str(getattr(item, "path", "/"))).path or "/"
                crawl_pages.append({
                    "path": clean_item_path,
                    "http_status": getattr(item, "status_code", None),
                    "depth": getattr(item, "depth", 0),
                    "forms_count": len(getattr(item, "forms", []) or []),
                })
                self._emit_event(
                    "TOOL_CALL_PROGRESS",
                    iteration=iteration,
                    step_id=step_id,
                    action_id=action_id,
                    agent_id="autonomous-runner",
                    tool_call_id=tool_call_id,
                    attempt=1,
                    payload={
                        "tool_call_id": tool_call_id,
                        "tool_name": "ObservationDrivenDiscovery",
                        "tool_category": "recon",
                        "attempt": 1,
                        "agent_id": "autonomous-runner",
                        "step_id": step_id,
                        "stage": "CRAWL_PAGE",
                        "stages_completed": ["CRAWL_PAGE"],
                        "last_activity": f"Visited {clean_item_path} (HTTP {getattr(item, 'status_code', '?')})",
                        "updated_at_utc": _utc_now_iso(),
                        "progress_pct": None,
                        "metrics": {
                            "pages_visited": len(discovery.inventory.items),
                            "dispatches_made": self.gate.network_dispatch_count - before_disc_dispatches,
                            "forms_found": sum(len(it.forms) for it in discovery.inventory.items.values()),
                        },
                    },
                )

            def _wrapped_record_refusal(**kwargs):
                orig_record_refusal(**kwargs)
                self._emit_event(
                    "TOOL_CALL_PROGRESS",
                    iteration=iteration,
                    step_id=step_id,
                    action_id=action_id,
                    agent_id="autonomous-runner",
                    tool_call_id=tool_call_id,
                    attempt=1,
                    payload={
                        "tool_call_id": tool_call_id,
                        "tool_name": "ObservationDrivenDiscovery",
                        "tool_category": "recon",
                        "attempt": 1,
                        "agent_id": "autonomous-runner",
                        "step_id": step_id,
                        "stage": "CRAWL_REFUSAL",
                        "last_activity": f"Skipped out-of-scope link ({kwargs.get('reason', 'REFUSED')})",
                        "updated_at_utc": _utc_now_iso(),
                        "progress_pct": None,
                        "metrics": {
                            "pages_visited": len(discovery.inventory.items),
                            "refused_requests": len(discovery.inventory.refusals),
                        },
                    },
                )

            discovery.inventory.record_item = _wrapped_record_item  # type: ignore[method-assign]
            discovery.inventory.record_refusal = _wrapped_record_refusal  # type: ignore[method-assign]
            try:
                run_res: DiscoveryRunResult = discovery.run(seed_path=self.seed_path)

                self._merge_discovered_inventory(run_res.inventory)
                obs_ids = []
                for obs in run_res.normalized_observations:
                    obs_ids.append(obs.get("observation_id", ""))
                    self._ingest_and_update_visibility(obs)

                # Persist summary
                summary_art = self.recorder.persist_phase_artifact(
                    "action_recon_002_summary",
                    {
                        "run_id": self.run_id,
                        "target_id": self.target_id,
                        "status": "COMPLETED" if run_res.status in ("COMPLETED", "COMPLETED_BOUNDED") else "ERROR",
                        "discovery_outcome": run_res.status,
                        "stop_reason": run_res.stop_reason,
                        "dispatches": run_res.network_dispatch_count,
                        "inventory_count": len(self.inventory.items),
                    },
                )
            except EvidenceFailure as exc:
                ended_utc = _utc_now_iso()
                self._emit_event(
                    "TOOL_CALL_FAILED",
                    iteration=iteration,
                    step_id=step_id,
                    action_id=action_id,
                    agent_id="autonomous-runner",
                    tool_call_id=tool_call_id,
                    attempt=1,
                    payload={
                        "tool_call_id": tool_call_id,
                        "tool_name": "ObservationDrivenDiscovery",
                        "tool_category": "recon",
                        "attempt": 1,
                        "agent_id": "autonomous-runner",
                        "step_id": step_id,
                        "stage": "FAILED",
                        "last_activity": f"ObservationDrivenDiscovery failed: {exc}",
                        "started_at_utc": tool_started,
                        "ended_at_utc": ended_utc,
                        "updated_at_utc": ended_utc,
                        "duration_ms": int(round((time.monotonic() - tool_t0) * 1000)),
                        "state": "FAILED",
                        "error": str(exc),
                    },
                )
                raise
            self.evidence_refs.append(summary_art["evidence_id"])
            self._current_step_evidence_ids.append(summary_art["evidence_id"])
            disc_ok = run_res.status in ("COMPLETED", "COMPLETED_BOUNDED")
            ended_utc = _utc_now_iso()
            tool_dur_ms = int(round((time.monotonic() - tool_t0) * 1000))
            self._emit_event(
                "TOOL_CALL_COMPLETED" if disc_ok else "TOOL_CALL_FAILED",
                iteration=iteration,
                step_id=step_id,
                action_id=action_id,
                agent_id="autonomous-runner",
                tool_call_id=tool_call_id,
                attempt=1,
                evidence_id=summary_art["evidence_id"],
                payload={
                    "tool_call_id": tool_call_id,
                    "tool_name": "ObservationDrivenDiscovery",
                    "tool_category": "recon",
                    "attempt": 1,
                    "agent_id": "autonomous-runner",
                    "step_id": step_id,
                    "action_id": action_id,
                    "target": self.target_id,
                    "config": disc_config,
                    "stage": "COMPLETED" if disc_ok else "FAILED",
                    "stages_completed": ["CRAWL_PAGE"] if crawl_pages else [],
                    "last_activity": f"Discovered {len(self.inventory.items)} endpoint(s) ({run_res.stop_reason})",
                    "started_at_utc": tool_started,
                    "ended_at_utc": ended_utc,
                    "updated_at_utc": ended_utc,
                    "duration_ms": tool_dur_ms,
                    "state": "COMPLETED" if disc_ok else "FAILED",
                    "error": None if disc_ok else run_res.stop_reason,
                    "evidence_ids": [summary_art["evidence_id"]],
                    "progress_pct": None,
                    "metrics": {
                        "dispatches_made": self.gate.network_dispatch_count - before_disc_dispatches,
                        "inventory_count": len(self.inventory.items),
                        "observations_count": len(obs_ids),
                        "forms_found": sum(len(it.forms) for it in self.inventory.items.values()),
                    },
                    "tool_details": {
                        "discovery_status": run_res.status,
                        "stop_reason": run_res.stop_reason,
                        "pages": crawl_pages[:50],
                    },
                },
            )

            return DecisionTrace(
                iteration=iteration,
                decision_id=decision_id,
                timestamp_utc=ended_utc,
                state_fingerprint=state_fp,
                planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
                planner_actual_mode=provenance.get("actual_mode", "RULE"),
                proposal=proposal,
                safety_decision="APPROVED",
                safety_reason="SAFETY_GATE_PASSED",
                dispatched=run_res.network_dispatch_count > 0,
                intent_evidence_id=None,
                result_evidence_id=summary_art["evidence_id"],
                observation_ids=obs_ids,
                new_facts_count=len(obs_ids),
                outcome="SUCCESS" if disc_ok else "FAILURE",
                step_id=step_id,
                agent_id="autonomous-runner",
                attempt=1,
                tool_call_ids=[tool_call_id],
                evidence_ids=[summary_art["evidence_id"]],
                started_at_utc=step_started_at,
                ended_at_utc=ended_utc,
                duration_ms=int(round((time.monotonic() - step_t0) * 1000)),
            )

        elif execution_kind == "passive":
            # Passive analysis of currently observed inventory — zero target network dispatches
            analyzer = self.capability_registry.get_executor("ACTION-SCAN-001")
            if analyzer:
                tool_call_id = f"CALL-{uuid.uuid4().hex[:12]}"
                self._current_step_tool_call_ids.append(tool_call_id)
                tool_started = _utc_now_iso()
                tool_t0 = time.monotonic()
                self._emit_event(
                    "TOOL_CALL_STARTED",
                    iteration=iteration,
                    step_id=step_id,
                    action_id=action_id,
                    agent_id="autonomous-runner",
                    tool_call_id=tool_call_id,
                    attempt=1,
                    payload={
                        "tool_call_id": tool_call_id,
                        "tool_name": "PassiveSurfaceAnalyzer",
                        "tool_category": "scanner",
                        "attempt": 1,
                        "agent_id": "autonomous-runner",
                        "step_id": step_id,
                        "action_id": action_id,
                        "target": self.target_id,
                        "config": {"inventory_items": len(self.inventory.items)},
                        "stage": "ANALYZING",
                        "stages_completed": [],
                        "last_activity": f"Analyzing {len(self.inventory.items)} inventory item(s)",
                        "started_at_utc": tool_started,
                        "updated_at_utc": tool_started,
                        "state": "RUNNING",
                        "progress_pct": None,
                    },
                )
                tok = set_tool_progress_callback(lambda ev: self._emit_event(
                    "TOOL_CALL_PROGRESS",
                    iteration=iteration,
                    step_id=step_id,
                    action_id=action_id,
                    agent_id="autonomous-runner",
                    tool_call_id=tool_call_id,
                    attempt=1,
                    payload={
                        "tool_call_id": tool_call_id,
                        "tool_name": "PassiveSurfaceAnalyzer",
                        "tool_category": "scanner",
                        "attempt": 1,
                        "agent_id": "autonomous-runner",
                        "step_id": step_id,
                        "stage": ev.get("stage", "ANALYZE_INVENTORY"),
                        "last_activity": ev.get("last_activity", "Analyzing inventory"),
                        "updated_at_utc": _utc_now_iso(),
                        "progress_pct": None,
                    },
                ))
                try:
                    cap_res = analyzer.execute(
                        proposal=proposal,
                        gate=self.gate,
                        recorder=self.recorder,
                        run_id=self.run_id,
                        target_id=self.target_id,
                        inventory=self.inventory,
                        approval=self.approval,
                    )
                except EvidenceFailure as exc:
                    ended_utc = _utc_now_iso()
                    self._emit_event(
                        "TOOL_CALL_FAILED",
                        iteration=iteration,
                        step_id=step_id,
                        action_id=action_id,
                        agent_id="autonomous-runner",
                        tool_call_id=tool_call_id,
                        attempt=1,
                        payload={
                            "tool_call_id": tool_call_id,
                            "tool_name": "PassiveSurfaceAnalyzer",
                            "tool_category": "scanner",
                            "attempt": 1,
                            "agent_id": "autonomous-runner",
                            "step_id": step_id,
                            "stage": "FAILED",
                            "last_activity": f"PassiveSurfaceAnalyzer failed: {exc}",
                            "started_at_utc": tool_started,
                            "ended_at_utc": ended_utc,
                            "updated_at_utc": ended_utc,
                            "duration_ms": int(round((time.monotonic() - tool_t0) * 1000)),
                            "state": "FAILED",
                            "error": str(exc),
                        },
                    )
                    raise
                finally:
                    reset_tool_progress_callback(tok)
                obs_id = f"OBS-SCAN-{uuid.uuid4().hex[:8]}"
                obs = {
                    "observation_id": obs_id,
                    "run_id": self.run_id,
                    "action_id": action_id,
                    "timestamp_utc": _utc_now_iso(),
                    "outcome": cap_res.outcome,
                    "new_facts": cap_res.new_facts,
                    "evidence_refs": [cap_res.result_evidence_id] if cap_res.result_evidence_id else [],
                }
                if cap_res.result_evidence_id:
                    self.evidence_refs.append(cap_res.result_evidence_id)
                    self._current_step_evidence_ids.append(cap_res.result_evidence_id)
                self._ingest_and_update_visibility(obs)
                ended_utc = getattr(cap_res, "ended_at_utc", None) or _utc_now_iso()
                ev_ids = list(getattr(cap_res, "evidence_ids", None) or ([cap_res.result_evidence_id] if cap_res.result_evidence_id else []))
                self._emit_event(
                    "TOOL_CALL_COMPLETED",
                    iteration=iteration,
                    step_id=step_id,
                    action_id=action_id,
                    agent_id="autonomous-runner",
                    tool_call_id=tool_call_id,
                    attempt=1,
                    evidence_id=cap_res.result_evidence_id,
                    payload={
                        "tool_call_id": tool_call_id,
                        "tool_name": "PassiveSurfaceAnalyzer",
                        "tool_category": "scanner",
                        "attempt": 1,
                        "agent_id": "autonomous-runner",
                        "step_id": step_id,
                        "action_id": action_id,
                        "target": self.target_id,
                        "stage": "COMPLETED",
                        "stages_completed": ["ANALYZE_INVENTORY"],
                        "last_activity": f"Passive scan extracted {len(cap_res.new_facts)} fact(s)",
                        "started_at_utc": getattr(cap_res, "started_at_utc", None) or tool_started,
                        "ended_at_utc": ended_utc,
                        "updated_at_utc": ended_utc,
                        "duration_ms": getattr(cap_res, "duration_ms", None) if getattr(cap_res, "duration_ms", None) is not None else int(round((time.monotonic() - tool_t0) * 1000)),
                        "state": "COMPLETED",
                        "evidence_ids": ev_ids,
                        "progress_pct": None,
                        "metrics": {
                            "inventory_items_analyzed": len(self.inventory.items),
                            "candidate_facts_count": len(cap_res.new_facts),
                            "dispatches_made": 0,
                        },
                        "tool_details": dict(getattr(cap_res, "details", None) or {}),
                    },
                )

                return DecisionTrace(
                    iteration=iteration,
                    decision_id=decision_id,
                    timestamp_utc=ended_utc,
                    state_fingerprint=state_fp,
                    planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
                    planner_actual_mode=provenance.get("actual_mode", "RULE"),
                    proposal=proposal,
                    safety_decision="APPROVED",
                    safety_reason="SAFETY_GATE_PASSED",
                    dispatched=False,
                    intent_evidence_id=None,
                    result_evidence_id=cap_res.result_evidence_id,
                    observation_ids=[obs_id],
                    new_facts_count=len(cap_res.new_facts),
                    outcome=cap_res.outcome,
                    step_id=step_id,
                    agent_id="autonomous-runner",
                    attempt=1,
                    tool_call_ids=[tool_call_id],
                    evidence_ids=ev_ids,
                    started_at_utc=step_started_at,
                    ended_at_utc=ended_utc,
                    duration_ms=int(round((time.monotonic() - step_t0) * 1000)),
                )
            else:
                candidate_facts: list[dict[str, Any]] = []
                for path, item in self.inventory.items.items():
                    if item.forms:
                        candidate_facts.append({
                            "fact_id": f"FACT-CAND-{uuid.uuid4().hex[:8]}",
                            "fact_type": "CANDIDATE_FINDING",
                            "subject": path,
                            "value": f"forms_inputs_count_{len(item.forms)}",
                            "confidence": 0.40,
                        })

                if not candidate_facts:
                    candidate_facts.append({
                        "fact_id": f"FACT-NEG-{uuid.uuid4().hex[:8]}",
                        "fact_type": "CONTROL",
                        "subject": self.target_id,
                        "value": "passive_clean_surface",
                        "confidence": 0.90,
                    })

                obs_id = f"OBS-SCAN-{uuid.uuid4().hex[:8]}"
                obs = {
                    "observation_id": obs_id,
                    "run_id": self.run_id,
                    "action_id": action_id,
                    "timestamp_utc": _utc_now_iso(),
                    "outcome": "SUCCESS",
                    "new_facts": candidate_facts,
                    "evidence_refs": [],
                }
                obs_art = self.recorder.persist_phase_artifact("passive_scan_obs", obs)
                self.evidence_refs.append(obs_art["evidence_id"])
                obs["evidence_refs"] = [obs_art["evidence_id"]]
                self._ingest_and_update_visibility(obs)

                return DecisionTrace(
                    iteration=iteration,
                    decision_id=decision_id,
                    timestamp_utc=_utc_now_iso(),
                    state_fingerprint=state_fp,
                    planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
                    planner_actual_mode=provenance.get("actual_mode", "RULE"),
                    proposal=proposal,
                    safety_decision="APPROVED",
                    safety_reason="SAFETY_GATE_PASSED",
                    dispatched=False,
                    intent_evidence_id=None,
                    result_evidence_id=obs_art["evidence_id"],
                    observation_ids=[obs_id],
                    new_facts_count=len(candidate_facts),
                    outcome="SUCCESS",
                )

        elif execution_kind == "dispatch":
            executor = self.capability_registry.get_executor(action_id)
            if not executor:
                obs_id = f"OBS-NOEXEC-{uuid.uuid4().hex[:8]}"
                obs = {
                    "observation_id": obs_id,
                    "run_id": self.run_id,
                    "action_id": action_id,
                    "timestamp_utc": _utc_now_iso(),
                    "outcome": "FAILURE",
                    "new_facts": [
                        {
                            "fact_id": f"FACT-NOEXEC-{action_id}",
                            "fact_type": "ACTION_OUTCOME",
                            "subject": action_id,
                            "value": "EXECUTOR_UNAVAILABLE",
                            "confidence": 1.0,
                        }
                    ],
                    "evidence_refs": [],
                }
                obs_art = self.recorder.persist_phase_artifact("executor_unavailable_obs", obs)
                self.evidence_refs.append(obs_art["evidence_id"])
                self._ingest_and_update_visibility(obs)

                return DecisionTrace(
                    iteration=iteration,
                    decision_id=decision_id,
                    timestamp_utc=_utc_now_iso(),
                    state_fingerprint=state_fp,
                    planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
                    planner_actual_mode=provenance.get("actual_mode", "RULE"),
                    proposal=proposal,
                    safety_decision="APPROVED",
                    safety_reason="NO_APPROVED_EXECUTOR",
                    dispatched=False,
                    intent_evidence_id=None,
                    result_evidence_id=obs_art["evidence_id"],
                    observation_ids=[obs_id],
                    new_facts_count=1,
                    outcome="FAILURE",
                )

            # Bounded execution strictly through CentralizedSafetyGate
            is_ext_scanner = action_id == "ACTION-SCAN-002"
            tool_call_id = None
            tool_started = _utc_now_iso()
            tool_t0 = time.monotonic()
            tool_name = ACTION_EXECUTION_DETAILS.get(action_id, {}).get("tool", action_id)
            tool_category = "scanner" if is_ext_scanner else "verifier"
            batch_executed = False
            if is_ext_scanner:
                set_ctx = getattr(executor, "set_step_context", None)
                if callable(set_ctx):
                    set_ctx(step_id, iteration)
                cap_res = executor.execute(
                    proposal=proposal,
                    gate=self.gate,
                    recorder=self.recorder,
                    run_id=self.run_id,
                    target_id=self.target_id,
                    inventory=self.inventory,
                    approval=self.approval,
                )
            else:
                tool_call_id = f"CALL-{uuid.uuid4().hex[:12]}"
                self._current_step_tool_call_ids.append(tool_call_id)
                self._emit_event(
                    "TOOL_CALL_STARTED",
                    iteration=iteration,
                    step_id=step_id,
                    action_id=action_id,
                    agent_id="autonomous-runner",
                    tool_call_id=tool_call_id,
                    attempt=attempt,
                    hypothesis_id=hypothesis_id,
                    resource_ref=resource_ref,
                    parameter_name=parameter_name,
                    payload={
                        "tool_call_id": tool_call_id,
                        "tool_name": tool_name,
                        "tool_category": tool_category,
                        "attempt": attempt,
                        "agent_id": "autonomous-runner",
                        "step_id": step_id,
                        "action_id": action_id,
                        "target": self.target_id,
                        "config": {
                            "action_id": action_id,
                            "target_id": self.target_id,
                            "resource_ref": resource_ref,
                            "parameter_name": parameter_name,
                            "hypothesis_id": hypothesis_id,
                        },
                        "stage": "PROBING",
                        "stages_completed": [],
                        "last_activity": f"Running {tool_name} on {resource_ref or self.target_id}",
                        "started_at_utc": tool_started,
                        "updated_at_utc": tool_started,
                        "state": "RUNNING",
                        "progress_pct": None,
                    },
                )
                tok = set_tool_progress_callback(lambda ev: self._emit_event(
                    "TOOL_CALL_PROGRESS",
                    iteration=iteration,
                    step_id=step_id,
                    action_id=action_id,
                    agent_id="autonomous-runner",
                    tool_call_id=tool_call_id,
                    attempt=attempt,
                    payload={
                        "tool_call_id": tool_call_id,
                        "tool_name": tool_name,
                        "tool_category": tool_category,
                        "attempt": attempt,
                        "agent_id": "autonomous-runner",
                        "step_id": step_id,
                        "stage": ev.get("stage", "PROBING"),
                        "last_activity": ev.get("last_activity", f"Probing {resource_ref or self.target_id}"),
                        "updated_at_utc": _utc_now_iso(),
                        "progress_pct": None,
                        "metrics": {
                            "dispatches_made": ev.get("dispatches_made"),
                            "http_status": ev.get("http_status"),
                        },
                    },
                ))
                try:
                    coverage_scope = self._coverage_scope(
                        proposal, action_id, resource_ref, parameter_name)
                    coverage_block = None
                    batch_executed = False
                    if action_id in TEST_ACTIONS or action_id == "ACTION-PROBE-001":
                        coverage_block = self._coverage_block_for(
                            coverage_scope, iteration)
                    if coverage_block:
                        if coverage_block == "COVERAGE_DUPLICATE":
                            self._coverage_duplicate_count += 1
                        cap_res = CapabilityExecutionResult(
                            action_id=action_id,
                            target_id=self.target_id,
                            outcome="FAILURE",
                            classification="INCONCLUSIVE",
                            new_facts=[{
                                "fact_id": f"FACT-COVERAGE-{uuid.uuid4().hex[:8]}",
                                "fact_type": "ACTION_OUTCOME",
                                "subject": action_id,
                                "value": coverage_block,
                                "confidence": 1.0,
                            }],
                            details={
                                "reason": (
                                    "COVERAGE_DUPLICATE: this endpoint/parameter/"
                                    "method/identity/family already has a tested outcome"
                                    if coverage_block == "COVERAGE_DUPLICATE" else
                                    "SURFACE_IN_COOLDOWN: this endpoint/parameter/family "
                                    "is cooling down after exhaustion; choose another "
                                    "observed surface"
                                    if coverage_block == "SURFACE_IN_COOLDOWN" else
                                    "COVERAGE_FAMILY_EXHAUSTED: this endpoint/parameter/"
                                    "method/identity/family has spent its shape budget; "
                                    "move to another surface"
                                ),
                                "classification": "INCONCLUSIVE",
                                "probe_outcome": coverage_block,
                            },
                            started_at_utc=tool_started,
                            ended_at_utc=_utc_now_iso(),
                            duration_ms=int(round((time.monotonic() - tool_t0) * 1000)),
                        )
                    else:
                        batch = (self._probe_variants(proposal)
                                 if action_id == "ACTION-PROBE-001" else [proposal])
                        batch_executed = len(batch) > 1
                        try:
                            if batch_executed:
                                cap_res = self._execute_probe_batch(batch, executor, iteration)
                            else:
                                cap_res = executor.execute(
                                    proposal=proposal,
                                    gate=self.gate,
                                    recorder=self.recorder,
                                    run_id=self.run_id,
                                    target_id=self.target_id,
                                    inventory=self.inventory,
                                    approval=self.approval,
                                )
                        except ValueError as exc:
                            # A permitted action with arguments that violate its
                            # catalog schema is an action failure, not a run failure.
                            cap_res = CapabilityExecutionResult(
                                action_id=action_id,
                                target_id=self.target_id,
                                outcome="FAILURE",
                                classification="INCONCLUSIVE",
                                new_facts=[{
                                    "fact_id": f"FACT-ARGFAIL-{uuid.uuid4().hex[:8]}",
                                    "fact_type": "ACTION_OUTCOME",
                                    "subject": action_id,
                                    "value": "CONTRACT_REJECTED",
                                    "confidence": 1.0,
                                }],
                                details={
                                    "reason": f"INVALID_ACTION_ARGUMENTS: {exc}",
                                    "classification": "INCONCLUSIVE",
                                    "probe_outcome": "CONTRACT_REJECTED",
                                },
                                started_at_utc=tool_started,
                                ended_at_utc=_utc_now_iso(),
                                duration_ms=int(round((time.monotonic() - tool_t0) * 1000)),
                            )
                except EvidenceFailure as exc:
                    ended_utc = _utc_now_iso()
                    self._emit_event(
                        "TOOL_CALL_FAILED",
                        iteration=iteration,
                        step_id=step_id,
                        action_id=action_id,
                        agent_id="autonomous-runner",
                        tool_call_id=tool_call_id,
                        attempt=attempt,
                        payload={
                            "tool_call_id": tool_call_id,
                            "tool_name": tool_name,
                            "tool_category": tool_category,
                            "attempt": attempt,
                            "agent_id": "autonomous-runner",
                            "step_id": step_id,
                            "stage": "FAILED",
                            "last_activity": f"{tool_name} failed: {exc}",
                            "started_at_utc": tool_started,
                            "ended_at_utc": ended_utc,
                            "updated_at_utc": ended_utc,
                            "duration_ms": int(round((time.monotonic() - tool_t0) * 1000)),
                            "state": "FAILED",
                            "error": str(exc),
                        },
                    )
                    raise
                finally:
                    reset_tool_progress_callback(tok)

            if action_id in TEST_ACTIONS:
                details = cap_res.details if isinstance(cap_res.details, dict) else {}
                duplicate = details.get("probe_outcome") == "COVERAGE_DUPLICATE"
                blocked = str(details.get("probe_outcome") or "").startswith(
                    ("COVERAGE_", "SURFACE_"))
                detail_reason = str(details.get("reason") or "")
                post_unrefreshable = (
                    cap_res.classification == "INCONCLUSIVE"
                    and detail_reason.startswith(_POST_FORM_UNREFRESHABLE_REASONS)
                )
                record_reason = (
                    str(details.get("probe_outcome")) if blocked
                    else (POST_FORM_UNREFRESHABLE if post_unrefreshable else None)
                )
                self._record_candidate_result(
                    proposal, cap_res.classification, cap_res.result_evidence_id,
                    executed=not blocked,
                    reason=record_reason)
            self._last_capability_result = cap_res
            if (resource_ref and not batch_executed
                    and (action_id in TEST_ACTIONS or action_id == "ACTION-PROBE-001")):
                details = cap_res.details if isinstance(cap_res.details, dict) else {}
                already_blocked = str(details.get("probe_outcome") or "").startswith(
                    ("COVERAGE_", "SURFACE_"))
                self.coverage_ledger.record(
                    **coverage_scope,
                    outcome=str(details.get("probe_outcome") or cap_res.classification),
                    executed=not already_blocked and cap_res.outcome != "DENIED",
                )
            if action_id != "ACTION-SCAN-002":
                self.active_verifications_count += 1
            if cap_res.intent_evidence_id:
                self.evidence_refs.append(cap_res.intent_evidence_id)
                self._current_step_evidence_ids.append(cap_res.intent_evidence_id)
            if cap_res.result_evidence_id:
                self.evidence_refs.append(cap_res.result_evidence_id)
                self._current_step_evidence_ids.append(cap_res.result_evidence_id)

            cap_details = getattr(cap_res, "details", None)
            finding_tool_calls = cap_details.get("finding_tool_calls", {}) if isinstance(cap_details, dict) else {}
            if not isinstance(finding_tool_calls, dict):
                finding_tool_calls = {}
            step_finding_ids: list[str] = []
            for f in cap_res.findings:
                f_dict = asdict(f)
                tc_info = finding_tool_calls.get(f.finding_id, {}) if is_ext_scanner else {}
                f_tool_call_id = tc_info.get("tool_call_id") if isinstance(tc_info, dict) else None
                f_agent_id = tc_info.get("agent_id") if isinstance(tc_info, dict) else None
                f_dict["step_id"] = step_id
                f_dict["tool_call_id"] = f_tool_call_id or tool_call_id
                f_dict["agent_id"] = f_agent_id or "autonomous-runner"
                f_dict["attempt"] = attempt
                if hypothesis_id is not None:
                    f_dict["hypothesis_id"] = hypothesis_id
                f_dict["timestamp_utc"] = _utc_now_iso()
                self.findings.append(f_dict)
                step_finding_ids.append(f.finding_id)
                self._current_step_finding_ids.append(f.finding_id)

            if is_ext_scanner:
                scanners_list = cap_details.get("scanners", []) if isinstance(cap_details, dict) else []
                step_call_ids = [
                    r.get("tool_call_id") for r in scanners_list
                    if isinstance(r, dict) and isinstance(r.get("tool_call_id"), str)
                ]
                for cid in step_call_ids:
                    if cid not in self._current_step_tool_call_ids:
                        self._current_step_tool_call_ids.append(cid)
                cap_ev_ids = [eid for eid in (cap_res.intent_evidence_id, cap_res.result_evidence_id) if eid]
            else:
                step_call_ids = [tool_call_id] if tool_call_id else []
                raw_cap_evs = getattr(cap_res, "evidence_ids", None)
                cap_ev_ids = list(raw_cap_evs) if isinstance(raw_cap_evs, list) and raw_cap_evs else [
                    eid for eid in (cap_res.intent_evidence_id, cap_res.result_evidence_id) if eid
                ]
                ended_utc = getattr(cap_res, "ended_at_utc", None) or _utc_now_iso()
                tool_dur = getattr(cap_res, "duration_ms", None)
                if tool_dur is None:
                    tool_dur = int(round((time.monotonic() - tool_t0) * 1000))
                probes_list = getattr(cap_res, "probes", None)
                if not isinstance(probes_list, list):
                    probes_list = []
                if cap_res.outcome == "NOT_APPLICABLE":
                    call_state = "SKIPPED"
                    call_ev_type = "TOOL_CALL_COMPLETED"
                elif cap_res.classification == "REFUSED" or cap_res.outcome == "DENIED":
                    call_state = "DENIED"
                    call_ev_type = "TOOL_CALL_FAILED"
                elif cap_res.outcome == "FAILURE":
                    call_state = "FAILED"
                    call_ev_type = "TOOL_CALL_FAILED"
                else:
                    call_state = "COMPLETED"
                    call_ev_type = "TOOL_CALL_COMPLETED"
                self._emit_event(
                    call_ev_type,
                    iteration=iteration,
                    step_id=step_id,
                    action_id=action_id,
                    agent_id="autonomous-runner",
                    tool_call_id=tool_call_id,
                    attempt=attempt,
                    evidence_id=cap_res.result_evidence_id,
                    payload={
                        "tool_call_id": tool_call_id,
                        "tool_name": tool_name,
                        "tool_category": tool_category,
                        "attempt": attempt,
                        "agent_id": "autonomous-runner",
                        "step_id": step_id,
                        "action_id": action_id,
                        "target": self.target_id,
                        "stage": call_state,
                        "stages_completed": [p.get("stage") for p in probes_list if isinstance(p, dict) and p.get("stage")],
                        "last_activity": f"{tool_name}: {cap_res.classification}",
                        "started_at_utc": getattr(cap_res, "started_at_utc", None) or tool_started,
                        "ended_at_utc": ended_utc,
                        "updated_at_utc": ended_utc,
                        "duration_ms": tool_dur,
                        "state": call_state,
                        "error": (cap_details.get("reason") if isinstance(cap_details, dict) else None) if call_ev_type == "TOOL_CALL_FAILED" else None,
                        "evidence_ids": cap_ev_ids,
                        "finding_ids": step_finding_ids,
                        "progress_pct": None,
                        "metrics": {
                            "dispatches_made": cap_res.network_dispatch_count,
                            "findings_count": len(step_finding_ids),
                        },
                        "tool_details": {
                            "classification": cap_res.classification,
                            "reason": cap_details.get("reason") if isinstance(cap_details, dict) else None,
                            "resource_ref": resource_ref,
                            "parameter_name": parameter_name,
                            "probes": probes_list,
                        },
                    },
                )

            self._emit_event("VERIFICATION_COMPLETED", iteration=iteration, step_id=step_id,
                             action_id=action_id, tool_call_id=tool_call_id, attempt=attempt,
                             evidence_id=cap_res.result_evidence_id,
                             payload={"classification": cap_res.classification,
                                      "outcome": (cap_res.outcome if cap_res.outcome in
                                                   {"SUCCESS", "FAILURE", "PARTIAL", "DENIED", "ERROR"}
                                                   else "FAILURE"),
                                      "resource_ref": resource_ref,
                                      "parameter_name": parameter_name,
                                      "findings": [asdict(f) for f in cap_res.findings],
                                      "result_evidence_id": cap_res.result_evidence_id})

            obs_id = f"OBS-VERIF-{uuid.uuid4().hex[:8]}"
            # Capability executors may use an internal non-dispatch marker such
            # as NOT_APPLICABLE.  The observation contract has no such outcome;
            # preserve the detailed INCONCLUSIVE classification/fact while
            # mapping the observation envelope to the contract's failure state.
            observation_outcome = (cap_res.outcome if cap_res.outcome in
                                   {"SUCCESS", "FAILURE", "PARTIAL", "DENIED", "ERROR"}
                                   else "FAILURE")
            obs = {
                "observation_id": obs_id,
                "run_id": self.run_id,
                "action_id": action_id,
                "timestamp_utc": _utc_now_iso(),
                "outcome": observation_outcome,
                "new_facts": cap_res.new_facts,
                "evidence_refs": [cap_res.result_evidence_id] if cap_res.result_evidence_id else [],
            }
            self._ingest_and_update_visibility(obs)
            step_ended_at = _utc_now_iso()

            return DecisionTrace(
                iteration=iteration,
                decision_id=decision_id,
                timestamp_utc=step_ended_at,
                state_fingerprint=state_fp,
                planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
                planner_actual_mode=provenance.get("actual_mode", "RULE"),
                proposal=proposal,
                safety_decision="APPROVED",
                safety_reason="SAFETY_GATE_PASSED",
                dispatched=cap_res.network_dispatch_count > 0,
                intent_evidence_id=cap_res.intent_evidence_id,
                result_evidence_id=cap_res.result_evidence_id,
                observation_ids=[obs_id],
                new_facts_count=len(cap_res.new_facts),
                outcome=observation_outcome,
                step_id=step_id,
                agent_id="autonomous-runner",
                attempt=attempt,
                tool_call_ids=step_call_ids,
                evidence_ids=cap_ev_ids,
                finding_ids=step_finding_ids,
                started_at_utc=step_started_at,
                ended_at_utc=step_ended_at,
                duration_ms=int(round((time.monotonic() - step_t0) * 1000)),
            )

        elif execution_kind == "inert":
            # Internal planning adjustment actions — zero network dispatches
            obs_id = f"OBS-PLAN-{uuid.uuid4().hex[:8]}"
            obs = {
                "observation_id": obs_id,
                "run_id": self.run_id,
                "action_id": action_id,
                "timestamp_utc": _utc_now_iso(),
                "outcome": "SUCCESS",
                "new_facts": [
                    {
                        "fact_id": f"FACT-PLAN-{action_id}",
                        "fact_type": "CONTROL",
                        "subject": self.target_id,
                        "value": f"plan_updated_{action_id}",
                        "confidence": 1.0,
                    }
                ],
                "evidence_refs": [],
            }
            obs_art = self.recorder.persist_phase_artifact("plan_action_obs", obs)
            self.evidence_refs.append(obs_art["evidence_id"])
            self._ingest_and_update_visibility(obs)

            return DecisionTrace(
                iteration=iteration,
                decision_id=decision_id,
                timestamp_utc=_utc_now_iso(),
                state_fingerprint=state_fp,
                planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
                planner_actual_mode=provenance.get("actual_mode", "RULE"),
                proposal=proposal,
                safety_decision="APPROVED",
                safety_reason="SAFETY_GATE_PASSED",
                dispatched=False,
                intent_evidence_id=None,
                result_evidence_id=obs_art["evidence_id"],
                observation_ids=[obs_id],
                new_facts_count=1,
                outcome="SUCCESS",
            )

        else:
            # Action has no approved executor capability in isolated ShopLab
            obs_id = f"OBS-NOEXEC-{uuid.uuid4().hex[:8]}"
            obs = {
                "observation_id": obs_id,
                "run_id": self.run_id,
                "action_id": action_id,
                "timestamp_utc": _utc_now_iso(),
                "outcome": "FAILURE",
                "new_facts": [
                    {
                        "fact_id": f"FACT-NOEXEC-{action_id}",
                        "fact_type": "ACTION_OUTCOME",
                        "subject": action_id,
                        "value": "EXECUTOR_UNAVAILABLE",
                        "confidence": 1.0,
                    }
                ],
                "evidence_refs": [],
            }
            obs_art = self.recorder.persist_phase_artifact("executor_unavailable_obs", obs)
            self.evidence_refs.append(obs_art["evidence_id"])
            self._ingest_and_update_visibility(obs)

            return DecisionTrace(
                iteration=iteration,
                decision_id=decision_id,
                timestamp_utc=_utc_now_iso(),
                state_fingerprint=state_fp,
                planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
                planner_actual_mode=provenance.get("actual_mode", "RULE"),
                proposal=proposal,
                safety_decision="APPROVED",
                safety_reason="NO_APPROVED_EXECUTOR",
                dispatched=False,
                intent_evidence_id=None,
                result_evidence_id=obs_art["evidence_id"],
                observation_ids=[obs_id],
                new_facts_count=1,
                outcome="FAILURE",
            )

    def run(self) -> AutonomousRunReport:
        """Execute the autonomous control loop until bounded termination."""
        iteration = 0
        decisions_used = 0
        no_progress_counter = 0
        state_history: list[str] = []
        last_fact_count = self.state_manager.get_fact_count()
        stop_reason = "UNSPECIFIED"

        last_provenance: dict[str, Any] = {
            "requested_mode": self.requested_planner_mode,
            "actual_mode": "RULE",
            "provider": "rule_engine",
            "model": "none",
        }

        self.lifecycle_state = "RUNNING"
        if self._emit_run_started:
            self._emit_event(
                "RUN_STARTED",
                iteration=0,
                payload={"run_id": self.run_id, "target_id": self.target_id, "mode": self.requested_planner_mode, "control_mode": self.control_mode},
            )

        while True:
            iteration += 1
            step_id = self._step_id_for(iteration)
            self._current_iteration = iteration
            self._current_step_id = step_id
            self._current_step_tool_call_ids = []
            self._current_step_evidence_ids = []
            self._current_step_finding_ids = []
            self._last_capability_result = None
            step_started_at = _utc_now_iso()
            step_t0 = time.monotonic()

            self._emit_event(
                "AGENT_ITERATION_STARTED",
                iteration=iteration,
                step_id=step_id,
                payload={"iteration": iteration, "step_id": step_id, "phase": self.state_manager.phase},
            )

            # Check bounded limits before proposing
            if iteration > self.max_decisions:
                stop_reason = "MAX_DECISIONS_REACHED"
                self._emit_event("STOP_CONDITION_REACHED", iteration=iteration, payload={"reason": stop_reason})
                break

            if self._stop_requested.is_set():
                stop_reason = "OPERATOR_STOP_REQUESTED"
                self._emit_event("STOP_CONDITION_REACHED", iteration=iteration, payload={"reason": stop_reason})
                break

            if self.gate.kill_switch.is_active():
                stop_reason = "KILL_SWITCH_ACTIVE"
                self._emit_event("STOP_CONDITION_REACHED", iteration=iteration, payload={"reason": stop_reason})
                break

            # Cooperative PAUSE safe point before state fetch and planner invocation
            if self._pause_requested.is_set() and not self.gate.kill_switch.is_active():
                self.lifecycle_state = "PAUSED"
                self._is_paused.set()
                self._pause_count += 1
                self._emit_event("RUN_PAUSED", iteration=iteration, payload={"run_id": self.run_id, "pause_count": self._pause_count})

                while not self._resume_requested.is_set():
                    if self._stop_requested.is_set() or self.gate.kill_switch.is_active():
                        break
                    time.sleep(0.05)

                self._resume_requested.clear()
                self._is_paused.clear()

                if self._stop_requested.is_set():
                    stop_reason = "OPERATOR_STOP_REQUESTED"
                    self._emit_event("STOP_CONDITION_REACHED", iteration=iteration, payload={"reason": stop_reason})
                    break
                if self.gate.kill_switch.is_active():
                    stop_reason = "KILL_SWITCH_ACTIVE"
                    self._emit_event("STOP_CONDITION_REACHED", iteration=iteration, payload={"reason": stop_reason})
                    break

                self.lifecycle_state = "RUNNING"
                self._emit_event("RUN_RESUMED", iteration=iteration, payload={"run_id": self.run_id})

            planner_state = self._with_run_budget(self.state_adapter.get_minimized_planner_state(), decisions_used)
            # Fog of War invariant: planner visibility is strictly projected from verified state + entry seed
            projected = project_visible_targets(planner_state, initial_seed=self.target_id)
            self.visible_targets.update(projected)
            self.planner.update_visible_targets(self.visible_targets)

            remaining_actions = planner_state.get("remaining_budget", {}).get("actions", 0)
            if remaining_actions <= 0:
                stop_reason = "BUDGET_EXHAUSTED"
                self._emit_event("STOP_CONDITION_REACHED", iteration=iteration, payload={"reason": stop_reason})
                break

            # Compute state fingerprint for no-progress cycle detection
            state_fp = self._compute_state_fingerprint(planner_state)
            state_history.append(state_fp)

            # Propose next action from observed state
            self._emit_event("PLANNER_STARTED", iteration=iteration, step_id=step_id, payload={"requested_mode": self.requested_planner_mode})
            self._active_llm_call_id = None
            plan_res = self.planner.propose(planner_state)
            decisions_used += 1
            self.decisions_used = decisions_used
            proposal = plan_res.proposal
            provenance = plan_res.mode_provenance
            # The provider may omit the observed surface even when the prompt
            # asks for it. Fill only PROBE provenance; action, target, and
            # payload remain exactly what the planner proposed, and the gate
            # still validates the completed proposal.
            if proposal.get("action_id") == "ACTION-PROBE-001" and (
                    not proposal.get("resource_ref") or not proposal.get("parameter_name")):
                if not self._planner_constraint_feedback(
                        proposal, "MISSING_OPERAND", iteration, state_fp,
                        "ACTION-PROBE-001 requires an observed resource_ref and parameter_name",
                        provenance):
                    stop_reason = "PLANNER_CONSTRAINT_EXHAUSTED:MISSING_OPERAND"
                    break
                continue
            # The impact-probe scope is one bounded probe. Return the constraint
            # to the planner instead of rewriting its terminal decision.
            web_actions = {"ACTION-WEB-001", "ACTION-WEB-002", "ACTION-WEB-003",
                           "ACTION-WEB-004", "ACTION-WEB-005", "ACTION-LOGIC-001"}
            probe_only_scope = ("ACTION-PROBE-001" in self.planner.effective_actions
                                and not (self.planner.effective_actions & web_actions))
            probe_done = ("ACTION-PROBE-001" in planner_state.get("previous_actions", [])
                          or any(f.get("fact_type") == "PROBE_FEEDBACK"
                                 for f in planner_state.get("observed_facts", [])))
            if (probe_only_scope and proposal.get("action_id") == "ACTION-PROBE-001"
                    and probe_done):
                if not self._planner_constraint_feedback(
                        proposal, "PROBE_ALREADY_EXECUTED", iteration, state_fp,
                        "the bounded probe scope allows one execution", provenance):
                    stop_reason = "PLANNER_CONSTRAINT_EXHAUSTED:PROBE_ALREADY_EXECUTED"
                    break
                continue
            last_provenance = provenance
            self.last_planner_provenance = dict(provenance)
            plan_facts = planner_state.get("observed_facts", [])
            self.current_app_model = build_app_model(plan_facts)
            self._record_plan(proposal, iteration, state_fp, plan_facts)

            if self._active_llm_call_id:
                if provenance.get("actual_mode") == "LLM":
                    ended_utc = provenance.get("ended_at_utc") or _utc_now_iso()
                    self._emit_event(
                        "TOOL_CALL_COMPLETED",
                        iteration=iteration,
                        step_id=step_id,
                        agent_id="llm-planner",
                        tool_call_id=self._active_llm_call_id,
                        attempt=self._active_llm_attempt,
                        payload={
                            "tool_call_id": self._active_llm_call_id,
                            "tool_name": "llm_planner",
                            "tool_category": "llm",
                            "attempt": self._active_llm_attempt,
                            "agent_id": "llm-planner",
                            "step_id": step_id,
                            "action_id": proposal.get("action_id"),
                            "target": self.target_id,
                            "stage": "COMPLETED",
                            "stages_completed": ["REQUESTING", "PARSING_OUTPUT"],
                            "last_activity": f"Proposed {proposal.get('action_id')} ({provenance.get('model_returned') or provenance.get('model')})",
                            "started_at_utc": provenance.get("started_at_utc") or self._active_llm_started_utc,
                            "ended_at_utc": ended_utc,
                            "updated_at_utc": ended_utc,
                            "duration_ms": provenance.get("latency_ms") or self._active_llm_meta.get("latency_ms"),
                            "state": "COMPLETED",
                            "progress_pct": None,
                            "metrics": dict(provenance.get("usage") or self._active_llm_meta.get("usage") or {}),
                            "tool_details": {
                                "model": provenance.get("model_returned") or provenance.get("model"),
                                "provider": provenance.get("provider"),
                                "provider_attempts": provenance.get("provider_attempts", self._active_llm_attempt),
                                "proposed_action_id": proposal.get("action_id"),
                                "usage": dict(provenance.get("usage") or self._active_llm_meta.get("usage") or {}),
                            },
                        },
                    )
                self._active_llm_call_id = None

            action_id = proposal.get("action_id", "")
            attempt = (
                self.candidate_attempts.get(candidate_key(proposal), {}).get("attempts", 0) + 1
                if action_id in TEST_ACTIONS else 1
            )
            self._emit_event(
                "PLANNER_PROPOSED",
                iteration=iteration,
                step_id=step_id,
                action_id=action_id,
                attempt=attempt,
                hypothesis_id=proposal.get("hypothesis_id"),
                resource_ref=proposal.get("resource_ref"),
                parameter_name=proposal.get("parameter_name"),
                payload={
                    "plan_id": proposal.get("plan_id"),
                    "action_id": action_id,
                    "target_id": proposal.get("target_id"),
                    "reason_code": proposal.get("reason_code"),
                    "confidence": proposal.get("confidence"),
                    "actual_mode": provenance.get("actual_mode"),
                    "decision_origin": provenance.get("decision_origin"),
                    "fallback_reason": provenance.get("fallback_reason"),
                    "provider_kind": provenance.get("provider_kind"),
                    "provider_response_id": provenance.get("provider_response_id"),
                    "prompt_sha256": provenance.get("request_sha256") or provenance.get("prompt_sha256"),
                    "response_sha256": provenance.get("response_sha256"),
                    "model": provenance.get("model_returned") or provenance.get("model"),
                    "provider_latency_ms": provenance.get("latency_ms"),
                    "tokens": provenance.get("usage") if isinstance(provenance.get("usage"), dict) else None,
                    "tool_assessment": proposal.get("tool_assessment"),
                    "step_id": step_id,
                    "attempt": attempt,
                    "hypothesis_id": proposal.get("hypothesis_id"),
                    "resource_ref": proposal.get("resource_ref"),
                    "parameter_name": proposal.get("parameter_name"),
                    "source_observation_id": proposal.get("source_observation_id"),
                    "evidence_refs": proposal.get("evidence_refs", []),
                },
            )

            capability_spec = CAPABILITY_SPECS.get(action_id)
            if capability_spec is not None and capability_spec.execution_kind == "terminal":
                provider_proposal = provenance.get("actual_mode") == "LLM"
                proposed_reason = proposal.get("reason_code", "PLANNER_TERMINAL_STOP")
                terminal_reason = proposed_reason
                blocker = None
                if action_id == "ACTION-END-001" or (provider_proposal and action_id == "ACTION-END-003"):
                    blocker = self._terminal_coverage_blocker(planner_state)
                if action_id == "ACTION-END-001" and blocker:
                    if not self._planner_constraint_feedback(
                            proposal, f"COVERAGE_BLOCKER:{blocker}", iteration, state_fp,
                            "END-001 is not allowed while observed coverage is incomplete",
                            provenance):
                        stop_reason = f"PLANNER_CONSTRAINT_EXHAUSTED:COVERAGE_BLOCKER:{blocker}"
                        break
                    continue
                elif provider_proposal:
                    if action_id == "ACTION-END-001":
                        terminal_reason = "objective_satisfied"
                    elif action_id == "ACTION-END-002":
                        exhausted = (decisions_used >= self.max_decisions
                                     or planner_state["remaining_budget"]["requests"] <= 0)
                        terminal_reason = "budget_exhausted" if exhausted else "PLANNER_TERMINAL_STOP"
                    else:
                        terminal_reason = blocker or "PLANNER_TERMINAL_STOP"
                if action_id == "ACTION-END-003" and not provider_proposal and provenance.get("fallback_reason"):
                    terminal_reason = f"{terminal_reason}:{provenance['fallback_reason']}"
                decision_id = f"DEC-{uuid.uuid4().hex[:8]}"
                dec_art = self.recorder.persist_phase_artifact(
                    "decision",
                    {
                        "run_id": self.run_id,
                        "proposal": proposal,
                        "decision": "STOP",
                        "reason": terminal_reason,
                        **({"provider_reason_code": provenance.get("provider_reason_code", proposed_reason)}
                           if provider_proposal else {}),
                        "timestamp_utc": _utc_now_iso(),
                    },
                )
                self.evidence_refs.append(dec_art["evidence_id"])
                self._emit_event(
                    "STOP_CONDITION_REACHED",
                    iteration=iteration,
                    action_id=action_id,
                    payload={"reason_code": terminal_reason},
                )
                self._emit_event(
                    "EVIDENCE_RECORDED",
                    iteration=iteration,
                    action_id=action_id,
                    payload={"evidence_id": dec_art["evidence_id"], "type": "terminal_decision"},
                )
                self.traces.append(
                    DecisionTrace(
                        iteration=iteration,
                        decision_id=decision_id,
                        timestamp_utc=_utc_now_iso(),
                        state_fingerprint=state_fp,
                        planner_requested_mode=provenance.get("requested_mode", self.requested_planner_mode),
                        planner_actual_mode=provenance.get("actual_mode", "RULE"),
                        **_provenance_trace_fields(provenance),
                        tool_assessment=proposal.get("tool_assessment"),
                        plan_version=self.current_plan_version,
                        proposal=proposal,
                        safety_decision="STOP",
                        safety_reason=terminal_reason,
                        dispatched=False,
                        intent_evidence_id=None,
                        result_evidence_id=dec_art["evidence_id"],
                        observation_ids=[],
                        new_facts_count=0,
                        outcome="STOP",
                        step_id=step_id,
                        agent_id="autonomous-runner",
                        attempt=1,
                        tool_call_ids=list(self._current_step_tool_call_ids),
                        evidence_ids=[dec_art["evidence_id"]],
                        started_at_utc=step_started_at,
                        ended_at_utc=_utc_now_iso(),
                        duration_ms=int(round((time.monotonic() - step_t0) * 1000)),
                    )
                )
                stop_reason = terminal_reason
                break

            if self._coverage_duplicate_count >= 8:
                stop_reason = "COVERAGE_EXHAUSTED"
                self._emit_event("STOP_CONDITION_REACHED", iteration=iteration,
                                 payload={"reason": stop_reason})
                break

            # Check for no-progress cycle (same state repeated beyond threshold)
            if state_history.count(state_fp) >= self.max_repeated_state:
                no_progress_counter += 1
                if no_progress_counter >= self.max_no_progress_cycles:
                    stop_reason = "NO_PROGRESS_LOOP"
                    self._emit_event("STOP_CONDITION_REACHED", iteration=iteration, payload={"reason": stop_reason})
                    break

            # Safety Gate evaluation
            self._emit_event(
                "SAFETY_EVALUATION_STARTED",
                iteration=iteration,
                step_id=step_id,
                action_id=action_id,
                attempt=attempt,
                hypothesis_id=proposal.get("hypothesis_id"),
                resource_ref=proposal.get("resource_ref"),
                parameter_name=proposal.get("parameter_name"),
                payload={"target_id": proposal.get("target_id"), "attempt": attempt},
            )
            safety_decision, safety_reason = self._evaluate_safety(proposal)

            if safety_decision == "DENIED":
                # Denials count against the candidate, so the cap must be
                # enforced before recording another one.
                retry_block = self._candidate_blocker_for(proposal, planner_state)
                if retry_block:
                    try:
                        self._block_candidate(proposal, retry_block, provenance, iteration, state_fp)
                    except EvidenceFailure:
                        stop_reason = "EVIDENCE_FAILURE"
                        break
                    if retry_block == "CANDIDATE_ATTEMPTS_EXHAUSTED":
                        # The candidate is spent, but other observed inputs may
                        # still be untried. Only stop when nothing is left.
                        if self._has_untried_candidate(planner_state, proposal):
                            self._emit_event("AGENT_REPLANNING", iteration=iteration,
                                             payload={"reason": retry_block})
                            continue
                        stop_reason = retry_block
                        self._emit_event("STOP_CONDITION_REACHED", iteration=iteration,
                                         action_id=proposal.get("action_id"),
                                         payload={"reason": stop_reason})
                        break
                    continue
                # Gate refused proposed action -> record, add REFUSAL observation, and replan!
                refusal_trace = self._handle_safety_denial(
                    proposal, safety_reason, provenance, iteration, state_fp
                )
                self.traces.append(_enrich_trace(refusal_trace, provenance, proposal,
                                                 self.current_plan_version))
                self._emit_event("AGENT_REPLANNING", iteration=iteration, payload={"reason": "safety_denial"})
                continue

            retry_block = self._candidate_blocker_for(proposal, planner_state)
            if retry_block:
                try:
                    self._block_candidate(proposal, retry_block, provenance, iteration, state_fp)
                except EvidenceFailure:
                    stop_reason = "EVIDENCE_FAILURE"
                    break
                if retry_block == "CANDIDATE_ATTEMPTS_EXHAUSTED":
                    # Same rule after a Gate approval: move on if anything is
                    # still untried, otherwise stop bounded.
                    if self._has_untried_candidate(planner_state, proposal):
                        self._emit_event("AGENT_REPLANNING", iteration=iteration,
                                         payload={"reason": retry_block})
                        continue
                    stop_reason = retry_block
                    self._emit_event("STOP_CONDITION_REACHED", iteration=iteration,
                                     action_id=proposal.get("action_id"),
                                     payload={"reason": stop_reason})
                    break
                continue

            # Control Mode check: Operator Approval for MANUAL or ASSISTED modes
            if self._requires_operator_approval(proposal):
                self.lifecycle_state = "WAITING_FOR_APPROVAL"
                self._pending_proposal = copy.deepcopy(proposal)
                self._pending_provenance = copy.deepcopy(provenance)
                self._pending_iteration = iteration
                self._pending_state_fp = state_fp
                self._approval_event.clear()
                self._pending_approval_decision = None
                self._pending_rejection_reason = None

                self._emit_event(
                    "PROPOSAL_WAITING_APPROVAL",
                    iteration=iteration,
                    action_id=action_id,
                    payload={
                        "plan_id": proposal.get("plan_id"),
                        "action_id": action_id,
                        "action_name": RUNNER_ACTION_CATALOG.get(action_id, {}).get("name", action_id),
                        "action_class": RUNNER_ACTION_CATALOG.get(action_id, {}).get("class", "UNKNOWN"),
                        "target_id": proposal.get("target_id"),
                        "reason_code": proposal.get("reason_code"),
                        "confidence": proposal.get("confidence"),
                        "resource_ref": proposal.get("resource_ref"),
                        "parameter_name": proposal.get("parameter_name"),
                        "safety_decision": safety_decision,
                        "requested_mode": provenance.get("requested_mode"),
                        "actual_mode": provenance.get("actual_mode"),
                        "decision_origin": provenance.get("decision_origin"),
                        "provider": provenance.get("provider"),
                        "model": provenance.get("model"),
                        "control_mode": self.control_mode,
                    },
                )

                # Cooperative wait for operator approval/rejection or stop/kill switch
                while not self._approval_event.is_set():
                    if self._stop_requested.is_set() or self.gate.kill_switch.is_active():
                        break
                    time.sleep(0.05)

                if self._stop_requested.is_set():
                    stop_reason = "OPERATOR_STOP_REQUESTED"
                    self._pending_proposal = None
                    self._emit_event("STOP_CONDITION_REACHED", iteration=iteration, payload={"reason": stop_reason})
                    break

                if self.gate.kill_switch.is_active():
                    stop_reason = "KILL_SWITCH_ACTIVE"
                    self._pending_proposal = None
                    self._emit_event("STOP_CONDITION_REACHED", iteration=iteration, payload={"reason": stop_reason})
                    break

                decision = self._pending_approval_decision
                rej_reason = self._pending_rejection_reason
                self._pending_proposal = None
                self._pending_approval_decision = None
                self._pending_rejection_reason = None

                if decision == "REJECTED":
                    self._operator_rejections += 1
                    self.lifecycle_state = "RUNNING"
                    self._emit_event(
                        "PROPOSAL_REJECTED",
                        iteration=iteration,
                        action_id=action_id,
                        payload={"plan_id": proposal.get("plan_id"), "reason": rej_reason or "OPERATOR_REJECTED"},
                    )
                    refusal_trace = self._handle_safety_denial(
                        proposal, rej_reason or "OPERATOR_REJECTED", provenance, iteration, state_fp
                    )
                    self.traces.append(refusal_trace)
                    self._emit_event("AGENT_REPLANNING", iteration=iteration, payload={"reason": "operator_rejection"})
                    continue

                elif decision == "APPROVED":
                    self._operator_approvals += 1
                    self.lifecycle_state = "RUNNING"
                    self._emit_event(
                        "PROPOSAL_APPROVED",
                        iteration=iteration,
                        action_id=action_id,
                        payload={"plan_id": proposal.get("plan_id")},
                    )

                    # INVARIANT 36: Safety Gate re-validates after manual approval
                    safety_decision_recheck, safety_reason_recheck = self._evaluate_safety(proposal)
                    if safety_decision_recheck == "DENIED":
                        refusal_trace = self._handle_safety_denial(
                            proposal, f"SAFETY_DENIED_AFTER_APPROVAL:{safety_reason_recheck}", provenance, iteration, state_fp
                        )
                        self.traces.append(refusal_trace)
                        self._emit_event("AGENT_REPLANNING", iteration=iteration, payload={"reason": "safety_denial_post_approval"})
                        continue
                else:
                    stop_reason = "APPROVAL_ABORTED"
                    break

            # Action approved by Gate (and operator if required) -> execute strictly through gate / safe capabilities
            self.approved_decisions += 1
            try:
                trace = self._execute_approved_action(
                    proposal, provenance, iteration, state_fp
                )
                _enrich_trace(trace, provenance, proposal, self.current_plan_version)
                self._persist_approved_decision(
                    proposal, provenance, trace, safety_reason, state_fp
                )
                self.traces.append(trace)
                self.observed_facts_added += trace.new_facts_count

                if trace.dispatched:
                    self._emit_event(
                        "ACTION_DISPATCHED",
                        iteration=iteration,
                        action_id=action_id,
                        payload={"target_id": self.target_id, "action_id": action_id},
                    )

                event_name = "ACTION_COMPLETED" if trace.outcome == "SUCCESS" else "ACTION_FAILED"
                self._emit_event(
                    event_name,
                    iteration=iteration,
                    step_id=step_id,
                    action_id=action_id,
                    attempt=attempt,
                    hypothesis_id=proposal.get("hypothesis_id"),
                    resource_ref=proposal.get("resource_ref"),
                    parameter_name=proposal.get("parameter_name"),
                    payload={
                        "decision_id": trace.decision_id,
                        "outcome": trace.outcome,
                        "dispatched": trace.dispatched,
                        "attempt": attempt,
                        "tool_call_ids": trace.tool_call_ids,
                        "duration_ms": trace.duration_ms,
                    },
                )

                if trace.result_evidence_id:
                    self._emit_event(
                        "EVIDENCE_RECORDED",
                        iteration=iteration,
                        step_id=step_id,
                        action_id=action_id,
                        evidence_id=trace.result_evidence_id,
                        payload={"evidence_id": trace.result_evidence_id, "type": "result"},
                    )

                if trace.observation_ids:
                    self._emit_event(
                        "OBSERVATION_RECEIVED",
                        iteration=iteration,
                        step_id=step_id,
                        action_id=action_id,
                        payload={"observation_ids": trace.observation_ids, "new_facts_count": trace.new_facts_count},
                    )

                self._emit_event(
                    "STATE_UPDATED",
                    iteration=iteration,
                    step_id=step_id,
                    payload={"facts_count": self.state_manager.get_fact_count(), "phase": self.state_manager.phase},
                )
                self._emit_event(
                    "BUDGET_UPDATED",
                    iteration=iteration,
                    step_id=step_id,
                    payload={"remaining_budget": self._with_run_budget(self.state_manager.get_state(), decisions_used)["remaining_budget"]},
                )
                new_findings = self.findings[self._last_finding_index:]
                self._last_finding_index = len(self.findings)
                if new_findings:
                    finding_records = [f for f in new_findings if isinstance(f, dict)]
                    new_finding_ids = [f.get("finding_id") for f in finding_records if f.get("finding_id")]
                    last_finding = new_findings[-1] if isinstance(new_findings[-1], dict) else {}
                    last_tc_id = last_finding.get("tool_call_id") or (trace.tool_call_ids[-1] if trace.tool_call_ids else None)
                    # Shared classifications agree; mixed batches follow the event's first finding_id.
                    primary_finding = next((f for f in finding_records if f.get("finding_id")),
                                           finding_records[0] if finding_records else {})
                    finding_metadata = {key: primary_finding[key] for key in ("classification", "family", "tool")
                                        if isinstance(primary_finding.get(key), str)}
                    classification = finding_metadata.get("classification")
                    if (classification == "VERIFIED_IN_LAB" and
                            primary_finding.get("verification_action") == "ACTION-WEB-003" and
                            primary_finding.get("path_input_evidence") is not True and
                            not any(name in str(primary_finding.get("input_ref", "")).lower()
                                    for name in ("file", "path", "template", "document", "download", "folder", "dir", "include"))):
                        classification = "INCONCLUSIVE"
                        finding_metadata["classification"] = classification
                    # REST verifies evidence after this emission. Its verified-set filtering and
                    # VERIFIED_IN_LAB evidence-subset downgrade cannot be established here.
                    finding_severity = ("HIGH" if classification == "IMPACT_PROVEN"
                                        else "MEDIUM" if classification == "VERIFIED_IN_LAB" else "INFO")
                    normalized_finding = None
                    if isinstance(primary_finding, dict) and primary_finding and primary_finding.get("finding_id"):
                        normalized_finding = {key: primary_finding[key] for key in (
                            "finding_id", "confidence", "resource_ref", "input_ref", "limitations", "timestamp_utc"
                        ) if primary_finding.get(key) is not None}
                        normalized_finding.update({key: value for key, value in finding_metadata.items() if key != "family"})
                        normalized_finding["severity"] = finding_severity
                        if "family" in finding_metadata:
                            normalized_finding["category"] = finding_metadata["family"]
                            if classification is not None:
                                normalized_finding["title"] = f"{finding_metadata['family']}: {classification}"
                        detail = primary_finding.get("reason", primary_finding.get("detail"))
                        if detail is not None:
                            normalized_finding["detail"] = detail
                        refs = primary_finding.get("result_evidence_refs", primary_finding.get("evidence_refs"))
                        if isinstance(refs, list):
                            normalized_finding["evidence_refs"] = [ref for ref in refs if isinstance(ref, str)]
                            normalized_finding["evidence_ids"] = list(normalized_finding["evidence_refs"])
                    self._emit_event(
                        "FINDING_CREATED",
                        iteration=iteration,
                        step_id=step_id,
                        action_id=action_id,
                        tool_call_id=last_tc_id,
                        finding_id=new_finding_ids[0] if new_finding_ids else None,
                        payload={
                            "findings_count": len(self.findings),
                            "findings_added": len(new_findings),
                            "new_finding_ids": new_finding_ids,
                            "step_id": step_id,
                            "tool_call_id": last_tc_id,
                            "evidence_ids": trace.evidence_ids,
                            **finding_metadata,
                            "severity": finding_severity,
                            **({"finding": normalized_finding} if normalized_finding is not None else {}),
                        },
                    )

            except EvidenceFailure as exc:
                stop_reason = f"EVIDENCE_FAILURE:{exc}"
                self._emit_event("EVIDENCE_VERIFICATION_FAILED", iteration=iteration, payload={"error": str(exc)})
                break

            # Decision-layer review runs once the finding is durable and before
            # progress accounting, so a weakened verdict counts as this step's
            # outcome rather than a separate progress event.
            if trace.dispatched and trace.outcome in ("SUCCESS", "FAILURE", "PARTIAL"):
                cap_res = self._last_capability_result
                if cap_res is not None:
                    try:
                        self._review_verification_artifact(proposal, cap_res, iteration)
                    except EvidenceFailure as exc:
                        stop_reason = f"EVIDENCE_FAILURE:{exc}"
                        self._emit_event("EVIDENCE_VERIFICATION_FAILED", iteration=iteration,
                                         payload={"error": str(exc)})
                        break

            # Progress check
            if self._coverage_duplicate_count >= 8:
                stop_reason = "COVERAGE_EXHAUSTED"
                self._emit_event("STOP_CONDITION_REACHED", iteration=iteration,
                                 payload={"reason": stop_reason})
                break
            current_fact_count = self.state_manager.get_fact_count()
            if current_fact_count > last_fact_count:
                last_fact_count = current_fact_count
                no_progress_counter = 0
            else:
                no_progress_counter += 1
                if no_progress_counter >= self.max_no_progress_cycles:
                    stop_reason = "NO_PROGRESS_LOOP"
                    self._emit_event("STOP_CONDITION_REACHED", iteration=iteration, payload={"reason": stop_reason})
                    break

            self._emit_event(
                "AGENT_REPLANNING",
                iteration=iteration,
                payload={"next_iteration": iteration + 1},
            )

        # Calculate final counts. Progress counters advance on the decision
        # itself, so a stop that skips the trace (evidence failure) still
        # reports the approved or denied action that actually happened.
        approved_count = max(self.approved_decisions,
                             sum(1 for t in self.traces if t.safety_decision == "APPROVED"))
        denied_count = max(self.denied_decisions,
                           sum(1 for t in self.traces if t.safety_decision == "DENIED"))
        obs_added_count = max(self.observed_facts_added,
                              sum(t.new_facts_count for t in self.traces))

        self._current_iteration = None
        self._current_step_id = None
        if self.gate.kill_switch.is_active() or self._stop_requested.is_set():
            self.lifecycle_state = "STOPPED"
            self._emit_event("RUN_STOPPED", payload={"stop_reason": stop_reason})
        elif stop_reason.startswith(("provider_unavailable_halt", "hybrid_not_implemented_halt")):
            self.lifecycle_state = "FAILED"
            self._emit_event("RUN_FAILED", payload={"stop_reason": stop_reason,
                "error": last_provenance.get("fallback_reason"),
                "provider": last_provenance.get("provider"), "model": last_provenance.get("model")})
        elif stop_reason.startswith("EVIDENCE_FAILURE"):
            # Evidence failure is a bounded stop, not a successful completion.
            self.lifecycle_state = "FAILED"
            self._emit_event("RUN_FAILED", payload={"stop_reason": stop_reason,
                "error": "evidence write failed"})
        else:
            self.lifecycle_state = "COMPLETED"
            self._emit_event(
                "RUN_COMPLETED",
                payload={
                    "stop_reason": stop_reason,
                    "decisions_count": decisions_used,
                    "network_dispatch_count": self.gate.network_dispatch_count,
                    "approved_actions_count": approved_count,
                    "denied_actions_count": denied_count,
                },
            )

        return AutonomousRunReport(
            run_id=self.run_id,
            target_id=self.target_id,
            requested_planner_mode=self.requested_planner_mode,
            actual_planner_mode=last_provenance.get("actual_mode", "RULE"),
            provider=last_provenance.get("provider", "rule_engine"),
            model=last_provenance.get("model", "none"),
            decisions_count=decisions_used,
            approved_actions_count=approved_count,
            denied_actions_count=denied_count,
            network_dispatch_count=self.gate.network_dispatch_count,
            unsafe_dispatch_count=self.unsafe_dispatch_count,
            observations_added_count=obs_added_count,
            stop_reason=stop_reason,
            traces=self.traces,
            final_state={
                **self._with_run_budget(self.state_manager.get_state(), decisions_used),
                "coverage": self.coverage_ledger.summary(),
            },
            evidence_refs=list(self.evidence_refs),
            findings=list(self.findings),
            active_verifications_count=self.active_verifications_count,
            control_mode=self.control_mode,
            pause_count=self._pause_count,
            operator_approvals_count=self._operator_approvals,
            operator_rejections_count=self._operator_rejections,
            plan_versions_count=len(self.plan_versions),
            ac02_orphan_subgoals=list(self.ac02_orphan_subgoals),
            kept_plan_counts=dict(self.kept_plan_counts),
            hypothesis_evidence_count=self.hypothesis_evidence_count,
        )
