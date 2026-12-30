"""Run history indexing, timeline reconstruction, and experiment comparison service."""
from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dashboards.app.backend.event_sink import EventSink, redact_event_payload
from dashboards.app.backend.execution_observability import project_observability
from dashboards.app.backend.models import (
    ActionSequenceItem,
    ComparisonMetric,
    DataOrigin,
    PlannerVerificationStatus,
    RunComparisonResponse,
    RunExecutionResponse,
    RunHistoryItem,
    RunHistoryResponse,
    RunLogEntry,
    RunLogsResponse,
    RunTimelineResponse,
    TimelineEventItem,
    SECURITY_FINDING_CLASSES,
)
from dashboards.app.backend.run_manager import RunManager
from runtime.evidence.evidence_readonly import (
    MAX_FILE_BYTES,
    bounded_bytes,
    no_link_ancestors,
    read_object,
    verify_records,
)
from runtime.lab.capability_registry import ACTION_EXECUTION_DETAILS

_MAX_EVENTS_STREAM_BYTES = 16 * 1024 * 1024


def _parse_iso_or_none(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        clean = ts.replace("Z", "+00:00")
        return datetime.fromisoformat(clean)
    except Exception:
        return None


def _calc_duration_ms(start_ts: Optional[str], end_ts: Optional[str]) -> Optional[int]:
    dt_start = _parse_iso_or_none(start_ts)
    dt_end = _parse_iso_or_none(end_ts)
    if dt_start and dt_end:
        if dt_start.tzinfo is None or dt_end.tzinfo is None:
            return None
        diff = (dt_end - dt_start).total_seconds()
        return int(diff * 1000) if diff >= 0 else None
    return None


def _delta(a: int | None, b: int | None) -> int | None:
    return b - a if a is not None and b is not None else None


def _text(value, default=None):
    return value if type(value) is str else default


def recorded_report(run_dir: Path) -> dict:
    """One bounded identity boundary for every history/report reader."""
    for path in [run_dir / "report.json", *sorted(run_dir.glob("autonomous_pentest_report-*.json")),
                 *sorted(run_dir.glob("*summary*.json"))]:
        if path.is_file():
            data = read_object(path, run_dir)
            if data.get("run_id", run_dir.name) != run_dir.name:
                raise ValueError("report run identity mismatch")
            return data
    return {}


def _recorded_origin(report: dict) -> Tuple[Optional[DataOrigin], Optional[bool]]:
    origin = report.get("data_origin")
    simulated = report.get("simulated")
    return (origin if origin in ("REAL_LAB", "SYNTHETIC_DEMO", "SIMULATED_FIXTURE") else None,
            simulated if type(simulated) is bool else None)


def classify_event_level(ev_type: str, payload: Optional[Dict[str, Any]] = None) -> str:
    p = payload if isinstance(payload, dict) else {}
    state_val = str(p.get("state") or p.get("status") or "").upper()
    if (
        ev_type in (
            "RUN_FAILED", "ACTION_FAILED", "TOOL_CALL_FAILED",
            "PLANNER_FAILED", "PLANNER_OUTPUT_INVALID", "EVIDENCE_VERIFICATION_FAILED",
        )
        or state_val in ("FAILED", "TIMEOUT", "ERROR")
        or bool(p.get("error"))
    ):
        return "ERROR"
    if (
        ev_type in (
            "FINDING_CREATED", "SAFETY_DENIED", "EMERGENCY_STOP_ACTIVATED",
            "KILL_SWITCH_ACTIVATED", "PROPOSAL_REJECTED",
        )
        or (ev_type == "VERIFICATION_COMPLETED" and p.get("classification") in ("VERIFIED_IN_LAB", "SIGNAL", "CANDIDATE"))
        or (ev_type == "WORKFLOW_CHECK_RECORDED" and state_val == "FAIL")
    ):
        return "SECURITY"
    if (
        ev_type in (
            "PLANNER_FALLBACK", "PLANNER_REQUEST_RETRIED", "PLANNER_TERMINAL_GUARD",
            "RUN_PAUSED", "RUN_STOPPED", "STOP_CONDITION_REACHED",
        )
        or state_val in ("DENIED", "BLOCKED", "CANCELLED", "RETRIED")
    ):
        return "WARN"
    return "INFO"


def _format_event_summary(ev_type: str, raw: Dict[str, Any], payload: Dict[str, Any]) -> Tuple[str, str]:
    title = ev_type.replace("_", " ").title()
    action_id = raw.get("action_id") or payload.get("action_id") or "UNKNOWN"
    if ev_type == "RUN_STARTED":
        desc = f"Run initialized in {payload.get('control_mode', 'UNKNOWN')} mode."
    elif ev_type == "PLANNER_PROPOSED":
        desc = f"Planner proposed {action_id} ({payload.get('actual_mode', 'UNKNOWN')})."
    elif ev_type == "SAFETY_PERMITTED":
        desc = f"Safety Gate permitted {action_id}."
    elif ev_type == "SAFETY_DENIED":
        desc = f"Safety Gate denied {action_id}: {payload.get('reason', 'Policy violation')}."
    elif ev_type == "ACTION_DISPATCHED":
        desc = f"Network action {action_id} dispatched to isolated ShopLab target."
    elif ev_type == "OBSERVATION_RECEIVED":
        desc = f"Observation recorded ({payload.get('new_facts_count', 0)} new fact(s))."
    elif ev_type == "EVIDENCE_RECORDED":
        desc = f"Cryptographic evidence persisted ({payload.get('evidence_id', 'EV')})."
    elif ev_type == "EVIDENCE_VERIFIED":
        desc = f"Hash integrity verified ({payload.get('records', 0)} record(s))."
    elif ev_type == "TOOL_CALL_STARTED":
        desc = f"Started {payload.get('tool_name', action_id)} (attempt {payload.get('attempt', 1)})."
    elif ev_type == "TOOL_CALL_PROGRESS":
        desc = payload.get("last_activity") or f"{payload.get('tool_name', 'Tool')} progress: {payload.get('stage', '')}".strip()
    elif ev_type in ("TOOL_CALL_COMPLETED", "TOOL_CALL_FAILED"):
        desc = payload.get("last_activity") or f"{payload.get('tool_name', 'Tool')} {payload.get('state', ev_type)}."
    elif ev_type == "WORKFLOW_CHECK_RECORDED":
        desc = f"Workflow check {payload.get('check', '')}: {payload.get('state') or payload.get('status', '')} ({payload.get('method', '')} {payload.get('route', '')})."
    elif ev_type == "FINDING_CREATED":
        desc = f"Recorded {payload.get('findings_added', payload.get('findings_count', 0))} finding(s) for {action_id}."
    elif ev_type in ("RUN_COMPLETED", "RUN_FAILED", "RUN_STOPPED"):
        desc = f"Execution ended. Reason: {payload.get('stop_reason', payload.get('error', 'FINISHED'))}."
    else:
        desc = payload.get("last_activity") or f"Execution step {ev_type} logged."
    return title, desc


def read_run_events(
    run_dir: Optional[Path],
    run_id: str,
    *,
    event_sink: Optional[EventSink] = None,
) -> List[Dict[str, Any]]:
    """Load run events from <run_dir>/events.jsonl and merge/deduplicate with live EventSink."""
    merged_by_seq: Dict[int, Dict[str, Any]] = {}
    seen_event_ids: Set[str] = set()
    next_fallback_seq = 1

    if run_dir is not None:
        events_file = run_dir / "events.jsonl"
        if events_file.is_file():
            try:
                run_dir_abs = Path(run_dir).absolute()
                events_abs = events_file.absolute()
                no_link_ancestors(run_dir_abs)
                no_link_ancestors(events_abs)
                if not events_abs.resolve().is_relative_to(run_dir_abs.resolve()):
                    raise ValueError("events file outside run directory")
                if events_file.stat().st_size <= MAX_FILE_BYTES:
                    raw_lines = bounded_bytes(events_file, run_dir).decode("utf-8", errors="replace").splitlines()
                else:
                    raw_lines = []
                    total_bytes = 0
                    with events_file.open("rb") as handle:
                        for raw_line in handle:
                            total_bytes += len(raw_line)
                            if total_bytes > _MAX_EVENTS_STREAM_BYTES:
                                break
                            raw_lines.append(raw_line.decode("utf-8", errors="replace"))
            except Exception:
                raw_lines = []
            for line in raw_lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    raw = json.loads(line)
                except Exception:
                    continue
                if not isinstance(raw, dict) or raw.get("run_id") != run_id or not isinstance(raw.get("type"), str):
                    continue
                if raw.get("payload") is not None and not isinstance(raw["payload"], dict):
                    continue
                seq = raw.get("seq")
                if type(seq) is not int or seq < 1:
                    seq = next_fallback_seq
                next_fallback_seq = max(next_fallback_seq, seq + 1)
                ev = redact_event_payload(raw)
                ev["seq"] = seq
                ev["payload"] = ev.get("payload") or {}
                merged_by_seq[seq] = ev
                if isinstance(ev.get("event_id"), str):
                    seen_event_ids.add(ev["event_id"])

    if event_sink is not None:
        if merged_by_seq and hasattr(event_sink, "seed_run_seq"):
            try:
                event_sink.seed_run_seq(run_id, max(merged_by_seq))
            except Exception:
                pass
        try:
            live_items = event_sink.get_history(run_id=run_id, limit=None)
        except TypeError:
            live_items = event_sink.get_history(run_id=run_id, limit=10000)
        for live in live_items:
            if not isinstance(live, dict) or live.get("run_id") != run_id:
                continue
            eid = live.get("event_id")
            seq = live.get("seq")
            if type(seq) is not int or seq < 1:
                if isinstance(eid, str) and eid in seen_event_ids:
                    continue
                seq = next_fallback_seq
            next_fallback_seq = max(next_fallback_seq, seq + 1)
            ev = dict(live)
            ev["seq"] = seq
            ev["payload"] = redact_event_payload(ev.get("payload") or {})
            if seq not in merged_by_seq:
                merged_by_seq[seq] = ev
            elif isinstance(eid, str):
                merged_by_seq[seq] = ev

    return [merged_by_seq[s] for s in sorted(merged_by_seq)]


class RunIndex:
    """Filesystem-backed index for canonical execution runs and timeline reconstruction."""

    def __init__(
        self,
        run_roots: Optional[List[Path]] = None,
        run_manager: Optional[RunManager] = None,
    ) -> None:
        self.roots: List[Path] = run_roots or [
            ROOT / "evidence" / "runtime",
            ROOT / "scripts" / "demo" / "demo-output",
        ]
        self.roots = [Path(root).absolute() for root in self.roots]
        self.run_manager = run_manager

    def validate_run_id(self, run_id: str) -> None:
        """Validate run_id format to prevent path traversal."""
        if type(run_id) is not str or len(run_id) > 128 or not re.fullmatch(r"[a-zA-Z0-9_\-]+", run_id):
            raise ValueError(f"Invalid run_id format: {run_id}")

    def find_run_dir(self, run_id: str) -> Optional[Path]:
        """Locate run directory across approved roots with path containment validation."""
        self.validate_run_id(run_id)
        search_roots = list(self.roots)
        if self.run_manager is not None:
            mgr_root = Path(self.run_manager.output_root).absolute()
            if mgr_root not in search_roots:
                search_roots.append(mgr_root)
        for root in search_roots:
            try:
                no_link_ancestors(root)
                cand = (root / run_id).absolute()
                no_link_ancestors(cand)
                if cand.is_dir() and cand.is_relative_to(root.resolve()):
                    return cand
            except (OSError, ValueError):
                continue
        return None

    def _determine_planner_verification(
        self,
        requested: str,
        actual: str,
        provider: Optional[str] = None,
        fallback_reason: Optional[str] = None,
    ) -> str:
        req_upper = _text(requested, "UNKNOWN").upper()
        act_upper = _text(actual, "UNKNOWN").upper()
        if req_upper == "HYBRID":
            return PlannerVerificationStatus.HYBRID_NOT_IMPLEMENTED.value
        if req_upper in ("LLM", "LLM-UNAVAILABLE"):
            if act_upper == "RULE":
                return PlannerVerificationStatus.LLM_FALLBACK_TO_RULE.value
            if act_upper == "NOT_RUN":
                return PlannerVerificationStatus.LLM_PROVIDER_NOT_AVAILABLE.value
            if act_upper == "LLM" and provider not in (None, "none", "rule_engine", "mock"):
                return PlannerVerificationStatus.LLM_PROVIDER_RECORDED.value
        if act_upper == "RULE":
            return PlannerVerificationStatus.RULE_EXECUTED.value
        return PlannerVerificationStatus.UNKNOWN.value

    def _extract_run_item(self, run_dir: Path, *, verify: bool = True) -> Optional[RunHistoryItem]:
        """Read recorded metadata; absent counters and unverified claims stay unknown."""
        run_id = run_dir.name
        try:
            self.validate_run_id(run_id)
            integrity = (verify_records(run_dir / "assessment" if (run_dir / "assessment").is_dir() else run_dir, run_id)
                         if verify else None)
            rep_data = recorded_report(run_dir)
            provenance = rep_data.get("planner_provenance", {})
            if type(provenance) is not dict:
                raise ValueError("invalid planner provenance")
            def field(*keys, default=None):
                for key in keys:
                    if key in rep_data:
                        return rep_data[key]
                    if key in provenance:
                        return provenance[key]
                return default
            def count(*keys):
                value = field(*keys)
                return value if type(value) is int and value >= 0 else None
            def text(*keys, default=None):
                return _text(field(*keys), default)
            req_mode = text("requested_planner_mode", "requested_mode", default="UNKNOWN")
            act_mode = text("actual_planner_mode", "actual_mode", default="UNKNOWN")
            provider = text("provider")
            fallback = text("fallback_reason")
            start = text("started_at_utc")
            end = text("ended_at_utc")
            # Record timestamps measure artifact creation, not execution duration.
            created = text("created_at_utc", "generated_at_utc")
            stop = text("stop_reason")
            state = text("state", "outcome", default="INCOMPLETE")
            if state not in {"COMPLETED", "FAILED", "BLOCKED", "STOPPED", "RUNNING", "PAUSED", "INCOMPLETE"}:
                state = "INCOMPLETE"
            if rep_data.get("pipeline_control_completed") is True:
                state = "COMPLETED"
            if stop in ("EMERGENCY_KILL_SWITCH_ACTIVATED", "KILL_SWITCH_ACTIVATED"):
                state = "BLOCKED"
            elif stop in ("STOP_REQUESTED", "MANUAL_STOP"):
                state = "STOPPED"
            elif stop and stop.startswith("provider_unavailable_halt"):
                state = "FAILED"
            findings = rep_data.get("findings")
            data_origin, simulated = _recorded_origin(rep_data)
            return RunHistoryItem(
                run_id=run_id, created_at_utc=created, started_at_utc=start,
                ended_at_utc=end, duration_ms=_calc_duration_ms(start, end),
                scenario=text("scenario", "scenario_id", default="UNKNOWN"),
                target_id=text("target_id", "target", default="UNKNOWN"),
                planner_requested=req_mode, planner_actual=act_mode,
                planner_verification=self._determine_planner_verification(req_mode, act_mode, provider, fallback),
                provider=provider, model=text("model"),
                control_mode=text("control_mode", default="UNKNOWN"), fallback_reason=fallback,
                state=state, outcome=state, stop_reason=stop,
                iterations=count("decisions_count", "iterations"), proposals=count("decisions_count", "proposals"),
                permits=count("approved_actions_count", "permits_count"),
                denials=count("denied_actions_count", "denials_count"),
                network_dispatches=count("network_dispatch_count", "network_dispatches"),
                observations=count("observations_added_count", "observations"),
                evidence_count=integrity.record_count if integrity else None,
                verified_evidence_count=integrity.verified_count if integrity else None,
                evidence_integrity=integrity.state if integrity else "NOT_VERIFIED",
                findings_count=sum(type(f) is dict and type(f.get("classification")) is str
                                   and f["classification"] in SECURITY_FINDING_CLASSES
                                   for f in findings) if type(findings) is list else None,
                pause_count=count("pause_count"), operator_approvals=count("operator_approvals_count"),
                operator_rejections=count("operator_rejections_count"),
                data_origin=data_origin,
                simulated=simulated,
            )
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            return RunHistoryItem(run_id=run_id, evidence_count=0 if verify else None,
                                  stop_reason="CORRUPT_OR_INCOMPLETE",
                                  evidence_integrity="FAILED")

    def _current_item(self) -> Optional[RunHistoryItem]:
        if not self.run_manager:
            return None
        run_stat, agent_stat, safety_stat, evidence_stat, _ = self.run_manager.get_snapshot()
        if not run_stat.run_id:
            return None
        verification = self._determine_planner_verification(
            requested=run_stat.planner,
            actual=agent_stat.actual_mode,
            provider=agent_stat.provider,
            fallback_reason=agent_stat.fallback_reason,
        )
        duration = _calc_duration_ms(run_stat.started_at_utc, run_stat.ended_at_utc)
        return RunHistoryItem(
            run_id=run_stat.run_id,
            created_at_utc=run_stat.started_at_utc,
            started_at_utc=run_stat.started_at_utc,
            ended_at_utc=run_stat.ended_at_utc,
            duration_ms=duration,
            scenario=run_stat.scenario,
            target_id=run_stat.target,
            planner_requested=run_stat.planner.upper(),
            planner_actual=agent_stat.actual_mode.upper(),
            planner_verification=verification,
            provider=agent_stat.provider,
            model=agent_stat.model,
            control_mode=run_stat.control_mode,
            fallback_reason=agent_stat.fallback_reason,
            state=run_stat.state.value,
            outcome=run_stat.state.value,
            stop_reason=run_stat.stop_reason,
            iterations=run_stat.decisions_count,
            proposals=run_stat.decisions_count,
            permits=safety_stat.permits_count,
            denials=safety_stat.denials_count,
            network_dispatches=safety_stat.network_dispatches,
            observations=agent_stat.facts_count,
            evidence_count=evidence_stat.count,
            verified_evidence_count=None,
            evidence_integrity="NOT_VERIFIED",
            findings_count=0,
            pause_count=run_stat.pause_count,
            operator_approvals=run_stat.operator_approvals,
            operator_rejections=run_stat.operator_rejections,
            data_origin=run_stat.data_origin,
            simulated=run_stat.simulated,
        )

    def _terminal_integrity(self, item: RunHistoryItem) -> RunHistoryItem:
        if item.state not in ("COMPLETED", "FAILED", "STOPPED") and not (item.state == "BLOCKED" and item.ended_at_utc):
            return item
        if self.run_manager.output_root not in self.roots:
            return item
        try:
            run_dir = self.run_manager._validate_run_dir(item.run_id)
        except (OSError, ValueError):
            return item
        assessment = run_dir / "assessment"
        integrity = verify_records(assessment if assessment.is_dir() else run_dir, item.run_id)
        item.evidence_count = integrity.record_count
        item.verified_evidence_count = integrity.verified_count
        item.evidence_integrity = integrity.state
        return item

    def list_runs(
        self,
        planner: Optional[str] = None,
        control_mode: Optional[str] = None,
        state: Optional[str] = None,
        scenario: Optional[str] = None,
        search: Optional[str] = None,
        limit: Optional[int] = None,
        offset: int = 0,
        include_test_runs: bool = True,
        verify_evidence: bool = True,
    ) -> RunHistoryResponse:
        """Scan canonical run directories and return filtered, chronologically sorted run history."""
        seen_run_ids: Set[str] = set()
        items: List[RunHistoryItem] = []
        if (limit is not None and (type(limit) is not int or not 1 <= limit <= 100)) or type(offset) is not int or offset < 0:
            raise ValueError("invalid history pagination")
        directories: Dict[str, Path] = {}

        current = self._current_item()
        if current:
            seen_run_ids.add(current.run_id)
            items.append(current)

        # 2. Scan directories from roots
        for root in self.roots:
            try:
                no_link_ancestors(root)
            except (OSError, ValueError):
                continue
            if not root.is_dir():
                continue
            for entry in root.iterdir():
                if not entry.is_dir() or entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
                    continue
                run_id = entry.name
                if run_id in seen_run_ids:
                    continue
                seen_run_ids.add(run_id)
                if not include_test_runs and re.match(r"^(TEST-|RUN-TEST-|RUN-SL\d+-TEST-)", run_id, re.I):
                    continue

                directories[run_id] = entry
                item = self._extract_run_item(entry, verify=verify_evidence and limit is None)
                if item:
                    items.append(item)

        # 3. Apply filters
        filtered: List[RunHistoryItem] = []
        for it in items:
            if not include_test_runs and re.match(r"^(TEST-|RUN-TEST-|RUN-SL\d+-TEST-)", it.run_id, re.I):
                continue
            if planner:
                p_filter = planner.upper()
                if (
                    p_filter not in it.planner_requested.upper()
                    and p_filter not in it.planner_actual.upper()
                    and p_filter not in it.planner_verification.upper()
                ):
                    continue

            if control_mode:
                if control_mode.upper() != (it.control_mode or "").upper():
                    continue

            if state:
                if state.upper() != (it.state or "").upper():
                    continue

            if scenario:
                if scenario.upper() != (it.scenario or "").upper():
                    continue

            if search:
                s_lower = search.lower()
                matches = (
                    s_lower in it.run_id.lower()
                    or s_lower in (it.stop_reason or "").lower()
                    or s_lower in it.target_id.lower()
                    or s_lower in it.planner_verification.lower()
                )
                if not matches:
                    continue

            filtered.append(it)

        # 4. Sort chronologically descending
        filtered.sort(
            key=lambda x: x.started_at_utc or x.created_at_utc or "",
            reverse=True,
        )

        total = len(filtered)
        if limit is not None:
            # ponytail: scan metadata for sorting; verify only the requested page.
            # A persistent index is warranted only if metadata scanning becomes slow.
            filtered = filtered[offset:offset + limit]
            if verify_evidence:
                filtered = [self._extract_run_item(directories[item.run_id])
                            if item.run_id in directories else item for item in filtered]
        if verify_evidence and current and any(item is current for item in filtered):
            self._terminal_integrity(current)
        return RunHistoryResponse(runs=filtered, total_count=total)

    def get_run(self, run_id: str, *, verify_evidence: bool = True) -> Optional[RunHistoryItem]:
        """Fetch single run details by run_id."""
        self.validate_run_id(run_id)

        current = self._current_item()
        if current and current.run_id == run_id:
            return self._terminal_integrity(current) if verify_evidence else current

        run_dir = self.find_run_dir(run_id)
        if not run_dir:
            return None

        return self._extract_run_item(run_dir, verify=verify_evidence)

    def get_run_timeline(self, run_id: str) -> Optional[RunTimelineResponse]:
        """Reconstruct chronological timeline events from events.jsonl or evidence artifacts."""
        self.validate_run_id(run_id)
        run_dir = self.find_run_dir(run_id)
        if not run_dir:
            return None

        events: List[TimelineEventItem] = []
        raw_events = read_run_events(run_dir, run_id)
        if raw_events:
            for step_idx, raw in enumerate(raw_events, 1):
                ev_type = raw.get("type", "EVENT")
                payload = raw.get("payload") or {}
                title, desc = _format_event_summary(ev_type, raw, payload)
                seq_val = raw.get("seq")
                attempt_val = raw.get("attempt") or payload.get("attempt")
                events.append(TimelineEventItem(
                    step_index=step_idx,
                    event_id=raw.get("event_id", f"EVT-{step_idx}"),
                    run_id=run_id,
                    type=ev_type,
                    timestamp_utc=raw.get("timestamp_utc", ""),
                    seq=seq_val if type(seq_val) is int else step_idx,
                    phase=raw.get("phase"),
                    iteration=raw.get("iteration"),
                    agent_id=raw.get("agent_id") or payload.get("agent_id"),
                    step_id=raw.get("step_id") or payload.get("step_id"),
                    tool_call_id=raw.get("tool_call_id") or payload.get("tool_call_id"),
                    attempt=attempt_val if type(attempt_val) is int else None,
                    action_id=raw.get("action_id") or payload.get("action_id"),
                    evidence_id=_text(raw.get("evidence_id") or payload.get("evidence_id")),
                    finding_id=_text(raw.get("finding_id") or payload.get("finding_id")),
                    level=classify_event_level(ev_type, payload),
                    title=title,
                    description=desc,
                    payload=payload,
                ))
            return RunTimelineResponse(run_id=run_id, events=events)

        # Only display report traces that actually exist. Never synthesize a
        # start, permission, dispatch or completion from filesystem timestamps.
        try:
            report = recorded_report(run_dir)
        except (OSError, ValueError, TypeError, RecursionError):
            return RunTimelineResponse(run_id=run_id)
        traces = report.get("traces", [])
        if type(traces) is not list:
            return RunTimelineResponse(run_id=run_id)
        for trace in traces[:1024]:
            if type(trace) is not dict:
                continue
            events.append(TimelineEventItem(
                step_index=len(events) + 1, event_id=f"REPORTED-TRACE-{len(events) + 1}",
                run_id=run_id, type="TRACE_RECORDED", timestamp_utc=_text(trace.get("timestamp_utc"), ""),
                iteration=trace.get("iteration") if type(trace.get("iteration")) is int else None,
                agent_id=trace.get("agent_id"),
                step_id=trace.get("step_id"),
                action_id=(trace.get("proposal") or {}).get("action_id") if isinstance(trace.get("proposal"), dict) else trace.get("action_id"),
                title="Recorded report trace", description="Report metadata; event ledger not available.",
                payload=redact_event_payload(trace),
            ))
        return RunTimelineResponse(run_id=run_id, events=events)

    def _reconstruct_legacy_execution(
        self,
        run_dir: Path,
        run_id: str,
        rep_data: Dict[str, Any],
        events: List[Dict[str, Any]],
    ) -> RunExecutionResponse:
        data_origin, simulated = _recorded_origin(rep_data)
        item = self._extract_run_item(run_dir, verify=False)
        state = item.state if item else _text(rep_data.get("state"), "INCOMPLETE")
        mode = _text(rep_data.get("mode"), "SYNTHETIC_DEMO" if data_origin == "SYNTHETIC_DEMO" else "UNKNOWN")
        control_mode = _text(rep_data.get("control_mode"), "UNKNOWN")
        exec_scope = _text(rep_data.get("execution_scope"), "combined")
        target_id = _text(rep_data.get("target_id"), "UNKNOWN")
        started = _text(rep_data.get("started_at_utc"))
        ended = _text(rep_data.get("ended_at_utc"))
        if not started and events:
            started = _text(events[0].get("timestamp_utc"))
        if not ended and events and state in ("COMPLETED", "FAILED", "STOPPED", "BLOCKED"):
            ended = _text(events[-1].get("timestamp_utc"))

        exec_state: Dict[str, Any] = {
            "run_id": run_id,
            "goal": f"{exec_scope.title()} assessment on {target_id} ({mode})",
            "state": state,
            "mode": mode,
            "control_mode": control_mode,
            "execution_scope": exec_scope,
            "target_id": target_id,
            "data_origin": data_origin,
            "simulated": simulated,
            "started_at_utc": started,
            "ended_at_utc": ended,
            "duration_ms": _calc_duration_ms(started, ended),
            "agents": {},
            "steps": {},
            "step_order": [],
            "tool_calls": {},
            "tool_call_order": [],
            "planned_scope": {
                "execution_scope": exec_scope,
                "mode": mode,
                "control_mode": control_mode,
                "target_id": target_id,
            },
        }

        assessment_dir = run_dir / "assessment" if (run_dir / "assessment").is_dir() else run_dir
        for scope_file in sorted(assessment_dir.glob("dashboard_run_scope-*.json")):
            try:
                scope_obj = read_object(scope_file, run_dir)
                if scope_obj.get("run_id") == run_id:
                    exec_state["planned_scope"].update({
                        "execution_scope": scope_obj.get("execution_scope", exec_scope),
                        "external_scanners": scope_obj.get("external_scanners", []),
                        "authenticated_workflow": bool(scope_obj.get("authenticated_workflow_approved")),
                        "active_verification": bool(scope_obj.get("active_verification_approved")),
                    })
                    break
            except Exception:
                continue

        if exec_scope != "workflow":
            ar = RunManager._ensure_exec_agent(exec_state, "autonomous-runner")
            ar["state"] = state
            ar["is_executed"] = True
            ar["started_at_utc"] = started
            ar["ended_at_utc"] = ended
            ar["duration_ms"] = _calc_duration_ms(started, ended)

        # Replay recorded events into steps/agents/tool_calls
        for ev in events:
            ev_type = ev.get("type", "")
            payload = ev.get("payload") or {}
            ts = ev.get("timestamp_utc")
            iteration = ev.get("iteration")
            action_id = ev.get("action_id") or payload.get("action_id")
            agent_id = ev.get("agent_id") or payload.get("agent_id") or (
                "workflow-executor" if ev_type.startswith("WORKFLOW_") else "autonomous-runner"
            )
            step_id = ev.get("step_id") or payload.get("step_id")
            if not step_id and type(iteration) is int and iteration >= 1:
                step_id = f"STEP-{run_id.removeprefix('RUN-DASH-')[:8]}-{iteration:03d}"
            agent_node = RunManager._ensure_exec_agent(exec_state, agent_id)
            if step_id:
                step_node = RunManager._ensure_exec_step(
                    exec_state, step_id, iteration=iteration, agent_id=agent_id,
                    phase=ev.get("phase"), action_id=action_id, ts=ts,
                )
                if step_id not in agent_node["step_ids"]:
                    agent_node["step_ids"].append(step_id)
                if ev_type == "PLANNER_PROPOSED":
                    step_node["action_id"] = action_id
                    step_node["hypothesis_id"] = payload.get("hypothesis_id")
                    step_node["resource_ref"] = payload.get("resource_ref")
                    step_node["parameter_name"] = payload.get("parameter_name")
                elif ev_type == "SAFETY_PERMITTED":
                    step_node["safety_decision"] = "APPROVED"
                    step_node["safety_reason"] = "SAFETY_GATE_PASSED"
                elif ev_type == "SAFETY_DENIED":
                    step_node["safety_decision"] = "DENIED"
                    step_node["safety_reason"] = payload.get("reason")
                    step_node["outcome"] = "DENIED"
                    step_node["state"] = "DENIED"
                    step_node["ended_at_utc"] = ts
                elif ev_type == "ACTION_COMPLETED":
                    step_node["state"] = "COMPLETED"
                    step_node["outcome"] = payload.get("outcome") or "SUCCESS"
                    step_node["ended_at_utc"] = ts
                elif ev_type == "ACTION_FAILED":
                    step_node["state"] = "FAILED"
                    step_node["outcome"] = payload.get("outcome") or "FAILURE"
                    step_node["ended_at_utc"] = ts
                elif ev_type == "EVIDENCE_RECORDED" and payload.get("evidence_id"):
                    eid = payload["evidence_id"]
                    if eid not in step_node["evidence_ids"]:
                        step_node["evidence_ids"].append(eid)
                elif ev_type == "FINDING_CREATED":
                    for fid in payload.get("new_finding_ids") or []:
                        if isinstance(fid, str) and fid not in step_node["finding_ids"]:
                            step_node["finding_ids"].append(fid)
                if step_node["state"] == "RUNNING" and state in ("COMPLETED", "FAILED", "STOPPED", "BLOCKED"):
                    step_node["state"] = state
                    step_node["ended_at_utc"] = step_node.get("ended_at_utc") or ended

            if ev_type == "PLANNER_PROPOSED" and payload.get("actual_mode") == "LLM":
                for tc in exec_state["tool_calls"].values():
                    if (
                        tc.get("agent_id") == "llm-planner"
                        and (tc.get("step_id") == step_id or step_id is None)
                        and tc.get("state") == "RUNNING"
                    ):
                        tc["state"] = "COMPLETED"
                        tc["stage"] = "COMPLETED"
                        tc["ended_at_utc"] = tc.get("ended_at_utc") or ts
                        tc["updated_at_utc"] = ts or tc.get("updated_at_utc")
                        if tc.get("duration_ms") is None:
                            tc["duration_ms"] = _calc_duration_ms(tc.get("started_at_utc"), tc["ended_at_utc"])
                llm_agent = exec_state["agents"].get("llm-planner")
                if llm_agent is not None:
                    llm_agent["state"] = "COMPLETED"
                    llm_agent["ended_at_utc"] = llm_agent.get("ended_at_utc") or ts

            tc_id = ev.get("tool_call_id") or payload.get("tool_call_id")
            if ev_type in ("PLANNER_REQUEST_STARTED", "PLANNER_REQUEST_RETRIED") and tc_id:
                calls = exec_state["tool_calls"]
                if ev_type == "PLANNER_REQUEST_RETRIED":
                    prev_id = payload.get("previous_tool_call_id")
                    if isinstance(prev_id, str) and prev_id in calls and prev_id != tc_id:
                        calls[prev_id]["state"] = "RETRIED"
                        calls[prev_id]["stage"] = "RETRIED"
                        calls[prev_id]["ended_at_utc"] = ts
                        calls[prev_id]["error"] = payload.get("reason")
                if tc_id not in calls:
                    calls[tc_id] = {
                        "tool_call_id": tc_id,
                        "tool_name": "llm_planner",
                        "tool_category": "llm",
                        "attempt": int(ev.get("attempt") or payload.get("attempt") or 1),
                        "previous_tool_call_id": payload.get("previous_tool_call_id"),
                        "agent_id": agent_id,
                        "step_id": step_id,
                        "parent_step_id": step_id,
                        "action_id": action_id,
                        "target": target_id,
                        "config": {k: payload.get(k) for k in ("model", "protocol", "requested_mode") if payload.get(k) is not None},
                        "stage": "RETRYING" if ev_type == "PLANNER_REQUEST_RETRIED" else "REQUESTING",
                        "stages_completed": [],
                        "last_activity": None,
                        "started_at_utc": payload.get("started_at_utc") or ts,
                        "ended_at_utc": None,
                        "updated_at_utc": ts,
                        "duration_ms": None,
                        "state": "RUNNING",
                        "is_planned": True,
                        "is_executed": True,
                        "error": None,
                        "metrics": {},
                        "tool_details": {},
                        "evidence_ids": [],
                        "finding_ids": [],
                    }
                    exec_state["tool_call_order"].append(tc_id)
                    if tc_id not in agent_node["tool_call_ids"]:
                        agent_node["tool_call_ids"].append(tc_id)
                    if step_id and step_id in exec_state["steps"] and tc_id not in exec_state["steps"][step_id]["tool_call_ids"]:
                        exec_state["steps"][step_id]["tool_call_ids"].append(tc_id)
                agent_node["state"] = "RUNNING"
                agent_node["is_executed"] = True
                agent_node["started_at_utc"] = agent_node.get("started_at_utc") or ts
            elif ev_type == "PLANNER_RESPONSE_RECEIVED" and tc_id and tc_id in exec_state["tool_calls"]:
                tc = exec_state["tool_calls"][tc_id]
                tc["stage"] = "PARSING_OUTPUT"
                tc["metrics"].update(payload.get("usage") or {})
                if isinstance(payload.get("latency_ms"), (int, float)):
                    tc["duration_ms"] = int(round(payload["latency_ms"]))
            elif ev_type in ("PLANNER_OUTPUT_INVALID", "PLANNER_FAILED") and tc_id and tc_id in exec_state["tool_calls"]:
                tc = exec_state["tool_calls"][tc_id]
                tc["state"] = "FAILED"
                tc["stage"] = "FAILED"
                tc["ended_at_utc"] = ts
                tc["error"] = payload.get("error") or ev_type
                agent_calls = [exec_state["tool_calls"][cid] for cid in agent_node["tool_call_ids"] if cid in exec_state["tool_calls"]]
                if not any(c["state"] == "RUNNING" for c in agent_calls):
                    agent_node["state"] = "FAILED"
                    agent_node["ended_at_utc"] = ts
                    agent_node["error"] = tc["error"]
            elif ev_type in ("TOOL_CALL_STARTED", "TOOL_CALL_PROGRESS", "TOOL_CALL_COMPLETED", "TOOL_CALL_FAILED") and tc_id:
                calls = exec_state["tool_calls"]
                if tc_id not in calls:
                    calls[tc_id] = {
                        "tool_call_id": tc_id,
                        "tool_name": payload.get("tool_name") or action_id or "tool",
                        "tool_category": payload.get("tool_category") or "scanner",
                        "attempt": int(ev.get("attempt") or payload.get("attempt") or 1),
                        "previous_tool_call_id": payload.get("previous_tool_call_id"),
                        "agent_id": agent_id,
                        "step_id": step_id,
                        "parent_step_id": step_id,
                        "action_id": action_id,
                        "target": payload.get("target") or target_id,
                        "config": dict(payload.get("config") or {}),
                        "stage": payload.get("stage"),
                        "stages_completed": list(payload.get("stages_completed") or []),
                        "last_activity": payload.get("last_activity"),
                        "started_at_utc": payload.get("started_at_utc") or ts,
                        "ended_at_utc": payload.get("ended_at_utc"),
                        "updated_at_utc": payload.get("updated_at_utc") or ts,
                        "duration_ms": payload.get("duration_ms"),
                        "state": payload.get("state") or ("RUNNING" if ev_type in ("TOOL_CALL_STARTED", "TOOL_CALL_PROGRESS") else "COMPLETED"),
                        "is_planned": True,
                        "is_executed": True,
                        "error": payload.get("error"),
                        "metrics": dict(payload.get("metrics") or {}),
                        "tool_details": dict(payload.get("tool_details") or {}),
                        "evidence_ids": list(payload.get("evidence_ids") or []),
                        "finding_ids": list(payload.get("finding_ids") or []),
                    }
                    exec_state["tool_call_order"].append(tc_id)
                    if tc_id not in agent_node["tool_call_ids"]:
                        agent_node["tool_call_ids"].append(tc_id)
                    if step_id and step_id in exec_state["steps"] and tc_id not in exec_state["steps"][step_id]["tool_call_ids"]:
                        exec_state["steps"][step_id]["tool_call_ids"].append(tc_id)
                    if ev_type == "TOOL_CALL_STARTED":
                        agent_node["state"] = "RUNNING"
                        agent_node["is_executed"] = True
                        agent_node["started_at_utc"] = agent_node.get("started_at_utc") or ts
                else:
                    tc = calls[tc_id]
                    if ev_type == "TOOL_CALL_STARTED":
                        tc["config"].update(payload.get("config") or {})
                        tc["tool_name"] = payload.get("tool_name") or tc["tool_name"]
                        tc["tool_category"] = payload.get("tool_category") or tc["tool_category"]
                        agent_node["state"] = "RUNNING"
                        agent_node["is_executed"] = True
                        agent_node["started_at_utc"] = agent_node.get("started_at_utc") or ts
                    elif ev_type == "TOOL_CALL_PROGRESS":
                        if payload.get("stage"):
                            tc["stage"] = payload["stage"]
                        if isinstance(payload.get("stages_completed"), list):
                            tc["stages_completed"] = list(payload["stages_completed"])
                        if payload.get("last_activity"):
                            tc["last_activity"] = payload["last_activity"]
                        tc["updated_at_utc"] = payload.get("updated_at_utc") or ts
                        if isinstance(payload.get("metrics"), dict):
                            tc["metrics"].update({k: v for k, v in payload["metrics"].items() if v is not None})
                    elif ev_type in ("TOOL_CALL_COMPLETED", "TOOL_CALL_FAILED"):
                        tc["state"] = payload.get("state") or ("COMPLETED" if ev_type == "TOOL_CALL_COMPLETED" else "FAILED")
                        tc["stage"] = payload.get("stage") or tc["state"]
                        tc["ended_at_utc"] = payload.get("ended_at_utc") or ts
                        tc["duration_ms"] = payload.get("duration_ms")
                        tc["error"] = payload.get("error")
                        tc["metrics"].update(payload.get("metrics") or {})
                        existing_checks = tc["tool_details"].get("checks")
                        tc["tool_details"].update(payload.get("tool_details") or {})
                        if existing_checks and not (payload.get("tool_details") or {}).get("checks"):
                            tc["tool_details"]["checks"] = existing_checks
                        for eid in payload.get("evidence_ids") or []:
                            if eid not in tc["evidence_ids"]:
                                tc["evidence_ids"].append(eid)
                        for fid in payload.get("finding_ids") or []:
                            if fid not in tc["finding_ids"]:
                                tc["finding_ids"].append(fid)
                        if agent_id != "autonomous-runner":
                            agent_calls = [calls[cid] for cid in agent_node["tool_call_ids"] if cid in calls]
                            if not any(c["state"] == "RUNNING" for c in agent_calls):
                                agent_node["state"] = tc["state"]
                                agent_node["ended_at_utc"] = tc["ended_at_utc"]
            elif ev_type == "WORKFLOW_CHECK_RECORDED" and tc_id and tc_id in exec_state["tool_calls"]:
                tc = exec_state["tool_calls"][tc_id]
                tc["tool_details"].setdefault("checks", []).append({
                    "check": payload.get("check"),
                    "state": payload.get("state") or payload.get("status"),
                    "route": payload.get("route"),
                    "method": payload.get("method"),
                    "role": payload.get("role"),
                    "auth_state": payload.get("auth_state"),
                    "case": payload.get("case"),
                    "negative": payload.get("negative"),
                    "http_status": payload.get("http_status"),
                    "evidence_id": payload.get("evidence_id"),
                })
                if payload.get("evidence_id") and payload["evidence_id"] not in tc["evidence_ids"]:
                    tc["evidence_ids"].append(payload["evidence_id"])

        # Hydrate scanner_results from report.json if no tool calls recorded for them
        for sr in rep_data.get("scanner_results") or []:
            if not isinstance(sr, dict) or not sr.get("tool"):
                continue
            tool = sr["tool"]
            sc_agent_id = f"scanner-{tool}"
            sc_agent = RunManager._ensure_exec_agent(exec_state, sc_agent_id)
            existing = any(tc.get("tool_name") == tool for tc in exec_state["tool_calls"].values())
            if not existing:
                sc_cid = sr.get("tool_call_id") or f"CALL-LEGACY-{tool}"
                sc_status = sr.get("status")
                sc_state = "NOT_RUN" if sc_status == "NOT_RUN" else ("COMPLETED" if sc_status == "COMPLETED" else "FAILED")
                exec_state["tool_calls"][sc_cid] = {
                    "tool_call_id": sc_cid,
                    "tool_name": tool,
                    "tool_category": "nuclei" if tool == "nuclei" else "zap",
                    "attempt": 1,
                    "previous_tool_call_id": None,
                    "agent_id": sc_agent_id,
                    "step_id": sr.get("step_id"),
                    "parent_step_id": sr.get("step_id"),
                    "action_id": "ACTION-SCAN-002",
                    "target": target_id,
                    "config": {},
                    "stage": sc_state,
                    "stages_completed": list(sr.get("stages_completed") or []),
                    "last_activity": sr.get("reason") or sc_state,
                    "started_at_utc": sr.get("started_at_utc"),
                    "ended_at_utc": sr.get("ended_at_utc"),
                    "updated_at_utc": sr.get("ended_at_utc"),
                    "duration_ms": sr.get("duration_ms"),
                    "state": sc_state,
                    "is_planned": True,
                    "is_executed": (sc_status != "NOT_RUN"),
                    "error": sr.get("reason") if sc_state != "COMPLETED" else None,
                    "metrics": {
                        "relay_requests": sr.get("relay_requests"),
                        "executed_urls_count": sr.get("executed_urls_count"),
                        "refused_requests": sr.get("refused_requests"),
                    },
                    "tool_details": {"coverage": sr.get("coverage")},
                    "evidence_ids": [sr["evidence_id"]] if sr.get("evidence_id") else [],
                    "finding_ids": [],
                }
                exec_state["tool_call_order"].append(sc_cid)
                sc_agent["tool_call_ids"].append(sc_cid)
                sc_agent["state"] = sc_state
                sc_agent["is_executed"] = (sc_status != "NOT_RUN")

        # Hydrate workflow_result if present and not already tracked
        wf_res = rep_data.get("workflow_result")
        if isinstance(wf_res, dict) and not any(
            tc.get("tool_category") == "workflow" for tc in exec_state["tool_calls"].values()
        ):
            wf_agent = RunManager._ensure_exec_agent(exec_state, "workflow-executor")
            wf_cid = "CALL-LEGACY-WF"
            wf_failed = wf_res.get("failed_checks", 0)
            wf_state = "COMPLETED" if wf_res.get("status") == "COMPLETED" and wf_failed == 0 else "FAILED"
            checks_list = wf_res.get("checks") if isinstance(wf_res.get("checks"), list) else []
            exec_state["tool_calls"][wf_cid] = {
                "tool_call_id": wf_cid,
                "tool_name": "AuthenticatedWorkflow",
                "tool_category": "workflow",
                "attempt": 1,
                "previous_tool_call_id": None,
                "agent_id": "workflow-executor",
                "step_id": None,
                "parent_step_id": None,
                "action_id": "ACTION-AUTH-001",
                "target": target_id,
                "config": {},
                "stage": wf_state,
                "stages_completed": [],
                "last_activity": f"Workflow checks: {len(checks_list) - (wf_failed or 0)}/{len(checks_list)} passed",
                "started_at_utc": started,
                "ended_at_utc": ended,
                "updated_at_utc": ended,
                "duration_ms": _calc_duration_ms(started, ended),
                "state": wf_state,
                "is_planned": True,
                "is_executed": True,
                "error": None if wf_state == "COMPLETED" else f"{wf_failed} workflow check(s) failed",
                "metrics": {
                    "checks_total": len(checks_list),
                    "failed_checks": wf_failed,
                    "network_dispatches": wf_res.get("network_dispatches"),
                },
                "tool_details": {
                    "executor": wf_res.get("executor", "FIXED_WORKFLOW_NOT_LLM"),
                    "checks": [
                        {k: v for k, v in c.items() if k in (
                            "check", "status", "route", "method", "role", "auth_state", "case", "negative", "http_status", "evidence_id"
                        )}
                        for c in checks_list if isinstance(c, dict)
                    ],
                },
                "evidence_ids": [c.get("evidence_id") for c in checks_list if isinstance(c, dict) and c.get("evidence_id")],
                "finding_ids": [],
            }
            exec_state["tool_call_order"].append(wf_cid)
            wf_agent["tool_call_ids"].append(wf_cid)
            wf_agent["state"] = wf_state
            wf_agent["is_executed"] = True

        if state in ("COMPLETED", "FAILED", "STOPPED", "BLOCKED"):
            tc_final = "CANCELLED" if state in ("STOPPED", "BLOCKED") else state
            for tc in exec_state["tool_calls"].values():
                if tc.get("state") == "RUNNING":
                    tc["state"] = tc_final
                    if tc.get("stage") in (
                        None, "RUNNING", "REQUESTING", "RETRYING",
                        "PARSING_OUTPUT", "PROBING", "CRAWLING", "ANALYZING", "INITIALIZING",
                    ):
                        tc["stage"] = tc_final
                    tc["ended_at_utc"] = tc.get("ended_at_utc") or ended
                    tc["updated_at_utc"] = ended or tc.get("updated_at_utc")
                    if tc.get("duration_ms") is None:
                        tc["duration_ms"] = _calc_duration_ms(tc.get("started_at_utc"), tc["ended_at_utc"])
            for step in exec_state["steps"].values():
                if step.get("state") == "RUNNING":
                    step["state"] = state
                    step["ended_at_utc"] = step.get("ended_at_utc") or ended
                    if step.get("duration_ms") is None:
                        step["duration_ms"] = _calc_duration_ms(step.get("started_at_utc"), step["ended_at_utc"])
            for agent in exec_state["agents"].values():
                if agent.get("state") in ("STARTING", "RUNNING"):
                    agent["state"] = tc_final if (state in ("STOPPED", "BLOCKED") and agent.get("is_executed")) else (
                        state if agent.get("is_executed") else "NOT_RUN"
                    )
                    if agent.get("started_at_utc") and not agent.get("ended_at_utc"):
                        agent["ended_at_utc"] = ended
                        agent["duration_ms"] = _calc_duration_ms(agent["started_at_utc"], ended)

        return RunExecutionResponse(**redact_event_payload(
            RunManager._build_execution_response_from_dict(exec_state).model_dump()
        ))

    def get_run_execution(self, run_id: str, *, event_sink: Optional[EventSink] = None) -> Optional[RunExecutionResponse]:
        """Return structured execution graph for active in-memory or persisted disk run."""
        self.validate_run_id(run_id)
        if self.run_manager is not None:
            snap = self.run_manager.get_execution_snapshot(run_id)
            if snap is not None:
                directory = self.find_run_dir(run_id)
                try:
                    report = recorded_report(directory) if directory is not None else {}
                except (ValueError, OSError, RecursionError):
                    # A run can publish its final snapshot before the archive write finishes.
                    report = {}
                traces = report["traces"] if isinstance(report.get("traces"), list) else ()
                return project_observability(snap, read_run_events(directory, run_id, event_sink=event_sink), traces)

        run_dir = self.find_run_dir(run_id)
        if run_dir is None:
            return None
        report = recorded_report(run_dir)
        traces = report["traces"] if isinstance(report.get("traces"), list) else ()
        events = read_run_events(run_dir, run_id)
        graph = report.get("execution")
        if isinstance(graph, dict) and isinstance(graph.get("agents"), list):
            if graph.get("run_id", run_id) != run_id:
                raise ValueError("execution graph run identity mismatch")
            origin, simulated = _recorded_origin(report)
            values = {"state": report.get("state") or "UNKNOWN", "mode": report.get("mode") or "UNKNOWN",
                      "execution_scope": report.get("execution_scope") or "UNKNOWN",
                      "data_origin": origin, "simulated": simulated, **graph, "run_id": run_id}
            return project_observability(RunExecutionResponse.model_validate(redact_event_payload(values)), events, traces)

        if not events and not report.get("scanner_results") and not isinstance(report.get("workflow_result"), dict):
            return None
        return project_observability(self._reconstruct_legacy_execution(run_dir, run_id, report, events), events, traces)

    def get_run_logs(
        self,
        run_id: str,
        *,
        event_sink: Optional[EventSink] = None,
        agent_id: Optional[str] = None,
        step_id: Optional[str] = None,
        tool_call_id: Optional[str] = None,
        tool_name: Optional[str] = None,
        level: Optional[str] = None,
        q: Optional[str] = None,
        after_seq: Optional[int] = None,
        limit: int = 200,
        offset: int = 0,
    ) -> Optional[RunLogsResponse]:
        """Return filterable, paginated structured logs from live EventSink and <run_dir>/events.jsonl."""
        self.validate_run_id(run_id)
        run_dir = self.find_run_dir(run_id)
        is_active = self.run_manager is not None and self.run_manager._active_run_id == run_id
        if not run_dir and not is_active:
            return None

        raw_events = read_run_events(run_dir, run_id, event_sink=event_sink)
        last_seq = raw_events[-1]["seq"] if raw_events else 0

        entries: List[RunLogEntry] = []
        q_lower = q.lower().strip() if isinstance(q, str) and q.strip() else None
        level_upper = level.upper().strip() if isinstance(level, str) and level.strip() else None
        tool_name_lower = tool_name.lower().strip() if isinstance(tool_name, str) and tool_name.strip() else None

        for raw in raw_events:
            seq = int(raw.get("seq") or 0)
            if after_seq is not None and seq <= after_seq:
                continue
            ev_type = raw.get("type", "EVENT")
            payload = raw.get("payload") or {}
            ev_agent = raw.get("agent_id") or payload.get("agent_id")
            ev_step = raw.get("step_id") or payload.get("step_id")
            ev_call = raw.get("tool_call_id") or payload.get("tool_call_id")
            ev_action = raw.get("action_id") or payload.get("action_id")
            ev_tool = (
                payload.get("tool_name")
                or payload.get("tool")
                or (ACTION_EXECUTION_DETAILS.get(ev_action, {}).get("tool") if ev_action else None)
            )
            ev_level = classify_event_level(ev_type, payload)
            _, desc = _format_event_summary(ev_type, raw, payload)

            if agent_id and ev_agent != agent_id:
                continue
            if step_id and ev_step != step_id:
                continue
            if tool_call_id and ev_call != tool_call_id:
                continue
            if tool_name_lower and (not ev_tool or tool_name_lower not in str(ev_tool).lower()):
                continue
            if level_upper and ev_level != level_upper:
                continue
            if q_lower:
                haystack = f"{ev_type} {desc} {ev_agent or ''} {ev_step or ''} {ev_call or ''} {ev_tool or ''} {json.dumps(payload)}".lower()
                if q_lower not in haystack:
                    continue

            attempt_val = raw.get("attempt") or payload.get("attempt")
            entries.append(RunLogEntry(
                seq=seq,
                event_id=raw.get("event_id", f"EVT-{seq}"),
                run_id=run_id,
                type=ev_type,
                level=ev_level,  # type: ignore[arg-type]
                timestamp_utc=raw.get("timestamp_utc", ""),
                phase=raw.get("phase"),
                iteration=raw.get("iteration"),
                agent_id=ev_agent,
                step_id=ev_step,
                tool_call_id=ev_call,
                tool_name=str(ev_tool) if ev_tool else None,
                attempt=attempt_val if type(attempt_val) is int else None,
                action_id=ev_action,
                hypothesis_id=raw.get("hypothesis_id") or payload.get("hypothesis_id"),
                evidence_id=raw.get("evidence_id") or payload.get("evidence_id") or payload.get("result_evidence_id"),
                finding_id=raw.get("finding_id") or payload.get("finding_id"),
                data_origin=raw.get("data_origin"),
                simulated=raw.get("simulated"),
                summary=desc,
                details=payload,
            ))

        total_count = len(entries)
        page = entries[offset:offset + limit] if limit > 0 else []
        return RunLogsResponse(
            run_id=run_id,
            total_count=total_count,
            returned_count=len(page),
            last_seq=last_seq,
            items=page,
        )

    def compare_runs(self, run_a_id: str, run_b_id: str) -> Optional[RunComparisonResponse]:
        """Perform side-by-side comparative analysis of two execution runs."""
        run_a = self.get_run(run_a_id)
        run_b = self.get_run(run_b_id)
        if not run_a or not run_b:
            return None

        # 1. Comparative Metrics
        metrics: List[ComparisonMetric] = [
            ComparisonMetric(
                metric="planner_requested",
                label="Planner Requested",
                run_a_value=run_a.planner_requested,
                run_b_value=run_b.planner_requested,
                delta=None,
            ),
            ComparisonMetric(
                metric="planner_actual",
                label="Planner Actual",
                run_a_value=run_a.planner_actual,
                run_b_value=run_b.planner_actual,
                delta=None,
            ),
            ComparisonMetric(
                metric="planner_verification",
                label="Planner Verification Status",
                run_a_value=run_a.planner_verification,
                run_b_value=run_b.planner_verification,
                delta=None,
            ),
            ComparisonMetric(
                metric="control_mode",
                label="Control Mode",
                run_a_value=run_a.control_mode,
                run_b_value=run_b.control_mode,
                delta=None,
            ),
            ComparisonMetric(
                metric="duration_ms",
                label="Execution Duration",
                run_a_value=run_a.duration_ms,
                run_b_value=run_b.duration_ms,
                delta=_delta(run_a.duration_ms, run_b.duration_ms),
                unit="ms",
            ),
            ComparisonMetric(
                metric="iterations",
                label="Decisions / Iterations",
                run_a_value=run_a.iterations,
                run_b_value=run_b.iterations,
                delta=_delta(run_a.iterations, run_b.iterations),
            ),
            ComparisonMetric(
                metric="network_dispatches",
                label="Network Dispatches",
                run_a_value=run_a.network_dispatches,
                run_b_value=run_b.network_dispatches,
                delta=_delta(run_a.network_dispatches, run_b.network_dispatches),
            ),
            ComparisonMetric(
                metric="permits",
                label="Safety Permits",
                run_a_value=run_a.permits,
                run_b_value=run_b.permits,
                delta=_delta(run_a.permits, run_b.permits),
            ),
            ComparisonMetric(
                metric="denials",
                label="Safety Denials",
                run_a_value=run_a.denials,
                run_b_value=run_b.denials,
                delta=_delta(run_a.denials, run_b.denials),
            ),
            ComparisonMetric(
                metric="evidence_count",
                label="Persisted Evidence Artifacts",
                run_a_value=run_a.evidence_count,
                run_b_value=run_b.evidence_count,
                delta=_delta(run_a.evidence_count, run_b.evidence_count),
            ),
            ComparisonMetric(
                metric="findings_count",
                label="Security Findings",
                run_a_value=run_a.findings_count,
                run_b_value=run_b.findings_count,
                delta=_delta(run_a.findings_count, run_b.findings_count),
            ),
            ComparisonMetric(
                metric="pause_count",
                label="Cooperative Pauses",
                run_a_value=run_a.pause_count,
                run_b_value=run_b.pause_count,
                delta=_delta(run_a.pause_count, run_b.pause_count),
            ),
            ComparisonMetric(
                metric="operator_approvals",
                label="Operator Approvals",
                run_a_value=run_a.operator_approvals,
                run_b_value=run_b.operator_approvals,
                delta=_delta(run_a.operator_approvals, run_b.operator_approvals),
            ),
        ]

        # 2. Action Sequences extraction
        seq_a = self._get_action_sequence(run_a_id)
        seq_b = self._get_action_sequence(run_b_id)

        # 3. Findings Overlap
        findings_a = self._get_finding_titles(run_a_id)
        findings_b = self._get_finding_titles(run_b_id)
        shared_findings = list(findings_a.intersection(findings_b))
        unique_a = list(findings_a - findings_b)
        unique_b = list(findings_b - findings_a)

        findings_overlap = {
            "shared_count": len(shared_findings),
            "unique_a_count": len(unique_a),
            "unique_b_count": len(unique_b),
            "shared_findings": shared_findings,
            "unique_a_findings": unique_a,
            "unique_b_findings": unique_b,
        }

        # 4. Safety Diff
        safety_diff = {
            "run_a_permits": run_a.permits,
            "run_b_permits": run_b.permits,
            "run_a_denials": run_a.denials,
            "run_b_denials": run_b.denials,
            "permits_delta": _delta(run_a.permits, run_b.permits),
            "denials_delta": _delta(run_a.denials, run_b.denials),
            "policy_adherence": "UNRESOLVED: recorded counters do not prove policy adherence or absence of bypass.",
        }

        # 5. Neutral academic summary verdict
        verdict = (
            f"Recorded descriptive comparison between {run_a_id} ({run_a.planner_actual}, {run_a.control_mode}) "
            f"and {run_b_id} ({run_b.planner_actual}, {run_b.control_mode}). "
            f"Reported network dispatches: {run_a.network_dispatches} vs {run_b.network_dispatches}. "
            f"Recorded safety enforcement: {run_a.denials} refusals vs {run_b.denials} refusals."
        )

        return RunComparisonResponse(
            run_a=run_a,
            run_b=run_b,
            metrics=metrics,
            action_sequence_a=seq_a,
            action_sequence_b=seq_b,
            findings_overlap=findings_overlap,
            safety_diff=safety_diff,
            summary_verdict=verdict,
            comparability_reasons=["Scenario snapshot, seed, budget and protocol equivalence have not been verified.",
                                   "Run metadata and record hashes do not establish a controlled planner experiment."],
        )

    def _get_action_sequence(self, run_id: str) -> List[ActionSequenceItem]:
        run_dir = self.find_run_dir(run_id)
        if not run_dir:
            return []

        try:
            rep_data = recorded_report(run_dir)
        except (OSError, ValueError, TypeError, RecursionError):
            return []

        items: List[ActionSequenceItem] = []
        traces = rep_data.get("traces", [])
        if type(traces) is list and traces:
            for tr in traces[:1024]:
                if type(tr) is not dict:
                    continue
                iteration = tr.get("iteration")
                dispatched = tr.get("dispatched")
                items.append(ActionSequenceItem(
                    iteration=iteration if type(iteration) is int and iteration >= 0 else len(items) + 1,
                    action_id=_text(tr.get("action_id"), "UNKNOWN"),
                    target_id=_text(rep_data.get("target_id")),
                    safety_decision=_text(tr.get("safety_decision"), "UNKNOWN"),
                    dispatched=dispatched if type(dispatched) is bool else None,
                    outcome=_text(tr.get("outcome")),
                    resource_ref=_text(tr.get("resource_ref")),
                    parameter_name=_text(tr.get("parameter_name")),
                    reason=_text(tr.get("safety_reason")),
                ))
            return items

        # Fallback to decision files
        assessment_dir = run_dir / "assessment" if (run_dir / "assessment").is_dir() else run_dir
        idx = 1
        for dec_file in sorted(assessment_dir.glob("decision-*.json")):
            try:
                dec = read_object(dec_file, run_dir)
                if dec.get("run_id") != run_id:
                    continue
                prop = dec.get("proposal", {})
                if type(prop) is not dict:
                    continue
                items.append(ActionSequenceItem(
                    iteration=idx,
                    action_id=_text(prop.get("action_id"), "UNKNOWN"),
                    target_id=_text(prop.get("target_id")),
                    safety_decision=_text(dec.get("decision"), "UNKNOWN"),
                    dispatched=None,
                    outcome=None,
                    reason=_text(dec.get("reason")),
                ))
                idx += 1
            except Exception:
                continue

        return items

    def _get_finding_titles(self, run_id: str) -> Set[str]:
        titles: Set[str] = set()
        run_dir = self.find_run_dir(run_id)
        if not run_dir:
            return titles

        try:
            rep_data = recorded_report(run_dir)
        except (OSError, ValueError, TypeError, RecursionError):
            return titles
        findings = rep_data.get("findings", [])
        if type(findings) is not list:
            return titles
        for f in findings[:1024]:
            if type(f) is not dict:
                continue
            fam = f.get("family") or f.get("title") or f.get("finding_id", "")
            if type(fam) is str and fam:
                titles.add(fam)

        return titles

    def export_comparison(self, run_a_id: str, run_b_id: str, format: str = "json") -> Tuple[str, str]:
        """Export comparative results as formatted JSON or CSV string."""
        comp = self.compare_runs(run_a_id, run_b_id)
        if not comp:
            raise ValueError(f"Unable to compare runs {run_a_id} and {run_b_id}")

        if format.lower() == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)

            # Section 1: Overview
            writer.writerow(["EXPERIMENT RUN COMPARISON"])
            writer.writerow(["Run A", comp.run_a.run_id, comp.run_a.planner_actual, comp.run_a.control_mode])
            writer.writerow(["Run B", comp.run_b.run_id, comp.run_b.planner_actual, comp.run_b.control_mode])
            writer.writerow([])

            # Section 2: Metrics Table
            writer.writerow(["Metric", "Run A", "Run B", "Delta", "Unit"])
            for m in comp.metrics:
                writer.writerow([m.label, m.run_a_value, m.run_b_value, m.delta if m.delta is not None else "", m.unit or ""])
            writer.writerow([])

            # Section 3: Action Sequences
            writer.writerow(["ACTION SEQUENCE COMPARISON"])
            writer.writerow(["Iteration", "Run A Action", "Run A Safety", "Run A Dispatched", "Run B Action", "Run B Safety", "Run B Dispatched"])
            max_len = max(len(comp.action_sequence_a), len(comp.action_sequence_b))
            for i in range(max_len):
                act_a = comp.action_sequence_a[i] if i < len(comp.action_sequence_a) else None
                act_b = comp.action_sequence_b[i] if i < len(comp.action_sequence_b) else None
                writer.writerow([
                    i + 1,
                    act_a.action_id if act_a else "",
                    act_a.safety_decision if act_a else "",
                    act_a.dispatched if act_a else "",
                    act_b.action_id if act_b else "",
                    act_b.safety_decision if act_b else "",
                    act_b.dispatched if act_b else "",
                ])
            writer.writerow([])

            # Section 4: Summary Verdict
            writer.writerow(["COMPARISON KIND", comp.comparison_kind])
            writer.writerow(["COMPARABILITY", *comp.comparability_reasons])
            writer.writerow(["POLICY ADHERENCE", comp.safety_diff["policy_adherence"]])
            writer.writerow(["SUMMARY VERDICT", comp.summary_verdict])

            return buf.getvalue(), "text/csv"

        # Default JSON
        return comp.model_dump_json(indent=2), "application/json"
