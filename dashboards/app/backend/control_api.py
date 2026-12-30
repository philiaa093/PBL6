"""FastAPI Control API for Autonomous Cyber Range Control Center."""
from __future__ import annotations

import json
import logging
import re
from collections import OrderedDict
from pathlib import Path
import sys
from threading import Lock
from typing import Any, Dict, Optional
import uuid

import asyncio

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

from fastapi import FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from sse_starlette.sse import EventSourceResponse

from dashboards.app.backend.event_sink import EventSink
from dashboards.app.backend.coverage import build_coverage
from dashboards.app.backend.models import (
    AgentEvent,
    ControlResponse,
    DemoReadinessResponse,
    EvidenceDetailResponse,
    EvidenceListResponse,
    FindingStatesResponse,
    FindingsListResponse,
    PreflightResponse,
    ProposalActionRequest,
    RangeStatus,
    RunComparisonResponse,
    RunExecutionResponse,
    RunHistoryItem,
    RunHistoryResponse,
    RunLogsResponse,
    RunSummaryResponse,
    RunTimelineResponse,
    StartRunRequest,
    SystemStatus,
    TargetConfigRequest,
)
from dashboards.app.backend.range_controller import RangeController
from dashboards.app.backend.run_history import RunIndex, read_run_events
from dashboards.app.backend.run_manager import RunManager
from dashboards.app.backend.model_profiles import ProfileStore, create_router, _local_request
from dashboards.app.backend.scanner_analysis import analyze_alert
from dashboards.app.backend.assistant_api import create_router as create_assistant_router


# Singletons
event_sink = EventSink()
range_controller = RangeController()
model_profiles = ProfileStore(env_path=ROOT / ".env")
run_manager = RunManager(model_profiles=model_profiles)
run_index = RunIndex(run_manager=run_manager)
# Historical interpretations are session data. Completed evidence packages stay immutable.
_session_analyses: OrderedDict[tuple, dict] = OrderedDict()
_analysis_lock = Lock()


def _analysis_key(run_id, review, alert):
    return (run_id, review["source"]["evidence_id"], review["tool"], review["status"],
            alert["alert_index"], alert["rule_id"], alert["severity"], alert["instances"])

app = FastAPI(
    title="Autonomous Cyber Range Control Center API",
    version="1.0.0",
    description="Control plane adapter connecting Dashboard UI to Cyber Range runtime and safety gate",
)
app.include_router(create_router(model_profiles))
app.include_router(create_assistant_router(run_manager, run_index))

# Strict development CORS setup (supporting Vite on 5173 / 3000)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.get("/api/status", response_model=SystemStatus)
def get_system_status() -> SystemStatus:
    """Return unified operational status across Range, Run, Safety, and Evidence."""
    range_stat = range_controller.get_status()
    run_stat, agent_stat, safety_stat, evidence_stat, pipeline_stat = run_manager.get_snapshot()

    return SystemStatus(
        api="healthy",
        timestamp_utc=range_stat.checked_at_utc,
        range=range_stat,
        run=run_stat,
        agent=agent_stat,
        safety=safety_stat,
        evidence=evidence_stat,
        pipeline=pipeline_stat,
    )


@app.get("/api/range/status", response_model=RangeStatus)
def get_range_status() -> RangeStatus:
    """Return real Docker container and gateway health without faking."""
    return range_controller.get_status()


@app.get("/api/range/probe")
def probe_target(origin: Optional[str] = Query(None, description="Optional target origin URL to probe")) -> Dict[str, Any]:
    """Perform network reachability and HTTP probe on target origin."""
    return range_controller.probe_http_health(origin=origin)


@app.post("/api/range/target", response_model=RangeStatus)
def set_active_target(cfg: TargetConfigRequest) -> RangeStatus:
    """Set active lab target and origin URL for RangeController and dashboard."""
    range_controller.set_target(cfg.target_id, cfg.origin)
    return range_controller.get_status()


@app.post("/api/range/start", response_model=RangeStatus)
async def start_range() -> RangeStatus:
    """Start isolated ShopLab services (lab-ecommerce and gateway)."""
    return range_controller.start()


@app.post("/api/range/stop", response_model=RangeStatus)
async def stop_range() -> RangeStatus:
    """Stop owned lab services while preserving volume state."""
    return range_controller.stop_owned()


@app.post("/api/demo/preflight", response_model=PreflightResponse)
async def run_preflight() -> PreflightResponse:
    """Execute real preflight validation checks without bypass."""
    return run_manager.run_preflight()


@app.get("/api/demo/readiness", response_model=DemoReadinessResponse)
async def get_demo_readiness() -> DemoReadinessResponse:
    """Return unified system readiness assessment separating REQUIRED vs OPTIONAL capabilities."""
    return run_manager.get_demo_readiness(range_controller=range_controller)


@app.get("/api/runs/current")
async def get_current_run() -> Dict[str, Any]:
    """Return comprehensive snapshot of the active/latest execution run."""
    run_stat, agent_stat, safety_stat, evidence_stat, pipeline_stat = run_manager.get_snapshot()
    return {
        "run": run_stat.model_dump(),
        "agent": agent_stat.model_dump(),
        "safety": safety_stat.model_dump(),
        "evidence": evidence_stat.model_dump(),
        "pipeline": pipeline_stat.model_dump(),
    }


@app.post("/api/runs", response_model=ControlResponse)
async def start_new_run(request: StartRunRequest) -> ControlResponse:
    """Initiate a new closed-loop autonomous run or demo scenario."""
    res = run_manager.start_run(request, event_sink)
    if not res.success:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=res.message,
        )
    return res


@app.post("/api/runs/{run_id}/stop", response_model=ControlResponse)
async def stop_run(run_id: str) -> ControlResponse:
    """Gracefully stop an active execution run."""
    res = run_manager.stop_run(run_id, event_sink)
    if not res.success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=res.message,
        )
    return res


@app.post("/api/runs/{run_id}/pause", response_model=ControlResponse)
async def pause_run(run_id: str) -> ControlResponse:
    """Cooperatively request run pause before next safe boundary."""
    res = run_manager.pause_run(run_id, event_sink)
    if not res.success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=res.message,
        )
    return res


@app.post("/api/runs/{run_id}/resume", response_model=ControlResponse)
async def resume_run(run_id: str) -> ControlResponse:
    """Resume execution from paused state."""
    res = run_manager.resume_run(run_id, event_sink)
    if not res.success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=res.message,
        )
    return res


@app.post("/api/runs/{run_id}/proposals/{proposal_id}/approve", response_model=ControlResponse)
async def approve_proposal(run_id: str, proposal_id: str) -> ControlResponse:
    """Operator approves proposal; dispatches strictly through Safety Gate."""
    res = run_manager.approve_proposal(run_id, proposal_id, event_sink)
    if not res.success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=res.message,
        )
    return res


@app.post("/api/runs/{run_id}/proposals/{proposal_id}/reject", response_model=ControlResponse)
async def reject_proposal(
    run_id: str, proposal_id: str, body: Optional[ProposalActionRequest] = None
) -> ControlResponse:
    """Operator rejects proposal; runner ingests refusal observation and replans."""
    reason = body.reason if body else None
    res = run_manager.reject_proposal(run_id, proposal_id, reason=reason, event_sink=event_sink)
    if not res.success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=res.message,
        )
    return res


@app.post("/api/emergency-stop", response_model=ControlResponse)
async def emergency_stop() -> ControlResponse:
    """Trigger immediate emergency kill switch across runtime and safety gate."""
    return run_manager.emergency_stop(event_sink)


@app.get("/api/runs/history", response_model=RunHistoryResponse)
def get_runs_history(
    planner: Optional[str] = None,
    control_mode: Optional[str] = None,
    state: Optional[str] = None,
    scenario: Optional[str] = None,
    search: Optional[str] = None,
    limit: Optional[int] = Query(default=None, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    include_test_runs: bool = True,
    verify_evidence: bool = True,
) -> RunHistoryResponse:
    """Read-only listing of all indexed execution runs across filesystem evidence."""
    return run_index.list_runs(
        planner=planner,
        control_mode=control_mode,
        state=state,
        scenario=scenario,
        search=search,
        limit=limit,
        offset=offset,
        include_test_runs=include_test_runs,
        verify_evidence=verify_evidence,
    )


@app.get("/api/runs/compare", response_model=RunComparisonResponse)
async def compare_runs(run_a: str, run_b: str) -> RunComparisonResponse:
    """Compare two execution runs side-by-side with metrics, action sequences, and safety diff."""
    try:
        run_index.validate_run_id(run_a)
        run_index.validate_run_id(run_b)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    res = run_index.compare_runs(run_a, run_b)
    if res is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"One or both runs ({run_a}, {run_b}) not found for comparison",
        )
    return res


@app.get("/api/runs/compare/export")
async def export_run_comparison(run_a: str, run_b: str, format: str = "json") -> Response:
    """Export run comparison as downloadable JSON or CSV artifact."""
    try:
        run_index.validate_run_id(run_a)
        run_index.validate_run_id(run_b)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    try:
        content, media_type = run_index.export_comparison(run_a, run_b, format=format)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))

    ext = "csv" if format.lower() == "csv" else "json"
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="comparison_{run_a}_{run_b}.{ext}"'},
    )


@app.get("/api/runs/{run_id}/evidence", response_model=EvidenceListResponse)
async def get_run_evidence(run_id: str) -> EvidenceListResponse:
    """Read-only listing of all recorded and cryptographic evidence for run_id."""
    try:
        run_index.validate_run_id(run_id)
        res = run_manager.get_run_evidence(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run {run_id} not found")
    return res


_sensitive_key = re.compile(r"token|jwt|authorization|cookie|secret", re.I)
_compact_jwt = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")


def _viewer_detail(detail: EvidenceDetailResponse) -> EvidenceDetailResponse:
    count = 0

    def redact(value):
        nonlocal count
        if isinstance(value, dict):
            result = {}
            for key, item in value.items():
                if _sensitive_key.search(key):
                    count += 1
                    result[key] = "[REDACTED]"
                else:
                    result[key] = redact(item)
            return result
        if isinstance(value, list):
            return [redact(item) for item in value]
        if isinstance(value, str):
            value, matches = _compact_jwt.subn("[REDACTED]", value)
            count += matches
        return value

    response = detail.model_copy(update={"record": redact(detail.record),
                                         "content": redact(detail.content)})
    if count:
        logging.getLogger("audit.evidence").warning(
            "evidence_redacted run_id=%s evidence_id=%s fields=%d",
            detail.run_id, detail.evidence_id, count)
    return response


@app.get("/api/runs/{run_id}/evidence/{evidence_id}", response_model=EvidenceDetailResponse)
async def get_run_evidence_detail(run_id: str, evidence_id: str) -> EvidenceDetailResponse:
    """Read-only detail and payload of an individual verified evidence artifact."""
    try:
        run_index.validate_run_id(run_id)
        res = run_manager.get_run_evidence_detail(run_id, evidence_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Evidence {evidence_id} not found for run {run_id}")
    return _viewer_detail(res)


@app.get("/api/runs/{run_id}/findings", response_model=FindingsListResponse)
async def get_run_findings(run_id: str) -> FindingsListResponse:
    """Read-only list of structured findings and discovered attack surfaces for run_id."""
    try:
        run_index.validate_run_id(run_id)
        res = run_manager.get_run_findings(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run {run_id} not found")
    return res


@app.get("/api/runs/{run_id}/findings/states", response_model=FindingStatesResponse)
async def get_run_finding_states(run_id: str) -> FindingStatesResponse:
    """Read-only verification state per recorded finding. Never mutates evidence."""
    from dashboards.app.backend.finding_state import finding_states
    from runtime.findings.lifecycle import LifecycleError

    try:
        run_index.validate_run_id(run_id)
        res = finding_states(run_manager, run_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except LifecycleError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.code)
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run {run_id} not found")
    return FindingStatesResponse(**res)


@app.get("/api/runs/{run_id}/summary", response_model=RunSummaryResponse)
async def get_run_summary(run_id: str) -> RunSummaryResponse:
    """Read-only comprehensive summary report for run_id."""
    try:
        run_index.validate_run_id(run_id)
        res = run_manager.get_run_summary(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run {run_id} not found")
    return res


@app.get("/api/runs/{run_id}", response_model=RunHistoryItem)
def get_run_detail(run_id: str, verify_evidence: bool = True) -> RunHistoryItem:
    """Return single execution run metadata and metrics."""
    try:
        run_index.validate_run_id(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    item = run_index.get_run(run_id, verify_evidence=verify_evidence)
    if item is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run {run_id} not found")
    return item


@app.get("/api/runs/{run_id}/timeline", response_model=RunTimelineResponse)
async def get_run_timeline(run_id: str) -> RunTimelineResponse:
    """Return chronologically sorted timeline steps for historical replay."""
    try:
        run_index.validate_run_id(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    res = run_index.get_run_timeline(run_id)
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run {run_id} not found")
    return res


@app.get("/api/runs/{run_id}/execution", response_model=RunExecutionResponse)
async def get_run_execution(run_id: str) -> RunExecutionResponse:
    """Return a recorded execution graph (agents, steps, tool calls, edges)."""
    try:
        run_index.validate_run_id(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    try:
        res = run_index.get_run_execution(run_id, event_sink=event_sink)
    except (ValueError, OSError, RecursionError) as exc:
        raise HTTPException(status_code=422, detail="Invalid stored execution graph") from exc
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run {run_id} not found")
    return res


@app.get("/api/runs/{run_id}/logs", response_model=RunLogsResponse)
async def get_run_logs(
    run_id: str,
    agent_id: Optional[str] = None,
    step_id: Optional[str] = None,
    tool_call_id: Optional[str] = None,
    tool_name: Optional[str] = None,
    level: Optional[str] = None,
    q: Optional[str] = None,
    after_seq: Optional[int] = Query(default=None, ge=0),
    limit: int = Query(default=200, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
) -> RunLogsResponse:
    """Return filterable, paginated structured logs from live EventSink and events.jsonl."""
    try:
        run_index.validate_run_id(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    res = run_index.get_run_logs(
        run_id,
        event_sink=event_sink,
        agent_id=agent_id,
        step_id=step_id,
        tool_call_id=tool_call_id,
        tool_name=tool_name,
        level=level,
        q=q,
        after_seq=after_seq,
        limit=limit,
        offset=offset,
    )
    if res is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run {run_id} not found")
    return res


@app.get("/api/runs/{run_id}/coverage")
def get_run_coverage(run_id: str) -> Dict[str, Any]:
    """Project verified run-local records without modifying historical evidence."""
    try:
        run_dir = run_index.find_run_dir(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    if run_dir is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Run {run_id} not found")
    coverage = build_coverage(run_dir, run_id)
    with _analysis_lock:
        for review in coverage["scanner_reviews"]:
            for alert in review["alerts"]:
                if alert.get("analysis", {}).get("status") != "AVAILABLE":
                    advice = _session_analyses.get(_analysis_key(run_id, review, alert))
                    if advice:
                        alert["analysis"] = advice
    return coverage

@app.post("/api/runs/{run_id}/coverage/analysis/{tool}/{evidence_id}/{alert_index}")
def review_scanner_alert(run_id: str, tool: str, evidence_id: str, alert_index: int,
                         request: Request, response: Response) -> dict:
    """Review historical evidence on demand, without writing to a completed run."""
    _local_request(request, mutation=True)
    response.headers["Cache-Control"] = "no-store"
    coverage = get_run_coverage(run_id)
    if coverage["integrity"] != "VERIFIED":
        raise HTTPException(409, "Evidence integrity has not been verified")
    for review in coverage["scanner_reviews"]:
        if (review["tool"] == tool and review["source"] and review["source"]["evidence_id"] == evidence_id
                and 0 <= alert_index < len(review["alerts"])):
            alert = review["alerts"][alert_index]
            if alert.get("analysis", {}).get("status") == "AVAILABLE":
                return alert["analysis"]
            advice = analyze_alert(review, alert, model_profiles.snapshot())
            if advice["status"] == "AVAILABLE":
                key = _analysis_key(run_id, review, alert)
                with _analysis_lock:
                    _session_analyses[key] = advice
                    _session_analyses.move_to_end(key)
                    if len(_session_analyses) > 256:
                        _session_analyses.popitem(last=False)
            return advice
    raise HTTPException(404, "Scanner alert not found in verified evidence")


def _parse_resume_seq(request: Request, after_seq: Optional[int]) -> Optional[int]:
    resume_after = after_seq
    last_id_hdr = request.headers.get("last-event-id")
    if isinstance(last_id_hdr, str) and last_id_hdr.strip():
        try:
            parsed_id = int(last_id_hdr.strip())
            if parsed_id >= 0:
                resume_after = parsed_id if resume_after is None else max(resume_after, parsed_id)
        except ValueError:
            pass
    return resume_after


@app.get("/api/runs/{run_id}/events")
async def stream_run_events(
    run_id: str,
    request: Request,
    after_seq: Optional[int] = Query(default=None, ge=0),
) -> EventSourceResponse:
    """Server-Sent Events (SSE) realtime stream filtered by run_id with resume & disk hydration."""
    try:
        run_index.validate_run_id(run_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    resume_after = _parse_resume_seq(request, after_seq)
    use_native_sub = getattr(event_sink.subscribe, "__func__", None) is EventSink.subscribe

    async def event_generator():
        if not use_native_sub:
            for historical in event_sink.get_history(run_id=run_id, limit=None, after_seq=resume_after):
                ev_seq = historical.get("seq")
                yield {
                    "id": str(ev_seq) if type(ev_seq) is int else historical.get("event_id"),
                    "event": historical.get("type", "message"),
                    "data": json.dumps(historical),
                }
            async for live_event in event_sink.subscribe(run_id=run_id):
                ev_seq = live_event.get("seq")
                yield {
                    "id": str(ev_seq) if type(ev_seq) is int else live_event.get("event_id"),
                    "event": live_event.get("type", "message"),
                    "data": json.dumps(live_event),
                }
            return

        # Subscribe BEFORE reading history to avoid missing or duplicating in-flight events
        sub_tuple = event_sink.register_subscriber(maxsize=2000)
        _, q = sub_tuple
        last_seq = resume_after if resume_after is not None else 0
        seen_ids: set[str] = set()
        try:
            run_dir = run_index.find_run_dir(run_id)
            history = read_run_events(run_dir, run_id, event_sink=event_sink)
            for historical in history:
                ev_seq = historical.get("seq")
                ev_id = historical.get("event_id")
                if resume_after is not None and (type(ev_seq) is not int or ev_seq <= resume_after):
                    continue
                if type(ev_seq) is int and ev_seq > last_seq:
                    last_seq = ev_seq
                if isinstance(ev_id, str):
                    seen_ids.add(ev_id)
                yield {
                    "id": str(ev_seq) if type(ev_seq) is int else ev_id,
                    "event": historical.get("type", "message"),
                    "data": json.dumps(historical),
                }

            while True:
                live_event = await q.get()
                if live_event.get("run_id") != run_id:
                    continue
                ev_seq = live_event.get("seq")
                ev_id = live_event.get("event_id")
                if type(ev_seq) is int and ev_seq <= last_seq:
                    continue
                if isinstance(ev_id, str) and ev_id in seen_ids:
                    continue
                if type(ev_seq) is int:
                    last_seq = ev_seq
                if isinstance(ev_id, str):
                    seen_ids.add(ev_id)
                yield {
                    "id": str(ev_seq) if type(ev_seq) is int else ev_id,
                    "event": live_event.get("type", "message"),
                    "data": json.dumps(live_event),
                }
        finally:
            event_sink.unregister_subscriber(sub_tuple)

    return EventSourceResponse(event_generator(), ping=15)


@app.get("/api/events")
async def stream_all_events(
    request: Request,
    after_seq: Optional[int] = Query(default=None, ge=0),
    limit: Optional[int] = Query(default=None, ge=1, le=2000),
) -> EventSourceResponse:
    """Server-Sent Events (SSE) realtime stream for all control center events."""
    resume_after = _parse_resume_seq(request, after_seq)
    use_native_sub = getattr(event_sink.subscribe, "__func__", None) is EventSink.subscribe

    async def event_generator():
        if not use_native_sub:
            for historical in event_sink.get_history(limit=limit, after_seq=resume_after):
                ev_seq = historical.get("seq")
                yield {
                    "id": str(ev_seq) if type(ev_seq) is int else historical.get("event_id"),
                    "event": historical.get("type", "message"),
                    "data": json.dumps(historical),
                }
            async for live_event in event_sink.subscribe():
                ev_seq = live_event.get("seq")
                yield {
                    "id": str(ev_seq) if type(ev_seq) is int else live_event.get("event_id"),
                    "event": live_event.get("type", "message"),
                    "data": json.dumps(live_event),
                }
            return

        sub_tuple = event_sink.register_subscriber(maxsize=2000)
        _, q = sub_tuple
        seen_keys: set[tuple[Any, Any, Any]] = set()
        try:
            for historical in event_sink.get_history(limit=limit, after_seq=resume_after):
                ev_seq = historical.get("seq")
                ev_id = historical.get("event_id")
                seen_keys.add((historical.get("run_id"), ev_seq, ev_id))
                yield {
                    "id": str(ev_seq) if type(ev_seq) is int else ev_id,
                    "event": historical.get("type", "message"),
                    "data": json.dumps(historical),
                }
            while True:
                live_event = await q.get()
                ev_seq = live_event.get("seq")
                ev_id = live_event.get("event_id")
                if resume_after is not None and type(ev_seq) is int and ev_seq <= resume_after:
                    continue
                key = (live_event.get("run_id"), ev_seq, ev_id)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                yield {
                    "id": str(ev_seq) if type(ev_seq) is int else ev_id,
                    "event": live_event.get("type", "message"),
                    "data": json.dumps(live_event),
                }
        finally:
            event_sink.unregister_subscriber(sub_tuple)

    return EventSourceResponse(event_generator(), ping=15)
