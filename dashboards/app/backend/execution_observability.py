"""Project recorded telemetry onto the read-only execution response."""
from datetime import datetime, timezone
from math import isfinite
import re

from pydantic import ValidationError

from dashboards.app.backend.event_sink import redact_event_payload
from dashboards.app.backend.models import CandidateDecisionOption, ReviewVerdictRecord, StepDecisionRecord


def _record(value):
    return value if isinstance(value, dict) else {}


def _id(value):
    return value if isinstance(value, str) and re.fullmatch(r"[\w][\w.:-]{0,159}", value, re.ASCII) else None


def _ids(values):
    return list(dict.fromkeys(item for item in values if _id(item))) if isinstance(values, list) else []


def _number(value, maximum=float("inf")):
    if type(value) in (int, float) and 0 <= value <= maximum and value < float("inf"):
        return value
    return None


def _timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        time = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return time.timestamp() if time.tzinfo else time.replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def _finding_refs(payload, finding_id):
    finding = _record(payload.get("finding"))
    refs = _ids(finding.get("evidence_ids")) + _ids(finding.get("evidence_refs"))
    # The event-level references can describe several findings in a batch.
    if _ids(payload.get("new_finding_ids")) == [finding_id]:
        refs += _ids(payload.get("evidence_ids"))
    return refs


def _review(event, payload, step_id, finding_refs):
    raw = _record(payload.get("review"))
    if not raw or (raw.get("run_id") not in (None, event["run_id"])) or raw.get("step_id", step_id) != step_id:
        return None
    if raw.get("schema") == "review-concluded/1":
        if raw.get("claimed") != raw.get("effective") and raw.get("effective") != "INCONCLUSIVE":
            return None
        source_id = _id(raw.get("source_observation_id"))
        review_id = _id(raw.get("artifact_evidence_id"))
        finding_ids = finding_refs.get((step_id, source_id), set())
        raw = {**raw, "review_id": review_id, "executor_claim": raw.get("claimed"),
               "reviewer_verdict": raw.get("effective"), "rule_id": raw.get("check_id"),
               "verdict_delta": "UNCHANGED" if raw.get("claimed") == raw.get("effective") else "WEAKENED",
               "evidence_ids": [review_id, source_id],
               "finding_id": next(iter(finding_ids)) if len(finding_ids) == 1 else None}
    guard_inputs = _record(raw.get("guard_inputs", payload.get("guard_inputs")))
    if not _id(raw.get("review_id")):
        return None
    values = {**raw, "step_id": step_id,
              "finding_id": _id(raw.get("finding_id") or event.get("finding_id")),
              "evaluated_at_utc": raw.get("evaluated_at_utc") or event.get("timestamp_utc"),
              "evidence_ids": _ids(raw.get("evidence_ids")),
              "guard_inputs": {key: value for key, value in guard_inputs.items() if _id(key) and
                               (value is None or type(value) in (bool, int, str) or
                                (type(value) is float and isfinite(value)))}}
    try:
        return ReviewVerdictRecord.model_validate(values, strict=True)
    except ValidationError:
        return None


def _decision(event, payload, step, fingerprint, started):
    raw = _record(payload.get("decision")) or payload
    if raw.get("run_id") not in (None, event["run_id"]) or raw.get("step_id", step.step_id) != step.step_id:
        return None
    iteration = raw.get("iteration", event.get("iteration", step.iteration))
    if step.iteration is not None and iteration != step.iteration:
        return None
    action = _id(raw.get("action_id") or event.get("action_id"))
    if not action:
        return None
    candidates = []
    for candidate in raw.get("candidates", []) if isinstance(raw.get("candidates"), list) else []:
        if not _id(_record(candidate).get("action_id")):
            continue
        try:
            candidates.append(CandidateDecisionOption.model_validate(candidate, strict=True))
        except ValidationError:
            continue
    ended = _timestamp(event.get("timestamp_utc"))
    latency = _number(raw.get("latency_ms"))
    if latency is None and started is not None and ended is not None and ended >= started:
        latency = round((ended - started) * 1000)
    rationale = redact_event_payload(raw.get("llm_rationale")) if isinstance(raw.get("llm_rationale"), str) else None
    try:
        return StepDecisionRecord.model_validate({
            **raw, "step_id": step.step_id, "iteration": iteration, "action_id": action,
            "decision_origin": raw.get("decision_origin") or raw.get("actual_mode"),
            "confidence": _number(raw.get("confidence"), 1), "latency_ms": latency,
            "candidates": candidates, "input_evidence_ids": _ids(raw.get("input_evidence_ids")),
            "llm_rationale": rationale[:512] if rationale else None,
            "state_fingerprint": raw.get("state_fingerprint") or fingerprint,
        }, strict=True)
    except ValidationError:
        return None


def _evaluated_time(review):
    timestamp = _timestamp(review.evaluated_at_utc)
    return float("-inf") if timestamp is None else timestamp


def project_observability(graph, events, traces=()):
    steps = {step.step_id: step for step in graph.steps}
    traces_by_step = {trace.get("step_id"): trace for trace in traces if isinstance(trace, dict) and _id(trace.get("step_id"))}
    reviews = {review.review_id: review for review in graph.reviews if review.step_id in steps}
    events = [event for event in events if event.get("run_id") == graph.run_id]
    planner_start = {}
    finding_refs = {}
    for event in events:
        if event.get("type") != "FINDING_CREATED":
            continue
        payload = _record(event.get("payload"))
        step_id = _id(event.get("step_id") or payload.get("step_id"))
        finding_id = _id(event.get("finding_id") or _record(payload.get("finding")).get("finding_id"))
        if step_id in steps and finding_id and payload.get("run_id") in (None, graph.run_id):
            for ref in _finding_refs(payload, finding_id):
                finding_refs.setdefault((step_id, ref), set()).add(finding_id)

    for event in events:
        payload = _record(event.get("payload"))
        if payload.get("run_id") not in (None, graph.run_id):
            continue
        step = steps.get(_id(event.get("step_id") or payload.get("step_id")))
        if step is None:
            continue
        event_type = event.get("type")
        if event_type == "PLANNER_STARTED":
            planner_start[step.step_id] = _timestamp(event.get("timestamp_utc"))
        elif event_type == "PLANNER_PROPOSED":
            trace = traces_by_step.get(step.step_id, {})
            fingerprint = trace.get("state_fingerprint") if trace.get("iteration") == step.iteration and (
                _record(trace.get("proposal")).get("action_id") == (event.get("action_id") or payload.get("action_id"))
            ) else None
            decision = _decision(event, payload, step, fingerprint, planner_start.get(step.step_id))
            if decision is not None:
                previous = step.decision
                if previous and previous.action_id == decision.action_id and previous.iteration == decision.iteration:
                    recorded = decision.model_dump()
                    for key, value in previous.model_dump().items():
                        if recorded[key] is None or recorded[key] == []:
                            recorded[key] = value
                    decision = StepDecisionRecord.model_validate(recorded)
                step.decision = StepDecisionRecord.model_validate(redact_event_payload(decision.model_dump()))
        elif event_type in ("OBSERVATION_RECEIVED", "REVIEW_EVALUATED"):
            review = _review(event, payload, step.step_id, finding_refs)
            if review is not None:
                previous = reviews.get(review.review_id)
                if previous is None:
                    reviews[review.review_id] = review
                elif previous.step_id == review.step_id and _evaluated_time(previous) <= _evaluated_time(review):
                    review.finding_id = review.finding_id or previous.finding_id
                    review.rule_summary = review.rule_summary or previous.rule_summary
                    reviews[review.review_id] = review

    graph.reviews = [ReviewVerdictRecord.model_validate(redact_event_payload(review.model_dump()))
                     for review in sorted(reviews.values(), key=_evaluated_time)]
    for review in graph.reviews:
        steps[review.step_id].review_id = review.review_id
    return graph
