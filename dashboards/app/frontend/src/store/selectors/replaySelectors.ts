import type { ReplayFrame } from '../../api/types';
import type { ExecutionModelState } from '../runExecutionModel';
import { redactSecretString } from '../../utils/redactSecrets';
import { isSafetyRefused } from '../../utils/isSafetyRefused';

export function selectReplayFrames(model: ExecutionModelState): ReplayFrame[] {
  const steps = model.stepOrder.map(id => model.stepsById[id]).filter(Boolean);
  const iterations = [...new Set(steps.map(step => step.iteration).filter(iter => Number.isSafeInteger(iter) && iter >= 0))].sort((a, b) => a - b);
  return iterations.map(iteration => {
    const visible = steps.filter(step => step.iteration <= iteration);
    const current = visible.filter(step => step.iteration === iteration);
    const visibleIds = new Set(visible.map(step => step.step_id));
    const later = steps.filter(step => step.iteration > iteration);
    const next = later.map(step => Date.parse(step.started_at_utc || '')).filter(Number.isFinite);
    const hasLater = later.length > 0;
    const cutoff = next.length ? Math.min(...next) : Infinity;
    // Without timestamps on the later iteration, only findings tied to a visible
    // step can be proven to belong to this frame.
    const visibleFinding = (finding: (typeof model.findings)[number]) =>
      (!finding.step_id || visibleIds.has(finding.step_id))
      && (!hasLater || (Number.isFinite(cutoff)
        ? Number.isFinite(Date.parse(finding.timestamp_utc)) && Date.parse(finding.timestamp_utc) < cutoff
        : Boolean(finding.step_id)));
    const times = current.map(step => step.ended_at_utc || step.started_at_utc).filter((time): time is string => Boolean(time) && Number.isFinite(Date.parse(time!)));
    const fingerprint = current.find(step => step.decision?.state_fingerprint)?.decision?.state_fingerprint;
    return { iteration, timestamp_utc: times.sort()[times.length - 1] || null,
      state_fingerprint: fingerprint ? redactSecretString(fingerprint) : null,
      visible_step_ids: [...visibleIds], active_step_id: current[current.length - 1]?.step_id || null,
      visible_finding_ids: model.findings.filter(finding => finding.run_id === model.runId && visibleFinding(finding)).map(finding => finding.finding_id),
      review_ids_up_to_iter: Object.values(model.reviewsById ?? {}).filter(review => visibleIds.has(review.step_id)
        && (cutoff === Infinity || Number.isFinite(Date.parse(review.evaluated_at_utc || '')) && Date.parse(review.evaluated_at_utc!) < cutoff)).map(review => review.review_id) };
  });
}

export function modelAtReplayFrame(model: ExecutionModelState, frame: ReplayFrame): ExecutionModelState {
  const stepIds = new Set(frame.visible_step_ids);
  const findingIds = new Set(frame.visible_finding_ids);
  const reviewIds = new Set(frame.review_ids_up_to_iter);
  const frames = selectReplayFrames(model);
  const next = frames.find(candidate => candidate.iteration > frame.iteration);
  const nextStepIds = new Set(next ? next.visible_step_ids.filter(id => !stepIds.has(id)) : []);
  const nextStarts = [...nextStepIds].map(id => Date.parse(model.stepsById[id]?.started_at_utc || '')).filter(Number.isFinite);
  const cutoff = nextStarts.length ? Math.min(...nextStarts) : Infinity;
  const withinCutoff = (timestamp: string | null | undefined) =>
    !next || !Number.isFinite(cutoff)
    || (Number.isFinite(Date.parse(timestamp || '')) && Date.parse(timestamp!) < cutoff);
  const stepsById = Object.fromEntries(Object.entries(model.stepsById).filter(([id]) => stepIds.has(id)).map(([id, step]) => {
    const end = Date.parse(step.ended_at_utc || '');
    const endKnown = Number.isFinite(end);
    const refused = isSafetyRefused(step);
    const settled = !next || refused || (endKnown && end < cutoff);
    const unknown = Boolean(next) && !refused && !endKnown;
    return [id, { ...step, state: settled ? step.state : unknown ? 'UNKNOWN' : 'RUNNING', is_executed: settled && step.is_executed,
      ended_at_utc: settled ? step.ended_at_utc : null, duration_ms: settled ? step.duration_ms : null,
      evidence_ids: settled ? step.evidence_ids : [], finding_ids: step.finding_ids.filter(id => findingIds.has(id)),
      review_id: step.review_id && reviewIds.has(step.review_id) ? step.review_id : null }];
  }));
  const calls = Object.values(model.toolCallsById).filter(call => stepIds.has(call.step_id || call.parent_step_id || '')
    && Number.isFinite(Date.parse(call.started_at_utc || '')) && Date.parse(call.started_at_utc!) < cutoff);
  const toolCallsById = Object.fromEntries(calls.map(call => {
    const crossingBoundary = next && Number.isFinite(Date.parse(call.ended_at_utc || '')) && Date.parse(call.ended_at_utc!) >= cutoff;
    return [call.tool_call_id, { ...call, state: crossingBoundary ? 'RUNNING' : call.state,
      ended_at_utc: crossingBoundary ? null : call.ended_at_utc, duration_ms: crossingBoundary ? null : call.duration_ms,
      metrics: crossingBoundary ? null : call.metrics, evidence_ids: crossingBoundary ? [] : call.evidence_ids,
      finding_ids: call.finding_ids.filter(id => findingIds.has(id)) }];
  }));
  for (const step of Object.values(stepsById)) step.tool_call_ids = step.tool_call_ids.filter(id => id in toolCallsById);
  const agentsById = Object.fromEntries(Object.entries(model.agentsById).map(([id, agent]) => {
    const visible = Object.values(stepsById).filter(step => step.agent_id === id);
    const started = Date.parse(agent.started_at_utc || '');
    const ended = Date.parse(agent.ended_at_utc || '');
    const complete = !next || Number.isFinite(ended) && ended < cutoff;
    const active = Number.isFinite(started) && started < cutoff && Number.isFinite(ended) && ended >= cutoff;
    return [id, { ...agent, step_ids: agent.step_ids.filter(id => stepIds.has(id)),
      tool_call_ids: agent.tool_call_ids.filter(id => id in toolCallsById), state: complete ? agent.state : active ? 'RUNNING' : visible.length ? 'UNKNOWN' : 'NOT_RUN',
      current_action: next ? visible[visible.length - 1]?.action_id || null : agent.current_action,
      current_step_id: next ? visible[visible.length - 1]?.step_id || null : agent.current_step_id,
      ended_at_utc: complete ? agent.ended_at_utc : null, duration_ms: complete ? agent.duration_ms : null }];
  }));
  const edgesById = Object.fromEntries(Object.entries(model.edgesById).filter(([, edge]) => (!edge.step_id || stepIds.has(edge.step_id))
    && (!edge.tool_call_id || edge.tool_call_id in toolCallsById)));
  return { ...model, state: next ? 'RUNNING' : model.state, endedAtUtc: next ? null : model.endedAtUtc,
    durationMs: next ? null : model.durationMs, stopReason: next ? null : model.stopReason, stepsById, stepOrder: model.stepOrder.filter(id => stepIds.has(id)),
    agentsById, toolCallsById, toolCallOrder: model.toolCallOrder.filter(id => id in toolCallsById), edgesById,
    edgeOrder: model.edgeOrder.filter(id => id in edgesById), findings: model.findings.filter(finding => findingIds.has(finding.finding_id)),
    reviewsById: Object.fromEntries(Object.entries(model.reviewsById ?? {}).filter(([id]) => reviewIds.has(id))),
    logs: model.logs.filter(log => !next || (
      (!log.step_id || stepIds.has(log.step_id))
      && !nextStepIds.has(log.step_id ?? '')
      && (log.iteration != null
        ? log.iteration <= frame.iteration
        : (log.step_id != null && stepIds.has(log.step_id))
          || (Number.isFinite(cutoff) && Number.isFinite(Date.parse(log.timestamp_utc || '')) && Date.parse(log.timestamp_utc || '') < cutoff))
      && withinCutoff(log.timestamp_utc))) };
}
