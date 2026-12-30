import type { ExecutionSpan } from '../../api/types';
import type { ExecutionModelState } from '../runExecutionModel';
import { redactSecretString } from '../../utils/redactSecrets';
import { isSafetyRefused } from '../../utils/isSafetyRefused';

export function selectExecutionSpans(model: ExecutionModelState): ExecutionSpan[] {
  const spans: ExecutionSpan[] = [];
  for (const id of model.stepOrder) {
    const step = model.stepsById[id];
    if (!step) continue;
    const start = Date.parse(step.started_at_utc || '');
    const end = Date.parse(step.ended_at_utc || '');
    if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) continue;
    spans.push({ span_id: step.step_id, parent_span_id: null, step_id: step.step_id, agent_id: step.agent_id,
      kind: step.phase === 'SAFETY' || isSafetyRefused(step) ? 'SAFETY' : step.phase === 'PLAN' ? 'PLANNER' : 'STEP',
      label: redactSecretString(step.title), status: step.state, started_at_ms: start, ended_at_ms: end, duration_ms: end - start });
  }
  for (const id of model.toolCallOrder) {
    const call = model.toolCallsById[id];
    if (!call || !call.is_executed) continue;
    const stepId = call.step_id || call.parent_step_id;
    if (!stepId || isSafetyRefused(model.stepsById[stepId])) continue;
    const start = Date.parse(call.started_at_utc || '');
    const end = Date.parse(call.ended_at_utc || '');
    if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) continue;
    spans.push({ span_id: call.tool_call_id, parent_span_id: spans.some(span => span.span_id === stepId) ? stepId : null,
      step_id: stepId, tool_call_id: call.tool_call_id, agent_id: call.agent_id, kind: 'TOOL', label: redactSecretString(call.tool_name),
      status: call.state, started_at_ms: start, ended_at_ms: end, duration_ms: end - start });
  }
  for (const review of Object.values(model.reviewsById ?? {})) {
    const time = Date.parse(review.evaluated_at_utc || '');
    const step = model.stepsById[review.step_id];
    if (!Number.isFinite(time) || !step) continue;
    spans.push({ span_id: review.review_id, parent_span_id: spans.some(span => span.span_id === step.step_id) ? step.step_id : null,
      step_id: step.step_id, agent_id: step.agent_id, kind: 'REVIEW', label: redactSecretString(review.rule_id), status: review.verdict_delta,
      started_at_ms: time, ended_at_ms: time, duration_ms: 0 });
  }
  const roots = spans.filter(span => !span.parent_span_id).sort((a, b) => a.started_at_ms - b.started_at_ms || a.span_id.localeCompare(b.span_id));
  return roots.flatMap(root => [root, ...spans.filter(span => span.parent_span_id === root.span_id).sort((a, b) => a.started_at_ms - b.started_at_ms)]);
}
