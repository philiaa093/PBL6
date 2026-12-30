import type { CandidateDecisionOption, ReviewVerdictRecord, RunLogEntry, StepDecisionRecord } from '../api/types';
import { redactSecrets, redactSecretString } from '../utils/redactSecrets';
import type { ExecutionModelState } from './runExecutionModel';

const dispositions = new Set(['SELECTED', 'REJECTED_BY_POLICY', 'REJECTED_BY_PRECONDITION', 'NOT_SELECTED']);
const deltas = new Set(['UNCHANGED', 'WEAKENED', 'REJECTED']);

function record(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

function id(value: unknown): string | null {
  return typeof value === 'string' && /^[\w][\w.:-]{0,159}$/.test(value) &&
    !Object.prototype.hasOwnProperty.call(Object.prototype, value) && redactSecretString(value) === value ? value : null;
}

function ids(value: unknown): string[] {
  return Array.isArray(value) ? [...new Set(value.map(id).filter((entry): entry is string => entry !== null))] : [];
}

function text(value: unknown, max = 160): string | null {
  return typeof value === 'string' && value.trim() ? redactSecretString(value).trim().slice(0, max) : null;
}

function metric(value: unknown, max = Infinity): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= max ? value : null;
}

export function redactObservabilityDetails(details: RunLogEntry['details'], runId: string): RunLogEntry['details'] {
  const safe = redactSecrets(details);
  if (safe.run_id != null && safe.run_id !== runId) return {};
  for (const key of ['decision', 'review'] as const) {
    const nestedRun = record(safe[key])?.run_id;
    if (nestedRun != null && nestedRun !== runId) {
      delete safe[key];
      if (key === 'review') delete safe.guard_inputs;
    }
  }
  return safe;
}

export function readStepDecision(value: unknown, stepId: string, iteration?: number | null, runId?: string | null): StepDecisionRecord | undefined {
  const raw = record(value);
  if (!raw || id(stepId) !== stepId || (raw.step_id != null && raw.step_id !== stepId)) return;
  if (raw.run_id != null && raw.run_id !== runId) return;
  const iter = raw.iteration ?? iteration;
  if (typeof iter !== 'number' || !Number.isSafeInteger(iter) || iter < 0 || (iteration != null && iteration !== iter)) return;
  const action = id(raw.action_id);
  const reason = text(raw.reason_code);
  const origin = text(raw.decision_origin ?? raw.actual_mode);
  if (!action || !reason || !origin) return;

  const candidates = Array.isArray(raw.candidates) ? raw.candidates.flatMap((value): CandidateDecisionOption[] => {
    const item = record(value);
    const actionId = id(item?.action_id);
    if (!item || !actionId || typeof item.disposition !== 'string' || !dispositions.has(item.disposition)) return [];
    return [{ action_id: actionId, target_id: id(item.target_id), disposition: item.disposition as CandidateDecisionOption['disposition'],
      filter_reason_code: text(item.filter_reason_code) }];
  }) : [];

  return redactSecrets({
    step_id: stepId, iteration: iter, action_id: action, reason_code: reason, decision_origin: origin,
    target_id: id(raw.target_id), confidence: metric(raw.confidence, 1), latency_ms: metric(raw.latency_ms),
    observed_summary: text(raw.observed_summary, 512), candidates,
    input_evidence_ids: ids(raw.input_evidence_ids),
    llm_rationale: text(raw.llm_rationale, 512), state_fingerprint: text(raw.state_fingerprint),
  });
}

export function mergeStepDecision(preferred?: StepDecisionRecord | null, fallback?: StepDecisionRecord): StepDecisionRecord | undefined {
  if (!preferred) return fallback;
  if (!fallback || preferred.action_id !== fallback.action_id || preferred.iteration !== fallback.iteration) return preferred;
  return {
    ...preferred,
    target_id: preferred.target_id ?? fallback.target_id,
    confidence: preferred.confidence ?? fallback.confidence,
    latency_ms: preferred.latency_ms ?? fallback.latency_ms,
    candidates: preferred.candidates.length ? preferred.candidates : fallback.candidates,
    input_evidence_ids: preferred.input_evidence_ids.length ? preferred.input_evidence_ids : fallback.input_evidence_ids,
    observed_summary: preferred.observed_summary ?? fallback.observed_summary,
    llm_rationale: preferred.llm_rationale ?? fallback.llm_rationale,
    state_fingerprint: preferred.state_fingerprint ?? fallback.state_fingerprint,
  };
}

function readReview(value: unknown, runId: string | null, log?: RunLogEntry): ReviewVerdictRecord | undefined {
  const raw = record(value);
  if (!raw || (raw.run_id != null && raw.run_id !== runId)) return;
  const legacy = raw.schema === 'review-concluded/1';
  const stepId = id(raw.step_id ?? log?.step_id);
  if (!stepId || (log?.step_id && stepId !== log.step_id)) return;
  const reviewId = id(raw.review_id ?? (legacy ? raw.artifact_evidence_id : null));
  const claim = text(raw.executor_claim ?? (legacy ? raw.claimed : null));
  const verdict = text(raw.reviewer_verdict ?? (legacy ? raw.effective : null));
  if (legacy && claim !== verdict && verdict !== 'INCONCLUSIVE') return;
  const rule = text(raw.rule_id ?? (legacy ? raw.check_id : null));
  const delta = raw.verdict_delta ?? (legacy ? claim === verdict ? 'UNCHANGED' : 'WEAKENED' : null);
  const guards = record(raw.guard_inputs ?? log?.details.guard_inputs);
  if (!reviewId || !claim || !verdict || !rule || !guards || typeof delta !== 'string' || !deltas.has(delta)) return;

  const guardInputs: ReviewVerdictRecord['guard_inputs'] = {};
  for (const [key, value] of Object.entries(guards)) {
    if (id(key) && (value === null || typeof value === 'boolean' || typeof value === 'string' ||
      (typeof value === 'number' && Number.isFinite(value)))) guardInputs[key] = value;
  }

  return redactSecrets({
    review_id: reviewId, step_id: stepId, finding_id: id(raw.finding_id ?? log?.finding_id),
    executor_claim: claim, reviewer_verdict: verdict, verdict_delta: delta as ReviewVerdictRecord['verdict_delta'],
    rule_id: rule, rule_summary: text(raw.rule_summary, 512), guard_inputs: guardInputs,
    evidence_ids: ids(raw.evidence_ids ?? (legacy ? [raw.artifact_evidence_id, raw.source_observation_id] : [])),
    evaluated_at_utc: text(raw.evaluated_at_utc ?? log?.timestamp_utc),
  });
}

function reviewTime(review: ReviewVerdictRecord): number {
  const time = Date.parse(review.evaluated_at_utc ?? '');
  return Number.isFinite(time) ? time : -Infinity;
}

export function reconcileObservability(
  state: ExecutionModelState,
  entries: RunLogEntry[] = [],
  snapshotReviews: unknown = undefined,
): ExecutionModelState {
  let { stepsById, reviewsById, entityMaxSeq } = state;
  const saveStep = (stepId: string, updates: Partial<ExecutionModelState['stepsById'][string]>) => {
    if (stepsById === state.stepsById) stepsById = { ...stepsById };
    stepsById[stepId] = { ...stepsById[stepId], ...updates };
  };
  const saveReview = (review: ReviewVerdictRecord | undefined) => {
    if (!review) return;
    const previous = reviewsById[review.review_id];
    if (previous && (previous.step_id !== review.step_id || reviewTime(previous) > reviewTime(review))) return;
    if (reviewsById === state.reviewsById) reviewsById = { ...reviewsById };
    reviewsById[review.review_id] = { ...review, finding_id: review.finding_id ?? previous?.finding_id,
      rule_summary: review.rule_summary ?? previous?.rule_summary };
  };
  if (Array.isArray(snapshotReviews)) {
    for (const raw of snapshotReviews) saveReview(readReview(raw, state.runId));
  }
  for (const log of entries) {
    if (log.run_id !== state.runId || (log.details.run_id != null && log.details.run_id !== state.runId)) continue;
    if (log.type === 'OBSERVATION_RECEIVED' || log.type === 'REVIEW_EVALUATED') {
      saveReview(readReview(log.details.review, state.runId, log));
    } else if (log.type === 'PLANNER_PROPOSED') {
      const raw = record(log.details.decision) ?? log.details;
      const stepId = id(log.step_id ?? raw.step_id);
      if (!stepId || (raw.run_id != null && raw.run_id !== state.runId)) continue;
      const step = stepsById[stepId];
      const key = `decision:${stepId}`;
      if (!step || log.seq <= (entityMaxSeq[key] ?? -1)) continue;
      const decision = readStepDecision({ action_id: log.action_id, ...raw }, stepId, log.iteration ?? step.iteration, state.runId);
      if (!decision) continue;
      saveStep(stepId, { decision: mergeStepDecision(decision, step.decision ?? undefined) });
      if (entityMaxSeq === state.entityMaxSeq) entityMaxSeq = { ...entityMaxSeq };
      entityMaxSeq[key] = log.seq;
    }
  }

  if (Object.keys(reviewsById).length === 0) return stepsById === state.stepsById ? state : { ...state, stepsById, entityMaxSeq };
  const reviews = Object.values(reviewsById).sort((a, b) => reviewTime(a) - reviewTime(b));
  const byStep = new Map<string, ReviewVerdictRecord>();
  const byFinding = new Map<string, ReviewVerdictRecord>();
  const byEvidence = new Map<string, ReviewVerdictRecord>();
  for (const review of reviews) {
    byStep.set(review.step_id, review);
    if (review.finding_id) byFinding.set(review.finding_id, review);
    else for (const ref of review.evidence_ids) byEvidence.set(ref, review);
  }
  for (const [stepId, review] of byStep) {
    if (stepsById[stepId] && stepsById[stepId].review_id !== review.review_id) saveStep(stepId, { review_id: review.review_id });
  }
  const findings = state.findings.map((finding) => {
    const direct = byFinding.get(finding.finding_id);
    const stored = finding.review_id ? reviewsById[finding.review_id] : undefined;
    const linked = stored && (!stored.finding_id || stored.finding_id === finding.finding_id) ? stored : undefined;
    const refs = [...(finding.evidence_refs ?? []), ...(finding.evidence_ids ?? [])];
    const correlated = refs.map((ref) => byEvidence.get(ref))
      .filter((review): review is ReviewVerdictRecord => Boolean(review && (!finding.step_id || review.step_id === finding.step_id)))
      .sort((a, b) => reviewTime(b) - reviewTime(a))[0];
    const review = direct ?? linked ?? correlated;
    const reviewId = review && (!finding.step_id || review.step_id === finding.step_id) ? review.review_id : undefined;
    return reviewId !== finding.review_id ? { ...finding, review_id: reviewId } : finding;
  });
  return { ...state, stepsById, reviewsById, entityMaxSeq, findings };
}
