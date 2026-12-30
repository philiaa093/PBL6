// TypeScript · PBL6 archived reports · React 18 · Vite 5
import type { EvidenceDetailResponse, EvidenceItem, EvidenceListResponse, TimelineEventItem } from './types';
import { safeEntityId } from '../utils/urlState';
import { redactSecretString } from '../utils/redactSecrets';

const object = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const utc = (value: unknown) => typeof value === 'string' && /(?:Z|\+00:00)$/.test(value)
  && Number.isFinite(Date.parse(value));
const hash = (value: unknown): value is string => typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value);

export function archiveIndex(list: EvidenceListResponse, runId: string) {
  if (!safeEntityId(runId) || list?.run_id !== runId || list.integrity_status !== 'VERIFIED'
    || !Array.isArray(list.items) || list.evidence_count !== list.items.length || list.verified_count !== list.items.length
    || list.items.some(i => !object(i) || i.run_id !== runId || i.verified !== true || !safeEntityId(i.evidence_id)
      || !safeEntityId(i.artifact_type) || !hash(i.sha256) || !utc(i.created_at_utc))
    || new Set(list.items.map(i => i.evidence_id)).size !== list.items.length) {
    throw new Error('Invalid archive index');
  }
  return [...list.items].sort((a, b) => Date.parse(a.created_at_utc) - Date.parse(b.created_at_utc));
}

// Keep raw content, file paths, parameters and model messages out of the archive inspector.
export function archiveReceipt(detail: EvidenceDetailResponse, item: EvidenceItem) {
  const { record, content } = detail;
  if (item.verified !== true || detail.verified !== true || detail.artifact_type !== item.artifact_type || !object(record)
    || record.redacted !== true || !hash(item.sha256)
    || [detail, record].some(r => r.run_id !== item.run_id || r.evidence_id !== item.evidence_id
      || r.sha256 !== item.sha256 || r.created_at_utc !== item.created_at_utc)
    || (object(content) && content.run_id !== undefined && content.run_id !== item.run_id)) {
    throw new Error('Archive receipt mismatch');
  }
  const refs = record.derived_from ?? [];
  if (!Array.isArray(refs) || !refs.every(safeEntityId)) throw new Error('Invalid evidence references');
  const plan = item.artifact_type === 'plan_version';
  const decision = item.artifact_type === 'decision';
  if ((plan || decision) && (!object(content) || content.run_id !== item.run_id)) {
    throw new Error('Unbound archive content');
  }
  const data = object(content) ? content : {};
  const proposal = decision && object(data.proposal) ? data.proposal : {};
  const source = plan ? data : proposal;
  const goals = plan && Array.isArray(data.subgoals) ? data.subgoals : [];
  const steps = plan && Array.isArray(data.steps) ? data.steps : [];
  const provenance = decision && object(data.provenance) ? data.provenance : {};
  const id = (value: unknown) => safeEntityId(value) ? value : null;
  if (goals.some(g => !object(g) || !id(g.subgoal_id)) || new Set(goals.map(g => g.subgoal_id)).size !== goals.length
    || steps.some(step => !object(step) || !id(step.linked_subgoal_id))) throw new Error('Invalid plan links');
  return {
    runId: item.run_id,
    source: id(record.source),
    references: [...new Set(refs)],
    objective: id(source.objective_id),
    planId: id(source.plan_id),
    iteration: plan && typeof data.step === 'number' && Number.isSafeInteger(data.step) ? data.step : null,
    version: typeof source.plan_version === 'number' && Number.isSafeInteger(source.plan_version)
      && source.plan_version > 0 ? source.plan_version : null,
    supersedes: id(source.supersedes),
    planHash: plan && hash(data.plan_sha256) ? data.plan_sha256 : null,
    verdict: decision ? id(data.decision) : null,
    provider: id(provenance.provider_kind),
    responseHash: hash(provenance.response_sha256) ? provenance.response_sha256 : null,
    goals: goals.map(goal => ({
      id: id(goal.subgoal_id), status: id(goal.status),
      statement: typeof goal.statement === 'string' && goal.statement.length <= 500
        && !/[<>\u0000-\u001f]/.test(goal.statement) ? redactSecretString(goal.statement) : null,
      steps: Array.isArray(data.steps) && id(goal.subgoal_id)
        ? steps.filter(s => object(s) && s.linked_subgoal_id === goal.subgoal_id).length : null,
    })),
  };
}

export function matchesPlan(receipt: ReturnType<typeof archiveReceipt>, event: TimelineEventItem) {
  return !!receipt.planId && !!receipt.planHash && !!receipt.version && receipt.iteration !== null
    && receipt.runId === event.run_id && event.type === 'PLAN_VERSION_RECORDED' && event.iteration === receipt.iteration
    && event.payload.plan_id === receipt.planId && event.payload.plan_sha256 === receipt.planHash
    && event.payload.plan_version === receipt.version;
}
