// TypeScript · Workbench browser client · React 18 · Vite 5
import type { RunLogEntry } from '../../../api/types';
import { displayValue } from '../../../i18n/displayValue';
import type { Language } from '../../../i18n/translations';
import { redactSecretString } from '../../../utils/redactSecrets';
import { safeEntityId } from '../../../utils/urlState';

export type TraceKind = 'model' | 'safety' | 'tool' | 'step';
export type TraceRoundStatus = 'COMPLETED' | 'RUNNING' | 'INCONCLUSIVE' | 'ERROR' | 'UNKNOWN';
export type TraceFilter = 'all' | 'model' | 'safety' | 'tool' | 'evidence' | 'error';

export interface TraceSpan {
  key: string;
  kind: TraceKind;
  started: RunLogEntry;
  ended?: RunLogEntry;
  durationMs: number | null;
  pending: boolean;
}

export interface TraceRound {
  iteration: number | null;
  firstEvent: RunLogEntry;
  lastEvent: RunLogEntry;
  status: TraceRoundStatus;
  eventCount: number;
  errorCount: number;
  durationMs: number | null;
  actionId: string | null;
  target: string | null;
  verdict: string | null;
  safety: 'PERMITTED' | 'DENIED' | null;
  stopReason: string | null;
}

export interface TraceIntegrity {
  partial: boolean;
  reason: 'SEQ_GAP' | 'TRUNCATED' | null;
}

const START_KIND: Record<string, TraceKind> = {
  PLANNER_HARNESS_STARTED: 'model',
  PLANNER_REQUEST_STARTED: 'model',
  TOOL_CALL_STARTED: 'tool',
  SAFETY_EVALUATION_STARTED: 'safety',
  STEP_STARTED: 'step',
};

const END_KIND: Record<string, TraceKind> = {
  PLANNER_HARNESS_RESPONSE: 'model',
  PLANNER_HARNESS_FAILED: 'model',
  PLANNER_PROPOSED: 'model',
  PLANNER_RESPONSE_RECEIVED: 'model',
  PLANNER_FAILED: 'model',
  TOOL_CALL_COMPLETED: 'tool',
  TOOL_CALL_FAILED: 'tool',
  SAFETY_PERMITTED: 'safety',
  SAFETY_DENIED: 'safety',
  STEP_COMPLETED: 'step',
  STEP_FAILED: 'step',
};

const COMPLETING = new Set(['STEP_COMPLETED', 'ACTION_COMPLETED', 'TOOL_CALL_COMPLETED']);

const CONTEXT_KEYS = [
  'model', 'protocol', 'prompt_chars', 'requested_mode', 'target_id',
  'tool_name', 'tool_category', 'attempt', 'provider_stage',
  'latency_ms', 'http_status', 'truncated',
];

const EVENT_TYPE = /^[A-Z][A-Z0-9_]{0,79}$/;

// Vietnam has no daylight saving; a fixed +7 offset is exact.
const VIETNAM_OFFSET_MS = 7 * 60 * 60 * 1000;

export function vietnamTime(value: string): string {
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? new Date(parsed + VIETNAM_OFFSET_MS).toISOString().slice(11, 19) : '—';
}

// Iteration 0 is the run-level bucket (RUN_STARTED), not an agent round.
const roundKey = (iteration: number | null | undefined): number | null =>
  Number.isSafeInteger(iteration) && (iteration as number) >= 1 ? Number(iteration) : null;

export const roundKeyOf = (event: RunLogEntry): number | null => roundKey(event.iteration);

export function selectTraceEvents(logs: RunLogEntry[], runId: string): RunLogEntry[] {
  const seen = new Set<number>();
  const ids = new Set<string>();
  return logs
    .filter(event => event.run_id === runId
      && safeEntityId(event.event_id)
      && Number.isSafeInteger(event.seq) && event.seq > 0
      && typeof event.type === 'string' && EVENT_TYPE.test(event.type)
      && typeof event.timestamp_utc === 'string')
    .filter(event => {
      if (seen.has(event.seq) || ids.has(event.event_id)) return false;
      seen.add(event.seq);
      ids.add(event.event_id);
      return true;
    })
    .sort((a, b) => {
      const left = Date.parse(a.timestamp_utc);
      const right = Date.parse(b.timestamp_utc);
      if (Number.isFinite(left) && Number.isFinite(right) && left !== right) return left - right;
      if (Number.isFinite(left) !== Number.isFinite(right)) return Number.isFinite(left) ? -1 : 1;
      // Equal or unreadable timestamps keep sequence order.
      return a.seq - b.seq;
    });
}

export function eventKind(type: string): TraceKind | 'observation' | 'evidence' | 'state' | 'other' {
  if (/^(PLANNER_|PLAN_|AGENT_|PROPOSAL_)/.test(type)) return 'model';
  if (type.startsWith('SAFETY_')) return 'safety';
  if (type.startsWith('TOOL_CALL_') || type.startsWith('SCANNER_') || type.startsWith('ACTION_')) return 'tool';
  if (type.startsWith('STEP_')) return 'step';
  if (type.startsWith('OBSERVATION_')) return 'observation';
  if (type.startsWith('EVIDENCE_')) return 'evidence';
  if (type.startsWith('STATE_') || type.startsWith('RUN_') || type.startsWith('BUDGET_') || type.startsWith('WORKFLOW_')) return 'state';
  return 'other';
}

const elapsed = (from: string, to: string): number | null => {
  const start = Date.parse(from);
  const end = Date.parse(to);
  return Number.isFinite(start) && Number.isFinite(end) && end >= start ? end - start : null;
};

export function pairSpans(events: RunLogEntry[]): TraceSpan[] {
  const spans = new Map<string, TraceSpan>();
  for (const event of events) {
    // A retry supersedes the open model call even when the provider mints a new
    // call id for it; the superseded span must not stay pending forever.
    if (event.type === 'PLANNER_REQUEST_RETRIED') {
      for (const span of spans.values()) {
        if (span.kind !== 'model' || !span.pending) continue;
        span.ended = event;
        span.pending = false;
        span.durationMs = elapsed(span.started.timestamp_utc, event.timestamp_utc);
      }
      continue;
    }
    const startKind = START_KIND[event.type];
    const endKind = END_KIND[event.type];
    if (!startKind && !endKind) continue;
    const key = event.tool_call_id || event.step_id || `${startKind ?? endKind}:${roundKeyOf(event)}`;
    const spanId = `${roundKeyOf(event)}:${startKind ?? endKind}:${key}`;
    if (startKind) {
      // A retry restarts the same key; the latest start is the one that counts.
      spans.set(spanId, { key, kind: startKind, started: event, durationMs: null, pending: true });
      continue;
    }
    const span = spans.get(spanId);
    if (!span || span.kind !== endKind || !span.pending) continue;
    span.ended = event;
    span.pending = false;
    span.durationMs = elapsed(span.started.timestamp_utc, event.timestamp_utc);
  }
  return [...spans.values()];
}

export function pendingSpan(events: RunLogEntry[], now: number): TraceSpan | null {
  if (!events.length) return null;
  const latestRound = roundKeyOf(events[events.length - 1]);
  const open = pairSpans(events.filter(event => roundKeyOf(event) === latestRound)).filter(span => span.pending);
  if (!open.length) return null;
  const latest = open.reduce((current, span) =>
    (span.started.seq ?? 0) > (current.started.seq ?? 0) ? span : current);
  const started = Date.parse(latest.started.timestamp_utc);
  return {
    ...latest,
    durationMs: Number.isFinite(started) && Number.isFinite(now) && now >= started ? now - started : null,
  };
}

export function roundsOf(events: RunLogEntry[], opts: { live: boolean; now: number }): TraceRound[] {
  const groups = new Map<number | null, RunLogEntry[]>();
  const lastIndex = new Map<number | null, number>();
  events.forEach((event, index) => {
    const iteration = roundKey(event.iteration);
    const group = groups.get(iteration);
    if (group) group.push(event);
    else groups.set(iteration, [event]);
    lastIndex.set(iteration, index);
  });
  // Order by where each group ends so the terminal frame (the group holding the
  // newest event) is last and becomes the default replay position.
  const entries = [...groups.entries()]
    .sort((a, b) => (lastIndex.get(a[0]) ?? 0) - (lastIndex.get(b[0]) ?? 0));
  return entries.map(([iteration, list], index) => {
    const firstEvent = list[0];
    const lastEvent = list[list.length - 1];
    const { inconclusiveIds, realErrorIds } = roundFailureSets(list);
    const errorCount = realErrorIds.size;
    const inconclusiveCount = inconclusiveIds.size;
    const last = index === entries.length - 1;
    const completed = list.some(event => COMPLETING.has(event.type));
    const status: TraceRoundStatus = errorCount ? 'ERROR'
      : inconclusiveCount ? 'INCONCLUSIVE'
      : opts.live && last && iteration != null ? 'RUNNING'
      : completed ? 'COMPLETED' : 'UNKNOWN';
    const proposal = list.find(event => event.type === 'PLANNER_PROPOSED');
    const actionId = proposal && typeof proposal.details?.action_id === 'string' ? proposal.details.action_id : null;
    const targetEvent = list.find(event => targetLabel(event)) ?? proposal;
    const target = targetEvent ? targetLabel(targetEvent) : null;
    const verdict = verdictOf(list);
    const safety = list.some(event => event.type === 'SAFETY_DENIED') ? 'DENIED'
      : list.some(event => event.type === 'SAFETY_PERMITTED') ? 'PERMITTED' : null;
    const stop = list.find(event => event.type === 'STOP_CONDITION_REACHED')
      ?? list.find(event => event.type === 'RUN_COMPLETED');
    const stopReason = stop && typeof stop.details?.reason === 'string' ? stop.details.reason
      : stop && typeof stop.details?.stop_reason === 'string' ? stop.details.stop_reason : null;
    const start = Date.parse(firstEvent.timestamp_utc);
    const end = opts.live && last ? opts.now : Date.parse(lastEvent.timestamp_utc);
    return {
      iteration,
      firstEvent,
      lastEvent,
      status,
      eventCount: list.length,
      errorCount,
      actionId,
      target,
      verdict,
      safety,
      stopReason,
      durationMs: Number.isFinite(start) && Number.isFinite(end) && end >= start ? end - start : null,
    };
  });
}

export function isInconclusiveEvent(event: RunLogEntry): boolean {
  const details = (event.details ?? {}) as Record<string, unknown>;
  const toolDetails = details.tool_details && typeof details.tool_details === 'object'
    ? details.tool_details as Record<string, unknown>
    : null;
  if (typeof details.classification === 'string' && details.classification.toUpperCase() === 'INCONCLUSIVE') {
    return true;
  }
  if (toolDetails && typeof toolDetails.classification === 'string' && toolDetails.classification.toUpperCase() === 'INCONCLUSIVE') {
    return true;
  }
  const activity = typeof details.last_activity === 'string' ? details.last_activity : '';
  return /\bINCONCLUSIVE\b/i.test(activity);
}

export function roundFailureSets(events: RunLogEntry[]): { inconclusiveIds: Set<string>; realErrorIds: Set<string> } {
  const inconclusiveCalls = new Set<string>();
  const inconclusiveIds = new Set<string>();
  const realErrorIds = new Set<string>();
  for (const event of events) {
    if (event.type === 'TOOL_CALL_FAILED' && isInconclusiveEvent(event) && event.tool_call_id) {
      inconclusiveCalls.add(event.tool_call_id);
    }
  }
  for (const event of events) {
    const failed = event.level === 'ERROR' || event.type.endsWith('_FAILED');
    if (!failed) continue;
    const details = (event.details ?? {}) as Record<string, unknown>;
    const callIds = Array.isArray(details.tool_call_ids)
      ? details.tool_call_ids.filter((id): id is string => typeof id === 'string')
      : [];
    const pairedInconclusive = event.type === 'ACTION_FAILED'
      && callIds.length > 0
      && callIds.every(id => inconclusiveCalls.has(id));
    if (isInconclusiveEvent(event) || pairedInconclusive) {
      inconclusiveIds.add(event.event_id);
    } else {
      realErrorIds.add(event.event_id);
    }
  }
  return { inconclusiveIds, realErrorIds };
}

function targetLabel(event: RunLogEntry): string | null {
  const details = (event.details ?? {}) as Record<string, unknown>;
  const toolDetails = details.tool_details && typeof details.tool_details === 'object'
    ? details.tool_details as Record<string, unknown> : null;
  const resource = firstString(details.resource_ref, toolDetails?.resource_ref);
  const param = firstString(details.parameter_name, toolDetails?.parameter_name);
  if (!resource) return null;
  const safeRes = redactSecretString(resource).slice(0, 60);
  const safeParam = param ? redactSecretString(param).slice(0, 24) : '';
  return safeParam ? `${safeRes} (${safeParam})` : safeRes;
}

const KNOWN_VERDICTS = new Set(['IMPACT_PROVEN', 'VERIFIED_IN_LAB', 'SIGNAL', 'NEGATIVE', 'INCONCLUSIVE', 'REFUSED']);

function verdictOf(events: RunLogEntry[]): string | null {
  for (let i = events.length - 1; i >= 0; i--) {
    const details = (events[i].details ?? {}) as Record<string, unknown>;
    const toolDetails = details.tool_details && typeof details.tool_details === 'object'
      ? details.tool_details as Record<string, unknown> : null;
    const raw = firstString(details.classification, toolDetails?.classification).toUpperCase();
    if (KNOWN_VERDICTS.has(raw)) return raw;
  }
  return null;
}

const ACTION_LABELS: Record<string, [string, string]> = {
  'ACTION-RECON-001': ['Dò sức khỏe target', 'Target health probe'],
  'ACTION-RECON-002': ['Thu thập bề mặt', 'Surface discovery'],
  'ACTION-SCAN-001': ['Phân tích thụ động', 'Passive analysis'],
  'ACTION-SCAN-002': ['Quét ZAP / Nuclei', 'ZAP / Nuclei scan'],
  'ACTION-SCAN-003': ['Kiểm tra header trình duyệt', 'Browser page posture'],
  'ACTION-WEB-001': ['Kiểm tra SQL Injection', 'SQL Injection check'],
  'ACTION-WEB-002': ['Kiểm tra XSS', 'XSS reflection check'],
  'ACTION-WEB-003': ['Kiểm tra Path Traversal', 'Path traversal check'],
  'ACTION-WEB-004': ['Kiểm tra Open Redirect', 'Open redirect check'],
  'ACTION-WEB-005': ['Kiểm tra IDOR / Phân quyền', 'Object auth (IDOR)'],
  'ACTION-LOGIC-001': ['Kiểm tra logic nghiệp vụ', 'Business logic check'],
  'ACTION-PROBE-001': ['Probe payload tự do', 'Bounded impact probe'],
  'ACTION-AUTH-002': ['Phiên xác thực phụ', 'Secondary auth session'],
  'ACTION-END-001': ['Kết thúc phiên', 'Stop run'],
  'ACTION-END-002': ['Kết thúc (đủ bằng chứng)', 'Complete run'],
  'ACTION-END-003': ['Kết thúc (chưa rõ)', 'Stop (unresolved)'],
};

export function actionLabel(actionId: string | null | undefined, lang: Language): string | null {
  if (!actionId) return null;
  const pair = ACTION_LABELS[actionId];
  return pair ? pair[lang === 'vi' ? 0 : 1] : null;
}

export function roundPrefix(events: RunLogEntry[], iteration: number | null): RunLogEntry[] {
  const target = roundKey(iteration);
  let last = -1;
  events.forEach((event, index) => {
    if (roundKey(event.iteration) === target) last = index;
  });
  return last < 0 ? [] : events.slice(0, last + 1);
}

const firstString = (...values: unknown[]): string => {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return '';
};

export function previewOf(event: RunLogEntry, lang: Language = 'en'): string {
  const vi = lang === 'vi';
  const details = event.details ?? {};
  const reason = firstString(details.reason_code);
  if (event.type === 'PLANNER_PROPOSED' && reason) {
    return displayValue(redactSecretString(reason).slice(0, 140), lang);
  }
  const number = (value: unknown) => typeof value === 'number' && Number.isFinite(value) ? value : null;
  if (event.type === 'SAFETY_DENIED') {
    return redactSecretString([vi ? 'Bị chặn' : 'BLOCKED', firstString(details.reason)].filter(Boolean).join(' · ')).slice(0, 140);
  }
  if (event.type === 'SAFETY_PERMITTED') {
    return redactSecretString([vi ? 'Cho phép' : 'APPROVED', firstString(details.action_id)].filter(Boolean).join(' · ')).slice(0, 140);
  }
  if (event.type === 'OBSERVATION_RECEIVED') {
    const added = number(details.new_facts_count);
    return redactSecretString([firstString(details.outcome), added != null ? `+${added}` : ''].filter(Boolean).join(' · ')).slice(0, 140);
  }
  if (event.type === 'STATE_UPDATED') {
    const facts = number(details.facts_count);
    const phase = firstString(details.phase);
    return redactSecretString([facts != null ? `${facts} ${vi ? 'dữ kiện' : 'facts'}` : '', phase && displayValue(phase, lang)].filter(Boolean).join(' · ')).slice(0, 140);
  }
  if (event.type === 'FINDING_CREATED') {
    const added = number(details.findings_added);
    return added != null ? `+${added} ${vi ? 'phát hiện' : 'findings'}` : '';
  }
  if (event.type === 'EVIDENCE_VERIFIED') {
    const records = number(details.records);
    return redactSecretString([records != null ? `${records} ${vi ? 'bản ghi' : 'records'}` : '', firstString(details.status)].filter(Boolean).join(' · ')).slice(0, 140);
  }
  if (event.type === 'STOP_CONDITION_REACHED' || event.type === 'RUN_COMPLETED') {
    return displayValue(redactSecretString(firstString(details.stop_reason, details.reason)).slice(0, 140), lang);
  }
  const tool = firstString(details.tool_name, details.tool, event.tool_name);
  const parts: string[] = [];
  if (tool) {
    parts.push(tool, firstString(details.resource_ref), firstString(details.parameter_name));
    if (/^(TOOL_CALL_COMPLETED|TOOL_CALL_FAILED|ACTION_COMPLETED|ACTION_FAILED|SCANNER_COMPLETED|SCANNER_FAILED)$/.test(event.type)) {
      parts.push(firstString(details.last_activity, details.outcome, details.stage));
    }
  } else {
    const action = firstString(details.action_id, event.action_id);
    if (action) {
      parts.push(action, firstString(details.target_id, details.target));
    } else {
      const model = firstString(details.model);
      if (model) parts.push(model);
      else {
        const evidence = firstString(event.evidence_id, details.evidence_id);
        if (evidence) parts.push(evidence);
        else if (Array.isArray(details.observation_ids)) {
          parts.push(details.observation_ids.filter(id => typeof id === 'string').slice(0, 2).join(', '));
        }
      }
    }
  }
  return redactSecretString([...new Set(parts.filter(Boolean))].join(' · ')).slice(0, 120);
}

const phaseNames = {
  model: ['Lập kế hoạch', 'Plan'],
  safety: ['Kiểm tra an toàn', 'Safety'],
  tool: ['Thực thi công cụ', 'Execute'],
  state: ['Cập nhật tri thức', 'State changes'],
};

type Phase = keyof typeof phaseNames;

export function phasesOf(events: RunLogEntry[], lang: Language) {
  const vi = lang === 'vi';
  const groups: Record<Phase, RunLogEntry[]> = { model: [], safety: [], tool: [], state: [] };
  for (const event of events) {
    if (event.type === 'AGENT_ITERATION_STARTED') continue;
    const kind = eventKind(event.type);
    const phase = kind === 'model' || kind === 'safety' ? kind : kind === 'tool' || kind === 'step' ? 'tool' : 'state';
    groups[phase].push(event);
  }
  return (Object.keys(groups) as Phase[]).filter(key => groups[key].length).map(key => {
    const rows = groups[key];
    const last = rows[rows.length - 1];
    const latest = (type: string) => {
      for (let i = rows.length - 1; i >= 0; i--) if (rows[i].type === type) return rows[i];
    };
    const text = (value: unknown) => redactSecretString(firstString(value)).slice(0, 140);
    const lines: string[] = [];
    let badge = '';
    let badgeTone: 'success' | 'warn' | 'error' | 'neutral' = 'warn';
    if (key === 'model') {
      const proposal = latest('PLANNER_PROPOSED');
      const fallback = latest('PLANNER_FALLBACK')?.details;
      if (proposal) {
        const act = text(proposal.details?.action_id ?? proposal.action_id);
        const actDesc = actionLabel(act, lang);
        const tgt = targetLabel(proposal);
        lines.push([act, actDesc, tgt].filter(Boolean).join(' · '));
        if (proposal.details?.reason_code) lines.push(previewOf(proposal, lang));
      }
      if (fallback) {
        const mode = text(fallback.actual_mode);
        badge = (vi ? 'Dự phòng' : 'Fallback') + (mode ? `: ${displayValue(mode, lang)}` : '');
        badgeTone = 'warn';
        const reason = text(fallback.reason);
        if (reason) lines.push(vi && reason === 'HYBRID_RANKED_SHORTLIST' ? 'Chế độ kết hợp dùng danh sách đã xếp hạng' : displayValue(reason, lang));
      }
    } else if (key === 'safety') {
      const denied = latest('SAFETY_DENIED');
      if (denied) lines.push(previewOf(denied, lang));
      else if (latest('SAFETY_PERMITTED')) lines.push(vi ? 'Cho phép' : 'Approved');
    } else if (key === 'tool') {
      const tool = latest('TOOL_CALL_FAILED') ?? latest('TOOL_CALL_COMPLETED') ?? latest('TOOL_CALL_STARTED');
      const { inconclusiveIds, realErrorIds } = roundFailureSets(rows);
      const tgt = rows.map(targetLabel).find(Boolean) ?? events.map(targetLabel).find(Boolean) ?? null;
      const verdict = verdictOf(rows) ?? verdictOf(events);
      const family = rows.map(row => firstString((row.details ?? {}).family)).find(Boolean)
        ?? events.map(row => firstString((row.details ?? {}).family)).find(Boolean) ?? '';
      if (tool) {
        const toolName = text(tool.tool_name ?? tool.details?.tool_name);
        lines.push([toolName, tgt].filter(Boolean).join(' · '));
      }
      if (realErrorIds.size) {
        badge = vi ? 'Gặp lỗi' : 'Error';
        badgeTone = 'error';
        lines.push(vi ? 'Thực thi gặp lỗi' : 'Execution failed');
      } else if (verdict === 'IMPACT_PROVEN' || verdict === 'VERIFIED_IN_LAB') {
        badge = verdict === 'IMPACT_PROVEN' ? (vi ? 'Chứng minh tác động' : 'Impact proven') : (vi ? 'Xác nhận lab' : 'Verified in lab');
        badgeTone = 'success';
        lines.push([family, verdict].filter(Boolean).join(' · '));
      } else if (inconclusiveIds.size || verdict === 'INCONCLUSIVE') {
        badge = vi ? 'Chưa kết luận' : 'Inconclusive';
        badgeTone = 'warn';
        lines.push(vi ? 'Chưa đủ dữ kiện để kết luận' : 'Inconclusive result');
      } else if (verdict === 'NEGATIVE') {
        badge = vi ? 'Không thấy lỗi' : 'Negative';
        badgeTone = 'neutral';
        lines.push([family, verdict].filter(Boolean).join(' · '));
      } else if (rows.some(row => COMPLETING.has(row.type))) lines.push(vi ? 'Đã hoàn tất' : 'Completed');
    } else {
      const added = latest('OBSERVATION_RECEIVED')?.details?.new_facts_count;
      const state = latest('STATE_UPDATED');
      if (typeof added === 'number' && Number.isSafeInteger(added) && added >= 0) lines.push(`+${added} ${vi ? 'dữ kiện mới' : 'new facts'}`);
      if (state) lines.push(previewOf(state, lang));
    }
    return { key, title: phaseNames[key][vi ? 0 : 1], rows, last, badge, badgeTone, lines: lines.filter(Boolean) };
  });
}

export function contextOf(event: RunLogEntry): Record<string, string> {
  const details = event.details ?? {};
  const out: Record<string, string> = {};
  for (const key of CONTEXT_KEYS) {
    const value = details[key];
    if (typeof value === 'string') out[key] = redactSecretString(value).slice(0, 200);
    else if (typeof value === 'number' || typeof value === 'boolean') out[key] = String(value);
  }
  return out;
}

export function newSince(pinnedEventId: string, events: RunLogEntry[]): number {
  const index = events.findIndex(event => event.event_id === pinnedEventId);
  return index < 0 ? 0 : events.length - index - 1;
}

export function truncation(events: RunLogEntry[], lastSeq: number | null): TraceIntegrity {
  const sorted = [...events].sort((a, b) => a.seq - b.seq);
  if (!sorted.length) return { partial: false, reason: null };
  if (sorted[0].seq > 1) return { partial: true, reason: 'TRUNCATED' };
  for (let index = 1; index < sorted.length; index += 1) {
    if (sorted[index].seq - sorted[index - 1].seq > 1) return { partial: true, reason: 'SEQ_GAP' };
  }
  if (Number.isFinite(lastSeq) && (lastSeq as number) > sorted[sorted.length - 1].seq) {
    return { partial: true, reason: 'TRUNCATED' };
  }
  return { partial: false, reason: null };
}
