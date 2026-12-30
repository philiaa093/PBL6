// TypeScript · PBL6 Workbench · React 18 · Vite 5
import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowLeft, ChevronRight, Clipboard, Download, Fingerprint, RotateCcw,
  FileClock, ListTree, PanelRight, XCircle,
} from 'lucide-react';
import { apiClient } from '../../api/client';
import type {
  EvidenceDetailResponse, EvidenceItem, EvidenceListResponse, FindingItem,
  FindingsListResponse, RunHistoryItem, RunSummaryResponse, TimelineEventItem,
} from '../../api/types';
import { useLanguage } from '../../i18n/LanguageContext';
import { archiveOrigin, archiveOriginLabel } from '../../i18n/displayValue';
import { presentationEventTitle } from '../presentation/PresentationSummary';
import { safeEntityId } from '../../utils/urlState';
import { redactDisplaySecrets, redactSecretString } from '../../utils/redactSecrets';
import './ArchiveStory.css';

interface ArchiveStoryProps {
  runId: string;
  onBack: () => void;
  onCompareWith?: (runId: string) => void;
}

type Tab = 'story' | 'findings' | 'evidence' | 'raw';
type Tone = 'success' | 'warn' | 'danger' | 'neutral' | 'info';

interface ActionStory {
  iteration: number;
  actionId: string;
  proposal?: TimelineEventItem;
  safety?: TimelineEventItem;
  progress?: TimelineEventItem;
  toolCompleted?: TimelineEventItem;
  verification?: TimelineEventItem;
  actionCompleted?: TimelineEventItem;
  finding?: TimelineEventItem;
  evidence: TimelineEventItem[];
}

interface Bundle {
  run: RunHistoryItem;
  timeline: TimelineEventItem[];
  findings: FindingsListResponse;
  evidence: EvidenceListResponse;
  summary: RunSummaryResponse | null;
  details: Record<string, EvidenceDetailResponse>;
}

const asRecord = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
const text = (value: unknown, fallback = ''): string =>
  typeof value === 'string' && value.trim() ? value : fallback;
const num = (value: unknown): number | null =>
  typeof value === 'number' && Number.isFinite(value) ? value : null;
const list = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];

const pretty = (value: unknown) => JSON.stringify(value, null, 2);

async function readEvidence(runId: string, item: EvidenceItem) {
  const detail = await apiClient.getRunEvidenceDetail(runId, item.evidence_id);
  const content = asRecord(detail.content);
  if (detail.run_id !== runId || detail.evidence_id !== item.evidence_id || detail.artifact_type !== item.artifact_type
      || detail.sha256 !== item.sha256 || (content.run_id != null && content.run_id !== runId)) {
    throw new Error('Evidence identity mismatch');
  }
  return redactDisplaySecrets(detail);
}
const duration = (ms: number | null | undefined) => {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms < 0) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.floor(ms / 60_000)}m ${Math.round((ms % 60_000) / 1000)}s`;
};
const clock = (iso: string | null | undefined, lang: string) => {
  if (!iso || !Number.isFinite(Date.parse(iso))) return '—';
  return new Intl.DateTimeFormat(lang === 'vi' ? 'vi-VN' : 'en-GB', {
    hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23', timeZone: 'UTC',
  }).format(new Date(iso)) + 'Z';
};

const STATUS: Record<string, { tone: Tone }> = {
  IMPACT_PROVEN: { tone: 'success' },
  VERIFIED_IN_LAB: { tone: 'success' },
  ENFORCED: { tone: 'success' },
  BYPASS: { tone: 'danger' },
  SIGNAL: { tone: 'warn' },
  CANDIDATE: { tone: 'warn' },
  NEGATIVE: { tone: 'neutral' },
  NEGATIVE_RESULT: { tone: 'neutral' },
  INCONCLUSIVE: { tone: 'warn' },
  REFUSED: { tone: 'danger' },
  DENIED: { tone: 'danger' },
  FAILURE: { tone: 'danger' },
  ERROR: { tone: 'danger' },
  SUCCESS: { tone: 'success' },
  PERMITTED: { tone: 'success' },
  RESET: { tone: 'success' },
  SKIPPED: { tone: 'warn' },
};

const toneOf = (value: string): Tone => STATUS[value.toUpperCase()]?.tone ?? 'info';

const RUN_STATE_TONE = (state: string): Tone => {
  const upper = state.toUpperCase();
  if (upper === 'COMPLETED') return 'success';
  if (['FAILED', 'BLOCKED'].includes(upper)) return 'danger';
  if (['RUNNING', 'STARTING', 'PAUSED'].includes(upper)) return 'warn';
  return 'neutral';
};

const actionLabel = (actionId: string, vi: boolean) => {
  const labels: Record<string, [string, string]> = {
    'ACTION-RECON-003': ['Dịch vụ & phiên bản', 'Service & version'],
    'ACTION-RECON-004': ['Công nghệ web', 'Web technology'],
    'ACTION-RECON-005': ['Bề mặt nội dung', 'Content surface'],
    'ACTION-AUTH-002': ['Đăng nhập seed', 'Seed login'],
    'ACTION-AUTHZ-001': ['Ranh giới quyền', 'Authorization boundary'],
    'ACTION-PROBE-001': ['Khai thác có kiểm soát', 'Bounded exploit'],
    'ACTION-WEB-001': ['Kiểm tra SQL injection', 'SQL injection check'],
    'ACTION-WEB-002': ['Kiểm tra script injection', 'Script injection check'],
    'ACTION-WEB-003': ['Kiểm tra path traversal', 'Path traversal check'],
    'ACTION-LOGIC-001': ['Kiểm tra business logic', 'Business logic check'],
    'ACTION-RECON-001': ['Dò target', 'Target discovery'],
    'ACTION-RECON-002': ['Dò bề mặt web', 'Web surface discovery'],
    'ACTION-SCAN-001': ['Phân tích thụ động', 'Passive analysis'],
    'ACTION-SCAN-002': ['Quét chủ động', 'Active scan'],
    'ACTION-SCAN-003': ['Page posture', 'Page posture'],
  };
  return labels[actionId]?.[vi ? 0 : 1] ?? actionId;
};

const evidenceByType = (bundle: Bundle, type: string): EvidenceDetailResponse | undefined =>
  Object.values(bundle.details).find(detail => detail.artifact_type === type);

const downloadJson = (name: string, value: unknown) => {
  const blob = new Blob([pretty(value)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  URL.revokeObjectURL(url);
};

const buildStories = (timeline: TimelineEventItem[]): ActionStory[] => {
  const groups = new Map<string, ActionStory>();
  for (const event of timeline) {
    const iteration = typeof event.iteration === 'number' ? event.iteration : null;
    const actionId = event.action_id ?? '';
    if (!Number.isSafeInteger(iteration) || !iteration || iteration < 1 || !safeEntityId(actionId)) continue;
    const key = `${iteration}:${actionId}`;
    let story = groups.get(key);
    if (!story) {
      story = { iteration, actionId, evidence: [] };
      groups.set(key, story);
    }
    if (event.type === 'PLANNER_PROPOSED') story.proposal = event;
    else if (event.type === 'SAFETY_PERMITTED' || event.type === 'SAFETY_DENIED') story.safety = event;
    else if (event.type === 'TOOL_CALL_PROGRESS') story.progress = event;
    else if (event.type === 'TOOL_CALL_COMPLETED') story.toolCompleted = event;
    else if (event.type === 'VERIFICATION_COMPLETED') story.verification = event;
    else if (event.type === 'ACTION_COMPLETED') story.actionCompleted = event;
    else if (event.type === 'FINDING_CREATED') story.finding = event;
    else if (event.type === 'EVIDENCE_RECORDED') story.evidence.push(event);
  }
  return [...groups.values()].sort((a, b) => a.iteration - b.iteration);
};

const storyStatus = (story: ActionStory): string => {
  if (story.safety?.type === 'SAFETY_DENIED') return 'DENIED';
  const verification = asRecord(story.verification?.payload);
  const tool = asRecord(story.toolCompleted?.payload);
  const details = asRecord(tool.tool_details);
  const action = asRecord(story.actionCompleted?.payload);
  return text(verification.classification)
    || text(details.classification)
    || text(action.outcome)
    || (story.safety?.type === 'SAFETY_PERMITTED' ? 'PERMITTED' : '');
};

const storySummary = (story: ActionStory, vi: boolean): string => {
  const status = storyStatus(story);
  const progress = asRecord(story.progress?.payload);
  const tool = asRecord(story.toolCompleted?.payload);
  const toolDetails = asRecord(tool.tool_details);
  if (status === 'DENIED') return vi ? 'Đã từ chối' : 'Denied';
  const lastActivity = text(progress.last_activity);
  if (lastActivity) return lastActivity;
  const reason = text(toolDetails.reason);
  if (reason) return reason;
  return text(story.verification?.description, text(story.actionCompleted?.description, actionLabel(story.actionId, vi)));
};

const storyEvidenceIds = (story: ActionStory, bundle: Bundle): string[] => {
  const ids = new Set<string>();
  for (const event of story.evidence) ids.add(text(asRecord(event.payload).evidence_id));
  const tool = asRecord(story.toolCompleted?.payload);
  for (const id of list(tool.evidence_ids)) ids.add(id);
  const verification = asRecord(story.verification?.payload);
  if (text(verification.result_evidence_id)) ids.add(text(verification.result_evidence_id));
  for (const event of story.evidence) if (event.evidence_id) ids.add(event.evidence_id);
  return [...ids].filter(id => safeEntityId(id) && bundle.evidence.items.some(item => item.evidence_id === id));
};

const storyDuration = (story: ActionStory) =>
  num(asRecord(story.actionCompleted?.payload).duration_ms)
  ?? num(asRecord(story.toolCompleted?.payload).duration_ms);

const resetDetail = (bundle: Bundle): EvidenceDetailResponse | undefined =>
  evidenceByType(bundle, 'chain_reset') ?? evidenceByType(bundle, 'impact_probe_reset');

const StatusPill: React.FC<{ value: string; vi: boolean }> = ({ value, vi }) => {
  const tone = toneOf(value);
  const label = value || (vi ? 'chưa rõ' : 'unknown');
  return <span className={`story-pill story-pill-${tone}`}>{label}</span>;
};

export const ArchiveStory: React.FC<ArchiveStoryProps> = ({ runId, onBack, onCompareWith }) => {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const w = (viText: string, enText: string) => (vi ? viText : enText);
  const [bundle, setBundle] = useState<Bundle | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>('story');
  const [stepIndex, setStepIndex] = useState(0);
  const [panel, setPanel] = useState<'detail' | 'sources' | 'logs'>('detail');
  const [selectedFinding, setSelectedFinding] = useState<FindingItem | null>(null);
  const [selectedEvidence, setSelectedEvidence] = useState<EvidenceItem | null>(null);
  const [drawerDetail, setDrawerDetail] = useState<EvidenceDetailResponse | null>(null);
  const [drawerLoading, setDrawerLoading] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    setBundle(null);
    setError(null);
    setTab('story');
    setStepIndex(0);
    setPanel('detail');
    setSelectedFinding(null);
    setSelectedEvidence(null);
    setDrawerDetail(null);
    const controller = new AbortController();
    Promise.all([
      apiClient.getRunDetail(runId, { signal: controller.signal }),
      apiClient.getRunTimeline(runId, controller.signal),
      apiClient.getRunFindings(runId),
      apiClient.getRunEvidence(runId),
      apiClient.getRunSummary(runId).catch(() => null),
    ]).then(async ([run, history, findings, evidence, summary]) => {
      if (!current) return;
      if ([run, history, findings, evidence].some(record => record?.run_id !== runId)
        || !Array.isArray(history.events) || !Array.isArray(findings.items) || !Array.isArray(evidence.items)
        || history.events.some(event => event?.run_id !== runId || typeof event.type !== 'string'
          || (event.action_id != null && typeof event.action_id !== 'string'))
        || findings.items.some(item => item?.run_id !== runId || !safeEntityId(item.finding_id) || typeof item.severity !== 'string')
        || evidence.items.some(item => item?.run_id !== runId || !safeEntityId(item.evidence_id)
          || typeof item.sha256 !== 'string' || typeof item.artifact_type !== 'string')) {
        throw new Error('Invalid archive response');
      }
      const types = ['chain_reset', 'impact_probe_reset', 'dashboard_run_scope', 'action_probe_001_verification', 'review_concluded'];
      const entries = await Promise.all(types.map(async type => {
        const item = evidence.items.find(row => row.artifact_type === type);
        if (!item) return null;
        const detail = await readEvidence(runId, item).catch(() => null);
        return detail ? [item.evidence_id, detail] as const : null;
      }));
      if (!current) return;
      const details = Object.fromEntries(entries.filter(entry => entry !== null));
      setBundle({ ...redactDisplaySecrets({ run, timeline: history.events, findings, evidence,
        summary: summary?.run_id === runId ? summary : null }), details });
    }).catch(err => {
      if (current) setError(err instanceof Error ? redactSecretString(err.message) : 'Run unavailable');
    });
    return () => { current = false; controller.abort(); };
  }, [runId]);

  const stories = useMemo(() => buildStories(bundle?.timeline ?? []), [bundle?.timeline]);
  const findingBreadcrumbs = useMemo(() => {
    if (!selectedFinding) return [] as { seq: number; type: string; time: string; title: string }[];
    const story = stories.find(candidate => candidate.finding?.finding_id === selectedFinding.finding_id
      || list(asRecord(candidate.finding?.payload).new_finding_ids).includes(selectedFinding.finding_id));
    if (!story) return [];
    const events = [story.proposal, story.safety, story.progress, story.toolCompleted,
      story.verification, story.actionCompleted, story.finding, ...story.evidence]
      .filter((event): event is TimelineEventItem => Boolean(event));
    return events.sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0)).map(event => ({
      seq: event.seq ?? 0, type: event.type, time: event.timestamp_utc, title: event.title,
    }));
  }, [selectedFinding, stories]);

  const request = useRef(0);
  const openEvidence = async (item: EvidenceItem) => {
    const version = ++request.current;
    setSelectedFinding(null);
    setSelectedEvidence(item);
    setDrawerDetail(null);
    setDrawerLoading(true);
    const detail = bundle?.details[item.evidence_id] ?? await readEvidence(runId, item).catch(() => null);
    if (version !== request.current) return;
    setDrawerDetail(detail);
    setDrawerLoading(false);
  };

  const copy = async (value: string, key: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(key);
      window.setTimeout(() => setCopied(null), 1400);
    } catch {
      setCopied(null);
    }
  };

  if (error) {
    return (
      <div className="story story-error">
        <button type="button" className="story-back" onClick={onBack}><ArrowLeft size={16} />{w('Về lịch sử', 'Back to history')}</button>
        <div className="story-notice story-notice-danger">{w('Không đọc được hồ sơ:', 'Could not read the record:')} {error}</div>
      </div>
    );
  }
  if (!bundle) {
    return <div className="story story-loading" role="status">{w('Đang dựng câu chuyện từ bằng chứng…', 'Rebuilding the story from evidence…')}</div>;
  }

  const { run, timeline, findings, evidence, summary } = bundle;
  const scope = asRecord(evidenceByType(bundle, 'dashboard_run_scope')?.content);
  const scopeName = text(scope.execution_scope, text((run as unknown as Record<string, unknown>).execution_scope, run.scenario));
  const negativeFindings = findings.items.filter(finding => {
    const classification = String(finding.classification ?? '').toUpperCase();
    return classification === 'NEGATIVE' || classification === 'NEGATIVE_RESULT';
  });
  const securityFindings = findings.items.filter(finding => {
    const classification = String(finding.classification ?? '').toUpperCase();
    return classification !== 'NEGATIVE' && classification !== 'NEGATIVE_RESULT';
  });
  const findingTotal = typeof run.findings_count === 'number' ? run.findings_count : securityFindings.length;
  const reset = resetDetail(bundle);
  const resetContent = asRecord(reset?.content);
  const resetStatus = text(resetContent.status, reset ? 'unknown' : 'none');
  const impactItem = evidence.items.find(item => item.artifact_type === 'action_probe_001_verification');
  const impact = asRecord(impactItem ? bundle.details[impactItem.evidence_id]?.content : null);
  const impactFinding = asRecord(impact.finding);
  const review = asRecord(evidenceByType(bundle, 'review_concluded')?.content);
  const resetItem = evidence.items.find(item => item.artifact_type === 'chain_reset' || item.artifact_type === 'impact_probe_reset');
  const verdict = text(impactFinding.classification, text(impact.classification));
  const unavailable = w('Không đọc được biên nhận', 'Receipt unavailable');
  const planCount = timeline.filter(event => event.type === 'PLANNER_PROPOSED').length;
  const gateCount = timeline.filter(event => event.type === 'SAFETY_PERMITTED').length;
  const deniedCount = timeline.filter(event => event.type === 'SAFETY_DENIED').length;
  const toolCount = timeline.filter(event => event.type === 'TOOL_CALL_COMPLETED').length;
  const verifyCount = timeline.filter(event => event.type === 'VERIFICATION_COMPLETED').length;
  const metrics = [
    [w('Đề xuất', 'Proposals'), `${planCount} ${w('đề xuất', 'proposals')}`],
    [w('Chính sách', 'Policy'), `${gateCount} ${w('cho phép', 'allowed')} · ${deniedCount} ${w('từ chối', 'denied')}`],
    [w('Thực thi & thẩm định', 'Execution & review'), `${toolCount} ${w('lượt chạy', 'calls')} · ${verifyCount} ${w('kết quả', 'results')}`],
    [w('Bằng chứng', 'Evidence'), `${evidence.verified_count}/${evidence.evidence_count} ${w('đã xác minh', 'verified')}`],
  ];
  const selected = stories[stepIndex];
  const sources = selected ? storyEvidenceIds(selected, bundle) : [];
  const entries = selected ? timeline.filter(event => event.iteration === selected.iteration && event.action_id === selected.actionId) : [];
  const pickStep = (index: number) => {
    setStepIndex(index);
    if (window.matchMedia?.('(max-width: 760px)').matches) document.getElementById('story-events')?.focus();
  };

  return (
    <div className="story" data-testid="archive-story">
      <header className="story-head">
        <div className="story-title-line">
          <h2>{run.target_id}</h2>
          <span className="story-kicker"><FileClock size={15} />REPLAY</span>
          <span className="story-count">{archiveOriginLabel(archiveOrigin(run), vi)}</span>
          <span className={`story-pill story-pill-${RUN_STATE_TONE(run.state)}`}>{run.state}</span>
          <span className="story-count">{duration(run.duration_ms ?? summary?.duration_ms)}</span>
          <a className="story-link" href={`#workbench/record?run=${runId}&detail=1`}>{w('Chi tiết hồ sơ', 'Record details')}</a>
          {onCompareWith && <button type="button" className="story-link" onClick={() => onCompareWith(run.run_id)}>{w('So sánh', 'Compare')}</button>}
        </div>
        <details className="story-meta">
          <summary>{w('Thông tin phiên', 'Run information')}</summary>
            <dl className="story-kv">
              <div><dt>ID</dt><dd>{run.run_id}</dd></div>
              <div><dt>{w('Phạm vi', 'Scope')}</dt><dd>{scopeName}</dd></div>
              <div><dt>Model</dt><dd>{run.model ?? '—'}</dd></div>
              <div><dt>Planner</dt><dd>{run.planner_requested} → {run.planner_actual}</dd></div>
              <div><dt>Provider</dt><dd>{run.provider ?? '—'}</dd></div>
              <div><dt>{w('Lượt gửi', 'Dispatches')}</dt><dd>{run.network_dispatches ?? '—'}</dd></div>
              <div><dt>{w('Lý do dừng', 'Stop reason')}</dt><dd>{run.stop_reason ?? '—'}</dd></div>
              <div><dt>{w('Nguồn', 'Origin')}</dt><dd>{text(scope.target_origin, '—')}</dd></div>
            </dl>
        </details>
      </header>

      <nav className="story-tabs" aria-label={w('Chế độ xem hồ sơ', 'Record views')}>
        {([
          ['story', w('Diễn tiến', 'Story')],
          ['findings', `${w('Phát hiện', 'Findings')} (${findingTotal})`],
          ['evidence', `${w('Bằng chứng', 'Evidence')} (${evidence.evidence_count})`],
          ['raw', w('Sự kiện gốc', 'Raw events')],
        ] as [Tab, string][]).map(([id, label]) => (
          <button key={id} type="button" aria-pressed={tab === id} className={tab === id ? 'is-active' : ''} onClick={() => setTab(id)}>{label}</button>
        ))}
      </nav>

      {tab === 'story' && (
        <>
          <section className="story-progress" aria-labelledby="story-progress-title">
            <h2 id="story-progress-title" className={text(run.goal) ? 'story-caption' : 'sr-only'}>{w('Tổng hợp phiên', 'Run summary')}{text(run.goal) && ` · ${text(run.goal)}`}</h2>
            <ol className="story-stages">
              {metrics.map(([label, value]) => <li key={label}><strong>{label}</strong><small>{value}</small></li>)}
            </ol>
          </section>
          <div className="story-workspace">
            <section className="story-section" aria-labelledby="story-history-title">
              <div className="story-section-head">
                <h2 id="story-history-title"><ListTree size={17} />{w('Các bước', 'Steps')}</h2>
                <span className="story-count">{stories.length ? stepIndex + 1 : 0} / {stories.length}</span>
              </div>
              <ol className="story-rail-items">
                {stories.map((story, index) => (
                  <li key={`${story.iteration}:${story.actionId}`}>
                    <button type="button" className="story-rail-card-head" aria-controls="story-events story-inspector"
                      aria-pressed={index === stepIndex} onClick={() => pickStep(index)}>
                      <b>{w('Bước', 'Step')} {String(story.iteration).padStart(2,'0')}</b>
                      <span className="sr-only">{actionLabel(story.actionId, vi)} · {story.actionId}</span>
                      <StatusPill value={storyStatus(story)} vi={vi} />
                    </button>
                  </li>
                ))}
              </ol>
              {!stories.length && <p className="story-empty">{w('Chưa ghi nhận bước nào.', 'No steps recorded.')}</p>}
            </section>
            {selected && <section className="story-events" id="story-events" tabIndex={-1} aria-labelledby="story-events-label">
              <div className="story-section-head">
                <h2 id="story-events-label"><FileClock size={17} />{w('Dòng sự kiện', 'Event timeline')}</h2>
                <a className="story-link" href={`#workbench/record?run=${runId}&timeline=1`}>{w('Sơ đồ luồng', 'Flow diagram')} <ChevronRight size={14} /></a>
              </div>
              <div className="story-event-intro">
                <small>{w('Bước', 'Step')} {selected.iteration} · {duration(storyDuration(selected))}</small>
                <h3>{actionLabel(selected.actionId, vi)}</h3>
                <p>{storySummary(selected, vi)}</p>
              </div>
              <ol key={stepIndex} aria-label={w('Mốc thời gian UTC', 'UTC timestamps')}>
                {entries.map(entry => <li key={entry.event_id}>
                  <time>{clock(entry.timestamp_utc, lang)}</time>
                  <span>{entry.type === 'PLANNER_HARNESS_RESPONSE' ? w('Đã nhận phản hồi mô hình', 'Model response received') : presentationEventTitle(entry.type, lang)}</span>
                </li>)}
              </ol>
            </section>}
            {selected && <aside className="story-drawer story-inspector" id="story-inspector" tabIndex={-1}
              aria-label={w('Thông tin bước đang chọn', 'Selected step')}>
              <div className="story-section-head">
              <h3><PanelRight size={17} />{w('Chi tiết bước', 'Step details')}</h3>
              <StatusPill value={storyStatus(selected)} vi={vi} />
              </div>
              <div className="story-tabs" role="group" aria-label={w('Nội dung bước', 'Step view')}>
                {([
                  ['detail', w('Chi tiết', 'Details')], ['sources', `${w('Bằng chứng', 'Evidence')} (${sources.length})`], ['logs', w('Nhật ký', 'Logs')],
                ] as const).map(([id, label]) => <button key={id} type="button" aria-pressed={panel === id}
                  className={panel === id ? 'is-active' : ''} onClick={() => setPanel(id)}>{label}</button>)}
              </div>
              <span className="sr-only" aria-live="polite">{w('Bước', 'Step')} {selected.iteration} · {actionLabel(selected.actionId, vi)}</span>
              {panel === 'detail' && <dl className="story-kv">
                <div><dt>{w('Đề xuất', 'Proposal')}</dt><dd>{selected.proposal ? selected.actionId : 'NOT_RECORDED'}</dd></div>
                <div><dt>{w('Nguồn', 'Origin')}</dt><dd>{text(selected.proposal?.payload?.actual_mode, 'NOT_RECORDED')}</dd></div>
                <div><dt>{w('Chính sách', 'Policy')}</dt><dd>{selected.safety?.type === 'SAFETY_PERMITTED' ? w('Cho phép', 'Permitted') : selected.safety?.type === 'SAFETY_DENIED' ? w('Từ chối', 'Denied') : 'NOT_RECORDED'}</dd></div>
                <div><dt>{w('Kết quả', 'Result')}</dt><dd>{text(selected.actionCompleted?.payload?.outcome, text(selected.verification?.payload?.classification, 'NOT_RECORDED'))}</dd></div>
                <div><dt>{w('Thời lượng', 'Duration')}</dt><dd>{duration(storyDuration(selected))}</dd></div>
              </dl>}
              {panel === 'sources' && (sources.length ? sources.map(id => <button type="button" key={id} className="story-link"
                onClick={() => { setTab('evidence'); void openEvidence(evidence.items.find(item => item.evidence_id === id)!); }}>
                <code>{id}</code><ChevronRight size={15} aria-hidden="true" /></button>) : <p>{w('Không có bằng chứng liên kết.', 'No linked evidence.')}</p>)}
              {panel === 'logs' && <ol className="story-step-log">
                {entries.map(entry => <li key={entry.event_id}><time>{clock(entry.timestamp_utc, lang)}</time><code>{entry.type}</code></li>)}
              </ol>}
              {panel === 'detail' && <div className="story-origin">
                <h4>{w('Nguồn bản ghi', 'Record origin')}</h4>
                <code>{run.run_id}</code>
                <p>{sources.length} {w('bằng chứng liên kết', 'linked records')} · {entries.length} {w('sự kiện', 'events')}</p>
              </div>}
              <details className="story-json" key={stepIndex}>
                <summary>{w('Dữ liệu đã ghi', 'Recorded data')}</summary>
                <pre>{pretty({ proposal: selected.proposal?.payload, safety: selected.safety?.payload,
                  tool_completed: selected.toolCompleted?.payload, verification: selected.verification?.payload,
                  action_completed: selected.actionCompleted?.payload })}</pre>
              </details>
            </aside>}
          </div>

          <section className="story-section" aria-labelledby="story-impact-title">
            <div className="story-section-head">
              <h2 id="story-impact-title"><Fingerprint size={18} />{w('Biên nhận kiểm chứng', 'Impact evidence')}</h2>
              {verdict && <StatusPill value={verdict} vi={vi} />}
            </div>
            {impactItem && !bundle.details[impactItem.evidence_id] ? <p role="status">{unavailable}</p> :
              <dl className="story-kv">
                <div><dt>{w('Kết quả thẩm định', 'Review decision')}</dt><dd>{text(review.effective, '—')}</dd></div>
                <div><dt>{w('Bằng chứng', 'Evidence')}</dt><dd>{impactItem?.evidence_id ?? '—'}</dd></div>
                <div><dt>SHA-256</dt><dd><code>{impactItem?.sha256 || '—'}</code></dd></div>
                <div><dt>{w('Đối chứng', 'Control SHA-256')}</dt><dd><code>{text(impact.control_sha256, '—')}</code></dd></div>
              </dl>}
          </section>

          <section className={`story-reset story-reset-${resetStatus === 'reset' ? 'success' : resetStatus === 'skipped' ? 'warn' : reset ? 'danger' : 'neutral'}`}>
            <div className="story-reset-icon"><RotateCcw size={18} /></div>
            <div className="story-reset-copy">
              <b>{w('Biên nhận khôi phục', 'Reset receipt')}</b>
              <span>{reset ? `${w('mode', 'mode')} ${text(resetContent.mode, '—')} · health ${text(resetContent.health, '—')} · ${text(resetContent.target_id, run.target_id)}` : resetItem ? unavailable : w('Chưa ghi biên nhận khôi phục.', 'No reset receipt in evidence.')}</span>
              {reset && text(resetContent.reason) && <span className="story-reset-reason">{text(resetContent.reason)}</span>}
            </div>
            <StatusPill value={resetItem && !reset ? unavailable : resetStatus === 'none' ? (vi ? 'KHÔNG GHI' : 'NOT RECORDED') : resetStatus} vi={vi} />
            {reset && <code className="story-reset-id">{reset.evidence_id}</code>}
          </section>
        </>
      )}

      {tab === 'findings' && (
        <section className="story-section">
          <div className="story-section-head">
            <div><h2>{w('Phát hiện', 'Findings')}</h2><p>{w('Chọn phát hiện để đối chiếu bằng chứng.', 'Select a finding to inspect linked evidence.')}</p></div>
            <span className="story-count">{findings.items.length} {w('dòng', 'rows')}{negativeFindings.length ? ` · ${negativeFindings.length} negative` : ''}</span>
          </div>
          {findingTotal === 0 && negativeFindings.length > 0 && (
            <div className="story-empty story-empty-negative">
              <XCircle size={20} />
              <div><b>{w('Negative control — không có family signal.', 'Negative control — no family signal.')}</b><span>{w('Kết quả NEGATIVE vẫn được giữ bên dưới để đối chiếu; đây không phải lỗi.', 'The NEGATIVE result is retained below for comparison; this is not an error.')}</span></div>
            </div>
          )}
          {findings.items.length ? (
            <div className={`story-split ${selectedFinding ? 'has-drawer' : ''}`}>
              <div className="story-table-wrap">
                <table className="story-table">
                  <thead><tr><th>{w('Mức độ', 'Severity')}</th><th>{w('Phát hiện', 'Finding')}</th><th>{w('Phân loại', 'Classification')}</th><th>{w('Resource / input', 'Resource / input')}</th><th>{w('Tin cậy', 'Confidence')}</th></tr></thead>
                  <tbody>
                    {findings.items.map(finding => (
                      <tr key={finding.finding_id} data-severity={finding.severity.toLowerCase()} className={selectedFinding?.finding_id === finding.finding_id ? 'is-selected' : ''} onClick={() => setSelectedFinding(finding)} tabIndex={0} onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') setSelectedFinding(finding); }}>
                        <td><span className={`story-severity story-severity-${finding.severity.toLowerCase()}`}>{finding.severity}</span></td>
                        <td><b>{finding.title}</b><small>{finding.finding_id}</small></td>
                        <td><StatusPill value={text(finding.classification, finding.category)} vi={vi} /></td>
                        <td><code>{finding.resource_ref ?? '—'}</code><small>{finding.input_ref ?? ''}</small></td>
                        <td>{num(finding.confidence) === null ? '—' : `${Math.round(finding.confidence * 100)}%`}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {selectedFinding && (
                <aside className="story-drawer" aria-label={w('Chi tiết phát hiện', 'Finding detail')}>
                  <div className="story-drawer-head"><span>{w('Chi tiết phát hiện', 'Finding detail')}</span><button type="button" onClick={() => setSelectedFinding(null)} aria-label={w('Đóng', 'Close')}>×</button></div>
                  <h3>{selectedFinding.title}</h3>
                  <div className="story-drawer-badges"><span className={`story-severity story-severity-${selectedFinding.severity.toLowerCase()}`}>{selectedFinding.severity}</span><StatusPill value={text(selectedFinding.classification, selectedFinding.category)} vi={vi} /></div>
                  <dl className="story-kv">
                    <div><dt>{w('Finding ID', 'Finding ID')}</dt><dd><code>{selectedFinding.finding_id}</code></dd></div>
                    <div><dt>{w('Resource', 'Resource')}</dt><dd><code>{selectedFinding.resource_ref ?? '—'}</code></dd></div>
                    <div><dt>{w('Input', 'Input')}</dt><dd><code>{selectedFinding.input_ref ?? '—'}</code></dd></div>
                    <div><dt>{w('Tin cậy', 'Confidence')}</dt><dd>{num(selectedFinding.confidence) === null ? '—' : `${Math.round(selectedFinding.confidence * 100)}%`}</dd></div>
                    <div><dt>{w('Review', 'Review')}</dt><dd>{text(review.effective, text(selectedFinding.classification, '—'))}</dd></div>
                  </dl>
                  <div className="story-review-box">
                    <span>{w('Review decision', 'Review decision')}</span>
                    <StatusPill value={text(review.effective, text(selectedFinding.classification, 'UNKNOWN'))} vi={vi} />
                    <small>{w('claimed', 'claimed')} {text(review.claimed, text(selectedFinding.classification, '—'))}</small>
                  </div>
                  {findingBreadcrumbs.length > 0 && (
                    <div className="story-mini-timeline">
                      <b>{w('Đường dẫn tới finding', 'Breadcrumbs to finding')}</b>
                      <ol>
                        {findingBreadcrumbs.map((item, index) => (
                          <li key={`${item.seq}:${item.type}:${index}`}>
                            <time>{clock(item.time, lang)}</time>
                            <code>{item.type}</code>
                            <span>{item.title}</span>
                          </li>
                        ))}
                      </ol>
                    </div>
                  )}
                  <p className="story-drawer-prose">{selectedFinding.detail}</p>
                  {selectedFinding.limitations?.length ? <ul className="story-limits">{selectedFinding.limitations.map(item => <li key={item}>{item}</li>)}</ul> : null}
                  <div className="story-drawer-actions">
                    {list(selectedFinding.evidence_ids ?? selectedFinding.evidence_refs).map(id => (
                      <button key={id} type="button" onClick={async () => {
                        const item = evidence.items.find(candidate => candidate.evidence_id === id);
                        if (!item) return;
                        const detail = bundle.details[id] ?? await readEvidence(runId, item).catch(() => null);
                        if (detail) downloadJson(`${id}.json`, detail.content);
                      }}><Download size={14} />{w('Tải', 'Download')} <code>{id}</code></button>
                    ))}
                  </div>
                </aside>
              )}
            </div>
          ) : (
            <div className="story-empty">{w('Phiên chưa ghi nhận phát hiện nào.', 'No findings recorded for this run.')}</div>
          )}
        </section>
      )}

      {tab === 'evidence' && (
        <section className="story-section">
          <div className="story-section-head">
            <div><h2>{w('Bằng chứng', 'Evidence')}</h2><p>{evidence.verified_count}/{evidence.evidence_count} {w('đã xác minh', 'verified')} · {evidence.integrity_status}</p></div>
            <span className="story-count">{evidence.items.length} {w('bản ghi', 'records')}</span>
          </div>
          <div className={`story-split ${selectedEvidence ? 'has-drawer' : ''}`}>
            <div className="story-table-wrap">
              <table className="story-table">
                <thead><tr><th>{w('Loại', 'Type')}</th><th>Evidence ID</th><th>{w('Hash', 'Hash')}</th><th>{w('Xác minh', 'Verified')}</th><th>{w('Tạo lúc', 'Created')}</th></tr></thead>
                <tbody>
                  {evidence.items.map(item => (
                    <tr key={item.evidence_id} className={selectedEvidence?.evidence_id === item.evidence_id ? 'is-selected' : ''} onClick={() => openEvidence(item)} tabIndex={0} onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') openEvidence(item); }}>
                      <td><b>{item.artifact_type}</b><small>{item.size_bytes} bytes</small></td>
                      <td><code>{item.evidence_id}</code></td>
                      <td><code className="story-hash">{item.sha256.slice(0, 16)}…</code></td>
                      <td>{item.verified ? <span className="story-pill story-pill-success" title={w('đã xác minh', 'verified')}>OK</span> : <span className="story-pill story-pill-danger" title={w('lỗi xác minh', 'verification failed')}>FAIL</span>}</td>
                      <td>{clock(item.created_at_utc, lang)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {selectedEvidence && (
              <aside className="story-drawer" aria-label={w('Chi tiết bằng chứng', 'Evidence detail')}>
                <div className="story-drawer-head"><span>{w('Chi tiết bằng chứng', 'Evidence detail')}</span><button type="button" onClick={() => setSelectedEvidence(null)} aria-label={w('Đóng', 'Close')}>×</button></div>
                <h3>{selectedEvidence.artifact_type}</h3>
                <dl className="story-kv">
                  <div><dt>ID</dt><dd><code>{selectedEvidence.evidence_id}</code></dd></div>
                  <div><dt>{w('Hash', 'Hash')}</dt><dd><code className="story-hash">{selectedEvidence.sha256}</code></dd></div>
                  <div><dt>{w('Xác minh', 'Verified')}</dt><dd>{selectedEvidence.verified ? w('có', 'yes') : w('không', 'no')}</dd></div>
                </dl>
                {drawerLoading && <p className="story-loading-inline" role="status">{w('Đang đọc JSON…', 'Reading JSON…')}</p>}
                {!drawerLoading && !drawerDetail && <p role="alert">{unavailable}</p>}
                {drawerDetail && <pre className="story-json-block">{pretty(drawerDetail.content)}</pre>}
                <div className="story-drawer-actions">
                  <button type="button" disabled={!drawerDetail} onClick={() => downloadJson(`${selectedEvidence.evidence_id}.json`, drawerDetail?.content)}><Download size={14} />{w('Tải JSON', 'Download JSON')}</button>
                  <button type="button" onClick={() => copy(selectedEvidence.evidence_id, 'evidence')}><Clipboard size={14} />{copied === 'evidence' ? w('Đã copy', 'Copied') : w('Copy ID', 'Copy ID')}</button>
                </div>
              </aside>
            )}
          </div>
        </section>
      )}

      {tab === 'raw' && (
        <section className="story-section">
          <div className="story-section-head"><div><h2>{w('Sự kiện gốc', 'Raw events')}</h2><p>{w('Thời gian theo UTC.', 'Times in UTC.')}</p></div><span className="story-count">{timeline.length} {w('sự kiện', 'events')}</span></div>
          <div className="story-table-wrap">
            <table className="story-table story-table-raw">
              <thead><tr><th>#</th><th>{w('Thời gian', 'Time')}</th><th>{w('Loại', 'Type')}</th><th>{w('Hành động', 'Action')}</th><th>{w('Mô tả', 'Description')}</th></tr></thead>
              <tbody>
                {timeline.map(event => (
                  <tr key={event.event_id}>
                    <td>{event.seq ?? event.step_index}</td>
                    <td>{clock(event.timestamp_utc, lang)}</td>
                    <td><code>{event.type}</code></td>
                    <td><code>{event.action_id ?? '—'}</code></td>
                    <td>{event.description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
};
