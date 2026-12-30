// TypeScript · Workbench browser client · React 18 · Vite 5
import { useEffect, useRef, useState } from 'react';
import { Activity, ArrowRight, ArrowUpRight, Check, CircleCheck, CircleDot, CircleMinus, Copy, FileClock, FileText, Flag, KeyRound, Layers3, Radio, Server, ShieldCheck, TriangleAlert, Workflow } from 'lucide-react';
import type { AgentEvent, ExecutionStepNode, RunHistoryItem, SystemStatus } from '../../api/types';
import { useEventStream } from '../../hooks/useEventStream';
import { useExecutionStore } from '../../hooks/useExecutionStore';
import { useLanguage } from '../../i18n/LanguageContext';
import { archiveOrigin, archiveOriginLabel, displayValue } from '../../i18n/displayValue';
import type { ExecutionModelState } from '../../store/runExecutionModel';
import { reviewsForStep } from '../../store/selectors/reviewSelectors';
import { formatDuration } from '../../utils/formatDuration';
import { isSafetyRefused } from '../../utils/isSafetyRefused';
import { redactSecretString } from '../../utils/redactSecrets';
import { safeEntityId, serializeWorkbenchUrl } from '../../utils/urlState';
import { EvidenceReferenceLinks } from '../cockpit/EvidenceReferenceLinks';
import { useRecordedReplay } from '../cockpit/useRecordedReplay';
import { presentationEventTitle } from '../presentation/PresentationSummary';
import { RunKpiStrip } from './RunKpiStrip';
import { PostureTrace } from './PostureTrace';
import './RunStory.css';

interface StoryProps {
  runId: string;
  archive?: RunHistoryItem;
  record?: boolean;
  defer?: boolean;
  status?: SystemStatus;
  onEvent?: (event: AgentEvent) => void;
}

export function isMonitoredRun(state: string) {
  return ['STARTING', 'PREFLIGHT', 'RUNNING', 'WAITING_FOR_APPROVAL', 'PAUSING', 'PAUSED', 'RESUMING', 'STOPPING'].includes(state);
}

function time(value?: string | null) {
  if (!value || !Number.isFinite(Date.parse(value))) return '—';
  return new Date(value).toISOString().slice(11, 19);
}

const actionNames: Record<string, [string, string]> = {
  'ACTION-RECON-003': ['Ghi nhận dịch vụ', 'Service inventory'],
  'ACTION-RECON-004': ['Nhận diện công nghệ', 'Technology inventory'],
  'ACTION-AUTH-002': ['Xác thực phiên', 'Session authentication'],
  'ACTION-AUTHZ-001': ['Kiểm tra phân quyền', 'Access review'],
  'ACTION-PROBE-001': ['Đánh giá tác động', 'Impact assessment'],
  'ACTION-END-002': ['Kết thúc phiên', 'End of run'],
};

function stepTitle(step: ExecutionStepNode, vi: boolean) {
  const title = typeof step.title === 'string' ? step.title.trim() : '';
  if (vi && title === 'Out-of-Scope Safety Refusal') return 'Từ chối yêu cầu ngoài phạm vi';
  const action = step.action_id || title.split(' ')[0];
  if (Object.prototype.hasOwnProperty.call(actionNames, action) && (!title || title.startsWith(action))) {
    return actionNames[action][vi ? 0 : 1];
  }
  return redactSecretString(title || action || step.step_id);
}

export function latestStep(model: ExecutionModelState) {
  const ids = [...model.stepOrder].reverse();
  return ids.find(id => ['RUNNING', 'WAITING_FOR_APPROVAL'].includes(model.stepsById[id].state))
    ?? ids.find(id => !['NOT_RUN', 'PENDING', 'PLANNED'].includes(model.stepsById[id].state))
    ?? ids[0];
}

const stageIcons: Record<string, typeof Workflow> = {
  'ACTION-RECON-003': Server,
  'ACTION-RECON-004': Layers3,
  'ACTION-AUTH-002': KeyRound,
  'ACTION-AUTHZ-001': ShieldCheck,
  'ACTION-PROBE-001': Activity,
  'ACTION-END-002': Flag,
};

export function StepDiagram({ model, selectedId, onSelect }: {
  model: ExecutionModelState;
  selectedId?: string;
  onSelect: (id: string) => void;
}) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const list = useRef<HTMLOListElement>(null);
  useEffect(() => {
    const container = list.current;
    const active = container?.querySelector('button[aria-pressed="true"]');
    if (!active || !container) return;
    const reveal = () => {
      const bounds = container.getBoundingClientRect();
      const item = active.getBoundingClientRect();
      if (item.right > bounds.right || item.left < bounds.left) {
        container.scrollLeft += item.left - bounds.left - (bounds.width - item.width) / 2;
      }
    };
    reveal();
    if (typeof ResizeObserver === 'undefined') return;
    const resize = new ResizeObserver(reveal);
    resize.observe(container);
    return () => resize.disconnect();
  }, [selectedId]);
  return <ol className="story-steps" ref={list} aria-label={vi ? 'Sơ đồ diễn tiến' : 'Run flow diagram'}>
    {model.stepOrder.map((id, index) => {
      const step = model.stepsById[id];
      const denied = isSafetyRefused(step);
      const failed = denied || ['FAILED', 'TIMEOUT', 'BLOCKED'].includes(step.state);
      const done = ['COMPLETED', 'PASS', 'VERIFIED'].includes(step.state);
      const running = step.state === 'RUNNING';
      const Icon = stageIcons[step.action_id || ''] ?? Workflow;
      const StateIcon = failed ? TriangleAlert : done ? CircleCheck : running ? CircleDot : CircleMinus;
      return <li key={id}>
        {index > 0 && <ArrowRight className="flow-connector" aria-hidden="true" size={20} />}
        <button type="button" aria-pressed={selectedId === id} aria-current={running ? 'step' : undefined}
          onClick={() => onSelect(id)} data-tone={failed ? 'alert' : done ? 'done' : running ? 'active' : 'waiting'}>
          <span className="flow-meta"><Icon aria-hidden="true" size={19} />
            <span>{vi ? 'Vòng' : 'Round'} {step.iteration}</span></span>
          <strong>{stepTitle(step, vi)}</strong>
          <span className="story-state"><StateIcon size={14} aria-hidden="true" />{displayValue(denied ? 'DENIED' : step.state, lang)}</span>
          <small>{time(step.started_at_utc)} · {formatDuration(step.duration_ms)}</small>
          {step.attempt > 1 && <small>{vi ? 'Lần thử' : 'Attempt'} {step.attempt}</small>}
        </button>
      </li>;
    })}
  </ol>;
}

export function LiveDiagram({ model }: { model: ExecutionModelState }) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const [pinned, setPinned] = useState('');
  const id = model.stepOrder.includes(pinned) ? pinned : latestStep(model);
  const step = model.stepsById[id];
  if (!step) return null;
  return <section className="story-pane flow-preview">
    <header><Workflow size={18} /><h2>{vi ? 'Sơ đồ diễn tiến' : 'Run flow diagram'}</h2>
      {pinned && <button className="wb-text-link" onClick={() => setPinned('')}>{vi ? 'Theo dõi tiếp' : 'Resume following'}</button>}
      <a href="#workbench/agents">{vi ? 'Mở sơ đồ tác nhân' : 'Open agent diagram'}</a>
    </header>
    <StepDiagram model={model} selectedId={id} onSelect={setPinned} />
    <footer><strong>{stepTitle(step, vi)}</strong> · {displayValue(step.state, lang)} · {time(step.started_at_utc)} UTC
      {step.decision?.observed_summary && <span>{redactSecretString(step.decision.observed_summary)}</span>}
    </footer>
  </section>;
}

export function RunStory({ runId, archive, record, defer, status, onEvent }: StoryProps) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const [selected, setSelected] = useState('');
  const [copy, setCopy] = useState<'ok' | 'error'>();
  const [requested, setRequested] = useState(false);
  const waiting = defer && !requested;
  const live = status?.run?.run_id === runId;
  const stream = useEventStream({ enabled: live, runId, maxEvents: 400, onEvent });
  const { model: source, archiveSources, isHydrating, refetchExecution } = useExecutionStore({
    runId: waiting ? null : runId, status, readOnly: true, events: stream.events, seedLastSeq: stream.seedLastSeq,
  });
  const replay = useRecordedReplay(source);
  const model = record ? replay.model : source;
  useEffect(() => { setSelected(''); }, [replay.frame?.iteration]);
  const run = status?.run ?? archive;
  if (!run || !safeEntityId(runId)) return null;
  if (status?.run.execution_scope === 'posture' || (!live &&
    source.logs.some(e => e.run_id === runId && e.type === 'RUN_STARTED' && e.details?.execution_scope === 'posture'))) {
    return <PostureTrace key={runId} run={run} model={source} connection={stream.connectionStatus} reconnect={stream.reconnect} />;
  }
  const steps = model.stepOrder;
  const newest = replay.frame && record ? replay.frame.active_step_id : latestStep(model);
  const selectedId = steps.includes(selected) ? selected : newest;
  const step = selectedId ? model.stepsById[selectedId] : undefined;
  const reviews = step ? reviewsForStep(model, step.step_id) : [];
  const origin = archiveOrigin(run.data_origin || run.simulated != null || !live ? run : {
    data_origin: source.dataOrigin, simulated: source.dataOrigin ? source.simulated : undefined,
  });
  const connected = live && stream.connectionStatus === 'CONNECTED';
  const stamp = stream.latestEvent?.run_id === runId ? stream.latestEvent.timestamp_utc : status?.timestamp_utc;
  const replaying = model !== source;
  const state = replaying || live && source.hasSseTerminalState ? model.state : run.state;
  const link = (view: string, stepId?: string) => serializeWorkbenchUrl({ view, id: runId, step: stepId });
  const count = (value?: number | null) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : '—';
  const streamLabel = connected ? (vi ? 'Trực tiếp' : 'Live') : displayValue(stream.connectionStatus, lang);
  const denied = isSafetyRefused(step);
  const metricRows = [
    [vi ? 'Trạng thái' : 'Status', displayValue(state, lang)],
    [vi ? 'Bước đã ghi' : 'Recorded steps', steps.length || (archiveSources?.execution ? 0 : '—')],
    [vi ? 'Phát hiện' : 'Findings', live || replaying ? (model.findings.length || (archiveSources?.findings ? 0 : '—')) : count(archive?.findings_count)],
    [vi ? 'Bằng chứng' : 'Evidence', replaying ? '—' : count(run.evidence_count)],
  ];
  const latestLog = model.logs[model.logs.length - 1];
  return <section className="run-story" aria-label={vi ? 'Diễn tiến phiên' : 'Run story'}>
    <aside className="wb-summary story-identity" aria-label={vi ? 'Phiên đang xem' : 'Selected run'}>
      <span className="story-mode" data-connected={connected} role="status">
        {live ? <Radio size={16} /> : <FileClock size={16} />}
        {live ? streamLabel : replaying ? (vi ? 'Phát lại' : 'Replay') : vi ? 'Đã lưu' : 'Saved'}
      </span>
      <strong>{redactSecretString(run.scenario || (vi ? 'Chưa ghi kịch bản' : 'Unrecorded scenario'))}</strong>
      <span className={'wb-source wb-source-' + origin}>{archiveOriginLabel(origin, vi)}</span>
      <button className="story-copy" title={runId} aria-label={vi ? 'Sao chép mã phiên' : 'Copy run ID'} onClick={async () => {
        try { await navigator.clipboard.writeText(runId); setCopy('ok'); } catch { setCopy('error'); }
      }}><code>{runId}</code>{copy === 'ok' ? <Check size={14} /> : <Copy size={14} />}</button>
      {copy === 'error' && <span role="status">{vi ? 'Không sao chép được' : 'Copy failed'}</span>}
      {live && <small>{vi ? 'Cập nhật' : 'Updated'} · {time(stamp)} UTC</small>}
      {live && !connected && <button className="wb-text-link" onClick={stream.reconnect}>{vi ? 'Kết nối lại' : 'Reconnect'}</button>}
      {!live && <a className="wb-text-link" href={record ? link('record') + '&detail=1' : link('record')}>
        {record ? (vi ? 'Chi tiết hồ sơ' : 'Record details') : (vi ? 'Mở Run Story' : 'Open Run Story')} <ArrowUpRight size={15} />
      </a>}
    </aside>
    <dl className="story-metrics">{metricRows.map(([label, value]) =>
      <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
    <div className="story-grid">
      <section className="story-pane">
        <header><Workflow size={18} /><h2>{vi ? 'Sơ đồ diễn tiến' : 'Run flow diagram'}</h2>
          {live && newest && <span className="flow-current" role="status">
            {vi ? 'Mới nhất' : 'Latest'} · {stepTitle(model.stepsById[newest], vi)}
          </span>}
          {selected && <button className="wb-text-link" onClick={() => setSelected('')}>{live ? (vi ? 'Theo dõi tiếp' : 'Resume following') : (vi ? 'Bước mới nhất' : 'Latest step')}</button>}
        </header>
        {waiting ? <div className="story-blank"><button className="wb-action" onClick={() => setRequested(true)}>{vi ? 'Tải chỉ số' : 'Load metrics'}</button></div>
          : steps.length ? <StepDiagram model={model} selectedId={selectedId ?? undefined} onSelect={setSelected} /> :
          <div className="story-blank" role="status">{isHydrating || !archiveSources ? (vi ? 'Đang đọc diễn tiến…' : 'Loading timeline…')
            : !archiveSources.execution ? <>{vi ? 'Chưa tải được các bước.' : 'Steps unavailable.'} <button className="wb-text-link" onClick={() => void refetchExecution()}>{vi ? 'Thử lại' : 'Retry'}</button></>
            : (vi ? 'Chưa ghi nhận bước nào.' : 'No steps recorded.')}</div>}
        {latestLog && <footer><Activity size={15} />{time(latestLog.timestamp_utc)} · {presentationEventTitle(latestLog.type, lang)}</footer>}
      </section>
      <section className="story-pane">
        <header><FileText size={18} /><h2>{vi ? 'Chi tiết bước' : 'Step details'}</h2>
          <a className="wb-text-link" href={link('inspector', step?.step_id)}>{vi ? 'Mở truy vết' : 'Open trace'} <ArrowUpRight size={14} /></a>
        </header>
        {step ? <div className="story-reader" key={step.step_id}>
          <h3>{stepTitle(step, vi)}</h3>
          <dl>
            <dt>{vi ? 'Tác nhân' : 'Agent'}</dt>
            <dd>{redactSecretString(model.agentsById[step.agent_id]?.name || step.agent_id)}</dd>
            <dt>{vi ? 'Nguồn quyết định' : 'Decision origin'}</dt>
            <dd>{displayValue(step.decision?.decision_origin, lang)}</dd>
            <dt>{vi ? 'Cổng an toàn' : 'Safety gate'}</dt>
            <dd>{displayValue(step.safety_decision, lang)}</dd>
            <dt>{vi ? 'Thẩm định' : 'Review'}</dt>
            <dd>{displayValue(reviews[reviews.length - 1]?.reviewer_verdict, lang)}</dd>
          </dl>
          {step.decision?.observed_summary && <p>{redactSecretString(step.decision.observed_summary)}</p>}
          {!denied && step.outcome && step.outcome !== step.state && <p>{redactSecretString(displayValue(step.outcome, lang))}</p>}
          {denied && <p className="story-warning">{vi ? 'Bước bị chặn trước khi thực thi.' : 'Step blocked before execution.'}
            {step.safety_reason && ' ' + redactSecretString(displayValue(step.safety_reason, lang))}</p>}
          {step.error && step.error !== step.safety_reason && <p className="story-warning">{redactSecretString(step.error)}</p>}
          {step.decision?.llm_rationale && <details><summary>{vi ? 'Giải thích của AI (tham khảo)' : 'AI explanation (advisory)'}</summary>{redactSecretString(step.decision.llm_rationale)}</details>}
          <EvidenceReferenceLinks runId={runId} evidenceIds={step.decision?.input_evidence_ids ?? []} />
          <EvidenceReferenceLinks runId={runId} evidenceIds={step.evidence_ids ?? []} label={vi ? 'Bằng chứng của bước' : 'Step evidence'} />
          {step.finding_ids?.filter(safeEntityId).map(id =>
            <a className="wb-text-link" key={id} href={serializeWorkbenchUrl({ view: 'findings', id: runId, step: step.step_id, finding: id })}>
              {vi ? 'Xem phát hiện' : 'View finding'} · {id}
            </a>)}
          <details><summary>{vi ? 'Mã đối chiếu' : 'Record IDs'}</summary>
            <code>{[step.step_id, step.decision?.action_id || step.action_id].filter(safeEntityId).join(' · ')}</code>
          </details>
        </div> : <p className="story-blank">{vi ? 'Chi tiết sẽ hiện khi có bản ghi.' : 'Waiting for a recorded step.'}</p>}
      </section>
    </div>
    <div className="story-links">
      <a href={link('findings')}>{vi ? 'Các phát hiện' : 'View findings'} <ArrowUpRight size={14} /></a>
      <a href={link('logs')}>{vi ? 'Nhật ký' : 'Event logs'} <ArrowUpRight size={14} /></a>
      {!live && steps.length > 0 && <a href={link('inspector') + '&iter=' + model.stepsById[steps[0]].iteration}>{vi ? 'Phát lại từng bước' : 'Replay steps'}</a>}
    </div>
    {!live && record && <div className="workspace-theme wb-trace-theme">{replay.replayBar}</div>}
    {!waiting && <details className="story-extra">
      <summary>{vi ? 'Chỉ số chi tiết' : 'Detailed metrics'}</summary>
      <RunKpiStrip model={model} ready={Boolean(archiveSources?.execution)} loading={isHydrating}
        onReload={() => void refetchExecution()} findingsReady={Boolean(archiveSources?.findings)} />
    </details>}
  </section>;
}
