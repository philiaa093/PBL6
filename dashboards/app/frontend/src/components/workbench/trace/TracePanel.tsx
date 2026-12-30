// TypeScript · Workbench browser client · React 18 · Vite 5
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Radio, ShieldCheck } from 'lucide-react';
import type { RunHistoryItem, RunStatus, SseConnectionStatus } from '../../../api/types';
import { useLanguage } from '../../../i18n/LanguageContext';
import { displayValue } from '../../../i18n/displayValue';
import type { ExecutionModelState } from '../../../store/runExecutionModel';
import { formatDuration } from '../../../utils/formatDuration';
import { presentationEventTitle } from '../../presentation/PresentationSummary';
import { EventStream } from './EventStream';
import { RoundList } from './RoundList';
import { TraceInspector } from './TraceInspector';
import {
  newSince, pendingSpan, phasesOf, roundFailureSets, roundKeyOf, roundPrefix, roundsOf, selectTraceEvents, truncation,
  type TraceFilter,
} from './traceSelectors';
import './TracePanel.css';

export interface TracePanelProps {
  run: RunStatus | RunHistoryItem;
  model: ExecutionModelState;
  live: boolean;
  connection: SseConnectionStatus;
  onReconnect: () => void;
  replayMode?: 'iteration' | 'event';
  label?: string;
  title?: string;
  loading?: boolean;
  loadFailed?: boolean;
  onReload?: () => void;
}

export function TracePanel({
  run, model, live, connection, onReconnect, replayMode = 'iteration', label, title: heading,
  loading = false, loadFailed = false, onReload,
}: TracePanelProps) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const eventReplay = replayMode === 'event';
  const [pinnedId, setPinnedId] = useState('');
  const [follow, setFollow] = useState(true);
  const [filter, setFilter] = useState<TraceFilter>('all');
  const [round, setRound] = useState<number | null | undefined>(undefined);
  const [position, setPosition] = useState<number | undefined>(undefined);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    setPinnedId('');
    setFollow(true);
    setFilter('all');
    setRound(undefined);
    setPosition(undefined);
  }, [run.run_id]);

  useEffect(() => {
    if (!live) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [live]);

  const events = useMemo(() => selectTraceEvents(model.logs, run.run_id ?? ''), [model.logs, run.run_id]);
  const origin = useMemo(() => {
    const known = (value: unknown): value is string => typeof value === 'string' && ['REAL_LAB', 'SIMULATED_FIXTURE', 'SYNTHETIC_DEMO'].includes(value);
    const sources = new Set([run.data_origin, model.dataOrigin, ...events.flatMap(event => [event.data_origin, event.details?.data_origin])].filter(known));
    const [source] = sources;
    if (sources.size !== 1 || [run, ...events].some(item => item.simulated === (source === 'REAL_LAB'))) return null;
    return source;
  }, [run.data_origin, run.simulated, model.dataOrigin, events]);
  const rounds = useMemo(() => roundsOf(events, { live, now }), [events, live, now]);
  const integrity = useMemo(() => truncation(events, model.lastSeq ?? null), [events, model.lastSeq]);
  const lastIndex = Math.max(rounds.length - 1, 0);
  const replayIndex = live ? lastIndex : eventReplay
    ? Math.min(position ?? events.length, events.length)
    : Math.min(position ?? lastIndex, lastIndex);
  const currentRound = eventReplay ? undefined : rounds[replayIndex];
  const frame = currentRound?.iteration;
  const prefix = useMemo(() => live ? events : eventReplay ? events.slice(0, replayIndex)
    : frame !== undefined ? roundPrefix(events, frame) : [], [events, live, eventReplay, replayIndex, frame]);
  const pinned = pinnedId ? prefix.find(event => event.event_id === pinnedId) : undefined;
  const scope = eventReplay ? null : round !== undefined ? round : pinned ? roundKeyOf(pinned) : frame;
  const scoped = useMemo(() => scope == null ? prefix : prefix.filter(event => roundKeyOf(event) === scope), [prefix, scope]);
  const selected = pinned ?? scoped[scoped.length - 1];
  const iteration = selected && roundKeyOf(selected);
  const phases = useMemo(() => !eventReplay && iteration != null
    ? phasesOf(scoped.filter(event => roundKeyOf(event) === iteration), lang) : [], [eventReplay, iteration, scoped, lang]);
  const previousState = useMemo(() => {
    if (iteration == null || iteration < 2 || eventReplay) return;
    const first = prefix.findIndex(event => roundKeyOf(event) === iteration);
    for (let i = first - 1; i >= 0; i--) {
      if (prefix[i].type === 'STATE_UPDATED') return prefix[i].iteration === iteration - 1 ? prefix[i] : undefined;
    }
  }, [iteration, prefix, eventReplay]);
  const stepId = selected?.step_id ?? phases.find(item => item.key === 'model')?.rows.find(row => row.type === 'PLANNER_PROPOSED')?.step_id;
  const decision = stepId ? model.stepsById[stepId]?.decision : null;
  const pending = live && run.state === 'RUNNING' ? pendingSpan(events, now) : null;
  const waiting = pending && {
    model: vi ? 'Đang chờ mô hình' : 'Waiting for model',
    tool: vi ? 'Đang chờ công cụ' : 'Waiting for tool',
    safety: vi ? 'Đang chờ đánh giá an toàn' : 'Waiting for safety evaluation',
    step: vi ? 'Đang chạy bước' : 'Step running',
  }[pending.kind];
  const newCount = pinned && live ? newSince(pinnedId, events) : 0;
  const started = run.started_at_utc || events.find(event => event.type === 'RUN_STARTED')?.timestamp_utc;
  const title = (type: string) => presentationEventTitle(type, lang);
  const elapsed = started && Number.isFinite(Date.parse(started)) ? now - Date.parse(started) : null;
  const backToLive = () => { setPinnedId(''); setFollow(true); setFilter('all'); setRound(undefined); setPosition(undefined); };
  const pin = useCallback((id: string) => { setPinnedId(id); setFollow(false); }, []);
  const stopFollowing = useCallback(() => {
    setFollow(false);
    if (live && scope != null) setRound(scope);
  }, [live, scope]);
  const seek = (index: number) => {
    setPinnedId('');
    setRound(undefined);
    setFollow(false);
    setPosition(index);
  };
  const selectRound = (iteration: number | null) => {
    if (eventReplay) {
      const first = prefix.find(event => (event.iteration ?? null) === iteration);
      if (first) { setPinnedId(first.event_id); setFollow(false); }
      return;
    }
    seek(iteration == null ? lastIndex : rounds.findIndex(item => item.iteration === iteration));
    if (live) setPosition(undefined);
    setRound(iteration);
    setFilter('all');
  };
  const observations = prefix.filter(event => event.type === 'OBSERVATION_RECEIVED').length;
  const { inconclusiveIds, realErrorIds } = useMemo(() => roundFailureSets(prefix), [prefix]);
  const errors = realErrorIds.size;
  const inconclusive = inconclusiveIds.size;
  const roundName = scope == null ? (vi ? 'Toàn phiên' : 'Run') : `${vi ? 'Lượt' : 'Iteration'} ${scope}`;
  const latest = events[events.length - 1];
  const statusEvent = live ? latest : selected;
  const statusText = waiting || (statusEvent && (!live || run.state === 'RUNNING') ? title(statusEvent.type) : displayValue(run.state, lang));

  return <section className="pt-trace" aria-label={label ?? (vi ? 'Truy vết phiên' : 'Run trace')}>
    <header>
      <ShieldCheck size={20} aria-hidden="true" />
      <strong>{heading ?? (vi ? 'Truy vết' : 'Run trace')}</strong>
      <code translate="no">{run.run_id}</code>
      <b className={live ? 'pt-on' : ''} role="status" aria-live="polite" translate="no">{live ? 'LIVE' : vi ? 'Phát lại' : 'REPLAY'}</b>
      {integrity.partial && <span className="pt-partial">{vi ? 'Thiếu dữ liệu' : 'PARTIAL'}</span>}
      {origin && <code>{displayValue(origin, lang)}</code>}
      {statusEvent && roundKeyOf(statusEvent) && <span>{vi ? 'Lượt' : 'Iteration'} {statusEvent.iteration}</span>}
      <span>{statusText}</span>
      {live && <code>{formatDuration(pending?.durationMs ?? elapsed)}</code>}
    </header>
    <div className="pt-grid">
      <RoundList rounds={rounds} current={scope} filter={scope} onSelect={selectRound} />
      <EventStream events={scoped} filter={filter} onFilter={setFilter}
        selectedId={pinnedId || (eventReplay ? selected?.event_id ?? null : null)} grouped={!eventReplay} follow={follow} onStopFollowing={stopFollowing}
        partial={integrity.partial} live={live} loading={loading && !events.length} loadFailed={loadFailed} onReload={onReload}
        onSelect={pin} />
      <TraceInspector event={selected} run={run} pinned={Boolean(pinned)} newCount={newCount}
        phases={phases} previousState={previousState} origin={origin} eventReplay={eventReplay} onBackToLive={backToLive}
        decision={decision?.iteration === iteration ? decision : null} live={live} />
    </div>
    <footer>
      {live ? <>
        <Radio size={16} aria-hidden="true" />
        <span>{displayValue(connection, lang)}</span>
        <span>{statusText} · {vi ? 'Thời gian phiên' : 'Run time'}: {formatDuration(elapsed)}</span>
        {connection !== 'CONNECTED' && <button type="button" onClick={onReconnect}>{vi ? 'Kết nối lại' : 'Reconnect'}</button>}
        <span className="pt-footer-count">{prefix.length} {vi ? 'sự kiện' : 'events'} · {observations} {vi ? 'quan sát' : 'observations'} · {errors > 0 ? <button type="button" className="pt-footer-link" onClick={() => setFilter('error')}>{errors} {vi ? 'lỗi' : 'errors'}</button> : `${errors} ${vi ? 'lỗi' : 'errors'}`}{inconclusive > 0 && <span className="pt-footer-warn"> · {inconclusive} {vi ? 'chưa kết luận' : 'inconclusive'}</span>}</span>
        {newCount > 0 && <span>+{newCount} {vi ? 'mới' : 'new'}</span>}
        <label><input type="checkbox" checked={follow} onChange={event => event.target.checked ? backToLive() : stopFollowing()} /> {vi ? 'Tự động theo dõi' : 'Auto-follow'}</label>
      </> : eventReplay ? <>
        <span>{vi ? 'Phát lại' : 'Replay'} · {replayIndex}/{events.length}</span>
        <input type="range" aria-label={vi ? 'Vị trí phát lại' : 'Replay position'}
          min={1} max={Math.max(events.length, 1)} value={replayIndex}
          onChange={event => seek(event.currentTarget.valueAsNumber)} />
        <span>{roundName}</span>
        {newCount > 0 && <span>+{newCount} {vi ? 'mới' : 'new'}</span>}
      </> : <>
        <span>{vi ? 'Phát lại' : 'Replay'} · {replayIndex + 1}/{Math.max(rounds.length, 1)}</span>
        <input type="range" aria-label={vi ? 'Vị trí phát lại' : 'Replay position'}
          min={1} max={Math.max(rounds.length, 1)} value={replayIndex + 1}
          onChange={event => seek(event.currentTarget.valueAsNumber - 1)} />
        <span>{roundName}</span>
      </>}
    </footer>
  </section>;
}
