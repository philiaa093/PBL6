// TypeScript · Workbench browser client · React 18 · Vite 5
import { memo, useEffect, useMemo, useRef, useState } from 'react';
import { Activity, ChevronDown, CircleCheck, CircleDot, Eye, FileText, ShieldCheck, Sparkles, Wrench } from 'lucide-react';
import type { RunLogEntry } from '../../../api/types';
import { useLanguage } from '../../../i18n/LanguageContext';
import { formatDuration } from '../../../utils/formatDuration';
import { presentationEventTitle } from '../../presentation/PresentationSummary';
import { eventKind, pairSpans, phasesOf, previewOf, roundFailureSets, roundKeyOf, vietnamTime, type TraceFilter } from './traceSelectors';

export interface EventStreamProps {
  events: RunLogEntry[];
  filter: TraceFilter;
  onFilter: (filter: TraceFilter) => void;
  selectedId: string | null;
  follow: boolean;
  onStopFollowing: () => void;
  partial: boolean;
  live: boolean;
  grouped: boolean;
  loading?: boolean;
  loadFailed?: boolean;
  onReload?: () => void;
  onSelect: (eventId: string) => void;
}

const icons = {
  model: Sparkles, safety: ShieldCheck, tool: Wrench, step: Activity,
  observation: Eye, evidence: FileText, state: CircleCheck, other: CircleDot,
};

const EventRow = memo(function EventRow({ event, current, duration, onSelect, fresh, tone }: {
  event: RunLogEntry; current: boolean; duration?: number; onSelect: EventStreamProps['onSelect']; fresh: boolean; tone?: 'warn' | 'error';
}) {
  const { lang } = useLanguage();
  const Icon = icons[eventKind(event.type)];
  const preview = previewOf(event, lang);
  return <button type="button" aria-current={current || undefined} className={fresh ? 'pt-new' : undefined}
    data-tone={tone}
    onClick={() => onSelect(event.event_id)}>
    <Icon size={16} aria-hidden="true" />
    <span>{presentationEventTitle(event.type, lang)}<small>#{event.seq}</small>
      {preview && <small className="pt-preview" title={preview}>{preview}</small>}
    </span>
    {duration != null && <code className="pt-row-time">{formatDuration(duration)}</code>}
    <code>{vietnamTime(event.timestamp_utc)}</code>
  </button>;
});

function PhaseCard({ phase, selectedId, onSelect, durations, since, onStopFollowing, inconclusiveIds, realErrorIds }: {
  phase: ReturnType<typeof phasesOf>[number]; durations: Map<string, number>; since: number;
  inconclusiveIds: Set<string>; realErrorIds: Set<string>;
} & Pick<EventStreamProps, 'selectedId' | 'onSelect' | 'onStopFollowing'>) {
  const { lang } = useLanguage();
  const [open, setOpen] = useState(false);
  const { key, title, rows, badge, badgeTone, lines, last } = phase;
  const Icon = icons[key];
  const selected = rows.some(row => row.event_id === selectedId);
  const single = rows.length === 1;
  const preview = single && last.type === 'TOOL_CALL_STARTED' ? previewOf(last, lang) : '';
  const phaseTone = rows.some(row => realErrorIds.has(row.event_id)) ? 'error'
    : rows.some(row => inconclusiveIds.has(row.event_id)) ? 'warn' : undefined;
  return <article aria-label={title} className="pt-phase" data-phase={key} data-tone={phaseTone}>
    <button type="button" aria-current={selected || undefined} onClick={() => onSelect(last.event_id)}>
      <Icon size={18} aria-hidden="true" />
      <span><strong>{title}</strong>
        {badge && <b className="pt-badge" data-tone={badgeTone}>{badge}</b>}
        {preview ? <small>{preview}</small> : lines.map((line, index) => <small key={index}>{line}</small>)}
        {!preview && !lines.length && !badge && <small>{presentationEventTitle(last.type, lang)}</small>}
      </span>
      {last.seq > since && <i key={last.event_id} className="pt-new-dot" aria-hidden="true" />}
      <code>{vietnamTime(last.timestamp_utc)}</code>
    </button>
    {!single && <button type="button" className="pt-expand" aria-expanded={open}
      onClick={() => { if (!open) onStopFollowing(); setOpen(!open); }}>
      <ChevronDown size={14} aria-hidden="true" />{rows.length} {lang === 'vi' ? 'sự kiện' : 'events'}
    </button>}
    {open && !single && rows.map(event => <EventRow key={event.event_id} event={event} fresh={event.seq > since}
      tone={realErrorIds.has(event.event_id) ? 'error' : inconclusiveIds.has(event.event_id) ? 'warn' : undefined}
      current={event.event_id === selectedId} duration={durations.get(event.event_id)} onSelect={onSelect} />)}
  </article>;
}

export const EventStream = memo(function EventStream({
  events, filter, onFilter, selectedId, follow, onStopFollowing, partial, live, grouped,
  loading = false, loadFailed = false, onReload, onSelect,
}: EventStreamProps) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const list = useRef<HTMLDivElement>(null);
  const highWater = useRef(0);
  const since = live && highWater.current ? highWater.current : Infinity;
  const filters: [TraceFilter, string][] = [
    ['all', vi ? 'Tất cả' : 'All'], ['model', vi ? 'Mô hình' : 'Model'],
    ['safety', vi ? 'An toàn' : 'Safety'], ['tool', vi ? 'Công cụ' : 'Tools'],
    ['evidence', vi ? 'Bằng chứng' : 'Evidence'], ['error', vi ? 'Lỗi' : 'Errors'],
  ];
  const durations = useMemo(() => new Map(pairSpans(events)
    .filter(span => !span.pending && span.durationMs != null && span.ended)
    .map(span => [span.ended!.event_id, span.durationMs as number])), [events]);
  const { inconclusiveIds, realErrorIds } = useMemo(() => roundFailureSets(events), [events]);
  const groups = useMemo(() => {
    const result = new Map<string, RunLogEntry[]>();
    for (const event of events) {
      const error = realErrorIds.has(event.event_id);
      if (filter !== 'all' && !(filter === 'error' ? error : eventKind(event.type) === filter)) continue;
      const round = grouped && roundKeyOf(event);
      const key = round ? `round:${round}` : `event:${event.event_id}`;
      const group = result.get(key);
      if (group) group.push(event);
      else result.set(key, [event]);
    }
    return Array.from(result, ([key, rows]) => ({ key, first: rows[0], phases: key.startsWith('round:') ? phasesOf(rows, lang) : null }));
  }, [events, filter, grouped, lang, realErrorIds]);

  useEffect(() => {
    for (const event of events) highWater.current = Math.max(highWater.current, event.seq);
    const element = list.current;
    if (element && follow) element.scrollTop = element.scrollHeight;
  }, [follow, filter, events]);

  return <div className="pt-events" role="region" aria-label={vi ? 'Dòng sự kiện' : 'Event stream'}>
    <h3>{vi ? 'Dòng sự kiện' : 'Event stream'} <small>GMT+7</small></h3>
    <div className="pt-filters">{filters.map(([key, label]) =>
      <button key={key} type="button" aria-pressed={filter === key} onClick={() => onFilter(key)}>{label}</button>)}</div>
    <div ref={list} className="pt-list" onScroll={event => {
      const element = event.currentTarget;
      if (follow && element.scrollHeight - element.clientHeight - element.scrollTop > 6) onStopFollowing();
    }}>
      {groups.map(({ key, first, phases }) => phases ? <div key={key}>
        <div className="pt-iteration-head"><span>{vi ? 'Lượt' : 'Iteration'} {first.iteration}</span>
          <code>{vietnamTime(first.timestamp_utc)}</code></div>
        {phases.map(phase => <PhaseCard key={phase.key} phase={phase} selectedId={selectedId}
          inconclusiveIds={inconclusiveIds} realErrorIds={realErrorIds}
          onSelect={onSelect} onStopFollowing={onStopFollowing} durations={durations} since={since} />)}
      </div> : <EventRow key={first.event_id} event={first} current={first.event_id === selectedId}
        tone={realErrorIds.has(first.event_id) ? 'error' : inconclusiveIds.has(first.event_id) ? 'warn' : undefined}
        duration={durations.get(first.event_id)} fresh={first.seq > since} onSelect={onSelect} />)}
      {!groups.length && (!events.length && loading ? <p aria-live="polite">{vi ? 'Đang đọc bản ghi…' : 'Loading records…'}</p>
        : !events.length && loadFailed ? <p role="alert">{vi ? 'Không đọc được bản ghi của phiên này.' : 'Could not read this run’s records.'}
          {onReload && <> <button type="button" onClick={onReload}>{vi ? 'Thử lại' : 'Retry'}</button></>}</p>
        : <p>{vi ? 'Chưa có sự kiện phù hợp.' : 'No matching events yet.'}</p>)}
      {partial && <p className="pt-gap">{vi ? 'Thiếu sự kiện' : 'Missing events'}</p>}
    </div>
  </div>;
});
