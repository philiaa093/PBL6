import type { ExecutionModelState } from '../../store/runExecutionModel';
import type { SelectedEntity } from '../../api/types';
import { selectExecutionSpans } from '../../store/selectors/spanSelectors';
import { useLanguage } from '../../i18n/LanguageContext';
import { displayValue } from '../../i18n/displayValue';
import { redactSecretString } from '../../utils/redactSecrets';
import { formatDuration } from '../../utils/formatDuration';

export function SpanWaterfallView({ model, onSelectEntity }: { model: ExecutionModelState; onSelectEntity: (entity: SelectedEntity) => void }) {
  const { lang } = useLanguage();
  const spans = selectExecutionSpans(model);
  const start = Math.min(...spans.map(span => span.started_at_ms));
  const end = Math.max(...spans.map(span => span.ended_at_ms));
  const duration = Math.max(1, end - start);
  return <div className="overflow-auto p-3" role="region" aria-label="Waterfall">
    {!spans.length ? <p>{lang === 'vi' ? 'Chưa có đủ mốc thời gian đã ghi để dựng Waterfall.' : 'Recorded start and end times are required for a waterfall.'}</p> : <>
      <div className="flex justify-between text-xs tabular-nums"><span>0 ms</span><span>{formatDuration(end - start)}</span></div>
      <ul className="space-y-2 mt-3">{spans.map(span => <li key={span.span_id}>
        <button type="button" className="w-full text-left grid grid-cols-[minmax(90px,1fr)_2fr] items-center gap-2 text-xs" onClick={() => onSelectEntity(span.tool_call_id ? { kind: 'tool_call', id: span.tool_call_id, context: { stepId: span.step_id, toolCallId: span.tool_call_id } } : { kind: 'step', id: span.step_id })}>
          <span className={`break-words ${span.parent_span_id ? 'pl-4' : ''}`}>{span.label}<small className="block tabular-nums">{displayValue(redactSecretString(span.status), lang)} · {formatDuration(span.duration_ms)}</small></span>
          <span aria-hidden="true" className="relative h-6 overflow-hidden rounded bg-slate-800/30"><span className={`absolute top-1 h-4 min-w-1 rounded ${span.kind === 'REVIEW' ? 'bg-violet-400' : /DENIED|BLOCKED|WEAKENED|REJECTED/.test(span.status) ? 'bg-amber-500' : /FAILED|TIMEOUT/.test(span.status) ? 'bg-rose-500' : 'bg-teal-500'}`} style={{ left: `min(${(span.started_at_ms - start) / duration * 100}%, calc(100% - 4px))`, width: `${span.duration_ms / duration * 100}%` }} /></span>
        </button></li>)}</ul>
    </>}
  </div>;
}
