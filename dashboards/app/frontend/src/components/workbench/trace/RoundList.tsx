// TypeScript · Workbench browser client · React 18 · Vite 5
import { CircleAlert, CircleCheck, CircleDot, CircleMinus, RefreshCw } from 'lucide-react';
import { useLanguage } from '../../../i18n/LanguageContext';
import { displayValue } from '../../../i18n/displayValue';
import { formatDuration } from '../../../utils/formatDuration';
import { presentationEventTitle } from '../../presentation/PresentationSummary';
import { actionLabel, type TraceRound } from './traceSelectors';

export interface RoundListProps {
  rounds: TraceRound[];
  current?: number | null;
  filter?: number | null;
  onSelect: (iteration: number | null) => void;
}

const icon = { COMPLETED: CircleCheck, RUNNING: RefreshCw, INCONCLUSIVE: CircleAlert, ERROR: CircleDot, UNKNOWN: CircleMinus };

export function RoundList({ rounds, current, filter, onSelect }: RoundListProps) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const roundName = (iteration: number) => `${vi ? 'Lượt' : 'Iteration'} ${iteration}`;
  const statusText = (round: TraceRound) => {
    if (round.safety === 'DENIED') return vi ? 'Bị chặn an toàn' : 'Blocked by safety';
    if (round.stopReason) return `${vi ? 'Dừng' : 'Stopped'}: ${displayValue(round.stopReason, lang)}`;
    if (round.verdict === 'IMPACT_PROVEN') return vi ? 'Chứng minh tác động' : 'Impact proven';
    if (round.verdict === 'VERIFIED_IN_LAB') return vi ? 'Xác nhận lab' : 'Verified in lab';
    if (round.status === 'ERROR') return vi ? 'Gặp lỗi' : 'Failed';
    if (round.status === 'INCONCLUSIVE') return vi ? 'Chưa kết luận' : 'Inconclusive';
    if (round.verdict === 'NEGATIVE') return vi ? 'Không thấy lỗi' : 'Negative';
    if (round.status === 'RUNNING') return vi ? 'Đang chạy' : 'Running';
    if (round.status === 'COMPLETED') return vi ? 'Hoàn tất' : 'Completed';
    return vi ? 'Chưa rõ' : 'Unknown';
  };
  const done = rounds.filter(round => round.iteration != null);
  return <nav aria-label={vi ? 'Các lượt đã ghi' : 'Recorded iterations'}>
    <h3>{vi ? 'Các lượt' : 'Iterations'}</h3>
    <button type="button" className="pt-round-filter" aria-pressed={filter === null}
      onClick={() => onSelect(null)}>{vi ? 'Toàn phiên' : 'All events'}</button>
    {done.map(round => {
      const StateIcon = icon[round.status];
      const actDesc = actionLabel(round.actionId, lang);
      const label = [roundName(round.iteration as number), round.actionId ?? '', actDesc ?? '', statusText(round)].join(' ').trim();
      return <button key={round.iteration} type="button" aria-label={label}
        aria-current={current === round.iteration ? 'step' : undefined}
        data-state={round.safety === 'DENIED' ? 'denied' : round.status.toLowerCase()}
        data-verdict={round.verdict === 'IMPACT_PROVEN' || round.verdict === 'VERIFIED_IN_LAB' ? 'hit' : undefined}
        title={[round.actionId, actDesc, round.target, statusText(round)].filter(Boolean).join(' · ')}
        onClick={() => onSelect(round.iteration)}>
        <StateIcon size={16} aria-hidden="true" />
        <span>
          {round.iteration != null && <>{roundName(round.iteration)}
            <small className="pt-round-action" translate="no">{round.actionId ?? presentationEventTitle(round.firstEvent.type, lang)}</small>
            {actDesc && <small className="pt-round-desc">{actDesc}</small>}
            {round.target && <small className="pt-round-target" translate="no">{round.target}</small>}
            <small>{statusText(round)} · {round.eventCount}</small>
          </>}
        </span>
        <code translate="no">{formatDuration(round.durationMs)}</code>
      </button>;
    })}
  </nav>;
}
