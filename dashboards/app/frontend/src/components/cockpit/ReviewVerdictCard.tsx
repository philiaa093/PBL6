import type { ReviewVerdictRecord } from '../../api/types';
import { useLanguage } from '../../i18n/LanguageContext';
import { displayValue } from '../../i18n/displayValue';
import { redactDisplaySecrets } from '../../utils/redactSecrets';
import { EvidenceReferenceLinks } from './EvidenceReferenceLinks';

export function ReviewVerdictCard({ runId, review }: { runId: string; review: ReviewVerdictRecord }) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const safe = redactDisplaySecrets(review);
  const downgraded = safe.verdict_delta !== 'UNCHANGED';
  return <section aria-label={vi ? 'Phán quyết đối chiếu' : 'Review verdict'} data-testid="review-verdict-card"
    className={`rounded-lg border p-3 space-y-3 text-xs ${downgraded ? 'border-amber-600 bg-amber-950/20' : 'border-slate-700'}`}>
    <div className="flex flex-wrap justify-between gap-2"><h4 className="font-semibold">{vi ? 'Phán quyết đối chiếu' : 'Review verdict'}</h4>
      <strong className={downgraded ? 'text-amber-400' : ''}>{safe.verdict_delta === 'WEAKENED' ? (vi ? '▼ Làm yếu' : '▼ Weakened') : safe.verdict_delta === 'REJECTED' ? (vi ? '▼ Bác bỏ' : '▼ Rejected') : (vi ? 'Giữ nguyên' : 'Unchanged')}</strong></div>
    <dl className="grid grid-cols-2 gap-3 break-words"><div><dt>{vi ? 'Kết luận Executor' : 'Executor claim'}</dt><dd>{displayValue(safe.executor_claim, lang)}</dd></div>
      <div><dt>{vi ? 'Phán quyết Reviewer' : 'Reviewer verdict'}</dt><dd className="font-semibold">{displayValue(safe.reviewer_verdict, lang)}</dd></div></dl>
    <p className="break-words"><strong>{vi ? 'Quy tắc' : 'Rule'} {safe.rule_id}</strong>{safe.rule_summary && ` · ${safe.rule_summary}`}</p>
    <dl className="space-y-1 font-mono tabular-nums">{Object.entries(safe.guard_inputs).map(([key, value]) => <div key={key} className="grid grid-cols-2 gap-3 break-all"><dt>{key}</dt><dd>{value === null ? '—' : typeof value === 'boolean' ? (value ? (vi ? 'Có' : 'Yes') : (vi ? 'Không' : 'No')) : String(value)}</dd></div>)}</dl>
    <EvidenceReferenceLinks runId={runId} evidenceIds={safe.evidence_ids} />
  </section>;
}
