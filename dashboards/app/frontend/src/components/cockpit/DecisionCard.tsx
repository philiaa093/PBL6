import type { StepDecisionRecord } from '../../api/types';
import { useLanguage } from '../../i18n/LanguageContext';
import { displayValue } from '../../i18n/displayValue';
import { redactDisplaySecrets } from '../../utils/redactSecrets';
import { formatDuration } from '../../utils/formatDuration';
import { EvidenceReferenceLinks } from './EvidenceReferenceLinks';

export function DecisionCard({ runId, decision }: { runId: string; decision: StepDecisionRecord }) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const safe = redactDisplaySecrets(decision);
  const rejected = safe.candidates.filter(candidate => candidate.disposition !== 'SELECTED');
  return <section aria-label={vi ? 'Quyết định đã ghi' : 'Recorded decision'} className="rounded-lg border border-slate-700 p-3 space-y-3 text-xs break-words">
    <h4 className="font-semibold">{vi ? 'Tầng tất định' : 'Deterministic record'}</h4>
    {safe.observed_summary && <p>{safe.observed_summary}</p>}
    <div><h5>{vi ? 'Ứng viên đã loại / không chọn' : 'Rejected / unselected candidates'}</h5>
      {rejected.length ? <ul>{rejected.map((candidate, index) => <li key={index} className="py-1"><code>{candidate.action_id}</code> · {candidate.target_id || '—'} · {candidate.disposition === 'REJECTED_BY_POLICY' ? (vi ? 'Loại bởi chính sách' : 'Policy rejected') : candidate.disposition === 'REJECTED_BY_PRECONDITION' ? (vi ? 'Thiếu điều kiện' : 'Precondition rejected') : (vi ? 'Không được chọn' : 'Not selected')} · <code>{candidate.filter_reason_code || '—'}</code></li>)}</ul> : <p>{vi ? 'Chưa ghi ứng viên bị loại.' : 'No rejected candidates recorded.'}</p>}</div>
    <dl className="space-y-1 tabular-nums"><div><dt>{vi ? 'Hành động được chọn' : 'Selected action'}</dt><dd><code>{safe.action_id}</code> · {safe.target_id || '—'}</dd></div>
      <div><dt>{vi ? 'Nguồn quyết định' : 'Decision origin'}</dt><dd>{displayValue(safe.decision_origin, lang)}</dd></div>
      <div><dt>{vi ? 'Mã lý do' : 'Reason code'}</dt><dd><code>{safe.reason_code}</code></dd></div>
      <div><dt>{vi ? 'Độ tin cậy' : 'Confidence'}</dt><dd>{safe.confidence == null ? '—' : safe.confidence}</dd></div>
      <div><dt>{vi ? 'Độ trễ' : 'Latency'}</dt><dd>{formatDuration(safe.latency_ms)}</dd></div></dl>
    <EvidenceReferenceLinks runId={runId} evidenceIds={safe.input_evidence_ids} />
    {safe.llm_rationale && <section aria-label={vi ? 'Giải thích mô hình (chỉ tham khảo)' : 'Model explanation (advisory only)'} className="border-t border-dashed border-slate-600 pt-3 text-slate-400"><h4>{vi ? 'Giải thích mô hình (chỉ tham khảo)' : 'Model explanation (advisory only)'}</h4><p className="whitespace-pre-wrap">{safe.llm_rationale}</p></section>}
  </section>;
}
