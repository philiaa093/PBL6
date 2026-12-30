import type { ExecutionModelState } from '../../store/runExecutionModel';
import { useLanguage } from '../../i18n/LanguageContext';
import { countReviewerDowngrades } from '../../store/selectors/reviewSelectors';

export function RunKpiStrip({ model, ready, loading, onReload, findingsReady }: {
  model: ExecutionModelState;
  ready: boolean;
  loading: boolean;
  findingsReady: boolean;
  onReload: () => void;
}) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const steps = Object.values(model.stepsById);
  const calls = Object.values(model.toolCallsById);
  const reviews = Object.values(model.reviewsById ?? {});
  const values = [
    [vi ? 'Tổng bước' : 'Recorded steps', steps.length],
    [vi ? 'Cổng an toàn chặn' : 'Safety blocks', steps.filter(step => step.safety_decision === 'DENY' || ['SAFETY_DENIED', 'DENIED', 'BLOCKED'].includes(step.state)).length],
    [vi ? 'Lỗi / hết thời gian' : 'Errors / timeouts', steps.filter(step => ['FAILED', 'TIMEOUT'].includes(step.state)).length],
    [vi ? 'Phát hiện đã xác nhận' : 'Confirmed findings', !findingsReady ? '—' : model.findings.filter(finding => {
      const review = finding.review_id ? model.reviewsById[finding.review_id] : undefined;
      return (review?.reviewer_verdict || finding.classification) === 'VERIFIED_IN_LAB';
    }).length],
    [vi ? 'Reviewer hạ cấp' : 'Reviewer downgrades', countReviewerDowngrades(reviews)],
    [vi ? 'Lần thử lại' : 'Retries', calls.filter(call => call.previous_tool_call_id || call.attempt > 1).length],
  ];
  return <section className="wb-kpis" data-testid="run-kpi-strip" aria-label={vi ? 'Chỉ số phiên đang xem' : 'Selected run metrics'}>
    {values.map(([label, value]) => <div key={label}><span>{label}</span><strong className="tabular-nums">{ready ? value : '—'}</strong></div>)}
    <button type="button" className="wb-action" disabled={loading} onClick={onReload}>
      {loading ? (vi ? 'Đang tải chỉ số…' : 'Loading metrics…') : (vi ? 'Tải lại chỉ số' : 'Reload metrics')}
    </button>
  </section>;
}
