// TypeScript · Workbench browser client · React 18 · Vite 5
import { Fragment, useMemo, useState } from 'react';
import { Activity, Check, Copy, FileText, Pin, Shield, Wrench } from 'lucide-react';
import type { RunHistoryItem, RunLogEntry, RunStatus, StepDecisionRecord } from '../../../api/types';
import { useLanguage } from '../../../i18n/LanguageContext';
import { displayValue } from '../../../i18n/displayValue';
import { redactSecretString } from '../../../utils/redactSecrets';
import { serializeWorkbenchUrl } from '../../../utils/urlState';
import { EvidenceReferenceLinks } from '../../cockpit/EvidenceReferenceLinks';
import { presentationEventTitle } from '../../presentation/PresentationSummary';
import { eventKind, contextOf, isInconclusiveEvent, vietnamTime, type phasesOf } from './traceSelectors';

export interface TraceInspectorProps {
  event?: RunLogEntry;
  run: RunStatus | RunHistoryItem;
  pinned: boolean;
  newCount: number;
  onBackToLive: () => void;
  decision?: StepDecisionRecord | null;
  live?: boolean;
  phases: ReturnType<typeof phasesOf>;
  previousState?: RunLogEntry;
  origin: string | null;
  eventReplay: boolean;
}

const contextLabels: Record<string, string> = {
  model: 'Mô hình', protocol: 'Giao thức', prompt_chars: 'Số ký tự đầu vào', requested_mode: 'Chế độ yêu cầu',
  target_id: 'Mã mục tiêu', tool_name: 'Công cụ', tool_category: 'Loại công cụ', attempt: 'Lần thử',
  provider_stage: 'Giai đoạn xử lý', latency_ms: 'Độ trễ (ms)', http_status: 'Mã HTTP', truncated: 'Đã cắt bớt',
};

const num = (value: unknown): number | null => typeof value === 'number' && Number.isFinite(value) ? value : null;
const count = (value: unknown) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : undefined;
const identifier = (value: unknown) => typeof value === 'string' && /^[\w][\w.-]{0,95}$/.test(value)
  && redactSecretString(value) === value ? value : undefined;
const modelName = (value: unknown) => typeof value === 'string' && value.toLowerCase() !== 'none' ? identifier(value) : undefined;
const phaseIcons = { model: FileText, safety: Shield, tool: Wrench, state: Activity };

function proposalSource(origin: unknown, vi: boolean) {
  switch (origin) {
    case 'rule_engine': return vi ? 'Bộ quy tắc' : 'Rule engine';
    case 'rule_fallback': return vi ? 'Quy tắc dự phòng' : 'Fallback rules';
    case 'budget_stop': return vi ? 'Hết ngân sách' : 'Budget exhausted';
    case 'terminal_stop': return vi ? 'Dừng ở pha kết thúc' : 'Terminal phase stop';
    case 'llm_provider': return vi ? 'Nhà cung cấp LLM' : 'LLM provider';
    case 'llm_harness': return vi ? 'Bộ điều phối LLM' : 'LLM harness';
    case 'provider_halt_stop': return vi ? 'Dừng do nhà cung cấp' : 'Provider halt';
    default: return vi ? 'Chưa ghi nhận nguồn' : 'Unknown source';
  }
}

// Only scalar display fields enter the JSON view. Never serialize an event or its details.
function summaryOf(phases: TraceInspectorProps['phases'], previous: RunLogEntry | undefined,
  decision: TraceInspectorProps['decision'], vi: boolean) {
  const lang = vi ? 'vi' : 'en';
  const summary: Record<string, Record<string, string | number>> = {};
  const label = (value: unknown) => {
    const code = identifier(value);
    if (!code) return;
    if (vi && code === 'HYBRID_RANKED_SHORTLIST') return 'Chế độ kết hợp dùng danh sách đã xếp hạng';
    if (vi && code === 'ACTION_NOT_ALLOWLISTED') return 'Hành động ngoài danh sách cho phép';
    return displayValue(code, lang);
  };
  for (const { key, rows, title, last } of phases) {
    const fields: Record<string, string | number> = {};
    const add = (name: string, value?: string | number) => {
      if (value != null && value !== '') fields[name] = value;
    };
    const latest = (type: string) => {
      for (let i = rows.length - 1; i >= 0; i--) if (rows[i].type === type) return rows[i];
    };
    const duration = (name: string, value: unknown) => {
      if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
        add(name, value >= 1000 ? `${(value / 1000).toFixed(1)} s` : `${Math.round(value)} ms`);
      }
    };
    let heading = title;
    if (key === 'model') {
      const proposed = latest('PLANNER_PROPOSED');
      const proposal = proposed?.details;
      const step = proposed?.step_id && proposed.step_id === decision?.step_id ? decision : null;
      const fallback = latest('PLANNER_FALLBACK')?.details;
      if (proposed) {
        heading = vi ? 'Đề xuất' : 'Proposal';
        add(vi ? 'Nguồn' : 'Source', proposalSource(proposal?.decision_origin ?? step?.decision_origin, vi));
      } else {
        const request = latest('PLANNER_REQUEST_STARTED') ?? latest('PLANNER_STARTED');
        add(vi ? 'Mô hình yêu cầu' : 'Requested model', modelName(request?.details?.model));
      }
      add(vi ? 'Chế độ thực tế' : 'Actual mode', label(proposal?.actual_mode ?? fallback?.actual_mode));
      add(vi ? 'Mô hình ghi nhận' : 'Recorded model', modelName(proposal?.model));
      const confidence = num(proposal?.confidence ?? step?.confidence);
      if (confidence != null && confidence >= 0 && confidence <= 1) {
        add(vi ? 'Độ tin cậy' : 'Confidence', confidence.toLocaleString(lang, { style: 'percent', maximumFractionDigits: 1 }));
      }
      duration(vi ? 'Độ trễ nhà cung cấp' : 'Provider latency', proposal?.provider_latency_ms);
      add(vi ? 'Lý do dự phòng' : 'Fallback reason', label(fallback?.reason ?? proposal?.fallback_reason));
    } else if (key === 'safety') {
      heading = vi ? 'Cổng an toàn' : 'Safety Gate';
      const denied = latest('SAFETY_DENIED');
      const verdict = denied ?? latest('SAFETY_PERMITTED');
      if (verdict) {
        add(vi ? 'Quyền thực thi' : 'Execution permission', denied ? (vi ? 'Bị chặn' : 'Blocked') : (vi ? 'Cho phép' : 'Permitted'));
        add(vi ? 'Mã quy tắc' : 'Rule ID', identifier(verdict.details?.rule_id ?? verdict.details?.rule_code));
        if (denied) add(vi ? 'Lý do từ chối' : 'Refusal reason', label(denied.details?.reason ?? denied.details?.reason_code));
      }
    } else if (key === 'tool') {
      const tool = [...rows].reverse().find(row => row.type.startsWith('TOOL_CALL_') || row.type.endsWith('_FAILED') && row.details?.error) ?? last;
      heading = eventKind(tool.type) === 'step' ? (vi ? 'Bước' : 'Step')
        : /_(COMPLETED|FAILED)$/.test(tool.type) ? (vi ? 'Kết quả thực thi' : 'Execution result')
        : (vi ? 'Tiến trình thực thi' : 'Execution progress');
      const data = tool.details;
      const inconclusive = isInconclusiveEvent(tool);
      add(vi ? 'Trạng thái' : 'Status', inconclusive
        ? (vi ? 'Chưa kết luận' : 'Inconclusive')
        : presentationEventTitle(tool.type, lang));
      duration(vi ? 'Thời gian thực thi' : 'Duration', data?.duration_ms);
      duration(vi ? 'Độ trễ' : 'Latency', data?.latency_ms);
      const error = data?.error_code ?? data?.error ?? data?.error_message;
      if (typeof error === 'string' && error.trim()) {
        const inconclusiveNote = /UNOBSERVED_PROBE_METHOD/i.test(error)
          ? (vi ? 'Phương thức yêu cầu không khớp với phương thức đã quan sát' : 'Requested method does not match the observed endpoint method')
          : /POST form could not be refreshed safely/i.test(error)
          ? (vi ? 'Endpoint POST là API JSON/SPA nên không thể refresh form HTML' : 'Observed POST endpoint could not be refreshed as an HTML form')
          : /POST form changed before verification/i.test(error)
          ? (vi ? 'Cấu trúc form POST đã thay đổi trước khi kiểm chứng' : 'Observed POST form changed before verification')
          : /lacks the full differential control set/i.test(error)
          ? (vi ? 'Thiếu đủ bộ 3 control vi phân (baseline/quote/balance)' : 'Missing full 3-vector differential control set')
          : /Incomplete (baseline )?response/i.test(error)
          ? (vi ? 'Phản hồi từ target không đầy đủ khi đo' : 'Incomplete response received from target')
          : (vi ? 'Chưa đủ dữ kiện để kết luận' : 'Insufficient evidence to conclude');
        const message = inconclusive ? inconclusiveNote
          : /timeout|timed out/i.test(error) ? (vi ? 'Hết thời gian chờ' : 'Timed out')
          : /cancelled|canceled/i.test(error) ? (vi ? 'Đã hủy' : 'Cancelled')
          : vi ? 'Công cụ gặp lỗi. Đã ẩn chi tiết nhạy cảm.' : 'Tool error. Sensitive details hidden.';
        add(inconclusive ? (vi ? 'Ghi chú' : 'Note') : (vi ? 'Thông báo lỗi' : 'Error message'), message);
      }
    } else {
      heading = vi ? 'Thay đổi tri thức' : 'Knowledge changes';
      const state = latest('STATE_UPDATED')?.details;
      const added = rows.filter(row => row.type === 'OBSERVATION_RECEIVED').map(row => count(row.details?.new_facts_count));
      if (state) add(vi ? 'Dữ kiện trước lượt' : 'Previous facts', count(previous?.details?.facts_count));
      if (added.length && added.every(value => value != null)) {
        add(vi ? 'Dữ kiện mới' : 'New facts', count(added.reduce((total, value) => total + value, 0)));
      }
      const total = count(state?.facts_count);
      if (total != null) add(vi ? 'Tổng dữ kiện' : 'Total facts', vi ? total : `${total} facts`);
      if (state) {
        add(vi ? 'Pha trước lượt' : 'Previous phase', label(previous?.details?.phase));
        add(vi ? 'Pha sau lượt' : 'Current phase', label(state.phase));
      }
    }
    if (!Object.keys(fields).length) add(vi ? 'Sự kiện gần nhất' : 'Latest event', presentationEventTitle(last.type, lang));
    summary[heading] = fields;
  }
  return summary;
}

export function TraceInspector({ event, run, pinned, newCount, onBackToLive, decision, live = false, phases, previousState, origin, eventReplay }: TraceInspectorProps) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const [copiedId, setCopiedId] = useState(false);
  const copyRunId = () => {
    if (!run.run_id || !navigator.clipboard?.writeText) return;
    void navigator.clipboard.writeText(run.run_id).then(() => {
      setCopiedId(true);
      window.setTimeout(() => setCopiedId(false), 1200);
    });
  };
  const summary = useMemo(() => summaryOf(phases, previousState, decision, vi), [phases, previousState, decision, vi]);
  const details = event?.details ?? {};
  const kind = event ? eventKind(event.type) : 'other';
  const plan = phases.find(item => item.key === 'model');
  const input = plan?.rows.find(row => row.type === 'PLANNER_STARTED' || row.type === 'PLANNER_REQUEST_STARTED');
  const showEvent = pinned || !phases.length || (phases.length === 1 && phases[0].rows.length === 1);
  const context = { ...(input && contextOf(input)), ...(showEvent && event && contextOf(event)) };
  const contextKeys = Object.keys(context).filter(key => key !== 'model' || (!plan && modelName(context.model)));
  const fingerprint = typeof details.state_fingerprint === 'string' ? details.state_fingerprint : '';
  const actionId = identifier(details.action_id ?? event?.action_id);
  const reason = typeof details.reason_code === 'string' ? details.reason_code
    : decision?.reason_code ?? '';
  const safetyReason = typeof details.reason === 'string' ? details.reason : '';
  const stopReason = typeof details.stop_reason === 'string' ? details.stop_reason
    : typeof details.reason === 'string' ? details.reason : '';
  const fields = (event ? [
    [vi ? 'Sự kiện' : 'Event', event.event_id],
    [vi ? 'Bước' : 'Step', event.step_id ?? ''],
    [vi ? 'Lượt' : 'Iteration', Number.isSafeInteger(event.iteration) && (event.iteration as number) > 0 ? String(event.iteration) : ''],
    [vi ? 'Tác nhân' : 'Agent', event.agent_id ?? ''],
    [vi ? 'Lần gọi' : 'Call', event.tool_call_id ?? ''],
    [vi ? 'Hành động' : 'Action', actionId],
    [vi ? 'Lần thử' : 'Attempt', event.attempt != null ? String(event.attempt) : ''],
  ] as [string, string][] : []).filter(([, value]) => typeof value === 'string' && value);
  const recorded = (key: string) => typeof details[key] === 'string' ? redactSecretString(details[key]).slice(0, 200) : '';
  const target = typeof details.target === 'string' ? details.target
    : typeof details.target_id === 'string' ? details.target_id : '';
  const resource = recorded('resource_ref');
  const parameter = recorded('parameter_name');
  const outcome = recorded('outcome') || recorded('classification') || recorded('stage') || recorded('last_activity');
  const facts = num(details.facts_count);
  const findings = num(details.findings_added) ?? num(details.findings_count);
  const phase = recorded('phase');
  const metadata = <dl>
    {fields.map(([label, value]) => <Fragment key={label}><dt>{label}</dt><dd>{redactSecretString(value)}</dd></Fragment>)}
  </dl>;

  return <aside aria-label={vi ? 'Chi tiết sự kiện' : 'Event details'}>
    <h3>
      {pinned ? <><Pin size={15} aria-hidden="true" />{vi ? 'Đã ghim' : 'Pinned'}</> : phases.length
        ? `${vi ? 'Tóm tắt lượt' : 'Iteration summary'} ${event?.iteration}` : (vi ? 'Chi tiết sự kiện' : 'Event details')}
      {pinned && live && <button type="button" onClick={onBackToLive}>{vi ? 'Theo dõi trực tiếp' : 'Back to Live'}</button>}
      {run.run_id && <button type="button" className="pt-copy-btn" onClick={copyRunId}
        aria-label={vi ? 'Sao chép mã phiên' : 'Copy run ID'} title={run.run_id}>
        {copiedId ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
        {copiedId ? (vi ? 'Đã chép' : 'Copied') : (vi ? 'Chép ID' : 'Copy ID')}
      </button>}
    </h3>
    {event ? <div className="pt-detail">
      {Object.entries(summary).map(([heading, values], index) => {
        const { key, rows, badge, badgeTone } = phases[index];
        const Icon = phaseIcons[key];
        const showBadge = badge && !Object.values(values).includes(badge)
          && !(key === 'model' && rows.some(row => row.type === 'PLANNER_PROPOSED'));
        return <section className="pt-summary" data-phase={key} key={key}>
          <h4><Icon size={15} aria-hidden="true" />{heading}</h4>
          {showBadge && <b className="pt-badge" data-tone={badgeTone}>{badge}</b>}
          <dl>{Object.entries(values).map(([name, value]) =>
            <Fragment key={name}><dt>{name}</dt><dd>{value}</dd></Fragment>)}</dl>
        </section>;
      })}
      {contextKeys.length > 0 && <section className="pt-summary">
        <h4>{vi ? 'Ngữ cảnh' : 'Context'}</h4>
        <dl>{contextKeys.map(key => <Fragment key={key}><dt>{vi ? contextLabels[key] : key}</dt><dd>{displayValue(context[key], lang)}</dd></Fragment>)}</dl>
      </section>}
      {(pinned || !phases.length) && <strong>{presentationEventTitle(event.type, lang)}</strong>}
      {eventReplay && metadata}

      {showEvent && (decision?.reason_code || (event.type === 'PLANNER_PROPOSED' && (reason || actionId))) && <>
        <h4>{vi ? 'Lý do đề xuất' : 'Proposal rationale'}</h4>
        <dl>
          {actionId && <><dt>{vi ? 'Hành động' : 'Action'}</dt><dd>{actionId}</dd></>}
          {!plan && decision?.confidence != null && <><dt>{vi ? 'Độ tin cậy' : 'Confidence'}</dt><dd>{decision.confidence}</dd></>}
        </dl>
        {reason && <p className="pt-reason">{redactSecretString(reason)}</p>}
      </>}

      {showEvent && !phases.length && (event.type === 'SAFETY_PERMITTED' || event.type === 'SAFETY_DENIED') && <>
        <h4>{vi ? 'Quyết định an toàn' : 'Safety decision'}</h4>
        <dl>
          <dt>{vi ? 'Kết luận' : 'Verdict'}</dt>
          <dd>{event.type === 'SAFETY_DENIED' ? (vi ? 'Từ chối' : 'Blocked') : (vi ? 'Cho phép' : 'Approved')}</dd>
          {actionId && <><dt>{vi ? 'Hành động' : 'Action'}</dt><dd>{actionId}</dd></>}
        </dl>
        {safetyReason && <p className="pt-reason">{displayValue(redactSecretString(safetyReason), lang)}</p>}
      </>}
      {showEvent && phases.length > 0 && event.type === 'SAFETY_DENIED' && safetyReason && !identifier(safetyReason) &&
        <p className="pt-reason">{displayValue(redactSecretString(safetyReason).slice(0, 200), lang)}</p>}

      {showEvent && kind === 'tool' && (recorded('tool_name') || target || resource || parameter || outcome) && <>
        <h4>{vi ? 'Thực thi' : 'Execution'}</h4>
        <dl>
          {recorded('tool_name') && <><dt>{vi ? 'Công cụ' : 'Tool'}</dt><dd>{recorded('tool_name')}</dd></>}
          {target && <><dt>{vi ? 'Mục tiêu' : 'Target'}</dt><dd>{redactSecretString(target)}</dd></>}
          {resource && <><dt>{vi ? 'Đường dẫn' : 'Resource'}</dt><dd>{resource}</dd></>}
          {parameter && <><dt>{vi ? 'Tham số' : 'Parameter'}</dt><dd>{parameter}</dd></>}
          {outcome && <><dt>{vi ? 'Kết quả' : 'Outcome'}</dt><dd>{outcome}</dd></>}
        </dl>
      </>}

      {showEvent && kind === 'observation' && <>
        <h4>{vi ? 'Quan sát' : 'Observation'}</h4>
        <dl>
          {recorded('outcome') && <><dt>{vi ? 'Kết quả' : 'Outcome'}</dt><dd>{recorded('outcome')}</dd></>}
          {num(details.new_facts_count) != null && <><dt>{vi ? 'Tri thức mới' : 'New facts'}</dt><dd>{num(details.new_facts_count)}</dd></>}
          {recorded('observation_id') && <><dt>ID</dt><dd>{recorded('observation_id')}</dd></>}
        </dl>
      </>}

      {showEvent && event.type === 'STATE_UPDATED' && (!phases.length || fingerprint) && <>
        <h4>{vi ? 'Thay đổi trạng thái' : 'State change'}</h4>
        <dl>
          {!phases.length && facts != null && <><dt>{vi ? 'Tổng tri thức' : 'Facts'}</dt><dd>{facts}</dd></>}
          {!phases.length && phase && <><dt>{vi ? 'Pha' : 'Phase'}</dt><dd>{displayValue(phase, lang)}</dd></>}
          {fingerprint && <><dt>{vi ? 'Vân tay' : 'Fingerprint'}</dt><dd>{redactSecretString(fingerprint)}</dd></>}
        </dl>
      </>}

      {(event.type === 'FINDING_CREATED' || event.type === 'EVIDENCE_RECORDED' || event.type === 'EVIDENCE_VERIFIED') && <>
        <h4>{vi ? 'Bản ghi' : 'Record'}</h4>
        <dl>
          {findings != null && <><dt>{vi ? 'Phát hiện mới' : 'New findings'}</dt><dd>{findings}</dd></>}
          {num(details.records) != null && <><dt>{vi ? 'Bản ghi đã xác minh' : 'Verified records'}</dt><dd>{num(details.records)}</dd></>}
          {recorded('status') && <><dt>{vi ? 'Trạng thái' : 'Status'}</dt><dd>{recorded('status')}</dd></>}
        </dl>
      </>}

      {(event.type === 'RUN_COMPLETED' || event.type === 'STOP_CONDITION_REACHED' || event.type === 'RUN_FAILED') && <>
        <h4>{vi ? 'Kết thúc phiên' : 'Run end'}</h4>
        <dl>
          {stopReason && <><dt>{vi ? 'Lý do dừng' : 'Stop reason'}</dt><dd>{redactSecretString(stopReason)}</dd></>}
          {num(details.decisions_count) != null && <><dt>{vi ? 'Số quyết định' : 'Decisions'}</dt><dd>{num(details.decisions_count)}</dd></>}
          {num(details.network_dispatch_count) != null && <><dt>{vi ? 'Lượt gửi mạng' : 'Dispatches'}</dt><dd>{num(details.network_dispatch_count)}</dd></>}
          {num(details.approved_actions_count) != null && <><dt>{vi ? 'Được duyệt' : 'Approved'}</dt><dd>{num(details.approved_actions_count)}</dd></>}
          {num(details.denied_actions_count) != null && <><dt>{vi ? 'Bị chặn' : 'Denied'}</dt><dd>{num(details.denied_actions_count)}</dd></>}
        </dl>
      </>}

      {event.evidence_id && <>
        <h4>{vi ? 'Bằng chứng' : 'Evidence'}</h4>
        <EvidenceReferenceLinks runId={run.run_id ?? ''} evidenceIds={[event.evidence_id]}
          label={vi ? 'Bằng chứng của sự kiện' : 'Event evidence'} />
      </>}
      {event.finding_id && <a className="pt-detail-line" href={serializeWorkbenchUrl({
        view: 'findings', id: run.run_id ?? undefined, step: event.step_id ?? undefined, finding: event.finding_id,
      })}>{vi ? 'Xem phát hiện' : 'View finding'} · {event.finding_id}</a>}

      {newCount > 0 && <p className="pt-detail-line">+{newCount} {vi ? 'sự kiện mới' : 'new events'}</p>}

      <details className="pt-provenance pt-json">
        <summary>{vi ? 'Xem JSON đã làm sạch' : 'View sanitized JSON'}</summary>
        <pre>{JSON.stringify({
          [vi ? 'Lượt' : 'Iteration']: count(event.iteration),
          [vi ? 'Sự kiện' : 'Event']: presentationEventTitle(event.type, lang),
          [vi ? 'Thứ tự' : 'Sequence']: event.seq,
          ...summary,
        }, null, 2)}</pre>
      </details>
      <details className="pt-provenance">
        <summary>{vi ? 'Nguồn gốc' : 'Provenance'}</summary>
        <code translate="no">{event.type}</code>
        {!eventReplay && metadata}
        <dl>
          <dt>{vi ? 'Phiên' : 'Run'}</dt><dd translate="no">{run.run_id}</dd>
          <dt>{vi ? 'Thứ tự' : 'Seq'}</dt><dd>{event.seq}</dd>
          <dt>GMT+7</dt><dd>{vietnamTime(event.timestamp_utc)}</dd>
          <dt>{vi ? 'Nguồn dữ liệu' : 'Data origin'}</dt><dd>{origin || (vi ? 'Chưa rõ nguồn' : 'Unknown origin')}</dd>
          <dt>{vi ? 'Trạng thái phiên' : 'Run state'}</dt><dd>{displayValue(run.state || 'UNKNOWN', lang)}</dd>
        </dl>
      </details>
    </div> : <p>{vi ? 'Chưa nhận được bản ghi.' : 'No records received.'}</p>}
  </aside>;
}
