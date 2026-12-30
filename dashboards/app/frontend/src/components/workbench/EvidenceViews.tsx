// TypeScript/React; target: archived workbench records; runtime: browser; engine: N/A.
import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowDown, ArrowUp, Box, ChevronRight, FileCheck2, FileText, Filter, GitBranch, Search, TerminalSquare } from 'lucide-react';
import { ApiError, apiClient } from '../../api/client';
import type { CoverageScanner, EvidenceDetailResponse, FindingItem, RunCoverage, ToolCallRecord } from '../../api/types';
import { useLanguage } from '../../i18n/LanguageContext';
import { archiveOrigin, archiveOriginLabel, displayTool, displayValue } from '../../i18n/displayValue';
import { redactSecretString } from '../../utils/redactSecrets';
import { ReviewVerdictCard } from '../cockpit/ReviewVerdictCard';
import { parseWorkbenchUrl, safeEntityId, serializeWorkbenchUrl, updateWorkbenchUrl } from '../../utils/urlState';
import { createEmptyExecutionModel } from '../../store/runExecutionModel';
import { reconcileObservability } from '../../store/observabilityRecords';
import { reviewsForFinding } from '../../store/selectors/reviewSelectors';
import './EvidenceViews.css';

type View = 'range' | 'scans' | 'findings';
type Copy = (vi: string, en: string) => string;
type SourceState = 'loading' | 'ready' | 'missing' | 'error';
const isId = safeEntityId;
const ids = (values: unknown) => Array.isArray(values) ? [...new Set(values.filter(isId))] : [];
const records = <T extends object,>(value?: readonly T[] | null): T[] =>
  Array.isArray(value) ? value.filter(item => item && typeof item === 'object' && !Array.isArray(item)) : [];
const measured = (value: unknown) => typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : undefined;

function safeText(value: unknown) {
  if (typeof value !== 'string' || !value.trim()) return '';
  return redactSecretString(value)
    .replace(/(?:https?|wss?|ftp):\/\/[^\s"'<>]+/gi, '[…]')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g, '[…]');
}

function useWords() {
  const { lang } = useLanguage();
  const w: Copy = (vi, en) => lang === 'vi' ? vi : en;
  return { w, lang };
}

// Archive resources can be independently absent on older runs and deployments.
function useArchive<T extends { run_id: string }>(
  runId: string, read: (id: string, childId?: string) => Promise<T>, arrayKey: keyof T | null, childId?: string,
) {
  const [state, setState] = useState<{ status: SourceState; data?: T }>({ status: 'loading' });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let current = true;
    setState({ status: 'loading' });
    if (!isId(runId) || (childId !== undefined && !isId(childId))) {
      setState({ status: 'error' });
      return;
    }
    void Promise.resolve().then(() => read(runId, childId)).then(data => {
      if (!current) return;
      if (data?.run_id !== runId || (arrayKey && !Array.isArray(data[arrayKey])) ||
          (childId && (!('evidence_id' in data) || data.evidence_id !== childId))) {
        setState({ status: 'error' });
        return;
      }
      setState({ status: 'ready', data });
    }).catch(error => {
      if (current) setState({ status: error instanceof ApiError && error.status === 404 ? 'missing' : 'error' });
    });
    return () => { current = false; };
  }, [runId, read, arrayKey, childId, attempt]);
  return { ...state, retry: () => setAttempt(n => n + 1) };
}

function Notice({ name, source }: { name: string; source: { status: SourceState; retry: () => void } }) {
  const { w } = useWords();
  if (source.status === 'ready') return null;
  const message = source.status === 'loading' ? w('Đang tải…', 'Loading…')
    : source.status === 'missing' ? w('Hồ sơ chưa có hoặc không khả dụng.', 'Record missing or unavailable.')
    : w('Không đọc được hồ sơ của phiên này.', 'Could not read this run’s record.');
  return <div className="ev-notice" role="status"><strong>{name}</strong><span>{message}</span>
    {source.status === 'error' && <button type="button" onClick={source.retry}>{w('Thử lại', 'Retry')}</button>}
  </div>;
}

function Facts({ rows }: { rows: [string, string | number | undefined][] }) {
  return <dl className="ev-facts">{rows.map(([label, value]) =>
    <div key={label}><dt>{label}</dt><dd className={label === 'SHA-256' ? 'ev-sha truncate' : undefined} title={label === 'SHA-256' && typeof value === 'string' ? value : undefined}>{value ?? '—'}</dd></div>
  )}</dl>;
}

function Indicator({ label, tone = '' }: { label: string; tone?: string }) {
  return <span className="ev-indicator" data-tone={tone}><i aria-hidden="true" />{label || '—'}</span>;
}

const readDetail = (runId: string, evidenceId?: string) => apiClient.getRunEvidenceDetail(runId, evidenceId ?? '');

function EvidenceDetail({ runId, evidenceId }: { runId: string; evidenceId: string }) {
  const { w, lang } = useWords();
  const [copyStatus, setCopyStatus] = useState('');
  const source = useArchive<EvidenceDetailResponse>(runId, readDetail, null, evidenceId);
  const data = source.data;
  const record = data?.record && typeof data.record === 'object' ? data.record : {};
  return <div className="ev-evidence-detail">
    <Notice name={evidenceId} source={source} />
    {data && <>
      <div className="ev-detail-heading"><FileCheck2 aria-hidden="true" size={16} /><strong>{evidenceId}</strong></div>
      <Facts rows={[
        [w('Loại bản ghi', 'Artifact type'), safeText(data.artifact_type) || undefined],
        [w('Nguồn ghi', 'Recorded by'), safeText(record.source) || w('Chưa ghi nhận nguồn', 'Source not recorded')],
        [w('Nguồn dữ liệu', 'Data origin'), archiveOriginLabel(archiveOrigin(record), lang === 'vi')],
        [w('Thời gian UTC', 'Time UTC'), safeText(data.created_at_utc) || undefined],
        [w('Toàn vẹn', 'Integrity'), typeof data.verified === 'boolean' ? (data.verified ? w('Đã xác minh', 'Verified') : w('Chưa xác minh', 'Unverified')) : undefined],
        ['SHA-256', typeof data.sha256 === 'string' && /^[a-f\d]{64}$/i.test(data.sha256) ? data.sha256 : undefined],
        [w('Đã che dữ liệu', 'Redacted'), typeof record.redacted === 'boolean' ? (record.redacted ? w('Có', 'Yes') : w('Không', 'No')) : undefined],
        [w('Kỳ vọng', 'Expected state'), safeText(record.expected_state) || undefined],
        [w('Quan sát', 'Observed state'), safeText(record.observed_state) || undefined],
        [w('Kích thước (byte)', 'Size (bytes)'), measured(data.size_bytes)],
      ]} />
      {typeof data.sha256 === 'string' && /^[a-f\d]{64}$/i.test(data.sha256) && <button type="button" onClick={() => {
        if (!navigator.clipboard) { setCopyStatus(w('Không thể sao chép.', 'Copy unavailable.')); return; }
        void navigator.clipboard.writeText(data.sha256).then(() => setCopyStatus(w('Đã sao chép.', 'Copied.'))).catch(() => setCopyStatus(w('Không thể sao chép.', 'Copy unavailable.')));
      }}>{w('Sao chép SHA-256', 'Copy SHA-256')}</button>}
      {copyStatus && <span role="status">{copyStatus}</span>}
    </>}
  </div>;
}

function EvidenceLinks({ runId, links }: { runId: string; links: string[] }) {
  const { w } = useWords();
  const [selected, setSelected] = useState('');
  const active = links.includes(selected) ? selected : '';
  return <section className="ev-links">
    <h4>{w('Bằng chứng liên kết', 'Linked evidence')}</h4>
    {links.length ? <div className="ev-link-list">{links.map(id =>
      <button type="button" key={id} aria-expanded={active === id} onClick={() => setSelected(active === id ? '' : id)}>
        <FileText aria-hidden="true" size={14} />{id}<ChevronRight aria-hidden="true" size={13} />
      </button>)}</div> : <p className="ev-note">{w('Chưa ghi liên kết bằng chứng.', 'No evidence references recorded.')}</p>}
    {active && <EvidenceDetail key={active} runId={runId} evidenceId={active} />}
  </section>;
}

const severityOrder = ['INFO', 'INFORMATIONAL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const findingLinks = (f: FindingItem) => ids([...ids(f.evidence_refs), ...ids(f.evidence_ids)]);
const classification = (f: FindingItem) => safeText(f.classification);
const severityOf = (f: FindingItem) => safeText(f.severity).toUpperCase();

const finding_labels: Record<string, [string, string]> = {
  IMPACT_PROVEN: ['Đã xác minh tác động', 'Impact confirmed'],
  OBSERVATION: ['Quan sát đã ghi', 'Recorded observation'],
  SIGNAL: ['Có dấu hiệu, chưa xác nhận', 'Signal, unconfirmed'],
  NEGATIVE: ['Chưa thấy dấu hiệu trong phép thử', 'No signal in recorded test'],
  INCONCLUSIVE: ['Chưa đủ bằng chứng', 'Inconclusive evidence'],
  VERIFIED_IN_LAB: ['Đã xác nhận trong phép thử lab', 'Confirmed in lab test'],
  REFUSED: ['Phép thử bị từ chối', 'Test refused'],
  UNKNOWN: ['Chưa xác định', 'Unknown'],
  SQL_INJECTION: ['Chèn lệnh SQL', 'SQL injection'],
  SQL_INJECTION_SIGNAL: ['Dấu hiệu chèn lệnh SQL', 'SQL injection signal'],
  SCRIPT_INJECTION: ['Chèn mã XSS / phản chiếu nội dung', 'Script injection / content reflection'],
  REFLECTED_XSS_SIGNAL: ['Dấu hiệu XSS phản chiếu', 'Reflected XSS signal'],
  PATH_TRAVERSAL: ['Vượt đường dẫn', 'Path traversal'],
  SENTINEL_DISCLOSURE: ['Lộ nội dung tệp kiểm tra lab', 'Lab sentinel disclosure'],
  PASSIVE_ANALYSIS: ['Phân tích thụ động', 'Passive analysis'],
  SECURITY_VERIFICATION: ['Kiểm chứng an toàn đã ghi', 'Recorded security verification'],
  SURFACE_DISCOVERY: ['Bề mặt ứng dụng đã ghi', 'Recorded application surface'],
  POLICY_ENFORCEMENT: ['Áp dụng chính sách', 'Policy enforcement'],
  INFO: ['Thông tin', 'Informational'],
  INFORMATIONAL: ['Thông tin', 'Informational'],
  LOW: ['Thấp', 'Low'],
  MEDIUM: ['Trung bình', 'Medium'],
  HIGH: ['Cao', 'High'],
  CRITICAL: ['Nghiêm trọng', 'Critical'],
};

function finding_label(value: unknown, lang: string, kind: 'classification' | 'category' | 'severity') {
  const code = safeText(value).trim().toUpperCase();
  if (!code) return lang === 'vi' ? 'Chưa ghi nhận' : 'Not recorded';
  if (Object.prototype.hasOwnProperty.call(finding_labels, code)) return finding_labels[code][lang === 'vi' ? 0 : 1];
  if (kind === 'classification') return lang === 'vi' ? 'Phân loại khác' : 'Other classification';
  if (kind === 'category') return lang === 'vi' ? 'Danh mục khác' : 'Other category';
  return lang === 'vi' ? 'Mức độ khác' : 'Other severity';
}

function findingTitle(finding: FindingItem, lang: string) {
  const title = safeText(finding.title);
  if (title === `${finding.category}: ${finding.classification}` &&
      Object.prototype.hasOwnProperty.call(finding_labels, finding.category)) {
    return finding_label(finding.category, lang, 'category');
  }
  return title || finding.finding_id;
}

function compact_utc(value: unknown, lang: string) {
  // An archive time without an explicit zone must not become a browser-local time.
  if (typeof value !== 'string' || !/(?:Z|[+-]\d{2}:\d{2})$/i.test(value) || !Number.isFinite(Date.parse(value))) return '—';
  return new Intl.DateTimeFormat(lang === 'vi' ? 'vi-VN' : 'en-GB', {
    day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit',
    hourCycle: 'h23', timeZone: 'UTC',
  }).format(new Date(value));
}

function FindingView({ runId }: { runId: string }) {
  const { w, lang } = useWords();
  const source = useArchive(runId, apiClient.getRunFindings, 'items');
  const execution = useArchive(runId, apiClient.getRunExecution, 'steps');
  const [query, setQuery] = useState('');
  const [level, setLevel] = useState('');
  const [kind, setKind] = useState('');
  const [selectedId, setSelectedId] = useState('');
  useEffect(() => {
    const restore = () => { const state = parseWorkbenchUrl(window.location.hash); setSelectedId(state.id === runId ? state.finding || '' : ''); };
    restore();
    window.addEventListener('hashchange', restore);
    return () => window.removeEventListener('hashchange', restore);
  }, [runId]);
  const [page, setPage] = useState(1);
  const inspector = useRef<HTMLElement>(null);
  const selectionButton = useRef<HTMLButtonElement | null>(null);
  const [sort, setSort] = useState<{ key: 'severity' | 'title' | 'time'; desc: boolean }>({ key: 'severity', desc: true });
  const all = useMemo(() => records(source.data?.items).filter(f => f.run_id === runId && isId(f.finding_id)), [source.data, runId]);
  const single_finding = all.length === 1;
  const levels = [...new Set(all.map(severityOf).filter(Boolean))].sort((a, b) => severityOrder.indexOf(b) - severityOrder.indexOf(a));
  const kinds = [...new Set(all.map(classification).filter(Boolean))].sort();
  const shown = useMemo(() => {
    const needle = query.trim().toLocaleLowerCase(lang);
    const visible = all.filter(f => (!level || severityOf(f) === level) && (!kind || classification(f) === kind) &&
      [f.finding_id, f.title, f.category, f.classification, f.tool,
        finding_label(f.category, lang, 'category'), finding_label(f.classification, lang, 'classification'),
        displayTool(safeText(f.tool), lang),
      ].some(value => safeText(value).toLocaleLowerCase(lang).includes(needle)));
    return visible.sort((a, b) => {
      let cmp: number;
      if (sort.key === 'severity') cmp = severityOrder.indexOf(severityOf(a)) - severityOrder.indexOf(severityOf(b));
      else if (sort.key === 'time') cmp = (Date.parse(a.timestamp_utc) || 0) - (Date.parse(b.timestamp_utc) || 0);
      else cmp = safeText(a.title).localeCompare(safeText(b.title), lang);
      return (sort.desc ? -cmp : cmp) || a.finding_id.localeCompare(b.finding_id);
    });
  }, [all, level, kind, query, sort, lang]);
  const pageSize = 40;
  const pages = Math.max(1, Math.ceil(shown.length / pageSize));
  const pageNumber = Math.min(page, pages);
  const pageRows = shown.slice((pageNumber - 1) * pageSize, pageNumber * pageSize);
  const selected = all.find(f => f.finding_id === selectedId) ?? pageRows[0];
  const reviewModel = reconcileObservability({ ...createEmptyExecutionModel(runId), findings: all }, [], execution.data?.reviews);
  const reviews = selected ? reviewsForFinding(reviewModel, selected.finding_id) : [];
  const limitations = Array.isArray(selected?.limitations) ? selected.limitations.map(safeText).filter(Boolean) : [];
  const changeSort = (key: typeof sort.key) => {
    setSort({ key, desc: sort.key === key ? !sort.desc : key !== 'title' });
    setPage(1);
  };
  function sortColumn(key: typeof sort.key, label: string) {
    return <th scope="col" aria-sort={sort.key === key ? (sort.desc ? 'descending' : 'ascending') : undefined}><button type="button" onClick={() => changeSort(key)}>
      {label}{sort.key === key && (sort.desc ? <ArrowDown size={13} aria-hidden="true" /> : <ArrowUp size={13} aria-hidden="true" />)}
    </button></th>;
  }
  return <div className="ev-view ev-findings">
    <Notice name={w('Danh sách phát hiện', 'Finding records')} source={source} />
    {source.status === 'ready' && <>
      {source.data && all.length < source.data.items.length && <div className="ev-notice">{w('Đã bỏ qua bản ghi thiếu ID hoặc khác phiên.', 'Records with a missing ID or a different run were excluded.')}</div>}
      <div className="ev-split" data-single={single_finding}>
      {!single_finding && <section className="ev-panel">
        <header className="ev-panel-head"><h2>{w('Bảng phát hiện', 'Finding records')}</h2><span className="ev-counter" aria-live="polite">{shown.length} / {all.length} {w('phát hiện', 'findings')}</span></header>
        {all.length > 1 && <div className="ev-querybar">
          <label className="ev-search"><Search size={16} aria-hidden="true" /><input type="search" name="finding-search" value={query} aria-label={w('Tìm phát hiện', 'Search findings')} placeholder={w('Tìm theo tên, ID, công cụ…', 'Search title, ID, tool…')} onChange={e => { setQuery(e.target.value); setPage(1); }} /></label>
          <label>{w('Mức độ', 'Severity')}<select value={level} onChange={e => { setLevel(e.target.value); setPage(1); }}><option value="">{w('Tất cả', 'All')}</option>{levels.map(s => <option key={s} value={s}>{finding_label(s, lang, 'severity')}</option>)}</select></label>
          <label>{w('Phân loại', 'Classification')}<select value={kind} onChange={e => { setKind(e.target.value); setPage(1); }}><option value="">{w('Tất cả', 'All')}</option>{kinds.map(k => <option key={k} value={k}>{finding_label(k, lang, 'classification')}</option>)}</select></label>
        </div>}
        {shown.length ? <div className="ev-scroll" role="region" aria-label={w('Kết quả đã lọc', 'Filtered results')} tabIndex={0}>
          <table className="ev-table"><caption className="ev-sr">{w('Phát hiện của phiên đã chọn', 'Findings for the selected run')}</caption><thead><tr>
            {sortColumn('severity', w('Mức độ', 'Severity'))}{sortColumn('title', w('Phát hiện', 'Finding'))}
            <th scope="col">{w('Phân loại', 'Classification')}</th>{sortColumn('time', 'UTC')}
          </tr></thead><tbody>{pageRows.map(f =>
            <tr key={f.finding_id} data-selected={f === selected}>
              <td><Indicator label={finding_label(f.severity, lang, 'severity')} tone={severityOf(f)} /></td>
              <td><button type="button" className="ev-row-link" aria-pressed={f === selected} onClick={e => {
                setSelectedId(f.finding_id);
                updateWorkbenchUrl(runId, { finding: f.finding_id, step: f.step_id || undefined, toolCall: undefined });
                selectionButton.current = e.currentTarget;
                if (window.matchMedia?.('(max-width: 1050px)').matches) inspector.current?.focus();
              }}>{findingTitle(f, lang)}</button><small>{f.finding_id}</small></td>
              <td>{finding_label(f.classification, lang, 'classification')}</td><td className="ev-time">{compact_utc(f.timestamp_utc, lang)}</td>
            </tr>)}</tbody></table>
        </div> : <p className="ev-empty">{all.length ? w('Không có phát hiện khớp bộ lọc.', 'No findings match these filters.') : w('Chưa có phát hiện được ghi cho phiên này.', 'No findings recorded for this run.')}</p>}
        {(query || level || kind) && <button type="button" className="ev-clear" onClick={() => { setQuery(''); setLevel(''); setKind(''); setPage(1); }}><Filter size={14} aria-hidden="true" />{w('Xóa bộ lọc', 'Clear filters')}</button>}
        {pages > 1 && <nav className="ev-pages" aria-label={w('Phân trang phát hiện', 'Findings pagination')}>
          <button type="button" onClick={() => setPage(pageNumber - 1)} disabled={pageNumber === 1}>{w('Trang trước', 'Previous page')}</button>
          <span aria-live="polite">{pageNumber} / {pages}</span>
          <button type="button" onClick={() => setPage(pageNumber + 1)} disabled={pageNumber === pages}>{w('Trang sau', 'Next page')}</button>
        </nav>}
      </section>}
      {selected && <aside ref={inspector} tabIndex={-1} className="ev-panel ev-inspector" aria-label={w('Chi tiết phát hiện', 'Finding inspector')}>
        <div className="ev-panel-head"><h2>{w('Chi tiết phát hiện', 'Finding inspector')}</h2>{single_finding
          ? <span className="ev-counter">{w('1 phát hiện đã ghi', '1 recorded finding')}</span>
          : <FileText size={17} aria-hidden="true" />}</div>
        <div className="ev-panel-body ev-finding-body" key={selected.finding_id}>
          <div className="ev-finding-summary">
            <div className="ev-finding-heading">
              <Indicator label={finding_label(selected.severity, lang, 'severity')} tone={severityOf(selected)} />
              <h3 className="ev-selected-title">{findingTitle(selected, lang)}</h3>
              <p className="ev-code">{selected.finding_id}</p>
            </div>
            <Facts rows={[
            [w('Phân loại', 'Classification'), finding_label(selected.classification, lang, 'classification')],
            [w('Danh mục', 'Category'), finding_label(selected.category, lang, 'category')],
            [w('Công cụ', 'Tool'), displayTool(safeText(selected.tool), lang)],
            [w('Độ tin cậy đã ghi', 'Recorded confidence'), measured(selected.confidence) !== undefined && selected.confidence <= 1
              ? new Intl.NumberFormat(lang, { style: 'percent', maximumFractionDigits: 1 }).format(selected.confidence) : undefined],
            [w('Nguồn dữ liệu', 'Data origin'), archiveOriginLabel(archiveOrigin(selected), lang === 'vi')],
            [w('Thời gian (UTC)', 'Recorded at (UTC)'), compact_utc(selected.timestamp_utc, lang)],
            ]} />
          </div>
          <div className="ev-finding-record">
            <section className="ev-observation">
              <h3>{w('Nội dung đã ghi', 'Recorded observation')}</h3>
              <p>{safeText(selected.detail) || w('Hồ sơ chưa ghi nội dung chi tiết.', 'No observation detail recorded.')}</p>
              {limitations.length > 0 && <div className="ev-limitations">
                <h4>{w('Giới hạn đã ghi', 'Recorded limitations')}</h4>
                <ul>{limitations.map((item, index) => <li key={index}>{item}</li>)}</ul>
              </div>}
            </section>
            {reviews.map(review => <ReviewVerdictCard key={review.review_id} runId={runId} review={review} />)}
            <EvidenceLinks runId={runId} links={findingLinks(selected)} />
            {isId(selected.step_id) && <a className="wb-text-link" href={serializeWorkbenchUrl({
              view: 'inspector', id: runId, step: selected.step_id,
            })}>{w('Mở bước liên quan', 'Open related step')}</a>}
            <details className="ev-technical">
              <summary>{w('Giá trị kỹ thuật gốc', 'Original technical values')}</summary>
              <Facts rows={[
                [w('Mã phát hiện', 'Finding ID'), safeText(selected.finding_id)],
                [w('Tiêu đề gốc', 'Original title'), safeText(selected.title)],
                [w('Mã phiên', 'Run ID'), safeText(selected.run_id)],
                [w('Mã phân loại', 'Classification code'), classification(selected) || undefined],
                [w('Mã danh mục', 'Category code'), safeText(selected.category) || undefined],
                [w('Mã mức độ', 'Severity code'), safeText(selected.severity) || undefined],
                [w('Dấu thời gian gốc (UTC)', 'Original timestamp (UTC)'), safeText(selected.timestamp_utc) || undefined],
                [w('Tên công cụ gốc', 'Original tool name'), safeText(selected.tool) || undefined],
                [w('Tác nhân ghi nhận', 'Recording agent'), safeText(selected.agent_id) || undefined],
                [w('Mã bước', 'Step ID'), safeText(selected.step_id) || undefined],
                [w('Mã lần gọi công cụ', 'Tool call ID'), safeText(selected.tool_call_id) || undefined],
                [w('Thao tác xác minh', 'Verification action'), safeText(selected.verification_action) || undefined],
                [w('Mã nguồn dữ liệu', 'Data origin code'), safeText(selected.data_origin) || undefined],
              ]} />
            </details>
          </div>
          {selectionButton.current?.isConnected && <button type="button" className="ev-back" onClick={() => selectionButton.current?.focus()}>{w('Về dòng đã chọn', 'Back to selected row')}</button>}
        </div>
      </aside>}
      </div>
    </>}
  </div>;
}

type ScannerReview = NonNullable<RunCoverage['scanner_reviews']>[number];
type ToolRow = { key: string; name: string; state: string; call?: ToolCallRecord; report?: CoverageScanner; review?: ScannerReview };

function ScanView({ runId }: { runId: string }) {
  const { w, lang } = useWords();
  const graph = useArchive(runId, apiClient.getRunExecution, 'tool_calls');
  const coverage = useArchive(runId, apiClient.getRunCoverage, 'scanners');
  const [chosen, setChosen] = useState('');
  const rows = useMemo(() => {
    const list: ToolRow[] = [];
    const reviews = records(coverage.data?.scanner_reviews);
    for (const report of records(coverage.data?.scanners)) {
      const review = reviews.find(r => r.tool === report.tool && isId(r.source?.evidence_id));
      if (!isId(report.evidence_id) && !review) continue;
      list.push({ key: 'report-' + report.tool, name: safeText(report.tool), state: safeText(report.status), report, review });
    }
    for (const review of reviews) {
      if (isId(review.source?.evidence_id) && !list.some(row => row.review === review)) {
        list.push({ key: 'review-' + review.source.evidence_id, name: safeText(review.tool), state: safeText(review.status), review });
      }
    }
    for (const call of records(graph.data?.tool_calls)) {
      if (!isId(call.tool_call_id) || call.tool_category === 'llm') continue;
      list.push({ key: call.tool_call_id, name: safeText(call.tool_name), state: safeText(call.state), call });
    }
    return list;
  }, [coverage.data, graph.data]);
  const selected = rows.find(row => row.key === chosen) ?? rows[0];
  const call = selected?.call;
  const report = selected?.report;
  const review = selected?.review;
  const metrics = call?.metrics;
  const alertTotals = new Map<string, number>();
  for (const alert of records(review?.alerts)) {
    const label = safeText(alert.severity).toUpperCase() || w('Chưa ghi mức độ', 'Severity unrecorded');
    alertTotals.set(label, (alertTotals.get(label) ?? 0) + 1);
  }
  const ready = graph.status === 'ready' || coverage.status === 'ready';
  return <div className="ev-view">
    <Notice name={w('Báo cáo công cụ', 'Tool reports')} source={coverage} />
    <Notice name={w('Nhật ký gọi công cụ', 'Tool-call archive')} source={graph} />
    {ready && <section className="ev-panel">
      <header className="ev-panel-head"><h2>{w('Báo cáo và lần gọi', 'Reports and tool calls')}</h2><span className="ev-counter">{rows.length}</span></header>
      {selected ? <div className="ev-scan-layout">
        <ul className="ev-scan-list" aria-label={w('Chọn bản ghi công cụ', 'Select a tool record')}>{rows.map((row, index) =>
          <li key={row.key}>{(index === 0 || Boolean(rows[index - 1].call) !== Boolean(row.call)) && <h3 className="px-3 py-2 text-xs font-semibold">{row.call ? w('Lần gọi công cụ', 'Tool calls') : w('Báo cáo đã lưu', 'Saved reports')}</h3>}<button type="button" aria-pressed={selected.key === row.key} onClick={() => setChosen(row.key)}>
            <span className="ev-tool-icon">{row.call ? <TerminalSquare size={16} aria-hidden="true" /> : <FileText size={16} aria-hidden="true" />}</span>
            <span className="ev-tool-label"><strong>{displayTool(row.name, lang)}</strong>
              <small>{row.call ? row.call.tool_call_id : w('Báo cáo đã lưu', 'Archived report')}</small></span>
            <ChevronRight size={14} aria-hidden="true" />
          </button></li>)}</ul>
        <div className="ev-panel-body ev-tool-detail" key={selected.key}>
          <div className="ev-detail-heading"><h4 className="ev-selected-title">{displayTool(selected.name, lang)}</h4><Indicator label={displayValue(selected.state, lang)} /></div>
          <Facts rows={call ? [
            [w('Lần gọi', 'Tool call'), call.tool_call_id], [w('Lần thử', 'Attempt'), measured(call.attempt)],
            [w('Đã thực thi', 'Executed'), typeof call.is_executed === 'boolean' ? (call.is_executed ? w('Có', 'Yes') : w('Không', 'No')) : undefined],
            [w('Giai đoạn', 'Stage'), safeText(call.stage) || undefined],
            [w('Bắt đầu (UTC)', 'Started (UTC)'), safeText(call.started_at_utc) || undefined],
            [w('Thời lượng (ms)', 'Duration (ms)'), measured(call.duration_ms)],
            [w('Yêu cầu đã ghi', 'Relayed requests'), measured(metrics?.relay_requests)],
            [w('Kết quả khớp', 'Recorded matches'), measured(metrics?.matched_count)],
            [w('Phát hiện đã ghi', 'Recorded findings'), measured(metrics?.findings_count)],
          ] : [
            [w('Phạm vi báo cáo', 'Recorded coverage'), displayValue(safeText(report?.coverage), lang)],
            [w('Số ứng viên', 'Candidate count'), measured(report?.candidate_count)],
            [w('Yêu cầu bị từ chối', 'Refused requests'), measured(report?.refused_requests)],
            [w('Trạng thái bản đánh giá', 'Review status'), displayValue(safeText(review?.status), lang)],
          ]} />
          {call && Array.isArray(call.stages_completed) && call.stages_completed.length > 0 && <div className="ev-subsection">
            <h5>{w('Giai đoạn đã ghi', 'Recorded stages')}</h5><ol className="ev-stages">{call.stages_completed.filter(s => typeof s === 'string').map((s, i) =>
              <li key={i}>{safeText(s)}</li>)}</ol>
          </div>}
          {review && <div className="ev-subsection"><h5>{w('Cảnh báo trong báo cáo', 'Alerts in report')}</h5>
            <p className="ev-note">{w('Số ứng viên do công cụ ghi. Cảnh báo là các mục trong báo cáo đã lưu.', 'Candidate count comes from the tool. Alerts are entries in the saved report.')}</p>
            {alertTotals.size ? <ul className="ev-totals">{Array.from(alertTotals, ([s, n]) =>
              <li key={s}><Indicator label={displayValue(s, lang)} tone={s} /><b>{n}</b></li>
            )}</ul> : <p className="ev-note">{w('Bản đánh giá chưa ghi dòng cảnh báo.', 'No alert entries recorded in this review.')}</p>}
          </div>}
          <EvidenceLinks runId={runId} links={ids([...ids(call?.evidence_ids), report?.evidence_id, review?.source?.evidence_id])} />
        </div>
      </div> : <p className="ev-empty">{w('Chưa có báo cáo hoặc lần gọi trong các hồ sơ đã đọc.', 'No reports or tool calls in the available records.')}</p>}
    </section>}
  </div>;
}

type Relation = { id: string; type: 'step' | 'finding' | 'evidence'; evidence: string[] };
type Resource = { ref: string; relations: Map<string, Relation> };

function RangeView({ runId }: { runId: string }) {
  const { w } = useWords();
  const graph = useArchive(runId, apiClient.getRunExecution, 'steps');
  const findings = useArchive(runId, apiClient.getRunFindings, 'items');
  const coverage = useArchive(runId, apiClient.getRunCoverage, 'verifications');
  const [chosen, setChosen] = useState('');
  const resources = useMemo(() => {
    const map = new Map<string, Resource>();
    function attach(ref: unknown, id: unknown, type: Relation['type'], evidence: string[]) {
      if (typeof ref !== 'string' || !ref.trim() || !isId(id)) return;
      const resource = map.get(ref) ?? { ref, relations: new Map<string, Relation>() };
      resource.relations.set(type + '-' + id, { id, type, evidence });
      map.set(ref, resource);
    }
    for (const step of records(graph.data?.steps)) {
      if (step.is_executed === true) attach(step.resource_ref, step.step_id, 'step', ids(step.evidence_ids));
    }
    for (const finding of records(findings.data?.items)) {
      if (finding.run_id === runId) attach(finding.resource_ref, finding.finding_id, 'finding', findingLinks(finding));
    }
    for (const row of records(coverage.data?.verifications)) attach(row.resource, row.evidence_id, 'evidence', ids([row.evidence_id]));
    for (const row of records(coverage.data?.matrix)) {
      // Legacy matrix rows can carry a planned route even when the recorded context did not match.
      if ((row.status === 'PASS' || row.status === 'FAIL') && !row.reason) {
        attach(row.route, row.evidence_id, 'evidence', ids([row.evidence_id]));
      }
    }
    return [...map.values()];
  }, [graph.data, findings.data, coverage.data, runId]);
  const active = resources.find(entry => entry.ref === chosen) ?? resources[0];
  // Addresses and routes stay private. A recorded resource ID may be shown directly.
  const resourceName = (entry: Resource, index: number) => /^(?:RES|ASSET|RESOURCE)-[\w-]{1,96}$/i.test(entry.ref)
    ? entry.ref : w('Tài nguyên ', 'Resource ') + String(index + 1).padStart(2, '0');
  function relationLabel(type: Relation['type']) {
    if (type === 'finding') return w('Phát hiện', 'Finding');
    return type === 'step' ? w('Bước đã thực hiện', 'Recorded step') : w('Bằng chứng', 'Evidence');
  }
  const relations = active ? [...active.relations.values()] : [];
  const ready = graph.status === 'ready' || findings.status === 'ready' || coverage.status === 'ready';
  const evidenceIds = ids(relations.flatMap(rel => rel.evidence));
  return <div className="ev-view">
    <Notice name={w('Bước đã lưu', 'Archived steps')} source={graph} />
    <Notice name={w('Danh sách phát hiện', 'Finding records')} source={findings} />
    <Notice name={w('Phạm vi đã ghi', 'Coverage records')} source={coverage} />
    {ready && <section className="ev-panel">
      <header className="ev-panel-head"><h2>{w('Quan hệ tài nguyên', 'Recorded resource links')}</h2><span className="ev-counter">{resources.length} {w('tài nguyên', 'resources')}</span></header>
      <p className="ev-range-note"><GitBranch size={16} aria-hidden="true" />{w('Mỗi nhánh là một liên kết có trong hồ sơ. Chưa có bản ghi liên kết mạng vật lý.', 'Each branch is a recorded association. Physical network links are unavailable in these records.')}</p>
      {active ? <>
        <div className="ev-resource-strip" role="group" aria-label={w('Chọn tài nguyên', 'Select resource')}>
          {resources.length <= 8 ? resources.map((r, i) =>
            <button type="button" key={r.ref} aria-pressed={active === r} onClick={() => setChosen(r.ref)}><Box size={14} aria-hidden="true" />{resourceName(r, i)}</button>)
          : <label>{w('Tài nguyên', 'Resource')}<select value={resources.indexOf(active)} onChange={e => setChosen(resources[Number(e.target.value)].ref)}>
            {resources.map((r, i) => <option key={r.ref} value={i}>{resourceName(r, i)} · {r.relations.size} {w('liên kết', 'links')}</option>)}
          </select></label>}
        </div>
        <div className="ev-topology-layout">
          <div className="ev-inventory ev-scroll" role="group" aria-label={w('Bảng kiểm kê tài nguyên', 'Recorded resource inventory')}>
            <table className="ev-table" data-testid="resource-inventory"><caption>{w('Kiểm kê liên kết đã ghi', 'Recorded association inventory')}</caption><thead><tr><th>{w('Loại', 'Kind')}</th><th>{w('Mã bản ghi', 'Record ID')}</th></tr></thead>
              <tbody>{relations.map(rel => <tr key={rel.type + rel.id}><td>{relationLabel(rel.type)}</td><td className="break-all">{rel.id}</td></tr>)}</tbody>
            </table>
          </div>
          <aside className="ev-panel-body ev-resource-detail" aria-label={w('Chi tiết tài nguyên', 'Resource details')} key={active.ref}>
            <h4 className="ev-selected-title">{resourceName(active, resources.indexOf(active))}</h4>
            <Facts rows={[
              [w('Bước đã liên kết', 'Linked steps'), relations.filter(r => r.type === 'step').length],
              [w('Phát hiện đã liên kết', 'Linked findings'), relations.filter(r => r.type === 'finding').length],
              [w('Bằng chứng tham chiếu', 'Evidence references'), evidenceIds.length],
            ]} />
            <EvidenceLinks runId={runId} links={evidenceIds} />
          </aside>
        </div>
      </> : <p className="ev-empty">{w('Các hồ sơ đã đọc chưa ghi tài nguyên kèm liên kết.', 'The available records contain no linked resources.')}</p>}
    </section>}
  </div>;
}

export function EvidenceViews({ runId, view }: { runId: string; view: View }) {
  const { w } = useWords();
  if (!isId(runId)) return <p className="ev-empty">{w('Chọn một phiên đã lưu để xem hồ sơ.', 'Select a saved run to inspect its records.')}</p>;
  if (view === 'range') return <RangeView key={runId} runId={runId} />;
  if (view === 'scans') return <ScanView key={runId} runId={runId} />;
  return <FindingView key={runId} runId={runId} />;
}
