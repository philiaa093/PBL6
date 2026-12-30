// TypeScript · Workbench browser client · React 18 · Vite 5
import { lazy, Suspense, useEffect, useRef, useState } from 'react';
import {
  Activity, ArrowRight, Bot, ChevronLeft, ChevronRight, FileSearch,
  FlaskConical, GitCompare, History, Layers3, ListTree, Menu, Moon, Network, PanelLeftClose, PanelLeftOpen,
  PanelTop, RefreshCw, ScanLine, ScrollText, Search, Shapes, Sun, X,
} from 'lucide-react';
import { apiClient } from '../api/client';
import type { RunHistoryItem, RunHistoryResponse } from '../api/types';
import { useLanguage } from '../i18n/LanguageContext';
import { archiveOrigin, archiveOriginLabel, displayValue } from '../i18n/displayValue';
import { redactSecretString } from '../utils/redactSecrets';
import { RunHistoryPage } from './RunHistoryPage';
import './WorkbenchPage.css';
import './DecisionCopilotPage.css';
import { useSystemStatus } from '../hooks/useSystemStatus';
import { safeEntityId } from '../utils/urlState';
import { isMonitoredRun, RunStory } from '../components/workbench/RunStory';
import { WorkbenchTrace } from '../components/workbench/trace/WorkbenchTrace';
import { LiveRunLauncher } from '../components/controls/LiveRunLauncher';

const ArchiveTrace = lazy(() => import('../components/workbench/ArchiveTrace').then(m => ({ default: m.ArchiveTrace })));
const EvidenceViews = lazy(() => import('../components/workbench/EvidenceViews').then(m => ({ default: m.EvidenceViews })));
const RunDetailPage = lazy(() => import('./RunDetailPage').then(m => ({ default: m.RunDetailPage })));
const ArchiveStory = lazy(() => import('../components/workbench/ArchiveStory').then(m => ({ default: m.ArchiveStory })));
const RunComparisonPage = lazy(() => import('./RunComparisonPage').then(m => ({ default: m.RunComparisonPage })));
const DecisionCopilotPage = lazy(() => import('./DecisionCopilotPage'));

const modules = [
  { id: 'overview', icon: PanelTop, vi: 'Không gian Agent', en: 'Agent workspace', group: 0 },
  { id: 'copilot', icon: Bot, vi: 'Giải thích & So sánh AI', en: 'AI Decision Co-Pilot', group: 0 },
  { id: 'agents', icon: Shapes, vi: 'Sơ đồ tác nhân', en: 'Agent operations', group: 0 },
  { id: 'inspector', icon: ListTree, vi: 'Chi tiết tác nhân', en: 'Agent details', group: 0 },
  { id: 'trace', icon: Activity, vi: 'Truy vết', en: 'Run trace', group: 0 },
  { id: 'logs', icon: ScrollText, vi: 'Nhật ký sự kiện', en: 'Event logs', group: 0 },
  { id: 'range', icon: Network, vi: 'Tài nguyên lab', en: 'Cyber range', group: 1 },
  { id: 'scans', icon: ScanLine, vi: 'Kết quả công cụ', en: 'Scan reports', group: 1 },
  { id: 'findings', icon: FileSearch, vi: 'Các phát hiện', en: 'Vulnerability explorer', group: 1 },
  { id: 'simulation', icon: FlaskConical, vi: 'Diễn tiến mô phỏng', en: 'Simulation timeline', group: 1 },
  { id: 'history', icon: History, vi: 'Lịch sử phiên', en: 'Run history', group: 2 },
  { id: 'compare', icon: GitCompare, vi: 'So sánh phiên', en: 'Compare runs', group: 2 },
  { id: 'record', icon: History, vi: 'Hồ sơ phiên', en: 'Run record', group: 2 },
] as const;

type View = typeof modules[number]['id'];
type Run = RunHistoryItem;
const pageSize = 12;
const validId = safeEntityId;
function isDisplayableRun(value: unknown): value is Run {
  if (!value || typeof value !== 'object') return false;
  const r = value as Record<string, unknown>;
  return validId(r.run_id) && ['scenario', 'state', 'started_at_utc', 'created_at_utc', 'data_origin'].every(k => r[k] == null || typeof r[k] === 'string')
    && (r.simulated == null || typeof r.simulated === 'boolean');
}

function routeFor(view: View, id: string, query: URLSearchParams) {
  const next = new URLSearchParams(query);
  if (view !== 'record') {
    next.delete('detail');
    next.delete('timeline');
  }
  if (view !== 'compare') {
    next.delete('run_a');
    next.delete('run_b');
  }
  if ((query.get('run') || '') !== id) {
    for (const key of ['step', 'toolCall', 'finding', 'iter', 'timelineMode', 'detail']) next.delete(key);
  }
  if (id) next.set('run', id);
  else next.delete('run');
  return '#workbench/' + view + (next.size ? '?' + next.toString() : '');
}

function Source({ run, vi }: { run: Run; vi: boolean }) {
  const kind = archiveOrigin(run);
  return <span className={'wb-source wb-source-' + kind}><i aria-hidden="true" />{archiveOriginLabel(kind, vi)}</span>;
}

function formatTime(raw: string | null | undefined, vi: boolean, compact = false) {
  if (!raw || !Number.isFinite(Date.parse(raw))) return '—';
  return new Intl.DateTimeFormat(vi ? 'vi-VN' : 'en-GB', {
    day: '2-digit', month: '2-digit', ...(compact ? {} : { year: 'numeric' }),
    hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone: 'UTC',
  }).format(new Date(raw));
}

const count = (value: unknown): number | null => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
const scenario = (run: Run, vi: boolean) => run.scenario && run.scenario !== 'UNKNOWN' ? redactSecretString(run.scenario) : (vi ? 'Chưa ghi kịch bản' : 'Unrecorded scenario');

function ActivityChart({ rows, selected, select, vi }: { rows: Run[]; selected?: Run; select: (id: string) => void; vi: boolean }) {
  const [metric, setMetric] = useState<'evidence_count' | 'findings_count'>('evidence_count');
  const series = [...rows].reverse();
  const counts = series.map(r => count(r[metric])).filter((value): value is number => value !== null);
  const maximum = Math.max(0, ...counts);
  const kinds = [...new Set(series.map(archiveOrigin))];
  return <section className="wb-chart" aria-labelledby="wb-activity-title">
    <div className="wb-chart-head">
      <h2 id="wb-activity-title"><Activity aria-hidden="true" size={20} />{vi ? 'Hoạt động theo phiên' : 'Activity by run'}</h2>
      <div className="wb-switch" role="group" aria-label={vi ? 'Chỉ số biểu đồ' : 'Chart metric'}>
        <button aria-pressed={metric === 'evidence_count'} onClick={() => setMetric('evidence_count')}>{vi ? 'Bằng chứng' : 'Evidence'}</button>
        <button aria-pressed={metric === 'findings_count'} onClick={() => setMetric('findings_count')}>{vi ? 'Phát hiện' : 'Findings'}</button>
      </div>
    </div>
    {counts.length ? <>
      <div className="wb-plot">
        <div className="wb-axis" aria-hidden="true"><span>{maximum || ''}</span><span>0</span></div>
        <div className="wb-bars">
          {series.map(run => {
            const value = count(run[metric]);
            const kind = archiveOrigin(run);
            const label = [run.run_id, formatTime(run.started_at_utc ?? run.created_at_utc, vi), archiveOriginLabel(kind, vi), value ?? (vi ? 'Chưa ghi' : 'Not recorded')].join(' · ');
            return <button key={run.run_id} title={label} aria-label={label} aria-pressed={selected?.run_id === run.run_id}
              onClick={() => select(run.run_id)} className={'wb-bar wb-bar-' + kind}>
              <span className="wb-bar-shape" style={{ height: (maximum && value !== null ? value / maximum * 100 : 0) + '%' }}><b>{value ?? '—'}</b></span>
            </button>;
          })}
        </div>
      </div>
      <div className="wb-chart-foot"><div className="wb-legend">{kinds.map(kind => <span key={kind}><i className={'wb-key-' + kind} />{archiveOriginLabel(kind, vi)}</span>)}</div>
        <span>{formatTime(series[0].started_at_utc ?? series[0].created_at_utc, vi, true)} – {formatTime(series[series.length-1].started_at_utc ?? series[series.length-1].created_at_utc, vi, true)} UTC</span>
      </div>
    </> : <div className="wb-chart-empty">{vi ? 'Chưa có số liệu để vẽ biểu đồ.' : 'No recorded values to plot.'}</div>}
  </section>;
}

function SelectedRun({ run, vi, link }: { run: Run; vi: boolean; link: (v: View) => string }) {
  return <aside className="wb-summary" aria-labelledby="wb-selected-title">
    <div className="wb-summary-head"><Layers3 size={18} aria-hidden="true" /><h2 id="wb-selected-title">{vi ? 'Phiên đang xem' : 'Selected run'}</h2></div>
      <div className="wb-summary-identity"><Source run={run} vi={vi} /><strong>{scenario(run, vi)}</strong><code>{run.run_id}</code></div>
      <dl className="wb-facts">
        <div><dt>{vi ? 'Trạng thái' : 'State'}</dt><dd>{displayValue(run.state, vi ? 'vi' : 'en')}</dd></div>
        <div><dt>{vi ? 'Bắt đầu (UTC)' : 'Started (UTC)'}</dt><dd>{formatTime(run.started_at_utc, vi)}</dd></div>
        <div><dt>{vi ? 'Bằng chứng đã xác minh' : 'Verified evidence'}</dt><dd>{count(run.verified_evidence_count) ?? '—'} / {count(run.evidence_count) ?? '—'}</dd></div>
      </dl>
      <a className="wb-text-link" href={link('inspector')}>{vi ? 'Mở truy vết' : 'Open trace'}<ArrowRight size={16} aria-hidden="true" /></a>
      <a className="wb-text-link" style={{ marginTop: 6 }} href={link('copilot')}>{vi ? 'Giải phẫu quyết định & Chatbot' : 'Decision Co-Pilot & Chat'}<ArrowRight size={16} aria-hidden="true" /></a>
  </aside>;
}

export default function WorkbenchPage({ hash }: { hash: string }) {
  const { lang, toggleLang } = useLanguage();
  const vi = lang === 'vi';
  const [path, queryString] = hash.split('?');
  const query = new URLSearchParams(queryString);
  const active = modules.find(m => m.id === path.split('/')[1]) ?? modules[0];
  const view = active.id;
  const detail = view === 'record' && (query.get('detail') === '1' || !query.get('run'));
  const library = view === 'history' || view === 'compare' || detail;
  const runA = query.get('run_a'), runB = query.get('run_b');
  const pageInput = Number(query.get('page') || 1);
  const page = Number.isSafeInteger(pageInput) && pageInput > 0 && Number.isSafeInteger((pageInput - 1) * pageSize) ? pageInput : 1;
  const term = (query.get('q') || '').trim().slice(0, 128);
  const includeTests = query.get('tests') === '1';
  const requestedId = query.get('run') || '';
  const invalidId = Boolean(requestedId && !validId(requestedId));
  const [searchInput, setSearchInput] = useState(term);
  const [collapsed, setCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [reload, setReload] = useState(0);
  const [wbTheme, setWbTheme] = useState<'dark' | 'light'>(() => query.get('theme') === 'light' ? 'light' : 'dark');
  useEffect(() => {
    if (query.get('theme') === 'light') setWbTheme('light');
    else if (query.get('theme') === 'dark') setWbTheme('dark');
  }, [queryString]);
  const [history, setHistory] = useState<{ key: string; data?: RunHistoryResponse; failed?: boolean }>();
  const [lookup, setLookup] = useState<{ id: string; reload: number; run?: Run; failed?: boolean }>();
  const key = JSON.stringify([page, term, includeTests, view === 'trace' ? 0 : reload]);
  const result = history?.key === key ? history : undefined;
  const rows = result?.data?.runs ?? [];
  const follow = (view === 'overview' || view === 'agents' || view === 'trace') && !requestedId && !term && page === 1 && !includeTests && !query.has('iter');
  const watchRun = (view === 'agents' || view === 'trace') && !invalidId && !query.has('iter');
  const { status, error: statusError, refetch, updateFromEvent } = useSystemStatus({
    enabled: follow || watchRun, pollingIntervalMs: 2000,
  });
  const current = status?.run;
  const liveId = current && validId(current.run_id) && (follow || watchRun && current.run_id === requestedId) && isMonitoredRun(current.state)
    ? current.run_id : '';
  const watching = useRef('');
  useEffect(() => {
    // A transient status error must not replace the last known session with an archive row.
    if (liveId || !(follow || watchRun) || requestedId && requestedId !== watching.current) watching.current = liveId;
    else if (view !== 'trace' && watching.current && !statusError && current && (current.state === 'IDLE' ||
      current.run_id === watching.current && ['COMPLETED', 'FAILED', 'BLOCKED', 'STOPPED'].includes(current.state))) {
      const timeline = current.run_id === watching.current && current.execution_scope === 'posture';
      window.location.hash = routeFor('record', watching.current, new URLSearchParams(timeline ? 'timeline=1' : ''));
      watching.current = '';
    }
  }, [follow, watchRun, requestedId, liveId, current, statusError, view]);
  const fromList = rows.find(r => r.run_id === requestedId);
  const directId = !liveId && !library && requestedId && !invalidId && (!fromList || view === 'record') ? requestedId : '';
  const direct = lookup?.id === directId && lookup.reload === reload ? lookup : undefined;
  const selected = liveId ? rows.find(r => r.run_id === liveId) : requestedId ? direct?.run ?? fromList : rows[0];
  const traceId = invalidId ? '' : liveId || selected?.run_id || requestedId;
  const pending = !library && !(view === 'trace' && traceId) && (!result || Boolean(directId && !direct));
  const requery = (next: URLSearchParams, id = '') => { window.location.hash = routeFor(view, id, next); };
  const link = (module: View) => {
    if (module === 'compare') return '#workbench/compare';
    if (module === 'agents' && follow) return '#workbench/agents';
    return routeFor(module, liveId || selected?.run_id || (invalidId ? '' : requestedId), query);
  };
  const directFailed = Boolean(result && direct?.failed);
  const failure = Boolean(result?.failed || directFailed);

  useEffect(() => {
    if (library) return;
    const controller = new AbortController();
    const { signal } = controller;
    apiClient.getRunHistory({ limit: pageSize, offset: (page - 1) * pageSize, search: term || undefined,
      include_test_runs: includeTests, verify_evidence: false }, signal).then(data => {
      if (!Array.isArray(data?.runs) || !data.runs.every(isDisplayableRun) || count(data.total_count) === null) throw new Error('Invalid archive response');
      if (!signal.aborted) setHistory({ key, data });
    }).catch(() => { if (!signal.aborted) setHistory({ key, failed: true }); });
    return () => controller.abort();
  }, [key, page, term, includeTests, library, reload]);

  useEffect(() => {
    if (!directId) return;
    const controller = new AbortController();
    const { signal } = controller;
    setLookup(undefined);
    apiClient.getRunDetail(directId, { verify_evidence: false, signal }).then(run => {
      if (!isDisplayableRun(run) || run.run_id !== directId) throw new Error('Invalid run response');
      if (!signal.aborted) setLookup({ id: directId, reload, run });
    }).catch(() => { if (!signal.aborted) setLookup({ id: directId, reload, failed: true }); });
    return () => controller.abort();
  }, [directId, reload]);

  useEffect(() => { setSearchInput(term); }, [term]);
  useEffect(() => { document.title = active[lang] + ' · Cyber Range'; }, [active, lang]);
  useEffect(() => {
    setMobileNavOpen(false);
    const main = document.getElementById('wb-main');
    if (main && document.getElementById('wb-nav')?.contains(document.activeElement) && window.matchMedia?.('(max-width: 800px)').matches) {
      main.focus();
    }
  }, [hash]);

  const pageCount = Math.max(1, Math.ceil((result?.data?.total_count ?? 0) / pageSize));
  const setPage = (p: number) => { const next = new URLSearchParams(query); next.set('page', String(p)); requery(next); };
  const select = (id: string) => {
    if (view === 'overview') window.location.hash = routeFor('record', id, query);
    else requery(query, id);
  };
  const openRecord = (id: string) => { if (validId(id)) window.location.hash = routeFor('record', id, new URLSearchParams()); };
  const openComparison = (a: string, b?: string) => {
    if (!validId(a)) return;
    const params = new URLSearchParams({ run_a: a });
    if (validId(b)) params.set('run_b', b);
    window.location.hash = `#workbench/compare?${params}`;
  };
  const collapseLabel = collapsed ? (vi ? 'Mở rộng thanh bên' : 'Expand sidebar') : (vi ? 'Thu gọn thanh bên' : 'Collapse sidebar');
  const primary = ['overview', 'copilot', 'compare', 'history', 'range'];
  const navLink = (m: typeof modules[number]) => {
    const label = m.id === 'history' ? (vi ? 'Lịch sử & Báo cáo' : 'History & reports')
      : m.id === 'compare' ? (vi ? 'So sánh & Đánh giá' : 'Compare & evaluate')
      : m.id === 'range' ? (vi ? 'Hệ thống & Lab' : 'System & lab') : m[lang];
    return <a key={m.id} title={label} aria-label={label} href={m.id === 'overview' ? '#workbench/overview' : link(m.id)}
      aria-current={view === m.id || (view === 'record' && m.id === 'history') ? 'page' : undefined}
      onClick={() => {
        if (mobileNavOpen) { document.getElementById('wb-main')?.focus(); setMobileNavOpen(false); }
      }}><m.icon size={18} aria-hidden="true" /><span>{label}</span></a>;
  };
  const archiveView = view === 'record' && !library && !liveId && !query.has('iter') && query.get('timeline') !== '1';
  return <div className={'wb-shell' + (collapsed ? ' is-collapsed' : '') + (archiveView ? ' wb-record' : '')} data-wb-theme={wbTheme}>
    <a className="wb-skip" href="#wb-main" onClick={e => { e.preventDefault(); document.getElementById('wb-main')?.focus(); }}>{vi ? 'Đến nội dung' : 'Skip to content'}</a>
    <header className="wb-top">
      <div className="wb-brand-row"><a className="wb-brand" href="#workbench/overview"><span className="wb-brand-mark" aria-hidden="true" /><span>PBL6 — AI Agent</span></a>
        <button className="wb-collapse" aria-label={collapseLabel} title={collapseLabel} aria-expanded={!collapsed} aria-controls="wb-nav" onClick={() => setCollapsed(!collapsed)}>
          {collapsed ? <PanelLeftOpen size={18} /> : <PanelLeftClose size={18} />}
        </button>
        <button className="wb-menu" aria-controls="wb-nav" aria-expanded={mobileNavOpen} aria-label={vi ? 'Điều hướng' : 'Navigation'} onClick={() => setMobileNavOpen(!mobileNavOpen)}>{mobileNavOpen ? <X /> : <Menu />}</button>
      </div>
      <span className="wb-breadcrumb">{active[lang]}</span>
      <LiveRunLauncher variant="workbench" />
      <button type="button" className="wb-theme-btn" onClick={() => setWbTheme(t => t === 'dark' ? 'light' : 'dark')} aria-label={wbTheme === 'dark' ? (vi ? 'Chuyển giao diện sáng' : 'Switch to light theme') : (vi ? 'Chuyển giao diện tối' : 'Switch to dark theme')}>
        {wbTheme === 'dark' ? <Sun size={15} aria-hidden="true" /> : <Moon size={15} aria-hidden="true" />}
        <span>{wbTheme === 'dark' ? (vi ? 'Nền sáng' : 'Light') : (vi ? 'Nền tối' : 'Dark')}</span>
      </button>
      <button type="button" className="wb-language" onClick={toggleLang} aria-label={vi ? 'Đổi sang tiếng Anh' : 'Switch to Vietnamese'}><span lang="vi" className={vi ? 'is-current' : ''}>VI</span><span lang="en" className={!vi ? 'is-current' : ''}>EN</span></button>
    </header>
    <aside className="wb-rail">
      <nav id="wb-nav" className={'wb-nav' + (mobileNavOpen ? ' is-open' : '')} aria-label={vi ? 'Phân hệ' : 'Modules'}>
        <div className="wb-nav-group">{primary.slice(0, 4).map(id => navLink(modules.find(m => m.id === id)!))}</div>
        <div className="wb-nav-group wb-system">{navLink(modules.find(m => m.id === 'range')!)}</div>
        <details className="wb-nav-group" open={view !== 'record' && !primary.includes(view)}>
          <summary title={vi ? 'Công cụ khác' : 'More tools'} aria-label={vi ? 'Công cụ khác' : 'More tools'}>
            <Menu size={18} aria-hidden="true" /><span>{vi ? 'Công cụ khác' : 'More tools'}</span>
          </summary>
          {modules.filter(m => m.id !== 'record' && !primary.includes(m.id)).map(navLink)}
        </details>
      </nav>
    </aside>
    <div className="wb-body">
      <main id="wb-main" className="wb-main" tabIndex={-1} aria-labelledby="wb-title">
        <div className={library ? 'sr-only' : 'wb-title-row'}><h1 className={archiveView ? 'sr-only' : ''} id="wb-title">{active[lang]}</h1>
          {!library &&
          <div className="wb-context-controls">
            {(view === 'overview' || view === 'agents') && !follow && <a className="wb-text-link" href={`#workbench/${view}`}>{vi ? 'Theo dõi phiên hiện tại' : 'Follow current run'}</a>}
            {view !== 'overview' && (rows.length > 0 || selected) && <label className="wb-select-label">{vi ? 'Phiên' : 'Run'}<select aria-label={vi ? 'Chọn phiên' : 'Select run'} value={liveId || selected?.run_id || ''} onChange={e => select(e.target.value)}>
              {liveId && !selected && <option value={liveId}>{liveId}</option>}
              {!selected && <option value="">{vi ? 'Chọn phiên' : 'Select a run'}</option>}
              {selected && !rows.some(r => r.run_id === selected.run_id) && <option value={selected.run_id}>{selected.run_id}</option>}
              {rows.map(r => <option key={r.run_id} value={r.run_id}>{r.run_id}</option>)}
            </select></label>}
            {archiveView && selected && <>
              <span className="wb-model">Model: <b>{typeof selected.model === 'string' ? redactSecretString(selected.model) : '—'}</b></span>
            </>}
            <button type="button" className="wb-action" onClick={() => { setReload(n => n+1); if (follow || watchRun) void refetch(); }} disabled={pending && !invalidId}><RefreshCw size={15} aria-hidden="true" />{vi ? 'Làm mới' : 'Refresh'}</button>
          </div>}
        </div>
        {invalidId && <p role="alert" className="wb-notice">{vi ? 'Mã phiên không hợp lệ.' : 'Invalid run ID.'} <a href={routeFor(view, '', query)}>{vi ? 'Chọn lại phiên' : 'Clear selection'}</a></p>}
        {!library && failure && <p role="alert" className="wb-notice">{directFailed ? (vi ? 'Không đọc được phiên đã chọn.' : 'The selected run could not be loaded.') : (vi ? 'Không đọc được danh sách phiên từ API. Dùng Làm mới để thử lại.' : 'Could not read the run archive. Use Refresh to retry.')}</p>}
        {pending && <p className="wb-loading" role="status">{vi ? 'Đang đọc bản ghi…' : 'Loading records…'}</p>}
        {library ? <div className="wb-library workspace-theme wb-trace-theme"><Suspense fallback={<p role="status">{vi ? 'Đang tải hồ sơ…' : 'Loading record…'}</p>}>
          {view === 'history' && <RunHistoryPage onSelectRun={openRecord} onCompareRuns={openComparison} />}
          {view === 'compare' && <RunComparisonPage key={hash} initialRunA={validId(runA) ? runA : undefined}
            initialRunB={validId(runB) ? runB : undefined} onSelectRunDetail={openRecord} />}
          {view === 'record' && (validId(requestedId) ? <RunDetailPage key={requestedId} runId={requestedId} readOnlyArchive
            onBack={() => { window.location.hash = '#workbench/history'; }} /> :
            !invalidId && <a className="wb-text-link" href="#workbench/history">{vi ? 'Chọn phiên trong lịch sử' : 'Select a run in history'}</a>)}
        </Suspense></div> : view === 'copilot' ? <Suspense fallback={<p role="status" className="wb-loading">{vi ? 'Đang tải không gian giải phẫu AI…' : 'Loading AI Decision Co-Pilot…'}</p>}>
          <DecisionCopilotPage key={traceId + ':' + reload} runId={traceId} runs={rows} onSelectRun={id => requery(query, id)} />
        </Suspense> : view === 'trace' ? <WorkbenchTrace key={traceId} reload={reload}
          runId={traceId} run={current?.run_id === traceId ? current : selected}
          live={Boolean(liveId)} status={status} onEvent={updateFromEvent} />
          : view === 'overview' || view === 'record' || liveId ? <>
          {(follow || watchRun) && statusError && <p role="status" className="wb-notice">{vi ? 'Chưa cập nhật được trạng thái hệ thống.' : 'System status unavailable.'}</p>}
          {liveId && status ? <RunStory key={liveId} runId={liveId} status={status} onEvent={updateFromEvent} /> :
            selected?.scenario === 'SHOPLAB-PAGE-POSTURE' ? <SelectedRun run={selected} vi={vi} link={link} /> :
            selected && view === 'record' && !query.has('iter') && query.get('timeline') !== '1' ?
            <Suspense fallback={<p role="status">{vi ? 'Đang tải hồ sơ…' : 'Loading record…'}</p>}>
              <ArchiveStory key={selected.run_id + ':' + reload} runId={selected.run_id} onCompareWith={openComparison}
                onBack={() => { window.location.hash = '#workbench/history'; }} />
            </Suspense> :
            selected && <RunStory key={selected.run_id + ':' + reload} runId={selected.run_id} archive={selected}
              record={view === 'record'} defer={Boolean(requestedId) && view === 'overview'} />}
          {view === 'record' && selected && (query.has('iter') || query.get('timeline') === '1') &&
            <a className="wb-text-link" href={`#workbench/record?run=${selected.run_id}`}>{vi ? 'Về Run Story' : 'Back to Run Story'}</a>}
          {view === 'overview' && <>
          <section className="wb-archive" aria-labelledby="wb-archive-title">
            <div className="wb-archive-head"><h2 id="wb-archive-title">{vi ? 'Kho phiên' : 'Run archive'} {result?.data && <small>{result.data.total_count}</small>}</h2>
              <form role="search" className="wb-search" onSubmit={e => {
                e.preventDefault(); const q = new URLSearchParams(query); q.delete('page');
                if (searchInput.trim()) q.set('q', searchInput.trim()); else q.delete('q');
                requery(q);
              }}><input type="search" name="run-search" maxLength={128} value={searchInput} onChange={e => setSearchInput(e.target.value)} aria-label={vi ? 'Tìm phiên' : 'Search runs'} placeholder={vi ? 'Tìm theo mã phiên…' : 'Search by run ID…'} /><button aria-label={vi ? 'Tìm kiếm' : 'Search'}><Search size={16} /></button></form>
            </div>
            <div className="wb-archive-filter"><label><input type="checkbox" checked={includeTests} onChange={e => {
              const next = new URLSearchParams(query); next.delete('page'); if (e.target.checked) next.set('tests','1'); else next.delete('tests'); requery(next);
            }} />{vi ? 'Gồm phiên kiểm thử' : 'Include test runs'}</label></div>
            <div className="wb-table-scroll" role="region" aria-labelledby="wb-archive-title" tabIndex={0}><table className="wb-history-table"><thead><tr>
              <th scope="col">{vi ? 'Kịch bản / phiên' : 'Scenario / run'}</th><th scope="col">{vi ? 'Nguồn' : 'Origin'}</th><th scope="col">{vi ? 'Trạng thái' : 'State'}</th>
              <th scope="col">{vi ? 'Bắt đầu (UTC)' : 'Started (UTC)'}</th><th scope="col">{vi ? 'Bằng chứng' : 'Evidence'}</th><th scope="col">{vi ? 'Phát hiện' : 'Findings'}</th>
            </tr></thead><tbody>{rows.map(r => <tr key={r.run_id} className={selected?.run_id === r.run_id ? 'is-selected' : ''}>
              <th scope="row"><button aria-pressed={selected?.run_id === r.run_id} onClick={() => select(r.run_id)}><strong>{scenario(r, vi)}</strong><code>{r.run_id}</code></button></th>
              <td><Source run={r} vi={vi} /></td><td>{displayValue(r.state, lang)}</td><td>{formatTime(r.started_at_utc, vi, true)}</td><td>{count(r.evidence_count) ?? '—'}</td><td>{count(r.findings_count) ?? '—'}</td>
            </tr>)}</tbody></table></div>
            {!rows.length && !pending && !failure && <p className="wb-empty" role="status">{term ? (vi ? 'Không có phiên khớp với bộ lọc.' : 'No runs match these filters.') : (vi ? 'Kho phiên chưa có bản ghi trong trang này.' : 'This archive page has no recorded runs.')}</p>}
            {(pageCount > 1 || page > 1) && <div className="wb-pager"><button onClick={() => setPage(page-1)} disabled={page <= 1} aria-label={vi ? 'Trang trước' : 'Previous page'}><ChevronLeft size={17} /></button><span>{page} / {pageCount}</span><button onClick={() => setPage(page+1)} disabled={page >= pageCount} aria-label={vi ? 'Trang sau' : 'Next page'}><ChevronRight size={17} /></button></div>}
          </section>
          {rows.length > 1 && <details className="wb-trends"><summary>{vi ? 'So sánh số liệu trên trang này' : 'Compare runs on this page'}</summary>
            <ActivityChart rows={rows} selected={selected} select={select} vi={vi} />
          </details>}
          </>}
        </> : selected ? <>
          <div className="wb-run-context"><Source run={selected} vi={vi} /><code>{selected.run_id}</code><span>{scenario(selected, vi)}</span><a className="wb-text-link" href={routeFor('record', selected.run_id, query)}>{vi ? 'Hồ sơ phiên' : 'Run record'}<ArrowRight size={14} aria-hidden="true" /></a></div>
          <Suspense fallback={<p role="status" className="wb-loading">{vi ? 'Đang tải phân hệ…' : 'Loading module…'}</p>}>
            {view === 'range' || view === 'scans' || view === 'findings' ? <EvidenceViews key={selected.run_id + ':' + reload} runId={selected.run_id} view={view} /> :
              <ArchiveTrace key={selected.run_id + ':' + reload} runId={selected.run_id} view={view} simulated={['fixture','demo','simulated'].includes(archiveOrigin(selected))} onOpenLogs={() => { window.location.hash = link('logs'); }} />}
          </Suspense>
        </> : !pending && !invalidId && !failure && <div className="wb-module-empty"><Layers3 size={27} aria-hidden="true" /><p>{vi ? 'Chọn một phiên có bản ghi để xem phân hệ này.' : 'Select a recorded run to inspect this module.'}</p><a className="wb-text-link" href={routeFor('overview', '', query)}>{vi ? 'Mở kho phiên' : 'Open run archive'}<ArrowRight size={15} aria-hidden="true" /></a></div>}
      </main>
    </div>
  </div>;
}
