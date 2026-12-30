// TypeScript · PBL6 Decision Co-Pilot & Tri-Mode Arena · React 18 · Vite 5
import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Bot, CheckCircle2, Cpu, GitCompare, Layers, MessageSquareText,
  Send, ShieldAlert, ShieldCheck, Sparkles, Terminal,
} from 'lucide-react';
import { apiClient } from '../api/client';
import {
  ask, askExploit, startSession, type Turn, type ExploitTurn,
} from '../api/assistant';
import type {
  ExecutionGraphResponse, FindingItem, ReviewVerdictRecord,
  RunHistoryItem, RunLogEntry,
} from '../api/types';
import { useLanguage } from '../i18n/LanguageContext';
import { displayTool, displayValue } from '../i18n/displayValue';
import { redactSecretString } from '../utils/redactSecrets';
import './DecisionCopilotPage.css';

interface DecisionCopilotPageProps {
  runId?: string;
  runs?: RunHistoryItem[];
  onSelectRun?: (runId: string) => void;
}

interface RankedCandidateRow {
  action_id: string;
  score: number;
  progress: number;
  ucb: number;
  repeat_count: number;
  failure_count: number;
  pruned: boolean;
}

interface RunBundle {
  detail: RunHistoryItem;
  execution: ExecutionGraphResponse | null;
  findings: FindingItem[];
  logs: RunLogEntry[];
}

function humanActionDescription(actionId: string | null | undefined, vi: boolean): string {
  const mapVi: Record<string, string> = {
    'ACTION-RECON-001': 'Kiểm tra trạng thái dịch vụ mục tiêu (Health & Reachability)',
    'ACTION-RECON-002': 'Thu thập bề mặt liên kết, biểu mẫu và tham số đầu vào (BFS Crawl)',
    'ACTION-SCAN-001': 'Phân tích thụ động bề mặt ứng dụng & nhận diện dấu hiệu tham số',
    'ACTION-SCAN-002': 'Chạy bộ quét container cô lập (OWASP ZAP / Nuclei)',
    'ACTION-SCAN-003': 'Đo chính sách bảo mật trang chủ bằng trình duyệt cô lập',
    'ACTION-WEB-001': 'Kiểm chứng vi sai lỗi tiêm truy vấn SQL (Differential SQLi Check)',
    'ACTION-WEB-002': 'Kiểm chứng phản chiếu mã kịch bản XSS (Safe Reflection Check)',
    'ACTION-WEB-003': 'Kiểm chứng vượt đường dẫn tệp (Safe Path Traversal Check)',
    'ACTION-WEB-004': 'Kiểm chứng chuyển hướng mở vượt allowlist (Open Redirect Check)',
    'ACTION-WEB-005': 'Kiểm chứng phân quyền đối tượng chéo phiên (Cross-Session IDOR)',
    'ACTION-LOGIC-001': 'Kiểm chứng bất thường nghiệp vụ giỏ hàng/giao dịch (Business Logic)',
    'ACTION-PROBE-001': 'Thăm dò tác động có ràng buộc kèm đối chứng Benign Control & Sentinel',
    'ACTION-END-001': 'Kết thúc sạch: Đã hoàn tất kiểm chứng các giả thuyết trên bề mặt',
    'ACTION-END-002': 'Dừng an toàn: Chạm trần ngân sách hoặc hoàn tất lượt thăm dò đơn',
    'ACTION-END-003': 'Dừng trung thực: Còn bề mặt chưa ngã ngũ hoặc lỗi nhà cung cấp mô hình',
  };
  const mapEn: Record<string, string> = {
    'ACTION-RECON-001': 'Target service health & reachability check',
    'ACTION-RECON-002': 'Observation-driven link, form & parameter discovery',
    'ACTION-SCAN-001': 'Passive surface analysis & candidate input tagging',
    'ACTION-SCAN-002': 'Isolated external container scanner (ZAP / Nuclei)',
    'ACTION-SCAN-003': 'Isolated browser page-posture header verification',
    'ACTION-WEB-001': 'Differential SQL injection verification',
    'ACTION-WEB-002': 'Bounded script reflection (XSS) verification',
    'ACTION-WEB-003': 'Bounded path traversal fixture verification',
    'ACTION-WEB-004': 'Allowlist-bypass open redirect verification',
    'ACTION-WEB-005': 'Cross-identity object authorization (IDOR) check',
    'ACTION-LOGIC-001': 'Bounded business-logic & transaction invariant check',
    'ACTION-PROBE-001': 'Bounded free-form impact probe with benign control & sentinel',
    'ACTION-END-001': 'Clean stop: All observed surface hypotheses evaluated',
    'ACTION-END-002': 'Bounded stop: Budget ceiling reached or single probe completed',
    'ACTION-END-003': 'Honest halt: Unresolved surface or model provider unavailable',
  };
  if (!actionId) return vi ? 'Chưa xác định hành động' : 'Unspecified action';
  return (vi ? mapVi[actionId] : mapEn[actionId]) || actionId;
}

function summarizeLogs(logs: RunLogEntry[]) {
  let observedModel: string | null = null;
  let promptTokens = 0;
  let completionTokens = 0;
  let retries = 0;
  let harnessCalls = 0;
  const rankingsByIter = new Map<number, { shortlist: string[]; ranking: RankedCandidateRow[] }>();
  const preconditionsByIter = new Map<number, { eligible: string[]; blockedCount: number }>();
  const proposalsByIter = new Map<number, Record<string, unknown>>();

  for (const entry of logs) {
    const payload = ((entry.details ?? (entry as unknown as { payload?: Record<string, unknown> }).payload) ?? {}) as Record<string, unknown>;
    const iter = typeof entry.iteration === 'number' ? entry.iteration : 0;
    if (entry.type === 'PLANNER_REQUEST_STARTED' && typeof payload.model === 'string' && payload.model !== 'none') {
      observedModel = payload.model;
    }
    if (entry.type === 'PLANNER_HARNESS_STARTED') {
      harnessCalls += 1;
    }
    if (entry.type === 'PLANNER_REQUEST_RETRIED') {
      retries += 1;
    }
    if (entry.type === 'PLANNER_RESPONSE_RECEIVED') {
      if (typeof payload.model === 'string' && payload.model !== 'none') observedModel = payload.model;
      const usage = (payload.token_usage ?? payload.usage) as Record<string, unknown> | undefined;
      if (usage && typeof usage === 'object') {
        const p = Number(usage.prompt_tokens ?? usage.input_tokens ?? 0);
        const c = Number(usage.completion_tokens ?? usage.output_tokens ?? 0);
        if (Number.isFinite(p) && p > 0) promptTokens += p;
        if (Number.isFinite(c) && c > 0) completionTokens += c;
      }
    }
    if (entry.type === 'PLANNER_ACTION_RANKING' && iter > 0) {
      const shortlist = Array.isArray(payload.shortlist)
        ? payload.shortlist.filter((x): x is string => typeof x === 'string')
        : [];
      const ranking = Array.isArray(payload.ranking)
        ? (payload.ranking as RankedCandidateRow[]).filter(r => r && typeof r.action_id === 'string')
        : [];
      rankingsByIter.set(iter, { shortlist, ranking });
    }
    if (entry.type === 'PLANNER_PRECONDITIONS_ASSESSED' && iter > 0) {
      const eligible = Array.isArray(payload.eligible)
        ? payload.eligible.filter((x): x is string => typeof x === 'string')
        : [];
      const blocked = payload.blocked && typeof payload.blocked === 'object'
        ? Object.keys(payload.blocked as object).length
        : 0;
      preconditionsByIter.set(iter, { eligible, blockedCount: blocked });
    }
    if (entry.type === 'PLANNER_PROPOSED' && iter > 0) {
      proposalsByIter.set(iter, payload);
    }
  }
  return {
    observedModel,
    promptTokens,
    completionTokens,
    retries,
    harnessCalls,
    rankingsByIter,
    preconditionsByIter,
    proposalsByIter,
  };
}

export const DecisionCopilotPage: React.FC<DecisionCopilotPageProps> = ({
  runId,
  runs: initialRuns = [],
  onSelectRun,
}) => {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const hashQuery = useMemo(() => {
    const raw = typeof window !== 'undefined' ? window.location.hash : '';
    const qIdx = raw.indexOf('?');
    return new URLSearchParams(qIdx >= 0 ? raw.slice(qIdx + 1) : '');
  }, [runId]);
  const [tab, setTab] = useState<'dissect' | 'arena'>(() =>
    hashQuery.get('tab') === 'arena' ? 'arena' : 'dissect'
  );
  const [archiveRuns, setArchiveRuns] = useState<RunHistoryItem[]>(initialRuns);
  const [activeRunId, setActiveRunId] = useState<string>(runId || hashQuery.get('run') || initialRuns[0]?.run_id || '');
  const [bundle, setBundle] = useState<RunBundle | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // Tri-Mode Arena state
  const [arenaIds, setArenaIds] = useState<{ rule: string; llm: string; hybrid: string }>(() => ({
    rule: hashQuery.get('rule') || '',
    llm: hashQuery.get('llm') || '',
    hybrid: hashQuery.get('hybrid') || '',
  }));
  const [arenaBundles, setArenaBundles] = useState<Record<string, RunBundle>>({});

  // Docked Chatbot state
  const [chatMode, setChatMode] = useState<'ask' | 'exploit'>('ask');
  const [chatInput, setChatInput] = useState('');
  const [askTurns, setAskTurns] = useState<Turn[]>([]);
  const [exploitTurns, setExploitTurns] = useState<ExploitTurn[]>([]);
  const [chatBusy, setChatBusy] = useState(false);
  const [chatErr, setChatErr] = useState<string | null>(null);
  const askSessionRef = useRef<string>('');
  const exploitSessionRef = useRef<string>('');

  useEffect(() => {
    if (runId && runId !== activeRunId) setActiveRunId(runId);
  }, [runId]);

  useEffect(() => {
    const controller = new AbortController();
    apiClient.getRunHistory({ limit: 80, verify_evidence: false }, controller.signal)
      .then(res => {
        if (controller.signal.aborted) return;
        const clean = (res.runs || []).filter(r => r?.run_id && r.scenario !== 'SHOPLAB-PAGE-POSTURE');
        setArchiveRuns(clean);
        if (!activeRunId && clean[0]) setActiveRunId(clean[0].run_id);
      })
      .catch(() => {});
    return () => controller.abort();
  }, []);

  // Auto-populate Tri-Mode Arena picks matching current target if empty
  useEffect(() => {
    if (!archiveRuns.length) return;
    const currentTarget = bundle?.detail.target_id || archiveRuns[0]?.target_id;
    const pickMode = (m: string) =>
      archiveRuns.find(r => r.target_id === currentTarget && (r.planner_requested || '').toUpperCase() === m)?.run_id
      || archiveRuns.find(r => (r.planner_requested || '').toUpperCase() === m || (r.planner_actual || '').toUpperCase() === m)?.run_id
      || '';
    setArenaIds(prev => ({
      rule: prev.rule || pickMode('RULE') || archiveRuns[0]?.run_id || '',
      llm: prev.llm || pickMode('LLM') || archiveRuns[1]?.run_id || archiveRuns[0]?.run_id || '',
      hybrid: prev.hybrid || pickMode('HYBRID') || archiveRuns[2]?.run_id || archiveRuns[0]?.run_id || '',
    }));
  }, [archiveRuns, bundle?.detail.target_id]);

  async function fetchRunBundle(targetRunId: string): Promise<RunBundle> {
    const [detail, execution, findingsRes, logsRes] = await Promise.all([
      apiClient.getRunDetail(targetRunId, { verify_evidence: true }),
      apiClient.getRunExecution(targetRunId).catch(() => null),
      apiClient.getRunFindings(targetRunId).catch(() => ({ run_id: targetRunId, findings_count: 0, items: [] })),
      apiClient.getRunLogs(targetRunId, { limit: 600 }).catch(() => ({ run_id: targetRunId, total_count: 0, items: [], logs: [] } as unknown as { logs?: RunLogEntry[]; items?: RunLogEntry[] })),
    ]);
    const rawLogs = ((logsRes as unknown as { logs?: RunLogEntry[]; items?: RunLogEntry[] }).logs
      || (logsRes as unknown as { items?: RunLogEntry[] }).items
      || []) as RunLogEntry[];
    return {
      detail,
      execution,
      findings: findingsRes.items || [],
      logs: rawLogs,
    };
  }

  useEffect(() => {
    if (!activeRunId) return;
    let alive = true;
    setLoading(true);
    setError(null);
    fetchRunBundle(activeRunId)
      .then(b => {
        if (!alive) return;
        setBundle(b);
        setArenaBundles(prev => ({ ...prev, [activeRunId]: b }));
      })
      .catch(e => {
        if (alive) setError(redactSecretString(e instanceof Error ? e.message : String(e)));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => { alive = false; };
  }, [activeRunId]);

  useEffect(() => {
    if (tab !== 'arena') return;
    const ids = [arenaIds.rule, arenaIds.llm, arenaIds.hybrid].filter(Boolean);
    for (const id of ids) {
      if (!arenaBundles[id]) {
        fetchRunBundle(id)
          .then(b => setArenaBundles(prev => ({ ...prev, [id]: b })))
          .catch(() => {});
      }
    }
  }, [tab, arenaIds.rule, arenaIds.llm, arenaIds.hybrid]);

  const logStats = useMemo(() => summarizeLogs(bundle?.logs || []), [bundle?.logs]);

  const reviewsByStep = useMemo(() => {
    const map = new Map<string, ReviewVerdictRecord>();
    for (const r of bundle?.execution?.reviews || []) {
      if (r.step_id) map.set(r.step_id, r);
    }
    return map;
  }, [bundle?.execution?.reviews]);

  const reqMode = (bundle?.detail.planner_requested || bundle?.execution?.mode || 'UNKNOWN').toUpperCase();
  const actMode = (bundle?.detail.planner_actual || reqMode).toUpperCase();
  const reportedModel = bundle?.detail.model && bundle.detail.model !== 'none' ? bundle.detail.model : null;
  const effectiveModel = reportedModel
    || logStats.observedModel
    || (logStats.harnessCalls > 0 ? (vi ? 'LLM qua Pydantic-AI Harness (report="none")' : 'LLM via Pydantic-AI Harness (report="none")') : null)
    || (reqMode === 'RULE' ? 'Deterministic Rule Engine' : 'none');
  const provenanceMismatch = Boolean(!reportedModel && (logStats.observedModel || logStats.harnessCalls > 0) && reqMode === 'HYBRID');

  const impactCount = (bundle?.findings || []).filter(f => f.classification === 'IMPACT_PROVEN').length;
  const verifiedCount = (bundle?.findings || []).filter(f => f.classification === 'VERIFIED_IN_LAB').length;

  async function sendChatQuestion(qText: string) {
    const question = qText.trim();
    if (!question || chatBusy) return;
    setChatErr(null);
    setChatBusy(true);
    setChatInput('');
    const controller = new AbortController();
    try {
      const contextualQuestion = activeRunId && !question.includes(activeRunId)
        ? `[Phiên ${activeRunId}] ${question}`
        : question;
      if (chatMode === 'ask') {
        if (!askSessionRef.current) {
          askSessionRef.current = await startSession(controller.signal);
        }
        const rep = await ask(askSessionRef.current, contextualQuestion, controller.signal);
        setAskTurns(prev => [...prev, { question, answer: rep.answer, citations: rep.citations }]);
      } else {
        const rep = await askExploit(exploitSessionRef.current || null, question, controller.signal, activeRunId || null);
        exploitSessionRef.current = rep.session_id;
        setExploitTurns(prev => [...prev, { question, answer: rep.answer, elapsed_ms: rep.elapsed_ms }]);
      }
    } catch (e) {
      setChatErr(vi
        ? `Không gọi được trợ lý (${e instanceof Error ? e.message : 'lỗi kết nối'}). Kiểm tra backend và LLM gateway.`
        : `Assistant request failed (${e instanceof Error ? e.message : 'network error'}).`);
    } finally {
      setChatBusy(false);
    }
  }

  const quickPrompts = vi
    ? [
        'Tóm tắt các phát hiện lỗ hổng và mã bằng chứng của phiên này.',
        'Vì sao kết luận cuối cùng được xếp loại IMPACT_PROVEN hay NEGATIVE?',
        'Safety Gate đã phê duyệt hoặc từ chối những hành động nào?',
      ]
    : [
        'Summarize the findings and verified evidence IDs of this run.',
        'Why was the final finding classified as IMPACT_PROVEN or NEGATIVE?',
        'Which proposals were permitted or denied by the Safety Gate?',
      ];

  const renderArenaColumnSummary = (id: string) => {
    const b = id ? arenaBundles[id] : undefined;
    if (!b) return null;
    const ls = summarizeLogs(b.logs);
    const steps = b.execution?.steps || [];
    const lats = steps.map(s => s.decision?.latency_ms ?? s.duration_ms).filter((v): v is number => typeof v === 'number' && v > 0);
    const avgLat = lats.length ? Math.round(lats.reduce((a, c) => a + c, 0) / lats.length) : 0;
    const imp = b.findings.filter(f => f.classification === 'IMPACT_PROVEN').length;
    const ver = b.findings.filter(f => f.classification === 'VERIFIED_IN_LAB').length;
    const neg = b.findings.filter(f => f.classification === 'NEGATIVE').length;
    const resolvedModel = (b.detail.model && b.detail.model !== 'none' ? b.detail.model : ls.observedModel)
      || (ls.harnessCalls > 0 ? (vi ? 'LLM qua Harness (report="none")' : 'LLM via Harness (report="none")') : 'rule_engine');
    return {
      runId: b.detail.run_id,
      target: b.detail.target_id,
      reqMode: (b.detail.planner_requested || '—').toUpperCase(),
      actMode: (b.detail.planner_actual || '—').toUpperCase(),
      model: resolvedModel,
      state: b.detail.state,
      stopReason: b.detail.stop_reason || '—',
      decisions: b.detail.proposals ?? steps.length ?? 0,
      dispatches: b.detail.network_dispatches ?? 0,
      denials: b.detail.denials ?? 0,
      avgLatencyMs: avgLat,
      totalTokens: ls.promptTokens + ls.completionTokens,
      harnessCalls: ls.harnessCalls,
      retries: ls.retries,
      impactProven: imp,
      verifiedLab: ver,
      negativeCount: neg,
    };
  };

  const colRule = renderArenaColumnSummary(arenaIds.rule);
  const colLlm = renderArenaColumnSummary(arenaIds.llm);
  const colHybrid = renderArenaColumnSummary(arenaIds.hybrid);
  const arenaCols = [
    { key: 'RULE', label: vi ? '1. RULE (Luật tất định)' : '1. RULE (Deterministic)', color: '#64748b', data: colRule },
    { key: 'LLM', label: vi ? '2. Pure LLM (Tự chọn toàn phần)' : '2. Pure LLM (Full Menu)', color: '#7c3aed', data: colLlm },
    { key: 'HYBRID', label: vi ? '3. HYBRID (Shortlist Xếp hạng + LLM)' : '3. HYBRID (Ranked Shortlist + LLM)', color: '#059669', data: colHybrid },
  ];

  return (
    <div className="cp-root" data-testid="decision-copilot-page">
      {/* Top Toolbar */}
      <div className="cp-toolbar">
        <div className="cp-tabs" role="tablist" aria-label={vi ? 'Chế độ phân tích' : 'Analysis view'}>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'dissect'}
            onClick={() => setTab('dissect')}
          >
            <Sparkles size={15} aria-hidden="true" />
            <span>{vi ? 'Giải phẫu Quyết định & Kiến trúc' : 'Decision & Architecture Anatomy'}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'arena'}
            onClick={() => setTab('arena')}
          >
            <GitCompare size={15} aria-hidden="true" />
            <span>{vi ? 'Đối sánh 3 chế độ: RULE vs LLM vs HYBRID' : 'Tri-Mode Arena: RULE vs LLM vs HYBRID'}</span>
          </button>
        </div>

        {tab === 'dissect' && (
          <label className="wb-select-label">
            <span>{vi ? 'Phiên đang mổ xẻ:' : 'Inspecting run:'}</span>
            <select
              aria-label={vi ? 'Chọn phiên để giải phẫu' : 'Select run to dissect'}
              value={activeRunId}
              onChange={e => {
                setActiveRunId(e.target.value);
                onSelectRun?.(e.target.value);
              }}
            >
              {activeRunId && !archiveRuns.some(r => r.run_id === activeRunId) && (
                <option value={activeRunId}>{activeRunId}</option>
              )}
              {archiveRuns.map(r => (
                <option key={r.run_id} value={r.run_id}>
                  {r.run_id} · {r.target_id} · {(r.planner_requested || r.planner_actual || 'RUN').toUpperCase()}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      {error && <div role="alert" className="cp-alert-note">{error}</div>}
      {loading && <p role="status" className="wb-loading">{vi ? 'Đang dựng mô hình giải phẫu phiên…' : 'Loading run decision anatomy…'}</p>}

      {tab === 'dissect' && bundle && (
        <>
          {/* 4-Stage Architecture Pipeline Banner (Model -> Harness -> Kernel/Gate -> Target/Review) */}
          <section className="cp-arch-grid" aria-label={vi ? 'Kiến trúc 4 tầng của phiên' : 'Four-tier run architecture'}>
            <article className="cp-arch-card">
              <div className="cp-arch-head">
                <span className="cp-arch-step">1 · MODEL LAYER</span>
                <Cpu size={16} aria-hidden="true" />
              </div>
              <h3 className="cp-arch-title">{vi ? 'Mô hình Suy luận' : 'Inference Model'}</h3>
              <dl className="cp-arch-kv">
                <div><dt>{vi ? 'Model thực thi' : 'Executed model'}</dt><dd>{redactSecretString(effectiveModel)}</dd></div>
                <div><dt>{vi ? 'Tổng token' : 'Metered tokens'}</dt><dd>{logStats.promptTokens + logStats.completionTokens > 0 ? `${(logStats.promptTokens + logStats.completionTokens).toLocaleString()} tok` : (reqMode === 'RULE' ? '0 (Không gọi LLM)' : 'Qua Adapter')}</dd></div>
                <div><dt>{vi ? 'Thử lại JSON' : 'Schema retries'}</dt><dd>{logStats.retries}</dd></div>
              </dl>
            </article>

            <article className="cp-arch-card is-harness">
              <div className="cp-arch-head">
                <span className="cp-arch-step">2 · HARNESS & PLANNER</span>
                <Layers size={16} aria-hidden="true" />
              </div>
              <h3 className="cp-arch-title">{vi ? 'Điều phối & Hoạch định' : 'Harness & Planner'}</h3>
              <dl className="cp-arch-kv">
                <div><dt>{vi ? 'Yêu cầu / Thực tế' : 'Requested / Actual'}</dt><dd>{reqMode} → {actMode}</dd></div>
                <div><dt>{vi ? 'Tuyến tích hợp' : 'Integration path'}</dt><dd>{logStats.harnessCalls > 0 ? 'Pydantic-AI Harness' : reqMode === 'RULE' ? 'Rule State Machine' : 'Direct JSON Schema'}</dd></div>
                <div><dt>{vi ? 'Số lượt quyết định' : 'Decision turns'}</dt><dd>{bundle.detail.proposals ?? bundle.execution?.steps.length ?? 0}</dd></div>
              </dl>
            </article>

            <article className="cp-arch-card is-kernel">
              <div className="cp-arch-head">
                <span className="cp-arch-step">3 · SESSION KERNEL & GATE</span>
                <ShieldCheck size={16} aria-hidden="true" />
              </div>
              <h3 className="cp-arch-title">{vi ? 'Nhân Phiên & Cổng An Toàn' : 'Session Kernel & Safety Gate'}</h3>
              <dl className="cp-arch-kv">
                <div><dt>{vi ? 'Phê duyệt / Từ chối' : 'Permitted / Denied'}</dt><dd>{bundle.detail.permits ?? 0} / {bundle.detail.denials ?? 0}</dd></div>
                <div><dt>{vi ? 'Gói tin qua Gate' : 'Gate dispatches'}</dt><dd>{bundle.detail.network_dispatches ?? 0}</dd></div>
                <div><dt>{vi ? 'Toàn vẹn SHA-256' : 'Evidence integrity'}</dt><dd>{bundle.detail.verified_evidence_count ?? 0}/{bundle.detail.evidence_count ?? 0}</dd></div>
              </dl>
            </article>

            <article className="cp-arch-card is-target">
              <div className="cp-arch-head">
                <span className="cp-arch-step">4 · CYBER RANGE & LATTICE</span>
                <ShieldAlert size={16} aria-hidden="true" />
              </div>
              <h3 className="cp-arch-title">{vi ? 'Mục tiêu & Thẩm định' : 'Target & Review Lattice'}</h3>
              <dl className="cp-arch-kv">
                <div><dt>{vi ? 'Mục tiêu Lab' : 'Target lab'}</dt><dd>{bundle.detail.target_id}</dd></div>
                <div><dt>{vi ? 'Kết quả thẩm định' : 'Proven findings'}</dt><dd>{impactCount > 0 ? `${impactCount} IMPACT_PROVEN` : verifiedCount > 0 ? `${verifiedCount} VERIFIED` : `${bundle.findings.length} ghi nhận`}</dd></div>
                <div><dt>{vi ? 'Lý do dừng' : 'Stop reason'}</dt><dd>{displayValue(bundle.detail.stop_reason || bundle.detail.state, lang)}</dd></div>
              </dl>
            </article>
          </section>

          {provenanceMismatch && (
            <div className="cp-alert-note" role="note">
              <strong>{vi ? 'Phát hiện kiểm toán nguồn gốc (Provenance Audit): ' : 'Provenance Audit Note: '}</strong>
              {vi
                ? `Phiên chạy ở chế độ HYBRID. Nhật ký sự kiện xác nhận lời gọi LLM (${logStats.observedModel ? `mô hình "${logStats.observedModel}"` : 'qua Pydantic-AI Harness'}), nhưng trường model ở cấp báo cáo tóm tắt ghi "none" do nhánh đối chiếu actual_mode == "LLM" trong ObservedStatePlanner._build_result.`
                : `Run executed in HYBRID mode. Event logs confirm LLM invocation (${logStats.observedModel ? `model "${logStats.observedModel}"` : 'via Pydantic-AI Harness'}), whereas summary report recorded "none" due to actual_mode == "LLM" check in ObservedStatePlanner._build_result.`}
            </div>
          )}

          {/* Main 2-Column Workspace: Turn-by-Turn Cards + Docked Co-Pilot Chat */}
          <div className="cp-workspace">
            <section className="cp-turns" aria-label={vi ? 'Diễn tiến quyết định từng lượt' : 'Turn-by-turn decision anatomy'}>
              {(bundle.execution?.steps || []).length === 0 ? (
                <div className="cp-turn-card" style={{ padding: 18 }}>
                  <p style={{ margin: 0 }}>
                    {vi
                      ? 'Phiên này không có bước lập kế hoạch cấp lượt (thuộc phạm vi workflow cố định hoặc dừng ở preflight).'
                      : 'This run contains no turn-level planner steps (fixed workflow scope or preflight stop).'}
                  </p>
                </div>
              ) : (
                (bundle.execution?.steps || []).map(step => {
                  const iter = step.iteration;
                  const rankInfo = logStats.rankingsByIter.get(iter);
                  const precondInfo = logStats.preconditionsByIter.get(iter);
                  const propPayload = logStats.proposalsByIter.get(iter) || {};
                  const review = reviewsByStep.get(step.step_id);
                  const safetyOk = !step.safety_decision || /PERMIT|APPROV|ALLOW/i.test(step.safety_decision);
                  const args = (propPayload.arguments ?? (propPayload.proposal as Record<string, unknown> | undefined)?.arguments) as Record<string, unknown> | undefined;
                  const payloadPreview = typeof args?.payload === 'string' ? redactSecretString(args.payload) : null;
                  const maxScore = Math.max(0.01, ...(rankInfo?.ranking || []).map(r => Math.max(0, r.score)));

                  return (
                    <article key={step.step_id} className="cp-turn-card">
                      <header className="cp-turn-header">
                        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
                          <span className="cp-turn-badge">{vi ? `Lượt ${iter}` : `Turn ${iter}`}</span>
                          <strong>{humanActionDescription(step.action_id, vi)}</strong>
                          <code>{step.action_id}</code>
                        </div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 6 }}>
                          <span className="cp-pill cp-pill-mode">{step.decision?.decision_origin || actMode}</span>
                          <span className={`cp-pill ${safetyOk ? 'cp-pill-ok' : 'cp-pill-bad'}`}>
                            {safetyOk ? (vi ? 'Gate: CHO PHÉP' : 'Gate: PERMITTED') : (vi ? 'Gate: TỪ CHỐI' : 'Gate: DENIED')}
                          </span>
                          {step.duration_ms != null && <span className="cp-pill">{step.duration_ms} ms</span>}
                        </div>
                      </header>

                      <div className="cp-turn-stages">
                        {/* Box 1: Belief State & Preconditions */}
                        <div className="cp-stage-box">
                          <h4>{vi ? '1. Trạng thái Niềm tin & Tiền điều kiện' : '1. Belief State & Preconditions'}</h4>
                          <p>
                            {precondInfo
                              ? (vi
                                  ? `Đủ điều kiện mở ${precondInfo.eligible.length} hành động; khóa ${precondInfo.blockedCount} hành động chưa thỏa tiền điều kiện quan sát.`
                                  : `${precondInfo.eligible.length} actions eligible; ${precondInfo.blockedCount} actions blocked by unmet catalog preconditions.`)
                              : (vi ? 'Tác tử chỉ đọc các dữ kiện đã quan sát (Zero-Knowledge Fog-of-War).' : 'Planner reads strictly observed facts under Fog-of-War.')}
                          </p>
                          {(step.resource_ref || step.parameter_name) && (
                            <p>
                              <strong>{vi ? 'Bề mặt mục tiêu: ' : 'Target surface: '}</strong>
                              <code>{step.resource_ref || '/'}</code>
                              {step.parameter_name ? <> · param <code>{step.parameter_name}</code></> : null}
                            </p>
                          )}
                          {step.hypothesis_id && (
                            <p><strong>{vi ? 'Giả thuyết: ' : 'Hypothesis: '}</strong><code>{step.hypothesis_id}</code></p>
                          )}
                        </div>

                        {/* Box 2: Symbolic + UCB Ranking & Planner Proposal */}
                        <div className="cp-stage-box">
                          <h4>{vi ? '2. Xếp hạng (Symbolic + UCB) & Đề xuất' : '2. Symbolic+UCB Ranking & Proposal'}</h4>
                          <p style={{ maxHeight: 74, overflowY: 'auto', paddingRight: 4 }}>
                            <strong>{vi ? 'Lý do chọn: ' : 'Rationale: '}</strong>
                            {step.decision?.llm_rationale || displayValue(step.decision?.reason_code || '—', lang)}
                          </p>
                          {payloadPreview && (
                            <p>
                              <strong>Payload (≤512B): </strong>
                              <code>{payloadPreview}</code>
                            </p>
                          )}
                          {rankInfo && rankInfo.ranking.length > 0 && (
                            <div className="cp-rank-list" aria-label={vi ? 'Điểm xếp hạng hành động' : 'Action ranking scores'}>
                              {rankInfo.ranking.slice(0, 4).map(r => {
                                const inShortlist = rankInfo.shortlist.includes(r.action_id);
                                const isChosen = r.action_id === step.action_id;
                                const pct = Math.min(100, Math.max(8, Math.round((Math.max(0, r.score) / maxScore) * 100)));
                                return (
                                  <div key={r.action_id} className="cp-rank-row">
                                    <span title={r.action_id}>
                                      {isChosen ? '★ ' : inShortlist ? '● ' : '○ '}
                                      {r.action_id.replace('ACTION-', '')}
                                    </span>
                                    <div className="cp-rank-track">
                                      <div
                                        className={`cp-rank-fill ${isChosen ? 'is-chosen' : inShortlist ? 'is-shortlist' : ''}`}
                                        style={{ width: `${pct}%` }}
                                      />
                                    </div>
                                    <span>{r.score.toFixed(2)}</span>
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>

                        {/* Box 3: Safety Gate & Session Kernel */}
                        <div className="cp-stage-box">
                          <h4>{vi ? '3. Kiểm soát Kernel & Cổng An Toàn' : '3. Session Kernel & Safety Gate'}</h4>
                          <p>
                            {safetyOk
                              ? (vi
                                  ? 'Đã xác thực allowlist mục tiêu, hành động, bao thư payload và ngân sách trước khi gửi qua cổng.'
                                  : 'Validated target/action allowlist, payload envelope, and request budget prior to dispatch.')
                              : (vi
                                  ? `Đã chặn đứng trước khi gửi mạng: ${displayValue(step.safety_reason || 'DENIED', lang)}`
                                  : `Blocked prior to network dispatch: ${displayValue(step.safety_reason || 'DENIED', lang)}`)}
                          </p>
                          {step.tool_call_ids.length > 0 && (
                            <p>
                              <strong>Executor: </strong>
                              <span>{displayTool(step.title || step.action_id || '', lang)}</span>
                            </p>
                          )}
                        </div>

                        {/* Box 4: Execution Outcome & Deterministic Review Lattice */}
                        <div className="cp-stage-box">
                          <h4>{vi ? '4. Kết quả & Thẩm định Đối chứng' : '4. Outcome & Deterministic Review'}</h4>
                          {review ? (
                            <>
                              <p>
                                <strong>Review Lattice ({review.rule_id}): </strong>
                                <code>{review.executor_claim}</code> →{' '}
                                <span className={`cp-pill ${review.reviewer_verdict === 'IMPACT_PROVEN' || review.reviewer_verdict === 'VERIFIED_IN_LAB' ? 'cp-pill-ok' : 'cp-pill-warn'}`}>
                                  {review.reviewer_verdict}
                                </span>
                              </p>
                              <div className="cp-guard-checks">
                                {Object.entries(review.guard_inputs || {}).map(([gk, gv]) => (
                                  <span key={gk} className={`cp-pill ${gv === true ? 'cp-pill-ok' : gv === false ? 'cp-pill-bad' : ''}`}>
                                    {gk}: {String(gv)}
                                  </span>
                                ))}
                              </div>
                            </>
                          ) : (
                            <p>
                              <strong>{vi ? 'Trạng thái bước: ' : 'Step outcome: '}</strong>
                              <span>{displayValue(step.outcome || step.state, lang)}</span>
                            </p>
                          )}
                          {(step.finding_ids.length > 0 || step.evidence_ids.length > 0) && (
                            <div className="cp-guard-checks">
                              {step.finding_ids.map(fid => (
                                <span key={fid} className="cp-pill cp-pill-ok">{fid}</span>
                              ))}
                              {step.evidence_ids.slice(0, 3).map(eid => (
                                <span key={eid} className="cp-pill">{eid}</span>
                              ))}
                            </div>
                          )}
                        </div>
                      </div>
                    </article>
                  );
                })
              )}
            </section>

            {/* Right Column: Docked Interactive Chatbot Co-Pilot */}
            <aside className="cp-chat-panel" aria-label={vi ? 'Trợ lý Chatbot phân tích phiên' : 'Run analysis Chatbot Co-Pilot'}>
              <div className="cp-chat-head">
                <h3>
                  <Bot size={18} aria-hidden="true" />
                  <span>{vi ? 'Chatbot Trợ lý Phiên' : 'Run Co-Pilot Chatbot'}</span>
                </h3>
                <div className="cp-tabs" role="group" aria-label={vi ? 'Chế độ Chatbot' : 'Chat mode'}>
                  <button
                    type="button"
                    aria-selected={chatMode === 'ask'}
                    onClick={() => setChatMode('ask')}
                  >
                    <MessageSquareText size={13} aria-hidden="true" />
                    <span>{vi ? 'Hỏi bằng chứng' : 'Evidence Q&A'}</span>
                  </button>
                  <button
                    type="button"
                    aria-selected={chatMode === 'exploit'}
                    onClick={() => setChatMode('exploit')}
                  >
                    <Terminal size={13} aria-hidden="true" />
                    <span>{vi ? 'Khai thác PoC' : 'PoC Agent'}</span>
                  </button>
                </div>
              </div>

              <div className="cp-chat-prompts">
                {quickPrompts.map(qp => (
                  <button
                    key={qp}
                    type="button"
                    className="cp-prompt-chip"
                    disabled={chatBusy}
                    onClick={() => void sendChatQuestion(qp)}
                  >
                    {qp}
                  </button>
                ))}
              </div>

              <div className="cp-chat-log" role="log" aria-live="polite">
                {(chatMode === 'ask' ? askTurns.length === 0 : exploitTurns.length === 0) && !chatBusy && (
                  <div className="cp-msg-bot">
                    {chatMode === 'ask'
                      ? (vi
                          ? `Đang gắn với hồ sơ ${activeRunId || 'hiện tại'}. Trợ lý chỉ đọc bằng chứng đã lưu (chế độ ANALYST), trả lời kèm mã trích dẫn FIND-... / EV-... và từ chối suy diễn ngoài hồ sơ.`
                          : `Bound to run ${activeRunId || 'current'}. Read-only ANALYST mode answers strictly with verified FIND-... / EV-... citations.`)
                      : (vi
                          ? 'Chế độ Khai thác gửi ngữ cảnh lỗ hổng đã chứng minh sang OpenCode agent trong thư mục scratch cô lập để kiểm chứng PoC.'
                          : 'PoC Agent forwards verified finding context to an isolated scratch OpenCode session.')}
                  </div>
                )}

                {chatMode === 'ask'
                  ? askTurns.map((t, idx) => (
                      <React.Fragment key={idx}>
                        <div className="cp-msg-user">{t.question}</div>
                        <div className="cp-msg-bot">
                          {t.answer}
                          {t.citations.length > 0 && (
                            <div className="cp-citations">
                              {t.citations.map(cid => (
                                <span key={cid} className="cp-pill cp-pill-ok"><CheckCircle2 size={11} />{cid}</span>
                              ))}
                            </div>
                          )}
                        </div>
                      </React.Fragment>
                    ))
                  : exploitTurns.map((t, idx) => (
                      <React.Fragment key={idx}>
                        <div className="cp-msg-user">{t.question}</div>
                        <div className="cp-msg-bot">
                          {t.answer}
                          <div className="cp-citations">
                            <span className="cp-pill">{(t.elapsed_ms / 1000).toFixed(1)}s</span>
                          </div>
                        </div>
                      </React.Fragment>
                    ))}

                {chatBusy && (
                  <div className="cp-msg-bot">{vi ? 'Đang truy vấn bằng chứng & tổng hợp câu trả lời…' : 'Inspecting evidence & generating reply…'}</div>
                )}
                {chatErr && <div role="alert" className="cp-alert-note">{chatErr}</div>}
              </div>

              <form
                className="cp-chat-form"
                onSubmit={e => {
                  e.preventDefault();
                  void sendChatQuestion(chatInput);
                }}
              >
                <input
                  type="text"
                  value={chatInput}
                  disabled={chatBusy}
                  onChange={e => setChatInput(e.target.value)}
                  placeholder={vi ? 'Đặt câu hỏi về quyết định, Safety Gate hoặc bằng chứng…' : 'Ask about decisions, Safety Gate, or evidence…'}
                  aria-label={vi ? 'Câu hỏi gửi trợ lý' : 'Question for assistant'}
                />
                <button type="submit" disabled={chatBusy || !chatInput.trim()}>
                  <Send size={14} aria-hidden="true" />
                  <span>{vi ? 'Gửi' : 'Send'}</span>
                </button>
              </form>
            </aside>
          </div>
        </>
      )}

      {/* Sub-Tab 2: Tri-Mode Comparative Arena (RULE vs LLM vs HYBRID) */}
      {tab === 'arena' && (
        <div className="cp-arena">
          <div className="cp-arena-pickers">
            {([
              ['rule', vi ? 'Cột 1 · Phiên RULE (Luật tất định)' : 'Column 1 · RULE Baseline'],
              ['llm', vi ? 'Cột 2 · Phiên Pure LLM (Tự chọn toàn phần)' : 'Column 2 · Pure LLM Planner'],
              ['hybrid', vi ? 'Cột 3 · Phiên HYBRID (Rule Shortlist + LLM)' : 'Column 3 · HYBRID Fusion'],
            ] as const).map(([slot, label]) => (
              <div key={slot} className="cp-picker-card">
                <label htmlFor={`arena-pick-${slot}`}>{label}</label>
                <select
                  id={`arena-pick-${slot}`}
                  value={arenaIds[slot]}
                  onChange={e => setArenaIds(prev => ({ ...prev, [slot]: e.target.value }))}
                >
                  <option value="">{vi ? '— Chọn phiên —' : '— Select run —'}</option>
                  {archiveRuns.map(r => (
                    <option key={`${slot}-${r.run_id}`} value={r.run_id}>
                      {r.run_id.slice(0, 17)}… · {r.target_id} · {(r.planner_requested || r.planner_actual || '?').toUpperCase()}
                    </option>
                  ))}
                </select>
              </div>
            ))}
          </div>

          {/* Visual Grouped Metric Bars */}
          <div className="cp-bars-grid">
            {[
              {
                title: vi ? 'Phát hiện đã chứng minh tác động (IMPACT_PROVEN ↑)' : 'Proven Impact Findings (IMPACT_PROVEN ↑)',
                getValue: (d: ReturnType<typeof renderArenaColumnSummary>) => d?.impactProven ?? 0,
                fmt: (v: number) => `${v}`,
              },
              {
                title: vi ? 'Số yêu cầu mạng gửi qua Safety Gate (Dispatches)' : 'Safety Gate Network Dispatches',
                getValue: (d: ReturnType<typeof renderArenaColumnSummary>) => d?.dispatches ?? 0,
                fmt: (v: number) => `${v} req`,
              },
              {
                title: vi ? 'Độ trễ trung bình mỗi lượt quyết định (ms ↓)' : 'Mean Decision Latency per Turn (ms ↓)',
                getValue: (d: ReturnType<typeof renderArenaColumnSummary>) => d?.avgLatencyMs ?? 0,
                fmt: (v: number) => `${v} ms`,
              },
            ].map((metric, mIdx) => {
              const vals = arenaCols.map(c => metric.getValue(c.data));
              const maxV = Math.max(1, ...vals);
              return (
                <div key={mIdx} className="cp-metric-card">
                  <h4>{metric.title}</h4>
                  <div className="cp-metric-bars">
                    {arenaCols.map(c => {
                      const val = metric.getValue(c.data);
                      const w = Math.min(100, Math.max(val > 0 ? 8 : 0, Math.round((val / maxV) * 100)));
                      return (
                        <div key={c.key} className="cp-mbar-row">
                          <span>{c.key}</span>
                          <div className="cp-mbar-track">
                            <div className="cp-mbar-fill" style={{ width: `${w}%`, background: c.color }} />
                          </div>
                          <span style={{ textAlign: 'right' }}>{c.data ? metric.fmt(val) : '—'}</span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>

          {/* 3-Column Detailed Comparison Matrix */}
          <div className="cp-compare-table-wrap">
            <table className="cp-compare-table">
              <thead>
                <tr>
                  <th>{vi ? 'Tiêu chí đối sánh' : 'Comparison Dimension'}</th>
                  {arenaCols.map(c => <th key={c.key}>{c.label}</th>)}
                </tr>
              </thead>
              <tbody>
                <tr>
                  <th>{vi ? 'Mã phiên (Run ID)' : 'Run ID'}</th>
                  {arenaCols.map(c => <td key={c.key}><code>{c.data?.runId || '—'}</code></td>)}
                </tr>
                <tr>
                  <th>{vi ? 'Mục tiêu kiểm thử' : 'Target Lab'}</th>
                  {arenaCols.map(c => <td key={c.key}><strong>{c.data?.target || '—'}</strong></td>)}
                </tr>
                <tr>
                  <th>{vi ? 'Chế độ yêu cầu → thực thi' : 'Requested → Actual Mode'}</th>
                  {arenaCols.map(c => <td key={c.key}><span className="cp-pill cp-pill-mode">{c.data ? `${c.data.reqMode} → ${c.data.actMode}` : '—'}</span></td>)}
                </tr>
                <tr>
                  <th>{vi ? 'Nguồn mô hình thực tế' : 'Executed Model'}</th>
                  {arenaCols.map(c => <td key={c.key}><code>{c.data ? redactSecretString(c.data.model) : '—'}</code></td>)}
                </tr>
                <tr>
                  <th>{vi ? 'Trạng thái & Lý do dừng' : 'State & Stop Reason'}</th>
                  {arenaCols.map(c => <td key={c.key}>{c.data ? `${c.data.state} (${displayValue(c.data.stopReason, lang)})` : '—'}</td>)}
                </tr>
                <tr>
                  <th>{vi ? 'Số lượt quyết định / Bị Gate chặn' : 'Decisions / Gate Denials'}</th>
                  {arenaCols.map(c => <td key={c.key}>{c.data ? `${c.data.decisions} lượt / ${c.data.denials} từ chối` : '—'}</td>)}
                </tr>
                <tr>
                  <th>{vi ? 'Token tiêu thụ & Lần thử lại JSON' : 'Total Tokens & Schema Retries'}</th>
                  {arenaCols.map(c => (
                    <td key={c.key}>
                      {c.data
                        ? `${c.data.totalTokens > 0 ? `${c.data.totalTokens.toLocaleString()} tok` : (c.data.harnessCalls > 0 ? (vi ? 'Qua Harness' : 'Via Harness') : '0 tok')} · ${c.data.retries} retry`
                        : '—'}
                    </td>
                  ))}
                </tr>
                <tr>
                  <th>{vi ? 'Kết quả thẩm định lỗ hổng' : 'Verified Security Findings'}</th>
                  {arenaCols.map(c => (
                    <td key={c.key}>
                      {c.data ? (
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
                          <span className={`cp-pill ${c.data.impactProven > 0 ? 'cp-pill-ok' : ''}`}>
                            IMPACT_PROVEN: {c.data.impactProven}
                          </span>
                          <span className="cp-pill">VERIFIED: {c.data.verifiedLab}</span>
                          <span className="cp-pill">NEGATIVE: {c.data.negativeCount}</span>
                        </div>
                      ) : '—'}
                    </td>
                  ))}
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

export default DecisionCopilotPage;
