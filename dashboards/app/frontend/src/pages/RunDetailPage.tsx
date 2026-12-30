import React, { useState, useEffect, useRef } from 'react';
import {
  Play,
  Pause,
  RotateCcw,
  SkipBack,
  SkipForward,
  ArrowLeft,
  Lock,
} from 'lucide-react';
import { apiClient } from '../api/client';
import { archiveIndex, archiveReceipt, matchesPlan } from '../api/archivedEvidence';
import { recordedValue } from '../api/recordedValue';
import type {
  EvidenceItem,
  RunHistoryItem,
  TimelineEventItem,
} from '../api/types';
import { useLanguage } from '../i18n/LanguageContext';
import { historyLabel } from '../i18n/historyLabels';
import { displayTool, displayValue } from '../i18n/displayValue';
import { CoveragePanel } from '../components/coverage/CoveragePanel';
import { ExecutionCockpit } from '../components/cockpit/ExecutionCockpit';
import { ExecutionCanvas } from '../components/cockpit/ExecutionCanvas';
import { useExecutionStore } from '../hooks/useExecutionStore';
import { redactDisplaySecrets, redactSecretString } from '../utils/redactSecrets';
import { useRecordedReplay } from '../components/cockpit/useRecordedReplay';
import { useUrlSelection } from '../components/cockpit/useUrlSelection';
import { selectFilteredLogs } from '../store/runExecutionModel';
import { updateWorkbenchUrl } from '../utils/urlState';

interface RunDetailPageProps {
  runId: string;
  onBack: () => void;
  readOnlyArchive?: boolean;
}

const PIPELINE_STEPS = [
  'PREFLIGHT',
  'RANGE',
  'OBSERVE',
  'STATE',
  'PLAN',
  'SAFETY',
  'EXECUTE',
  'EVIDENCE',
  'VERIFY',
  'COMPLETE',
];

const displayedVerification = (event: TimelineEventItem) => {
  const classification = String(event.payload.classification ?? 'INCONCLUSIVE');
  const input = String(event.payload.parameter_name ?? '').toLowerCase();
  const fileLike = ['file', 'path', 'template', 'document', 'download', 'folder', 'dir', 'include']
    .some(name => input.includes(name));
  return classification === 'VERIFIED_IN_LAB' && event.payload.family === 'PATH_TRAVERSAL' && !fileLike
    ? 'INCONCLUSIVE'
    : classification;
};

const recordedIdentifier = (value: unknown): string | null =>
  typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$/.test(value)
    ? redactSecretString(value) : null;

const recordedResource = (value: unknown): string =>
  typeof value === 'string' && value.length <= 2048 && !/[<>\u0000-\u001f]/.test(value)
    ? redactSecretString(value) : '';

const eventReferences = (event: TimelineEventItem): string[] => {
  const values = [event.payload.evidence_id, event.payload.result_evidence_id,
    ...(Array.isArray(event.payload.evidence_refs) ? event.payload.evidence_refs : [])];
  return [...new Set(values.map(recordedIdentifier).filter((value): value is string => value !== null))];
};

const missing = 'NOT_RECORDED';

type Receipt = ReturnType<typeof archiveReceipt>;

function ArchiveReceipt({ item, items, vi, select, receipt }: {
  item: EvidenceItem; items: EvidenceItem[]; vi: boolean; select: (id: string) => void;
  receipt: Receipt | null | undefined;
}) {
  if (receipt === undefined) return <p role="status">{vi ? 'Đang đọc bản ghi…' : 'Loading record…'}</p>;
  if (!receipt) return <p role="alert" className="text-amber-300">{vi
    ? 'Không đọc được hoặc không khớp nguồn. Đã ẩn nội dung.' : 'Unavailable or mismatched source. Content hidden.'}</p>;
  const plan = item.artifact_type === 'plan_version';
  return <div className="space-y-2 min-w-0 [overflow-wrap:anywhere]" aria-live="polite">
    <div className="flex flex-wrap items-center gap-2">
      <strong>{item.artifact_type}</strong><code>{item.evidence_id}</code>
      <span className="text-slate-400">{receipt.source ?? missing} · {item.created_at_utc}</span>
    </div>
    {(plan || item.artifact_type === 'decision') && <>
      <p>{vi ? 'Mục tiêu' : 'Objective'}: <code>{receipt.objective ?? missing}</code></p>
      <p>{vi ? 'Kế hoạch' : 'Plan'}: <code>{receipt.planId ?? missing}</code> · {vi ? 'Phiên bản' : 'Version'}: {receipt.version ?? missing}</p>
    </>}
    {plan && <>
      <p>{vi ? 'Kế hoạch trước' : 'Supersedes'}: <code>{receipt.supersedes ?? missing}</code></p>
      <h4 className="font-semibold">{vi ? 'Mục tiêu con' : 'Subgoals'} · {vi ? 'Lượt' : 'Turn'} {receipt.iteration ?? missing}</h4>
      {!receipt.goals.length && <p>{missing}</p>}
      {receipt.goals.map((goal, index) => <div key={index} className="border-l-2 border-slate-600 pl-3">
        <p><code>{goal.id ?? missing}</code> · {goal.statement ?? missing}</p>
        <p className="text-slate-400">{vi ? 'Bước liên kết' : 'Linked steps'}: {goal.steps ?? missing} · {vi ? 'Trạng thái' : 'Status'}: {goal.status ?? missing}</p>
      </div>)}
    </>}
    {item.artifact_type === 'decision' && <>
      <p>{vi ? 'Quyết định' : 'Decision'}: {receipt.verdict ?? missing} · {vi ? 'Nguồn phản hồi' : 'Provider kind'}: {receipt.provider ?? missing}</p>
      <p>SHA-256 {vi ? 'phản hồi' : 'response'}: <code>{receipt.responseHash ?? missing}</code></p>
    </>}
    {receipt.references.length > 0 && <div className="flex flex-wrap gap-2">
      {vi ? 'Nguồn liên kết:' : 'Related records:'}
      {receipt.references.map(id => items.some(i => i.evidence_id === id)
        ? <button className="text-blue-300 underline" key={id} type="button" onClick={() => select(id)}>{id}</button>
        : <span key={id} className="text-amber-300">{id} · {missing}</span>)}
    </div>}
    <p className="text-xs text-slate-400">SHA-256 · <code>{item.sha256}</code></p>
    {receipt.planHash && <p className="text-xs text-slate-400">Plan SHA-256 · <code>{receipt.planHash}</code></p>}
  </div>;
}

function ArchiveReport({ run, items, events, vi }: {
  run: RunHistoryItem; items: EvidenceItem[] | null; events: TimelineEventItem[]; vi: boolean;
}) {
  const [selected, select] = useState<string>();
  const [receipts, setReceipts] = useState(new Map<string, Receipt | null>());
  const plans = events.filter(e => e.type === 'PLAN_VERSION_RECORDED');
  const versions = plans.map(e => e.payload.plan_version).filter(n => Number.isSafeInteger(n) && Number(n) > 0);
  const index = items ?? [];
  const records = index.filter(i => i.artifact_type === 'plan_version');
  const chosen = selected === undefined ? records[records.length - 1] : index.find(i => i.evidence_id === selected);
  useEffect(() => {
    if (!items) return;
    let active = true;
    // Timeline events have no evidence ID. Resolve their plan hashes from the verified index.
    const pending = items.filter(item => item.artifact_type === 'plan_version').reverse();
    async function load() {
      while (active && pending.length) {
        const item = pending.shift()!;
        const receipt = await apiClient.getRunEvidenceDetail(item.run_id, item.evidence_id)
          .then(detail => archiveReceipt(detail, item)).catch(() => null);
        if (active) setReceipts(prev => new Map(prev).set(item.evidence_id, receipt));
      }
    }
    void load();
    return () => { active = false; };
  }, [items]);
  useEffect(() => {
    if (!chosen || chosen.artifact_type === 'plan_version') return;
    let active = true;
    void apiClient.getRunEvidenceDetail(chosen.run_id, chosen.evidence_id)
      .then(detail => archiveReceipt(detail, chosen)).catch(() => null)
      .then(receipt => { if (active) setReceipts(prev => new Map(prev).set(chosen.evidence_id, receipt)); });
    return () => { active = false; };
  }, [chosen]);
  const label = vi ? 'Báo cáo phiên đã lưu' : 'Archived run report';
  return <section id="archived-report" aria-label={label} className="rounded-lg border border-slate-700 bg-[#111724] p-4 space-y-4 [overflow-wrap:anywhere]">
    <div className="flex flex-wrap items-center gap-3">
      <h3 className="font-semibold text-lg">{label}</h3>
      <span className="font-mono text-blue-300">{run.simulated || run.data_origin === 'SIMULATED_FIXTURE' ? 'FIXTURE' : 'REPLAY'}</span>
      <span className="text-slate-400">{recordedResource(run.model) || missing}</span>
    </div>
    <dl className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <div><dt className="text-slate-400">{vi ? 'Trạng thái phiên' : 'Run state'}</dt><dd>{recordedIdentifier(run.state) ?? missing}</dd></div>
      <div><dt className="text-slate-400">{vi ? 'Lý do dừng' : 'Stop reason'}</dt><dd>{recordedResource(run.stop_reason) || missing}</dd></div>
      <div><dt className="text-slate-400">{vi ? 'Bản ghi kế hoạch' : 'Plan records'}</dt><dd>{items ? records.length : missing}</dd></div>
      <div><dt className="text-slate-400">{vi ? 'Đánh giá thích nghi (T5)' : 'Adaptation assessment (T5)'}</dt><dd>{missing}</dd></div>
    </dl>
    {plans.length > 0 && <div className="space-y-2">
      <h4 className="font-semibold">{vi ? 'Lịch sử theo lượt' : 'History by iteration'}</h4>
      <ol className="flex flex-wrap gap-2">
        {plans.map((e, i) => {
          const matches = records.filter(record => {
            const receipt = receipts.get(record.evidence_id);
            return receipt && matchesPlan(receipt, e);
          });
          const version = e.payload.plan_version;
          const bound = matches.length === 1 && records.every(r => receipts.has(r.evidence_id));
          return <li key={i}>
            <button type="button" disabled={!bound} aria-pressed={bound && chosen === matches[0]}
              onClick={() => select(matches[0].evidence_id)}
              className="rounded border border-slate-700 px-3 py-2 disabled:opacity-60 aria-pressed:ring-2 aria-pressed:ring-teal-500 hover:border-teal-500">
              {vi ? 'Lượt' : 'Turn'} {Number.isSafeInteger(e.iteration) ? e.iteration : missing}
              <strong className="ml-2 text-cyan-300">{typeof version === 'number' && Number.isSafeInteger(version) && version > 0 ? `v${version}` : missing}</strong>
              <code className="block text-xs text-slate-400">{recordedIdentifier(e.payload.plan_id)?.slice(0, 12) ?? missing}</code>
            </button>
          </li>;
        })}
      </ol>
      {new Set(versions).size < versions.length && <p className="text-amber-200">{vi
        ? 'Nhiều lượt có cùng số phiên bản. Không thể suy ra số lần đổi kế hoạch.'
        : 'Version numbers repeat. The number of plan changes cannot be inferred.'}</p>}
    </div>}
    {items === null ? <p className="text-amber-200">{vi ? 'Không xác minh được danh mục bằng chứng.' : 'Evidence index unavailable or unverified.'}</p>
      : !items.length ? <p>{missing}</p> : <>
        <label className="block">{vi ? 'Xem bằng chứng đã lưu' : 'Inspect saved evidence'} ({items.length})
          <select className="mt-1 block w-full rounded border border-slate-600 bg-slate-900 p-2"
            value={chosen?.evidence_id ?? ''} onChange={event => select(event.target.value)}>
            <option value="">{vi ? 'Chọn bản ghi' : 'Select a record'}</option>
            {items.map(i => <option key={i.evidence_id} value={i.evidence_id}>{i.artifact_type} · {i.evidence_id} · {i.created_at_utc}</option>)}
          </select>
        </label>
        {chosen && <ArchiveReceipt item={chosen} items={items} vi={vi} select={select} receipt={receipts.get(chosen.evidence_id)} />}
      </>}
  </section>;
}

export const RunDetailPage: React.FC<RunDetailPageProps> = ({
  runId,
  onBack,
}) => {
  const { lang, t } = useLanguage();
  const h = (value: string) => historyLabel(lang, value);
  const [run, setRun] = useState<RunHistoryItem | null>(null);
  const [archive, setArchive] = useState<EvidenceItem[] | null>();
  const [timeline, setTimeline] = useState<TimelineEventItem[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const {
    model: sourceModel,
    selectedEntity,
    setSelectedEntity,
    logFilters,
    setLogFilters,
    clearFilter,
  } = useExecutionStore({
    runId: run?.run_id === runId ? runId : null,
    timelineEvents: timeline,
    readOnly: true,
  });
  const { model, replayBar } = useRecordedReplay(sourceModel);
  const selectEntity = useUrlSelection(runId, model, setSelectedEntity);
  const filteredLogs = selectFilteredLogs(model, logFilters, selectedEntity);
  const clearSelection = () => { updateWorkbenchUrl(runId, { step: undefined, toolCall: undefined, finding: undefined }, true); clearFilter(); };

  // Replay State
  const [currentStepIndex, setCurrentStepIndex] = useState(0);
  const [isPlaying, setIsPlaying] = useState(false);
  const [speed, setSpeed] = useState<1 | 2 | 4>(1);
  const playTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    setIsLoading(true);
    setError(null);
    setIsPlaying(false);
    setRun(null);
    setArchive(undefined);
    setTimeline([]);
    apiClient.getRunDetail(runId, { signal }).then(async runData => {
      if (signal.aborted) return;
      if (runData.run_id !== runId) throw new Error('Invalid archived run response');
      const timelineData = await apiClient.getRunTimeline(runId, signal);
      if (signal.aborted) return;
      if (timelineData.run_id !== runId || !Array.isArray(timelineData.events)) {
        throw new Error('Invalid archived run response');
      }
      setRun(runData);
      setTimeline(timelineData.events.filter(ev => ev?.run_id === runId));
      setCurrentStepIndex(0);
      void apiClient.getRunEvidence(runId).then(list => {
        if (signal.aborted) return;
        try {
          setArchive(list.run_id === runId && list.integrity_status === 'VERIFIED' ? archiveIndex(list, runId) : null);
        } catch {
          setArchive(null);
        }
      }).catch(() => { if (!signal.aborted) setArchive(null); });
    }).catch(err => { if (!signal.aborted) setError(err instanceof Error ? redactSecretString(err.message) : 'Run unavailable'); })
      .finally(() => { if (!signal.aborted) setIsLoading(false); });
    return () => controller.abort();
  }, [runId]);

  // Player ticker loop
  useEffect(() => {
    if (isPlaying && timeline.length > 0) {
      const intervalMs = Math.floor(1000 / speed);
      playTimerRef.current = setTimeout(() => {
        setCurrentStepIndex((prev) => {
          if (prev >= timeline.length - 1) {
            setIsPlaying(false);
            return prev;
          }
          return prev + 1;
        });
      }, intervalMs);
    }
    return () => {
      if (playTimerRef.current) {
        clearTimeout(playTimerRef.current);
      }
    };
  }, [isPlaying, currentStepIndex, timeline.length, speed]);

  const handlePlayPause = () => {
    if (currentStepIndex >= timeline.length - 1) {
      setCurrentStepIndex(0);
      setIsPlaying(true);
    } else {
      setIsPlaying((prev) => !prev);
    }
  };

  const handleStepPrev = () => {
    setIsPlaying(false);
    setCurrentStepIndex((prev) => Math.max(0, prev - 1));
  };

  const handleStepNext = () => {
    setIsPlaying(false);
    setCurrentStepIndex((prev) => Math.min(timeline.length - 1, prev + 1));
  };

  const handleReset = () => {
    setIsPlaying(false);
    setCurrentStepIndex(0);
  };

  const currentEvent: TimelineEventItem | undefined = timeline[currentStepIndex];

  // Derive active pipeline stage based on current event type
  const getActivePipelineStage = (ev?: TimelineEventItem): string => {
    if (!ev) return 'PREFLIGHT';
    const t = ev.type.toUpperCase();
    if (t.includes('PREFLIGHT') || t.includes('INIT')) return 'PREFLIGHT';
    if (t.includes('PROPOSE') || t.includes('PLAN')) return 'PLAN';
    if (t.includes('SAFETY') || t.includes('APPROVAL') || t.includes('DENIED') || t.includes('PERMIT')) return 'SAFETY';
    if (t.includes('DISPATCH') || t.includes('EXECUTE')) return 'EXECUTE';
    if (t.includes('OBSERV') || t.includes('RECEIVE')) return 'OBSERVE';
    if (t.includes('STATE')) return 'STATE';
    if (t.includes('RECORD') || t.includes('EVIDENCE_RECORD')) return 'EVIDENCE';
    if (t.includes('VERIF')) return 'VERIFY';
    if (t.includes('COMPLET') || t.includes('STOP') || t.includes('FAIL')) return 'COMPLETE';
    return 'OBSERVE';
  };

  const activeStage = getActivePipelineStage(currentEvent);

  if (isLoading || (run !== null && run.run_id !== runId)) {
    return (
      <div className="flex-1 flex items-center justify-center bg-[#0a0e17] text-slate-400 font-mono text-sm">
        {h('Reconstructing execution timeline from evidence...')}
      </div>
    );
  }

  if (error || !run) {
    return (
      <div className="flex-1 p-8 bg-[#0a0e17] text-slate-100">
        <button
          type="button"
          onClick={onBack}
          className="flex flex-wrap items-center gap-1.5 text-sm text-blue-400 hover:text-blue-300 font-mono mb-4"
        >
          <ArrowLeft className="w-4 h-4" />
          <span>{h('Back to Runs')}</span>
        </button>
        <div className="p-4 rounded bg-rose-950/80 border border-rose-800 text-rose-300 text-sm">
          {h('Failed to load run replay:')} {error ? h(error) : h('Run not found')}
        </div>
      </div>
    );
  }


  const evidenceEvents = timeline.filter(event => event.run_id === runId && event.payload
    && typeof event.payload === 'object' && !Array.isArray(event.payload));
  const proposals = evidenceEvents.filter(event => event.type === 'PLANNER_PROPOSED');
  const observations = evidenceEvents.filter(event => event.type === 'OBSERVATION_RECEIVED');
  const storedObservationIds = new Set(observations.flatMap(event => [event.payload.observation_id,
    ...(Array.isArray(event.payload.observation_ids) ? event.payload.observation_ids : [])])
    .map(recordedIdentifier).filter((id): id is string => id !== null));
  const verifications = evidenceEvents.filter(event => event.type === 'VERIFICATION_COMPLETED');
  const storedEvidenceIds = new Set(evidenceEvents.filter(event => event.type === 'EVIDENCE_RECORDED')
    .flatMap(eventReferences));
  const evidenceConflicts = new Set(verifications.flatMap(event => eventReferences(event).filter(id =>
    verifications.some(other => other.event_id !== event.event_id && eventReferences(other).includes(id)
      && (other.payload.classification !== event.payload.classification || other.payload.outcome !== event.payload.outcome)))));
  const vi = lang === 'vi';
  const timelineSource = (event: TimelineEventItem) => <p className="text-slate-400">
    <button type="button" className="text-blue-300 underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-blue-400"
      onClick={() => { setIsPlaying(false); setCurrentStepIndex(timeline.indexOf(event)); }}>
      {vi ? 'Nguồn timeline' : 'Timeline source'} · {recordedIdentifier(event.event_id)}
    </button> · <time>{recordedIdentifier(event.timestamp_utc)}</time>
  </p>;

  return (
    <div className="flex-1 min-w-0 overflow-y-auto p-4 sm:p-6 space-y-6 text-sm leading-relaxed bg-[#0a0e17] text-slate-100">
      {/* Top Breadcrumb & Metadata strip */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={onBack}
            className="flex flex-wrap items-center gap-1 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 hover:bg-slate-800 text-sm text-slate-300 transition-all"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>{h('Runs List')}</span>
          </button>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-bold font-mono break-all text-slate-100">{run.run_id}</h2>
              <span className="px-2 py-0.5 rounded text-sm font-mono font-semibold bg-blue-950/80 border border-blue-800/80 text-blue-300">
                {h('PLANNER')}: {h(run.planner_actual)}
              </span>
              <span className="px-2 py-0.5 rounded text-sm font-mono font-semibold bg-slate-900 border border-slate-800 text-slate-300">
                {h(run.control_mode)}
              </span>
            </div>
            <p className="text-sm font-mono text-slate-400 mt-0.5">
              {h('Target:')} {run.target_id === 'UNKNOWN' ? h('UNKNOWN') : run.target_id} • {h('Scenario:')} {run.scenario === 'UNKNOWN' ? h('UNKNOWN') : run.scenario} • {h('Decisions:')} {recordedValue(run.iterations)} • {h('Dispatches:')} {recordedValue(run.network_dispatches)}
            </p>
          </div>
        </div>

      </div>

      {/* Mandatory Historical Replay Banner */}
      <div className="bg-amber-950/40 border border-amber-600/60 rounded-lg p-3 flex flex-wrap items-center gap-3 text-amber-200">
        <div className="p-2 rounded bg-amber-900/50 border border-amber-700/60 shrink-0 text-amber-400">
          <Lock className="w-5 h-5" />
        </div>
        <div className="text-sm">
          <div className="font-bold text-amber-300 font-mono flex flex-wrap items-center gap-2">
            <span>{(lang === 'vi' ? h('HISTORICAL REPLAY — NO LIVE EXECUTION') : t('replayBannerTitle'))}</span>
            <span className="text-sm bg-amber-950/80 border border-amber-700 px-1.5 py-0.2 rounded font-semibold">
              {(lang === 'vi' ? h('READ-ONLY') : t('replayBannerReadOnly'))}
            </span>
          </div>
          <p className="text-amber-200/80 text-sm mt-0.5">
            {lang === 'vi'
              ? 'Trình phát này duyệt trực quan các trạng thái thực thi lịch sử dựa trên dữ liệu chứng cứ bất biến. Không có gói tin HTTP hoặc lệnh shell trực tiếp nào được phát ra.'
              : 'This player visually scrubs through historical execution states strictly derived from canonical evidence. Zero live HTTP packets or shell calls are emitted during replay.'}
          </p>
        </div>
      </div>

      {archive !== undefined && <ArchiveReport key={runId} run={run} items={archive} events={evidenceEvents} vi={vi} />}
      <CoveragePanel runId={runId} />
      {replayBar}

      {(() => {
        const resolvedModel = {
          ...model,
          runId: model.runId || run.run_id,
          goal: model.goal || `${run.scenario} · ${run.target_id}`,
          state: model.state && model.state !== 'IDLE' ? model.state : run.state,
          dataOrigin: model.dataOrigin || run.data_origin || null,
          simulated: model.simulated || Boolean(run.simulated),
          startedAtUtc: model.startedAtUtc ?? run.started_at_utc ?? null,
          endedAtUtc: model.endedAtUtc ?? run.ended_at_utc ?? null,
          durationMs:
            model.durationMs !== null && model.durationMs !== undefined
              ? model.durationMs
              : run.duration_ms ?? null,
          stopReason: model.stopReason ?? run.stop_reason ?? null,
        };
        return (
          <ExecutionCockpit
            model={resolvedModel}
            selectedEntity={selectedEntity}
            logFilters={logFilters}
            filteredLogs={filteredLogs}
            readOnly={true}
            onSelectEntity={selectEntity}
            onChangeFilters={setLogFilters}
            onClearFilter={clearSelection}
            canvasSlot={
              <ExecutionCanvas
                model={resolvedModel}
                selectedEntity={selectedEntity}
                onSelectEntity={selectEntity}
              />
            }
          />
        );
      })()}

      {/* Interactive Replay Player Bar */}
      <div className="bg-[#111724] border border-slate-800 rounded-lg p-4 space-y-4 shadow-xl">
        <div className="flex flex-wrap items-center justify-between gap-4">
          {/* Controls: Play/Pause, Step Prev/Next, Reset */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleReset}
              title={h('Reset to step 1')}
              aria-label={h('Reset to step 1')}
              className="p-2 rounded bg-slate-900 border border-slate-800 hover:bg-slate-800 text-slate-300 transition-all"
            >
              <RotateCcw className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={handleStepPrev}
              disabled={currentStepIndex === 0}
              title={h('Previous Step')}
              aria-label={h('Previous Step')}
              className="p-2 rounded bg-slate-900 border border-slate-800 hover:bg-slate-800 text-slate-300 disabled:opacity-40 transition-all"
            >
              <SkipBack className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={handlePlayPause}
              aria-label={h(isPlaying ? 'Pause' : 'Play')}
              className="flex flex-wrap items-center gap-1.5 px-4 py-2 rounded bg-blue-600 hover:bg-blue-500 text-white font-semibold text-sm shadow-md transition-all"
            >
              {isPlaying ? (
                <>
                  <Pause className="w-4 h-4" />
                  <span>{(lang === 'vi' ? h('Pause') : t('replayPause'))}</span>
                </>
              ) : (
                <>
                  <Play className="w-4 h-4" />
                  <span>{currentStepIndex >= timeline.length - 1 ? (lang === 'vi' ? h('Replay') : t('actionReplay')) : (lang === 'vi' ? h('Play') : t('replayPlay'))}</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleStepNext}
              disabled={currentStepIndex >= timeline.length - 1}
              title={h('Next Step')}
              aria-label={h('Next Step')}
              className="p-2 rounded bg-slate-900 border border-slate-800 hover:bg-slate-800 text-slate-300 disabled:opacity-40 transition-all"
            >
              <SkipForward className="w-4 h-4" />
            </button>
          </div>

          {/* Speed multiplier selector */}
          <div className="flex flex-wrap items-center gap-1.5 text-sm font-mono">
            <span className="text-slate-400 text-sm font-sans">{t('replaySpeed')}:</span>
            {([1, 2, 4] as const).map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => setSpeed(s)}
                className={`px-2 py-1 rounded text-sm font-mono font-medium transition-all ${
                  speed === s
                    ? 'bg-blue-600 text-white'
                    : 'bg-slate-900 border border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {s}x
              </button>
            ))}
          </div>

          {/* Step Counter Indicator */}
          <div className="font-mono text-sm text-slate-300">
            {t('replayStep')}{' '}
            <strong className="text-blue-400">{timeline.length ? currentStepIndex + 1 : 0}</strong>{' '}
            {lang === 'vi' ? '/' : 'of'} <strong>{timeline.length}</strong>
          </div>
        </div>

        {/* Scrubber slider */}
        <div className="space-y-1">
          <input
            type="range"
            aria-label={t('replayStep')}
            min={0}
            max={Math.max(0, timeline.length - 1)}
            value={currentStepIndex}
            onChange={(e) => {
              setIsPlaying(false);
              setCurrentStepIndex(Number(e.target.value));
            }}
            className="w-full h-2 bg-slate-800 rounded-lg appearance-none cursor-pointer accent-blue-500"
          />
          <div className="flex flex-wrap justify-between gap-x-4 gap-y-1 text-sm font-mono text-slate-400">
            <span>{h('Start (Event 1)')}</span>
            <span>{currentEvent?.timestamp_utc ? currentEvent.timestamp_utc.slice(11, 19) : ''}</span>
            <span>{h('Final State')} ({h('Event')} {timeline.length})</span>
          </div>
        </div>
      </div>

      <section aria-label={vi ? 'Bằng chứng phòng thủ đã lưu' : 'Saved defensive evidence'} className="rounded-lg border border-slate-800 bg-[#111724] p-4 space-y-3">
        <h3 className="font-semibold text-slate-200">{vi ? 'Bằng chứng phòng thủ đã lưu' : 'Saved defensive evidence'}</h3>
        <p className="break-all font-mono text-slate-300">{run.run_id}</p>
        <div className="grid gap-4 lg:grid-cols-2">
          <section aria-label={vi ? 'Giả thuyết từ planner' : 'Planner hypotheses'} className="space-y-2 min-w-0">
            <h4 className="font-medium">{vi ? 'Giả thuyết từ planner' : 'Planner hypotheses'}</h4>
            {proposals.length === 0 && <p className="text-slate-400">{vi ? 'Chưa có đề xuất được ghi trong timeline.' : 'No proposal recorded in the timeline.'}</p>}
            {proposals.map(event => <div key={event.event_id} className="rounded border border-slate-800 p-3 space-y-1 break-words">
              <p className="text-slate-300">{vi ? 'Đề xuất đã lưu' : 'Recorded proposal'} · <code>{recordedIdentifier(event.payload.hypothesis_id) ?? recordedIdentifier(event.payload.plan_id) ?? recordedIdentifier(event.event_id)}</code></p>
              <p className="text-slate-400"><code>{recordedIdentifier(event.action_id) ?? recordedIdentifier(event.payload.action_id)}</code></p>
              <p className="text-slate-400">{vi ? 'Quan sát được viện dẫn' : 'Cited observation'} · <code>{recordedIdentifier(event.payload.source_observation_id) ?? (vi ? 'Chưa ghi nhận' : 'Not recorded')}</code></p>
              {!storedObservationIds.has(recordedIdentifier(event.payload.source_observation_id) ?? '') && <p className="text-amber-200">{vi ? 'Cần xem xét · Chưa nối được quan sát nguồn trong timeline.' : 'Needs review · Source observation cannot be linked in the timeline.'}</p>}
              {timelineSource(event)}
            </div>)}
          </section>
          <section aria-label={vi ? 'Quan sát đã lưu' : 'Recorded observations'} className="space-y-2 min-w-0">
            <h4 className="font-medium">{vi ? 'Quan sát đã lưu' : 'Recorded observations'}</h4>
            {observations.length === 0 && <p className="text-amber-200">{vi ? 'Cần xem xét · Chưa có mã quan sát trong timeline.' : 'Needs review · No observation reference in the timeline.'}</p>}
            {observations.map(event => {
              const ids = [event.payload.observation_id, ...(Array.isArray(event.payload.observation_ids) ? event.payload.observation_ids : [])]
                .map(recordedIdentifier).filter((id): id is string => id !== null);
              return <div key={event.event_id} className="rounded border border-slate-800 p-3 space-y-1 break-words">
                <p className="font-mono text-slate-300">{ids.join(' · ') || (vi ? 'Cần xem xét · Thiếu mã quan sát' : 'Needs review · Observation ID missing')}</p>
                {timelineSource(event)}
              </div>;
            })}
          </section>
        </div>
        <h4 className="font-medium">{vi ? 'Công cụ và kết quả kiểm tra lỗ hổng' : 'Tools and vulnerability verification results'}</h4>
        {verifications.length === 0 && <p className="text-slate-400">{vi ? 'Chưa ghi nhận kết quả kiểm tra chủ động. Discovery không xác nhận lỗ hổng.' : 'No active verification result recorded. Discovery does not confirm a vulnerability.'}</p>}
        {verifications.map(event => {
          const references = eventReferences(event);
          const missing = references.length === 0 || references.some(id => !storedEvidenceIds.has(id));
          const conflict = references.some(id => evidenceConflicts.has(id));
          return <div key={event.event_id} className="rounded border border-slate-800 p-3 space-y-1 break-words">
            <p className="text-slate-200">{displayTool(recordedIdentifier(event.payload.tool) ?? '', lang)} · {displayValue(recordedIdentifier(event.payload.family) ?? 'UNKNOWN', lang)}</p>
            <p className="text-slate-400">{recordedResource(event.payload.resource_ref)} · {recordedIdentifier(event.payload.parameter_name)}</p>
            <p className="text-amber-200">{displayValue(recordedIdentifier(displayedVerification(event)) ?? 'INCONCLUSIVE', lang)}</p>
            {displayedVerification(event) !== event.payload.classification && <p className="text-xs text-amber-400">{vi ? 'Đã hạ mức: tham số không phải đầu vào kiểu tệp hoặc đường dẫn nên chưa chứng minh lỗ hổng vượt đường dẫn.' : 'Downgraded: the parameter is not a file/path input, so path traversal is not established.'}</p>}
            <p className="font-mono text-slate-400">{references.join(' · ') || (vi ? 'Thiếu mã bằng chứng' : 'Evidence ID missing')}</p>
            {missing && <p className="text-amber-200">{vi ? 'Cần xem xét · Chưa nối được bằng chứng kết quả với bản ghi lưu trong timeline.' : 'Needs review · Result evidence cannot be linked to a stored timeline record.'}</p>}
            {conflict && <p className="text-amber-200">{vi ? 'Cần xem xét · Cùng mã bằng chứng có kết quả mâu thuẫn.' : 'Needs review · Conflicting results reference the same evidence ID.'}</p>}
            {timelineSource(event)}
          </div>;
        })}
      </section>

      <div className="bg-[#111724] border border-slate-800 rounded-lg p-4 space-y-2">
        <h3 className="text-sm font-bold text-slate-400 font-mono">
          {h('Pipeline State at Scrubber Position')}
        </h3>
        <div className="grid grid-cols-2 sm:grid-cols-5 xl:grid-cols-10 gap-1.5">
          {PIPELINE_STEPS.map((step) => {
            const isCurrent = activeStage === step;
            return (
              <div
                key={step}
                className={`p-2 rounded text-center transition-all border ${
                  isCurrent
                    ? 'bg-blue-600/30 border-blue-500 text-blue-200 shadow-sm font-bold scale-105'
                    : 'bg-slate-900/60 border-slate-800/80 text-slate-400'
                }`}
              >
                <div className="text-sm font-mono">{h(step)}</div>
                <div className="text-sm mt-0.5">{h(isCurrent ? 'ACTIVE' : 'IDLE')}</div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Step Detail Card */}
      {currentEvent ? (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
          {/* Left 2 Cols: Event Payload & Action Inspection */}
          <div className="xl:col-span-2 bg-[#111724] border border-slate-800 rounded-lg p-5 space-y-4 min-w-0 break-words">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-full bg-blue-400" />
                <h3 className="text-sm font-bold text-slate-100 uppercase tracking-wide">
                  {h(redactSecretString(currentEvent.title))}
                </h3>
                <span className="px-2 py-0.5 rounded text-sm font-mono bg-slate-900 border border-slate-800 text-slate-300">
                  {h(currentEvent.type)}
                </span>
              </div>
              <span className="text-sm font-mono text-slate-400">
                {currentEvent.timestamp_utc}
              </span>
            </div>

            <p className="text-sm text-slate-300 font-sans leading-relaxed">
              {h(redactSecretString(currentEvent.description))}
            </p>

            {/* Structured Event Payload Dump */}
            {Boolean(currentEvent.payload.tool) && <p className="break-all text-slate-200">{lang === 'vi' ? 'Công cụ ghi nhận' : 'Recorded tool'}: {displayTool(String(currentEvent.payload.tool), lang)} · {displayValue(String(currentEvent.payload.family ?? 'UNKNOWN'), lang)}</p>}
            <div className="space-y-1">
              <span className="text-sm font-mono text-slate-400 uppercase font-semibold">
                {h('Recorded Step Data:')}
              </span>
              <pre className="p-3 rounded bg-slate-950 border border-slate-800/80 text-sm font-mono text-slate-200 overflow-x-auto max-h-[280px]">
                {JSON.stringify(redactDisplaySecrets(currentEvent.payload), null, 2)}
              </pre>
            </div>
          </div>

          {/* Right 1 Col: Run Provenance & Cumulative Metrics */}
          <div className="bg-[#111724] border border-slate-800 rounded-lg p-5 space-y-4 min-w-0 break-words">
            <h3 className="text-sm font-bold text-slate-400 font-mono border-b border-slate-800 pb-2">
              {h('Audited Provenance')}
            </h3>
            <div className="space-y-2 text-sm font-mono">
              <div className="flex flex-wrap justify-between gap-x-4 gap-y-1">
                <span className="text-slate-400">{h('Planner Mode:')}</span>
                <span className="text-cyan-300">{h(run.planner_actual)}</span>
              </div>
              <div className="flex flex-wrap justify-between gap-x-4 gap-y-1">
                <span className="text-slate-400">{h('Requested Mode:')}</span>
                <span className="text-slate-200">{h(run.planner_requested)}</span>
              </div>
              <div className="flex flex-wrap justify-between gap-x-4 gap-y-1">
                <span className="text-slate-400">{h('Verification:')}</span>
                <span className="text-amber-300">{h(run.planner_verification)}</span>
              </div>
              <div className="flex flex-wrap justify-between gap-x-4 gap-y-1">
                <span className="text-slate-400">{h('Control Mode:')}</span>
                <span className="text-indigo-300">{h(run.control_mode)}</span>
              </div>
              <div className="flex flex-wrap justify-between gap-x-4 gap-y-1">
                <span className="text-slate-400">{h('Total Iterations:')}</span>
                <span className="text-slate-200">{recordedValue(run.iterations)}</span>
              </div>
              <div className="flex flex-wrap justify-between gap-x-4 gap-y-1">
                <span className="text-slate-400">{h('Net Dispatches:')}</span>
                <span className="text-blue-300 font-bold">{recordedValue(run.network_dispatches)}</span>
              </div>
              <div className="flex flex-wrap justify-between gap-x-4 gap-y-1">
                <span className="text-slate-400">{h('Permits / Denials:')}</span>
                <span className="text-slate-200">{recordedValue(run.permits)} / {recordedValue(run.denials)}</span>
              </div>
              <div className="flex flex-wrap justify-between gap-x-4 gap-y-1">
                <span className="text-slate-400">{h('Evidence Count:')}</span>
                <span className="text-emerald-400">{run.evidence_count}</span>
              </div>
              <div className="flex flex-wrap justify-between gap-x-4 gap-y-1">
                <span className="text-slate-400">{h('Termination:')}</span>
                <span className="text-slate-300">{h(run.stop_reason || run.state)}</span>
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
};
