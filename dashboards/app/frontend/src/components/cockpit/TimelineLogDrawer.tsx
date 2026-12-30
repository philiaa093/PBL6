import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  ArrowDownToLine,
  ChevronDown,
  ChevronRight,
  Info,
  Pause,
  Play,
  ShieldAlert,
} from 'lucide-react';
import type { RunLogEntry, SelectedEntity } from '../../api/types';
import type { ExecutionModelState, LogFilterState } from '../../store/runExecutionModel';
import { useLanguage } from '../../i18n/LanguageContext';
import { redactDisplaySecrets, redactSecretString } from '../../utils/redactSecrets';
import './CockpitLayout.css';
import { SpanWaterfallView } from './SpanWaterfallView';
import { parseWorkbenchUrl, updateWorkbenchUrl } from '../../utils/urlState';
import { displayValue } from '../../i18n/displayValue';

interface TimelineLogDrawerProps {
  model: ExecutionModelState;
  filteredLogs: RunLogEntry[];
  logFilters: LogFilterState;
  selectedEntity: SelectedEntity | null;
  onChangeFilters: (next: LogFilterState) => void;
  onSelectEntity: (entity: SelectedEntity) => void;
  standalone?: boolean;
  readOnly?: boolean;
}

export const TimelineLogDrawer: React.FC<TimelineLogDrawerProps> = ({
  model,
  filteredLogs,
  logFilters,
  selectedEntity,
  onChangeFilters,
  onSelectEntity,
  standalone = false,
  readOnly = false,
}) => {
  const { lang, t } = useLanguage();
  const vi = lang === 'vi';
  const [timelineMode, setTimelineMode] = useState<'log' | 'waterfall'>(() => parseWorkbenchUrl(window.location.hash).timelineMode || 'log');
  useEffect(() => {
    const restore = () => { const state = parseWorkbenchUrl(window.location.hash); if (!state.id || state.id === model.runId) setTimelineMode(state.timelineMode || 'log'); };
    window.addEventListener('hashchange', restore);
    return () => window.removeEventListener('hashchange', restore);
  }, [model.runId]);

  const [heightPx, setHeightPx] = useState(standalone ? 560 : 320);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [pageIndex, setPageIndex] = useState<number | null>(null);
  const [autoScrollPaused, setAutoScrollPaused] = useState<boolean>(false);
  const [pausedCutoffSeq, setPausedCutoffSeq] = useState<number | null>(null);
  const [expandedSeqs, setExpandedSeqs] = useState<Record<number, boolean>>({});
  const listContainerRef = useRef<HTMLDivElement | null>(null);
  const touchResize = useRef<{ y: number; height: number } | null>(null);
  const releaseMouse = useRef<(() => void) | null>(null);
  useEffect(() => () => releaseMouse.current?.(), []);

  // Reset pause buffer when run changes
  useEffect(() => {
    setPausedCutoffSeq(null);
    setAutoScrollPaused(false);
    setExpandedSeqs({});
    setPageIndex(null);
  }, [model.runId]);

  const visibleLogs = useMemo(() => {
    if (!autoScrollPaused || pausedCutoffSeq === null) {
      return filteredLogs;
    }
    return filteredLogs.filter((entry) => entry.seq <= pausedCutoffSeq);
  }, [filteredLogs, autoScrollPaused, pausedCutoffSeq]);

  const bufferedNewCount = useMemo(() => {
    if (!autoScrollPaused || pausedCutoffSeq === null) return 0;
    return filteredLogs.filter((entry) => entry.seq > pausedCutoffSeq).length;
  }, [filteredLogs, autoScrollPaused, pausedCutoffSeq]);

  const pageSize = 50;
  const lastPage = Math.max(0, Math.ceil(visibleLogs.length / pageSize) - 1);
  const page = Math.min(pageIndex ?? (readOnly ? 0 : lastPage), lastPage);
  const displayedLogs = standalone ? visibleLogs.slice(page * pageSize, (page + 1) * pageSize) : visibleLogs;

  // Auto-scroll to bottom when not paused
  useEffect(() => {
    if (autoScrollPaused) return;
    const el = listContainerRef.current;
    if (el) {
      el.scrollTop = readOnly || standalone && pageIndex !== null ? 0 : el.scrollHeight;
    }
  }, [visibleLogs.length, autoScrollPaused, standalone, pageIndex, readOnly]);

  const handleResizeMouseDown = (e: React.MouseEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    e.preventDefault();
    releaseMouse.current?.();
    const startY = e.clientY;
    const startHeight = heightPx;

    const handleMouseMove = (moveEv: MouseEvent) => {
      const delta = startY - moveEv.clientY;
      const clamped = Math.max(180, Math.min(720, startHeight + delta));
      setHeightPx(clamped);
    };

    const handleMouseUp = () => {
      document.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseup', handleMouseUp);
      releaseMouse.current = null;
    };

    releaseMouse.current = handleMouseUp;
    document.addEventListener('mousemove', handleMouseMove);
    document.addEventListener('mouseup', handleMouseUp);
  };

  const handleToggleAutoScroll = () => {
    if (!autoScrollPaused) {
      const maxSeq =
        filteredLogs.length > 0
          ? filteredLogs[filteredLogs.length - 1].seq
          : model.lastSeq;
      setPausedCutoffSeq(maxSeq);
      setAutoScrollPaused(true);
    } else {
      setPausedCutoffSeq(null);
      setAutoScrollPaused(false);
    }
  };

  const handleJumpToLatest = () => {
    setPageIndex(null);
    setPausedCutoffSeq(null);
    setAutoScrollPaused(false);
    const el = listContainerRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  };

  const toggleRawJson = (seq: number) => {
    setExpandedSeqs((prev) => ({ ...prev, [seq]: !prev[seq] }));
  };

  const handleInspectLogEntity = (entry: RunLogEntry) => {
    if (entry.finding_id) {
      onSelectEntity({
        kind: 'finding',
        id: entry.finding_id,
        context: {
          agentId: entry.agent_id ?? undefined,
          stepId: entry.step_id ?? undefined,
          toolCallId: entry.tool_call_id ?? undefined,
          findingId: entry.finding_id,
          seq: entry.seq,
        },
      });
    } else if (entry.tool_call_id) {
      onSelectEntity({
        kind: 'tool_call',
        id: entry.tool_call_id,
        context: {
          agentId: entry.agent_id ?? undefined,
          stepId: entry.step_id ?? undefined,
          toolCallId: entry.tool_call_id,
          seq: entry.seq,
        },
      });
    } else if (entry.step_id) {
      onSelectEntity({
        kind: 'step',
        id: entry.step_id,
        context: {
          agentId: entry.agent_id ?? undefined,
          stepId: entry.step_id,
          seq: entry.seq,
        },
      });
    } else if (entry.agent_id) {
      onSelectEntity({
        kind: 'agent',
        id: entry.agent_id,
        context: {
          agentId: entry.agent_id,
          seq: entry.seq,
        },
      });
    } else {
      onSelectEntity({
        kind: 'log',
        id: String(entry.seq),
        context: { seq: entry.seq },
      });
    }
  };

  const agentOptions = useMemo(() => {
    const set = new Set<string>(model.agentOrder);
    for (const entry of model.logs) {
      if (entry.agent_id) set.add(entry.agent_id);
    }
    if (logFilters.agentId) set.add(logFilters.agentId);
    return Array.from(set);
  }, [model.agentOrder, model.logs, logFilters.agentId]);

  const stepOptions = useMemo(() => {
    const set = new Set<string>(model.stepOrder);
    for (const entry of model.logs) {
      if (entry.step_id) set.add(entry.step_id);
    }
    if (logFilters.stepId) set.add(logFilters.stepId);
    return Array.from(set);
  }, [model.stepOrder, model.logs, logFilters.stepId]);

  const toolOptions = useMemo(() => {
    const set = new Set<string>();
    for (const tcId of model.toolCallOrder) {
      const name = model.toolCallsById[tcId]?.tool_name;
      if (name) set.add(name);
    }
    for (const entry of model.logs) {
      if (entry.tool_name) set.add(entry.tool_name);
    }
    if (logFilters.tool) set.add(logFilters.tool);
    return Array.from(set);
  }, [model.toolCallOrder, model.toolCallsById, model.logs, logFilters.tool]);

  const getLevelStyle = (level: string) => {
    switch (level.toUpperCase()) {
      case 'SECURITY':
        return {
          badge: 'border-purple-700/70 bg-purple-950/70 text-purple-300',
          row: 'border-purple-900/50',
          Icon: ShieldAlert,
        };
      case 'ERROR':
        return {
          badge: 'border-rose-700/70 bg-rose-950/70 text-rose-300',
          row: 'border-rose-900/50',
          Icon: AlertOctagon,
        };
      case 'WARN':
        return {
          badge: 'border-amber-700/70 bg-amber-950/70 text-amber-300',
          row: 'border-amber-900/40',
          Icon: AlertTriangle,
        };
      default:
        return {
          badge: 'border-blue-800/60 bg-blue-950/60 text-blue-300',
          row: 'border-slate-800/70',
          Icon: Info,
        };
    }
  };

  return (
    <section
      data-testid="timeline-log-drawer"
      role="region"
      aria-label={t.timelineLogsRegion}
      style={{ height: `${heightPx}px`, '--drawer-height': `${heightPx}px` } as React.CSSProperties}
      className="wb-log-drawer rounded-xl border border-slate-800/80 bg-[#111724] flex flex-col overflow-hidden shadow-sm"
    >
      {/* Top Resize Handle */}
      <div
        role="separator"
        aria-orientation="horizontal"
        aria-label={
          vi ? 'Thay đổi kích thước bảng nhật ký' : 'Resize timeline and log drawer'
        }
        aria-valuenow={heightPx}
        aria-valuemin={180}
        aria-valuemax={720}
        data-testid="drawer-resize-handle"
        tabIndex={0}
        onMouseDown={handleResizeMouseDown}
        onPointerDown={(e) => {
          if (e.pointerType === 'mouse' || !e.isPrimary) return;
          e.preventDefault();
          e.currentTarget.setPointerCapture(e.pointerId);
          touchResize.current = { y: e.clientY, height: heightPx };
        }}
        onPointerMove={(e) => {
          if (!touchResize.current || !e.isPrimary) return;
          const { y, height } = touchResize.current;
          setHeightPx(Math.max(180, Math.min(720, height + y - e.clientY)));
        }}
        onLostPointerCapture={() => { touchResize.current = null; }}
        onKeyDown={(e) => {
          if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return;
          e.preventDefault();
          setHeightPx((current) => Math.max(180, Math.min(720, current + (e.key === 'ArrowUp' ? 40 : -40))));
        }}
        className="h-2 w-full touch-none cursor-row-resize bg-slate-900/90 hover:bg-blue-600/40 border-b border-slate-800 flex items-center justify-center shrink-0"
      >
        <span className="h-0.5 w-10 rounded-full bg-slate-600" aria-hidden="true" />
      </div>

      {/* Header & Controls */}
      <div className="px-4 py-2.5 border-b border-slate-800/80 space-y-2 shrink-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-slate-100">
              {t.timelineLogsRegion}
            </h3>
            <span className="text-xs font-mono text-slate-400">
              ({visibleLogs.length}/{model.logs.length})
            </span>
            {selectedEntity && selectedEntity.kind !== 'run' && (
              <span className="rounded border border-blue-800/60 bg-blue-950/60 px-2 py-0.5 text-xs font-mono text-blue-300">
                {selectedEntity.kind}: {selectedEntity.id}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div role="group" aria-label={vi ? 'Chế độ dòng thời gian' : 'Timeline mode'}>{(['log', 'waterfall'] as const).map(mode => <button key={mode} type="button" aria-pressed={timelineMode === mode} className="border border-slate-600 rounded px-2 py-1 text-xs" onClick={() => {
              setTimelineMode(mode);
              if (model.runId && window.location.hash.startsWith('#workbench/')) updateWorkbenchUrl(model.runId, { timelineMode: mode });
            }}>{mode === 'log' ? (vi ? 'Nhật ký' : 'Log') : 'Waterfall'}</button>)}</div>
            {!readOnly && <button
              type="button"
              onClick={handleToggleAutoScroll}
              className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-800 cursor-pointer"
            >
              {autoScrollPaused ? (
                <>
                  <Play className="w-3.5 h-3.5 text-emerald-400" />
                  <span>{t.resumeAutoScroll}</span>
                </>
              ) : (
                <>
                  <Pause className="w-3.5 h-3.5 text-amber-400" />
                  <span>{t.pauseAutoScroll}</span>
                </>
              )}
            </button>}

            <button
              type="button"
              onClick={handleJumpToLatest}
              className="inline-flex items-center gap-1 rounded border border-blue-700/60 bg-blue-950/60 px-2.5 py-1 text-xs font-medium text-blue-300 hover:bg-blue-900/60 cursor-pointer"
            >
              <ArrowDownToLine className="w-3.5 h-3.5" />
              <span>
                {t.jumpToLatest}
                {bufferedNewCount > 0 ? ` (${bufferedNewCount})` : ''}
              </span>
            </button>
          </div>
        </div>

        {/* Multi-criteria Filter Bar */}
        <div className="wb-log-filters text-xs" data-expanded={filtersOpen}>
          <input
            type="text"
            aria-label={t.searchLogsLabel}
            placeholder={t.searchLogsPlaceholder}
            value={logFilters.search}
            onChange={(e) =>
              onChangeFilters({ ...logFilters, search: e.target.value })
            }
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-slate-100 placeholder-slate-400"
          />
          <button type="button" className="wb-log-filter-toggle" aria-expanded={filtersOpen} onClick={() => setFiltersOpen(!filtersOpen)}>
            {vi ? 'Bộ lọc' : 'Filters'}{Object.entries(logFilters).some(([key, value]) => key !== 'search' && value) ? ' •' : ''}
          </button>

          <select
            aria-label={t.logLevelLabel}
            value={logFilters.level}
            onChange={(e) =>
              onChangeFilters({ ...logFilters, level: e.target.value })
            }
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
          >
            <option value="">{t.allLevels}</option>
            <option value="INFO">INFO</option>
            <option value="WARN">WARN</option>
            <option value="ERROR">ERROR</option>
            <option value="SECURITY">SECURITY</option>
          </select>

          <select
            aria-label={t.agentFilterLabel}
            value={logFilters.agentId}
            onChange={(e) =>
              onChangeFilters({ ...logFilters, agentId: e.target.value })
            }
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
          >
            <option value="">{t.allAgents}</option>
            {agentOptions.map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>

          <select
            aria-label={t.stepFilterLabel}
            value={logFilters.stepId}
            onChange={(e) =>
              onChangeFilters({ ...logFilters, stepId: e.target.value })
            }
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
          >
            <option value="">{t.allSteps}</option>
            {stepOptions.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>

          <select
            aria-label={t.toolFilterLabel}
            value={logFilters.tool}
            onChange={(e) =>
              onChangeFilters({ ...logFilters, tool: e.target.value })
            }
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
          >
            <option value="">{t.allTools}</option>
            {toolOptions.map((tool) => (
              <option key={tool} value={tool}>
                {tool}
              </option>
            ))}
          </select>

          <input
            type="datetime-local"
            aria-label={t.startTimeLabel}
            title={`${t.startTimeLabel} (UTC)`}
            value={logFilters.startTime}
            onChange={(e) =>
              onChangeFilters({ ...logFilters, startTime: e.target.value })
            }
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
          />

          <input
            type="datetime-local"
            aria-label={t.endTimeLabel}
            title={`${t.endTimeLabel} (UTC)`}
            value={logFilters.endTime}
            onChange={(e) =>
              onChangeFilters({ ...logFilters, endTime: e.target.value })
            }
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-100"
          />
        </div>
      </div>

      {timelineMode === 'waterfall' ? <SpanWaterfallView model={model} onSelectEntity={onSelectEntity} /> : <>
      {/* Log Rows List */}
      <div
        ref={listContainerRef}
        className="wb-log-rows flex-1 overflow-y-auto px-4 py-2 space-y-1.5"
      >
        {visibleLogs.length === 0 ? (
          <div className="py-8 text-center text-xs font-mono text-slate-400">
            {t.noMatchingLogs}
          </div>
        ) : (
          displayedLogs.map((entry) => {
            const isExpanded = Boolean(expandedSeqs[entry.seq]);
            const levelMeta = getLevelStyle(entry.level || 'INFO');
            const LevelIcon = levelMeta.Icon;
            const inspectTarget =
              entry.finding_id || entry.tool_call_id || entry.step_id || entry.agent_id;

            return (
              <div
                key={`${entry.event_id}:${entry.seq}`}
                data-testid={`log-row-${entry.seq}`}
                data-seq={entry.seq}
                data-level={entry.level}
                className={`rounded-lg border ${levelMeta.row} bg-slate-900/60 p-2 text-xs`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <span className="font-mono text-slate-400">#{entry.seq}</span>
                    <span
                      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${levelMeta.badge}`}
                    >
                      <LevelIcon className="w-3 h-3" />
                      <span title={entry.level}>{displayValue(entry.level, lang)}</span>
                    </span>
                    <span className="font-mono text-slate-400">{entry.timestamp_utc}</span>
                    <span title={entry.type} data-event-type={entry.type} className="font-mono font-semibold text-slate-200">{displayValue(entry.type, lang)}</span>
                    <span className="text-slate-300 break-words">
                      {redactSecretString(entry.summary)}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    {inspectTarget && (
                      <button
                        type="button"
                        aria-label={`${vi ? 'Xem chi tiết' : 'Inspect'} ${inspectTarget}`}
                        onClick={() => handleInspectLogEntity(entry)}
                        className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-blue-300 hover:border-blue-500 cursor-pointer"
                      >
                        {entry.summary?.includes(inspectTarget)
                          ? vi
                            ? 'Chi tiết'
                            : 'Inspect'
                          : inspectTarget}
                      </button>
                    )}
                    <button
                      type="button"
                      aria-expanded={isExpanded}
                      onClick={() => toggleRawJson(entry.seq)}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300 hover:border-slate-500 cursor-pointer"
                    >
                      {isExpanded ? (
                        <ChevronDown className="w-3 h-3" />
                      ) : (
                        <ChevronRight className="w-3 h-3" />
                      )}
                      <span>{t.rawJson}</span>
                    </button>
                  </div>
                </div>

                {isExpanded && (
                  <pre className="mt-2 rounded border border-slate-800 bg-slate-950 p-2 font-mono text-xs text-slate-200 overflow-x-auto max-h-60">
                    {JSON.stringify(redactDisplaySecrets(entry), null, 2)}
                  </pre>
                )}
              </div>
            );
          })
        )}
      </div>
      {standalone && lastPage > 0 && (
        <div className="wb-log-pages">
          <button type="button" disabled={page === 0} onClick={() => setPageIndex(page - 1)}>{vi ? 'Trước' : 'Previous'}</button>
          <span>{vi ? 'Trang' : 'Page'} {page + 1}/{lastPage + 1}</span>
          <button type="button" disabled={page === lastPage} onClick={() => setPageIndex(page + 1)}>{vi ? 'Sau' : 'Next'}</button>
        </div>
      )}
      </>}
    </section>
  );
};
