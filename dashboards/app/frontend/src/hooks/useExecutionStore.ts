import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { apiClient } from '../api/client';
import type {
  AgentEvent,
  RunLogEntry,
  SelectedEntity,
  SystemStatus,
  TimelineEventItem,
} from '../api/types';
import {
  applySseEvent,
  createEmptyExecutionModel,
  EMPTY_LOG_FILTERS,
  reconcileExecutionSnapshot,
  reconcileFindingsResponse,
  reconcileLogsResponse,
  reconcileSummaryResponse,
  reconcileSystemStatus,
  reconcileTimelineResponse,
  selectFilteredLogs,
  type ExecutionModelState,
  type LogFilterState,
} from '../store/runExecutionModel';

interface UseExecutionStoreOptions {
  runId?: string | null;
  status?: SystemStatus | null;
  events?: AgentEvent[];
  timelineEvents?: TimelineEventItem[];
  readOnly?: boolean;
  seedLastSeq?: (seq: number) => void;
}

interface ArchiveSources {
  runId: string;
  execution: boolean;
  findings: boolean;
  logs: boolean;
  timeline: boolean;
}

function matchesStoredLog(row: RunLogEntry, runId: string) {
  return row?.run_id === runId && Number.isSafeInteger(row.seq) && typeof row.event_id === 'string'
    && typeof row.type === 'string' && typeof row.summary === 'string' && typeof row.level === 'string';
}

function matchesTimelineEvent(event: TimelineEventItem, runId: string) {
  return event?.run_id === runId && Number.isSafeInteger(event.seq ?? event.step_index)
    && typeof event.event_id === 'string' && typeof event.type === 'string';
}

export function useExecutionStore({
  runId = null,
  status = null,
  events = [],
  timelineEvents,
  readOnly = false,
  seedLastSeq,
}: UseExecutionStoreOptions) {
  const [model, setModel] = useState<ExecutionModelState>(() =>
    createEmptyExecutionModel(runId ?? status?.run.run_id ?? null)
  );
  const [selectedEntity, setSelectedEntity] = useState<SelectedEntity | null>(null);
  const [logFilters, setLogFilters] = useState<LogFilterState>(EMPTY_LOG_FILTERS);
  const [isHydrating, setIsHydrating] = useState(false);
  const [archiveSources, setArchiveSources] = useState<ArchiveSources | null>(null);

  const activeRunIdRef = useRef<string | null>(runId ?? status?.run.run_id ?? null);
  const supersededRunIdsRef = useRef<Set<string>>(new Set());
  const prevEventsLenRef = useRef<number>(0);

  const effectiveRunId = runId ?? status?.run.run_id ?? null;

  // Clear selection and reset model when active runId changes
  useEffect(() => {
    if (activeRunIdRef.current !== effectiveRunId) {
      if (activeRunIdRef.current) {
        supersededRunIdsRef.current.add(activeRunIdRef.current);
      }
      if (effectiveRunId) {
        supersededRunIdsRef.current.delete(effectiveRunId);
      }
      activeRunIdRef.current = effectiveRunId;
      prevEventsLenRef.current = 0;
      setSelectedEntity(null);
      setLogFilters(EMPTY_LOG_FILTERS);
      setModel((prev) => {
        if (prev.runId === effectiveRunId) return prev;
        return createEmptyExecutionModel(effectiveRunId);
      });
    }
  }, [effectiveRunId]);

  // Reconcile SystemStatus updates
  useEffect(() => {
    if (!status || (runId && status.run.run_id !== runId)) return;
    setModel((prev) => reconcileSystemStatus(prev, status));
  }, [runId, status]);

  // Reconcile timelineEvents prop (used by RunDetailPage)
  useEffect(() => {
    if (!effectiveRunId || !timelineEvents || timelineEvents.length === 0) return;
    const currentEvents = timelineEvents.filter((event) => matchesTimelineEvent(event, effectiveRunId));
    if (currentEvents.length === 0) return;
    setModel((prev) =>
      reconcileTimelineResponse(prev, {
        run_id: effectiveRunId,
        events: currentEvents,
      })
    );
  }, [effectiveRunId, timelineEvents]);

  // Reconcile incoming SSE events (supports >400 events and out-of-order seq)
  useEffect(() => {
    if (!events || events.length === 0) {
      prevEventsLenRef.current = 0;
      return;
    }
    setModel((prev) => {
      let next = prev;
      for (const ev of events) {
        if (ev.run_id && supersededRunIdsRef.current.has(ev.run_id)) {
          continue;
        }
        if (runId && ev.run_id !== runId) {
          continue;
        }
        const updated = applySseEvent(next, ev);
        if (updated !== next) {
          next = updated;
        }
      }
      return next;
    });
    prevEventsLenRef.current = events.length;
  }, [events, runId]);

  const prevModelRunIdRef = useRef<string | null>(model.runId);
  useEffect(() => {
    if (prevModelRunIdRef.current !== model.runId) {
      prevModelRunIdRef.current = model.runId;
      activeRunIdRef.current = model.runId;
      setSelectedEntity(null);
      setLogFilters(EMPTY_LOG_FILTERS);
    }
  }, [model.runId]);

  const hydrateRun = useCallback(
    async (targetRunId: string, isCancelled?: () => boolean) => {
      setIsHydrating(true);
      try {
        const [execRes, logsRes, findingsRes, timelineRes, summaryRes] =
          await Promise.allSettled([
            apiClient.getRunExecution(targetRunId),
            apiClient.getRunLogs(targetRunId, { limit: 2000 }),
            apiClient.getRunFindings(targetRunId),
            apiClient.getRunTimeline(targetRunId),
            apiClient.getRunSummary(targetRunId),
          ]);

        if (isCancelled?.() || activeRunIdRef.current !== targetRunId) return;
        const rawGraph = execRes.status === 'fulfilled' ? execRes.value : null;
        const graph = rawGraph?.run_id === targetRunId && typeof rawGraph.state === 'string'
          && Array.isArray(rawGraph.agents) && rawGraph.agents.every((agent) => typeof agent?.agent_id === 'string'
            && Array.isArray(agent.step_ids) && Array.isArray(agent.tool_call_ids))
          && Array.isArray(rawGraph.steps) && rawGraph.steps.every((step) => typeof step?.step_id === 'string'
            && typeof step.agent_id === 'string' && Array.isArray(step.tool_call_ids) && Array.isArray(step.finding_ids))
          && Array.isArray(rawGraph.tool_calls) && rawGraph.tool_calls.every((call) => typeof call?.tool_call_id === 'string'
            && typeof call.agent_id === 'string' && typeof call.tool_name === 'string' && Array.isArray(call.stages_completed)
            && Array.isArray(call.evidence_ids) && Array.isArray(call.finding_ids))
          && Array.isArray(rawGraph.edges) && rawGraph.edges.every((edge) => typeof edge?.edge_id === 'string'
            && typeof edge.source === 'string' && typeof edge.target === 'string') ? rawGraph : null;
        const logs = logsRes.status === 'fulfilled' && logsRes.value?.run_id === targetRunId && Array.isArray(logsRes.value.items) ? logsRes.value : null;
        const timeline = timelineRes.status === 'fulfilled' && timelineRes.value?.run_id === targetRunId && Array.isArray(timelineRes.value.events) ? timelineRes.value : null;
        const summary = summaryRes.status === 'fulfilled' && summaryRes.value?.run_id === targetRunId ? summaryRes.value : null;
        setArchiveSources({ runId: targetRunId, execution: Boolean(graph), logs: Boolean(logs), timeline: Boolean(timeline),
          findings: findingsRes.status === 'fulfilled' && findingsRes.value?.run_id === targetRunId && Array.isArray(findingsRes.value.items),
        });
        setModel((prev) => {
          if (activeRunIdRef.current !== targetRunId) return prev;
          let next = prev.runId === targetRunId ? prev : createEmptyExecutionModel(targetRunId);
          if (graph) {
            next = reconcileExecutionSnapshot(next, graph);
          }
          if (summary) {
            next = reconcileSummaryResponse(next, summary);
          }
          if (logs) {
            next = reconcileLogsResponse(next, { ...logs, items: logs.items.filter((item) => matchesStoredLog(item, targetRunId)) });
          }
          if (timeline && (!logs || readOnly)) {
            next = reconcileTimelineResponse(next, { ...timeline, events: timeline.events.filter((event) => matchesTimelineEvent(event, targetRunId)) });
          }
          if (findingsRes.status === 'fulfilled' && findingsRes.value?.run_id === targetRunId && Array.isArray(findingsRes.value.items)) {
            next = reconcileFindingsResponse(next, findingsRes.value);
          }
          if (seedLastSeq && next.lastSeq > 0) {
            seedLastSeq(next.lastSeq);
          }
          return next;
        });
      } finally {
        if (!isCancelled?.() && activeRunIdRef.current === targetRunId) {
          setIsHydrating(false);
        }
      }
    },
    [readOnly, seedLastSeq]
  );

  // Hydrate REST execution/logs/findings/timeline/summary on runId change or reload
  useEffect(() => {
    if (!effectiveRunId) return;
    let cancelled = false;
    void hydrateRun(effectiveRunId, () => cancelled);
    return () => {
      cancelled = true;
    };
  }, [effectiveRunId, hydrateRun]);

  const refetchExecution = useCallback(async () => {
    const targetId = activeRunIdRef.current || model.runId;
    if (!targetId) return;
    await hydrateRun(targetId);
  }, [hydrateRun, model.runId]);

  const clearFilter = useCallback(() => {
    setSelectedEntity(null);
    setLogFilters(EMPTY_LOG_FILTERS);
  }, []);

  const switchingRun = Boolean(effectiveRunId && model.runId !== effectiveRunId);
  const visibleModel = useMemo(() => switchingRun ? createEmptyExecutionModel(effectiveRunId) : model,
    [effectiveRunId, model, switchingRun]);
  const visibleSelection = switchingRun ? null : selectedEntity;
  const visibleLogFilters = switchingRun ? EMPTY_LOG_FILTERS : logFilters;
  const filteredLogs = useMemo(() => selectFilteredLogs(visibleModel, visibleLogFilters, visibleSelection),
    [visibleModel, visibleLogFilters, visibleSelection]);

  const refreshStoredLogs = useCallback(async (afterSeq: number, cancelled: () => boolean) => {
    if (!effectiveRunId || archiveSources?.runId !== effectiveRunId) return;
    if (archiveSources.logs) {
      const page = await apiClient.getRunLogs(effectiveRunId, { after_seq: afterSeq, limit: 2000 });
      if (cancelled() || activeRunIdRef.current !== effectiveRunId || page.run_id !== effectiveRunId) return;
      const items = page.items.filter((item) => matchesStoredLog(item, effectiveRunId) && item.seq > afterSeq);
      if (items.length) setModel((prev) => prev.runId === effectiveRunId ? reconcileLogsResponse(prev, { ...page, items }) : prev);
    } else if (archiveSources.timeline) {
      const page = await apiClient.getRunTimeline(effectiveRunId);
      if (cancelled() || activeRunIdRef.current !== effectiveRunId || page.run_id !== effectiveRunId) return;
      const events = page.events.filter((item) => matchesTimelineEvent(item, effectiveRunId) && (item.seq ?? item.step_index) > afterSeq);
      if (events.length) setModel((prev) => prev.runId === effectiveRunId ? reconcileTimelineResponse(prev, { ...page, events }) : prev);
    }
  }, [effectiveRunId, archiveSources]);

  return {
    model: visibleModel,
    selectedEntity: visibleSelection,
    setSelectedEntity,
    logFilters: visibleLogFilters,
    setLogFilters,
    clearFilter,
    filteredLogs,
    isHydrating,
    refetchExecution,
    refreshStoredLogs,
    archiveSources: archiveSources?.runId === effectiveRunId ? archiveSources : null,
    readOnly,
  };
}
