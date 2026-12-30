// TypeScript · Workbench browser client · React 18 · Vite 5
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { apiClient } from '../api/client';
import type { AgentEvent, SseConnectionStatus } from '../api/types';

export const KNOWN_SSE_EVENTS = [
  'RUN_STARTED',
  'RUN_PAUSE_REQUESTED',
  'RUN_PAUSING',
  'RUN_PAUSED',
  'RUN_RESUME_REQUESTED',
  'RUN_RESUMING',
  'RUN_RESUMED',
  'RUN_STOP_REQUESTED',
  'RUN_STOPPING',
  'RUN_STOPPED',
  'RUN_COMPLETED',
  'RUN_FAILED',
  'EMERGENCY_STOP_ACTIVATED',
  'KILL_SWITCH_ACTIVATED',
  'PROPOSAL_WAITING_APPROVAL',
  'PROPOSAL_APPROVED',
  'PROPOSAL_REJECTED',
  'SAFETY_EVALUATION_STARTED',
  'SAFETY_PERMITTED',
  'SAFETY_DENIED',
  'AGENT_ITERATION_STARTED',
  'AGENT_REPLANNING',
  'STOP_CONDITION_REACHED',
  'PLANNER_STARTED',
  'PLANNER_PRECONDITIONS_ASSESSED',
  'PLANNER_ACTION_RANKING',
  'PLANNER_HARNESS_STARTED',
  'PLANNER_HARNESS_RESPONSE',
  'PLANNER_HARNESS_FAILED',
  'PLANNER_CONTEXT_BUILT',
  'PLANNER_CONSTRAINT_FEEDBACK',
  'PLAN_VERSION_RECORDED',
  'PLANNER_REQUEST_STARTED',
  'PLANNER_REQUEST_RETRIED',
  'PLANNER_RESPONSE_RECEIVED',
  'PLANNER_OUTPUT_INVALID',
  'PLANNER_FAILED',
  'PLANNER_PROPOSED',
  'PLANNER_FALLBACK',
  'PLANNER_TERMINAL_GUARD',
  'STEP_STARTED',
  'STEP_COMPLETED',
  'STEP_FAILED',
  'ACTION_DISPATCH_STARTED',
  'ACTION_DISPATCHED',
  'ACTION_COMPLETED',
  'ACTION_FAILED',
  'VERIFICATION_COMPLETED',
  'TOOL_CALL_STARTED',
  'TOOL_CALL_PROGRESS',
  'TOOL_CALL_COMPLETED',
  'TOOL_CALL_FAILED',
  'SCANNER_STARTED',
  'SCANNER_COMPLETED',
  'WORKFLOW_STARTED',
  'WORKFLOW_CHECK_RECORDED',
  'WORKFLOW_COMPLETED',
  'OBSERVATION_RECEIVED',
  'REVIEW_EVALUATED',
  'STATE_UPDATED',
  'BUDGET_UPDATED',
  'EVIDENCE_RECORDED',
  'EVIDENCE_VERIFIED',
  'EVIDENCE_VERIFICATION_FAILED',
  'FINDING_CREATED',
  'TRACE_RECORDED',
  'message',
] as const;

interface UseEventStreamOptions {
  runId?: string | null;
  maxEvents?: number;
  batchMs?: number;
  onEvent?: (event: AgentEvent) => void;
  enabled?: boolean;
}

export function useEventStream({
  runId,
  maxEvents = Number.POSITIVE_INFINITY,
  batchMs = 0,
  onEvent,
  enabled = true,
}: UseEventStreamOptions = {}) {
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [latestEvent, setLatestEvent] = useState<AgentEvent | null>(null);
  const [connectionStatus, setConnectionStatus] = useState<SseConnectionStatus>('DISCONNECTED');
  const [errorCount, setErrorCount] = useState<number>(0);

  const eventSourceRef = useRef<EventSource | null>(null);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef<boolean>(true);
  const lastSeqRef = useRef<number>(0);
  const currentRunIdRef = useRef<string | null | undefined>(runId);
  currentRunIdRef.current = runId;
  const prevRunIdRef = useRef<string | null | undefined>(runId);
  const supersededRunIdsRef = useRef<Set<string>>(new Set());
  const seenEventIdsRef = useRef<Set<string>>(new Set());
  const seenSeqsRef = useRef<Set<string>>(new Set());
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;
  const queue = useRef<AgentEvent[]>([]);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const drain = useCallback(() => {
    if (timer.current !== null) clearTimeout(timer.current);
    timer.current = null;
    const batch = queue.current;
    queue.current = [];
    return batch;
  }, []);
  const flush = useCallback(() => {
    const batch = drain();
    if (!batch.length) return;
    setLatestEvent(batch[batch.length - 1]);
    setEvents(prev => {
      const next = prev.concat(batch);
      return next.length > maxEvents ? next.slice(next.length - maxEvents) : next;
    });
  }, [drain, maxEvents]);

  useEffect(() => {
    if (!enabled) flush();
  }, [enabled, flush]);
  useEffect(() => () => { drain(); }, [runId, drain]);

  // Reset per-run cursor when runId changes
  if (prevRunIdRef.current !== runId) {
    if (prevRunIdRef.current) {
      supersededRunIdsRef.current.add(prevRunIdRef.current);
    }
    if (runId) {
      supersededRunIdsRef.current.delete(runId);
    }
    prevRunIdRef.current = runId;
    lastSeqRef.current = 0;
    seenEventIdsRef.current = new Set();
    seenSeqsRef.current = new Set();
  }

  const prevEffectRunIdRef = useRef<string | null | undefined>(runId);
  useEffect(() => {
    const prev = prevEffectRunIdRef.current;
    prevEffectRunIdRef.current = runId;
    if (prev && prev !== runId) {
      lastSeqRef.current = 0;
      seenEventIdsRef.current = new Set();
      seenSeqsRef.current = new Set();
      setEvents([]);
      setLatestEvent(null);
    }
  }, [runId]);

  const clearReconnectTimer = useCallback(() => {
    if (reconnectTimerRef.current !== null) {
      clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
  }, []);

  const handleIncomingMessage = useCallback(
    (e: MessageEvent) => {
      try {
        const raw = e.data;
        if (!raw) return;
        const parsed = (typeof raw === 'string' ? JSON.parse(raw) : raw) as AgentEvent;
        if (!parsed || typeof parsed.event_id !== 'string' || !parsed.event_id ||
          typeof parsed.type !== 'string' || !parsed.type) return;

        const rawSeq =
          typeof parsed.seq === 'number' && Number.isFinite(parsed.seq)
            ? parsed.seq
            : e.lastEventId && /^\d+$/.test(e.lastEventId.trim())
            ? Number(e.lastEventId.trim())
            : undefined;

        const normalized: AgentEvent =
          rawSeq !== undefined && parsed.seq == null ? { ...parsed, seq: rawSeq } : parsed;

        const activeRunId = currentRunIdRef.current;
        if (normalized.run_id && supersededRunIdsRef.current.has(normalized.run_id)) {
          return;
        }
        if (
          activeRunId &&
          normalized.run_id &&
          normalized.run_id !== activeRunId &&
          normalized.type !== 'RUN_STARTED'
        ) {
          return;
        }

        const seqKey =
          rawSeq !== undefined ? `${normalized.run_id || ''}:${rawSeq}` : null;

        if (seenEventIdsRef.current.has(normalized.event_id)) {
          return;
        }
        if (seqKey && seenSeqsRef.current.has(seqKey)) {
          return;
        }

        seenEventIdsRef.current.add(normalized.event_id);
        if (seqKey) {
          seenSeqsRef.current.add(seqKey);
        }

        if (rawSeq !== undefined && (!activeRunId || normalized.run_id === activeRunId)) {
          if (rawSeq > lastSeqRef.current) {
            lastSeqRef.current = rawSeq;
          }
        }

        queue.current.push(normalized);
        if (!batchMs || /^(RUN_(COMPLETED|STOPPED|FAILED)|EMERGENCY_STOP_ACTIVATED|KILL_SWITCH_ACTIVATED)$/.test(normalized.type)) {
          flush();
        } else if (timer.current === null) {
          timer.current = setTimeout(flush, batchMs);
        }

        if (onEventRef.current) {
          onEventRef.current(normalized);
        }
      } catch (err) {
        console.warn('Failed to parse incoming SSE event payload:', err, e.data);
      }
    },
    [batchMs, flush]
  );

  const connect = useCallback(() => {
    if (!enabled) return;
    clearReconnectTimer();

    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }

    const afterSeq = lastSeqRef.current > 0 ? lastSeqRef.current : undefined;
    const url = apiClient.getEventsUrl(runId ?? undefined, afterSeq);
    setConnectionStatus('CONNECTING');

    try {
      const es = new EventSource(url);
      eventSourceRef.current = es;

      es.onopen = () => {
        if (!mountedRef.current || eventSourceRef.current !== es) return;
        setConnectionStatus('CONNECTED');
        setErrorCount(0);
      };

      es.onerror = () => {
        if (!mountedRef.current || eventSourceRef.current !== es) return;
        const connectingState =
          typeof EventSource !== 'undefined' && typeof EventSource.CONNECTING === 'number'
            ? EventSource.CONNECTING
            : 0;
        const closedState =
          typeof EventSource !== 'undefined' && typeof EventSource.CLOSED === 'number'
            ? EventSource.CLOSED
            : 2;
        if (es.readyState === connectingState) {
          setConnectionStatus('RECONNECTING');
        } else if (es.readyState === closedState) {
          setConnectionStatus('DISCONNECTED');
          if (enabled && reconnectTimerRef.current === null) {
            reconnectTimerRef.current = setTimeout(() => {
              reconnectTimerRef.current = null;
              if (mountedRef.current && enabled) {
                connect();
              }
            }, 350);
          }
        } else {
          setConnectionStatus('ERROR');
        }
        setErrorCount((c) => c + 1);
      };

      for (const eventName of KNOWN_SSE_EVENTS) {
        es.addEventListener(eventName, handleIncomingMessage as EventListener);
      }
      es.onmessage = handleIncomingMessage;
    } catch (err) {
      console.error('Failed to construct EventSource:', err);
      setConnectionStatus('ERROR');
    }
  }, [enabled, runId, handleIncomingMessage, clearReconnectTimer]);

  useEffect(() => {
    mountedRef.current = true;
    connect();

    return () => {
      mountedRef.current = false;
      clearReconnectTimer();
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
      setConnectionStatus('DISCONNECTED');
    };
  }, [connect, clearReconnectTimer]);

  const clearEvents = useCallback(() => {
    drain();
    seenEventIdsRef.current = new Set();
    seenSeqsRef.current = new Set();
    lastSeqRef.current = 0;
    setEvents([]);
    setLatestEvent(null);
  }, [drain]);

  const seedLastSeq = useCallback((seq: number) => {
    if (Number.isFinite(seq) && seq > lastSeqRef.current) {
      lastSeqRef.current = seq;
    }
  }, []);

  const visibleEvents = useMemo(() => {
    return events.filter((ev) => !ev.run_id || !supersededRunIdsRef.current.has(ev.run_id));
  }, [events, runId]);

  const visibleLatestEvent =
    latestEvent && (!latestEvent.run_id || !supersededRunIdsRef.current.has(latestEvent.run_id))
      ? latestEvent
      : null;

  return {
    events: visibleEvents,
    latestEvent: visibleLatestEvent,
    connectionStatus,
    errorCount,
    reconnect: connect,
    clearEvents,
    seedLastSeq,
  };
}
