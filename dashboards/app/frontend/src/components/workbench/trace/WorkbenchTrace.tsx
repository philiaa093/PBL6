// TypeScript · Workbench browser client · React 18 · Vite 5
import { useEffect, useRef } from 'react';
import type { AgentEvent, RunHistoryItem, RunStatus, SystemStatus } from '../../../api/types';
import { useEventStream } from '../../../hooks/useEventStream';
import { useExecutionStore } from '../../../hooks/useExecutionStore';
import { TracePanel } from './TracePanel';

export interface WorkbenchTraceProps {
  runId: string;
  run?: RunStatus | RunHistoryItem;
  live: boolean;
  reload?: number;
  status?: SystemStatus | null;
  onEvent?: (event: AgentEvent) => void;
}

export function WorkbenchTrace({ runId, run, live, status, onEvent, reload }: WorkbenchTraceProps) {
  const stream = useEventStream({ enabled: live, runId, maxEvents: 2000, batchMs: 200, onEvent });
  const { model, archiveSources, isHydrating, refetchExecution } = useExecutionStore({
    runId, status, readOnly: true, events: stream.events, seedLastSeq: stream.seedLastSeq,
  });
  const inProgress = live && !model.hasSseTerminalState;
  const wasLive = useRef(inProgress);
  const previousReload = useRef(reload);
  const lastRun = useRef(run);
  if (run) lastRun.current = run;
  useEffect(() => {
    // The final snapshot arrives after the run stops; pull it once so the
    // in-place REPLAY view does not end on a partial stream.
    if ((wasLive.current && !inProgress) || previousReload.current !== reload) void refetchExecution();
    wasLive.current = inProgress;
    previousReload.current = reload;
  }, [inProgress, reload, refetchExecution]);
  // `selected` can be empty for a run that is not on the loaded history page;
  // keep rendering the last known run instead of unmounting the panel and
  // losing the operator's pin.
  const active = run ?? lastRun.current;
  if (!active || !runId) return null;
  return <TracePanel run={active} model={model} live={inProgress}
    connection={stream.connectionStatus} onReconnect={stream.reconnect}
    loading={isHydrating} loadFailed={archiveSources?.logs === false}
    onReload={refetchExecution} />;
}
