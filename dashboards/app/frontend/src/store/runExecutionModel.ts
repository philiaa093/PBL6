import type {
  AgentEvent,
  AgentExecutionNode,
  DataOrigin,
  EnrichedFindingItem,
  ExecutionEdge,
  ExecutionGraphResponse,
  ExecutionStepNode,
  FindingsListResponse,
  LogLevel,
  ReviewVerdictRecord,
  RunLogEntry,
  RunLogsResponse,
  RunSummaryResponse,
  RunTimelineResponse,
  SelectedEntity,
  SystemStatus,
  ToolCallRecord,
} from '../api/types';
import { redactDisplaySecrets, redactSecretString } from '../utils/redactSecrets';
import { mergeStepDecision, readStepDecision, reconcileObservability, redactObservabilityDetails } from './observabilityRecords';

export interface LogFilterState {
  search: string;
  level: string;
  agentId: string;
  stepId: string;
  tool: string;
  startTime: string;
  endTime: string;
}

export const EMPTY_LOG_FILTERS: LogFilterState = {
  search: '',
  level: '',
  agentId: '',
  stepId: '',
  tool: '',
  startTime: '',
  endTime: '',
};

export interface ExecutionModelState {
  runId: string | null;
  goal: string;
  state: string;
  mode: string;
  controlMode: string;
  executionScope: string;
  targetId: string;
  dataOrigin: DataOrigin | string | null;
  simulated: boolean;
  startedAtUtc: string | null;
  endedAtUtc: string | null;
  durationMs: number | null;
  stopReason: string | null;
  error: string | null;
  agentsById: Record<string, AgentExecutionNode>;
  agentOrder: string[];
  stepsById: Record<string, ExecutionStepNode>;
  reviewsById: Record<string, ReviewVerdictRecord>;
  stepOrder: string[];
  toolCallsById: Record<string, ToolCallRecord>;
  toolCallOrder: string[];
  edgesById: Record<string, ExecutionEdge>;
  edgeOrder: string[];
  logs: RunLogEntry[];
  findings: EnrichedFindingItem[];
  plannedScope: Record<string, unknown>;
  summary: Record<string, unknown>;
  seenEventIds: Record<string, true>;
  seenSeqs: Record<number, true>;
  entityMaxSeq: Record<string, number>;
  lastSeq: number;
  hasExecutionSnapshot: boolean;
  hasSseLiveState: boolean;
  hasSseTerminalState: boolean;
}

const TERMINAL_STATES = new Set([
  'COMPLETED',
  'PASS',
  'FAILED',
  'DENIED',
  'BLOCKED',
  'SKIPPED',
  'TIMEOUT',
  'CANCELLED',
  'STOPPED',
  'RETRIED',
]);

export function isTerminalState(state: string | null | undefined): boolean {
  if (!state) return false;
  return TERMINAL_STATES.has(state.toUpperCase());
}

export function createEmptyExecutionModel(runId: string | null = null): ExecutionModelState {
  return {
    runId,
    goal: '',
    state: 'IDLE',
    mode: '',
    controlMode: '',
    executionScope: '',
    targetId: '',
    dataOrigin: null,
    simulated: false,
    startedAtUtc: null,
    endedAtUtc: null,
    durationMs: null,
    stopReason: null,
    error: null,
    agentsById: {},
    agentOrder: [],
    stepsById: {},
    reviewsById: {},
    stepOrder: [],
    toolCallsById: {},
    toolCallOrder: [],
    edgesById: {},
    edgeOrder: [],
    logs: [],
    findings: [],
    plannedScope: {},
    summary: {},
    seenEventIds: {},
    seenSeqs: {},
    entityMaxSeq: {},
    lastSeq: 0,
    hasExecutionSnapshot: false,
    hasSseLiveState: false,
    hasSseTerminalState: false,
  };
}

export function classifyEventLevel(
  evType: string,
  payload?: Record<string, unknown> | null
): LogLevel {
  const p = payload && typeof payload === 'object' ? payload : {};
  const stateVal = String(p.state ?? p.status ?? '').toUpperCase();
  if (
    evType === 'RUN_FAILED' ||
    evType === 'ACTION_FAILED' ||
    evType === 'TOOL_CALL_FAILED' ||
    evType === 'PLANNER_FAILED' ||
    evType === 'PLANNER_OUTPUT_INVALID' ||
    evType === 'EVIDENCE_VERIFICATION_FAILED' ||
    evType === 'STEP_FAILED' ||
    stateVal === 'FAILED' ||
    stateVal === 'TIMEOUT' ||
    stateVal === 'ERROR' ||
    Boolean(p.error)
  ) {
    return 'ERROR';
  }
  if (
    evType === 'FINDING_CREATED' ||
    evType === 'SAFETY_DENIED' ||
    evType === 'EMERGENCY_STOP_ACTIVATED' ||
    evType === 'KILL_SWITCH_ACTIVATED' ||
    evType === 'PROPOSAL_REJECTED' ||
    (evType === 'VERIFICATION_COMPLETED' &&
      ['VERIFIED_IN_LAB', 'SIGNAL', 'CANDIDATE'].includes(String(p.classification ?? ''))) ||
    (evType === 'WORKFLOW_CHECK_RECORDED' && stateVal === 'FAIL')
  ) {
    return 'SECURITY';
  }
  if (
    evType === 'PLANNER_FALLBACK' ||
    evType === 'PLANNER_REQUEST_RETRIED' ||
    evType === 'PLANNER_TERMINAL_GUARD' ||
    evType === 'RUN_PAUSED' ||
    evType === 'RUN_STOPPED' ||
    evType === 'STOP_CONDITION_REACHED' ||
    stateVal === 'DENIED' ||
    stateVal === 'BLOCKED' ||
    stateVal === 'CANCELLED' ||
    stateVal === 'RETRIED'
  ) {
    return 'WARN';
  }
  return 'INFO';
}

export function formatEventSummary(
  evType: string,
  raw: Record<string, unknown>,
  payload: Record<string, unknown>
): string {
  const actionId = String(raw.action_id ?? payload.action_id ?? 'UNKNOWN');
  let desc: string;
  if (evType === 'RUN_STARTED') {
    desc = `Run initialized in ${String(payload.control_mode ?? 'UNKNOWN')} mode.`;
  } else if (evType === 'PLANNER_PROPOSED') {
    desc = `Planner proposed ${actionId} (${String(payload.actual_mode ?? 'UNKNOWN')}).`;
  } else if (evType === 'SAFETY_PERMITTED') {
    desc = `Safety Gate permitted ${actionId}.`;
  } else if (evType === 'SAFETY_DENIED') {
    desc = `Safety Gate denied ${actionId}: ${String(payload.reason ?? 'Policy violation')}.`;
  } else if (evType === 'ACTION_DISPATCHED') {
    desc = `Network action ${actionId} dispatched to isolated ShopLab target.`;
  } else if (evType === 'OBSERVATION_RECEIVED') {
    desc = `Observation recorded (${String(payload.new_facts_count ?? 0)} new fact(s)).`;
  } else if (evType === 'EVIDENCE_RECORDED') {
    desc = `Cryptographic evidence persisted (${String(payload.evidence_id ?? raw.evidence_id ?? 'EV')}).`;
  } else if (evType === 'EVIDENCE_VERIFIED') {
    desc = `Hash integrity verified (${String(payload.records ?? 0)} record(s)).`;
  } else if (evType === 'TOOL_CALL_STARTED') {
    desc = `Started ${String(payload.tool_name ?? actionId)} (attempt ${String(payload.attempt ?? raw.attempt ?? 1)}).`;
  } else if (evType === 'TOOL_CALL_PROGRESS') {
    const lastAct = typeof payload.last_activity === 'string' ? payload.last_activity : '';
    desc =
      lastAct ||
      `${String(payload.tool_name ?? 'Tool')} progress: ${String(payload.stage ?? '')}`.trim();
  } else if (evType === 'TOOL_CALL_COMPLETED' || evType === 'TOOL_CALL_FAILED') {
    const lastAct = typeof payload.last_activity === 'string' ? payload.last_activity : '';
    desc =
      lastAct ||
      `${String(payload.tool_name ?? 'Tool')} ${String(payload.state ?? evType)}.`;
  } else if (evType === 'WORKFLOW_CHECK_RECORDED') {
    desc = `Workflow check ${String(payload.check ?? '')}: ${String(payload.state ?? payload.status ?? '')} (${String(payload.method ?? '')} ${String(payload.route ?? '')}).`;
  } else if (evType === 'FINDING_CREATED') {
    desc = `Recorded ${String(payload.findings_added ?? payload.findings_count ?? 1)} finding(s) for ${actionId}.`;
  } else if (evType === 'RUN_COMPLETED' || evType === 'RUN_FAILED' || evType === 'RUN_STOPPED') {
    desc = `Execution ended. Reason: ${String(payload.stop_reason ?? payload.error ?? 'FINISHED')}.`;
  } else {
    const lastAct = typeof payload.last_activity === 'string' ? payload.last_activity : '';
    desc = lastAct || `Execution step ${evType} logged.`;
  }
  return redactSecretString(desc);
}

function sortLogsAsc(logs: RunLogEntry[]): RunLogEntry[] {
  return [...logs].sort((a, b) => {
    if (a.seq !== b.seq) return a.seq - b.seq;
    return (a.timestamp_utc || '').localeCompare(b.timestamp_utc || '');
  });
}

function sanitizeLogEntry(entry: RunLogEntry): RunLogEntry {
  return {
    ...entry,
    summary: redactSecretString(entry.summary || ''),
    details: redactObservabilityDetails(entry.details || {}, entry.run_id),
  };
}

function computeDurationMs(start: string | null | undefined, end: string | null | undefined): number | null {
  if (!start || !end) return null;
  const s = Date.parse(start);
  const e = Date.parse(end);
  if (!Number.isFinite(s) || !Number.isFinite(e) || e < s) return null;
  return e - s;
}

function resolveOriginAndSimulated(
  incomingOrigin: string | null | undefined,
  incomingSimulated: boolean | null | undefined,
  existingOrigin: DataOrigin | string | null,
  existingSimulated: boolean
): { dataOrigin: DataOrigin | string | null; simulated: boolean } {
  const origin = incomingOrigin ?? existingOrigin;
  let simulated = existingSimulated;
  if (typeof incomingSimulated === 'boolean') {
    simulated = incomingSimulated;
  } else if (origin === 'SIMULATED_FIXTURE') {
    simulated = true;
  } else if (origin === 'REAL_LAB') {
    simulated = false;
  }
  return { dataOrigin: origin, simulated };
}

export function reconcileSystemStatus(
  state: ExecutionModelState,
  status: SystemStatus
): ExecutionModelState {
  const incomingRunId = status.run?.run_id ?? null;
  let base = state;
  if (incomingRunId !== state.runId) {
    base = createEmptyExecutionModel(incomingRunId);
  }
  const run = status.run;
  const { dataOrigin, simulated } = resolveOriginAndSimulated(
    run.data_origin,
    run.simulated,
    base.dataOrigin,
    base.simulated
  );

  // Preserve SSE terminal state, authoritative /execution snapshot state, or active SSE state
  const baseStateUpper = (base.state || '').toUpperCase();
  const runStateUpper = (run.state || '').toUpperCase();
  const isBasePausedOrWaiting =
    base.hasSseLiveState &&
    (baseStateUpper === 'PAUSED' ||
      baseStateUpper === 'PAUSING' ||
      baseStateUpper === 'RESUMING' ||
      baseStateUpper === 'WAITING_FOR_APPROVAL');
  const isBaseStopping = base.hasSseLiveState && baseStateUpper === 'STOPPING';
  const hasSseResolvedWaiting =
    base.hasSseLiveState &&
    baseStateUpper === 'RUNNING' &&
    (base.entityMaxSeq['run:clearWaiting'] ?? 0) > 0;
  const isStatusPausedOrWaiting =
    runStateUpper === 'PAUSED' ||
    runStateUpper === 'PAUSING' ||
    runStateUpper === 'RESUMING' ||
    runStateUpper === 'WAITING_FOR_APPROVAL';
  const isBaseActiveSse =
    base.hasSseLiveState &&
    (baseStateUpper === 'RUNNING' || isBasePausedOrWaiting || isBaseStopping);
  const isStatusPreRun =
    !run.state ||
    runStateUpper === 'IDLE' ||
    runStateUpper === 'NOT_RUN' ||
    runStateUpper === 'PENDING' ||
    runStateUpper === 'STARTING';
  const isStatusStaleRunning = isStatusPreRun || runStateUpper === 'RUNNING';

  let nextRunState: string = run.state || base.state;
  if (base.hasSseTerminalState) {
    nextRunState = base.state;
  } else if (base.hasExecutionSnapshot) {
    nextRunState = base.state;
  } else if (isTerminalState(base.state) && !isTerminalState(run.state)) {
    nextRunState = base.state;
  } else if (isBaseStopping && !isTerminalState(run.state)) {
    nextRunState = base.state;
  } else if (base.hasSseLiveState && baseStateUpper === 'PAUSED' && runStateUpper === 'PAUSING') {
    nextRunState = base.state;
  } else if (
    base.hasSseLiveState &&
    baseStateUpper === 'RESUMING' &&
    (runStateUpper === 'PAUSED' || runStateUpper === 'PAUSING')
  ) {
    nextRunState = base.state;
  } else if (isBasePausedOrWaiting && isStatusStaleRunning) {
    nextRunState = base.state;
  } else if (hasSseResolvedWaiting && isStatusPausedOrWaiting) {
    nextRunState = base.state;
  } else if (isBaseActiveSse && isStatusPreRun) {
    nextRunState = base.state;
  }

  const startedAtUtc = base.hasExecutionSnapshot
    ? base.startedAtUtc ?? run.started_at_utc ?? null
    : base.hasSseLiveState && base.startedAtUtc && !run.started_at_utc
    ? base.startedAtUtc
    : run.started_at_utc ?? base.startedAtUtc;
  const endedAtUtc = base.hasSseTerminalState
    ? base.endedAtUtc ?? run.ended_at_utc ?? null
    : base.hasExecutionSnapshot
    ? base.endedAtUtc ?? null
    : run.ended_at_utc ?? base.endedAtUtc;

  const isNonTerminalState = [
    'IDLE',
    'PENDING',
    'STARTING',
    'RUNNING',
    'PAUSING',
    'PAUSED',
    'RESUMING',
    'STOPPING',
    'WAITING_FOR_APPROVAL',
  ].includes((nextRunState || '').toUpperCase());
  const durationMs = base.hasSseTerminalState
    ? base.durationMs ?? run.duration_ms ?? computeDurationMs(startedAtUtc, endedAtUtc)
    : base.hasExecutionSnapshot
    ? base.durationMs
    : run.duration_ms !== undefined
    ? run.duration_ms
    : isNonTerminalState
    ? null
    : base.durationMs ?? computeDurationMs(startedAtUtc, endedAtUtc);

  const rawGoal =
    run.goal ||
    base.goal ||
    (run.scenario && run.target ? `${run.scenario} · ${run.target}` : base.goal);

  return {
    ...base,
    runId: incomingRunId,
    goal: rawGoal ? redactSecretString(rawGoal) : rawGoal,
    state: nextRunState,
    mode: run.mode || base.mode,
    controlMode: run.control_mode || base.controlMode,
    executionScope: run.execution_scope || base.executionScope,
    targetId: run.target || base.targetId,
    dataOrigin,
    simulated,
    startedAtUtc,
    endedAtUtc,
    durationMs,
    stopReason: base.hasSseTerminalState ? base.stopReason : run.stop_reason ?? base.stopReason,
    error: base.hasSseTerminalState
      ? base.error
      : run.error
      ? redactSecretString(run.error)
      : base.error,
  };
}

export function reconcileSummaryResponse(
  state: ExecutionModelState,
  summary: RunSummaryResponse
): ExecutionModelState {
  if (state.runId && summary.run_id !== state.runId) return state;
  const rawSummaryGoal = (summary as RunSummaryResponse & { goal?: string }).goal;
  const redactedSummaryGoal =
    typeof rawSummaryGoal === 'string' && rawSummaryGoal
      ? redactSecretString(rawSummaryGoal)
      : '';
  if (state.hasSseTerminalState || state.hasExecutionSnapshot) {
    return {
      ...state,
      goal: state.goal || redactedSummaryGoal || state.goal,
      stopReason:
        state.stopReason ??
        (state.state === summary.status ? summary.stop_reason ?? null : null),
    };
  }
  const { dataOrigin, simulated } = resolveOriginAndSimulated(
    summary.data_origin,
    summary.simulated,
    state.dataOrigin,
    state.simulated
  );
  const startedAtUtc = summary.started_at_utc ?? state.startedAtUtc;
  const endedAtUtc = summary.ended_at_utc ?? state.endedAtUtc;
  const durationMs =
    summary.duration_ms !== undefined
      ? summary.duration_ms
      : state.durationMs ?? computeDurationMs(startedAtUtc, endedAtUtc);

  const stateUpper = (state.state || '').toUpperCase();
  const summaryUpper = (summary.status || '').toUpperCase();
  const isStatePausedOrWaiting =
    state.hasSseLiveState &&
    (stateUpper === 'PAUSED' ||
      stateUpper === 'PAUSING' ||
      stateUpper === 'RESUMING' ||
      stateUpper === 'WAITING_FOR_APPROVAL');
  const isStateStopping = state.hasSseLiveState && stateUpper === 'STOPPING';
  const hasSseResolvedWaiting =
    state.hasSseLiveState &&
    stateUpper === 'RUNNING' &&
    (state.entityMaxSeq['run:clearWaiting'] ?? 0) > 0;
  const isSummaryPausedOrWaiting =
    summaryUpper === 'PAUSED' ||
    summaryUpper === 'PAUSING' ||
    summaryUpper === 'RESUMING' ||
    summaryUpper === 'WAITING_FOR_APPROVAL';
  const isSummaryPreRun =
    !summary.status ||
    summaryUpper === 'IDLE' ||
    summaryUpper === 'NOT_RUN' ||
    summaryUpper === 'PENDING' ||
    summaryUpper === 'STARTING';
  const isSummaryPreRunOrRunning = isSummaryPreRun || summaryUpper === 'RUNNING';
  const nextSummaryState =
    isTerminalState(state.state) && !isTerminalState(summary.status)
      ? state.state
      : isStateStopping && !isTerminalState(summary.status)
      ? state.state
      : state.hasSseLiveState && stateUpper === 'PAUSED' && summaryUpper === 'PAUSING'
      ? state.state
      : state.hasSseLiveState &&
        stateUpper === 'RESUMING' &&
        (summaryUpper === 'PAUSED' || summaryUpper === 'PAUSING')
      ? state.state
      : isStatePausedOrWaiting && isSummaryPreRunOrRunning
      ? state.state
      : hasSseResolvedWaiting && isSummaryPausedOrWaiting
      ? state.state
      : state.hasSseLiveState && stateUpper === 'RUNNING' && isSummaryPreRun
      ? state.state
      : summary.status || state.state;

  return {
    ...state,
    runId: summary.run_id,
    goal: redactedSummaryGoal || state.goal,
    state: nextSummaryState,
    mode: summary.mode || state.mode,
    targetId: summary.target || state.targetId,
    dataOrigin,
    simulated,
    startedAtUtc,
    endedAtUtc,
    durationMs,
    stopReason: summary.stop_reason ?? state.stopReason,
  };
}

export function reconcileExecutionSnapshot(
  state: ExecutionModelState,
  exec: ExecutionGraphResponse
): ExecutionModelState {
  if (state.runId && state.runId !== exec.run_id) return state;
  const base = state;

  const agentsById: Record<string, AgentExecutionNode> = { ...base.agentsById };
  const agentOrder = [...base.agentOrder];
  for (const agent of exec.agents || []) {
    const existing = agentsById[agent.agent_id];
    const hasLiveSse = (base.entityMaxSeq[`agent:${agent.agent_id}`] ?? 0) > 0;
    const keepExistingTerminal = existing && isTerminalState(existing.state) && !isTerminalState(agent.state);
    const preserveLive = Boolean(existing && (hasLiveSse || keepExistingTerminal));
    agentsById[agent.agent_id] = {
      ...agent,
      state: preserveLive ? existing.state : agent.state,
      current_step_id: hasLiveSse ? existing.current_step_id : agent.current_step_id,
      current_action: hasLiveSse ? existing.current_action : agent.current_action,
      ended_at_utc: hasLiveSse ? existing.ended_at_utc : agent.ended_at_utc,
      duration_ms: hasLiveSse ? existing.duration_ms : agent.duration_ms,
      tool_call_ids: hasLiveSse
        ? Array.from(new Set([...(agent.tool_call_ids || []), ...(existing.tool_call_ids || [])]))
        : agent.tool_call_ids,
      step_ids: hasLiveSse
        ? Array.from(new Set([...(agent.step_ids || []), ...(existing.step_ids || [])]))
        : agent.step_ids,
      error: preserveLive
        ? existing.error ?? (agent.error ? redactSecretString(agent.error) : agent.error)
        : agent.error
        ? redactSecretString(agent.error)
        : agent.error,
      details: agent.details ? redactDisplaySecrets(agent.details) : agent.details,
    };
    if (!agentOrder.includes(agent.agent_id)) agentOrder.push(agent.agent_id);
  }

  const stepsById: Record<string, ExecutionStepNode> = { ...base.stepsById };
  const stepOrder = [...base.stepOrder];
  for (const step of exec.steps || []) {
    const existing = stepsById[step.step_id];
    const hasLiveSse = (base.entityMaxSeq[`step:${step.step_id}`] ?? 0) > 0;
    const keepExistingTerminal = existing && isTerminalState(existing.state) && !isTerminalState(step.state);
    const preserveLive = Boolean(existing && (hasLiveSse || keepExistingTerminal));
    stepsById[step.step_id] = {
      ...step,
      decision: mergeStepDecision(existing?.decision, readStepDecision(step.decision, step.step_id, step.iteration, exec.run_id)),
      review_id: existing?.review_id ?? (step.review_id ? redactSecretString(step.review_id) : step.review_id),
      resource_ref: step.resource_ref ? redactSecretString(step.resource_ref) : step.resource_ref,
      state: preserveLive ? existing.state : step.state,
      waiting_for: preserveLive ? existing.waiting_for ?? null : step.waiting_for ?? null,
      ended_at_utc: hasLiveSse ? existing.ended_at_utc : step.ended_at_utc,
      updated_at_utc: hasLiveSse ? existing.updated_at_utc : step.updated_at_utc,
      duration_ms: hasLiveSse ? existing.duration_ms : step.duration_ms,
      error: preserveLive
        ? existing.error ?? (step.error ? redactSecretString(step.error) : step.error)
        : step.error
        ? redactSecretString(step.error)
        : step.error,
    };
    if (!stepOrder.includes(step.step_id)) stepOrder.push(step.step_id);
  }

  const toolCallsById: Record<string, ToolCallRecord> = { ...base.toolCallsById };
  const toolCallOrder = [...base.toolCallOrder];
  for (const tc of exec.tool_calls || []) {
    const existing = toolCallsById[tc.tool_call_id];
    const hasLiveSse = (base.entityMaxSeq[`tool:${tc.tool_call_id}`] ?? 0) > 0;
    const keepExistingTerminal = existing && isTerminalState(existing.state) && !isTerminalState(tc.state);
    const preserveLive = Boolean(existing && (hasLiveSse || keepExistingTerminal));
    const redactedTarget = tc.target ? redactSecretString(tc.target) : tc.target;
    toolCallsById[tc.tool_call_id] = {
      ...tc,
      target: hasLiveSse ? existing.target ?? redactedTarget : redactedTarget,
      state: preserveLive ? existing.state : tc.state,
      stage: hasLiveSse ? existing.stage ?? tc.stage : tc.stage,
      stages_completed: hasLiveSse
        ? Array.from(new Set([...(tc.stages_completed || []), ...(existing.stages_completed || [])]))
        : tc.stages_completed,
      last_activity: hasLiveSse
        ? existing.last_activity ?? (tc.last_activity ? redactSecretString(tc.last_activity) : tc.last_activity)
        : tc.last_activity
        ? redactSecretString(tc.last_activity)
        : tc.last_activity,
      ended_at_utc: hasLiveSse ? existing.ended_at_utc : tc.ended_at_utc,
      updated_at_utc: hasLiveSse ? existing.updated_at_utc : tc.updated_at_utc,
      duration_ms: hasLiveSse ? existing.duration_ms ?? tc.duration_ms : tc.duration_ms,
      config: redactDisplaySecrets(tc.config || {}),
      tool_details: redactDisplaySecrets({
        ...(tc.tool_details || {}),
        ...(hasLiveSse ? existing.tool_details || {} : {}),
      }),
      metrics: hasLiveSse && existing.metrics ? { ...(tc.metrics || {}), ...existing.metrics } : tc.metrics,
      error: preserveLive
        ? existing.error ?? (tc.error ? redactSecretString(tc.error) : tc.error)
        : tc.error
        ? redactSecretString(tc.error)
        : tc.error,
    };
    if (!toolCallOrder.includes(tc.tool_call_id)) toolCallOrder.push(tc.tool_call_id);
  }

  const edgesById: Record<string, ExecutionEdge> = { ...base.edgesById };
  const edgeOrder = [...base.edgeOrder];
  for (const edge of exec.edges || []) {
    const existingEdge = edgesById[edge.edge_id];
    const linkedTc = edge.tool_call_id ? toolCallsById[edge.tool_call_id] : toolCallsById[edge.target];
    const linkedAgent = agentsById[edge.target];
    const liveActive = Boolean(
      existingEdge?.active ||
        linkedTc?.state === 'RUNNING' ||
        linkedTc?.state === 'STARTING' ||
        (edge.kind === 'delegate' && linkedAgent?.state === 'RUNNING')
    );
    edgesById[edge.edge_id] = {
      ...edge,
      state: liveActive ? 'RUNNING' : existingEdge?.state ?? edge.state,
      active: liveActive || edge.active,
    };
    if (!edgeOrder.includes(edge.edge_id)) edgeOrder.push(edge.edge_id);
  }

  const { dataOrigin, simulated } = resolveOriginAndSimulated(
    exec.data_origin,
    exec.simulated,
    base.dataOrigin,
    base.simulated
  );

  const baseStateUpper = (base.state || '').toUpperCase();
  const execStateUpper = (exec.state || '').toUpperCase();
  const isBasePausedOrWaiting =
    base.hasSseLiveState &&
    (baseStateUpper === 'PAUSED' ||
      baseStateUpper === 'PAUSING' ||
      baseStateUpper === 'RESUMING' ||
      baseStateUpper === 'WAITING_FOR_APPROVAL');
  const isBaseStopping = base.hasSseLiveState && baseStateUpper === 'STOPPING';
  const hasSseResolvedWaiting =
    base.hasSseLiveState &&
    baseStateUpper === 'RUNNING' &&
    (base.entityMaxSeq['run:clearWaiting'] ?? 0) > 0;
  const isExecPausedOrWaiting =
    execStateUpper === 'PAUSED' ||
    execStateUpper === 'PAUSING' ||
    execStateUpper === 'RESUMING' ||
    execStateUpper === 'WAITING_FOR_APPROVAL';
  const isBaseActiveSse =
    base.hasSseLiveState &&
    (baseStateUpper === 'RUNNING' || isBasePausedOrWaiting || isBaseStopping);
  const isExecPreRun =
    !exec.state ||
    execStateUpper === 'IDLE' ||
    execStateUpper === 'NOT_RUN' ||
    execStateUpper === 'PENDING' ||
    execStateUpper === 'STARTING';
  const isExecStaleRunning = isExecPreRun || execStateUpper === 'RUNNING';

  let nextState = exec.state || base.state;
  if (base.hasSseTerminalState) {
    nextState = base.state;
  } else if (base.hasSseLiveState && isTerminalState(base.state) && !isTerminalState(exec.state)) {
    nextState = base.state;
  } else if (isBaseStopping && !isTerminalState(exec.state)) {
    nextState = base.state;
  } else if (base.hasSseLiveState && baseStateUpper === 'PAUSED' && execStateUpper === 'PAUSING') {
    nextState = base.state;
  } else if (
    base.hasSseLiveState &&
    baseStateUpper === 'RESUMING' &&
    (execStateUpper === 'PAUSED' || execStateUpper === 'PAUSING')
  ) {
    nextState = base.state;
  } else if (isBasePausedOrWaiting && isExecStaleRunning) {
    nextState = base.state;
  } else if (hasSseResolvedWaiting && isExecPausedOrWaiting) {
    nextState = base.state;
  } else if (isBaseActiveSse && isExecPreRun) {
    nextState = base.state;
  }

  return reconcileObservability({
    ...base,
    runId: exec.run_id || base.runId,
    goal: exec.goal ? redactSecretString(exec.goal) : base.goal,
    state: nextState,
    mode: exec.mode || base.mode,
    controlMode: exec.control_mode || base.controlMode,
    executionScope: exec.execution_scope || base.executionScope,
    targetId: exec.target_id || base.targetId,
    dataOrigin,
    simulated,
    startedAtUtc: exec.started_at_utc ?? (base.hasSseLiveState ? base.startedAtUtc : null),
    endedAtUtc: base.hasSseTerminalState
      ? base.endedAtUtc ?? exec.ended_at_utc ?? null
      : exec.ended_at_utc !== undefined
      ? exec.ended_at_utc
      : base.endedAtUtc,
    durationMs: base.hasSseTerminalState
      ? base.durationMs ?? exec.duration_ms ?? null
      : exec.duration_ms !== undefined
      ? exec.duration_ms
      : null,
    hasExecutionSnapshot: true,
    agentsById,
    agentOrder,
    stepsById,
    stepOrder,
    toolCallsById,
    toolCallOrder,
    edgesById,
    edgeOrder,
    plannedScope: exec.planned_scope || base.plannedScope,
    summary: exec.summary || base.summary,
  }, base.logs, exec.reviews);
}

export function reconcileLogsResponse(
  state: ExecutionModelState,
  logsResp: RunLogsResponse
): ExecutionModelState {
  if (state.runId && logsResp.run_id && logsResp.run_id !== state.runId) {
    return state;
  }
  const seenEventIds = { ...state.seenEventIds };
  const seenSeqs = { ...state.seenSeqs };
  const nextLogs = [...state.logs];
  const accepted: RunLogEntry[] = [];
  let lastSeq = state.lastSeq;

  for (const rawItem of logsResp.items || []) {
    if (rawItem.run_id !== logsResp.run_id) continue;
    const item = sanitizeLogEntry(rawItem);
    if (item.event_id && seenEventIds[item.event_id]) continue;
    if (typeof item.seq === 'number' && seenSeqs[item.seq]) continue;
    accepted.push(item);
    if (item.event_id) seenEventIds[item.event_id] = true;
    if (typeof item.seq === 'number') {
      seenSeqs[item.seq] = true;
      if (item.seq > lastSeq) lastSeq = item.seq;
    }
    nextLogs.push(item);
  }

  return reconcileObservability({
    ...state,
    runId: state.runId ?? logsResp.run_id,
    logs: sortLogsAsc(nextLogs),
    seenEventIds,
    seenSeqs,
    lastSeq,
  }, accepted);
}

export function reconcileTimelineResponse(
  state: ExecutionModelState,
  timelineResp: RunTimelineResponse
): ExecutionModelState {
  if (state.runId && timelineResp.run_id && timelineResp.run_id !== state.runId) {
    return state;
  }
  const seenEventIds = { ...state.seenEventIds };
  const seenSeqs = { ...state.seenSeqs };
  const nextLogs = [...state.logs];
  let lastSeq = state.lastSeq;

  for (const ev of timelineResp.events || []) {
    if (ev.run_id !== timelineResp.run_id) continue;
    const seq = typeof ev.seq === 'number' && Number.isFinite(ev.seq) ? ev.seq : ev.step_index;
    if (ev.event_id && seenEventIds[ev.event_id]) continue;
    if (typeof seq === 'number' && seenSeqs[seq]) continue;

    if (ev.event_id) seenEventIds[ev.event_id] = true;
    if (typeof seq === 'number') {
      seenSeqs[seq] = true;
      if (seq > lastSeq) lastSeq = seq;
    }
    const payload = ev.payload || {};
    const entry: RunLogEntry = sanitizeLogEntry({
      seq,
      event_id: ev.event_id,
      run_id: ev.run_id,
      type: ev.type,
      level: (ev.level as LogLevel) || classifyEventLevel(ev.type, payload),
      timestamp_utc: ev.timestamp_utc,
      phase: ev.phase ?? null,
      iteration: ev.iteration ?? null,
      agent_id: ev.agent_id ?? (typeof payload.agent_id === 'string' ? payload.agent_id : null),
      step_id: ev.step_id ?? (typeof payload.step_id === 'string' ? payload.step_id : null),
      tool_call_id:
        ev.tool_call_id ?? (typeof payload.tool_call_id === 'string' ? payload.tool_call_id : null),
      tool_name: typeof payload.tool_name === 'string' ? payload.tool_name : null,
      attempt: ev.attempt ?? (typeof payload.attempt === 'number' ? payload.attempt : null),
      action_id: ev.action_id ?? (typeof payload.action_id === 'string' ? payload.action_id : null),
      evidence_id: ev.evidence_id ?? (typeof payload.evidence_id === 'string' ? payload.evidence_id : null),
      finding_id: ev.finding_id ?? (typeof payload.finding_id === 'string' ? payload.finding_id : null),
      summary: ev.description || formatEventSummary(ev.type, ev as unknown as Record<string, unknown>, payload),
      details: payload,
    });
    nextLogs.push(entry);
  }

  return reconcileObservability({
    ...state,
    runId: state.runId ?? timelineResp.run_id,
    logs: sortLogsAsc(nextLogs),
    seenEventIds,
    seenSeqs,
    lastSeq,
  }, nextLogs.slice(state.logs.length));
}

export function reconcileFindingsResponse(
  state: ExecutionModelState,
  findingsResp: FindingsListResponse
): ExecutionModelState {
  if (state.runId && findingsResp.run_id && findingsResp.run_id !== state.runId) {
    return state;
  }
  const byId = new Map<string, EnrichedFindingItem>();
  for (const existing of state.findings) {
    byId.set(existing.finding_id, existing);
  }
  for (const item of findingsResp.items || []) {
    if (item.run_id !== findingsResp.run_id) continue;
    byId.set(item.finding_id, {
      ...item,
      review_id: item.review_id ? redactSecretString(item.review_id) : byId.get(item.finding_id)?.review_id,
      detail: redactSecretString(item.detail || ''),
      resource_ref: item.resource_ref ? redactSecretString(item.resource_ref) : item.resource_ref,
      evidence_ids: item.evidence_ids ?? item.evidence_refs ?? [],
    });
  }
  return reconcileObservability({
    ...state,
    findings: Array.from(byId.values()),
  });
}

function appendUnique(arr: string[], val: string | null | undefined): string[] {
  if (!val || arr.includes(val)) return arr;
  return [...arr, val];
}

export function applySseEvent(
  state: ExecutionModelState,
  ev: AgentEvent
): ExecutionModelState {
  if (!ev || typeof ev !== 'object' || !ev.event_id || !ev.type) {
    return state;
  }

  let base = state;
  if (ev.run_id && base.runId && ev.run_id !== base.runId) {
    if (ev.type === 'RUN_STARTED') {
      base = createEmptyExecutionModel(ev.run_id);
    } else {
      return state;
    }
  } else if (ev.run_id && !base.runId) {
    base = { ...base, runId: ev.run_id };
  }

  if (base.seenEventIds[ev.event_id]) {
    return state;
  }
  const explicitSeq =
    typeof ev.seq === 'number' && Number.isFinite(ev.seq) ? ev.seq : null;
  if (explicitSeq !== null && base.seenSeqs[explicitSeq]) {
    return state;
  }

  const assignedSeq = explicitSeq !== null ? explicitSeq : base.lastSeq + 1;
  const nextLastSeq = Math.max(base.lastSeq, assignedSeq);
  const seenEventIds: Record<string, true> = { ...base.seenEventIds, [ev.event_id]: true };
  const seenSeqs: Record<number, true> =
    explicitSeq !== null ? { ...base.seenSeqs, [explicitSeq]: true } : { ...base.seenSeqs };

  const payload = ev.payload && typeof ev.payload === 'object' ? ev.payload : {};

  const agentId =
    ev.agent_id ??
    (typeof payload.agent_id === 'string' ? payload.agent_id : null);
  const stepId =
    ev.step_id ??
    (typeof payload.step_id === 'string' ? payload.step_id : null);
  const toolCallId =
    ev.tool_call_id ??
    (typeof payload.tool_call_id === 'string' ? payload.tool_call_id : null);
  const actionId =
    ev.action_id ??
    (typeof payload.action_id === 'string' ? payload.action_id : null);
  const toolName =
    typeof payload.tool_name === 'string'
      ? payload.tool_name
      : typeof payload.tool === 'string'
      ? payload.tool
      : null;
  const attempt =
    typeof ev.attempt === 'number'
      ? ev.attempt
      : typeof payload.attempt === 'number'
      ? payload.attempt
      : null;
  const evidenceId =
    ev.evidence_id ??
    (typeof payload.evidence_id === 'string' ? payload.evidence_id : null);
  const findingId =
    ev.finding_id ??
    (typeof payload.finding_id === 'string' ? payload.finding_id : null);

  const { dataOrigin, simulated } = resolveOriginAndSimulated(
    ev.data_origin ?? (typeof payload.data_origin === 'string' ? payload.data_origin : null),
    typeof ev.simulated === 'boolean'
      ? ev.simulated
      : typeof payload.simulated === 'boolean'
      ? payload.simulated
      : null,
    base.dataOrigin,
    base.simulated
  );

  const logEntry: RunLogEntry = sanitizeLogEntry({
    seq: assignedSeq,
    event_id: ev.event_id,
    run_id: ev.run_id || base.runId || '',
    type: ev.type,
    level: classifyEventLevel(ev.type, payload),
    timestamp_utc: ev.timestamp_utc,
    phase: ev.phase ?? null,
    iteration: ev.iteration ?? null,
    agent_id: agentId,
    step_id: stepId,
    tool_call_id: toolCallId,
    tool_name: toolName,
    attempt,
    action_id: actionId,
    hypothesis_id:
      ev.hypothesis_id ??
      (typeof payload.hypothesis_id === 'string' ? payload.hypothesis_id : null),
    evidence_id: evidenceId,
    finding_id: findingId,
    data_origin: dataOrigin,
    simulated,
    summary: formatEventSummary(ev.type, ev as unknown as Record<string, unknown>, payload),
    details: payload,
  });

  const nextLogs = sortLogsAsc([...base.logs, logEntry]);

  // Run lifecycle state updates with late-event guard
  const entityMaxSeq = { ...base.entityMaxSeq };
  const prevRunMax = entityMaxSeq['run'] ?? 0;
  const isRunSeqNewer = assignedSeq >= prevRunMax;
  const prevClearWaitingSeq = entityMaxSeq['run:clearWaiting'] ?? 0;

  let runState = base.state;
  let startedAtUtc = base.startedAtUtc;
  let endedAtUtc = base.endedAtUtc;
  let durationMs = base.durationMs;
  let stopReason = base.stopReason;
  let error = base.error;
  let goal = base.goal;
  let hasSseLiveState = base.hasSseLiveState;
  let hasSseTerminalState = base.hasSseTerminalState;

  const runIsTerminal = isTerminalState(runState);
  let didMissedResumeRecovery = false;

  if (ev.type === 'RUN_STARTED') {
    hasSseLiveState = true;
    if (!runIsTerminal && isRunSeqNewer) runState = 'RUNNING';
    if (!startedAtUtc && ev.timestamp_utc) startedAtUtc = ev.timestamp_utc;
    if (typeof payload.goal === 'string' && payload.goal) goal = redactSecretString(payload.goal);
    if (assignedSeq >= prevRunMax) entityMaxSeq['run'] = assignedSeq;
  } else if (ev.type === 'RUN_PAUSE_REQUESTED' || ev.type === 'RUN_PAUSING') {
    if (!runIsTerminal) {
      hasSseLiveState = true;
      if (isRunSeqNewer) runState = 'PAUSING';
    }
    if (assignedSeq >= prevRunMax) entityMaxSeq['run'] = assignedSeq;
  } else if (ev.type === 'RUN_PAUSED') {
    if (!runIsTerminal) {
      hasSseLiveState = true;
      if (isRunSeqNewer) runState = 'PAUSED';
    }
    if (assignedSeq >= prevRunMax) entityMaxSeq['run'] = assignedSeq;
  } else if (ev.type === 'RUN_RESUME_REQUESTED' || ev.type === 'RUN_RESUMING') {
    if (!runIsTerminal) {
      hasSseLiveState = true;
      if (isRunSeqNewer) runState = 'RESUMING';
    }
    if (assignedSeq >= prevRunMax) entityMaxSeq['run'] = assignedSeq;
  } else if (ev.type === 'RUN_RESUMED') {
    if (!runIsTerminal) {
      hasSseLiveState = true;
      if (isRunSeqNewer) {
        runState = 'RUNNING';
        entityMaxSeq['run:clearWaiting'] = Math.max(prevClearWaitingSeq, assignedSeq);
      }
    }
    if (assignedSeq >= prevRunMax) entityMaxSeq['run'] = assignedSeq;
  } else if (ev.type === 'PROPOSAL_WAITING_APPROVAL') {
    if (!runIsTerminal) {
      hasSseLiveState = true;
      if (isRunSeqNewer) runState = 'WAITING_FOR_APPROVAL';
    }
    if (assignedSeq >= prevRunMax) entityMaxSeq['run'] = assignedSeq;
  } else if (ev.type === 'PROPOSAL_APPROVED' || ev.type === 'PROPOSAL_REJECTED') {
    if (!runIsTerminal) {
      hasSseLiveState = true;
      if (isRunSeqNewer) {
        runState = 'RUNNING';
        entityMaxSeq['run:clearWaiting'] = Math.max(prevClearWaitingSeq, assignedSeq);
      }
    }
    if (assignedSeq >= prevRunMax) entityMaxSeq['run'] = assignedSeq;
  } else if (ev.type === 'RUN_STOP_REQUESTED' || ev.type === 'RUN_STOPPING') {
    if (!runIsTerminal) {
      hasSseLiveState = true;
      if (isRunSeqNewer) runState = 'STOPPING';
    }
    if (assignedSeq >= prevRunMax) entityMaxSeq['run'] = assignedSeq;
  } else if (ev.type === 'RUN_COMPLETED') {
    runState = 'COMPLETED';
    hasSseLiveState = true;
    hasSseTerminalState = true;
    endedAtUtc = ev.timestamp_utc || endedAtUtc;
    stopReason = typeof payload.stop_reason === 'string' ? payload.stop_reason : stopReason || 'COMPLETED';
    durationMs =
      typeof payload.duration_ms === 'number'
        ? payload.duration_ms
        : durationMs ?? computeDurationMs(startedAtUtc, endedAtUtc);
    entityMaxSeq['run:clearWaiting'] = Math.max(prevClearWaitingSeq, assignedSeq);
    if (assignedSeq >= prevRunMax) entityMaxSeq['run'] = assignedSeq;
  } else if (ev.type === 'RUN_FAILED') {
    runState = 'FAILED';
    hasSseLiveState = true;
    hasSseTerminalState = true;
    endedAtUtc = ev.timestamp_utc || endedAtUtc;
    stopReason = typeof payload.stop_reason === 'string' ? payload.stop_reason : stopReason;
    error =
      typeof payload.error === 'string'
        ? redactSecretString(payload.error)
        : error;
    durationMs =
      typeof payload.duration_ms === 'number'
        ? payload.duration_ms
        : durationMs ?? computeDurationMs(startedAtUtc, endedAtUtc);
    entityMaxSeq['run:clearWaiting'] = Math.max(prevClearWaitingSeq, assignedSeq);
    if (assignedSeq >= prevRunMax) entityMaxSeq['run'] = assignedSeq;
  } else if (ev.type === 'RUN_STOPPED' || ev.type === 'EMERGENCY_STOP_ACTIVATED' || ev.type === 'KILL_SWITCH_ACTIVATED') {
    if (ev.type === 'EMERGENCY_STOP_ACTIVATED' || ev.type === 'KILL_SWITCH_ACTIVATED') {
      runState = 'BLOCKED';
      stopReason =
        typeof payload.stop_reason === 'string'
          ? payload.stop_reason
          : typeof payload.reason === 'string'
          ? payload.reason
          : stopReason || 'EMERGENCY_KILL_SWITCH';
    } else {
      if (runState !== 'BLOCKED') {
        runState = 'STOPPED';
      }
      stopReason =
        typeof payload.stop_reason === 'string' ? payload.stop_reason : stopReason || 'OPERATOR_STOP';
    }
    hasSseLiveState = true;
    hasSseTerminalState = true;
    endedAtUtc = ev.timestamp_utc || endedAtUtc;
    durationMs =
      typeof payload.duration_ms === 'number'
        ? payload.duration_ms
        : durationMs ?? computeDurationMs(startedAtUtc, endedAtUtc);
    entityMaxSeq['run:clearWaiting'] = Math.max(prevClearWaitingSeq, assignedSeq);
    if (assignedSeq >= prevRunMax) entityMaxSeq['run'] = assignedSeq;
  } else if (
    !runIsTerminal &&
    (ev.type === 'TOOL_CALL_STARTED' ||
      ev.type === 'TOOL_CALL_PROGRESS' ||
      ev.type === 'AGENT_ITERATION_STARTED' ||
      ev.type === 'PLANNER_STARTED' ||
      ev.type === 'PLANNER_REQUEST_STARTED' ||
      ev.type === 'ACTION_DISPATCH_STARTED' ||
      ev.type === 'ACTION_DISPATCHED' ||
      ev.type === 'WORKFLOW_STARTED' ||
      ev.type === 'SCANNER_STARTED')
  ) {
    hasSseLiveState = true;
    if (
      isRunSeqNewer &&
      (runState === 'IDLE' ||
        runState === 'PENDING' ||
        runState === 'STARTING' ||
        runState === 'WAITING_FOR_APPROVAL' ||
        runState === 'PAUSED' ||
        runState === 'RESUMING')
    ) {
      if (
        runState === 'WAITING_FOR_APPROVAL' ||
        runState === 'PAUSED' ||
        runState === 'RESUMING'
      ) {
        didMissedResumeRecovery = true;
      }
      runState = 'RUNNING';
      entityMaxSeq['run:clearWaiting'] = Math.max(prevClearWaitingSeq, assignedSeq);
    }
    if (assignedSeq >= prevRunMax) {
      entityMaxSeq['run'] = assignedSeq;
    }
  }

  // Upsert Step, ToolCall, Agent, Edges, Findings
  const agentsById = { ...base.agentsById };
  const agentOrder = [...base.agentOrder];
  const stepsById = { ...base.stepsById };
  const stepOrder = [...base.stepOrder];
  const toolCallsById = { ...base.toolCallsById };
  const toolCallOrder = [...base.toolCallOrder];
  const edgesById = { ...base.edgesById };
  const edgeOrder = [...base.edgeOrder];

  const effectiveAgentId = agentId || (toolCallId || stepId ? 'autonomous-runner' : null);

  if (stepId) {
    const prev = stepsById[stepId];
    const maxSeqKey = `step:${stepId}`;
    const prevMax = entityMaxSeq[maxSeqKey] ?? 0;
    const isSupersededWaiting =
      explicitSeq !== null && assignedSeq < (entityMaxSeq['run:clearWaiting'] ?? 0);
    const hasOtherRunningToolInStep = Object.values(toolCallsById).some(
      (tc) =>
        tc.step_id === stepId &&
        tc.tool_call_id !== toolCallId &&
        (tc.state === 'RUNNING' || tc.state === 'STARTING')
    );

    let nextStepState = prev?.state || 'RUNNING';
    let nextWaitingFor: string | null = prev?.waiting_for ?? null;
    if (
      ev.type === 'STEP_COMPLETED' ||
      ev.type === 'ACTION_COMPLETED' ||
      ev.type === 'WORKFLOW_COMPLETED' ||
      ev.type === 'SCANNER_COMPLETED'
    ) {
      nextStepState = typeof payload.state === 'string' && payload.state ? payload.state : 'COMPLETED';
      nextWaitingFor = null;
    } else if (ev.type === 'STOP_CONDITION_REACHED') {
      if (!prev || prev.state === 'RUNNING' || prev.state === 'STARTING') {
        nextStepState = 'COMPLETED';
      }
      nextWaitingFor = null;
    } else if (
      ev.type === 'STEP_FAILED' ||
      ev.type === 'ACTION_FAILED' ||
      ev.type === 'PLANNER_FAILED' ||
      ev.type === 'PLANNER_OUTPUT_INVALID'
    ) {
      nextStepState = typeof payload.state === 'string' && payload.state ? payload.state : 'FAILED';
      nextWaitingFor = null;
    } else if (ev.type === 'TOOL_CALL_COMPLETED') {
      const incomingTcState = typeof payload.state === 'string' && payload.state ? payload.state : 'COMPLETED';
      if (effectiveAgentId !== 'llm-planner' && !hasOtherRunningToolInStep && incomingTcState !== 'RETRIED') {
        nextStepState = incomingTcState;
        nextWaitingFor = null;
      } else if (prev?.state === 'WAITING_FOR_APPROVAL') {
        nextStepState = 'RUNNING';
        nextWaitingFor = null;
      }
    } else if (ev.type === 'TOOL_CALL_FAILED') {
      const incomingTcState = typeof payload.state === 'string' && payload.state ? payload.state : 'FAILED';
      if (incomingTcState === 'RETRIED') {
        nextStepState = prev?.state && !isTerminalState(prev.state) ? prev.state : 'RUNNING';
        nextWaitingFor = null;
      } else if (effectiveAgentId !== 'llm-planner' && !hasOtherRunningToolInStep) {
        nextStepState = incomingTcState;
        nextWaitingFor = null;
      } else if (prev?.state === 'WAITING_FOR_APPROVAL') {
        nextStepState = 'RUNNING';
        nextWaitingFor = null;
      }
    } else if (ev.type === 'PLANNER_RESPONSE_RECEIVED') {
      if (!prev || ['IDLE', 'NOT_RUN', 'PENDING', 'STARTING', 'WAITING_FOR_APPROVAL'].includes(prev.state)) {
        nextStepState = 'RUNNING';
      }
      nextWaitingFor = null;
    } else if (ev.type === 'PLANNER_REQUEST_RETRIED') {
      nextStepState = prev?.state && !isTerminalState(prev.state) ? prev.state : 'RUNNING';
      nextWaitingFor = null;
    } else if (ev.type === 'SAFETY_DENIED') {
      nextStepState = 'DENIED';
      nextWaitingFor = null;
    } else if (ev.type === 'PROPOSAL_REJECTED') {
      nextStepState = typeof payload.state === 'string' && payload.state ? payload.state : 'DENIED';
      nextWaitingFor = null;
    } else if (ev.type === 'PROPOSAL_WAITING_APPROVAL') {
      if (isSupersededWaiting) {
        nextStepState = prev?.state && prev.state !== 'WAITING_FOR_APPROVAL' ? prev.state : 'RUNNING';
        nextWaitingFor = null;
      } else {
        nextStepState = 'WAITING_FOR_APPROVAL';
        const planIdStr = typeof payload.plan_id === 'string' ? payload.plan_id : '';
        nextWaitingFor = planIdStr ? `OPERATOR_APPROVAL:${planIdStr}` : 'OPERATOR_APPROVAL';
      }
    } else if (ev.type === 'RUN_PAUSED') {
      if (isSupersededWaiting) {
        nextStepState = prev?.state && prev.state !== 'WAITING_FOR_APPROVAL' ? prev.state : 'RUNNING';
        nextWaitingFor = null;
      } else {
        nextStepState = 'WAITING_FOR_APPROVAL';
        nextWaitingFor = 'OPERATOR_RESUME';
      }
    } else if (
      ev.type === 'PROPOSAL_APPROVED' ||
      ev.type === 'RUN_RESUMED' ||
      ev.type === 'ACTION_DISPATCH_STARTED' ||
      ev.type === 'ACTION_DISPATCHED' ||
      ev.type === 'TOOL_CALL_STARTED' ||
      ev.type === 'TOOL_CALL_PROGRESS' ||
      ev.type === 'AGENT_ITERATION_STARTED' ||
      ev.type === 'PLANNER_STARTED' ||
      ev.type === 'PLANNER_REQUEST_STARTED' ||
      ev.type === 'WORKFLOW_STARTED' ||
      ev.type === 'SCANNER_STARTED'
    ) {
      if (typeof payload.state === 'string' && payload.state) {
        nextStepState = payload.state;
      } else if (!prev || ['IDLE', 'NOT_RUN', 'PENDING', 'STARTING', 'WAITING_FOR_APPROVAL'].includes(prev.state)) {
        nextStepState = 'RUNNING';
      }
      nextWaitingFor = null;
    } else if (typeof payload.state === 'string' && payload.state) {
      nextStepState = payload.state;
      if (isTerminalState(nextStepState) || nextStepState === 'RUNNING') {
        nextWaitingFor = null;
      }
    }

    const isNewerOrEqual = !prev || assignedSeq >= prevMax;
    const canUpdateState =
      !prev ||
      (!isTerminalState(prev.state) && isNewerOrEqual) ||
      (explicitSeq !== null && assignedSeq >= prevMax);
    const finalStepState = canUpdateState ? nextStepState : prev.state;
    const finalWaitingFor = isNewerOrEqual ? nextWaitingFor : prev?.waiting_for ?? null;
    const stepStartedAt =
      prev?.started_at_utc && ev.timestamp_utc && !isNewerOrEqual && ev.timestamp_utc < prev.started_at_utc
        ? ev.timestamp_utc
        : prev?.started_at_utc ?? ev.timestamp_utc ?? null;
    const stepEndedAt = isNewerOrEqual
      ? isTerminalState(finalStepState)
        ? ev.timestamp_utc ?? prev?.ended_at_utc ?? null
        : prev?.ended_at_utc ?? null
      : prev?.ended_at_utc ?? null;
    const rawStepResourceRef = isNewerOrEqual
      ? ev.resource_ref ?? prev?.resource_ref ?? null
      : prev?.resource_ref ?? ev.resource_ref ?? null;

    stepsById[stepId] = {
      step_id: stepId,
      decision: prev?.decision,
      review_id: prev?.review_id,
      iteration: ev.iteration ?? prev?.iteration ?? 0,
      agent_id: effectiveAgentId || prev?.agent_id || 'autonomous-runner',
      phase: isNewerOrEqual ? ev.phase ?? prev?.phase ?? null : prev?.phase ?? ev.phase ?? null,
      action_id: isNewerOrEqual ? actionId ?? prev?.action_id ?? null : prev?.action_id ?? actionId ?? null,
      title: prev?.title || (typeof payload.title === 'string' ? payload.title : actionId || stepId),
      state: finalStepState,
      is_planned: prev?.is_planned ?? true,
      is_executed: true,
      attempt: isNewerOrEqual ? attempt ?? prev?.attempt ?? 1 : prev?.attempt ?? attempt ?? 1,
      depends_on: prev?.depends_on ?? [],
      waiting_for: finalWaitingFor,
      hypothesis_id: ev.hypothesis_id ?? prev?.hypothesis_id ?? null,
      resource_ref: rawStepResourceRef ? redactSecretString(rawStepResourceRef) : rawStepResourceRef,
      parameter_name: ev.parameter_name ?? prev?.parameter_name ?? null,
      safety_decision: isNewerOrEqual
        ? ev.type === 'SAFETY_PERMITTED'
          ? 'PERMIT'
          : ev.type === 'SAFETY_DENIED'
          ? 'DENY'
          : prev?.safety_decision ?? null
        : prev?.safety_decision ?? null,
      safety_reason: isNewerOrEqual
        ? typeof payload.reason === 'string'
          ? redactSecretString(payload.reason)
          : prev?.safety_reason ?? null
        : prev?.safety_reason ?? null,
      outcome: isNewerOrEqual
        ? typeof payload.outcome === 'string'
          ? payload.outcome
          : typeof payload.classification === 'string'
          ? payload.classification
          : prev?.outcome ?? null
        : prev?.outcome ?? null,
      started_at_utc: stepStartedAt,
      ended_at_utc: stepEndedAt,
      updated_at_utc: isNewerOrEqual
        ? ev.timestamp_utc ?? prev?.updated_at_utc ?? null
        : prev?.updated_at_utc ?? ev.timestamp_utc ?? null,
      duration_ms: isNewerOrEqual
        ? typeof payload.duration_ms === 'number'
          ? payload.duration_ms
          : prev?.duration_ms ?? (stepEndedAt ? computeDurationMs(stepStartedAt, stepEndedAt) : null)
        : prev?.duration_ms ?? (stepEndedAt ? computeDurationMs(stepStartedAt, stepEndedAt) : null),
      tool_call_ids: appendUnique(prev?.tool_call_ids ?? [], toolCallId),
      evidence_ids: appendUnique(prev?.evidence_ids ?? [], evidenceId),
      finding_ids: appendUnique(prev?.finding_ids ?? [], findingId),
      error: isNewerOrEqual
        ? typeof payload.error === 'string'
          ? redactSecretString(payload.error)
          : prev?.error ?? null
        : prev?.error ?? (typeof payload.error === 'string' ? redactSecretString(payload.error) : null),
    };
    if (!stepOrder.includes(stepId)) stepOrder.push(stepId);
    if (assignedSeq >= prevMax) entityMaxSeq[maxSeqKey] = assignedSeq;
  }

  // Handle PLANNER_REQUEST_RETRIED marking previous_tool_call_id as RETRIED
  const prevRetryTcId =
    typeof payload.previous_tool_call_id === 'string' ? payload.previous_tool_call_id : null;
  if (ev.type === 'PLANNER_REQUEST_RETRIED' && prevRetryTcId) {
    const retryMaxKey = `tool:${prevRetryTcId}`;
    const retryPrevMax = entityMaxSeq[retryMaxKey] ?? 0;
    if (assignedSeq >= retryPrevMax) {
      entityMaxSeq[retryMaxKey] = assignedSeq;
    }
    const retriedMarkerKey = `retried:${prevRetryTcId}`;
    entityMaxSeq[retriedMarkerKey] = Math.max(entityMaxSeq[retriedMarkerKey] ?? 0, assignedSeq);

    const prevTc = toolCallsById[prevRetryTcId];
    if (prevTc) {
      const canMarkRetried =
        !isTerminalState(prevTc.state) || (explicitSeq !== null && assignedSeq >= retryPrevMax);
      toolCallsById[prevRetryTcId] = {
        ...prevTc,
        state: canMarkRetried ? 'RETRIED' : prevTc.state,
        updated_at_utc:
          assignedSeq >= retryPrevMax
            ? ev.timestamp_utc ?? prevTc.updated_at_utc ?? null
            : prevTc.updated_at_utc ?? null,
      };
    }
  }

  // Resolve target tool_call_id for WORKFLOW_CHECK_RECORDED if omitted on event envelope
  const resolvedToolCallId =
    toolCallId ||
    (ev.type === 'WORKFLOW_CHECK_RECORDED'
      ? toolCallOrder.find((id) => {
          const tc = toolCallsById[id];
          return (
            tc &&
            (tc.tool_category === 'workflow' || tc.tool_name === 'AuthenticatedWorkflow') &&
            (!stepId || tc.step_id === stepId)
          );
        }) ?? null
      : null);

  if (resolvedToolCallId) {
    const prev = toolCallsById[resolvedToolCallId];
    const maxSeqKey = `tool:${resolvedToolCallId}`;
    const prevMax = entityMaxSeq[maxSeqKey] ?? 0;

    let nextTcState = prev?.state || 'RUNNING';
    if (
      ev.type === 'TOOL_CALL_COMPLETED' ||
      ev.type === 'SCANNER_COMPLETED' ||
      ev.type === 'WORKFLOW_COMPLETED' ||
      ev.type === 'PLANNER_RESPONSE_RECEIVED'
    ) {
      nextTcState = typeof payload.state === 'string' && payload.state ? payload.state : 'COMPLETED';
    } else if (
      ev.type === 'TOOL_CALL_FAILED' ||
      ev.type === 'PLANNER_FAILED' ||
      ev.type === 'PLANNER_OUTPUT_INVALID'
    ) {
      nextTcState = typeof payload.state === 'string' && payload.state ? payload.state : 'FAILED';
    } else if (ev.type === 'SAFETY_DENIED') {
      nextTcState = 'DENIED';
    } else if (
      ev.type === 'TOOL_CALL_STARTED' ||
      ev.type === 'TOOL_CALL_PROGRESS' ||
      ev.type === 'PLANNER_REQUEST_STARTED' ||
      ev.type === 'PLANNER_REQUEST_RETRIED' ||
      ev.type === 'WORKFLOW_STARTED' ||
      ev.type === 'SCANNER_STARTED'
    ) {
      nextTcState = typeof payload.state === 'string' && payload.state ? payload.state : 'RUNNING';
    } else if (ev.type === 'WORKFLOW_CHECK_RECORDED') {
      nextTcState = prev?.state || 'RUNNING';
    } else if (typeof payload.state === 'string' && payload.state) {
      nextTcState = payload.state;
    }

    const isNewerOrEqual = !prev || assignedSeq >= prevMax;
    const supersededByRetrySeq = entityMaxSeq[`retried:${resolvedToolCallId}`] ?? 0;
    if (supersededByRetrySeq > assignedSeq) {
      nextTcState = 'RETRIED';
    }
    const canUpdateState =
      !prev ||
      (!isTerminalState(prev.state) && isNewerOrEqual) ||
      (explicitSeq !== null &&
        assignedSeq >= prevMax &&
        !(prev.state === 'RETRIED' && nextTcState === 'RUNNING'));
    const finalTcState = canUpdateState ? nextTcState : prev.state;

    const incomingStage = typeof payload.stage === 'string' ? payload.stage : null;
    const stage = isNewerOrEqual
      ? incomingStage ?? prev?.stage ?? null
      : prev?.stage ?? incomingStage ?? null;
    const incomingStageList = Array.isArray(payload.stages_completed)
      ? (payload.stages_completed as string[])
      : incomingStage
      ? [incomingStage]
      : [];
    const stagesCompleted = Array.from(
      new Set([...(prev?.stages_completed ?? []), ...incomingStageList])
    );

    const redactedIncomingConfig =
      payload.config && typeof payload.config === 'object'
        ? redactDisplaySecrets(payload.config as Record<string, unknown>)
        : null;
    const incomingConfig = redactedIncomingConfig
      ? isNewerOrEqual
        ? { ...(prev?.config ?? {}), ...redactedIncomingConfig }
        : { ...redactedIncomingConfig, ...(prev?.config ?? {}) }
      : prev?.config ?? {};

    const payloadDetails =
      payload.tool_details && typeof payload.tool_details === 'object'
        ? redactDisplaySecrets(payload.tool_details as Record<string, unknown>)
        : {};

    const mergedDetails: Record<string, unknown> = isNewerOrEqual
      ? {
          ...(prev?.tool_details ?? {}),
          ...payloadDetails,
        }
      : {
          ...payloadDetails,
          ...(prev?.tool_details ?? {}),
        };

    if (ev.type === 'PLANNER_RESPONSE_RECEIVED' || ev.type === 'PLANNER_REQUEST_STARTED' || ev.type === 'PLANNER_REQUEST_RETRIED') {
      if (typeof payload.model === 'string' && !mergedDetails.model) {
        mergedDetails.model = payload.model;
      }
      if (typeof payload.provider === 'string' && !mergedDetails.provider) {
        mergedDetails.provider = payload.provider;
      }
      if (typeof payload.decision_origin === 'string' && !mergedDetails.decision_origin) {
        mergedDetails.decision_origin = payload.decision_origin;
      }
      if (typeof payload.proposed_action === 'string') {
        mergedDetails.proposed_action = payload.proposed_action;
      } else if (typeof payload.proposed_action_id === 'string') {
        mergedDetails.proposed_action_id = payload.proposed_action_id;
      } else if (ev.type === 'PLANNER_RESPONSE_RECEIVED' && typeof payload.action_id === 'string') {
        mergedDetails.proposed_action = payload.action_id;
      }
      if (typeof payload.retry_reason === 'string') {
        mergedDetails.retry_reason = payload.retry_reason;
      }
      if (payload.usage && typeof payload.usage === 'object') {
        mergedDetails.usage = redactDisplaySecrets(payload.usage as Record<string, unknown>);
      }
    }

    if (ev.type === 'WORKFLOW_CHECK_RECORDED') {
      const existingChecks = Array.isArray(mergedDetails.checks)
        ? [...(mergedDetails.checks as Record<string, unknown>[])]
        : [];
      const checkRecord = redactDisplaySecrets({
        check: payload.check,
        state: payload.state ?? payload.status,
        method: payload.method,
        route: payload.route,
        role: payload.role,
        auth_state: payload.auth_state,
        case: payload.case,
        negative: payload.negative,
        http_status: payload.http_status,
        evidence_id: evidenceId ?? (typeof payload.evidence_id === 'string' ? payload.evidence_id : null),
      });
      existingChecks.push(checkRecord);
      mergedDetails.checks = existingChecks;
      mergedDetails.recorded_checks = existingChecks.length;
    }

    // Extract top-level measured metrics when payload.metrics is omitted
    const topLevelMetrics: Record<string, number | null> = {};
    for (const mKey of [
      'relay_requests',
      'refused_requests',
      'scope_urls',
      'matched_count',
      'findings_count',
      'executed_urls_count',
      'dispatches_made',
      'checks_total',
      'checks_passed',
      'failed_checks',
    ]) {
      const rawVal = payload[mKey];
      if (typeof rawVal === 'number' && Number.isFinite(rawVal)) {
        topLevelMetrics[mKey] = rawVal;
      }
    }
    const usageMetrics: Record<string, number | null> = {};
    if (payload.usage && typeof payload.usage === 'object') {
      for (const [uk, uv] of Object.entries(payload.usage as Record<string, unknown>)) {
        if (typeof uv === 'number' && Number.isFinite(uv)) {
          usageMetrics[uk] = uv;
        }
      }
    }

    const hasIncomingMetrics =
      (payload.metrics && typeof payload.metrics === 'object') ||
      Object.keys(topLevelMetrics).length > 0 ||
      Object.keys(usageMetrics).length > 0;

    const incomingMetrics = hasIncomingMetrics
      ? isNewerOrEqual
        ? {
            ...(prev?.metrics ?? {}),
            ...topLevelMetrics,
            ...usageMetrics,
            ...(payload.metrics && typeof payload.metrics === 'object'
              ? (payload.metrics as Record<string, number | null>)
              : {}),
          }
        : {
            ...topLevelMetrics,
            ...usageMetrics,
            ...(payload.metrics && typeof payload.metrics === 'object'
              ? (payload.metrics as Record<string, number | null>)
              : {}),
            ...(prev?.metrics ?? {}),
          }
      : prev?.metrics ?? null;

    const tcStartedAt =
      (typeof payload.started_at_utc === 'string' ? payload.started_at_utc : null) ??
      (prev?.started_at_utc && ev.timestamp_utc && !isNewerOrEqual && ev.timestamp_utc < prev.started_at_utc
        ? ev.timestamp_utc
        : prev?.started_at_utc) ??
      ev.timestamp_utc ??
      null;
    const tcEndedAt = isNewerOrEqual
      ? (typeof payload.ended_at_utc === 'string' ? payload.ended_at_utc : null) ??
        (isTerminalState(finalTcState)
          ? ev.timestamp_utc ?? prev?.ended_at_utc ?? null
          : prev?.ended_at_utc ?? null)
      : prev?.ended_at_utc ?? null;

    const inferredCategory =
      typeof payload.tool_category === 'string'
        ? payload.tool_category
        : prev?.tool_category ||
          (ev.type.startsWith('PLANNER_')
            ? 'llm'
            : ev.type.startsWith('WORKFLOW_')
            ? 'workflow'
            : toolName?.toLowerCase().includes('nuclei')
            ? 'nuclei'
            : toolName?.toLowerCase().includes('zap')
            ? 'zap'
            : 'scanner');

    const incomingTarget =
      typeof payload.target === 'string'
        ? payload.target
        : ev.resource_ref ?? null;
    const resolvedTarget = isNewerOrEqual
      ? incomingTarget ?? prev?.target ?? null
      : prev?.target ?? incomingTarget ?? null;

    toolCallsById[resolvedToolCallId] = {
      tool_call_id: resolvedToolCallId,
      tool_name:
        toolName ||
        prev?.tool_name ||
        (ev.type.startsWith('PLANNER_') ? 'llm_planner' : actionId || resolvedToolCallId),
      tool_category: inferredCategory,
      attempt: attempt ?? prev?.attempt ?? 1,
      previous_tool_call_id: prevRetryTcId ?? prev?.previous_tool_call_id ?? null,
      agent_id: effectiveAgentId || prev?.agent_id || 'autonomous-runner',
      step_id: stepId ?? prev?.step_id ?? null,
      parent_step_id: prev?.parent_step_id ?? stepId ?? null,
      action_id: actionId ?? prev?.action_id ?? null,
      target: resolvedTarget ? redactSecretString(resolvedTarget) : resolvedTarget,
      config: incomingConfig,
      stage,
      stages_completed: stagesCompleted,
      last_activity: isNewerOrEqual
        ? typeof payload.last_activity === 'string'
          ? redactSecretString(payload.last_activity)
          : prev?.last_activity ?? null
        : prev?.last_activity ??
          (typeof payload.last_activity === 'string'
            ? redactSecretString(payload.last_activity)
            : null),
      started_at_utc: tcStartedAt,
      ended_at_utc: tcEndedAt,
      updated_at_utc: isNewerOrEqual
        ? ev.timestamp_utc ?? prev?.updated_at_utc ?? null
        : prev?.updated_at_utc ?? ev.timestamp_utc ?? null,
      duration_ms: isNewerOrEqual
        ? typeof payload.duration_ms === 'number'
          ? payload.duration_ms
          : typeof payload.latency_ms === 'number'
          ? payload.latency_ms
          : prev?.duration_ms ?? (tcEndedAt ? computeDurationMs(tcStartedAt, tcEndedAt) : null)
        : prev?.duration_ms ?? (tcEndedAt ? computeDurationMs(tcStartedAt, tcEndedAt) : null),
      state: finalTcState,
      is_planned: prev?.is_planned ?? true,
      is_executed: prev ? prev.is_executed || ev.type !== 'SAFETY_DENIED' : ev.type !== 'SAFETY_DENIED',
      error: isNewerOrEqual
        ? typeof payload.error === 'string'
          ? redactSecretString(payload.error)
          : prev?.error ?? null
        : prev?.error ??
          (typeof payload.error === 'string' ? redactSecretString(payload.error) : null),
      metrics: incomingMetrics,
      tool_details: mergedDetails,
      evidence_ids: appendUnique(prev?.evidence_ids ?? [], evidenceId),
      finding_ids: appendUnique(prev?.finding_ids ?? [], findingId),
    };
    if (!toolCallOrder.includes(resolvedToolCallId)) toolCallOrder.push(resolvedToolCallId);
    if (assignedSeq >= prevMax) entityMaxSeq[maxSeqKey] = assignedSeq;
  }

  if (effectiveAgentId) {
    const prev = agentsById[effectiveAgentId];
    const maxSeqKey = `agent:${effectiveAgentId}`;
    const prevMax = entityMaxSeq[maxSeqKey] ?? 0;

    const hasOtherRunningTool = Object.values(toolCallsById).some(
      (tc) =>
        tc.agent_id === effectiveAgentId &&
        tc.tool_call_id !== resolvedToolCallId &&
        (tc.state === 'RUNNING' || tc.state === 'STARTING')
    );

    let incomingAgentState = 'RUNNING';
    if (ev.type === 'RUN_COMPLETED') {
      incomingAgentState = 'COMPLETED';
    } else if (ev.type === 'RUN_FAILED') {
      incomingAgentState = 'FAILED';
    } else if (ev.type === 'RUN_STOPPED' || ev.type === 'EMERGENCY_STOP_ACTIVATED' || ev.type === 'KILL_SWITCH_ACTIVATED') {
      incomingAgentState = 'CANCELLED';
    } else if (
      ev.type === 'TOOL_CALL_COMPLETED' ||
      ev.type === 'SCANNER_COMPLETED' ||
      ev.type === 'WORKFLOW_COMPLETED' ||
      ev.type === 'PLANNER_RESPONSE_RECEIVED'
    ) {
      if (effectiveAgentId !== 'autonomous-runner' && !hasOtherRunningTool) {
        incomingAgentState =
          typeof payload.state === 'string' && payload.state ? payload.state : 'COMPLETED';
      } else {
        incomingAgentState = 'RUNNING';
      }
    } else if (
      ev.type === 'TOOL_CALL_FAILED' ||
      ev.type === 'ACTION_FAILED' ||
      ev.type === 'PLANNER_FAILED' ||
      ev.type === 'PLANNER_OUTPUT_INVALID'
    ) {
      const failState = typeof payload.state === 'string' && payload.state ? payload.state : 'FAILED';
      if (failState === 'RETRIED' || hasOtherRunningTool || effectiveAgentId === 'autonomous-runner') {
        incomingAgentState = 'RUNNING';
      } else {
        incomingAgentState = failState;
      }
    } else if (ev.type === 'SAFETY_DENIED') {
      incomingAgentState =
        effectiveAgentId === 'autonomous-runner'
          ? prev?.state && prev.state !== 'WAITING_FOR_APPROVAL'
            ? prev.state
            : 'RUNNING'
          : 'DENIED';
    } else if (ev.type === 'PROPOSAL_WAITING_APPROVAL') {
      const isSupersededWaiting =
        explicitSeq !== null && assignedSeq < (entityMaxSeq['run:clearWaiting'] ?? 0);
      incomingAgentState = isSupersededWaiting
        ? prev?.state && prev.state !== 'WAITING_FOR_APPROVAL'
          ? prev.state
          : 'RUNNING'
        : 'WAITING_FOR_APPROVAL';
    } else if (
      ev.type === 'RUN_PAUSE_REQUESTED' ||
      ev.type === 'RUN_PAUSING' ||
      ev.type === 'RUN_PAUSED' ||
      ev.type === 'RUN_RESUME_REQUESTED' ||
      ev.type === 'RUN_RESUMING' ||
      ev.type === 'RUN_STOP_REQUESTED' ||
      ev.type === 'RUN_STOPPING'
    ) {
      incomingAgentState = prev?.state || 'RUNNING';
    } else if (ev.type === 'PLANNER_REQUEST_RETRIED') {
      incomingAgentState = 'RUNNING';
    } else {
      incomingAgentState = 'RUNNING';
    }

    const isNewerOrEqual = !prev || assignedSeq >= prevMax;
    const shouldUpdateState =
      !prev ||
      (!isTerminalState(prev.state) && isNewerOrEqual) ||
      (explicitSeq !== null && assignedSeq >= prevMax);
    const finalAgentState = shouldUpdateState ? incomingAgentState : prev.state;
    const agentStartedAt =
      prev?.started_at_utc && ev.timestamp_utc && !isNewerOrEqual && ev.timestamp_utc < prev.started_at_utc
        ? ev.timestamp_utc
        : prev?.started_at_utc ?? ev.timestamp_utc ?? null;
    const agentEndedAt = isNewerOrEqual
      ? isTerminalState(finalAgentState)
        ? ev.timestamp_utc ?? prev?.ended_at_utc ?? null
        : prev?.ended_at_utc ?? null
      : prev?.ended_at_utc ?? null;

    agentsById[effectiveAgentId] = {
      agent_id: effectiveAgentId,
      name: prev?.name || effectiveAgentId,
      role: prev?.role || 'Agent',
      kind:
        prev?.kind ||
        (effectiveAgentId.includes('zap') || effectiveAgentId.includes('nuclei')
          ? 'scanner'
          : effectiveAgentId.includes('planner')
          ? 'planner'
          : effectiveAgentId.includes('workflow')
          ? 'workflow'
          : 'orchestrator'),
      state: finalAgentState,
      is_planned: prev?.is_planned ?? true,
      is_executed: true,
      current_step_id: isNewerOrEqual
        ? stepId ?? prev?.current_step_id ?? null
        : prev?.current_step_id ?? stepId ?? null,
      current_action: isTerminalState(finalAgentState)
        ? null
        : isNewerOrEqual
        ? actionId ?? prev?.current_action ?? null
        : prev?.current_action ?? actionId ?? null,
      started_at_utc: agentStartedAt,
      ended_at_utc: agentEndedAt,
      duration_ms: isNewerOrEqual
        ? isTerminalState(finalAgentState)
          ? computeDurationMs(agentStartedAt, agentEndedAt) ?? prev?.duration_ms ?? null
          : prev?.duration_ms ?? null
        : prev?.duration_ms ?? null,
      tool_call_ids: appendUnique(prev?.tool_call_ids ?? [], resolvedToolCallId),
      step_ids: appendUnique(prev?.step_ids ?? [], stepId),
      error: isNewerOrEqual
        ? typeof payload.error === 'string'
          ? redactSecretString(payload.error)
          : prev?.error ?? null
        : prev?.error ??
          (typeof payload.error === 'string' ? redactSecretString(payload.error) : null),
      details: prev?.details,
    };
    if (!agentOrder.includes(effectiveAgentId)) agentOrder.push(effectiveAgentId);
    if (assignedSeq >= prevMax) entityMaxSeq[maxSeqKey] = assignedSeq;
  }

  // Clear WAITING_FOR_APPROVAL steps/agents when approval/rejection/resume omits step_id or agent_id,
  // or when a missed-resume recovery event transitions runState out of WAITING_FOR_APPROVAL/PAUSED/RESUMING
  if (
    ((ev.type === 'PROPOSAL_APPROVED' || ev.type === 'PROPOSAL_REJECTED' || ev.type === 'RUN_RESUMED') &&
      isRunSeqNewer) ||
    didMissedResumeRecovery
  ) {
    if (!stepId || didMissedResumeRecovery) {
      const resolvedStepState =
        ev.type === 'PROPOSAL_REJECTED'
          ? typeof payload.state === 'string' && payload.state
            ? payload.state
            : 'DENIED'
          : 'RUNNING';
      for (const sId of stepOrder) {
        if (stepId && sId === stepId) continue;
        const st = stepsById[sId];
        if (st && st.state === 'WAITING_FOR_APPROVAL' && assignedSeq >= (entityMaxSeq[`step:${sId}`] ?? 0)) {
          stepsById[sId] = {
            ...st,
            state: resolvedStepState,
            waiting_for: null,
            ended_at_utc: isTerminalState(resolvedStepState)
              ? ev.timestamp_utc ?? st.ended_at_utc ?? null
              : st.ended_at_utc ?? null,
            updated_at_utc: ev.timestamp_utc ?? st.updated_at_utc ?? null,
          };
          entityMaxSeq[`step:${sId}`] = assignedSeq;
        }
      }
    }
    if (!agentId || didMissedResumeRecovery) {
      for (const aId of agentOrder) {
        if (agentId && aId === agentId) continue;
        const ag = agentsById[aId];
        if (ag && ag.state === 'WAITING_FOR_APPROVAL' && assignedSeq >= (entityMaxSeq[`agent:${aId}`] ?? 0)) {
          agentsById[aId] = {
            ...ag,
            state: 'RUNNING',
          };
          entityMaxSeq[`agent:${aId}`] = assignedSeq;
        }
      }
    }
  }

  // On terminal run event, finalize any still-RUNNING / PAUSED / WAITING non-terminal entities
  if (
    ev.type === 'RUN_COMPLETED' ||
    ev.type === 'RUN_FAILED' ||
    ev.type === 'RUN_STOPPED' ||
    ev.type === 'EMERGENCY_STOP_ACTIVATED' ||
    ev.type === 'KILL_SWITCH_ACTIVATED'
  ) {
    const terminalTarget =
      ev.type === 'RUN_COMPLETED' ? 'COMPLETED' : ev.type === 'RUN_FAILED' ? 'FAILED' : 'CANCELLED';
    const nonTerminalCleanupStates = new Set([
      'RUNNING',
      'STARTING',
      'WAITING_FOR_APPROVAL',
      'PAUSED',
      'PAUSING',
      'RESUMING',
      'STOPPING',
    ]);
    for (const aId of agentOrder) {
      const ag = agentsById[aId];
      if (ag && nonTerminalCleanupStates.has(ag.state)) {
        const ended = ev.timestamp_utc ?? ag.ended_at_utc ?? null;
        agentsById[aId] = {
          ...ag,
          state: terminalTarget,
          current_action: null,
          ended_at_utc: ended,
          duration_ms: computeDurationMs(ag.started_at_utc, ended) ?? ag.duration_ms ?? null,
        };
      }
    }
    for (const sId of stepOrder) {
      const st = stepsById[sId];
      if (st && nonTerminalCleanupStates.has(st.state)) {
        const ended = ev.timestamp_utc ?? st.ended_at_utc ?? null;
        stepsById[sId] = {
          ...st,
          state: terminalTarget,
          waiting_for: null,
          ended_at_utc: ended,
          duration_ms: computeDurationMs(st.started_at_utc, ended) ?? st.duration_ms ?? null,
        };
      }
    }
    for (const tcId of toolCallOrder) {
      const tc = toolCallsById[tcId];
      if (tc && nonTerminalCleanupStates.has(tc.state)) {
        const ended = ev.timestamp_utc ?? tc.ended_at_utc ?? null;
        toolCallsById[tcId] = {
          ...tc,
          state: terminalTarget,
          ended_at_utc: ended,
          duration_ms: computeDurationMs(tc.started_at_utc, ended) ?? tc.duration_ms ?? null,
        };
      }
    }
  }

  // Update edgesById live states & synthesize missing edges for SSE-created nodes
  for (const eId of edgeOrder) {
    const edge = edgesById[eId];
    if (!edge) continue;
    if (
      ev.type === 'RUN_COMPLETED' ||
      ev.type === 'RUN_FAILED' ||
      ev.type === 'RUN_STOPPED' ||
      ev.type === 'EMERGENCY_STOP_ACTIVATED' ||
      ev.type === 'KILL_SWITCH_ACTIVATED'
    ) {
      const nextEdgeState =
        edge.state === 'RUNNING' ||
        edge.state === 'STARTING' ||
        edge.state === 'PAUSED' ||
        edge.state === 'PAUSING' ||
        edge.state === 'RESUMING' ||
        edge.state === 'STOPPING' ||
        edge.state === 'WAITING_FOR_APPROVAL'
          ? ev.type === 'RUN_COMPLETED'
            ? 'COMPLETED'
            : ev.type === 'RUN_FAILED'
            ? 'FAILED'
            : 'CANCELLED'
          : edge.state;
      edgesById[eId] = { ...edge, state: nextEdgeState, active: false };
      continue;
    }

    if (resolvedToolCallId && (edge.tool_call_id === resolvedToolCallId || edge.target === resolvedToolCallId)) {
      const tcState = toolCallsById[resolvedToolCallId]?.state;
      edgesById[eId] = {
        ...edge,
        state: tcState ?? edge.state,
        active: tcState === 'RUNNING' || tcState === 'STARTING',
      };
    } else if (effectiveAgentId && edge.kind === 'delegate' && edge.target === effectiveAgentId) {
      const agState = agentsById[effectiveAgentId]?.state;
      edgesById[eId] = {
        ...edge,
        state: agState ?? edge.state,
        active: agState === 'RUNNING' || agState === 'STARTING',
      };
    } else if (stepId && ((edge.step_id === stepId && !edge.tool_call_id) || edge.target === stepId)) {
      const stState = stepsById[stepId]?.state;
      edgesById[eId] = {
        ...edge,
        state: stState ?? edge.state,
        active: stState === 'RUNNING' || stState === 'STARTING',
      };
    }
  }

  if (
    effectiveAgentId &&
    effectiveAgentId !== 'autonomous-runner' &&
    agentsById['autonomous-runner']
  ) {
    const hasDelegateEdge = edgeOrder.some((eId) => {
      const e = edgesById[eId];
      return e && e.kind === 'delegate' && e.source === 'autonomous-runner' && e.target === effectiveAgentId;
    });
    if (!hasDelegateEdge) {
      const synId = `EDGE-SYN-DEL-${effectiveAgentId}`;
      const agState = agentsById[effectiveAgentId]?.state ?? 'RUNNING';
      edgesById[synId] = {
        edge_id: synId,
        source: 'autonomous-runner',
        target: effectiveAgentId,
        kind: 'delegate',
        label: `Delegate to ${effectiveAgentId}`,
        state: agState,
        active: agState === 'RUNNING' || agState === 'STARTING',
        step_id: stepId ?? null,
      };
      edgeOrder.push(synId);
    }
  }

  if (resolvedToolCallId && effectiveAgentId) {
    const hasToolEdge = edgeOrder.some((eId) => {
      const e = edgesById[eId];
      return (
        e &&
        (e.tool_call_id === resolvedToolCallId ||
          (e.kind === 'invoke_tool' && e.target === resolvedToolCallId))
      );
    });
    if (!hasToolEdge) {
      const synId = `EDGE-SYN-TOOL-${resolvedToolCallId}`;
      const tc = toolCallsById[resolvedToolCallId];
      const tcState = tc?.state ?? 'RUNNING';
      edgesById[synId] = {
        edge_id: synId,
        source: effectiveAgentId,
        target: resolvedToolCallId,
        kind: 'invoke_tool',
        label: `Invoke ${tc?.tool_name || resolvedToolCallId}`,
        state: tcState,
        active: tcState === 'RUNNING' || tcState === 'STARTING',
        step_id: stepId ?? null,
        tool_call_id: resolvedToolCallId,
      };
      edgeOrder.push(synId);
    }
  }

  if (stepId && stepsById[stepId]) {
    for (const depId of stepsById[stepId].depends_on || []) {
      const hasDepEdge = edgeOrder.some((eId) => {
        const e = edgesById[eId];
        return e && e.kind === 'depends_on' && e.source === depId && e.target === stepId;
      });
      if (!hasDepEdge) {
        const synId = `EDGE-SYN-DEP-${depId}-${stepId}`;
        const stState = stepsById[stepId].state;
        edgesById[synId] = {
          edge_id: synId,
          source: depId,
          target: stepId,
          kind: 'depends_on',
          label: `${depId} -> ${stepId}`,
          state: stState,
          active: stState === 'RUNNING' || stState === 'STARTING',
          step_id: stepId,
        };
        edgeOrder.push(synId);
      }
    }
  }

  let nextFindings = base.findings;
  if (ev.type === 'FINDING_CREATED' && (findingId || payload.finding)) {
    const rawFinding = (payload.finding && typeof payload.finding === 'object'
      ? payload.finding
      : {}) as Record<string, unknown>;
    const fId = findingId || String(rawFinding.finding_id || `FIND-SEQ-${assignedSeq}`);
    if (!nextFindings.some((f) => f.finding_id === fId)) {
      const resourceRef = rawFinding.resource_ref ?? payload.resource_ref ?? ev.resource_ref;
      const inputRef = rawFinding.input_ref ?? payload.input_ref;
      const fItem: EnrichedFindingItem = {
        finding_id: fId,
        run_id: ev.run_id || base.runId || '',
        category: String(rawFinding.category ?? payload.category ?? 'SECURITY'),
        severity: String(rawFinding.severity ?? payload.severity ?? 'INFO'),
        title: String(rawFinding.title ?? payload.title ?? fId),
        detail: redactSecretString(String(rawFinding.detail ?? payload.detail ?? '')),
        evidence_refs: Array.isArray(rawFinding.evidence_refs)
          ? (rawFinding.evidence_refs as string[])
          : evidenceId
          ? [evidenceId]
          : [],
        evidence_ids: Array.isArray(rawFinding.evidence_ids)
          ? (rawFinding.evidence_ids as string[])
          : evidenceId
          ? [evidenceId]
          : [],
        confidence:
          typeof rawFinding.confidence === 'number' ? rawFinding.confidence : 0.7,
        timestamp_utc: ev.timestamp_utc,
        classification:
          typeof rawFinding.classification === 'string' ? rawFinding.classification
          : typeof payload.classification === 'string' ? payload.classification
          : 'OBSERVATION',
        tool: toolName ?? undefined,
        resource_ref: typeof resourceRef === 'string' ? redactSecretString(resourceRef) : undefined,
        input_ref: typeof inputRef === 'string' ? redactSecretString(inputRef) : undefined,
        agent_id: effectiveAgentId,
        step_id: stepId,
        tool_call_id: resolvedToolCallId,
        event_seq: assignedSeq,
        data_origin: dataOrigin ?? undefined,
        simulated,
      };
      nextFindings = [...nextFindings, fItem];
    }
  }

  return reconcileObservability({
    ...base,
    goal,
    state: runState,
    dataOrigin,
    simulated,
    startedAtUtc,
    endedAtUtc,
    durationMs,
    stopReason,
    error,
    agentsById,
    agentOrder,
    stepsById,
    stepOrder,
    toolCallsById,
    toolCallOrder,
    edgesById,
    edgeOrder,
    logs: nextLogs,
    findings: nextFindings,
    seenEventIds,
    seenSeqs,
    entityMaxSeq,
    lastSeq: nextLastSeq,
    hasSseLiveState,
    hasSseTerminalState,
  }, [logEntry]);
}

export type ParsedTimeBound =
  | { kind: 'epoch'; ms: number }
  | { kind: 'timeOfDay'; ms: number };

export function parseUtcFilterBound(
  raw: string,
  bound: 'start' | 'end'
): ParsedTimeBound | null {
  const val = raw.trim();
  if (!val) return null;

  // Time-only HH:mm or HH:mm:ss(.sss)?
  const timeOnlyMatch = val.match(/^(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?$/);
  if (timeOnlyMatch) {
    const hh = Number(timeOnlyMatch[1]);
    const mm = Number(timeOnlyMatch[2]);
    const ss = timeOnlyMatch[3] ? Number(timeOnlyMatch[3]) : bound === 'end' ? 59 : 0;
    const msPart = timeOnlyMatch[4]
      ? Number(timeOnlyMatch[4].padEnd(3, '0'))
      : bound === 'end'
      ? 999
      : 0;
    return {
      kind: 'timeOfDay',
      ms: ((hh * 60 + mm) * 60 + ss) * 1000 + msPart,
    };
  }

  // Naive ISO date-time without timezone: YYYY-MM-DDTHH:mm(:ss(.sss)?)?
  const naiveDateTimeMatch = val.match(
    /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?$/
  );
  if (naiveDateTimeMatch) {
    const datePart = naiveDateTimeMatch[1];
    const hmPart = naiveDateTimeMatch[2];
    const hasSeconds = Boolean(naiveDateTimeMatch[3]);
    const secPart = hasSeconds ? naiveDateTimeMatch[3] : bound === 'end' ? '59' : '00';
    const msPart = naiveDateTimeMatch[4]
      ? naiveDateTimeMatch[4].padEnd(3, '0')
      : !hasSeconds && bound === 'end'
      ? '999'
      : '000';
    const epoch = Date.parse(`${datePart}T${hmPart}:${secPart}.${msPart}Z`);
    return Number.isFinite(epoch) ? { kind: 'epoch', ms: epoch } : null;
  }

  // Full ISO or timezone-aware string
  const epoch = Date.parse(val);
  return Number.isFinite(epoch) ? { kind: 'epoch', ms: epoch } : null;
}

function entryMatchesTimeBounds(
  timestampUtc: string,
  startBound: ParsedTimeBound | null,
  endBound: ParsedTimeBound | null
): boolean {
  if (!startBound && !endBound) return true;
  const entryMs = Date.parse(timestampUtc);
  if (!Number.isFinite(entryMs)) return false;

  const dateObj = new Date(entryMs);
  const entryTodMs =
    ((dateObj.getUTCHours() * 60 + dateObj.getUTCMinutes()) * 60 + dateObj.getUTCSeconds()) *
      1000 +
    dateObj.getUTCMilliseconds();

  if (startBound) {
    if (startBound.kind === 'epoch' && entryMs < startBound.ms) return false;
    if (startBound.kind === 'timeOfDay' && entryTodMs < startBound.ms) return false;
  }
  if (endBound) {
    if (endBound.kind === 'epoch' && entryMs > endBound.ms) return false;
    if (endBound.kind === 'timeOfDay' && entryTodMs > endBound.ms) return false;
  }
  return true;
}

export function selectFilteredLogs(
  model: ExecutionModelState,
  filters: LogFilterState,
  selection: SelectedEntity | null
): RunLogEntry[] {
  const startBound = parseUtcFilterBound(filters.startTime, 'start');
  const endBound = parseUtcFilterBound(filters.endTime, 'end');

  // Inverted range guard
  if (
    startBound &&
    endBound &&
    startBound.kind === endBound.kind &&
    startBound.ms > endBound.ms
  ) {
    return [];
  }

  const searchLower = filters.search.trim().toLowerCase();
  const levelUpper = filters.level.trim().toUpperCase();
  const agentFilter = filters.agentId.trim();
  const stepFilter = filters.stepId.trim();
  const toolLower = filters.tool.trim().toLowerCase();

  return model.logs.filter((entry) => {
    // 1. Contextual selection filter
    if (selection && selection.kind !== 'run') {
      if (selection.kind === 'agent') {
        const targetAgent = selection.context?.agentId || selection.id;
        if (entry.agent_id !== targetAgent) return false;
      } else if (selection.kind === 'step') {
        const targetStep = selection.context?.stepId || selection.id;
        if (entry.step_id !== targetStep) return false;
      } else if (selection.kind === 'tool_call') {
        const targetTc = selection.context?.toolCallId || selection.id;
        if (entry.tool_call_id !== targetTc) return false;
      } else if (selection.kind === 'finding') {
        const matchesFinding = entry.finding_id === selection.id;
        const matchesCall =
          Boolean(selection.context?.toolCallId) &&
          entry.tool_call_id === selection.context?.toolCallId;
        const matchesSeq =
          selection.context?.seq != null && entry.seq === selection.context.seq;
        if (!matchesFinding && !matchesCall && !matchesSeq) return false;
      } else if (selection.kind === 'edge') {
        const edge = model.edgesById[selection.id];
        if (edge) {
          const matchesEdge =
            (edge.tool_call_id && entry.tool_call_id === edge.tool_call_id) ||
            (edge.step_id && entry.step_id === edge.step_id) ||
            entry.agent_id === edge.source ||
            entry.agent_id === edge.target ||
            entry.tool_call_id === edge.target ||
            entry.step_id === edge.target ||
            entry.evidence_id === edge.target;
          if (!matchesEdge) return false;
        }
      } else if (selection.kind === 'log') {
        const targetSeq = selection.context?.seq ?? Number(selection.id);
        if (entry.seq !== targetSeq) return false;
      }
    }

    // 2. Explicit dropdown / input filters (strict AND)
    if (levelUpper && (entry.level || '').toUpperCase() !== levelUpper) {
      return false;
    }
    if (agentFilter && entry.agent_id !== agentFilter) {
      return false;
    }
    if (stepFilter && entry.step_id !== stepFilter) {
      return false;
    }
    if (toolLower) {
      const toolCandidates = [
        entry.tool_name || '',
        entry.tool_call_id || '',
        entry.action_id || '',
      ]
        .join(' ')
        .toLowerCase();
      if (!toolCandidates.includes(toolLower)) return false;
    }

    // 3. Literal substring search (never RegExp)
    if (searchLower) {
      const haystack = [
        entry.summary,
        entry.type,
        entry.level,
        entry.agent_id,
        entry.step_id,
        entry.tool_call_id,
        entry.tool_name,
        entry.action_id,
        entry.finding_id,
        entry.evidence_id,
        JSON.stringify(entry.details ?? {}),
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(searchLower)) return false;
    }

    // 4. UTC-normalized time window
    if (!entryMatchesTimeBounds(entry.timestamp_utc, startBound, endBound)) {
      return false;
    }

    return true;
  });
}
