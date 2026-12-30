export type RangeState =
  | 'STOPPED'
  | 'STARTING'
  | 'HEALTHY'
  | 'UNHEALTHY'
  | 'UNAVAILABLE'
  | 'UNKNOWN';

export type AgentState =
  | 'IDLE'
  | 'STARTING'
  | 'PREFLIGHT'
  | 'RUNNING'
  | 'WAITING_FOR_APPROVAL'
  | 'PAUSING'
  | 'PAUSED'
  | 'RESUMING'
  | 'STOPPING'
  | 'COMPLETED'
  | 'FAILED'
  | 'BLOCKED';

export type ControlMode = 'AUTONOMOUS' | 'ASSISTED' | 'MANUAL';

export interface PendingProposal {
  plan_id: string;
  action_id: string;
  action_name?: string;
  action_class?: string;
  target_id: string;
  reason_code?: string;
  confidence?: number;
  resource_ref?: string;
  parameter_name?: string;
  safety_decision?: string;
  requested_mode?: string;
  actual_mode?: string;
  decision_origin?: string;
  provider?: string;
  model?: string;
  control_mode?: string;
}

export type StepState =
  | 'NOT_RUN'
  | 'PENDING'
  | 'WAITING_FOR_APPROVAL'
  | 'RUNNING'
  | 'COMPLETED'
  | 'PASS'
  | 'FAILED'
  | 'DENIED'
  | 'BLOCKED'
  | 'SKIPPED'
  | 'TIMEOUT'
  | 'CANCELLED'
  | 'RETRIED';

export type CanonicalState = StepState;

export type DataOrigin = 'REAL_LAB' | 'SYNTHETIC_DEMO' | 'SIMULATED_FIXTURE';

export type ToolCategory =
  | 'nuclei'
  | 'zap'
  | 'verifier'
  | 'recon'
  | 'workflow'
  | 'llm'
  | 'scanner'
  | string;

export type AgentKind =
  | 'orchestrator'
  | 'planner'
  | 'scanner'
  | 'workflow'
  | 'verifier'
  | 'recon'
  | string;

export type EdgeKind =
  | 'delegate'
  | 'invoke_tool'
  | 'depends_on'
  | 'produces_evidence'
  | 'emits_finding'
  | string;

export type LogLevel = 'INFO' | 'WARN' | 'ERROR' | 'SECURITY';

export interface RangeStatus {
  status: RangeState;
  target_id: string;
  origin: string;
  services: Record<string, unknown>;
  message: string;
  checked_at_utc: string;
}

export interface AgentStatus {
  state: AgentState;
  mode: string;
  planner: string;
  control_mode?: string;
  requested_mode: string;
  actual_mode: string;
  provider?: string | null;
  model?: string | null;
  fallback_reason: string | null;
  current_action: string | null;
  current_phase: string | null;
  budget_remaining: Record<string, unknown>;
  facts_count: number;
  decisions_count: number;
  pause_count?: number;
  operator_approvals?: number;
  operator_rejections?: number;
  pending_proposal?: PendingProposal | null;
  last_decision: Record<string, unknown> | null;
  current_execution?: Record<string, unknown> | null;
  last_verification?: Record<string, unknown> | null;
  scanner_status?: Record<string, Record<string, unknown>>;
}

export interface SafetyStatus {
  target_allowlist: string[];
  action_allowlist: string[];
  lab_mode: boolean;
  kill_switch_active: boolean;
  network_dispatches: number;
  permits_count: number;
  denials_count: number;
}

export interface EvidenceStatus {
  count: number;
  verified_count: number;
  pending_count: number;
  last_evidence_id: string | null;
  integrity_status: string;
}

export type PipelineStepKey =
  | 'PREFLIGHT'
  | 'RANGE'
  | 'OBSERVE'
  | 'STATE'
  | 'PLAN'
  | 'SAFETY'
  | 'EXECUTE'
  | 'EVIDENCE'
  | 'VERIFY'
  | 'COMPLETE';

export interface PipelineStatus {
  current_step: string | null;
  steps: Record<PipelineStepKey | string, StepState>;
}

export interface RunStatus {
  run_id: string | null;
  state: AgentState;
  mode: string;
  planner: string;
  control_mode?: string;
  execution_scope?: 'scan' | 'workflow' | 'combined' | 'posture' | 'posture_verify' | 'impact_probe' | 'live';
  scenario: string;
  target: string;
  target_origin?: string;
  goal?: string;
  data_origin?: DataOrigin | string | null;
  simulated?: boolean | null;
  duration_ms?: number | null;
  started_at_utc: string | null;
  ended_at_utc: string | null;
  stop_reason: string | null;
  error: string | null;
  decisions_count: number;
  network_dispatches: number;
  evidence_count: number;
  pending_proposal?: PendingProposal | null;
}

export interface SystemStatus {
  api: string;
  timestamp_utc: string;
  range: RangeStatus;
  run: RunStatus;
  agent: AgentStatus;
  safety: SafetyStatus;
  evidence: EvidenceStatus;
  pipeline: PipelineStatus;
}

export interface ControlResponse {
  success: boolean;
  message: string;
  run_id?: string | null;
  timestamp_utc: string;
  data?: Record<string, unknown> | null;
}

export interface PreflightCheckItem {
  name: string;
  passed: boolean;
  detail: string;
}

export interface PreflightResponse {
  passed: boolean;
  outcome: string;
  checks: PreflightCheckItem[];
  blockers: string[];
  timestamp_utc: string;
}

export interface ReadinessCheckItem {
  name: string;
  category: 'REQUIRED' | 'OPTIONAL';
  passed: boolean;
  status: 'READY' | 'DEGRADED' | 'BLOCKED' | 'NOT_CONFIGURED' | 'CONFIGURED';
  detail: string;
  diagnostic?: string | null;
}

export interface DemoReadinessResponse {
  overall_status: 'READY' | 'DEGRADED' | 'BLOCKED';
  summary: string;
  timestamp_utc: string;
  checks: ReadinessCheckItem[];
  blockers: string[];
  warnings: string[];
  details: {
    llm_status: string;
    llm_provenance_disclosure: string;
    llm_fallback_ready: boolean;
    rule_baseline_ready: boolean;
    offline_replay_available: boolean;
    safe_targets: string[];
    target_count?: number;
    action_count?: number;
    ports?: {
      backend: number;
      frontend: number;
      gateway: number;
    };
  };
}

export interface StartRunRequest {
  mode: 'presentation' | 'deny-demo' | 'autonomous' | 'safe' | string;
  planner: 'rule' | 'llm-unavailable' | 'llm' | 'hybrid' | string;
  control_mode?: ControlMode | string;
  allow_fallback?: boolean;
  target?: string;
  target_origin?: string;
  max_decisions?: number;
  max_requests?: number;
  max_pages?: number;
  seed_path?: string;
  scenario?: string;
  approve_read_only?: boolean;
  approve_page_posture?: boolean;
  approve_active_verification?: boolean;
  approve_authenticated_workflow?: boolean;
  approve_live_target?: boolean;
  approve_secondary_identity?: boolean;
  approve_impact_probe?: boolean;
  live_seed?: 'generic' | 'juice';
  execution_scope?: 'scan' | 'workflow' | 'combined' | 'posture' | 'posture_verify' | 'impact_probe' | 'live';
  external_scanners?: ('zap-passive' | 'zap-active' | 'nuclei')[];
  preview_one_page?: boolean;
}

export interface CoverageScanner {
  tool: string;
  status: string;
  coverage: string;
  reason: string | null;
  seed_coverage: Record<string, number | boolean>;
  refused_requests?: number | null;
  candidate_count?: number | null;
  evidence_id: string | null;
}

export interface CoverageMatrixRow {
  check: string;
  route: string;
  method: string;
  role: string;
  auth_state: string;
  case: string;
  negative: boolean;
  expected: string;
  status: string;
  reason: string | null;
  evidence_id: string | null;
  http_status: number | null;
}

export type ScannerAnalysis = (
  | { status: 'AVAILABLE'; model: string; interpretation: string; uncertainty: string; evidence_check: string }
  | { status: 'PROVIDER_UNAVAILABLE' | 'INVALID_RESPONSE' | 'MISSING_RULE' }
) & { analysis_evidence_id?: string };

export interface RunCoverage {
  run_id: string;
  integrity: string;
  record_count: number;
  scope: { execution_scope: string; workflow_approved: boolean | null;
    active_verification_approved: boolean | null; selected_scanners: string[] | null } | null;
  workflow: { status: string; restore: string; recorded_checks: number; reason?: string | null };
  scan_isolation?: { restore: string };
  scanners: CoverageScanner[];
  scanner_reviews?: {
    tool: 'zap-passive' | 'zap-active' | 'nuclei';
    status: 'AVAILABLE' | 'PARTIAL' | 'UNAVAILABLE' | 'NOT_RECORDED';
    source: { artifact: 'zap_review' | 'nuclei_review'; evidence_id: string } | null;
    alerts: { alert_index: number; rule_id: string | null;
      severity: 'informational' | 'low' | 'medium' | 'high' | 'critical' | null; instances: number; analysis?: ScannerAnalysis }[];
  }[];
  verifications: { action: string; resource: string; parameter: string; attempts: number;
    classification: string; reason: string | null; evidence_id: string }[];
  matrix: CoverageMatrixRow[];
  legacy_workflow_checks: { check: string; status: string; evidence_id: string }[];
}

export interface AgentEvent {
  event_id: string;
  run_id: string;
  type: string;
  timestamp_utc: string;
  seq?: number | null;
  phase?: string | null;
  iteration?: number | null;
  agent_id?: string | null;
  step_id?: string | null;
  tool_call_id?: string | null;
  attempt?: number | null;
  action_id?: string | null;
  hypothesis_id?: string | null;
  resource_ref?: string | null;
  parameter_name?: string | null;
  evidence_id?: string | null;
  finding_id?: string | null;
  data_origin?: DataOrigin | string | null;
  simulated?: boolean | null;
  payload: Record<string, unknown>;
}

export type SseConnectionStatus =
  | 'CONNECTING'
  | 'CONNECTED'
  | 'DISCONNECTED'
  | 'RECONNECTING'
  | 'ERROR';

export interface EvidenceItem {
  evidence_id: string;
  run_id: string;
  artifact_type: string;
  path: string;
  sha256: string;
  size_bytes: number;
  verified: boolean;
  created_at_utc: string;
  observed_state: string;
  expected_state: string;
}

export interface EvidenceListResponse {
  run_id: string;
  evidence_count: number;
  verified_count: number;
  integrity_status: string;
  items: EvidenceItem[];
}

export interface EvidenceDetailResponse {
  evidence_id: string;
  run_id: string;
  artifact_type: string;
  path: string;
  sha256: string;
  verified: boolean;
  created_at_utc: string;
  size_bytes: number;
  record: Record<string, unknown>;
  content: unknown;
}

export interface FindingItem {
  finding_id: string;
  run_id: string;
  review_id?: string | null;
  category: string;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | string;
  title: string;
  detail: string;
  evidence_refs: string[];
  evidence_ids?: string[];
  confidence: number;
  timestamp_utc: string;
  classification?: string;
  verification_action?: string;
  tool?: string;
  resource_ref?: string;
  input_ref?: string;
  limitations?: string[];
  agent_id?: string | null;
  step_id?: string | null;
  tool_call_id?: string | null;
  event_seq?: number | null;
  data_origin?: DataOrigin | string | null;
  simulated?: boolean | null;
}

export type EnrichedFindingItem = FindingItem;

export interface FindingsListResponse {
  run_id: string;
  findings_count: number;
  items: FindingItem[];
}

export interface RunSummaryResponse {
  run_id: string;
  status: string;
  mode: string;
  planner: string;
  target: string;
  scenario: string;
  data_origin?: DataOrigin | string | null;
  simulated?: boolean | null;
  duration_ms?: number | null;
  started_at_utc: string | null;
  ended_at_utc: string | null;
  stop_reason: string | null;
  decisions_count: number | null;
  approved_actions: number | null;
  denied_actions: number | null;
  network_dispatches: number | null;
  evidence_count: number | null;
  verified_count: number | null;
  integrity_status: string;
  facts_count: number | null;
  findings_count: number | null;
}

export type PlannerVerificationStatus =
  | 'UNKNOWN'
  | 'LLM_PROVIDER_RECORDED'
  | 'RULE_EXECUTED'
  | 'LLM_PROVIDER_EXECUTED'
  | 'LLM_FALLBACK_TO_RULE'
  | 'LLM_PROVIDER_NOT_AVAILABLE'
  | 'HYBRID_NOT_IMPLEMENTED';

export interface RunHistoryItem {
  run_id: string;
  goal?: string;
  data_origin?: DataOrigin | string | null;
  simulated?: boolean | null;
  created_at_utc?: string | null;
  started_at_utc?: string | null;
  ended_at_utc?: string | null;
  duration_ms?: number | null;
  scenario: string;
  target_id: string;
  planner_requested: string;
  planner_actual: string;
  planner_verification: PlannerVerificationStatus | string;
  provider?: string | null;
  model?: string | null;
  control_mode: string;
  fallback_reason?: string | null;
  state: string;
  outcome: string;
  stop_reason?: string | null;
  iterations: number | null;
  proposals: number | null;
  permits: number | null;
  denials: number | null;
  network_dispatches: number | null;
  observations: number | null;
  evidence_count: number | null;
  verified_evidence_count: number | null;
  evidence_integrity?: string;
  integrity_scope?: string;
  findings_count: number | null;
  pause_count: number | null;
  operator_approvals: number | null;
  operator_rejections: number | null;
}

export interface RunHistoryResponse {
  runs: RunHistoryItem[];
  total_count: number;
}

export interface TimelineEventItem {
  step_index: number;
  event_id: string;
  run_id: string;
  type: string;
  timestamp_utc: string;
  seq?: number | null;
  phase?: string | null;
  iteration?: number | null;
  agent_id?: string | null;
  step_id?: string | null;
  tool_call_id?: string | null;
  attempt?: number | null;
  action_id?: string | null;
  level?: LogLevel | string | null;
  evidence_id?: string | null;
  finding_id?: string | null;
  title: string;
  description: string;
  payload: Record<string, unknown>;
}

export interface RunTimelineResponse {
  run_id: string;
  events: TimelineEventItem[];
}

export interface CandidateDecisionOption {
  action_id: string;
  target_id?: string | null;
  disposition: 'SELECTED' | 'REJECTED_BY_POLICY' | 'REJECTED_BY_PRECONDITION' | 'NOT_SELECTED';
  filter_reason_code?: string | null;
}

export interface StepDecisionRecord {
  step_id: string;
  iteration: number;
  decision_origin: 'LLM' | 'DETERMINISTIC' | 'FALLBACK' | string;
  action_id: string;
  target_id?: string | null;
  reason_code: string;
  confidence: number | null;
  latency_ms: number | null;
  observed_summary?: string | null;
  candidates: CandidateDecisionOption[];
  input_evidence_ids: string[];
  llm_rationale?: string | null;
  state_fingerprint?: string | null;
}

export type ReviewDelta = 'UNCHANGED' | 'WEAKENED' | 'REJECTED';

export interface ReviewVerdictRecord {
  review_id: string;
  step_id: string;
  finding_id?: string | null;
  executor_claim: string;
  reviewer_verdict: string;
  verdict_delta: ReviewDelta;
  rule_id: string;
  rule_summary?: string | null;
  guard_inputs: Record<string, boolean | number | string | null>;
  evidence_ids: string[];
  evaluated_at_utc?: string | null;
}

export interface ExecutionSpan {
  span_id: string;
  parent_span_id: string | null;
  step_id: string;
  tool_call_id?: string | null;
  agent_id: string;
  kind: 'STEP' | 'PLANNER' | 'SAFETY' | 'TOOL' | 'REVIEW';
  label: string;
  status: string;
  started_at_ms: number;
  ended_at_ms: number;
  duration_ms: number;
}

export interface WorkbenchUrlState {
  view: string;
  id?: string;
  page?: number;
  step?: string;
  toolCall?: string;
  finding?: string;
  iter?: number;
  timelineMode?: 'log' | 'waterfall';
}

export interface ReplayFrame {
  iteration: number;
  timestamp_utc: string | null;
  state_fingerprint: string | null;
  visible_step_ids: string[];
  active_step_id: string | null;
  visible_finding_ids: string[];
  review_ids_up_to_iter: string[];
}

export interface AgentExecutionNode {
  agent_id: string;
  name: string;
  role: string;
  kind: AgentKind;
  state: StepState | string;
  is_planned: boolean;
  is_executed: boolean;
  current_step_id?: string | null;
  current_action?: string | null;
  started_at_utc?: string | null;
  ended_at_utc?: string | null;
  duration_ms?: number | null;
  tool_call_ids: string[];
  step_ids: string[];
  error?: string | null;
  details?: Record<string, unknown>;
}

export interface ExecutionStepNode {
  step_id: string;
  decision?: StepDecisionRecord | null;
  review_id?: string | null;
  iteration: number;
  agent_id: string;
  phase?: string | null;
  action_id?: string | null;
  title: string;
  state: StepState | string;
  is_planned: boolean;
  is_executed: boolean;
  attempt: number;
  depends_on: string[];
  waiting_for?: string | null;
  hypothesis_id?: string | null;
  resource_ref?: string | null;
  parameter_name?: string | null;
  safety_decision?: string | null;
  safety_reason?: string | null;
  outcome?: string | null;
  started_at_utc?: string | null;
  ended_at_utc?: string | null;
  updated_at_utc?: string | null;
  duration_ms?: number | null;
  tool_call_ids: string[];
  evidence_ids: string[];
  finding_ids: string[];
  error?: string | null;
}

export interface ToolCallMetrics {
  relay_requests?: number | null;
  refused_requests?: number | null;
  scope_urls?: number | null;
  matched_count?: number | null;
  findings_count?: number | null;
  progress_pct?: number | null;
  [key: string]: number | string | boolean | null | undefined;
}

export interface ToolCallRecord {
  tool_call_id: string;
  tool_name: string;
  tool_category: ToolCategory;
  attempt: number;
  previous_tool_call_id?: string | null;
  agent_id: string;
  step_id?: string | null;
  parent_step_id?: string | null;
  action_id?: string | null;
  target?: string | null;
  config: Record<string, unknown>;
  stage?: string | null;
  stages_completed: string[];
  last_activity?: string | null;
  started_at_utc?: string | null;
  ended_at_utc?: string | null;
  updated_at_utc?: string | null;
  duration_ms?: number | null;
  state: StepState | string;
  is_planned: boolean;
  is_executed: boolean;
  error?: string | null;
  metrics: ToolCallMetrics | null;
  tool_details: Record<string, unknown>;
  evidence_ids: string[];
  finding_ids: string[];
}

export interface ExecutionEdge {
  edge_id: string;
  source: string;
  target: string;
  kind: EdgeKind;
  label: string;
  state?: StepState | string;
  active: boolean;
  step_id?: string | null;
  tool_call_id?: string | null;
}

export interface ExecutionGraphResponse {
  run_id: string;
  goal: string;
  state: StepState | AgentState | string;
  mode: string;
  control_mode: string;
  execution_scope: string;
  target_id: string;
  data_origin: DataOrigin | string | null;
  simulated: boolean | null;
  started_at_utc: string | null;
  ended_at_utc: string | null;
  duration_ms: number | null;
  agents: AgentExecutionNode[];
  steps: ExecutionStepNode[];
  reviews?: ReviewVerdictRecord[];
  tool_calls: ToolCallRecord[];
  edges: ExecutionEdge[];
  planned_scope: Record<string, unknown>;
  summary: Record<string, unknown>;
}

export type RunExecutionResponse = ExecutionGraphResponse;

export interface RunLogEntry {
  seq: number;
  event_id: string;
  run_id: string;
  type: string;
  level: LogLevel | string;
  timestamp_utc: string;
  phase?: string | null;
  iteration?: number | null;
  agent_id?: string | null;
  step_id?: string | null;
  tool_call_id?: string | null;
  tool_name?: string | null;
  attempt?: number | null;
  action_id?: string | null;
  hypothesis_id?: string | null;
  evidence_id?: string | null;
  finding_id?: string | null;
  data_origin?: DataOrigin | string | null;
  simulated?: boolean | null;
  summary: string;
  details: Record<string, unknown>;
}

export interface RunLogsResponse {
  run_id: string;
  total_count: number;
  returned_count: number;
  last_seq: number;
  items: RunLogEntry[];
}

export interface SelectedEntity {
  kind: 'run' | 'agent' | 'step' | 'tool_call' | 'edge' | 'finding' | 'log';
  id: string;
  context?: {
    agentId?: string;
    stepId?: string;
    toolCallId?: string;
    findingId?: string;
    seq?: number;
  };
}

export interface ComparisonMetric {
  metric: string;
  label: string;
  run_a_value: unknown;
  run_b_value: unknown;
  delta?: unknown | null;
  unit?: string | null;
}

export interface ActionSequenceItem {
  iteration: number;
  action_id: string;
  target_id?: string | null;
  safety_decision: string;
  dispatched: boolean | null;
  outcome?: string | null;
  resource_ref?: string | null;
  parameter_name?: string | null;
  reason?: string | null;
}

export interface RunComparisonResponse {
  run_a: RunHistoryItem;
  run_b: RunHistoryItem;
  metrics: ComparisonMetric[];
  action_sequence_a: ActionSequenceItem[];
  action_sequence_b: ActionSequenceItem[];
  findings_overlap: {
    shared_count: number;
    unique_a_count: number;
    unique_b_count: number;
    shared_findings: string[];
    unique_a_findings: string[];
    unique_b_findings: string[];
  };
  safety_diff: {
    run_a_permits: number | null;
    run_b_permits: number | null;
    run_a_denials: number | null;
    run_b_denials: number | null;
    permits_delta: number | null;
    denials_delta: number | null;
    policy_adherence: string;
  };
  summary_verdict: string;
  comparison_kind?: string;
  comparability_reasons?: string[];
}
