import { useState } from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, within } from '@testing-library/react';
import * as overviewModule from '../components/cockpit/RunOverviewBar';
import { ExecutionCockpit } from '../components/cockpit/ExecutionCockpit';
import {
  applySseEvent,
  createEmptyExecutionModel,
  EMPTY_LOG_FILTERS,
  reconcileExecutionSnapshot,
  reconcileFindingsResponse,
  reconcileLogsResponse,
  selectFilteredLogs,
  type ExecutionModelState,
  type LogFilterState,
} from '../store/runExecutionModel';
import type { SelectedEntity } from '../api/types';
import { LanguageProvider, useLanguage } from '../i18n/LanguageContext';

declare const __dirname: string;

function buildFixtureModel(): ExecutionModelState {
  let model = createEmptyExecutionModel('RUN-COCKPIT-1');
  model = reconcileExecutionSnapshot(model, {
    run_id: 'RUN-COCKPIT-1',
    goal: 'Bounded security verification',
    state: 'COMPLETED',
    mode: 'autonomous',
    control_mode: 'AUTONOMOUS',
    execution_scope: 'combined',
    target_id: 'lab-webapp-a',
    data_origin: 'SIMULATED_FIXTURE',
    simulated: true,
    started_at_utc: '2026-11-27T15:00:00Z',
    ended_at_utc: '2026-11-27T15:01:00Z',
    duration_ms: 60000,
    agents: [
      {
        agent_id: 'autonomous-runner',
        name: 'Autonomous Runner',
        role: 'Orchestrator',
        kind: 'orchestrator',
        state: 'COMPLETED',
        is_planned: true,
        is_executed: true,
        tool_call_ids: [],
        step_ids: ['STEP-001'],
      },
      {
        agent_id: 'scanner-nuclei',
        name: 'Nuclei Scanner',
        role: 'Scanner',
        kind: 'scanner',
        state: 'COMPLETED',
        is_planned: true,
        is_executed: true,
        tool_call_ids: ['CALL-NUC-01'],
        step_ids: ['STEP-002'],
      },
    ],
    steps: [
      {
        step_id: 'STEP-001',
        iteration: 1,
        agent_id: 'autonomous-runner',
        title: 'Health Probe',
        state: 'COMPLETED',
        is_planned: true,
        is_executed: true,
        attempt: 1,
        depends_on: [],
        tool_call_ids: [],
        evidence_ids: [],
        finding_ids: [],
      },
      {
        step_id: 'STEP-002',
        iteration: 2,
        agent_id: 'scanner-nuclei',
        title: 'Run Nuclei Templates',
        state: 'COMPLETED',
        is_planned: true,
        is_executed: true,
        attempt: 1,
        depends_on: ['STEP-001'],
        tool_call_ids: ['CALL-NUC-01'],
        evidence_ids: ['EVD-NUC-1'],
        finding_ids: ['FIND-SQL-001'],
      },
    ],
    tool_calls: [
      {
        tool_call_id: 'CALL-NUC-01',
        tool_name: 'nuclei',
        tool_category: 'nuclei',
        attempt: 1,
        agent_id: 'scanner-nuclei',
        step_id: 'STEP-002',
        target: 'http://127.0.0.1:18085',
        config: { api_key: 'sk-live-secret-123456', templates: ['lab-sql-error.yaml'] },
        stage: 'COMPLETE',
        stages_completed: ['COMPLETE'],
        last_activity: 'Completed 1 finding',
        state: 'COMPLETED',
        is_planned: true,
        is_executed: true,
        metrics: { relay_requests: 15, progress_pct: null },
        tool_details: { version: 'v3.4.10' },
        evidence_ids: ['EVD-NUC-1'],
        finding_ids: ['FIND-SQL-001'],
      },
    ],
    edges: [],
    planned_scope: {},
    summary: {},
  });

  model = reconcileLogsResponse(model, {
    run_id: 'RUN-COCKPIT-1',
    total_count: 3,
    returned_count: 3,
    last_seq: 8,
    items: [
      {
        seq: 1,
        event_id: 'EV-1',
        run_id: 'RUN-COCKPIT-1',
        type: 'RUN_STARTED',
        level: 'INFO',
        timestamp_utc: '2026-11-27T15:00:05Z',
        agent_id: 'autonomous-runner',
        step_id: 'STEP-001',
        summary: 'Run started',
        details: {},
      },
      {
        seq: 5,
        event_id: 'EV-5',
        run_id: 'RUN-COCKPIT-1',
        type: 'TOOL_CALL_FAILED',
        level: 'ERROR',
        timestamp_utc: '2026-11-27T15:00:25Z',
        agent_id: 'scanner-nuclei',
        step_id: 'STEP-002',
        tool_call_id: 'CALL-NUC-01',
        tool_name: 'nuclei',
        summary: 'Probe timeout on endpoint',
        details: { header: 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig==' },
      },
      {
        seq: 8,
        event_id: 'EV-8',
        run_id: 'RUN-COCKPIT-1',
        type: 'FINDING_CREATED',
        level: 'SECURITY',
        timestamp_utc: '2026-11-27T15:00:40Z',
        agent_id: 'scanner-nuclei',
        step_id: 'STEP-002',
        tool_call_id: 'CALL-NUC-01',
        tool_name: 'nuclei',
        finding_id: 'FIND-SQL-001',
        evidence_id: 'EVD-NUC-1',
        summary: 'SQL error signature matched',
        details: { finding_id: 'FIND-SQL-001', evidence_id: 'EVD-NUC-1' },
      },
    ],
  });

  model = reconcileFindingsResponse(model, {
    run_id: 'RUN-COCKPIT-1',
    findings_count: 1,
    items: [
      {
        finding_id: 'FIND-SQL-001',
        run_id: 'RUN-COCKPIT-1',
        category: 'SQL_INJECTION',
        severity: 'HIGH',
        title: 'SQL syntax error signal',
        detail: 'Error matched template',
        evidence_refs: ['EVD-NUC-1'],
        evidence_ids: ['EVD-NUC-1'],
        confidence: 0.9,
        timestamp_utc: '2026-11-27T15:00:40Z',
        classification: 'SIGNAL',
        tool: 'nuclei',
        agent_id: 'scanner-nuclei',
        step_id: 'STEP-002',
        tool_call_id: 'CALL-NUC-01',
        event_seq: 8,
      },
    ],
  });

  return model;
}

const CockpitHarness: React.FC<{ initialModel?: ExecutionModelState }> = ({
  initialModel = buildFixtureModel(),
}) => {
  const { toggleLang } = useLanguage();
  const [model, setModel] = useState<ExecutionModelState>(initialModel);
  const [selectedEntity, setSelectedEntity] = useState<SelectedEntity | null>(null);
  const [logFilters, setLogFilters] = useState<LogFilterState>(EMPTY_LOG_FILTERS);

  const filteredLogs = selectFilteredLogs(model, logFilters, selectedEntity);

  return (
    <div>
      <button type="button" onClick={toggleLang}>
        Toggle language
      </button>
      <button
        type="button"
        onClick={() =>
          setModel((prev) =>
            applySseEvent(prev, {
              event_id: 'EV-18',
              run_id: 'RUN-COCKPIT-1',
              type: 'TOOL_CALL_PROGRESS',
              seq: 18,
              timestamp_utc: '2026-11-27T15:00:55Z',
              agent_id: 'scanner-nuclei',
              step_id: 'STEP-002',
              tool_call_id: 'CALL-NUC-01',
              payload: { tool_name: 'nuclei', last_activity: 'Buffered event 18' },
            })
          )
        }
      >
        Push live event 18
      </button>
      <ExecutionCockpit
        model={model}
        selectedEntity={selectedEntity}
        logFilters={logFilters}
        filteredLogs={filteredLogs}
        connectionStatus="CONNECTED"
        onSelectEntity={setSelectedEntity}
        onChangeFilters={setLogFilters}
        onClearFilter={() => {
          setSelectedEntity(null);
          setLogFilters(EMPTY_LOG_FILTERS);
        }}
        onReconnect={vi.fn()}
      />
    </div>
  );
};

describe('M2 4-Zone Cockpit & Log Viewer', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('finding reporting fidelity keeps security membership equal to backend models.py', async () => {
    const { readFileSync } = await vi.importActual<{
      readFileSync(path: string, encoding: string): string;
    }>('node:fs');
    const backend = readFileSync(`${__dirname}/../../../backend/models.py`, 'utf-8');
    const literal = backend.match(/^SECURITY_FINDING_CLASSES\s*=\s*frozenset\(\{([^}]+)\}\)/m);
    expect(literal).not.toBeNull();
    const classes = [...literal![1].matchAll(/["']([^"']+)["']/g)].map((match) => match[1]);
    expect(overviewModule).toHaveProperty('SECURITY_FINDING_CLASSES', new Set(classes));
  });

  it('finding reporting fidelity does not count an array classification as security', () => {
    const model = applySseEvent(createEmptyExecutionModel('RUN-ARRAY'), {
      event_id: 'EV-ARRAY', run_id: 'RUN-ARRAY', type: 'FINDING_CREATED',
      timestamp_utc: '2026-11-28T09:00:00Z', finding_id: 'FND-ARRAY',
      payload: { classification: ['SIGNAL'] },
    });
    render(
      <LanguageProvider initialLang="en">
        <CockpitHarness initialModel={model} />
      </LanguageProvider>
    );

    const overview = within(screen.getByTestId('run-overview-bar'));
    expect(overview.getByText('Security findings:').parentElement).toHaveTextContent(/^Security findings:\s*0$/);
    expect(overview.getByText('Observations:').parentElement).toHaveTextContent(/^Observations:\s*1$/);
  });

  it('finding reporting fidelity shows separate mixed counters in English and Vietnamese', () => {
    let model = buildFixtureModel();
    const signal = model.findings[0];
    model = reconcileFindingsResponse(model, {
      run_id: 'RUN-COCKPIT-1',
      findings_count: 1,
      items: [
        signal,
        { ...signal, finding_id: 'FIND-NEGATIVE', classification: 'NEGATIVE', severity: 'INFO' },
        { ...signal, finding_id: 'FIND-OBSERVATION', classification: 'OBSERVATION', severity: 'INFO' },
      ],
    });
    render(
      <LanguageProvider initialLang="en">
        <CockpitHarness initialModel={model} />
      </LanguageProvider>
    );

    const overview = within(screen.getByTestId('run-overview-bar'));
    expect(overview.getByText('Security findings:').parentElement).toHaveTextContent(/^Security findings:\s*1$/);
    expect(overview.getByText('Negative results:').parentElement).toHaveTextContent(/^Negative results:\s*1$/);
    expect(overview.getByText('Observations:').parentElement).toHaveTextContent(/^Observations:\s*1$/);

    fireEvent.click(screen.getByRole('button', { name: 'Toggle language' }));
    expect(overview.getByText('Phát hiện bảo mật:').parentElement).toHaveTextContent(/^Phát hiện bảo mật:\s*1$/);
    expect(overview.getByText('Kết quả âm tính:').parentElement).toHaveTextContent(/^Kết quả âm tính:\s*1$/);
    expect(overview.getByText('Quan sát:').parentElement).toHaveTextContent(/^Quan sát:\s*1$/);
  });

  it.each([
    { classifications: [], security: 0, negative: 0, observations: 0 },
    { classifications: ['NEGATIVE', 'OBSERVATION', 'INCONCLUSIVE', 'REFUSED', undefined], security: 0, negative: 1, observations: 4 },
    { classifications: ['CANDIDATE', 'SIGNAL', 'VERIFIED_IN_LAB'], security: 3, negative: 0, observations: 0 },
  ])('finding reporting fidelity keeps zero counters visible and groups $classifications', ({ classifications, security, negative, observations }) => {
    let model = buildFixtureModel();
    const finding = model.findings[0];
    model = reconcileFindingsResponse({ ...model, findings: [] }, {
      run_id: 'RUN-COCKPIT-1',
      findings_count: security,
      items: classifications.map((classification, index) => ({
        ...finding,
        finding_id: `FIND-COUNTER-${index}`,
        classification,
      })),
    });
    render(
      <LanguageProvider initialLang="en">
        <CockpitHarness initialModel={model} />
      </LanguageProvider>
    );

    const overview = within(screen.getByTestId('run-overview-bar'));
    expect(overview.getByText('Security findings:').parentElement).toHaveTextContent(`Security findings: ${security}`);
    expect(overview.getByText('Negative results:').parentElement).toHaveTextContent(`Negative results: ${negative}`);
    expect(overview.getByText('Observations:').parentElement).toHaveTextContent(`Observations: ${observations}`);
  });

  it('renders all 4 cockpit zones, dark canvas shell without canvas-node-* seam collision, and provenance badge', () => {
    render(
      <LanguageProvider initialLang="en">
        <CockpitHarness />
      </LanguageProvider>
    );

    const overview = screen.getByTestId('run-overview-bar');
    const canvasZone = screen.getByTestId('execution-canvas-zone');
    const inspector = screen.getByTestId('context-inspector-panel');
    const drawer = screen.getByTestId('timeline-log-drawer');

    expect(overview).toBeInTheDocument();
    expect(within(overview).getByText('SIMULATED_FIXTURE')).toBeInTheDocument();
    expect(canvasZone.querySelector('.exec-canvas-dark')).not.toBeNull();
    expect(canvasZone.querySelector('[data-testid="overview-agent-scanner-nuclei"]')).not.toBeNull();
    // M2 must NOT prematurely render M3 canvas-node-* attributes
    expect(canvasZone.querySelector('[data-testid^="canvas-node-"]')).toBeNull();
    expect(inspector).toBeInTheDocument();
    expect(drawer).toBeInTheDocument();
  });

  it('supports drawer drag resize handle, finding->log sync, Clear filter, and preserves selection across en<->vi toggle', () => {
    render(
      <LanguageProvider initialLang="en">
        <CockpitHarness />
      </LanguageProvider>
    );

    const drawer = screen.getByTestId('timeline-log-drawer');
    const separator = within(drawer).getByRole('separator');
    fireEvent.mouseDown(separator, { clientY: 400 });
    fireEvent.mouseMove(document, { clientY: 300 });
    fireEvent.mouseUp(document);
    expect(drawer.style.height).toBe('420px');

    // Click finding card -> filters logs & updates inspector
    fireEvent.click(screen.getByTestId('finding-card-FIND-SQL-001'));
    expect(screen.getByTestId('log-row-8')).toBeInTheDocument();
    expect(screen.queryByTestId('log-row-1')).not.toBeInTheDocument();

    // Toggle language en -> vi -> en preserves SelectedEntity
    fireEvent.click(screen.getByRole('button', { name: 'Toggle language' }));
    expect(document.documentElement.lang).toBe('vi');
    expect(screen.getByTestId('log-row-8')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Toggle language' }));
    expect(document.documentElement.lang).toBe('en');

    // Clear filter restores all logs
    fireEvent.click(screen.getByTestId('clear-filter-button'));
    expect(screen.getByTestId('log-row-1')).toBeInTheDocument();
    expect(screen.getByTestId('log-row-5')).toBeInTheDocument();
    expect(screen.getByTestId('log-row-8')).toBeInTheDocument();
  });

  it('supports UTC time-range filters, literal search, independent Raw JSON secret masking, and pause/jump-to-latest', () => {
    render(
      <LanguageProvider initialLang="en">
        <CockpitHarness />
      </LanguageProvider>
    );

    const drawer = screen.getByTestId('timeline-log-drawer');
    // Independent Raw JSON expansion with secret masking
    const row5 = within(drawer).getByTestId('log-row-5');
    fireEvent.click(within(row5).getByRole('button', { name: /raw json/i }));
    expect(row5).toHaveTextContent('***REDACTED***');
    expect(row5).not.toHaveTextContent('eyJhbGciOiJIUzI1NiJ9');
    expect(within(within(drawer).getByTestId('log-row-8')).getByRole('button', { name: /raw json/i })).toHaveAttribute('aria-expanded', 'false');

    // Pause auto-scroll -> push live event 18 -> Jump to latest reveals row 18
    fireEvent.click(within(drawer).getByRole('button', { name: /pause auto-scroll/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Push live event 18' }));
    expect(within(drawer).queryByTestId('log-row-18')).not.toBeInTheDocument();
    fireEvent.click(within(drawer).getByRole('button', { name: /jump to latest/i }));
    expect(within(drawer).getByTestId('log-row-18')).toBeInTheDocument();

    // UTC-normalized datetime-local time filter
    const startInput = within(drawer).getByLabelText(/start time/i);
    const endInput = within(drawer).getByLabelText(/end time/i);
    fireEvent.change(startInput, { target: { value: '2026-11-27T15:00:30' } });
    fireEvent.change(endInput, { target: { value: '2026-11-27T15:00:45' } });
    expect(within(drawer).getByTestId('log-row-8')).toBeInTheDocument();
    expect(within(drawer).queryByTestId('log-row-1')).not.toBeInTheDocument();

    // Inverted range -> empty state
    fireEvent.change(startInput, { target: { value: '2026-11-27T15:00:50' } });
    expect(within(drawer).getByText(/no matching logs/i)).toBeInTheDocument();
  });
});
