import { useState } from 'react';
import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent, within } from '@testing-library/react';
import { ExecutionCanvas } from '../components/cockpit/ExecutionCanvas';
import {
  applySseEvent,
  createEmptyExecutionModel,
  reconcileExecutionSnapshot,
  type ExecutionModelState,
} from '../store/runExecutionModel';
import type { ExecutionGraphResponse, SelectedEntity } from '../api/types';
import { LanguageProvider } from '../i18n/LanguageContext';

const CANONICAL_13 = [
  'NOT_RUN',
  'PENDING',
  'WAITING_FOR_APPROVAL',
  'RUNNING',
  'COMPLETED',
  'PASS',
  'FAILED',
  'DENIED',
  'BLOCKED',
  'SKIPPED',
  'TIMEOUT',
  'CANCELLED',
  'RETRIED',
] as const;

function buildSampleGraph(): ExecutionGraphResponse {
  return {
    run_id: 'RUN-CANVAS-1',
    goal: 'Canvas unit test graph',
    state: 'RUNNING',
    mode: 'autonomous',
    control_mode: 'AUTONOMOUS',
    execution_scope: 'combined',
    target_id: 'lab-webapp-a',
    data_origin: 'SIMULATED_FIXTURE',
    simulated: true,
    started_at_utc: '2026-11-28T01:00:00Z',
    ended_at_utc: null,
    duration_ms: null,
    agents: [
      {
        agent_id: 'autonomous-runner',
        name: 'Autonomous Runner',
        role: 'Orchestrator',
        kind: 'orchestrator',
        state: 'RUNNING',
        is_planned: true,
        is_executed: true,
        tool_call_ids: [],
        step_ids: ['STEP-001', 'STEP-002'],
      },
      {
        agent_id: 'scanner-nuclei',
        name: 'Nuclei Scanner',
        role: 'Scanner',
        kind: 'scanner',
        state: 'RUNNING',
        is_planned: true,
        is_executed: true,
        tool_call_ids: ['CALL-NUC-1'],
        step_ids: ['STEP-003'],
      },
      {
        agent_id: 'scanner-zap-active',
        name: 'ZAP Active Scanner',
        role: 'DAST Scanner',
        kind: 'scanner',
        state: 'FAILED',
        is_planned: true,
        is_executed: true,
        tool_call_ids: ['CALL-ZAP-1'],
        step_ids: ['STEP-004'],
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
        agent_id: 'autonomous-runner',
        title: 'Planned Report',
        state: 'NOT_RUN',
        is_planned: true,
        is_executed: false,
        attempt: 1,
        depends_on: ['STEP-001'],
        tool_call_ids: [],
        evidence_ids: [],
        finding_ids: [],
      },
      {
        step_id: 'STEP-003',
        iteration: 3,
        agent_id: 'scanner-nuclei',
        title: 'Nuclei Scan',
        state: 'RUNNING',
        is_planned: true,
        is_executed: true,
        attempt: 1,
        depends_on: ['STEP-001'],
        tool_call_ids: ['CALL-NUC-1'],
        evidence_ids: [],
        finding_ids: [],
      },
      {
        step_id: 'STEP-004',
        iteration: 4,
        agent_id: 'scanner-zap-active',
        title: 'ZAP Scan',
        state: 'FAILED',
        is_planned: true,
        is_executed: true,
        attempt: 1,
        depends_on: ['STEP-001'],
        tool_call_ids: ['CALL-ZAP-1'],
        evidence_ids: [],
        finding_ids: [],
        error: 'ZAP_STDIO_PROXY_RESET',
      },
    ],
    tool_calls: [
      {
        tool_call_id: 'CALL-NUC-1',
        tool_name: 'nuclei',
        tool_category: 'nuclei',
        attempt: 1,
        agent_id: 'scanner-nuclei',
        step_id: 'STEP-003',
        config: {},
        stages_completed: ['TEMPLATE_LOAD'],
        state: 'RUNNING',
        is_planned: true,
        is_executed: true,
        metrics: { relay_requests: 5, progress_pct: null },
        tool_details: {},
        evidence_ids: [],
        finding_ids: [],
      },
      {
        tool_call_id: 'CALL-ZAP-1',
        tool_name: 'zap-active',
        tool_category: 'zap',
        attempt: 1,
        agent_id: 'scanner-zap-active',
        step_id: 'STEP-004',
        config: {},
        stages_completed: ['DAEMON_STARTING'],
        state: 'FAILED',
        is_planned: true,
        is_executed: true,
        error: 'ZAP_STDIO_PROXY_RESET',
        metrics: null,
        tool_details: {},
        evidence_ids: [],
        finding_ids: [],
      },
    ],
    edges: [
      {
        edge_id: 'EDGE-1',
        source: 'autonomous-runner',
        target: 'scanner-nuclei',
        kind: 'delegate',
        label: 'Delegate Nuclei',
        state: 'RUNNING',
        active: true,
      },
      {
        edge_id: 'EDGE-2',
        source: 'scanner-nuclei',
        target: 'CALL-NUC-1',
        kind: 'invoke_tool',
        label: 'Invoke Nuclei',
        state: 'RUNNING',
        active: true,
        step_id: 'STEP-003',
        tool_call_id: 'CALL-NUC-1',
      },
    ],
    planned_scope: {},
    summary: {},
  };
}

const CanvasHarness: React.FC<{
  graph?: ExecutionGraphResponse;
  onSelectSpy?: (entity: SelectedEntity) => void;
}> = ({ graph = buildSampleGraph(), onSelectSpy }) => {
  const [model, setModel] = useState<ExecutionModelState>(() =>
    reconcileExecutionSnapshot(createEmptyExecutionModel(graph.run_id), graph)
  );
  const [selected, setSelected] = useState<SelectedEntity | null>(null);

  const handleSelect = (entity: SelectedEntity) => {
    setSelected(entity);
    onSelectSpy?.(entity);
  };

  return (
    <div>
      <button
        type="button"
        onClick={() =>
          setModel((prev) =>
            applySseEvent(prev, {
              event_id: 'EV-PROG-1',
              run_id: graph.run_id,
              type: 'TOOL_CALL_PROGRESS',
              seq: 20,
              timestamp_utc: '2026-11-28T01:00:20Z',
              agent_id: 'scanner-nuclei',
              step_id: 'STEP-003',
              tool_call_id: 'CALL-NUC-1',
              payload: { tool_name: 'nuclei', relay_requests: 12 },
            })
          )
        }
      >
        Push SSE Burst
      </button>
      <ExecutionCanvas model={model} selectedEntity={selected} onSelectEntity={handleSelect} />
    </div>
  );
};

describe('ExecutionCanvas (Feature F7)', () => {
  it('renders Overview agents + anchored edges + Legend, then drills down in Detail mode with collapse/expand', () => {
    const spy = vi.fn();
    render(
      <LanguageProvider initialLang="en">
        <CanvasHarness onSelectSpy={spy} />
      </LanguageProvider>
    );

    expect(screen.getByTestId('canvas-node-autonomous-runner')).toBeInTheDocument();
    expect(screen.getByTestId('canvas-node-scanner-nuclei')).toBeInTheDocument();
    expect(screen.getByTestId('canvas-edge-EDGE-2')).toHaveAttribute('data-active', 'true');
    expect(screen.getByText(/Legend/i)).toBeInTheDocument();

    // Click edge in Overview mode
    fireEvent.click(screen.getByTestId('canvas-edge-EDGE-2'));
    expect(spy).toHaveBeenLastCalledWith(
      expect.objectContaining({ kind: 'edge', id: 'EDGE-2' })
    );

    // Switch to Detail mode
    fireEvent.click(screen.getByRole('button', { name: /detail/i }));
    const executedStep = screen.getByTestId('canvas-node-STEP-001');
    const plannedStep = screen.getByTestId('canvas-node-STEP-002');
    expect(executedStep).toHaveAttribute('data-executed', 'true');
    expect(plannedStep).toHaveAttribute('data-executed', 'false');
    expect(plannedStep).toHaveAttribute('data-state', 'NOT_RUN');

    // Collapse first agent group
    const collapseButtons = screen.getAllByRole('button', { name: /collapse|expand/i });
    expect(collapseButtons[0]).toHaveAttribute('aria-expanded', 'true');
    fireEvent.click(collapseButtons[0]);
    expect(collapseButtons[0]).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByTestId('canvas-node-STEP-001')).not.toBeInTheDocument();

    fireEvent.click(collapseButtons[0]);
    expect(screen.getByTestId('canvas-node-STEP-001')).toBeInTheDocument();
  });

  it('supports pan, zoom, fit view, fullscreen, search, jump to active, and jump to error while keeping coordinates stable across SSE', () => {
    const spy = vi.fn();
    const { container } = render(
      <LanguageProvider initialLang="en">
        <CanvasHarness onSelectSpy={spy} />
      </LanguageProvider>
    );

    const canvasRoot = container.querySelector('.exec-canvas-dark') as HTMLElement;
    const panSurface = screen.getByTestId('canvas-pan-surface');

    // Select node before pan & SSE
    const nucleiNode = screen.getByTestId('canvas-node-scanner-nuclei');
    fireEvent.click(nucleiNode);
    const beforeStyle = nucleiNode.getAttribute('style');

    // Pan drag
    fireEvent.mouseDown(panSurface, { button: 0, clientX: 100, clientY: 100 });
    fireEvent.mouseMove(document, { clientX: 180, clientY: 150 });
    fireEvent.mouseUp(document);
    expect(canvasRoot).toHaveAttribute('data-pan-x', '80');
    expect(canvasRoot).toHaveAttribute('data-pan-y', '50');

    // SSE update keeps node coordinates & selection intact
    fireEvent.click(screen.getByRole('button', { name: 'Push SSE Burst' }));
    expect(screen.getByTestId('canvas-node-scanner-nuclei').getAttribute('style')).toBe(beforeStyle);
    expect(screen.getByTestId('canvas-node-scanner-nuclei')).toHaveAttribute('data-selected', 'true');

    // Zoom & Fit
    fireEvent.click(screen.getByRole('button', { name: /zoom in/i }));
    expect(canvasRoot).toHaveAttribute('data-zoom', '1.15');
    fireEvent.click(screen.getByRole('button', { name: /zoom out/i }));
    expect(canvasRoot).toHaveAttribute('data-zoom', '1.00');
    fireEvent.click(screen.getByRole('button', { name: /zoom in/i }));
    fireEvent.click(screen.getByRole('button', { name: /fit view/i }));
    expect(canvasRoot).toHaveAttribute('data-zoom', '1.00');
    expect(canvasRoot).toHaveAttribute('data-pan-x', '0');

    // Fullscreen toggle
    const fsBtn = screen.getByRole('button', { name: /fullscreen/i });
    fireEvent.click(fsBtn);
    expect(fsBtn).toHaveAttribute('aria-pressed', 'true');
    expect(canvasRoot).toHaveAttribute('data-fullscreen', 'true');
    fireEvent.click(fsBtn);
    expect(fsBtn).toHaveAttribute('aria-pressed', 'false');

    // Search node
    const search = screen.getByRole('textbox', { name: /search node/i });
    fireEvent.change(search, { target: { value: 'zap' } });
    expect(screen.getByTestId('canvas-node-scanner-zap-active')).toHaveClass('ec-node-match');
    expect(screen.getByTestId('canvas-node-scanner-nuclei')).toHaveClass('ec-node-dimmed');
    fireEvent.change(search, { target: { value: '' } });

    // Jump to active & error
    fireEvent.click(screen.getByRole('button', { name: /jump to active/i }));
    expect(spy).toHaveBeenLastCalledWith(
      expect.objectContaining({ kind: 'tool_call', id: 'CALL-NUC-1' })
    );

    fireEvent.click(screen.getByRole('button', { name: /jump to error/i }));
    expect(spy).toHaveBeenLastCalledWith(
      expect.objectContaining({ kind: 'tool_call', id: 'CALL-ZAP-1' })
    );
  });

  it('renders all 13 canonical states clearly even when motion is toggled off', () => {
    const base = buildSampleGraph();
    const allStatesGraph: ExecutionGraphResponse = {
      ...base,
      steps: CANONICAL_13.map((st, idx) => ({
        step_id: `STEP-S-${idx + 1}`,
        iteration: idx + 1,
        agent_id: 'autonomous-runner',
        title: `State ${st}`,
        state: st,
        is_planned: true,
        is_executed: st !== 'NOT_RUN',
        attempt: 1,
        depends_on: [],
        tool_call_ids: [],
        evidence_ids: [],
        finding_ids: [],
      })),
    };

    const { container } = render(
      <LanguageProvider initialLang="en">
        <CanvasHarness graph={allStatesGraph} />
      </LanguageProvider>
    );

    const motionBtn = screen.getByRole('button', { name: /toggle motion/i });
    fireEvent.click(motionBtn);
    expect(motionBtn).toHaveAttribute('aria-pressed', 'false');
    expect(container.querySelector('.exec-canvas-dark')).toHaveClass('ec-motion-off');

    fireEvent.click(screen.getByRole('button', { name: /detail/i }));
    CANONICAL_13.forEach((st, idx) => {
      const node = screen.getByTestId(`canvas-node-STEP-S-${idx + 1}`);
      expect(node).toHaveAttribute('data-state', st);
      expect(within(node).getByText(st)).toBeInTheDocument();
    });
  });

  it('keeps Overview planned-agent coordinates stable when a later planned scanner executes first', () => {
    let model = createEmptyExecutionModel('RUN-PLANNED-ORDER');
    model = reconcileExecutionSnapshot(model, {
      run_id: 'RUN-PLANNED-ORDER',
      goal: 'Planned slot order stability',
      state: 'RUNNING',
      mode: 'autonomous',
      control_mode: 'AUTONOMOUS',
      execution_scope: 'combined',
      target_id: 'lab-webapp-a',
      data_origin: 'SIMULATED_FIXTURE',
      simulated: true,
      started_at_utc: '2026-11-28T01:00:00Z',
      ended_at_utc: null,
      duration_ms: null,
      agents: [
        {
          agent_id: 'autonomous-runner',
          name: 'Autonomous Runner',
          role: 'Orchestrator',
          kind: 'orchestrator',
          state: 'RUNNING',
          is_planned: true,
          is_executed: true,
          tool_call_ids: [],
          step_ids: [],
        },
      ],
      steps: [],
      tool_calls: [],
      edges: [],
      planned_scope: {
        external_scanners: ['nuclei', 'zap-active'],
        authenticated_workflow: true,
      },
      summary: {},
    });

    const { rerender } = render(
      <LanguageProvider initialLang="en">
        <ExecutionCanvas model={model} selectedEntity={null} onSelectEntity={vi.fn()} />
      </LanguageProvider>
    );

    const nucleiBefore = screen.getByTestId('canvas-node-scanner-nuclei').getAttribute('style');
    const zapBefore = screen.getByTestId('canvas-node-scanner-zap-active').getAttribute('style');

    // Second planned scanner (zap-active) starts BEFORE nuclei via SSE
    const updatedModel = applySseEvent(model, {
      event_id: 'EV-ZAP-FIRST',
      run_id: 'RUN-PLANNED-ORDER',
      type: 'TOOL_CALL_STARTED',
      seq: 2,
      timestamp_utc: '2026-11-28T01:00:05Z',
      agent_id: 'scanner-zap-active',
      step_id: 'STEP-ZAP-1',
      tool_call_id: 'CALL-ZAP-1',
      payload: { tool_name: 'zap-active' },
    });

    rerender(
      <LanguageProvider initialLang="en">
        <ExecutionCanvas model={updatedModel} selectedEntity={null} onSelectEntity={vi.fn()} />
      </LanguageProvider>
    );

    expect(screen.getByTestId('canvas-node-scanner-nuclei').getAttribute('style')).toBe(nucleiBefore);
    expect(screen.getByTestId('canvas-node-scanner-zap-active').getAttribute('style')).toBe(zapBefore);
    expect(screen.getByTestId('canvas-node-scanner-zap-active')).toHaveAttribute('data-state', 'RUNNING');
    expect(screen.getByTestId('canvas-node-scanner-nuclei')).toHaveAttribute('data-state', 'NOT_RUN');
  });

  it('keeps Detail-mode lower agent lanes vertically stable and non-overlapping when an upper lane adds a retry tool call', () => {
    const graph = buildSampleGraph();
    let model = reconcileExecutionSnapshot(createEmptyExecutionModel(graph.run_id), graph);

    const { rerender } = render(
      <LanguageProvider initialLang="en">
        <ExecutionCanvas model={model} selectedEntity={null} onSelectEntity={vi.fn()} />
      </LanguageProvider>
    );

    fireEvent.click(screen.getByRole('button', { name: /detail/i }));

    const zapLaneBefore = screen.getByTestId('canvas-node-scanner-zap-active').getAttribute('style');
    const zapStepBefore = screen.getByTestId('canvas-node-STEP-004').getAttribute('style');
    const zapCallBefore = screen.getByTestId('canvas-node-CALL-ZAP-1').getAttribute('style');

    // Upper lane (scanner-nuclei, STEP-003) receives a 2nd tool call (retry)
    model = applySseEvent(model, {
      event_id: 'EV-NUC-RETRY',
      run_id: graph.run_id,
      type: 'TOOL_CALL_STARTED',
      seq: 25,
      timestamp_utc: '2026-11-28T01:00:25Z',
      agent_id: 'scanner-nuclei',
      step_id: 'STEP-003',
      tool_call_id: 'CALL-NUC-2',
      attempt: 2,
      payload: { tool_name: 'nuclei', previous_tool_call_id: 'CALL-NUC-1' },
    });

    rerender(
      <LanguageProvider initialLang="en">
        <ExecutionCanvas model={model} selectedEntity={null} onSelectEntity={vi.fn()} />
      </LanguageProvider>
    );

    // Lower lane (scanner-zap-active) coordinates remain completely unchanged
    expect(screen.getByTestId('canvas-node-scanner-zap-active').getAttribute('style')).toBe(zapLaneBefore);
    expect(screen.getByTestId('canvas-node-STEP-004').getAttribute('style')).toBe(zapStepBefore);
    expect(screen.getByTestId('canvas-node-CALL-ZAP-1').getAttribute('style')).toBe(zapCallBefore);

    // Upper lane's two calls sit on the same horizontal row without overlapping
    const call1 = screen.getByTestId('canvas-node-CALL-NUC-1') as HTMLElement;
    const call2 = screen.getByTestId('canvas-node-CALL-NUC-2') as HTMLElement;
    expect(call1.style.top).toBe(call2.style.top);
    expect(parseInt(call2.style.left, 10)).toBeGreaterThan(
      parseInt(call1.style.left, 10) + parseInt(call1.style.width, 10)
    );
  });
});
