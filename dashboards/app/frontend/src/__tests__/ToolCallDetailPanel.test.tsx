import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { ToolCallDetailPanel } from '../components/cockpit/ToolCallDetailPanel';
import { createEmptyExecutionModel, reconcileExecutionSnapshot, reconcileFindingsResponse } from '../store/runExecutionModel';
import type { ToolCallRecord } from '../api/types';
import { LanguageProvider } from '../i18n/LanguageContext';

function renderPanel(toolCalls: ToolCallRecord[], selectedId: string) {
  let model = createEmptyExecutionModel('RUN-PANEL-1');
  model = reconcileExecutionSnapshot(model, {
    run_id: 'RUN-PANEL-1',
    goal: 'Test specialized panels',
    state: 'COMPLETED',
    mode: 'autonomous',
    control_mode: 'AUTONOMOUS',
    execution_scope: 'combined',
    target_id: 'lab-webapp-a',
    data_origin: 'SIMULATED_FIXTURE',
    simulated: true,
    started_at_utc: '2026-11-28T01:00:00Z',
    ended_at_utc: '2026-11-28T01:01:00Z',
    duration_ms: 60000,
    agents: [],
    steps: [],
    tool_calls: toolCalls,
    edges: [],
    planned_scope: {},
    summary: {},
  });
  model = reconcileFindingsResponse(model, {
    run_id: 'RUN-PANEL-1',
    findings_count: 1,
    items: [
      {
        finding_id: 'FIND-1',
        run_id: 'RUN-PANEL-1',
        category: 'SQLI',
        severity: 'HIGH',
        title: 'SQL Error',
        detail: 'Matched',
        evidence_refs: ['EVD-1'],
        evidence_ids: ['EVD-1'],
        confidence: 0.9,
        timestamp_utc: '2026-11-28T01:00:30Z',
        tool_call_id: selectedId,
      },
    ],
  });

  const onSelect = vi.fn();
  const tc = model.toolCallsById[selectedId];
  const view = render(
    <LanguageProvider initialLang="en">
      <ToolCallDetailPanel
        model={model}
        toolCall={tc}
        onSelectEntity={onSelect}
        renderFindingCard={(f) => (
          <button key={f.finding_id} type="button" data-testid={`finding-card-${f.finding_id}`}>
            {f.finding_id}
          </button>
        )}
      />
    </LanguageProvider>
  );
  return { ...view, onSelect };
}

describe('ToolCallDetailPanel (Feature F8)', () => {
  it('renders Nuclei v3.4.10 templates, flags, matches, masked secrets, and em-dash for unmeasured metrics without progressbar', () => {
    const tc: ToolCallRecord = {
      tool_call_id: 'CALL-NUC-1',
      tool_name: 'nuclei',
      tool_category: 'nuclei',
      attempt: 1,
      agent_id: 'scanner-nuclei',
      step_id: 'STEP-3',
      target: 'http://127.0.0.1:18085',
      config: {
        version: 'v3.4.10',
        invocation_flags: ['-jsonl', '-silent'],
        templates: ['lab-sql-error.yaml', 'lab-xss-reflection.yaml'],
        token: 'tok_live_secret_12345',
      },
      stage: 'SCAN_COMPLETED',
      stages_completed: ['TEMPLATE_LOAD', 'SCAN_COMPLETED'],
      last_activity: 'Completed scan',
      duration_ms: 4200,
      state: 'COMPLETED',
      is_planned: true,
      is_executed: true,
      metrics: {
        relay_requests: 21,
        refused_requests: 0,
        progress_pct: null,
        bytes_transferred: null,
      },
      tool_details: {
        version: 'v3.4.10',
        templates: ['lab-sql-error.yaml', 'lab-xss-reflection.yaml'],
        matches: [{ template_id: 'lab-sql-error.yaml', matched_at: 'http://127.0.0.1:18085/search', severity: 'HIGH' }],
      },
      evidence_ids: ['EVD-1'],
      finding_ids: ['FIND-1'],
    };

    const { container } = renderPanel([tc], 'CALL-NUC-1');
    expect(screen.getByText('v3.4.10')).toBeInTheDocument();
    expect(screen.getByText('-jsonl -silent')).toBeInTheDocument();
    expect(screen.getByText('lab-sql-error.yaml')).toBeInTheDocument();
    expect(screen.getByText('lab-xss-reflection.yaml')).toBeInTheDocument();
    expect(screen.getByText('***REDACTED***')).toBeInTheDocument();
    expect(container.textContent).not.toContain('tok_live_secret_12345');
    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument();
    expect(container.textContent).not.toMatch(/\b(0|100)%\b/);
    expect(screen.getAllByText('—').length).toBeGreaterThanOrEqual(2);

    // Collapsed raw tool details toggle
    const rawBtn = screen.getByRole('button', { name: /raw tool details/i });
    expect(rawBtn).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(rawBtn);
    expect(rawBtn).toHaveAttribute('aria-expanded', 'true');
  });

  it('renders ZAP 2.16.1 real phases, rules, and retry switcher without fabricated Spider/Ajax Spider', () => {
    const attempt1: ToolCallRecord = {
      tool_call_id: 'CALL-ZAP-1',
      tool_name: 'zap-active',
      tool_category: 'zap',
      attempt: 1,
      agent_id: 'scanner-zap-active',
      step_id: 'STEP-4',
      config: { version: '2.16.1', enabled_rules: ['40012', '40018'], spider_enabled: false, ajax_spider_enabled: false },
      stage: 'ACTIVE_SCAN',
      stages_completed: ['DAEMON_STARTING', 'DAEMON_READY', 'URL_ACCESS', 'ACTIVE_SCAN'],
      state: 'FAILED',
      is_planned: true,
      is_executed: true,
      error: 'ZAP_STDIO_PROXY_RESET',
      metrics: null,
      tool_details: { version: '2.16.1', phases: ['DAEMON_STARTING', 'DAEMON_READY', 'URL_ACCESS', 'ACTIVE_SCAN'] },
      evidence_ids: [],
      finding_ids: [],
    };
    const attempt2: ToolCallRecord = {
      tool_call_id: 'CALL-ZAP-2',
      tool_name: 'zap-active',
      tool_category: 'zap',
      attempt: 2,
      previous_tool_call_id: 'CALL-ZAP-1',
      agent_id: 'scanner-zap-active',
      step_id: 'STEP-4',
      config: { version: '2.16.1', enabled_rules: ['40012', '40018'], spider_enabled: false, ajax_spider_enabled: false },
      stage: 'REPORT_EXPORT',
      stages_completed: ['DAEMON_STARTING', 'DAEMON_READY', 'URL_ACCESS', 'ACTIVE_SCAN', 'PASSIVE_SCAN_DRAIN', 'REPORT_EXPORT'],
      state: 'COMPLETED',
      is_planned: true,
      is_executed: true,
      metrics: { relay_requests: 34, refused_requests: 0 },
      tool_details: {
        version: '2.16.1',
        phases: ['DAEMON_STARTING', 'DAEMON_READY', 'URL_ACCESS', 'ACTIVE_SCAN', 'PASSIVE_SCAN_DRAIN', 'REPORT_EXPORT'],
        enabled_rules: ['40012', '40018'],
        alerts: [{ rule_id: '40012', name: 'XSS', severity: 'HIGH', instances: 1 }],
      },
      evidence_ids: ['EVD-ZAP'],
      finding_ids: [],
    };

    const { container, onSelect } = renderPanel([attempt1, attempt2], 'CALL-ZAP-2');
    expect(screen.getByText('2.16.1')).toBeInTheDocument();
    expect(screen.getByText('REPORT_EXPORT')).toBeInTheDocument();
    expect(screen.getByText('40012')).toBeInTheDocument();
    expect(screen.getByText('40018')).toBeInTheDocument();
    expect(container.textContent).not.toMatch(/\b(SPIDER|AJAX_SPIDER)\b/);

    fireEvent.click(screen.getByRole('button', { name: /Attempt 1/i }));
    expect(onSelect).toHaveBeenCalledWith(
      expect.objectContaining({ kind: 'tool_call', id: 'CALL-ZAP-1' })
    );
  });

  it('renders AuthenticatedWorkflow 17 checks table and LLM planner token usage', () => {
    const wf: ToolCallRecord = {
      tool_call_id: 'CALL-AUTH-1',
      tool_name: 'AuthenticatedWorkflow',
      tool_category: 'workflow',
      attempt: 1,
      agent_id: 'workflow-executor',
      step_id: 'STEP-8',
      config: {},
      stages_completed: ['ROLE_MATRIX'],
      state: 'COMPLETED',
      is_planned: true,
      is_executed: true,
      metrics: { checks_total: 17 },
      tool_details: {
        executor: 'FIXED_WORKFLOW_NOT_LLM',
        recorded_checks: 17,
        checks: [{ check: 'IDOR_ORDER', state: 'PASS', method: 'GET', route: '/orders/102', http_status: 403 }],
      },
      evidence_ids: ['EVD-AUTH'],
      finding_ids: [],
    };

    const { unmount } = renderPanel([wf], 'CALL-AUTH-1');
    expect(screen.getByText('FIXED_WORKFLOW_NOT_LLM')).toBeInTheDocument();
    expect(screen.getByText('IDOR_ORDER')).toBeInTheDocument();
    unmount();

    const llm: ToolCallRecord = {
      tool_call_id: 'CALL-LLM-1',
      tool_name: 'llm_planner',
      tool_category: 'llm',
      attempt: 1,
      agent_id: 'llm-planner',
      step_id: 'STEP-2',
      config: { provider: 'openai-compatible', model: 'lab-planner-v1', api_key: 'sk-raw-secret-key' },
      stages_completed: ['PROPOSAL_RETURNED'],
      state: 'COMPLETED',
      is_planned: true,
      is_executed: true,
      metrics: { prompt_tokens: 120, completion_tokens: 45, total_tokens: 165 },
      tool_details: {
        provider: 'openai-compatible',
        model: 'lab-planner-v1',
        proposed_action_id: 'ACTION-WEB-001',
      },
      evidence_ids: [],
      finding_ids: [],
    };

    const { container } = renderPanel([llm], 'CALL-LLM-1');
    expect(screen.getByText('lab-planner-v1')).toBeInTheDocument();
    expect(screen.getByText('ACTION-WEB-001')).toBeInTheDocument();
    expect(screen.getByText('165')).toBeInTheDocument();
    expect(container.textContent).not.toContain('sk-raw-secret-key');
  });

  it('redacts tc.target credentials and camelCase config secrets, and supports cross-step retry switcher via previous_tool_call_id', () => {
    const attempt1: ToolCallRecord = {
      tool_call_id: 'CALL-zap001a1',
      tool_name: 'zap-active',
      tool_category: 'zap',
      attempt: 1,
      agent_id: 'scanner-zap-active',
      step_id: 'STEP-004',
      target: 'https://adminUser:topSecretPass99@internal.lab:8443/api',
      config: {
        version: '2.16.1',
        accessToken: 'plainCamelAccessSecret123',
        refreshToken: 'plainCamelRefreshSecret456',
      },
      stage: 'ACTIVE_SCAN',
      stages_completed: ['DAEMON_STARTING', 'ACTIVE_SCAN'],
      state: 'FAILED',
      is_planned: true,
      is_executed: true,
      error: 'ZAP_STDIO_PROXY_RESET',
      metrics: null,
      tool_details: { version: '2.16.1', phases: ['DAEMON_STARTING', 'ACTIVE_SCAN'] },
      evidence_ids: [],
      finding_ids: [],
    };
    const attempt2: ToolCallRecord = {
      tool_call_id: 'CALL-zap001a2',
      tool_name: 'zap-active',
      tool_category: 'zap',
      attempt: 2,
      previous_tool_call_id: 'CALL-zap001a1',
      agent_id: 'scanner-zap-active',
      step_id: 'STEP-005',
      target: 'https://adminUser:topSecretPass99@internal.lab:8443/api',
      config: {
        version: '2.16.1',
        accessToken: 'plainCamelAccessSecret123',
      },
      stage: 'REPORT_EXPORT',
      stages_completed: ['ACTIVE_SCAN', 'REPORT_EXPORT'],
      state: 'COMPLETED',
      is_planned: true,
      is_executed: true,
      metrics: { relay_requests: 19 },
      tool_details: { version: '2.16.1', phases: ['ACTIVE_SCAN', 'REPORT_EXPORT'] },
      evidence_ids: [],
      finding_ids: [],
    };

    const { container, onSelect } = renderPanel([attempt1, attempt2], 'CALL-zap001a2');
    expect(container.textContent).not.toContain('topSecretPass99');
    expect(container.textContent).not.toContain('adminUser');
    expect(container.textContent).not.toContain('plainCamelAccessSecret123');
    expect(container.textContent).not.toContain('plainCamelRefreshSecret456');
    expect(container.textContent).toContain('***REDACTED***');

    fireEvent.click(screen.getByRole('button', { name: /Attempt 1/i }));
    expect(onSelect).toHaveBeenCalledWith(
      expect.objectContaining({ kind: 'tool_call', id: 'CALL-zap001a1' })
    );
  });
});
