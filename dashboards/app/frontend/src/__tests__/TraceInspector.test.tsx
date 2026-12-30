// TypeScript · Workbench browser client · React 18 · Vitest 2
import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { RunLogEntry, RunStatus } from '../api/types';
import { LanguageProvider } from '../i18n/LanguageContext';
import { createEmptyExecutionModel, type ExecutionModelState } from '../store/runExecutionModel';
import { TracePanel } from '../components/workbench/trace/TracePanel';

let seq = 0;
const ev = (type: string, timestamp_utc: string, extra: Record<string, unknown> = {}): RunLogEntry => ({
  seq: ++seq, event_id: `E${seq}`, run_id: 'RUN-1', type, level: 'INFO', timestamp_utc,
  iteration: 1, summary: '', details: {}, ...extra,
});
const run = { run_id: 'RUN-1', state: 'RUNNING', started_at_utc: '2026-12-14T10:00:00Z',
  data_origin: 'LIVE_LAB', scenario: 'AUTONOMOUS' } as unknown as RunStatus;

describe('trace inspector', () => {
  it('renders the Vietnamese round summary and exports only safe display fields', () => {
    const at = '2026-12-14T10:00:00Z';
    const row = (type: string, details: Record<string, unknown>) => ev(type, at, { iteration: 2, details });
    const logs = [
      ev('STATE_UPDATED', at, { details: { facts_count: 3, phase: 'PLAN' } }),
      row('PLANNER_FALLBACK', { actual_mode: 'RULE', reason: 'PROVIDER_ERROR_JSONDECODEERROR' }),
      row('PLANNER_PROPOSED', { decision_origin: 'rule_fallback', confidence: 0.875, model: 'demo-model', prompt: 'PRIVATE', candidates: ['PRIVATE'] }),
      row('SAFETY_PERMITTED', { rule_id: 'RULE-7' }),
      row('TOOL_CALL_FAILED', { duration_ms: 0, error: 'Timeout: Bearer PRIVATE', output: 'PRIVATE' }),
      row('OBSERVATION_RECEIVED', { new_facts_count: 2 }),
      row('OBSERVATION_RECEIVED', { new_facts_count: 1 }),
      row('STATE_UPDATED', { facts_count: 6, phase: 'VERIFY', cookie: 'PRIVATE' }),
      row('BUDGET_UPDATED', { payload: 'PRIVATE' }),
    ];
    render(<LanguageProvider initialLang="vi"><TracePanel run={run}
      model={{ ...createEmptyExecutionModel('RUN-1'), logs }} live={false}
      connection="DISCONNECTED" onReconnect={vi.fn()} /></LanguageProvider>);
    const panel = within(screen.getByRole('complementary'));
    for (const text of ['Đề xuất', 'Quy tắc dự phòng', 'Theo quy tắc', 'demo-model', '87,5%', 'Phản hồi của dịch vụ mô hình không phải JSON hợp lệ',
      'Cổng an toàn', 'Cho phép', 'RULE-7', 'Kết quả thực thi', '0 ms', 'Hết thời gian chờ',
      'Thay đổi tri thức', 'Lập kế hoạch', 'Xác minh']) expect(panel.getByText(text)).toBeVisible();
    const toggle = panel.getByText('Xem JSON đã làm sạch');
    const json = toggle.nextElementSibling!;
    expect(json).not.toBeVisible();
    fireEvent.click(toggle);
    expect(json).toBeVisible();
    expect(json.textContent).not.toMatch(/Quyết định AI|PRIVATE|prompt|candidates|Bearer|payload|cookie/);
    expect(JSON.parse(json.textContent!)).toMatchObject({
      'Đề xuất': { 'Nguồn': 'Quy tắc dự phòng', 'Chế độ thực tế': 'Theo quy tắc' },
      'Cổng an toàn': { 'Quyền thực thi': 'Cho phép' },
      'Kết quả thực thi': { 'Trạng thái': 'Công cụ gặp lỗi' },
      'Lượt': 2, 'Thay đổi tri thức': { 'Dữ kiện trước lượt': 3, 'Dữ kiện mới': 3, 'Tổng dữ kiện': 6 },
    });
    fireEvent.change(screen.getByRole('slider'), { target: { value: '1' } });
    expect(screen.getByRole('complementary')).not.toHaveTextContent(/demo-model|RULE-7|Dữ kiện trước lượt/);
  });

  it.each<[string | undefined, string]>([
    ['rule_engine', 'Rule engine'],
    ['rule_fallback', 'Fallback rules'],
    ['budget_stop', 'Budget exhausted'],
    ['terminal_stop', 'Terminal phase stop'],
    ['llm_provider', 'LLM provider'],
    ['llm_harness', 'LLM harness'],
    ['provider_halt_stop', 'Provider halt'],
    ['unknown', 'Unknown source'],
    [undefined, 'Unknown source'],
    ['Bearer PRIVATE', 'Unknown source'],
  ])('keeps %s separate from mode, request and permission', (decision_origin, source) => {
    const at = '2026-12-14T10:00:00Z';
    const logs = [
      ev('PLANNER_REQUEST_STARTED', at, { details: { model: 'requested-only' } }),
      ev('PLANNER_PROPOSED', at, { details: { decision_origin, actual_mode: 'HYBRID', model: 'none' } }),
      ev('SAFETY_PERMITTED', at),
    ];
    render(<LanguageProvider initialLang="en"><TracePanel run={run}
      model={{ ...createEmptyExecutionModel('RUN-1'), logs }} live={false}
      connection="DISCONNECTED" onReconnect={vi.fn()} /></LanguageProvider>);
    const inspector = screen.getByRole('complementary');
    for (const text of ['Proposal', source, 'HYBRID', 'Safety Gate', 'Permitted']) {
      expect(within(inspector).getByText(text)).toBeVisible();
    }
    expect(inspector).not.toHaveTextContent(/AI decision|PRIVATE|none|requested-only|Execution result/i);
  });

  it('uses the recorded step origin but never labels decision time as provider latency', () => {
    const at = '2026-12-14T10:00:00Z';
    const step_id = 'STEP-1';
    const model = {
      ...createEmptyExecutionModel('RUN-1'),
      stepsById: { [step_id]: { step_id, iteration: 1, decision: {
        step_id, iteration: 1, decision_origin: 'rule_engine', latency_ms: 731,
      } } as never },
    };
    const view = (details: Record<string, unknown>) => <LanguageProvider initialLang="vi">
      <TracePanel run={run} model={{ ...model, logs: [ev('PLANNER_PROPOSED', at, { step_id, details })] }}
        live={false} connection="DISCONNECTED" onReconnect={vi.fn()} />
    </LanguageProvider>;
    const { rerender } = render(view({ model: 'NONE' }));
    const inspector = screen.getByRole('complementary');
    expect(within(inspector).getByText('Bộ quy tắc')).toBeVisible();
    expect(inspector).not.toHaveTextContent(/731|NONE|Độ trễ/);
    rerender(view({ decision_origin: 'llm_provider', provider_latency_ms: 42, model: 'sk-PRIVATE' }));
    expect(within(inspector).getByText('Nhà cung cấp LLM')).toBeVisible();
    expect(within(inspector).getByText('42 ms')).toBeVisible();
    expect(inspector).not.toHaveTextContent(/731|PRIVATE|Bộ quy tắc/);
  });

  it('does not guess a baseline or serialize arbitrary text from a rejected event', () => {
    const at = '2026-12-14T10:00:00Z';
    const logs = [
      ev('STATE_UPDATED', at, { details: { facts_count: 42 } }),
      ev('STEP_STARTED', at, { iteration: 3 }),
      ev('PLANNER_PROPOSED', at, { iteration: 3, details: { actual_mode: 'LLM', decision_origin: 'unrecognized' } }),
      ev('SAFETY_DENIED', at, { iteration: 3, details: { rule_code: 'R-3', reason: 'ACTION_NOT_ALLOWLISTED' } }),
      ev('STATE_UPDATED', at, { iteration: 3, details: { facts_count: 0, phase: 'Cookie: PRIVATE' } }),
    ];
    render(<LanguageProvider initialLang="vi"><TracePanel run={run}
      model={{ ...createEmptyExecutionModel('RUN-1'), logs }} live={false}
      connection="DISCONNECTED" onReconnect={vi.fn()} /></LanguageProvider>);
    const panel = within(screen.getByRole('complementary'));
    expect(panel.getByText('Chưa ghi nhận nguồn')).toBeVisible();
    expect(panel.queryByText('Kết quả thực thi')).toBeNull();
    expect(panel.getByText('Bị chặn')).toBeVisible();
    expect(panel.getByText('Hành động ngoài danh sách cho phép')).toBeVisible();
    const json = panel.getByText('Xem JSON đã làm sạch').nextElementSibling!;
    expect(json.textContent).not.toMatch(/PRIVATE|unrecognized|42|Dữ kiện trước lượt/);
    expect(JSON.parse(json.textContent!)['Thay đổi tri thức']['Tổng dữ kiện']).toBe(0);
  });

  it('pins a selected event, counts new ones and returns to live', () => {
    const first = ev('PLANNER_REQUEST_STARTED', '2026-12-14T10:00:00Z', { tool_call_id: 'C-1' });
    const model: ExecutionModelState = { ...createEmptyExecutionModel('RUN-1'), logs: [first], lastSeq: 1 };
    const { rerender } = render(<LanguageProvider initialLang="en">
      <TracePanel run={run} model={model} live connection="CONNECTED" onReconnect={vi.fn()} />
    </LanguageProvider>);
    fireEvent.click(within(screen.getByRole('region', { name: 'Event stream' }))
      .getByRole('button', { name: /Model request/i }));
    expect(screen.getByRole('complementary', { name: 'Event details' })).toHaveTextContent(first.event_id);
    const next = ev('PLANNER_RESPONSE_RECEIVED', '2026-12-14T10:00:05Z', { tool_call_id: 'C-1' });
    rerender(<LanguageProvider initialLang="en">
      <TracePanel run={run} model={{ ...model, logs: [first, next], lastSeq: 2 }} live
        connection="CONNECTED" onReconnect={vi.fn()} />
    </LanguageProvider>);
    expect(screen.getByText('+1 new')).toBeVisible();
    expect(screen.getByRole('complementary', { name: 'Event details' })).toHaveTextContent(first.event_id);
    fireEvent.click(screen.getByRole('button', { name: 'Back to Live' }));
    expect(screen.getByRole('complementary', { name: 'Event details' })).toHaveTextContent(next.event_id);
  });

  it('shows only recorded context and never invents missing values', () => {
    const event = ev('PLANNER_REQUEST_STARTED', '2026-12-14T10:00:00Z', {
      tool_call_id: 'C-1', details: { model: 'gpt-4o-mini', cookie: 'sid=abc' },
    });
    const model: ExecutionModelState = { ...createEmptyExecutionModel('RUN-1'), logs: [event], lastSeq: 1 };
    render(<LanguageProvider initialLang="en">
      <TracePanel run={run} model={model} live={false} connection="DISCONNECTED" onReconnect={vi.fn()} />
    </LanguageProvider>);
    const inspector = screen.getByRole('complementary', { name: 'Event details' });
    expect(inspector).toHaveTextContent('gpt-4o-mini');
    expect(inspector).not.toHaveTextContent('sid=abc');
    expect(inspector).not.toHaveTextContent('Not recorded');
    expect(within(inspector).queryByText('Proposal rationale')).toBeNull();
  });

  it('shows the recorded proposal rationale for the selected event', () => {
    const event = ev('ACTION_DISPATCH_STARTED', '2026-12-14T10:00:00Z', {
      step_id: 'STEP-1', details: { action_id: 'ACTION-PROBE-001' },
    });
    const model: ExecutionModelState = {
      ...createEmptyExecutionModel('RUN-1'),
      logs: [event],
      lastSeq: 1,
      stepsById: {
        'STEP-1': {
          step_id: 'STEP-1', iteration: 1,
          decision: {
            step_id: 'STEP-1', iteration: 1, decision_origin: 'LLM', action_id: 'ACTION-PROBE-001',
            reason_code: 'Observed surface /rest/products/search|q is unclassified.',
            confidence: 0.6, latency_ms: 100, observed_summary: 'SQL error observed on q',
            candidates: [], input_evidence_ids: [],
          },
        } as never,
      },
    };
    render(<LanguageProvider initialLang="en">
      <TracePanel run={run} model={model} live={false} connection="DISCONNECTED" onReconnect={vi.fn()} />
    </LanguageProvider>);
    const inspector = screen.getByRole('complementary', { name: 'Event details' });
    expect(within(inspector).getByText('Proposal rationale')).toBeVisible();
    expect(inspector).toHaveTextContent('Observed surface /rest/products/search|q is unclassified.');
    expect(inspector).toHaveTextContent('0.6');
    expect(inspector).not.toHaveTextContent('Advisory');
  });

  it('links recorded evidence and shows the state fingerprint when present', () => {
    const event = ev('STATE_UPDATED', '2026-12-14T10:00:00Z', {
      evidence_id: 'EV-9', details: { state_fingerprint: 'fp-1' },
    });
    const model: ExecutionModelState = { ...createEmptyExecutionModel('RUN-1'), logs: [event], lastSeq: 1 };
    render(<LanguageProvider initialLang="en">
      <TracePanel run={run} model={model} live={false} connection="DISCONNECTED" onReconnect={vi.fn()} />
    </LanguageProvider>);
    const inspector = screen.getByRole('complementary', { name: 'Event details' });
    expect(within(inspector).getByRole('button', { name: 'EV-9' })).toBeVisible();
    expect(inspector).toHaveTextContent('fp-1');
  });
});
