// TypeScript · Workbench browser client · React 18 · Vitest 2
import type { ReactElement } from 'react';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { RunLogEntry, RunStatus } from '../api/types';
import { LanguageProvider } from '../i18n/LanguageContext';
import { createEmptyExecutionModel, type ExecutionModelState } from '../store/runExecutionModel';
import { TracePanel } from '../components/workbench/trace/TracePanel';

let seq = 0;
const ev = (type: string, timestamp_utc: string, extra: Record<string, unknown> = {}) => ({
  seq: ++seq, event_id: `E${seq}`, run_id: 'RUN-1', type, level: 'INFO', timestamp_utc,
  iteration: 1, summary: '', details: {}, ...extra,
});
const run = { run_id: 'RUN-1', state: 'RUNNING', started_at_utc: '2026-12-14T10:00:00Z',
  data_origin: 'LIVE_LAB', scenario: 'AUTONOMOUS' } as unknown as RunStatus;
const modelWith = (logs: unknown[]): ExecutionModelState => ({
  ...createEmptyExecutionModel('RUN-1'), logs: logs as RunLogEntry[], lastSeq: 3,
});
const show = (ui: ReactElement) => render(<LanguageProvider initialLang="en">{ui}</LanguageProvider>);

describe('trace panel', () => {
  it('isolates the active iteration, summarizes sparse events and keeps expanded rows during refresh', () => {
    const at = '2026-12-14T10:00:00Z';
    const logs = [
      ev('AGENT_REPLANNING', at, { iteration: 4, data_origin: 'REAL_LAB' }),
      ...['AGENT_ITERATION_STARTED', 'PLANNER_STARTED', 'PLANNER_PRECONDITIONS_ASSESSED',
        'PLANNER_ACTION_RANKING'].map(type => ev(type, at, { iteration: 5 })),
      ev('PLANNER_FALLBACK', at, { iteration: 5, details: { actual_mode: 'HYBRID', reason: 'HYBRID_RANKED_SHORTLIST' } }),
      ev('PLANNER_HARNESS_STARTED', at, { iteration: 5, details: { adapter: 'Fixture', cookie: 'NEVER_RENDER' } }),
    ];
    const panel = (loading = false) => <LanguageProvider initialLang="vi">
      <TracePanel run={{ ...run, data_origin: 'UNKNOWN' }} model={modelWith([...logs])}
        live loading={loading} connection="CONNECTED" onReconnect={vi.fn()} />
    </LanguageProvider>;
    const { rerender } = render(panel());
    expect(screen.queryByRole('slider')).toBeNull();
    expect(screen.getByText('Đang chờ mô hình')).toBeVisible();
    expect(screen.getByText('Môi trường lab thực')).toBeVisible();
    const stream = within(screen.getByRole('region', { name: 'Dòng sự kiện' }));
    expect(stream.queryByText('Lượt 4')).toBeNull();
    expect(stream.getAllByRole('article')).toHaveLength(1);
    expect(stream.getByText('Dự phòng: Kết hợp')).toBeVisible();
    expect(stream.queryByRole('button', { name: /Xếp hạng hành động/ })).toBeNull();
    fireEvent.click(stream.getByRole('button', { name: /5 sự kiện/ }));
    const row = stream.getByRole('button', { name: /Xếp hạng hành động/ });
    fireEvent.click(stream.getByRole('button', { name: /Bắt đầu bộ lập kế hoạch/ }));
    const detail = screen.getByRole('complementary');
    expect(detail).toHaveTextContent('Dự phòng: Kết hợp');
    expect(detail).not.toHaveTextContent('NEVER_RENDER');
    expect(within(detail).getByText(logs[6].event_id)).not.toBeVisible();
    logs.push(ev('PLANNER_HARNESS_RESPONSE', at, { iteration: 5 }));
    rerender(panel(true));
    expect(screen.queryByText('Đang chờ mô hình')).toBeNull();
    expect(stream.getByRole('button', { name: /Xếp hạng hành động/ })).toBe(row);
    expect(screen.queryByText('Đang đọc bản ghi…')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /Lượt 4/ }));
    expect(stream.queryByText('Lượt 5')).toBeNull();
    expect(detail).not.toHaveTextContent(logs[6].event_id);
  });

  it('renders only recorded phases in order and clears a stale pin when replay moves', () => {
    const at = '2026-12-14T10:00:00Z';
    const logs = [ev('STEP_STARTED', at), ...['PLANNER_STARTED', 'SAFETY_PERMITTED', 'TOOL_CALL_COMPLETED',
      'OBSERVATION_RECEIVED', 'STATE_UPDATED', 'AGENT_REPLANNING'].map(type =>
      ev(type, at, { iteration: 2, details: type === 'STATE_UPDATED' ? { facts_count: 12 } : {} }))];
    show(<TracePanel run={run} model={modelWith(logs)} live={false} connection="DISCONNECTED" onReconnect={vi.fn()} />);
    const stream = within(screen.getByRole('region', { name: 'Event stream' }));
    expect(stream.getAllByRole('article').map(item => item.getAttribute('aria-label')))
      .toEqual(['Plan', 'Safety', 'Execute', 'State changes']);
    fireEvent.click(within(stream.getByRole('article', { name: 'Safety' })).getByRole('button'));
    expect(screen.getByRole('complementary')).toHaveTextContent('12 facts');
    fireEvent.change(screen.getByRole('slider'), { target: { value: '1' } });
    expect(stream.queryByText('Iteration 2')).toBeNull();
    expect(screen.getByRole('complementary')).not.toHaveTextContent('12 facts');
  });

  it('shows LIVE with a waiting row before the model responds', () => {
    const model = modelWith([
      ev('RUN_STARTED', '2026-12-14T10:00:00Z'),
      ev('PLANNER_REQUEST_STARTED', '2026-12-14T10:00:05Z', { iteration: 2, tool_call_id: 'C-1' }),
    ]);
    show(<TracePanel run={run} model={model} live connection="CONNECTED" onReconnect={vi.fn()} />);
    expect(screen.getByText('LIVE')).toBeVisible();
    expect(screen.getByText('Waiting for model')).toBeVisible();
    expect(screen.getByRole('navigation', { name: 'Recorded iterations' }))
      .toHaveTextContent('Iteration 2');
  });

  it('switches to REPLAY and slices by iteration', () => {
    const model = modelWith([
      ev('STEP_STARTED', '2026-12-14T10:00:00Z', { iteration: 1 }),
      ev('STEP_COMPLETED', '2026-12-14T10:00:02Z', { iteration: 1 }),
      ev('TOOL_CALL_STARTED', '2026-12-14T10:00:03Z', { iteration: 2, tool_call_id: 'C-2' }),
    ]);
    show(<TracePanel run={{ ...run, state: 'COMPLETED' } as never} model={model} live={false}
      connection="DISCONNECTED" onReconnect={vi.fn()} />);
    expect(screen.getByText('REPLAY')).toBeVisible();
    const slider = screen.getByRole('slider', { name: 'Replay position' });
    fireEvent.change(slider, { target: { value: '1' } });
    const stream = screen.getByRole('region', { name: 'Event stream' });
    expect(within(stream).queryByText(/Tool call started/i)).toBeNull();
  });

  it('labels a round with its action and safety verdict', () => {
    const model = modelWith([
      ev('AGENT_ITERATION_STARTED', '2026-12-14T10:00:00Z', { iteration: 1 }),
      ev('PLANNER_PROPOSED', '2026-12-14T10:00:01Z', { iteration: 1, details: { action_id: 'ACTION-SCAN-003' } }),
      ev('SAFETY_DENIED', '2026-12-14T10:00:02Z', { iteration: 1, details: { reason: 'ACTION_NOT_ALLOWLISTED' } }),
    ]);
    show(<TracePanel run={{ ...run, state: 'COMPLETED' } as never} model={model} live={false}
      connection="DISCONNECTED" onReconnect={vi.fn()} />);
    const button = within(screen.getByRole('navigation', { name: 'Recorded iterations' }))
      .getByRole('button', { name: /Iteration 1/ });
    expect(button).toHaveTextContent('ACTION-SCAN-003');
    expect(button).toHaveTextContent('Blocked by safety');
  });

  it('renders the loop-start event as a round header, not a row', () => {
    const model = modelWith([
      ev('AGENT_ITERATION_STARTED', '2026-12-14T10:00:00Z', { iteration: 1 }),
      ev('STEP_STARTED', '2026-12-14T10:00:01Z', { iteration: 1 }),
    ]);
    show(<TracePanel run={{ ...run, state: 'COMPLETED' } as never} model={model} live={false}
      connection="DISCONNECTED" onReconnect={vi.fn()} />);
    const stream = screen.getByRole('region', { name: 'Event stream' });
    expect(within(stream).getByText('Iteration 1')).toBeVisible();
    expect(within(stream).queryByRole('button', { name: /Agent iteration started/i })).toBeNull();
  });

  it('previews the recorded state and safety payloads inline', () => {
    const model = modelWith([
      ev('STATE_UPDATED', '2026-12-14T10:00:00Z', { iteration: 1, details: { facts_count: 29, phase: 'RECON' } }),
      ev('SAFETY_DENIED', '2026-12-14T10:00:01Z', { iteration: 1, details: { reason: 'ACTION_NOT_ALLOWLISTED' } }),
    ]);
    show(<TracePanel run={{ ...run, state: 'COMPLETED' } as never} model={model} live={false}
      connection="DISCONNECTED" onReconnect={vi.fn()} />);
    const stream = screen.getByRole('region', { name: 'Event stream' });
    expect(within(stream).getByText('29 facts · RECON')).toBeVisible();
    expect(within(stream).getByText('BLOCKED · ACTION_NOT_ALLOWLISTED')).toBeVisible();
  });

  it('does not offer live controls while replaying', () => {
    const model = modelWith([
      ev('STEP_STARTED', '2026-12-14T10:00:00Z', { iteration: 1 }),
      ev('STEP_COMPLETED', '2026-12-14T10:00:01Z', { iteration: 1 }),
    ]);
    show(<TracePanel run={{ ...run, state: 'COMPLETED' } as never} model={model} live={false}
      connection="DISCONNECTED" onReconnect={vi.fn()} />);
    const stream = screen.getByRole('region', { name: 'Event stream' });
    fireEvent.click(within(stream).getByRole('button', { name: /2 events/i }));
    fireEvent.click(within(stream).getByRole('button', { name: /Step started/i }));
    expect(screen.queryByRole('button', { name: 'Back to Live' })).toBeNull();
    expect(screen.queryByText('+1 new')).toBeNull();
  });

  it('shows a loading state before hydration finishes instead of an empty stream', () => {
    show(<TracePanel run={run} model={modelWith([])} live={false} loading
      connection="DISCONNECTED" onReconnect={vi.fn()} />);
    expect(screen.getByText('Loading records…')).toBeVisible();
    expect(screen.queryByText('No matching events yet.')).toBeNull();
  });

  it('offers a retry when the run records could not be read', () => {
    const reload = vi.fn();
    show(<TracePanel run={run} model={modelWith([])} live={false} loadFailed onReload={reload}
      connection="DISCONNECTED" onReconnect={vi.fn()} />);
    expect(screen.getByText('Could not read this run’s records.')).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(reload).toHaveBeenCalledOnce();
  });

  it('shows the recorded call arguments under the event title', () => {
    const model = modelWith([
      ev('TOOL_CALL_STARTED', '2026-12-14T10:00:00Z', {
        iteration: 1, tool_call_id: 'C-1', tool_name: 'FreeFormProbeExecutor',
        details: { tool_name: 'FreeFormProbeExecutor', resource_ref: '/rest/products/search', parameter_name: 'q' },
      }),
    ]);
    show(<TracePanel run={run} model={model} live connection="CONNECTED" onReconnect={vi.fn()} />);
    const stream = screen.getByRole('region', { name: 'Event stream' });
    expect(within(stream).getByText(/FreeFormProbeExecutor · \/rest\/products\/search · q/)).toBeVisible();
  });

  it('does not invent an iteration 0 round for the run-start event', () => {
    const model = modelWith([
      ev('RUN_STARTED', '2026-12-14T10:00:00Z', { iteration: 0 }),
      ev('STEP_STARTED', '2026-12-14T10:00:01Z', { iteration: 1 }),
    ]);
    show(<TracePanel run={run} model={model} live={false} connection="DISCONNECTED" onReconnect={vi.fn()} />);
    expect(screen.queryByRole('button', { name: 'Iteration 0' })).toBeNull();
    const stream = screen.getByRole('region', { name: 'Event stream' });
    expect(within(stream).queryByText(/#1 · Iteration 0/)).toBeNull();
  });

  it('opens a finished run on the full trace, not the terminal-only group', () => {
    const model = modelWith([
      ev('RUN_STARTED', '2026-12-14T10:00:00Z', { iteration: null }),
      ev('STEP_STARTED', '2026-12-14T10:00:01Z', { iteration: 1 }),
      ev('RUN_COMPLETED', '2026-12-14T10:00:02Z', { iteration: null }),
    ]);
    show(<TracePanel run={{ ...run, state: 'COMPLETED' } as never} model={model} live={false}
      connection="DISCONNECTED" onReconnect={vi.fn()} />);
    const stream = screen.getByRole('region', { name: 'Event stream' });
    expect(within(stream).getByText(/Run completed/i)).toBeVisible();
    expect(within(stream).getByText(/Step started/i)).toBeVisible();
    fireEvent.change(screen.getByRole('slider', { name: 'Replay position' }), { target: { value: '1' } });
    expect(within(stream).queryByText(/Run completed/i)).toBeNull();
  });

  it('clears the round filter when the replay slider moves', () => {
    const model = modelWith([
      ev('STEP_STARTED', '2026-12-14T10:00:00Z', { iteration: 1 }),
      ev('STEP_COMPLETED', '2026-12-14T10:00:02Z', { iteration: 1 }),
      ev('STEP_STARTED', '2026-12-14T10:00:03Z', { iteration: 2 }),
    ]);
    show(<TracePanel run={{ ...run, state: 'COMPLETED' } as never} model={model} live={false}
      connection="DISCONNECTED" onReconnect={vi.fn()} />);
    fireEvent.click(within(screen.getByRole('navigation', { name: 'Recorded iterations' }))
      .getByRole('button', { name: /Iteration 2/ }));
    fireEvent.change(screen.getByRole('slider', { name: 'Replay position' }), { target: { value: '1' } });
    expect(screen.queryByText('No matching events yet.')).toBeNull();
  });

  it('marks PARTIAL when the event sequence has a gap', () => {
    const model = { ...modelWith([
      { ...ev('RUN_STARTED', '2026-12-14T10:00:00Z'), seq: 1 },
      { ...ev('STEP_STARTED', '2026-12-14T10:00:01Z'), seq: 4, event_id: 'E4' },
    ]), lastSeq: 4 };
    show(<TracePanel run={run} model={model} live connection="CONNECTED" onReconnect={vi.fn()} />);
    expect(screen.getByText('PARTIAL')).toBeVisible();
  });

  it('keeps posture events without iteration in one run group', () => {
    const model = modelWith([
      ev('RUN_STARTED', '2026-12-14T10:00:00Z', { iteration: null }),
      ev('STEP_COMPLETED', '2026-12-14T10:00:01Z', { iteration: null }),
    ]);
    show(<TracePanel run={run} model={model} live={false} connection="DISCONNECTED" onReconnect={vi.fn()} />);
    const nav = screen.getByRole('navigation', { name: 'Recorded iterations' });
    expect(within(nav).getByRole('button', { name: 'All events' })).toBeVisible();
  });

  it('separates INCONCLUSIVE verification outcomes from real FAILED errors', () => {
    const at = '2026-12-14T10:00:00Z';
    const logs = [
      ev('TOOL_CALL_FAILED', at, {
        iteration: 1,
        tool_call_id: 'CALL-INC',
        tool_name: 'SafeInputVerificationExecutor',
        details: { last_activity: 'SafeInputVerificationExecutor: INCONCLUSIVE', error: 'Selected SQL syntax vector lacks the full differential control set', tool_details: { classification: 'INCONCLUSIVE' } },
      }),
      ev('ACTION_FAILED', at, {
        iteration: 1,
        tool_name: 'SafeInputVerificationExecutor',
        details: { tool_call_ids: ['CALL-INC'] },
      }),
      ev('PLANNER_FAILED', at, {
        iteration: 2,
        tool_call_id: 'CALL-LLM',
        details: { error: 'PROVIDER_TIMEOUT' },
      }),
    ];
    show(<TracePanel run={run} model={modelWith(logs)} live connection="CONNECTED" onReconnect={vi.fn()} />);
    const nav = screen.getByRole('navigation', { name: 'Recorded iterations' });
    const round1 = within(nav).getByRole('button', { name: /Iteration 1/ });
    const round2 = within(nav).getByRole('button', { name: /Iteration 2/ });
    expect(round1).toHaveAttribute('data-state', 'inconclusive');
    expect(round1).toHaveTextContent('Inconclusive');
    fireEvent.click(round1);
    const inspector = screen.getByRole('complementary');
    expect(inspector).toHaveTextContent('Missing full 3-vector differential control set');
    expect(inspector).not.toHaveTextContent('Sensitive details hidden');
    expect(inspector).not.toHaveTextContent('Tool call failed');
    expect(round2).toHaveAttribute('data-state', 'error');
    expect(round2).toHaveTextContent('Failed');
    expect(screen.getByRole('button', { name: '1 errors' })).toBeVisible();
    expect(screen.getByText(/2 inconclusive/)).toBeVisible();
    fireEvent.click(within(nav).getByRole('button', { name: 'All events' }));
    const stream = within(screen.getByRole('region', { name: 'Event stream' }));
    fireEvent.click(screen.getByRole('button', { name: '1 errors' }));
    expect(stream.queryByText(/SafeInputVerificationExecutor/)).toBeNull();
    expect(stream.getByText('Planning failed')).toBeVisible();
  });

  it('shows target endpoint, parameter, and IMPACT_PROVEN verdict without expanding', () => {
    const at = '2026-12-14T10:00:00Z';
    const logs = [
      ev('PLANNER_PROPOSED', at, {
        iteration: 1,
        details: { action_id: 'ACTION-WEB-004', resource_ref: '/redirect', parameter_name: 'to' },
      }),
      ev('TOOL_CALL_COMPLETED', at, {
        iteration: 1,
        tool_name: 'SafeRedirectVerificationExecutor',
        details: {
          tool_name: 'SafeRedirectVerificationExecutor',
          tool_details: { classification: 'IMPACT_PROVEN', resource_ref: '/redirect', parameter_name: 'to' },
        },
      }),
      ev('VERIFICATION_COMPLETED', at, {
        iteration: 1,
        details: { family: 'OPEN_REDIRECT', classification: 'IMPACT_PROVEN', resource_ref: '/redirect', parameter_name: 'to' },
      }),
    ];
    show(<TracePanel run={run} model={modelWith(logs)} live={false} connection="DISCONNECTED" onReconnect={vi.fn()} />);
    const nav = screen.getByRole('navigation', { name: 'Recorded iterations' });
    const round1 = within(nav).getByRole('button', { name: /Iteration 1/ });
    expect(round1).toHaveAttribute('data-verdict', 'hit');
    expect(round1).toHaveTextContent('Open redirect check');
    expect(round1).toHaveTextContent('/redirect (to)');
    expect(round1).toHaveTextContent('Impact proven');
    const stream = within(screen.getByRole('region', { name: 'Event stream' }));
    const execute = stream.getByRole('article', { name: 'Execute' });
    expect(execute).toHaveTextContent('SafeRedirectVerificationExecutor · /redirect (to)');
    expect(execute).toHaveTextContent('Impact proven');
    expect(execute).toHaveTextContent('OPEN_REDIRECT · IMPACT_PROVEN');
  });
});
