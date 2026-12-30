// TypeScript · Workbench browser client · React 18 · Vitest 2
import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { useEventStream } from '../hooks/useEventStream';

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  static CONNECTING = 0;
  static CLOSED = 2;
  readyState = 0;
  listeners: string[] = [];
  handlers: Record<string, (event: { data: string; lastEventId: string }) => void> = {};
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: ((event: { data: string; lastEventId: string }) => void) | null = null;
  constructor(public url: string) {
    FakeEventSource.instances.push(this);
  }
  addEventListener(name: string, handler: (event: { data: string; lastEventId: string }) => void) {
    this.listeners.push(name);
    this.handlers[name] = handler;
  }
  close() { this.readyState = FakeEventSource.CLOSED; }
  emit(name: string, event: Record<string, unknown>) {
    this.handlers[name]?.({ data: JSON.stringify(event), lastEventId: '' });
  }
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  FakeEventSource.instances = [];
});

it('publishes one trace batch per 200 ms, drops old runs and flushes on completion', () => {
  vi.useFakeTimers();
  vi.stubGlobal('EventSource', FakeEventSource);
  const { result, rerender } = renderHook((runId: string) => useEventStream({ runId, batchMs: 200 }), { initialProps: 'R1' });
  const emit = (run_id: string, type: string, seq: number) => act(() => {
    FakeEventSource.instances[FakeEventSource.instances.length - 1].emit(type, { event_id: `E${seq}`, run_id, type, seq });
  });
  emit('R1', 'PLANNER_PRECONDITIONS_ASSESSED', 1);
  emit('R1', 'PLANNER_ACTION_RANKING', 2);
  act(() => vi.advanceTimersByTime(199));
  expect(result.current.events).toHaveLength(0);
  act(() => vi.advanceTimersByTime(1));
  expect(result.current.events.map(event => event.seq)).toEqual([1, 2]);
  emit('R1', 'STEP_STARTED', 3);
  rerender('R2');
  emit('R2', 'RUN_STARTED', 1);
  emit('R2', 'RUN_COMPLETED', 2);
  expect(result.current.events.map(event => event.run_id)).toEqual(['R2', 'R2']);
  act(() => vi.advanceTimersByTime(200));
  expect(result.current.events).toHaveLength(2);
});

const HARNESS_TYPES = [
  'PLANNER_HARNESS_STARTED',
  'PLANNER_HARNESS_RESPONSE',
  'PLANNER_HARNESS_FAILED',
  'PLANNER_CONTEXT_BUILT',
  'PLANNER_CONSTRAINT_FEEDBACK',
  'PLAN_VERSION_RECORDED',
];

it('listens for every planner harness event the backend emits', () => {
  vi.stubGlobal('EventSource', FakeEventSource);
  renderHook(() => useEventStream({ runId: 'RUN-1' }));
  const source = FakeEventSource.instances[0];
  for (const type of HARNESS_TYPES) expect(source.listeners).toContain(type);
});

it('accepts a harness event delivered by name', async () => {
  vi.stubGlobal('EventSource', FakeEventSource);
  const { result } = renderHook(() => useEventStream({ runId: 'RUN-1' }));
  const source = FakeEventSource.instances[0];
  act(() => source.emit('PLANNER_HARNESS_STARTED', {
    event_id: 'EV-HARNESS-1', run_id: 'RUN-1', type: 'PLANNER_HARNESS_STARTED',
    timestamp_utc: '2026-12-14T18:31:16.396053Z', seq: 211, iteration: 13, payload: { adapter: 'HarnessPlannerAdapter' },
  }));
  await waitFor(() => expect(result.current.events).toHaveLength(1));
  expect(result.current.events[0]).toMatchObject({ type: 'PLANNER_HARNESS_STARTED', seq: 211 });
});
