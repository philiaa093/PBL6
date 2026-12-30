import { describe, expect, it } from 'vitest';
import type { RunLogEntry } from '../api/types';
import {
  contextOf, eventKind, newSince, pairSpans, pendingSpan, previewOf, roundPrefix, roundsOf, selectTraceEvents,
  truncation, vietnamTime,
} from '../components/workbench/trace/traceSelectors';

let seq = 0;
const ev = (type: string, timestamp_utc: string, extra: Partial<RunLogEntry> = {}): RunLogEntry => ({
  seq: ++seq, event_id: `E${seq}`, run_id: 'RUN-1', type, level: 'INFO', timestamp_utc,
  iteration: 1, summary: '', details: {}, ...extra,
});

describe('trace selectors', () => {
  it('pairs a model span and reports its duration', () => {
    const events = [
      ev('PLANNER_REQUEST_STARTED', '2026-12-14T10:00:00Z', { tool_call_id: 'CALL-1' }),
      ev('PLANNER_RESPONSE_RECEIVED', '2026-12-14T10:00:11Z', { tool_call_id: 'CALL-1' }),
    ];
    expect(pairSpans(events)).toMatchObject([
      { key: 'CALL-1', kind: 'model', pending: false, durationMs: 11000 },
    ]);
  });

  it('returns a pending model span while waiting and none after a retry resolves', () => {
    const start = ev('PLANNER_REQUEST_STARTED', '2026-12-14T10:00:00Z', { tool_call_id: 'CALL-1' });
    expect(pendingSpan([start], Date.parse('2026-12-14T10:00:05Z')))
      .toMatchObject({ kind: 'model', pending: true, durationMs: 5000 });
    const retried = ev('PLANNER_REQUEST_STARTED', '2026-12-14T10:00:06Z', { tool_call_id: 'CALL-1' });
    const done = ev('PLANNER_RESPONSE_RECEIVED', '2026-12-14T10:00:08Z', { tool_call_id: 'CALL-1' });
    expect(pendingSpan([start, retried, done], Date.now())).toBeNull();
  });

  it('falls back to step_id when a tool event has no tool_call_id', () => {
    const events = [
      ev('TOOL_CALL_STARTED', '2026-12-14T10:00:00Z', { step_id: 'STEP-1' }),
      ev('TOOL_CALL_COMPLETED', '2026-12-14T10:00:03Z', { step_id: 'STEP-1' }),
    ];
    expect(pairSpans(events)[0]).toMatchObject({ key: 'STEP-1', kind: 'tool', durationMs: 3000 });
  });

  it('classifies rounds without inventing completion', () => {
    const events = [
      ev('STEP_STARTED', '2026-12-14T10:00:00Z', { iteration: 1 }),
      ev('STEP_COMPLETED', '2026-12-14T10:00:02Z', { iteration: 1 }),
      ev('TOOL_CALL_STARTED', '2026-12-14T10:00:03Z', { iteration: 2, tool_call_id: 'C-2' }),
    ];
    const rounds = roundsOf(events, { live: true, now: Date.parse('2026-12-14T10:00:05Z') });
    expect(rounds.map(r => [r.iteration, r.status, r.durationMs])).toEqual([
      [1, 'COMPLETED', 2000],
      [2, 'RUNNING', 2000],
    ]);
    const failed = [...events, ev('TOOL_CALL_FAILED', '2026-12-14T10:00:04Z', { iteration: 2, tool_call_id: 'C-2' })];
    expect(roundsOf(failed, { live: true, now: Date.now() })[1].status).toBe('ERROR');
  });

  it('closes the previous model span when a retry arrives under a new call id', () => {
    const first = ev('PLANNER_REQUEST_STARTED', '2026-12-14T10:00:00Z', { tool_call_id: 'CALL-A' });
    const retried = ev('PLANNER_REQUEST_RETRIED', '2026-12-14T10:00:04Z', {
      tool_call_id: 'CALL-B', details: { previous_tool_call_id: 'CALL-A' },
    });
    const started = ev('PLANNER_REQUEST_STARTED', '2026-12-14T10:00:05Z', { tool_call_id: 'CALL-B' });
    const done = ev('PLANNER_RESPONSE_RECEIVED', '2026-12-14T10:00:09Z', { tool_call_id: 'CALL-B' });
    expect(pendingSpan([first, retried, started, done], Date.now())).toBeNull();
  });

  it('cuts a null-iteration round at its own last event', () => {
    const events = [
      ev('RUN_STARTED', '2026-12-14T10:00:00Z', { iteration: null }),
      ev('STEP_STARTED', '2026-12-14T10:00:01Z', { iteration: 1 }),
      ev('RUN_COMPLETED', '2026-12-14T10:00:02Z', { iteration: null }),
    ];
    expect(roundPrefix(events, null).map(event => event.event_id))
      .toEqual(events.map(event => event.event_id));
    expect(roundsOf(events, { live: false, now: 0 }).map(round => round.iteration)).toEqual([1, null]);
  });

  it('summarises a round with its action, safety verdict and stop reason', () => {
    const events = [
      ev('AGENT_ITERATION_STARTED', '2026-12-14T10:00:00Z', { iteration: 3 }),
      ev('PLANNER_PROPOSED', '2026-12-14T10:00:01Z', { iteration: 3, details: { action_id: 'ACTION-SCAN-003' } }),
      ev('SAFETY_DENIED', '2026-12-14T10:00:02Z', { iteration: 3 }),
      ev('STOP_CONDITION_REACHED', '2026-12-14T10:00:03Z', { iteration: 3, details: { reason: 'MAX_DECISIONS_REACHED' } }),
    ];
    expect(roundsOf(events, { live: false, now: 0 })[0]).toMatchObject({
      actionId: 'ACTION-SCAN-003', safety: 'DENIED', stopReason: 'MAX_DECISIONS_REACHED',
    });
  });

  it('treats iteration 0 as run-level, not an agent round', () => {
    const events = [
      ev('RUN_STARTED', '2026-12-14T10:00:00Z', { iteration: 0 }),
      ev('AGENT_ITERATION_STARTED', '2026-12-14T10:00:01Z', { iteration: 1 }),
      ev('RUN_COMPLETED', '2026-12-14T10:00:02Z', { iteration: null }),
    ];
    expect(roundsOf(events, { live: false, now: 0 }).map(round => round.iteration)).toEqual([1, null]);
    expect(roundPrefix(events, 1).map(event => event.event_id))
      .toEqual([events[0].event_id, events[1].event_id]);
  });

  it('slices replay by iteration boundary, not by event index', () => {
    const events = [
      ev('STEP_STARTED', '2026-12-14T10:00:00Z', { iteration: 1 }),
      ev('STEP_COMPLETED', 'not-a-time', { iteration: 1 }),
      ev('STEP_STARTED', '2026-12-14T10:00:03Z', { iteration: 2 }),
    ];
    expect(roundPrefix(events, 1).map(e => e.event_id)).toEqual([events[0].event_id, events[1].event_id]);
  });

  it('returns only whitelisted, redacted context fields', () => {
    const event = ev('PLANNER_REQUEST_STARTED', '2026-12-14T10:00:00Z', {
      details: { model: 'gpt-4o-mini', prompt_chars: 1200, cookie: 'sid=abc', nested: { a: 1 } },
    });
    expect(contextOf(event)).toEqual({ model: 'gpt-4o-mini', prompt_chars: '1200' });
    const jwt = ev('PLANNER_RESPONSE_RECEIVED', '2026-12-14T10:00:01Z', {
      details: { model: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature' },
    });
    expect(contextOf(jwt).model).toBe('Bearer ***REDACTED***');
  });

  it('counts new events after a pinned one and reports truncation', () => {
    const events = [
      { ...ev('RUN_STARTED', '2026-12-14T10:00:00Z'), seq: 1 },
      { ...ev('STEP_STARTED', '2026-12-14T10:00:01Z'), seq: 2 },
      { ...ev('STEP_COMPLETED', '2026-12-14T10:00:02Z'), seq: 3 },
    ];
    expect(newSince(events[0].event_id, events)).toBe(2);
    expect(truncation([{ ...events[0], seq: 1 }, { ...events[2], seq: 3 }], 3))
      .toEqual({ partial: true, reason: 'SEQ_GAP' });
    expect(truncation([{ ...events[2], seq: 5 }], 5)).toEqual({ partial: true, reason: 'TRUNCATED' });
    expect(truncation(events, 3)).toEqual({ partial: false, reason: null });
  });

  it('builds a short call preview from recorded details', () => {
    const tool = ev('TOOL_CALL_STARTED', '2026-12-14T10:00:00Z', {
      tool_name: 'FreeFormProbeExecutor',
      details: { tool_name: 'FreeFormProbeExecutor', resource_ref: '/rest/products/search', parameter_name: 'q' },
    });
    expect(previewOf(tool)).toBe('FreeFormProbeExecutor · /rest/products/search · q');
    const planner = ev('PLANNER_PROPOSED', '2026-12-14T10:00:01Z', {
      details: { action_id: 'ACTION-PROBE-001', target_id: 'lab-juice-shop' },
    });
    expect(previewOf(planner)).toBe('ACTION-PROBE-001 · lab-juice-shop');
    const proposed = ev('PLANNER_PROPOSED', '2026-12-14T10:00:03Z', {
      details: { action_id: 'ACTION-PROBE-001', target_id: 'lab-juice-shop', reason_code: 'Observed surface /rest/products/search|q is unclassified.' },
    });
    expect(previewOf(proposed)).toBe('Observed surface /rest/products/search|q is unclassified.');
    expect(previewOf(ev('RUN_STARTED', '2026-12-14T10:00:02Z'))).toBe('');
  });

  it('never previews a secret-shaped value', () => {
    const event = ev('TOOL_CALL_STARTED', '2026-12-14T10:00:00Z', {
      details: { tool_name: 'Probe', resource_ref: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig' },
    });
    expect(previewOf(event)).not.toContain('eyJhbGciOiJIUzI1NiJ9');
  });

  it('orders events by recorded time when the sequence disagrees', () => {
    const events = [
      ev('EVIDENCE_VERIFIED', '2026-12-14T19:52:25Z', { seq: 136 }),
      ev('RUN_COMPLETED', '2026-12-14T19:52:19Z', { seq: 137 }),
    ];
    expect(selectTraceEvents(events, 'RUN-1').map(event => event.seq)).toEqual([137, 136]);
  });

  it('renders timestamps in Vietnam time', () => {
    expect(vietnamTime('2026-12-14T19:52:19Z')).toBe('02:52:19');
    expect(vietnamTime('2026-12-14T19:52:25.060190Z')).toBe('02:52:25');
    expect(vietnamTime('not-a-time')).toBe('—');
  });

  it('filters and classifies event kinds', () => {
    expect(eventKind('PLANNER_REQUEST_STARTED')).toBe('model');
    expect(eventKind('SAFETY_PERMITTED')).toBe('safety');
    expect(eventKind('TOOL_CALL_STARTED')).toBe('tool');
    expect(eventKind('OBSERVATION_RECEIVED')).toBe('observation');
    expect(eventKind('EVIDENCE_RECORDED')).toBe('evidence');
    expect(selectTraceEvents([{ run_id: 'OTHER' }, { run_id: 'RUN-1', event_id: 'bad id' }] as never, 'RUN-1')).toEqual([]);
  });
});
