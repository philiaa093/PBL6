import { describe, expect, it } from 'vitest';
import { createEmptyExecutionModel } from '../store/runExecutionModel';
import { modelAtReplayFrame, selectReplayFrames } from '../store/selectors/replaySelectors';

const step = (step_id: string, iteration: number, extra: Record<string, unknown> = {}) => ({
  step_id, iteration, state: 'COMPLETED', is_executed: true, agent_id: 'agent',
  started_at_utc: '2026-12-14T10:00:00Z', ended_at_utc: '2026-12-14T10:00:05Z',
  tool_call_ids: [], evidence_ids: [], finding_ids: [], review_id: null, ...extra,
}) as never;

const log = (event_id: string, iteration: number, step_id: string, timestamp_utc: string) => ({
  seq: Number(event_id.slice(1)), event_id, run_id: 'RUN-1', type: 'STEP_STARTED', level: 'INFO',
  timestamp_utc, iteration, step_id, summary: '', details: {},
});

describe('replay boundary', () => {
  it('never shows the next iteration when its steps have no timestamps', () => {
    const model = {
      ...createEmptyExecutionModel('RUN-1'),
      stepOrder: ['S1', 'S2'],
      stepsById: {
        S1: step('S1', 1),
        S2: step('S2', 2, { started_at_utc: undefined, ended_at_utc: undefined }),
      },
      logs: [
        log('E1', 1, 'S1', '2026-12-14T10:00:01Z'),
        { ...log('E2', 2, 'S2', '2026-12-14T10:00:09Z'), step_id: null },
      ],
    };
    const frame = selectReplayFrames(model).find(f => f.iteration === 1)!;
    expect(modelAtReplayFrame(model, frame).logs.map(l => l.event_id)).toEqual(['E1']);
  });

  it('keeps UNKNOWN when an end time is missing but a later iteration exists', () => {
    const model = {
      ...createEmptyExecutionModel('RUN-1'),
      stepOrder: ['S1', 'S2'],
      stepsById: {
        S1: step('S1', 1, { ended_at_utc: undefined }),
        S2: step('S2', 2),
      },
      logs: [],
    };
    const frame = selectReplayFrames(model)[0];
    expect(modelAtReplayFrame(model, frame).stepsById.S1.state).toBe('UNKNOWN');
  });

  it('drops an unwitnessed run-level log when the next iteration has no timestamps', () => {
    const model = {
      ...createEmptyExecutionModel('RUN-1'),
      stepOrder: ['S1', 'S2'],
      stepsById: {
        S1: step('S1', 1),
        S2: step('S2', 2, { started_at_utc: undefined, ended_at_utc: undefined }),
      },
      logs: [
        log('E1', 1, 'S1', '2026-12-14T10:00:01Z'),
        { ...log('E2', null as never, null as never, '2026-12-14T10:00:09Z'), step_id: null, iteration: null },
      ],
    };
    const frame = selectReplayFrames(model).find(candidate => candidate.iteration === 1)!;
    expect(modelAtReplayFrame(model, frame).logs.map(entry => entry.event_id)).toEqual(['E1']);
  });
});
