import { useCallback, useEffect, useMemo, useState } from 'react';
import type { ExecutionModelState } from '../../store/runExecutionModel';
import { modelAtReplayFrame, selectReplayFrames } from '../../store/selectors/replaySelectors';
import { parseWorkbenchUrl, updateWorkbenchUrl } from '../../utils/urlState';
import { ReplayScrubberBar } from './ReplayScrubberBar';

export function useRecordedReplay(source: ExecutionModelState) {
  const frames = useMemo(() => selectReplayFrames(source), [source]);
  const [iteration, setIteration] = useState<number | null>(() => parseWorkbenchUrl(window.location.hash).iter ?? null);
  useEffect(() => {
    const restore = () => {
      const state = parseWorkbenchUrl(window.location.hash);
      setIteration(!state.id || state.id === source.runId ? state.iter ?? null : null);
    };
    restore();
    window.addEventListener('hashchange', restore);
    return () => window.removeEventListener('hashchange', restore);
  }, [source.runId]);
  const change = useCallback((value: number | null) => {
    setIteration(value);
    if (source.runId && window.location.hash.startsWith('#workbench/')) {
      updateWorkbenchUrl(source.runId, { iter: value ?? undefined, step: undefined, toolCall: undefined, finding: undefined });
    }
  }, [source.runId]);
  const frame = frames.find(frame => frame.iteration === iteration);
  const model = useMemo(() => frame ? modelAtReplayFrame(source, frame) : source, [source, frame]);
  return { model, frame, replayBar: <ReplayScrubberBar key={source.runId} frames={frames} iteration={frame?.iteration ?? null} onChange={change} /> };
}
