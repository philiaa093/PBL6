import { useCallback, useEffect } from 'react';
import type { SelectedEntity } from '../../api/types';
import type { ExecutionModelState } from '../../store/runExecutionModel';
import { linkForSelection, parseWorkbenchUrl, selectionFromUrl, updateWorkbenchUrl } from '../../utils/urlState';

export function useUrlSelection(runId: string, model: ExecutionModelState, select: (entity: SelectedEntity | null) => void) {
  useEffect(() => {
    const restore = (event?: Event) => {
      const state = parseWorkbenchUrl(window.location.hash);
      if (state.id !== runId || model.runId !== runId) return;
      const entity = selectionFromUrl(state);
      if (!entity && !event) return;
      const exists = !entity || entity.kind === 'step' && Boolean(model.stepsById[entity.id])
        || entity?.kind === 'tool_call' && Boolean(model.toolCallsById[entity.id])
        || entity?.kind === 'finding' && model.findings.some(finding => finding.run_id === runId && finding.finding_id === entity.id);
      select(exists ? entity : null);
    };
    restore();
    window.addEventListener('hashchange', restore);
    return () => window.removeEventListener('hashchange', restore);
  }, [runId, model, select]);
  return useCallback((entity: SelectedEntity) => {
    select(entity);
    const hash = linkForSelection(runId, entity);
    if (window.location.hash.startsWith('#workbench/')) {
      const state = parseWorkbenchUrl(hash);
      updateWorkbenchUrl(runId, { step: state.step, toolCall: state.toolCall, finding: state.finding }, !['step', 'tool_call', 'finding'].includes(entity.kind));
    }
  }, [runId, select]);
}
