import type { SelectedEntity, WorkbenchUrlState } from '../api/types';
import { redactSecretString } from './redactSecrets';

export const safeEntityId = (value: unknown): value is string => typeof value === 'string'
  && /^[A-Za-z0-9_-]{1,128}$/.test(value) && redactSecretString(value) === value
  && !Object.prototype.hasOwnProperty.call(Object.prototype, value)
  && !/^(?:sk-|tok_|bearer|eyJ)/i.test(value);
const positiveInteger = (value: string | null, minimum: number): number | undefined => {
  if (value === null || !/^\d+$/.test(value)) return undefined;
  const number = Number(value);
  return Number.isSafeInteger(number) && number >= minimum ? number : undefined;
};

export function parseWorkbenchUrl(hash: string): WorkbenchUrlState {
  const [path, search] = hash.split('?');
  const query = new URLSearchParams(search);
  const identifier = (key: string) => safeEntityId(query.get(key)) ? query.get(key)! : undefined;
  return { view: /^#workbench\/[a-z]+$/.test(path) ? path.slice(11) : 'overview',
    id: identifier('run'), page: positiveInteger(query.get('page'), 1), step: identifier('step'),
    toolCall: identifier('toolCall'), finding: identifier('finding'), iter: positiveInteger(query.get('iter'), 0),
    timelineMode: query.get('timelineMode') === 'waterfall' ? 'waterfall' : query.get('timelineMode') === 'log' ? 'log' : undefined };
}

export function serializeWorkbenchUrl(state: WorkbenchUrlState, existing = ''): string {
  const query = new URLSearchParams(existing.split('?')[1]);
  for (const key of ['run', 'page', 'step', 'toolCall', 'finding', 'iter', 'timelineMode']) query.delete(key);
  for (const [key, value] of Object.entries({ run: state.id, step: state.step, toolCall: state.toolCall, finding: state.finding })) {
    if (safeEntityId(value)) query.set(key, value);
  }
  if (Number.isSafeInteger(state.page) && state.page! > 0) query.set('page', String(state.page));
  if (Number.isSafeInteger(state.iter) && state.iter! >= 0) query.set('iter', String(state.iter));
  if (state.timelineMode === 'log' || state.timelineMode === 'waterfall') query.set('timelineMode', state.timelineMode);
  const view = /^[a-z]+$/.test(state.view) ? state.view : 'overview';
  return `#workbench/${view}${query.size ? '?' + query.toString() : ''}`;
}

export function selectionFromUrl(state: WorkbenchUrlState): SelectedEntity | null {
  if (state.toolCall) return { kind: 'tool_call', id: state.toolCall, context: { stepId: state.step, toolCallId: state.toolCall } };
  if (state.finding) return { kind: 'finding', id: state.finding, context: { stepId: state.step, findingId: state.finding } };
  return state.step ? { kind: 'step', id: state.step, context: { stepId: state.step } } : null;
}

export function updateWorkbenchUrl(runId: string, patch: Partial<WorkbenchUrlState>, replace = false) {
  const current = parseWorkbenchUrl(window.location.hash);
  if (current.id && current.id !== runId) return;
  const hash = serializeWorkbenchUrl({ ...current, id: runId, ...patch }, window.location.hash);
  if (replace) window.history.replaceState(null, '', hash);
  else if (window.location.hash !== hash) window.location.hash = hash;
}

export function linkForSelection(runId: string, entity: SelectedEntity, hash = window.location.hash): string {
  const current = parseWorkbenchUrl(hash);
  return serializeWorkbenchUrl({ ...current, id: runId, step: entity.kind === 'step' ? entity.id : entity.context?.stepId,
    toolCall: entity.kind === 'tool_call' ? entity.id : undefined,
    finding: entity.kind === 'finding' ? entity.id : undefined }, hash);
}
