// TypeScript · Workbench browser client · React 18 · Vite 5
import type { RunHistoryItem, RunStatus, SseConnectionStatus } from '../../api/types';
import { useLanguage } from '../../i18n/LanguageContext';
import { isTerminalState, type ExecutionModelState } from '../../store/runExecutionModel';
import { TracePanel } from './trace/TracePanel';

export function PostureTrace({ run, model, connection, reconnect }: {
  run: RunStatus | RunHistoryItem;
  model: ExecutionModelState;
  connection: SseConnectionStatus;
  reconnect: () => void;
}) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const state = model.hasSseTerminalState ? model.state : run.state;
  return <TracePanel run={run} model={model} live={!isTerminalState(state)}
    connection={connection} onReconnect={reconnect} replayMode="event"
    label={vi ? 'Truy vết chính sách trang' : 'Page policy trace'}
    title={vi ? 'Chính sách trang' : 'Page policy'} />;
}
