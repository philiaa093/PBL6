import React from 'react';
import type {
  RunLogEntry,
  SelectedEntity,
  SseConnectionStatus,
} from '../../api/types';
import type {
  ExecutionModelState,
  LogFilterState,
} from '../../store/runExecutionModel';
import { RunOverviewBar } from './RunOverviewBar';
import { ExecutionCanvasShell } from './ExecutionCanvasShell';
import { ContextInspectorPanel } from './ContextInspectorPanel';
import { TimelineLogDrawer } from './TimelineLogDrawer';
import { useLanguage } from '../../i18n/LanguageContext';
import { parseWorkbenchUrl } from '../../utils/urlState';

interface ExecutionCockpitProps {
  model: ExecutionModelState;
  selectedEntity: SelectedEntity | null;
  logFilters: LogFilterState;
  filteredLogs: RunLogEntry[];
  connectionStatus?: SseConnectionStatus;
  readOnly?: boolean;
  onSelectEntity: (entity: SelectedEntity) => void;
  onChangeFilters: (next: LogFilterState) => void;
  onClearFilter: () => void;
  onReconnect?: () => void;
  canvasSlot?: React.ReactNode;
}

export const ExecutionCockpit: React.FC<ExecutionCockpitProps> = ({
  model,
  selectedEntity,
  logFilters,
  filteredLogs,
  connectionStatus,
  readOnly = false,
  onSelectEntity,
  onChangeFilters,
  onClearFilter,
  onReconnect,
  canvasSlot,
}) => {
  const vi = useLanguage().lang === 'vi';
  const [logs, setLogs] = React.useState(() => Boolean(parseWorkbenchUrl(window.location.hash).timelineMode));
  const drawer = <TimelineLogDrawer
    readOnly={readOnly}
    model={model}
    filteredLogs={filteredLogs}
    logFilters={logFilters}
    selectedEntity={selectedEntity}
    onChangeFilters={onChangeFilters}
    onSelectEntity={onSelectEntity}
  />;
  const hasActiveLogFilters = Boolean(
    logFilters.search ||
      logFilters.level ||
      logFilters.agentId ||
      logFilters.stepId ||
      logFilters.tool ||
      logFilters.startTime ||
      logFilters.endTime
  );

  return (
    <div className="space-y-4">
      {/* Zone 1: Top Run Overview Bar */}
      <RunOverviewBar
        model={model}
        connectionStatus={connectionStatus}
        onReconnect={onReconnect}
        readOnly={readOnly}
        onSelectEntity={onSelectEntity}
      />

      <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1.85fr)_minmax(335px,1fr)] gap-4 items-start">
        <div className="min-w-0">
          <ExecutionCanvasShell
            model={model}
            selectedEntity={selectedEntity}
            onSelectEntity={onSelectEntity}
            canvasSlot={canvasSlot}
          />
        </div>
        <div className="min-w-0 space-y-2">
          {readOnly && <div role="group" aria-label={vi ? 'Nội dung bước' : 'Step view'} className="flex gap-2">
            <button type="button" aria-pressed={!logs} onClick={() => setLogs(false)}
              className="rounded border px-3 py-2 aria-pressed:bg-blue-900 aria-pressed:text-blue-200">
              {vi ? 'Chi tiết' : 'Details'}
            </button>
            <button type="button" aria-pressed={logs} onClick={() => setLogs(true)}
              className="rounded border px-3 py-2 aria-pressed:bg-blue-900 aria-pressed:text-blue-200">
              {vi ? 'Nhật ký' : 'Logs'} ({filteredLogs.length})
            </button>
          </div>}
          <div hidden={readOnly && logs}><ContextInspectorPanel
            model={model}
            selectedEntity={selectedEntity}
            hasActiveLogFilters={hasActiveLogFilters}
            onSelectEntity={onSelectEntity}
            onClearFilter={onClearFilter}
          /></div>
          <div hidden={readOnly && !logs} className="[&_.wb-log-filters]:grid-cols-2 [&_.wb-log-drawer]:min-h-[20rem] [&_.wb-log-drawer]:overflow-auto">
            {drawer}
          </div>
        </div>
      </div>
    </div>
  );
};
