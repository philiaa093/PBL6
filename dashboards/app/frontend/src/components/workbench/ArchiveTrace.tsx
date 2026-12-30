import { useMemo, useState } from 'react';
import { ArrowRight, Bot, ChevronRight, Clock3, FileSearch, Network, Radio, Workflow, Wrench } from 'lucide-react';
import type { SelectedEntity, ToolCallRecord } from '../../api/types';
import { useExecutionStore } from '../../hooks/useExecutionStore';
import { useLanguage } from '../../i18n/LanguageContext';
import { redactSecretString } from '../../utils/redactSecrets';
import { StatusBadge } from '../StatusBadge';
import { ContextInspectorPanel } from '../cockpit/ContextInspectorPanel';
import { ExecutionCanvas } from '../cockpit/ExecutionCanvas';
import { TimelineLogDrawer } from '../cockpit/TimelineLogDrawer';
import { useUrlSelection } from '../cockpit/useUrlSelection';
import { SafetyRefusalState } from '../cockpit/SafetyRefusalState';
import { useRecordedReplay } from '../cockpit/useRecordedReplay';
import { selectFilteredLogs } from '../../store/runExecutionModel';
import { updateWorkbenchUrl } from '../../utils/urlState';
import { isSafetyRefused } from '../../utils/isSafetyRefused';
import { hasReviewDowngrade } from '../../store/selectors/reviewSelectors';
import { presentationEventTitle } from '../presentation/PresentationSummary';
import { latestStep, StepDiagram } from './RunStory';
import './ArchiveTrace.css';

interface ArchiveTraceProps {
  runId: string;
  view: 'agents' | 'inspector' | 'logs' | 'simulation';
  simulated?: boolean;
  onOpenLogs?: () => void;
}

export function ArchiveTrace(props: ArchiveTraceProps) {
  return <div className="wb-trace-theme workspace-theme"><TraceForRun key={props.runId} {...props} /></div>;
}

function TraceForRun({ runId, view, simulated, onOpenLogs }: ArchiveTraceProps) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const { model: sourceModel, selectedEntity, setSelectedEntity, logFilters, setLogFilters, clearFilter,
    isHydrating, refetchExecution, archiveSources } = useExecutionStore({ runId, readOnly: true });
  const { model, replayBar, frame } = useRecordedReplay(sourceModel);
  const selectEntity = useUrlSelection(runId, model, setSelectedEntity);
  const filteredLogs = selectFilteredLogs(model, logFilters, selectedEntity);
  const clearSelection = () => { updateWorkbenchUrl(runId, { step: undefined, toolCall: undefined, finding: undefined }, true); clearFilter(); };
  const [eventLimit, setEventLimit] = useState(40);
  const hasLogSource = Boolean(archiveSources?.logs);

  const needsEventList = view === 'simulation' || !archiveSources?.execution || !model.agentOrder.length;
  const chronological = useMemo(() => {
    if (!needsEventList) return [];
    const time = (timestamp: string) => {
      const ms = Date.parse(timestamp);
      return Number.isFinite(ms) ? ms : Number.POSITIVE_INFINITY;
    };
    return model.logs.slice().sort((a, b) => time(a.timestamp_utc) - time(b.timestamp_utc) || a.seq - b.seq);
  }, [model.logs, needsEventList]);
  const clock = useMemo(() => new Intl.DateTimeFormat(vi ? 'vi-VN' : 'en-GB', {
    timeZone: 'UTC', day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
  }), [vi]);

  const empty = (message: string, retry = false) => (
    <div className="wb-trace-empty" role="status">
      <FileSearch size={21} aria-hidden="true" /><p>{message}</p>
      {retry && <button type="button" onClick={() => void refetchExecution()}>{vi ? 'Thử lại' : 'Retry'}</button>}
    </div>
  );
  if (!runId) return empty(vi ? 'Chọn một phiên đã lưu.' : 'Select a recorded run.');
  if (!archiveSources || isHydrating) return empty(vi ? 'Đang tải bản ghi…' : 'Loading records…');

  const inspect = (entity: SelectedEntity | null) => (
    <ContextInspectorPanel model={model} selectedEntity={entity} hasActiveLogFilters={Object.values(logFilters).some(Boolean)}
      showClearFilter={Boolean(selectedEntity) || Object.values(logFilters).some(Boolean)}
      onSelectEntity={selectEntity} onClearFilter={clearSelection} />
  );
  const toLogs = onOpenLogs && <button type="button" className="wb-trace-link" onClick={onOpenLogs}>
    {vi ? 'Mở nhật ký' : 'Open logs'}<ArrowRight size={14} aria-hidden="true" />
  </button>;
  if (view === 'logs') {
    if (!archiveSources.logs && !archiveSources.timeline) return empty(vi ? 'Không tải được bản ghi nhật ký của phiên.' : 'Run log records could not be loaded.', true);
    return <div className="wb-trace-workspace">
      <div className="wb-trace-toolbar">
        <span><Radio size={16} aria-hidden="true" />{hasLogSource ? (vi ? 'Nhật ký đã ghi' : 'Stored log entries') : (vi ? 'Dòng thời gian đã lưu' : 'Saved timeline')}</span>
        {(selectedEntity || Object.values(logFilters).some(Boolean)) && <button type="button" className="wb-trace-link" onClick={clearSelection}>
          {vi ? 'Bỏ bộ lọc nhật ký' : 'Reset log filters'}
        </button>}
      </div>
      <TimelineLogDrawer standalone readOnly model={model} filteredLogs={filteredLogs} logFilters={logFilters}
        selectedEntity={selectedEntity} onChangeFilters={setLogFilters} onSelectEntity={selectEntity} />
      {selectedEntity && inspect(selectedEntity)}
    </div>;
  }
  const isSimulationView = view === 'simulation';
  const missingGraph = !archiveSources.execution || !model.agentOrder.length;
  if (isSimulationView || (missingGraph && chronological.length && (view === 'agents' || !model.stepOrder.length && !model.toolCallOrder.length))) {
    const fromSimulation = model.dataOrigin === 'SIMULATED_FIXTURE' || model.dataOrigin === 'SYNTHETIC_DEMO'
      || (model.dataOrigin !== 'REAL_LAB' && (model.simulated || simulated === true));
    if (isSimulationView && !fromSimulation) return empty(vi ? 'Chọn phiên có nguồn mô phỏng đã ghi nhận để xem diễn tiến.' : 'Select a run with recorded simulation provenance to inspect its timeline.');
    if (!archiveSources.timeline && !archiveSources.logs) return empty(vi ? 'Không tải được các sự kiện mô phỏng.' : 'Simulation events could not be loaded.', true);
    if (!chronological.length) return empty(vi ? 'Phiên mô phỏng chưa có sự kiện được ghi.' : 'No events recorded for this simulation.');
    const selection = selectedEntity?.kind === 'log' ? selectedEntity : { kind: 'log', id: String(chronological[0].seq), context: { seq: chronological[0].seq } } as const;
    const timelineLabel = isSimulationView ? (vi ? 'Dòng thời gian mô phỏng' : 'Simulation timeline') : (vi ? 'Các sự kiện đã lưu' : 'Archived events');
    return <div className={`wb-trace-split ${isSimulationView ? 'wb-simulation' : view === 'agents' ? 'wb-trace-history' : 'wb-inspector'}`}>
      <section className="wb-trace-sheet" aria-label={timelineLabel}>
        <div className="wb-trace-toolbar"><span><Clock3 size={16} aria-hidden="true" />{timelineLabel}</span><small>{chronological.length} {vi ? 'sự kiện' : 'events'} · UTC</small></div>
        {!isSimulationView && <p className="wb-trace-note">{vi ? 'Bản lưu có các sự kiện theo thời gian. Chưa có sơ đồ quan hệ giữa các tác nhân.' : 'Events are available in time order. Agent relationships were not recorded.'}</p>}
        <ol className="wb-simulation-events">
          {chronological.slice(0, eventLimit).map((event) => (
            <li key={event.event_id} data-milestone={hasReviewDowngrade(event.details) ? 'REVIEW_DOWNGRADE' : /RETRIED|FAILED|DENIED/.test(event.type) ? event.type : undefined}>
              <button type="button" aria-pressed={selection.kind === 'log' && selection.id === String(event.seq)}
                onClick={() => selectEntity({ kind: 'log', id: String(event.seq), context: { seq: event.seq } })}>
                <time dateTime={event.timestamp_utc || undefined}>{Number.isFinite(Date.parse(event.timestamp_utc)) ? clock.format(new Date(event.timestamp_utc)) : '—'}</time>
                <span><strong>{presentationEventTitle(event.type, lang)}</strong><small>{redactSecretString(event.summary)}</small>
                  {!isSimulationView && <small className="wb-trace-ids">{[event.agent_id, event.step_id, event.tool_call_id].filter(Boolean).join(' · ') || (vi ? 'Chưa có mã liên kết' : 'Correlation IDs not recorded')}</small>}
                </span>
              </button>
            </li>
          ))}
        </ol>
        {eventLimit < chronological.length && <button type="button" className="wb-trace-link" onClick={() => setEventLimit(eventLimit + 40)}>{vi ? 'Xem thêm sự kiện' : 'Show more events'}</button>}
      </section>
      {inspect(selection)}
    </div>;
  }
  if (!archiveSources.execution) return empty(vi ? 'Không tải được bản ghi sơ đồ thực thi cho phiên này.' : 'The recorded execution graph could not be loaded.', true);
  if (view === 'agents') {
    if (!model.agentOrder.length) return empty(vi ? 'Bản ghi chưa có tác nhân để hiển thị sơ đồ.' : 'No agents recorded for this graph.');
    if (model.agentOrder.length === 1 && model.stepOrder.length) {
      const call = selectedEntity?.kind === 'tool_call' ? model.toolCallsById[selectedEntity.id] : undefined;
      const finding = selectedEntity?.kind === 'finding' ? model.findings.find(item => item.finding_id === selectedEntity.id) : undefined;
      const owner = selectedEntity?.kind === 'step' ? selectedEntity.id :
        call?.step_id || call?.parent_step_id || finding?.step_id || selectedEntity?.context?.stepId;
      const stepId = owner && model.stepsById[owner] ? owner : frame?.active_step_id ?? latestStep(model);
      return <div className="wb-trace-workspace">
        <div className="wb-trace-toolbar"><span><Bot size={16} />{redactSecretString(model.agentsById[model.agentOrder[0]].name)} · {model.stepOrder.length} {vi ? 'bước' : 'steps'}</span>{toLogs}</div>
        {replayBar}
        <div className="wb-trace-workspace">
          <div className="story-pane"><StepDiagram model={model} selectedId={stepId}
            onSelect={id => selectEntity({ kind: 'step', id, context: { stepId: id } })} /></div>
          {inspect(selectedEntity ?? { kind: 'step', id: stepId })}
        </div>
      </div>;
    }
    return <div className="wb-trace-workspace">
      <div className="wb-trace-toolbar"><span><Network size={16} aria-hidden="true" />{model.agentOrder.length} {vi ? 'tác nhân' : 'agents'} · {model.stepOrder.length} {vi ? 'bước' : 'steps'} · {model.toolCallOrder.length} {vi ? 'lần gọi' : 'calls'}</span>{toLogs}</div>
      {replayBar}
      <div className="wb-trace-split wb-trace-graph">
        <ExecutionCanvas model={model} selectedEntity={selectedEntity} onSelectEntity={selectEntity} />
        {inspect(selectedEntity)}
      </div>
    </div>;
  }

  const steps = model.stepOrder.map((id) => model.stepsById[id]);
  const calls = model.toolCallOrder.map((id) => model.toolCallsById[id]);
  const agentIds = [...new Set([...model.agentOrder, ...steps.map((s) => s.agent_id), ...calls.map((c) => c.agent_id)])];
  if (!agentIds.length) return empty(vi ? 'Bản ghi chưa có tác nhân, bước hoặc lần gọi công cụ.' : 'No agents, steps or tool calls recorded.');
  const selection = selectedEntity ?? (model.agentOrder.length ? { kind: 'agent', id: model.agentOrder[0] } as const : null);
  const toolRow = (call: ToolCallRecord) => {
    if (call.tool_name === 'NOT CALLED' || isSafetyRefused(model.stepsById[call.step_id || call.parent_step_id || ''])) return <div key={call.tool_call_id}><SafetyRefusalState reason={model.stepsById[call.step_id || call.parent_step_id || '']?.safety_reason} /></div>;
    return <button type="button" className="wb-trace-tree-row" key={call.tool_call_id}
    aria-pressed={selection?.kind === 'tool_call' && selection.id === call.tool_call_id}
    onClick={() => selectEntity({ kind: 'tool_call', id: call.tool_call_id, context: { agentId: call.agent_id, stepId: call.step_id ?? undefined, toolCallId: call.tool_call_id } })}>
    <Wrench size={14} aria-hidden="true" /><span>{redactSecretString(call.tool_name)} <small>#{call.attempt}</small></span><StatusBadge status={call.state} size="sm" />
  </button>;
  };

  return <div className="space-y-3">{replayBar}<div className="wb-trace-split wb-inspector">
    <nav className="wb-trace-sheet" aria-label={vi ? 'Cây truy vết' : 'Trace tree'}>
      <div className="wb-trace-toolbar"><span><Workflow size={16} aria-hidden="true" />{vi ? 'Cây truy vết' : 'Trace tree'}</span>{toLogs}</div>
      <div className="wb-trace-tree">
        {agentIds.map((id, index) => {
          const agent = model.agentsById[id];
          const children = steps.filter((step) => step.agent_id === id);
          const childIds = new Set(children.map((step) => step.step_id));
          const ownedCalls = calls.filter((call) => call.agent_id === id);
          return <details key={id} open={index === 0}>
            <summary><ChevronRight size={14} aria-hidden="true" /><Bot size={16} aria-hidden="true" /><strong>{redactSecretString(agent?.name || id)}</strong><small>{children.length} {vi ? 'bước' : 'steps'} · {ownedCalls.length} {vi ? 'lần gọi' : 'calls'}</small></summary>
            <div className="wb-trace-branches">
              {agent && <button type="button" className="wb-trace-tree-row" aria-pressed={selection?.kind === 'agent' && selection.id === id} onClick={() => selectEntity({ kind: 'agent', id })}>
                <Bot size={14} aria-hidden="true" /><span>{redactSecretString(id)}</span><StatusBadge status={agent.state} size="sm" />
              </button>}
              {children.map((step) => <div key={step.step_id}>
                <button type="button" className="wb-trace-tree-row" aria-pressed={selection?.kind === 'step' && selection.id === step.step_id}
                  onClick={() => selectEntity({ kind: 'step', id: step.step_id, context: { agentId: id, stepId: step.step_id } })}>
                  <Workflow size={14} aria-hidden="true" /><span>{redactSecretString(step.title || step.step_id)}</span><StatusBadge status={step.state} size="sm" />
                </button>
                <div className="wb-trace-calls">{isSafetyRefused(step) ? <SafetyRefusalState reason={step.safety_reason} /> : ownedCalls.filter((call) => (call.step_id || call.parent_step_id) === step.step_id).map(toolRow)}</div>
              </div>)}
              {ownedCalls.filter((call) => !childIds.has(call.step_id || call.parent_step_id || '')).map(toolRow)}
            </div>
          </details>;
        })}
      </div>
    </nav>
    {inspect(selection)}
  </div></div>;
}
