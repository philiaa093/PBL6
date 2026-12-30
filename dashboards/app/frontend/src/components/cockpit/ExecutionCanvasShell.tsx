import React from 'react';
import { Bot, GitBranch, Layers, Terminal } from 'lucide-react';
import type { SelectedEntity } from '../../api/types';
import type { ExecutionModelState } from '../../store/runExecutionModel';
import { useLanguage } from '../../i18n/LanguageContext';

interface ExecutionCanvasShellProps {
  model: ExecutionModelState;
  selectedEntity: SelectedEntity | null;
  onSelectEntity: (entity: SelectedEntity) => void;
  canvasSlot?: React.ReactNode;
}

export const ExecutionCanvasShell: React.FC<ExecutionCanvasShellProps> = ({
  model,
  selectedEntity,
  onSelectEntity,
  canvasSlot,
}) => {
  const { lang, t } = useLanguage();
  const vi = lang === 'vi';

  const agents = model.agentOrder.map((id) => model.agentsById[id]).filter(Boolean);
  const steps = model.stepOrder.map((id) => model.stepsById[id]).filter(Boolean);
  const toolCalls = model.toolCallOrder.map((id) => model.toolCallsById[id]).filter(Boolean);
  const edges = model.edgeOrder.map((id) => model.edgesById[id]).filter(Boolean);

  return (
    <section
      data-testid="execution-canvas-zone"
      role="region"
      aria-label={t.executionCanvasRegion}
      className="flex flex-col min-w-0"
    >
      {canvasSlot ? (
        canvasSlot
      ) : (
        <div className="exec-canvas-dark p-4 space-y-4 min-h-[340px]">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-blue-400" />
              <h3 className="text-sm font-semibold ec-ink">
                {vi ? 'Tổng quan luồng thực thi' : 'Execution Flow Overview'}
              </h3>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs ec-muted font-mono">
              <span>
                {agents.length} {vi ? 'tác nhân' : 'agents'}
              </span>
              <span>·</span>
              <span>
                {steps.length} {vi ? 'bước' : 'steps'}
              </span>
              <span>·</span>
              <span>
                {toolCalls.length} {vi ? 'lần gọi công cụ' : 'tool calls'}
              </span>
            </div>
          </div>

          <div className="space-y-4">
            {agents.length === 0 && steps.length === 0 && toolCalls.length === 0 ? (
              <div className="py-12 text-center text-sm ec-muted font-mono">
                {vi
                  ? 'Chưa có dữ liệu thực thi cho phiên này.'
                  : 'No execution nodes recorded for this run yet.'}
              </div>
            ) : (
              <>
                {agents.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-mono uppercase tracking-wider ec-muted">
                      {vi ? 'Tác nhân & Thành phần' : 'Agents & Lanes'}
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      {agents.map((agent) => {
                        const isSelected =
                          selectedEntity?.kind === 'agent' && selectedEntity.id === agent.agent_id;
                        const isPlannedOnly = agent.is_planned && !agent.is_executed;
                        return (
                          <button
                            key={agent.agent_id}
                            type="button"
                            data-testid={`overview-agent-${agent.agent_id}`}
                            onClick={() =>
                              onSelectEntity({
                                kind: 'agent',
                                id: agent.agent_id,
                                context: { agentId: agent.agent_id },
                              })
                            }
                            className={`ec-surface ec-surface-hover rounded-lg p-3 text-left transition-all cursor-pointer ${
                              isPlannedOnly ? 'ec-planned' : ''
                            } ${isSelected ? 'ec-selected' : ''}`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="inline-flex items-center gap-1.5 text-sm font-semibold ec-ink">
                                <Bot className="w-4 h-4 text-blue-400 shrink-0" />
                                <span className="truncate">{agent.name || agent.agent_id}</span>
                              </span>
                              <span className="ec-pill rounded px-2 py-0.5 text-xs font-mono">
                                {agent.state}
                              </span>
                            </div>
                            <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs ec-muted font-mono">
                              <span>{agent.kind}</span>
                              <span>·</span>
                              <span>{isPlannedOnly ? 'PLANNED' : 'EXECUTED'}</span>
                              <span>·</span>
                              <span>
                                {agent.step_ids.length} {vi ? 'bước' : 'steps'}
                              </span>
                              <span>·</span>
                              <span>
                                {agent.tool_call_ids.length} {vi ? 'công cụ' : 'calls'}
                              </span>
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {steps.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-mono uppercase tracking-wider ec-muted">
                      {vi ? 'Các bước thực thi' : 'Execution Steps'}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {steps.map((step) => {
                        const isSelected =
                          selectedEntity?.kind === 'step' && selectedEntity.id === step.step_id;
                        const isPlannedOnly = step.is_planned && !step.is_executed;
                        return (
                          <button
                            key={step.step_id}
                            type="button"
                            data-testid={`overview-step-${step.step_id}`}
                            onClick={() =>
                              onSelectEntity({
                                kind: 'step',
                                id: step.step_id,
                                context: { agentId: step.agent_id, stepId: step.step_id },
                              })
                            }
                            className={`ec-surface ec-surface-hover rounded-md px-3 py-1.5 text-left text-xs font-mono transition-all cursor-pointer ${
                              isPlannedOnly ? 'ec-planned' : ''
                            } ${isSelected ? 'ec-selected' : ''}`}
                          >
                            <div className="font-semibold ec-ink">
                              #{step.iteration} · {step.title || step.action_id || step.step_id}
                            </div>
                            <div className="ec-muted mt-0.5">
                              {step.state} · {isPlannedOnly ? 'PLANNED' : 'EXECUTED'}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {toolCalls.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-mono uppercase tracking-wider ec-muted">
                      {vi ? 'Lần gọi công cụ' : 'Tool Invocations'}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {toolCalls.map((tc) => {
                        const isSelected =
                          selectedEntity?.kind === 'tool_call' &&
                          selectedEntity.id === tc.tool_call_id;
                        return (
                          <button
                            key={tc.tool_call_id}
                            type="button"
                            data-testid={`overview-call-${tc.tool_call_id}`}
                            onClick={() =>
                              onSelectEntity({
                                kind: 'tool_call',
                                id: tc.tool_call_id,
                                context: {
                                  agentId: tc.agent_id,
                                  stepId: tc.step_id ?? undefined,
                                  toolCallId: tc.tool_call_id,
                                },
                              })
                            }
                            className={`ec-surface ec-surface-hover rounded-md px-3 py-1.5 text-left text-xs font-mono transition-all cursor-pointer ${
                              isSelected ? 'ec-selected' : ''
                            }`}
                          >
                            <div className="inline-flex items-center gap-1.5 font-semibold ec-ink">
                              <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                              <span>
                                {tc.tool_name} (attempt {tc.attempt})
                              </span>
                            </div>
                            <div className="ec-muted mt-0.5">
                              {tc.state}
                              {tc.stage ? ` · ${tc.stage}` : ''}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {edges.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-xs font-mono uppercase tracking-wider ec-muted">
                      {vi ? 'Quan hệ luồng' : 'Flow Relations'}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {edges.map((edge) => {
                        const isSelected =
                          selectedEntity?.kind === 'edge' && selectedEntity.id === edge.edge_id;
                        return (
                          <button
                            key={edge.edge_id}
                            type="button"
                            data-testid={`overview-edge-${edge.edge_id}`}
                            onClick={() =>
                              onSelectEntity({
                                kind: 'edge',
                                id: edge.edge_id,
                                context: {
                                  stepId: edge.step_id ?? undefined,
                                  toolCallId: edge.tool_call_id ?? undefined,
                                },
                              })
                            }
                            className={`ec-surface ec-surface-hover inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-mono cursor-pointer ${
                              isSelected ? 'ec-selected' : ''
                            }`}
                          >
                            <GitBranch className="w-3 h-3 text-slate-400" />
                            <span>
                              {edge.source} → {edge.target} ({edge.label})
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </section>
  );
};
