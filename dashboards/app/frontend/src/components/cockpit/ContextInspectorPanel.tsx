import React from 'react';
import { FilterX, Search, ShieldAlert } from 'lucide-react';
import type { EnrichedFindingItem, SelectedEntity } from '../../api/types';
import type { ExecutionModelState } from '../../store/runExecutionModel';
import { useLanguage } from '../../i18n/LanguageContext';
import { displayValue } from '../../i18n/displayValue';
import { StatusBadge } from '../StatusBadge';
import { redactDisplaySecrets, redactSecretString } from '../../utils/redactSecrets';
import { ToolCallDetailPanel } from './ToolCallDetailPanel';
import { DecisionCard } from './DecisionCard';
import { ReviewVerdictCard } from './ReviewVerdictCard';
import { reviewsForFinding, reviewsForStep } from '../../store/selectors/reviewSelectors';
import { formatDuration } from '../../utils/formatDuration';
import { linkForSelection } from '../../utils/urlState';
import { SafetyRefusalState } from './SafetyRefusalState';
import { isSafetyRefused } from '../../utils/isSafetyRefused';

interface ContextInspectorPanelProps {
  model: ExecutionModelState;
  selectedEntity: SelectedEntity | null;
  hasActiveLogFilters: boolean;
  onSelectEntity: (entity: SelectedEntity) => void;
  onClearFilter: () => void;
  showClearFilter?: boolean;
}

function formatNullable(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  return String(value);
}

export const ContextInspectorPanel: React.FC<ContextInspectorPanelProps> = ({
  model,
  selectedEntity,
  hasActiveLogFilters,
  onSelectEntity,
  onClearFilter,
  showClearFilter = true,
}) => {
  const { lang, t } = useLanguage();
  const vi = lang === 'vi';
  const hasFilter = selectedEntity !== null || hasActiveLogFilters;

  const renderFindingCard = (f: EnrichedFindingItem) => {
    const evIds = f.evidence_ids && f.evidence_ids.length > 0 ? f.evidence_ids : f.evidence_refs || [];
    return (
      <button
        key={f.finding_id}
        type="button"
        data-testid={`finding-card-${f.finding_id}`}
        onClick={() =>
          onSelectEntity({
            kind: 'finding',
            id: f.finding_id,
            context: {
              agentId: f.agent_id ?? undefined,
              stepId: f.step_id ?? undefined,
              toolCallId: f.tool_call_id ?? undefined,
              findingId: f.finding_id,
              seq: f.event_seq ?? undefined,
            },
          })
        }
        className="w-full text-left rounded-lg border border-slate-800 bg-slate-900/60 hover:border-blue-600/70 p-2.5 space-y-1 transition-colors cursor-pointer"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono text-xs font-bold text-rose-300">
            {f.finding_id}
          </span>
          <span className="rounded border border-rose-800/60 bg-rose-950/60 px-1.5 py-0.5 text-xs font-mono text-rose-300">
            {displayValue(f.severity, lang)}
          </span>
        </div>
        <div className="text-xs font-medium text-slate-200 break-words">
          {redactSecretString(f.title)}
        </div>
        <div className="flex flex-wrap gap-2 text-xs font-mono text-slate-400">
          {f.tool && <span>tool: {f.tool}</span>}
          {f.tool_call_id && <span>call: {f.tool_call_id}</span>}
          {evIds.length > 0 && <span>ev: {evIds.join(', ')}</span>}
        </div>
      </button>
    );
  };

  const renderBody = () => {
    if (!selectedEntity || selectedEntity.kind === 'run') {
      return (
        <div className="space-y-4">
          <div className="space-y-1.5 text-xs font-mono">
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">{vi ? 'Mã phiên:' : 'Run ID:'}</span>
              <span className="text-slate-100 break-all">{formatNullable(model.runId)}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">{vi ? 'Trạng thái:' : 'State:'}</span>
              <StatusBadge status={model.state} size="sm" />
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">{vi ? 'Thời lượng:' : 'Duration:'}</span>
              <span className="text-slate-200">
                {model.durationMs !== null && model.durationMs !== undefined
                  ? formatDuration(model.durationMs)
                  : '—'}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">{vi ? 'Số lần gọi công cụ:' : 'Tool calls:'}</span>
              <span className="text-slate-200">{model.toolCallOrder.length}</span>
            </div>
          </div>

          <div className="space-y-2 border-t border-slate-800/80 pt-3">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-300">
              <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
              <span>
                {vi ? 'Phát hiện đã ghi nhận' : 'Recorded Findings'} ({model.findings.length})
              </span>
            </div>
            {model.findings.length === 0 ? (
              <p className="text-xs text-slate-400 font-mono">
                {vi ? 'Chưa có phát hiện nào.' : 'No findings recorded yet.'}
              </p>
            ) : (
              <div className="space-y-2">
                {model.findings.map(renderFindingCard)}
              </div>
            )}
          </div>
        </div>
      );
    }

    if (selectedEntity.kind === 'agent') {
      const agent = model.agentsById[selectedEntity.id];
      if (!agent) {
        return <p className="text-xs text-slate-400 font-mono">{selectedEntity.id}</p>;
      }
      return (
        <div className="space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono font-bold text-slate-100">
              {agent.name ? `${agent.name} (${agent.agent_id})` : agent.agent_id}
            </span>
            <StatusBadge status={agent.state} size="sm" />
          </div>
          <div className="space-y-1 font-mono">
            <div>
              <span className="text-slate-400">{vi ? 'Vai trò:' : 'Role:'} </span>
              <span className="text-slate-200">{displayValue(agent.role, lang)} ({displayValue(agent.kind, lang)})</span>
            </div>
            <div>
              <span className="text-slate-400">{vi ? 'Hành động hiện tại:' : 'Current action:'} </span>
              <span className="text-slate-200">{formatNullable(agent.current_action)}</span>
            </div>
            <div>
              <span className="text-slate-400">{vi ? 'Thời lượng:' : 'Duration:'} </span>
              <span className="text-slate-200">
                {formatDuration(agent.duration_ms)}
              </span>
            </div>
            {agent.error && (
              <div className="rounded border border-rose-800/70 bg-rose-950/60 p-2 text-rose-300">
                {redactSecretString(agent.error)}
              </div>
            )}
          </div>

          {agent.tool_call_ids.length > 0 && (
            <div className="space-y-1.5 border-t border-slate-800/80 pt-2">
              <div className="font-semibold text-slate-300">
                {vi ? 'Các lần gọi công cụ' : 'Tool Calls'}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {agent.tool_call_ids.map((tcId) => (
                  <button
                    key={tcId}
                    type="button"
                    onClick={() =>
                      onSelectEntity({
                        kind: 'tool_call',
                        id: tcId,
                        context: { agentId: agent.agent_id, toolCallId: tcId },
                      })
                    }
                    className="rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-xs text-blue-300 hover:border-blue-500"
                  >
                    {tcId}
                  </button>
                ))}
              </div>
            </div>
          )}

          {agent.details && Object.keys(agent.details).length > 0 && (
            <div className="space-y-1 border-t border-slate-800/80 pt-2">
              <div className="font-semibold text-slate-300">{vi ? 'Chi tiết' : 'Details'}</div>
              <pre className="rounded border border-slate-800 bg-slate-950 p-2 font-mono text-xs text-slate-300 overflow-x-auto max-h-40">
                {JSON.stringify(redactDisplaySecrets(agent.details), null, 2)}
              </pre>
            </div>
          )}
        </div>
      );
    }

    if (selectedEntity.kind === 'step') {
      const step = model.stepsById[selectedEntity.id];
      if (!step) {
        return <p className="text-xs text-slate-400 font-mono">{selectedEntity.id}</p>;
      }
      const linkedFindings = model.findings.filter(
        (f) => f.step_id === step.step_id || step.finding_ids.includes(f.finding_id)
      );
      return (
        <div className="space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono font-bold text-slate-100">{step.step_id}</span>
            <StatusBadge status={step.state} size="sm" />
          </div>
          <div className="space-y-1 font-mono">
            <div>
              <span className="text-slate-400">{vi ? 'Tiêu đề:' : 'Title:'} </span>
              <span className="text-slate-200">{redactSecretString(step.title)}</span>
            </div>
            <div>
              <span className="text-slate-400">{vi ? 'Tác nhân:' : 'Agent:'} </span>
              <button
                type="button"
                onClick={() =>
                  onSelectEntity({
                    kind: 'agent',
                    id: step.agent_id,
                    context: { agentId: step.agent_id },
                  })
                }
                className="text-blue-400 hover:underline"
              >
                {step.agent_id}
              </button>
            </div>
            <div>
              <span className="text-slate-400">{vi ? 'Hành động:' : 'Action:'} </span>
              <span className="text-slate-200">{formatNullable(step.action_id)}</span>
            </div>
            <div>
              <span className="text-slate-400">{vi ? 'Quyết định an toàn:' : 'Safety:'} </span>
              <span className="text-slate-200">{displayValue(step.safety_decision, lang)}</span>
            </div>
            <div>
              <span className="text-slate-400">{vi ? 'Thời lượng:' : 'Duration:'} </span>
              <span className="text-slate-200">
                {formatDuration(step.duration_ms)}
              </span>
            </div>
            {step.error && (
              <div className="rounded border border-rose-800/70 bg-rose-950/60 p-2 text-rose-300">
                {redactSecretString(step.error)}
              </div>
            )}
          </div>
          {step.decision && <DecisionCard runId={model.runId || ''} decision={step.decision} />}
          {isSafetyRefused(step) && <SafetyRefusalState reason={step.safety_reason} />}
          {reviewsForStep(model, step.step_id).map(review => <ReviewVerdictCard key={review.review_id} runId={model.runId || ''} review={review} />)}
          {step.tool_call_ids.length > 0 && !isSafetyRefused(step) && (
            <div className="flex flex-wrap gap-1.5 border-t border-slate-800/80 pt-2">
              {step.tool_call_ids.map((tcId) => (
                <button
                  key={tcId}
                  type="button"
                  onClick={() =>
                    onSelectEntity({
                      kind: 'tool_call',
                      id: tcId,
                      context: { agentId: step.agent_id, stepId: step.step_id, toolCallId: tcId },
                    })
                  }
                  className="rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-xs text-blue-300"
                >
                  {tcId}
                </button>
              ))}
            </div>
          )}
          {linkedFindings.length > 0 && (
            <div className="space-y-2 border-t border-slate-800/80 pt-2">
              {linkedFindings.map(renderFindingCard)}
            </div>
          )}
        </div>
      );
    }

    if (selectedEntity.kind === 'tool_call') {
      const tc = model.toolCallsById[selectedEntity.id];
      if (!tc) {
        return <p className="text-xs text-slate-400 font-mono">{selectedEntity.id}</p>;
      }
      return (
        <ToolCallDetailPanel
          model={model}
          toolCall={tc}
          onSelectEntity={onSelectEntity}
          renderFindingCard={renderFindingCard}
        />
      );
    }

    if (selectedEntity.kind === 'finding') {
      const finding = model.findings.find((f) => f.finding_id === selectedEntity.id);
      if (!finding) {
        return <p className="text-xs text-slate-400 font-mono">{selectedEntity.id}</p>;
      }
      const evIds =
        finding.evidence_ids && finding.evidence_ids.length > 0
          ? finding.evidence_ids
          : finding.evidence_refs || [];

      return (
        <div className="space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono font-bold text-rose-300">{finding.finding_id}</span>
            <span className="rounded border border-rose-800/70 bg-rose-950/60 px-2 py-0.5 font-mono text-rose-300">
              {displayValue(finding.severity, lang)}
            </span>
          </div>
          <div className="text-sm font-semibold text-slate-100">
            {redactSecretString(finding.title)}
          </div>
          <p className="text-slate-300 break-words">{redactSecretString(finding.detail)}</p>
          {reviewsForFinding(model, finding.finding_id).map(review => <ReviewVerdictCard key={review.review_id} runId={model.runId || ''} review={review} />)}
          <div className="space-y-1 font-mono border-t border-slate-800/80 pt-2">
            <div>
              <span className="text-slate-400">{vi ? 'Phân loại:' : 'Classification:'} </span>
              <span className="text-slate-200">{displayValue(finding.classification, lang)}</span>
            </div>
            <div>
              <span className="text-slate-400">{vi ? 'Tác nhân:' : 'Agent:'} </span>
              {finding.agent_id ? (
                <button
                  type="button"
                  onClick={() =>
                    onSelectEntity({
                      kind: 'agent',
                      id: finding.agent_id!,
                      context: { agentId: finding.agent_id! },
                    })
                  }
                  className="text-blue-400 hover:underline"
                >
                  {finding.agent_id}
                </button>
              ) : (
                '—'
              )}
            </div>
            <div>
              <span className="text-slate-400">{vi ? 'Bước:' : 'Step:'} </span>
              {finding.step_id ? (
                <button
                  type="button"
                  onClick={() =>
                    onSelectEntity({
                      kind: 'step',
                      id: finding.step_id!,
                      context: {
                        agentId: finding.agent_id ?? undefined,
                        stepId: finding.step_id!,
                      },
                    })
                  }
                  className="text-blue-400 hover:underline"
                >
                  {finding.step_id}
                </button>
              ) : (
                '—'
              )}
            </div>
            <div>
              <span className="text-slate-400">{vi ? 'Lần gọi công cụ:' : 'Tool Call:'} </span>
              {finding.tool_call_id ? (
                <button
                  type="button"
                  onClick={() =>
                    onSelectEntity({
                      kind: 'tool_call',
                      id: finding.tool_call_id!,
                      context: {
                        agentId: finding.agent_id ?? undefined,
                        stepId: finding.step_id ?? undefined,
                        toolCallId: finding.tool_call_id!,
                      },
                    })
                  }
                  className="text-blue-400 hover:underline"
                >
                  {finding.tool_call_id}
                </button>
              ) : (
                '—'
              )}
            </div>
            <div>
              <span className="text-slate-400">{vi ? 'Bằng chứng:' : 'Evidence:'} </span>
              <span className="text-slate-200">
                {evIds.length > 0 ? evIds.join(', ') : '—'}
              </span>
            </div>
          </div>
        </div>
      );
    }

    if (selectedEntity.kind === 'edge') {
      const edge = model.edgesById[selectedEntity.id];
      return (
        <div className="space-y-2 text-xs font-mono">
          <div className="font-bold text-slate-100">{selectedEntity.id}</div>
          {edge && (
            <>
              <div>
                <span className="text-slate-400">kind: </span>
                <span className="text-slate-200">{displayValue(edge.kind, lang)} ({displayValue(redactSecretString(edge.label), lang)})</span>
              </div>
              <div>
                <span className="text-slate-400">route: </span>
                <span className="text-slate-200">
                  {edge.source} → {edge.target}
                </span>
              </div>
              <div>
                <span className="text-slate-400">state: </span>
                <span className="text-slate-200">{formatNullable(edge.state)}</span>
              </div>
            </>
          )}
        </div>
      );
    }

    // 'log'
    const logSeq = selectedEntity.context?.seq ?? Number(selectedEntity.id);
    const logEntry = model.logs.find((l) => l.seq === logSeq);
    if (!logEntry) {
      return <p className="text-xs text-slate-400 font-mono">Log #{selectedEntity.id}</p>;
    }
    return (
      <div className="space-y-2 text-xs font-mono">
        <div className="font-bold text-slate-100">
          #{logEntry.seq} · {logEntry.type}
        </div>
        <div className="text-slate-300 font-sans">{redactSecretString(logEntry.summary)}</div>
        <pre className="rounded border border-slate-800 bg-slate-950 p-2 text-xs text-slate-300 overflow-x-auto max-h-48">
          {JSON.stringify(redactDisplaySecrets(logEntry.details), null, 2)}
        </pre>
      </div>
    );
  };

  return (
    <aside
      data-testid="context-inspector-panel"
      role="region"
      aria-label={t.contextInspectorRegion}
      className="rounded-xl border border-slate-800/80 bg-[#111724] p-4 flex flex-col gap-3 shadow-sm min-w-0"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-2.5">
        <div className="flex items-center gap-2">
          <Search className="w-4 h-4 text-blue-400 shrink-0" />
          <h3 className="text-sm font-semibold text-slate-100">
            {t.contextInspectorRegion}
          </h3>
        </div>
        {showClearFilter && <button
          type="button"
          data-testid="clear-filter-button"
          onClick={onClearFilter}
          className={`inline-flex items-center gap-1 rounded border px-2 py-1 text-xs font-medium transition-colors cursor-pointer ${
            hasFilter
              ? 'border-blue-600/70 bg-blue-950/60 text-blue-300 hover:bg-blue-900/60'
              : 'border-slate-700 bg-slate-900/60 text-slate-400 hover:text-slate-200'
          }`}
        >
          <FilterX className="w-3.5 h-3.5" />
          <span>{t.clearFilter}</span>
        </button>}
      </div>

      {selectedEntity && model.runId && ['step', 'tool_call', 'finding'].includes(selectedEntity.kind) && <button type="button"
        className="text-xs text-blue-300 underline text-left"
        onClick={() => {
          const url = new URL(window.location.href);
          url.hash = linkForSelection(model.runId!, selectedEntity);
          void navigator.clipboard?.writeText(url.toString());
        }}>{vi ? 'Sao chép liên kết quyết định' : 'Copy decision link'}</button>}
      <div className="flex-1 overflow-y-auto pr-1">{renderBody()}</div>
    </aside>
  );
};
