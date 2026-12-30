import React, { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, RotateCcw } from 'lucide-react';
import type { EnrichedFindingItem, SelectedEntity, ToolCallRecord } from '../../api/types';
import type { ExecutionModelState } from '../../store/runExecutionModel';
import { useLanguage } from '../../i18n/LanguageContext';
import { StatusBadge } from '../StatusBadge';
import { redactDisplaySecrets, redactSecretString } from '../../utils/redactSecrets';
import { SafetyRefusalState } from './SafetyRefusalState';
import { formatDuration } from '../../utils/formatDuration';
import { isSafetyRefused } from '../../utils/isSafetyRefused';

interface ToolCallDetailPanelProps {
  model: ExecutionModelState;
  toolCall: ToolCallRecord;
  onSelectEntity: (entity: SelectedEntity) => void;
  renderFindingCard: (finding: EnrichedFindingItem) => React.ReactNode;
}

function formatNullable(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  return String(value);
}

const SPECIALIZED_CONFIG_KEYS = new Set([
  'version',
  'templates',
  'invocation_flags',
  'enabled_rules',
  'insertion_points',
  'spider_enabled',
  'ajax_spider_enabled',
  'active',
  'passive_scan',
  'model',
  'provider',
  'action_id',
]);

export const ToolCallDetailPanel: React.FC<ToolCallDetailPanelProps> = ({
  model,
  toolCall: tc,
  onSelectEntity,
  renderFindingCard,
}) => {
  const { lang, t } = useLanguage();
  const vi = lang === 'vi';
  const [showRawDetails, setShowRawDetails] = useState(false);

  const maskedConfig = useMemo(() => redactDisplaySecrets(tc.config || {}), [tc.config]);
  const maskedDetails = useMemo(
    () => redactDisplaySecrets(tc.tool_details || {}),
    [tc.tool_details]
  );

  const retrySiblings = useMemo(() => {
    const allCalls = model.toolCallOrder
      .map((id) => model.toolCallsById[id])
      .filter((c): c is ToolCallRecord => Boolean(c));

    // Walk backward and forward across previous_tool_call_id links (supports cross-step retries)
    const chainIds = new Set<string>([tc.tool_call_id]);
    let changed = true;
    while (changed) {
      changed = false;
      for (const c of allCalls) {
        if (
          chainIds.has(c.tool_call_id) &&
          c.previous_tool_call_id &&
          !chainIds.has(c.previous_tool_call_id)
        ) {
          chainIds.add(c.previous_tool_call_id);
          changed = true;
        }
        if (
          c.previous_tool_call_id &&
          chainIds.has(c.previous_tool_call_id) &&
          !chainIds.has(c.tool_call_id)
        ) {
          chainIds.add(c.tool_call_id);
          changed = true;
        }
      }
    }

    const list = allCalls.filter((c) => {
      if (chainIds.has(c.tool_call_id)) return true;
      if (tc.step_id && c.step_id) {
        return c.step_id === tc.step_id && c.tool_name === tc.tool_name;
      }
      return false;
    });
    return [...list].sort((a, b) => a.attempt - b.attempt);
  }, [model.toolCallOrder, model.toolCallsById, tc]);

  const linkedFindings = useMemo(
    () =>
      model.findings.filter(
        (f) => f.tool_call_id === tc.tool_call_id || tc.finding_ids.includes(f.finding_id)
      ),
    [model.findings, tc.tool_call_id, tc.finding_ids]
  );

  const category = useMemo(() => {
    if (tc.tool_category) return tc.tool_category;
    const nameLower = (tc.tool_name || '').toLowerCase();
    if (nameLower.includes('nuclei')) return 'nuclei';
    if (nameLower.includes('zap')) return 'zap';
    if (nameLower.includes('workflow')) return 'workflow';
    if (nameLower.includes('planner') || nameLower.includes('llm')) return 'llm';
    if (nameLower.includes('discovery') || nameLower.includes('recon')) return 'recon';
    return 'verifier';
  }, [tc.tool_category, tc.tool_name]);

  const deduplicatedStages = useMemo(() => {
    const out: string[] = [];
    for (const s of tc.stages_completed || []) {
      if (s && !out.includes(s)) out.push(s);
    }
    if (tc.stage && !out.includes(tc.stage)) out.push(tc.stage);
    return out;
  }, [tc.stages_completed, tc.stage]);

  // Remaining redacted config pairs excluding specialized keys already shown in the tool view
  const remainingConfigEntries = useMemo(
    () =>
      Object.entries(maskedConfig).filter(
        ([k]) => !SPECIALIZED_CONFIG_KEYS.has(k)
      ),
    [maskedConfig]
  );

  const renderSpecializedSection = () => {
    if (category === 'nuclei') {
      const version = formatNullable(maskedDetails.version ?? maskedConfig.version);
      const flagsRaw = maskedDetails.invocation_flags ?? maskedConfig.invocation_flags;
      const flags = Array.isArray(flagsRaw) ? flagsRaw.join(' ') : formatNullable(flagsRaw);
      const templatesList = Array.isArray(maskedDetails.templates)
        ? (maskedDetails.templates as string[])
        : Array.isArray(maskedConfig.templates)
        ? (maskedConfig.templates as string[])
        : [];
      const matchesList = Array.isArray(maskedDetails.matches)
        ? (maskedDetails.matches as Array<Record<string, unknown>>)
        : Array.isArray(maskedDetails.alerts)
        ? (maskedDetails.alerts as Array<Record<string, unknown>>)
        : [];

      const matchByTemplate = new Map<string, Record<string, unknown>>();
      for (const m of matchesList) {
        const key = String(m.template_id ?? m.rule_id ?? m.name ?? '');
        if (key && !matchByTemplate.has(key)) matchByTemplate.set(key, m);
      }
      const unifiedTemplates = Array.from(
        new Set([...templatesList, ...Array.from(matchByTemplate.keys())])
      );

      return (
        <div className="space-y-2 border-t border-slate-800/80 pt-2 font-mono">
          <div className="font-semibold text-slate-300 font-sans">
            {vi ? 'Chi tiết Nuclei' : 'Nuclei Telemetry'}
          </div>
          <div className="grid grid-cols-2 gap-1.5">
            <div className="rounded border border-slate-800 bg-slate-900/50 px-2 py-1">
              <div className="text-slate-400 text-[11px]">Version</div>
              <div className="text-slate-100">{version}</div>
            </div>
            <div className="rounded border border-slate-800 bg-slate-900/50 px-2 py-1">
              <div className="text-slate-400 text-[11px]">Flags</div>
              <div className="text-slate-100">{flags}</div>
            </div>
          </div>
          {maskedDetails.coverage !== undefined && maskedDetails.coverage !== null && (
            <div>
              <span className="text-slate-400">Coverage: </span>
              <span className="text-slate-200">{String(maskedDetails.coverage)}</span>
            </div>
          )}
          <div className="space-y-1">
            <div className="text-slate-400 text-[11px]">
              {vi ? 'Templates & Kết quả khớp' : 'Templates & Matches'} ({unifiedTemplates.length})
            </div>
            {unifiedTemplates.length === 0 ? (
              <div className="text-slate-400">—</div>
            ) : (
              <div className="space-y-1">
                {unifiedTemplates.map((tpl) => {
                  const match = matchByTemplate.get(tpl);
                  return (
                    <div
                      key={tpl}
                      className="rounded border border-slate-800 bg-slate-900/60 px-2 py-1 flex flex-wrap items-center justify-between gap-1"
                    >
                      <span className="text-slate-100 break-all">{tpl}</span>
                      {match ? (
                        <span className="text-rose-300 text-[11px]">
                          {String(match.severity ?? 'MATCH')}
                          {match.matched_at ? ` · ${String(match.matched_at)}` : ''}
                        </span>
                      ) : (
                        <span className="text-slate-400 text-[11px]">no match</span>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      );
    }

    if (category === 'zap') {
      const version = formatNullable(maskedDetails.version ?? maskedConfig.version);
      const insertionPoints = formatNullable(
        maskedDetails.insertion_points ?? maskedConfig.insertion_points ?? 'GET_QUERY_ONLY'
      );
      const rawPhases = Array.isArray(maskedDetails.phases)
        ? (maskedDetails.phases as string[])
        : Array.isArray(maskedDetails.stages_completed)
        ? (maskedDetails.stages_completed as string[])
        : deduplicatedStages;
      // Never emit fabricated SPIDER / AJAX_SPIDER phases
      const realPhases = rawPhases.filter(
        (p) => !/^(?:SPIDER|AJAX_SPIDER)$/i.test(String(p))
      );

      const enabledRules = Array.isArray(maskedDetails.enabled_rules)
        ? (maskedDetails.enabled_rules as string[])
        : Array.isArray(maskedConfig.enabled_rules)
        ? (maskedConfig.enabled_rules as string[])
        : [];
      const alertsList = Array.isArray(maskedDetails.alerts)
        ? (maskedDetails.alerts as Array<Record<string, unknown>>)
        : [];
      const alertByRule = new Map<string, Record<string, unknown>>();
      for (const al of alertsList) {
        const rid = String(al.rule_id ?? '');
        if (rid && !alertByRule.has(rid)) alertByRule.set(rid, al);
      }
      const unifiedRules = Array.from(
        new Set([...enabledRules, ...Array.from(alertByRule.keys())])
      );

      return (
        <div className="space-y-2 border-t border-slate-800/80 pt-2 font-mono">
          <div className="font-semibold text-slate-300 font-sans">
            {vi ? 'Chi tiết ZAP DAST' : 'ZAP Telemetry'}
          </div>
          <div className="grid grid-cols-2 gap-1.5">
            <div className="rounded border border-slate-800 bg-slate-900/50 px-2 py-1">
              <div className="text-slate-400 text-[11px]">Version</div>
              <div className="text-slate-100">{version}</div>
            </div>
            <div className="rounded border border-slate-800 bg-slate-900/50 px-2 py-1">
              <div className="text-slate-400 text-[11px]">Insertion Points</div>
              <div className="text-slate-100">{insertionPoints}</div>
            </div>
          </div>
          <div className="text-[11px] text-slate-400">
            spider_enabled: {String(Boolean(maskedDetails.spider_enabled ?? maskedConfig.spider_enabled ?? false))},
            {' '}ajax_spider_enabled: {String(Boolean(maskedDetails.ajax_spider_enabled ?? maskedConfig.ajax_spider_enabled ?? false))}
          </div>
          <div className="space-y-1">
            <div className="text-slate-400 text-[11px]">
              {vi ? 'Các giai đoạn thực tế' : 'Observed Phases'}
            </div>
            <div className="flex flex-wrap gap-1">
              {realPhases.length === 0 ? (
                <span className="text-slate-400">—</span>
              ) : (
                realPhases.map((phase) => (
                  <span
                    key={phase}
                    className={`rounded border px-1.5 py-0.5 text-[11px] ${
                      phase === tc.stage
                        ? 'border-blue-600/70 bg-blue-950/70 text-blue-300'
                        : 'border-slate-700 bg-slate-900 text-slate-200'
                    }`}
                  >
                    {phase}
                  </span>
                ))
              )}
            </div>
          </div>
          <div className="space-y-1">
            <div className="text-slate-400 text-[11px]">
              {vi ? 'Quy tắc & Cảnh báo' : 'Rules & Alerts'}
            </div>
            {unifiedRules.length === 0 ? (
              <div className="text-slate-400">—</div>
            ) : (
              <div className="space-y-1">
                {unifiedRules.map((rule) => {
                  const al = alertByRule.get(rule);
                  return (
                    <div
                      key={rule}
                      className="rounded border border-slate-800 bg-slate-900/60 px-2 py-1 flex flex-wrap items-center justify-between gap-1"
                    >
                      <span className="text-slate-100">{rule}</span>
                      {al ? (
                        <span className="text-rose-300 text-[11px]">
                          {String(al.name ?? '')} ({String(al.severity ?? 'ALERT')} ·{' '}
                          {String(al.instances ?? 1)})
                        </span>
                      ) : (
                        <span className="text-slate-400 text-[11px]">0 alerts</span>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      );
    }

    if (category === 'workflow') {
      const executor = formatNullable(maskedDetails.executor ?? 'FIXED_WORKFLOW_NOT_LLM');
      const checksArr = Array.isArray(maskedDetails.checks)
        ? (maskedDetails.checks as Array<Record<string, unknown>>)
        : [];
      const checksCount =
        maskedDetails.recorded_checks ??
        (checksArr.length > 0 ? checksArr.length : tc.metrics?.checks_total ?? null);

      return (
        <div className="space-y-2 border-t border-slate-800/80 pt-2 font-mono">
          <div className="font-semibold text-slate-300 font-sans">
            {vi ? 'Quy trình xác thực' : 'Authenticated Workflow'}
          </div>
          <div className="grid grid-cols-2 gap-1.5">
            <div className="rounded border border-slate-800 bg-slate-900/50 px-2 py-1">
              <div className="text-slate-400 text-[11px]">Executor</div>
              <div className="text-slate-100">{executor}</div>
            </div>
            <div className="rounded border border-slate-800 bg-slate-900/50 px-2 py-1">
              <div className="text-slate-400 text-[11px]">
                {vi ? 'Số kiểm tra' : 'Recorded Checks'}
              </div>
              <div className="text-slate-100">
                {checksCount !== null && checksCount !== undefined ? String(checksCount) : '—'}
              </div>
            </div>
          </div>
          {maskedDetails.restore !== undefined && maskedDetails.restore !== null && (
            <div>
              <span className="text-slate-400">Restore: </span>
              <span className="text-emerald-300">{String(maskedDetails.restore)}</span>
            </div>
          )}
          {checksArr.length > 0 && (
            <div className="overflow-x-auto rounded border border-slate-800">
              <table className="w-full text-[11px] text-left">
                <thead className="bg-slate-900 text-slate-400">
                  <tr>
                    <th className="px-2 py-1">Check</th>
                    <th className="px-2 py-1">State</th>
                    <th className="px-2 py-1">Route</th>
                    <th className="px-2 py-1">HTTP</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {checksArr.map((chk, idx) => (
                    <tr key={`${String(chk.check ?? idx)}-${idx}`}>
                      <td className="px-2 py-1 text-slate-200">{formatNullable(chk.check)}</td>
                      <td className="px-2 py-1 text-slate-300">{formatNullable(chk.state ?? chk.status)}</td>
                      <td className="px-2 py-1 text-slate-300">
                        {formatNullable(chk.method)} {formatNullable(chk.route)}
                      </td>
                      <td className="px-2 py-1 text-slate-300">{formatNullable(chk.http_status)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      );
    }

    if (category === 'llm') {
      const provider = formatNullable(maskedDetails.provider ?? maskedConfig.provider);
      const modelName = formatNullable(maskedDetails.model ?? maskedConfig.model);
      const proposed = formatNullable(
        maskedDetails.proposed_action ?? maskedDetails.proposed_action_id
      );

      return (
        <div className="space-y-2 border-t border-slate-800/80 pt-2 font-mono">
          <div className="font-semibold text-slate-300 font-sans">
            {vi ? 'Chi tiết LLM Planner' : 'LLM Planner Telemetry'}
          </div>
          <div className="grid grid-cols-2 gap-1.5">
            <div className="rounded border border-slate-800 bg-slate-900/50 px-2 py-1">
              <div className="text-slate-400 text-[11px]">Provider</div>
              <div className="text-slate-100">{provider}</div>
            </div>
            <div className="rounded border border-slate-800 bg-slate-900/50 px-2 py-1">
              <div className="text-slate-400 text-[11px]">Model</div>
              <div className="text-slate-100">{modelName}</div>
            </div>
          </div>
          <div>
            <span className="text-slate-400">Proposed Action: </span>
            <span className="text-blue-300">{proposed}</span>
          </div>
          {maskedDetails.decision_origin !== undefined && (
            <div>
              <span className="text-slate-400">Origin: </span>
              <span className="text-slate-200">{formatNullable(maskedDetails.decision_origin)}</span>
            </div>
          )}
          {maskedDetails.retry_reason !== undefined && (
            <div>
              <span className="text-slate-400">Retry Reason: </span>
              <span className="text-amber-300">{formatNullable(maskedDetails.retry_reason)}</span>
            </div>
          )}
        </div>
      );
    }

    if (category === 'recon' || category === 'scanner') {
      const routes = Array.isArray(maskedDetails.discovered_routes)
        ? (maskedDetails.discovered_routes as string[])
        : Array.isArray(maskedDetails.pages)
        ? (maskedDetails.pages as Array<Record<string, unknown>>).map((p) =>
            `${String(p.path ?? '')} (${String(p.http_status ?? '—')})`
          )
        : [];
      return (
        <div className="space-y-2 border-t border-slate-800/80 pt-2 font-mono">
          <div className="font-semibold text-slate-300 font-sans">
            {vi ? 'Chi tiết Khám phá' : 'Discovery Telemetry'}
          </div>
          {maskedDetails.discovery_status !== undefined && (
            <div>
              <span className="text-slate-400">Status: </span>
              <span className="text-slate-200">{formatNullable(maskedDetails.discovery_status)}</span>
            </div>
          )}
          {maskedDetails.stop_reason !== undefined && (
            <div>
              <span className="text-slate-400">Stop Reason: </span>
              <span className="text-slate-200">{formatNullable(maskedDetails.stop_reason)}</span>
            </div>
          )}
          {routes.length > 0 && (
            <div className="space-y-1">
              <div className="text-slate-400 text-[11px]">Discovered Routes</div>
              <div className="flex flex-wrap gap-1">
                {routes.map((rt) => (
                  <span
                    key={rt}
                    className="rounded border border-slate-800 bg-slate-900/60 px-1.5 py-0.5 text-[11px] text-slate-200"
                  >
                    {rt}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      );
    }

    // verifier / bounded probe
    const paramName = formatNullable(
      maskedDetails.parameter ?? maskedDetails.parameter_name ?? maskedConfig.parameter
    );
    const probes = Array.isArray(maskedDetails.probes)
      ? (maskedDetails.probes as Array<Record<string, unknown>>)
      : [];
    return (
      <div className="space-y-2 border-t border-slate-800/80 pt-2 font-mono">
        <div className="font-semibold text-slate-300 font-sans">
          {vi ? 'Chi tiết Kiểm chứng' : 'Verifier Probe Telemetry'}
        </div>
        <div>
          <span className="text-slate-400">Parameter: </span>
          <span className="text-slate-200">{paramName}</span>
        </div>
        {maskedDetails.classification !== undefined && (
          <div>
            <span className="text-slate-400">Classification: </span>
            <span className="text-amber-300 font-semibold">
              {formatNullable(maskedDetails.classification)}
            </span>
          </div>
        )}
        {maskedDetails.reason !== undefined && (
          <div>
            <span className="text-slate-400">Reason: </span>
            <span className="text-slate-200">{formatNullable(maskedDetails.reason)}</span>
          </div>
        )}
        {probes.length > 0 && (
          <div className="space-y-1">
            <div className="text-slate-400 text-[11px]">Probes ({probes.length})</div>
            {probes.map((pr, idx) => (
              <div
                key={idx}
                className="rounded border border-slate-800 bg-slate-900/60 px-2 py-1 text-[11px] text-slate-200"
              >
                {JSON.stringify(pr)}
              </div>
            ))}
          </div>
        )}
      </div>
    );
  };

  const parentStep = model.stepsById[tc.step_id || tc.parent_step_id || ''];
  if (tc.tool_name === 'NOT CALLED' || isSafetyRefused(parentStep)) {
    return <SafetyRefusalState reason={parentStep?.safety_reason} />;
  }

  return (
    <div className="space-y-3 text-xs">
      {/* Header & Attempt Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="font-mono font-bold text-slate-100">{tc.tool_call_id}</div>
          <div className="font-mono text-slate-400">
            {tc.tool_name} · Attempt {tc.attempt}
          </div>
        </div>
        <StatusBadge status={tc.state} size="sm" />
      </div>

      {retrySiblings.length > 1 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <RotateCcw className="w-3.5 h-3.5 text-amber-400 shrink-0" />
          {retrySiblings.map((sib) => {
            const isCurrent = sib.tool_call_id === tc.tool_call_id;
            return (
              <button
                key={sib.tool_call_id}
                type="button"
                aria-pressed={isCurrent}
                onClick={() =>
                  onSelectEntity({
                    kind: 'tool_call',
                    id: sib.tool_call_id,
                    context: {
                      agentId: sib.agent_id,
                      stepId: sib.step_id ?? undefined,
                      toolCallId: sib.tool_call_id,
                    },
                  })
                }
                className={`rounded border px-2 py-0.5 font-mono text-[11px] cursor-pointer ${
                  isCurrent
                    ? 'border-blue-500 bg-blue-950/70 text-blue-200'
                    : 'border-slate-700 bg-slate-900 text-slate-300 hover:border-slate-500'
                }`}
              >
                Attempt {sib.attempt} ({sib.state})
              </button>
            );
          })}
        </div>
      )}

      {/* Core Metadata */}
      <div className="space-y-1 font-mono">
        <div>
          <span className="text-slate-400">{vi ? 'Tác nhân:' : 'Agent:'} </span>
          <button
            type="button"
            onClick={() =>
              onSelectEntity({
                kind: 'agent',
                id: tc.agent_id,
                context: { agentId: tc.agent_id },
              })
            }
            className="text-blue-400 hover:underline cursor-pointer"
          >
            {tc.agent_id}
          </button>
        </div>
        {tc.step_id && (
          <div>
            <span className="text-slate-400">{vi ? 'Bước:' : 'Step:'} </span>
            <button
              type="button"
              onClick={() =>
                onSelectEntity({
                  kind: 'step',
                  id: tc.step_id!,
                  context: { agentId: tc.agent_id, stepId: tc.step_id! },
                })
              }
              className="text-blue-400 hover:underline cursor-pointer"
            >
              {tc.step_id}
            </button>
          </div>
        )}
        <div>
          <span className="text-slate-400">{vi ? 'Mục tiêu:' : 'Target:'} </span>
          <span className="text-slate-200 break-all">
            {redactSecretString(formatNullable(tc.target))}
          </span>
        </div>
        {category !== 'zap' && (
          <div>
            <span className="text-slate-400">{vi ? 'Giai đoạn:' : 'Stage:'} </span>
            <span className="text-slate-200">
              {deduplicatedStages.length > 0 ? deduplicatedStages.join(' → ') : '—'}
            </span>
          </div>
        )}
        <div>
          <span className="text-slate-400">{vi ? 'Hoạt động gần nhất:' : 'Last activity:'} </span>
          <span className="text-slate-200">
            {tc.last_activity ? redactSecretString(tc.last_activity) : '—'}
          </span>
        </div>
        <div>
          <span className="text-slate-400">{vi ? 'Thời lượng:' : 'Duration:'} </span>
          <span className="text-slate-200">
            {formatDuration(tc.duration_ms)}
          </span>
        </div>
        {tc.error && (
          <div className="rounded border border-rose-800/70 bg-rose-950/60 p-2 text-rose-300">
            {redactSecretString(tc.error)}
          </div>
        )}
      </div>

      {/* Specialized Tool View */}
      {renderSpecializedSection()}

      {/* Honest Measured Metrics */}
      <div className="space-y-1 border-t border-slate-800/80 pt-2">
        <div className="font-semibold text-slate-300">
          {vi ? 'Chỉ số thực tế' : 'Measured Metrics'}
        </div>
        {tc.metrics && Object.keys(tc.metrics).length > 0 ? (
          <div className="grid grid-cols-2 gap-1.5 font-mono">
            {Object.entries(tc.metrics).map(([k, v]) => (
              <div key={k} className="rounded border border-slate-800 bg-slate-900/50 px-2 py-1">
                <div className="text-slate-400 text-[11px]">{k}</div>
                <div className="text-slate-100">
                  {v === null || v === undefined ? '—' : String(v)}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="text-slate-400 font-mono">— ({t.notMeasured})</div>
        )}
      </div>

      {/* Redacted Configuration */}
      {remainingConfigEntries.length > 0 && (
        <div className="space-y-1 border-t border-slate-800/80 pt-2">
          <div className="font-semibold text-slate-300">
            {vi ? 'Cấu hình đã che bí mật' : 'Configuration (Redacted)'}
          </div>
          <div className="space-y-1 font-mono">
            {remainingConfigEntries.map(([k, v]) => (
              <div
                key={k}
                className="flex items-start justify-between gap-2 rounded border border-slate-800 bg-slate-900/40 px-2 py-1"
              >
                <span className="text-slate-400">{k}</span>
                <span className="text-slate-200 break-all">
                  {typeof v === 'object' && v !== null ? JSON.stringify(v) : formatNullable(v)}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Evidence & Linked Findings */}
      {tc.evidence_ids.length > 0 && (
        <div className="space-y-1 border-t border-slate-800/80 pt-2 font-mono">
          <div className="font-semibold text-slate-300 font-sans">
            {vi ? 'Bằng chứng' : 'Evidence'}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {tc.evidence_ids.map((evId) => (
              <span
                key={evId}
                className="rounded border border-emerald-800/60 bg-emerald-950/50 px-2 py-0.5 text-[11px] text-emerald-300"
              >
                {evId}
              </span>
            ))}
          </div>
        </div>
      )}

      {linkedFindings.length > 0 && (
        <div className="space-y-2 border-t border-slate-800/80 pt-2">
          {linkedFindings.map(renderFindingCard)}
        </div>
      )}

      {/* Collapsed Raw Tool Details */}
      <div className="border-t border-slate-800/80 pt-2">
        <button
          type="button"
          aria-expanded={showRawDetails}
          onClick={() => setShowRawDetails((prev) => !prev)}
          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-300 hover:border-slate-500 cursor-pointer"
        >
          {showRawDetails ? (
            <ChevronDown className="w-3.5 h-3.5" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5" />
          )}
          <span>{t.rawToolDetails}</span>
        </button>
        {showRawDetails && (
          <pre className="mt-2 rounded border border-slate-800 bg-slate-950 p-2 font-mono text-xs text-slate-300 overflow-x-auto max-h-48">
            {JSON.stringify({ config: maskedConfig, tool_details: maskedDetails }, null, 2)}
          </pre>
        )}
      </div>
    </div>
  );
};
