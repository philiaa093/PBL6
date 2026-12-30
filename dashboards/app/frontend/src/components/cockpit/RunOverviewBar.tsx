import React from 'react';
import { AlertTriangle, ShieldAlert } from 'lucide-react';
import type { SelectedEntity, SseConnectionStatus } from '../../api/types';
import type { ExecutionModelState } from '../../store/runExecutionModel';
import { useLanguage } from '../../i18n/LanguageContext';
import { StatusBadge } from '../StatusBadge';
import { redactSecretString } from '../../utils/redactSecrets';
import { formatDuration } from '../../utils/formatDuration';

export const SECURITY_FINDING_CLASSES = new Set(['CANDIDATE', 'SIGNAL', 'VERIFIED_IN_LAB']);

interface RunOverviewBarProps {
  model: ExecutionModelState;
  connectionStatus?: SseConnectionStatus;
  onReconnect?: () => void;
  readOnly?: boolean;
  onSelectEntity?: (entity: SelectedEntity) => void;
}

export const RunOverviewBar: React.FC<RunOverviewBarProps> = ({
  model,
  onSelectEntity,
}) => {
  const { lang, t } = useLanguage();
  const vi = lang === 'vi';

  const activeAgentsCount = model.agentOrder.filter((id) => {
    const st = (model.agentsById[id]?.state || '').toUpperCase();
    return st === 'RUNNING' || st === 'STARTING' || st === 'WAITING_FOR_APPROVAL';
  }).length;

  const securityFindingsCount = model.findings.filter((finding) =>
    SECURITY_FINDING_CLASSES.has(finding.classification ?? '')
  ).length;
  const negativeResultsCount = model.findings.filter((finding) => finding.classification === 'NEGATIVE').length;
  const observationsCount = model.findings.length - securityFindingsCount - negativeResultsCount;

  const isSimulated = model.simulated || model.dataOrigin === 'SIMULATED_FIXTURE' || model.dataOrigin === 'SYNTHETIC_DEMO';
  const conflictingOrigin = model.dataOrigin === 'REAL_LAB' && model.simulated;
  const originLabel = conflictingOrigin ? (vi ? 'Nguồn không nhất quán' : 'Conflicting origin') :
    model.dataOrigin || (isSimulated ? (vi ? 'Mô phỏng' : 'Simulated') : (vi ? 'Chưa ghi nhận nguồn' : 'Source not recorded'));

  const durationDisplay =
    model.durationMs !== null && model.durationMs !== undefined
      ? formatDuration(model.durationMs)
      : '—';

  const showFailureBanner =
    (model.state === 'FAILED' || model.state === 'BLOCKED') &&
    Boolean(model.stopReason || model.error);

  return (
    <section
      data-testid="run-overview-bar"
      role="region"
      aria-label={t.runOverviewRegion}
      className="rounded-xl border border-slate-800/80 bg-[#111724] p-4 space-y-3 shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
          <button
            type="button"
            onClick={() =>
              model.runId &&
              onSelectEntity?.({ kind: 'run', id: model.runId })
            }
            className="min-w-0 break-all text-left font-mono text-sm font-bold text-slate-100 hover:underline"
          >
            {model.runId || '—'}
          </button>

          <StatusBadge status={model.state} size="sm" />

          {isSimulated ? (
            <span
              data-testid="provenance-badge"
              className="inline-flex items-center rounded border border-amber-700/60 bg-amber-950/60 px-2 py-0.5 text-xs font-mono font-semibold text-amber-300"
            >
              {originLabel}
            </span>
          ) : (
            <span
              data-testid="provenance-badge"
              className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-mono font-semibold ${model.dataOrigin === 'REAL_LAB' ? 'border-emerald-700/60 bg-emerald-950/60 text-emerald-300' : 'border-slate-700 bg-slate-900 text-slate-400'}`}
            >
              {originLabel}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs font-mono text-slate-300">
          <div>
            <span className="text-slate-400">{vi ? 'Bắt đầu:' : 'Started:'} </span>
            <span>{model.startedAtUtc || '—'}</span>
          </div>
          <div>
            <span className="text-slate-400">{vi ? 'Thời lượng:' : 'Duration:'} </span>
            <span>{durationDisplay}</span>
          </div>
          <div>
            <span className="text-slate-400">{vi ? 'Agent hoạt động:' : 'Active agents:'} </span>
            <span>
              {activeAgentsCount}/{model.agentOrder.length}
            </span>
          </div>
          <div>
            <span className="text-slate-400">{vi ? 'Phát hiện bảo mật:' : 'Security findings:'} </span>
            <span>{securityFindingsCount}</span>
          </div>
          <div>
            <span className="text-slate-400">{vi ? 'Kết quả âm tính:' : 'Negative results:'} </span>
            <span>{negativeResultsCount}</span>
          </div>
          <div>
            <span className="text-slate-400">{vi ? 'Quan sát:' : 'Observations:'} </span>
            <span>{observationsCount}</span>
          </div>
        </div>
      </div>

      {model.goal && (
        <div className="text-sm text-slate-300 break-words">
          <span className="text-slate-400 font-medium">{vi ? 'Mục tiêu:' : 'Goal:'} </span>
          <span>{redactSecretString(model.goal)}</span>
        </div>
      )}

      {showFailureBanner && (
        <div
          role="alert"
          className="flex flex-wrap items-center gap-2 rounded-lg border border-rose-800/70 bg-rose-950/60 px-3 py-2 text-xs font-mono text-rose-200"
        >
          {model.state === 'BLOCKED' ? (
            <ShieldAlert className="w-4 h-4 shrink-0 text-rose-400" />
          ) : (
            <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
          )}
          {model.stopReason && (
            <span>
              {vi ? 'Lý do dừng:' : 'Stop reason:'} {redactSecretString(model.stopReason)}
            </span>
          )}
          {model.error && (
            <span>
              {vi ? 'Lỗi:' : 'Error:'} {redactSecretString(model.error)}
            </span>
          )}
        </div>
      )}
    </section>
  );
};
