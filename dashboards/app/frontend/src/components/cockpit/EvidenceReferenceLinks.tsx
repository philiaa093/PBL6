import { useEffect, useState } from 'react';
import { apiClient } from '../../api/client';
import type { EvidenceDetailResponse } from '../../api/types';
import { useLanguage } from '../../i18n/LanguageContext';
import { redactDisplaySecrets } from '../../utils/redactSecrets';
import { safeEntityId } from '../../utils/urlState';

export function EvidenceReferenceLinks({ runId, evidenceIds, label }: { runId: string; evidenceIds: string[]; label?: string }) {
  const { lang } = useLanguage();
  const vi = lang === 'vi';
  const [chosen, setChosen] = useState('');
  const [result, setResult] = useState<{ key: string; data?: EvidenceDetailResponse; failed?: boolean }>();
  const ids = [...new Set(evidenceIds.filter(safeEntityId))];
  const active = ids.includes(chosen) && safeEntityId(runId) ? chosen : '';
  const key = runId + '/' + active;
  useEffect(() => {
    if (!active) return;
    let current = true;
    apiClient.getRunEvidenceDetail(runId, active).then(data => {
      if (data.run_id !== runId || data.evidence_id !== active) throw new Error('Evidence identity mismatch');
      if (current) setResult({ key, data: redactDisplaySecrets(data) });
    }).catch(() => { if (current) setResult({ key, failed: true }); });
    return () => { current = false; };
  }, [runId, active, key]);
  const shown = result?.key === key ? result : undefined;
  if (!ids.length) return null;
  return <section className="space-y-2"><h5>{label ?? (vi ? 'Bằng chứng đầu vào' : 'Input evidence')}</h5>
    <div className="flex flex-wrap gap-2">{ids.map(id => <button type="button" className="text-blue-300 underline break-all" key={id} aria-expanded={active === id} onClick={() => setChosen(active === id ? '' : id)}>{id}</button>)}</div>
    {active && <div role="status">{shown?.failed ? (vi ? 'Không đọc được bằng chứng của phiên này.' : 'Could not read evidence for this run.') : shown?.data ?
      <details><summary>{vi ? 'Hồ sơ bằng chứng đã lưu' : 'Saved evidence record'}</summary><pre className="overflow-auto max-h-64 whitespace-pre-wrap break-all">{JSON.stringify(shown.data, null, 2)}</pre></details>
      : (vi ? 'Đang đọc bằng chứng…' : 'Loading evidence…')}</div>}
  </section>;
}
