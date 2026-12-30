import { ShieldAlert } from 'lucide-react';
import { useLanguage } from '../../i18n/LanguageContext';
import { redactSecretString } from '../../utils/redactSecrets';

export function SafetyRefusalState({ reason }: { reason?: string | null }) {
  const { lang } = useLanguage();
  return <div role="status" className="rounded border border-amber-700 p-3 space-y-1 text-xs text-amber-400">
    <strong className="flex gap-2 items-center"><ShieldAlert size={16} aria-hidden="true" />Executor: NOT CALLED</strong>
    <p>{lang === 'vi' ? 'Cổng an toàn đã chặn bước này. Không gửi yêu cầu mạng.' : 'Safety gate blocked this step. Zero network dispatch.'}</p>
    {reason && <p className="break-words">{redactSecretString(reason)}</p>}
  </div>;
}
