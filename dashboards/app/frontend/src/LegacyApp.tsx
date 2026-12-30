import { lazy, Suspense, useSyncExternalStore } from 'react';
import { LanguageProvider } from './i18n/LanguageContext';

// Submission build: only the Workbench route remains.
// Legacy Control Center (#overview / #runs / #research), the standalone
// Evidence Review page and the URL evidence-review module were removed.
const WorkbenchPage = lazy(() => import('./pages/WorkbenchPage'));

const subscribeHash = (notify: () => void) => {
  window.addEventListener('hashchange', notify);
  return () => window.removeEventListener('hashchange', notify);
};

function WorkbenchRoute() {
  const hash = useSyncExternalStore(subscribeHash, () => window.location.hash);
  const workbenchHash = hash.replace(/^#compare(?=\?|$)/, '#workbench/compare');
  return (
    <Suspense fallback={<main role="status">Đang tải không gian làm việc…</main>}>
      <WorkbenchPage hash={/^#workbench(?:[/?]|$)/.test(workbenchHash) ? workbenchHash : '#workbench/overview'} />
    </Suspense>
  );
}

export default function LegacyApp() {
  return <LanguageProvider><WorkbenchRoute /></LanguageProvider>;
}
