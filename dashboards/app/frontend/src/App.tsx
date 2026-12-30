import { lazy, Suspense } from 'react';

// Submission build: the Workbench is the only application entry.
// The former default Evidence Review page and the legacy Control Center
// dashboards were removed from this copy.
const LegacyApp = lazy(() => import('./LegacyApp'));

export const App = () => (
  <Suspense fallback={<main role="status">Đang tải không gian làm việc…</main>}>
    <LegacyApp />
  </Suspense>
);
export default App;
