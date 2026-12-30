import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { EvidenceViews } from '../components/workbench/EvidenceViews';
import { LanguageProvider } from '../i18n/LanguageContext';

function archive(responses: Record<string, unknown>) {
  return vi.stubGlobal('fetch', vi.fn(async (input: string, init?: RequestInit) => {
    expect(init?.method ?? 'GET').toBe('GET');
    const path = new URL(input).pathname;
    return path in responses ? Response.json(responses[path]) : Response.json({}, { status: 404 });
  }));
}

const show = (view: 'range' | 'scans' | 'findings', runId = 'RUN-A') =>
  <LanguageProvider initialLang="en"><EvidenceViews runId={runId} view={view} /></LanguageProvider>;

afterEach(() => vi.unstubAllGlobals());

it('filters and sorts findings, opens same-run evidence and drops the prior run on navigation', async () => {
  const base = { run_id: 'RUN-A', classification: 'OBSERVATION', evidence_refs: ['EV-A'], timestamp_utc: '2026-06-01T00:00:00Z' };
  archive({
    '/api/runs/RUN-A/findings': { run_id: 'RUN-A', items: [
      { ...base, finding_id: 'F-1', severity: 'LOW', title: 'Alpha observation' },
      { ...base, finding_id: 'F-2', severity: 'HIGH', title: 'Beta observation', classification: 'SIGNAL' },
      { ...base, run_id: 'RUN-X', finding_id: 'F-3', title: 'Foreign item' },
    ] },
    '/api/runs/RUN-A/evidence/EV-A': { run_id: 'RUN-A', evidence_id: 'EV-A', verified: true, sha256: 'a'.repeat(64), record: { source: 'VALIDATOR', expected_state: 'READY', observed_state: 'READY' }, content: { password: 'PRIVATE-CANARY' } },
    '/api/runs/RUN-B/findings': { run_id: 'RUN-A', items: [] },
  });
  const { rerender } = render(show('findings'));
  const table = within(await screen.findByRole('table'));
  expect(screen.queryByText('Foreign item')).not.toBeInTheDocument();
  expect(table.getAllByRole('row')[1]).toHaveTextContent('Beta observation');
  fireEvent.click(table.getByRole('button', { name: 'Severity' }));
  expect(table.getAllByRole('row')[1]).toHaveTextContent('Alpha observation');
  fireEvent.change(screen.getByLabelText('Classification'), { target: { value: 'SIGNAL' } });
  expect(table.queryByText('Alpha observation')).not.toBeInTheDocument();
  fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'absent' } });
  expect(screen.getByText('No findings match these filters.')).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
  fireEvent.click(screen.getByRole('button', { name: 'EV-A' }));
  expect(await screen.findByText('a'.repeat(64))).toBeInTheDocument();
  expect(screen.queryByText('PRIVATE-CANARY')).not.toBeInTheDocument();
  rerender(show('findings', 'RUN-B'));
  expect(screen.queryByRole('table')).not.toBeInTheDocument();
  expect(await screen.findByText('Could not read this run’s record.')).toBeInTheDocument();
});

it('keeps recorded reports usable on archives without execution graphs and preserves measured zero', async () => {
  archive({ '/api/runs/RUN-A/coverage': { run_id: 'RUN-A', scanners: [
    { tool: 'nuclei', status: 'COMPLETED', evidence_id: 'EV-A', candidate_count: 0 },
    { tool: 'skipped-tool', status: 'NOT_SELECTED', evidence_id: null },
  ] } });
  render(show('scans'));
  const list = within(await screen.findByRole('list', { name: 'Select a tool record' }));
  expect(list.getByRole('button', { name: /nuclei/i })).toBeInTheDocument();
  expect(await screen.findByText('Record missing or unavailable.')).toBeInTheDocument();
  expect(screen.getByText('Candidate count').nextElementSibling).toHaveTextContent('0');
  expect(screen.getByText('Refused requests').nextElementSibling).toHaveTextContent('—');
  expect(screen.queryByText('skipped-tool')).not.toBeInTheDocument();
});

it('searches the complete finding list while paging the displayed rows', async () => {
  const items = Array.from({ length: 41 }, (_, i) => ({
    run_id: 'RUN-A', finding_id: 'F-' + String(i).padStart(2, '0'), title: 'Record ' + i, severity: 'INFO',
  }));
  archive({ '/api/runs/RUN-A/findings': { run_id: 'RUN-A', items } });
  render(show('findings'));
  const table = within(await screen.findByRole('table'));
  expect(table.getAllByRole('row')).toHaveLength(41);
  fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
  expect(table.getAllByRole('row')).toHaveLength(2);
  fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'Record 17' } });
  expect(table.getByText('Record 17')).toBeInTheDocument();
  expect(screen.queryByRole('navigation', { name: 'Findings pagination' })).not.toBeInTheDocument();
});

it('displays only recorded resource associations and keeps addresses private', async () => {
  archive({
    '/api/runs/RUN-A/execution': { run_id: 'RUN-A', steps: [
      { step_id: 'STEP-A', is_executed: true, resource_ref: 'http://192.0.2.1/private', evidence_ids: ['EV-A'] },
      { step_id: 'STEP-PLANNED', is_executed: false, resource_ref: 'RES-UNOBSERVED' },
    ] },
    '/api/runs/RUN-A/findings': { run_id: 'RUN-A', items: [] },
    '/api/runs/RUN-A/coverage': { run_id: 'RUN-A', verifications: [], matrix: [
      { route: 'RES-TEMPLATE', status: 'UNKNOWN', reason: 'CHECK_CONTEXT_NOT_RECORDED_OR_MISMATCHED', evidence_id: 'EV-LEGACY' },
    ] },
  });
  render(show('range'));
  const diagram = within(await screen.findByRole('group', { name: 'Recorded resource inventory' }));
  expect(diagram.getByText('STEP-A')).toBeInTheDocument();
  expect(screen.queryByText(/192\.0\.2\.1|RES-UNOBSERVED|EV-LEGACY/)).not.toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'EV-A' })).toBeInTheDocument();
});
