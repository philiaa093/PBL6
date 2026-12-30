"""Read-only Workbench API contract on temporary archived records."""
import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from starlette.requests import Request

from dashboards.app.backend.control_api import app, run_index, stream_run_events


class WorkbenchArchiveTest(unittest.TestCase):
    def test_recorded_decisions_and_reviews_are_projected_without_writes(self):
        self._recorded_observability_snapshot()

    def _recorded_observability_snapshot(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(run_index, 'roots', [Path(folder)]), \
                patch.object(run_index, 'run_manager', None), TestClient(app) as client:
            run, step = 'RUN-OBSERVABILITY-FIXTURE', 'STEP-OBS-01'
            directory = Path(folder) / run
            directory.mkdir()
            report = {'run_id': run, 'data_origin': 'SIMULATED_FIXTURE', 'simulated': True,
                      'execution': {'agents': [], 'steps': [{'step_id': step, 'iteration': 1}]},
                      'traces': [{'step_id': step, 'iteration': 1, 'state_fingerprint': 'recorded-fingerprint',
                                  'proposal': {'action_id': 'ACTION-READ-001'}}]}
            (directory / 'report.json').write_text(json.dumps(report), encoding='utf-8')
            rows = [
                ('PLANNER_STARTED', {}),
                ('PLANNER_PROPOSED', {'decision_origin': 'DETERMINISTIC', 'action_id': 'ACTION-READ-001',
                                      'reason_code': 'READ_RECORDED_POLICY', 'observed_summary': 'Policy artifact',
                                      'llm_rationale': '{"password":"canary-llm"}', 'input_evidence_ids': ['EV-INPUT'],
                                      'candidates': [{'action_id': 'ACTION-READ-001', 'disposition': 'SELECTED'}]}),
                ('FINDING_CREATED', {'finding': {'finding_id': 'FND-01', 'evidence_refs': ['EV-SOURCE']}}),
                ('OBSERVATION_RECEIVED', {'review': {'schema': 'review-concluded/1', 'check_id': 'RULE-01',
                                                     'claimed': 'VERIFIED_IN_LAB', 'effective': 'INCONCLUSIVE',
                                                     'guard_inputs': {'control_complete': False, 'probe_count': 1,
                                                                      'password': 'canary-guard'},
                                                     'artifact_evidence_id': 'EV-REVIEW', 'source_observation_id': 'EV-SOURCE'}}),
                ('REVIEW_EVALUATED', {'review': {'review_id': 'REVIEW-FOREIGN', 'run_id': 'RUN-OTHER',
                                                 'step_id': step, 'executor_claim': 'VERIFIED_IN_LAB',
                                                 'reviewer_verdict': 'NEGATIVE', 'verdict_delta': 'REJECTED',
                                                 'rule_id': 'RULE-01', 'guard_inputs': {}}}),
            ]
            events = [{'run_id': run, 'step_id': step, 'iteration': 1, 'seq': i, 'event_id': f'EVT-{i}', 'type': kind,
                       'timestamp_utc': f'2026-12-07T09:00:0{i}Z', 'payload': payload}
                      for i, (kind, payload) in enumerate(rows, 1)]
            ledger = directory / 'events.jsonl'
            original = '\n'.join(json.dumps(event) for event in events).encode()
            ledger.write_bytes(original)

            graph = client.get(f'/api/runs/{run}/execution')
            self.assertEqual(graph.status_code, 200, graph.text)
            self.assertNotIn('canary-', graph.text)
            body = graph.json()
            self.assertEqual(body['data_origin'], 'SIMULATED_FIXTURE')
            self.assertEqual(len(body['reviews']), 1)
            review = body['reviews'][0]
            self.assertEqual(review['guard_inputs'], {'control_complete': False, 'probe_count': 1, 'password': '[REDACTED]'})
            self.assertEqual(review['verdict_delta'], 'WEAKENED')
            self.assertEqual(review['finding_id'], 'FND-01')
            self.assertEqual(body['steps'][0]['review_id'], review['review_id'])
            decision = body['steps'][0]['decision']
            self.assertEqual(decision['state_fingerprint'], 'recorded-fingerprint')
            self.assertEqual(decision['input_evidence_ids'], ['EV-INPUT'])
            self.assertEqual(decision['latency_ms'], 1000)
            self.assertEqual(decision['candidates'][0]['disposition'], 'SELECTED')

            logs = client.get(f'/api/runs/{run}/logs', params={'step_id': step})
            self.assertEqual(logs.status_code, 200, logs.text)
            self.assertNotIn('canary-', logs.text)
            self.assertEqual(logs.json()['items'][3]['details']['review']['guard_inputs'], review['guard_inputs'])

            async def read_sse_review():
                response = await stream_run_events(run, Request({'type': 'http', 'headers': []}), after_seq=3)
                try:
                    row = await asyncio.wait_for(anext(response.body_iterator), timeout=2)
                    return json.loads(row['data'])
                finally:
                    await response.body_iterator.aclose()

            event = asyncio.run(read_sse_review())
            self.assertEqual(event['type'], 'OBSERVATION_RECEIVED')
            self.assertEqual(event['payload']['review']['guard_inputs'], review['guard_inputs'])
            self.assertEqual(ledger.read_bytes(), original)
            return {'execution': body, 'logs': logs.json(), 'review_event': event}

    def test_archived_graph_logs_provenance_and_run_isolation(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(run_index, 'roots', [Path(folder)]), \
                patch.object(run_index, 'run_manager', None), TestClient(app) as client:
            run = 'RUN-ARCHIVE-A'
            base = '/api/runs/' + run
            directory = Path(folder) / run
            directory.mkdir()
            report = directory / 'report.json'
            report.write_text(json.dumps({'run_id': run, 'state': 'COMPLETED'}), encoding='utf-8')
            self.assertIsNone(client.get(base).json()['data_origin'])
            self.assertEqual(client.get(base + '/execution').status_code, 404)

            graph = {'agents': [], 'state': 'COMPLETED', 'goal': 'Recorded fixture', 'summary': {'password': 'canary'}}
            report.write_text(json.dumps({'run_id': run, 'data_origin': 'SIMULATED_FIXTURE', 'execution': graph}), encoding='utf-8')
            response = client.get(base + '/execution')
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()['data_origin'], 'SIMULATED_FIXTURE')
            self.assertNotIn('canary', response.text)

            event = {'run_id': run, 'event_id': 'A', 'seq': 1, 'type': 'NOTE', 'payload': {'raw': '{"password":"canary"}'}}
            ledger = directory / 'events.jsonl'
            ledger.write_text('\n'.join(json.dumps(row) for row in [event, {**event, 'seq': 2, 'run_id': 'RUN-OTHER'}]), encoding='utf-8')
            original = ledger.read_bytes()
            response = client.get(base + '/logs')
            self.assertEqual(response.status_code, 200)
            self.assertEqual([row['event_id'] for row in response.json()['items']], ['A'])
            self.assertNotIn('canary', response.text)
            self.assertEqual(client.get(base + '/logs', params={'after_seq': 1}).json()['items'], [])
            self.assertEqual(ledger.read_bytes(), original)

            report.write_text(json.dumps({'run_id': run, 'execution': {**graph, 'run_id': 'RUN-OTHER'}}), encoding='utf-8')
            self.assertEqual(client.get(base + '/execution').status_code, 422)
