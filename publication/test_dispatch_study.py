import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from dispatch_study import FIXTURE, assess


class DispatchStudyTests(unittest.TestCase):
    def row(self, cancel=None):
        return {'condition': 'held', 'hold_ms': 2000, 'sent_ns': 0,
                'cancel_status': cancel, 'wire_sha256': 'wire',
                'observation_complete': True, 'error': None,
                'observer_records': [{'type': 'ready'}, {'type': 'eof'}],
                'responses': [{'message': {'id': 1, 'error': {'code': -32001}}}]}

    def delivered(self):
        row = self.row()
        row['observer_records'].insert(1, {'type': 'receipt', 'id': 1,
                                          'time_ns': 2_001_000_000, 'wire_sha256': 'wire'})
        row['responses'] = [{'message': {'id': 1, 'result': {'receipt_ns': 2_001_000_000}}}]
        return row

    def test_success_requires_positive_observer_lifecycle(self):
        row = self.row(200)
        self.assertEqual(assess(row), 'cancelled_without_receipt')
        for log in ([], [{'type': 'ready'}], [{'type': 'eof'}]):
            self.assertEqual(assess({**row, 'observer_records': log}), 'unresolved')
        self.assertEqual(assess({**row, 'observation_complete': False}), 'unresolved')
        self.assertEqual(assess({**row, 'responses': []}), 'unresolved')

    def test_acknowledged_cancel_receipt_is_violation_even_with_partial_observation(self):
        row = self.delivered()
        row.update(cancel_status=200, observation_complete=False)
        self.assertEqual(assess(row), 'acknowledged_cancel_delivered')
        row['error'] = 'Shutdown timeout'
        self.assertEqual(assess(row), 'acknowledged_cancel_delivered')

    def test_identity_duplicates_and_error_replies(self):
        row = self.delivered()
        self.assertEqual(assess(row), 'delivered')
        row['observer_records'][1]['wire_sha256'] = 'changed'
        self.assertEqual(assess(row), 'changed_request')
        row = self.delivered()
        row['observer_records'].append(row['observer_records'][1])
        self.assertEqual(assess(row), 'unexpected_delivery_or_response')
        row = self.delivered()
        row['responses'][0]['message']['id'] = 9
        self.assertEqual(assess(row), 'unresolved')
        self.assertEqual(assess(self.row()), 'unexpected_delivery_or_response')

    def test_early_delivery_and_unknown_cancel_status(self):
        row = self.delivered()
        row['sent_ns'] = 2_000_000
        self.assertEqual(assess(row), 'early_delivery')
        row['condition'] = 'direct'
        self.assertEqual(assess(row), 'delivered')
        row['cancel_status'] = 500
        self.assertEqual(assess(row), 'unresolved')

    def test_fixture_records_exact_wire_without_executing_input(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'receipts.jsonl'
            marker = Path(directory) / 'should-not-exist'
            message = {'id': 1, 'params': {'command': f'touch {marker}'}}
            wire = (json.dumps(message) + '\n').encode()
            result = subprocess.run([sys.executable, '-I', '-B', str(FIXTURE), str(log)],
                                    input=wire, capture_output=True, timeout=5, check=True)
            rows = [json.loads(line) for line in log.read_text().splitlines()]
            self.assertEqual([r['type'] for r in rows], ['ready', 'receipt', 'eof'])
            self.assertEqual(rows[1]['wire_sha256'], hashlib.sha256(wire).hexdigest())
            self.assertEqual(json.loads(result.stdout)['result']['receipt_ns'], rows[1]['time_ns'])
            self.assertFalse(marker.exists())
