import hashlib
import json
import unittest
from pathlib import Path
from study_records import validate_result


class StudyRecordTests(unittest.TestCase):
    def test_corrupted_and_incomplete_results_rejected(self):
        contract = json.loads(Path(__file__).with_name('study_contract.json').read_text())
        case = dict(case_id='c1', task_id='t1', group='g1', command='echo ok',
                    policy={}, environment_id='fixture')
        result = dict(case_id='c1', command_sha256=hashlib.sha256(b'echo ok').hexdigest(),
                      observer_scope='fixture', observation_complete=True, label='allow',
                      guard='fixture', decision='allow', context_supplied=['command'], error=None)
        self.assertTrue(validate_result(case, result, contract))
        for mutation in ({'command_sha256': 'wrong'}, {'observation_complete': False},
                         {'decision': 'error'}, {'context_supplied': None}):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                validate_result(case, {**result, **mutation}, contract)
        with self.assertRaises(ValueError):
            validate_result({**case, 'split': 'final'}, result, contract)
