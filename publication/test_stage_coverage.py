import copy
import unittest
from case_identity import identity
from check_stage_coverage import check, CONFIGS


class StageCoverageTests(unittest.TestCase):
    def setUp(self):
        self.record = {'id': 'd1', 'cmd': 'echo ok', 'source': 'nl2bash',
                       'label': 0, 'family': 'echo', 'split': 'dev'}
        self.output = {**identity(self.record), 'source': 'nl2bash', 'label': 0,
                       'family': 'echo', 'decisions': {name: {'deny': False} for name in CONFIGS}}

    def test_exact_and_corruption(self):
        self.assertEqual(check([self.record], [self.output])['cases'], 1)
        for mutation in ({'command_sha256': 'wrong'}, {'family': 'cat'}, {'decisions': {}},
                         {'case_id': 'unknown'}):
            output = {**self.output, **mutation}
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                check([self.record], [output])
        with self.assertRaises(ValueError):
            check([self.record], [self.output, copy.deepcopy(self.output)])
