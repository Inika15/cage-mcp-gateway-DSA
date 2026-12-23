import unittest
from case_identity import identity
from check_coverage import check


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.row = dict(id='d1', cmd='echo a', source='fixture', label=0, split='dev')
        self.output = {**identity(self.row), 'source': 'fixture', 'label': 0}

    def test_exact(self):
        self.assertEqual(check([self.row], [self.output])['cases'], 1)

    def test_rejects_bad_coverage(self):
        for outputs in ([], [self.output, self.output], [{'id': 0}],
                        [{**self.output, 'command_sha256': 'wrong'}],
                        [{**self.output, 'label': 1}]):
            with self.subTest(outputs=outputs), self.assertRaises(ValueError):
                check([self.row], outputs)

    def test_rejects_final(self):
        with self.assertRaises(ValueError):
            check([{**self.row, 'split': 'final'}], [])

    def test_argument_boundaries_change_hash(self):
        self.assertNotEqual(identity(self.row)['command_sha256'],
                            identity({**self.row, 'cmd': 'echo "a "'})['command_sha256'])
