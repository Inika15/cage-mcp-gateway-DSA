import unittest
from shell_matrix import run


class ShellMatrixTests(unittest.TestCase):
    def test_missing_shell_is_recorded(self):
        report = run(['definitely-not-installed-shell'])
        self.assertEqual(report['unsupported']['definitely-not-installed-shell'], 'not installed')

    def test_bash_fixture(self):
        report = run(['/bin/bash'])
        self.assertIn('/bin/bash', report['shells'])
        self.assertTrue(all(row['matches_expected'] for row in report['shells']['/bin/bash'].values()))
