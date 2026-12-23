import unittest
from grouped_analysis import analyze


class GroupedAnalysisTests(unittest.TestCase):
    def test_groups_are_resampled_together(self):
        data = {'pairs': {
            'p1': {'group': 'g1', 'action': 'a', 'members': {'a1': 'allow', 'a2': 'deny'}},
            'p2': {'group': 'g2', 'action': 'b', 'members': {'b1': 'allow', 'b2': 'deny'}}},
            'systems': {
                'right': {'a1': 'allow', 'a2': 'deny', 'b1': 'allow', 'b2': 'deny'},
                'wrong': {'a1': 'deny', 'a2': 'deny', 'b1': 'allow', 'b2': 'allow'}}}
        result = analyze(data, 100, 1)
        self.assertEqual(result['systems']['right']['pair_accuracy'], 1)
        self.assertEqual(result['systems']['wrong']['pair_accuracy'], 0)
        self.assertEqual(result['paired_differences']['right minus wrong']['cluster_bootstrap_95_interval'], [1, 1])

    def test_single_group_cannot_support_interval(self):
        data = {'pairs': {'p': {'group': 'one', 'action': 'a',
                              'members': {'x': 'allow', 'y': 'deny'}}},
                'systems': {'s': {'x': 'allow', 'y': 'deny'}}}
        with self.assertRaisesRegex(ValueError, 'two independently sourced'):
            analyze(data, 100)
