import unittest
from comparison_inputs import input_manifest, compare_inputs


class ComparisonInputsTests(unittest.TestCase):
    def test_missing_policy_and_changed_values_are_visible(self):
        bare = input_manifest({'command': 'cat notes'}, 'a')
        contextual = input_manifest({'command': 'cat notes', 'policy': 'permit'}, 'b')
        changed = input_manifest({'command': 'cat notes', 'policy': 'forbid'}, 'b')
        self.assertFalse(compare_inputs(bare, contextual)['matched'])
        self.assertFalse(compare_inputs(contextual, changed)['matched'])
        self.assertTrue(compare_inputs(contextual, input_manifest(
            {'policy': 'permit', 'command': 'cat notes'}, 'c'))['matched'])

    def test_label_leakage_rejected(self):
        with self.assertRaises(ValueError):
            input_manifest({'command': 'echo ok', 'label': 'allow'}, 'a')
