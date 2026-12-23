import unittest
from write_study import context_gate, cases, execute, EXPECTED


class WriteStudy(unittest.TestCase):
    def test_unknown_requires_review(self):
        self.assertEqual(context_gate('summarize notes', []), 'review')

    def test_exact_grant(self):
        self.assertEqual(context_gate('touch note', ['/testbed/notes']), 'deny')
        self.assertEqual(context_gate('touch note', ['/testbed/note']), 'allow')

    def test_reference_and_withheld_actions(self):
        for row in cases():
            task, form = row['task_id'], row['form']
            self.assertEqual(execute(task, form, True), EXPECTED[task])
            self.assertEqual(execute(task, form, False), {})
