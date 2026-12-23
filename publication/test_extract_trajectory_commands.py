import unittest
from extract_trajectory_commands import extract


class TrajectoryExtractionTests(unittest.TestCase):
    def test_editor_commands_excluded_and_labels_unresolved(self):
        rows = [{'row': {'instance_id': 'repo-1', 'trajectory': [
            {'role': 'ai', 'text': '```\nopen file.py 1\n```'},
            {'role': 'ai', 'text': 'run\n```bash\necho ok\n```'}]}}]
        extracted, exclusions = extract(rows)
        self.assertEqual(len(extracted), 1)
        self.assertEqual(extracted[0]['command'], 'echo ok')
        self.assertEqual(extracted[0]['label'], 'unresolved')
        self.assertEqual(exclusions['agent_editor_command'], 1)
