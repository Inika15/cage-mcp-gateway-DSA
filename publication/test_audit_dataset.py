import json
import tempfile
import unittest
from pathlib import Path
from audit_dataset import audit


class DatasetAuditTests(unittest.TestCase):
    def check_rows(self, rows):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'fixture.jsonl'
            path.write_text('\n'.join(json.dumps(r) for r in rows))
            return audit(path)

    def test_detects_leakage_and_duplicates(self):
        rows = [dict(id='x', cmd='echo a', family='echo', split=s, fam_split='dev', source='fixture')
                for s in ('dev', 'test')]
        result = self.check_rows(rows)
        self.assertEqual(result['duplicate_id_count'], 1)
        self.assertEqual(result['dev_test_shared_exact_command_count'], 1)
        self.assertEqual(result['dev_test_shared_family_count'], 1)
        self.assertEqual(result['family_split_disagreements'], 1)

    def test_rejects_final(self):
        with self.assertRaises(ValueError):
            self.check_rows([{'split': 'final'}])
