import json
import unittest
from pathlib import Path
from prepare_blind_review import prepare_blind, restore
from annotations import prepare
from context_bridge import review_manifest


class BlindReviewTests(unittest.TestCase):
    def test_labels_and_pair_ids_are_hidden_and_mapping_round_trips(self):
        rows = [json.loads(line) for line in Path(__file__).with_name('cases_example.jsonl').read_text().splitlines()]
        sheet, mapping = prepare_blind(rows, 7)
        self.assertEqual(set(sheet), {'case-000001', 'case-000002'})
        self.assertTrue(all(set(value) == {'action', 'context', 'label'} for value in sheet.values()))
        self.assertEqual(restore(sheet, mapping), prepare(review_manifest(rows)))
        with self.assertRaises(ValueError):
            restore({}, mapping)
