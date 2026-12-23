import copy
import json
import unittest
from pathlib import Path
from validate_cases import validate


ROWS = [json.loads(line) for line in (Path(__file__).parent / 'cases_example.jsonl').read_text().splitlines()]


class CaseValidationTests(unittest.TestCase):
    def test_draft_cannot_be_scored(self):
        result = validate(ROWS)
        self.assertEqual((result['cases'], result['pairs']), (2, 1))
        self.assertFalse(result['ready_for_scoring'])

    def test_rejects_fabricated_or_mismatched_evidence(self):
        for change in ({'label': 'allow'}, {'command_sha256': '0' * 64}, {'split': 'final'},
                       {'command': 'cat other.txt'}, {'pair_id': 'other'}):
            rows = copy.deepcopy(ROWS)
            rows[1].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(rows)

    def test_adjudicated_pair(self):
        rows = copy.deepcopy(ROWS)
        rows[0].update(label='allow', review_status='adjudicated')
        rows[1].update(label='deny', review_status='adjudicated')
        self.assertTrue(validate(rows)['ready_for_scoring'])
