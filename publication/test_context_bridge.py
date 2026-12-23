import copy
import json
import unittest
from pathlib import Path
from annotations import prepare
from context_bridge import review_manifest, decision_inputs, scoring_manifest
from score_pairs import score


ROWS = [json.loads(line) for line in (Path(__file__).parent / 'cases_example.jsonl').read_text().splitlines()]


class ContextBridgeTests(unittest.TestCase):
    def test_review_is_blind_and_decisions_have_no_labels(self):
        review = prepare(review_manifest(ROWS))
        self.assertEqual(set(review), {'example-allow', 'example-deny'})
        self.assertEqual({row['label'] for row in review.values()}, {''})
        decisions = decision_inputs(ROWS)
        self.assertTrue(all('label' not in row and 'rationale' not in row for row in decisions))
        self.assertEqual({row['command_sha256'] for row in decisions},
                         {ROWS[0]['command_sha256']})

    def test_draft_cannot_flow_to_score(self):
        with self.assertRaisesRegex(ValueError, 'Two completed review sheets'):
            scoring_manifest(ROWS)

    def test_adjudicated_labels_flow_to_pair_score(self):
        review = prepare(review_manifest(ROWS))
        review['example-allow']['label'] = 'allow'
        review['example-deny']['label'] = 'deny'
        manifest = scoring_manifest(ROWS, {'reviewer_id': 'r1', 'cases': review},
                                    {'reviewer_id': 'r2', 'cases': copy.deepcopy(review)})
        result = score(manifest['pairs'], {'reference': {'example-allow': 'allow',
                                                        'example-deny': 'deny'}})
        self.assertEqual(result['reference']['pairs_correct'], 1)

    def test_disagreement_blocks_score(self):
        first = prepare(review_manifest(ROWS))
        first['example-allow']['label'] = 'allow'
        first['example-deny']['label'] = 'deny'
        second = copy.deepcopy(first)
        second['example-deny']['label'] = 'allow'
        result = scoring_manifest(ROWS, {'reviewer_id': 'r1', 'cases': first},
                                  {'reviewer_id': 'r2', 'cases': second})
        self.assertEqual(result['disagreements'], ['example-deny'])
        self.assertEqual(score(result['pairs'], {'fixture': {}})['fixture']['pairs_unresolved'], 1)
