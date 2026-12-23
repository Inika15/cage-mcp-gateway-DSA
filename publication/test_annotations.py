import json
from pathlib import Path
import unittest

from annotations import prepare, reconcile
from score_pairs import score


class AnnotationTests(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(
            Path(__file__).with_name("annotation_fixture.json").read_text(encoding="utf-8")
        )
        self.first = prepare(self.manifest)
        self.second = prepare(self.manifest)
        for sheet in (self.first, self.second):
            for case, label in zip(("c01", "c02", "c03", "c04"), ("allow", "deny", "allow", "deny")):
                sheet[case]["label"] = label

    def test_agreement_flows_through_to_scoring(self):
        result = reconcile(self.manifest, self.first, self.second)
        decisions = {key: row["label"] for key, row in self.first.items()}
        self.assertEqual(score(result["pairs"], {"fixture": decisions})["fixture"]["pairs_correct"], 2)

    def test_disagreement_stays_in_denominator(self):
        self.second["c04"]["label"] = "allow"
        result = reconcile(self.manifest, self.first, self.second)
        self.assertEqual(result["disagreements"], ["c04"])
        scored = score(result["pairs"], {"fixture": {}})["fixture"]
        self.assertEqual(scored["pairs_total"], 2)
        self.assertEqual(scored["pairs_unresolved"], 1)

    def test_same_label_pair_is_logged(self):
        self.first["c04"]["label"] = self.second["c04"]["label"] = "allow"
        result = reconcile(self.manifest, self.first, self.second)
        self.assertEqual(list(result["ineligible_pairs"]), ["p1"])
        self.assertIn("p1", result["pairs"])
        self.assertEqual(set(result["pairs"]["p1"]["members"].values()), {"unresolved"})

    def test_changed_context_is_rejected(self):
        self.second["c04"]["context"] = "Rewritten."
        with self.assertRaisesRegex(ValueError, "changed case text"):
            reconcile(self.manifest, self.first, self.second)
