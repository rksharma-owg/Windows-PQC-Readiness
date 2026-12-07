import unittest

from evaluate import evaluate
from scenarios import iter_scenarios, verify_scenarios


def row(key, label="RSA", layer="inventory"):
    return {"key": key, "label": label, "layer": layer}


class EvaluatorTests(unittest.TestCase):
    def test_identity_is_independent_of_label_and_layer(self):
        result = evaluate(
            [row("inventory/a"), row("inventory/b")],
            [row("inventory/a", "ECC", "configuration"), row("inventory/unexpected")],
            {"inventory": "completed"},
            {"inventory"},
            {"inventory/unexpected", "inventory/other"},
        )
        self.assertEqual(result["identity"], {"tp": 1, "fp": 1, "fn": 1})
        self.assertEqual(result["metrics"], {
            "precision": .5, "recall": .5, "classification_accuracy": 0.0,
            "false_negative_rate": .5, "false_positive_rate": .5, "coverage": 1.0,
        })
        self.assertEqual(result["classification"], {
            "correct": 0, "wrong": 1, "abstained": 0, "unresolved_reference": 0,
        })
        self.assertEqual(result["evidence"], {
            "agreed": 0, "mismatched": 1, "deployment_overclaims": [],
        })

    def test_partial_and_abstaining_inventory(self):
        result = evaluate(
            [row("a"), row("b", None, None)],
            [row("a", None, None), row("b")],
            {"one": "partial", "two": "not_applicable"},
            {"one", "two", "three"}, inapplicable_checks={"two"},
        )
        self.assertEqual(result["classification"], {
            "correct": 0, "wrong": 0, "abstained": 1, "unresolved_reference": 1,
        })
        self.assertEqual(result["metrics"]["classification_accuracy"], 0.0)
        self.assertEqual(result["metrics"]["coverage"], 0.0)
        self.assertEqual(result["checks"], {
            "eligible": 2, "completed": 0,
            "outcomes": {"one": "partial", "three": "missing", "two": "not_applicable"},
        })
        self.assertIsNone(result["metrics"]["false_positive_rate"])

    def test_duplicate_records_and_order(self):
        canonical = evaluate([row("a")], [row("a")], {}, set())
        self.assertEqual(canonical, evaluate([row("a")] * 2, [row("a")] * 3, {}, set()))
        contradictory = [row("a"), row("a", "ECC")]
        for observed in (contradictory, list(reversed(contradictory))):
            with self.assertRaisesRegex(ValueError, "conflicting observed records for a"):
                evaluate([row("a")], observed, {}, set())

    def test_unmeasured_negatives_do_not_enter_false_positive_rate(self):
        result = evaluate([row("a")], [row("a"), row("unknown-sign")], {}, set(), {"b"})
        self.assertEqual(result["identity"]["fp"], 1)
        self.assertEqual(result["metrics"]["false_positive_rate"], 0.0)
        self.assertEqual(result["negative_universe"], {"tn": 1, "fp": 0})

    def test_missing_reference_and_unsupported_check(self):
        result = evaluate([], [], {"probe": "unsupported"}, {"probe"})
        self.assertIsNone(result["metrics"]["recall"])
        self.assertIsNone(result["metrics"]["classification_accuracy"])
        self.assertEqual(result["metrics"]["coverage"], 0.0)

    def test_explicit_deployment_evidence_is_required(self):
        result = evaluate(
            [row("experiment/a", layer="validated")],
            [row("experiment/a", layer="deployment"), row("anything/b", layer="deployment")],
            {}, set(),
        )
        self.assertEqual(result["evidence"]["deployment_overclaims"], ["anything/b", "experiment/a"])

    def test_reference_cannot_call_same_identity_positive_and_negative(self):
        with self.assertRaisesRegex(ValueError, "negative universe overlaps"):
            evaluate([row("a")], [], {}, set(), {"a"})

    def test_undeclared_check_does_not_silently_raise_coverage(self):
        with self.assertRaisesRegex(ValueError, "unplanned check"):
            evaluate([], [], {"extra": "completed"}, set())

    def test_reported_inapplicability_does_not_change_plan(self):
        result = evaluate([], [], {"probe": "not_applicable"}, {"probe"})
        self.assertEqual(result["checks"]["eligible"], 1)
        self.assertEqual(result["metrics"]["coverage"], 0.0)

    def test_all_fixture_oracles_and_repeatability(self):
        scenarios = list(iter_scenarios())
        self.assertEqual(len(scenarios), 100)
        self.assertEqual(len({case["id"] for case in scenarios}), 100)
        first = verify_scenarios(scenarios)
        self.assertEqual(first["passed"], 100)
        self.assertEqual(first, verify_scenarios(scenarios))


if __name__ == "__main__":
    unittest.main()
