"""Compare normalized cryptographic observations with scoped reference records."""

import argparse
import json
from pathlib import Path

LAYERS = {"inventory", "configuration", "capability", "validated", "deployment", None}
STATUSES = {
    "completed", "partial", "denied", "not_tested",
    "unsupported", "error", "unknown", "not_applicable",
}


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def index_rows(rows, source):
    records = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"key", "label", "layer"}:
            raise ValueError(f"{source} record needs key, label, and layer")
        key, label, layer = row["key"], row["label"], row["layer"]
        if not isinstance(key, str) or not key.strip():
            raise ValueError(f"{source} record key must be a nonempty string")
        if label is not None and (not isinstance(label, str) or not label.strip()):
            raise ValueError(f"{source} record {key} has an invalid label")
        if layer is not None and (not isinstance(layer, str) or layer not in LAYERS):
            raise ValueError(f"{source} record {key} has an invalid evidence layer")
        if key in records and records[key] != row:
            raise ValueError(f"conflicting {source} records for {key}")
        records[key] = row
    return records


def unique_keys(values, field):
    if isinstance(values, (str, dict)):
        raise ValueError(f"{field} must be a collection of keys")
    if any(not isinstance(value, str) or not value.strip() for value in values):
        raise ValueError(f"{field} contains an invalid key")
    if len(set(values)) != len(values):
        raise ValueError(f"{field} contains a duplicate key")
    return set(values)


def evaluate(reference, observed, checks, planned_checks, known_negatives=None, *, inapplicable_checks=()):
    """Evaluate discovered identities, matching labels, evidence layers and scoped check completion."""
    reference = index_rows(reference, "reference")
    observed = index_rows(observed, "observed")
    matched = reference.keys() & observed.keys()
    fp = len(observed.keys() - reference.keys())
    fn = len(reference.keys() - observed.keys())
    tp = len(matched)

    classification = dict.fromkeys(("correct", "wrong", "abstained", "unresolved_reference"), 0)
    for key in matched:
        expected_label = reference[key]["label"]
        actual_label = observed[key]["label"]
        if expected_label is None:
            classification["unresolved_reference"] += 1
        elif actual_label is None:
            classification["abstained"] += 1
        elif expected_label == actual_label:
            classification["correct"] += 1
        else:
            classification["wrong"] += 1

    agreed_layers = sum(reference[key]["layer"] == observed[key]["layer"] for key in matched)
    overclaims = sorted(
        key for key, value in observed.items()
        if value["layer"] == "deployment"
        and (key not in reference or reference[key]["layer"] != "deployment")
    )

    planned = unique_keys(planned_checks, "planned_checks")
    inapplicable = unique_keys(inapplicable_checks, "inapplicable_checks")
    if not inapplicable <= planned:
        raise ValueError("inapplicable checks must be planned")
    if set(checks) - planned:
        raise ValueError("unplanned check in observed outcomes")
    if any(not isinstance(status, str) or status not in STATUSES for status in checks.values()):
        raise ValueError("unrecognized check status")
    outcomes = {key: checks.get(key, "missing") for key in sorted(planned)}
    eligible = planned - inapplicable
    completed = sum(outcomes[key] == "completed" for key in eligible)

    negative_universe = fpr = None
    if known_negatives is not None:
        negatives = unique_keys(known_negatives, "known_negatives")
        if negatives & reference.keys():
            raise ValueError("negative universe overlaps reference positives")
        known_fp = len(negatives & observed.keys())
        negative_universe = {"tn": len(negatives) - known_fp, "fp": known_fp}
        fpr = ratio(known_fp, len(negatives))

    return {
        "identity": {"tp": tp, "fp": fp, "fn": fn},
        "classification": classification,
        "evidence": {
            "agreed": agreed_layers,
            "mismatched": tp - agreed_layers,
            "deployment_overclaims": overclaims,
        },
        "checks": {"eligible": len(eligible), "completed": completed, "outcomes": outcomes},
        "negative_universe": negative_universe,
        "metrics": {
            "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, tp + fn),
            "classification_accuracy": ratio(
                classification["correct"], tp - classification["unresolved_reference"]
            ),
            "false_negative_rate": ratio(fn, tp + fn),
            "false_positive_rate": fpr,
            "coverage": ratio(completed, len(eligible)),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", type=Path, help="JSON object of normalized evaluator inputs")
    args = parser.parse_args()
    try:
        inputs = json.loads(args.scenario.read_text(encoding="utf-8"))
        result = evaluate(**inputs)
    except (OSError, ValueError, TypeError, AttributeError) as error:
        parser.exit(2, f"Invalid evaluation input: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
