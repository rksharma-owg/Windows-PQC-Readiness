"""Summarize the closed-set Windows certificate runs without pooling them as independent fixtures."""
from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def summarize(path):
    recorded = json.loads(path.read_text(encoding="utf-8-sig"))
    if recorded["schema"] != 1 or len(recorded["runs"]) != 3:
        raise ValueError(f"{path}: expected three schema-1 runs")
    runs = recorded["runs"]
    reference = {row["id"]: row["expected"] for row in runs[0]["observations"]}
    if len(reference) != 8 or sum(reference.values()) != 4:
        raise ValueError(f"{path}: expected four declared positives and four negatives")
    tp = fp = fn = tn = correct = 0
    results = []
    for run in runs:
        observations = run["observations"]
        if len(observations) != len(reference) or {row["id"]: row["expected"] for row in observations} != reference:
            raise ValueError(f"{path}: changed target universe")
        for row in observations:
            expected, observed = row["expected"], row["observed"]
            tp += expected and observed
            fp += not expected and observed
            fn += expected and not observed
            tn += not expected and not observed
            correct += expected and observed and row["classificationCorrect"] is True
        results.append({row["id"]: (row["observed"], row["keyOid"], row["signatureOid"],
                                     row["classificationCorrect"]) for row in observations})
    times = [run["collectorMs"] for run in runs]
    return {
        "platform": path.parent.name.removeprefix("certificate-discovery-"),
        "environment": {k: recorded[k] for k in (
            "os", "osBuild", "osArchitecture", "processArchitecture", "powerShell", "runtime", "isAdministrator")},
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "correct_classification": correct},
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "false_negative_rate": ratio(fn, fn + tp),
        "classification_accuracy_given_match": ratio(correct, tp),
        "fixture_comparison_coverage": ratio(sum(run["fixtureComparisonCompleted"] for run in runs), len(runs)),
        "bounded_certificate_inventory_complete_runs": sum(
            run["boundedCertificateInventoryComplete"] is True for run in runs),
        "repeatable_normalized_observations": all(result == results[0] for result in results),
        "collector_ms_in_order": times,
        "median_collector_ms": statistics.median(times),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact_root", type=Path)
    args = parser.parse_args()
    entries = sorted(args.artifact_root.glob("certificate-discovery-*/result.json"))
    if not entries:
        parser.error("no result artifacts found")
    print(json.dumps([summarize(path) for path in entries], indent=2))
