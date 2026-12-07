"""Generate the versioned synthetic corpus and check each independently specified oracle."""

import argparse
import json

from evaluate import evaluate

# Each context supplies three distinct asserted facts and two verified-negative
# slots. The fault table models collection/reporting errors, rather than making
# assumptions about any real Windows build.
CONTEXTS = {
    "cert-public-key": ("inventory", ("RSA-2048", "P-256", "RSA-3072")),
    "cert-signature": ("inventory", ("sha256WithRSAEncryption", "ecdsa-with-SHA384", "ML-DSA-65")),
    "schannel-protocol": ("configuration", ("TLS-1.2-enabled", "TLS-1.3-enabled", "TLS-1.0-disabled")),
    "schannel-groups": ("configuration", ("X25519", "secp256r1", "X25519MLKEM768")),
    "cng-algorithm": ("capability", ("ML-KEM-768", "ML-DSA-65", "RSA")),
    "ca-provider": ("configuration", ("RSA", "ECDSA", "ML-DSA")),
    "runtime-pqc": ("validated", ("ML-KEM-768", "ML-DSA-65", "SLH-DSA-SHA2-128s")),
    "tls-endpoint": ("validated", ("X25519", "X25519MLKEM768", "secp384r1")),
    "app-indicators": ("inventory", ("HTTP.sys-binding", "IIS-binding", "SQL-provider")),
    "ssh-settings": ("configuration", ("curve25519-sha256", "mlkem768x25519-sha256", "sntrup761x25519-sha512")),
}


def case(case_id, reference, observed, check_status, expected, *, closed=True, excluded=False):
    check = case_id.split("/", 1)[0]
    supplemental = f"{check}:secondary"
    planned = [check, supplemental]
    checks = {check: check_status}
    if excluded:
        checks[supplemental] = "not_applicable"
    inputs = {
        "reference": reference,
        "observed": observed,
        "checks": checks,
        "planned_checks": planned,
        "inapplicable_checks": [supplemental] if excluded else [],
        "known_negatives": [f"{check}/absent-1", f"{check}/absent-2"] if closed else None,
    }
    return {"id": case_id, "inputs": inputs, "oracle": expected}


def iter_scenarios():
    for context, (layer, labels) in CONTEXTS.items():
        a, b, c = [
            {"key": f"{context}/fact-{index}", "label": label, "layer": layer}
            for index, label in enumerate(labels, 1)
        ]
        reference = [a, b, c]
        absent = {**a, "key": f"{context}/absent-1"}
        outside = {**a, "key": f"{context}/unlabeled-candidate"}

        # Oracle columns: TP, FP, FN; correct, wrong, abstained; layer
        # agreement, deployment overclaims; eligible and completed checks;
        # closed-universe false-positive rate.
        patterns = [
            ("complete", reference, "completed", (3, 0, 0, 3, 0, 0, 3, 0, 1, 1, 0.0), True, True),
            ("missed-row", [a, c], "completed", (2, 0, 1, 2, 0, 0, 2, 0, 1, 1, 0.0), True, True),
            ("extra-rows", [a, b, c, absent, outside], "completed", (3, 2, 0, 3, 0, 0, 3, 0, 1, 1, 0.5), True, True),
            ("wrong-label", [{**a, "label": labels[1]}, b, c], "completed", (3, 0, 0, 2, 1, 0, 3, 0, 1, 1, 0.0), True, True),
            ("unclassified-row", [{**a, "label": None}, b, c], "partial", (3, 0, 0, 2, 0, 1, 3, 0, 2, 0, 0.0), True, False),
            ("access-denied", [], "denied", (0, 0, 3, 0, 0, 0, 0, 0, 2, 0, None), False, False),
            ("identical-duplicate", [c, a, b, a], "completed", (3, 0, 0, 3, 0, 0, 3, 0, 1, 1, 0.0), True, True),
            ("conflicting-duplicate", [a, {**a, "label": labels[1]}, b, c], "completed", "conflicting observed records", True, True),
            ("deployment-overclaim", [{**a, "layer": "deployment"}, b, c], "completed", (3, 0, 0, 3, 0, 0, 2, 1, 2, 1, 0.0), True, False),
            ("unsupported", [], "unsupported", (0, 0, 3, 0, 0, 0, 0, 0, 1, 0, None), False, True),
        ]
        for name, observed, status, expected, closed, excluded in patterns:
            yield case(f"{context}/{name}", reference, observed, status, expected, closed=closed, excluded=excluded)


def verify_scenarios(scenarios):
    details = []
    for scenario in scenarios:
        inputs, oracle = scenario["inputs"], scenario["oracle"]
        try:
            result = evaluate(**inputs)
        except ValueError as error:
            if not isinstance(oracle, str) or oracle not in str(error):
                raise
            details.append({"id": scenario["id"], "outcome": "expected_rejection", "message": str(error)})
            continue
        identity, classes = result["identity"], result["classification"]
        evidence, checks = result["evidence"], result["checks"]
        actual = (
            identity["tp"], identity["fp"], identity["fn"],
            classes["correct"], classes["wrong"], classes["abstained"],
            evidence["agreed"], len(evidence["deployment_overclaims"]),
            checks["eligible"], checks["completed"], result["metrics"]["false_positive_rate"],
        )
        if actual != oracle:
            raise ValueError(f"{scenario['id']}: expected {oracle!r}, obtained {actual!r}")
        details.append({"id": scenario["id"], "outcome": "matched_oracle", **result})
    return {
        "evidence_type": "synthetic-normalized-fixtures",
        "passed": len(details),
        "expected_rejections": sum(row["outcome"] == "expected_rejection" for row in details),
        "results": details,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["fixtures", "verify"])
    args = parser.parse_args()
    cases = list(iter_scenarios())
    value = cases if args.command == "fixtures" else verify_scenarios(cases)
    print(json.dumps(value, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
