# Synthetic evidence evaluation

The corpus checks the Python evaluation model on 100 deliberately constructed inputs. It includes ten observation domains and ten failure or reporting patterns in each domain. The 100 outcomes include 90 metric comparisons and 10 expected conflict rejections. The suite uses normalized synthetic observations and does not exercise Windows collectors. It has no third-party dependencies and was verified with Python 3.14.6.

From the project root:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s benchmark -v
PYTHONDONTWRITEBYTECODE=1 python3 benchmark/scenarios.py fixtures > benchmark/fixtures.json
PYTHONDONTWRITEBYTECODE=1 python3 benchmark/scenarios.py verify > benchmark/results.json
```

Supply an independent reference and observations to `python3 benchmark/evaluate.py inputs.json`. The selected fixture's `inputs` object gives a complete example.

- `reference` and `observed` contain records with a canonical `key`, an algorithm or fact `label`, and an evidence `layer`. Use JSON `null` for a label or layer that cannot be established. Distinct assertions about the same resource require distinct keys. A collector adapter must apply the same published key rules to ground truth and observations.
- `planned_checks` is the frozen list of check identifiers. `inapplicable_checks` is its predeclared subset eligible for exclusion from the coverage denominator. `checks` maps observed identifiers to a status. A missing, partial, denied, unsupported, untested, unknown or error result contributes no completed check.
- `known_negatives`, when supplied, lists a finite reference set of identities independently verified absent in the evaluation frame. The reported false-positive rate applies to this set. Missing or empty sets produce a null rate.
- Matching uses identity first. The exact duplicate case is collapsed. Contradictory duplicates trigger a diagnostic and invalidate the scenario. Precision and recall count distinct observed and reference keys in the evaluation frame. Establish the frame before assigning observations to the evaluator.
- Classification accuracy uses matched identities with available reference labels. An observed abstention is a separate outcome and counts as incorrect in that denominator. Unresolved reference labels are counted and excluded. Undefined ratios are null.
- Layer agreement is scored separately from classification. A deployment claim without a matching reference claim at the deployment layer is surfaced for review. This comparison requires a reference whose deployment evidence was independently adjudicated.
- Coverage is completed divided by eligible planned checks. It is an execution measure. The released PowerShell scorer calculates a separate project-weighted control coverage.

The JSON files are generated deterministically. Fixture scenarios include erroneous input to validate disagreement, incompleteness and policy enforcement. The corpus pass count measures oracle conformance. The intentionally injected errors preclude interpreting aggregate means as scanner accuracy. Source contexts include future-scope observations such as SSH settings so the evaluator has coverage beyond the current PowerShell collectors.

The controlled Windows study design is in [PROTOCOL.md](PROTOCOL.md). It has separate acceptance criteria and remains unexecuted as a ground-truth comparison.
