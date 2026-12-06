# Assessment methodology

The model measures evidence in the requested scope. It does not certify NIST compliance. Categories and default weights are platform 15, inventory 15, TLS 20, PKI 20, applications 15, agility 10 and data protection 5.

A category weight is divided equally among its scoring checks. A check is eligible unless every recorded result is Not Applicable. An eligible check is covered only when all observations for that ID are Pass, Warning or Fail. Score repeated observations using their lowest value. Unknown, Not Tested, absent controls and Manual Review Required are uncovered. Default values are Pass 1, Warning 0.5 and Fail 0. Some warnings represent partial inventory or configuration evidence that still needs application-level validation.

- Coverage is 100 × covered weight ÷ eligible weight.
- Overall score is 100 × weighted points ÷ covered weight, withheld below 70% coverage.
- Category coverage and scores are displayed separately and use the same principles within a category.
- A custom JSON policy can change category weights, the coverage minimum and Warning points. Copy the bundled policy and pass `-ScoringPolicyPath`. Preserve the scoring control IDs and category names.

Maturity ranges from 0 (no scored or positive maturity evidence) through 1 (a classical dependency without measured native PQC), 2 (migration required), 3 (measured native availability), 4 (positive declared Schannel hybrid configuration), and 5 (all requested TLS probes validated a PQC or hybrid group, with sufficient coverage and no classical dependency flagged by the tracked certificate or endpoint checks). A flagged classical dependency takes precedence over levels 3 to 5. Even level 5 covers the measured scope and says nothing about untested workloads. Scores and maturity can diverge intentionally.

The same evidence may map to several standards. Treat FIPS algorithm references as algorithm traceability and confirm policy applicability with the system owner.
