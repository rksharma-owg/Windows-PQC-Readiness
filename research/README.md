# Windows post-quantum cryptography readiness research

**Status: preliminary research.** The manuscript and reproducibility package describe the released Windows PQC Readiness software, its existing engineering evidence and a controlled certificate discovery pilot.

- [Manuscript PDF](manuscript/manuscript.pdf), [editable source and build instructions](manuscript/README.md), and [bibliography](manuscript/references.bib)
- [Windows pilot and raw fixture output](results/windows/README.md), [computed metrics](results/windows-summary.json), and [Windows fixture harness](windows/Measure-CertificateDiscovery.ps1)
- [Synthetic evaluation corpus](benchmark/README.md) and [broader Windows lab protocol](benchmark/PROTOCOL.md)
- [Validation ledger](results/validation-ledger.md), [research archive comparison](results/archive-review.md), and [review register](results/review-register.md)

The pilot used four public-only test certificates and four known absences in a single CurrentUser personal store. It completed nine comparisons across three isolated Windows builds. It achieved complete detection and classification in the closed fixture set while the released collector marked its broader certificate inventory incomplete in all nine runs. The experimental report specifies the scope and denominators. A separate synthetic corpus tests the evaluator rather than the Windows collector.

To rerun the certificate pilot, use a disposable Windows lab host with PowerShell 7.2 or newer and a clean test account. Download the standalone script from the [v1.0.2 release](https://github.com/rksharma-owg/Windows-PQC-Readiness/releases/tag/v1.0.2). The harness verifies its digest. It temporarily adds public-only certificates to the test account's personal store and removes them after the scan. Run from the repository root:

    pwsh -NoProfile -File research/windows/Measure-CertificateDiscovery.ps1 -Collector ./Test-PQCReadiness-v1.0.2.ps1 -OutputPath ./result.json

Results are generated with the target's actual build and privileges. To regenerate the archived summary from the published observations:

    python3 research/results/summarize_windows.py research/results/windows

Reference software remains MIT licensed. The manuscript is a preliminary preprint draft. Its text and separately sourced template assets should be cited and reused under their applicable publication terms.
