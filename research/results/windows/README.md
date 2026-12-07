# Controlled Windows certificate discovery pilot

On December 7, 2026, three GitHub-hosted Windows jobs ran the SHA-256-pinned v1.0.2 standalone collector against four synthetic certificates deliberately installed as public-only objects. Each job also tested four declared absent subjects. Fixture membership was cross-checked using Windows certutil before every measured scan. These are real Windows executions with deliberately generated lab data.

- [Workflow run and job logs](https://github.com/rksharma-owg/Windows-PQC-Readiness/actions/runs/47870184874)
- [Harness revision](https://github.com/rksharma-owg/Windows-PQC-Readiness/tree/83b8ddd3e969b381a1cb91681b7ad4ce23407173/research/windows)
- [v1.0.2 release](https://github.com/rksharma-owg/Windows-PQC-Readiness/releases/tag/v1.0.2)

The downloaded job artifacts contain the raw fixture-only JSON under each runner directory. No workstation identity, existing certificate names, report body, private key, or authentication material is included. Each runner used an administrator token and PowerShell 7.6.10. The runtime was .NET 10.0.15.

| Environment | Exact build | TP | FP | FN | TN | Classification correct | Completed comparisons | Full bounded inventory | Timings in scan order |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Windows Server 2022 x64 | 20348.5870 | 12 | 0 | 0 | 12 | 12/12 | 3/3 | 0/3 | 8.169, 0.552, 0.449 s |
| Windows Server 2025 x64 | 26100.33828 | 12 | 0 | 0 | 12 | 12/12 | 3/3 | 0/3 | 8.160, 0.620, 0.567 s |
| Windows 11 Arm64 | 26200.9974 | 12 | 0 | 0 | 12 | 12/12 | 3/3 | 0/3 | 12.874, 0.795, 0.766 s |

Precision, recall and matched class accuracy were 100%, with false-positive/negative rates of 0% within each runner's finite universe. Normalized fixture observations were identical across the three repeated attempts per runner. There were four distinct positive profiles and four negative targets. The repetitions were within each initialized runner. There is no estimate of enterprise-wide accuracy, standard-user effects, or memory use. Full bounded inventory remained incomplete even though the scoped fixture comparison succeeded.

From the research root, regenerate the published summary:

    python3 results/summarize_windows.py results/windows > results/windows-summary.json
