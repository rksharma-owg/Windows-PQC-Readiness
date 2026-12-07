<p><img src="assets/logo.svg" alt="Windows PQC Readiness" width="88"></p>

# Windows PQC Readiness

A read-only PowerShell assessment for security teams, Windows administrators, architects and auditors planning a post-quantum cryptography migration on Windows Server or Windows clients. Inventory cryptographic dependencies and record the evidence behind each finding before deciding which workloads to migrate.

## Quick start

Download the standalone script and checksum from [Releases](https://github.com/rksharma-owg/Windows-PQC-Readiness/releases). Verify the checksum, review the script and run it under your organization's approved PowerShell policy.

```powershell
Get-FileHash -LiteralPath .\Test-PQCReadiness.ps1 -Algorithm SHA256
.\Test-PQCReadiness.ps1
.\Test-PQCReadiness.ps1 -ScanMode Deep -ReportFormat All -OutputPath .\Reports
.\Test-PQCReadiness.ps1 -ComputerName SERVER01
.\Test-PQCReadiness.ps1 -ComputerList .\servers.txt
.\Test-PQCReadiness.ps1 -TlsEndpoint server.example.com:443
.\Test-PQCReadiness.ps1 -EnableCryptoSelfTest -Anonymize
.\Test-PQCReadiness.ps1 -ReportFormat HTML -FailOnSeverity High
Get-Help .\Test-PQCReadiness.ps1 -Full
```

Use an account authorized to read the relevant local state. Begin with least privilege and inspect Unknown findings. Some roles, certificates and management cmdlets require elevated permissions. The remote options use existing WinRM, and endpoint testing requires an approved OpenSSL executable on the assessment client's PATH.

## What the report contains

- Windows build, role and update evidence, native CNG availability, providers and advisory prerequisites.
- Certificate public-key and signature algorithms, Schannel protocol and policy overrides, and optional verified TLS key exchange.
- Local directory and CA settings, service and product dependencies, data protection and crypto-agility observations.
- Evidence-based coverage, readiness maturity, standards traceability and a prioritized remediation list.
- Offline HTML with search, severity filtering and expandable findings. JSON preserves structure and CSV supports spreadsheet review.

[Sample offline HTML](examples/sample-report.html) · [Sample JSON](examples/sample-report.json) · [Sample CSV](examples/sample-report.csv)

![Screenshot of the generated synthetic Windows PQC readiness report](assets/sample-report.png)

## Architecture

```mermaid
flowchart LR
  A[PowerShell CLI] --> B[Local Windows collectors]
  A --> C[Existing WinRM session]
  C --> B
  A --> D[Opt-in TLS and runtime evidence]
  B --> E[Normalized findings]
  D --> E
  E --> F[Scoring and standards]
  F --> G[Console, HTML, JSON and CSV]
```

## Research and reproducibility

The [preliminary manuscript and research artifacts](research/README.md) document the Windows validation evidence, controlled certificate discovery results and reproducible evaluation fixtures for v1.0.2.

## Supported targets

| Target | Assessment intent |
| --- | --- |
| Windows Server 2016, 2019, 2022 and 2025 | Inventory with feature detection and evidence-based fallbacks |
| Windows Server Core | PowerShell execution and offline report transfer |
| Windows 10 and 11 | Local client collection. See the platform matrix for verified builds and architectures. |
| Windows PowerShell 5.1 | Core scan, reports and existing WinRM |
| PowerShell 7.x | Core scan and reports, with Windows module availability varying by release |
| Other operating systems | Windows inventory reports Unknown. Local reports and supported opt-in endpoint tests remain available. |

See the [platform matrix](docs/Supported-Platforms.md) for test scope and Microsoft prerequisites.

## Interpreting results

A certificate bearing an RSA public key or classical signature presents a migration dependency. A TLS 1.3 session using AES-256 still requires evidence of its key exchange group. Classical signature migration, confidentiality and symmetric cipher strength are separate concerns.

The project-defined [scoring method](docs/Assessment-Methodology.md) withholds the overall score below minimum coverage. A vendor-supported feature can remain unavailable on the assessed host. Availability, configuration and successful validation appear as separate evidence stages.

Reports can contain server names, certificate identities and application configuration. Store outputs in an approved location. Use `-Anonymize` for external examples and review those reports before sharing. The tool contacts TLS endpoints and remote systems only through explicit arguments. See [limitations](docs/Limitations.md) for collection boundaries.

[Step-by-step tutorial](docs/Tutorial.md) · [Enterprise deployment](docs/Enterprise-Deployment.md) · [References](docs/References.md) · [Contributing](CONTRIBUTING.md) · [MIT license](LICENSE)
