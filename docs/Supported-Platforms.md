# Supported platforms

| Platform | Target support | Validation scope |
| --- | --- | --- |
| Windows Server 2016 Desktop Experience | Local inventory and supported WinRM | Basic and Deep passed on evaluation VM build 14393.693 with Windows PowerShell 5.1.14393.693. [Guest run](https://github.com/rksharma-owg/Windows-PQC-Readiness/actions/runs/47665377879/job/146132020505) |
| Windows Server 2016 Core | Local command line with role-dependent cmdlets | Basic and Deep passed on evaluation VM build 14393.693 with Windows PowerShell 5.1.14393.693. [Guest run](https://github.com/rksharma-owg/Windows-PQC-Readiness/actions/runs/47665377879/job/146132020299) |
| Windows Server 2019 Desktop Experience | Local inventory and supported WinRM | Basic and Deep passed on evaluation VM build 17763.3650 with Windows PowerShell 5.1.17763.2931. [Guest run](https://github.com/rksharma-owg/Windows-PQC-Readiness/actions/runs/47665377879/job/146132020496) |
| Windows Server 2019 Core | Local command line with role-dependent cmdlets | Basic and Deep passed on evaluation VM build 17763.3650 with Windows PowerShell 5.1.17763.2931. [Guest run](https://github.com/rksharma-owg/Windows-PQC-Readiness/actions/runs/47665377879/job/146132020609) |
| Windows Server 2022 | Local inventory and supported WinRM | Windows PowerShell 5.1 hosted runner passed |
| Windows Server 2025 | Local inventory, WinRM, updated CNG and role-dependent features | Windows PowerShell 5.1 and PowerShell 7 hosted runners passed |
| Windows Server 2022 Core container | Local CLI with role-dependent cmdlets | Deep scan and HTML, JSON, and CSV export passed on build 20348.5873 with Windows PowerShell 5.1.20348.5773. [Container run](https://github.com/rksharma-owg/Windows-PQC-Readiness/actions/runs/47664661433) |
| macOS and Linux | Non-Windows handling and portable report and TLS features | Local macOS tests and Ubuntu workflow |
| PowerShell 7 versions older than the .NET PQC APIs | Core inventory and report interfaces | In-memory PQC self-tests depend on runtime feature detection |

## Windows client validation

| Platform | Validation scope |
| --- | --- |
| Windows 10 Enterprise Evaluation 22H2, x64 | Basic and Deep passed on build 19045.2006 with Windows PowerShell 5.1.19041.1682. [Evaluation VM job](https://github.com/rksharma-owg/Windows-PQC-Readiness/actions/runs/47671383877/job/146151073895) |
| Windows 11 Enterprise Evaluation 26H2, x64 | Basic and Deep passed on build 26300.9457 with Windows PowerShell 5.1.26100.9444. [Evaluation VM job](https://github.com/rksharma-owg/Windows-PQC-Readiness/actions/runs/47671383877/job/146151073880) |
| Windows 11 Enterprise 25H2, ARM64 | Basic and Deep passed on build 26200.9974 with native ARM64 Windows PowerShell 5.1.26100.9974 and PowerShell 7.6.10. PowerShell 7 also passed the ML-KEM and ML-DSA self-tests. [ARM64 job](https://github.com/rksharma-owg/Windows-PQC-Readiness/actions/runs/47671383877/job/146151073457) |
| Windows 10 ARM64 and 32-bit Windows clients | Unverified |

Client validation covers local collection and report generation. Windows PowerShell 5.1 inventories native CNG provider availability. In-memory PQC self-tests require a PowerShell runtime with the corresponding .NET APIs. The report identifies the OS and PowerShell process architectures separately and marks Server Manager role inventory **Not Applicable** on Windows clients. A platform identification pass confirms the Windows release and is independent of the native provider check. See the official [Windows 10 release information](https://learn.microsoft.com/en-us/windows/release-health/release-information) and [Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information).

## Validation boundaries

Server Core is an installation option for each Windows Server release. The isolated VM tests cover Basic source collection, Deep standalone collection, report generation, Pester and PSScriptAnalyzer with the built-in Windows PowerShell. The container smoke test covers in-container local collection and exports. Successful WinRM sessions, active TLS, domain roles and PowerShell 7 on the legacy guests are outside this test scope. [Microsoft installation options](https://learn.microsoft.com/en-us/windows-server/get-started/install-options-server-core-desktop-experience)

Server 2025 base build 26100 is a platform identifier. Microsoft describes November 2025 general availability for CNG ML-KEM and ML-DSA, May 2026 prerequisites for AD CS ML-DSA, and distinct Insider requirements for Schannel supported groups. Review the maintained sources in [References](References.md) for applicability. Host build alone cannot prove a feature.
