# Supported platforms

| Platform | Target support | Validation scope |
| --- | --- | --- |
| Windows Server 2016 | Local inventory and supported WinRM | Desktop Experience and Server Core VM verification pending |
| Windows Server 2019 | Local inventory and supported WinRM | Desktop Experience and Server Core VM verification pending |
| Windows Server 2022 | Local inventory and supported WinRM | Windows PowerShell 5.1 hosted runner passed |
| Windows Server 2025 | Local inventory, WinRM, updated CNG and role-dependent features | Windows PowerShell 5.1 and PowerShell 7 hosted runners passed |
| Windows Server 2022 Core container | Local CLI with role-dependent cmdlets | Deep scan and HTML, JSON, and CSV export passed on build 20348.5873 with Windows PowerShell 5.1.20348.5773. [Container run](https://github.com/rksharma-owg/Windows-PQC-Readiness/actions/runs/47664661433) |
| macOS and Linux | Non-Windows handling and portable report and TLS features | Local macOS tests and Ubuntu workflow |
| PowerShell 7 versions older than the .NET PQC APIs | Core inventory and report interfaces | In-memory PQC self-tests depend on runtime feature detection |

Server Core is an installation option for each Windows Server release. The container smoke test covers in-container local collection and exports. A full Core VM is needed to validate installation-specific host roles and remoting. [Microsoft installation options](https://learn.microsoft.com/en-us/windows-server/get-started/install-options-server-core-desktop-experience)

Server 2025 base build 26100 is a platform identifier. Microsoft describes November 2025 general availability for CNG ML-KEM and ML-DSA, May 2026 prerequisites for AD CS ML-DSA, and distinct Insider requirements for Schannel supported groups. Review the maintained sources in [References](References.md) for applicability. Host build alone cannot prove a feature.
