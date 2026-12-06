# Supported platforms

| Platform | Target support | Validation scope |
| --- | --- | --- |
| Windows Server 2016 and 2019 | Local inventory and supported WinRM; unavailable PQC functionality remains explicit | Legacy live server verification pending |
| Windows Server 2022 | Local inventory and supported WinRM | Windows PowerShell 5.1 automated runner configured |
| Windows Server 2025 | Local inventory, WinRM, updated CNG and role-dependent features | Windows PowerShell 5.1 and PowerShell 7 automated runners configured |
| Windows Server Core | Same CLI with role-dependent cmdlets | Dedicated Core integration pending |
| macOS and Linux | Non-Windows handling and portable report and TLS features | Local macOS tests and Ubuntu workflow |
| PowerShell 7 versions older than the .NET PQC APIs | Core inventory and report interfaces | In-memory PQC self-tests depend on runtime feature detection |

Server 2025 base build 26100 is a platform identifier. Microsoft describes November 2025 general availability for CNG ML-KEM and ML-DSA, May 2026 prerequisites for AD CS ML-DSA, and distinct Insider requirements for Schannel supported groups. Review the maintained sources in [References](References.md) for applicability. Host build alone cannot prove a feature.
