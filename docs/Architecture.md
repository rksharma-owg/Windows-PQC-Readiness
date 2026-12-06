# Architecture

```mermaid
flowchart TD
  CLI[Test-PQCReadiness.ps1] --> Collect[Local or WinRM collector]
  CLI --> TLS[Explicit OpenSSL probe from caller]
  Collect --> Evidence[Typed findings and evidence stages]
  TLS --> Evidence
  Evidence --> Policy[Scoring and traceability]
  Policy --> Report[Console, JSON, CSV and offline HTML]
```

The source entry assembles repository-owned module definitions into the collector. The same definitions run on a WinRM endpoint via its existing session. The standalone build embeds those definitions and configuration as inspectable text. Access failures produce scoped findings. Reports are written by the caller, and remote collection does not install an agent.

Every record includes an ID, status, severity, confidence, evidence stage, remediation and UTC timestamp. A check ID may repeat for multiple TLS endpoints. Its target and component identify the observations.
