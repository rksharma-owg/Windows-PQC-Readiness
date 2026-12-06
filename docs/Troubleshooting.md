# Troubleshooting

| Observation | Action |
| --- | --- |
| Windows platform is Unknown | Check the operating system, CIM visibility and whether the collector ran in a WinRM endpoint on the intended server. |
| Certificate or BitLocker evidence is incomplete | Check identity and privileges. A WinRM current-user store belongs to the remote session identity. |
| TLS is Unknown | Verify the OpenSSL executable, trust store, peer identity, timeout and output for negotiated groups. |
| Provider is available but the self-test was not run | Pass the explicit switch and verify that the .NET runtime hosting PowerShell supports the API. |
| No readiness score | Review weighted coverage, unanswered controls and the configured threshold. |
| Exit 1 | A Warning or Fail finding matched the requested severity threshold. |
| Exit 2 | Input, output or remote collection failed. Open available partial reports before retrying. |

PowerShell's own parameter binding can exit before the script starts. Native caller exit codes for binding failures depend on the shell.
