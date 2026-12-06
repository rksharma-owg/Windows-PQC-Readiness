# First assessment

A sufficiently capable future quantum computer could break RSA, ECC and classical Diffie-Hellman. Start by locating their use in key establishment and signatures. NIST's ML-KEM establishes shared secrets, while ML-DSA and SLH-DSA provide signatures.

1. Download `Test-PQCReadiness.ps1` and `SHA256SUMS.txt` from the [latest release](https://github.com/rksharma-owg/Windows-PQC-Readiness/releases/latest).
2. Compare the published script hash with `Get-FileHash -LiteralPath .\Test-PQCReadiness.ps1 -Algorithm SHA256`. Verify a ZIP separately if you use it. Review the downloaded script and follow your organization's execution policy and approval process.
3. On Windows Server, open PowerShell and run `.\Test-PQCReadiness.ps1`. Server Core uses the same commands. For offline servers, move reviewed and verified files through an approved transfer channel.
4. Run `.\Test-PQCReadiness.ps1 -ScanMode Deep -ReportFormat HTML -OutputPath .\Reports`. Copy the HTML through an approved channel to any browser. It runs offline.
5. Start with coverage and Unknown findings. Expand certificate, provider and Schannel findings to distinguish local policy, supported APIs and observed algorithms. An RSA certificate is an inventory signal. Check its purpose and consumers before prioritizing replacement.
6. Use `.\Test-PQCReadiness.ps1 -EnableCryptoSelfTest` to exercise supported in-memory operations, and `.\Test-PQCReadiness.ps1 -TlsEndpoint server.example.com:443` to confirm the actual group from an authorized client with OpenSSL. Test each relevant deployment path, including proxies and load balancers.
7. Use `.\Test-PQCReadiness.ps1 -ComputerList .\servers.txt -ReportFormat All` for authorized servers with existing WinRM. Start with a pilot and verify the account that owns each collection.
8. Sequence remediation by data retention, customer impact, available application upgrades and trust dependencies. Record compatibility and rollback results. Repeat the same assessment after migration and compare coverage and findings.

Use `-Anonymize` before producing an external diagnostic copy. The switch suppresses raw evidence, which reduces detail available to reviewers.
