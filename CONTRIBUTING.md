# Contributing

Open an issue with sanitized evidence for regressions, compatibility gaps or proposed collectors. Keep changes focused and add tests that establish the observable behavior. Document each new provider prerequisite using an official source. Never commit actual assessment reports, keys or infrastructure details.

Install Pester 5.7.1 and PSScriptAnalyzer 1.25.0, then run:

```powershell
./scripts/Test-Project.ps1
./scripts/Build-Release.ps1
```

Prefer read-only Windows interfaces, report unavailable evidence accurately and preserve Windows PowerShell 5.1 syntax. Include exact shell and operating system versions with test results.
