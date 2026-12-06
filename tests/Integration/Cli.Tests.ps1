BeforeAll {
    $root = Split-Path (Split-Path $PSScriptRoot)
    $entry = Join-Path $root Test-PQCReadiness.ps1
    $shell = (Get-Process -Id $PID).Path
}
Describe 'Assessment command line' {
    It 'produces JSON, CSV and offline HTML through the regular entry point' {
        $destination = Join-Path $TestDrive report
        & $shell -NoProfile -File $entry -ReportFormat All -Anonymize -OutputPath $destination
        $LASTEXITCODE | Should -Be 0
        $report = Get-Content (Get-ChildItem $destination -Filter '*.json').FullName -Raw -Encoding UTF8 | ConvertFrom-Json
        $report.SchemaVersion | Should -Be '1.0'
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            Get-Content (Get-ChildItem $destination -Filter '*.json').FullName -Raw -Encoding UTF8 |
                Test-Json -SchemaFile (Join-Path $root 'schemas/report.schema.json') | Should -BeTrue
        }
        $report.Assessments[0].Target | Should -Be 'server-001'
        $report.Assessments[0].Findings.Id | Should -Contain 'PLATFORM-OS'
        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            $report.Assessments[0].Findings.Id | Should -Contain 'PLATFORM-CNG'
            $report.Assessments[0].Findings.Id | Should -Contain 'PROVIDER-STORAGE'
            $report.Assessments[0].Findings.Id | Should -Contain 'TLS-POLICY'
            $report.Assessments[0].Findings.Id | Should -Contain 'CERT-INVENTORY'
        } else {
            ($report.Assessments[0].Findings | Where-Object Id -eq PLATFORM-OS).Status | Should -Be Unknown
        }
        $report.Assessments[0].Findings | ForEach-Object { $_.Evidence | Should -BeNullOrEmpty }
        $rows = @(Import-Csv (Get-ChildItem $destination -Filter '*.csv').FullName)
        $rows.Count | Should -Be $report.Assessments[0].Findings.Count
        Get-Content (Get-ChildItem $destination -Filter '*.html').FullName -Raw | Should -Match 'Assessment coverage'
    }
    It 'returns an operational error for an invalid endpoint without writing reports' {
        $destination = Join-Path $TestDrive invalid
        $ErrorActionPreference = 'Continue'
        $null = & $shell -NoProfile -File $entry -TlsEndpoint 'localhost:0' -ReportFormat JSON -OutputPath $destination 2>&1
        $LASTEXITCODE | Should -Be 2
        $destination | Should -Not -Exist
    }
    It 'rejects invalid names from a host list before remoting' {
        $list = Join-Path $TestDrive hosts.txt
        Set-Content -LiteralPath $list -Value 'https://example.test'
        $ErrorActionPreference = 'Continue'
        $null = & $shell -NoProfile -File $entry -ComputerList $list 2>&1
        $LASTEXITCODE | Should -Be 2
    }
    It 'produces a scoped failure on an unavailable remoting target' {
        $destination = Join-Path $TestDrive remote
        & $shell -NoProfile -File $entry -ComputerName 'pqc-no-endpoint.invalid' -TimeoutSeconds 2 -Anonymize -ReportFormat JSON -OutputPath $destination
        $LASTEXITCODE | Should -Be 2
        $report = Get-Content (Get-ChildItem $destination -Filter '*.json').FullName -Raw | ConvertFrom-Json
        $report.Assessments[0].Findings[0].Id | Should -Be REMOTE-CONNECTION
    }
}
