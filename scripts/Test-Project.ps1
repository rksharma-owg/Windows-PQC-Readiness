#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
Import-Module Pester -RequiredVersion 5.7.1
Import-Module PSScriptAnalyzer -RequiredVersion 1.25.0
$result = Invoke-Pester -Path (Join-Path $root 'tests') -Output Detailed -PassThru
if ($result.FailedCount -or -not $result.PassedCount) { throw 'Pester tests failed.' }
$paths = @((Join-Path $root 'Test-PQCReadiness.ps1'), (Join-Path $root 'modules'), (Join-Path $root 'scripts'))
$issues = @($paths | ForEach-Object { Invoke-ScriptAnalyzer -Path $_ -Recurse -Severity Error,Warning })
if ($issues.Count) {
    $issues | Format-Table -AutoSize | Out-Host
    throw 'PSScriptAnalyzer found errors or warnings.'
}
