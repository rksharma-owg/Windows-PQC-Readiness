#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
Import-Module Pester -RequiredVersion 5.7.1
Import-Module PSScriptAnalyzer -RequiredVersion 1.25.0
# Pester 5.7.1 path discovery uses a HashSet capacity constructor that is
# unavailable on the .NET Framework shipped with Windows Server 2016.
$configuration = New-PesterConfiguration
$configuration.Run.Container = @(
    foreach ($file in Get-ChildItem -LiteralPath (Join-Path $root 'tests') -Filter '*.Tests.ps1' -File -Recurse) {
        $container = [Pester.ContainerInfo]::Create()
        $container.Type = 'File'
        $container.Item = $file
        $container
    }
)
$configuration.Run.Path = @()
$configuration.Run.PassThru = $true
$configuration.Output.Verbosity = 'Detailed'
$result = Invoke-Pester -Configuration $configuration
if ($result.FailedCount -or -not $result.PassedCount) { throw 'Pester tests failed.' }
$paths = @((Join-Path $root 'Test-PQCReadiness.ps1'), (Join-Path $root 'modules'), (Join-Path $root 'scripts'))
$issues = @($paths | ForEach-Object { Invoke-ScriptAnalyzer -Path $_ -Recurse -Severity Error,Warning })
if ($issues.Count) {
    $issues | Format-Table -AutoSize | Out-Host
    throw 'PSScriptAnalyzer found errors or warnings.'
}
