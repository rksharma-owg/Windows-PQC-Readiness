#requires -Version 5.1
<#
.SYNOPSIS
Collects Windows Server cryptographic inventory and post-quantum migration evidence.
.DESCRIPTION
The default local assessment uses read-only Windows interfaces. Supply only authorized remoting targets and TLS endpoints. Reports may contain sensitive infrastructure information.
.PARAMETER ScanMode
Basic collects local configuration and inventory. Deep adds a bounded update, role, application and directory inventory.
.PARAMETER ReportFormat
Console, HTML, JSON, CSV or All.
.PARAMETER OutputPath
Directory for file reports.
.PARAMETER ComputerName
One or more explicitly authorized WinRM computer names.
.PARAMETER ComputerList
UTF-8 file with one WinRM host per line. Blank lines and lines beginning with # are ignored.
.PARAMETER TlsEndpoint
Explicitly authorized host:port values. IPv6 requires brackets. Uses the local OpenSSL executable and its trust configuration.
.PARAMETER EnableCryptoSelfTest
Run in-memory cryptographic self-tests when the collector runtime supports them.
.PARAMETER Anonymize
Replace target names and omit raw evidence and component names.
.PARAMETER FailOnSeverity
Exit 1 when a Fail or Warning finding meets this severity or higher.
.PARAMETER TimeoutSeconds
Per OpenSSL process and per remote collector deadline in seconds.
.PARAMETER ScoringPolicyPath
Optional JSON policy with the same controls and categories as the bundled scoring policy.
.EXAMPLE
.\Test-PQCReadiness.ps1
.EXAMPLE
.\Test-PQCReadiness.ps1 -ScanMode Deep -ReportFormat All -OutputPath .\Reports
.EXAMPLE
.\Test-PQCReadiness.ps1 -ComputerName SERVER01
.EXAMPLE
.\Test-PQCReadiness.ps1 -TlsEndpoint server.example.com:443
#>
[CmdletBinding(DefaultParameterSetName='Local')]
param(
    [ValidateSet('Basic','Deep')][string]$ScanMode = 'Basic',
    [ValidateSet('Console','HTML','JSON','CSV','All')][string]$ReportFormat = 'Console',
    [string]$OutputPath = (Join-Path (Get-Location).Path 'Reports'),
    [Parameter(Mandatory,ParameterSetName='Names')][string[]]$ComputerName,
    [Parameter(Mandatory,ParameterSetName='List')][string]$ComputerList,
    [ValidateCount(1,20)][string[]]$TlsEndpoint,
    [switch]$EnableCryptoSelfTest,
    [switch]$Anonymize,
    [ValidateSet('Critical','High','Medium','Low','Informational')][string]$FailOnSeverity,
    [ValidateRange(2,300)][int]$TimeoutSeconds = 60,
    [string]$ScoringPolicyPath
)
$ErrorActionPreference = 'Stop'

try {
    # BEGIN SOURCE LOADER
    $source = (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'modules') -Filter '*.psm1' |
        Sort-Object Name | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
    $settings = @{}
    foreach ($name in 'algorithms','platform-support','scoring-policy','compliance-mapping') {
        $settings[$name] = [IO.File]::ReadAllText((Join-Path $PSScriptRoot "config/$name.json"))
    }
    # END SOURCE LOADER
    . ([scriptblock]::Create($source))
    $defaultPolicy = ConvertFrom-Json -InputObject $settings['scoring-policy']
    $policy = $defaultPolicy
    if ($ScoringPolicyPath) {
        $policy = Get-Content -LiteralPath $ScoringPolicyPath -Encoding UTF8 -Raw | ConvertFrom-Json
        if ($policy.MinimumCoverage -isnot [ValueType] -or $policy.MinimumCoverage -lt 1 -or $policy.MinimumCoverage -gt 100) { throw 'Invalid minimum coverage.' }
        $weightSum = 0.0
        foreach ($category in $defaultPolicy.Weights.PSObject.Properties.Name) {
            $weight = $policy.Weights.$category
            if ($weight -isnot [ValueType] -or $weight -le 0 -or $weight -gt 100) { throw 'Invalid category weight.' }
            if (@(Compare-Object @($policy.Controls.$category) @($defaultPolicy.Controls.$category)).Count) { throw 'Scoring controls must match the bundled policy.' }
            $weightSum += $weight
        }
        if ([math]::Abs($weightSum - 100) -gt 0.00001) { throw 'Category weights must sum to 100.' }
        if (@($policy.Weights.PSObject.Properties).Count -ne @($defaultPolicy.Weights.PSObject.Properties).Count) { throw 'Invalid scoring categories.' }
        foreach ($statusName in 'Pass','Warning','Fail') {
            $points = $policy.StatusPoints.$statusName
            if ($points -isnot [ValueType] -or $points -lt 0 -or $points -gt 1) { throw 'Invalid status points.' }
        }
        if (@($policy.StatusPoints.PSObject.Properties).Count -ne 3 -or $policy.StatusPoints.Pass -ne 1 -or $policy.StatusPoints.Fail -ne 0) { throw 'Only Warning points can vary.' }
    }

    $targets = @(
        if ($ComputerName) { $ComputerName }
        if ($ComputerList) {
            $listFile = Get-Item -LiteralPath $ComputerList
            if ($listFile.PSIsContainer -or $listFile.Length -gt 65536) { throw 'Computer list must be a file no larger than 64 KiB.' }
            Get-Content -LiteralPath $ComputerList -Encoding UTF8 | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') }
        }
    )
    if ($targets.Count -gt 100 -or ($PSCmdlet.ParameterSetName -ne 'Local' -and -not $targets.Count)) { throw 'Provide between 1 and 100 remoting targets.' }
    foreach ($target in $targets) {
        if ($target -notmatch '^[a-zA-Z0-9](?:[a-zA-Z0-9.\-]{0,251}[a-zA-Z0-9])?$' -or $target -match '\.\.') { throw 'Invalid remoting computer name.' }
    }
    $endpointSpecs = @($TlsEndpoint | Where-Object { $_ } | Sort-Object -Unique | ForEach-Object { ConvertTo-PqcEndpoint $_ })
    $mappings = ConvertFrom-Json -InputObject $settings['compliance-mapping']
    $arguments = @($ScanMode,[bool]$EnableCryptoSelfTest,$settings.algorithms,$settings['platform-support'])
    $collector = [scriptblock]::Create(@'
param($Mode,$SelfTest,$Algorithms,$Matrix)
$ErrorActionPreference = 'Stop'
'@ + "`n" + $source + "`n" + 'Invoke-PqcCollector $Mode $SelfTest $Algorithms $Matrix')
    $remoteCollector = [scriptblock]::Create($collector.ToString() + ' | ConvertTo-Json -Depth 18 -Compress')
    $assessments = @(
        if ($targets.Count) {
            foreach ($target in ($targets | Sort-Object -Unique)) {
                Invoke-PqcRemoteCollector -Target $target -Collector $remoteCollector -Arguments $arguments -TimeoutSeconds $TimeoutSeconds
            }
        } else { & $collector @arguments }
    )
    if ($endpointSpecs.Count) {
        $openssl = (Get-Command 'openssl' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
        $probes = @($endpointSpecs | ForEach-Object { Get-PqcTlsEndpointFinding $_ $openssl $TimeoutSeconds })
        if ($targets.Count) {
            $assessments += [pscustomobject]@{ Target = 'TLS endpoints from the local client'; Findings = $probes }
        } else { $assessments[0].Findings += $probes }
    }
    $index = 0
    foreach ($assessment in $assessments) {
        $index++
        Add-PqcStandardMapping $assessment.Findings $mappings
        $assessment | Add-Member -NotePropertyName Readiness -NotePropertyValue (Get-PqcScore $assessment.Findings $policy)
        if ($Anonymize) { $null = Protect-PqcAssessment $assessment $index }
    }
    $report = [pscustomobject]@{
        SchemaVersion = '1.0'
        GeneratedAt = [datetime]::UtcNow.ToString('o')
        DataClassification = $(if ($Anonymize) { 'Anonymized assessment' } else { 'May contain sensitive infrastructure information' })
        Assessments = $assessments
        Standards = @($mappings)
        Limitations = @(
            'Treat score and maturity as scoped, project-defined indicators. Review unknown and manual controls with system owners.',
            'Operating system prerequisites, available providers, configured settings and validated operations are distinct.',
            'TLS evidence describes the selected local client and named peer. Key establishment and peer authentication are reviewed separately.',
            'Windows cmdlet availability and access depend on edition, role, shell and permissions. The current user store is the execution identity.',
            'Confirm data sensitivity, retention, application behavior and enterprise PKI before assigning migration priority.',
            'Standards mapping supports traceability. Formal compliance and cryptographic module certification require separate evidence.'
        )
    }
    if (-not $Anonymize) { Write-Warning 'Assessment output may contain sensitive infrastructure information.' }
    $directory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    Write-PqcReport $report $ReportFormat $directory
    if (@($assessments.Findings | Where-Object Id -eq REMOTE-CONNECTION).Count) { exit 2 }
    if ($FailOnSeverity) {
        $rank = @{ Informational=1; Low=2; Medium=3; High=4; Critical=5 }
        $failures = @($assessments.Findings | Where-Object { $_.Status -in 'Fail','Warning' -and $rank[$_.Severity] -ge $rank[$FailOnSeverity] })
        if ($failures.Count) { exit 1 }
    }
    exit 0
} catch {
    Write-Error -Message $_.Exception.Message -ErrorAction Continue
    exit 2
}
