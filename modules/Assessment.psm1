function Invoke-PqcCollector {
    param([string]$ScanMode,[bool]$EnableCryptoSelfTest,[string]$AlgorithmsJson,[string]$MatrixJson)
    $target = [Environment]::MachineName
    $algorithms = ConvertFrom-Json -InputObject $AlgorithmsJson
    $matrix = ConvertFrom-Json -InputObject $MatrixJson
    $findings = @(
        Get-PqcPlatform $matrix $ScanMode
        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            $providers = @(Get-PqcNativeProvider)
            $certificates = @(Get-PqcCertificateInventory $algorithms $ScanMode)
            $tls = @(Get-PqcSchannel)
            $providers
            $certificates
            $tls
            Get-PqcCryptoInventory $certificates $providers $tls
            Get-PqcDirectory $ScanMode
            Get-PqcApplication $ScanMode
            Get-PqcDataProtection $ScanMode
            Get-PqcAgility
        }
        if ($ScanMode -eq 'Deep') { Get-PqcOpenSslProvider }
        Get-PqcRuntimeAlgorithm -EnableCryptoSelfTest:$EnableCryptoSelfTest
    )
    [pscustomobject]@{ Target = $target; Findings = $findings }
}

function Invoke-PqcRemoteCollector {
    param([string]$Target,[scriptblock]$Collector,[object[]]$Arguments,[int]$TimeoutSeconds)
    $job = $null
    try {
        $option = New-PSSessionOption -OpenTimeout ($TimeoutSeconds * 1000) -OperationTimeout ($TimeoutSeconds * 1000)
        $job = Invoke-Command -ComputerName $Target -ScriptBlock $Collector -ArgumentList $Arguments -SessionOption $option -AsJob -ErrorAction Stop
        if (-not (Wait-Job -Job $job -Timeout $TimeoutSeconds) -or $job.State -ne 'Completed') {
            throw 'Remoting did not complete successfully within its deadline.'
        }
        $result = @(Receive-Job -Job $job -ErrorAction Stop)
        if ($result.Count -ne 1 -or $result[0] -isnot [string]) {
            throw 'Remoting returned an unexpected result.'
        }
        $remote = ConvertFrom-Json -InputObject $result[0]
        [pscustomobject]@{ Target = $Target; Findings = @($remote.Findings) }
    } catch {
        [pscustomobject]@{
            Target = $Target
            Findings = @(New-PqcFinding -Id REMOTE-CONNECTION -Category Platform -Title 'Remote assessment' -Status Unknown -Description 'The existing WinRM session could not complete the collector.' -Remediation 'Verify authorized remoting, access to the endpoint and the configured deadline.')
        }
    } finally {
        if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
}
