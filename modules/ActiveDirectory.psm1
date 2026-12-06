function Get-PqcDirectory {
    param([string]$ScanMode)
    $ca = Get-PqcService 'CertSvc'
    $ntds = Get-PqcService 'NTDS'
    if ($ca.State -eq 'Present') {
        $base = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
        $active = (Read-PqcRegistry $base).Values.Active
        $config = $null
        $provider = $null
        if ($active -and $active -notmatch '[\\/]') {
            $config = (Read-PqcRegistry "$base\$active").Values
            $provider = (Read-PqcRegistry "$base\$active\CSP").Values
        }
        $status = if ($provider.Provider) { 'Manual Review Required' } else { 'Unknown' }
        New-PqcFinding -Id ADCS-LOCAL -Category PKI -Title 'Local AD CS configuration' -Status $status -EvidenceLevel Configured -Evidence @{
            CA = $active
            CAType = $config.CAType
            Provider = $provider.Provider
            ProviderType = $provider.ProviderType
            Hash = $provider.CNGHashAlgorithm
            PublicKeyAlgorithm = $provider.CNGPublicKeyAlgorithm
        } -Remediation 'Confirm CA signing certificate and provider, then test enterprise templates and relying parties in a parallel hierarchy.'
    } else {
        $status = if ($ca.State -eq 'Absent') { 'Not Applicable' } else { 'Unknown' }
        New-PqcFinding -Id ADCS-LOCAL -Category PKI -Title 'Local AD CS configuration' -Status $status
    }
    if ($ScanMode -eq 'Deep') {
        $kerberos = Read-PqcRegistry 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'
        $kdc = Read-PqcRegistry 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc'
        $interactive = Read-PqcRegistry 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        New-PqcFinding -Id AD-LOCAL -Category PKI -Title 'Local directory and Kerberos evidence' -Status 'Manual Review Required' -Evidence @{
            DirectoryService = $ntds.State
            LocalSmartCardRequirement = $interactive.Values.scforceoption
            LocalEncryptionTypes = $kerberos.Values.SupportedEncryptionTypes
            KdcDefaultEncryptionTypes = $kdc.Values.DefaultDomainSupportedEncTypes
        } -Remediation 'Use separately authorized directory inventory for template, domain Kerberos, LDAPS and smart card dependencies.'
    }
}
