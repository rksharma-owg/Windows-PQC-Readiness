function Get-PqcDataProtection {
    param([string]$ScanMode)
    try {
        $smb = Get-SmbServerConfiguration -ErrorAction Stop
        New-PqcFinding -Id DATA-SMB -Category Data -Title 'SMB server encryption configuration' -Status Warning -EvidenceLevel Configured -Evidence @{
            EncryptData = $smb.EncryptData
            RejectUnencryptedAccess = $smb.RejectUnencryptedAccess
            EncryptionCiphers = $smb.EncryptionCiphers
        } -Remediation 'Review share settings and actual sessions. Inventory authentication and key establishment separately from symmetric ciphers.'
    } catch {
        New-PqcFinding -Id DATA-SMB -Category Data -Title 'SMB server encryption configuration' -Status Unknown
    }
    try {
        $volumes = @(Get-BitLockerVolume -ErrorAction Stop | Select-Object -First 64 MountPoint,ProtectionStatus,EncryptionMethod,VolumeStatus)
        $status = if ($volumes.Count) { 'Warning' } else { 'Unknown' }
        New-PqcFinding -Id DATA-BITLOCKER -Category Data -Title 'BitLocker volume configuration' -Status $status -EvidenceLevel Configured -Evidence $volumes -Remediation 'Review encryption and protector dependencies with the data owner. Map recovery and key wrapping separately.'
    } catch {
        New-PqcFinding -Id DATA-BITLOCKER -Category Data -Title 'BitLocker volume configuration' -Status Unknown
    }
    if ($ScanMode -eq 'Deep') {
        try {
            $main = @(Get-NetIPsecMainModeCryptoSet -PolicyStore ActiveStore -ErrorAction Stop | Select-Object -First 50 DisplayName,Proposal)
            $quick = @(Get-NetIPsecQuickModeCryptoSet -PolicyStore ActiveStore -ErrorAction Stop | Select-Object -First 50 DisplayName,Proposal)
            New-PqcFinding -Id DATA-IPSEC -Category Data -Title 'IPsec active policy proposals' -Status 'Manual Review Required' -EvidenceLevel Configured -Evidence @{ MainMode = $main; QuickMode = $quick } -Description 'Policy proposals do not establish which transform or exchange a live association selected.'
        } catch {
            New-PqcFinding -Id DATA-IPSEC -Category Data -Title 'IPsec active policy proposals' -Status Unknown
        }
    }
    New-PqcFinding -Id DATA-RETENTION -Category Data -Title 'Long-term exposure review' -Status 'Manual Review Required' -Description 'Data retention, backup and database encryption, IPsec key exchange and signing trust require workload evidence.' -Risk 'Recorded traffic using classical key exchange may remain valuable after a cryptographically relevant quantum computer becomes available.' -Remediation 'Prioritize by retention and sensitivity, then verify IKE and application encryption with system owners.'
}
