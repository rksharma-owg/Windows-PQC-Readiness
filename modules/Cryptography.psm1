function Resolve-PqcAlgorithm {
    param([object[]]$Catalog,[string]$Identifier)
    foreach ($entry in $Catalog) {
        if ($Identifier -and ($entry.Oids -contains $Identifier -or $entry.Name -eq $Identifier)) {
            return $entry
        }
    }
    [pscustomobject]@{ Name = 'Unknown'; Class = 'Unknown'; Oids = @() }
}

function Get-PqcCryptoInventory {
    param([object[]]$CertificateEvidence,[object[]]$ProviderEvidence,[object[]]$TlsEvidence)
    $entries = @(
        foreach ($finding in @($CertificateEvidence) + @($ProviderEvidence) + @($TlsEvidence)) {
            if ($finding.EvidenceLevel -ne 'None' -and $finding.Algorithm -ne 'Unknown') {
                [pscustomobject]@{ Check = $finding.Id; Algorithm = $finding.Algorithm; Stage = $finding.EvidenceLevel }
            }
        }
    )
    $status = if ($entries.Count) { 'Pass' } else { 'Unknown' }
    New-PqcFinding -Id CRYPTO-INVENTORY -Category Inventory -Title 'Cryptographic evidence inventory' -Status $status -Evidence $entries -Description 'Inventory from the accessible certificate, provider and TLS checks. A pass means evidence was collected.' -Remediation 'Combine host observations with application and data-flow inventories.'
}
