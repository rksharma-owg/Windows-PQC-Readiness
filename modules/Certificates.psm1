function ConvertTo-PqcCertificateEvidence {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,[object[]]$Catalog,[string]$Store)
    $keyOid = $Certificate.GetKeyAlgorithm()
    $signatureOid = $Certificate.SignatureAlgorithm.Value
    $key = Resolve-PqcAlgorithm $Catalog $keyOid
    $signature = Resolve-PqcAlgorithm $Catalog $signatureOid
    $bits = $null
    $publicKey = $null
    try {
        switch ($key.Name) {
            'RSA' { $publicKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Certificate) }
            'ECC' { $publicKey = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Certificate) }
            'DSA' { $publicKey = [System.Security.Cryptography.X509Certificates.DSACertificateExtensions]::GetDSAPublicKey($Certificate) }
        }
        if ($publicKey) { $bits = $publicKey.KeySize }
    } catch {
        Write-Verbose 'Public key length could not be decoded.'
    } finally {
        if ($publicKey) { $publicKey.Dispose() }
    }
    $ekus = @(
        foreach ($extension in $Certificate.Extensions) {
            if ($extension -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
                foreach ($oid in $extension.EnhancedKeyUsages) { $oid.Value }
            }
        }
    )
    [pscustomobject][ordered]@{
        Store = $Store
        Subject = $Certificate.Subject
        Issuer = $Certificate.Issuer
        PublicKey = $key.Name
        PublicKeyOid = $keyOid
        PublicKeyClass = $key.Class
        KeyBits = $bits
        Signature = $signature.Name
        SignatureOid = $signatureOid
        SignatureClass = $signature.Class
        NotAfter = $Certificate.NotAfter.ToUniversalTime().ToString('o')
        EKUs = $ekus
    }
}

function Get-PqcCertificateInventory {
    param([object[]]$Catalog,[string]$ScanMode)
    $paths = @('LocalMachine\My','CurrentUser\My','LocalMachine\Root','LocalMachine\CA','CurrentUser\Root','CurrentUser\CA')
    if ($ScanMode -eq 'Basic') { $paths = $paths[0..3] }
    $complete = $true
    $rows = @(
        foreach ($path in $paths) {
            try {
                $certs = @(Get-ChildItem -LiteralPath ('Cert:\' + $path) -ErrorAction Stop | Select-Object -First 251)
                if ($certs.Count -gt 250) { $complete = $false }
                foreach ($cert in ($certs | Select-Object -First 250)) {
                    $item = ConvertTo-PqcCertificateEvidence $cert $Catalog $path
                    if ($item.PublicKeyClass -eq 'Unknown' -or $item.SignatureClass -eq 'Unknown') { $complete = $false }
                    $item
                }
            } catch {
                $complete = $false
                Write-Verbose ('Certificate metadata unavailable for ' + $path)
            }
        }
    )
    $classical = @($rows | Where-Object { $_.PublicKeyClass -eq 'ClassicalAsymmetric' -or $_.SignatureClass -eq 'ClassicalAsymmetric' })
    $status = if ($classical.Count) { 'Warning' } elseif ($complete -and $rows.Count) { 'Pass' } else { 'Unknown' }
    $severity = if ($status -eq 'Warning') { 'Medium' } else { 'Informational' }
    $labels = @($rows | ForEach-Object {
        if ($_.KeyBits -and $_.PublicKey -eq 'RSA') { 'RSA-' + $_.KeyBits } else { $_.PublicKey }
        $_.Signature
    } | Where-Object { $_ -ne 'Unknown' } | Sort-Object -Unique)
    $algorithm = if ($labels.Count) { $labels -join ', ' } else { 'Unknown' }
    $stage = if ($rows.Count) { 'Observed' } else { 'None' }
    New-PqcFinding -Id CERT-INVENTORY -Category PKI -Title 'Certificate public keys and signatures' -Status $status -Severity $severity -Algorithm $algorithm -EvidenceLevel $stage -Evidence @{
        StoresAttempted = $paths
        Certificates = $rows
        ClassicalCertificates = $classical.Count
        CompleteWithinStoreLimits = $complete
    } -Risk 'Classical public-key dependencies require migration planning based on certificate usage and relying parties.' -Remediation 'Map certificates to workloads. Validate trust chains and relying-party support before replacing or parallelizing PKI.'
    New-PqcFinding -Id CERT-CHAINS -Category PKI -Title 'Trust chains and enterprise stores' -Status 'Manual Review Required' -Description 'The inventory lists local trust anchors and intermediates. Building chains can contact AIA or revocation endpoints and is outside collection scope.' -Remediation 'Review enterprise stores and each workload chain using approved offline or controlled PKI tooling.'
}
