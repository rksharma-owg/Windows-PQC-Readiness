#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
foreach ($module in Get-ChildItem (Join-Path $root 'modules') -Filter '*.psm1') {
    . ([scriptblock]::Create([IO.File]::ReadAllText($module.FullName)))
}
$policy = Get-Content (Join-Path $root 'config/scoring-policy.json') -Raw | ConvertFrom-Json
$references = Get-Content (Join-Path $root 'config/compliance-mapping.json') -Raw | ConvertFrom-Json
$findings = @(
    New-PqcFinding -Id PLATFORM-CNG -Category Platform -Title 'Native Windows PQC provider capability' -Status Pass -Algorithm 'ML-KEM, ML-DSA' -EvidenceLevel Available -Confidence High -Evidence @{ Provider = 'Microsoft Primitive Provider'; Algorithms = @('ML-KEM','ML-DSA') }
    New-PqcFinding -Id CRYPTO-INVENTORY -Category Inventory -Title 'Cryptographic evidence inventory' -Status Pass -Evidence @{ Observed = @('RSA-2048','ECDSA'); Configured = @('AES-256'); Available = @('ML-KEM','ML-DSA') }
    New-PqcFinding -Id CERT-INVENTORY -Category PKI -Title 'Classical certificate dependencies' -Status Warning -Severity Medium -Algorithm 'RSA-2048, ECDSA' -EvidenceLevel Observed -Confidence High -Evidence @{ Subject = 'CN=service.example.test'; Store = 'LocalMachine/My'; PublicKeyOid = '1.2.840.113549.1.1.1'; KeyBits = 2048 } -Remediation 'Identify consumers, test a parallel certificate chain and validate renewal.'
    New-PqcFinding -Id TLS-ENDPOINT -Category TLS -Title 'Endpoint TLS handshake' -Status Warning -Severity Medium -Algorithm X25519 -EvidenceLevel Validated -Evidence @{ Protocol = 'TLSv1.3'; Group = 'X25519'; Cipher = 'TLS_AES_256_GCM_SHA384' } -Remediation 'Test hybrid key exchange from representative clients.'
    New-PqcFinding -Id TLS-POLICY -Category TLS -Title 'Schannel overrides' -Status Warning -Severity Low -EvidenceLevel Configured -Evidence @{ ServerProtocol = 'TLS 1.2'; HybridGroup = 'Unconfirmed' } -Remediation 'Review the loaded policy before enabling a hybrid group.'
    New-PqcFinding -Id APP-SERVICES -Category Applications -Title 'Application upgrade dependencies' -Status Warning -Severity Low -Evidence @{ Services = @('IIS','WinRM') } -Remediation 'Confirm vendor support and test application negotiation.'
    New-PqcFinding -Id AGILITY-POLICY -Category Agility -Title 'Centralized policy evidence' -Status Warning -EvidenceLevel Configured
    New-PqcFinding -Id AGILITY-MANUAL -Category Agility -Title 'Migration governance' -Status 'Manual Review Required' -Remediation 'Assign owners for migration and rollback.'
    New-PqcFinding -Id DATA-SMB -Category Data -Title 'SMB encryption evidence' -Status Warning -EvidenceLevel Configured -Evidence @{ EncryptData = $true; Cipher = 'AES-256-GCM' }
    New-PqcFinding -Id DATA-BITLOCKER -Category Data -Title 'BitLocker inventory' -Status Unknown
)
foreach ($finding in $findings) { $finding.Timestamp = '2026-12-06T00:00:00Z' }
Add-PqcStandardMapping $findings $references
$report = [pscustomobject]@{
    SchemaVersion = '1.0'
    GeneratedAt = '2026-12-06T00:00:00Z'
    DataClassification = 'Synthetic example. No actual server was assessed.'
    Assessments = @([pscustomobject]@{ Target = 'server-001'; Findings = $findings; Readiness = Get-PqcScore $findings $policy })
    Standards = @($references)
    Limitations = @('Demonstration data. Use a real assessment before prioritizing migration.', 'Validate the full client-to-server and certificate lifecycle before declaring a workload ready.')
}
$temporary = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
try {
    Write-PqcReport $report All $temporary
    foreach ($file in Get-ChildItem -LiteralPath $temporary -File) {
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $root ('examples/sample-report' + $file.Extension)) -Force
    }
} finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
}
