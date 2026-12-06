function Get-PqcAgility {
    $policy = Read-PqcRegistry 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002'
    $status = if ($policy.State -eq 'Present') { 'Warning' } else { 'Unknown' }
    New-PqcFinding -Id AGILITY-POLICY -Category Agility -Title 'Centralized Schannel configuration evidence' -Status $status -Evidence @{ PolicyKey = $policy.State } -Remediation 'Identify policy ownership, exceptions and application-specific controls.'
    New-PqcFinding -Id AGILITY-MANUAL -Category Agility -Title 'Migration governance and agility' -Status 'Manual Review Required' -Remediation 'Assign owners, inventory hardcoded and vendor-managed dependencies, and rehearse certificate rotation and rollback.'
}
