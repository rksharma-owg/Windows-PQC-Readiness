function New-PqcFinding {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSUseShouldProcessForStateChangingFunctions", "", Justification="Constructs an in-memory result without changing system state.")]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][ValidateSet('Pass','Fail','Warning','Unknown','Not Applicable','Not Tested','Manual Review Required')][string]$Status,
        [ValidateSet('Critical','High','Medium','Low','Informational')][string]$Severity = 'Informational',
        [string]$Description = $Title,
        [string]$Component = 'Local system',
        [string]$Algorithm = 'Unknown',
        [string]$Configuration = 'Unknown',
        [object]$Evidence = $null,
        [string]$Risk = 'No quantum-specific conclusion from this check.',
        [ValidateSet('High','Medium','Low')][string]$Confidence = 'Low',
        [ValidateSet('None','Available','Configured','Observed','Validated')][string]$EvidenceLevel = 'None',
        [string]$Remediation = 'Review this control in its documented scope.',
        [string]$Priority = 'Review'
    )
    [pscustomobject][ordered]@{
        Id = $Id
        Category = $Category
        Title = $Title
        Description = $Description
        Status = $Status
        Severity = $Severity
        Component = $Component
        Algorithm = $Algorithm
        Configuration = $Configuration
        Evidence = $Evidence
        Risk = $Risk
        Confidence = $Confidence
        EvidenceLevel = $EvidenceLevel
        Standards = @()
        Remediation = $Remediation
        Priority = $Priority
        References = @()
        Timestamp = [datetime]::UtcNow.ToString('o')
    }
}

function Read-PqcRegistry {
    param([string]$Path)
    try {
        [pscustomobject]@{ State = 'Present'; Values = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop }
    } catch {
        $state = if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { 'Absent' } else { 'Unavailable' }
        [pscustomobject]@{ State = $state; Values = $null }
    }
}

function Get-PqcService {
    param([string]$Name)
    try {
        $items = @(Get-Service -Name $Name -ErrorAction Stop)
        [pscustomobject]@{ State = 'Present'; Items = $items }
    } catch {
        $state = if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') { 'Absent' } else { 'Unavailable' }
        [pscustomobject]@{ State = $state; Items = @() }
    }
}
