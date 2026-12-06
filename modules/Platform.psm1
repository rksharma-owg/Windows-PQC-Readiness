function Resolve-PqcPlatformIdentity {
    param([int]$ProductType,[string]$Build,$Matrix)
    $family = switch ($ProductType) {
        1 { 'Client' }
        2 { 'Server' }
        3 { 'Server' }
        default { 'Unknown' }
    }
    $release = switch ($family) {
        'Client' { $Matrix.Clients | Where-Object Build -eq $Build | Select-Object -First 1 }
        'Server' { $Matrix.Servers | Where-Object Build -eq $Build | Select-Object -First 1 }
    }
    $displayName = 'Unknown'
    if ($release) {
        $prefix = if ($family -eq 'Server') { 'Windows Server' } else { 'Windows' }
        $displayName = "$prefix $($release.Release)"
    }
    $status = if ($release) { 'Pass' } else { 'Unknown' }
    [pscustomobject]@{ Family = $family; Release = $displayName; Status = $status }
}

function Resolve-PqcArchitecture {
    param([Nullable[int]]$ProcessorArchitecture,[bool]$Is64BitOS,[string]$RuntimeOSArchitecture,[string]$ProcessArchitecture)
    $names = @{ AMD64='X64'; X64='X64'; ARM64='Arm64'; X86='X86'; ARM='Arm' }
    $processorNames = @{ 0='X86'; 5='Arm'; 9='X64'; 12='Arm64' }
    $native = $names[$RuntimeOSArchitecture]
    if ($null -ne $ProcessorArchitecture -and $processorNames.ContainsKey([int]$ProcessorArchitecture)) {
        $native = $processorNames[[int]$ProcessorArchitecture]
    }
    if (-not $Is64BitOS) {
        if ($native -eq 'X64') { $native = 'X86' }
        if ($native -eq 'Arm64') { $native = 'Arm' }
    }
    $process = $names[$ProcessArchitecture]
    if (-not $native) { $native = 'Unknown' }
    if (-not $process) { $process = 'Unknown' }
    [pscustomobject]@{ OS = $native; Process = $process }
}

function Get-PqcPlatform {
    param($Matrix, [string]$ScanMode)
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        New-PqcFinding -Id PLATFORM-OS -Category Platform -Title 'Windows Server platform' -Status Unknown -Description 'Local Windows inventory requires Windows.' -Remediation 'Run on Windows Server or use an existing Windows PowerShell remoting session.'
        return
    }
    $reg = Read-PqcRegistry 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = $null
    try { $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property Caption,Version,ProductType,OSArchitecture,BuildNumber -OperationTimeoutSec 10 -ErrorAction Stop } catch {
        Write-Verbose 'Windows operating system CIM query unavailable.'
    }
    $identity = Resolve-PqcPlatformIdentity -ProductType $os.ProductType -Build $os.BuildNumber -Matrix $Matrix
    $processor = $null
    try {
        $processor = Get-CimInstance -ClassName Win32_Processor -Property Architecture -OperationTimeoutSec 10 -ErrorAction Stop | Select-Object -First 1
    } catch {
        Write-Verbose 'Windows processor architecture CIM query unavailable.'
    }
    $processArchitecture = $env:PROCESSOR_ARCHITECTURE
    $runtimeArchitecture = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $processArchitecture }
    $runtimeInformation = 'System.Runtime.InteropServices.RuntimeInformation' -as [type]
    if ($runtimeInformation) {
        $runtimeArchitecture = $runtimeInformation::OSArchitecture.ToString()
        $processArchitecture = $runtimeInformation::ProcessArchitecture.ToString()
    }
    $architecture = Resolve-PqcArchitecture -ProcessorArchitecture $processor.Architecture -Is64BitOS ([Environment]::Is64BitOperatingSystem) -RuntimeOSArchitecture $runtimeArchitecture -ProcessArchitecture $processArchitecture
    $evidence = [ordered]@{
        Caption = $os.Caption
        Edition = $reg.Values.EditionID
        InstallationType = $reg.Values.InstallationType
        ProductType = $os.ProductType
        PlatformFamily = $identity.Family
        Release = $identity.Release
        DisplayVersion = $reg.Values.DisplayVersion
        Build = $os.BuildNumber
        UBR = $reg.Values.UBR
        OSVersion = $os.Version
        Architecture = $architecture.OS
        ProcessArchitecture = $architecture.Process
        PowerShell = $PSVersionTable.PSVersion.ToString()
        RuntimeVersion = [Environment]::Version.ToString()
        FrameworkRelease = (Read-PqcRegistry 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Values.Release
    }
    $title = switch ($identity.Family) {
        'Client' { 'Windows client platform' }
        'Server' { 'Windows Server platform' }
        default { 'Windows platform' }
    }
    New-PqcFinding -Id PLATFORM-OS -Category Platform -Title $title -Status $identity.Status -Evidence $evidence -EvidenceLevel Observed -Description 'Build and edition are advisory inputs. Native capability is measured separately.'
    $prerequisites = if ($identity.Family -eq 'Server') { $Matrix.Features } elseif ($identity.Release -eq 'Windows 11') { $Matrix.ClientFeatures }
    if ($prerequisites) {
        New-PqcFinding -Id PLATFORM-PREREQUISITES -Category Platform -Title 'Documented PQC prerequisites' -Status 'Manual Review Required' -Evidence @($prerequisites) -Remediation 'Compare the full build and update history with the relevant feature source and validate at runtime.'
    } else {
        New-PqcFinding -Id PLATFORM-PREREQUISITES -Category Platform -Title 'Documented PQC prerequisites' -Status Unknown -Description 'No platform-specific prerequisite is recorded for this release. Review the measured provider evidence separately.'
    }
    if ($ScanMode -eq 'Deep') {
        try {
            $updates = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -Property HotFixID,InstalledOn -OperationTimeoutSec 10 -ErrorAction Stop |
                Select-Object -First 100 HotFixID,InstalledOn)
            New-PqcFinding -Id PLATFORM-UPDATES -Category Platform -Title 'Reported Windows hotfixes' -Status Pass -Evidence $updates -EvidenceLevel Observed -Description 'Quick Fix Engineering reports a subset of installed updates.'
        } catch {
            New-PqcFinding -Id PLATFORM-UPDATES -Category Platform -Title 'Reported Windows hotfixes' -Status Unknown
        }
        if ($identity.Family -eq 'Client') {
            New-PqcFinding -Id PLATFORM-ROLES -Category Platform -Title 'Installed server roles and features' -Status 'Not Applicable' -Description 'Server Manager role inventory applies to Windows Server.'
            return
        }
        try {
            $features = @(Get-WindowsFeature -ErrorAction Stop | Where-Object Installed | Select-Object -First 150 Name)
            New-PqcFinding -Id PLATFORM-ROLES -Category Platform -Title 'Installed server roles and features' -Status Pass -Evidence $features -EvidenceLevel Observed
        } catch {
            New-PqcFinding -Id PLATFORM-ROLES -Category Platform -Title 'Installed server roles and features' -Status Unknown
        }
    }
}
