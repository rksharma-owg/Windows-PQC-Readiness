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
    $release = $Matrix.Servers | Where-Object { $_.Build -eq $os.BuildNumber } | Select-Object -First 1
    $status = if ($os -and $os.ProductType -in 2,3 -and $release) { 'Pass' } else { 'Unknown' }
    $architecture = if ($os.OSArchitecture) { $os.OSArchitecture } else { $env:PROCESSOR_ARCHITECTURE }
    $evidence = [ordered]@{
        Caption = $os.Caption
        Edition = $reg.Values.EditionID
        InstallationType = $reg.Values.InstallationType
        ProductType = $os.ProductType
        Build = $os.BuildNumber
        UBR = $reg.Values.UBR
        OSVersion = $os.Version
        Architecture = $architecture
        PowerShell = $PSVersionTable.PSVersion.ToString()
        RuntimeVersion = [Environment]::Version.ToString()
        FrameworkRelease = (Read-PqcRegistry 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Values.Release
    }
    New-PqcFinding -Id PLATFORM-OS -Category Platform -Title 'Windows Server platform' -Status $status -Evidence $evidence -EvidenceLevel Observed -Description 'Build and edition are advisory inputs. Native capability is measured separately.'
    New-PqcFinding -Id PLATFORM-PREREQUISITES -Category Platform -Title 'Documented PQC prerequisites' -Status 'Manual Review Required' -Evidence $Matrix.Features -Remediation 'Compare the full build and update history with the relevant feature source and validate at runtime.'
    if ($ScanMode -eq 'Deep') {
        try {
            $updates = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -Property HotFixID,InstalledOn -OperationTimeoutSec 10 -ErrorAction Stop |
                Select-Object -First 100 HotFixID,InstalledOn)
            New-PqcFinding -Id PLATFORM-UPDATES -Category Platform -Title 'Reported Windows hotfixes' -Status Pass -Evidence $updates -EvidenceLevel Observed -Description 'Quick Fix Engineering reports a subset of installed updates.'
        } catch {
            New-PqcFinding -Id PLATFORM-UPDATES -Category Platform -Title 'Reported Windows hotfixes' -Status Unknown
        }
        try {
            $features = @(Get-WindowsFeature -ErrorAction Stop | Where-Object Installed | Select-Object -First 150 Name)
            New-PqcFinding -Id PLATFORM-ROLES -Category Platform -Title 'Installed server roles and features' -Status Pass -Evidence $features -EvidenceLevel Observed
        } catch {
            New-PqcFinding -Id PLATFORM-ROLES -Category Platform -Title 'Installed server roles and features' -Status Unknown
        }
    }
}
