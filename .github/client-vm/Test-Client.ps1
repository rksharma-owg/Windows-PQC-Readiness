#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$Product,
    [Parameter(Mandatory)][ValidateSet('X64','Arm64')][string]$Architecture,
    [Parameter(Mandatory)][string]$ShellPath
)
$ErrorActionPreference = 'Stop'
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cpu = @(Get-CimInstance -ClassName Win32_Processor | Select-Object -ExpandProperty Architecture -Unique)
$registry = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$expectedCpu = if ($Architecture -eq 'Arm64') { 12 } else { 9 }
if ($os.ProductType -ne 1 -or $os.Caption -notmatch "\bWindows $Product\b" -or $cpu -notcontains $expectedCpu) {
    throw "Unexpected guest: $($os.Caption), product type $($os.ProductType), CPU $cpu"
}
try { $processArchitecture = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString() }
catch { $processArchitecture = $env:PROCESSOR_ARCHITECTURE }
if ($PSVersionTable.PSEdition -eq 'Core' -and $processArchitecture -ne $Architecture) {
    throw "PowerShell 7 is running as $processArchitecture on $Architecture."
}
"PQC guest $($os.Caption), $($os.BuildNumber).$($registry.UBR), $Architecture, PowerShell $($PSVersionTable.PSVersion) process $processArchitecture, version $($registry.DisplayVersion)"
foreach ($scenario in @(
    @{ Script = './Test-PQCReadiness.ps1'; Mode = 'Basic'; Format = 'All' }
    @{ Script = './dist/Test-PQCReadiness.ps1'; Mode = 'Deep'; Format = 'JSON' }
)) {
    $directory = Join-Path $env:TEMP ('pqc-client-' + [guid]::NewGuid().ToString('N'))
    try {
        $null = & $ShellPath -NoProfile -File $scenario.Script -ScanMode $scenario.Mode -ReportFormat $scenario.Format -OutputPath $directory -EnableCryptoSelfTest
        if ($LASTEXITCODE -ne 0) { throw "Assessment exited $LASTEXITCODE." }
        $files = @(Get-ChildItem -LiteralPath $directory)
        if ($scenario.Format -eq 'All' -and ($files.Extension -notcontains '.csv' -or $files.Extension -notcontains '.html')) {
            throw 'Basic scan did not produce all formats.'
        }
        $json = $files | Where-Object Extension -eq '.json' | Select-Object -First 1
        $findings = (Get-Content -LiteralPath $json.FullName -Raw -Encoding UTF8 | ConvertFrom-Json).Assessments[0].Findings
        $platform = $findings | Where-Object Id -eq 'PLATFORM-OS'
        if ($platform.Status -ne 'Pass' -or $platform.Evidence.Build -ne $os.BuildNumber -or
            $platform.Evidence.ProductType -ne 1 -or $platform.Evidence.PlatformFamily -ne 'Client' -or
            $platform.Evidence.Release -ne "Windows $Product" -or $platform.Evidence.Architecture -ne $Architecture -or
            $platform.Evidence.ProcessArchitecture -ne ($processArchitecture -replace '^AMD64$','X64')) {
            throw "Assessment did not retain the client OS or process identity. $($platform.Evidence | ConvertTo-Json -Compress)"
        }
        foreach ($id in 'PLATFORM-CNG','PROVIDER-STORAGE','CERT-INVENTORY','TLS-POLICY','PROVIDER-KEM') {
            if ($findings.Id -notcontains $id) { throw "Missing $id." }
        }
        if ($scenario.Mode -eq 'Deep') {
            $roles = $findings | Where-Object Id -eq 'PLATFORM-ROLES'
            if ($findings.Id -notcontains 'PLATFORM-UPDATES' -or $roles.Status -ne 'Not Applicable') {
                throw 'Deep mode did not distinguish client update and server-role collection.'
            }
        }
        "PQC $($scenario.Mode) passed. Platform status=$($platform.Status), architecture=$($platform.Evidence.Architecture), findings=$(@($findings).Count)"
        $findings | Where-Object Id -in 'PLATFORM-CNG','PROVIDER-STORAGE','PROVIDER-KEM','PROVIDER-MLDSA','PROVIDER-SLHDSA','PLATFORM-ROLES' | ForEach-Object {
            "PQC $($_.Id)=$($_.Status) stage=$($_.EvidenceLevel)"
        }
    } finally {
        if (Test-Path -LiteralPath $directory) { Remove-Item -LiteralPath $directory -Force -Recurse }
    }
}
