#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$serial = [IO.Ports.SerialPort]::new('COM1',115200)
$serial.WriteTimeout = 10000
$serial.Open()
try {
    $config = Get-Content C:\OEM\guest.json -Raw | ConvertFrom-Json
    $env:PSModulePath = 'C:\OEM\test-modules;' + $env:PSModulePath
    $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $serial.WriteLine(('PQC guest {0}.{1}, {2}, PowerShell {3}, commit {4}' -f $os.CurrentBuildNumber,$os.UBR,$os.InstallationType,$PSVersionTable.PSVersion,$config.Commit))
    if ($os.CurrentBuildNumber -ne $config.Build -or $os.InstallationType -ne $config.Installation) {
        throw 'Guest identity differs from the requested test matrix entry.'
    }
    Set-Location C:\OEM\source
    & .\scripts\Test-Project.ps1
    $serial.WriteLine('PQC Pester and ScriptAnalyzer passed.')
    & .\scripts\Build-Release.ps1
    foreach ($scenario in @(
        @{ Script = '.\Test-PQCReadiness.ps1'; Mode = 'Basic'; Format = 'All' },
        @{ Script = '.\dist\Test-PQCReadiness.ps1'; Mode = 'Deep'; Format = 'JSON' }
    )) {
        $directory = Join-Path $env:TEMP ('pqc-' + $scenario.Mode)
        & powershell.exe -NoProfile -File $scenario.Script -ScanMode $scenario.Mode -ReportFormat $scenario.Format -OutputPath $directory -EnableCryptoSelfTest
        if ($LASTEXITCODE -ne 0) { throw "Assessment exited $LASTEXITCODE." }
        $json = Get-ChildItem -LiteralPath $directory -Filter '*.json' | Select-Object -First 1
        $findings = (Get-Content -LiteralPath $json.FullName -Raw -Encoding UTF8 | ConvertFrom-Json).Assessments[0].Findings
        $platform = $findings | Where-Object Id -eq 'PLATFORM-OS'
        if ($platform.Status -ne 'Pass' -or $platform.Evidence.Build -ne $config.Build -or $platform.Evidence.InstallationType -ne $config.Installation) {
            throw 'Assessment did not identify the expected Windows Server guest.'
        }
        foreach ($id in 'PLATFORM-CNG','PROVIDER-STORAGE','CERT-INVENTORY','TLS-POLICY','PROVIDER-KEM') {
            if ($findings.Id -notcontains $id) { throw "Missing $id." }
        }
        $kem = $findings | Where-Object Id -eq 'PROVIDER-KEM'
        if ($kem.Status -ne 'Not Tested') { throw 'Windows PowerShell 5.1 must report .NET PQC self-tests as Not Tested.' }
        if ($scenario.Mode -eq 'Deep' -and ($findings.Id -notcontains 'PLATFORM-UPDATES' -or $findings.Id -notcontains 'PLATFORM-ROLES')) {
            throw 'Deep mode did not report updates and roles.'
        }
        $serial.WriteLine(('PQC {0} scan passed with {1} findings. {2}' -f $scenario.Mode,@($findings).Count,
            (($findings | Where-Object Id -in 'PLATFORM-CNG','PLATFORM-ROLES','PROVIDER-STORAGE','CERT-INVENTORY','TLS-POLICY','PROVIDER-KEM' | ForEach-Object { $_.Id + '=' + $_.Status }) -join ', ')))
    }
    $serial.WriteLine('PQC_GUEST_PASS')
} catch {
    $serial.WriteLine(('PQC_GUEST_FAIL: ' + $_.Exception.Message))
    if (Test-Path C:\OEM\pqc-test.log) {
        $serial.WriteLine(((Get-Content C:\OEM\pqc-test.log -Tail 60) -join [Environment]::NewLine))
    }
    exit 1
} finally {
    $serial.Close()
}
