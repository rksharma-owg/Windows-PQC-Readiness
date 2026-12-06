#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$serial = [IO.Ports.SerialPort]::new('COM1',115200)
$serial.WriteTimeout = 10000
$serial.Open()
try {
    $config = Get-Content C:\OEM\guest.json -Raw | ConvertFrom-Json
    $env:PSModulePath = 'C:\OEM\test-modules;' + $env:PSModulePath
    Set-Location C:\OEM\source
    $serial.WriteLine("PQC commit $($config.Commit)")
    & .\scripts\Build-Release.ps1
    & C:\OEM\Test-Client.ps1 -Product $config.Product -Architecture $config.Architecture -ShellPath (Get-Process -Id $PID).Path | ForEach-Object { $serial.WriteLine($_) }
    & .\scripts\Test-Project.ps1
    $serial.WriteLine('PQC Pester and ScriptAnalyzer passed.')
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
