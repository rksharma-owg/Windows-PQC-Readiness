$ErrorActionPreference = 'Stop'
$os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$PSVersionTable | Out-Host
$os | Select-Object ProductName,InstallationType,CurrentBuildNumber,UBR | Format-List
if ($os.InstallationType -ne 'Server Core' -or $os.CurrentBuildNumber -ne '20348') {
    throw 'The actual container does not match the Server Core 2022 test target.'
}
& powershell.exe -NoProfile -File C:\pqc\Test-PQCReadiness.ps1 -ScanMode Deep -ReportFormat All -OutputPath C:\pqc-test-output
if ($LASTEXITCODE) { throw "Assessment failed with exit $LASTEXITCODE." }
$files = Get-ChildItem C:\pqc-test-output
foreach ($format in '.json','.html','.csv') {
    if ($files.Extension -notcontains $format) { throw "No $format report." }
}
$json = $files | Where-Object Extension -eq '.json' | Select-Object -First 1
$findings = (Get-Content -LiteralPath $json.FullName -Raw | ConvertFrom-Json).Assessments[0].Findings
$platform = $findings | Where-Object Id -eq 'PLATFORM-OS'
if ($platform.Evidence.InstallationType -ne 'Server Core') { throw 'Report did not retain the installation type.' }
$findings | Select-Object Id,Status | Format-Table -AutoSize
