#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$output = Join-Path $root 'dist'
$null = [IO.Directory]::CreateDirectory($output)
$entry = [IO.File]::ReadAllText((Join-Path $root 'Test-PQCReadiness.ps1'))
$source = (Get-ChildItem -LiteralPath (Join-Path $root 'modules') -Filter '*.psm1' | Sort-Object Name |
    ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join [Environment]::NewLine
$sourceLines = @(
    '$source = @('
    foreach ($line in ($source -split '\r?\n')) {
        "    '" + $line.Replace("'", "''") + "'"
    }
    ') -join "`n"'
    '$settings = @{}'
    foreach ($name in 'algorithms','platform-support','scoring-policy','compliance-mapping') {
        '$settings["' + $name + '"] = @' + "'" + "`n" + [IO.File]::ReadAllText((Join-Path $root "config/$name.json")) + "`n" + "'@"
    }
)
$pattern = [regex]'(?ms)^    # BEGIN SOURCE LOADER\r?\n.*?^    # END SOURCE LOADER'
$marker = $pattern.Match($entry)
if (-not $marker.Success -or $marker.NextMatch().Success) { throw 'Standalone source markers are missing or ambiguous.' }
$standalone = $entry.Substring(0,$marker.Index) + ($sourceLines -join "`n") + $entry.Substring($marker.Index + $marker.Length)
$standaloneFile = Join-Path $output 'Test-PQCReadiness.ps1'
[IO.File]::WriteAllText($standaloneFile,$standalone,[Text.UTF8Encoding]::new($true))
$zip = Join-Path $output 'Windows-PQC-Readiness.zip'
$files = @('Test-PQCReadiness.ps1','README.md','LICENSE','SECURITY.md','CONTRIBUTING.md','CODE_OF_CONDUCT.md','CHANGELOG.md','ROADMAP.md','modules','config','docs','examples','schemas','assets')
Compress-Archive -LiteralPath @($files | ForEach-Object { Join-Path $root $_ }) -DestinationPath $zip -Force
$checksums = foreach ($path in $standaloneFile,$zip) {
    (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + (Split-Path $path -Leaf)
}
[IO.File]::WriteAllLines((Join-Path $output 'SHA256SUMS.txt'),[string[]]$checksums)
