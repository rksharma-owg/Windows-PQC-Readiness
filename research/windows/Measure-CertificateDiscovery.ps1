#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Collector,
    [Parameter(Mandatory)][string]$OutputPath
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Use an isolated Windows lab or an ephemeral Windows runner.' }
$Collector = (Resolve-Path -LiteralPath $Collector).Path
$collectorHash = (Get-FileHash -LiteralPath $Collector -Algorithm SHA256).Hash
if ($collectorHash -ne '93025d3c77d3514bc9391073237e69d914ccfc990e2d6e37b8288dbbd9b9c491') {
    throw 'Collector must match the published v1.0.2 standalone asset.'
}
$fixtures = Get-Content (Join-Path $PSScriptRoot fixtures.json) -Raw | ConvertFrom-Json
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('pqc-fixture-' + [guid]::NewGuid())
$null = New-Item -ItemType Directory -Path $temporary
$store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
$inserted = [System.Collections.Generic.List[System.Security.Cryptography.X509Certificates.X509Certificate2]]::new()
$hashes = @{}
try {
    $store.Open('ReadWrite')
    foreach ($fixture in $fixtures) {
        $subject = 'CN=PQC-Research-Fixture-' + $fixture.id
        if (@($store.Certificates | Where-Object Subject -EQ $subject).Count -ne 0) {
            throw "Refusing to alter a store already containing fixture subject $subject."
        }
    }
    foreach ($fixture in $fixtures | Where-Object present) {
        $subject = 'CN=PQC-Research-Fixture-' + $fixture.id
        $sha = [System.Security.Cryptography.HashAlgorithmName]::SHA256
        if ($fixture.key -eq 'RSA') {
            $key = [System.Security.Cryptography.RSA]::Create([int]$fixture.bits)
            $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                $subject, $key, $sha, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        } else {
            $curve = if ($fixture.bits -eq 256) {
                [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256
            } else { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP384 }
            $key = [System.Security.Cryptography.ECDsa]::Create($curve)
            $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($subject, $key, $sha)
        }
        try {
            $signed = $request.CreateSelfSigned([datetimeoffset]'2025-01-01Z', [datetimeoffset]'2035-01-01Z')
            try {
                $public = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($signed.RawData)
                $inserted.Add($public)
                if ($public.HasPrivateKey -or $public.GetKeyAlgorithm() -ne $fixture.keyOid -or
                    $public.SignatureAlgorithm.Value -ne $fixture.signatureOid) { throw "Malformed fixture $subject." }
                $der = Join-Path $temporary ($fixture.id + '.cer')
                [IO.File]::WriteAllBytes($der, $public.RawData)
                $hashes[$fixture.id] = (Get-FileHash -LiteralPath $der -Algorithm SHA256).Hash
                $store.Add($public)
            } finally { $signed.Dispose() }
        } finally { $key.Dispose() }
    }
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $revision = Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' UBR
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $administrator = [System.Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
            [System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } finally { $identity.Dispose() }

    $runs = foreach ($attempt in 1..3) {
        $started = [datetimeoffset]::UtcNow
        $found = @{}
        # certutil is a separate inventory path. Verify each candidate immediately before collection.
        foreach ($fixture in $fixtures) {
            $subject = 'PQC-Research-Fixture-' + $fixture.id
            $query = if ($fixture.present) {
                ($inserted | Where-Object Subject -EQ "CN=$subject").Thumbprint
            } else { $subject }
            $null = & certutil.exe -user -store My $query 2>&1
            $found[$fixture.id] = $LASTEXITCODE -eq 0
            if ($found[$fixture.id] -ne $fixture.present) { throw "certutil reference mismatch for $subject." }
        }

        $reportDir = Join-Path $temporary "run-$attempt"
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        & $Collector -ScanMode Basic -ReportFormat JSON -OutputPath $reportDir | Out-Null
        $watch.Stop()
        if ($LASTEXITCODE -ne 0) { throw "Collector exited with code $LASTEXITCODE." }
        $report = Get-ChildItem $reportDir -Filter '*.json' | Get-Content -Raw | ConvertFrom-Json
        $inventory = @($report.Assessments[0].Findings | Where-Object Id -EQ 'CERT-INVENTORY')
        if ($inventory.Count -ne 1) { throw 'Expected a single certificate inventory finding.' }
        $rows = @($inventory[0].Evidence.Certificates | Where-Object Store -EQ 'CurrentUser\My')
        $observations = foreach ($fixture in $fixtures) {
            $subject = 'CN=PQC-Research-Fixture-' + $fixture.id
            $matchedRows = @($rows | Where-Object Subject -EQ $subject)
            if ($matchedRows.Count -gt 1) { throw "Ambiguous fixture identity: $subject." }
            $row = $matchedRows | Select-Object -First 1
            [ordered]@{
                id = $fixture.id
                expected = $found[$fixture.id]
                observed = $matchedRows.Count -eq 1
                publicDerSha256 = $hashes[$fixture.id]
                keyOid = $row.PublicKeyOid
                signatureOid = $row.SignatureOid
                classificationCorrect = if ($row -and $fixture.present) {
                    $row.PublicKeyOid -eq $fixture.keyOid -and $row.SignatureOid -eq $fixture.signatureOid -and
                    $row.PublicKey -eq $fixture.key -and $row.Signature -eq $fixture.signature -and
                    $row.KeyBits -eq $fixture.bits -and $row.PublicKeyClass -eq 'ClassicalAsymmetric' -and
                    $row.SignatureClass -eq 'ClassicalAsymmetric'
                } else { $null }
            }
        }
        [ordered]@{
            attempt = $attempt
            startedUtc = $started.ToString('o')
            collectorMs = [int64]$watch.ElapsedMilliseconds
            fixtureComparisonCompleted = $true
            boundedCertificateInventoryComplete = $inventory[0].Evidence.CompleteWithinStoreLimits
            observations = @($observations)
        }
    }
    [ordered]@{
        schema = 1
        os = $os.Caption
        osBuild = "$($os.BuildNumber).$revision"
        osArchitecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        processArchitecture = [System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()
        powerShell = $PSVersionTable.PSVersion.ToString()
        runtime = [System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription
        isAdministrator = $administrator
        collectorSha256 = $collectorHash.ToLowerInvariant()
        fixtureManifestSha256 = (Get-FileHash (Join-Path $PSScriptRoot fixtures.json) -Algorithm SHA256).Hash.ToLowerInvariant()
        runs = @($runs)
    } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputPath -Encoding utf8
} finally {
    try {
        foreach ($certificate in $inserted) {
            try { $store.Remove($certificate) } finally { $certificate.Dispose() }
        }
    } finally {
        $store.Dispose()
        Remove-Item -LiteralPath $temporary -Recurse -Force
    }
}
