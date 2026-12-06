function ConvertTo-PqcEndpoint {
    param([string]$Value)
    if ($Value -notmatch '^(?:\[(?<ipv6>[0-9a-fA-F:.]+)\]|(?<host>[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?)):(?<port>[0-9]{1,5})$') {
        throw 'TLS endpoint must be a DNS name or IP and port, with brackets around IPv6.'
    }
    $port = [int]$Matches.port
    $address = $null
    $name = $Matches.host
    if ($Matches.ipv6) {
        $name = $Matches.ipv6
        if (-not [Net.IPAddress]::TryParse($name,[ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6) {
            throw 'Invalid IPv6 endpoint.'
        }
    }
    if ($port -lt 1 -or $port -gt 65535 -or $name -match '\.\.') { throw 'Invalid TLS endpoint.' }
    [pscustomobject]@{ Host = $name; Port = $port; Address = $Value; IsIp = [Net.IPAddress]::TryParse($name,[ref]$address) }
}

function Invoke-PqcBoundedProcess {
    param([string]$Executable,[string[]]$Arguments,[int]$TimeoutSeconds)
    # Callers supply fixed tokens and validated endpoint names only.
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $Executable
    $info.Arguments = $Arguments -join ' '
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.CreateNoWindow = $true
    $process = [Diagnostics.Process]::Start($info)
    try {
        $process.StandardInput.Close()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { Write-Verbose 'Local command exited before cancellation.' }
            throw 'Local command timed out.'
        }
        if (-not [Threading.Tasks.Task]::WaitAll(@($stdout,$stderr),1000)) { throw 'Local command output did not close.' }
        [pscustomobject]@{ ExitCode = $process.ExitCode; Output = $stdout.Result + "`n" + $stderr.Result }
    } finally {
        $process.Dispose()
    }
}

function ConvertFrom-PqcHandshake {
    param([string]$Output)
    $values = @{}
    foreach ($field in @{
        Protocol = 'Protocol version'
        Cipher = 'Ciphersuite'
        Group = 'Negotiated TLS1\.3 group|Negotiated group|Peer Temp Key|Server Temp Key'
        Signature = 'Signature type|Peer signature type|Signature algorithm'
        Verification = 'Verification'
    }.GetEnumerator()) {
        $match = [regex]::Match($Output, ('(?im)^\s*(?:' + $field.Value + '):[ \t]*([^\r\n]{1,180})'))
        if ($match.Success) { $values[$field.Key] = $match.Groups[1].Value.Trim() }
    }
    $class = switch -Regex ($values.Group) {
        '^(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|x25519_mlkem768|secp256r1_mlkem768|secp384r1_mlkem1024)$' { 'Hybrid'; break }
        '^ML-?KEM(512|768|1024)$' { 'PQC'; break }
        '^(X25519|X448|secp(256|384|521)r1|prime256v1|P-(256|384|521)|ffdhe(2048|3072|4096|6144|8192))(, \d+ bits)?$|^ECDH, (prime256v1|secp(384|521)r1|P-(256|384|521)), \d+ bits$' { 'Classical'; break }
        default { 'Unknown' }
    }
    [pscustomobject]@{ Protocol = $values.Protocol; Cipher = $values.Cipher; Group = $values.Group; Signature = $values.Signature; Verification = $values.Verification; Class = $class }
}

function Get-PqcTlsEndpointFinding {
    param($Endpoint,[string]$Executable,[int]$TimeoutSeconds)
    if (-not $Executable) {
        New-PqcFinding -Id TLS-ENDPOINT -Category TLS -Title 'Endpoint TLS handshake' -Status 'Not Tested' -Component $Endpoint.Address -Description 'OpenSSL executable unavailable.' -Remediation 'Supply an approved OpenSSL executable on PATH.'
        return
    }
    try {
        $version = Invoke-PqcBoundedProcess $Executable @('version') $TimeoutSeconds
        if ($version.ExitCode -ne 0 -or $version.Output -notmatch '(?m)^OpenSSL\s+[0-9]') { throw 'Unsupported OpenSSL executable.' }
        $toolVersion = ($version.Output -split '\r?\n')[0]
        $identity = if ($Endpoint.IsIp) { @('-verify_ip',$Endpoint.Host) } else { @('-servername',$Endpoint.Host,'-verify_hostname',$Endpoint.Host) }
        $result = Invoke-PqcBoundedProcess $Executable (@('s_client','-connect',$Endpoint.Address,'-brief','-verify_return_error') + $identity) $TimeoutSeconds
        $parsed = ConvertFrom-PqcHandshake $result.Output
        $observed = $result.ExitCode -eq 0 -and $parsed.Protocol -and $parsed.Verification -eq 'OK'
        $known = $observed -and $parsed.Class -ne 'Unknown'
        $status = if (-not $known) { 'Unknown' } elseif ($parsed.Class -eq 'Classical') { 'Warning' } else { 'Pass' }
        $stage = if ($known) { 'Validated' } elseif ($observed) { 'Observed' } else { 'None' }
        $severity = if ($status -eq 'Warning') { 'Medium' } else { 'Informational' }
        $confidence = if ($known) { 'High' } else { 'Low' }
        $group = if ($known) { $parsed.Group } else { 'Unknown' }
        New-PqcFinding -Id TLS-ENDPOINT -Category TLS -Title 'Endpoint TLS handshake' -Status $status -Severity $severity -Confidence $confidence -Component $Endpoint.Address -Algorithm $group -EvidenceLevel $stage -Evidence @{
            ToolVersion = $toolVersion
            ExitCode = $result.ExitCode
            Handshake = $parsed
            VerifiedPeer = [bool]$observed
        } -Risk 'Classical key establishment can expose recorded traffic to future quantum decryption. TLS peer signature migration is a separate control.' -Remediation 'Validate independently from representative clients and track key exchange and authentication separately.'
    } catch {
        New-PqcFinding -Id TLS-ENDPOINT -Category TLS -Title 'Endpoint TLS handshake' -Status Unknown -Component $Endpoint.Address -Description 'OpenSSL could not complete the bounded handshake.' -Remediation 'Check the OpenSSL version, trust store and endpoint reachability.'
    }
}

function Get-PqcSchannel {
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $protocols = @(
        foreach ($protocol in 'SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1','TLS 1.2','TLS 1.3') {
            foreach ($role in 'Client','Server') {
                $item = Read-PqcRegistry "$base\$protocol\$role"
                [pscustomobject]@{ Protocol = $protocol; Role = $role; State = $item.State; Enabled = $item.Values.Enabled; DisabledByDefault = $item.Values.DisabledByDefault }
            }
        }
    )
    $policy = Read-PqcRegistry 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002'
    $local = Read-PqcRegistry 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002'
    $curves = @()
    $suites = @()
    try { $suites = @(Get-TlsCipherSuite -ErrorAction Stop | Select-Object -First 180 Name,Cipher,CipherLength,Exchange,Hash,Certificate) } catch { Write-Verbose 'TLS cipher suites unavailable.' }
    try { $curves = @(Get-TlsEccCurve -ErrorAction Stop | Select-Object -First 80 Name) } catch { Write-Verbose 'TLS curve inventory unavailable.' }
    $legacy = @($protocols | Where-Object { $_.Protocol -in 'SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1' -and $null -ne $_.Enabled -and $_.Enabled -ne 0 })
    $configuredHybrid = @($policy.Values.EccCurves) -join ','
    if ($policy.State -eq 'Absent') { $configuredHybrid = @($local.Values.EccCurves) -join ',' }
    $groupPattern = '(?i)(?:^|[ ,;])(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|x25519_mlkem768|secp256r1_mlkem768|secp384r1_mlkem1024)(?:$|[ ,;])'
    $serverTls13 = @($protocols | Where-Object { $_.Protocol -eq 'TLS 1.3' -and $_.Role -eq 'Server' -and $_.Enabled -eq 0 })
    $status = if ($legacy.Count) { 'Warning' } elseif ($configuredHybrid -match $groupPattern -and -not $serverTls13.Count) { 'Pass' } else { 'Unknown' }
    $severity = if ($legacy.Count) { 'Medium' } else { 'Informational' }
    New-PqcFinding -Id TLS-POLICY -Category TLS -Title 'Schannel protocol, cipher suite and group settings' -Status $status -Severity $severity -EvidenceLevel Configured -Evidence @{
        ProtocolOverrides = $protocols
        PolicyState = $policy.State
        PolicySuites = $policy.Values.Functions
        PolicyGroupOrder = $policy.Values.EccCurves
        LocalGroupOrder = $local.Values.EccCurves
        EnumeratedCipherSuites = $suites
        EnumeratedCurves = $curves
    } -Description 'Registry values are configured overrides. Missing values defer to defaults. Effective application negotiation requires endpoint evidence.' -Remediation 'Review platform defaults, applied policy and application overrides. Confirm negotiated groups separately.'
}
