function Get-PqcNativeProvider {
    $platformReported = $false
    try {
        if (-not ('PqcReadiness.Native' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
namespace PqcReadiness {
    public static class Native {
        // NCryptProviderName contains exactly two pointer-sized fields.
        [StructLayout(LayoutKind.Sequential)]
        private struct ProviderName {
            public IntPtr Name;
            public IntPtr Comment;
        }

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int BCryptOpenAlgorithmProvider(out IntPtr handle, string algorithm, string implementation, uint flags);
        [DllImport("bcrypt.dll")]
        private static extern int BCryptCloseAlgorithmProvider(IntPtr handle, uint flags);
        [DllImport("ncrypt.dll")]
        private static extern int NCryptEnumStorageProviders(out uint count, out IntPtr list, uint flags);
        [DllImport("ncrypt.dll")]
        private static extern int NCryptFreeBuffer(IntPtr buffer);

        public static int Probe(string algorithm) {
            IntPtr handle;
            int status = BCryptOpenAlgorithmProvider(out handle, algorithm, "Microsoft Primitive Provider", 0);
            if (status == 0) BCryptCloseAlgorithmProvider(handle, 0);
            return status;
        }
        public static string[] StorageProviders() {
            uint count;
            IntPtr list;
            int status = NCryptEnumStorageProviders(out count, out list, 0x40);
            if (status != 0) throw new InvalidOperationException("NCryptEnumStorageProviders: " + status);
            try {
                var names = new List<string>();
                int size = Marshal.SizeOf(typeof(ProviderName));
                for (int i = 0; i < count && i < 100; i++) {
                    var entry = (ProviderName)Marshal.PtrToStructure(IntPtr.Add(list, i * size), typeof(ProviderName));
                    if (entry.Name != IntPtr.Zero) names.Add(Marshal.PtrToStringUni(entry.Name));
                }
                return names.ToArray();
            } finally {
                if (list != IntPtr.Zero) NCryptFreeBuffer(list);
            }
        }
    }
}
'@
        }
        $observations = @(
            foreach ($name in 'ML-KEM','ML-DSA','SLH-DSA','RSA','ECDSA','ECDH','DH','DSA','AES','3DES','RC4','SHA1','SHA256','SHA384','SHA512','MD5') {
                $code = [PqcReadiness.Native]::Probe($name)
                [pscustomobject]@{ Algorithm = $name; Provider = 'Microsoft Primitive Provider'; Available = $code -eq 0; NativeStatus = $code }
            }
        )
        $pqc = @($observations | Where-Object { $_.Available -and $_.Algorithm -in 'ML-KEM','ML-DSA','SLH-DSA' })
        $status = if ($pqc.Count -ge 2 -and $pqc.Algorithm -contains 'ML-KEM') { 'Pass' } else { 'Warning' }
        $stage = if ($pqc.Count) { 'Available' } else { 'None' }
        $names = if ($pqc.Count) { $pqc.Algorithm -join ', ' } else { 'Unknown' }
        New-PqcFinding -Id PLATFORM-CNG -Category Platform -Title 'Native Windows PQC provider capability' -Status $status -Algorithm $names -Evidence $observations -EvidenceLevel $stage -Confidence High -Description 'Measured by opening provider algorithms. This does not exercise key operations or application configuration.' -Remediation 'Check OS prerequisites and validate the intended key operations and application workflows.'
        $platformReported = $true
        $storage = @([PqcReadiness.Native]::StorageProviders())
        $csp = Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography\Defaults\Provider' -ErrorAction Stop | Select-Object -First 100 -ExpandProperty PSChildName
        New-PqcFinding -Id PROVIDER-STORAGE -Category Inventory -Title 'Registered key storage and legacy providers' -Status Pass -Evidence @{ KeyStorage = $storage; LegacyCSP = @($csp) } -EvidenceLevel Available -Description 'Provider registration does not attest key presence, TPM health or HSM compatibility.'
    } catch {
        if (-not $platformReported) {
            New-PqcFinding -Id PLATFORM-CNG -Category Platform -Title 'Native Windows PQC provider capability' -Status Unknown -Description 'The native provider could not be queried.'
        }
        New-PqcFinding -Id PROVIDER-STORAGE -Category Inventory -Title 'Native provider access' -Status Unknown -Description 'One or more native provider observations were unavailable.'
    }
}

function Get-PqcRuntimeAlgorithm {
    param([switch]$EnableCryptoSelfTest)
    $probes = @(
        @{ Id = 'PROVIDER-KEM'; Type = 'MLKem'; Value = 'MLKem768'; Algorithm = 'ML-KEM-768' }
        @{ Id = 'PROVIDER-MLDSA'; Type = 'MLDsa'; Value = 'MLDsa65'; Algorithm = 'ML-DSA-65' }
        @{ Id = 'PROVIDER-SLHDSA'; Type = 'SlhDsa'; Value = 'SlhDsaSha2_128s'; Algorithm = 'SLH-DSA-SHA2-128s' }
    )
    foreach ($probe in $probes) {
        $type = ('System.Security.Cryptography.' + $probe.Type) -as [type]
        $supported = $type -and $type::IsSupported
        $evidence = @{ RuntimeType = $probe.Type; IsSupported = [bool]$supported; RuntimeVersion = [Environment]::Version.ToString() }
        $stage = if ($supported) { 'Available' } else { 'None' }
        $status = 'Not Tested'
        $severity = 'Informational'
        if ($supported -and $EnableCryptoSelfTest) {
            $key = $null
            $encapsulated = $null
            $decapsulated = $null
            try {
                $algorithmType = ('System.Security.Cryptography.' + $probe.Type + 'Algorithm') -as [type]
                $key = $type::GenerateKey($algorithmType.GetProperty($probe.Value).GetValue($null, $null))
                if ($probe.Type -eq 'MLKem') {
                    $ciphertext = $null
                    $key.Encapsulate([ref]$ciphertext,[ref]$encapsulated)
                    $decapsulated = $key.Decapsulate($ciphertext)
                    $success = [Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($encapsulated,$decapsulated)
                } else {
                    [byte[]]$message = 80,81,67
                    [byte[]]$context = @()
                    $signature = $key.SignData($message,$context)
                    $success = $key.VerifyData($message,$signature,$context) -and -not $key.VerifyData([byte[]](81,81,67),$signature,$context)
                }
                $status = if ($success) { 'Pass' } else { 'Fail' }
                $severity = if ($success) { 'Informational' } else { 'Medium' }
                if ($success) { $stage = 'Validated' }
            } catch {
                $status = 'Unknown'
                $evidence.ErrorType = $_.Exception.GetType().Name
            } finally {
                if ($encapsulated) { [Array]::Clear($encapsulated,0,$encapsulated.Length) }
                if ($decapsulated) { [Array]::Clear($decapsulated,0,$decapsulated.Length) }
                if ($key) { $key.Dispose() }
            }
        }
        New-PqcFinding -Id $probe.Id -Category Inventory -Title '.NET runtime cryptographic self-test' -Status $status -Severity $severity -Algorithm $probe.Algorithm -EvidenceLevel $stage -Evidence $evidence -Description 'Optional in-memory cryptographic operations exercise the current PowerShell .NET runtime only.'
    }
}

function Get-PqcOpenSslProvider {
    $application = Get-Command 'openssl' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $application) {
        New-PqcFinding -Id PROVIDER-OPENSSL -Category Inventory -Title 'OpenSSL provider capabilities' -Status 'Not Tested' -Description 'No OpenSSL application was available on PATH.'
        return
    }
    try {
        $version = Invoke-PqcBoundedProcess $application.Source @('version') 5
        if ($version.ExitCode -ne 0 -or $version.Output -notmatch '(?m)^OpenSSL\s+[0-9]') { throw 'Unsupported OpenSSL executable.' }
        $providers = Invoke-PqcBoundedProcess $application.Source @('list','-providers') 5
        $kem = Invoke-PqcBoundedProcess $application.Source @('list','-kem-algorithms') 5
        $signatures = Invoke-PqcBoundedProcess $application.Source @('list','-signature-algorithms') 5
        $rows = @(($kem.Output + "`n" + $signatures.Output) -split '\r?\n' | Where-Object { $_ -match 'ML-?KEM|ML-?DSA|SLH-?DSA' } | Select-Object -First 60)
        $status = if ($providers.ExitCode -eq 0 -and $kem.ExitCode -eq 0 -and $signatures.ExitCode -eq 0) { 'Pass' } else { 'Unknown' }
        New-PqcFinding -Id PROVIDER-OPENSSL -Category Inventory -Title 'OpenSSL provider capabilities' -Status $status -EvidenceLevel Available -Evidence @{
            Version = ($version.Output -split '\r?\n')[0]
            Providers = @($providers.Output -split '\r?\n' | Select-Object -First 50)
            PQCAlgorithmEntries = $rows
        } -Description 'Listings describe the configured OpenSSL command. Installed Windows applications can use other libraries or providers.'
    } catch {
        New-PqcFinding -Id PROVIDER-OPENSSL -Category Inventory -Title 'OpenSSL provider capabilities' -Status Unknown
    }
}
