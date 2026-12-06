BeforeAll {
    $root = Split-Path (Split-Path $PSScriptRoot)
    foreach ($module in Get-ChildItem (Join-Path $root modules) -Filter '*.psm1') {
        . ([scriptblock]::Create([IO.File]::ReadAllText($module.FullName)))
    }
    $policy = Get-Content (Join-Path $root config/scoring-policy.json) -Raw | ConvertFrom-Json
    $algorithms = Get-Content (Join-Path $root config/algorithms.json) -Raw | ConvertFrom-Json
}
Describe 'Cryptographic evidence' {
    It 'recognizes standardized ML-DSA from its OID' {
        (Resolve-PqcAlgorithm $algorithms '2.16.840.1.101.3.4.3.18').Name | Should -Be 'ML-DSA-65'
    }
    It 'classifies SHA-256 separately from classical asymmetric algorithms' {
        (Resolve-PqcAlgorithm $algorithms '2.16.840.1.101.3.4.2.1').Class | Should -Be 'Hash'
    }
    It 'leaves unknown OIDs unclassified' {
        (Resolve-PqcAlgorithm $algorithms '1.2.3.4').Class | Should -Be 'Unknown'
    }
}
Describe 'Evidence scoring' {
    It 'withholds a score when evidence coverage is insufficient' {
        $item = New-PqcFinding -Id PLATFORM-OS -Category Platform -Title OS -Status Unknown
        $score = Get-PqcScore @($item) $policy
        $score.Score | Should -BeNullOrEmpty
        $score.Maturity | Should -Be 0
        $score.Coverage | Should -Be 0
    }
}
Describe 'Endpoint evidence' {
    It 'rejects command switches in place of endpoints' {
        { ConvertTo-PqcEndpoint '-proxy:443' } | Should -Throw
    }
    It 'supports bracketed IPv6' {
        (ConvertTo-PqcEndpoint '[::1]:443').Host | Should -Be '::1'
    }
    It 'leaves an unrecognized negotiated group unknown' {
        (ConvertFrom-PqcHandshake "Protocol version: TLSv1.3`nNegotiated TLS1.3 group: UNRECOGNIZED").Class | Should -Be Unknown
    }
    It 'does not confuse a signature or cipher suite with key exchange' {
        (ConvertFrom-PqcHandshake "Protocol version: TLSv1.3`nCiphersuite: TLS_AES_256_GCM_SHA384`nSignature type: ML-DSA-65").Class | Should -Be Unknown
    }
}
Describe 'Report handling' {
    It 'escapes markup in dynamic cells' {
        ConvertTo-PqcHtmlText '<script>alert(1)</script>' | Should -Be '&lt;script&gt;alert(1)&lt;/script&gt;'
    }
    It 'neutralizes a spreadsheet formula after whitespace' {
        ConvertTo-PqcCsvCell " `t=1+1" | Should -Be "' `t=1+1"
    }
    It 'removes target and infrastructure evidence from anonymized reports' {
        $item = New-PqcFinding -Id CERT-STORE -Category PKI -Title Certificates -Status Warning -Component secret.example -Evidence @{ Subject = 'private.example' }
        $safe = Protect-PqcAssessment ([pscustomobject]@{ Target = 'host.example'; Findings = @($item) }) 1
        $safe | ConvertTo-Json -Depth 10 | Should -Not -Match '(secret|private|host)\.example'
        $safe.Findings[0].Id | Should -Be CERT-STORE
    }
}
Describe 'Evidence coverage boundaries' {
    It 'uses the weakest observation across multiple assessed endpoints' {
        $items = @(
            New-PqcFinding -Id TLS-ENDPOINT -Category TLS -Title Endpoint -Status Warning
            New-PqcFinding -Id TLS-ENDPOINT -Category TLS -Title Endpoint -Status Pass -EvidenceLevel Validated
        )
        $score = Get-PqcScore $items $policy
        ($score.Categories | Where-Object Category -eq TLS).Score | Should -Be 50
        $score.ValidatedPqcEndpoints | Should -Be 1
    }
    It 'does not count a partly unknown endpoint set as assessed' {
        $items = @(
            New-PqcFinding -Id TLS-ENDPOINT -Category TLS -Title Endpoint -Status Unknown
            New-PqcFinding -Id TLS-ENDPOINT -Category TLS -Title Endpoint -Status Pass -EvidenceLevel Validated
        )
        (Get-PqcScore $items $policy).Coverage | Should -Be 0
    }
    It 'recognizes an explicit negotiated hybrid group' {
        $parsed = ConvertFrom-PqcHandshake "Protocol version: TLSv1.3`nNegotiated TLS1.3 group: X25519MLKEM768`nVerification: OK"
        $parsed.Class | Should -Be Hybrid
        $parsed.Verification | Should -Be OK
    }
}
Describe 'Certificate metadata collection' {
    It 'detects the public algorithm, key size, signature and EKU from a real synthetic certificate' {
        $file = Join-Path $root 'tests/Fixtures/rsa2048-certificate.txt'
        $bytes = [Convert]::FromBase64String((Get-Content -LiteralPath $file -Raw))
        $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
        try {
            $record = ConvertTo-PqcCertificateEvidence $certificate $algorithms 'Fixture'
            $record.PublicKey | Should -Be RSA
            $record.PublicKeyClass | Should -Be ClassicalAsymmetric
            $record.KeyBits | Should -Be 2048
            $record.Signature | Should -Be RSA
            $record.EKUs | Should -Contain '1.3.6.1.5.5.7.3.1'
        } finally { $certificate.Dispose() }
    }
}
Describe 'Runtime capability boundary' {
    It 'only attempts in-memory operations when explicitly enabled' {
        $results = @(Get-PqcRuntimeAlgorithm)
        $results.Count | Should -Be 3
        @($results | Where-Object Status -eq 'Not Tested').Count | Should -Be 3
    }
    It 'reports a successful operation when the active runtime supports the family' {
        $results = @(Get-PqcRuntimeAlgorithm -EnableCryptoSelfTest)
        foreach ($item in $results) {
            if ($item.Evidence.IsSupported) {
                $item.Status | Should -Be Pass
                $item.EvidenceLevel | Should -Be Validated
            } else {
                $item.Status | Should -Be 'Not Tested'
            }
        }
    }
}
Describe 'Observed weak keys' {
    It 'flags a currently valid personal-store RSA-1024 certificate for priority review' {
        $row = [pscustomobject]@{ Store = 'LocalMachine\My'; PublicKey = 'RSA'; KeyBits = 1024; NotBefore = '2026-01-01T00:00:00Z'; NotAfter = '2030-01-01T00:00:00Z' }
        @(Find-PqcWeakPersonalKey @($row) ([datetime]'2027-01-01')).Count | Should -Be 1
    }
    It 'excludes a root-store observation and an expired personal-store certificate' {
        $rows = @(
            [pscustomobject]@{ Store = 'LocalMachine\Root'; PublicKey = 'RSA'; KeyBits = 1024; NotBefore = '2026-01-01T00:00:00Z'; NotAfter = '2030-01-01T00:00:00Z' },
            [pscustomobject]@{ Store = 'LocalMachine\My'; PublicKey = 'RSA'; KeyBits = 1024; NotBefore = '2026-01-01T00:00:00Z'; NotAfter = '2026-12-30T00:00:00Z' }
        )
        @(Find-PqcWeakPersonalKey $rows ([datetime]'2027-01-01')).Count | Should -Be 0
    }
}
Describe 'Bounded process execution' {
    It 'enforces its deadline against a real long-running command' {
        $executable = (Get-Process -Id $PID).Path
        { Invoke-PqcBoundedProcess $executable @('-NoProfile','-Command','Start-Sleep','-Seconds','15') 2 } |
            Should -Throw '*timed out*'
    }
}
