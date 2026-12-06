BeforeAll {
    $root = Split-Path (Split-Path $PSScriptRoot)
    . ([scriptblock]::Create([IO.File]::ReadAllText((Join-Path $root 'modules/Platform.psm1'))))
    $platformMatrix = Get-Content (Join-Path $root 'config/platform-support.json') -Raw | ConvertFrom-Json
}
Describe 'Windows platform identity' {
    It 'distinguishes Windows 11 from Server 2025 when both use build 26100' {
        $client = Resolve-PqcPlatformIdentity -ProductType 1 -Build '26100' -Matrix $platformMatrix
        $server = Resolve-PqcPlatformIdentity -ProductType 3 -Build '26100' -Matrix $platformMatrix
        $client.Family | Should -Be Client
        $client.Release | Should -Be 'Windows 11'
        $server.Family | Should -Be Server
        $server.Release | Should -Be 'Windows Server 2025'
    }

    It 'recognizes Windows 10 22H2 and leaves an unknown client build unclassified' {
        $known = Resolve-PqcPlatformIdentity -ProductType 1 -Build '19045' -Matrix $platformMatrix
        $unknown = Resolve-PqcPlatformIdentity -ProductType 1 -Build '99998' -Matrix $platformMatrix
        $known.Release | Should -Be 'Windows 10'
        $known.Status | Should -Be Pass
        $unknown.Family | Should -Be Client
        $unknown.Status | Should -Be Unknown
    }

    It 'does not infer a server edition without a product type' {
        (Resolve-PqcPlatformIdentity -Build '26100' -Matrix $platformMatrix).Status | Should -Be Unknown
    }
}
Describe 'Windows OS and process architecture' {
    It 'distinguishes an ARM64 OS from its emulated x64 process' {
        $result = Resolve-PqcArchitecture -ProcessorArchitecture 12 -Is64BitOS $true -RuntimeOSArchitecture X64 -ProcessArchitecture X64
        $result.OS | Should -Be Arm64
        $result.Process | Should -Be X64
    }

    It 'preserves 32-bit OS architecture even with a 64-bit processor' {
        (Resolve-PqcArchitecture -ProcessorArchitecture 9 -Is64BitOS $false -RuntimeOSArchitecture X64 -ProcessArchitecture X86).OS | Should -Be X86
    }

    It 'uses runtime OS architecture if processor evidence is unavailable' {
        (Resolve-PqcArchitecture -Is64BitOS $true -RuntimeOSArchitecture Arm64 -ProcessArchitecture Arm64).OS | Should -Be Arm64
    }
}
