function Get-PqcApplication {
    param([string]$ScanMode)
    $available = $false
    $inventory = @(
        foreach ($service in 'W3SVC','HTTP','MSSQLSERVER','MSSQL$*','TermService','sshd','WinRM','LanmanServer','RemoteAccess','IKEEXT','WinDefend') {
            $probe = Get-PqcService $service
            if ($probe.State -ne 'Unavailable') { $available = $true }
            foreach ($item in $probe.Items) {
                [pscustomobject]@{ Name = $item.Name; State = [string]$item.Status }
            }
        }
    )
    $status = if ($available) { 'Warning' } else { 'Unknown' }
    New-PqcFinding -Id APP-SERVICES -Category Applications -Title 'Local service dependencies' -Status $status -Evidence $inventory -Description 'Service inventory requires product-level validation.' -EvidenceLevel Observed -Remediation 'Obtain product-level guidance and validate live application negotiation and certificate bindings.'
    if ($ScanMode -eq 'Deep') {
        $packages = @(
            foreach ($path in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
                try {
                    Get-ChildItem -LiteralPath $path -ErrorAction Stop | Select-Object -First 500 | ForEach-Object {
                        $item = Read-PqcRegistry $_.PSPath
                        if ($item.Values.DisplayName -match 'SQL Server|OpenSSL|OpenSSH|Java|JDK|\.NET|VPN|crypto') {
                            [pscustomobject]@{ Name = $item.Values.DisplayName; Version = $item.Values.DisplayVersion }
                        }
                    }
                } catch {
                    Write-Verbose 'One application inventory registry view was unavailable.'
                }
            }
        )
        New-PqcFinding -Id APP-PACKAGES -Category Applications -Title 'Bounded installed-product inventory' -Status 'Manual Review Required' -Evidence $packages -EvidenceLevel Observed -Description 'Uses selected uninstall entries. Portable and bundled libraries may be absent.' -Remediation 'Request software bills of materials and upgrade roadmaps from application owners.'
        $netsh = Join-Path $env:SystemRoot 'System32/netsh.exe'
        try {
            $http = Invoke-PqcBoundedProcess $netsh @('http','show','sslcert') 10
            if ($http.ExitCode -ne 0) { throw 'HTTP.sys binding query did not succeed.' }
            $bindingLines = @($http.Output -split '\r?\n' | Select-Object -First 525)
            New-PqcFinding -Id APP-HTTP-BINDINGS -Category Applications -Title 'HTTP.sys TLS binding configuration' -Status 'Manual Review Required' -EvidenceLevel Configured -Evidence $bindingLines -Description 'Bounded netsh metadata. Localized field labels and application ownership require review.'
        } catch {
            New-PqcFinding -Id APP-HTTP-BINDINGS -Category Applications -Title 'HTTP.sys TLS binding configuration' -Status Unknown
        }
        try {
            $rdp = @(Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'" -OperationTimeoutSec 10 -ErrorAction Stop |
                Select-Object -First 1 TerminalName,SecurityLayer,MinEncryptionLevel,UserAuthenticationRequired,SSLCertificateSHA1Hash)
            $rdpStatus = if ($rdp.Count) { 'Manual Review Required' } else { 'Unknown' }
            New-PqcFinding -Id APP-RDP-BINDING -Category Applications -Title 'RDP security layer and certificate binding' -Status $rdpStatus -EvidenceLevel Configured -Evidence $rdp
        } catch {
            New-PqcFinding -Id APP-RDP-BINDING -Category Applications -Title 'RDP security layer and certificate binding' -Status Unknown
        }
        $instancePath = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL'
        $sql = Read-PqcRegistry $instancePath
        if ($sql.State -eq 'Present') {
            $sqlRows = @(
                foreach ($property in ($sql.Values.PSObject.Properties | Where-Object Name -NotIn 'PSPath','PSParentPath','PSChildName','PSDrive','PSProvider' | Select-Object -First 50)) {
                    $instance = [string]$property.Value
                    if ($instance -notmatch '^[a-zA-Z0-9_.-]+$') { continue }
                    $bindingPath = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$instance\MSSQLServer\SuperSocketNetLib"
                    $binding = Read-PqcRegistry $bindingPath
                    [pscustomobject]@{
                        Instance = $property.Name
                        ReadState = $binding.State
                        ForceEncryption = $binding.Values.ForceEncryption
                        CertificateThumbprint = $binding.Values.Certificate
                    }
                }
            )
            New-PqcFinding -Id APP-SQL-BINDINGS -Category Applications -Title 'SQL Server TLS binding indicators' -Status 'Manual Review Required' -EvidenceLevel Configured -Evidence $sqlRows -Remediation 'Review SQL Server effective connection encryption and client compatibility.'
        } else {
            $sqlStatus = if ($sql.State -eq 'Absent') { 'Not Applicable' } else { 'Unknown' }
            New-PqcFinding -Id APP-SQL-BINDINGS -Category Applications -Title 'SQL Server TLS binding indicators' -Status $sqlStatus
        }
        try {
            $bindings = @(Get-WebBinding -Protocol https -ErrorAction Stop | Select-Object -First 100 bindingInformation,sslFlags)
            New-PqcFinding -Id APP-IIS-BINDINGS -Category Applications -Title 'IIS HTTPS bindings' -Status 'Manual Review Required' -EvidenceLevel Configured -Evidence $bindings
        } catch {
            New-PqcFinding -Id APP-IIS-BINDINGS -Category Applications -Title 'IIS HTTPS bindings' -Status Unknown
        }
    }
}
