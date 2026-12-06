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
        try {
            $bindings = @(Get-WebBinding -Protocol https -ErrorAction Stop | Select-Object -First 100 bindingInformation,sslFlags)
            New-PqcFinding -Id APP-IIS-BINDINGS -Category Applications -Title 'IIS HTTPS bindings' -Status 'Manual Review Required' -EvidenceLevel Configured -Evidence $bindings
        } catch {
            New-PqcFinding -Id APP-IIS-BINDINGS -Category Applications -Title 'IIS HTTPS bindings' -Status Unknown
        }
    }
}
