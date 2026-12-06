function Add-PqcStandardMapping {
    param([object[]]$Findings,[object[]]$Mappings)
    foreach ($finding in $Findings) {
        $applicable = @($Mappings | Where-Object { $_.Controls -contains $finding.Id })
        $finding.Standards = @($applicable.Id | Where-Object { $_ })
        $finding.References = @($applicable.Url | Where-Object { $_ })
    }
}
