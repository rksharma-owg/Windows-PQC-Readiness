function Get-PqcScore {
    param([object[]]$Findings,$Policy)
    $knownWeight = 0.0
    $eligibleWeight = 0.0
    $earned = 0.0
    $categories = @(
        foreach ($category in $Policy.Weights.PSObject.Properties) {
            $controls = @($Policy.Controls.($category.Name))
            $weight = $category.Value / $controls.Count
            $categoryKnown = 0
            $categoryEligible = 0
            $categoryPoints = 0.0
            foreach ($check in $controls) {
                $results = @($Findings | Where-Object Id -eq $check)
                if ($results.Count -and @($results | Where-Object Status -ne 'Not Applicable').Count -eq 0) { continue }
                $eligibleWeight += $weight
                $categoryEligible++
                $points = @(
                    foreach ($result in $results) {
                        $value = $Policy.StatusPoints.PSObject.Properties[$result.Status]
                        if ($null -ne $value) { [double]$value.Value }
                    }
                )
                # An incompletely assessed set of endpoints cannot count as a covered control.
                if (-not $points.Count -or $points.Count -ne $results.Count) { continue }
                $worst = ($points | Measure-Object -Minimum).Minimum
                $categoryKnown++
                $categoryPoints += $worst
                $knownWeight += $weight
                $earned += $weight * $worst
            }
            [pscustomobject]@{
                Category = $category.Name
                Coverage = $(if ($categoryEligible) { [math]::Round(100 * $categoryKnown / $categoryEligible,1) })
                Score = $(if ($categoryKnown) { [math]::Round(100 * $categoryPoints / $categoryKnown,1) })
            }
        }
    )
    $coverage = if ($eligibleWeight) { 100 * $knownWeight / $eligibleWeight } else { 0 }
    $score = if ($knownWeight -and $coverage + 1e-8 -ge $Policy.MinimumCoverage) { [math]::Round(100 * $earned / $knownWeight,1) }
    $classical = @($Findings | Where-Object {
        $_.Id -in 'CERT-INVENTORY','TLS-ENDPOINT' -and $_.Status -eq 'Warning'
    })
    $endpoints = @($Findings | Where-Object { $_.Id -eq 'TLS-ENDPOINT' -and $_.Status -ne 'Not Applicable' })
    $validated = $endpoints.Count -gt 0 -and @($endpoints | Where-Object { $_.Status -ne 'Pass' -or $_.EvidenceLevel -ne 'Validated' }).Count -eq 0
    $enabled = @($Findings | Where-Object { $_.Id -eq 'TLS-POLICY' -and $_.Status -eq 'Pass' -and $_.EvidenceLevel -eq 'Configured' }).Count -gt 0
    $capable = @($Findings | Where-Object { $_.Id -eq 'PLATFORM-CNG' -and $_.EvidenceLevel -eq 'Available' }).Count -gt 0
    $level = if ($classical.Count -and -not $capable) { 1 } elseif ($classical.Count) { 2 } elseif ($validated -and $null -ne $score) { 5 } elseif ($enabled) { 4 } elseif ($capable) { 3 } elseif ($null -ne $score) { 2 } else { 0 }
    $names = 'Not Assessed','Quantum Vulnerable','Migration Required','PQC Capable','PQC Enabled','PQC Validated Within Assessed Scope'
    [pscustomobject]@{
        Model = 'Project-defined readiness model'
        Score = $score
        Coverage = [math]::Round($coverage,1)
        MinimumCoverage = $Policy.MinimumCoverage
        Maturity = $level
        MaturityLabel = $names[$level]
        Categories = $categories
        RemainingClassicalDependencies = $classical.Count
        ValidatedPqcEndpoints = @($endpoints | Where-Object { $_.Status -eq 'Pass' -and $_.EvidenceLevel -eq 'Validated' }).Count
    }
}
