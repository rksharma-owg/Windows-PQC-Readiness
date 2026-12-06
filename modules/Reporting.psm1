function ConvertTo-PqcHtmlText {
    param([AllowNull()][object]$Value)
    [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function ConvertTo-PqcCsvCell {
    param([AllowNull()][object]$Value)
    $text = [string]$Value
    if ($text -match '^[\s\p{Cf}]*[=+\-@\uFF1D\uFF0B\uFF0D\uFF20]|^[\r\n\t]') { return "'" + $text }
    $text
}

function Protect-PqcAssessment {
    param($Assessment,[int]$Index)
    $Assessment.Target = 'server-{0:D3}' -f $Index
    foreach ($finding in $Assessment.Findings) {
        $finding.Component = 'Redacted'
        # Evidence can contain identifiers in vendor-defined fields. Suppress it wholesale.
        $finding.Evidence = $null
    }
    $Assessment
}

function ConvertTo-PqcHtml {
    param($Report)
    $parts = [Collections.Generic.List[string]]::new()
    $parts.Add(@'
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Windows PQC readiness assessment</title>
<style>
:root{color-scheme:light;font:16px/1.55 system-ui,sans-serif;color:#172639;background:#f1f5f9}
*{box-sizing:border-box}body{margin:0}header{background:#102c48;color:white;padding:2.4rem max(5vw,1rem)}
main{max-width:1180px;margin:auto;padding:1rem}section{background:white;border:1px solid #d5dfe9;border-radius:.75rem;margin-bottom:1.4rem;padding:1.3rem}
h1,h2,h3{line-height:1.15}h1{margin:.2rem 0;font-size:clamp(1.8rem,5vw,3rem)}h2{color:#102c48}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:.75rem}.metric{background:#edf4fb;border-radius:.5rem;padding:.8rem}.metric strong{display:block;font-size:1.4rem}
table{border-collapse:collapse;width:100%;margin:.7rem 0;table-layout:fixed;overflow-wrap:anywhere}th,td{text-align:left;border-bottom:1px solid #d5dfe9;padding:.55rem;vertical-align:top}
details{border-top:1px solid #d5dfe9;padding:.75rem 0}summary{cursor:pointer;font-weight:600}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f1f5f9;padding:.7rem}
label{display:inline-block;margin-right:1rem}input,select{font:inherit;padding:.3rem;border:1px solid #607991;border-radius:.2rem}a{color:#115984}
</style></head><body><header><h1>Windows PQC readiness assessment</h1><p>Cryptographic inventory and migration evidence</p></header><main>
'@)
    $parts.Add(('<p>Generated {0} | {1}</p>' -f (ConvertTo-PqcHtmlText $Report.GeneratedAt), (ConvertTo-PqcHtmlText $Report.DataClassification)))
    foreach ($assessment in $Report.Assessments) {
        $findings = @($assessment.Findings)
        $summary = $assessment.Readiness
        $score = if ($null -eq $summary.Score) { 'Withheld' } else { "$($summary.Score) / 100" }
        $parts.Add(('<section><h2>{0}</h2><h3>Executive summary</h3><div class="metrics">' -f (ConvertTo-PqcHtmlText $assessment.Target)))
        $cards = [ordered]@{
            'Readiness score' = $score
            'Assessment coverage' = "$($summary.Coverage)%"
            'Maturity' = "Level $($summary.Maturity) | $($summary.MaturityLabel)"
            'Classical dependency checks' = $summary.RemainingClassicalDependencies
            'PQC endpoints validated' = $summary.ValidatedPqcEndpoints
        }
        foreach ($card in $cards.GetEnumerator()) {
            $parts.Add(('<div class="metric">{0}<strong>{1}</strong></div>' -f (ConvertTo-PqcHtmlText $card.Key),(ConvertTo-PqcHtmlText $card.Value)))
        }
        $parts.Add('</div><h3>Readiness by category</h3><table><thead><tr><th>Category</th><th>Coverage %</th><th>Score</th></tr></thead><tbody>')
        foreach ($category in $summary.Categories) {
            $parts.Add(('<tr><td>{0}</td><td>{1}</td><td>{2}</td></tr>' -f (ConvertTo-PqcHtmlText $category.Category),(ConvertTo-PqcHtmlText $category.Coverage),(ConvertTo-PqcHtmlText $category.Score)))
        }
        $parts.Add('</tbody></table><h3>Risk distribution</h3><div class="metrics">')
        foreach ($severity in 'Critical','High','Medium','Low','Informational') {
            $count = @($findings | Where-Object Severity -eq $severity).Count
            $parts.Add(('<div class="metric">{0}<strong>{1}</strong></div>' -f $severity,$count))
        }
        $parts.Add('</div><h3>Prioritized remediation roadmap</h3><ol>')
        $order = @{ Critical=5; High=4; Medium=3; Low=2; Informational=1 }
        foreach ($finding in ($findings | Where-Object Status -in 'Fail','Warning','Manual Review Required' | Sort-Object { $order[$_.Severity] } -Descending | Select-Object -First 12)) {
            $parts.Add(('<li><strong>{0}</strong> | {1}</li>' -f (ConvertTo-PqcHtmlText $finding.Title),(ConvertTo-PqcHtmlText $finding.Remediation)))
        }
        $parts.Add('</ol><h3>Technical findings and inventories</h3><label>Search <input type="search" class="filter"></label><label>Severity <select class="severity"><option value="">All</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Informational</option></select></label>')
        foreach ($finding in $findings) {
            $parts.Add(('<details data-severity="{0}"><summary>{1} | {2} | {3}</summary>' -f (ConvertTo-PqcHtmlText $finding.Severity),(ConvertTo-PqcHtmlText $finding.Category),(ConvertTo-PqcHtmlText $finding.Title),(ConvertTo-PqcHtmlText $finding.Status)))
            foreach ($field in 'Id','Description','Component','Algorithm','Configuration','EvidenceLevel','Confidence','Severity','Risk','Priority','Remediation','Standards','References','Timestamp') {
                $parts.Add(('<p><strong>{0}</strong> {1}</p>' -f $field, (ConvertTo-PqcHtmlText ($finding.$field -join ', '))))
            }
            if ($null -ne $finding.Evidence) {
                $parts.Add(('<pre>{0}</pre>' -f (ConvertTo-PqcHtmlText (ConvertTo-Json -InputObject $finding.Evidence -Depth 12))))
            }
            $parts.Add('</details>')
        }
        $parts.Add('</section>')
    }
    $parts.Add('<section><h2>Standards traceability</h2><table><thead><tr><th>Source</th><th>Status and applicability</th><th>Guidance and checks</th></tr></thead><tbody>')
    foreach ($entry in $Report.Standards) {
        $source = ConvertTo-PqcHtmlText $entry.Id
        if ($entry.Url -match '^https://[a-zA-Z0-9.-]+/') {
            $source = '<a rel="noreferrer" href="{0}">{1}</a>' -f (ConvertTo-PqcHtmlText $entry.Url),$source
        }
        $parts.Add(('<tr><td>{0}</td><td>{1}</td><td>{2}</td></tr>' -f $source,(ConvertTo-PqcHtmlText ($entry.Status + ' | ' + $entry.Applicability)),(ConvertTo-PqcHtmlText ($entry.Guidance + ' | ' + ($entry.Controls -join ', ')))))
    }
    $parts.Add('</tbody></table><h2>Assessment limitations and next steps</h2><ul>')
    foreach ($limitation in $Report.Limitations) { $parts.Add(('<li>{0}</li>' -f (ConvertTo-PqcHtmlText $limitation))) }
    $parts.Add(@'
</ul></section></main>
<script>
document.querySelectorAll(".filter").forEach(input => {
  const section = input.closest("section");
  const severity = section.querySelector(".severity");
  const update = () => {
    const query = input.value.toLowerCase().trim();
    section.querySelectorAll("details").forEach(finding => {
      finding.hidden = !(finding.textContent.toLowerCase().includes(query) && (!severity.value || severity.value === finding.dataset.severity));
    });
  };
  input.addEventListener("input", update);
  severity.addEventListener("change", update);
});
</script></body></html>
'@)
    $parts -join "`n"
}

function Write-PqcReport {
    param($Report,[string]$Format,[string]$Directory)
    if ($Format -in 'Console','All') {
        foreach ($assessment in $Report.Assessments) {
            $assessment.Findings | Select-Object Id,Status,Severity,Algorithm | Format-Table -AutoSize | Out-Host
            Write-Information -InformationAction Continue ('{0} | {1} | Coverage {2}%' -f $assessment.Target,$assessment.Readiness.MaturityLabel,$assessment.Readiness.Coverage)
        }
    }
    if ($Format -eq 'Console') { return }
    $null = [IO.Directory]::CreateDirectory($Directory)
    $name = 'pqc-readiness-' + [datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
    $encoding = [Text.UTF8Encoding]::new($false)
    if ($Format -in 'HTML','All') {
        [IO.File]::WriteAllText((Join-Path $Directory "$name.html"),(ConvertTo-PqcHtml $Report),$encoding)
    }
    if ($Format -in 'JSON','All') {
        [IO.File]::WriteAllText((Join-Path $Directory "$name.json"),(ConvertTo-Json -InputObject $Report -Depth 20),$encoding)
    }
    if ($Format -in 'CSV','All') {
        $rows = @(
            foreach ($assessment in $Report.Assessments) {
                foreach ($finding in $assessment.Findings) {
                    $row = [ordered]@{ Target = ConvertTo-PqcCsvCell $assessment.Target }
                    foreach ($property in $finding.PSObject.Properties) {
                        $value = if ($property.Name -eq 'Evidence' -and $null -ne $property.Value) {
                            ConvertTo-Json -InputObject $property.Value -Depth 12 -Compress
                        } else { $property.Value -join ' | ' }
                        $row[$property.Name] = ConvertTo-PqcCsvCell $value
                    }
                    [pscustomobject]$row
                }
            }
        )
        $rows | Export-Csv -LiteralPath (Join-Path $Directory "$name.csv") -Encoding UTF8 -NoTypeInformation
    }
    Write-Information -InformationAction Continue ("Report files: {0}" -f (Join-Path $Directory $name))
}
