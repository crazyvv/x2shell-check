#requires -Version 5.1
# Shared synthetic records for both engines. No event logs or network required.
# 两个引擎共用离线样本，不读取事件日志或访问网络。
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')
$stamp=[datetime]::new(2026,12,16,8,0,0,[DateTimeKind]::Utc)
$cases=Get-Content -Raw -Encoding UTF8 (Join-Path $PSScriptRoot 'nemes-traces.json') | ConvertFrom-Json
foreach ($case in $cases) {
    $r=New-Check
    $r._TraceIndex=New-TraceIndex
    foreach ($area in $case.gaps) { Add-Gap $area 'fixture' }
    foreach ($step in $case.steps) {
        Add-Finding $step.Kind 'fixture' 'synthetic' ($stamp.AddSeconds($step.t).ToString('o')) $step
    }
    $d=Get-Decision $r
    if ($d.IncidentState -cne $case.host -or $d.HostLinks.Count -ne $case.links -or
        ($case.host -eq 'CORRELATED' -and $d.ExitCode -ne 5)) {
        throw "$($case.name) host $($d.IncidentState), links $($d.HostLinks.Count), exit $($d.ExitCode)"
    }
    foreach ($side in 'Framework','IIS') {
        foreach ($field in $case.$side.PSObject.Properties) {
            $actual=$d.$side.($field.Name)
            if ($actual -cne $field.Value) { throw "$($case.name) $side $($field.Name) = $actual, expected $($field.Value)" }
        }
        foreach ($key in 'IncidentStateEn','IncidentAdviceEn','CoverageStateEn','AttributionEn') {
            if ($d.$side.$key -notmatch '^[\x20-\x7e]+$') { throw "$($case.name) $side $key translation" }
        }
    }
}
$r=New-Check
$r._TraceIndex=New-TraceIndex
$MaxFindings=10
foreach ($i in 0..2048) {
    Add-Finding Request 'fixture' 'synthetic' ($stamp.AddMilliseconds($i).ToString('o')) @{Signal='RequestIIS'}
}
$d=Get-Decision $r
if (!$r._TraceIndex.Limited -or $r._TraceIndex.Tracks.RequestIIS.Marks.Count -ne 2048 -or
    $r.Findings.Count -ne $MaxFindings -or $d.IIS.RequestCount -ne 2049 -or $d.IIS.CoverageState -ne 'LIMITED') {
    throw 'The bounded timeline must retain totals and report partial coverage'
}
Write-Output "Shared trace tests passed / 双引擎时序样本通过 ($($cases.Count))"

# An IIS timeline need not have an ASP.NET compile incident.
# IIS 证据链不要求同时出现 ASP.NET 编译事件。
foreach ($area in 'NetworkScope','CrashScope','AuthScope','TraceScope') {
    $r=New-Check
    $r.Decision=Get-Decision $r
    $r.Gaps["$area | 无数据"]=1
    $r.Decision.IncidentState='CORRELATED'
    $r.Decision.IncidentStateZh='高度疑似入侵'
    $r.Decision.IncidentStateEn='Likely compromise'
    $r.Summary=New-Summary $r
    Add-ReportLanguages $r
    $csv=ConvertTo-SafeCsv $r.Summary $r.SummaryEn | ConvertFrom-Csv
    if ($csv.EN_CorrelatedIndicators -ne 'Likely compromise' -or $csv.入侵关联线索 -ne '高度疑似入侵' -or
        $csv.日志覆盖 -ne '有缺口' -or $r.Counts.Incident -ne 0) { throw "Unexpected summary with $area" }
}
