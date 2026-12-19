#requires -Version 5.1
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')
$cases=Get-Content -Raw -Encoding UTF8 (Join-Path $PSScriptRoot 'nemes-response.json') | ConvertFrom-Json
foreach ($case in $cases) {
    $r=New-Check
    $r._TraceIndex=New-TraceIndex
    $r.Hunt=$case.hunt
    $r.Exposure.MachineKey='SHARED'
    if ($case.local) { Add-Finding Request fixture fixture $null @{ Signal='RequestFramework' } }
    if ($case.alert) { Add-Finding Defender fixture fixture $null @{ Signal='DefenderIIS' } }
    $r.Counts.Request=$case.requests
    $d=Get-Decision $r
    $states=@($d.Framework.IncidentState,$d.IIS.IncidentState,$d.HttpSys.IncidentState,$d.IncidentState)
    if (($states -join ',') -cne ($case.expected -join ',')) { throw "$($case.name) $states" }
    if ($d.Framework.ResponseZh -notmatch 'MachineKey' -or ($case.hunt.ViewState -and $d.Framework.ResponseEn -notmatch 'ViewState')) { throw 'Missing exposure guidance' }
    if ($case.local -and $d.Framework.RequestCount -ne 1) { throw 'Counted a native request twice' }
    foreach ($c in $d.Framework,$d.IIS,$d.HttpSys) {
        if (!$c.ResponseEn -or $c.ResponseEn -match '[\u3400-\u9fff]' -or $c.IncidentState -eq 'CORRELATED') { throw "Unexpected response for $($case.name)" }
    }
}
Write-Host "PASS $($cases.Count) three-CVE incident scenarios"

$matrix=Get-Content -Raw -Encoding UTF8 (Join-Path $PSScriptRoot 'nemes-verdicts.json') | ConvertFrom-Json
foreach ($row in $matrix) {
    $d=[ordered]@{ IncidentState=$row.audit }
    foreach ($side in 'Framework','IIS','HttpSys') {
        $field=@{ Framework='net'; IIS='iis'; HttpSys='http' }[$side]
        $pair=if ($row.$field) { $row.$field } else { 'PATCHED','VERIFIED' }
        $d[$side]=[pscustomobject]@{PatchState=$pair[0];Restart=$pair[1];IncidentState='NO_INDICATORS'}
    }
    Add-CheckVerdicts $d
    if ($d.RemediationVerdict.State -cne $row.fix -or $d.IntrusionVerdict.State -cne $row.review) { throw "Split verdict failed / 独立结论错误 $($row.case)" }
    $want=@{PASS='入侵线索检查完成';REVIEW='入侵线索待确认';FAIL='检测到入侵线索，需要联系安全人员'}
    if ($d.IntrusionVerdict.Zh -cne $want[$row.review]) { throw "Intrusion heading / 入侵标题 $($row.case)" }
    if ($row.fix -eq 'PASS' -and $d.RemediationVerdict.Zh -cne $(if ($row.case -eq 'outside scope') { '无适用漏洞' } else { '漏洞修复完成' })) {
        throw "Remediation heading / 修复标题 $($row.case)"
    }
    if ($d.IIS.IntrusionVerdict.State -cne 'PASS') { throw 'Host verdict must not override site evidence' }
}
Write-Host "PASS $($matrix.Count) independent remediation and intrusion verdicts / 修复与入侵检查独立判定"
