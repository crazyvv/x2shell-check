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
