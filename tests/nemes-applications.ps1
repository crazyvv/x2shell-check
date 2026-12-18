#requires -Version 5.1
# Shared read-only fixtures. All site roots, workers and web.config files are simulated.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')
$fixture=Get-Content (Join-Path $PSScriptRoot 'nemes-applications.json') -Raw -Encoding UTF8 | ConvertFrom-Json
function Get-CimInstance {
    [pscustomobject]@{ProcessId=123;CommandLine='w3wp.exe -ap "Old Pool" -other NEVER_EXPORT'}
    [pscustomobject]@{ProcessId=234;CommandLine='w3wp.exe -ap Modern'}
    [pscustomobject]@{ProcessId=345;CommandLine=$null}
}
$temp=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
function Resolve-LocalPath([string]$Path,[switch]$AllowMissing) {
    if ($Path -eq 'Denied') { throw 'access denied' }
    if ([IO.Path]::IsPathRooted($Path)) {
        if (!($Path.StartsWith($temp))) { throw 'Unexpected access' }
        return $Path
    }
    return [IO.Directory]::CreateDirectory((Join-Path $temp $Path)).FullName
}
try {
    foreach ($prop in $fixture.config.PSObject.Properties) {
        $dir=Resolve-LocalPath $prop.Name
        [IO.File]::WriteAllText((Join-Path $dir 'web.config'),$prop.Value)
    }
    $r=New-Check
    $r.W3SVC='Running'
    Get-IisDependencies ([xml]$fixture.host)
    if ($r.Applications.Count -ne $fixture.rows.Count) { throw 'missing applications' }
    for ($i=0; $i -lt $fixture.rows.Count; $i++) {
        $row=$r.Applications[$i]
        foreach ($field in $fixture.rows[$i].PSObject.Properties) {
            if ($row.($field.Name) -cne $field.Value) { throw "Application $i $($field.Name) expected $($field.Value), got $($row.($field.Name))" }
        }
        if (!$row.StateEn -or !$row.MappingZh -or !$row.AdviceEn) { throw 'missing translated evidence' }
    }
    if (($r.Applications | ConvertTo-Json -Depth 6) -match 'NEVER_EXPORT') { throw 'private configuration or command line exported' }
    $r=New-Check
    $r.W3SVC='Stopped'
    Get-IisDependencies ([xml]$fixture.host)
    if ($r.Applications[0].State -ne 'SERVICE_STOPPED' -or $r.Applications[0].CLR -ne 'v2.0') { throw 'stopped service hides evidence' }
    $r=New-Check
    $r.CheckMode='QUICK'
    $r.W3SVC='Running'
    function Get-IisPoolWorkers { throw 'quick check queried live workers' }
    function Get-IisAppMapping { throw 'quick check read application web.config' }
    Get-IisDependencies ([xml]$fixture.host)
    if ($r.Applications[0].CLR -ne 'v2.0' -or $r.Applications[0].Mapping -ne 'UNKNOWN') { throw 'quick mode coverage' }
    Write-Output 'Application pool and classic ASP.NET mapping tests passed.'
} finally { [IO.Directory]::Delete($temp,$true) }
