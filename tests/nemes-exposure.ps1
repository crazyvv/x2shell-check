#requires -Version 5.1
# Standalone, offline configuration and custom indicator fixtures.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')
$temp=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')))).FullName
function Resolve-LocalPath([string]$Path,[switch]$AllowMissing) {
    if (!$Path.StartsWith($temp)) { throw 'External path' }
    return $Path
}
try {
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $r=New-Check
    Load-LocalIocs $temp
    if ($r.IocSummary.Rejected -or $r.IocSummary.Hits) { throw 'Optional files should be optional' }
    $since=[DateTime]::UtcNow.AddDays(-1)
    $stamp=$since.ToString('o')
    $sample=Join-Path $temp 'safe.bin'
    [IO.File]::WriteAllText($sample,'Known benign data for test')
    $hash=(Get-FileHash -LiteralPath $sample).Hash.ToLowerInvariant()
    [IO.File]::WriteAllLines((Join-Path $temp 'ioc-ip.txt'),[string[]]@('# test','192.0.2.3','::ffff:192.0.2.3','2001:db8::1','127.1','198.51.100.2/24'))
    [IO.File]::WriteAllLines((Join-Path $temp 'ioc-domain.txt'),[string[]]@('EXAMPLE.test.','example.test','*.test','http://other.test'))
    [IO.File]::WriteAllLines((Join-Path $temp 'ioc-sha256.txt'),[string[]]@($hash,"${hash}1","$hash # invalid"))
    Load-LocalIocs $temp
    if ($r.IocSummary.IPs -ne 2 -or $r.IocSummary.Domains -ne 1 -or $r.IocSummary.Hashes -ne 1 -or $r.IocSummary.Rejected -ne 6) { throw 'List validation' }
    if (!(Test-LocalIocIP '2001:DB8::1') -or !(Test-LocalIocIP '::ffff:192.0.2.3') -or
        !(Test-LocalIocDomain 'Example.TEST.') -or (Test-LocalIocDomain 'bad.example.test')) { throw 'Canonical exact matches' }
    $event=@{Provider='Microsoft-Windows-Sysmon';Image='w3wp.exe';Initiated='false';DestinationIp='192.0.2.3'}
    Read-NemesAuxEvent 3 $event Sysmon3 '#1' $stamp
    $event.Initiated='true'
    Read-NemesAuxEvent 3 $event Sysmon3 '#2' $stamp
    $event.QueryName='EXAMPLE.TEST.'
    Read-NemesAuxEvent 22 $event Sysmon22 '#3' $stamp
    Get-FileEvidence ([IO.FileInfo]::new($sample)) Temp @{Bytes=1MB}
    if ($r.IocSummary.Hits -ne 3 -or $r.Counts.Process -ne 2 -or $r.Counts.File -ne 1 -or $r.Counts.MaliciousFile) { throw 'Local indicator risk' }
    foreach ($f in $r.Findings) {
        if ($f.Details.Signal -cne 'CustomIOC' -or $f.Details.CVE -or !$f.Details.IocSource) { throw 'Attribution' }
    }
    if (($r.Findings | ConvertTo-Json -Depth 6) -match '192\.0\.2\.3|example\.test') { throw 'Private IOC exported' }
    $event.DestinationIp=$NemesNetworkIps[0]
    Read-NemesAuxEvent 3 $event Sysmon3 '#4' $stamp
    if ($r.Findings[3].Details.Signal -cne 'NetworkIOC' -or $r.Findings[3].Details.IocSource -cne 'Microsoft') { throw 'Built-in precedence' }
    $webDirs=@{}
    $webDirs[$temp]='Web'
    $config=Join-Path $temp 'web.config'
    [IO.File]::WriteAllText($config,'<configuration><system.web><authentication mode="Windows"/><authorization><allow users="*"/></authorization><machineKey validationKey="AutoGenerate,IsolateApps"/></system.web></configuration>')
    Get-ExposureEvidence
    if ($r.Exposure.FormsAuth -cne 'DISABLED' -or $r.Exposure.UrlAuthorization -cne 'DISABLED' -or $r.Exposure.MachineKey -cne 'AUTO') { throw 'Declared settings' }
    [IO.File]::WriteAllText($config,'<configuration><system.web><authentication configSource="elsewhere"/><machineKey configProtectionProvider="protected"/></system.web></configuration>')
    Get-ExposureEvidence
    if ($r.Exposure.FormsAuth -cne 'UNKNOWN' -or $r.Exposure.MachineKey -cne 'UNKNOWN' -or !$r.Exposure.Gaps) { throw 'Protected settings' }
    $key='af'*32
    $doc='<configuration><location path="DO_NOT_EXPORT"><system.web><authentication mode="Forms"/><machineKey validationKey="'+$key+'"/></system.web><system.webServer><security><authorization><add accessType="Deny" users="?"/></authorization></security></system.webServer></location></configuration>'
    [IO.File]::WriteAllText($config,$doc)
    Get-ExposureEvidence
    if ($r.Exposure.FormsAuth -cne 'ENABLED' -or $r.Exposure.UrlAuthorization -cne 'ENABLED' -or $r.Exposure.MachineKey -cne 'EXPLICIT') { throw 'Exposure state' }
    $other=[IO.Directory]::CreateDirectory((Join-Path $temp 'second')).FullName
    $webDirs[$other]='Web'
    [IO.File]::WriteAllText((Join-Path $other 'web.config'),$doc.Replace($key,$key.ToUpperInvariant()))
    Get-ExposureEvidence
    if ($r.Exposure.Configs -ne 2 -or $r.Exposure.MachineKey -cne 'SHARED' -or $r.Exposure.Count -ne 5) { throw 'Shared key state' }
    if (($r | ConvertTo-Json -Depth 8) -match "$key|DO_NOT_EXPORT") { throw 'Config value exported' }
    Write-Output 'PASS local indicator and configuration exposure fixtures'
} finally {
    [IO.Directory]::Delete($temp,$true)
}
