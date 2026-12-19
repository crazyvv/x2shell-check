#requires -Version 5.1
# Synthetic access and firewall exports. No network, registry or event log.
# 合成访问与防火墙记录，不读取网络、注册表或事件日志。
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')
$timer=[Diagnostics.Stopwatch]::StartNew()
$since=[datetime]::new(2026,12,16,8,0,0,[DateTimeKind]::Utc)
$until=$since.AddMinutes(10)
$TimeLimitSeconds=180
$MaxLogMB=1
$folder=Join-Path ([IO.Path]::GetTempPath()) ('nemes-hunt-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($folder)
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    # Exercise the Windows reader off-platform using only this fixture directory.
    function Resolve-LocalPath([string]$Path) {
        $full=[IO.Path]::GetFullPath($Path)
        if ($full -cne $folder -and !$full.StartsWith($folder+'/')) { throw 'Outside fixture' }
        return $full
    }
}
function Test-HuntCase([bool]$Value,[string]$Name) {
    if (!$Value) { throw "Unexpected hunt result / 多来源关联结果异常 — $Name" }
}
function New-HuntCase {
    $data=New-Check
    $data.Updates=@(@{InstalledUtc='2026-12-16T08:00:30Z';BootRelation='BEFORE_BOOT';Found=$true;Incomplete=$false;EvidenceConflict=$false})
    $data.IISUpdates=$data.Updates
    $data.HttpSysUpdates=$data.Updates
    $data
}
function Write-HuntGzip([string]$File,[string]$Text) {
    $f=[IO.File]::Create($File)
    try {
        $g=[IO.Compression.GZipStream]::new($f,[IO.Compression.CompressionMode]::Compress)
        try { $bytes=[Text.Encoding]::UTF8.GetBytes($Text); $g.Write($bytes,0,$bytes.Length) }
        finally { $g.Dispose() }
    } finally { $f.Dispose() }
}
try {
    $cases=Get-Content -Raw -Encoding UTF8 (Join-Path $PSScriptRoot 'nemes-hunt.json') | ConvertFrom-Json
    $file=Join-Path $folder 'events.jsonl'
    foreach ($case in $cases) {
        $r=New-HuntCase
        [IO.File]::WriteAllLines($file,[string[]]@($case.Rows | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 6 -Compress }))
        $HuntLogs=@($file)
        $huntState=New-HuntIndex
        Get-HuntLogEvidence
        $actual=($r.Hunt.Timeline | ForEach-Object { $_.Signal }) -join ','
        Test-HuntCase ($actual -ceq ($case.Signals -join ',') -and !$r.Hunt.Limited) "$($case.Name) signals [$actual] skipped $($r.Hunt.Skipped)"
        foreach ($p in $case.Expected.PSObject.Properties) {
            if ($p.Value -is [pscustomobject]) {
                foreach ($child in $p.Value.PSObject.Properties) {
                    $n=$r.Hunt[$p.Name][$child.Name]
                    Test-HuntCase ($n -eq $child.Value) "$($case.Name) $($p.Name) $($child.Name) = $n"
                }
            } else { Test-HuntCase ($r.Hunt[$p.Name] -eq $p.Value) "$($case.Name) $($p.Name)" }
        }
        Test-HuntCase ((ConvertTo-Json $r.Hunt -Depth 8) -notmatch '192\.0\.2\.|\.example|\.aspx|bytes=|name~1') 'raw request leakage'
    }
    $csv=Join-Path $folder 'proxy.csv'
    $plain='timestamp,category,ruleId,action,host,clientIp,status,requestUri'+"`n"+
        '2026-12-16T08:00:11Z,FrontDoorWebApplicationFirewallLog,99001023,Block,example.test,192.0.2.3,403,"/api?p=confidential,token"'
    [IO.File]::WriteAllText($csv,$plain,[Text.UTF8Encoding]::new($true))
    Write-HuntGzip "$csv.gz" $plain
    $r=New-HuntCase
    $r.IISUpdates[0].EvidenceConflict=$true
    $HuntLogs=@($csv,"$csv.gz")
    $huntState=New-HuntIndex
    Get-HuntLogEvidence
    Test-HuntCase ($r.Hunt.Files -eq 2 -and $r.Hunt.Duplicates -eq 1 -and $r.Hunt.NewBlocked -eq 1 -and
        $r.Hunt.NewAttempts -eq 1 -and $r.Hunt.IIS.UnknownTime -eq 1 -and !$r.Hunt.Limited) 'CSV + gzip, conflict'
    Test-HuntCase ((ConvertTo-Json $r.Hunt -Depth 8) -notmatch 'example\.test|confidential') 'query redaction'

    $w3c=Join-Path $folder 'access.log'
    $text='#Fields: date time c-ip cs-host cs-method cs-uri-stem cs-uri-query sc-status cs-version cs(Range) sc(Content-Range)'+"`n"+
        '2026-12-16 08:00:02 192.0.2.3 example.test GET /image - 206 HTTP/2 bytes=0-3 bytes+0-3/2'
    [IO.File]::WriteAllText($w3c,$text)
    $r=New-HuntCase
    $HuntLogs=@($w3c)
    $huntState=New-HuntIndex
    $fromText='2026-12-16 08:00:00'; $toText='2026-12-16 08:10:00'
    $row=[pscustomobject]@{Type='IISLog';Bytes=0L;Files=0;Lines=0;Malformed=0;FirstUtc=$null;LastUtc=$null}
    Read-RequestLog (Get-Item $w3c) $row @{Bytes=1MB} @{}
    Get-HuntLogEvidence
    Test-HuntCase ($r.Hunt.HttpSys.Review -eq 1 -and $r.Hunt.Duplicates -eq 1 -and
        $r.Hunt.HttpSysCoverage -and $r.Hunt.NewAttempts -eq 1 -and !$r.Hunt.Limited) 'W3C repeated as explicit file'

    # Same-second authenticated and anonymous requests are distinct. Re-reading
    # their export must not inflate the native counters or reveal identities.
    $r=New-HuntCase
    $HuntLogs=@($w3c)
    $huntState=New-HuntIndex
    [IO.File]::WriteAllLines($w3c,@(
        '#Fields: date time c-ip cs-host cs-method cs-username cs-uri-stem cs-uri-query sc-status sc-substatus',
        '2026-12-16 08:00:02 192.0.2.3 example.test GET - /note%22%0Atext - 200 0',
        '2026-12-16 08:00:02 192.0.2.3 example.test GET - /note%22%0Atext - 200 0',
        '2026-12-16 08:00:02 192.0.2.3 example.test GET - /note%22 - 200 0',
        '2026-12-16 08:00:02 192.0.2.3 example.test GET - /note%22 - 200 0',
        '2026-12-16 08:00:02 192.0.2.3 example.test GET redact-user /note%22%0Atext - 200 0',
        '2026-12-16 08:00:02 192.0.2.3 example.test GET - /note%22%0Atext - 200 1'
    ))
    Read-RequestLog (Get-Item $w3c) $row @{Bytes=1MB} @{}
    Get-HuntLogEvidence
    Test-HuntCase ($r.Hunt.Framework.Existing -eq 3 -and !$r.Hunt.NewAttempts -and $r.Counts.Request -eq 3 -and
        $r.Hunt.Duplicates -eq 8 -and $r.Hunt.Sources[0].Count -eq 3) 'W3C user, substatus, overlap'
    Test-HuntCase ($row.WeakFramework -eq 2) 'raw weak marker counts retained while duplicate attacks collapse'
    Test-HuntCase ((ConvertTo-Json $r.Hunt -Depth 8) -notmatch 'redact|example\.test|note|192\.0') 'identity redaction'

    $r=New-HuntCase
    $script:NemesLocalIocs=@{IPs=@('192.0.2.3')}
    $r.IocSummary=@{IPs=1;Hits=0}
    [IO.File]::WriteAllText($file,'{"records":[{"timestamp":"2026-12-16T08:00:31Z","clientIp":"192.0.2.3","uri":"/health","host":"example.test","action":"Block","headers":{"category":"FrontDoorWebApplicationFirewallLog","ruleId":"99001022","Authorization":"redact"}}]}')
    $HuntLogs=@($file)
    $huntState=New-HuntIndex
    Get-HuntLogEvidence
    Test-HuntCase ($r.Hunt.Shared.Standalone -eq 1 -and $r.Hunt.Shared.Review -eq 1 -and
        !$r.Hunt.NewAttempts -and $r.IocSummary.Hits -eq 1 -and $r.Hunt.Timeline[0].Signal -eq 'CustomIP') 'unattributed local IOC'
    $script:NemesLocalIocs=@{}

    $r=New-HuntCase
    Write-HuntGzip "$csv.gz" (' '*(1MB+2))
    [IO.File]::WriteAllText($file,"{bad`n"+('x'*132KB))
    $HuntLogs=@($file,"$csv.gz")
    $huntState=New-HuntIndex
    Get-HuntLogEvidence
    Test-HuntCase ($r.Hunt.Limited -and $r.Hunt.Skipped -ge 3 -and !$r.Hunt.Records -and !$r.Hunt.HttpSysCoverage) 'bounded, invalid input'
    Write-Output "PASS multi-source log analysis / 多来源日志关联通过 ($($cases.Count) shared cases)"
} finally { [IO.Directory]::Delete($folder,$true) }
