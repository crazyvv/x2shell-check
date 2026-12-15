#requires -Version 5.1
# Offline fixtures only. No IIS, real event logs, elevated rights or third-party test modules required.
# 仅用离线模拟数据，不需要 IIS、真实日志、管理员权限或第三方测试模块。
$ErrorActionPreference = 'Stop'
$checkPath=Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1'
. $checkPath
$script:checks=0
function Assert-Result($Actual,$Expected,[string]$Label) {
    if ($Actual -ne $Expected) { throw "$Label -- expected / 预期 [$Expected], got / 实际 [$Actual]" }
    $script:checks++
}
function Test-RejectedPath([string]$Path) {
    $rejected=$false
    try { $null=Resolve-LocalPath $Path -AllowMissing } catch { $rejected=$true }
    Assert-Result $rejected $true "reject $Path"
}
Test-RejectedPath '\\server\share\path'
Test-RejectedPath '\\?\C:\path'
Test-RejectedPath 'C:\path:stream'
Test-RejectedPath 'D:\folder\con.txt'
Test-RejectedPath 'relative\file'

$usage=& $checkPath -Help | Out-String -Width 180
Assert-Result ($usage -match 'Lookback days / 回溯') $true 'help includes parallel parameter notes'
Assert-Result ($usage -match 'Exit codes / 退出码') $true 'help includes exit codes'
Assert-Result ($usage -match '使用说明，不启动自查') $true 'help does not require a Windows scan'
foreach ($key in 'PATCHED','UNKNOWN','PATCHED_PENDING_RESTART','VULNERABLE_UNPATCHED') {
    Assert-Result ((Format-CheckLabel PatchState $key) -match "^$key（[\u4E00-\u9FFF]") $true "original code and Chinese note for $key"
}
Assert-Result (Format-CheckLabel State 'UNRECOGNIZED') 'UNRECOGNIZED' 'unknown code stays intact'
Assert-Result (Format-CheckLabel Boolean $false) 'False（否）' 'false is not an empty cell'
Assert-Result (Format-CheckLabel State OLD) 'OLD（版本低于修复基线）' 'old DLL translation'
Assert-Result (Format-CheckLabel Restart UNKNOWN) 'UNKNOWN（无法确认重启顺序）' 'context specific unknown'

foreach ($case in @(
    @(14393,3,'4.6.2','KB5134786','2.0.50727.8990','4.7.4152.0'),
    @(14393,3,'4.8','KB5137295,KB5134786','2.0.50727.8990','4.8.4813.0'),
    @(17763,2,'4.7.2','KB5137290','2.0.50727.9077','4.7.4152.0'),
    @(17763,3,'4.8','KB5137289','2.0.50727.9077','4.8.4813.0'),
    @(20348,3,'4.8','KB5137287','2.0.50727.9192','4.8.4813.0'),
    @(20348,3,'4.8.1','KB5137284','2.0.50727.9192','4.8.9366.0'),
    @(26100,3,'4.8.1','KB5137282','2.0.50727.9192','4.8.9366.0'),
    @(19044,1,'4.8','KB5137288','2.0.50727.9192','4.8.4813.0'),
    @(19045,1,'4.8.1','KB5137285','2.0.50727.9192','4.8.9366.0'),
    @(26300,1,'4.8.1','KB5137299','2.0.50727.9192','4.8.10011.0'),
    @(28000,1,'4.8.1','KB5137297,KB5138063','2.0.50727.9192','4.8.9366.0')
)) {
    $b=Get-Baseline $case[0] $case[1] $case[2] $true
    Assert-Result ($b.KBs -join ',') $case[3] 'KB branch'
    Assert-Result $b.CLR2 $case[4] 'CLR2 floor'
    Assert-Result $b.CLR4 $case[5] 'CLR4 floor'
    Assert-Result (Get-VersionResult $case[5] $b).State FIXED 'inclusive minimum'
}
foreach ($oldBuild in 6002,7601,9200,9600,99999) {
    Assert-Result (Get-Baseline $oldBuild 3 '4.8' $false) $null 'unknown and legacy builds'
}
Assert-Result (Get-Baseline 20348 1 '4.8' $false) $null 'client/server distinction'
Assert-Result (Get-NetLine 528049) '4.8' 'release'
Assert-Result (Get-NetLine 533325) '4.8.1' 'release'
$base=Get-Baseline 17763 3 '4.8' $false
Assert-Result (Get-VersionResult '4.8.4812.99' $base).State OLD 'below minimum'
Assert-Result (Get-VersionResult '4.8.9366.0' $base).State UNKNOWN 'mismatched branch'
Assert-Result (Get-VersionResult '2.0.50727.9076' $base).State OLD 'old CLR2'
Assert-Result (Get-VersionResult '4.8.4813' $base).State UNKNOWN 'incomplete version'
Assert-Result (Get-VersionResult 'unknown' $base).State UNKNOWN 'unreadable version'
$r=New-Check
$r.Baseline=$base; $r.Elevated=$true; $r.AspNet='有相关配置'
$r.Updates=@([pscustomobject]@{KB='KB5137289';Found=$true;InstalledUtc='2026-12-10T01:00:00Z';Precision='Day'})
$r.BootUtc='2026-12-10T01:01:00Z'
Assert-Result (Get-RestartState $r.Updates $r.BootUtc @()) UNKNOWN 'same day, unknown time'
$r.Updates[0].Precision='Event19'
Assert-Result (Get-RestartState $r.Updates $r.BootUtc @()) VERIFIED 'reboot after update'
Assert-Result (Get-RestartState $r.Updates '2026-12-09T01:00:00Z' @()) PENDING 'boot before update'
Assert-Result (Get-RestartState $r.Updates $r.BootUtc @('CBS')) PENDING 'pending flag'
Assert-Result (Get-RestartState @() $r.BootUtc @()) UNKNOWN 'no update evidence'
$r.Disk.Add((Get-VersionResult '4.8.4813.0' $base))
$r.Restart='VERIFIED'
Assert-Result (Get-Decision $r).ExitCode 0 'fully checked'
$r.Elevated=$false
Assert-Result (Get-Decision $r).ExitCode 2 'no admin'
$r.Elevated=$true
Add-Gap IISLog 'incomplete'
Assert-Result (Get-Decision $r).ExitCode 2 'insufficient logs'
Assert-Result (Get-Decision $r).PatchState PATCHED 'separate patch and investigation'
$r.Gaps.Clear()
$r.Restart='PENDING'
Assert-Result (Get-Decision $r).ExitCode 4 'pending reboot'
$r.Updates[0].Found=$false
Assert-Result (Get-Decision $r).PatchState UNKNOWN 'pending flag cannot prove update installation'
$r.Updates[0].Found=$true
$r.Restart='VERIFIED'
$r.Baseline=Get-Baseline 14393 3 '4.8' $true
Assert-Result (Get-Decision $r).PatchState UNKNOWN 'KB for another product is insufficient'
$r.Baseline=$base
$start=[datetime]::UtcNow.AddMinutes(-5)
$ev=[pscustomobject]@{At=$start.AddSeconds(-1);Path='path';Version='4.8.4812.0';Record=111}
$row=Get-WorkerRow 123 $start 'path' '4.8.4813.0' @($ev)
Assert-Result $row.State UNKNOWN 'old event before PID start is irrelevant'
$ev.At=$start.AddSeconds(1)
$r.Workers.Add((Get-WorkerRow 123 $start 'path' '4.8.4813.0' @($ev)))
Assert-Result (Get-Decision $r).ExitCode 4 'disk current, stale runtime'
$r.Workers.Clear()
$r.Disk.Add((Get-VersionResult '4.8.4811.0' $base))
Assert-Result (Get-Decision $r).ExitCode 1 'one outdated copy wins'
$traces=@{}; $loads=@{}
foreach ($n in 1,2,3) {
    Read-AuditEvent 1 $start.AddSeconds($n) @{ParentImage='C:\w3wp.exe';Image='C:\vbc.exe';ParentProcessGuid='worker'} $n Sysmon1
}
Read-AuditEvent 7 $start.AddSeconds(4) @{Image='C:\w3wp.exe';ImageLoaded='C:\App_Web_default.aspx.test.dll';ProcessGuid='worker'} 4 Sysmon7
Read-AuditEvent 1 $start.AddSeconds(5) @{ParentImage='C:\w3wp.exe';Image='C:\cmd.exe';ParentProcessGuid='other'} 5 Sysmon1
Add-Trace 'worker' Child $start.AddSeconds(95)
Find-Correlations
Assert-Result $r.Counts.Incident 0 'distinct workers and time windows'
Add-Trace 'worker' Child $start.AddSeconds(6)
Find-Correlations
Assert-Result (Get-Decision $r).ExitCode 5 'incident overrides unpatched'
Assert-Result (Get-Decision $r).PatchState VULNERABLE_UNPATCHED 'keep patch severity'
Read-AuditEvent 7 $start.AddSeconds(7) @{Image='C:\w3wp.exe';ImageLoaded='C:\System.Web.ni.dll';ProcessId='50';FileVersion='4.8.4813.0 built'} 7 Sysmon7
Assert-Result (Get-WorkerRow 50 $start 'C:\System.Web.ni.dll' '4.8.4813.0' $loads['50']).State FIXED 'Sysmon version'
Assert-Result (Get-RequestSignal '/images/site.png') $null 'benign path'
Assert-Result (Get-RequestSignal '/(S(example))/page.aspx') $null 'plain session token'
Assert-Result (Get-ScriptSignal 'normal page with Request.Form') $null 'one indicator only'

$dir=[IO.Path]::Combine([IO.Path]::GetTempPath(),"nemesiis-$([guid]::NewGuid().ToString('N'))")
[void][IO.Directory]::CreateDirectory($dir)
try {
    # Only the isolated fixture scope translates local Windows paths on a non-Windows test runner.
    & {
        function Resolve-LocalPath([string]$Path,[switch]$AllowMissing) { return $Path }
        $r=New-Check; $timer=[Diagnostics.Stopwatch]::StartNew()
        $since=[datetime]::UtcNow.AddDays(-1); $until=[datetime]::UtcNow
        $fromText='2026-12-10 00:00:00'; $toText='2026-12-15 23:59:59'
        $w3c=Join-Path $dir 'site.log'
        $log=@('#Fields: time date sc-status cs-uri-stem cs-uri-query',
            '11:00:00 2026-12-09 400 /ignored shared+sub+new',
            '12:00:00 2026-12-11 200 /health -',
            '13:00:00 2026-12-14 400 /test private=redactme&note=shared%2520sub%2520new',
            '#Fields: date time cs-uri-stem sc-status',
            '2026-12-14 13:10:00 /normal 200',
            'malformed')
        [IO.File]::WriteAllLines($w3c,$log,[Text.UTF8Encoding]::new($true))
        $row=[pscustomobject]@{Type='IISLog';Directory=$dir;Bytes=0L;Lines=0;Malformed=0;Files=0;FirstUtc='';LastUtc=''}
        Read-RequestLog (Get-Item $w3c) $row @{Bytes=4MB} @{}
        Assert-Result $row.Lines 3 'time window and dynamic fields'
        Assert-Result $row.Malformed 1 'malformed record'
        Assert-Result $r.Counts.Request 1 'encoded evidence and out of window exclusion'
        Assert-Result $r.Findings[0].Details.Status '400' 'correct status column'
        Assert-Result ($r.Gaps.Count -gt 0) $true 'malformed data blocks closure'
        $err=Join-Path $dir 'httperr.log'
        [IO.File]::WriteAllText($err,'2026-12-12 01:02:03 192.0.2.1 1000 192.0.2.2 443 HTTP/1.1 GET /check?shared+sub+new 400 1 test -')
        $row.Type='HTTPERR'
        Read-RequestLog (Get-Item $err) $row @{Bytes=4MB} @{}
        Assert-Result $r.Counts.Request 2 'HTTPERR final unterminated line'
        [IO.File]::WriteAllText($err,'2026-12-12 01:02:03 192.0.2.1 1000 192.0.2.2 443 GET /check?shared+sub+new 400 1 test -')
        Read-RequestLog (Get-Item $err) $row @{Bytes=4MB} @{}
        Assert-Result $r.Counts.Request 3 'HTTPERR without cs-version'
        Assert-Result $r.Findings[2].Details.Status '400' 'HTTPERR legacy status'
        $row.Type='IISLog'
        $long=Join-Path $dir 'large.log'
        $body="#Fields: date time cs-uri-stem sc-status`n"+("2026-12-13 12:00:00 /test 200`n"*9000)+"2026-12-14 12:34:56 /note?shared+sub+new 400`n"
        [IO.File]::WriteAllText($long,$body)
        $budget=@{Bytes=32768L}
        Read-RequestLog (Get-Item $long) $row $budget @{}
        Assert-Result $budget.Bytes 0 'byte budget'
        Assert-Result $r.Counts.Request 4 'recent tail of oversized log'
        Assert-Result ($r.Gaps.Keys -like '*字节预算*').Count 1 'record truncation'
        $page=Join-Path $dir 'test.aspx'
        [IO.File]::WriteAllText($page,'Fixture labels only - Request.Form and Process.Start')
        $webDirs=@{$dir='Web'}; $otherDirs=@{}
        Get-FileScan
        Assert-Result $r.Counts.WebShell 1 'two script indicators'
        $suspicious = $r.Findings | Where-Object Kind -eq 'WebShell'
        Assert-Result $suspicious.Details.SHA256 (Get-FileHash $page).Hash 'SHA256'
        $cfg=Join-Path $dir 'config.xml'
        [IO.File]::WriteAllText($cfg,'<configuration><a>ok</a></configuration>')
        Assert-Result (Read-SafeXml $cfg).configuration.a 'ok' 'offline XML reader'
        [IO.File]::WriteAllText($cfg,'<!DOCTYPE configuration [<!ENTITY harmless "ok">]><configuration>&harmless;</configuration>')
        $blocked=$false
        try { $null=Read-SafeXml $cfg } catch { $blocked=$true }
        Assert-Result $blocked $true 'DTD prohibited'

        $r.Host='=formula'; $r.OS='@formula'
        $r.Logs.Add($row)
        $r.W3SVC='Running'
        $r.Restart='PENDING'
        $r.Pending=@('CBS','WU')
        Add-Gap Sysmon7 '缺少事件 7'
        Add-Finding Persistence 'markup' '<script>invalid</script>'
        $r.Decision=Get-Decision $r
        $r.Summary=New-Summary $r
        $out=Write-ReportFiles $r $dir
        $data=[IO.File]::ReadAllText((Join-Path $out 'result.json'))
        Assert-Result ($data -match 'redactme') $false 'no raw query'
        Assert-Result ($data | ConvertFrom-Json).Counts.Request 4 'JSON round trip'
        $json=$data | ConvertFrom-Json
        Assert-Result $json.Decision.PatchState 'UNKNOWN' 'raw state preserved'
        Assert-Result $json.Decision.PatchStateZh '补丁状态待核实' 'JSON patch description'
        Assert-Result $json.Findings[0].Kind 'Request' 'raw kind preserved'
        Assert-Result $json.Findings[0].KindZh '可疑请求' 'JSON finding description'
        Assert-Result $json.LabelsZh.Restart.PENDING '检测到待重启标志或更新后尚未重启' 'JSON glossary'
        Assert-Result ($json.Gaps.'Sysmon7 | 缺少事件 7') 1 'original gap key preserved'
        Assert-Result (($json.GapGuide | Where-Object Area -eq Sysmon7).NextStepZh -match '模块加载记录') $true 'specific follow-up guidance'
        $html=[IO.File]::ReadAllText((Join-Path $out 'report.html'))
        Assert-Result ($html -match '<script') $false 'inert HTML'
        Assert-Result ($html -match '&lt;script&gt;') $true 'HTML encoding'
        foreach ($term in 'UNKNOWN（补丁状态待核实）','Running（运行中）','Sysmon7（模块加载事件）','Request（可疑请求）','Status（HTTP 状态码）','建议如何补证') {
            Assert-Result $html.Contains($term) $true "HTML includes $term"
        }
        $csv=@(Import-Csv (Join-Path $out 'summary.csv'))
        Assert-Result $csv.Count 1 'one fleet row'
        Assert-Result $csv[0].主机 "'=formula" 'CSV formula escaping'
        Assert-Result $csv[0].等级 '待核实' 'Chinese CSV UTF-8'
        Assert-Result $csv[0].补丁状态 'UNKNOWN' 'original CSV status preserved'
        Assert-Result $csv[0].补丁状态说明 '补丁状态待核实' 'CSV Chinese patch note'
        Assert-Result $csv[0].重启验证 'PENDING' 'CSV reboot code preserved'
        Assert-Result $csv[0].W3SVC说明 '运行中' 'CSV service description'
        Assert-Result $csv[0].待重启标志 'CBS,WU' 'preserve multiple flags'
        Assert-Result $csv[0].待重启标志说明 '组件维护服务要求重启、Windows 更新要求重启' 'CSV flag descriptions'
        Assert-Result ([BitConverter]::ToString([IO.File]::ReadAllBytes((Join-Path $out 'summary.csv')),0,3)) 'EF-BB-BF' 'CSV BOM'
        $MaxFindings=10
        for ($i=0;$i -lt 20;$i++) { Add-Finding Inventory 'test' $i }
        Add-Finding Incident 'critical' 'keep this'
        Assert-Result $r.Findings.Count 10 'bounded evidence'
        Assert-Result $r.Findings[0].Kind Incident 'preserve urgent finding'
        Assert-Result $r.Counts.Inventory 20 'count omitted findings'
        $TimeLimitSeconds=0
        Invoke-Collection DLL { throw 'this collector should not run' }
        Assert-Result ($r.Gaps.Keys -like 'DLL | 超时*').Count 1 'explicit skipped collector'
    }

    & {
        # Exercise real orchestration, XML parsing, event extraction, version and reboot rules, and all exports.
        $OutputDirectory=$dir
        $Days=1
        $fixture=Join-Path $dir 'full'
        foreach ($item in 'IISLog','HTTPERR','Web','Public','ProgramData','Temp') {
            [void][IO.Directory]::CreateDirectory((Join-Path $fixture $item))
        }
        $now=[datetime]::UtcNow.AddMinutes(-1)
        $day=$now.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        [IO.File]::WriteAllText((Join-Path $fixture 'IISLog/site.log'),"#Fields: date time cs-uri-stem sc-status`n$day /ok 200`n")
        [IO.File]::WriteAllText((Join-Path $fixture 'HTTPERR/err.log'),"$day 192.0.2.1 1000 192.0.2.2 443 HTTP/1.1 GET /test 400 1 reason -")
        $app=Join-Path $fixture 'applicationHost.config'
        [IO.File]::WriteAllText($app,'<configuration><system.applicationHost><sites><site id="1" name="Demo"><application path="/"><virtualDirectory physicalPath="C:\www"/></application></site><siteDefaults><logFile directory="C:\Logs"/></siteDefaults></sites></system.applicationHost><system.webServer><handlers><add type="System.Web.Demo"/></handlers></system.webServer></configuration>')
        function Resolve-LocalPath([string]$Path,[switch]$AllowMissing) {
            if ($Path -like '*applicationHost.config') { return $app }
            if ($Path -like '*redirection.config') { return (Join-Path $fixture 'absent') }
            if ($Path -like '*\W3SVC1') { return (Join-Path $fixture 'IISLog') }
            if ($Path -like '*\HTTPERR') { return (Join-Path $fixture 'HTTPERR') }
            if ($Path -eq 'C:\www') { return (Join-Path $fixture 'Web') }
            if ($Path -notlike "$dir*") { return (Join-Path $fixture 'Temp') }
            return $Path
        }
        function Read-Registry($Key) { if ($Key -like '*InetStp') { @{MajorVersion=10;MinorVersion=0} } }
        function Test-Path($LiteralPath) {
            if ($LiteralPath -like 'HKLM:*') { return $true }
            return [IO.File]::Exists($LiteralPath)
        }
        function Get-Service($Name,$ErrorAction) { @{Status='Running'} }
        function Get-HostEvidence {
            $r.OS='Test Server'; $r.Build=17763; $r.ProductType=3; $r.Net4='4.8'
            $r.Elevated=$true; $r.Baseline=Get-Baseline 17763 3 '4.8' $false
            $r.BootUtc='2026-12-11T00:00:00Z'
        }
        function Get-DiskEvidence { $r.Disk.Add((Get-VersionResult '4.8.4813.0' $r.Baseline)) }
        function Get-HotFix($ErrorAction) { [pscustomobject]@{HotFixID='KB5137289';InstalledOn=[datetime]'2026-12-09'} }
        function Get-WinEvent($FilterHashtable,$LogName,[switch]$Oldest,$MaxEvents,$ErrorAction) {
            if ($Oldest) { return [pscustomobject]@{TimeCreated=$now.AddDays(-2)} }
            $id=[int]@($FilterHashtable.Id)[0]
            if ($id -notin 19,1,7,4688) { return }
            $t=if ($id -eq 19) { [datetime]'2026-12-09T15:00:00Z' } else { $now }
            $e=[pscustomobject]@{Id=$id;TimeCreated=$t; RecordId=7}
            $e | Add-Member ScriptMethod ToXml {
                '<Event><EventData><Data Name="ParentImage">C:\test.exe</Data><Data Name="Title">KB5137289</Data></EventData></Event>'
            }
            return $e
        }
        function Get-CimInstance($ClassName,$Property,$OperationTimeoutSec,$ErrorAction) { [pscustomobject]@{Name='test.exe'} }
        function Get-MpPreference($ErrorAction) { @{} }
        function Get-ScheduledTask($ErrorAction) {}
        $status=Invoke-NemesIISCheck
        $report=Get-ChildItem -LiteralPath $dir -Directory -Filter 'NemesIIS-*-*' | Where-Object Name -notmatch '^NemesIIS-_formula' | Select-Object -First 1
        $obj=([IO.File]::ReadAllText((Join-Path $report.FullName 'result.json')) | ConvertFrom-Json)
        if ($status -ne 0) { $obj.Gaps | Format-List | Out-String | Write-Output }
        Assert-Result $status 0 'complete mock run'
        Assert-Result $obj.Sites[0].Name 'Demo' 'IIS mapping'
        Assert-Result $obj.Updates[0].Precision Event19 'WU timestamp'
        Assert-Result $obj.Logs.Count 2 'both logs'
        Assert-Result $obj.Channels.Count 5 'five audit checks'
        Assert-Result $obj.Decision.PatchState PATCHED 'patch coverage'
        Assert-Result $obj.Decision.PatchStateZh '补丁与整机重启已核实' 'patch meaning'
        Assert-Result $obj.GapGuide.Count 0 'empty coverage gaps'
        $pageText=[IO.File]::ReadAllText((Join-Path $report.FullName 'report.html'))
        foreach ($term in 'FIXED（版本达到修复基线）','Event19（更新成功事件 19）','VERIFIED（已确认补丁后整机重启）','本次检查未记录采集缺口') {
            Assert-Result $pageText.Contains($term) $true "complete HTML includes $term"
        }
        function Get-DiskEvidence { throw 'unreadable' }
        Assert-Result (Invoke-NemesIISCheck) 2 'failed collector cannot produce green'
    }
} finally {
    [IO.Directory]::Delete($dir,$true)
}
Write-Output "NemesIIS offline tests passed / 离线测试通过（$script:checks 项断言）。"
