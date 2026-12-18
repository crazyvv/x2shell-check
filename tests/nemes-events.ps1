#requires -Version 5.1
# Offline synthetic records only. No Windows event logs or network are accessed.
# 仅使用合成的离线事件，不读取真实日志或访问网络。
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')
function Assert-Event([bool]$Condition, [string]$Label) {
    if (!$Condition) { throw "Event check failed / 事件检查失败 – $Label" }
}
$at=[datetime]::UtcNow
$r=New-Check
foreach ($id in 1116,1117,1118,1119) {
    Read-AuditEvent $id $at @{'Threat Name'='Exploit:Script/IISNemes.private';Path='private'} $id Defender
    Read-AuditEvent $id $at @{ThreatName='Unrelated'} $id Defender
    Assert-Event ($r.Findings[$id-1116].Rule -match "$id") "Defender $id"
}
Assert-Event ($r.Counts.Defender -eq 4 -and !$r.Counts.Incident) 'distinct detection and remediation outcomes'
Read-AuditEvent 1116 $at @{} 5 Defender
Assert-Event ($r.Gaps.Count -eq 1 -and $r.Counts.Defender -eq 4) 'missing threat name is a gap'
$key='HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions'
Read-AuditEvent 5007 $at @{'Old Value'="$key\Processes\w3wp.exe = 0x0"} 6 Defender
Read-AuditEvent 5007 $at @{'New Value'="$key\Processes\not-w3wp.exe = 0x0"} 7 Defender
Read-AuditEvent 5007 $at @{'New Value'="$key\Paths\D:\private\cache = 0x0"} 8 Defender
Assert-Event ($r.Counts.Defender -eq 4) 'removals and ordinary settings'
Read-AuditEvent 5007 $at @{NewValue="$key\Processes\W3WP.EXE = 0x0"} 9 Defender
Read-AuditEvent 5007 $at @{'New Value'="$key\Paths\D:\private\Temporary ASP.NET Files\ = 0x0"} 10 Defender
Assert-Event ($r.Counts.Defender -eq 6) 'targeted new exclusions only'

# A harmless placeholder isolates the event parser from the separately tested log classifier.
# 用无害占位符独立验证路径提取，日志判断规则另有测试。
function Get-RequestSignal([string]$Uri) { if ($Uri -eq '/fixture') { 'match' } }
function New-Record([int]$Id,[string]$Xml) {
    $record=[pscustomobject]@{Id=$Id; RecordId=42; TimeCreated=$at; Xml=$Xml}
    $record | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
    $record
}
function Get-WinEvent($LogName,$ListLog,[switch]$Oldest,$MaxEvents,$FilterHashtable,$ErrorAction) {
    if ($Oldest) { return [pscustomobject]@{TimeCreated=$at.AddDays(-60)} }
    if ($ListLog) { return [pscustomobject]@{IsEnabled=$true} }
    $records
}
$timer=[Diagnostics.Stopwatch]::StartNew()
$since=$at.AddDays(-30)
$until=$at
$begin = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="ASP.NET 4.0.30319.0"/></System><EventData>'
$end = '</EventData></Event>'
$classic = $begin+'<Data>3005</Data>'+('<Data>private</Data>'*17)
$records=@(
    New-Record 1309 ($classic+'<Data>https://example.invalid/fixture?q=private</Data><Data>/ok</Data>'+$end)
    New-Record 1309 ($classic+'<Data>https://example.invalid/ok?q=/fixture</Data><Data>/ok</Data>'+$end)
    New-Record 1309 ($begin+'<Data Name="Exception">/fixture</Data>'+$end)
    New-Record 1309 (($begin -replace 'ASP.NET 4.0.30319.0','Unrelated')+'<Data Name="RequestPath">/fixture</Data>'+$end)
    New-Record 1309 ($begin+'<Data>3005</Data>'+$end)
    New-Record 1309 '<invalid'
    New-Record 1309 ($begin+'<Data Name="Request Path">/fixture?private</Data>'+$end)
)
Get-AuditChannel ASPNET1309 Application @(1309)
Assert-Event ($r.Counts.Request -eq 2 -and !$r.Counts.Incident) 'classic and named request fields only'
Assert-Event ($r.Gaps['ASPNET1309 | 部分 ASP.NET 请求事件缺少可用的请求路径'] -eq 1) 'missing request fields'
Assert-Event ($r.Gaps['ASPNET1309 | 历史事件读取或解析中断'] -eq 1) 'continue past malformed events'
Assert-Event (($r.Findings | ConvertTo-Json -Depth 6) -notmatch 'private|fixture|example.invalid') 'no request, threat or exclusion values exported'
$records=@(
    New-Record 4688 ($begin+'<Data Name="ParentProcessName">normal.exe</Data>'+$end)
    New-Record 4688 ($begin+'<Data Name="ProcessId">0x88</Data>'+$end)
    New-Record 4688 ($begin+'<Data Name="ProcessId">0x4</Data>'+$end)
)
Get-AuditChannel Security4688 Security @(4688)
Assert-Event ($r.Gaps['Security4688 | 部分进程创建事件缺少父进程名称'] -eq 1) 'partial audit coverage'

# Read historical records solely through the local event log, regardless of live service state.
# 历史记录只通过本机事件日志读取，服务停止或已卸载也应保留历史证据。
& {
    function Get-WinEvent($LogName,[switch]$Oldest,$MaxEvents,$FilterHashtable,$ErrorAction) {
        if ($Oldest) {
            $calls.First++
            switch ($scenario) {
                'EmptyResult' { return }
                'Empty' {
                    throw [Management.Automation.ErrorRecord]::new([InvalidOperationException]::new(),
                        'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand',
                        [Management.Automation.ErrorCategory]::ObjectNotFound,$LogName)
                }
                'Missing' {
                    throw [Management.Automation.ErrorRecord]::new([InvalidOperationException]::new(),
                        'NoMatchingLogsFound,Microsoft.PowerShell.Commands.GetWinEventCommand',
                        [Management.Automation.ErrorCategory]::ObjectNotFound,$LogName)
                }
                'Denied' { throw [UnauthorizedAccessException]::new() }
                'WrappedDenied' {
                    throw [Management.Automation.ErrorRecord]::new(
                        [InvalidOperationException]::new('log access',[UnauthorizedAccessException]::new()),
                        'NoMatchingLogsFound,Microsoft.PowerShell.Commands.GetWinEventCommand',
                        [Management.Automation.ErrorCategory]::ObjectNotFound,$LogName)
                }
                'BadTimestamp' { return [pscustomobject]@{TimeCreated=$null} }
                'Short' { return [pscustomobject]@{TimeCreated=$at.AddDays(-1)} }
                default { return [pscustomobject]@{TimeCreated=$at.AddDays(-60)} }
            }
        }
        $calls.Query++
        if ($scenario -eq 'QueryDenied') { throw [UnauthorizedAccessException]::new() }
        if ($scenario -eq 'BadXml') { New-Record 1116 '<invalid' }
        New-Record 1116 '<Event><EventData><Data Name="Threat Name">WebShell.Test</Data></EventData></Event>'
    }
    function Get-MpPreference { $calls.Provider++; throw 'Unexpected live preference query' }
    foreach ($service in 'ABSENT','STOPPED','RUNNING','UNKNOWN') {
        foreach ($scenario in 'Empty','EmptyResult','Missing','Denied','WrappedDenied','BadTimestamp','QueryDenied','BadXml','Short','Present') {
            $r=New-Check
            $r.DefenderService=$service
            $calls=@{First=0;Query=0;Provider=0}
            Get-AuditChannel Defender 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117,1118,1119,5007)
            $test="$service / $scenario"
            $query=$scenario -in 'Short','Present','QueryDenied','BadXml'
            Assert-Event ($calls.First -eq 1 -and $calls.Query -eq [int]$query -and !$calls.Provider) "$test event-log queries"
            Assert-Event ($r.Channels.Count -eq 1 -and $r.Channels[0].Name -eq 'Defender') "$test channel"
            $retained=$scenario -in 'Short','Present','BadXml'
            Assert-Event ($r.Counts.Defender -eq [int]$retained) "$test historical findings"
            if ($scenario -eq 'Present') {
                Assert-Event (!$r.Gaps.Count) "$test complete history"
            } else {
                $limited=$service -in 'ABSENT','STOPPED' -and $scenario -in 'Short','Empty','EmptyResult','Missing'
                $area=if ($limited) { 'DefenderScope' } else { 'Defender' }
                Assert-Event ($r.Gaps.Count -eq 1 -and @($r.Gaps.Keys)[0].StartsWith("$area | ")) "$test gap area"
            }
        }
    }
    $scenario='Missing'
    $r=New-Check
    $r.DefenderService='ABSENT'
    Get-AuditChannel Security4688 Security @(4688)
    Assert-Event ($r.Gaps['Security4688 | 事件通道未启用、为空或不可读'] -eq 1) 'unrelated channels retain their own gaps'
}
# Inert records only, using the exact event channels and structured schemas.
# 只验证合成事件字段与通道，不发出 DNS 或网络请求。
& {
    $r=New-Check
    foreach ($pair in @(
        @('Exploit:Script/IISNemes.A!gen','DefenderFramework'),
        @('Exploit:Win32/IISMemLeak.BT','DefenderIIS'),
        @('Exploit:Script/IISLeak.A','DefenderIIS'),
        @('IISAuthBypass','DefenderIIS'),
        @('Worm:Win32/IISNemes.A','DefenderPayload'),
        @('Trojan:Win64/Convagent.DA!MTB','DefenderPayload'),
        @('Trojan:Win64/Convagent.DB!MTB','DefenderPayload'),
        @('Behavior:Win32/SuspSharePointInstance.G','DefenderOther'),
        @('Behavior:Win32/SharePointLoadShell.G','DefenderOther')
    )) {
        $before=$r.Counts.Defender
        Read-AuditEvent 1116 $at @{ThreatName=$pair[0]} 11 Defender
        Assert-Event ($r.Counts.Defender -eq ($before+1) -and $r.Findings[-1].Details.Signal -eq $pair[1]) "defender family $($pair[0])"
    }
    $before=$r.Counts.Defender
    foreach ($other in 'IISLeakage','UnrelatedIISNemes','Trojan:Win64/Convagent.X') {
        Read-AuditEvent 1116 $at @{ThreatName=$other} 12 Defender
    }
    Assert-Event ($r.Counts.Defender -eq $before -and !$r.Counts.Incident) 'family boundaries and no automatic compromise'
    $r=New-Check
    $fault='<Event><System><Provider Name="Application Error"/></System><EventData>'
    $wer='<Event><System><Provider Name="Windows Error Reporting"/></System><EventData>'
    $records=@(
        New-Record 1000 ($fault+'<Data Name="AppName">w3wp.exe</Data><Data Name="ProcessId">0x2a</Data>'+$end)
        New-Record 1000 ($fault+'<Data>W3WP.EXE</Data><Data>private</Data>'+$end)
        New-Record 1000 ($fault+'<Data Name="AppName">normal.exe</Data><Data Name="ModuleName">w3wp.exe</Data>'+$end)
        New-Record 1000 ($begin+'<Data Name="AppName">w3wp.exe</Data>'+$end)
        New-Record 1001 ($wer+'<Data Name="EventName">APPCRASH</Data><Data Name="P1">w3wp.exe</Data>'+$end)
        New-Record 1001 ($wer+'<Data/><Data>0</Data><Data>BEX64</Data><Data>private</Data><Data>0</Data><Data>w3wp.exe</Data>'+$end)
        New-Record 1001 ($wer+'<Data Name="EventName">Other</Data><Data Name="P1">w3wp.exe</Data>'+$end)
    )
    Get-AuditChannel IISFault Application @(1000,1001)
    Assert-Event ($r.Counts.Inventory -eq 4 -and $r.Findings[0].Details.WorkerPID -eq 42 -and !$r.Counts.Incident) 'only IIS crash identity and no automatic compromise'
    $was='<Event><System><Provider Name="Microsoft-Windows-WAS"/></System><EventData>'
    $records=foreach ($n in 5002,5009,5011) {
        New-Record $n ($was+'<Data Name="AppPoolID">private</Data><Data Name="ProcessID">45</Data>'+$end)
    }
    Get-AuditChannel WAS System @(5002,5009,5011)
    Assert-Event ($r.Counts.Inventory -eq 7 -and !$r.Findings[4].Details.WorkerPID -and $r.Findings[-1].Details.WorkerPID -eq 45) 'WAS failures and process identity'
    Assert-Event (!@($r.Findings | Where-Object { $_.Details.Signal -ne 'Crash' }).Count) 'only dedicated crash records'
    $network='<Event><System><Provider Name="Microsoft-Windows-Sysmon"/></System><EventData><Data Name="Image">C:\private\w3wp.exe</Data><Data Name="ProcessId">31</Data>'
    $records=@(
        New-Record 3 ($network+'<Data Name="Initiated">true</Data><Data Name="DestinationIp">103.169.206.73</Data>'+$end)
        New-Record 3 ($network+'<Data Name="Initiated">false</Data><Data Name="DestinationIp">103.169.206.73</Data>'+$end)
        New-Record 3 ($network+'<Data Name="Initiated">true</Data><Data Name="DestinationIp">103.169.206.74</Data>'+$end)
        New-Record 3 ($network+'<Data Name="Initiated">true</Data><Data Name="DestinationHostname">i.zhzy999.net.</Data>'+$end)
    )
    Get-AuditChannel Sysmon3 Sysmon @(3)
    Assert-Event ($r.Counts.Process -eq 2 -and $r.Findings[-1].Details.WorkerPID -eq 31) 'outbound destination only'
    $records=@(
        New-Record 22 ($network+'<Data Name="QueryName">I.JIANCAI008.COM.</Data>'+$end)
        New-Record 22 ($network+'<Data Name="QueryName">i.jiancai008.com.private</Data>'+$end)
        New-Record 22 ($network.Replace('w3wp.exe','another.exe')+'<Data Name="QueryName">i.vietnam852.com</Data>'+$end)
        New-Record 22 ($network.Replace('Microsoft-Windows-Sysmon','Other')+'<Data Name="QueryName">x.trustx.cc</Data>'+$end)
    )
    Get-AuditChannel Sysmon22 Sysmon @(22)
    Assert-Event ($r.Counts.Process -eq 3 -and $r.Findings[-1].Details.Signal -eq 'NetworkOther') 'exact DNS label and process association'
    $fields=@{Provider='Microsoft-Windows-Security-Auditing';Direction='%%14592';DestAddress='::ffff:177.104.169.18';Application='\Device\private\w3wp.exe'}
    Read-AuditEvent 5156 $at $fields 120 Security5156
    $fields.Direction='%%14593'
    Read-AuditEvent 5156 $at $fields 121 Security5156
    Assert-Event ($r.Counts.Process -eq 4 -and $r.Findings[-1].Details.Signal -eq 'NetworkIOC') 'only outbound WFP permit'
    $records=@()
    Get-AuditChannel Sysmon3 Sysmon @(3)
    Get-AuditChannel Sysmon22 Sysmon @(22)
    Assert-Event ($r.Gaps.Count -eq 2 -and !@($r.Gaps.Keys | Where-Object { $_ -notlike 'NetworkScope *' }).Count) 'missing network events are scope limits'
    $task='<Task><Actions><Exec><Command>C:\Temp\private.exe</Command></Exec></Actions></Task>'
    $records=foreach ($n in 'TaskContent','TaskContentNew') {
        New-Record 4702 ('<Event><EventData><Data Name="'+$n+'">'+[Security.SecurityElement]::Escape($task)+'</Data>'+$end)
    }
    Get-AuditChannel Account Security @(4702)
    Assert-Event ($r.Counts.Persistence -eq 2 -and $r.Findings[-1].Details.Signal -eq 'Task') 'task change checked without retaining XML'
    Assert-Event (($r.Findings | ConvertTo-Json -Depth 6) -notmatch 'private|Command|Device|AppPoolID') 'no raw user-controlled values in auxiliary findings'
}

# Isolated event replay for site attribution. No command line leaves the parser.
# 同一进程与不同站点的关联验证，不向报告输出命令行。
foreach ($mode in 'Unique','Shared','Incomplete','Invalid','Reused') {
    $r=New-Check
    $r._TraceIndex=New-TraceIndex
    $processHits=@{}; $traces=@{}; $loads=@{}
    $r.Applications=@(@{Pool='Example Pool';SiteId='4'})
    if ($mode -eq 'Shared') { $r.Applications+=@{Pool='example pool';SiteId='5'} }
    if ($mode -eq 'Incomplete') { Add-Gap IIS '应用依赖检查达到数量或时间上限' }
    $guid='{12345678-1111-2222-bbbb-333333333333}'
    $child=@{
        ParentImage='C:\Windows\System32\inetsrv\w3wp.exe'
        ParentCommandLine='"C:\Windows\System32\inetsrv\w3wp.exe" -ap "Example Pool" -v test-private-value'
        ParentProcessId=31; ParentProcessGuid=$guid; Image='C:\Temp\fixture.exe'; ProcessId=451
    }
    if ($mode -eq 'Invalid') { $child.ParentCommandLine='other.exe -ap "Example Pool"' }
    $conn=@{Provider='Microsoft-Windows-Sysmon';Image=$child.ParentImage;Initiated='true'
        ProcessId=31; ProcessGuid=$guid; DestinationIp=$NemesNetworkIps[0]}
    if ($mode -eq 'Reused') { $conn.ProcessGuid='{99999999-1111-2222-bbbb-333333333333}' }
    Read-AuditEvent 1 $at $child 702 Sysmon1
    Read-AuditEvent 3 $at.AddSeconds(1) $conn 703 Sysmon3
    Add-Finding Request 'fixture' 'test' ($at.AddSeconds(-2).ToString('o')) @{
        Source='IISLog'; Signal='RequestIIS'; SiteId=4; AuthAnomaly=$true; Status='200'
    }
    $decision=Get-Decision $r
    Assert-Event (($decision.IIS.Attribution -eq 'SITE_LINKED') -eq ($mode -eq 'Unique')) "worker site identity $mode"
    Assert-Event (($r.Findings | ConvertTo-Json -Depth 8) -notmatch 'test-private-value') 'no worker arguments'
}
Write-Output 'PASS  Offline event checks / 离线事件检查通过'
