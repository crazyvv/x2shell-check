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
Write-Output 'PASS  Offline event checks / 离线事件检查通过'
