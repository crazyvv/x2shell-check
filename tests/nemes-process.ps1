#requires -Version 5.1
# Synthetic event fields only. No process is launched, no Windows event log is opened.
# 仅传入模拟事件字段，不启动进程，不访问 Windows 事件日志。
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')
$fixtures=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'nemes-process.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$start=[datetime]::UtcNow.AddMinutes(-5)
$worker='C:\Windows\System32\inetsrv\w3wp.exe'
foreach ($case in $fixtures.cases) {
    $r=New-Check
    $processHits=@{}; $traces=@{}; $loads=@{}
    foreach ($eventName in $case.events) {
        $entry=$fixtures.events.$eventName
        $guid=if ($null -ne $entry.guid) { $entry.guid } else { $fixtures.worker }
        $workerNumber=if ($entry.workerPid) { $entry.workerPid } else { '800' }
        $fields=@{CommandLine='private-fixture-marker'}
        if ($entry.command) { $fields.CommandLine=$entry.command }
        switch ($entry.id) {
            1 {
                $channel='Sysmon1'
                $fields.ParentImage=$worker; $fields.ParentProcessGuid=$guid
                $fields.ParentProcessId=$workerNumber
                $fields.Image=$entry.image; $fields.ProcessId=$entry.pid
            }
            7 {
                $channel='Sysmon7'
                $fields.Image=$worker; $fields.ProcessGuid=$guid; $fields.ImageLoaded=$entry.image
                $fields.ProcessId=$workerNumber
            }
            4688 {
                $channel='Security4688'
                $fields.ParentProcessName=$worker; $fields.NewProcessName=$entry.image; $fields.NewProcessId=$entry.pid
            }
            default { throw "Unknown fixture event $eventName" }
        }
        Read-AuditEvent $entry.id $start.AddSeconds($entry.seconds) $fields $entry.record $channel
    }
    Find-Correlations
    $gaps=0
    foreach ($count in $r.Gaps.Values) { $gaps+=$count }
    foreach ($field in 'Inventory','Process','Incident','Gaps') {
        $actual=if ($field -eq 'Gaps') { $gaps } else { $r.Counts[$field] }
        if ($actual -ne $case.$field) { throw "$($case.name) $field got $actual, expected $($case.$field)" }
    }
    if (($r.Findings | ConvertTo-Json -Depth 6) -match 'private-fixture-marker') { throw 'Command line disclosure' }
    $leads=@($r.Findings | Where-Object { $_.Details.Signal -eq 'CompileLead' })
    if ($leads.Count -ne [int][bool]$case.lead) { throw "$($case.name) wrong number of compile leads" }
    if ($case.lead -and ($leads[0].Kind -ne 'Inventory' -or !$leads[0].Details[$case.lead] -or
        $leads[0].Details.WorkerPID -ne 800 -or $leads[0].Details.CVE -ne 'CVE-2026-142748')) {
        throw "$($case.name) weak compile lead is missing its context"
    }
    foreach ($hit in $r.Findings | Where-Object Kind -eq Process) {
        if ($hit.Details.Signal -ne 'Child' -or !$hit.Details.ChildPID) { throw "Child event missing evidence details" }
    }
    if ($case.incident) {
        $hit=$r.Findings | Where-Object Kind -eq Incident
        if ($hit.Details.Signal -ne 'CompileChain' -or $hit.Details.CVE -ne 'CVE-2026-142748' -or
            $hit.Details.WorkerGuid -ne $fixtures.worker -or $hit.Details.WorkerPID -ne 800 -or $hit.Details.ChildPID -ne 119 -or
            $hit.Details.CompilerRecords -ne 'Sysmon1 #11, Sysmon1 #12, Sysmon1 #13' -or
            $hit.Details.ImageRecord -ne 'Sysmon7 #16' -or $hit.Details.ChildRecord -ne 'Sysmon1 #19' -or
            $hit.Details.WindowStartUtc -ne $start.ToString('o') -or $hit.Utc -ne $start.AddSeconds(60).ToString('o')) {
            throw 'Incident evidence references or times do not match'
        }
    }
}
# Synthetic task data, never registered or executed.
# 仅解析模拟的任务数据，不注册或执行任务。
& {
    $action='<Exec><Command>C:\ProgramData\fixture\dllhost.exe</Command></Exec>'
    $xml="<Task><Actions>$action</Actions></Task>"
    $ns='xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"'
    foreach ($sample in $xml,($xml.Replace('<Task>',"<Task $ns>")),
        '<Task><Actions><Exec><Command>cmd.exe</Command><Arguments>/c %TEMP%\fixture.cmd</Arguments></Exec></Actions></Task>') {
        if (!(Test-TaskXml $sample)) { throw 'Task action missed' }
    }
    foreach ($sample in "<Task><RegistrationInfo>$action</RegistrationInfo></Task>",
        '<Task><Actions><Exec><Command>C:\Windows\System32\dllhost.exe</Command></Exec></Actions></Task>',
        '<Task><Actions><Exec><Command>powershell</Command><Arguments>-File D:\Deploy\rollup.ps1 -Out C:\Temp\report.ps1</Arguments></Exec></Actions></Task>',
        '<Task><Actions><Exec><Command>cmd.exe</Command><Arguments>/c echo https://example.invalid</Arguments></Exec></Actions></Task>',
        '<Task><Actions><Exec><Command>C:\ProgramData\Vendor\update.exe</Command></Exec></Actions></Task>',
        ('<!DOCTYPE Task>' + $xml), ($xml.Replace('<Task>','<Task xmlns="urn:other">')), '<Task>') {
        if (Test-TaskXml $sample) { throw 'Unrelated content or unsafe task XML accepted' }
    }
    $maintenance='-File C:\Users\member\AppData\Vendor\rollup.ps1'
    if ((Test-TaskAction 'C:\Users\member\AppData\Local\Vendor\Update.exe' '') -or
        (Test-TaskAction powershell $maintenance) -or !(Test-ChildArguments powershell $maintenance) -or
        !(Test-TaskAction powershell '-File C:\Users\member\AppData\Local\Temp\fixture.ps1')) {
        throw 'User-local maintenance tasks must remain distinct from IIS children and temporary scripts'
    }
    $r=New-Check
    $r.DefenderService='RUNNING'
    function Get-DefenderServiceState { 'RUNNING' }
    function Read-DefenderRegistry { @{ExclusionPath=@('D:\Framework\Temporary ASP.NET Files\private-fixture-marker')} }
    function Get-ScheduledTask($ErrorAction) {
        [pscustomobject]@{TaskName='review'; Actions=@(@{Execute='C:\ProgramData\fixture\dllhost.exe';Arguments='private-fixture-marker'})}
    }
    Get-OtherEvidence
    if ($r.Counts.Persistence -ne 1 -or $r.Counts.Defender -ne 1 -or $r.Findings[0].Details.Signal -ne 'Exclusion' -or
        $r.Findings[1].Details.Signal -ne 'Task' -or ($r.Findings | ConvertTo-Json -Depth 6) -match 'private-fixture-marker') {
        throw 'Unexpected persistence evidence or private fields exported'
    }
}
# Replay placeholder fields through the channel filter without contacting Windows.
# 在通道筛选前核实占位字段，测试只读取下面的模拟数据。
function Get-WinEvent($LogName,[switch]$Oldest,$MaxEvents,$FilterHashtable,$ErrorAction) {
    if ($Oldest) { return [pscustomobject]@{TimeCreated=$start.AddDays(-60)} }
    $id=$FilterHashtable.Id[0]
    $item=[pscustomobject]@{Id=$id;RecordId=42;TimeCreated=$start}
    $item | Add-Member ScriptMethod ToXml {
        $fields=switch ($this.Id) {
            1 { '<Data Name="ParentImage"> - </Data><Data Name="ParentProcessId">812</Data>' }
            4688 { '<Data Name="ParentProcessName">-</Data><Data Name="ProcessId">0x44</Data>' }
            7 { '<Data Name="Image">-</Data><Data Name="ImageLoaded">C:\sample.dll</Data>' }
        }
        "<Event><EventData>$fields</EventData></Event>"
    }
    $item
}
$r=New-Check
$timer=[Diagnostics.Stopwatch]::StartNew()
$since=$start.AddDays(-30); $until=[datetime]::UtcNow
Get-AuditChannel Sysmon1 Sysmon @(1)
Get-AuditChannel Security4688 Security @(4688)
Get-AuditChannel Sysmon7 Sysmon @(7)
if ($r.Channels.WithParent -ne 0 -or $r.Gaps.Count -ne 3 -or
    !$r.Gaps['Sysmon7 | 部分模块加载事件缺少进程映像'] -or (Get-Decision $r).IncidentState -ne 'INCOMPLETE') {
    throw 'Placeholder images must leave audit gaps'
}
Write-Output "Process correlation tests passed / 进程关联测试通过 ($($fixtures.cases.Count))"
