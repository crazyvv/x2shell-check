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
        $fields=@{CommandLine='private-fixture-marker'}
        switch ($entry.id) {
            1 {
                $channel='Sysmon1'
                $fields.ParentImage=$worker; $fields.ParentProcessGuid=$guid
                $fields.Image=$entry.image; $fields.ProcessId=$entry.pid
            }
            7 {
                $channel='Sysmon7'
                $fields.Image=$worker; $fields.ProcessGuid=$guid; $fields.ImageLoaded=$entry.image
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
    if ($case.incident) {
        $hit=$r.Findings | Where-Object Kind -eq Incident
        if ($hit.Details.CompilerRecords -ne 'Sysmon1 #11, Sysmon1 #12, Sysmon1 #13' -or
            $hit.Details.ImageRecord -ne 'Sysmon7 #16' -or $hit.Details.ChildRecord -ne 'Sysmon1 #19' -or
            $hit.Details.WindowStartUtc -ne $start.ToString('o') -or $hit.Utc -ne $start.AddSeconds(60).ToString('o')) {
            throw 'Incident evidence references or times do not match'
        }
    }
}
Write-Output "Process correlation tests passed / 进程关联测试通过 ($($fixtures.cases.Count))"
