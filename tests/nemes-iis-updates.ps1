#requires -Version 5.1
# Synthetic QFE, CBS and event records. No host queries, network access or updates.
# 仅使用合成的更新记录，不访问主机或网络，不安装更新。
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../scripts/check-nemesiis.ps1')
function Assert-OsUpdate([bool]$Condition,[string]$Label) {
    if (!$Condition) { throw "Windows update test failed / Windows 更新测试失败 – $Label" }
}

foreach ($test in @(
    @(14393,3,'KB5143581',9784), @(17763,2,'KB5143582',9625),
    @(19044,1,'KB5143583',7943), @(19045,1,'KB5143583',7943),
    @(20348,3,'KB5143584',6019), @(26100,3,'KB5143580',34034),
    @(26100,1,'KB5143579',10251), @(26200,1,'KB5143579',10251),
    @(26300,1,'KB5143579',10251), @(28000,1,'KB5143578',3782)
)) {
    $base=Get-IisBaseline $test[0] $test[1]
    Assert-OsUpdate ($base.KBs.Count -eq 1 -and $base.KBs[0] -eq $test[2] -and
        $base.Minimum -eq "10.0.$($test[0]).$($test[3])") "product/build $test"
    Assert-OsUpdate ((Get-UpdateReleaseUtc $test[2]).Day -eq 10) "release date $test"
}
foreach ($test in @(@(7601,3),@(9600,3),@(26100,0),@(20348,1),@(26300,3),@(28000,2))) {
    Assert-OsUpdate ($null -eq (Get-IisBaseline $test[0] $test[1])) "unsupported product/build $test"
}

# Exercise the real neutral CBS package parser, including shared servicing branches.
& {
    function Open-NemesCbsPackages {
        $packages=[pscustomobject]@{}
        $packages | Add-Member ScriptMethod GetSubKeyNames { $keys }
        $packages | Add-Member ScriptMethod OpenSubKey {
            param($name,$write)
            if ($write -or $name -ne $expected) { throw "unrecognized CBS package $name" }
            $key=[pscustomobject]@{}
            $key | Add-Member ScriptMethod GetValue { if ($args[0] -eq 'CurrentState') { $packageState } }
            $key | Add-Member ScriptMethod Dispose {}
            $key
        }
        $packages | Add-Member ScriptMethod Dispose {}
        $packages
    }
    foreach ($case in @(
        @(14393,'14393.9782.1.25','KB5134786'), @(14393,'14393.9784.1.1','KB5143581'),
        @(17763,'17763.9623.1.32','KB5134640'), @(17763,'17763.9625.1.1','KB5143582'),
        @(19044,'19041.7940.1.35','KB5134642'), @(19045,'19041.7943.1.1','KB5143583'),
        @(20348,'20348.6016.1.32','KB5133464'), @(20348,'20348.6019.1.1','KB5143584'),
        @(26100,'26100.34029.1.29','KB5134635'), @(26100,'26100.34034.1.1','KB5143580'),
        @(26100,'26100.10248.1.23','KB5135566'), @(26200,'26100.10251.1.1','KB5143579'),
        @(26300,'26100.10253.1.1','KB5143899'), @(28000,'28000.3779.1.27','KB5135564'),
        @(28000,'28000.3782.1.1','KB5143578'), @(28000,'28000.3784.1.1','KB5143901')
    )) {
        $expected='Package_for_RollupFix~31bf3856ad364e35~amd64~~'+$case[1]
        $keys=@($expected,$expected.Replace('amd64','arm64'),$expected.Replace('31bf','31be'),($expected+'0'))
        $inventory=@{}; $inventory[$case[2]]=@{}
        foreach ($packageState in 0x70,0x60,0x50) {
            $got=@(Get-CbsInventory $inventory $null $case[0])
            Assert-OsUpdate ($got.Count -eq 1 -and $got[0].KB -eq $case[2] -and
                $got[0].Installed -eq ($packageState -eq 0x70) -and !$got[0].PrerequisiteIdentity) "exact rollup $case $packageState"
        }
        Assert-OsUpdate (@(Get-CbsInventory @{} $null $case[0]).Count -eq 0) "out of scope $case"
    }
}

function Get-QfeInventory {
    $reads.QFE++
    foreach ($id in $inventoryIds) { [pscustomobject]@{ HotFixID=$id; InstalledOn=$qfeDay } }
}
function Get-CbsInventory($Inventory,$StackRevision,$StackBuild) {
    $reads.CBS++
    Assert-OsUpdate ($StackBuild -eq $r.Build -and ($null -ne $StackRevision) -eq ($r.Build -in 17763,20348)) 'only query the applicable CBS stack'
    if ($null -ne $StackRevision) { $StackRevision.Value=$testStack }
    if ($failCbs) { throw 'synthetic CBS access denial' }
}
function Get-NemesSSU($Build) {
    $reads.SSU++
    if ($Build -ne 14393 -or $failStack) { throw 'synthetic Winners access denial' }
    $testStack
}
function Get-WinEvent($FilterHashtable,$MaxEvents,$ErrorAction) {
    if (19 -notin $FilterHashtable.Id) { return }
    $reads.WU++
    if (!$eventKB) { return }
    foreach ($id in 19,43) {
        $ev=[pscustomobject]@{
            Id=$id; RecordId=100-$id; KB=$eventKB
            TimeCreated=([datetimeoffset]'2026-12-14T14:00:00Z').UtcDateTime.AddSeconds(-$id)
        }
        $ev | Add-Member ScriptMethod ToXml {
            '<Event><EventData><Data Name="updateTitle">Windows ({0})</Data><Data Name="updateGuid">e3c4ad5d-9483-4047-bf60-7241ca82a751</Data><Data Name="updateRevisionNumber">3</Data></EventData></Event>' -f $this.KB
        }
        $ev
    }
}
function Read-TestUpdates($inventoryIds,$ubr,$build=26300,$product=1,$qfeDay='2026-12-12',$line='4.8.1',$eventKB='',
                          [switch]$failCbs,[switch]$NoIis,[switch]$ComponentsOnly,[switch]$NoNet35,[switch]$NoFramework,
                          $pendingFlags=@(),[switch]$unknownFlags,[switch]$notElevated,
                          $bootUtc='2026-12-14T13:00:00Z',$startUtc='2026-12-15T12:00:00Z') {
    $reads=@{QFE=0; CBS=0; WU=0; SSU=0}
    $r=New-Check
    $r.BootUtc=$bootUtc
    $r.StartUtc=$startUtc
    $r.Build=$build; $r.ProductType=$product; $r.UBR=$ubr
    $r.Elevated=!$notElevated
    $r.PendingKnown=!$unknownFlags
    $r.Pending=$pendingFlags
    $r.WebServiceInstalled=$r.IISInstalled=$r.WebRoleInstalled=(!$NoIis)
    if ($ComponentsOnly) { $r.IISInstalled=$true }
    $r.Net35Known=$true
    $r.Net35=!$NoFramework -and !$NoNet35
    $r.Net4=if ($NoFramework) { '未安装' } else { $line }
    $r.Net4Installed=$r.Net4 -ne '未安装'
    $r.FrameworkInstalled=$r.Net35 -or $r.Net4Installed
    $r.Baseline=Get-Baseline $build $product $r.Net4 $r.Net35
    Get-UpdateEvidence
    $expectedReads=[int](!$NoIis -or $ComponentsOnly -or $null -ne $r.Baseline -or $null -ne $r.HttpSysBaseline)
    Assert-OsUpdate ($reads.QFE -eq $expectedReads -and $reads.CBS -eq $expectedReads -and $reads.WU -eq $expectedReads) 'only read inventory once when updates apply'
    Assert-OsUpdate ($reads.SSU -eq [int]($build -eq 14393 -and (!$NoIis -or 'KB5134786' -in $r.Baseline.KBs))) 'read native Winners only for a 14393 OS package'
    Assert-OsUpdate ($r.IISUpdates.Count -eq [int](!$NoIis)) 'select a Windows update only with IIS'
    $r
}

# Reproduce a 17763 host with only update 43, then add independent servicing evidence.
& {
    $boot=([datetimeoffset]'2026-12-21T03:55:10.500Z').UtcDateTime
    $start=$boot.AddMinutes(-30)
    $finish=$boot.AddMinutes(-5)
    $kb='KB5143582'
    $params=@{inventoryIds=@($kb);ubr=9625;build=17763;product=3;NoFramework=$true;NoIis=$true
        qfeDay=$finish.ToLocalTime().Date;bootUtc=$boot.ToString('o');startUtc=$boot.AddMinutes(11).ToString('o')}
    function New-Setup($at=$finish,$id=2,$target='5112',$errorCode='0',$number=9,$identifier=$kb) {
        $event=[pscustomobject]@{Id=$id;RecordId=$number;TimeCreated=$at;KB=$identifier;Target=$target;Code=$errorCode}
        $event | Add-Member ScriptMethod ToXml {
            '<Event><System><Provider Name="Microsoft-Windows-Servicing"/><Channel>Setup</Channel></System><EventData><Data Name="identifier">{0}</Data><Data Name="targetPackageState">{1}</Data><Data Name="errorCode">{2}</Data></EventData></Event>' -f $this.KB,$this.Target,$this.Code
        }
        $event
    }
    function Get-WinEvent($FilterHashtable,$MaxEvents,$ErrorAction) {
        if ($FilterHashtable.LogName -eq 'Setup') { return $setup }
        if (12 -in $FilterHashtable.Id) {
            return [pscustomobject]@{RecordId=239521;TimeCreated=$boot.AddTicks(2881131)}
        }
        $reads.WU++
        if (!$wuId) { return }
        $ev=[pscustomobject]@{Id=$wuId;RecordId=238331;TimeCreated=$start;KB=$kb}
        $ev | Add-Member ScriptMethod ToXml { '<Event><EventData><Data Name="updateTitle">Windows ({0})</Data></EventData></Event>' -f $this.KB }
        $ev
    }
    function Get-CbsInventory($Inventory,$StackRevision,$StackBuild) {
        $reads.CBS++
        if ($cbs) { [pscustomobject]@{KB=$kb;Installed=$true;At=$cbs;Day=$cbs.ToLocalTime().Date} }
    }
    $cbs=$setup=$null
    $wuId=43
    $r=Read-TestUpdates @params
    $row=$r.HttpSysUpdates[0]
    $r.Decision=Get-Decision $r
    $line=Get-NemesRemediation $r
    Assert-OsUpdate ($row.BootRelation -eq 'START_ONLY' -and !$row.EvidenceConflict -and !$row.Event19 -and
        $row.Event43 -eq 238331 -and $row.StartedUtc -eq $start.ToString('o') -and $row.EventOrder.BootRecord -eq 239521 -and
        $row.EventKB -eq $kb -and !$row.InstalledUtc -and $r.HttpSysRestart -eq 'UNKNOWN') 'start without a success is not a conflict'
    Assert-OsUpdate ($line.State -eq 'REGISTERED' -and $line.Activation -eq 'REVIEW' -and
        $line.StatusZh -eq '已安装，生效待确认' -and $r.Decision.HttpSys.PatchState -eq 'UNKNOWN' -and
        $r.Decision.Plan.CoveredKBs -eq $kb -and $r.Decision.Plan.MissingCount -eq 0 -and
        !$r.Decision.Plan.UnverifiedKBs -and !(Get-NemesInstallationPlan $r @()).Steps.Count -and
        $r.PatchTimeline[0].ReasonZh.Contains('缺少本轮成功证据')) 'separate registration and activation'
    foreach ($withoutIis in $true,$false) {
        $absent=Read-TestUpdates @() 9622 17763 3 -NoFramework -NoIis:$withoutIis -BootUtc $params.bootUtc -StartUtc $params.startUtc
        $plan=(Get-Decision $absent).Plan
        Assert-OsUpdate (!$plan.MissingKBs -and $plan.UnverifiedKBs -eq $kb) "no duplicate download for an unresolved install, no IIS=$withoutIis"
    }
    $cbs=$finish
    $r=Read-TestUpdates @params
    Assert-OsUpdate ($r.HttpSysUpdates[0].Precision -eq 'CBS' -and $r.HttpSysRestart -eq 'VERIFIED') 'QFE and CBS corroborate the start'
    foreach ($cbs in $start,$start.AddMinutes(-2),$boot,$boot.AddMinutes(1)) {
        Assert-OsUpdate ((Read-TestUpdates @params).HttpSysRestart -eq 'UNKNOWN') 'older or postboot CBS cannot verify current retry'
    }
    $cbs=$null
    $setup=New-Setup -target '0x000013f8' -errorCode '0x0'
    foreach ($wuId in 43,0) {
        $r=Read-TestUpdates @params
        $row=$r.HttpSysUpdates[0]
        Assert-OsUpdate ($r.HttpSysRestart -eq 'VERIFIED' -and $row.Precision -eq 'Servicing' -and !$row.Event19 -and
            $row.ServicingEvent -eq 9 -and $row.ServicingUtc -eq $row.InstalledUtc -and
            $r.PatchTimeline[0].ReasonEn.Contains('Servicing event 2 #9') -and
            (Get-Decision $r).HttpSys.PatchState -eq 'PATCHED') "verified Setup installation $wuId"
    }
    $wuId=43
    foreach ($source in 'Setup','CBS') {
        $cbs=if ($source -eq 'CBS') { $finish }
        $setup=if ($source -eq 'Setup') { New-Setup }
        foreach ($guard in @(@{pendingFlags=@('WU')},@{pendingFlags=@('CBS')},@{unknownFlags=$true},@{notElevated=$true})) {
            Assert-OsUpdate ((Read-TestUpdates @params @guard).HttpSysRestart -eq 'UNKNOWN') "$source requires admin and clear pending flags"
        }
    }
    $cbs=$null
    foreach ($setup in @(
        (New-Setup -at $start),(New-Setup -at $boot),(New-Setup -at $boot.AddSeconds(2)),
        (New-Setup -target 112),(New-Setup -errorCode 'unknown'),(New-Setup -identifier 'KB51435820'),
        (New-Setup -identifier 'KB5134640'),(New-Setup -id 1),(New-Setup -id 4),
        @((New-Setup -id 5 -number 10),(New-Setup)),@((New-Setup -number 10),(New-Setup -number 11)),
        @((New-Setup -number 10),(New-Setup -at $finish.AddSeconds(1)))
    )) {
        Assert-OsUpdate ((Read-TestUpdates @params).HttpSysRestart -eq 'UNKNOWN') 'reject untrusted, stale or incomplete Setup evidence'
    }
    foreach ($setup in (New-Setup -id 3),(New-Setup -target 5000),(New-Setup -target 5005),(New-Setup -errorCode 1)) {
        Assert-OsUpdate ((Read-TestUpdates @params).HttpSysUpdates[0].EvidenceConflict) 'failure or removal blocks verification'
    }
    $wuId=20
    $setup=New-Setup
    $row=(Read-TestUpdates @params).HttpSysUpdates[0]
    Assert-OsUpdate ($row.InstallOutcome -eq 'RECOVERED' -and !$row.EvidenceConflict -and
        $row.FailureId -eq 20 -and $row.FailureRecord -eq 238331 -and $row.Precision -eq 'Servicing') 'later, corroborated setup can resolve a historical failure'
    $wuId=0
    $setup=New-Setup -at $boot.AddSeconds(3)
    $params.qfeDay=$params.qfeDay.AddDays(-1)
    Assert-OsUpdate ((Read-TestUpdates @params).HttpSysRestart -eq 'UNKNOWN') 'later Setup invalidates older date-only registration'
    # Repeat the direct, corroborated install on every supported OS family.
    foreach ($os in @(@(14393,3),@(17763,2),@(19044,1),@(19045,1),@(20348,3),@(26100,3),
            @(26100,1),@(26200,1),@(26300,1),@(28000,1))) {
        $base=Get-IisBaseline $os[0] $os[1]
        $kb=$base.KBs[0]
        $setup=New-Setup
        foreach ($wuId in 43,20) {
            $r=Read-TestUpdates @($kb) ([int]$base.Minimum.Split('.')[-1]) $os[0] $os[1] -NoFramework `
                -QfeDay $finish.ToLocalTime().Date -BootUtc $params.bootUtc -StartUtc $params.startUtc
            Assert-OsUpdate ($r.IISRestart -eq 'VERIFIED' -and $r.IISUpdates[0].Precision -eq 'Servicing' -and
                ($os[0] -eq 14393 -or $r.HttpSysRestart -eq 'VERIFIED') -and
                ($wuId -eq 43 -or $r.IISUpdates[0].InstallOutcome -eq 'RECOVERED')) "cross-version Setup evidence $os, event $wuId"
        }
    }

    # Synthetic Server 2022 replay. Both CVEs use the same registered cumulative update.
    # 重放同日安装的跨日志事件，两个漏洞共用一份 KB5143584 证据。
    $boot=([datetimeoffset]'2026-12-21T14:05:30.500Z').UtcDateTime
    $start=$boot.AddMinutes(-30)
    $finish=$boot.AddMinutes(-5)
    $kb='KB5143584'
    $params=@{inventoryIds=@($kb);ubr=6019;build=20348;product=3;NoFramework=$true
        qfeDay=$finish.ToLocalTime().Date;bootUtc=$boot.ToString('o');startUtc=$boot.AddMinutes(11).ToString('o')}
    $missing=$params.Clone()
    $missing.inventoryIds=@()
    $missing.ubr=6015
    function New-WuEvent($id=20,$at=$start,$record=5500,$code='0x800F0922',$title=$kb) {
        $event=[pscustomobject]@{Id=$id;RecordId=$record;TimeCreated=$at;Title=$title;Code=$code}
        $event | Add-Member ScriptMethod ToXml {
            '<Event><EventData><Data Name="updateTitle">Windows ({0})</Data><Data Name="errorCode">{1}</Data></EventData></Event>' -f $this.Title,$this.Code
        }
        $event
    }
    function Get-WinEvent($FilterHashtable,$MaxEvents,$ErrorAction) {
        if ($FilterHashtable.LogName -eq 'Setup') {
            if ($denySetup) { throw 'synthetic Setup access denial' }
            return $setup
        }
        if (12 -in $FilterHashtable.Id) {
            return [pscustomobject]@{RecordId=6500;TimeCreated=$boot.AddTicks(1500000)}
        }
        $reads.WU++
        if ($wuRecords) { $wuRecords }
    }
    function Get-CbsInventory($Inventory,$StackRevision,$StackBuild) {
        $reads.CBS++
        $StackRevision.Value=3920
        if ($failCbs) { throw 'synthetic CBS access denial' }
        if ($cbs) { [pscustomobject]@{KB=$kb;Installed=!$staged;At=$cbs;Day=$cbs.ToLocalTime().Date} }
    }
    $wuRecords=$failed=New-WuEvent
    $setup=$cbs=$null
    $r=Read-TestUpdates @params
    foreach ($row in $r.IISUpdates[0],$r.HttpSysUpdates[0]) {
        Assert-OsUpdate ($row.InstallOutcome -eq 'FAILED_REVIEW' -and $row.EvidenceKB -eq $kb -and
            $row.EvidenceConflict -and $row.BootRelation -eq 'CONFLICT' -and !$row.InstalledUtc -and
            $row.FailureKB -eq $kb -and $row.FailureId -eq 20 -and $row.FailureRecord -eq 5500 -and
            $row.FailureUtc -eq $start.ToString('o') -and $row.FailureCode -ceq '0x800F0922' -and
            $row.EventOrder.LatestRecord -eq 5500 -and $row.EventOrder.BootRecord -eq 6500) 'revision and same-day registration cannot clear a failure'
    }
    Assert-OsUpdate ($r.ServicingHistoryComplete -and $r.HttpSysUpdates[0].KB -eq 'KB5133464' -and
        $r.HttpSysRestart -eq 'UNKNOWN' -and $r.IISRestart -eq 'UNKNOWN') 'one unresolved installation covers the IIS and HTTP.sys timeline'
    foreach ($history in $r.PatchTimeline) {
        Assert-OsUpdate ($history.ReasonZh.Contains('安装失败，后续安装结果待确认') -and
            $history.ReasonZh.Contains('错误码 0x800F0922') -and
            ([regex]::Matches($history.ReasonZh,'更新事件 20 #5500').Count -eq 1) -and
            $history.ReasonEn.Contains('installation failed (Update event 20 #5500')) 'explain the failure once on each timeline'
    }
    $review=$r
    $retry=Read-TestUpdates @missing
    Assert-OsUpdate ($retry.IISUpdates[0].InstallOutcome -eq 'FAILED' -and
        $retry.HttpSysUpdates[0].FailureKB -eq $kb -and $retry.HttpSysUpdates[0].InstallOutcome -eq 'FAILED' -and
        !$retry.IISUpdates[0].Found -and $retry.IISUpdates[0].EvidenceConflict) 'complete absence plus latest failure allows a retry'
    foreach ($mode in 'CBS','Servicing','Both','Event19') {
        $cbs=if ($mode -in 'CBS','Both') { $finish }
        $setup=if ($mode -in 'Servicing','Both') { New-Setup }
        $wuRecords=if ($mode -eq 'Event19') { (New-WuEvent 19 $finish 6000),$failed } else { $failed }
        $r=Read-TestUpdates @params
        $precision=if ($mode -eq 'Both') { 'Servicing' } else { $mode }
        $d=Get-Decision $r
        foreach ($row in $r.IISUpdates[0],$r.HttpSysUpdates[0]) {
            Assert-OsUpdate ($row.InstallOutcome -eq 'RECOVERED' -and $row.FailureRecord -eq 5500 -and
                !$row.EvidenceConflict -and $row.BootRelation -eq 'BEFORE_BOOT' -and
                $row.InstalledUtc -eq $finish.ToString('o') -and $row.Precision -eq $precision -and
                $row.EventOrder.BootRecord -eq 6500) "superseding success $mode"
        }
        Assert-OsUpdate ($d.IIS.PatchState -eq 'PATCHED' -and $d.HttpSys.PatchState -eq 'PATCHED' -and
            $d.Plan.MissingCount -eq 0) "both CVEs verified $mode"
        foreach ($history in $r.PatchTimeline) {
            Assert-OsUpdate ($history.ReasonZh.Contains('此前安装失败，后续安装已成功') -and
                $history.ReasonZh.Contains('安装早于本次启动') -and
                ($history.ReasonZh.Contains('组件维护确认安装成功') -eq ($precision -eq 'Servicing'))) "describe recovery $mode"
        }
    }
    $recovered=$r
    $wuRecords=$failed
    $cbs=$finish
    $setup=New-Setup
    foreach ($guard in @(@{pendingFlags=@('WU')},@{unknownFlags=$true},@{notElevated=$true},@{failCbs=$true})) {
        $row=(Read-TestUpdates @params @guard).IISUpdates[0]
        Assert-OsUpdate ($row.InstallOutcome -eq 'FAILED_REVIEW' -and !$row.InstalledUtc -and $row.EvidenceConflict) 'failure needs complete, elevated collection without pending reboot'
    }
    $denySetup=$true
    $r=Read-TestUpdates @params
    Assert-OsUpdate (!$r.ServicingHistoryComplete -and $r.IISUpdates[0].Incomplete -and
        $r.IISUpdates[0].InstallOutcome -eq 'FAILED_REVIEW') 'Setup denial blocks a CBS recovery'
    $denySetup=$false
    $staged=$true
    Assert-OsUpdate ((Read-TestUpdates @params).IISUpdates[0].InstallOutcome -eq 'FAILED_REVIEW') 'staged CBS package contradicts current registration'
    $staged=$false
    foreach ($cbs in $start,$start.AddMinutes(-1),$boot,$boot.AddMinutes(1)) {
        Assert-OsUpdate ((Read-TestUpdates @params).IISUpdates[0].InstallOutcome -eq 'FAILED_REVIEW') 'CBS must agree with later Setup'
    }
    $cbs=$finish
    foreach ($setup in (New-Setup -id 1),(New-Setup -at $boot),(New-Setup -at $start),
        @((New-Setup -number 8),(New-Setup -number 10))) {
        Assert-OsUpdate ((Read-TestUpdates @params).IISUpdates[0].InstallOutcome -eq 'FAILED_REVIEW') 'CBS cannot clear ambiguous Setup history'
    }
    $setup=New-Setup
    foreach ($wuRecords in (New-WuEvent -title "$kb KB5133464"),(New-WuEvent -record 7000),(New-WuEvent -record 0),
        (New-WuEvent -at $boot.AddDays(-15)),(New-WuEvent -at $boot.AddDays(1)),
        @($failed,(New-WuEvent 19 $finish 4300)),@($failed,(New-WuEvent 43 $start 5500))) {
        Assert-OsUpdate ((Read-TestUpdates @params).IISUpdates[0].InstallOutcome -eq 'FAILED_REVIEW') 'reject ambiguous title, invalid dates or order'
    }
    $wuRecords=$failed
    $cbs=$null
    foreach ($day in $null,$params.qfeDay.AddDays(-1)) {
        $uncertain=$params.Clone()
        $uncertain.qfeDay=$day
        Assert-OsUpdate ((Read-TestUpdates @uncertain).IISUpdates[0].InstallOutcome -eq 'FAILED_REVIEW') 'required QFE day must match'
    }
    Assert-OsUpdate ((Read-TestUpdates @missing).IISUpdates[0].InstallOutcome -eq 'FAILED_REVIEW') 'later Setup without registration is not a confirmed missing retry'
    $setup=$null
    $wuRecords=@((New-WuEvent 43 $finish 6001),$failed,(New-WuEvent 19 $start.AddSeconds(-1) 5499))
    $row=(Read-TestUpdates @params).IISUpdates[0]
    Assert-OsUpdate ($row.BootRelation -eq 'START_ONLY' -and $row.FailureRecord -eq 5500 -and
        !$row.InstalledUtc -and !$row.Event19 -and !$row.InstallOutcome) 'a new attempt cannot borrow the old success'
    foreach ($code in '0x12zz','0x123456789','4294967296','=1+1','123|secret') {
        $wuRecords=New-WuEvent -code $code
        $row=(Read-TestUpdates @params).IISUpdates[0]
        Assert-OsUpdate (!$row.FailureCode -and $row.FailureId -eq 20) 'discard untrusted error text'
    }
    $wuRecords=$null
    foreach ($id in 2,3) {
        $setup=New-Setup -id $id -at $start -errorCode 2148469026
        $row=(Read-TestUpdates @missing).IISUpdates[0]
        Assert-OsUpdate ($row.InstallOutcome -eq 'FAILED' -and $row.ServicingState -eq 'FAILED' -and
            $row.FailureId -eq $id -and $row.FailureCode -ceq '2148469026') "Setup-only failure $id"
        $setup=@((New-Setup -number 11),$setup)
        $row=(Read-TestUpdates @params).IISUpdates[0]
        Assert-OsUpdate ($row.InstallOutcome -eq 'RECOVERED' -and $row.ServicingState -eq 'INSTALLED' -and
            $row.FailureRecord -eq 9 -and $row.ServicingEvent -eq 11) "Setup retry $id"
    }
    $setup=New-Setup -target 5000
    $removed=Read-TestUpdates @params
    Assert-OsUpdate ($removed.IISUpdates[0].InstallOutcome -eq 'ROLLED_BACK' -and
        $removed.IISUpdates[0].ServicingState -eq 'REMOVED' -and !$removed.IISUpdates[0].FailureId) 'uninstall is distinct from failed installation'
    $wuRecords=New-WuEvent 19 $start 5500
    $setup=New-Setup -id 3
    $row=(Read-TestUpdates @params).IISUpdates[0]
    Assert-OsUpdate ($row.InstallOutcome -eq 'FAILED_REVIEW' -and !$row.Event19 -and !$row.InstalledUtc) 'Setup failure prevents reusing an older event 19'
    $wuRecords=@((New-WuEvent 19 $finish 6000),$failed)
    $setup=New-Setup -id 1 -at $finish.AddMinutes(1)
    $row=(Read-TestUpdates @params).IISUpdates[0]
    Assert-OsUpdate ($row.InstallOutcome -eq 'FAILED_REVIEW' -and !$row.InstalledUtc -and
        $row.EventOrder.LatestId -eq 19) 'a later unfinished Setup attempt blocks the previous success'

    # A verified file cannot establish installation. A registered failure requires
    # review, while a confirmed missing update can enter the installation plan.
    foreach ($sample in $review,$retry,$removed,$recovered) {
        $sample.Decision=Get-Decision $sample
        $plan=$sample.Decision.Plan
        $line=Get-NemesRemediation $sample
        $state=$sample.IISUpdates[0].InstallOutcome
        Assert-OsUpdate ($plan.Count -eq 1 -and $plan.KBs -eq $kb -and $line.InstallOutcome -eq $state -and
            $line.Includes -eq 'KB5133464') "single combined Windows update $state"
        if ($state -eq 'RECOVERED') {
            Assert-OsUpdate ($plan.CoveredKBs -eq $kb -and $line.Activation -eq 'VERIFIED' -and
                $line.StatusZh -match '已恢复' -and $line.StatusEn -match 'recovered' -and
                !(Get-NemesInstallationPlan $sample @()).Steps.Count) 'recovery retains failed history without a redundant install step'
            continue
        }
        $steps=(Get-NemesInstallationPlan $sample @(@{KB=$kb;ForKB=$kb;State='VERIFIED'})).Steps
        Assert-OsUpdate ($steps.Count -eq 1 -and $line.StatusZh -match '重新安装' -and $line.StatusEn -match 'reinstall' -and
            $steps[0].ActionZh -match '重新安装' -and $steps[0].ActionEn -match 'reinstall') "bilingual retry instructions $state"
        if ($state -eq 'ROLLED_BACK') {
            Assert-OsUpdate ($line.StatusZh -match '已卸载' -and $line.StatusEn -match 'uninstalled') 'explain a removal'
        } else {
            Assert-OsUpdate ($line.StatusZh -match '安装失败' -and $line.StatusEn -match 'Installation failed') "explain a failed installation $state"
        }
        if ($state -eq 'FAILED') {
            foreach ($component in $sample.Decision.IIS,$sample.Decision.HttpSys) {
                Assert-OsUpdate ($component.PatchStateZh -eq '安装失败，需重新安装' -and
                    $component.AdviceEn -match 'reinstall') 'both patch cards explain a failed installation'
            }
            Assert-OsUpdate ($line.State -eq 'MISSING' -and $plan.MissingKBs -eq $kb -and $steps[0].Role -eq 'TARGET') 'one applicable retry target'
        } else {
            Assert-OsUpdate ($line.State -eq 'REVIEW' -and !$plan.MissingKBs -and $plan.UnverifiedKBs -eq $kb -and
                $steps[0].Role -eq 'REVIEW' -and $line.StatusZh -match '核实' -and $line.StatusEn -match 'Verify') "review before retry $state"
        }
    }
    Write-Host 'PASS  Failed and recovered updates / 更新失败及后续成功证据测试通过'
}

& {
    # The latest kernel event is from a previous session, 34 seconds before success.
    $marker=[pscustomobject]@{RecordId=200;TimeCreated=([datetimeoffset]'2026-12-16T02:00:00+08:00').UtcDateTime}
    function Get-WinEvent($FilterHashtable,$MaxEvents,$ErrorAction) {
        if ($FilterHashtable.LogName -eq 'Setup') { return }
        if (12 -in $FilterHashtable.Id) { return $marker }
        $reads.WU++
        foreach ($record in @(19,300,'2026-12-16T02:00:34+08:00'),@(43,100,'2026-12-11T12:00:00+08:00')) {
            $ev=[pscustomobject]@{Id=$record[0];RecordId=$record[1];TimeCreated=([datetimeoffset]$record[2]).UtcDateTime}
            $ev | Add-Member ScriptMethod ToXml {
                '<Event><EventData><Data Name="updateTitle">Windows (KB5143579)</Data><Data Name="updateGuid">e3c4ad5d-9483-4047-bf60-7241ca82a751</Data><Data Name="updateRevisionNumber">3</Data></EventData></Event>'
            }
            $ev
        }
    }
    $params=@{inventoryIds=@('KB5137299','KB5143579');ubr=10251;NoIis=$true;NoNet35=$true;qfeDay='2026-12-15'
        bootUtc='2026-12-17T07:00:00Z';startUtc='2026-12-19T07:00:00Z'}
    $r=Read-TestUpdates @params
    $r.Disk.Add([pscustomobject]@{CLR='4';Version='4.8.10011.0';State='FIXED'})
    $r.Counts.Defender=2
    $r.Decision=Get-Decision $r
    $u=$r.HttpSysUpdates[0]
    $d=$r.Decision
    $rows=@(Get-NemesRemediation $r)
    $row=$rows | Where-Object KB -eq KB5143579
    Assert-OsUpdate ($u.Event19 -eq 300 -and $u.Event43 -eq 100 -and !$u.EvidenceConflict -and
        $u.BootRelation -eq 'BEFORE_BOOT' -and $r.HttpSysRestart -eq 'VERIFIED') 'earlier event 12 is not the WMI boot'
    $line=$r.PatchTimeline | Where-Object KB -eq KB5135566
    Assert-OsUpdate ($u.EventOrder.EarlierBoot -and $u.EventOrder.BootRecord -eq 200 -and
        $line.ReasonZh.Contains('较早启动事件 12 #200') -and $line.ReasonEn.Contains('Update event 19 #300')) 'explain previous boot order'
    Assert-OsUpdate ($d.HttpSys.PatchState -eq 'PATCHED' -and $d.RemediationVerdict.State -eq 'PASS' -and
        $d.IntrusionVerdict.State -eq 'REVIEW') 'remediation and Defender findings are independent'
    Assert-OsUpdate ($rows.Count -eq 2 -and $rows[0].StatusZh -eq '已安装，已核实生效' -and
        $row.StatusZh.Contains('KB5143579 已覆盖 KB5135566')) 'both verified KB rows explain activation'
    Assert-OsUpdate ($d.Plan.CoveredKBs -eq 'KB5137299, KB5143579' -and $d.Plan.MissingCount -eq 0 -and
        !$d.Plan.UnverifiedKBs -and $row.Includes -eq 'KB5135566' -and $row.State -eq 'REGISTERED' -and
        !(Get-NemesInstallationPlan $r @()).Steps.Count) 'no install step or duplicate download'
    $r.UBR=10248
    Assert-OsUpdate ((Get-Decision $r).HttpSys.PatchState -ne 'PATCHED') 'the installed rollup still requires its own build'
    $marker.RecordId=400
    Assert-OsUpdate ((Read-TestUpdates @params).HttpSysRestart -eq 'UNKNOWN') 'older marker with reversed record order'
    $marker.RecordId=200
    $marker.TimeCreated=([datetimeoffset]$params.bootUtc).UtcDateTime
    Assert-OsUpdate ((Read-TestUpdates @params).HttpSysRestart -eq 'UNKNOWN') 'same boot with reversed record order'
    $marker.RecordId=400
    Assert-OsUpdate ((Read-TestUpdates @params).HttpSysRestart -eq 'VERIFIED') 'current event 12 corroborates WMI'
}

& {
    function Get-QfeInventory {
        $reads.QFE++
        foreach ($id in $inventoryIds) {
            $day=if ($id -eq 'KB5143579') { ([datetimeoffset]'2026-12-14T14:00:00Z').LocalDateTime.Date } else { $qfeDay }
            [pscustomobject]@{HotFixID=$id; InstalledOn=$day}
        }
    }
    $ids=@('KB5135566','KB5143579')
    $data=Read-TestUpdates $ids 10248 -eventKB 'KB5143579' -NoFramework
    $d=Get-Decision $data
    Assert-OsUpdate ($d.HttpSys.PatchState -eq 'PATCHED' -and $d.HttpSys.Restart -eq 'VERIFIED' -and
        $d.HttpSys.EvidenceKBs -eq 'KB5135566' -and $d.IIS.PatchState -eq 'PATCHED_PENDING_RESTART' -and
        $d.IIS.EvidenceKBs -eq 'KB5143579' -and $d.Plan.KBs -eq 'KB5143579' -and !$d.Plan.MissingKBs) 'verified active HTTP.sys fix survives a pending IIS rollup'
    foreach ($case in @(
        (Read-TestUpdates $ids 10247 -eventKB 'KB5143579' -NoFramework),
        (Read-TestUpdates $ids 10248 -eventKB 'KB5143579' -NoFramework -qfeDay $null),
        (Read-TestUpdates @('KB5143579') 10248 -eventKB 'KB5143579' -NoFramework)
    )) {
        Assert-OsUpdate ($case.HttpSysUpdates[0].EvidenceKB -eq 'KB5143579' -and $case.HttpSysRestart -eq 'PENDING') 'never infer original HTTP.sys fix without registration, restart and exact active revision'
    }
    $partial=Read-TestUpdates $ids 10248 -eventKB 'KB5143579' -failCbs -NoFramework
    Assert-OsUpdate ($partial.HttpSysRestart -eq 'UNKNOWN') 'incomplete evidence cannot restore an earlier HTTP.sys pass'
}

& {
    $hive=[pscustomobject]@{Path='';Value='10.0.14393.7692'}
    $hive | Add-Member ScriptMethod OpenSubKey {
        param($path,$write)
        if ($write) { throw 'unexpected registry write' }
        $this.Path=$path
        $key=[pscustomobject]@{Value=$this.Value}
        $key | Add-Member ScriptMethod GetValueKind { if ($args[0] -eq '') { [Microsoft.Win32.RegistryValueKind]::String } }
        $key | Add-Member ScriptMethod GetValue { if ($args[0] -eq '') { $this.Value } }
        $key | Add-Member ScriptMethod Dispose {}
        $key
    }
    Assert-OsUpdate ((Get-Nemes14393Winner $hive 9) -eq 7692 -and
        $hive.Path -eq 'SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\Winners\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_none_4a207b402ad93a1c\10.0') 'detectoid uses native amd64 default value'
    Assert-OsUpdate ((Get-Nemes14393Winner $hive 0) -eq 7692 -and
        $hive.Path -eq 'SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\Winners\x86_microsoft-windows-servicingstack_31bf3856ad364e35_none_ee01dfbc727bc8e6\10.0') 'x86 reads its own winner'
    Assert-OsUpdate ($null -eq (Get-Nemes14393Winner $hive 12)) 'unknown architecture never borrows the amd64 winner'
    Assert-OsUpdate ($null -eq (Get-Nemes14393Readiness 8246 7692 0)) 'unknown product never assumes the lower Server threshold'
    foreach ($value in '10.0.17763.9773','10.0.14393.65536','10.0.14393.0','10.0.14393.9773.1','10.0.14393.9773x',9773,$null) {
        $hive.Value=$value
        Assert-OsUpdate ($null -eq (Get-Nemes14393Winner $hive 9)) "reject malformed active stack $value"
    }
    foreach ($case in @(
        @(3,8245,9773,'NEEDS_LCU','14393\.8232.*KB5062799.*KB5134638.*KB5062560.*Reboot'),
        @(3,8245,$null,'NEEDS_LCU','14393\.8246'),
        @(3,8246,7691,'NEEDS_SSU','below 14393\.7692'),
        @(3,8246,7692,'SSU_RECOMMENDED','14393\.7692.*recommends.*KB5134638'),
        @(2,8246,9772,'SSU_RECOMMENDED','14393\.7692'),
        @(3,8246,9773,'PREREQS_MET','applicability'),
        @(3,8246,65536,'UNKNOWN','14393\.7692'),
        @(3,8246,0,'UNKNOWN','14393\.7692'),
        @(3,9783,$null,'UNKNOWN','14393\.7692'),
        @(3,$null,9773,'UNKNOWN','14393\.8246'),
        @(1,8245,9502,'NEEDS_LCU','14393\.8232.*KB5062560'),
        @(1,8246,9502,'NEEDS_SSU','below 14393\.9503'),
        @(1,8246,9503,'SSU_RECOMMENDED','14393\.9503.*recommends'),
        @(1,8246,$null,'UNKNOWN','14393\.9503')
    )) {
        $floor=if ($case[0] -eq 1) { 9503 } else { 7692 }
        $testStack=$case[2]
        $hostData=Read-TestUpdates @() $case[1] 14393 $case[0] -NoFramework
        $hostData.Decision=Get-Decision $hostData
        $iis=$hostData.Decision.IIS
        $item=Get-NemesRemediation $hostData
        Assert-OsUpdate ($hostData.ServicingStackRevision -eq $testStack -and $iis.InstallReadiness -eq $case[3] -and
            $iis.MinimumSSU -eq $floor -and $iis.MinimumUBR -eq 8246 -and $item.StatusEn.Contains("Minimum Windows 14393.8246, SSU 14393.$floor.") -and
            $iis.AdviceEn -match $case[4] -and $item.StatusEn.Contains($iis.AdviceEn) -and
            $item.StatusZh.Contains($iis.Advice)) "KB5143581 prerequisites $case"
        if ($null -eq $case[1]) {
            Assert-OsUpdate ($iis.PatchState -eq 'UNKNOWN' -and $item.State -eq 'REVIEW') '14393 unknown UBR stays unverified'
        } else {
            Assert-OsUpdate ($iis.PatchState -eq 'VULNERABLE_UNPATCHED' -and $hostData.Decision.ExitCode -eq 1 -and
                $hostData.Decision.Plan.MissingKBs -eq 'KB5143581' -and $item.State -eq 'MISSING') '14393 readiness never clears vulnerability'
        }
    }
    foreach ($product in 1,3) {
        $floor=if ($product -eq 1) { 9503 } else { 7692 }
        $downloadData=@{ ProductType=$product; Downloads=@{ State='READY'; Items=@(
            @{KB='KB5062560'; State='VERIFIED'; PackageType='MSU'; PrecheckCommand='check'; InstallCommand='install'},
            @{KB='KB5143581'; State='CACHED'; PackageType='CAB'; PrecheckCommand='check'; InstallCommand='install'}
        )}}
        $zh=@{}; $en=@{}
        Add-DownloadSummary $downloadData $zh
        Add-DownloadSummary $downloadData $en -English
        Assert-OsUpdate ($zh.补丁包结果 -match "KB5143581 前[^\n]+14393\.$floor" -and
            $en.PackageResults -match "Before installing KB5143581[^\n]+14393\.$floor" -and
            $en.PackageResults -match 'Before installing KB5062560[^\n]+14393\.8232') "14393 product $product manual instructions"
    }
    $testStack=9773
    $failStack=$true
    $hostData=Read-TestUpdates @() 9783 14393 3 -NoFramework
    Assert-OsUpdate ((Get-IisDecision $hostData).InstallReadiness -eq 'UNKNOWN') 'no UBR fallback on denied access'
    $failStack=$false
    $hostData=Read-TestUpdates 'KB5143581' 9784 14393 3 -NoFramework
    Assert-OsUpdate (!(Get-IisDecision $hostData).InstallReadiness) 'registered IIS patch has no prerequisite warning'
    $hostData=Read-TestUpdates @() 8245 14393 3 -line '4.8' -NoIis
    $hostData.Disk.Add([pscustomobject]@{CLR='2';Version='2.0.50727.1';State='OLD'})
    $hostData.Disk.Add([pscustomobject]@{CLR='4';Version='4.8.1.0';State='OLD'})
    $hostData.Decision=Get-Decision $hostData
    $net=$hostData.Decision.Framework
    $items=Get-NemesRemediation $hostData
    Assert-OsUpdate ($net.InstallReadiness -eq 'NEEDS_LCU' -and $net.AdviceEn -match 'KB5062560' -and
        ($items | Where-Object KB -eq 'KB5134786').StatusZh.Contains($net.Advice) -and
        ($items | Where-Object KB -eq 'KB5137295').StatusZh -notmatch 'KB5062560') 'without IIS apply prerequisites only to 3.5 and in-box 4.x'
    $zh=[ordered]@{}; $en=[ordered]@{}
    Add-CveSummary $hostData $zh
    Add-CveSummary $hostData $en -English
    $csv=ConvertTo-SafeCsv $zh $en | ConvertFrom-Csv
    Assert-OsUpdate ($net.MinimumUBR -eq 8246 -and $net.MinimumSSU -eq 7692 -and
        $csv.框架前置条件 -match '最低要求 Windows 14393\.8246，SSU 14393\.7692。' -and
        $csv.EN_FrameworkPrerequisites -match 'Minimum Windows 14393\.8246, SSU 14393\.7692\.' -and !$csv.IIS前置条件) 'framework-only prerequisite report'
    $hostData.Disk[0].State='FIXED'
    Assert-OsUpdate (!(Get-Decision $hostData).Framework.InstallReadiness) 'outdated 4.8 alone does not require the OS package'
    $hostData.Disk[0].State='OLD'
    ($hostData.Updates | Where-Object KB -eq 'KB5134786').Incomplete=$true
    Assert-OsUpdate (!(Get-Decision $hostData).Framework.InstallReadiness) 'incomplete registration is not a missing package'
}

& {
    $states=@{
        'Package_for_ServicingStack_7556~31bf3856ad364e35~amd64~~17763.7556.1.0'=0x70
        'Package_for_ServicingStack_9625~31bf3856ad364e35~amd64~~17763.9625.1.0'=0x60
        'Package_for_ServicingStack_9690~31bf3856ad364e35~amd64~~17763.9690.1.0'=0x50
        'Package_for_ServicingStack_9691~31bf3856ad364e35~amd64~~17763.9691.1.0'=0x40
        'Package_for_ServicingStack_9692~31bf3856ad364e35~amd64~~17763.9692.1.0'=0x05
    }
    $packages=[pscustomobject]@{}
    $packages | Add-Member ScriptMethod OpenSubKey {
        param($name,$write)
        if ($write -or !$states.ContainsKey($name)) { throw 'unexpected key' }
        $key=[pscustomobject]@{ State=$states[$name] }
        $key | Add-Member ScriptMethod GetValue { if ($args[0] -eq 'CurrentState') { $this.State } }
        $key | Add-Member ScriptMethod Dispose {}
        $key
    }
    $invalid=@(
        'Package_for_ServicingStack_9999~31bf3856ad364e35~amd64~~17763.0.1.0',
        'Package_for_ServicingStack_9999~31bf3856ad364e35~amd64~~17763.65536.1.0',
        'Package_for_ServicingStack_9999~31bf3856ad364e35~amd64~~20348.9999.1.0',
        'Package_for_ServicingStack_9999~31bf3856ad364e35~x86~~17763.9999.1.0',
        'Package_for_ServicingStack_9999~31bf3856ad364e35~amd64~~17763.9999.1.0.extra',
        'Package_for_ServicingStack_9999~0000000000000000~amd64~~17763.9999.1.0'
    )
    Assert-OsUpdate ((Get-NemesInstalledStack $packages (@($states.Keys)+$invalid) 17763) -eq 7556) 'only exact installed CBS packages count'
    $states['package_for_servicingstack~31bf3856ad364e35~amd64~~17763.7557.1.0']=0x80
    Assert-OsUpdate ((Get-NemesInstalledStack $packages $states.Keys 17763) -eq 7557) 'highest installed or permanent revision'
    Assert-OsUpdate ($null -eq (Get-NemesInstalledStack $packages $invalid 17763)) 'no matching package remains unknown'
    $unreadable='Package_for_ServicingStack_8000~31bf3856ad364e35~amd64~~17763.8000.1.0'
    Assert-OsUpdate ($null -eq (Get-NemesInstalledStack $packages (@($states.Keys)+$unreadable) 17763)) 'unreadable stack inventory stays unknown'

    $states['Package_for_ServicingStack_3920~31bf3856ad364e35~amd64~~20348.3920.1.0']=0x70
    $states['Package_for_ServicingStack_3921~31bf3856ad364e35~amd64~~20348.3921.1.0']=0x60
    $states['Package_for_ServicingStack_3999~31bf3856ad364e35~amd64~~20348.3999.1.0']=0x50
    $states['Package_for_ServicingStack_9999~31bf3856ad364e35~amd64~~20348.9999.65536.0']=0x70
    Assert-OsUpdate ((Get-NemesInstalledStack $packages $states.Keys 20348) -eq 3920) '20348 excludes staged, superseded, malformed and other-build CBS packages'
    Assert-OsUpdate ($null -eq (Get-NemesInstalledStack $packages $states.Keys 14393)) '14393 uses Winners, not CBS package revisions'
    foreach ($case in @(
        @(107,107,'NEEDS_LCU','below 17763\.2111.*KB5005112.*KB5062557'),
        @(107,2111,'NEEDS_LCU','already meets the KB5005112.*KB5062557'),
        @(107,$null,'NEEDS_LCU','KB5005112 if needed.*KB5062557'),
        @(7557,$null,'NEEDS_LCU','KB5005112.*KB5062557'),
        @(7557,7557,'NEEDS_LCU','KB5005112.*KB5062557'),
        @(7558,0,'UNKNOWN','17763\.7557'),
        @(7558,65536,'UNKNOWN','17763\.7557'),
        @(7558,7556,'NEEDS_SSU','17763\.7557'),
        @(7558,$null,'UNKNOWN','17763\.7558'),
        @($null,7557,'UNKNOWN','17763\.7558'),
        @(7558,7557,'PREREQS_MET','applicability'),
        @(9624,8000,'PREREQS_MET','applicability')
    )) {
        $testStack=$case[1]
        $hostData=Read-TestUpdates @() $case[0] 17763 3 -NoFramework
        $hostData.Decision=Get-Decision $hostData
        $iis=$hostData.Decision.IIS
        $item=Get-NemesRemediation $hostData
        Assert-OsUpdate ($hostData.ServicingStackRevision -eq $testStack -and $iis.InstallReadiness -eq $case[2] -and
            $iis.MinimumUBR -eq 7558 -and $iis.MinimumSSU -eq 7557 -and
            $iis.AdviceEn -match $case[3] -and $item.StatusEn.Contains($iis.AdviceEn) -and
            $item.StatusZh.Contains($iis.Advice)) "KB5143582 prerequisites $case"
        if ($case[0] -eq 107) {
            $zh=[ordered]@{}; $en=[ordered]@{}
            Add-CveSummary $hostData $zh
            Add-CveSummary $hostData $en -English
            $csv=ConvertTo-SafeCsv $zh $en | ConvertFrom-Csv
            Assert-OsUpdate ($csv.需补装KB -eq 'KB5143582' -and $csv.EN_MissingKBs -eq 'KB5143582' -and
                $csv.IIS前置条件 -match '本机 Windows 17763\.107，SSU .+。最低要求 Windows 17763\.7558，SSU 17763\.7557。' -and
                $csv.EN_IISPrerequisites -match 'Current Windows 17763\.107, SSU .+\. Minimum Windows 17763\.7558, SSU 17763\.7557\.' -and
                $csv.IIS建议 -match '17763\.7558.*暂勿直接安装 KB5143582.*KB5005112.*KB5062557.*重启' -and
                $csv.EN_IISAdvice -match '17763\.7558.*Do not install KB5143582 directly.*KB5005112.*KB5062557.*Reboot') '17763.107 CSV preserves target and prerequisite order'
        }
        if ($null -eq $case[0]) {
            Assert-OsUpdate ($iis.PatchState -eq 'UNKNOWN' -and $item.State -eq 'REVIEW') 'unknown UBR is not a confirmed missing KB'
        } else {
            Assert-OsUpdate ($iis.PatchState -eq 'VULNERABLE_UNPATCHED' -and $hostData.Decision.ExitCode -eq 1 -and
                $hostData.Decision.Plan.MissingKBs -eq 'KB5143582' -and $item.State -eq 'MISSING') 'prerequisites never clear vulnerability'
        }
    }
    foreach ($case in @(
        @(3931,3920,'NEEDS_LCU','KB5062572.*KB5062793'),
        @(3931,$null,'NEEDS_LCU','KB5062572.*KB5062793'),
        @(3932,3919,'NEEDS_SSU','20348\.3920.*CBS'),
        @(3932,3920,'PREREQS_MET','applicability'),
        @(3932,$null,'UNKNOWN','unverified'),
        @(3932,65536,'UNKNOWN','unverified'),
        @(3932,'3920','UNKNOWN','unverified'),
        @($null,3919,'UNKNOWN','unverified'),
        @(-1,3920,'UNKNOWN','unverified'),
        @(4294967296L,3920,'UNKNOWN','unverified')
    )) {
        $testStack=$case[1]
        $hostData=Read-TestUpdates @() $case[0] 20348 2 -NoFramework
        $hostData.Decision=Get-Decision $hostData
        $iis=$hostData.Decision.IIS
        $item=Get-NemesRemediation $hostData
        $zh=[ordered]@{}; $en=[ordered]@{}
        Add-CveSummary $hostData $zh
        Add-CveSummary $hostData $en -English
        $csv=ConvertTo-SafeCsv $zh $en | ConvertFrom-Csv
        Assert-OsUpdate ($iis.InstallReadiness -eq $case[2] -and $iis.MinimumUBR -eq 3932 -and $iis.MinimumSSU -eq 3920 -and
            $iis.AdviceEn -match $case[3] -and $item.StatusEn.Contains($iis.AdviceEn) -and $item.StatusZh.Contains($iis.Advice) -and
            $csv.IIS前置条件 -match '最低要求 Windows 20348\.3932，SSU 20348\.3920。' -and !$csv.框架前置条件 -and
            $item.StatusZh.Contains($csv.IIS前置条件) -and $item.StatusEn.Contains($csv.EN_IISPrerequisites)) "KB5143584 prerequisites $case"
        if ($null -eq (Get-NemesRevision $case[0])) {
            Assert-OsUpdate ($iis.PatchState -eq 'UNKNOWN' -and $item.State -eq 'REVIEW' -and
                $csv.EN_IISPrerequisites -match '^Current Windows unverified') 'invalid 20348 UBR remains unknown'
        } else {
            Assert-OsUpdate ($iis.PatchState -eq 'VULNERABLE_UNPATCHED' -and $item.State -eq 'MISSING') '20348 still requires IIS remediation'
        }
    }
    $testStack=3920
    $registered=Read-TestUpdates @() 3932 20348 3 -NoFramework
    Assert-OsUpdate ((Get-IisDecision $registered).InstallReadiness -eq 'PREREQS_MET') '20348 Server minimums met'
    $registered.Decision=Get-Decision $registered
    $items=@(
        @{KB='KB5062572';ForKB='KB5062572';State='INSTALLED';Prerequisite=$true},
        @{KB='KB5143584';ForKB='KB5143584';State='VERIFIED';DependsOn=@('KB5062572')}
    )
    $registered.Remediation=@(Get-NemesRemediation -Data $registered -Items $items)
    $registered.InstallationPlan=Get-NemesInstallationPlan -Data $registered -Items $items
    $registered.Summary=New-Summary $registered
    Add-ReportLanguages $registered
    $html=New-ReportHtml $registered
    $csv=ConvertTo-SafeCsv $registered.Summary $registered.SummaryEn | ConvertFrom-Csv
    $headers=$csv.PSObject.Properties.Name
    $start=[array]::IndexOf($headers,'EN_HostLinks')
    $tail=$headers[$start..($start+7)] -join ','
    Assert-OsUpdate ($tail -ceq 'EN_HostLinks,框架前置条件,IIS前置条件,EN_FrameworkPrerequisites,EN_IISPrerequisites,安装顺序与重启,EN_InstallationOrder,HTTP.sys漏洞编号' -and
        $html.Contains('安装前置条件 / Installation prerequisites') -and $html.Contains($csv.IIS前置条件) -and
        $html.Contains($csv.EN_IISPrerequisites)) 'bilingual HTML and append-only CSV headers'
    $bridge=$registered.Remediation[0]
    Assert-OsUpdate ($registered.Remediation.Count -eq 2 -and $bridge.KB -eq 'KB5062572' -and
        $bridge.Prerequisite -and !$bridge.Recommended -and !$bridge.EvidenceKB -and $bridge.State -eq 'REGISTERED' -and
        $html.Contains('必需前置 已满足') -and $html.Contains('Required prerequisite Satisfied') -and
        $csv.EN_MissingKBs -eq 'KB5143584' -and $csv.EN_MissingCount -eq '1') 'satisfied LCU is visible without claiming an exact KB registration or changing target counts'
    $instruction=$registered.InstallationPlan.Steps[0]
    Assert-OsUpdate ($instruction.Order -eq 1 -and !$instruction.DependsOn.Count -and
        $csv.安装顺序与重启 -ceq "1. KB5143584 $($instruction.ActionZh) $($instruction.RebootZh)" -and
        $csv.EN_InstallationOrder -ceq "1. KB5143584 $($instruction.ActionEn) $($instruction.RebootEn)" -and
        $html.Contains($instruction.ActionZh) -and $html.Contains($instruction.RebootEn) -and
        $html.Contains('安装顺序与重启 / Installation order and reboots')) 'one installation plan drives HTML, CSV and console guidance'
    $registered.IISUpdates[0].EvidenceConflict=$true
    Assert-OsUpdate (!(Get-IisDecision $registered).InstallReadiness) 'unresolved KB5143584 evidence is not a missing update'
    $absent=Read-TestUpdates @() 3932 20348 3 -NoIis -ComponentsOnly -NoFramework
    Assert-OsUpdate ($absent.ServicingStackRevision -eq $testStack -and !(Get-IisDecision $absent).InstallReadiness -and (Get-Decision $absent).HttpSys.InstallReadiness -eq 'PREREQS_MET') 'HTTP.sys still checks the 20348 servicing stack without IIS'
    $testStack=7557
    $lt=Read-TestUpdates @() 7558 17763 1 -NoFramework
    Assert-OsUpdate ((Get-IisDecision $lt).InstallReadiness -eq 'PREREQS_MET') 'Windows 10 LTSC uses the same 17763 floors'
    $registered=Read-TestUpdates 'KB5143582' 9625 17763 3 -NoFramework
    $verified=Get-IisDecision $registered
    Assert-OsUpdate ($verified.PatchState -eq 'PATCHED' -and !$verified.InstallReadiness) 'no prerequisite advice after verified install'
    $absent=Read-TestUpdates @() 7557 17763 3 -NoIis -ComponentsOnly -NoFramework
    Assert-OsUpdate ($absent.ServicingStackRevision -eq $testStack -and !(Get-IisDecision $absent).InstallReadiness -and (Get-Decision $absent).HttpSys.InstallReadiness -eq 'NEEDS_LCU') 'HTTP.sys still checks the 17763 bridge without IIS'
}
$components=Read-TestUpdates @() 10200 -NoIis -ComponentsOnly -NoFramework
$advisory=Get-Decision $components
Assert-OsUpdate ($components.IISMaintenance.BelowBaseline -and !$components.IISBaseline -and
    $advisory.ExitCode -eq 1 -and $advisory.IIS.PatchState -eq 'NOT_APPLICABLE' -and
    $advisory.IIS.PatchStateZh -eq '不涉及，建议升级补丁' -and $advisory.IIS.AdviceEn -match 'recommended' -and
    $advisory.IIS.Restart -eq 'NOT_APPLICABLE' -and $advisory.HttpSys.PatchState -eq 'VULNERABLE_UNPATCHED' -and
    $advisory.Plan.KBs -eq 'KB5143579' -and $advisory.Plan.MissingKBs -eq 'KB5143579') 'independent HTTP.sys fix only, advisory IIS remains inapplicable'
foreach ($kb in 'KB5143579','KB5143899','KB5144098') {
    $registered=Read-TestUpdates $kb 10191 -qfeDay '2026-12-15' -NoIis -ComponentsOnly -NoFramework
    $a=Get-IisDecision $registered
    Assert-OsUpdate ($registered.IISMaintenance.Found -and $a.PatchStateZh -eq '不涉及' -and $a.AdviceEn -match 'registered') 'registered cumulative or hotpatch maintenance'
}
$uncertain=Read-TestUpdates @() 10200 -NoIis -ComponentsOnly -NoFramework -failCbs
Assert-OsUpdate ((Get-IisDecision $uncertain).PatchStateZh -eq '不涉及' -and $uncertain.IISMaintenance.Incomplete) 'incomplete evidence does not assert a missing KB'
foreach ($legacyBuild in 6001,6002,6003,7600,7601,9200,9600) {
    $r=New-Check
    $r.Build=$legacyBuild; $r.ProductType=3
    $r.HostProfile=Get-NemesHostProfile $legacyBuild 3 $legacyBuild '' $null
    $r.Elevated=$r.IISInstalled=$r.WebServiceInstalled=$r.WebRoleInstalled=$true
    $r.Net4Installed=$r.Net35=$r.Net35Known=$r.FrameworkInstalled=$true
    $r.Net4='4.8'
    $r.Baseline=Get-Baseline $legacyBuild 3 '4.8' $true
    Get-UpdateEvidence
    $legacyDecision=Get-Decision $r
    Assert-OsUpdate ($r.HostProfile.State -eq 'LEGACY' -and !$r.Baseline -and !$r.IISBaseline -and
        $legacyDecision.Framework.PatchState -eq 'UNKNOWN' -and $legacyDecision.IIS.PatchState -eq 'UNKNOWN' -and
        $legacyDecision.ExitCode -eq 2 -and !$legacyDecision.Plan.KBs) "legacy server $legacyBuild cannot inherit newer updates"
}
$onlyNet=Read-TestUpdates 'KB5137299' 10251
Assert-OsUpdate ($onlyNet.Restart -eq 'VERIFIED' -and $onlyNet.IISRestart -eq 'UNKNOWN' -and
    !$onlyNet.IISUpdates[0].Found -and !$onlyNet.Gaps.Count) 'do not reuse the .NET update or its restart for IIS'
$onlyOS=Read-TestUpdates 'KB5143579' 10251
Assert-OsUpdate ($onlyOS.IISRestart -eq 'VERIFIED' -and $onlyOS.Restart -eq 'UNKNOWN' -and
    !$onlyOS.Updates[0].Found) 'missing .NET registration does not invalidate the OS update'
$unknownNet=Read-TestUpdates 'KB5143579' 10251 -line '4.0'
Assert-OsUpdate ($unknownNet.IISRestart -eq 'VERIFIED' -and !$unknownNet.Updates.Count) 'unmapped .NET with supported Windows build'
$separate=Read-TestUpdates @('KB5137299','KB5143579') 10251 -eventKB 'KB5143579'
Assert-OsUpdate ($separate.Restart -eq 'VERIFIED' -and $separate.IISRestart -eq 'UNKNOWN' -and
    $separate.IISUpdates[0].BootRelation -eq 'CONFLICT') 'stale OS registration cannot override a later OS update'
$post=Read-TestUpdates 'KB5143579' 10251 -qfeDay '2026-12-14' -eventKB 'KB5143579'
Assert-OsUpdate ($post.IISRestart -eq 'PENDING' -and $post.IISUpdates[0].BootRelation -eq 'AFTER_BOOT') 'direct installation after boot'
$hot=Read-TestUpdates 'KB5143587' 10187
Assert-OsUpdate ($hot.IISRestart -eq 'NOT_REQUIRED' -and $hot.IISUpdates[0].Hotpatch -and
    $hot.IISUpdates[0].EvidenceKB -eq 'KB5143587' -and $hot.IISUpdates[0].KB -eq 'KB5143579') 'client hotpatch'
foreach ($revision in $null,10188,10251) {
    Assert-OsUpdate ((Read-TestUpdates 'KB5143587' $revision).IISRestart -eq 'UNKNOWN') 'hotpatch requires exact active revision'
}
Assert-OsUpdate ((Read-TestUpdates 'KB5143587' 10187 -failCbs).IISRestart -eq 'UNKNOWN') 'incomplete collection blocks exemption'
Assert-OsUpdate ((Read-TestUpdates 'KB5143587' 10187 -qfeDay '2026-12-08').IISRestart -eq 'UNKNOWN') 'impossible hotpatch date'
Assert-OsUpdate ((Read-TestUpdates 'KB5143588' 33922 26100 3).IISRestart -eq 'NOT_REQUIRED') 'server hotpatch'
Assert-OsUpdate ((Read-TestUpdates 'KB5143587' 10187 26100 3).IISRestart -eq 'UNKNOWN') 'wrong hotpatch branch'
$successor=Read-TestUpdates @('KB5143587','KB5143579','KB5143899') 10253
Assert-OsUpdate ($successor.IISUpdates[0].EvidenceKB -eq 'KB5143899' -and !$successor.IISUpdates[0].Hotpatch -and
    $successor.IISRestart -eq 'VERIFIED' -and $successor.IISBaseline.SupersedingMinimum -eq '10.0.26300.10253') 'registered cumulative successor'
Assert-OsUpdate ((Read-TestUpdates 'KB5143901' 3784 28000).IISRestart -eq 'VERIFIED') '26H1 cumulative successor'
$legacy=Read-TestUpdates 'KB5143581' 9784 14393 3 -line '4.7.2'
Assert-OsUpdate ($legacy.Restart -eq 'VERIFIED' -and $legacy.IISRestart -eq 'VERIFIED' -and
    $legacy.Updates[0].EvidenceKB -eq 'KB5143581') '2016 shared 3.5 and in-box 4.x servicing'
$mixed=Read-TestUpdates 'KB5143581' 9784 14393 3 -line '4.8'
Assert-OsUpdate ($mixed.Restart -eq 'UNKNOWN' -and $mixed.IISRestart -eq 'VERIFIED' -and
    $mixed.Updates.Count -eq 2 -and !$mixed.Updates[0].Found) '2016 needs separate 4.8 registration'
$none=Read-TestUpdates @() 9783 14393 3 -NoIis -NoFramework
Assert-OsUpdate (!$none.Baseline -and !$none.IISBaseline -and $none.Restart -eq 'NOT_APPLICABLE' -and
    $none.IISRestart -eq 'NOT_APPLICABLE' -and !$none.Updates.Count) 'no installed component, no update inventory'
$only35=Read-TestUpdates 'KB5143581' 9784 14393 3 -line '未安装' -NoIis
Assert-OsUpdate (!$only35.IISBaseline -and !$only35.IISUpdates.Count -and $only35.IISRestart -eq 'NOT_APPLICABLE' -and
    $only35.Updates[0].KB -eq 'KB5134786' -and $only35.Updates[0].EvidenceKB -eq 'KB5143581' -and
    $only35.Restart -eq 'VERIFIED') 'Windows package can still prove CLR2 coverage without an IIS requirement'
$only4=Read-TestUpdates 'KB5137295' 9783 14393 3 -line '4.8' -NoIis -NoNet35
Assert-OsUpdate ($only4.Updates.Count -eq 1 -and $only4.Updates[0].KB -eq 'KB5137295' -and
    $only4.Restart -eq 'VERIFIED' -and !$only4.IISBaseline) '2016, no 3.5 or IIS'
$onlyIis=Read-TestUpdates 'KB5143584' 6019 20348 3 -NoFramework
Assert-OsUpdate (!$onlyIis.Baseline -and !$onlyIis.Updates.Count -and $onlyIis.Restart -eq 'NOT_APPLICABLE' -and
    $onlyIis.IISRestart -eq 'VERIFIED') 'IIS without .NET only checks the OS package'
Write-Host 'PASS  IIS Windows update evidence / IIS 系统补丁证据测试通过'

# Exercise the same registration, decision and package-plan cases in both engines.
foreach ($case in (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'nemes-dual.json') -Encoding UTF8 -Raw | ConvertFrom-Json)) {
    $day=if ($case.undated) { '' } elseif ($case.postBootKB) { '2026-12-14' } else { '2026-12-12' }
    $r=Read-TestUpdates $case.installed $case.ubr $case.build $case.product -line $case.net -qfeDay $day -eventKB $case.postBootKB `
        -NoIis:([bool]$case.noIis) -NoNet35:([bool]$case.noNet35) -NoFramework:([bool]$case.noFramework) -failCbs:([bool]$case.failCbs)
    if (!$case.noIis -and !$case.noFramework) { $r.AspNet='有相关配置' }
    foreach ($clr in '2','4') {
        if (!$r.Baseline -or ($clr -eq '2' -and !$r.Net35) -or ($clr -eq '4' -and !$r.Net4Installed)) { continue }
        $v=if ($case."old$clr") { $case."old$clr" } else { $r.Baseline."CLR$clr" }
        $r.Disk.Add([pscustomobject]@{CLR=$clr;Version=$v;State=(Get-VersionResult $v $r.Baseline).State})
    }
    if ($case.gap) { Add-Gap $case.gap 'test' }
    if ($case.incident) { $r.Counts.Incident=1 }
    $d=Get-Decision $r
    Assert-OsUpdate ($d.Framework.PatchState -eq $case.netStatus -and $d.IIS.PatchState -eq $case.iisStatus -and
        $d.HttpSys.PatchState -eq $case.httpStatus -and $d.ExitCode -eq $case.exit) "$($case.name) got $($d.Framework.PatchState) $($d.IIS.PatchState) $($d.HttpSys.PatchState) $($d.ExitCode)"
    foreach ($key in 'KBs','Count','CoveredKBs','MissingKBs','MissingCount','UnverifiedKBs') {
        $expected=$case.plan.$key
        $actual=$d.Plan.$key
        Assert-OsUpdate (($null -eq $actual) -eq ($null -eq $expected) -and $actual -ceq $expected) "$($case.name) $key expected [$expected], got [$actual]"
    }
    Assert-OsUpdate ($d.CombinedUpdate.Includes -eq $case.combined) "$($case.name) merge only when both fixes are missing"
    $r.Decision=$d
    $rows=@(Get-NemesRemediation $r)
    if ($case.combined) {
        $target=$case.rollup
        $rows=@($rows | Where-Object KB -eq $target)
        $pair=$d.CombinedUpdate
        Assert-OsUpdate ($pair.KB -ceq $target -and $pair.CVEs.Count -eq 2 -and $d.Advice.Contains($pair.Zh) -and
            $d.AdviceEn.Contains($pair.En) -and $rows.Count -eq 1 -and $rows[0].State -eq 'MISSING' -and
            $rows[0].StatusZh.Contains($pair.Zh) -and $rows[0].StatusEn.Contains($pair.En) -and
            $rows[0].KB -eq $target -and $rows[0].Includes -eq $case.combined) "$($case.name) one recommended cumulative update"
        & {
            function Get-NemesSSU($Build) { 9999 }
            function Get-PackageStates($Keys,$StackRevision,$Build) {
                if ($null -ne $StackRevision) { $StackRevision.Value=9999 }
                $states=@{}
                foreach ($id in $Keys) { $states[$id]=if ($id -eq $installedNow) { 'INSTALLED' } else { 'ABSENT' } }
                $states
            }
            $missing=$d.Plan.MissingKBs -split ',\s*'
            $installedNow=''
            $ctx=Get-NemesDownloadPlan $r $missing @() @()
            Assert-OsUpdate ($ctx.Steps[$target].Item.State -eq 'PLANNED' -and !$ctx.Steps.Contains($pair.Includes)) "$($case.name) only the rollup is planned for both fixes"
            foreach ($pkg in @($ctx.Catalog[$target])+@($ctx.Newer[$target])) {
                if (!$pkg) { continue }
                $installedNow=$pkg.KB
                $fresh=Get-NemesDownloadPlan $r $missing @() @()
                Assert-OsUpdate ($fresh.Steps[$target].Item.State -eq 'INSTALLED' -and !$fresh.Steps.Contains($pair.Includes)) "$($case.name) skip newly installed $installedNow"
            }
        }
    }
    if ($d.HttpSys.ApplicableKBs -eq 'KB5135566' -and $d.HttpSys.EvidenceKBs -in 'KB5143579','KB5143899') {
        $proof="$($d.HttpSys.EvidenceKBs) 已覆盖 KB5135566"
        Assert-OsUpdate ($d.HttpSys.Advice.Contains($proof) -eq ($d.HttpSys.PatchState -eq 'PATCHED') -and
            !@($rows | Where-Object KB -eq 'KB5135566').Count) "$($case.name) no redundant request or premature pass"
    }
    if ($case.noIis) { Assert-OsUpdate (!$d.IIS.ApplicableKBs -and !$d.IIS.EvidenceKBs) "$($case.name) no IIS KB" }
    if ($case.noFramework) { Assert-OsUpdate (!$d.Framework.ApplicableKBs -and !$d.Framework.EvidenceKBs) "$($case.name) no Framework KB" }
    if ($case.restart) { Assert-OsUpdate ($d.IIS.Restart -eq $case.restart) "$($case.name) reboot" }
    foreach ($check in $d.Framework,$d.IIS,$d.HttpSys) {
        Assert-OsUpdate ($check.AdviceEn -cmatch '^[ -~]+$' -and $check.PatchStateEn -cmatch '^[ -~]+$' -and
            $check.Advice -match '[\u4e00-\u9fff]') "$($case.name) bilingual result"
    }
}
& {
    $testStack=2100
    function Get-PackageStates($Keys,$StackRevision,$Build) {
        $StackRevision.Value=$testStack
        $lookup=@{}
        foreach ($id in $Keys) { $lookup[$id]=if ($id -eq 'KB5134640') { $baseState } else { 'ABSENT' } }
        $lookup
    }
    $machine=Read-TestUpdates @() 107 17763 3 -NoIis -NoFramework
    $machine.Decision=Get-Decision $machine
    $row=Get-NemesRemediation $machine
    Assert-OsUpdate ($row.Components -ceq 'Windows HTTP.sys' -and $row.KB -eq 'KB5143582' -and
        $row.Includes -eq 'KB5134640' -and $row.StatusZh.Contains('KB5005112')) 'HTTP.sys-only rollup and prerequisite guidance'
    foreach ($baseState in 'PENDING','INSTALLED','REVIEW','ABSENT') {
        $ctx=Get-NemesDownloadPlan $machine @('KB5143582') @() @()
        if ($baseState -eq 'ABSENT') {
            Assert-OsUpdate (($ctx.Steps.Keys -join ',') -eq 'KB5005112,KB5062557,KB5143582') 'HTTP.sys-only prerequisites staged in order'
        } else {
            Assert-OsUpdate (!$ctx.Needs.Count -and $ctx.Steps.Count -eq 1 -and
                $ctx.Steps.KB5143582.Item.State -eq 'REVIEW') 'hold HTTP.sys-only work on changed registration'
        }
    }
    foreach ($test in @(@(26100,3,33919,'KB5143439'),@(26100,3,33923,'KB5143994'),@(26300,1,10191,'KB5144098'))) {
        $sample=Read-TestUpdates $test[3] $test[2] $test[0] $test[1] -NoIis -NoFramework -qfeDay '2026-12-15'
        $decision=Get-Decision $sample
        Assert-OsUpdate ($decision.HttpSys.Restart -eq 'NOT_REQUIRED' -and $decision.HttpSys.PatchState -eq 'PATCHED' -and
            $decision.HttpSys.EvidenceKBs -eq $test[3]) "active HTTP.sys hotpatch $($test[3])"
    }
}
Write-Host 'PASS  Three-CVE decisions and combined KBs / 三项漏洞结论及合并补丁清单通过'

& (Join-Path $PSScriptRoot 'nemes-host-manifests.ps1')

foreach ($case in @(
    @(26100,3,'24H2','MATCHED'),@(26100,1,'24h2','MATCHED'),@(20348,2,'','MATCHED'),
    @(26300,1,'26H1','CONFLICT'),@(9600,3,'','LEGACY'),@(28001,1,'26H1','UNCOVERED'),@(0,0,'','UNKNOWN')
)) {
    $profile=Get-NemesHostProfile $case[0] $case[1] $case[0] $case[2] $null
    Assert-OsUpdate ($profile.State -eq $case[3] -and $profile.ReasonEn -and $profile.ReasonZh) "OS evidence $case"
}
Assert-OsUpdate ((Get-NemesHostProfile 26300 1 26100 '26H2' 10253).State -eq 'CONFLICT') 'registry / active build mismatch'
& {
    function Read-Registry($Key,$Bits) {
        if ($Key.EndsWith('\v3.5')) { return @{Install=1} }
        if ($Key.EndsWith('\v4\Full')) {
            if ($Bits -eq 32) { return @{Install=1;Release=528049} }
            if ($view64 -eq 'DENIED') { throw 'simulated denial' }
            return $view64
        }
        throw 'unexpected profile'
    }
    function Get-TestViews($view64) {
        $r=New-Check
        $r.Build=20348; $r.ProductType=3
        $r.HostProfile=Get-NemesHostProfile 20348 3 20348 '21H2' 6019
        Get-FrameworkEvidence
        Set-NemesFrameworkProfile
        $r
    }
    $single=Get-TestViews $null
    Assert-OsUpdate ($single.Net4 -eq '4.8' -and $single.HostProfile.FrameworkState -eq 'SINGLE') '32-bit view only'
    $both=Get-TestViews @{Install=1;Release=533320}
    Assert-OsUpdate (!$both.Baseline -and $both.HostProfile.FrameworkState -eq 'CONFLICT' -and
        $both.HostProfile.FrameworkEn -match '533320' -and $both.HostProfile.FrameworkEn -match '528049') 'do not choose larger Release'
    $denied=Get-TestViews 'DENIED'
    Assert-OsUpdate (!$denied.Baseline -and $denied.HostProfile.FrameworkState -eq 'UNKNOWN') 'access denied is not absence'
}
foreach ($case in @(@(3,33923,'KB5143994'),@(1,10191,'KB5144098'))) {
    $product,$revision,$kb=$case
    $hot=Read-TestUpdates $kb $revision 26100 $product -qfeDay '2026-12-15' -NoFramework
    Assert-OsUpdate ($hot.IISRestart -eq 'NOT_REQUIRED' -and $hot.PatchTimeline[0].Source -eq 'HOTPATCH' -and
        $hot.PatchTimeline[0].ReasonEn.Contains($kb) -and (Get-IisDecision $hot).PatchState -eq 'PATCHED') "verified cumulative hotpatch $kb"
    $missing=Read-TestUpdates 'KB0000000' $revision 26100 $product -qfeDay '2026-12-15' -NoFramework
    Assert-OsUpdate ($missing.IISRestart -eq 'UNKNOWN' -and (Get-IisDecision $missing).PatchState -eq 'UNKNOWN') 'revision without registration'
    $wrong=Read-TestUpdates $kb ($revision+1) 26100 $product -qfeDay '2026-12-15' -NoFramework
    Assert-OsUpdate ($wrong.IISRestart -ne 'NOT_REQUIRED' -and (Get-IisDecision $wrong).PatchState -eq 'UNKNOWN') 'different active revision'
}
Assert-OsUpdate ($only35.PatchTimeline[0].Source -eq 'SUPERSEDING' -and
    $only35.PatchTimeline[0].ReasonZh -match 'KB5134786.*KB5143581.*本地.*启动') 'merged KB timeline'
& {
    $r=New-Check
    $r.Hunt=@{
        Files=2; Records=4; Duplicates=1; Skipped=0; Limited=$false; MissingContext=1; HttpSysCoverage=$true; ViewState=1
        Framework=@{Attempts=1;Blocked=1;Review=0;Before=1;After=0;UnknownTime=0}
        HttpSys=@{Attempts=1;Blocked=0;Review=1;Before=0;After=1;UnknownTime=0}
        Shared=@{Attempts=1;Standalone=1}
        Timeline=@([pscustomobject]@{Utc='2026-12-10T18:00:00Z';Client='Client-1';Site='Site-1';Signal='RangeAnomaly';Side='HttpSys';Outcome='REVIEW';Status=206})
        Sources=@([pscustomobject]@{Client='Client-1';Site='<test-site>';Count=1})
    }
    $r.Exposure=@{FormsAuth='ENABLED';UrlAuthorization='UNKNOWN';MachineKey='SHARED';Configs=2;Gaps=0}
    $r.IocSummary=@{IPs=2;Domains=4;Hashes=1;Hits=1;Rejected=0}
    $r.Decision=Get-Decision $r
    $r.Decision.HttpSys.TargetKB='KB5143582'
    $r.Summary=New-Summary $r
    Add-ReportLanguages $r
    $html=New-ReportHtml $r
    $csv=ConvertTo-SafeCsv $r.Summary $r.SummaryEn | ConvertFrom-Csv
    Assert-OsUpdate ($csv.EN_HttpSysCVE -ceq 'CVE-2026-145705' -and $csv.EN_HttpSysTargetKB -ceq '' -and !$html.Contains('推荐 KB / Target KB') -and
        $csv.EN_HttpSysHuntAfter -ceq '1' -and $csv.EN_HttpSysHuntBefore -ceq '0' -and $csv.EN_FrameworkHuntBlocked -ceq '1' -and
        $csv.EN_HttpSysReview -ceq '1' -and $csv.EN_HttpSysResponse -ceq $r.Decision.HttpSys.ResponseEn -and
        $csv.EN_HuntDuplicates -ceq '1' -and $csv.EN_MachineKeyState -ceq 'SHARED' -and $csv.EN_IocRejected -ceq '0' -and
        $csv.EN_SharedHuntStandalone -ceq '1' -and $csv.EN_HuntViewState -ceq '1') 'independent hunt fields in CSV'
    $r.Decision.HttpSys.PatchState='VULNERABLE_UNPATCHED'
    $r.Decision.Plan.MissingKBs='KB5143582'
    $r.Summary=New-Summary $r
    Add-ReportLanguages $r
    Assert-OsUpdate ($r.SummaryEn.HttpSysTargetKB -ceq 'KB5143582' -and (New-ReportHtml $r).Contains('推荐 KB / Target KB')) 'recommend only a confirmed missing target'
    Assert-OsUpdate ($html.Contains('Windows HTTP.sys') -and $html.Contains('Client-1') -and $html.Contains('Inconsistent response range') -and
        $html.Contains('Reused across configurations') -and $html.Contains('Source summary') -and
        $html.Contains('&lt;test-site&gt;') -and !$html.Contains('<test-site>')) 'safe log timeline and configuration observations'
}
Write-Host 'PASS  Host profiles and reboot timeline / 系统版本和启动时间线通过'
