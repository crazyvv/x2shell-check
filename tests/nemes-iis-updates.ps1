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

function Get-QfeInventory {
    $reads.QFE++
    foreach ($id in $inventoryIds) { [pscustomobject]@{ HotFixID=$id; InstalledOn=$qfeDay } }
}
function Get-CbsInventory($Inventory) {
    $reads.CBS++
    if ($failCbs) { throw 'synthetic CBS access denial' }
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
function Read-TestUpdates($inventoryIds,$ubr,$build=26300,$product=1,$qfeDay='2026-12-12',$line='4.8.1',$eventKB='',[switch]$failCbs) {
    $reads=@{QFE=0; CBS=0; WU=0}
    $r=New-Check
    $r.BootUtc='2026-12-14T13:00:00Z'
    $r.StartUtc='2026-12-15T12:00:00Z'
    $r.Build=$build; $r.ProductType=$product; $r.UBR=$ubr
    $r.Baseline=Get-Baseline $build $product $line $true
    Get-UpdateEvidence
    Assert-OsUpdate ($reads.QFE -eq 1 -and $reads.CBS -eq 1 -and $reads.WU -eq 1) 'inventory and update history read only once'
    Assert-OsUpdate ($r.IISUpdates.Count -eq 1) 'one selected Windows update'
    $r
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
Write-Host 'PASS  IIS Windows update evidence / IIS 系统补丁证据测试通过'

# Exercise the same registration, decision and package-plan cases in both engines.
foreach ($case in (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'nemes-dual.json') -Encoding UTF8 -Raw | ConvertFrom-Json)) {
    $r=Read-TestUpdates $case.installed $case.ubr $case.build $case.product -line $case.net
    $r.Net35=$true; $r.Net4=$case.net
    $r.WebServiceInstalled=$r.IISInstalled=$r.WebRoleInstalled=(!$case.noIis)
    $r.Elevated=$true; $r.AspNet='有相关配置'
    foreach ($v in $r.Baseline.CLR2,$r.Baseline.CLR4) { $r.Disk.Add((Get-VersionResult $v $r.Baseline)) }
    if ($case.gap) { Add-Gap $case.gap 'test' }
    if ($case.incident) { $r.Counts.Incident=1 }
    $d=Get-Decision $r
    Assert-OsUpdate ($d.Framework.PatchState -eq $case.netStatus -and $d.IIS.PatchState -eq $case.iisStatus -and
        $d.ExitCode -eq $case.exit) "$($case.name) got $($d.Framework.PatchState) $($d.IIS.PatchState) $($d.ExitCode)"
    Assert-OsUpdate ($d.Plan.KBs -ceq $case.plan -and $d.Plan.Count -eq ($case.plan -split ', ').Count) "$($case.name) standard KBs"
    if ($case.restart) { Assert-OsUpdate ($d.IIS.Restart -eq $case.restart) "$($case.name) reboot" }
    foreach ($check in $d.Framework,$d.IIS) {
        Assert-OsUpdate ($check.AdviceEn -cmatch '^[ -~]+$' -and $check.PatchStateEn -cmatch '^[ -~]+$' -and
            $check.Advice -match '[\u4e00-\u9fff]') "$($case.name) bilingual result"
    }
}
Write-Host 'PASS  Dual-CVE decisions and combined KBs / 双漏洞结论及合并补丁清单通过'
