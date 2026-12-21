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

. (Join-Path $PSScriptRoot "nemes-review.ps1")
$manifest=Get-Content -LiteralPath (Join-Path $PSScriptRoot '../release/nemes-local/Cargo.toml') -Raw -Encoding UTF8
$version=[regex]::Match($manifest,'(?m)^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"').Groups[1].Value
Assert-Result (New-Check).ToolVersion $version 'PowerShell report version matches the standalone package'

Assert-Result ((Get-Command $checkPath).Parameters.ContainsKey('Quick')) $false 'only deep scans are available'
Assert-Result (New-Check).CheckMode 'DEEP' 'deep scan is the only mode'
$usage=& $checkPath -Help | Out-String -Width 180
Assert-Result ($usage -match 'Lookback days / 回溯') $true 'help includes parallel parameter notes'
Assert-Result ($usage -match 'Exit codes / 退出码') $true 'help includes exit codes'
Assert-Result ($usage -match '使用说明，不启动自查') $true 'help does not require a Windows scan'
foreach ($key in 'PATCHED','UNKNOWN','PATCHED_PENDING_RESTART','PATCHED_STALE_WORKER','VULNERABLE_UNPATCHED') {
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

# Exercise both runtime trees on one host using only simulated registry and file data.
# 模拟同一台机器的 3.5 和 4.x 注册表、32/64 位文件，实际执行双分支判断。
& {
    function Read-Registry($Key) {
        if ($Key.EndsWith('\v3.5')) { return @{Install=1} }
        if ($Key.EndsWith('\v4\Full')) { return $profile4 }
        if ($Key.EndsWith('\v4\Client')) { return $null }
        throw 'Unexpected registry access'
    }
    function Resolve-LocalPath($Path,[switch]$AllowMissing) { $Path }
    function Test-Path($LiteralPath,$PathType,$ErrorAction) {
        if ($PathType -ne 'Leaf') { return $false }
        if ($LiteralPath -match '\\v2\.0\.50727\\') { return [bool]$version2 }
        return [bool]$version4
    }
    function Get-DllVersion($Path) {
        if ($Path -match '\\v2\.0\.50727\\') { return $version2 }
        return $version4
    }
    function Test-MixedHost($profile4,$version2,$version4,$expected4,$expectedPatch) {
        $r=New-Check
        $r.Build=17763; $r.ProductType=3; $r.Elevated=$true
        $r.WebServiceInstalled=$true; $r.AspNet='有相关配置'
        Get-FrameworkEvidence
        Assert-Result $r.Net35 $true '3.5 detected independently'
        Assert-Result $r.Net4 $expected4 'actual 4.x release'
        Get-DiskEvidence
        if ($version2) { Assert-Result ($r.Disk.CLR -contains '2') $true 'CLR 2 collected' }
        if ($version4) { Assert-Result ($r.Disk.CLR -contains '4') $true 'CLR 4 collected' }
        $r.Restart='VERIFIED'
        $kb=if ($expected4 -eq '未安装') { 'KB5137290' } else { 'KB5137289' }
        $r.Updates=@([pscustomobject]@{ KB=$kb; Found=$true })
        $r.Decision=Get-Decision $r
        Assert-Result $r.Decision.PatchState $expectedPatch "mixed .NET $version2 / $version4"
        if ($expected4 -eq '4.0') {
            Assert-Result $r.Baseline $null 'no borrowed servicing baseline for 4.0'
            $r.Summary=New-Summary $r
            Add-ReportLanguages $r
            Assert-Result $r.SummaryEn.Net4 '4.0' 'original 4.0 visible in the report'
            Assert-Result $r.SummaryEn.Net35 $true '3.5 still visible alongside 4.0'
            Assert-Result ($r.GapGuide.ReasonEn -match 'Framework 4\.0 detected').Count 1 'specific 4.0 guidance'
        }
    }
    $legacy=@{Install=1;Version='4.0.30319'}
    Test-MixedHost $legacy '2.0.50727.9077' '4.0.30319.1' '4.0' UNKNOWN
    Test-MixedHost @{Install=0;Version='4.0.30319'} '2.0.50727.9077' $null '未安装' PATCHED
    Test-MixedHost @{Install=1} '2.0.50727.9077' '4.0.30319.1' '未知或早于 4.6.2' UNKNOWN
    $modern=@{Install=1;Version='4.0.30319';Release=528049}
    Test-MixedHost $modern '2.0.50727.9077' '4.8.4813.0' '4.8' PATCHED
    Test-MixedHost $modern '2.0.50727.9076' '4.8.4813.0' '4.8' VULNERABLE_UNPATCHED
    Test-MixedHost $modern '2.0.50727.9077' '4.8.4812.0' '4.8' VULNERABLE_UNPATCHED
    Test-MixedHost $modern $null '4.8.4813.0' '4.8' UNKNOWN
    Test-MixedHost $modern '2.0.50727.9077' $null '4.8' UNKNOWN
}

# Branch selection depends on the installed CLR, not the presence of a leftover file.
# 按已安装的分支核实 DLL，未启用的 3.5 目录可能仍有残留文件。
foreach ($item in @(
    @(14393,3,'KB5134786'), @(17763,2,'KB5137290'), @(20348,3,'KB5137287'), @(26100,3,'KB5137282'),
    @(19044,1,'KB5137288'), @(19045,1,'KB5137288'), @(26100,1,'KB5137282'), @(26200,1,'KB5137282'),
    @(26300,1,'KB5137299'), @(28000,1,'KB5138063')
)) {
    $b=Get-Baseline $item[0] $item[1] '未安装' $true
    Assert-Result ($b.KBs -join ',') $item[2] "3.5-only KB $($item[0])"
    Assert-Result $b.CLR4 '' 'no CLR4 minimum on a 3.5-only host'
    Assert-Result (Get-Baseline $item[0] $item[1] '未知' $true) $null 'unknown 4.x must not assume 3.5-only'
    Assert-Result (Get-Baseline $item[0] $item[1] '未安装' $false) $null 'no .NET baseline when both branches are absent'
}
& {
    function Read-Registry($Key) {
        if ($Key.EndsWith('\v3.5')) { if ($deny35) { throw 'denied' }; return $v35state }
        if ($Key.EndsWith('\v4\Full')) { if ($deny4) { throw 'denied' }; return $v4state }
        if ($Key.EndsWith('\v4\Client')) { return $clientState }
        throw 'Unexpected registry access'
    }
    function Resolve-LocalPath($Path,[switch]$AllowMissing) { $Path }
    function Test-Path($LiteralPath,$PathType,$ErrorAction) {
        if ($PathType -ne 'Leaf') { return $false }
        if ($LiteralPath -match '\\v2\.0\.50727\\') { return $true }
        if ($denyPath) { throw 'denied' }
        return [bool]$v4file
    }
    function Get-DllVersion($Path) {
        if ($Path -match '\\v2\.0\.50727\\') { return '2.0.50727.9192' }
        return '4.8.4813.0'
    }
    function Read-TestFramework($v35state,$v4state,$clientState,[switch]$deny35,[switch]$deny4,[switch]$denyPath,[switch]$v4file) {
        $r=New-Check
        $r.Build=20348; $r.ProductType=3; $r.Elevated=$true
        Get-FrameworkEvidence
        Get-DiskEvidence
        $r
    }
    $r=Read-TestFramework
    Assert-Result $r.FrameworkInstalled $false 'both profiles confirmed absent'
    Assert-Result $r.Restart 'NOT_APPLICABLE' 'no .NET restart needed'
    Assert-Result $r.Disk.Count 0 'no CLR inspected'
    Assert-Result $r.Gaps.Count 0 'no missing DLL warning'
    $r=Read-TestFramework @{Install=1}
    Assert-Result $r.Net4Installed $false 'absent CLR4 confirmed independently'
    Assert-Result ($r.Disk.CLR -contains '2' -and $r.Disk.CLR -notcontains '4') $true 'only CLR2 inspected'
    Assert-Result $r.Gaps.Count 0 'no missing CLR4 warning'
    $r=Read-TestFramework @{Install=0} @{Install=1;Release=528049} -v4file
    Assert-Result ($r.Disk.CLR -contains '4' -and $r.Disk.CLR -notcontains '2') $true 'skip stale files from inactive CLR2'
    Assert-Result $r.Gaps.Count 0 'no disabled CLR2 warning'
    foreach ($uncertain in @(
        (Read-TestFramework -deny35), (Read-TestFramework -deny4), (Read-TestFramework -denyPath),
        (Read-TestFramework -v4file), (Read-TestFramework -clientState @{Install=1}),
        (Read-TestFramework -v4state @{Install=0;Release=528049}), (Read-TestFramework -v35state @{})
    )) {
        Assert-Result $uncertain.FrameworkInstalled $null 'unreadable or conflicting profiles remain unknown'
        Assert-Result ($uncertain.Gaps.Count -gt 0) $true 'explain inconclusive framework evidence'
        Assert-Result $uncertain.Restart 'UNKNOWN' 'unverified absence cannot waive reboot'
    }
    $r=Read-TestFramework @{Install=1} -deny4
    Assert-Result $r.Net35 $true '4.x failure does not hide 3.5'
    Assert-Result $r.Baseline $null 'cannot select 3.5-only with unknown CLR4'
    $r=Read-TestFramework
    Resolve-WorkerFramework ([pscustomobject]@{ Module='C:\System.Web.ni.dll'; PathVersion='4.8.4813.0' })
    Assert-Result $r.FrameworkInstalled $null 'observed loaded CLR4 overrides apparent absence'
    Assert-Result $r.Restart 'UNKNOWN' 'loaded CLR4 prevents a reboot waiver'
}
function Set-VerifiedIisUpdate($Data) {
    $Data.Build=17763; $Data.ProductType=3; $Data.UBR=9625
    $Data.IISBaseline=Get-IisBaseline $Data.Build $Data.ProductType
    $Data.IISRestart='VERIFIED'
    $Data.IISUpdates=@([pscustomobject]@{
        KB='KB5143582'; EvidenceKB='KB5143582'; CurrentState='INSTALLED'
        Found=$true; Incomplete=$false; EvidenceConflict=$false; Hotpatch=$false; BootRelation='BEFORE_BOOT'
    })
}
$base=Get-Baseline 17763 3 '4.8' $false
Assert-Result (Get-VersionResult '4.8.4812.99' $base).State OLD 'below minimum'
Assert-Result (Get-VersionResult '4.8.9366.0' $base).State UNKNOWN 'mismatched branch'
Assert-Result (Get-VersionResult '2.0.50727.9076' $base).State OLD 'old CLR2'
Assert-Result (Get-VersionResult '4.8.4813' $base).State UNKNOWN 'incomplete version'
Assert-Result (Get-VersionResult 'unknown' $base).State UNKNOWN 'unreadable version'
$r=New-Check
Set-VerifiedIisUpdate $r
$r.Baseline=$base; $r.Elevated=$true; $r.AspNet='有相关配置'
$r.IISInstalled=$true; $r.WebServiceInstalled=$true; $r.W3SVC='Running'
$installDay=[datetime]::new(2026,12,10,0,0,0,[DateTimeKind]::Local)
$r.Updates=@([pscustomobject]@{KB='KB5137289';Found=$true;InstalledUtc=$installDay.ToUniversalTime().ToString('o');Precision='Day'
    QfeDate='2026-12-10';StartedUtc=$null;BootRelation=$null})
$r.BootUtc=$installDay.AddHours(12).ToUniversalTime().ToString('o')
Assert-Result (Get-RestartState $r.Updates $r.BootUtc @()) UNKNOWN 'same day, unknown time'
Assert-Result (Get-RestartState $r.Updates $installDay.AddMinutes(-5).ToUniversalTime().ToString('o') @()) UNKNOWN 'later QFE day alone cannot establish installation start'
Assert-Result (Get-RestartState $r.Updates $installDay.AddDays(1).ToUniversalTime().ToString('o') @()) VERIFIED 'boot at midnight following local QFE day'
$r.Updates[0].Precision='Event19'
$r.Updates[0].InstalledUtc=$r.BootUtc
Assert-Result (Get-RestartState $r.Updates $r.BootUtc @()) UNKNOWN 'success at boot time does not establish ordering'
$r.Updates[0].InstalledUtc=$installDay.AddHours(13).ToUniversalTime().ToString('o')
Assert-Result (Get-RestartState $r.Updates $r.BootUtc @('CBS')) UNKNOWN 'post-boot success alone can reflect startup servicing'
$r.Updates[0].StartedUtc=$r.BootUtc
Assert-Result (Get-RestartState $r.Updates $r.BootUtc @()) UNKNOWN 'start exactly at boot time is ambiguous'
$r.Updates[0].StartedUtc=$installDay.AddMinutes(730).ToUniversalTime().ToString('o')
Assert-Result (Get-RestartState $r.Updates $r.BootUtc @()) PENDING 'installation started and succeeded after boot'
$r.Updates[0].StartedUtc=$null
$r.Updates[0].InstalledUtc=$installDay.AddHours(11).ToUniversalTime().ToString('o')
$r.Pending=@('CBS','WU')
Assert-Result (Get-RestartState @() $r.BootUtc $r.Pending) UNKNOWN 'unrelated restart flags without update evidence'
Assert-Result (Get-RestartState $r.Updates $null $r.Pending) UNKNOWN 'missing boot time'
$r.Restart=Get-RestartState $r.Updates $r.BootUtc $r.Pending
Assert-Result $r.Restart VERIFIED 'reboot after success despite generic restart flags'
$r.Disk.Add((Get-VersionResult '4.8.4813.0' $base))
Assert-Result (Get-Decision $r).ExitCode 0 'fully checked'
$r.WebServerFeatureInstalled=$false
Assert-Result (Get-Decision $r).ExitCode 2 'installed service contradicting an explicitly disabled web server feature cannot pass'
$r.WebServerFeatureInstalled=$null
& {
    $r=New-Check
    $r.Elevated=$true; $r.IISInstalled=$false; $r.WebServiceInstalled=$false; $r.WebRoleInstalled=$false
    $r.W3SVC='未安装'; $r.AspNet='未检出 IIS 配置'
    $r.Baseline=$base; $r.Updates=@([pscustomobject]@{KB='KB5137289';Found=$true})
    $r.Restart='VERIFIED'; $r.Disk.Add((Get-VersionResult '4.8.4813.0' $base))
    $r.Counts.Inventory=20
    Add-Gap Sysmon7 '事件通道未启用、为空或不可读'
    Add-Gap IISLog '窗口内存在整日无记录，需核对日志留存及流量'
    $decision=Get-Decision $r
    Assert-Result $decision.ExitCode 0 'verified absence and fixed components pass despite historical gaps'
    Assert-Result $decision.PatchState PATCHED 'pass preserves patch state'
    Assert-Result $decision.Risk '通过' 'pass risk'
    Assert-Result (Get-CheckEnglish $decision.Risk) 'Pass' 'pass risk in English'
    Assert-Result ((Get-CheckEnglish $decision.Advice) -match 'W3SVC.*verified') $true 'pass advice translated'
    Assert-Result $r.Gaps.Count 2 'keep historical coverage visible'
    $r.IISInstalled=$true
    Assert-Result (Get-Decision $r).ExitCode 0 'management-only components do not require a web server'
    $r.W3CEnabled=$true
    Assert-Result (Get-IisScope $r) NOT_APPLICABLE 'retained W3C configuration does not override verified Web Server removal'
    Assert-Result (Get-Decision $r).IIS.Restart NOT_APPLICABLE 'retained log settings require no IIS reboot'
    Assert-Result (Get-Decision $r).ExitCode 0 'verified remediation with management tools and retained site configuration'
    $r.IISInstalled=$null
    Assert-Result (Get-IisScope $r) UNKNOWN 'unverified installation with only configuration still requires review'
    $r.IISInstalled=$true
    $r.WebRoleInstalled=$true
    Set-VerifiedIisUpdate $r
    Assert-Result (Get-Decision $r).IIS.PatchState PATCHED 'role and W3C require Windows update checks even when W3SVC is absent'
    Assert-Result (Get-Decision $r).ExitCode 2 'role conflict prevents pass'
    $r.W3CEnabled=$false
    Assert-Result (Get-IisScope $r) UNKNOWN 'parent alone cannot confirm Web Server installation'
    $r.WebServerFeatureInstalled=$true
    Assert-Result (Get-IisScope $r) APPLICABLE 'confirmed IIS-WebServer with logging off still needs update checks'
    $r.WebServerFeatureInstalled=$null
    $r.WebRoleInstalled=$null
    Assert-Result (Get-Decision $r).ExitCode 2 'unknown role prevents pass'
    $r.WebRoleInstalled=$false
    $r.Counts.Process=1
    Assert-Result (Get-Decision $r).ExitCode 2 'live signals still require review'
    $r.Counts.Incident=1
    Assert-Result (Get-Decision $r).ExitCode 5 'incident takes precedence even on a patched host'
    $r.Counts.Incident=0; $r.Counts.Process=0
    $r.Restart='PENDING'
    Assert-Result (Get-Decision $r).ExitCode 2 'pending restart cannot pass'
    $r.Restart='VERIFIED'; $r.Elevated=$false; $r.WebServiceInstalled=$null
    Assert-Result ((Get-Decision $r).Advice -match '管理员') $true 'show privilege guidance'
    $r.Elevated=$true
    Assert-Result (Get-Decision $r).ExitCode 2 'unknown service cannot pass'
    $r.WebServiceInstalled=$false
    Add-Gap DLL 'System.Web.dll 读取失败'
    Assert-Result (Get-Decision $r).ExitCode 2 'critical evidence gaps block approval'
}
$r.Counts.Inventory=7
Assert-Result (Get-Decision $r).ExitCode 0 'inventory plus CBS/WU cannot trigger a restart or investigation'
Assert-Result ((Get-Decision $r).Advice -match '保全|安排整机重启') $false 'no evidence preservation prompt for inventory'
$r.Counts.Request=1
$decision=Get-Decision $r
Assert-Result $decision.PatchState PATCHED 'an independent request does not reopen a verified patch'
Assert-Result $decision.ExitCode 2 'a request still needs review'
Assert-Result ($decision.Advice -match '重启已核实.*保全') $true 'separate reboot and investigation advice'
Assert-Result ($decision.Advice -match '安排整机重启') $false 'no second reboot recommended'
$r.Counts.Request=0; $r.Counts.Inventory=0
$r.Elevated=$false
Assert-Result (Get-Decision $r).ExitCode 2 'no admin'
$r.Elevated=$true
Add-Gap IISLog 'incomplete'
Assert-Result (Get-Decision $r).ExitCode 2 'insufficient logs'
Assert-Result (Get-Decision $r).PatchState PATCHED 'separate patch and investigation'
$r.Gaps.Clear()
$r.Restart='PENDING'
Assert-Result (Get-Decision $r).ExitCode 4 'pending reboot'
Assert-Result (Get-Decision $r).PatchState PATCHED_PENDING_RESTART 'confirmed post-boot update produces specific patch status'
$r.Counts.Inventory=11; $r.Counts.File=2
$decision=Get-Decision $r
Assert-Result ($decision.Advice -match '另有 2 条') $true 'only findings included in the follow-up count'
Assert-Result ((Get-CheckEnglish $decision.Advice) -match 'after the last boot.*findings \(2\)') $true 'paired advice fully translated'
$r.Counts.Inventory=0; $r.Counts.File=0
$r.Updates[0].Found=$false
Assert-Result (Get-Decision $r).PatchState UNKNOWN 'pending flag cannot prove update installation'
$r.Updates[0].Found=$true
$r.Restart='VERIFIED'
$r.Baseline=Get-Baseline 14393 3 '4.8' $true
Assert-Result (Get-Decision $r).PatchState UNKNOWN 'KB for another product is insufficient'
$r.Baseline=$base
$start=$installDay.AddHours(14).ToUniversalTime()
$workerGuid='{92216abd-0e16-405f-a829-977e181d9934}'
$ev=[pscustomobject]@{At=$start.AddSeconds(-1);LoadedUtc=$start.AddSeconds(-1);Path='path';Version='4.8.4812.0';Record=111;ProcessId=123;Guid=$workerGuid}
$row=Get-WorkerRow 123 $start 'path' '4.8.4813.0' @($ev)
Assert-Result $row.State UNKNOWN 'old event before PID start is irrelevant'
$ev.At=$start.AddSeconds(1)
Assert-Result (Get-WorkerRow 123 $start 'path' '4.8.4813.0' @($ev)).State UNKNOWN 'late write cannot transfer a load to a reused PID'
$ev.LoadedUtc=$ev.At
$fixedLoad=[pscustomobject]@{At=$start.AddSeconds(2);LoadedUtc=$start.AddSeconds(2);Path='path';Version='4.8.4813.0';Record=112;ProcessId=123;Guid=$workerGuid}
Assert-Result (Get-WorkerRow 123 $start 'path' '4.8.4813.0' @($ev,$fixedLoad)).State UNKNOWN 'mixed versions for one module are inconclusive'
$r.Workers.Add($row)
Assert-Result (Get-Decision $r).PatchState PATCHED 'missing load records do not invalidate verified updates and reboot'
Assert-Result (Get-Decision $r).RuntimeState UNKNOWN 'missing worker version stays unverified'
Assert-Result (Get-Decision $r).ExitCode 2 'missing load records still require investigation'
Assert-Result ((Get-Decision $r).Advice -match '重启顺序已核实.*加载版本') $true 'specific worker review when reboot already verified'
$r.Workers.Clear()
$r.Workers.Add((Get-WorkerRow 123 $start 'path' '4.8.4813.0' @($ev)))
Assert-Result (Get-Decision $r).PatchState PATCHED_STALE_WORKER 'old worker after a verified reboot is a separate issue'
Assert-Result (Get-Decision $r).ExitCode 4 'disk current, stale runtime'
Assert-Result ((Get-Decision $r).Advice -match '重启') $false 'a stale worker alone does not recommend another reboot'
$r.Workers.Clear()
$r.Disk.Add((Get-VersionResult '4.8.4811.0' $base))
Assert-Result (Get-Decision $r).ExitCode 1 'one outdated copy wins'
$r.W3SVC='Stopped'
Assert-Result (Get-Decision $r).ExitCode 1 'stopped service is still installed'
$r.WebServiceInstalled=$false; $r.W3SVC='未安装'; $r.IISInstalled=$false
Assert-Result (Get-Decision $r).Risk '警告' 'old component without IIS web service'
Assert-Result (Get-Decision $r).ExitCode 6 'warning exit code'
Assert-Result (Get-Decision $r).PatchState VULNERABLE_UNPATCHED 'component state remains visible'
$r.IISInstalled=$true
Assert-Result (Get-Decision $r).Risk '警告' 'management components alone are insufficient'
$r.WebServiceInstalled=$null
Assert-Result (Get-Decision $r).ExitCode 2 'unknown service evidence cannot prove absence or exposure'
$r.WebServiceInstalled=$false
& (Join-Path $PSScriptRoot 'nemes-process.ps1')
$traces=@{}; $loads=@{}; $processHits=@{}
$workerGuid='{92216abd-0e16-405f-a829-977e181d9934}'
foreach ($n in 1,2,3) {
    Read-AuditEvent 1 $start.AddSeconds($n) @{ParentImage='C:\w3wp.exe';Image='C:\vbc.exe';ParentProcessGuid=$workerGuid;ProcessId=$n} $n Sysmon1
}
Read-AuditEvent 7 $start.AddSeconds(4) @{Image='C:\w3wp.exe';ImageLoaded='C:\App_Web_default.aspx.test.dll';ProcessGuid=$workerGuid} 4 Sysmon7
Read-AuditEvent 1 $start.AddSeconds(5) @{ParentImage='C:\w3wp.exe';Image='C:\Temp\fixture.exe';ParentProcessGuid='{92216abd-0e16-405f-a829-977e181d9935}';ProcessId=55} 5 Sysmon1
Read-AuditEvent 1 $start.AddSeconds(95) @{ParentImage='C:\w3wp.exe';Image='C:\Temp\fixture.exe';ParentProcessGuid=$workerGuid;ProcessId=95} 95 Sysmon1
Find-Correlations
Assert-Result $r.Counts.Incident 0 'distinct workers and time windows'
Read-AuditEvent 1 $start.AddSeconds(6) @{ParentImage='C:\w3wp.exe';Image='C:\Temp\fixture.exe';ParentProcessGuid=$workerGuid;ProcessId=66} 6 Sysmon1
Find-Correlations
Assert-Result (Get-Decision $r).ExitCode 5 'incident overrides unpatched'
Assert-Result (Get-Decision $r).Risk '紧急' 'current absence of IIS does not dismiss incident evidence'
Assert-Result (Get-Decision $r).PatchState VULNERABLE_UNPATCHED 'keep patch severity'
$loadStamp=$start.AddSeconds(6).ToString('yyyy-MM-dd HH:mm:ss.fff',[cultureinfo]::InvariantCulture)
Read-AuditEvent 7 $start.AddSeconds(7) @{Image='C:\w3wp.exe';ImageLoaded='C:\System.Web.ni.dll';ProcessId='50';ProcessGuid=$workerGuid;UtcTime=$loadStamp;FileVersion='4.8.4813.0 built'} 7 Sysmon7
Assert-Result (Get-WorkerRow 50 $start 'C:\System.Web.ni.dll' '4.8.4813.0' $loads['50']).State FIXED 'Sysmon version'
& {
    $r=New-Check
    $r.Baseline=Get-Baseline 17763 3 '4.8' $false
    $r.BootUtc=$start.AddMinutes(-1).ToString('o')
    $path='C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
    $oldPath='C:\Windows\assembly\NativeImages_v2.0.50727_64\System.Web\hash\System.Web.ni.dll'
    function Test-WorkerLoad($stamp,$module=$path,$version='4.8.4813.0',$disk='4.8.4813.0',$guid=$workerGuid,$number=31) {
        $loads=@{}; $processHits=@{}
        $payload=@{Image='C:\w3wp.exe';ImageLoaded=$module;ProcessId='51';ProcessGuid=$guid;UtcTime=$stamp;FileVersion=$version}
        Read-AuditEvent 7 $start.AddSeconds(7) $payload $number Sysmon7
        (Get-WorkerRow 51 $start $module $disk $loads['51']).State
    }
    Assert-Result (Test-WorkerLoad $loadStamp) FIXED 'real load preceding log write'
    Assert-Result (Test-WorkerLoad $null) UNKNOWN 'missing Sysmon UtcTime'
    Assert-Result (Test-WorkerLoad 'bad timestamp') UNKNOWN 'malformed Sysmon UtcTime'
    Assert-Result (Test-WorkerLoad $start.AddSeconds(9).ToString('o')) UNKNOWN 'load cannot follow record write'
    Assert-Result (Test-WorkerLoad $start.AddSeconds(-2).ToString('o') -version '4.8.4812.0') UNKNOWN 'stale load from previous PID'
    Assert-Result (Test-WorkerLoad $loadStamp -guid '-') UNKNOWN 'unidentified load'
    Assert-Result (Test-WorkerLoad $loadStamp -number 0) UNKNOWN 'missing load record ID'
    Assert-Result (Test-WorkerLoad $loadStamp -version '2.0.50727.9077') UNKNOWN 'CLR2 load in CLR4 module'
    Assert-Result (Test-WorkerLoad $loadStamp $oldPath '2.0.50727.9077' '2.0.50727.9077') UNKNOWN 'CLR2 activation unconfirmed'
    $r.Net35=$true
    Assert-Result (Test-WorkerLoad $loadStamp $oldPath '2.0.50727.9077' '2.0.50727.9077') FIXED 'confirmed CLR2 branch'
    Assert-Result (Test-WorkerLoad $loadStamp $path '2.0.50727.9077' '2.0.50727.9077') UNKNOWN 'CLR4 path with CLR2 file and load'
    Assert-Result (Get-WorkerRow 124 $start 'path' '4.8.4813.0' @($fixedLoad)).State UNKNOWN 'other worker PID'
    $other=$fixedLoad.PSObject.Copy()
    $other.Record=113; $other.Guid='{92216abd-0e16-405f-a829-977e181d9935}'
    $processHits=@{}
    Assert-Result (Get-WorkerRow 123 $start 'path' '4.8.4813.0' @($other,$fixedLoad)).State UNKNOWN 'conflicting process GUIDs'
    $processHits["Worker:$workerGuid"]=0
    Assert-Result (Get-WorkerRow 123 $start 'path' '4.8.4813.0' @($fixedLoad)).State UNKNOWN 'one GUID reported for conflicting PIDs'
    function Get-CimInstance($ClassName,$Property,$OperationTimeoutSec,$ErrorAction) {
        [pscustomobject]@{Name='w3wp.exe';ProcessId=123;ParentProcessId=5;CreationDate=$start}
    }
    function Get-Process($Id,$ErrorAction) {
        [pscustomobject]@{ProcessName='w3wp';StartTime=$observed;Modules=@([pscustomobject]@{ModuleName='System.Web.dll';FileName='path'})}
    }
    function Get-DllVersion($Path) { '4.8.4813.0' }
    $loads=@{'123'=@($fixedLoad)}
    $processHits=@{}
    $observed=$start.AddTicks(7)
    Get-LiveProcesses
    Assert-Result $r.Workers[0].State FIXED 'CIM timestamps truncate fractional microseconds'
    $observed=$start.AddSeconds(1)
    Get-LiveProcesses
    Assert-Result $r.Workers[1].State UNKNOWN 'PID changed owners between process enumeration and module inspection'

    $r=New-Check
    $r.IISInstalled=$r.WebRoleInstalled=$r.WebServiceInstalled=$r.Elevated=$true
    $r.FrameworkInstalled=$r.Net4Installed=$false; $r.Net35Known=$true
    $r.Restart='NOT_APPLICABLE'
    function Get-Process($Id,$ErrorAction) {
        [pscustomobject]@{ProcessName='w3wp';StartTime=$start;Modules=@([pscustomobject]@{ModuleName='iiscore.dll'})}
    }
    Get-LiveProcesses
    Assert-Result $r.Workers[0].State NOT_APPLICABLE 'native IIS worker has no applicable .NET module'
    Assert-Result $r.Gaps.Count 0 'native worker without .NET does not need a module version'
    function Get-Process($Id,$ErrorAction) { throw 'access denied' }
    Get-LiveProcesses
    Assert-Result $r.Workers[1].State UNKNOWN 'worker access failure must not imply no module'
    Assert-Result ($r.Gaps.Keys -like 'Worker | *').Count 1 'worker access failure is preserved'
}
Assert-Result (Get-RequestSignal '/images/site.png') $null 'benign path'
Assert-Result (Get-RequestSignal '/(S(example))/page.aspx') $null 'plain session token'
Assert-Result (Get-RequestSignal '/search?q=%22Sample%22%0Atext') $null 'quoted multiline search'
Assert-Result (Get-RequestSignal '/docs?term=shared+sub+new') $null 'isolated terms in query'
Assert-Result (Get-RequestSignal '/search?q=/winsxs/../example') $null 'query text is not the URL path'
Assert-Result (Get-ScriptSignal 'normal page with Request.Form') $null 'one indicator only'
Assert-Result (Get-ScriptSignal 'System.Web.UI.Page Request.QueryString' '.aspx') $null 'namespace is not process execution'
Assert-Result (Get-ScriptSignal 'Request.Form Eval("Title") Server.Execute("other.aspx")' '.aspx') $null 'data binding and page dispatch'
Assert-Result (Get-ScriptSignal 'System.Text.Encoding.UTF8 Convert.FromBase64String("text")' '.cshtml') $null 'ordinary decoding'
Assert-Result (Get-ScriptSignal 'Request.Form and Process.Start documentation' '.aspx') $null 'method reference without call'
Assert-Result (Get-ScriptSignal ('Request.Form'+(' '*500)+'Process.Start(') '.aspx') $null 'unrelated distant matches'

& {
    $r=New-Check; $processHits=@{}; $traces=@{}
    $at=[datetime]::UtcNow
    $event=@{ParentImage='C:\Windows\System32\inetsrv\w3wp.exe';Image='C:\Tools\msbuild.exe';ParentProcessGuid=$workerGuid;ProcessId='50'}
    Read-AuditEvent 1 $at $event 1 Sysmon1
    Read-AuditEvent 4688 $at @{ParentProcessName=$event.ParentImage;NewProcessName=$event.Image;NewProcessId='0x32'} 2 Security4688
    Assert-Result $r.Counts.Inventory 1 'duplicate observations do not inflate inventory'
    Assert-Result $r.Counts.Process 0 'name alone is not a process alert'
    $event.Image='C:\Windows\System32\cmd.exe'; $event.ProcessId='75'
    $event.CommandLine='normal-task redaction-marker'
    Read-AuditEvent 1 $at $event 3 Sysmon1
    Assert-Result $r.Counts.Process 0 'child shell alone is not a confirmed alert'
    $event.Image='C:\Windows\Temp\fixture.exe';$event.ProcessId='80'
    Read-AuditEvent 1 $at $event 4 Sysmon1
    Read-AuditEvent 4688 $at.AddSeconds(1) @{ParentProcessName=$event.ParentImage;NewProcessName=$event.Image;NewProcessId='0x50'} 5 Security4688
    Assert-Result $r.Counts.Process 1 'suspicious path and w3wp parent count once'
    Read-AuditEvent 1 $at.AddMinutes(2) $event 6 Sysmon1
    Assert-Result $r.Counts.Process 2 'same PID at a later time is distinct'
    Assert-Result (($r.Findings | ConvertTo-Json) -match 'redaction-marker') $false 'never export command lines'
    Read-AuditEvent 4702 $at @{} 7 Account
    Read-AuditEvent 4732 $at @{TargetSid='S-1-5-32-545'} 8 Account
    Assert-Result $r.Counts.Persistence 0 'ordinary task change is inventory'
    Assert-Result $r.Counts.Account 0 'normal group change is inventory'
    Read-AuditEvent 4732 $at @{TargetSid='S-1-5-32-544'} 9 Account
    Read-AuditEvent 1102 $at @{} 10 Account
    Assert-Result $r.Counts.Account 1 'administrator group membership requires review'
    Assert-Result $r.Counts.Persistence 1 'audit log clearing still requires review'
}
& {
    function Get-Service($Name,$ErrorAction) { @{Status='Running';StartType='Automatic'} }
    $r=New-Check; $r.DefenderService=Get-DefenderServiceState
    function Read-DefenderRegistry { @{ExclusionPath=@('D:\Vendor\cache')} }
    function Get-ScheduledTask($ErrorAction) {
        [pscustomobject]@{TaskName='Updater'; Actions=@(@{Execute='D:\Vendor\update.exe'; Arguments='https://example.invalid/version'})}
    }
    Get-OtherEvidence
    Assert-Result $r.Counts.Defender 0 'ordinary vendor exclusion is not an alert'
    Assert-Result $r.Counts.Inventory 1 'vendor exclusion remains visible'
    Assert-Result $r.Counts.Persistence 0 'an updater URL alone is not suspicious'
    function Read-DefenderRegistry { @{ExclusionProcess=@('C:\Windows\System32\inetsrv\w3wp.exe')} }
    function Get-ScheduledTask($ErrorAction) {
        [pscustomobject]@{TaskName='Review'; Actions=@(@{Execute='C:\Windows\Temp\fixture.exe'})}
    }
    Get-OtherEvidence
    Assert-Result $r.Counts.Defender 1 'worker exclusion still reviewed'
    Assert-Result $r.Counts.Persistence 1 'task executing a temporary file still reviewed'
    Assert-Result $r.DefenderLive READ 'read visible Defender configuration while running'
    Assert-Result (($r | ConvertTo-Json -Depth 6) -match 'Vendor\\+cache|inetsrv\\+w3wp') $false 'exclusion paths not exported'
}
& {
    $calls=@{Service=0; Registry=0; Tasks=0}
    function Get-Service($Name,$ErrorAction) {
        $calls.Service++
        if ($Name -ne 'WinDefend') { throw 'unexpected service' }
        if ($state -eq 'absent') { return }
        if ($state -eq 'unreadable') { throw 'access denied' }
        if ($state -eq 'Disabled') { return @{Status='Running';StartType='Disabled'} }
        if ($state -eq 'unknownMode') { return @{Status='Running'} }
        return @{Status=$state;StartType='Manual'}
    }
    function Get-ScheduledTask($ErrorAction) { $calls.Tasks++ }
    function Read-DefenderRegistry { $calls.Registry++; throw 'access denied' }
    foreach ($case in @(
        @('absent','ABSENT'), @('Stopped','STOPPED'), @('Disabled','STOPPED'),
        @('Paused','STOPPED'), @('StartPending','STOPPED'), @('StopPending','STOPPED'),
        @('unreadable','UNKNOWN'), @('unexpected','UNKNOWN'), @('unknownMode','UNKNOWN')
    )) {
        $state=$case[0]
        $r=New-Check; $r.DefenderService=Get-DefenderServiceState
        $state='Running'
        $calls.Service=0; $calls.Tasks=0
        Get-OtherEvidence
        Assert-Result $r.DefenderService $case[1] "initial state retained for $($case[0])"
        Assert-Result $r.DefenderLive SKIPPED 'skip Defender configuration'
        Assert-Result $calls.Service 0 'no second check for an initially inactive or unknown service'
        Assert-Result $calls.Registry 0 'inactive and unknown services never trigger a configuration read'
        Assert-Result $calls.Tasks 1 'scheduled task checks are independent'
        Assert-Result $r.Counts.Defender 0 'service state never creates a suspicious finding'
        Assert-Result $r.Gaps.Count ([int]($case[1] -eq 'UNKNOWN')) 'only indeterminate service state needs verification'
    }
    $r=New-Check; $r.DefenderService='RUNNING'; $state='Stopped'
    Get-DefenderEvidence
    Assert-Result $r.DefenderService STOPPED 'service stopped during scan'
    Assert-Result $r.DefenderLive SKIPPED 'configuration skipped after service stopped'
    Assert-Result $calls.Registry 0 'confirm running state immediately before reading'
    $r=New-Check; $r.DefenderService='RUNNING'; $state='Running'
    Get-DefenderEvidence
    Assert-Result $calls.Registry 1 'read only when both checks show running'
    Assert-Result $r.DefenderLive UNAVAILABLE 'access denied is not an empty exclusion list'
    Assert-Result $r.DefenderExclusions $null 'no misleading zero counts on failure'
    Assert-Result $r.Gaps.Count 1 'unreadable configuration is a gap'
    Assert-Result $r.Counts.Defender 0 'access denied is not an intrusion indicator'
}
& {
    # Exercise the real registry traversal using read-only fixtures, including
    # policy hiding, disabled local merge and case-insensitive deduplication.
    # 只读模拟注册表，核对策略隐藏、禁止本地合并和不区分大小写的去重。
    function New-RegistryFixture($Children,$Values) {
        $node=[pscustomobject]@{Children=$Children; Values=$Values}
        $node | Add-Member ScriptMethod OpenSubKey {
            param($path,$writable)
            if ($writable -ne $false) { throw 'A writable key was requested' }
            $this.Children[$path]
        }
        $node | Add-Member ScriptMethod GetValue {
            param($name,$fallback)
            if ($this.Values.ContainsKey($name)) { return $this.Values[$name] }
            return $fallback
        }
        $node | Add-Member ScriptMethod GetValueNames { $this.Values.Keys }
        $node | Add-Member ScriptMethod Dispose {}
        return $node
    }
    $local=New-RegistryFixture @{
        'Exclusions\Paths'=(New-RegistryFixture @{} @{'D:\private'=0; 'D:\local'=0; ''=0})
    } @{}
    $policy=New-RegistryFixture @{
        'Exclusions\Paths'=(New-RegistryFixture @{} @{'d:\PRIVATE'=0})
        'Exclusions\Extensions'=(New-RegistryFixture @{} @{'log'=0})
    } @{}
    $baseKey=New-RegistryFixture @{
        'SOFTWARE\Microsoft\Windows Defender'=$local
        'SOFTWARE\Policies\Microsoft\Windows Defender'=$policy
    } @{}
    $visible=Get-DefenderRegistryExclusions $baseKey
    Assert-Result $visible.ExclusionPath.Count 2 'deduplicate local and policy exclusions'
    Assert-Result $visible.ExclusionExtension.Count 1 'policy exclusions read'
    Assert-Result $visible.ExclusionProcess.Count 0 'optional category may be empty'
    $policy.Values.DisableLocalAdminMerge=1
    Assert-Result (Get-DefenderRegistryExclusions $baseKey).ExclusionPath.Count 1 'local merge disabled'
    $policy.Values.HideExclusionsFromLocalAdmins=1
    Assert-Result (Get-DefenderRegistryExclusions $baseKey) $null 'hidden policy remains hidden'
}
& {
    $r=New-Check; $r.IISInstalled=$false; $r.WebServiceInstalled=$false
    $processHits=@{}; $loads=@{}; $at=[datetime]::UtcNow
    function Get-CimInstance($ClassName,$Property,$Filter,$OperationTimeoutSec,$ErrorAction) {
        if ($Filter) { return [pscustomobject]@{CreationDate=$at;CommandLine='normal-task'} }
        [pscustomobject]@{ Name='w3wp.exe';ProcessId=100;CreationDate=$at.AddMinutes(-5) }
        [pscustomobject]@{ Name='msbuild.exe';ProcessId=101;ParentProcessId=100;CreationDate=$at }
        [pscustomobject]@{ Name='example.exe';ExecutablePath='C:\Windows\Temp\example.exe';ProcessId=102;ParentProcessId=100;CreationDate=$at }
        [pscustomobject]@{ Name='old.exe';ExecutablePath='C:\Windows\Temp\old.exe';ProcessId=103;ParentProcessId=100;CreationDate=$at.AddHours(-2) }
    }
    function Get-Process($Id,$ErrorAction) { throw 'process exited' }
    Get-LiveProcesses
    Assert-Result $r.Counts.Process 1 'live children are checked against parent start time'
    Assert-Result $r.Counts.Inventory 1 'live tool name is not an alert'
    Assert-Result $r.WebServiceInstalled $null 'live worker contradicts missing service'
    Assert-Result $r.IISInstalled $null 'worker name alone cannot prove IIS installation'
}

$dir=[IO.Path]::Combine([IO.Path]::GetTempPath(),"nemesiis-$([guid]::NewGuid().ToString('N'))")
[void][IO.Directory]::CreateDirectory($dir)
try {
    & {
        # 模拟从其他工作目录运行分发到现场的单文件，报告必须和脚本放在同一父目录下。
        $isolated=Join-Path $dir 'scripts'
        [void][IO.Directory]::CreateDirectory($isolated)
        $copy=Join-Path $isolated 'check-nemesiis.ps1'
        [IO.File]::Copy($checkPath,$copy)
        . $copy
        function Resolve-LocalPath([string]$Path,[switch]$AllowMissing) {
            if ([IO.Path]::GetDirectoryName($Path) -ne $isolated) { throw "unexpected output path $Path" }
            return $Path
        }
        $r=New-Check; $r.WebServiceInstalled=$false; $r.IISInstalled=$false; $r.W3SVC='未安装'
        $r.Disk.Add((Get-VersionResult '4.8.4810.0' $base))
        $r.Decision=Get-Decision $r; $r.Summary=New-Summary $r
        $first=Write-ReportFiles $r
        $second=Write-ReportFiles $r
        Assert-Result ($first -ne $second) $true 'each scan has a new subdirectory'
        Assert-Result ([IO.Path]::GetDirectoryName($first)) $isolated 'default parent is the script directory'
        Assert-Result ([IO.Path]::GetFileName($first) -like 'NemesIIS-*-*-*') $true 'timestamped report folder'
        Assert-Result ([IO.Directory]::GetFiles($isolated).Count) 1 'no reports next to the script itself'
        foreach ($folder in $first,$second) {
            Assert-Result (((Get-ChildItem $folder -File).Name | Sort-Object) -join ',') 'report.html,result.json,summary.csv' 'three report files per folder'
            Assert-Result (Import-Csv (Join-Path $folder 'summary.csv')).等级 '警告' 'warning in CSV'
            Assert-Result ([IO.File]::ReadAllText((Join-Path $folder 'report.html')).Contains('漏洞修复未完成')) $true 'unpatched component is a remediation failure in HTML'
        }
    }
    & {
        $r=New-Check; $r.Elevated=$true
        $webDirs=@{}; $logDirs=@{}
        $xmlPath=Join-Path $dir 'iis.config'
        [IO.File]::WriteAllText($xmlPath,'<configuration><system.applicationHost><sites><site id="3" name="NoLogging"><logFile enabled="false"/></site></sites></system.applicationHost></configuration>')
        function Read-Registry($Key) {}
        function Test-Path($LiteralPath) {
            if ($LiteralPath -like 'HKLM:*') { return $false }
            return [IO.File]::Exists($LiteralPath)
        }
        function Resolve-LocalPath([string]$Path,[switch]$AllowMissing) {
            if ($Path -like '*applicationHost.config' -or $Path -eq $xmlPath) { return $xmlPath }
            return (Join-Path $dir 'no-redirection')
        }
        function Get-Service($Name,$ErrorAction) { [pscustomobject]@{Status='Stopped'} }
        function Get-CimInstance($ClassName,$Filter,$OperationTimeoutSec,$ErrorAction) {}
        Get-IisEvidence
        Assert-Result $r.IISInstalled $true 'W3SVC detects IIS even without InetStp'
        Assert-Result $r.WebServiceInstalled $true 'stopped service counts as installed'
        Assert-Result $r.W3SVC 'Stopped' 'stopped service preserved'
        Assert-Result $r.Sites[0].Name 'NoLogging' 'no W3C does not hide site'
        Assert-Result $r.W3CLogging '已关闭' 'disabled logging is independent'
        Assert-Result ($r.Gaps.Keys -like 'IISLog | *').Count 1 'logging gap only'
        & {
            # Record selected directories without checking the file system.
            # 仅记录选择的日志目录，不访问真实站点。
            $xmlPath=Join-Path $dir 'logging.config'
            function Get-QfeInventory {}
            function Get-CbsInventory($Inventory) {}
            function Get-WinEvent($FilterHashtable,$MaxEvents,$ErrorAction) {}
            foreach ($sample in (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'nemes-w3c.json') -Encoding UTF8 -Raw | ConvertFrom-Json)) {
                $r=New-Check; $r.Elevated=$true; $logDirs=@{}
                [IO.File]::WriteAllText($xmlPath,"<configuration><system.applicationHost>$($sample.xml)</system.applicationHost></configuration>")
                Get-IisEvidence
                Assert-Result $r.W3CState $sample.state "W3C configuration $($sample.xml)"
                Assert-Result $r.W3CEnabled $sample.enabled 'effective W3C setting'
                Assert-Result $r.Sites.Count $sample.sites.Count 'W3C per-site inventory'
                for ($i=0;$i -lt $sample.sites.Count;$i++) {
                    Assert-Result $r.Sites[$i].W3CEnabled $sample.sites[$i] "W3C site $i"
                }
                Assert-Result ((Get-CheckEnglish $r.W3CLogging) -match '[A-Za-z]') $true 'English W3C status'
                Assert-Result $logDirs.Count 0 'no log directory available'
                Assert-Result $r.Logs.Count 0 'no log files available'
                $r.Build=17763; $r.ProductType=3; $r.UBR=9000; $r.FrameworkInstalled=$false
                Get-UpdateEvidence
                $decision=Get-Decision $r
                Assert-Result $decision.IIS.PatchState VULNERABLE_UNPATCHED 'missing Windows update on stopped web service without logs'
                Assert-Result $decision.IIS.ApplicableKBs KB5143582 'Windows baseline independent of log presence'
                Assert-Result ($decision.Plan.MissingKBs -match 'KB5143582') $true 'missing Windows update included in plan'
            }
            function Add-Root($Map,$Path,$Area) { $Map[$Path]=$Area }
            foreach ($case in @(
                @('0','2','File','W3C','1 / 1 个站点配置 W3C',1),
                @('Site','W3C','1','W3C','1 / 1 个站点配置 W3C',1),
                @('0','2','ETW','W3C 仅输出到 ETW','W3C 仅输出到 ETW',0),
                @('Site','W3C','2','W3C 仅输出到 ETW','W3C 仅输出到 ETW',0),
                @('0','2','3','W3C (File + ETW)','1 / 1 个站点配置 W3C',1),
                @('Site','W3C','ETW, File','W3C (File + ETW)','1 / 1 个站点配置 W3C',1),
                @('0','2','0','无法确认 W3C 日志输出目标','无法确认 W3C 日志输出目标',0),
                @('0','1','File','NCSA','非 W3C 格式',0),
                @('1','2','File','CentralBinary','集中模式 CentralBinary',0),
                @('2','2','File','CentralW3C','集中模式 CentralW3C',0)
            )) {
                $r=New-Check; $r.Elevated=$true; $logDirs=@{}
                $config='<configuration><system.applicationHost><log centralLogFileMode="{0}"/><sites><siteDefaults><logFile logFormat="{1}" logTargetW3C="{2}"/></siteDefaults><site id="6"/></sites></system.applicationHost></configuration>' -f $case[0],$case[1],$case[2]
                [IO.File]::WriteAllText($xmlPath,$config)
                Get-IisEvidence
                Assert-Result $r.Sites[0].LogFormat $case[3] 'site format and target'
                Assert-Result $r.W3CLogging $case[4] 'file logging summary'
                Assert-Result $logDirs.Count $case[5] 'only W3C file targets enter the scanner'
                Assert-Result ($r.Gaps.Keys -like 'IISLog | *').Count (1-$case[5]) 'non-file targets flag a gap'
                Assert-Result $r.WebServiceInstalled $true 'log settings never change W3SVC presence'
            }
            $r=New-Check; $r.Elevated=$true; $logDirs=@{}
            [IO.File]::WriteAllText($xmlPath,'<configuration><system.applicationHost><sites><siteDefaults><logFile directory="D:\logs" logTargetW3C="ETW"/></siteDefaults><site id="1"/><site id="2"><logFile logTargetW3C="File,ETW"/></site></sites></system.applicationHost></configuration>')
            Get-IisEvidence
            Assert-Result $r.W3CLogging '2 / 2 个站点配置 W3C' 'ETW-only site counts as enabled without a file target'
            Assert-Result ($logDirs.Keys -join ',') 'D:\logs\W3SVC2' 'site override preserves inherited directory'
        }
        $r=New-Check; $r.Elevated=$true
        function Get-Service($Name,$ErrorAction) {}
        function Read-Registry($Key) { if ($Key -like '*InetStp') { @{MajorVersion=10;MinorVersion=0} } }
        Get-IisEvidence
        Assert-Result $r.IIS '10.0' 'IIS version without W3SVC'
        Assert-Result $r.WebServiceInstalled $false 'absent web service'
        Assert-Result $r.Sites.Count 1 'still parse local config without service'
        $r=New-Check; $r.Elevated=$true
        function Read-Registry($Key) {}
        function Get-CimInstance($ClassName,$Filter,$OperationTimeoutSec,$ErrorAction) { @{Name='IIS-WebServerRole';InstallState=1} }
        Get-IisEvidence
        Assert-Result $r.IISInstalled $true 'role evidence alone detects installed IIS components'
        Assert-Result $r.WebServiceInstalled $false 'role does not indicate running service'
        Assert-Result $r.WebRoleInstalled $true 'installed role is separate evidence'
        function Get-CimInstance($ClassName,$Filter,$OperationTimeoutSec,$ErrorAction) {
            @{Name='IIS-WebServerRole';InstallState=1}
            @{Name='IIS-WebServer';InstallState=2}
        }
        $r=New-Check; $r.Elevated=$true
        Get-IisInstallation
        Assert-Result $r.WebRoleInstalled $false 'disabled server with management features'
        Assert-Result $r.WebServerFeatureInstalled $false 'explicitly disabled Web Server feature'
        Assert-Result $r.IISInstalled $true 'management feature preserved'

        $r=New-Check; $r.Elevated=$true
        function Get-CimInstance($ClassName,$Filter,$OperationTimeoutSec,$ErrorAction) {}
        Get-IisEvidence
        Assert-Result $r.IISInstalled $null 'configuration remnant alone is inconclusive'
        Assert-Result (Get-IisScope $r) UNKNOWN 'residual configuration is not an installed web service'
        $xmlPath=Join-Path $dir 'absent.config'
        $r=New-Check; $r.Elevated=$true
        Get-IisEvidence
        Assert-Result $r.IISInstalled $false 'absent IIS'
        Assert-Result $r.W3CState NOT_APPLICABLE 'W3C config not applicable on host without IIS'
        Assert-Result $r.WebRoleInstalled $false 'absent web role'
        Assert-Result $r.WebServiceInstalled $false 'absence checked with service and registry'
        $r=New-Check
        Get-IisEvidence
        Assert-Result $r.WebServiceInstalled $null 'non-admin cannot confirm absence'
        $r=New-Check; $r.Elevated=$true
        function Get-Service($Name,$ErrorAction) { throw 'access denied' }
        Get-IisEvidence
        Assert-Result $r.WebServiceInstalled $null 'failed service lookup is not absence'
        Assert-Result $r.IISInstalled $null 'access denied is not absence'
    }
    & {
        function Resolve-LocalPath([string]$Path,[switch]$AllowMissing) { return $Path }
        $r=New-Check; $since=[datetime]::UtcNow.AddHours(-1); $budget=@{Bytes=1MB}
        $MaxFindings=10
        foreach ($name in 'updater.exe','setup.dll','deploy.ps1','maintenance.cmd','backup.bat','dump.dmp','App_Web_normal.dll','report.aspx','library.js','old.zip','release.exe') {
            $path=Join-Path $dir $name
            [IO.File]::WriteAllText($path,'Test fixture. System.Web.UI.Page Request.QueryString')
            Get-FileEvidence (Get-Item -LiteralPath $path) Temp $budget
        }
        Assert-Result $r.Counts.Inventory 11 'routine recent files are inventory only'
        Assert-Result $r.InventoryOmitted 1 'truncated inventory is counted separately'
        Assert-Result $r.Gaps.Count 0 'inventory display cap is not an audit gap'
        Assert-Result $r.Counts.WebShell 0 'normal page is not a WebShell'
        Assert-Result $r.Counts.File 0 'extension alone is not an alert'
        $path=Join-Path $dir 'test.pdf.exe'
        [IO.File]::WriteAllText($path,'inert text')
        Get-FileEvidence (Get-Item -LiteralPath $path) Public $budget
        Assert-Result $r.Counts.File 1 'misleading double suffix is still reviewed'
        Assert-Result $r.InventoryOmitted 2 'risk evidence takes precedence over inventory'
        Assert-Result @($r.Findings | Where-Object Kind -eq File).Count 1 'risk evidence retained'
        Assert-Result $r.Gaps.Count 0 'overwriting ordinary inventory creates no gap'
    }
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
            '13:00:00 2026-12-14 400 /test%22 private=redactme&note=shared%2520sub%2520new',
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
        [IO.File]::WriteAllText($err,'2026-12-12 01:02:03 192.0.2.1 1000 192.0.2.2 443 HTTP/1.1 GET /check%22%0Atext 400 1 test -')
        $row.Type='HTTPERR'
        Read-RequestLog (Get-Item $err) $row @{Bytes=4MB} @{}
        Assert-Result $r.Counts.Request 2 'HTTPERR final unterminated line'
        [IO.File]::WriteAllText($err,'2026-12-12 01:02:03 192.0.2.1 1000 192.0.2.2 443 GET /check%22%0Atext 400 1 test -')
        Read-RequestLog (Get-Item $err) $row @{Bytes=4MB} @{}
        Assert-Result $r.Counts.Request 3 'HTTPERR without cs-version'
        Assert-Result $r.Findings[2].Details.Status '400' 'HTTPERR legacy status'
        $row.Type='IISLog'
        $long=Join-Path $dir 'large.log'
        $body="#Fields: date time cs-uri-stem sc-status`n"+("2026-12-13 12:00:00 /test 200`n"*9000)+"2026-12-14 12:34:56 /note%22%0Atext 400`n"
        [IO.File]::WriteAllText($long,$body)
        $budget=@{Bytes=32768L}
        Read-RequestLog (Get-Item $long) $row $budget @{}
        Assert-Result $budget.Bytes 0 'byte budget'
        Assert-Result $r.Counts.Request 4 'recent tail of oversized log'
        Assert-Result ($r.Gaps.Keys -like '*字节预算*').Count 1 'record truncation'
        $siteDir=Join-Path $dir 'testsite'
        [void][IO.Directory]::CreateDirectory($siteDir)
        $page=Join-Path $siteDir 'test.aspx'
        [IO.File]::WriteAllText($page,'<% Fixture labels only - Request.Form and Process.Start( %>')
        $webDirs=@{$siteDir='Web'}; $otherDirs=@{}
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
        Add-Gap Sysmon7 '事件通道未启用、为空或不可读'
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
        Assert-Result $json.LabelsZh.Restart.PENDING '适用更新安装后尚未整机重启' 'JSON glossary'
        Assert-Result ($json.Gaps.'Sysmon7 | 事件通道未启用、为空或不可读') 1 'original gap key preserved'
        Assert-Result $json.SummaryEn.Risk 'Needs review' 'English risk rating'
        Assert-Result $json.SummaryEn.PatchDescription 'Patch status unverified' 'English patch note'
        Assert-Result $json.Decision.AdviceEn $json.SummaryEn.Advice 'English advice consistent with JSON summary'
        Assert-Result $json.Findings[0].KindEn 'Suspicious request' 'English finding category'
        Assert-Result ($json.Findings[0].RuleEn -match '[A-Za-z]' -and $json.Findings[0].RuleEn -notmatch '[\u3400-\u9FFF]') $true 'English finding reason'
        Assert-Result (($json.GapGuide | Where-Object Area -eq Sysmon7).ReasonEn -match 'disabled') $true 'English coverage reason'
        Assert-Result (($json.GapGuide | Where-Object Area -eq Sysmon7).NextStepEn -match 'module load records') $true 'English follow-up'
        Assert-Result (($json.LabelsEn | ConvertTo-Json -Depth 4) -match '[\u3400-\u9FFF]') $false 'English glossary coverage'
        Assert-Result (($json.SummaryEn | ConvertTo-Json) -match '[\u3400-\u9FFF]') $false 'English summary coverage'
        Assert-Result (($json.GapGuide | Where-Object Area -eq Sysmon7).NextStepZh -match '模块加载记录') $true 'specific follow-up guidance'
        $html=[IO.File]::ReadAllText((Join-Path $out 'report.html'))
        Assert-Result ($html -match '<script') $false 'inert HTML'
        Assert-Result ($html -match '&lt;script&gt;') $true 'HTML encoding'
        $first=$html.Substring(0,$html.IndexOf('</section>'))
        foreach ($term in '漏洞修复 / Remediation','入侵线索 / Intrusion indicators',$json.Decision.RemediationVerdict.En,$json.Decision.IntrusionVerdict.En,'补丁状态待核实','Patch status unverified','<code>UNKNOWN</code>','Running（运行中）','Server reboot','Coverage gaps','Next steps',$json.Decision.AdviceEn) {
            Assert-Result $first.Contains($term) $true "result first, includes $term"
        }
        foreach ($term in 'Sysmon7（模块加载事件）','Request（可疑请求）','Status（HTTP 状态码）','建议如何补证','How to verify','Interpretation guide','Suspicious request','module load records') {
            Assert-Result $html.Contains($term) $true "HTML includes $term"
        }
        $csv=@(Import-Csv (Join-Path $out 'summary.csv'))
        Assert-Result $csv.Count 1 'one fleet row'
        Assert-Result $csv[0].主机 "'=formula" 'CSV formula escaping'
        Assert-Result $csv[0].EN_Host "'=formula" 'English column formula escaping'
        Assert-Result $csv[0].EN_OperatingSystem "'@formula" 'English OS formula escaping'
        Assert-Result $csv[0].EN_PatchState 'UNKNOWN' 'English CSV patch code'
        Assert-Result $csv[0].EN_Advice $json.Decision.AdviceEn 'English CSV recommendation'
        Assert-Result ($csv[0].EN_PendingDescription -match 'Component-Based Servicing.*Windows Update') $true 'English system flag labels'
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
        Assert-Result @($r.Findings | Where-Object Kind -eq Incident).Count 1 'preserve urgent finding'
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
        $HuntLogs=@((Join-Path $fixture 'proxy.jsonl'))
        $proxy=[ordered]@{timestamp=$now.ToString('o');clientIp='192.0.2.51';host='site-a.example';method='GET'
            requestUri='/photo';status=206;protocol='HTTP/2';requestHeaders=@{Range='bytes=0-9'};responseHeaders=@{'Content-Range'='bytes 0-9/10'}}
        [IO.File]::WriteAllText($HuntLogs[0],($proxy | ConvertTo-Json -Compress))
        [IO.File]::WriteAllText((Join-Path $fixture 'IISLog/site.log'),"#Fields: date time cs-uri-stem cs-uri-query sc-status`n$day /ok - 200`n")
        [IO.File]::WriteAllText((Join-Path $fixture 'HTTPERR/err.log'),"$day 192.0.2.1 1000 192.0.2.2 443 HTTP/1.1 GET /test 400 1 reason -")
        $app=Join-Path $fixture 'applicationHost.config'
        [IO.File]::WriteAllText($app,'<configuration><system.applicationHost><sites><site id="1" name="Demo"><application path="/"><virtualDirectory physicalPath="C:\www"/></application></site><siteDefaults><logFile directory="C:\Logs"/></siteDefaults></sites></system.applicationHost><system.webServer><handlers><add type="System.Web.Demo"/></handlers></system.webServer></configuration>')
        function Resolve-LocalPath([string]$Path,[switch]$AllowMissing) {
            if ($Path -like '*ioc-*.txt') { return (Join-Path $fixture 'absent') }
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
        function Get-Service($Name,$ErrorAction) { @{Status='Running';StartType='Automatic'} }
        function Get-HostEvidence {
            $r.OS='Test Server'; $r.Build=17763; $r.ProductType=3; $r.Net4='4.8'
            $r.Elevated=$true; $r.Baseline=Get-Baseline 17763 3 '4.8' $false
            $r.UBR=9625; $r.BootUtc='2026-12-12T12:00:00Z'
        }
        function Get-DiskEvidence { $r.Disk.Add((Get-VersionResult '4.8.4813.0' $r.Baseline)) }
        function Get-QfeInventory {
            [pscustomobject]@{HotFixID='KB5137289';InstalledOn=[datetime]'2026-12-09'}
            [pscustomobject]@{HotFixID='KB5143582';InstalledOn=[datetime]'2026-12-10'}
        }
        function Get-CbsInventory($Inventory) {}
        function Get-WinEvent($FilterHashtable,$FilterXPath,$LogName,[switch]$Oldest,$MaxEvents,$ErrorAction) {
            if ($Oldest) { return [pscustomobject]@{TimeCreated=$now.AddDays(-2)} }
            if ($FilterXPath) {
                Assert-Result ($FilterXPath -match 'EventID=5156' -and $FilterXPath -match 'DestAddress') $true 'WFP fixed target filter'
                return
            }
            $id=[int]@($FilterHashtable.Id)[0]
            if ($id -notin 19,1,7,4688,3,22,5156) { return }
            $t=if ($id -eq 19) { [datetime]'2026-12-09T15:00:00Z' } else { $now }
            $e=[pscustomobject]@{Id=$id;TimeCreated=$t; RecordId=7}
            $e | Add-Member ScriptMethod ToXml {
                $fields=switch ($this.Id) {
                    1 { '<Data Name="ParentImage">C:\test.exe</Data><Data Name="Image">C:\sample.exe</Data>' }
                    3 { '<Data Name="Initiated">true</Data><Data Name="DestinationIp">192.0.2.1</Data>' }
                    22 { '<Data Name="QueryName">example.invalid</Data>' }
                    7 { '<Data Name="Image">C:\test.exe</Data><Data Name="ImageLoaded">C:\sample.dll</Data>' }
                    4688 { '<Data Name="ParentProcessName">C:\test.exe</Data><Data Name="NewProcessName">C:\sample.exe</Data>' }
                    19 { '<Data Name="Title">KB5137289</Data>' }
                }
                $provider=if ($this.Id -in 3,22) { '<System><Provider Name="Microsoft-Windows-Sysmon"/></System>' }
                "<Event>$provider<EventData>$fields</EventData></Event>"
            }
            return $e
        }
        function Get-CimInstance($ClassName,$Property,$OperationTimeoutSec,$ErrorAction) { [pscustomobject]@{Name='test.exe'} }
        function Read-DefenderRegistry { @{ExclusionPath=@();ExclusionProcess=@();ExclusionExtension=@()} }
        function Get-ScheduledTask($ErrorAction) {}
        [IO.File]::WriteAllText((Join-Path $fixture 'Temp\updater.dll'),'ordinary update')
        $status=Invoke-NemesIISCheck
        $report=Get-ChildItem -LiteralPath $dir -Directory -Filter 'NemesIIS-*-*' | Where-Object Name -notmatch '^NemesIIS-_formula' | Select-Object -First 1
        $obj=([IO.File]::ReadAllText((Join-Path $report.FullName 'result.json')) | ConvertFrom-Json)
        if ($status -ne 0) { $obj.Gaps | Format-List | Out-String | Write-Output }
        Assert-Result $status 0 'complete mock run'
        Assert-Result $obj.Decision.HttpSys.PatchState PATCHED 'HTTP.sys covered by the newer Windows update'
        Assert-Result $obj.Decision.HttpSys.IncidentState NO_INDICATORS 'valid HTTP/2 range has no alert'
        Assert-Result $obj.Hunt.HttpSysCoverage $true 'proxy response context was available'
        Assert-Result $obj.Decision.Plan.Count 2 'one shared Windows update and one .NET update'
        Assert-Result $obj.Sites[0].Name 'Demo' 'IIS mapping'
        Assert-Result $obj.Summary.W3C日志配置 '1 / 1 个站点配置 W3C' 'summary separates log mode'
        Assert-Result $obj.Summary.Web服务安装 '已安装' 'summary includes service presence'
        Assert-Result $obj.Counts.Inventory 1 'ordinary inventory does not alter the overall rating'
        Assert-Result $obj.Updates[0].Precision Event19 'WU timestamp'
        Assert-Result $obj.Logs.Count 2 'both logs'
        Assert-Result $obj.Channels.Count 11 'eleven audit checks including IIS faults and historical network indicators'
        foreach ($name in 'IISFault','WAS','Sysmon3','Sysmon22','Security5156') {
            Assert-Result ($obj.Channels.Name -contains $name) $true "$name event channel"
        }
        Assert-Result ($obj.Channels.Name -contains 'ASPNET1309') $true 'ASP.NET event channel'
        Assert-Result $obj.Decision.PatchState PATCHED 'patch coverage'
        Assert-Result $obj.Decision.PatchStateZh '补丁与整机重启已核实' 'patch meaning'
        Assert-Result $obj.GapGuide.Count 0 'empty coverage gaps'
        $pageText=[IO.File]::ReadAllText((Join-Path $report.FullName 'report.html'))
        Assert-Result ($pageText -match '<details><summary>普通清单') $true 'ordinary inventory is a separate collapsed section'
        foreach ($term in 'FIXED（版本达到修复基线）','Event19（更新成功事件 19）','<code>VERIFIED</code>','已确认补丁后整机重启','Server reboot after patching verified','Installed before the last boot','本次检查未记录采集缺口','No coverage gaps were recorded') {
            Assert-Result $pageText.Contains($term) $true "complete HTML includes $term"
        }
        function Get-DiskEvidence { throw 'unreadable' }
        Assert-Result (Invoke-NemesIISCheck) 2 'failed collector cannot produce green'
    }
} finally {
    [IO.Directory]::Delete($dir,$true)
}

# Feed WindowsUpdateClient records newest first, without touching host logs.
# 按从新到旧的顺序模拟 WindowsUpdateClient 事件，不访问真实主机日志。
& {
    $fixtureBoot=[datetime]::new(2026,12,10,12,0,0,[DateTimeKind]::Local)
    $fixtureGuid='{7309c75b-10e2-4636-8f02-ec2524fcbba3}'
    function New-UpdateEvent($Id,$Minute,$Guid=$fixtureGuid,$Revision=2,$KB='KB5137289',$RecordId=(1000+$Minute)) {
        $record=[pscustomobject]@{Id=$Id;RecordId=$RecordId;TimeCreated=$fixtureBoot.AddMinutes($Minute);Guid=$Guid;Revision=$Revision;KB=$KB}
        $record | Add-Member ScriptMethod ToXml {
            '<Event><EventData><Data Name="updateTitle">.NET Framework ({0})</Data><Data Name="updateGuid">{1}</Data><Data Name="updateRevisionNumber">{2}</Data></EventData></Event>' -f $this.KB,$this.Guid,$this.Revision
        }
        $record
    }
    function Get-CbsInventory($Inventory) {}
    function Get-QfeInventory {
        [pscustomobject]@{HotFixID='KB5137289';InstalledOn=$fixtureQfeDay}
    }
    function Get-WinEvent($FilterHashtable,$MaxEvents,$ErrorAction) {
        foreach ($record in $fixtureRecords) {
            if ($record.Id -in $FilterHashtable.Id) { $record }
        }
    }
    function Test-UpdateRecords($fixtureRecords,$Expected,$Relation,$fixtureQfeDay=$fixtureBoot.Date) {
        $r=New-Check
        $r.Baseline=Get-Baseline 17763 3 '4.8' $false
        $r.BootUtc=$fixtureBoot.ToUniversalTime().ToString('o')
        $r.Pending=@('CBS','WU')
        Get-UpdateEvidence
        Assert-Result $r.Restart $Expected "update sequence $Relation"
        Assert-Result $r.Updates[0].BootRelation $Relation "KB evidence $Relation"
        Assert-Result $r.Updates[0].QfeDate $fixtureQfeDay.ToString('yyyy-MM-dd',[cultureinfo]::InvariantCulture) 'QFE keeps local calendar day'
        $r.Updates[0]
    }
    $successAfter=New-UpdateEvent 19 10
    $startAfter=New-UpdateEvent 43 5
    $null=Test-UpdateRecords @() UNKNOWN SAME_DAY
    $null=Test-UpdateRecords @((New-UpdateEvent 19 -1)) VERIFIED BEFORE_BOOT
    $null=Test-UpdateRecords @($successAfter) UNKNOWN UNPAIRED
    $null=Test-UpdateRecords @($successAfter,(New-UpdateEvent 43 -1)) UNKNOWN ACROSS_BOOT
    $null=Test-UpdateRecords @($successAfter,$startAfter) UNKNOWN CONFLICT $fixtureBoot.AddDays(-1).Date
    $retry=Test-UpdateRecords @((New-UpdateEvent 43 15),$successAfter) UNKNOWN START_ONLY
    Assert-Result $retry.Event43 1015 "keep new start after old success"
    Assert-Result $retry.Event19 $null "do not reuse old success"
    $null=Test-UpdateRecords @((New-UpdateEvent 20 15),$successAfter) UNKNOWN CONFLICT
    $null=Test-UpdateRecords @($successAfter,(New-UpdateEvent 43 10 -RecordId 1005)) UNKNOWN CONFLICT
    $null=Test-UpdateRecords @($successAfter,(New-UpdateEvent 43 5 -RecordId 1011)) UNKNOWN CONFLICT
    foreach ($badGuid in '-','00000000-0000-0000-0000-000000000000') {
        $null=Test-UpdateRecords @((New-UpdateEvent 19 10 -Guid $badGuid),(New-UpdateEvent 43 5 -Guid $badGuid)) UNKNOWN UNPAIRED
    }
    $null=Test-UpdateRecords @((New-UpdateEvent 19 10 -Revision '-'),(New-UpdateEvent 43 5 -Revision '-')) UNKNOWN UNPAIRED
    $unrelated=@(
        $successAfter
        New-UpdateEvent 43 8 -KB 'KB5137290'
        New-UpdateEvent 43 7 -Revision 1
        New-UpdateEvent 43 6 -Guid '{d041adc2-4b2f-4c7a-90b2-b2082ef64c52}'
    )
    $unpaired=Test-UpdateRecords $unrelated UNKNOWN UNPAIRED
    Assert-Result $unpaired.StartedUtc $null 'ignore later retries, other KBs, revisions and GUIDs'
    $paired=Test-UpdateRecords ($unrelated+@($startAfter,(New-UpdateEvent 43 -1))) PENDING AFTER_BOOT
    Assert-Result $paired.StartedUtc $startAfter.TimeCreated.ToUniversalTime().ToString('o') 'most recent matching start before success'
    $boot=$fixtureBoot.ToUniversalTime().ToString('o')
    $before=Test-UpdateRecords @((New-UpdateEvent 19 -15)) VERIFIED BEFORE_BOOT
    $unknown=[pscustomobject]@{ KB='KB5137290'; Found=$true; Precision='Unknown'; InstalledUtc=$null }
    Assert-Result (Get-RestartState @($before,$unknown) $boot @('WU')) UNKNOWN 'verify every KB before allowing closure'
    Assert-Result (Get-RestartState @($unknown,$paired) $boot @()) PENDING 'known post-boot update takes precedence'
    Assert-Result (Get-RestartState @($paired,$unknown) $boot @()) PENDING 'independent of KB order'
    Assert-Result $unknown.BootRelation TIME_UNKNOWN 'every KB gets a reason even after a pending result'
    $unknown.Precision='Event19'
    $unknown.InstalledUtc=[datetime]::UtcNow.AddDays(1).ToString('o')
    Assert-Result (Get-RestartState @($unknown) $boot @('CBS')) UNKNOWN 'a future timestamp cannot prove status'

    # Neither an old success nor a parent bundle replaces a current child registration.
    # 旧成功事件与上级总包均不能代替当前子包的安装记录。
    function Get-CbsInventory($Inventory) { $mockCbs }
    function Get-QfeInventory { $mockQfe }
    function Test-Registration($mockQfe,$mockCbs,$fixtureRecords,$build=17763,$v2=$false,$line='4.8',$product=3) {
        $r=New-Check
        $r.Build=$build
        $r.ProductType=$product
        $r.Baseline=Get-Baseline $build $product $line $v2
        $r.BootUtc=$boot
        $r.StartUtc=$fixtureBoot.AddDays(2).ToUniversalTime().ToString('o')
        Get-UpdateEvidence
        $r
    }
    $q=[pscustomobject]@{HotFixID='KB5137289';InstalledOn=$fixtureBoot.Date}
    $absent=(Test-Registration $null $null @()).Updates[0] | ConvertTo-Json -Depth 6 | ConvertFrom-Json
    foreach ($key in 'EvidenceKB','EventKB','QfeDate','CbsDate','CbsInstalledUtc','StartedUtc','InstalledUtc','Event19','Event43') {
        Assert-Result ($null -ne $absent.PSObject.Properties[$key] -and $null -eq $absent.$key) $true "missing update evidence is JSON null after round-trip ($key)"
    }
    $projected=[pscustomobject]@{
        HotFixID=$q.HotFixID;InstalledOn=$fixtureBoot.Date.AddDays(-1)
        CimInstanceProperties=@{ InstalledOn=@{ Value='12/09/2026' } }
    }
    Assert-Result (Test-Registration $projected $null @()).Restart VERIFIED 'only December is within the release window'
    $projected.CimInstanceProperties.InstalledOn.Value=$null
    Assert-Result (Test-Registration $projected $null @()).Restart UNKNOWN 'missing raw date cannot be inferred from a display property'
    $projected.CimInstanceProperties.InstalledOn.Value='2026-12-10'
    Assert-Result (Test-Registration $projected $null @()).Updates[0].BootRelation SAME_DAY 'raw CIM date takes precedence over display date'
    $projected.HotFixID='KB5137282'
    foreach ($day in '12/09/2026','2026-12-09') {
        $projected.CimInstanceProperties.InstalledOn.Value=$day
        $server25=Test-Registration $projected $null @() 26100 $true '4.8.1'
        Assert-Result $server25.Updates[0].Found $true '2025 mixed framework registration'
        Assert-Result $server25.Restart VERIFIED "2025 mixed framework date $day"
    }
    $projected.HotFixID='KB5137299'
    foreach ($day in '12/9/2026','09/12/2026','2026年12月9日','2026年12月09日') {
        $projected.CimInstanceProperties.InstalledOn.Value=$day
        $client=Test-Registration $projected $null @() 26300 $false '4.8.1' 1
        Assert-Result $client.Updates[0].QfeDate '2026-12-09' "localized KB5137299 registration $day"
        Assert-Result $client.Restart VERIFIED '26300 reboot after the latest possible registration'
        $client.WebServiceInstalled=$false; $client.WebRoleInstalled=$false; $client.IISInstalled=$false
        $client.Elevated=$true
        $client.Disk.Add((Get-VersionResult '4.8.10011.0' $client.Baseline))
        $check=Get-Decision $client
        Assert-Result $check.Framework.PatchState PATCHED '26300, no IIS, KB5137299 and a verified reboot'
        Assert-Result $check.HttpSys.PatchState UNKNOWN 'no HTTP.sys evidence from KB5137299'
        Assert-Result $check.ExitCode 2 'unverified HTTP.sys patch is independent of the .NET update'
    }
    $projected.CimInstanceProperties.InstalledOn.Value='12/10/2026'
    Assert-Result (Test-Registration $projected $null @() 26300 $false '4.8.1' 1).Updates[0].BootRelation SAME_DAY 'resolving month does not establish time'
    foreach ($day in '11/10/2026','01/02/2027','2026年11月10日') {
        $projected.CimInstanceProperties.InstalledOn.Value=$day
        $sequence=@((New-UpdateEvent 43 -35 -KB 'KB5137299'),(New-UpdateEvent 19 -25 -KB 'KB5137299'))
        $invalid=(Test-Registration $projected $null $sequence 26300 $false '4.8.1' 1).Updates[0]
        Assert-Result $invalid.Found $true "out-of-window QFE still confirms registration $day"
        Assert-Result $invalid.CurrentState INSTALLED "preserve current inventory $day"
        Assert-Result $invalid.EvidenceConflict $true "out-of-window QFE blocks event fallback $day"
        Assert-Result $invalid.BootRelation CONFLICT "out-of-window QFE chronology $day"
    }
    $localRelease=(Get-UpdateReleaseUtc 'KB5137299').ToLocalTime().Date
    $slash=$localRelease.ToString('MM/dd/yyyy',[cultureinfo]::InvariantCulture)
    Assert-Result (ConvertTo-QfeDay $slash KB5137299 $fixtureBoot) $localRelease 'UTC release bound uses local calendar day'
    $jan=[datetime]::new(2027,1,15,12,0,0,[DateTimeKind]::Utc)
    $mar=$jan.AddMonths(2)
    Assert-Result (ConvertTo-QfeDay '01/02/2027' KB5137299 $jan) ([datetime]'2027-01-02') 'capture time rules out February'
    foreach ($raw in '0','-','01/02/2027','2026年2月30日') {
        $outside=$true
        Assert-Result (ConvertTo-QfeDay $raw KB5137299 $mar ([ref]$outside)) $null "unresolved value $raw"
        Assert-Result $outside $false "unresolved is not a contradiction $raw"
    }
    $c=[pscustomobject]@{KB='KB5137289';Installed=$true;Day=$fixtureBoot.Date;At=$fixtureBoot.AddMinutes(-30).ToUniversalTime()}
    $parent=New-UpdateEvent 19 -15 -KB 'KB5139772'
    Assert-Result (Test-Registration $null $null @($parent)).Updates[0].Found $false 'parent event alone'
    $impossible=[pscustomobject]@{HotFixID=$q.HotFixID;InstalledOn=$fixtureBoot.AddMonths(-1).Date}
    Assert-Result (Test-Registration $impossible $null @()).Restart UNKNOWN 'a pre-release date is not proof'
    # A current QFE item without a usable date needs the latest direct pair.
    # 当前登记无日期时须有同一更新最新的直接配对记录，保留其他审计缺口。
    & {
        $r=New-Check
        $r.Build=26300; $r.ProductType=1; $r.Net4='4.8.1'
        $r.Baseline=Get-Baseline $r.Build $r.ProductType $r.Net4 $false
        $r.WebRoleInstalled=$r.IISInstalled=$r.WebServiceInstalled=$false
        $r.BootUtc=$boot; $r.Elevated=$true
        $r.Disk.Add((Get-VersionResult '4.8.10011.0' $r.Baseline))
        $r.Counts.Inventory=3
        Add-Gap Sysmon7 '未见模块加载事件'
        $r.UBR=10248
        $mockQfe=@([pscustomobject]@{HotFixID='KB5137299'; InstalledOn=$null},
            [pscustomobject]@{HotFixID='KB5135566'; InstalledOn=$fixtureBoot.Date.AddDays(-1)})
        $fixtureRecords=@((New-UpdateEvent 19 -10 -KB 'KB5137299'),(New-UpdateEvent 43 -11 -KB 'KB5137299'))
        Get-UpdateEvidence
        $d=Get-Decision $r
        Assert-Result $r.Updates[0].QfeDate $null 'do not invent a QFE day'
        Assert-Result $r.Updates[0].BootRelation BEFORE_BOOT 'paired direct KB events verify ordering'
        Assert-Result $r.Restart VERIFIED 'undated current QFE with matched events'
        Assert-Result $d.PatchState PATCHED 'KB5137299 installed before boot'
        Assert-Result $d.HttpSys.PatchState PATCHED 'verified HTTP.sys update without IIS'
        Assert-Result $d.ExitCode 0 'no web server after verified updates'
        Assert-Result $d.Risk '补丁修复完成，入侵线索待核实' 'patched without web server and historical audit gaps'
        Assert-Result $d.CoverageState LIMITED 'historical coverage gaps remain visible'
        Assert-Result $d.IncidentState INCOMPLETE 'no assurance beyond collection coverage'
    }
    $blank=[pscustomobject]@{HotFixID=$q.HotFixID;InstalledOn=$null}
    $startedBefore=New-UpdateEvent 43 -11
    $endedBefore=New-UpdateEvent 19 -10
    foreach ($bad in @(
        @($endedBefore,(New-UpdateEvent 43 -11 -Revision 5)),
        @($endedBefore,(New-UpdateEvent 43 -11 -Guid '-')),
        @($endedBefore,(New-UpdateEvent 43 -11 -KB 'KB5137299')),
        @($endedBefore,(New-UpdateEvent 43 -11 -Revision 5),(New-UpdateEvent 43 -12)),
        @((New-UpdateEvent 20 -5),$endedBefore,$startedBefore),
        @((New-UpdateEvent 43 -5),$endedBefore,$startedBefore),
        @($successAfter,$startedBefore),@($successAfter,$startAfter)
    )) {
        Assert-Result (Test-Registration $blank $null $bad).Restart UNKNOWN 'no undated fallback for mismatches, retries or post-boot events'
    }
    Assert-Result (Test-Registration $null $null @($startedBefore,$endedBefore)).Restart UNKNOWN 'the pair alone cannot replace registration'
    $bootMarker=New-UpdateEvent 12 0 -RecordId 995
    Assert-Result (Test-Registration $q $null @($bootMarker,(New-UpdateEvent 19 -1))).Restart UNKNOWN 'boot order contradicts time'
    Assert-Result (Test-Registration $q $null @((New-UpdateEvent 19 -5),(New-UpdateEvent 20 -15))).Restart VERIFIED 'successful retry'
    Assert-Result (Test-Registration $q $null @($successAfter,(New-UpdateEvent 19 -5),(New-UpdateEvent 43 -20))).Restart UNKNOWN 'earlier success consumes its start'
    Assert-Result (Test-Registration $null $null @((New-UpdateEvent 19 -5))).Restart UNKNOWN 'historical success alone'
    Assert-Result (Test-Registration $q $null @($parent)).Updates[0].BootRelation BUNDLE_ONLY 'bundle time cannot establish child timing on the boot date'
    Assert-Result (Test-Registration $q $null @((New-UpdateEvent 19 5 -KB 'KB5139772'),(New-UpdateEvent 43 1 -KB 'KB5139772'))).Restart UNKNOWN 'bundle after boot cannot require another reboot by itself'
    foreach ($day in $null,'0','-') {
        $undated=[pscustomobject]@{HotFixID=$q.HotFixID;InstalledOn=$day}
        Assert-Result (Test-Registration $undated $null @((New-UpdateEvent 19 -60))).Updates[0].BootRelation REGISTRATION_UNDATED 'no link between current registration and old success'
    }
    Assert-Result (Test-Registration $q $null @((New-UpdateEvent 12 -2 -RecordId 930),(New-UpdateEvent 19 -1))).Restart UNKNOWN 'boot sources disagree about installation order'
    Assert-Result (Test-Registration $null $c @()).Restart UNKNOWN 'CBS without same-day QFE'
    $confirmed=Test-Registration $q $c @()
    Assert-Result $confirmed.Restart VERIFIED 'exact CBS and corroborated local QFE date'
    Assert-Result $confirmed.Updates[0].Precision CBS 'timestamp source'
    Assert-Result (Test-Registration $q $c @($successAfter,$startAfter)).Restart UNKNOWN 'event and CBS cross boot'
    Assert-Result (Test-Registration $q $c @((New-UpdateEvent 20 1))).Restart UNKNOWN 'CBS cannot cancel a failure'
    $c.At=$fixtureBoot.AddMinutes(1).ToUniversalTime()
    Assert-Result (Test-Registration $q $c @()).Restart UNKNOWN 'CBS alone does not prove reboot pending'
    Assert-Result (Test-Registration $q $c @($parent)).Restart UNKNOWN 'later CBS cannot reuse old parent'
    $c.Installed=$false
    Assert-Result (Test-Registration $q $c @($parent)).Updates[0].Found $false 'staged package blocks verification'
    $c.Installed=$true
    $c.Day=$fixtureBoot.Date.AddDays(-1)
    $c.At=$fixtureBoot.AddDays(-1).ToUniversalTime()
    Assert-Result (Test-Registration $null $c @()).Restart VERIFIED 'installed CBS prior date, no events'
    Assert-Result (Test-Registration $q $c @()).Restart UNKNOWN 'disagreeing dates block verification'
    Assert-Result (Test-Registration @($q,[pscustomobject]@{HotFixID=$q.HotFixID;InstalledOn=$c.Day}) $null @($parent)).Restart UNKNOWN 'multiple dates for one package'
    $replacement=[pscustomobject]@{HotFixID='KB5143581';InstalledOn=$fixtureBoot.Date}
    $mixed=Test-Registration $replacement $null @() 14393 $true
    Assert-Result $mixed.Updates.Count 2 'both 3.5 and 4.8 need coverage'
    Assert-Result $mixed.Updates[0].Found $false 'OS rollup cannot cover standalone 4.8'
    Assert-Result $mixed.Updates[1].EvidenceKB KB5143581 'verified 14393 OS rollup replacement'
    Assert-Result $mixed.Restart UNKNOWN 'incomplete multi-component coverage'
    Assert-Result (ConvertTo-QfeDay '12/09/2026') $null 'ambiguous locale date'
}
# Both engines use the same expected verdicts. 两个引擎共用同一组预期结论。
& {
    foreach ($case in (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'nemes-decisions.json') -Raw -Encoding UTF8 | ConvertFrom-Json)) {
        $r=New-Check
        $r.Elevated=$true
        $r.WebRoleInstalled=$r.WebServiceInstalled=$r.IISInstalled=(!$case.noIis)
        $r.AspNet=if ($case.noIis) { '未检出 IIS 配置' } else { '有相关配置' }
        Set-VerifiedIisUpdate $r
        $r.Baseline=@{KBs=@('one','two')}
        $r.Updates=@([pscustomobject]@{KB='one';Found=$true},[pscustomobject]@{KB='two';Found=$true})
        $r.Restart=if ($case.restart) { $case.restart } else { 'VERIFIED' }
        $r.Pending=@('CBS','WU')
        $r.Disk.Add([pscustomobject]@{CLR='4';State='FIXED'})
        $r.Disk.Add([pscustomobject]@{CLR='2';State=if ($case.clr2) { $case.clr2 } else { 'FIXED' }})
        if ($case.noFramework) {
            $r.FrameworkInstalled=$r.Net35=$r.Net4Installed=$false
            $r.Net35Known=$true
            $r.Baseline=$null; $r.Disk.Clear(); $r.Updates=@(); $r.Restart='NOT_APPLICABLE'
        }
        if ($case.iisRebootUnknown) { $r.IISRestart='UNKNOWN' }
        if ($case.featureConflict) { $r.WebServerFeatureInstalled=$false }
        if ($case.gap) { Add-Gap $case.gap 'test' }
        if ($case.worker) { $r.Workers.Add([pscustomobject]@{State=$case.worker}) }
        if ($case.finding) { $r.Counts[$case.finding]=1 }
        $r.Counts.Request=[int]$case.requests
        $r.Counts.Inventory=23
        $d=Get-Decision $r
        foreach ($test in $case.want.PSObject.Properties) {
            Assert-Result $d.($test.Name) $test.Value "$($case.name) $($test.Name)"
        }
        if ($case.want.RiskEn) {
            Assert-Result ($d.AdviceEn -match '^[\x20-\x7e]+$') $true "$($case.name) bilingual advice"
            Assert-Result ($d.Advice -match '安排整机重启|补装|再次安装') $false "$($case.name) no repeated remediation"
        }
        if ($case.name -eq 'only requests') {
            $r.Decision=$d; $r.Summary=New-Summary $r
            Add-ReportLanguages $r
            $csv=ConvertTo-SafeCsv $r.Summary $r.SummaryEn | ConvertFrom-Csv
            Assert-Result $csv.等级 $case.want.Risk 'CSV preserves both outcomes'
            Assert-Result $csv.EN_Risk $case.want.RiskEn 'CSV preserves English review outcome'
            $page=New-ReportHtml $r
            Assert-Result ($page.Contains($d.RemediationVerdict.Zh) -and $page.Contains($d.IntrusionVerdict.En)) $true 'independent HTML outcomes'
            Assert-Result $page.Contains('Overall risk') $false 'legacy risk is not a headline'
            Assert-Result $csv.EN_RemediationVerdict $d.RemediationVerdict.En 'English remediation verdict'
            Assert-Result $csv.入侵结论代码 $d.IntrusionVerdict.State 'intrusion verdict code'
            Assert-Result $csv.EN_HttpSysRemediationVerdictState $d.HttpSys.RemediationVerdict.State 'HTTP.sys remediation code'
        }
        foreach ($key in 'PatchState','RuntimeState','ComponentState','IncidentState','CoverageState') {
            Assert-Result ($d.("${key}Zh") -match '[\u4e00-\u9fff]') $true "$key Chinese"
            Assert-Result ($d.("${key}En") -match '^[\x20-\x7e]+$') $true "$key English"
        }
    }
}
& (Join-Path $PSScriptRoot 'nemes-iis-updates.ps1')
& (Join-Path $PSScriptRoot 'nemes-applications.ps1')
& (Join-Path $PSScriptRoot 'nemes-exposure.ps1')
& (Join-Path $PSScriptRoot 'nemes-downloads.ps1')
& (Join-Path $PSScriptRoot 'nemes-oss.ps1')
& (Join-Path $PSScriptRoot 'nemes-offline.ps1')
& (Join-Path $PSScriptRoot 'nemes-install.ps1')
& (Join-Path $PSScriptRoot 'nemes-wsus.ps1')
& (Join-Path $PSScriptRoot 'nemes-events.ps1')
& (Join-Path $PSScriptRoot 'nemes-traces.ps1')
& (Join-Path $PSScriptRoot 'nemes-hunt.ps1')
& (Join-Path $PSScriptRoot 'nemes-response.ps1')
& (Join-Path $PSScriptRoot 'nemes-files.ps1')
Write-Output "NemesIIS offline tests passed / 离线测试通过（$script:checks 项断言）。"
& (Join-Path $PSScriptRoot 'nemes-wsus-plan.ps1')
