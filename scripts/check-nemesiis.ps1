#requires -Version 5.1

<#
.SYNOPSIS
  NemesIIS local check / 集团 NemesIIS 本机自查（CVE-2026-142748）
.DESCRIPTION
  Before you start / 运行前
  建议以管理员身份打开 64 位 Windows PowerShell 5.1 或 Windows 上的 PowerShell 7。
  Offline, read-only check / 离线只读检查
  只写本地报告。不联网、不探测站点、不执行被检查文件、不安装补丁、不回收进程或重启。
  默认检查近 30 天。额外目录只接受本机固定盘的绝对路径，跳过重解析点。
  Read the results / 查看结果
  默认在脚本所在目录下为每次运行新建独立的 NemesIIS-主机名-时间-短编号 子目录。
  先打开 report.html 查看综合等级、采集缺口与处置建议。summary.csv 用于集团汇总，result.json 用于核对证据。
  IIS 组件、W3SVC（万维网发布服务）和 W3C 日志配置分别核对。日志缺失不代表未安装 IIS。
  PATCHED 表示补丁证据符合基线，仍须查看综合等级。UNKNOWN 表示证据不足，不能据此认定已修复。
  报告含主机及路径信息，请按内部敏感资料保管。
  Exit codes / 退出码
  0 Patched（已修复），1 High（高危），2 Review（待核实），3 Failed（运行失败），4 Elevated（较高），5 Critical（紧急），6 Warning（警告）。
.PARAMETER Help
  Show help / 只显示使用说明，不启动自查或写入报告。
.PARAMETER Days
  Lookback days / 回溯 1 至 365 天的日志和近期变更，默认 30 天。
.PARAMETER OutputDirectory
  Report folder / 指定报告父目录，默认使用脚本所在目录。每次自查都新建独立子目录。请避免将报告放在网站目录。
.PARAMETER WebRoot
  Extra site roots / 补充网站目录，可传多个本地绝对路径。
.PARAMETER LogPath
  Extra log folders / 补充 IIS W3C 日志目录，可传多个本地绝对路径。
.PARAMETER MaxLogMB
  Log size limit / IIS 访问日志与 HTTPERR 错误日志各自的读取上限，默认 256 MiB。
.PARAMETER MaxFiles
  Directory entry limit / 文件检查与两类日志目录分别允许遍历的目录项数，默认 50000。
.PARAMETER MaxEvents
  Event limit / 每组历史事件的读取上限，默认 20000。
.PARAMETER MaxFindings
  Finding limit / 保留的证据明细上限，默认 300，超出部分继续计数。
.PARAMETER TimeLimitSeconds
  Time limit / 采集软时限，默认 300 秒。已发出的系统查询可能延迟返回。
.EXAMPLE
  .\scripts\check-nemesiis.ps1
  Default check / 从仓库根目录运行默认检查，回溯最近 30 天。
.EXAMPLE
  .\check-nemesiis.ps1 -Days 14 -OutputDirectory D:\IR -WebRoot D:\Sites -LogPath D:\IISLogs
  Custom paths / 在脚本所在目录运行，补充站点和日志路径，检查近 14 天并将报告保存至 D:\IR。
.NOTES
  基线 https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec （2026-12-15 快照，按产品对应的 FixedBuild）
  https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
  检查思路参考 https://github.com/mattm225/IIS_Security_Check 和 https://github.com/offseq/nemesiis-check
  两个项目的 MIT 声明随本文件保留。脚本不下载或调用上游代码。

  MIT License
  Copyright (c) 2026 Matt Moore
  Copyright (c) 2026 OffSeq

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in all
  copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
  SOFTWARE.
#>
[CmdletBinding()]
param(
    [ValidateRange(1,365)][int]$Days = 30,
    [string]$OutputDirectory,
    [string[]]$WebRoot = @(),
    [string[]]$LogPath = @(),
    [ValidateRange(1,8192)][int]$MaxLogMB = 256,
    [ValidateRange(100,1000000)][int]$MaxFiles = 50000,
    [ValidateRange(100,500000)][int]$MaxEvents = 20000,
    [ValidateRange(10,5000)][int]$MaxFindings = 300,
    [ValidateRange(30,3600)][int]$TimeLimitSeconds = 300,
    [switch]$Help
)

if ($Help) {
    Get-Help -Name $PSCommandPath -Detailed
    return
}

# Keep the original codes for automation. 中文释义仅用于展示，自动化仍可读取原始代码。
$NemesLabelsZh = [ordered]@{
    PatchState = @{
        PATCHED='补丁与整机重启已核实'; VULNERABLE_UNPATCHED='组件版本低于修复基线'
        PATCHED_PENDING_RESTART='已检出补丁，待整机重启或复核加载版本'; UNKNOWN='补丁状态待核实'
    }
    Restart = @{ VERIFIED='已确认补丁后整机重启'; PENDING='检测到待重启标志或更新后尚未重启'; UNKNOWN='无法确认重启顺序' }
    Pending = @{ CBS='组件维护服务要求重启'; WU='Windows 更新要求重启' }
    State = @{ FIXED='版本达到修复基线'; OLD='版本低于修复基线'; UNKNOWN='版本未核实' }
    Precision = @{ Event19='更新成功事件 19'; Day='仅精确到本地日期'; Unknown='安装时间未知' }
    W3SVC = @{
        Running='运行中'; Stopped='已停止'; Paused='已暂停'; StartPending='正在启动'
        StopPending='正在停止'; PausePending='正在暂停'; ContinuePending='正在恢复'
    }
    Boolean = @{ True='是'; False='否' }
    Kind = @{
        Request='可疑请求'; Process='异常子进程'; WebShell='可疑网站脚本'; File='可疑落地文件'
        Persistence='持久化线索'; Account='账户或组变更'; Defender='防病毒告警或排除项'
        Incident='关联入侵线索，需应急复核'; Inventory='清单记录，供核对'
    }
    Area = @{
        Host='系统与权限'; Update='补丁与重启'; DLL='磁盘组件版本'; Worker='IIS 工作进程'
        IIS='IIS 安装与站点配置'; Modules='全局模块'; IISLog='IIS 访问日志'; HTTPERR='HTTP 错误日志'
        Sysmon1='进程创建事件'; Sysmon7='模块加载事件'; Security4688='安全日志中的进程创建事件'
        Account='账户、组和任务审计'; Security='安全日志'; Defender='防病毒记录及策略'; Tasks='计划任务'
        Web='网站目录'; Temp='临时目录'; ProgramData='程序数据目录'; Public='公共用户目录'
        File='文件检查'; Limit='采集上限'
    }
    Details = @{
        Status='HTTP 状态码'; Source='日志来源'; Area='检查范围'; Size='字节数'; CreatedUtc='创建时间'
        WrittenUtc='修改时间'; SHA256='文件哈希'; EmbeddedSigner='嵌入证书主体'
        Paths='排除路径数'; Processes='排除进程数'; Extensions='排除扩展名数'
    }
}

function Format-CheckLabel([string]$Group, [string]$Code) {
    $zh = $NemesLabelsZh[$Group][$Code]
    if ($zh) { return "$Code（$zh）" }
    return $Code
}

function New-Check {
    $now = [datetime]::UtcNow
    [ordered]@{
        ToolVersion = '1.2.0'; CVE = 'CVE-2026-142748'; BaselineDate = '2026-12-15'
        Host = [Environment]::MachineName; StartUtc = $now.ToString('o'); Days = $Days
        SinceUtc = $now.AddDays(-$Days).ToString('o'); PSVersion = "$($PSVersionTable.PSVersion)"
        Elevated = $false; OS = ''; Build = 0; ProductType = 0; BootUtc = $null
        IIS = '未知'; W3SVC = '未知'; AspNet = '未知'; Net35 = $false; Net4 = ''; Release = 0
        IISInstalled = $null; WebServiceInstalled = $null; IISEvidence = @(); W3CLogging = '未知'
        Sites = [Collections.Generic.List[object]]::new()
        Modules = [Collections.Generic.List[object]]::new()
        Baseline = $null; Updates = @(); Pending = @(); Restart = '未知'
        Disk = [Collections.Generic.List[object]]::new()
        Workers = [Collections.Generic.List[object]]::new()
        Logs = [Collections.Generic.List[object]]::new()
        Channels = [Collections.Generic.List[object]]::new()
        Counts = [ordered]@{ Request=0; Process=0; WebShell=0; File=0; Persistence=0; Account=0; Defender=0; Incident=0; Inventory=0 }
        Findings = [Collections.Generic.List[object]]::new()
        Gaps = [ordered]@{}; ScannedFiles = 0; DefenderExclusions = $null; InventoryOmitted = 0
        Limits = [ordered]@{ LogMBPerType=$MaxLogMB; DirectoryEntries=$MaxFiles; EventsPerChannel=$MaxEvents
            Findings=$MaxFindings; Seconds=$TimeLimitSeconds; FileReadMB=128 }
    }
}

function Add-Gap([string]$Area, [string]$Reason) {
    $key = "$Area | $Reason"
    $r.Gaps[$key] = 1 + [int]$r.Gaps[$key]
}

function Test-Expired {
    if ($timer.Elapsed.TotalSeconds -lt $TimeLimitSeconds) { return $false }
    Add-Gap 'Limit' '达到时间上限，后续采集不完整'
    return $true
}

function Add-Finding($Kind, $Rule, $Evidence, $When = $null, $Details = $null) {
    $r.Counts[$Kind]++
    $item = [pscustomobject]@{ Kind=$Kind; KindZh=$NemesLabelsZh.Kind[$Kind]; Rule=$Rule; Evidence=$Evidence; Utc=$When; Details=$Details }
    if ($r.Findings.Count -lt $MaxFindings) { $r.Findings.Add($item); return }
    # A full inventory is a display limit, not lost scan coverage.
    # 普通清单仅限制展示数量，不能挤掉风险证据或改变风险等级。
    if ($Kind -eq 'Inventory') { $r.InventoryOmitted++; return }
    for ($i=0; $i -lt $r.Findings.Count; $i++) {
        if ($r.Findings[$i].Kind -eq 'Inventory') {
            $r.Findings[$i]=$item; $r.InventoryOmitted++; return
        }
    }
    Add-Gap 'Limit' '风险明细超出保留上限，汇总仍计数'
    if ($Kind -eq 'Incident') { $r.Findings[0] = $item }
}

function Get-NetLine([int]$ReleaseKey) {
    if ($ReleaseKey -ge 533320) { return '4.8.1' }
    if ($ReleaseKey -ge 528040) { return '4.8' }
    if ($ReleaseKey -ge 461808) { return '4.7.2' }
    if ($ReleaseKey -ge 461308) { return '4.7.1' }
    if ($ReleaseKey -ge 460798) { return '4.7' }
    if ($ReleaseKey -ge 394802) { return '4.6.2' }
    return '未知或早于 4.6.2'
}

function Get-Baseline([int]$Build, [int]$ProductType, [string]$Line, [bool]$Net35) {
    # MSRC 2026-Dec CVRF. Rows identify the servicing line by registry Release, not by a potentially stale file.
    # 按注册表 Release 值确定 .NET 更新分支，避免旧文件干扰基线选择。
    if ($ProductType -notin 1,2,3) { return }
    if ($ProductType -ne 1 -and $Build -notin 14393,17763,20348,26100) { return }
    if ($ProductType -eq 1 -and $Build -eq 20348) { return }
    $legacy = $Line -in '4.6.2','4.7','4.7.1','4.7.2'
    $kb = $null
    $v2 = '2.0.50727.9192'
    $v4 = if ($legacy) { '4.7.4152.0' } elseif ($Line -eq '4.8') { '4.8.4813.0' } elseif ($Line -eq '4.8.1') { '4.8.9366.0' }
    switch ($Build) {
        14393 {
            $v2 = '2.0.50727.8990'
            if ($legacy) { $kb = 'KB5134786' }
            if ($Line -eq '4.8') { $kb='KB5137295'; if ($Net35) { $kb=@($kb,'KB5134786') } }
        }
        17763 {
            $v2 = '2.0.50727.9077'
            if ($legacy -and ($ProductType -ne 1 -or $Line -eq '4.7.2')) { $kb = 'KB5137290' }
            if ($Line -eq '4.8') { $kb = 'KB5137289' }
        }
        { $_ -in 19044,19045 } {
            if ($Line -eq '4.8') { $kb='KB5137288' }
            if ($Line -eq '4.8.1') { $kb='KB5137285' }
        }
        20348 {
            if ($Line -eq '4.8') { $kb='KB5137287' }
            if ($Line -eq '4.8.1') { $kb='KB5137284' }
        }
        { $_ -in 26100,26200 } { if ($Line -eq '4.8.1') { $kb='KB5137282' } }
        26300 { if ($Line -eq '4.8.1') { $kb='KB5137299'; $v4='4.8.10011.0' } }
        28000 {
            if ($Line -eq '4.8.1') { $kb='KB5137297'; if ($Net35) { $kb=@($kb,'KB5138063') } }
        }
    }
    if ($kb) { [pscustomobject]@{ KBs=@($kb); CLR2=$v2; CLR4=$v4 } }
}

function Get-VersionResult([string]$FileVersion, $Base) {
    $v = $FileVersion -as [version]
    $min = $null
    if ($v -and $Base) {
        if ($v.Major -eq 2 -and $v.Minor -eq 0 -and $v.Build -eq 50727) { $min=$Base.CLR2 }
        if ($v.Major -eq 4 -and $v.Minor -in 6,7,8) { $min=$Base.CLR4 }
    }
    $state = if (!$min -or $v.Revision -lt 0) { 'UNKNOWN' }
        elseif ($v -lt [version]$min) { 'OLD' }
        elseif (($min -like '4.7.*' -and $v.Minor -ne 7) -or
                ($min -eq '4.8.4813.0' -and $v.Build -ge 9000) -or
                ($min -eq '4.8.9366.0' -and $v.Build -ge 10000)) { 'UNKNOWN' }
        else { 'FIXED' }
    [pscustomobject]@{ Version=$FileVersion; Minimum=$min; State=$state }
}

function Get-RestartState($Updates, $BootUtc, $Pending) {
    if (@($Pending).Count -gt 0) { return 'PENDING' }
    if (!$BootUtc -or !$Updates) { return 'UNKNOWN' }
    $boot = [datetimeoffset]::Parse($BootUtc).UtcDateTime
    $unclear = $false
    foreach ($u in $Updates) {
        if (!$u.InstalledUtc) { $unclear=$true; continue }
        $installed = [datetimeoffset]::Parse($u.InstalledUtc).UtcDateTime
        if ($u.Precision -eq 'Day') {
            # QFE often exposes the date only. Never infer ordering within that day.
            # QFE 常常只记录安装日期，同一天内无法确认更新和重启的先后顺序。
            if ($boot.ToLocalTime().Date -eq $installed.ToLocalTime().Date) { $unclear=$true; continue }
        }
        if ($boot -le $installed) { return 'PENDING' }
    }
    if ($unclear) { return 'UNKNOWN' }
    return 'VERIFIED'
}

function Get-Decision($Data) {
    $old = @($Data.Disk | Where-Object State -eq 'OLD').Count
    $diskUnknown = !$Data.Disk.Count -or @($Data.Disk | Where-Object State -ne 'FIXED').Count
    $stale = @($Data.Workers | Where-Object State -eq 'OLD').Count
    $unknownWorker = @($Data.Workers | Where-Object State -ne 'FIXED').Count
    $patchGaps = @($Data.Gaps.Keys | Where-Object { $_ -match '^(Host|Update|DLL|Worker) \|' }).Count
    $allUpdates = $Data.Baseline -and $Data.Updates -and
        !@($Data.Baseline.KBs | Where-Object { $_ -notin $Data.Updates.KB }).Count -and
        !@($Data.Updates | Where-Object { !$_.Found }).Count
    $patch = if ($old -or ($stale -and ($diskUnknown -or !$allUpdates))) { 'VULNERABLE_UNPATCHED' }
        elseif ($allUpdates -and !$diskUnknown -and ($stale -or $Data.Restart -eq 'PENDING')) { 'PATCHED_PENDING_RESTART' }
        elseif (!$Data.Baseline -or !$Data.Elevated -or $patchGaps -or $diskUnknown -or $unknownWorker -or
                $Data.Restart -ne 'VERIFIED' -or !$allUpdates) { 'UNKNOWN' }
        else { 'PATCHED' }

    $signals = 0
    foreach ($k in $Data.Counts.Keys) { if ($k -ne 'Inventory') { $signals += $Data.Counts[$k] } }
    if ($Data.Counts.Incident) {
        $rank='紧急'; $code=5; $action='存在关联入侵线索。立即保全证据并启动应急复核，评估隔离和 MachineKey 轮换。'
    } elseif ($Data.WebServiceInstalled -eq $false -and $patch -eq 'VULNERABLE_UNPATCHED') {
        $rank='警告'; $code=6; $action='未安装 IIS 万维网发布服务（W3SVC），发现低于修复基线的 .NET 组件。仍需更新组件，并核对其他使用 ASP.NET 运行时编译的应用。'
    } elseif ($Data.WebServiceInstalled -ne $true) {
        $rank='待核实'; $code=2
        $action=if ($null -eq $Data.WebServiceInstalled) { '无法确认 IIS Web 服务安装状态。请核对服务、角色和访问权限，再评估组件风险。' }
            else { '未安装 IIS 万维网发布服务（W3SVC）。请单独核对 .NET 补丁及其他应用的适用性。' }
    } elseif ($patch -eq 'VULNERABLE_UNPATCHED') {
        $rank='高危'; $code=1; $action='发现低于修复基线的组件。核对适用 .NET 更新，完成整机重启后复查。'
    } elseif ($patch -eq 'PATCHED_PENDING_RESTART') {
        $rank='较高'; $code=4; $action='检测到待重启标志、更新后未重启或进程旧版本。核对更新并安排整机重启后复查。'
    } elseif ($patch -ne 'PATCHED' -or $signals -or $Data.Gaps.Count -or $Data.AspNet -ne '有相关配置') {
        $rank='待核实'; $code=2; $action='核对适用范围、补丁证据和采集缺口，结合 HIDS、EDR、WAF 与变更记录复核线索。'
    } else {
        $rank='已修复'; $code=0; $action='补丁与重启证据符合基线，本次范围内未发现入侵线索。保留报告并复核外部审计记录。'
    }
    if ($signals -and ($code -in 1,4,6 -or ($code -eq 2 -and $Data.WebServiceInstalled -ne $true))) {
        $action+=' 同时发现需复核的线索，先保全日志和主机证据。'
    }
    [pscustomobject]@{ PatchState=$patch; PatchStateZh=$NemesLabelsZh.PatchState[$patch]; Risk=$rank; ExitCode=$code; Advice=$action }
}

# Reject UNC, mapped drives, device paths, streams and links before opening any file.
# 打开文件前排除网络共享、映射盘、设备路径、备用数据流和链接。
function Resolve-LocalPath([string]$Path, [switch]$AllowMissing) {
    if ($Path -notmatch '^[a-zA-Z]:[\\/]' -or $Path.Substring(2) -match '[:*?"<>|\x00-\x1f]' -or
        $Path -match '(?:^|[\\/])(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|[\\/]|$)') { throw '非本机绝对路径' }
    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($full)
    if ([IO.DriveInfo]::new($root).DriveType -ne [IO.DriveType]::Fixed) { throw '非本机固定盘' }
    $cur = $root
    foreach ($segment in $full.Substring($root.Length).Split('\')) {
        if (!$segment) { continue }
        $cur = [IO.Path]::Combine($cur,$segment)
        try { $attrs=[IO.File]::GetAttributes($cur) }
        catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
            if ($AllowMissing) { return $full }
            throw
        }
        if ($attrs -band [IO.FileAttributes]::ReparsePoint) { throw '重解析点' }
    }
    return $full
}

function Read-Registry([string]$Key) {
    if (Test-Path -LiteralPath $Key -ErrorAction Stop) { Get-ItemProperty -LiteralPath $Key -ErrorAction Stop }
}

function Get-HostEvidence {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $r.Elevated = [Security.Principal.WindowsPrincipal]::new($id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (!$r.Elevated) { Add-Gap Host '当前未提权，使用管理员权限复查' }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec 15 -ErrorAction Stop
        $r.OS = "$($os.Caption) $($os.Version)"
        $r.Build = [int]$os.BuildNumber
        $r.ProductType = [int]$os.ProductType
        $r.BootUtc = $os.LastBootUpTime.ToUniversalTime().ToString('o')
    } catch { Add-Gap Host '系统版本或上次启动时间不可读' }
    $ndp = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'
    $r.Release = [int](Read-Registry "$ndp\v4\Full").Release
    $r.Net4 = Get-NetLine $r.Release
    $r.Net35 = (Read-Registry "$ndp\v3.5").Install -eq 1
    $r.Baseline = Get-Baseline $r.Build $r.ProductType $r.Net4 $r.Net35
    if (!$r.Baseline) { Add-Gap Host '未匹配 MSRC 产品与 .NET 分支，旧版系统需单独核实支持状态' }
    foreach ($pair in @(
        @{Label='CBS'; Key='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'},
        @{Label='WU'; Key='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'}
    )) {
        if (Test-Path -LiteralPath $pair.Key -ErrorAction Stop) { $r.Pending += $pair.Label }
    }
}

function Get-UpdateEvidence {
    if (!$r.Baseline) { return }
    $qfe = @()
    try { $qfe = @(Get-HotFix -ErrorAction Stop) }
    catch { Add-Gap Update '无法读取本机 QFE 补丁清单' }
    $times = @{}
    try {
        $filter = @{ LogName='System'; ProviderName='Microsoft-Windows-WindowsUpdateClient'; Id=19
            StartTime=[datetime]::new(2026,12,8,0,0,0,[DateTimeKind]::Utc) }
        Get-WinEvent -FilterHashtable $filter -MaxEvents 2000 -ErrorAction Stop | ForEach-Object {
            foreach ($match in [regex]::Matches($_.ToXml(), '(?i)\bKB\d{7,8}\b')) {
                if (!$times.ContainsKey($match.Value)) { $times[$match.Value]=$_.TimeCreated.ToUniversalTime() }
            }
        }
    } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Add-Gap Update '更新成功事件 19 不可读' } }
    $r.Updates = @(foreach ($kb in $r.Baseline.KBs) {
        $hit = $qfe | Where-Object HotFixID -eq $kb | Select-Object -First 1
        $date = $null
        try { if ($hit.InstalledOn) { $date = ([datetime]$hit.InstalledOn).Date } } catch { $date=$null }
        $when = $times[$kb]
        $precision = 'Event19'
        if ($date -and (!$when -or $date -gt $when.ToLocalTime().Date)) {
            $when = $date.ToUniversalTime()
            $precision = 'Day'
        }
        if (!$when) { $precision='Unknown' }
        if (!$hit -and !$when) { Add-Gap Update "未检出 $kb，核实替代更新或安装记录" }
        [pscustomobject]@{ KB=$kb; Found=[bool]($hit -or $when); QFE=[bool]$hit
            InstalledUtc=if ($when) { $when.ToString('o') }; Precision=$precision }
    })
    $r.Restart = Get-RestartState $r.Updates $r.BootUtc $r.Pending
    if ($r.Restart -eq 'UNKNOWN') { Add-Gap Update '无法证明整机启动晚于所有适用补丁' }
}

function Get-DllVersion([string]$Path) {
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo((Resolve-LocalPath $Path))
    "$($info.FileMajorPart).$($info.FileMinorPart).$($info.FileBuildPart).$($info.FilePrivatePart)"
}

function Get-DiskEvidence {
    $files = @{}
    foreach ($fw in 'Framework','Framework64') {
        foreach ($ver in 'v2.0.50727','v4.0.30319') {
            $files["$env:windir\Microsoft.NET\$fw\$ver\System.Web.dll"] = $true
        }
    }
    foreach ($dir in "$env:windir\assembly","$env:windir\Microsoft.NET\assembly") {
        foreach ($gac in 'GAC_32','GAC_64','GAC_MSIL','GAC') {
            try {
                $root = Resolve-LocalPath "$dir\$gac\System.Web" -AllowMissing
                if (!(Test-Path -LiteralPath $root -PathType Container -ErrorAction Stop)) { continue }
                foreach ($sub in [IO.Directory]::EnumerateDirectories($root)) {
                    if ($files.Count -ge 100) { Add-Gap DLL 'GAC 目录过多'; break }
                    $files["$sub\System.Web.dll"] = $true
                }
            } catch { Add-Gap DLL 'GAC 路径不可读或存在重解析点' }
        }
    }
    foreach ($path in ($files.Keys | Sort-Object)) {
        try {
            $safe = Resolve-LocalPath $path -AllowMissing
            if (!(Test-Path -LiteralPath $safe -PathType Leaf -ErrorAction Stop)) { continue }
            $result = Get-VersionResult (Get-DllVersion $safe) $r.Baseline
            $bits = if ($path -match '\\(GAC_64|Framework64)\\') { '64' }
                elseif ($path -match '\\(GAC_32|Framework)\\') { '32' } else { 'MSIL' }
            $clr = if ($path -match '\\(v?2\.0\.|v2\.0_)') { '2' } else { '4' }
            if (!$result.Version.StartsWith("$clr.") -or $result.State -eq 'UNKNOWN') { Add-Gap DLL 'DLL 文件版本与可核实的分支不一致' }
            if ($clr -eq '2' -and !$r.Net35) { Add-Gap DLL '检测到 CLR2 文件，.NET 3.5 安装状态待核实' }
            $r.Disk.Add([pscustomobject]@{Path=$safe; CLR=$clr; Bits=$bits; Version=$result.Version; Minimum=$result.Minimum; State=$result.State})
        } catch { Add-Gap DLL 'System.Web.dll 读取失败' }
    }
    $branches = @('4')
    if ($r.Net35) { $branches += '2' }
    foreach ($branch in $branches) {
        foreach ($bit in '32','64') {
            if ($bit -eq '64' -and ![Environment]::Is64BitOperatingSystem) { continue }
            if (!@($r.Disk | Where-Object { $_.CLR -eq $branch -and $_.Bits -in $bit,'MSIL' }).Count) {
                Add-Gap DLL "缺少 CLR$branch $bit 位 System.Web.dll 证据"
            }
        }
    }
}

function Read-SafeXml($Path) {
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 16777216
    $stream = [IO.File]::Open((Resolve-LocalPath $Path),'Open','Read','ReadWrite, Delete')
    try {
        $reader = [Xml.XmlReader]::Create($stream,$settings)
        try {
            $doc = [xml]::new()
            $doc.XmlResolver = $null
            $doc.Load($reader)
            return $doc
        } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}

function Get-EmbeddedSigner($Path) {
    # No chain building, CRL retrieval or trust decision. Catalog-only files may have no embedded certificate.
    # 仅提取嵌入证书，不构建信任链或联网查询吊销列表。目录签名文件可能没有嵌入证书。
    try {
        $cert = [Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($Path)
        try { return $cert.Subject } finally { $cert.Dispose() }
    } catch { return '无可读嵌入证书（含可能的目录签名）' }
}

function Add-Root($Map, [string]$Path, [string]$Area) {
    try {
        $full=Resolve-LocalPath ([Environment]::ExpandEnvironmentVariables($Path))
        if ($full.Length -le 3 -or ![IO.Directory]::Exists($full)) { throw '无效目录' }
        $Map[$full.TrimEnd('\')] = $Area
    } catch { Add-Gap $Area '目录不可访问、为盘根、非本地固定盘或含重解析点，已跳过' }
}

function Get-IisInstallation {
    # Web service, IIS components and log settings are independent observations.
    # 分开核实服务、组件和日志。服务停止、无站点或无 W3C 日志均不等于卸载 IIS。
    $service=$null; $registered=$null; $serviceMissing=$false
    try {
        $service=Get-Service -Name W3SVC -ErrorAction Stop
        $serviceMissing=($null -eq $service)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') { $serviceMissing=$true }
        else { Add-Gap IIS '服务管理器无法读取 W3SVC' }
    }
    try { $registered=Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC' -ErrorAction Stop }
    catch { Add-Gap IIS 'W3SVC 服务注册表不可读' }
    if ($service) {
        $r.WebServiceInstalled=$true; $r.W3SVC=[string]$service.Status
        $r.IISEvidence+='W3SVC 服务'
    }
    if ($registered) {
        $r.IISEvidence+='W3SVC 注册表'
        if (!$service -and !$serviceMissing) { $r.WebServiceInstalled=$true; $r.W3SVC='已注册，状态未知' }
        if ($serviceMissing) { Add-Gap IIS 'W3SVC 注册表与服务管理器结果不一致' }
    } elseif ($registered -eq $false -and $serviceMissing -and $r.Elevated) {
        $r.WebServiceInstalled=$false; $r.W3SVC='未安装'
    }
    if ($null -eq $r.WebServiceInstalled) { Add-Gap IIS '无法核实 W3SVC 是否安装' }

    $readOK=$true; $iis=$null; $comp=$null
    try { $iis=Read-Registry 'HKLM:\SOFTWARE\Microsoft\InetStp' }
    catch { $readOK=$false; Add-Gap IIS '无法读取 IIS 版本注册表' }
    try { $comp=Read-Registry 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' }
    catch { $readOK=$false; Add-Gap IIS '无法读取 IIS 组件清单' }
    if ($iis) {
        $r.IISEvidence+='InetStp 安装信息'
        if ($iis.MajorVersion -and $null -ne $iis.MinorVersion) { $r.IIS="$($iis.MajorVersion).$($iis.MinorVersion)" }
        elseif ($iis.VersionString) { $r.IIS=[string]$iis.VersionString }
    }
    if ($comp -and ($comp.W3SVC -eq 1 -or $comp.ASPNET45 -eq 1 -or $comp.ASPNET -eq 1 -or $comp.WebServer -eq 1)) {
        $r.IISEvidence+='InetStp 组件'
    }
    if ($comp.ASPNET45 -eq 1 -or $comp.ASPNET -eq 1) { $r.AspNet='有相关配置' }
    if (!$service -or !$iis) {
        try {
            $features=Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='IIS-WebServerRole' OR Name='IIS-WebServer'" -OperationTimeoutSec 15 -ErrorAction Stop
            foreach ($feature in $features) {
                if ($feature.InstallState -eq 1) { $r.IISEvidence+="Windows 功能 $($feature.Name)" }
            }
        } catch { $readOK=$false; Add-Gap IIS '无法读取 Windows 的 IIS 可选功能状态' }
    }
    if ($r.IISEvidence.Count) {
        $r.IISInstalled=$true
        if ($r.IIS -eq '未知') { $r.IIS='已检出组件，版本未知' }
    } elseif ($readOK -and $r.WebServiceInstalled -eq $false) {
        $r.IISInstalled=$false; $r.IIS='未检出'
    }
}

function Get-IisEvidence {
    Get-IisInstallation
    $config = "$env:windir\System32\inetsrv\config"
    $appHost = Resolve-LocalPath "$config\applicationHost.config" -AllowMissing
    $hasConfig=Test-Path -LiteralPath $appHost -PathType Leaf -ErrorAction Stop
    $redir = Resolve-LocalPath "$config\redirection.config" -AllowMissing
    if (Test-Path -LiteralPath $redir) {
        $redirect = (Read-SafeXml $redir).SelectSingleNode('/configuration/configurationRedirection')
        if ($redirect -and $redirect.GetAttribute('enabled') -in 'true','1') {
            Add-Gap IIS 'IIS 使用共享配置，未访问外部位置'
            return
        }
    }
    if (!$hasConfig) {
        if ($r.IISInstalled -ne $false) { Add-Gap IIS '未找到 applicationHost.config，无法核对站点' }
        else { $r.W3CLogging='不适用'; $r.AspNet='未检出 IIS 配置' }
        return
    }
    $xml = Read-SafeXml $appHost
    if (!$xml.SelectSingleNode('/configuration/system.applicationHost')) { Add-Gap IIS '站点配置格式无法识别'; return }
    $r.IISEvidence+='applicationHost.config'
    if ($r.IISInstalled -ne $true) {
        $r.IIS='检出 IIS 配置，安装状态待核实'; $r.IISInstalled=$null
        Add-Gap IIS '仅有 IIS 配置文件，需排除卸载后的残留配置'
    }
    if ($xml.SelectSingleNode('//*[@configSource]')) { Add-Gap IIS '配置引用外部文件，未展开' }
    $asp = $r.AspNet -eq '有相关配置'
    foreach ($handler in $xml.SelectNodes('//handlers/add')) {
        if ($handler.type -like 'System.Web.*' -or $handler.scriptProcessor -like '*aspnet_isapi.dll*') { $asp=$true }
    }
    $r.AspNet = if ($asp) { '有相关配置' } else { '未检出全局 ASP.NET 注册，需核对应用配置' }
    $sites = $xml.SelectSingleNode('/configuration/system.applicationHost/sites')
    $central = $xml.SelectSingleNode('/configuration/system.applicationHost/log')
    $centralMode = $central.centralLogFileMode -and $central.centralLogFileMode -ne 'Site'
    if ($centralMode) { Add-Gap IISLog '集中日志模式，需核对额外日志路径' }
    $w3cCount=0
    foreach ($site in $xml.SelectNodes('/configuration/system.applicationHost/sites/site')) {
        foreach ($vdir in $site.SelectNodes('application/virtualDirectory')) {
            Add-Root $webDirs $vdir.physicalPath 'Web'
        }
        $opts=@{directory='%SystemDrive%\inetpub\logs\LogFiles';enabled='true';logFormat='W3C'}
        foreach ($node in $sites.SelectSingleNode('siteDefaults/logFile'),$site.SelectSingleNode('logFile')) {
            if (!$node) { continue }
            foreach ($attr in 'directory','enabled','logFormat') {
                if ($node.HasAttribute($attr)) { $opts[$attr]=$node.GetAttribute($attr) }
            }
        }
        $mode=if ($centralMode) { $central.centralLogFileMode } elseif ($opts.enabled -in 'false','0') { '已关闭' } else { $opts.logFormat }
        $r.Sites.Add([pscustomobject]@{Name=$site.GetAttribute('name'); Id=$site.id; Apps=$site.SelectNodes('application').Count; LogFormat=$mode})
        if ($centralMode) { continue }
        if ($mode -ne 'W3C') { Add-Gap IISLog '站点关闭日志或使用非 W3C 格式'; continue }
        $w3cCount++
        if ($site.id -notmatch '^\d+$') { Add-Gap IISLog '站点缺少有效 ID'; continue }
        Add-Root $logDirs "$($opts.directory)\W3SVC$($site.id)" 'IISLog'
    }
    $r.W3CLogging=if ($centralMode) { "集中模式 $($central.centralLogFileMode)" }
        elseif (!$r.Sites.Count) { '未配置站点' }
        elseif (!$w3cCount) { '已关闭或使用其他格式' }
        else { "$w3cCount / $($r.Sites.Count) 个站点配置 W3C" }
    if (!$r.Sites.Count) { Add-Gap IIS '没有可核对的站点配置' }
    foreach ($m in $xml.SelectNodes('/configuration/system.webServer/globalModules/add')) {
        try {
            $modulePath=Resolve-LocalPath ([Environment]::ExpandEnvironmentVariables($m.image))
            $signer=Get-EmbeddedSigner $modulePath
            $r.Modules.Add([pscustomobject]@{ Name=$m.GetAttribute('name'); Path=$modulePath; EmbeddedSigner=$signer })
            if ($modulePath -match '[\\/](?:Temp|Users[\\/]Public|AppData)[\\/]') {
                Add-Finding Persistence 'IIS 全局模块从临时、公共或用户数据目录加载' $modulePath $null $signer
            } elseif ($signer -notmatch '(?i)\bO=Microsoft Corporation(?:,|$)') {
                Add-Finding Inventory '第三方模块或无可读嵌入证书，供核对模块清单' $modulePath $null $signer
            }
        } catch { Add-Gap Modules '全局模块文件不可读或不在本机' }
    }
}

function Test-ChildName([string]$Name) {
    return $Name -match '^(?:cmd|powershell(?:_ise)?|pwsh|cscript|wscript|mshta|rundll32|regsvr32|certutil|bitsadmin|whoami|net1?|nltest|schtasks|wmic|curl|msbuild|netstat|procdump(?:64)?)\.exe$'
}

function Add-ChildObservation([string]$Image, [string]$CommandLine, $ChildId, [datetime]$At, $Reference, $ParentGuid) {
    # Do not export command lines. A tool name by itself is inventory, not proof of abuse.
    # 命令行仅在内存中核对。单独的工具名只进入普通清单，保留同一工作进程的关联分析。
    $name=$Image -replace '^.*[\\/]', ''
    if (!$name) { return }
    $tool=Test-ChildName $name
    $unusualPath=$Image -match '[\\/](?:Temp|Users[\\/]Public|AppData)[\\/]'
    $kind='Inventory'
    if ($unusualPath) {
        $kind='Process'; $reason='子进程映像位于临时、公共或用户数据目录'
    } elseif ($name -eq 'vbc.exe') {
        $reason='VB 编译器，可由正常页面编译触发'
    } elseif (!$tool) { return }
    elseif ($CommandLine -match '(?:^|\s)-(?:enc|encodedcommand)(?:\s|:)' -or
            $CommandLine -match '[\\/](?:temp|users[\\/]public|appdata)[\\/][^"\r\n]{0,240}\.(?:exe|ps1|cmd|bat|vbs|hta|js)\b' -or
            ($name -match '^(?:mshta|regsvr32|rundll32|certutil|bitsadmin)\.exe$' -and $CommandLine -match 'https?://')) {
        $kind='Process'; $reason='工具调用同时出现编码命令、临时目录程序或异常远程参数'
    } else { $reason='仅观察到工具启动，未取得其他异常证据' }

    if ($ParentGuid) {
        if ($name -eq 'vbc.exe') { Add-Trace $ParentGuid Compiler $At }
        if ($kind -eq 'Process' -or $name -match '^(?:cmd|powershell|pwsh|cscript|wscript|mshta)\.exe$') {
            Add-Trace $ParentGuid Child $At
        }
    }
    # Sysmon and Security use decimal and hexadecimal PIDs respectively.
    # 同一进程可能出现在多种审计源中，按名称、进程号和启动时间合并重复观察。
    if ($null -ne $processHits -and $ChildId -match '^(?:0x[0-9a-f]+|\d+)$') {
        $number=if ($ChildId -match '^0x') { [Convert]::ToInt64($ChildId,16) } else { [long]$ChildId }
        $key="$number|$name"
        $prev=$processHits[$key]
        if ($prev -and [math]::Abs(($At-$prev.At).TotalSeconds) -le 2 -and
            ($prev.Kind -eq 'Process' -or $kind -eq 'Inventory')) { return }
        $processHits[$key]=@{At=$At;Kind=$kind}
    }
    Add-Finding $kind "w3wp.exe 启动 $name，$reason" $Reference $At.ToString('o')
}

function Add-Trace($Guid, $Type, [datetime]$At) {
    if (!$Guid -or $Guid -eq '{00000000-0000-0000-0000-000000000000}') { return }
    if (!$traces.ContainsKey($Guid)) { $traces[$Guid]=[Collections.Generic.List[object]]::new() }
    $traces[$Guid].Add([pscustomobject]@{ Type=$Type; At=$At })
}

function Find-Correlations {
    # A review threshold, not proof of exploitation. Only correlate within the same Sysmon process identity.
    # 仅按同一 Sysmon 进程标识关联事件。达到阈值需复核，不能直接确认入侵。
    foreach ($guid in $traces.Keys) {
        $window = [Collections.Generic.Queue[object]]::new()
        $n = @{ Compiler=0; Image=0; Child=0 }
        foreach ($t in ($traces[$guid] | Sort-Object At)) {
            while ($window.Count -and ($t.At-$window.Peek().At).TotalSeconds -gt 60) {
                $n[$window.Dequeue().Type]--
            }
            $window.Enqueue($t)
            $n[$t.Type]++
            if ($n.Compiler -ge 3 -and $n.Image -and $n.Child) {
                Add-Finding Incident '同一 IIS 工作进程 60 秒内出现多次 VB 编译、动态页面程序集加载及可疑子进程' "Sysmon $guid" $t.At.ToString('o')
                break
            }
        }
    }
}

function Read-AuditEvent([int]$Id, [datetime]$At, $Fields, $Record, $Channel) {
    $stamp = $At.ToString('o')
    $ref = "$Channel #$Record"
    if ($Id -in 1,4688) {
        $parent = $Fields.ParentImage
        $child = $Fields.Image
        if ($Id -eq 4688) { $parent=$Fields.ParentProcessName; $child=$Fields.NewProcessName }
        if (!$parent) { return }
        if ($parent -notmatch '(^|[\\/])w3wp\.exe$') { return }
        if ($Id -eq 1) { Add-ChildObservation $child $Fields.CommandLine $Fields.ProcessId $At $ref $Fields.ParentProcessGuid }
        else { Add-ChildObservation $child $Fields.CommandLine $Fields.NewProcessId $At $ref $null }
    } elseif ($Id -eq 7 -and $Fields.Image -match '[\\/]w3wp\.exe$') {
        $path = $Fields.ImageLoaded
        if ($path -match '[\\/]App_Web_default\.aspx\..+\.dll$') { Add-Trace $Fields.ProcessGuid Image $At }
        if ($path -match '[\\/]System\.Web(?:\.ni)?\.dll$') {
            $ver = [regex]::Match([string]$Fields.FileVersion,'^\s*(\d+\.\d+\.\d+\.\d+)\b').Groups[1].Value
            $procKey = [string]$Fields.ProcessId
            if (!$loads.ContainsKey($procKey)) { $loads[$procKey]=[Collections.Generic.List[object]]::new() }
            $loads[$procKey].Add([pscustomobject]@{At=$At; Path=$path; Version=$ver; Record=$Record})
        }
    } elseif ($Id -in 4728,4732,4756 -and $Fields.TargetSid -match '^S-1-5-(?:32-544|21-[\d-]+-(?:512|518|519))$') {
        Add-Finding Account "高权限组新增成员，事件 $Id" $ref $stamp
    } elseif ($Id -in 4720,4728,4732,4756,4698,4702) {
        Add-Finding Inventory "账户、组或计划任务变更，事件 $Id，供核对变更记录" $ref $stamp
    } elseif ($Id -eq 1102) {
        Add-Finding Persistence '安全日志被清除，事件 1102' $ref $stamp
        Add-Gap Security '审计窗口内安全日志被清除'
    } elseif ($Id -in 1116,1117 -and $Fields['Threat Name'] -match 'IISNemes|WebShell|Backdoor:ASP') {
        Add-Finding Defender "相关 Defender 检测或处置，事件 $Id（核对是否已拦截）" $ref $stamp
    }
}

function Get-AuditChannel($Label, $Channel, [int[]]$Ids) {
    $row = [pscustomobject]@{ Name=$Label; Count=0; OldestUtc=$null; WithParent=0; State='未完成' }
    $r.Channels.Add($row)
    if (Test-Expired) { return }
    try {
        $first = Get-WinEvent -LogName $Channel -Oldest -MaxEvents 1 -ErrorAction Stop
        $oldest = $first.TimeCreated.ToUniversalTime()
        $row.OldestUtc=$oldest.ToString('o')
        if ($oldest -gt $since) { Add-Gap $Label '通道保留时间不足' }
    } catch { Add-Gap $Label '事件通道未启用、为空或不可读'; return }
    try {
        $filter = @{LogName=$Channel; Id=$Ids; StartTime=$since; EndTime=$until}
        Get-WinEvent -FilterHashtable $filter -MaxEvents ($MaxEvents+1) -ErrorAction Stop | ForEach-Object {
            if ($row.Count -ge $MaxEvents) { $row.State='截断'; Add-Gap $Label '超过事件读取上限'; return }
            if (($row.Count % 128) -eq 0 -and (Test-Expired)) { throw '超时' }
            $row.Count++
            $entry = [xml]$_.ToXml()
            $fields = @{}
            foreach ($d in $entry.Event.EventData.Data) {
                if ($d.Name) { $fields[$d.Name]=$d.InnerText }
            }
            if ($fields.ParentImage -or $fields.ParentProcessName) { $row.WithParent++ }
            Read-AuditEvent $_.Id $_.TimeCreated.ToUniversalTime() $fields $_.RecordId $Label
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            Add-Gap $Label '历史事件读取或解析中断'; return
        }
    }
    if ($row.State -ne '截断') { $row.State='已读取' }
    if ($Label -in 'Security4688','Sysmon1' -and !$row.WithParent) { Add-Gap $Label '无可用的父进程审计记录' }
    if ($Label -eq 'Sysmon7' -and !$row.Count) { Add-Gap $Label '未见模块加载事件' }
}

function Get-WorkerRow($ProcessId, [datetime]$Started, $ModulePath, $PathVersion, $Events) {
    # FileVersionInfo comes from the current path. Sysmon 7 captures the version at load time.
    # FileVersionInfo 反映当前文件版本，Sysmon 事件 7 记录模块加载时的版本。
    $current = Get-VersionResult $PathVersion $r.Baseline
    $hits = @($Events | Where-Object { $_ -and $_.At -ge $Started -and $_.Path -eq $ModulePath })
    $versions = @($hits | ForEach-Object { Get-VersionResult $_.Version $r.Baseline })
    $state = if (@($versions | Where-Object State -eq 'OLD').Count) { 'OLD' }
        elseif (!$versions.Count -or @($versions | Where-Object State -ne 'FIXED').Count -or $current.State -ne 'FIXED') { 'UNKNOWN' }
        else { 'FIXED' }
    [pscustomobject]@{ WorkerPID=$ProcessId; StartedUtc=$Started.ToString('o'); Module=$ModulePath
        PathVersion=$PathVersion; LoadVersion=($versions.Version -join ','); State=$state
        Sysmon7=($hits.Record -join ',') }
}

function Get-LiveProcesses {
    $procs = @(Get-CimInstance -ClassName Win32_Process -Property Name,ProcessId,ParentProcessId,CreationDate,ExecutablePath -OperationTimeoutSec 15 -ErrorAction Stop)
    if (!$procs.Count) { Add-Gap Worker '进程清单为空'; return }
    foreach ($worker in ($procs | Where-Object Name -eq 'w3wp.exe')) {
        if ($r.IISEvidence -notcontains 'w3wp.exe 进程') { $r.IISEvidence+='w3wp.exe 进程' }
        if ($r.IISInstalled -ne $true) {
            $r.IISInstalled=$null; $r.IIS='检出 w3wp.exe，安装状态待核实'
            if ($r.W3CLogging -eq '不适用') { $r.W3CLogging='未知' }
        }
        if ($r.WebServiceInstalled -eq $false) {
            $r.WebServiceInstalled=$null; $r.W3SVC='未检出服务但存在工作进程'
            Add-Gap IIS '发现 w3wp.exe，需核对进程来源与服务状态'
        }
        $procId = $worker.ProcessId
        foreach ($child in $procs) {
            if ($child.ParentProcessId -ne $procId -or !$child.CreationDate -or !$worker.CreationDate -or $child.CreationDate -lt $worker.CreationDate) { continue }
            $image=if ($child.ExecutablePath) { $child.ExecutablePath } else { $child.Name }
            $command=$null
            if (Test-ChildName $child.Name) {
                try {
                    $detail=Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$([int]$child.ProcessId)" -Property CreationDate,CommandLine -OperationTimeoutSec 5 -ErrorAction Stop
                    if ($detail.CreationDate -eq $child.CreationDate) { $command=$detail.CommandLine }
                } catch { Add-Gap Worker '无法补充核对工作进程的子进程参数' }
            }
            Add-ChildObservation $image $command $child.ProcessId $child.CreationDate.ToUniversalTime() "PID $procId -> $($child.ProcessId)" $null
        }
        try {
            $proc = Get-Process -Id $procId -ErrorAction Stop
            if ($proc.ProcessName -ne 'w3wp') { throw '进程变更' }
            $start = $proc.StartTime.ToUniversalTime()
            $paths = @($proc.Modules | Where-Object { $_.ModuleName -match '^System\.Web(?:\.ni)?\.dll$' } | ForEach-Object FileName)
            if (!$paths.Count) { throw '未枚举到 System.Web 模块' }
            foreach ($path in $paths) {
                $diskVersion = $null
                try { $diskVersion=Get-DllVersion $path } catch { Add-Gap Worker '无法读取模块路径版本' }
                $entry = Get-WorkerRow $procId $start $path $diskVersion $loads[[string]$procId]
                $r.Workers.Add($entry)
                if ($entry.State -eq 'UNKNOWN') { Add-Gap Worker '缺少可核实的 Sysmon 7 加载版本或路径版本' }
            }
        } catch {
            Add-Gap Worker '无法枚举 System.Web 模块，可能未加载、进程退出或权限/位数受限'
            $r.Workers.Add([pscustomobject]@{ WorkerPID=$procId; StartedUtc=$null; Module='未核实'; PathVersion=$null; LoadVersion=$null; State='UNKNOWN'; Sysmon7=$null })
        }
    }
}

function Get-OtherEvidence {
    try {
        $p = Get-MpPreference -ErrorAction Stop
        $r.DefenderExclusions = [pscustomobject]@{ Paths=@($p.ExclusionPath | Where-Object { $_ }).Count
            Processes=@($p.ExclusionProcess | Where-Object { $_ }).Count
            Extensions=@($p.ExclusionExtension | Where-Object { $_ }).Count }
        if ($p.DisableLocalAdminMerge) { Add-Gap Defender '需核对集中管理的排除策略' }
        if ($p.ExclusionPath -or $p.ExclusionProcess -or $p.ExclusionExtension) {
            $sensitive=($p.ExclusionProcess -match '(?:^|[\\/])w3wp\.exe$') -or ($p.ExclusionExtension -match '^\*?\.?(?:aspx?|ashx|asmx)$') -or
                ($p.ExclusionPath -match '^(?:[A-Z]:\\\*?|.*\\(?:inetpub\\wwwroot|Windows\\Temp|Users\\Public)\\?\*?)$')
            if ($sensitive) { Add-Finding Defender 'Defender 排除范围涉及站点、工作进程、脚本类型或敏感目录' '仅记录各类数量' $null $r.DefenderExclusions }
            else { Add-Finding Inventory '已配置 Defender 排除项，供核对策略' '仅记录各类数量' $null $r.DefenderExclusions }
        }
    } catch { Add-Gap Defender '无法读取 Defender 排除项' }
    try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            foreach ($a in $_.Actions) {
                $interpreter=$a.Execute -match '(?:^|[\\/])(?:powershell|pwsh|cmd|cscript|wscript|mshta)(?:\.exe)?"?$'
                if ($a.Execute -match '\\(?:temp|users\\public|inetpub\\wwwroot)\\' -or
                    ($interpreter -and $a.Arguments -match '\\(?:temp|users\\public|inetpub\\wwwroot)\\|-(?:enc|encodedcommand)\s|https?://')) {
                    Add-Finding Persistence '计划任务从敏感目录执行或通过解释器调用可疑参数' "$($_.TaskPath)$($_.TaskName)"
                    break
                }
            }
        }
    } catch { Add-Gap Tasks '无法完整读取计划任务' }
}

# Enumerate lazily, including hidden files. Do not descend through junctions or symlinks.
# 逐项遍历并包含隐藏文件，跳过目录联接点和符号链接。
function Get-TreeFiles([string]$Root, [string]$Area, [int]$Depth, $Budget) {
    $stack=[Collections.Generic.Stack[object]]::new()
    $stack.Push(@($Root,0))
    while ($stack.Count) {
        if (Test-Expired) { return }
        $node = $stack.Pop()
        try {
            $dir=[IO.DirectoryInfo]::new((Resolve-LocalPath $node[0]))
            foreach ($f in $dir.EnumerateFileSystemInfos()) {
                if ($Budget.Entries -le 0) { Add-Gap $Area '达到目录项数量上限'; return }
                $Budget.Entries--
                if (($Budget.Entries % 256) -eq 0 -and (Test-Expired)) { return }
                if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { Add-Gap $Area '跳过重解析点'; continue }
                if ($f.Attributes -band [IO.FileAttributes]::Directory) {
                    if ($node[1] -lt $Depth) { $stack.Push(@($f.FullName,($node[1]+1))) }
                    else { Add-Gap $Area '目录超出扫描深度' }
                } else { $f }
            }
        } catch { Add-Gap $Area '读取目录时出错，部分文件未覆盖' }
    }
}

function Get-RequestSignal([string]$Uri) {
    # Small, heuristic subset of public request indicators. No HTTP requests or payload reconstruction.
    # 仅匹配部分公开请求特征，不发送 HTTP 请求或还原载荷。
    # Split before decoding so user-entered search text cannot become a path indicator.
    # 先分离请求路径与查询内容，搜索词中的引号、换行或技术术语不单独判为攻击。
    $parts=$Uri -split '\?',2
    for ($p=0; $p -lt $parts.Count; $p++) {
        for ($i=0; $i -lt 2 -and $parts[$p].Contains('%'); $i++) {
            $parts[$p]=[Uri]::UnescapeDataString($parts[$p])
        }
    }
    $path=$parts[0]
    $s=($parts -join '?').Replace('+',' ')
    $vb = $s -match '(?:\bshared\s+sub\s+new\b|#end\s+externalsource\b)' -or
        ($s -match '\bshared\s+sub\b' -and $s -match '\bend\s+sub\b')
    $dot = $path -match '(?:^|[/\\])\.{2,}\s*[/\\]'
    $token = $path -match '/\([XS]\('
    $punct = $path -match '[\u201c\u201d\uff02"]|%u(?:201c|201d|ff02)'
    $newline = $path -match '[\r\n\u0085\u2028\u2029]|%u(?:2028|2029)'
    if (($vb -and ($dot -or $punct -or $newline)) -or ($punct -and $newline)) { return '路径中存在多项运行时编译异常特征' }
    if (($token -and $dot) -or ($path -match '[/\\]winsxs[/\\]' -and ($dot -or $punct))) { return '异常路径组合特征' }
}

function Read-RequestLog($File, $Row, $Budget, $Dates) {
    $path = Resolve-LocalPath $File.FullName
    $stream = [IO.File]::Open($path,'Open','Read','ReadWrite, Delete')
    try {
        $bytes = $stream.Length
        if ($bytes -gt $Budget.Bytes) {
            # Seek near the tail of oversized files. Retain the W3C field header, discard a partial line.
            # 大文件保留 W3C 字段头并读取尾部，跳过起始处不完整的行。
            Add-Gap $Row.Type '日志字节预算不足，仅检查文件尾部'
            $prefix = [byte[]]::new([int][math]::Min(8192L,[long]$Budget.Bytes))
            $got=$stream.Read($prefix,0,$prefix.Length)
            $header = [regex]::Match([Text.Encoding]::UTF8.GetString($prefix,0,$got),'(?im)^#Fields:[^\r\n]+').Value
            $Budget.Bytes=[math]::Max(0L,([long]$Budget.Bytes-$got))
            [void]$stream.Seek(($bytes-$Budget.Bytes),[IO.SeekOrigin]::Begin)
            $tail=$true
        } else { $header=''; $tail=$false }
        $left=[math]::Min([long]$bytes,[long]$Budget.Bytes)
        $Budget.Bytes -= $left
        $Row.Bytes += $left
        $Row.Files++
        $buf = [byte[]]::new(65536)
        $idx = $null
        $carry = ''
        $drop=$tail
        $lineNo=0
        $bad=0
        $headerPending=$header
        while ($left -gt 0) {
            if (Test-Expired) { return }
            $n=$stream.Read($buf,0,[int][math]::Min($left,65536L))
            if (!$n) { Add-Gap $Row.Type '日志读取中断'; break }
            $left-=$n
            # Retain bytes across chunks so UTF-8 sequences crossing buffer boundaries are decoded exactly once.
            # 保留跨缓冲区的字节，待 UTF-8 字符完整后再解码。
            $part = $carry + [Text.Encoding]::GetEncoding(28591).GetString($buf,0,$n)
            $lines=$part.Split("`n")
            $last=$lines.Length-1
            $carry=$lines[$last]
            if (!$left -and $carry.Length) { $last++ }
            if ($carry.Length -gt 65536) { $carry=''; $drop=$true; $bad++ }
            if ($headerPending) { $lines[0]=$headerPending; $headerPending=''; $drop=$false }
            for ($i=0; $i -lt $last; $i++) {
                $lineNo++
                if ($drop) { $drop=$false; continue }
                $line=$lines[$i].TrimEnd("`r")
                if (!$line) { continue }
                if ($lineNo -eq 1) { $line=$line -replace '^\xEF\xBB\xBF','' }
                if ($line.Length -gt 65536) { $bad++; continue }
                if ($line.StartsWith('#')) {
                    if ($line -like '#Fields:*') {
                        $names=$line.Substring(8).Trim() -split '\s+'
                        $idx=@{}
                        for ($j=0;$j -lt $names.Length;$j++) { $idx[$names[$j]]=$j }
                        if (!$idx.ContainsKey('date') -or !$idx.ContainsKey('time') -or
                            !($idx.ContainsKey('cs-uri-stem') -or $idx.ContainsKey('cs-uri'))) {
                            $idx=$null; $bad++
                        }
                    }
                    continue
                }
                if (!$idx) {
                    if ($Row.Type -eq 'HTTPERR') {
                        # Older HTTPERR formats omit cs-version between s-port and cs-method.
                        # 旧版 HTTPERR 在 s-port 与 cs-method 之间可能没有 cs-version 列。
                        $sample=$line -split '\s+',11
                        $pos=if ($sample[6] -match '^HTTP/' -or ($sample[6] -eq '-' -and $sample[7] -match '^[a-z]+$')) { 8 } else { 7 }
                        $idx=@{date=0;time=1;'cs-uri'=$pos;'sc-status'=($pos+1)}
                    }
                    else { $bad++; continue }
                }
                $fields=$line.Split([char[]]' ',[StringSplitOptions]::RemoveEmptyEntries)
                $uriIndex=if ($idx.ContainsKey('cs-uri-stem')) { $idx['cs-uri-stem'] } else { $idx['cs-uri'] }
                if ($fields.Length -le $uriIndex -or $fields.Length -le $idx.date -or $fields.Length -le $idx.time) { $bad++; continue }
                $day=$fields[$idx.date]
                $clock=$fields[$idx.time]
                if ($day -notmatch '^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])$' -or
                    $clock -notmatch '^(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?$') { $bad++; continue }
                $utc="$day $($clock.Substring(0,8))"
                if ([string]::CompareOrdinal($utc,$fromText) -lt 0 -or [string]::CompareOrdinal($utc,$toText) -gt 0) { continue }
                $Dates[$day]=$true
                $Row.Lines++
                if (!$Row.FirstUtc -or $utc -lt $Row.FirstUtc) { $Row.FirstUtc=$utc }
                if (!$Row.LastUtc -or $utc -gt $Row.LastUtc) { $Row.LastUtc=$utc }
                $uri=$fields[$uriIndex]
                if ($idx.ContainsKey('cs-uri-query')) {
                    if ($fields.Length -le $idx['cs-uri-query']) { $bad++; continue }
                    $uri+='?'+$fields[$idx['cs-uri-query']]
                }
                if ($uri -notmatch '%|/[(]|\\|\.\.|shared|#end|winsxs|[^\x00-\x7F]') { continue }
                if ($uri -match '[^\x00-\x7F]') { $uri=[Text.Encoding]::UTF8.GetString([Text.Encoding]::GetEncoding(28591).GetBytes($uri)) }
                $rule=Get-RequestSignal $uri
                if (!$rule) { continue }
                $status = if ($idx.ContainsKey('sc-status') -and $fields[$idx['sc-status']] -match '^\d{3}$') { $fields[$idx['sc-status']] }
                $location = if ($tail) { '尾部片段' } else { "行 $lineNo" }
                Add-Finding Request $rule "$path ($location)" $utc @{Status=$status;Source=$Row.Type}
            }
        }
        $Row.Malformed+=$bad
        if ($bad) { Add-Gap $Row.Type '存在过长、缺少字段或不可解析的日志行' }
    } finally { $stream.Dispose() }
}

function Get-LogEvidence {
    $budgets=@{ IISLog=@{Bytes=($MaxLogMB*1MB);Entries=$MaxFiles}; HTTPERR=@{Bytes=($MaxLogMB*1MB);Entries=$MaxFiles} }
    $seen=@{}
    $fromText=$since.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
    $toText=$until.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
    if ($logDirs.Values -notcontains 'IISLog' -and $r.IISInstalled -ne $false -and !($r.Gaps.Keys -like 'IISLog | *')) {
        Add-Gap IISLog '没有可读的站点日志目录'
    }
    if ($logDirs.Values -notcontains 'HTTPERR') { Add-Gap HTTPERR '没有可读的 HTTPERR 目录' }
    foreach ($dir in ($logDirs.Keys | Sort-Object Length -Descending)) {
        $type=$logDirs[$dir]
        $b=$budgets[$type]
        $row=[pscustomobject]@{Type=$type; Directory=$dir; Files=0; Bytes=0L; Lines=0; Malformed=0; FirstUtc=$null; LastUtc=$null; DaysSeen=0}
        $r.Logs.Add($row)
        $dates=@{}
        $logs = @(Get-TreeFiles $dir $type 4 $b | Where-Object { $_.LastWriteTimeUtc -ge $since -and $_.Extension -in '.log','.txt','.gz','.zip','.bz2' } | Sort-Object LastWriteTimeUtc -Descending)
        foreach ($f in $logs) {
            if (Test-Expired) { break }
            if ($seen.ContainsKey($f.FullName)) { continue }
            $seen[$f.FullName]=$true
            if ($f.Extension -notin '.log','.txt') { Add-Gap $type '压缩日志未展开'; continue }
            if ($b.Bytes -le 0) { Add-Gap $type '已达到日志字节上限'; break }
            try { Read-RequestLog $f $row $b $dates }
            catch { Add-Gap $type '读取日志失败' }
        }
        $row.DaysSeen=$dates.Count
        if (!$row.Lines) { Add-Gap $type '回溯窗口内没有可解析记录，无法验证覆盖' }
        elseif ($row.FirstUtc -gt $since.AddDays(1).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture) -or
                $row.LastUtc -lt $until.AddDays(-1).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)) {
            Add-Gap $type '窗口首日或末日缺少记录，核实留存范围'
        }
        for ($d=$since.Date.AddDays(1); $d -lt $until.Date; $d=$d.AddDays(1)) {
            if (!$dates.ContainsKey($d.ToString('yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture))) {
                Add-Gap $type '窗口内存在整日无记录，需核对日志留存及流量'; break
            }
        }
    }
}

function Get-ScriptSignal([string]$Text, [string]$Extension) {
    # Require a call and a nearby input or decoding expression. Avoid namespace and data-binding matches.
    # 按脚本语言匹配调用，并要求附近同时出现外部输入或解码操作，排除 System 命名空间及页面数据绑定。
    $call = switch -Regex ($Extension) {
        '^\.php\d*$' { '(?<![\w.])(?:eval|system|shell_exec|passthru|exec)\s*\(' }
        '^\.jsp$' { '\b(?:Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec|ProcessBuilder)\s*\(' }
        '^\.(asp|asa|cer)$' { '(?<![\w.])(?:Execute(?:Global)?\s+|Eval\s*\()|\bWScript\.Shell\b' }
        default { '\b(?:Process\s*\.\s*Start|ProcessStartInfo|Assembly\s*\.\s*Load(?:File|From)?)\s*\(' }
    }
    if ($Text -notmatch $call) { return }
    $inputRef='(?:\bRequest\s*(?:[\[(]|\.\s*(?:Form|QueryString|Params|Cookies|Files|InputStream|Item)\b)|\$_(?:POST|REQUEST|GET|COOKIE)\s*\[|\bgetParameter\s*\()'
    $decode='\b(?:FromBase64String|base64_decode|GZipStream|gzinflate|CreateDecryptor)\s*\('
    $options=[Text.RegularExpressions.RegexOptions]::IgnoreCase
    $timeout=[timespan]::FromMilliseconds(500)
    $near='[\s\S]{0,384}?'
    if ([regex]::IsMatch($Text,"(?:$call)$near$inputRef|$inputRef$near(?:$call)",$options,$timeout)) {
        return '脚本执行或程序集加载调用附近出现请求输入，需核对数据流'
    }
    if ([regex]::IsMatch($Text,"(?:$call)$near$decode|$decode$near(?:$call)",$options,$timeout)) {
        return '脚本执行或程序集加载调用附近出现解码操作'
    }
}

function Get-FileEvidence($File, $Area, $Budget) {
    $web = $Area -eq 'Web'
    $recent = $File.LastWriteTimeUtc -ge $since -or $File.CreationTimeUtc -ge $since
    $page = $File.Name -match '\.(?:aspx?|ashx|asmx|asax|ascx|cshtml|vbhtml|php\d*|jsp|cer|asa)$'
    $binary = $File.Extension -in '.exe','.dll','.scr','.com','.hta','.ps1','.bat','.vbs','.js','.cmd','.zip','.7z','.rar','.dmp'
    if (!($web -and $page) -and !($recent -and ($page -or $binary -or $File.Name -eq 'web.config'))) { return }
    $r.ScannedFiles++
    $path = Resolve-LocalPath $File.FullName
    $kind='Inventory'; $rule='近期新增或修改的文件，核对发布记录'
    if ($recent -and $File.Name -match '\.(?:jpg|jpeg|gif|png|pdf|docx?|xlsx?|txt)\.(?:exe|scr|com|hta|vbs|cmd|bat|ps1|aspx?|ashx|php\d*|jsp)$') {
        $kind='File'; $rule='近期文件使用文档或图片后缀加可执行后缀，需核对实际用途'
    }
    $digest=$null; $signer=$null
    if ($page -or $kind -eq 'File') {
        if ($File.Length -gt 8MB -or $File.Length -gt $Budget.Bytes) {
            Add-Gap $Area '单文件超过 8 MB 或内容预算不足，未读取内容或哈希'
        } else {
            $stream=[IO.File]::Open($path,'Open','Read','ReadWrite, Delete')
            try {
                if ($stream.Length -ne $File.Length) { throw '扫描期间文件大小变化' }
                $Budget.Bytes -= $File.Length
                $buf = [byte[]]::new([int]$File.Length)
                $offset=0
                while ($offset -lt $buf.Length) {
                    $n=$stream.Read($buf,$offset,($buf.Length-$offset))
                    if (!$n) { throw '文件被截断' }
                    $offset+=$n
                }
            } finally { $stream.Dispose() }
            if ($page) {
                $textReader=[IO.StreamReader]::new([IO.MemoryStream]::new($buf),[Text.Encoding]::UTF8,$true)
                try { $signal=Get-ScriptSignal $textReader.ReadToEnd() $File.Extension } finally { $textReader.Dispose() }
                if ($signal) { $kind='WebShell'; $rule=$signal }
            }
            if ($kind -ne 'Inventory' -or $recent) {
                $sha=[Security.Cryptography.SHA256]::Create()
                try { $digest=[BitConverter]::ToString($sha.ComputeHash($buf)).Replace('-','') }
                finally { $sha.Dispose() }
                $signer=Get-EmbeddedSigner $path
            }
        }
    }
    if ($kind -eq 'Inventory' -and !$recent) { return }
    $meta=[pscustomobject]@{ Area=$Area; Size=$File.Length; CreatedUtc=$File.CreationTimeUtc.ToString('o')
        WrittenUtc=$File.LastWriteTimeUtc.ToString('o'); SHA256=$digest; EmbeddedSigner=$signer }
    Add-Finding $kind $rule $path $meta.WrittenUtc $meta
}

function Get-FileScan {
    if (!$webDirs.Count -and $r.IISInstalled -ne $false) { Add-Gap Web '未定位网站目录' }
    $budget=@{Entries=$MaxFiles;Bytes=128MB}
    $seen=@{}
    foreach ($map in $webDirs,$otherDirs) {
        foreach ($dir in ($map.Keys | Sort-Object)) {
            if (Test-Expired) { return }
            $area=$map[$dir]
            $depth=if ($area -eq 'Web') { 24 } else { 5 }
            Get-TreeFiles $dir $area $depth $budget | ForEach-Object {
                $file=$_
                if (!$seen.ContainsKey($file.FullName)) {
                    $seen[$file.FullName]=$true
                    try { Get-FileEvidence $file $area $budget } catch { Add-Gap $area '文件无法读取或在采集期间发生变化' }
                }
            }
        }
    }
}

function Get-StatusText($Count, $Incomplete) {
    if ($Count) { return "需复核 ($Count)" }
    if ($Incomplete) { return '采集不全' }
    return '范围内未发现'
}

function Get-GapGuide($Data) {
    foreach ($key in $Data.Gaps.Keys) {
        $area,$reason = $key -split ' \| ',2
        $next = switch -Regex ($area) {
            '^Host$' { '核对管理员权限、Windows 版本和 .NET 分支。旧系统请查微软支持范围。' }
            '^Update$' { '对照更新管理记录、替代更新与上次开机时间。仅回收应用池无法证明已整机重启。' }
            '^DLL$' { '核对 32 位和 64 位 Framework 及全局程序集缓存（GAC）中的 System.Web.dll。' }
            '^(Worker|Sysmon7)$' { '核对工作进程启动后的 Sysmon 事件 7 或终端模块加载记录。磁盘版本无法证明加载时的版本。' }
            '^IIS$' { '分别核对 Windows 的 IIS 角色、W3SVC 服务及站点配置。权限不足时请用管理员身份复查。' }
            '^Modules$' { '核对站点、应用、模块清单和共享配置。对照已批准的部署记录。' }
            '^(IISLog|HTTPERR)$' { '检查日志目录、留存天数与归档。可用 -LogPath 补充本机 W3C 日志目录，并对照防火墙记录。' }
            '^(Security|Security4688|Sysmon1|Account)$' { '核对安全审计设置和留存时间，向集中日志平台查询同一时间段的记录。' }
            '^(Tasks|Defender)$' { '对照集中防护策略、任务清单和变更记录，核实最近的调整。' }
            '^Limit$' { '按缺口原因调整 -TimeLimitSeconds 或 -MaxFindings，在业务低峰复查。' }
            default { '检查本地目录、权限和读取上限。可用 -WebRoot 补充站点目录，单独复核跳过的文件。' }
        }
        [pscustomobject]@{ Area=$area; AreaZh=$NemesLabelsZh.Area[$area]; Reason=$reason; Count=$Data.Gaps[$key]; NextStepZh=$next }
    }
}

function New-Summary($Data) {
    $gapAreas=@($Data.Gaps.Keys | ForEach-Object { ($_ -split ' \| ',2)[0] })
    $limit=$gapAreas -contains 'Limit'
    $logGap=$limit -or ($gapAreas -match '^(IIS|IISLog|HTTPERR)$').Count
    $procGap=$limit -or ($gapAreas -match '^(Worker|Security4688|Sysmon1|Sysmon7|Security)$').Count
    $fileGap=$limit -or ($gapAreas -match '^(Web|IIS|Temp|ProgramData|Public|File)$').Count
    $auditGap=$logGap -or $procGap -or ($gapAreas -match '^(Defender|Account)$').Count
    $persGap=$limit -or ($gapAreas -match '^(Tasks|IIS|Modules|Account|Defender)$').Count
    $c=$Data.Counts
    $missing=@($Data.Updates | Where-Object { !$_.Found } | ForEach-Object KB)
    $dll=if (@($Data.Disk | Where-Object State -eq 'OLD').Count) { '低于基线' }
        elseif (!$Data.Disk.Count -or $gapAreas -contains 'DLL' -or @($Data.Disk | Where-Object State -eq 'UNKNOWN').Count) { '未核实' }
        else { '达到基线' }
    $loaded=if (@($Data.Workers | Where-Object State -eq 'OLD').Count) { '发现旧版本' }
        elseif ($gapAreas -contains 'Worker' -or @($Data.Workers | Where-Object State -eq 'UNKNOWN').Count) { '未核实' }
        elseif (!$Data.Workers.Count) { '未见运行中的 w3wp' } else { '已见达标加载记录' }
    [pscustomobject][ordered]@{
        主机=$Data.Host; 采集UTC=$Data.StartUtc; CVE=$Data.CVE; 等级=$Data.Decision.Risk; 补丁状态=$Data.Decision.PatchState
        操作系统=$Data.OS; IIS=$Data.IIS; W3SVC=$Data.W3SVC; ASPNET=$Data.AspNet; Net35=$Data.Net35; Net4=$Data.Net4
        适用KB=($Data.Baseline.KBs -join ','); 检出KB=(($Data.Updates | Where-Object Found | ForEach-Object KB) -join ',')
        未检出KB=($missing -join ','); DLL版本=$dll; 整机启动UTC=$Data.BootUtc; 重启验证=$Data.Restart
        待重启标志=($Data.Pending -join ','); 加载版本=$loaded; 回溯天数=$Data.Days
        可疑请求=(Get-StatusText $c.Request $logGap); 入侵关联线索=(Get-StatusText $c.Incident ($auditGap -or $fileGap))
        异常进程=(Get-StatusText $c.Process $procGap); 可疑WebShell=(Get-StatusText $c.WebShell $fileGap)
        可疑文件=(Get-StatusText $c.File $fileGap); 持久化等线索=(Get-StatusText ($c.Persistence+$c.Account+$c.Defender) $persGap)
        日志覆盖=if ($auditGap) { '有缺口' } else { '未见明显缺口' }
        缺口种类=$Data.Gaps.Count; 建议=$Data.Decision.Advice; 退出码=$Data.Decision.ExitCode; 工具版本=$Data.ToolVersion
        补丁状态说明=$Data.Decision.PatchStateZh
        重启验证说明=if ($NemesLabelsZh.Restart[$Data.Restart]) { $NemesLabelsZh.Restart[$Data.Restart] } else { '未核实' }
        W3SVC说明=if ($NemesLabelsZh.W3SVC[$Data.W3SVC]) { $NemesLabelsZh.W3SVC[$Data.W3SVC] } else { $Data.W3SVC }
        Net35说明=if ($Data.Net35) { '检出安装记录' } else { '未检出安装记录' }
        待重启标志说明=(($Data.Pending | ForEach-Object { $NemesLabelsZh.Pending[$_] }) -join '、')
        IIS组件=if ($null -eq $Data.IISInstalled) { '待核实' } elseif ($Data.IISInstalled) { '已检出' } else { '未检出' }
        Web服务安装=if ($null -eq $Data.WebServiceInstalled) { '待核实' } elseif ($Data.WebServiceInstalled) { '已安装' } else { '未安装' }
        IIS识别依据=($Data.IISEvidence -join '、'); W3C日志配置=$Data.W3CLogging
        普通清单条数=$c.Inventory; 清单省略条数=$Data.InventoryOmitted
    }
}

function ConvertTo-SafeCsv($Row) {
    $safe=[ordered]@{}
    foreach ($prop in $Row.PSObject.Properties) {
        $value=([string]$prop.Value) -replace '[\x00-\x1F]',' '
        if ($value -match '^\s*[=+@-]') { $value="'$value" }
        $safe[$prop.Name]=$value
    }
    ([pscustomobject]$safe | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
}

function ConvertTo-SafeText($Value) {
    [Net.WebUtility]::HtmlEncode([string]$Value)
}

function Format-CheckDetails($Value) {
    if ($null -eq $Value -or $Value -is [string]) { return $Value }
    $names = if ($Value -is [Collections.IDictionary]) { $Value.Keys } else { $Value.PSObject.Properties.Name }
    $lines = foreach ($field in $names) {
        $label = Format-CheckLabel Details $field
        $valueText = $Value.$field
        if ($field -in 'Area','Source') { $valueText = Format-CheckLabel Area $valueText }
        if ([string]::IsNullOrEmpty([string]$valueText)) { $valueText='未记录' }
        "$label  $valueText"
    }
    return ($lines -join "`n")
}

function Add-Table($Builder, $Title, $Rows, $Columns, $Labels=@{}) {
    [void]$Builder.Append("<h2>$(ConvertTo-SafeText $Title)</h2>")
    if (!$Rows.Count) { [void]$Builder.Append('<p>无明细，请同时检查采集缺口。</p>'); return }
    [void]$Builder.Append('<div class="table"><table><thead><tr>')
    foreach ($col in $Columns.Keys) { [void]$Builder.Append("<th>$(ConvertTo-SafeText $Columns[$col])</th>") }
    [void]$Builder.Append('</tr></thead><tbody>')
    foreach ($row in $Rows) {
        [void]$Builder.Append('<tr>')
        foreach ($col in $Columns.Keys) {
            $val=$row.$col
            if ($col -eq 'Details') { $val=Format-CheckDetails $val }
            elseif ($Labels[$col]) { $val=Format-CheckLabel $Labels[$col] $val }
            elseif ($val -is [bool]) { $val=Format-CheckLabel Boolean $val }
            [void]$Builder.Append("<td>$(ConvertTo-SafeText $val)</td>")
        }
        [void]$Builder.Append('</tr>')
    }
    [void]$Builder.Append('</tbody></table></div>')
}

function New-ReportHtml($Data) {
    $h = [Text.StringBuilder]::new()
    $title=ConvertTo-SafeText "$($Data.Host) · NemesIIS 本机自查"
    $color=@{0='#12664f';1='#ab2532';2='#80600a';4='#ad4a08';5='#971636';6='#906000'}[[int]$Data.Decision.ExitCode]
    [void]$h.Append(@"
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>$title</title>
<style>
body{font:15px/1.6 "Microsoft YaHei",sans-serif;color:#142a40;background:#f3f6fa;margin:auto;padding:2vw;max-width:1280px}
h1{font-size:25px}h2{font-size:18px;margin:24px 0 9px}header{background:$color;color:#fff;padding:12px 22px;border-radius:7px}
.table{overflow:auto}table{background:white;width:100%;border-collapse:collapse;font-size:14px}
td,th{padding:7px 12px;text-align:left;border-bottom:1px solid #d8e2ef;overflow-wrap:anywhere;min-width:54px}
td{white-space:pre-line;vertical-align:top}header strong{overflow-wrap:anywhere}
th{background:#e1eaf3;white-space:nowrap}tr:nth-child(even){background:#f8fbff}
dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:1px;background:#d8e2ef;border:1px solid #d8e2ef}
dl div{background:white;padding:8px 14px;overflow-wrap:anywhere}dt{color:#4d6278;font-size:13px}dd{margin:1px 0;font-weight:bold}
@media print{body{padding:0;background:white}.table{overflow:visible}td,th{font-size:10px;padding:3px;min-width:0}tr{break-inside:avoid}header{color:black;border:1px solid}}
</style></head><body><header><div>内部资料 · CVE-2026-142748 · UTC（协调世界时）</div><h1>$title</h1>
<strong>综合等级 / Risk　$(ConvertTo-SafeText $Data.Decision.Risk)　·　补丁状态 / Patch status　$(ConvertTo-SafeText (Format-CheckLabel PatchState $Data.Decision.PatchState))</strong>
<p>$(ConvertTo-SafeText $Data.Decision.Advice)</p></header>
<h2>判读指引 / How to read this report</h2>
<p>先看<strong>综合等级</strong>，再看<strong>补丁状态</strong>。补丁状态反映组件版本，不单独证明站点可被利用。W3SVC 是 IIS 万维网发布服务，W3C 是日志格式。关闭日志不会改变 IIS 安装状态。</p>
<p>即使显示 PATCHED（补丁已核实），出现可疑线索或审计缺口时仍需复核。按下方“采集缺口”的指引补证，再核对“需复核的线索”。</p>
<p>检查范围限于本机。请求命中、编译和单项异常均需人工复核，历史入侵不能靠补丁结果排除。报告不导出 MachineKey 值、命令行、原始请求或查询参数。</p><dl>
"@)
    $names = @{W3SVC='W3SVC（万维网发布服务）';Net35='.NET Framework 3.5';Net4='.NET Framework 4.x';ASPNET='ASP.NET 配置';CVE='CVE（漏洞编号）'}
    foreach ($p in $Data.Summary.PSObject.Properties) {
        if ($p.Name -like '*说明') { continue }
        $label=if ($names[$p.Name]) { $names[$p.Name] } else { $p.Name }
        $value=$p.Value
        $note=$Data.Summary.PSObject.Properties["$($p.Name)说明"].Value
        if ($note -and [string]$value -ne $note) { $value="$value（$note）" }
        [void]$h.Append("<div><dt>$(ConvertTo-SafeText $label)</dt><dd>$(ConvertTo-SafeText $value)</dd></div>")
    }
    [void]$h.Append('</dl>')
    if ($Data.Gaps.Count) {
        Add-Table $h '采集缺口 / Coverage gaps' $Data.GapGuide ([ordered]@{Area='检查项';Reason='缺口原因';Count='次数';NextStepZh='建议如何补证'}) @{Area='Area'}
    } else { [void]$h.Append('<h2>采集缺口 / Coverage gaps</h2><p>本次检查未记录采集缺口。</p>') }
    Add-Table $h '适用更新 / Updates' $Data.Updates ([ordered]@{KB='KB（更新编号）';Found='有记录';QFE='QFE（本机补丁清单）';InstalledUtc='安装记录 UTC';Precision='时间来源或精度'}) @{Precision='Precision'}
    Add-Table $h '磁盘 System.Web.dll' $Data.Disk ([ordered]@{Path='文件';Bits='位数';Version='版本';Minimum='修复基线';State='核对结果'}) @{State='State'}
    Add-Table $h '运行中 w3wp.exe' $Data.Workers ([ordered]@{WorkerPID='PID（进程号）';StartedUtc='启动 UTC';Module='模块';PathVersion='磁盘路径版本';LoadVersion='加载时版本';Sysmon7='Sysmon 7 记录号';State='核对结果'}) @{State='State'}
    [void]$h.Append('<p>加载版本来源为进程启动后相同 PID 和模块路径的 Sysmon 7 事件。未记录该事件时无法从磁盘验证内存版本。Day 表示仅精确到本地日期。待重启标志也可能源于其他更新。</p>')
    Add-Table $h '日志回溯 / Logs' $Data.Logs ([ordered]@{Type='类型';Directory='目录';Files='文件';Lines='窗口内行数';Malformed='解析异常';DaysSeen='有记录天数';FirstUtc='最早 UTC';LastUtc='最晚 UTC'}) @{Type='Area'}
    Add-Table $h '审计通道 / Audit channels' $Data.Channels ([ordered]@{Name='检查项';OldestUtc='通道最早记录 UTC';Count='检查事件';State='读取情况'}) @{Name='Area'}
    Add-Table $h '站点' $Data.Sites ([ordered]@{Id='ID';Name='名称';Apps='应用数';LogFormat='日志配置'})
    Add-Table $h 'IIS 全局模块' $Data.Modules ([ordered]@{Name='名称';Path='路径';EmbeddedSigner='嵌入证书主体'})
    $items=@($Data.Findings | Where-Object Kind -ne Inventory | Sort-Object @{Expression={$_.Kind -ne 'Incident'}}, Utc)
    $inventory=@($Data.Findings | Where-Object Kind -eq Inventory)
    $cols=[ordered]@{Kind='分类';Rule='依据';Utc='时间 UTC';Evidence='证据位置';Details='补充信息'}
    Add-Table $h '需复核的线索 / Findings' $items $cols @{Kind='Kind'}
    if ($Data.Counts.Inventory) {
        [void]$h.Append("<details><summary>普通清单 / Inventory（不计入风险，共 $($Data.Counts.Inventory) 条，展示 $($inventory.Count) 条）</summary>")
        Add-Table $h '文件、进程与配置变更记录' $inventory $cols @{Kind='Kind'}
        [void]$h.Append('</details>')
    }
    [void]$h.Append('<p>Inventory（清单记录）仅供核对。离线提取的嵌入证书主体不代表签名有效，目录签名未验证。结合变更单、EDR（终端检测与响应）和 WAF（网站应用防火墙）复核。请限制报告访问权限。</p></body></html>')
    $h.ToString()
}

function Write-ReportFiles($Data, [string]$Directory) {
    $Data.GapGuide=@(Get-GapGuide $Data)
    $Data.LabelsZh=$NemesLabelsZh
    $name = 'NemesIIS-{0}-{1}-{2}' -f ($Data.Host -replace '[^a-zA-Z0-9_.-]','_'),[datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ'),[guid]::NewGuid().ToString('N').Substring(0,8)
    # Keep each run together under the script directory or the selected parent.
    # 每次自查独立建目录，方便按次打包和清理。默认父目录与调用者的工作目录无关。
    if (!$Directory) { $Directory=$PSScriptRoot }
    $folder=Resolve-LocalPath ([IO.Path]::Combine($Directory,$name)) -AllowMissing
    [void][IO.Directory]::CreateDirectory($folder)
    $folder=Resolve-LocalPath $folder
    $reports=[ordered]@{
        'result.json'=($Data | ConvertTo-Json -Depth 10)
        'summary.csv'=(ConvertTo-SafeCsv $Data.Summary)
        'report.html'=(New-ReportHtml $Data)
    }
    foreach ($file in $reports.Keys) {
        $target=[IO.Path]::Combine($folder,$file)
        $outStream=[IO.File]::Open($target,'CreateNew','Write','None')
        try {
            $writer=[IO.StreamWriter]::new($outStream,[Text.UTF8Encoding]::new($file -eq 'summary.csv'))
            try { $writer.WriteLine($reports[$file]) } finally { $writer.Dispose() }
        } finally { $outStream.Dispose() }
    }
    return $folder
}

function Invoke-Collection([string]$Area, [scriptblock]$Collect) {
    if (Test-Expired) { Add-Gap $Area '超时未采集'; return }
    try { & $Collect } catch {
        Add-Gap $Area ("采集中断，行 {0}，{1}" -f $_.InvocationInfo.ScriptLineNumber,$_.Exception.GetType().Name)
    }
}

function Invoke-NemesIISCheck {
    $ErrorActionPreference='Stop'
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $r=New-Check
    $since=[datetimeoffset]::Parse($r.SinceUtc).UtcDateTime
    $until=[datetimeoffset]::Parse($r.StartUtc).UtcDateTime
    $logDirs=@{}; $webDirs=@{}; $otherDirs=@{}
    $loads=@{}; $traces=@{}; $processHits=@{}
    $outputRoot=if ($OutputDirectory) { Resolve-LocalPath $OutputDirectory -AllowMissing } else { Resolve-LocalPath $PSScriptRoot }

    Write-Host "[1/3] Host and patches / 正在核对本机环境、补丁和整机重启记录"
    Invoke-Collection Host { Get-HostEvidence }
    Invoke-Collection Update { Get-UpdateEvidence }
    Invoke-Collection DLL { Get-DiskEvidence }
    Invoke-Collection IIS { Get-IisEvidence }
    foreach ($extra in $WebRoot) { Add-Root $webDirs $extra Web }
    foreach ($extra in $LogPath) { Add-Root $logDirs $extra IISLog }
    if (!$webDirs.Count -and $r.IISInstalled -ne $false) { Add-Root $webDirs "$env:SystemDrive\inetpub\wwwroot" Web }
    if (!$logDirs.Count -and $r.W3CLogging -eq '未知') { Add-Root $logDirs "$env:SystemDrive\inetpub\logs\LogFiles" IISLog }
    $httpRoot="$env:windir\System32\LogFiles"
    try {
        $http=Read-Registry 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
        if ($http.ErrorLoggingDir) { $httpRoot=$http.ErrorLoggingDir }
        if ($null -ne $http.EnableErrorLogging -and !$http.EnableErrorLogging) { Add-Gap HTTPERR 'HTTP 错误日志已关闭' }
    } catch { Add-Gap HTTPERR '无法读取自定义日志路径配置' }
    Add-Root $logDirs "$httpRoot\HTTPERR" HTTPERR
    Add-Root $otherDirs "$env:windir\Temp" Temp
    Add-Root $otherDirs $env:ProgramData ProgramData
    Add-Root $otherDirs $env:PUBLIC Public
    $r.WebRoots=@($webDirs.Keys)
    $r.OtherRoots=@($otherDirs.Keys)

    Write-Host "[2/3] Processes and events / 正在检查 IIS 工作进程和近 $Days 天的审计事件"
    $sysmon='Microsoft-Windows-Sysmon/Operational'
    Invoke-Collection Sysmon1 { Get-AuditChannel Sysmon1 $sysmon @(1) }
    Invoke-Collection Sysmon7 { Get-AuditChannel Sysmon7 $sysmon @(7) }
    Invoke-Collection Worker { Get-LiveProcesses }
    Invoke-Collection Sysmon7 { Find-Correlations }
    Invoke-Collection Account { Get-AuditChannel Account Security @(4720,4728,4732,4756,4698,4702,1102) }
    Invoke-Collection Security4688 { Get-AuditChannel Security4688 Security @(4688) }
    Invoke-Collection Defender { Get-AuditChannel Defender 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117) }
    Invoke-Collection Tasks { Get-OtherEvidence }
    Write-Host "[3/3] Logs and files / 正在检查请求日志、网站目录和近期文件变更"
    Invoke-Collection IISLog { Get-LogEvidence }
    Invoke-Collection File { Get-FileScan }
    $r.FinishedUtc=[datetime]::UtcNow.ToString('o')
    $r.Decision=Get-Decision $r
    $r.Summary=New-Summary $r
    $folder=Write-ReportFiles $r $outputRoot
    Write-Host ("Host / 主机  {0}    Risk / 综合等级  {1}    Exit code / 退出码  {2}" -f $r.Host,$r.Decision.Risk,$r.Decision.ExitCode)
    Write-Host "IIS  $($r.IIS)    W3SVC / 万维网发布服务  $(Format-CheckLabel W3SVC $r.W3SVC)    W3C / 日志配置  $($r.W3CLogging)"
    Write-Host "Patch status / 补丁状态  $(Format-CheckLabel PatchState $r.Decision.PatchState)"
    Write-Host "Reboot / 整机重启  $(Format-CheckLabel Restart $r.Restart)"
    Write-Host "Next steps / 处置建议  $($r.Decision.Advice)"
    if ($r.GapGuide.Count) {
        Write-Host "Coverage gaps / 采集缺口  共 $($r.GapGuide.Count) 类，请查看 HTML 报告中的补证指引。"
    }
    Write-Host "Report folder / 报告目录  $folder"
    Write-Host 'report.html（查看报告）  summary.csv（集团汇总）  result.json（核查证据）'
    return $r.Decision.ExitCode
}

# Dot-sourcing exposes the pure checks to the offline regression suite without starting a scan.
# 通过点源方式加载函数供离线测试调用，不启动自查。
if ($MyInvocation.InvocationName -eq '.') { return }
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    [Console]::Error.WriteLine('Windows required / 请在待检查的 Windows 主机上使用 Windows PowerShell 5.1 或 PowerShell 7。使用 -Help 查看说明。')
    exit 3
}
if ([Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess) {
    [Console]::Error.WriteLine('64-bit PowerShell required / 请使用 64 位 PowerShell，避免注册表和系统目录重定向。')
    exit 3
}
try { exit (Invoke-NemesIISCheck) }
catch {
    [Console]::Error.WriteLine(("Check failed / 自查未完成，不能据此关闭风险。请检查脚本目录的写入权限，或用 -OutputDirectory 指定可写的本机固定盘绝对路径。行 {0}，{1}" -f $_.InvocationInfo.ScriptLineNumber,$_.Exception.Message))
    exit 3
}
