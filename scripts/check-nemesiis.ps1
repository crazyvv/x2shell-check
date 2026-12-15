#requires -Version 5.1

<#
.SYNOPSIS
  集团 NemesIIS 本机自查（CVE-2026-142748）。仅写本地报告，建议使用管理员权限和 64 位 Windows PowerShell。
.DESCRIPTION
  不联网、不探测站点、不执行被检查文件、不安装补丁、不回收进程或重启。
  默认检查近 30 天。额外目录只接受本机固定盘的绝对路径，跳过重解析点。
  静态 HTML、单行汇总 CSV 和 JSON 明细含主机及路径信息，请按内部敏感资料保管。
  退出码 0 已修复，1 高危，2 待核实，3 运行失败，4 较高，5 紧急。
.PARAMETER Days
  回溯 1 至 365 天的日志和近期变更，默认 30 天。
.PARAMETER OutputDirectory
  报告父目录。默认 %LOCALAPPDATA%\NemesIIS-Reports，建议使用仅授权人员可读的本地目录。
.PARAMETER WebRoot
  补充网站目录，可传多个本地绝对路径。
.PARAMETER LogPath
  补充 IIS W3C 日志目录，可传多个本地绝对路径。
.PARAMETER MaxLogMB
  IIS 与 HTTPERR 各自的日志字节上限，以 MiB 为单位，默认 256。
.PARAMETER MaxFiles
  文件检查与两类日志目录分别允许遍历的目录项数，默认 50000。
.PARAMETER MaxEvents
  每组历史事件的读取上限，默认 20000。
.PARAMETER MaxFindings
  保留的证据明细上限，默认 300，超出部分继续计数。
.PARAMETER TimeLimitSeconds
  采集软时限，默认 300 秒。已发出的系统查询可能延迟返回。
.EXAMPLE
  .\scripts\check-nemesiis.ps1
.EXAMPLE
  .\check-nemesiis.ps1 -Days 14 -OutputDirectory D:\IR -WebRoot D:\Sites -LogPath D:\IISLogs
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
    [ValidateRange(30,3600)][int]$TimeLimitSeconds = 300
)

function New-Check {
    $now = [datetime]::UtcNow
    [ordered]@{
        ToolVersion = '1.0.0'; CVE = 'CVE-2026-142748'; BaselineDate = '2026-12-15'
        Host = [Environment]::MachineName; StartUtc = $now.ToString('o'); Days = $Days
        SinceUtc = $now.AddDays(-$Days).ToString('o'); PSVersion = "$($PSVersionTable.PSVersion)"
        Elevated = $false; OS = ''; Build = 0; ProductType = 0; BootUtc = $null
        IIS = '未知'; W3SVC = '未知'; AspNet = '未知'; Net35 = $false; Net4 = ''; Release = 0
        Sites = [Collections.Generic.List[object]]::new()
        Modules = [Collections.Generic.List[object]]::new()
        Baseline = $null; Updates = @(); Pending = @(); Restart = '未知'
        Disk = [Collections.Generic.List[object]]::new()
        Workers = [Collections.Generic.List[object]]::new()
        Logs = [Collections.Generic.List[object]]::new()
        Channels = [Collections.Generic.List[object]]::new()
        Counts = [ordered]@{ Request=0; Process=0; WebShell=0; File=0; Persistence=0; Account=0; Defender=0; Incident=0; Inventory=0 }
        Findings = [Collections.Generic.List[object]]::new()
        Gaps = [ordered]@{}; ScannedFiles = 0; DefenderExclusions = $null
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
    $item = [pscustomobject]@{ Kind=$Kind; Rule=$Rule; Evidence=$Evidence; Utc=$When; Details=$Details }
    if ($r.Findings.Count -lt $MaxFindings) { $r.Findings.Add($item); return }
    Add-Gap 'Limit' '明细超出保留上限，汇总仍计数'
    # Preserve urgent evidence even if mundane file changes filled the report.
    if ($Kind -eq 'Incident') { $r.Findings[0] = $item }
    elseif ($Kind -ne 'Inventory') {
        for ($i=0; $i -lt $r.Findings.Count; $i++) {
            if ($r.Findings[$i].Kind -eq 'Inventory') { $r.Findings[$i]=$item; break }
        }
    }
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
    } elseif ($patch -eq 'VULNERABLE_UNPATCHED') {
        $rank='高危'; $code=1; $action='发现低于修复基线的组件。核对适用 .NET 更新，完成整机重启后复查。'
    } elseif ($patch -eq 'PATCHED_PENDING_RESTART') {
        $rank='较高'; $code=4; $action='检测到待重启标志、更新后未重启或进程旧版本。核对更新并安排整机重启后复查。'
    } elseif ($patch -ne 'PATCHED' -or $signals -or $Data.Gaps.Count -or $Data.AspNet -ne '有相关配置') {
        $rank='待核实'; $code=2; $action='核对适用范围、补丁证据和采集缺口，结合 HIDS、EDR、WAF 与变更记录复核线索。'
    } else {
        $rank='已修复'; $code=0; $action='补丁与重启证据符合基线，本次范围内未发现入侵线索。保留报告并复核外部审计记录。'
    }
    if ($signals -and $code -in 1,4) { $action+=' 同时发现需复核的线索，先保全日志和主机证据。' }
    [pscustomobject]@{ PatchState=$patch; Risk=$rank; ExitCode=$code; Advice=$action }
}

# Reject UNC, mapped drives, device paths, streams and links before opening any file.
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

function Get-IisEvidence {
    $iis = Read-Registry 'HKLM:\SOFTWARE\Microsoft\InetStp'
    $r.IIS = if ($iis) { "$($iis.MajorVersion).$($iis.MinorVersion)" } else { '未检出' }
    if (!(Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC')) {
        $r.W3SVC='未检出'; $r.AspNet='未见 IIS 服务'
        Add-Gap IIS '未检出 W3SVC，仍需核对其他使用 ASP.NET 运行时编译的应用'
        return
    }
    try { $r.W3SVC = [string](Get-Service -Name W3SVC -ErrorAction Stop).Status }
    catch { Add-Gap IIS 'W3SVC 状态不可读' }
    $comp = Read-Registry 'HKLM:\SOFTWARE\Microsoft\InetStp\Components'
    $config = "$env:windir\System32\inetsrv\config"
    $redir = Resolve-LocalPath "$config\redirection.config" -AllowMissing
    if (Test-Path -LiteralPath $redir) {
        $redirect = (Read-SafeXml $redir).SelectSingleNode('/configuration/configurationRedirection')
        if ($redirect -and $redirect.GetAttribute('enabled') -in 'true','1') {
            Add-Gap IIS 'IIS 使用共享配置，未访问外部位置'
            return
        }
    }
    $xml = Read-SafeXml "$config\applicationHost.config"
    if ($xml.SelectSingleNode('//*[@configSource]')) { Add-Gap IIS '配置引用外部文件，未展开' }
    $asp = ($comp.ASPNET45 -eq 1 -or $comp.ASPNET -eq 1)
    foreach ($handler in $xml.SelectNodes('//handlers/add')) {
        if ($handler.type -like 'System.Web.*' -or $handler.scriptProcessor -like '*aspnet_isapi.dll*') { $asp=$true }
    }
    $r.AspNet = if ($asp) { '有相关配置' } else { '未检出全局 ASP.NET 注册，需核对应用配置' }
    $sites = $xml.SelectSingleNode('/configuration/system.applicationHost/sites')
    $central = $xml.SelectSingleNode('/configuration/system.applicationHost/log')
    if ($central.centralLogFileMode -and $central.centralLogFileMode -ne 'Site') { Add-Gap IIS '集中日志模式，需核对额外日志路径' }
    foreach ($site in $sites.SelectNodes('site')) {
        $r.Sites.Add([pscustomobject]@{Name=$site.GetAttribute('name'); Id=$site.id; Apps=$site.SelectNodes('application').Count})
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
        if ($opts.enabled -in 'false','0' -or $opts.logFormat -ne 'W3C' -or $site.id -notmatch '^\d+$') {
            Add-Gap IIS '站点关闭日志、格式非 W3C 或缺少站点 ID'
        } else { Add-Root $logDirs "$($opts.directory)\W3SVC$($site.id)" 'IISLog' }
    }
    if (!$r.Sites.Count) { Add-Gap IIS '未获取到站点列表' }
    foreach ($m in $xml.SelectNodes('/configuration/system.webServer/globalModules/add')) {
        try {
            $modulePath=Resolve-LocalPath ([Environment]::ExpandEnvironmentVariables($m.image))
            $signer=Get-EmbeddedSigner $modulePath
            $r.Modules.Add([pscustomobject]@{ Name=$m.GetAttribute('name'); Path=$modulePath; EmbeddedSigner=$signer })
            if ($signer -notmatch '(?i)\bO=Microsoft Corporation(?:,|$)') {
                Add-Finding Persistence 'IIS 全局模块非微软嵌入证书或证书不可读，核对模块白名单' $modulePath $null $signer
            }
        } catch { Add-Gap Modules '全局模块文件不可读或不在本机' }
    }
}

function Test-ChildName([string]$Name) {
    return $Name -match '^(?:cmd|powershell(?:_ise)?|pwsh|cscript|wscript|mshta|rundll32|regsvr32|certutil|bitsadmin|whoami|net1?|nltest|schtasks|wmic|curl|msbuild|netstat|procdump(?:64)?)\.exe$'
}

function Add-Trace($Guid, $Type, [datetime]$At) {
    if (!$Guid -or $Guid -eq '{00000000-0000-0000-0000-000000000000}') { return }
    if (!$traces.ContainsKey($Guid)) { $traces[$Guid]=[Collections.Generic.List[object]]::new() }
    $traces[$Guid].Add([pscustomobject]@{ Type=$Type; At=$At })
}

function Find-Correlations {
    # A review threshold, not proof of exploitation. Only correlate within the same Sysmon process identity.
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
        $name = $child -replace '^.*[\\/]', ''
        if (Test-ChildName $name) {
            Add-Finding Process "w3wp.exe 启动 $name" $ref $stamp
            if ($Id -eq 1) { Add-Trace $Fields.ParentProcessGuid Child $At }
        } elseif ($name -eq 'vbc.exe') {
            Add-Finding Inventory 'w3wp.exe 启动 VB 编译器，单次可为正常编译' $ref $stamp
            if ($Id -eq 1) { Add-Trace $Fields.ParentProcessGuid Compiler $At }
        }
    } elseif ($Id -eq 7 -and $Fields.Image -match '[\\/]w3wp\.exe$') {
        $path = $Fields.ImageLoaded
        if ($path -match '[\\/]App_Web_default\.aspx\..+\.dll$') { Add-Trace $Fields.ProcessGuid Image $At }
        if ($path -match '[\\/]System\.Web(?:\.ni)?\.dll$') {
            $ver = [regex]::Match([string]$Fields.FileVersion,'^\s*(\d+\.\d+\.\d+\.\d+)\b').Groups[1].Value
            $procKey = [string]$Fields.ProcessId
            if (!$loads.ContainsKey($procKey)) { $loads[$procKey]=[Collections.Generic.List[object]]::new() }
            $loads[$procKey].Add([pscustomobject]@{At=$At; Path=$path; Version=$ver; Record=$Record})
        }
    } elseif ($Id -in 4720,4728,4732,4756) {
        Add-Finding Account "新建账户或安全组新增成员，事件 $Id" $ref $stamp
    } elseif ($Id -in 4698,4702,1102) {
        Add-Finding Persistence "计划任务新增、变更或安全日志清除，事件 $Id" $ref $stamp
        if ($Id -eq 1102) { Add-Gap Security '审计窗口内安全日志被清除' }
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
    $procs = @(Get-CimInstance -ClassName Win32_Process -Property Name,ProcessId,ParentProcessId,CreationDate -OperationTimeoutSec 15 -ErrorAction Stop)
    if (!$procs.Count) { Add-Gap Worker '进程清单为空'; return }
    foreach ($worker in ($procs | Where-Object Name -eq 'w3wp.exe')) {
        $procId = $worker.ProcessId
        foreach ($child in $procs) {
            if ($child.ParentProcessId -eq $procId -and $child.CreationDate -ge $worker.CreationDate -and (Test-ChildName $child.Name)) {
                Add-Finding Process "w3wp.exe 启动 $($child.Name)" "PID $procId -> $($child.ProcessId)" $child.CreationDate.ToUniversalTime().ToString('o')
            }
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
            Add-Finding Defender '存在 Defender 排除项，核对授权清单和变更时间' '仅记录各类数量' $null $r.DefenderExclusions
        }
    } catch { Add-Gap Defender '无法读取 Defender 排除项' }
    try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            foreach ($a in $_.Actions) {
                if ("$($a.Execute) $($a.Arguments)" -match '(?i)\\(?:temp|users\\public|inetpub\\wwwroot|appdata)\\|-(?:enc|encodedcommand)\s|https?://') {
                    Add-Finding Persistence '计划任务调用需复核的路径、参数或 URL' "$($_.TaskPath)$($_.TaskName)"
                    break
                }
            }
        }
    } catch { Add-Gap Tasks '无法完整读取计划任务' }
}

# Enumerate lazily, including hidden files. Do not descend through junctions or symlinks.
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
    $s = $Uri
    for ($i=0; $i -lt 2 -and $s.Contains('%'); $i++) {
        $s = [Uri]::UnescapeDataString($s)
    }
    $s = $s.Replace('+',' ')
    $vb = $s -match '(?:\bshared\s+sub\s+new\b|#end\s+externalsource\b)' -or
        ($s -match '\bshared\s+sub\b' -and $s -match '\bend\s+sub\b')
    $dot = $s -match '(?:^|[/\\])\.{2,}\s*[/\\]'
    $token = $s -match '/\([XS]\('
    $punct = $s -match '[\u201c\u201d\uff02"]|%u(?:201c|201d|ff02)'
    $newline = $s -match '[\r\n\u0085\u2028\u2029]|%u(?:2028|2029)'
    if ($vb -or ($punct -and $newline)) { return '疑似运行时编译注入请求特征' }
    if (($token -and $dot) -or ($s -match '[/\\]winsxs[/\\]' -and ($dot -or $punct))) { return '异常路径组合特征' }
}

function Read-RequestLog($File, $Row, $Budget, $Dates) {
    $path = Resolve-LocalPath $File.FullName
    $stream = [IO.File]::Open($path,'Open','Read','ReadWrite, Delete')
    try {
        $bytes = $stream.Length
        if ($bytes -gt $Budget.Bytes) {
            # Seek near the tail of oversized files. Retain the W3C field header, discard a partial line.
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
    if ($logDirs.Values -notcontains 'IISLog') { Add-Gap IISLog '没有可读的站点日志目录' }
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

function Get-ScriptSignal([string]$Text) {
    # Two independent indicators limit noise from ordinary page logic and maintenance scripts.
    $inputRef = $Text -match '(?:\bRequest\s*[\[.(]|\$_(?:POST|REQUEST|GET|COOKIE)\b|Request\.(?:Form|QueryString)|getParameter\s*\()'
    $execRef = $Text -match '(?:\b(?:eval|assert|system|shell_exec|passthru|exec|execute(?:global)?)\b|WScript\.Shell|Process(?:StartInfo|\.Start)|Assembly\s*\.\s*Load\b)'
    $decode = $Text -match '(?:FromBase64String|base64_decode|GZipStream|gzinflate|CreateDecryptor)\b'
    if ($inputRef -and $execRef) { return '脚本同时引用外部输入和动态执行功能' }
    if ($execRef -and $decode) { return '脚本同时包含解码与动态执行特征' }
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
    if (!$web -and ($page -or $File.Name -match '^App_Web_.+\.dll$' -or $File.Extension -in '.ps1','.vbs','.hta','.bat','.cmd','.dmp' -or
        ($Area -in 'Public','Temp' -and $File.Extension -in '.exe','.dll','.scr','.com'))) {
        $kind='File'; $rule='临时或公共数据目录近期出现需复核的文件'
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
                try { $signal=Get-ScriptSignal $textReader.ReadToEnd() } finally { $textReader.Dispose() }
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
    if (!$webDirs.Count) { Add-Gap Web '未定位网站目录' }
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

function Add-Table($Builder, $Title, $Rows, $Columns) {
    [void]$Builder.Append("<h2>$(ConvertTo-SafeText $Title)</h2>")
    if (!$Rows.Count) { [void]$Builder.Append('<p>无明细，请同时检查采集缺口。</p>'); return }
    [void]$Builder.Append('<div class="table"><table><thead><tr>')
    foreach ($col in $Columns.Keys) { [void]$Builder.Append("<th>$(ConvertTo-SafeText $Columns[$col])</th>") }
    [void]$Builder.Append('</tr></thead><tbody>')
    foreach ($row in $Rows) {
        [void]$Builder.Append('<tr>')
        foreach ($col in $Columns.Keys) {
            $val=$row.$col
            if ($null -ne $val -and $val -isnot [ValueType] -and $val -isnot [string]) { $val=$val | ConvertTo-Json -Compress -Depth 4 }
            [void]$Builder.Append("<td>$(ConvertTo-SafeText $val)</td>")
        }
        [void]$Builder.Append('</tr>')
    }
    [void]$Builder.Append('</tbody></table></div>')
}

function New-ReportHtml($Data) {
    $h = [Text.StringBuilder]::new()
    $title=ConvertTo-SafeText "$($Data.Host) · NemesIIS 本机自查"
    $color=@{0='#12664f';1='#ab2532';2='#80600a';4='#ad4a08';5='#971636'}[[int]$Data.Decision.ExitCode]
    [void]$h.Append(@"
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>$title</title>
<style>
body{font:15px/1.6 "Microsoft YaHei",sans-serif;color:#142a40;background:#f3f6fa;margin:auto;padding:2vw;max-width:1280px}
h1{font-size:25px}h2{font-size:18px;margin:24px 0 9px}header{background:$color;color:#fff;padding:12px 22px;border-radius:7px}
.table{overflow:auto}table{background:white;width:100%;border-collapse:collapse;font-size:14px}
td,th{padding:7px 12px;text-align:left;border-bottom:1px solid #d8e2ef;overflow-wrap:anywhere;min-width:54px}
th{background:#e1eaf3;white-space:nowrap}tr:nth-child(even){background:#f8fbff}
dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:1px;background:#d8e2ef;border:1px solid #d8e2ef}
dl div{background:white;padding:8px 14px;overflow-wrap:anywhere}dt{color:#4d6278;font-size:13px}dd{margin:1px 0;font-weight:bold}
@media print{body{padding:0;background:white}.table{overflow:visible}td,th{font-size:10px;padding:3px;min-width:0}tr{break-inside:avoid}header{color:black;border:1px solid}}
</style></head><body><header><div>内部资料 · CVE-2026-142748 · UTC</div><h1>$title</h1>
<strong>$(ConvertTo-SafeText $Data.Decision.Risk) · $(ConvertTo-SafeText $Data.Decision.PatchState)</strong>
<p>$(ConvertTo-SafeText $Data.Decision.Advice)</p></header>
<p>检查范围限于本机。请求命中、编译和单项异常均需人工复核，历史入侵不能靠补丁结果排除。报告不导出 MachineKey 值、命令行、原始请求或查询参数。</p><dl>
"@)
    foreach ($p in $Data.Summary.PSObject.Properties) {
        [void]$h.Append("<div><dt>$(ConvertTo-SafeText $p.Name)</dt><dd>$(ConvertTo-SafeText $p.Value)</dd></div>")
    }
    [void]$h.Append('</dl>')
    $gaps=@(foreach ($key in $Data.Gaps.Keys) { [pscustomobject]@{Key=$key;Count=$Data.Gaps[$key]} })
    Add-Table $h '采集缺口' $gaps ([ordered]@{Key='检查项与原因';Count='次数'})
    Add-Table $h '适用更新' $Data.Updates ([ordered]@{KB='更新';Found='有记录';QFE='QFE';InstalledUtc='安装记录 UTC';Precision='时间来源或精度'})
    Add-Table $h '磁盘 System.Web.dll' $Data.Disk ([ordered]@{Path='文件';Bits='位数';Version='版本';Minimum='修复基线';State='核对结果'})
    Add-Table $h '运行中 w3wp.exe' $Data.Workers ([ordered]@{WorkerPID='PID';StartedUtc='启动 UTC';Module='模块';PathVersion='磁盘路径版本';LoadVersion='加载时版本';Sysmon7='Sysmon 7 记录号';State='核对结果'})
    [void]$h.Append('<p>加载版本来源为进程启动后相同 PID 和模块路径的 Sysmon 7 事件。未记录该事件时无法从磁盘验证内存版本。Day 表示仅精确到本地日期。待重启标志也可能源于其他更新。</p>')
    Add-Table $h '日志回溯' $Data.Logs ([ordered]@{Type='类型';Directory='目录';Files='文件';Lines='窗口内行数';Malformed='解析异常';DaysSeen='有记录天数';FirstUtc='最早 UTC';LastUtc='最晚 UTC'})
    Add-Table $h '审计通道' $Data.Channels ([ordered]@{Name='检查项';OldestUtc='通道最早记录 UTC';Count='检查事件';State='读取情况'})
    Add-Table $h '站点' $Data.Sites ([ordered]@{Id='ID';Name='名称';Apps='应用数'})
    Add-Table $h 'IIS 全局模块' $Data.Modules ([ordered]@{Name='名称';Path='路径';EmbeddedSigner='嵌入证书主体'})
    $items=@($Data.Findings | Sort-Object @{Expression={if ($_.Kind -eq 'Incident') {0} elseif ($_.Kind -eq 'Inventory') {2} else {1}}}, Utc)
    Add-Table $h '线索与近期变更' $items ([ordered]@{Kind='分类';Rule='依据';Utc='时间 UTC';Evidence='证据位置';Details='补充信息'})
    [void]$h.Append('<p>Inventory 仅供核对。离线提取的嵌入证书主体不代表签名有效，目录签名未验证。结合变更单、EDR 和 WAF 复核。请限制报告访问权限。</p></body></html>')
    $h.ToString()
}

function Write-ReportFiles($Data, [string]$Directory) {
    $name = 'NemesIIS-{0}-{1}-{2}' -f ($Data.Host -replace '[^a-zA-Z0-9_.-]','_'),[datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ'),[guid]::NewGuid().ToString('N').Substring(0,8)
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
    $loads=@{}; $traces=@{}
    $outputRoot=$OutputDirectory
    if (!$outputRoot) {
        $outputRoot=[IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'),'NemesIIS-Reports')
    }
    $outputRoot=Resolve-LocalPath $outputRoot -AllowMissing

    Invoke-Collection Host { Get-HostEvidence }
    Invoke-Collection Update { Get-UpdateEvidence }
    Invoke-Collection DLL { Get-DiskEvidence }
    Invoke-Collection IIS { Get-IisEvidence }
    foreach ($extra in $WebRoot) { Add-Root $webDirs $extra Web }
    foreach ($extra in $LogPath) { Add-Root $logDirs $extra IISLog }
    if (!$webDirs.Count) { Add-Root $webDirs "$env:SystemDrive\inetpub\wwwroot" Web }
    if (!$logDirs.Count) { Add-Root $logDirs "$env:SystemDrive\inetpub\logs\LogFiles" IISLog }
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

    $sysmon='Microsoft-Windows-Sysmon/Operational'
    Invoke-Collection Sysmon1 { Get-AuditChannel Sysmon1 $sysmon @(1) }
    Invoke-Collection Sysmon7 { Get-AuditChannel Sysmon7 $sysmon @(7) }
    Invoke-Collection Worker { Get-LiveProcesses }
    Invoke-Collection Sysmon7 { Find-Correlations }
    Invoke-Collection Account { Get-AuditChannel Account Security @(4720,4728,4732,4756,4698,4702,1102) }
    Invoke-Collection Security4688 { Get-AuditChannel Security4688 Security @(4688) }
    Invoke-Collection Defender { Get-AuditChannel Defender 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117) }
    Invoke-Collection Tasks { Get-OtherEvidence }
    Invoke-Collection IISLog { Get-LogEvidence }
    Invoke-Collection File { Get-FileScan }
    $r.FinishedUtc=[datetime]::UtcNow.ToString('o')
    $r.Decision=Get-Decision $r
    $r.Summary=New-Summary $r
    $folder=Write-ReportFiles $r $outputRoot
    Write-Host ("{0}  {1}  {2}" -f $r.Host,$r.Decision.Risk,$r.Decision.PatchState)
    Write-Host $r.Decision.Advice
    Write-Host "报告目录  $folder"
    return $r.Decision.ExitCode
}

# Dot-sourcing exposes the pure checks to the offline regression suite without starting a scan.
if ($MyInvocation.InvocationName -eq '.') { return }
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    [Console]::Error.WriteLine('仅支持本机 Windows PowerShell 5.1 或 Windows 上的 PowerShell 7。')
    exit 3
}
if ([Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess) {
    [Console]::Error.WriteLine('请使用 64 位 PowerShell，避免注册表和系统目录重定向。')
    exit 3
}
try { exit (Invoke-NemesIISCheck) }
catch {
    [Console]::Error.WriteLine(("自查未完成，不能据此关闭风险。请核对输出目录和权限。行 {0}，{1}" -f $_.InvocationInfo.ScriptLineNumber,$_.Exception.Message))
    exit 3
}
