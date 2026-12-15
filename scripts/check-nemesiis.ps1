#requires -Version 5.1

<#
.SYNOPSIS
  NemesIIS local security check / NemesIIS 本机安全自查（CVE-2026-142748）
.DESCRIPTION
  Before you start / 运行前
  Run as administrator in 64-bit Windows PowerShell 5.1 or PowerShell 7 on the Windows host under review.
  建议在待检查的 Windows 主机上，以管理员身份打开 64 位 Windows PowerShell 5.1 或 PowerShell 7。

  Offline, read-only check / 离线只读检查
  The script writes only local reports. It makes no network requests, probes no sites and never runs scanned files.
  脚本只写入本地报告，不联网、不探测站点，也不执行被检查的文件。
  It does not install updates, recycle application pools, restart services or reboot the server.
  脚本不安装更新、不回收应用程序池、不重启服务或服务器。
  The default review period is 30 days. Use absolute paths on local fixed drives. The script skips reparse points.
  默认回溯 30 天。请使用本机固定磁盘上的绝对路径。脚本会跳过重解析点。

  Read the results / 查看结果
  Each run creates a folder next to the script by default. The name includes the host, UTC time and a short ID.
  每次运行默认在脚本所在目录下新建独立子目录，命名格式为 NemesIIS-主机名-UTC 时间-短编号。
  Open report.html first for the overall risk, coverage gaps and recommended actions.
  先打开 report.html 查看综合等级、采集缺口与处置建议。
  Use summary.csv for fleet reporting and result.json for evidence review. Restrict access to host and path details.
  使用 summary.csv 汇总各主机结果，使用 result.json 复核证据。报告含主机及路径信息，请限制访问。

  Interpretation / 如何判读
  The check distinguishes IIS components, the World Wide Web Publishing Service (W3SVC) and W3C logging.
  脚本分别核对 IIS 组件、万维网发布服务（W3SVC）和 W3C 日志配置。
  Missing logs alone cannot establish that IIS is absent. A stopped service is still installed.
  仅凭缺失日志无法判定未安装 IIS。服务停止仍属于已安装。
  PATCHED means the patch checks passed. Review the overall risk separately for signs of compromise and coverage gaps.
  PATCHED 表示补丁检查通过。仍须查看综合等级，核对入侵线索和采集缺口。
  Pass means IIS Web Server and W3SVC are absent, patch and reboot evidence is verified and there are no findings to review.
  通过表示已确认未安装 IIS Web 服务器和 W3SVC，补丁与重启证据达标，未见需复核线索。
  UNKNOWN means there is insufficient evidence to confirm the patch status.
  UNKNOWN 表示证据不足，无法确认补丁状态。
  VULNERABLE_UNPATCHED means a component is below the fixed version. Check whether affected applications use it.
  VULNERABLE_UNPATCHED 表示组件版本低于修复基线。请核对受影响的应用是否使用该组件。
  PATCHED_PENDING_RESTART means the update was detected and a full server reboot is pending.
  PATCHED_PENDING_RESTART 表示已检出更新，仍待整机重启。
  PATCHED_STALE_WORKER means a worker loaded an older version. Review its module load records and start time.
  PATCHED_STALE_WORKER 表示工作进程加载了旧版本，请复核模块加载记录和工作进程启动时间。
  CBS (Component-Based Servicing) and WU (Windows Update) are system-wide reboot flags.
  CBS（组件维护服务）和 WU（Windows 更新）是系统通用的待重启标志。
  Neither flag alone proves that this specific update requires a reboot.
  单凭这些标志无法确认本次补丁仍需重启。

  Exit codes / 退出码
  0 Pass（通过）/ Patched（已修复）   1 High（高危）   2 Review（待核实）   3 Failed（运行失败）
  4 Elevated（较高）   5 Critical（紧急）   6 Warning（警告）
.PARAMETER Help
  Show help / 查看帮助
  Display usage information without starting a check or writing reports.
  只显示使用说明，不启动自查或写入报告。
.PARAMETER Days
  Lookback days / 回溯天数
  Review logs and recent changes for 1 to 365 days. The default is 30 days.
  回溯 1 至 365 天的日志和近期变更，默认 30 天。
.PARAMETER OutputDirectory
  Report folder / 报告父目录
  Each run creates a subfolder under this path. The default parent is the script directory.
  每次自查都在此路径下新建独立子目录，默认父目录为脚本所在目录。
  Choose a writable location outside any website directory.
  请选择网站目录以外的可写位置。
.PARAMETER WebRoot
  Extra site roots / 补充网站目录
  Supply one or more absolute local paths to include additional site directories in file checks.
  可指定一个或多个本地绝对路径，将其他网站目录纳入文件检查。
.PARAMETER LogPath
  Extra log folders / 补充日志目录
  Supply one or more absolute local paths to additional IIS W3C log directories.
  可指定一个或多个本地绝对路径，补充 IIS W3C 日志目录。
.PARAMETER MaxLogMB
  Log size limit / 日志读取上限
  Apply a separate limit of 1 to 8192 MiB to IIS access logs and HTTPERR logs. The default is 256 MiB each.
  IIS 访问日志与 HTTPERR 错误日志分别限制读取量，范围为 1 至 8192 MiB，每类默认 256 MiB。
.PARAMETER MaxFiles
  Directory entry limit / 目录项上限
  Allow 100 to 1,000,000 entries for file checks and separately for each log type. The default is 50,000 per group.
  文件检查与两类日志目录分别允许遍历 100 至 1,000,000 个目录项，每组默认 50,000 个。
.PARAMETER MaxEvents
  Event limit / 事件读取上限
  Set a limit of 100 to 500,000 historical events per group. The default limit is 20,000 per group.
  每组历史事件的读取上限可设为 100 至 500,000 条，每组默认 20,000 条。
.PARAMETER MaxFindings
  Finding limit / 保留明细上限
  Retain 10 to 5,000 detail records, with a default limit of 300. Totals include records omitted from the report.
  证据明细保留上限可设为 10 至 5,000 条，默认 300 条。汇总仍包含省略的记录。
.PARAMETER TimeLimitSeconds
  Time limit / 采集时限
  Set a soft time limit of 30 to 3,600 seconds. The default is 300 seconds. Pending system queries may finish later.
  采集软时限可设为 30 至 3,600 秒，默认 300 秒。已发出的系统查询可能延迟返回。
.EXAMPLE
  .\scripts\check-nemesiis.ps1
  From the repository root, run the default check for the last 30 days.
  从仓库根目录运行默认检查，回溯最近 30 天。
.EXAMPLE
  .\check-nemesiis.ps1 -Days 14 -OutputDirectory D:\IR -WebRoot D:\Sites -LogPath D:\IISLogs
  From the script directory, review 14 days with extra site and log paths. Save the report folder under D:\IR.
  在脚本所在目录运行，补充站点和日志路径，检查近 14 天并将报告子目录保存至 D:\IR。
.NOTES
  The baseline uses the FixedBuild for each product in the Microsoft CVRF snapshot dated 15 December 2026.
  基线采用微软 2026 年 12 月 15 日 CVRF 快照中各产品对应的 FixedBuild。
  https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec

  Microsoft response guidance / 微软应急处置指引
  https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/

  Projects consulted / 检查思路参考
  https://github.com/mattm225/IIS_Security_Check
  https://github.com/offseq/nemesiis-check
  This file includes both MIT notices. The script neither downloads nor runs upstream code.
  本文件保留两个项目的 MIT 许可声明。脚本不下载或调用上游代码。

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
        PATCHED_PENDING_RESTART='已检出补丁，待整机重启'; UNKNOWN='补丁状态待核实'
        PATCHED_STALE_WORKER='磁盘已达标，工作进程加载了旧版本'
    }
    Restart = @{ VERIFIED='已确认补丁后整机重启'; PENDING='适用更新安装后尚未整机重启'; UNKNOWN='无法确认重启顺序' }
    BootRelation = @{
        BEFORE_BOOT='安装早于本次启动'; AFTER_BOOT='安装晚于本次启动'
        SAME_DAY='仅有同日安装日期，先后顺序未知'; UNPAIRED='启动后记录成功，缺少匹配的安装开始时间'
        ACROSS_BOOT='安装跨越本次启动，需核实完成时间'; CONFLICT='安装记录时间不一致'
        TIME_UNKNOWN='启动或安装时间缺失或无效'
    }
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

# Translate only known messages. Never rewrite a site name, host, path or certificate subject.
# 仅翻译工具生成的文案，站点名、主机名、路径和证书主体保留原文。
$NemesEnglish = @{
    '磁盘已达标，工作进程加载了旧版本' = 'Disk version fixed, older version loaded by a worker'
    '安装早于本次启动' = 'Installed before the last boot'
    '安装晚于本次启动' = 'Installed after the last boot'
    '仅有同日安装日期，先后顺序未知' = 'Only the installation date is known. The server booted on the same day.'
    '启动后记录成功，缺少匹配的安装开始时间' = 'Success logged after boot. No matching installation start was found.'
    '安装跨越本次启动，需核实完成时间' = 'The installation spanned the last boot. Verify when it completed.'
    '安装记录时间不一致' = 'Conflicting installation timestamps'
    '启动或安装时间缺失或无效' = 'Missing or invalid boot or installation time'
    '请按进程号核对加载记录、模块路径和版本，确认旧模块来源并复查工作进程。' = 'Check the load record, module path and version for each affected PID. Identify the source of the older module and recheck the worker.'
    '无法确认更新和开机的先后顺序。请按更新编号核对安装记录和上次整机启动时间。' = 'The order of installation and reboot is unclear. Compare the installation records for each KB with the last server boot time.'
    '补丁与整机重启已核实。请按下方采集缺口和应用范围补证。' = 'Updates and server reboot verified. Review application scope and fill the coverage gaps below.'
    '补丁与整机重启已核实。请保全日志和主机证据，按下方线索逐项复核。' = 'Updates and server reboot verified. Preserve logs and host evidence and review each finding below.'
    '同一工作进程和模块路径有相互矛盾的加载版本' = 'Conflicting load versions for the same worker and module path'
    '紧急' = 'Critical'
    '高危' = 'High'
    '较高' = 'Elevated'
    '警告' = 'Warning'
    '待核实' = 'Needs review'
    '已修复' = 'Patched'
    '通过' = 'Pass'
    '已核实未安装 IIS Web 服务器和 W3SVC，适用的 .NET 补丁及整机重启已确认。本机整改通过，历史审计缺口请另行复核。' = 'IIS Web Server and W3SVC are absent. Applicable .NET updates and the server reboot are verified. Local remediation passed. Review any historical audit gaps separately.'
    '本次未取得管理员权限，无法核实 IIS 与补丁状态。请以管理员身份重新运行自查。' = 'This check ran without administrator privileges. Run it again as administrator to verify IIS and patch status.'
    '未安装 W3SVC，但 IIS Web 角色或工作进程状态仍需核实。请核对 Windows 功能、IIS 组件和进程清单。' = 'W3SVC is absent. Verify the IIS Web Server role and worker status using Windows features, IIS components and the process inventory.'
    '未安装 W3SVC。请核对适用的 .NET 更新、各版本 System.Web.dll 及整机重启证据。' = 'W3SVC is absent. Check applicable .NET updates, each System.Web.dll version and the server reboot evidence.'
    '运行失败' = 'Check failed'
    '非本机绝对路径' = 'Expected an absolute local path.'
    '非本机固定盘' = 'Expected a local fixed disk.'
    '重解析点' = 'Reparse point'
    '无效目录' = 'Invalid directory'
    '超时' = 'Timed out'
    '进程变更' = 'The process changed during collection.'
    '未枚举到 System.Web 模块' = 'No System.Web modules were enumerated.'
    '扫描期间文件大小变化' = 'The file size changed during the scan.'
    '文件被截断' = 'The file was truncated.'
    '存在关联入侵线索。立即保全证据并启动应急复核，评估隔离和 MachineKey 轮换。' = 'Correlated signs of compromise require immediate review. Preserve evidence and assess whether to isolate the host and rotate MachineKey values.'
    '未安装 IIS 万维网发布服务（W3SVC），发现低于修复基线的 .NET 组件。仍需更新组件，并核对其他使用 ASP.NET 运行时编译的应用。' = 'The IIS web service (W3SVC) is absent, but a .NET component is below the fixed version. Update it and check other applications that use ASP.NET runtime compilation.'
    '无法确认 IIS Web 服务安装状态。请核对服务、角色和访问权限，再评估组件风险。' = 'IIS web service installation could not be verified. Check Windows services, installed roles and access rights before assessing component risk.'
    '未安装 IIS 万维网发布服务（W3SVC）。请单独核对 .NET 补丁及其他应用的适用性。' = 'The IIS web service (W3SVC) is absent. Check the .NET updates and whether other applications are affected.'
    '发现低于修复基线的组件。核对适用 .NET 更新，完成整机重启后复查。' = 'A component is below the fixed version. Verify the applicable .NET updates, reboot the server and run the check again.'
    '适用更新安装在本次启动之后。请按下方更新编号核对时间，安排整机重启后复查。' = 'An applicable update was installed after the last boot. Check the KB timestamps below, schedule a server reboot and run the check again.'
    '核对适用范围、补丁证据和采集缺口，结合 HIDS、EDR、WAF 与变更记录复核线索。' = 'Check applicability, patch evidence and coverage gaps. Compare findings with HIDS, EDR, WAF and change records.'
    '补丁与重启证据符合基线，本次范围内未发现入侵线索。保留报告并复核外部审计记录。' = 'Patch and reboot checks passed. No indicators of compromise surfaced within the scope of this check. Retain the report and review external audit records.'
    '重启顺序已核实，工作进程加载版本仍待确认。请按进程号核对模块加载记录。' = 'Reboot order verified. Check the module load records for each worker PID to confirm the loaded version.'

    '补丁与整机重启已核实' = 'Updates and full reboot verified'
    '组件版本低于修复基线' = 'Component below the fixed version'
    '已检出补丁，待整机重启' = 'Update detected. Server reboot required.'
    '补丁状态待核实' = 'Patch status unverified'
    '已确认补丁后整机重启' = 'Server reboot after patching verified'
    '适用更新安装后尚未整机重启' = 'No server reboot since an applicable update'
    '无法确认重启顺序' = 'Cannot verify whether the reboot followed patching'
    '组件维护服务要求重启' = 'Component-Based Servicing requires a reboot'
    'Windows 更新要求重启' = 'Windows Update requires a reboot'
    '版本达到修复基线' = 'Meets the fixed version'
    '版本低于修复基线' = 'Below the fixed version'
    '版本未核实' = 'Version unverified'
    '更新成功事件 19' = 'Successful update event 19'
    '仅精确到本地日期' = 'Local date only'
    '安装时间未知' = 'Installation time unknown'
    '运行中' = 'Running'
    '已停止' = 'Stopped'
    '已暂停' = 'Paused'
    '正在启动' = 'Starting'
    '正在停止' = 'Stopping'
    '正在暂停' = 'Pausing'
    '正在恢复' = 'Resuming'
    '是' = 'Yes'
    '否' = 'No'
    '可疑请求' = 'Suspicious request'
    '异常子进程' = 'Unusual child process'
    '可疑网站脚本' = 'Suspicious web script'
    '可疑落地文件' = 'Suspicious file on disk'
    '持久化线索' = 'Possible persistence'
    '账户或组变更' = 'Account or group change'
    '防病毒告警或排除项' = 'Antivirus alert or exclusion'
    '关联入侵线索，需应急复核' = 'Correlated indicators requiring urgent review'
    '清单记录，供核对' = 'Inventory only'
    '系统与权限' = 'System and permissions'
    '补丁与重启' = 'Updates and reboot'
    '磁盘组件版本' = 'On-disk component versions'
    'IIS 工作进程' = 'IIS worker processes'
    'IIS 安装与站点配置' = 'IIS installation and site configuration'
    '全局模块' = 'Global modules'
    'IIS 访问日志' = 'IIS access logs'
    'HTTP 错误日志' = 'HTTP error logs'
    '进程创建事件' = 'Process creation events'
    '模块加载事件' = 'Module load events'
    '安全日志中的进程创建事件' = 'Process creation events in the Security log'
    '账户、组和任务审计' = 'Account, group and scheduled task audits'
    '安全日志' = 'Security log'
    '防病毒记录及策略' = 'Antivirus records and policies'
    '计划任务' = 'Scheduled tasks'
    '网站目录' = 'Site directories'
    '临时目录' = 'Temporary directory'
    '程序数据目录' = 'Program data directory'
    '公共用户目录' = 'Public user directory'
    '文件检查' = 'File checks'
    '采集上限' = 'Collection limits'
    'HTTP 状态码' = 'HTTP status code'
    '日志来源' = 'Log source'
    '检查范围' = 'Scope'
    '字节数' = 'Size in bytes'
    '创建时间' = 'Created'
    '修改时间' = 'Modified'
    '文件哈希' = 'File hash'
    '嵌入证书主体' = 'Embedded certificate subject'
    '排除路径数' = 'Excluded paths'
    '排除进程数' = 'Excluded processes'
    '排除扩展名数' = 'Excluded extensions'

    '未知' = 'Unknown'
    '未记录' = 'Not recorded'
    '未核实' = 'Unverified'
    '未检出' = 'Not detected'
    '已检出' = 'Detected'
    '未安装' = 'Not installed'
    '已安装' = 'Installed'
    '不适用' = 'Not applicable'
    '未完成' = 'Incomplete'
    '截断' = 'Truncated'
    '已读取' = 'Read'
    '已关闭' = 'Disabled'
    '未知或早于 4.6.2' = 'Unknown or earlier than 4.6.2'
    '已注册，状态未知' = 'Registered, service state unknown'
    'W3SVC 服务' = 'W3SVC service'
    'W3SVC 注册表' = 'W3SVC registry key'
    'InetStp 安装信息' = 'InetStp installation records'
    'InetStp 组件' = 'InetStp components'
    'w3wp.exe 进程' = 'w3wp.exe process'
    '有相关配置' = 'Relevant ASP.NET configuration detected'
    '已检出组件，版本未知' = 'Components detected, version unknown'
    '未检出 IIS 配置' = 'No IIS configuration detected'
    '检出 IIS 配置，安装状态待核实' = 'IIS configuration detected, installation unverified'
    '未检出全局 ASP.NET 注册，需核对应用配置' = 'No global ASP.NET registration detected. Check application settings.'
    '未配置站点' = 'No sites configured'
    '已关闭或使用其他格式' = 'Disabled or using another format'
    '检出 w3wp.exe，安装状态待核实' = 'w3wp.exe detected, installation unverified'
    '未检出服务但存在工作进程' = 'Worker present, service not detected'
    '采集不全' = 'Incomplete coverage'
    '范围内未发现' = 'None found in scope'
    '低于基线' = 'Below baseline'
    '达到基线' = 'Meets baseline'
    '发现旧版本' = 'Older version detected'
    '未见运行中的 w3wp' = 'No running w3wp process observed'
    '已见达标加载记录' = 'Loaded versions meet the baseline'
    '有缺口' = 'Coverage gaps'
    '未见明显缺口' = 'No obvious gaps'
    '检出安装记录' = 'Installation record found'
    '未检出安装记录' = 'No installation record found'
    '无可读嵌入证书（含可能的目录签名）' = 'No readable embedded certificate. A catalog signature may exist.'

    # Findings / 线索及普通清单
    'IIS 全局模块从临时、公共或用户数据目录加载' = 'IIS loads a global module from a temporary, public or user data directory.'
    '第三方模块或无可读嵌入证书，供核对模块清单' = 'Third-party module or no readable embedded certificate. Check the module inventory.'
    '子进程映像位于临时、公共或用户数据目录' = 'The child executable is in a temporary, public or user data directory.'
    'VB 编译器，可由正常页面编译触发' = 'Normal page compilation can start the Visual Basic compiler.'
    '工具调用同时出现编码命令、临时目录程序或异常远程参数' = 'The tool used an encoded command, a program in a temporary directory or unusual remote arguments.'
    '仅观察到工具启动，未取得其他异常证据' = 'Only the tool launch was observed, with no additional signs of unusual activity.'
    '同一 IIS 工作进程 60 秒内出现多次 VB 编译、动态页面程序集加载及可疑子进程' = 'Within 60 seconds, one IIS worker ran several VB compilations, loaded a dynamic page assembly and spawned a suspicious child process.'
    '安全日志被清除，事件 1102' = 'Security log cleared (event 1102).'
    'Defender 排除范围涉及站点、工作进程、脚本类型或敏感目录' = 'Defender exclusions cover a site, worker process, script type or sensitive directory.'
    '已配置 Defender 排除项，供核对策略' = 'Defender exclusions are configured. Check them against policy.'
    '仅记录各类数量' = 'Counts by category only'
    '计划任务从敏感目录执行或通过解释器调用可疑参数' = 'A scheduled task runs from a sensitive directory or passes suspicious arguments to an interpreter.'
    '路径中存在多项运行时编译异常特征' = 'The request path has multiple unusual runtime compilation indicators.'
    '异常路径组合特征' = 'Unusual combination of request path elements.'
    '尾部片段' = 'File tail'
    '脚本执行或程序集加载调用附近出现请求输入，需核对数据流' = 'Request input appears near a script execution or assembly load call. Review the data flow.'
    '脚本执行或程序集加载调用附近出现解码操作' = 'Decoding appears near a script execution or assembly load call.'
    '近期新增或修改的文件，核对发布记录' = 'Recently added or modified file. Compare it with deployment records.'
    '近期文件使用文档或图片后缀加可执行后缀，需核对实际用途' = 'A recent file has a document or image extension followed by an executable extension. Verify its purpose.'

    # Coverage gaps / 采集缺口
    '达到时间上限，后续采集不完整' = 'The time limit was reached. Remaining checks are incomplete.'
    '风险明细超出保留上限，汇总仍计数' = 'The finding detail limit was reached. Summary totals still include all findings.'
    '当前未提权，使用管理员权限复查' = 'This session is not elevated. Run the check again as administrator.'
    '系统版本或上次启动时间不可读' = 'Could not read the OS version or last boot time.'
    '未匹配 MSRC 产品与 .NET 分支，旧版系统需单独核实支持状态' = 'No matching MSRC product and .NET branch. Verify support for legacy systems separately.'
    '检出 .NET Framework 4.0，当前基线未覆盖此版本，请核对系统支持状态和适用更新' = '.NET Framework 4.0 detected. No baseline is available for this version. Verify OS support and applicable updates.'
    '无法读取本机 QFE 补丁清单' = 'Could not read the local QFE update inventory.'
    '无法完整读取 Windows 更新事件 19 和 43' = 'Could not read Windows Update events 19 and 43 in full.'
    '无法证明整机启动晚于所有适用补丁' = 'Could not confirm a server reboot after all applicable updates.'
    'GAC 目录过多' = 'The GAC directory count exceeded the limit.'
    'GAC 路径不可读或存在重解析点' = 'The GAC path is unreadable or includes a reparse point.'
    'DLL 文件版本与可核实的分支不一致' = 'The DLL version does not match a verifiable servicing branch.'
    '检测到 CLR2 文件，.NET 3.5 安装状态待核实' = 'CLR 2 files found. Verify the .NET Framework 3.5 installation.'
    'System.Web.dll 读取失败' = 'Could not read System.Web.dll.'
    '目录不可访问、为盘根、非本地固定盘或含重解析点，已跳过' = 'Skipped a directory that was inaccessible, a drive root, off a local fixed disk or behind a reparse point.'
    '服务管理器无法读取 W3SVC' = 'The Service Control Manager could not read W3SVC.'
    'W3SVC 服务注册表不可读' = 'The W3SVC registry key is unreadable.'
    'W3SVC 注册表与服务管理器结果不一致' = 'The W3SVC registry and Service Control Manager results disagree.'
    '无法核实 W3SVC 是否安装' = 'Could not verify whether W3SVC is installed.'
    '无法读取 IIS 版本注册表' = 'Could not read the IIS version from the registry.'
    '无法读取 IIS 组件清单' = 'Could not read the IIS component inventory.'
    '无法读取 Windows 的 IIS 可选功能状态' = 'Could not read the IIS optional feature status in Windows.'
    'IIS 使用共享配置，未访问外部位置' = 'IIS uses shared configuration. The external location was not accessed.'
    '未找到 applicationHost.config，无法核对站点' = 'Could not verify sites because applicationHost.config was not found.'
    '站点配置格式无法识别' = 'The site configuration format was not recognized.'
    '仅有 IIS 配置文件，需排除卸载后的残留配置' = 'Only IIS configuration files were found. Check whether they remain from a previous installation.'
    '配置引用外部文件，未展开' = 'External configuration references were not followed.'
    '集中日志模式，需核对额外日志路径' = 'Centralized logging is configured. Check additional log locations.'
    '站点关闭日志或使用非 W3C 格式' = 'A site has logging disabled or uses a format other than W3C.'
    '站点缺少有效 ID' = 'A site has no valid ID.'
    '没有可核对的站点配置' = 'No site configuration was available for review.'
    '全局模块文件不可读或不在本机' = 'A global module file is unreadable or stored off the host.'
    '审计窗口内安全日志被清除' = 'The Security log was cleared during the review period.'
    '通道保留时间不足' = 'Channel retention does not cover the review period.'
    '事件通道未启用、为空或不可读' = 'The event channel is disabled, empty or unreadable.'
    '超过事件读取上限' = 'The event read limit was reached.'
    '历史事件读取或解析中断' = 'Historical event reading or parsing was interrupted.'
    '无可用的父进程审计记录' = 'No usable parent process audit records were available.'
    '未见模块加载事件' = 'No module load events were observed.'
    '进程清单为空' = 'The process inventory was empty.'
    '发现 w3wp.exe，需核对进程来源与服务状态' = 'w3wp.exe was found. Verify its origin and the service status.'
    '无法补充核对工作进程的子进程参数' = 'Could not verify the arguments of a child process launched by an IIS worker.'
    '无法读取模块路径版本' = 'Could not read the file version at the module path.'
    '缺少可核实的 Sysmon 7 加载版本或路径版本' = 'The Sysmon event 7 load version or the file version at the module path could not be verified.'
    '无法枚举 System.Web 模块，可能未加载、进程退出或权限/位数受限' = 'Could not enumerate System.Web modules. They may not be loaded, the process may have exited, or permissions or bitness may limit visibility.'
    '需核对集中管理的排除策略' = 'Verify centrally managed exclusion policies.'
    '无法读取 Defender 排除项' = 'Could not read Defender exclusions.'
    '无法完整读取计划任务' = 'Could not read all scheduled tasks.'
    '达到目录项数量上限' = 'The directory entry limit was reached.'
    '跳过重解析点' = 'Skipped a reparse point.'
    '目录超出扫描深度' = 'A directory exceeded the scan depth limit.'
    '读取目录时出错，部分文件未覆盖' = 'A directory read error left some files unchecked.'
    '日志字节预算不足，仅检查文件尾部' = 'The remaining log byte budget covered only the end of the file.'
    '日志读取中断' = 'Log reading was interrupted.'
    '存在过长、缺少字段或不可解析的日志行' = 'Some log lines were too long, missing fields or could not be parsed.'
    '没有可读的站点日志目录' = 'No readable site log directory was found.'
    '没有可读的 HTTPERR 目录' = 'No readable HTTPERR directory was found.'
    '压缩日志未展开' = 'Compressed logs were not extracted.'
    '已达到日志字节上限' = 'The log byte limit was reached.'
    '读取日志失败' = 'Could not read a log file.'
    '回溯窗口内没有可解析记录，无法验证覆盖' = 'No records could be parsed within the review period. Coverage is unverified.'
    '窗口首日或末日缺少记录，核实留存范围' = 'Records are missing at the start or end of the review period. Verify retention.'
    '窗口内存在整日无记录，需核对日志留存及流量' = 'At least one full day has no records. Check log retention and traffic.'
    '单文件超过 8 MB 或内容预算不足，未读取内容或哈希' = 'The file exceeded 8 MB or the remaining read budget. Content and hash were not checked.'
    '未定位网站目录' = 'No site directory was located.'
    '文件无法读取或在采集期间发生变化' = 'A file was unreadable or changed during collection.'
    '超时未采集' = 'Skipped because the time limit was reached.'
    'HTTP 错误日志已关闭' = 'HTTP error logging is disabled.'
    '无法读取自定义日志路径配置' = 'Could not read the custom log path setting.'

    # Follow-up instructions / 补证指引
    '核对管理员权限、Windows 版本和 .NET 分支。旧系统请查微软支持范围。' = 'Check administrator rights, the Windows version and the .NET branch. Verify Microsoft support for older systems.'
    '对照更新管理记录、替代更新与上次开机时间。仅回收应用池无法证明已整机重启。' = 'Compare update records, superseding updates and the last boot time. Recycling the application pool does not establish that the server rebooted.'
    '核对 32 位和 64 位 Framework 及全局程序集缓存（GAC）中的 System.Web.dll。' = 'Check System.Web.dll in the 32-bit and 64-bit Framework directories and the Global Assembly Cache (GAC).'
    '核对工作进程启动后的 Sysmon 事件 7 或终端模块加载记录。磁盘版本无法证明加载时的版本。' = 'Review Sysmon event 7 or endpoint module load records since the worker started. The file on disk alone cannot establish the loaded version.'
    '分别核对 Windows 的 IIS 角色、W3SVC 服务及站点配置。权限不足时请用管理员身份复查。' = 'Check the IIS role, W3SVC service and site configuration separately. If access is limited, rerun as administrator.'
    '核对站点、应用、模块清单和共享配置。对照已批准的部署记录。' = 'Compare sites, applications, modules and shared configuration with approved deployment records.'
    '检查日志目录、留存天数与归档。可用 -LogPath 补充本机 W3C 日志目录，并对照防火墙记录。' = 'Check log directories, retention and archives. Use -LogPath to include extra local W3C directories and compare with firewall logs.'
    '核对安全审计设置和留存时间，向集中日志平台查询同一时间段的记录。' = 'Check audit settings and retention. Review records for the same period in the central logging system.'
    '对照集中防护策略、任务清单和变更记录，核实最近的调整。' = 'Verify recent changes against central protection policies, scheduled tasks and change records.'
    '按缺口原因调整 -TimeLimitSeconds 或 -MaxFindings，在业务低峰复查。' = 'Adjust -TimeLimitSeconds or -MaxFindings to address the reported limit. Rerun during off-peak hours.'
    '检查本地目录、权限和读取上限。可用 -WebRoot 补充站点目录，单独复核跳过的文件。' = 'Check local folders, permissions and read limits. Use -WebRoot to include extra site directories and review skipped files separately.'
}

function Get-CheckEnglish([string]$Text) {
    if ($NemesEnglish.ContainsKey($Text)) { return $NemesEnglish[$Text] }
    if ($Text -notmatch '[\u3400-\u9FFF]') { return $Text }
    if ($Text -match '^(.+) 另有 (\d+) 条线索需复核，请先保全日志和主机证据。$') {
        $base=$Matches[1]; $count=$Matches[2]
        if ($NemesEnglish.ContainsKey($base)) { return "$($NemesEnglish[$base]) Preserve logs and host evidence first, then review the separate findings ($count)." }
    }
    if ($Text.Contains('、') -and $Text -match '^(W3SVC |InetStp |Windows 功能 |applicationHost\.config、|w3wp\.exe 进程、|组件维护服务要求重启、|Windows 更新要求重启、)') {
        return (($Text.Split('、') | ForEach-Object { Get-CheckEnglish $_ }) -join ', ')
    }
    switch -Regex ($Text) {
        '^需复核 \((\d+)\)$' { return "Review required ($($Matches[1]))" }
        '^Windows 功能 (IIS-[\w-]+)$' { return "Windows feature $($Matches[1])" }
        '^集中模式 ([\w-]+)$' { return "Centralized logging ($($Matches[1]))" }
        '^(\d+) / (\d+) 个站点配置 W3C$' { return "W3C configured on $($Matches[1]) of $($Matches[2]) sites" }
        '^未检出 (KB\d+)，核实替代更新或安装记录$' { return "$($Matches[1]) was not found. Check superseding updates and installation records." }
        '^缺少 CLR(\d+) (\d+) 位 System\.Web\.dll 证据$' { return "Missing evidence for the $($Matches[2])-bit CLR $($Matches[1]) copy of System.Web.dll." }
        '^采集中断，行 (\d+)，([\w.]+)$' { return "Collection stopped at line $($Matches[1]) ($($Matches[2]))." }
        '^w3wp\.exe 启动 (.+)，((?:子进程映像|VB 编译器|工具调用|仅观察到).+)$' {
            $name=$Matches[1]; $reason=$Matches[2]
            if ($NemesEnglish.ContainsKey($reason)) { return "w3wp.exe launched $name. $($NemesEnglish[$reason])" }
        }
        '^高权限组新增成员，事件 (\d+)$' { return "A member was added to a privileged group (event $($Matches[1]))." }
        '^账户、组或计划任务变更，事件 (\d+)，供核对变更记录$' { return "Account, group or scheduled task change (event $($Matches[1])). Compare with change records." }
        '^相关 Defender 检测或处置，事件 (\d+)（核对是否已拦截）$' { return "Related Defender detection or action (event $($Matches[1])). Confirm whether the activity was blocked." }
        '^行 (\d+)$' { return "Line $($Matches[1])" }
        '^(.+\.\w+) \(行 (\d+)\)$' { return "$($Matches[1]) (line $($Matches[2]))" }
        '^(.+\.\w+) \(尾部片段\)$' { return "$($Matches[1]) (file tail)" }
        '^([a-zA-Z\d_.-]+)（(.+)）$' {
            $code=$Matches[1]; $label=$Matches[2]
            if ($NemesEnglish.ContainsKey($label)) {
                $en=$NemesEnglish[$label]
                if ($en -eq $code) { return $code }
                return "$code ($en)"
            }
        }
    }
    return $Text
}


function Format-CheckLabel([string]$Group, [string]$Code) {
    $zh = $NemesLabelsZh[$Group][$Code]
    if ($zh) { return "$Code（$zh）" }
    return $Code
}

function New-Check {
    $now = [datetime]::UtcNow
    [ordered]@{
        ToolVersion = '1.3.2'; CVE = 'CVE-2026-142748'; BaselineDate = '2026-12-15'
        Host = [Environment]::MachineName; StartUtc = $now.ToString('o'); Days = $Days
        SinceUtc = $now.AddDays(-$Days).ToString('o'); PSVersion = "$($PSVersionTable.PSVersion)"
        Elevated = $false; OS = ''; Build = 0; ProductType = 0; BootUtc = $null
        IIS = '未知'; W3SVC = '未知'; AspNet = '未知'; Net35 = $false; Net4 = ''; Release = 0
        IISInstalled = $null; WebServiceInstalled = $null; WebRoleInstalled = $null; IISEvidence = @(); W3CLogging = '未知'
        Sites = [Collections.Generic.List[object]]::new()
        Modules = [Collections.Generic.List[object]]::new()
        Baseline = $null; Updates = @(); Pending = @(); Restart = 'UNKNOWN'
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

# Event 19 can be logged as an installation finishes during boot. Only a matched
# start after boot proves the whole installation happened in this session.
# 更新成功事件可能在启动时补记，需配对开始事件才能确认安装发生在启动之后。
function Get-KbBootRelation($Update, $BootUtc) {
    if (!$BootUtc -or !$Update.InstalledUtc -or $Update.Found -eq $false) { return 'TIME_UNKNOWN' }
    try {
        $boot=[datetimeoffset]::Parse($BootUtc).UtcDateTime
        $installed=[datetimeoffset]::Parse($Update.InstalledUtc).UtcDateTime
        $now=[datetime]::UtcNow
        if ($boot -gt $now -or $installed -gt $now) { return 'TIME_UNKNOWN' }
        $bootDay=$boot.ToLocalTime().Date
        $installDay=$installed.ToLocalTime().Date
        if ($Update.Precision -eq 'Day') {
            if ($bootDay -eq $installDay) { return 'SAME_DAY' }
            if ($bootDay -lt $installDay) { return 'AFTER_BOOT' }
            return 'BEFORE_BOOT'
        }
        if ($Update.Precision -ne 'Event19' -or $boot -eq $installed) { return 'TIME_UNKNOWN' }
        if ($Update.QfeDate) {
            $day=[datetime]::ParseExact($Update.QfeDate,'yyyy-MM-dd',[cultureinfo]::InvariantCulture)
            if ($day -gt $installDay -or ($day -lt $bootDay -and $installed -gt $boot)) { return 'CONFLICT' }
        }
        if ($installed -lt $boot) { return 'BEFORE_BOOT' }
        if (!$Update.StartedUtc) { return 'UNPAIRED' }
        $started=[datetimeoffset]::Parse($Update.StartedUtc).UtcDateTime
        if ($started -gt $installed -or $started -eq $boot) { return 'TIME_UNKNOWN' }
        if ($started -lt $boot) { return 'ACROSS_BOOT' }
        return 'AFTER_BOOT'
    } catch { return 'TIME_UNKNOWN' }
}

function Get-RestartState($Updates, $BootUtc, $Pending) {
    # Keep the third argument for callers. CBS/WU are host-wide, with no KB attribution.
    # 保留第三个参数供原有调用方使用。系统通用标志不参与本次补丁的判定。
    if (!$Updates) { return 'UNKNOWN' }
    $state='VERIFIED'
    foreach ($u in $Updates) {
        $relation=Get-KbBootRelation $u $BootUtc
        $u | Add-Member -Force -NotePropertyName BootRelation -NotePropertyValue $relation
        if ($relation -eq 'AFTER_BOOT') { $state='PENDING' }
        elseif ($relation -ne 'BEFORE_BOOT' -and $state -ne 'PENDING') { $state='UNKNOWN' }
    }
    return $state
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
        elseif ($allUpdates -and !$diskUnknown -and $Data.Restart -eq 'PENDING') { 'PATCHED_PENDING_RESTART' }
        elseif ($stale) { 'PATCHED_STALE_WORKER' }
        elseif (!$Data.Baseline -or !$Data.Elevated -or $patchGaps -or $diskUnknown -or $unknownWorker -or
                $Data.Restart -ne 'VERIFIED' -or !$allUpdates) { 'UNKNOWN' }
        else { 'PATCHED' }

    $signals = 0
    foreach ($k in $Data.Counts.Keys) { if ($k -ne 'Inventory') { $signals += $Data.Counts[$k] } }
    if ($Data.Counts.Incident) {
        $rank='紧急'; $code=5; $action='存在关联入侵线索。立即保全证据并启动应急复核，评估隔离和 MachineKey 轮换。'
    } elseif ($Data.WebServiceInstalled -eq $false -and $patch -eq 'VULNERABLE_UNPATCHED') {
        $rank='警告'; $code=6; $action='未安装 IIS 万维网发布服务（W3SVC），发现低于修复基线的 .NET 组件。仍需更新组件，并核对其他使用 ASP.NET 运行时编译的应用。'
    } elseif ($Data.WebServiceInstalled -ne $true -and !$Data.Elevated) {
        $rank='待核实'; $code=2; $action='本次未取得管理员权限，无法核实 IIS 与补丁状态。请以管理员身份重新运行自查。'
    } elseif ($null -eq $Data.WebServiceInstalled) {
        $rank='待核实'; $code=2; $action='无法确认 IIS Web 服务安装状态。请核对服务、角色和访问权限，再评估组件风险。'
    } elseif ($patch -eq 'PATCHED' -and $signals) {
        $rank='待核实'; $code=2; $action='补丁与整机重启已核实。请保全日志和主机证据，按下方线索逐项复核。'
    } elseif ($Data.WebServiceInstalled -eq $false) {
        # Keep historical coverage gaps visible separately from local remediation.
        # 无 Web 服务器时单独保留历史审计缺口，不影响已核实的本机整改结果。
        if ($Data.WebRoleInstalled -ne $false -or $null -eq $Data.IISInstalled -or $Data.Workers.Count) {
            $rank='待核实'; $code=2; $action='未安装 W3SVC，但 IIS Web 角色或工作进程状态仍需核实。请核对 Windows 功能、IIS 组件和进程清单。'
        } elseif ($patch -eq 'PATCHED') {
            $rank='通过'; $code=0; $action='已核实未安装 IIS Web 服务器和 W3SVC，适用的 .NET 补丁及整机重启已确认。本机整改通过，历史审计缺口请另行复核。'
        } else {
            $rank='待核实'; $code=2; $action='未安装 W3SVC。请核对适用的 .NET 更新、各版本 System.Web.dll 及整机重启证据。'
        }
    } elseif ($patch -eq 'VULNERABLE_UNPATCHED') {
        $rank='高危'; $code=1; $action='发现低于修复基线的组件。核对适用 .NET 更新，完成整机重启后复查。'
    } elseif ($patch -eq 'PATCHED_PENDING_RESTART') {
        $rank='较高'; $code=4; $action='适用更新安装在本次启动之后。请按下方更新编号核对时间，安排整机重启后复查。'
    } elseif ($patch -eq 'PATCHED_STALE_WORKER') {
        $rank='较高'; $code=4; $action='请按进程号核对加载记录、模块路径和版本，确认旧模块来源并复查工作进程。'
    } elseif ($allUpdates -and !$diskUnknown -and $Data.Restart -eq 'UNKNOWN') {
        $rank='待核实'; $code=2; $action='无法确认更新和开机的先后顺序。请按更新编号核对安装记录和上次整机启动时间。'
    } elseif ($allUpdates -and !$diskUnknown -and $Data.Restart -eq 'VERIFIED' -and $unknownWorker) {
        $rank='待核实'; $code=2; $action='重启顺序已核实，工作进程加载版本仍待确认。请按进程号核对模块加载记录。'
    } elseif ($patch -eq 'PATCHED' -and ($Data.Gaps.Count -or $Data.AspNet -ne '有相关配置')) {
        $rank='待核实'; $code=2; $action='补丁与整机重启已核实。请按下方采集缺口和应用范围补证。'
    } elseif ($patch -ne 'PATCHED') {
        $rank='待核实'; $code=2; $action='核对适用范围、补丁证据和采集缺口，结合 HIDS、EDR、WAF 与变更记录复核线索。'
    } else {
        $rank='已修复'; $code=0; $action='补丁与重启证据符合基线，本次范围内未发现入侵线索。保留报告并复核外部审计记录。'
    }
    if ($signals -and $code -ne 5 -and ($patch -ne 'PATCHED' -or $null -eq $Data.WebServiceInstalled)) {
        $action+=" 另有 $signals 条线索需复核，请先保全日志和主机证据。"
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

function Get-FrameworkEvidence {
    $ndp = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'
    $full = Read-Registry "$ndp\v4\Full"
    $r.Release = [int]$full.Release
    # Later 4.x releases share the v4.0.30319 directory. Only identify original
    # 4.0 from an installed Full profile with an explicit version and no Release value.
    # 4.x 共用 CLR 4 目录。仅在 Full 已安装、版本明确且没有 Release 时认定为 4.0。
    $r.Net4 = if ($null -eq $full.Release -and $full.Install -eq 1 -and $full.Version -match '^4\.0(?:\.\d+){0,2}$') {
        '4.0'
    } else { Get-NetLine $r.Release }
    $r.Net35 = (Read-Registry "$ndp\v3.5").Install -eq 1
    $r.Baseline = Get-Baseline $r.Build $r.ProductType $r.Net4 $r.Net35
    if ($r.Net4 -eq '4.0') {
        Add-Gap Host '检出 .NET Framework 4.0，当前基线未覆盖此版本，请核对系统支持状态和适用更新'
    } elseif (!$r.Baseline) {
        Add-Gap Host '未匹配 MSRC 产品与 .NET 分支，旧版系统需单独核实支持状态'
    }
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
    Get-FrameworkEvidence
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

    $success=@{}
    $starts=@{}
    try {
        $filter = @{ LogName='System'; ProviderName='Microsoft-Windows-WindowsUpdateClient'; Id=19,43
            StartTime=[datetime]::new(2026,12,8,0,0,0,[DateTimeKind]::Utc) }
        foreach ($event in (Get-WinEvent -FilterHashtable $filter -MaxEvents 2000 -ErrorAction Stop)) {
            $xml=[xml]$event.ToXml()
            $fields=@{}
            foreach ($field in $xml.Event.EventData.Data) { $fields[$field.GetAttribute('Name')]=$field.InnerText }
            $title=if ($fields.updateTitle) { $fields.updateTitle } else { $fields.Title }
            $at=$event.TimeCreated.ToUniversalTime()
            foreach ($match in [regex]::Matches([string]$title, '(?i)\bKB\d{7,8}\b')) {
                $kb=$match.Value
                if ($kb -notin $r.Baseline.KBs) { continue }
                # Never match a different revision, another KB or a later retry.
                # 只按同一 KB、更新标识和修订号配对，排除晚于成功事件的重试。
                $key=if ($fields.updateGuid -and $fields.updateRevisionNumber) {
                    "$kb|$($fields.updateGuid)|$($fields.updateRevisionNumber)"
                }
                if ($event.Id -eq 43 -and $key) {
                    if (!$starts[$key]) { $starts[$key]=[Collections.Generic.List[datetime]]::new() }
                    $starts[$key].Add($at)
                } elseif ($event.Id -eq 19 -and (!$success[$kb] -or $at -gt $success[$kb].At)) {
                    $success[$kb]=@{At=$at;Key=$key}
                }
            }
        }
    } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Add-Gap Update '无法完整读取 Windows 更新事件 19 和 43' } }

    $r.Updates = @(foreach ($kb in $r.Baseline.KBs) {
        $hit = $qfe | Where-Object HotFixID -eq $kb | Select-Object -First 1
        $date = $null
        try { if ($hit.InstalledOn) { $date = ([datetime]$hit.InstalledOn).Date } } catch { $date=$null }
        $when=$success[$kb].At
        $key=$success[$kb].Key
        $start=if ($key) { $starts[$key] | Where-Object { $_ -le $when } | Sort-Object -Descending | Select-Object -First 1 }
        $precision=if ($when) { 'Event19' } elseif ($date) { 'Day' } else { 'Unknown' }
        if (!$hit -and !$when) { Add-Gap Update "未检出 $kb，核实替代更新或安装记录" }
        [pscustomobject]@{ KB=$kb; Found=[bool]($hit -or $when); QFE=[bool]$hit
            QfeDate=if ($date) { $date.ToString('yyyy-MM-dd',[cultureinfo]::InvariantCulture) };
            StartedUtc=if ($start) { $start.ToString('o') };
            InstalledUtc=if ($when) { $when.ToString('o') } elseif ($date) { $date.ToUniversalTime().ToString('o') };
            Precision=$precision }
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
            # The parent can remain enabled for management tools alone.
            # 可能只保留了管理工具，优先读取 Web 服务器子功能。
            $role = $features | Where-Object Name -eq 'IIS-WebServer' | Select-Object -First 1
            if (!$role) { $role = $features | Select-Object -First 1 }
            if (!$role -or $role.InstallState -in 2,3) { $r.WebRoleInstalled=$false }
            elseif ($role.InstallState -eq 1) { $r.WebRoleInstalled=$true }
            else { $readOK=$false; Add-Gap IIS '无法读取 Windows 的 IIS 可选功能状态' }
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
    $since=$Started
    if ($r.BootUtc) {
        $boot=[datetimeoffset]::Parse($r.BootUtc).UtcDateTime
        if ($boot -gt $since) { $since=$boot }
    }
    $hits = @($Events | Where-Object { $_ -and $_.At -ge $since -and $_.At -le [datetime]::UtcNow -and $_.Path -eq $ModulePath })
    $versions = @($hits | ForEach-Object { Get-VersionResult $_.Version $r.Baseline })
    $conflict=($versions.State -contains 'OLD' -and $versions.State -contains 'FIXED')
    $state = if ($conflict) { 'UNKNOWN' }
        elseif ($versions.State -contains 'OLD') { 'OLD' }
        elseif (!$versions.Count -or @($versions | Where-Object State -ne 'FIXED').Count -or $current.State -ne 'FIXED') { 'UNKNOWN' }
        else { 'FIXED' }
    [pscustomobject]@{ WorkerPID=$ProcessId; StartedUtc=$Started.ToString('o'); Module=$ModulePath
        PathVersion=$PathVersion; LoadVersion=($versions.Version -join ','); State=$state
        Sysmon7=($hits.Record -join ','); ConflictingVersions=$conflict }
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
                if ($entry.ConflictingVersions) { Add-Gap Worker '同一工作进程和模块路径有相互矛盾的加载版本' }
                elseif ($entry.State -eq 'UNKNOWN') { Add-Gap Worker '缺少可核实的 Sysmon 7 加载版本或路径版本' }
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

# Stable English names form a parallel summary without changing existing CSV columns.
# 保留原 CSV 列和顺序，英文摘要使用固定字段名。
$SummaryNames = [ordered]@{
    主机='Host';采集UTC='CollectedUTC';CVE='CVE';等级='Risk';补丁状态='PatchState'
    操作系统='OperatingSystem';IIS='IISVersion';W3SVC='W3SVC';ASPNET='ASPNet';Net35='Net35';Net4='Net4'
    适用KB='ApplicableKBs';检出KB='DetectedKBs';未检出KB='UndetectedKBs';DLL版本='DiskVersion'
    整机启动UTC='BootUTC';重启验证='Restart';待重启标志='PendingFlags';加载版本='LoadedVersion'
    回溯天数='LookbackDays';可疑请求='Requests';入侵关联线索='CorrelatedIndicators'
    异常进程='Processes';可疑WebShell='WebShell';可疑文件='Files';持久化等线索='PersistenceAndOther'
    日志覆盖='LogCoverage';缺口种类='GapTypes';建议='Advice';退出码='ExitCode';工具版本='ToolVersion'
    补丁状态说明='PatchDescription';重启验证说明='RestartDescription';W3SVC说明='ServiceDescription'
    Net35说明='Net35Description';待重启标志说明='PendingDescription';IIS组件='IISComponents'
    Web服务安装='WebServiceInstalled';IIS识别依据='IISEvidence';W3C日志配置='W3CLogging'
    普通清单条数='Inventory';清单省略条数='OmittedInventory'
}

function Add-ReportLanguages($Data) {
    $Data.GapGuide=@(Get-GapGuide $Data)
    $Data.LabelsZh=$NemesLabelsZh
    $Data.LabelsEn=[ordered]@{}
    foreach ($group in $NemesLabelsZh.Keys) {
        $labels=[ordered]@{}
        foreach ($key in $NemesLabelsZh[$group].Keys) {
            $labels[$key]=Get-CheckEnglish $NemesLabelsZh[$group][$key]
        }
        $Data.LabelsEn[$group]=$labels
    }
    $en=[ordered]@{}
    foreach ($field in $Data.Summary.PSObject.Properties) {
        $val=$field.Value
        if ($val -is [string] -and $field.Name -notin '主机','操作系统') { $val=Get-CheckEnglish $val }
        $en[$SummaryNames[$field.Name]]=$val
    }
    $Data.SummaryEn=[pscustomobject]$en
    $Data.Decision | Add-Member -Force -NotePropertyMembers @{
        RiskEn=$en.Risk; PatchStateEn=$en.PatchDescription; AdviceEn=$en.Advice
    }
    foreach ($gap in $Data.GapGuide) {
        $gap | Add-Member -Force -NotePropertyMembers @{
            AreaEn=$Data.LabelsEn.Area[$gap.Area]; ReasonEn=(Get-CheckEnglish $gap.Reason)
            NextStepEn=(Get-CheckEnglish $gap.NextStepZh)
        }
    }
    foreach ($item in $Data.Findings) {
        $item | Add-Member -Force -NotePropertyMembers @{
            KindEn=$Data.LabelsEn.Kind[$item.Kind]; RuleEn=(Get-CheckEnglish $item.Rule)
            EvidenceEn=(Get-CheckEnglish $item.Evidence)
        }
    }
    foreach ($site in $Data.Sites) { $site | Add-Member -Force -NotePropertyName LogFormatEn -NotePropertyValue (Get-CheckEnglish $site.LogFormat) }
    foreach ($channel in $Data.Channels) { $channel | Add-Member -Force -NotePropertyName StateEn -NotePropertyValue (Get-CheckEnglish $channel.State) }
}

function ConvertTo-SafeCsv($Row,$English) {
    $safe=[ordered]@{}
    foreach ($record in $Row,$English) {
        if (!$record) { continue }
        $prefix=if ($record -eq $English) { 'EN_' } else { '' }
        foreach ($prop in $record.PSObject.Properties) {
            $value=([string]$prop.Value) -replace '[\x00-\x1F]',' '
            if ($value -match '^\s*[=+@-]') { $value="'$value" }
            $safe[$prefix+$prop.Name]=$value
        }
    }
    ([pscustomobject]$safe | ConvertTo-Csv -NoTypeInformation) -join "`r`n"
}

function ConvertTo-SafeText($Value) {
    [Net.WebUtility]::HtmlEncode([string]$Value)
}

# Encode both languages independently. Evidence and host-provided values always remain text.
# 分别转义两种语言，采集内容只作纯文本显示。
function Format-Pair($Zh, $En) {
    if ([string]::IsNullOrWhiteSpace([string]$Zh)) { return '—' }
    $safe=ConvertTo-SafeText $Zh
    if (!$En -or [string]$Zh -eq [string]$En) { return $safe }
    "$safe<span lang='en'>$(ConvertTo-SafeText $En)</span>"
}

function Format-ReportValue($Value, [string]$Group='') {
    if ($null -eq $Value) { return '—' }
    if ($Value -is [bool]) { $Group='Boolean' }
    if ($Group -and $NemesLabelsZh[$Group][[string]$Value]) {
        $zh=$NemesLabelsZh[$Group][[string]$Value]
        $description=Get-CheckEnglish $zh
        $label=Format-CheckLabel $Group $Value
        if ($description -eq [string]$Value) { return ConvertTo-SafeText $label }
        return Format-Pair $label $description
    }
    Format-Pair $Value (Get-CheckEnglish $Value)
}

function Format-CheckDetails($Value) {
    if ($null -eq $Value -or $Value -is [string]) { return Format-ReportValue $Value }
    $names = if ($Value -is [Collections.IDictionary]) { $Value.Keys } else { $Value.PSObject.Properties.Name }
    $lines = foreach ($field in $names) {
        $label=Format-ReportValue $field Details
        $valueText=$Value.$field
        $content=if ($field -in 'Area','Source') { Format-ReportValue $valueText Area }
            elseif ([string]::IsNullOrEmpty([string]$valueText)) { '未记录 / Not recorded' }
            else { Format-ReportValue $valueText }
        "<div class='detail'><b>$label</b><div>$content</div></div>"
    }
    $lines -join ''
}

function Add-Table($Builder, $Title, $Rows, $Columns, $Labels=@{}) {
    [void]$Builder.Append("<h2>$(ConvertTo-SafeText $Title)</h2>")
    if (!$Rows.Count) {
        [void]$Builder.Append('<p class="empty">无明细，请同时检查采集缺口。<span lang="en">No entries. Check coverage gaps before drawing conclusions.</span></p>')
        return
    }
    [void]$Builder.Append('<div class="table"><table><thead><tr>')
    foreach ($col in $Columns.Keys) {
        $zh,$en=$Columns[$col] -split '\|',2
        [void]$Builder.Append("<th scope='col'>$(Format-Pair $zh $en)</th>")
    }
    [void]$Builder.Append('</tr></thead><tbody>')
    foreach ($row in $Rows) {
        [void]$Builder.Append('<tr>')
        foreach ($col in $Columns.Keys) {
            $val=$row.$col
            $cell=if ($col -eq 'Details') { Format-CheckDetails $val }
                elseif ($col -in 'Path','Directory' -or ($col -eq 'Module' -and $val -ne '未核实') -or ($col -eq 'Name' -and !$Labels[$col])) { ConvertTo-SafeText $val }
                elseif ($col -eq 'InstalledUtc' -and $row.Precision -eq 'Day') { '—' }
                else { Format-ReportValue $val $Labels[$col] }
            [void]$Builder.Append("<td>$cell</td>")
        }
        [void]$Builder.Append('</tr>')
    }
    [void]$Builder.Append('</tbody></table></div>')
}

function New-ReportHtml($Data) {
    $h=[Text.StringBuilder]::new()
    $s=$Data.Summary
    $en=$Data.SummaryEn
    $hostName=ConvertTo-SafeText $Data.Host
    $color=@{0='#076b50';1='#b82935';2='#845600';4='#a5410a';5='#a10930';6='#906000'}[[int]$Data.Decision.ExitCode]
    $total=0
    foreach ($kind in $Data.Counts.Keys) { if ($kind -ne 'Inventory') { $total+=$Data.Counts[$kind] } }
    $service=Format-ReportValue $s.W3SVC W3SVC
    $when=ConvertTo-SafeText ($Data.StartUtc.Substring(0,19).Replace('T',' '))
    [void]$h.Append(@"
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>$hostName · NemesIIS 本机自查 / Local security check</title>
<style>
*{box-sizing:border-box}body{--risk:$color;--line:#d5dfe6;background:#f2f5f7;color:#142e40;font:14px/1.45 "Segoe UI","Microsoft YaHei",sans-serif;margin:0 auto;padding:18px 24px 32px;max-width:1340px;overflow-wrap:anywhere}
header,nav,.bar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px 16px}
header{margin-bottom:14px}h1,h2,p,dl,dd{margin:0}h1{font-size:19px;font-weight:650}h1 b{color:#006a6b}
header small,.muted{font-size:13px;color:#4b6575}span[lang=en]{display:block;font-size:.94em;color:#445f70;line-height:1.36;margin-top:2px}
.overview,.table,dl,.note,.empty,details{background:white;border:1px solid var(--line);border-radius:9px;overflow:hidden}
.overview{border-top:4px solid var(--risk);box-shadow:0 3px 9px #19324808}.bar{padding:10px 18px;background:#f9fbfc;border-bottom:1px solid var(--line)}
.bar strong{font-size:17px}.bar time{font-variant-numeric:tabular-nums}
.results,.checks,dl{display:grid;gap:1px;background:var(--line)}.results{grid-template-columns:1fr 1.75fr 1.35fr}
.checks{grid-template-columns:repeat(5,1fr);border-top:1px solid var(--line)}.results>div,.checks>div,dl>div{min-width:0;background:white;padding:13px 18px}
.results small,.checks small,dt{font-size:13px;color:#465d6b}.results strong,.checks strong{display:block;margin-top:5px;font-size:16px;line-height:1.35}
.results .grade strong{color:var(--risk);font-size:25px}.grade span[lang=en]{display:inline;color:inherit;margin-left:10px;font-weight:600}
code{font-family:Consolas,monospace;font-size:12px;color:#426071}.metric{font-size:23px!important;line-height:1.2!important;font-variant-numeric:tabular-nums}
.action{padding:13px 18px;background:#edf7f6;border-top:1px solid #c6dedc}.action b{color:#005c59;display:block;margin-bottom:4px}
nav{justify-content:flex-start;padding:12px 0 0;gap:6px 22px}a{color:#006566;text-underline-offset:3px;font-weight:600}
h2{font-size:17px;margin:24px 0 9px}.table{overflow:auto}table{border-collapse:collapse;width:100%;font-size:14px}
td,th{padding:9px 12px;text-align:left;vertical-align:top;min-width:80px}td{border-top:1px solid #dee6eb}
th{background:#e5edf2;font-size:13px}th span[lang=en]{font-weight:500}tr:nth-child(even){background:#f8fafb}
td:has(.detail){min-width:230px}.detail+.detail{border-top:1px dashed #d4dfe3;margin-top:6px;padding-top:6px}
dl{grid-template-columns:repeat(auto-fit,minmax(210px,1fr))}dl>div{padding:10px 14px}dd{margin-top:4px;font-weight:600}
@media(min-width:960px){#signals dl{grid-template-columns:repeat(4,1fr)}#host dl{grid-template-columns:repeat(3,1fr)}}
.note,.empty,details{padding:12px 16px}.note p+p{margin-top:10px}.note{margin-top:12px}details{margin-top:16px}summary{cursor:pointer;font-weight:600}
@media(max-width:850px){body{padding:12px}.checks{grid-template-columns:repeat(3,1fr)}.results>div,.checks>div{padding:10px}.results .grade strong{font-size:21px}}
@media(max-width:600px){body{padding:8px;font-size:13px}header{margin-bottom:8px}h1{font-size:16px}header small,.bar,.checks small,.results small{font-size:12px}
.bar,.action{padding:8px 10px}.results{grid-template-columns:1fr 1fr}.grade{grid-column:1/-1;display:flex;align-items:center;justify-content:space-between;gap:5px}
.results strong,.checks strong{font-size:14px;margin-top:2px}.checks{grid-template-columns:repeat(2,1fr)}.checks>div:last-child{grid-column:1/-1}
.results>div,.checks>div{padding:7px 9px}.grade code{display:none}.metric{font-size:18px!important}nav{gap:6px 14px}}
@media print{body{padding:0;background:white;font-size:10pt}.table{overflow:visible}td,th{font-size:8pt;padding:3px;min-width:0}tr,.overview{break-inside:avoid}nav{display:none}h2{break-after:avoid}}
</style></head><body>
<header><h1><b>NemesIIS</b>　安全自查 / Local security check</h1><small>内部资料 / Internal use　·　CVE-2026-142748</small></header>
<section class="overview" id="result" aria-label="检查结果 / Results">
<div class="bar"><strong>$hostName</strong><time>$when UTC　·　$($Data.Days) 天 / days</time></div>
<div class="results">
<div class="grade"><small>综合等级 / Overall risk</small><strong>$(Format-Pair $s.等级 $en.Risk)</strong><code>退出码 / Exit $($Data.Decision.ExitCode)</code></div>
<div><small>补丁状态 / Patch status</small><strong>$(Format-Pair $s.补丁状态说明 $en.PatchDescription)</strong><code>$(ConvertTo-SafeText $s.补丁状态)</code></div>
<div><small>整机重启 / Server reboot</small><strong>$(Format-Pair $s.重启验证说明 $en.RestartDescription)</strong><code>$(ConvertTo-SafeText $s.重启验证)</code></div>
</div>
<div class="checks">
<div><small>IIS Web 服务 / Web service (W3SVC)</small><strong>$service</strong></div>
<div><small>IIS 组件 / IIS components</small><strong>$(Format-Pair $s.IIS组件 $en.IISComponents)</strong></div>
<div><small>W3C 日志 / W3C logging</small><strong>$(Format-Pair $s.W3C日志配置 $en.W3CLogging)</strong></div>
<div><small>需复核线索 / Findings</small><strong class="metric">$total</strong></div>
<div><small>采集缺口 / Coverage gaps</small><strong class="metric">$($Data.Gaps.Count)</strong></div>
</div>
<div class="action"><b>处置建议 / Next steps</b>$(Format-Pair $s.建议 $en.Advice)</div>
</section>
<nav><a href="#signals">线索 / Findings</a><a href="#gaps">缺口 / Gaps</a><a href="#host">主机 / Host</a><a href="#patch">补丁 / Updates</a><a href="#logs">日志 / Logs</a><a href="#sites">站点 / Sites</a><a href="#guide">说明 / Guide</a></nav>
"@)

    [void]$h.Append('<section id="signals"><h2>检查结果 / Check results</h2><dl>')
    $checks=[ordered]@{
        '可疑请求'='Suspicious requests';'入侵关联线索'='Correlated compromise indicators'
        '异常进程'='Unusual processes';'可疑WebShell'='Suspected web shells'
        '可疑文件'='Suspicious files';'持久化等线索'='Persistence and other indicators'
        '日志覆盖'='Log coverage';'普通清单条数'='Inventory entries'
    }
    foreach ($field in $checks.Keys) {
        $label=Format-Pair $field $checks[$field]
        $value=Format-ReportValue $s.$field
        [void]$h.Append("<div><dt>$label</dt><dd>$value</dd></div>")
    }
    [void]$h.Append('</dl>')
    $items=@($Data.Findings | Where-Object Kind -ne Inventory | Sort-Object @{Expression={$_.Kind -ne 'Incident'}}, Utc)
    $inventory=@($Data.Findings | Where-Object Kind -eq Inventory)
    $cols=[ordered]@{Kind='分类|Category';Rule='依据|Reason';Utc='时间|Time (UTC)';Evidence='证据位置|Evidence';Details='补充信息|Details'}
    Add-Table $h '需复核的线索 / Findings' $items $cols @{Kind='Kind'}
    if ($Data.Counts.Inventory) {
        [void]$h.Append("<details><summary>普通清单 / Inventory　$($inventory.Count) / $($Data.Counts.Inventory) · 不计入风险 / Excluded from risk rating</summary>")
        Add-Table $h '文件、进程与配置变更记录 / File, process and configuration records' $inventory $cols @{Kind='Kind'}
        [void]$h.Append('</details>')
    }
    [void]$h.Append('</section><section id="gaps">')
    if ($Data.Gaps.Count) {
        Add-Table $h '采集缺口 / Coverage gaps' $Data.GapGuide ([ordered]@{Area='检查项|Check';Reason='缺口原因|Reason';Count='次数|Count';NextStepZh='建议如何补证|How to verify'}) @{Area='Area'}
    } else { [void]$h.Append('<h2>采集缺口 / Coverage gaps</h2><p class="empty">本次检查未记录采集缺口。<span lang="en">No coverage gaps were recorded during this check.</span></p>') }
    [void]$h.Append('</section><section id="host"><h2>主机与服务 / Host and services</h2><dl>')
    $fields=[ordered]@{
        主机='主机|Host'; 操作系统='操作系统|Operating system'; IIS='IIS 版本|IIS version'; Web服务安装='Web 服务安装|Web service installation'
        IIS识别依据='IIS 识别依据|IIS detection evidence'; ASPNET='ASP.NET 配置|ASP.NET configuration'
        Net35说明='.NET Framework 3.5|Installation'; Net4='.NET Framework 4.x|Version'
        整机启动UTC='上次开机时间|Last boot (UTC)'; 待重启标志='系统重启标志|System reboot flags'; 待重启标志说明='标志说明|Flag details'
        DLL版本='磁盘版本|On-disk version'; 加载版本='加载版本|Loaded version'; 适用KB='适用更新|Applicable KBs'
        检出KB='检出更新|Detected KBs'; 未检出KB='未检出更新|KBs not found'; 工具版本='工具版本|Tool version'; 清单省略条数='省略的清单条数|Omitted inventory entries'
    }
    foreach ($field in $fields.Keys) {
        $zh,$english=$fields[$field] -split '\|',2
        $label=Format-Pair $zh $english
        $value=Format-Pair $s.$field $en.($SummaryNames[$field])
        [void]$h.Append("<div><dt>$label</dt><dd>$value</dd></div>")
    }
    [void]$h.Append('</dl></section><section id="patch">')
    Add-Table $h '更新与重启依据 / Update and reboot evidence' $Data.Updates ([ordered]@{
        KB='更新编号|KB';Found='有记录|Found';QFE='本机补丁清单|QFE inventory';QfeDate='安装日期（本地）|QFE date (local)'
        StartedUtc='事件 43 开始|Start (UTC)';InstalledUtc='事件 19 成功|Success (UTC)'
        Precision='来源或精度|Source or precision';BootRelation='与本次启动的关系|Reboot evidence'
    }) @{Precision='Precision';BootRelation='BootRelation'}
    [void]$h.Append('<div class="note"><p>系统标志 CBS 和 WU 也可能由其他更新触发，仅供参考。仅有本地安装日期时，同日重启的先后顺序无法确认。<span lang="en">CBS and WU are system-wide flags and may relate to other updates. A local installation date alone cannot establish the order of events on the same day.</span></p><p>更新成功事件可能在启动时补记。若事件 19 晚于开机，需核对同一更新的安装开始事件 43。<span lang="en">Windows may log installation success during startup. If event 19 follows boot, check the matching installation start event 43.</span></p></div>')
    Add-Table $h '磁盘文件 / System.Web.dll on disk' $Data.Disk ([ordered]@{Path='文件|File';CLR='运行时|CLR';Bits='位数|Architecture';Version='版本|Version';Minimum='修复基线|Minimum fixed version';State='核对结果|Result'}) @{State='State'}
    [void]$h.Append('<p class="note">.NET Framework 3.5 使用 CLR 2，4.x 使用 CLR 4。仅凭 IIS 应用池的 v4.0 或目录名 v4.0.30319 无法确定具体的 4.x 版本。<span lang="en">.NET Framework 3.5 uses CLR 2 and 4.x uses CLR 4. Neither the IIS pool setting v4.0 nor the v4.0.30319 folder identifies the exact 4.x release.</span></p>')
    Add-Table $h '运行中的工作进程 / Active IIS workers' $Data.Workers ([ordered]@{WorkerPID='进程号|PID';StartedUtc='启动时间|Start (UTC)';Module='模块|Module';PathVersion='磁盘路径版本|File version';LoadVersion='加载时版本|Loaded version';Sysmon7='记录号|Sysmon 7 record';State='核对结果|Result'}) @{State='State'}
    [void]$h.Append('<p class="note">以进程启动后同一 PID 和模块路径的 Sysmon 事件 7 核对加载版本。缺少加载记录时，仅凭磁盘版本无法确认运行中的版本。<span lang="en">The loaded version comes from Sysmon event 7 for the same PID and module path after process startup. Without these records, the disk version alone cannot confirm the running version.</span></p></section><section id="logs">')
    Add-Table $h '日志回溯 / Request logs' $Data.Logs ([ordered]@{Type='类型|Source';Directory='目录|Folder';Files='文件数|Files';Lines='窗口内行数|Rows in scope';Malformed='解析异常|Malformed';DaysSeen='有记录天数|Days seen';FirstUtc='最早记录|First (UTC)';LastUtc='最晚记录|Last (UTC)'}) @{Type='Area'}
    Add-Table $h '审计通道 / Audit channels' $Data.Channels ([ordered]@{Name='检查项|Channel';OldestUtc='通道最早记录|Oldest record (UTC)';Count='检查事件|Events checked';State='读取情况|Read status'}) @{Name='Area'}
    [void]$h.Append('</section><section id="sites">')
    Add-Table $h '站点 / Sites' $Data.Sites ([ordered]@{Id='编号|ID';Name='名称|Name';Apps='应用数|Applications';LogFormat='日志配置|Logging'})
    Add-Table $h 'IIS 全局模块 / IIS global modules' $Data.Modules ([ordered]@{Name='名称|Name';Path='路径|Path';EmbeddedSigner='嵌入证书主体|Embedded certificate subject'})
    [void]$h.Append(@'
</section><section id="guide"><h2>判读说明 / Interpretation guide</h2>
<div class="note">
<p>综合等级考虑组件、采集缺口和入侵线索。PATCHED 表示补丁证据达标，不能排除历史入侵。请求命中或单项异常需要结合变更记录、终端和防火墙日志复核。<span lang="en">The overall rating considers component versions, coverage gaps and indicators of compromise. PATCHED confirms patch evidence only. Review request matches and individual findings against change records, endpoint telemetry and firewall logs.</span></p>
<p>W3SVC 是 IIS 万维网发布服务。W3C 是日志格式，关闭日志不影响 IIS 安装状态。未安装 W3SVC 时，仍需核对使用 ASP.NET 运行时编译的其他应用。<span lang="en">W3SVC is the IIS web service. W3C is a logging format. Disabling logging does not uninstall IIS. Even without W3SVC, check other applications that use ASP.NET runtime compilation.</span></p>
<p>普通清单只供核对。嵌入证书主体不能证明签名有效，本工具不验证目录签名。除标明的本地安装日期外，时间均为 UTC。破折号表示未记录或不适用。<span lang="en">Inventory entries are informational. The embedded certificate subject does not establish signature validity. Catalog signatures are not verified. Times are in UTC except where a local installation date is indicated. A dash indicates missing or inapplicable data.</span></p>
<p>仅供内部使用。报告包含主机名和路径，请限制访问。报告不导出 MachineKey 值、命令行、原始请求或查询参数。<span lang="en">Internal use only. Restrict access to hostnames and paths. The report omits MachineKey values, command lines, raw requests and query parameters.</span></p>
</div></section></body></html>
'@)
    $h.ToString()
}


function Write-ReportFiles($Data, [string]$Directory) {
    Add-ReportLanguages $Data
    $name = 'NemesIIS-{0}-{1}-{2}' -f ($Data.Host -replace '[^a-zA-Z0-9_.-]','_'),[datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ'),[guid]::NewGuid().ToString('N').Substring(0,8)
    # Keep each run together under the script directory or the selected parent.
    # 每次自查独立建目录，方便按次打包和清理。默认父目录与调用者的工作目录无关。
    if (!$Directory) { $Directory=$PSScriptRoot }
    $folder=Resolve-LocalPath ([IO.Path]::Combine($Directory,$name)) -AllowMissing
    [void][IO.Directory]::CreateDirectory($folder)
    $folder=Resolve-LocalPath $folder
    $reports=[ordered]@{
        'result.json'=($Data | ConvertTo-Json -Depth 10)
        'summary.csv'=(ConvertTo-SafeCsv $Data.Summary $Data.SummaryEn)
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

    Write-Host "[1/3] Checking the host, updates and reboot history / 正在核对本机环境、补丁和整机重启记录"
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

    Write-Host "[2/3] Checking IIS workers and audit events over the last $Days day(s) / 正在检查 IIS 工作进程和近 $Days 天的审计事件"
    $sysmon='Microsoft-Windows-Sysmon/Operational'
    Invoke-Collection Sysmon1 { Get-AuditChannel Sysmon1 $sysmon @(1) }
    Invoke-Collection Sysmon7 { Get-AuditChannel Sysmon7 $sysmon @(7) }
    Invoke-Collection Worker { Get-LiveProcesses }
    Invoke-Collection Sysmon7 { Find-Correlations }
    Invoke-Collection Account { Get-AuditChannel Account Security @(4720,4728,4732,4756,4698,4702,1102) }
    Invoke-Collection Security4688 { Get-AuditChannel Security4688 Security @(4688) }
    Invoke-Collection Defender { Get-AuditChannel Defender 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117) }
    Invoke-Collection Tasks { Get-OtherEvidence }
    Write-Host "[3/3] Checking request logs, site folders and recent file changes / 正在检查请求日志、网站目录和近期文件变更"
    Invoke-Collection IISLog { Get-LogEvidence }
    Invoke-Collection File { Get-FileScan }
    $r.FinishedUtc=[datetime]::UtcNow.ToString('o')
    $r.Decision=Get-Decision $r
    $r.Summary=New-Summary $r
    $folder=Write-ReportFiles $r $outputRoot
    Write-Host ("Host / 主机  {0}    Risk / 综合等级  {1} / {2}    Exit code / 退出码  {3}" -f $r.Host,$r.Decision.RiskEn,$r.Decision.Risk,$r.Decision.ExitCode)
    $iisText=if ($r.IIS -eq $r.SummaryEn.IISVersion) { $r.IIS } else { "$($r.IIS) / $($r.SummaryEn.IISVersion)" }
    $serviceText=if ($r.W3SVC -eq $r.SummaryEn.ServiceDescription) { Format-CheckLabel W3SVC $r.W3SVC } else { "$($r.W3SVC) / $($r.SummaryEn.ServiceDescription)" }
    Write-Host "IIS  $iisText    W3SVC  $serviceText    W3C  $($r.W3CLogging) / $($r.SummaryEn.W3CLogging)"
    Write-Host "Patch status / 补丁状态  $(Format-CheckLabel PatchState $r.Decision.PatchState) / $($r.Decision.PatchStateEn)"
    Write-Host "Reboot / 整机重启  $(Format-CheckLabel Restart $r.Restart) / $($r.SummaryEn.RestartDescription)"
    Write-Host "Next steps  $($r.Decision.AdviceEn)"
    Write-Host "处置建议  $($r.Decision.Advice)"
    if ($r.GapGuide.Count) {
        Write-Host "Coverage gaps / 采集缺口  $($r.GapGuide.Count)  See the HTML report for follow-up steps. / 请查看 HTML 报告中的补证指引。"
    }
    Write-Host "Report folder / 报告目录  $folder"
    Write-Host 'report.html (Report / 查看报告)  summary.csv (Fleet summary / 集团汇总)  result.json (Evidence / 核查证据)'
    return $r.Decision.ExitCode
}

# Dot-sourcing exposes the pure checks to the offline regression suite without starting a scan.
# 通过点源方式加载函数供离线测试调用，不启动自查。
if ($MyInvocation.InvocationName -eq '.') { return }
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    [Console]::Error.WriteLine('Run this check on Windows in Windows PowerShell 5.1 or PowerShell 7. Use -Help for instructions. / 请在待检查的 Windows 主机上使用 Windows PowerShell 5.1 或 PowerShell 7。使用 -Help 查看说明。')
    exit 3
}
if ([Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess) {
    [Console]::Error.WriteLine('Use 64-bit PowerShell to avoid registry and system folder redirection. / 请使用 64 位 PowerShell，避免注册表和系统目录重定向。')
    exit 3
}
try { exit (Invoke-NemesIISCheck) }
catch {
    [Console]::Error.WriteLine(("Check failed. Verify write access or set -OutputDirectory to a writable local folder. The risk remains unresolved. / 自查未完成，不能据此关闭风险。请检查脚本目录的写入权限，或用 -OutputDirectory 指定可写的本机固定盘绝对路径。行 {0}，{1}" -f $_.InvocationInfo.ScriptLineNumber,$_.Exception.Message))
    exit 3
}
