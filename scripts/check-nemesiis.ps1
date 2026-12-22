#requires -Version 5.1

<#
.SYNOPSIS
  NemesIIS local security check / NemesIIS 本机安全自查（CVE-2026-142748 / CVE-2026-105519 / CVE-2026-145705）
.DESCRIPTION
  Before you start / 运行前
  Run as administrator in 64-bit Windows PowerShell 5.1 or PowerShell 7 on the Windows host under review.
  建议在待检查的 Windows 主机上，以管理员身份打开 64 位 Windows PowerShell 5.1 或 PowerShell 7。

  Offline by default / 默认离线自查
  Set -WsusUrl to query WSUS directly for missing updates. This sends the host name and client ID to WSUS.
  指定 -WsusUrl 后，直接向该 WSUS 查询缺失的更新。查询会向 WSUS 发送主机名及客户端标识。
  Alternatively select a local CSV with -OssCsv. Only applicable missing KBs and required prerequisites are requested
  from the specified OSS URLs. This mode does not contact or register with WSUS.
  也可使用 -OssCsv 指定本机清单。只从清单中的 OSS 地址下载本机适用的缺失补丁和必要前置包，不查询或登记 WSUS。
  Prefer verified HTTPS. Each package must pass size, SHA-256 and Microsoft signature checks.
  建议使用已验证的 HTTPS 内网源。每个包都须通过大小、SHA-256 和微软签名校验。
  The script does not install updates, change update sources or reboot the host.
  See the package results for manual installation steps, even if a download fails.
  脚本不安装补丁、不更改更新源、不重启主机。下载失败时也可在补丁包结果中查看手动安装步骤。
  The default review period is 30 days. Use absolute paths on local fixed drives. The script skips reparse points.
  默认回溯 30 天。请使用本机固定磁盘上的绝对路径。脚本会跳过重解析点。

  Read the results / 查看结果
  Each run creates a folder next to the script by default. The name includes the host, UTC time and a short ID.
  每次运行默认在脚本所在目录下新建独立子目录，命名格式为 NemesIIS-主机名-UTC 时间-短编号。
  Open report.html and read remediation first, then the independent intrusion check.
  打开 report.html 先确认漏洞修复，再核对入侵线索。两项分别显示通过、待确认或需处理。
  Use summary.csv for fleet reporting and result.json for evidence review. Restrict access to host and path details.
  使用 summary.csv 汇总各主机结果，使用 result.json 复核证据。报告含主机及路径信息，请限制访问。

  Interpretation / 如何判读
  Check Decision.Framework (CVE-2026-142748), Decision.IIS (CVE-2026-105519) and Decision.HttpSys (CVE-2026-145705).
  分别查看 Decision.Framework（.NET 漏洞）、Decision.IIS（Windows IIS 漏洞）和 Decision.HttpSys（HTTP.sys 漏洞）。原 PatchState、Updates 和 Restart 字段仍指 .NET。
  Read Decision.RemediationVerdict and Decision.IntrusionVerdict separately. IIS Express and Visual Studio require separate review.
  修复与入侵排查结论各有 State、Zh、En 三个字段。IIS Express 与 Visual Studio 请另行核查。
  NOT_APPLICABLE indicates verified component absence or a Windows release outside the affected HTTP.sys product list.
  NOT_APPLICABLE 表示确认未安装对应组件或此 Windows 版本未列入 HTTP.sys 受影响范围。
  NOT_REQUIRED identifies a verified IIS hotpatch that takes effect without a reboot.
  NOT_REQUIRED 仅指已核实的免重启 IIS 热补丁。
  Decision.Plan.KBs lists applicable updates. CoveredKBs lists actual installed packages. MissingKBs lists missing baseline updates. Check prerequisites and applicability before installation.
  Decision.Plan.KBs 列出本机适用的更新，CoveredKBs 列出检出的安装包，MissingKBs 列出缺失的基线更新，安装前请核实前置条件与适用性。
  MissingCount is null when the count is unverified. Check UnverifiedKBs and coverage gaps before closing the case.
  MissingCount 为 null 表示缺失数量待核实。请查看 UnverifiedKBs 和采集缺口后再判断是否完成整改。
  The check distinguishes IIS components, the World Wide Web Publishing Service (W3SVC) and W3C logging.
  脚本分别核对 IIS 组件、万维网发布服务（W3SVC）和 W3C 日志配置。
  Missing logs alone cannot establish that IIS is absent. A stopped service is still installed.
  仅凭缺失日志无法判定未安装 IIS。服务停止仍属于已安装。
  PATCHED means the patch checks passed. Review the overall risk separately for signs of compromise and coverage gaps.
  PATCHED 表示补丁检查通过。仍须查看综合等级，核对入侵线索和采集缺口。
  RuntimeState=UNKNOWN can coexist with PATCHED if no image load records are available.
  缺少加载记录时，已核实补丁与重启仍可显示 RuntimeState=UNKNOWN，请核对工作进程的加载证据。
  IncidentState distinguishes requests, host findings, correlated indicators and known malicious file hashes.
  入侵判定单列可疑请求、主机线索、关联行为与已知恶意哈希。请结合执行、处置和部署记录复核。
  CoverageState=LIMITED means that one or more checks have gaps. Review GapGuide before closing the case.
  CoverageState=LIMITED 表示部分检查有缺口。请按 GapGuide 逐项补证。
  Pass means IIS Web Server and W3SVC are absent, any applicable .NET updates and reboot evidence are verified and there are no findings to review.
  通过表示已确认未安装 IIS Web 服务器和 W3SVC，适用的 .NET 补丁与重启证据达标，未见需复核线索。
  If the current QFE registration has no usable date, matching events 43 and 19 for the same KB, update ID and revision before boot can verify the order.
  已确认当前安装但 QFE 日期缺失时，可用本次启动前同一 KB、更新标识和修订号的配对事件 43 和 19 核实安装顺序。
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
  Use the two verdicts above for sign-off. 请按上述两项结论分别验收，退出码保留供旧版汇总使用。
  0 Pass（通过）/ Patched（已修复）   1 High（高危）   2 Review（补丁或入侵线索待核实）   3 Failed（运行失败）
  4 Elevated（较高）   5 Critical（紧急）   6 Warning（警告）
.PARAMETER CompareReport
  与本机之前生成的 result.json 比较。仅供复验，不改变检测结论。
  Absolute path to an earlier local result.json. Comparison never changes the assessment.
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
.PARAMETER HuntLogs
  Optional local WAF and proxy files or folders for this host. Supply up to 16 paths.
  可选，仅选择本机的 WAF 或代理日志文件或目录，最多 16 个路径。支持 UTF-8 W3C、CSV、JSON、JSONL 和单流 GZ。
  Use one record per line and UTC timestamps. Review blocked requests separately from host evidence.
  每行一条记录，建议使用 UTC 时间。按来源、站点和响应结果核对时间线。拦截记录不能证明利用成功。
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
.PARAMETER LocalPackagePath
  Verify a CAB, MSU, EXE or directory on a fixed drive using an absolute path. Offline mode cannot be combined with OSS or WSUS.
  Only files for this machine's missing updates and prerequisites are copied to Packages beside the script after size, digest,
  Microsoft signature and container checks. Other packages are checked only. Scans up to 128 packages and 4096 entries without recursion.
  指定本机固定盘上的 CAB、MSU、EXE 或目录绝对路径。此模式不能与 OSS、WSUS 同时使用。
  离线核对大小、摘要、微软签名和文件格式，仅将本机缺失的适用更新及前置包复制到脚本同级 Packages，其余只校验。
  仅检查所选目录第一层，每批最多 128 个包和 4096 个目录项。
.PARAMETER OssCsv
  Select a trusted UTF-8 CSV file on a local fixed drive. Do not combine OSS and WSUS options.
  The default header is KB,Arch,URL,URL2. A row without a backup URL looks like
  KB5137299,x64,https://patches.example.test/updates/kb5137299.cab,
  For platform-specific URLs use KB,Arch,URL,URL2,Build,Product with rows like KB5137299,x64,http://10.0.0.12/net.msu,,26300,Client.
  URL1 is an alias for URL. Existing KB,URL and KB,URL,URL2 files still work.
  Leave URL2 blank or point it to another copy of the same CAB, MSU or EXE. The client retries the second URL only for access
  or transfer failures. It stops on cancellation, local errors, failed certificate checks or package verification failures.
  Arch (or Architecture) can appear in any position. Use it to distinguish packages with the same KB for different architectures.
  Supported labels are x64/AMD64/x86_64, x86/i386/i686 and arm64/aarch64, ignoring case. Leave Arch blank for a shared URL.
  The downloader supports x64 only. Exact Build and Product come first, then rows with both fields blank.
  Within each group an x64 URL takes priority over a blank Arch. Always include the Arch cell if named in the header.
  Use ASCII letters, digits, periods, underscores and hyphens within each path segment. Protect files with signed URLs.
  HTTP exposes paths, query parameters and file contents. Use verified HTTPS for signed URLs.
  The built-in catalog determines eligible packages, expected file sizes and hashes. Verified files go in Packages beside the script.
  指定本机固定磁盘上的可信 UTF-8 CSV 文件。请勿与 WSUS 选项同时使用。
  默认表头为 KB,Arch,URL,URL2。以下示例行留空了备用地址。
  KB5137299,x64,https://patches.example.test/updates/kb5137299.cab,
  区分系统时用表头 KB,Arch,URL,URL2,Build,Product，示例行 KB5137299,x64,http://10.0.0.12/net.msu,,26300,Client。服务器填写 Server。
  URL 也可写作 URL1。兼容原有 KB,URL 和 KB,URL,URL2 表头。备用地址可留空，或指向同一个 CAB、MSU 或 EXE 的副本。
  仅在主地址访问失败或传输中断时尝试备用地址。取消、本地错误、证书或补丁核验失败均停止下载。
  同一 KB 有不同架构的补丁时，用 Arch（或 Architecture）列区分。该列可放在任意位置。
  可填 x64/AMD64/x86_64、x86/i386/i686、arm64/aarch64，不区分大小写。表头有 Arch 时每行须保留该单元格，留空表示通用地址。
  仅支持 x64 下载。优先匹配指定的 Build 和 Product，再匹配两者均为空的行。各组中优先使用 x64 地址，其次为通用地址。
  路径各段限用英文字母、数字、点、下划线和连字符。请妥善保管含签名地址的清单。
  HTTP 明文传输路径、查询参数和文件，签名地址建议使用验证证书的 HTTPS。
  适用补丁、预期大小和摘要均由内置目录确定。通过校验的补丁保存在脚本同级的 Packages 目录。
.PARAMETER WsusUrl
  Intranet origin, e.g. https://wsus.corp.example:8531. Verified files go in Packages next to this script.
  A catalog EXE requires its exact pinned identity. A pinned full CAB takes priority. Download a standalone MSU if only an MSU is offered or the CAB returns HTTP 404 or 410.
  内网地址，例如 https://wsus.corp.example:8531。验证通过的文件存入脚本同级的 Packages 子目录。
  EXE 必须匹配内置目录的完整文件标识。优先下载已固定摘要的完整 CAB。仅有独立 MSU 或 CAB 文件返回 HTTP 404、410 时，才下载可核验的独立 MSU。
  Explicit http:// uses 8530 unless a port is given. It exposes host identity, session data and packages in transit.
  显式填写 http:// 时默认使用 8530 端口。主机标识、会话及补丁均以明文传输，可能被截取或篡改。
.PARAMETER AllowWsusRegistration
  Only with -WsusUrl. Permit RegisterComputer if WSUS requires it, even with -WsusQueryOnly.
  A stale session can be renewed once. A successful registration is never repeated during this run.
  The server may retain the local DNS name, OS, Windows Update Agent version, computer model and BIOS details.
  This does not change Windows Update policy, join a group or report update status. Prefer verified HTTPS.
  仅与 -WsusUrl 配合。允许在 WSUS 要求时注册本机，-WsusQueryOnly 下也可能登记。
  会话失效时最多重新握手一次，本次运行中已成功的登记不会重复发送。
  服务端可能保留本机 DNS 名、操作系统、更新代理版本、设备型号和 BIOS 信息。
  不修改 Windows 更新策略、不申请加入计算机组、不上报补丁状态。建议使用已验证的 HTTPS。
.PARAMETER AllowWsusCab
  Compatibility switch. Full CAB packages already take priority. This does not authorize installation.
  兼容旧命令。默认已优先下载完整 CAB，此开关不会授权安装。
.PARAMETER WsusQueryOnly
  With -WsusUrl, query metadata and package locations for the missing updates without downloading files.
  与 -WsusUrl 配合，仅实时查询缺失更新的元数据及文件位置，不下载补丁。
.PARAMETER SkipWsusCertificateCheck
  HTTPS only. Skip server identity verification for this WSUS during this run. An impostor may intercept the session.
  仅限 HTTPS。本次运行期间跳过指定 WSUS 的证书验证，无法核实服务器身份，可能遭遇冒充或拦截。
.PARAMETER AllowWsusHttpContent
  HTTPS only. Also accept packages advertised on this same host over HTTP port 8530. Cleartext can be altered.
  仅限 HTTPS 源。额外允许同主机 HTTP 8530 端口提供的更新文件。明文内容可能被篡改，查询仍使用 HTTPS。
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
.EXAMPLE
  .\check-nemesiis.ps1 -LocalPackagePath D:\OfflineUpdates
  Verify local packages, import needed updates only and review manual commands. No installation or reboot.
  离线验包，导入本机所需补丁并提供手动安装命令。程序不安装、不重启。
.EXAMPLE
  .\check-nemesiis.ps1 -OssCsv .\oss-packages.csv
  Download locally required packages using the listed KB URLs. Review verified files before manual installation.
  根据清单中的 KB 下载地址获取本机缺失的适用补丁，核验后手动安装。
.EXAMPLE
  .\check-nemesiis.ps1 -WsusUrl https://wsus.corp.example:8531 -WsusQueryOnly -AllowWsusRegistration
  Query package availability and allow this computer to register once if the trusted WSUS requires it.
  查询补丁可用性。仅在受信任的 WSUS 要求时，授权本机登记一次。
.NOTES
  The baseline uses the FixedBuild for each product in the Microsoft CVRF snapshot dated 16 December 2026.
  基线采用微软 2026 年 12 月 16 日 CVRF 快照中各产品对应的 FixedBuild。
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
[CmdletBinding(DefaultParameterSetName='Wsus')]
param(
    [ValidateRange(1,365)][int]$Days = 30,
    [string]$OutputDirectory,
    [string]$CompareReport,
    [string[]]$WebRoot = @(),
    [string[]]$LogPath = @(),
    [string[]]$HuntLogs = @(),
    [ValidateRange(1,8192)][int]$MaxLogMB = 256,
    [ValidateRange(100,1000000)][int]$MaxFiles = 50000,
    [ValidateRange(100,500000)][int]$MaxEvents = 20000,
    [ValidateRange(10,5000)][int]$MaxFindings = 300,
    [ValidateRange(30,3600)][int]$TimeLimitSeconds = 300,
    [Parameter(ParameterSetName='Oss',Mandatory=$true)][string]$OssCsv,
    [Parameter(ParameterSetName='Local',Mandatory=$true)][ValidateNotNullOrEmpty()][string]$LocalPackagePath,
    [Parameter(ParameterSetName='Wsus')][string]$WsusUrl,
    [Parameter(ParameterSetName='Wsus')][switch]$WsusQueryOnly,
    [Parameter(ParameterSetName='Wsus')][switch]$AllowWsusCab,
    [Parameter(ParameterSetName='Wsus')][switch]$AllowWsusRegistration,
    [Parameter(ParameterSetName='Wsus')][switch]$SkipWsusCertificateCheck,
    [Parameter(ParameterSetName='Wsus')][switch]$AllowWsusHttpContent,
    [switch]$Help
)

if ($Help) {
    Get-Help -Name $PSCommandPath -Detailed
    return
}

# Keep the original codes for automation. 中文释义仅用于展示，自动化仍可读取原始代码。
$NemesLabelsZh = [ordered]@{
    InstallOutcome = @{
        FAILED='安装失败，未检出当前安装登记'
        FAILED_REVIEW='安装失败，后续安装结果待确认'
        RECOVERED='此前安装失败，后续安装已成功'
        ROLLED_BACK='补丁已卸载或回滚'
    }
    ServicingState = @{
        INSTALLED='组件维护确认安装成功'
        REMOVED='组件维护记录显示已卸载'
        FAILED='组件维护报告安装失败'
        OTHER='组件维护操作，未确认安装成功'
    }
    Download = [ordered]@{
        QUERY_ONLY='已实时查询 WSUS，未下载文件'
        OFFLINE='离线自查，未配置下载'
        CONFIG_ERROR='请检查 WSUS 地址、传输选项或本地补丁目录'
        NOT_NEEDED='无需下载补丁包'
        READY='所需补丁包均已核验'
        INCOMPLETE='部分补丁包未就绪，请按明细复核'
        REVIEW='适用性或安装证据不足，未下载'
        WSUS_ERROR='WSUS 查询失败，请核对内网地址、证书和服务权限'
    }
    DownloadItem = [ordered]@{
        QUERY_ONLY='已返回匹配地址，尚未下载或校验文件'
        ACCESS_DENIED='WSUS 文件访问被拒绝。请核对 Content 目录权限及 SSL 要求。'
        NO_LOCATION='WSUS 未返回匹配的 CAB、MSU 或 EXE 地址。请核对客户端组、审批和文件同步。'
        VERIFIED='已下载，摘要和微软签名均通过'
        CACHED='缓存包已重新核验'
        INSTALLED='当前安装记录已覆盖，无需下载'
        PENDING='组件维护待完成，请复核重启状态'
        REVIEW='安装或适用证据待核实，已跳过'
        MISSING='WSUS 返回的文件地址不可用，请核对该文件的缓存和访问路径'
        BLOCKED='前置包未就绪，已跳过'
        CANCELLED='下载已取消'
        HASH_ERROR='大小或 SHA-256 校验失败，未采用'
        SIGNATURE_ERROR='未能验证微软签名，未采用'
        FAILED='下载或本地文件操作失败'
        WSUS_ERROR='查询失败，未下载'
        HTTP_CONTENT_DISABLED='WSUS 提供同主机 HTTP 8530 文件，默认已阻止。接受明文风险后可显式允许'
        SOURCE_REJECTED='下载地址被拒绝，请核对文件类型、协议、主机和端口'
        UNSUPPORTED='内置基线中没有可核验的适用包'
    }
    DefenderService = [ordered]@{
        ABSENT='未安装 WinDefend 服务'; STOPPED='服务未运行或已禁用'; RUNNING='服务运行中'; UNKNOWN='服务状态未知'
    }
    DefenderLive = [ordered]@{
        SKIPPED='已跳过注册表读取'; READ='已读取注册表可见项'; UNAVAILABLE='配置不可读或受策略限制'
    }
    ComponentState = @{
        NOT_APPLICABLE='不适用'
        FIXED='适用文件均达标'
        OLD='存在旧版组件'
        UNKNOWN='磁盘版本待核实'
    }
    RuntimeState = @{
        NOT_APPLICABLE='不适用'
        FIXED='加载版本达标'
        OLD='已加载旧版组件'
        UNKNOWN='加载版本待核实'
        NO_WORKER='无运行中的工作进程'
    }
    IncidentState = @{
        BLOCKED='仅见明确拦截的请求'
        CORRELATED='高度疑似入侵，需应急复核'
        MALICIOUS_FILE='命中已知恶意文件哈希'
        REVIEW='主机线索待复核'
        ATTEMPT='仅见可疑请求'
        INCOMPLETE='审计证据不足'
        NO_INDICATORS='范围内未发现入侵线索'
    }
    CoverageState = @{
        LIMITED='部分检查有缺口'
        COMPLETE='未见明显采集缺口'
    }
    CurrentState = @{
        INSTALLED='当前已安装'
        UNKNOWN='安装状态待核实'
        CONFLICT='更新证据冲突'
    }
    PatchState = @{
        NOT_APPLICABLE='不适用'
        PATCHED='补丁与整机重启已核实'; VULNERABLE_UNPATCHED='组件版本低于修复基线'
        PATCHED_PENDING_RESTART='已检出补丁，待整机重启'; UNKNOWN='补丁状态待核实'
        PATCHED_STALE_WORKER='磁盘已达标，工作进程加载了旧版本'
    }
    Restart = @{ NOT_APPLICABLE='不适用'; NOT_REQUIRED='热补丁无需整机重启'; VERIFIED='已确认补丁后整机重启'; PENDING='适用更新安装后尚未整机重启'; UNKNOWN='无法确认重启顺序' }
    BootRelation = @{
        BEFORE_BOOT='安装早于本次启动'; AFTER_BOOT='安装晚于本次启动'
        SAME_DAY='仅有同日安装日期，先后顺序未知'; UNPAIRED='启动后记录成功，缺少匹配的安装开始时间'
        ACROSS_BOOT='安装跨越本次启动，需核实完成时间'; CONFLICT='安装记录或时间顺序存在冲突'
        DATE_AFTER_BOOT='仅有启动日之后的安装日期，缺少开始时间'
        REGISTRATION_UNDATED='当前安装日期未核实，无法关联历史成功事件'
        BUNDLE_ONLY='只有总包事件，无法确定子包安装顺序'
        START_ONLY='仅有安装开始记录，缺少本轮成功证据'
        TIME_UNKNOWN='启动或安装时间缺失或无效'
    }
    Pending = @{ CBS='组件维护服务要求重启'; WU='Windows 更新要求重启' }
    State = @{ NOT_APPLICABLE='不适用'; FIXED='版本达到修复基线'; OLD='版本低于修复基线'; UNKNOWN='版本未核实' }
    Precision = @{ Servicing='组件维护安装成功事件 2'; CBS='已安装 CBS 包时间与 QFE 日期一致'; Event19='更新成功事件 19'; Day='仅精确到本地日期'; Unknown='安装时间未知' }
    W3SVC = @{
        Running='运行中'; Stopped='已停止'; Paused='已暂停'; StartPending='正在启动'
        StopPending='正在停止'; PausePending='正在暂停'; ContinuePending='正在恢复'
    }
    Boolean = @{ True='是'; False='否' }
    Kind = @{
        MaliciousFile='已知恶意文件哈希命中'
        Request='可疑请求'; Process='异常子进程'; WebShell='可疑网站脚本'; File='可疑落地文件'
        Persistence='持久化线索'; Account='账户或组变更'; Defender='防病毒告警或排除项'
        Incident='关联入侵线索，需应急复核'; Inventory='清单记录，供核对'
    }
    Area = @{
        Hunt='多来源日志'
        HttpSysScope='HTTP.sys 响应证据'
        TraceScope='时序关联范围'
        AuthScope='授权上下文'
        Security5156='安全日志中命中目标 IP 的连接'
        Sysmon22='Sysmon DNS 查询'
        Sysmon3='Sysmon 网络连接'
        WAS='应用程序池故障'
        IISFault='应用错误与 Windows 错误报告'
        NetworkScope='历史网络与 DNS 事件'
        CrashScope='IIS 进程故障与 WAS 事件'
        ASPNET1309='ASP.NET 应用程序事件'
        Boot='系统启动事件'
        Host='系统与权限'; Update='补丁与重启'; DLL='磁盘组件版本'; Worker='IIS 工作进程'
        IIS='IIS 安装与站点配置'; Modules='全局模块'; IISLog='IIS 访问日志'; HTTPERR='HTTP 错误日志'
        Sysmon1='进程创建事件'; Sysmon7='模块加载事件'; Security4688='安全日志中的进程创建事件'
        Account='账户、组和任务审计'; Security='安全日志'; Defender='防病毒记录及策略'; Tasks='计划任务'
        Web='网站目录'; Temp='临时目录'; ProgramData='程序数据目录'; Public='公共用户目录'
        File='文件检查'; Limit='采集上限'; HashScope='文件哈希范围'; QueryScope='请求字段范围'
        DefenderScope='Defender 历史记录范围'
    }
    Signal = @{
        CustomIOC='自定义情报命中'
        AuthAnomalyIIS='IIS 匿名访问线索'
        Connection='工作进程外联命中'
        Drop='可疑文件线索'
        NetworkOther='其他进程网络指标'
        NetworkIOC='IIS 工作进程网络指标'
        DefenderOther='其他相关防护记录'
        DefenderPayload='关联载荷告警'
        DefenderIIS='IIS 漏洞防护记录'
        DefenderFramework='ASP.NET 漏洞防护记录'
        Crash='IIS 故障记录'
        Exclusion='敏感排除项'
        Task='可疑计划任务'
        CompileLead='短时间编译与子进程线索'
        CompileChain='编译、加载及异常子进程关联'
        Child='异常工作进程子进程'
        WeakIIS='孤立 IIS 路径特征'
        WeakFramework='孤立编译路径特征'
        Compiled='异常编译元数据'
        RequestBoth='同时命中两项请求规则'
        RequestIIS='IIS 路径异常请求'
        RequestFramework='运行时编译相关请求'
    }
    Details = @{
        IocSource='情报来源'
        Occurrences='记录数'
        AuthUnavailable='授权信息不足'
        KeyExposure='配置访问线索，未证实密钥泄露'
        AuthAnomaly='访问敏感资源的匿名请求，需核实授权'
        ChildPID='子进程 PID'
        WorkerGuid='工作进程 GUID'
        SiteId='IIS 站点编号'
        ChainDurationMs='编译关联时长（毫秒）'
        WorkerPID='工作进程 PID'
        CVE='漏洞编号'
        Signal='证据类型'
        EventId='事件编号'
        Indicator='命中指标'
        ThreatFamily='威胁家族'
        CompilerRecords='编译记录号'
        ImageRecord='加载记录号'
        ChildRecord='子进程记录号'
        WindowStartUtc='关联开始时间'
        SignalLine='可疑调用行号'
        Status='HTTP 状态码'; SubStatus='HTTP 子状态码'; Source='日志来源'; Area='检查范围'; Size='字节数'; CreatedUtc='创建时间'
        WrittenUtc='修改时间'; SHA256='文件哈希'; EmbeddedSigner='嵌入证书主体'
        Paths='排除路径数'; Processes='排除进程数'; Extensions='排除扩展名数'
    }
}

# Translate only known messages. Never rewrite a site name, host, path or certificate subject.
# 仅翻译工具生成的文案，站点名、主机名、路径和证书主体保留原文。
$NemesEnglish = @{
    '安装失败，未检出当前安装登记' = 'Installation failed. No current registration found.'
    '安装失败，后续安装结果待确认' = 'Installation failed. Verify the outcome of any subsequent attempt.'
    '此前安装失败，后续安装已成功' = 'Installation succeeded after an earlier failure.'
    '补丁已卸载或回滚' = 'Update removed or rolled back'
    '组件维护确认安装成功' = 'Servicing confirmed installation'
    '组件维护记录显示已卸载' = 'Servicing recorded removal'
    '组件维护报告安装失败' = 'Servicing reported installation failure'
    '组件维护操作，未确认安装成功' = 'Servicing operation. Installation success unconfirmed.'
    '安装失败，需重新安装' = 'Installation failed. Reinstall the update.'
    '安装失败。请先解决失败原因，按修复方案核对前置条件并重新安装适用补丁。' = 'Installation failed. Resolve the cause, check prerequisites in Remediation and reinstall the applicable update.'
    '安装失败。请核实后续是否安装成功，若仍未成功，请排除故障后重新安装适用补丁。' = 'Installation failed. Verify any later installation. If still unsuccessful, resolve the cause and reinstall the applicable update.'
    '已卸载或回滚。请核对替代更新，若仍缺少修复，请重新安装适用补丁。' = 'Update removed or rolled back. Check superseding updates and reinstall the applicable update if still needed.'
    '安装已开始，尚未确认完成' = 'Installation started. Completion unconfirmed.'
    '安装成功，重启顺序待确认' = 'Installation succeeded. Verify reboot order.'
    '安装记录或时间顺序存在冲突' = 'Conflicting installation records or timestamps'
    '子进程映像位于 ProgramData，文件名与已知活动相符，需核对签名与哈希' = 'The child image in ProgramData has a name used in a known campaign. Verify its signature and hash.'
    '同一 IIS 工作进程编译或加载动态程序集后 10 秒内启动可疑子进程，仅供关联复核' = 'The same IIS worker launched a suspicious child within 10 seconds of compilation or a dynamic assembly load. Corroboration required.'
    'IIS 工作进程崩溃记录，需对照请求时序' = 'IIS worker crash recorded. Compare with the request timeline.'
    'Windows 错误报告记录 IIS 工作进程故障，需对照请求时序' = 'Windows Error Reporting recorded an IIS worker fault. Check request timing.'
    '应用程序池反复故障后停用，需核实运维记录' = 'An application pool was disabled after repeated failures. Check maintenance records.'
    'IIS 工作进程异常退出，需对照请求时序' = 'An IIS worker terminated unexpectedly. Compare with the request timeline.'
    'IIS 工作进程与 WAS 通信异常，需对照请求时序' = 'An IIS worker had a fatal communication error with WAS. Compare with the request timeline.'
    'IIS 工作进程外联目标命中微软公开指标，需复核' = 'An IIS worker''s outbound destination matched a published Microsoft indicator. Review the connection.'
    'IIS 工作进程查询了微软通报的域名，不能证明已连接' = 'An IIS worker queried a domain listed by Microsoft. A DNS query alone does not prove a connection.'
    '其他或未知进程的目标命中微软公开指标，未关联 IIS' = 'A destination used by another or unknown process matched a Microsoft indicator. No IIS link was established.'
    '未见网络连接审计事件，无法确认覆盖' = 'No network connection events were recorded. Audit coverage is unverified.'
    '未见 DNS 查询审计事件，无法确认覆盖' = 'No DNS query events were recorded. Audit coverage is unverified.'
    '网络事件缺少方向或目标，部分记录无法核实' = 'Some network events lacked direction or destination fields.'
    'IIS 故障日志缺少必要字段，部分记录无法核实' = 'Some fault events lacked fields needed to identify IIS failures.'
    '任务创建或更新记录包含可疑操作，需核实' = 'A task creation or modification event contains a suspicious action. Investigate.'
    'IIS 进程故障与 WAS 事件' = 'IIS worker faults and WAS events'
    '历史网络与 DNS 事件' = 'Historical network and DNS events'
    '应用错误与 Windows 错误报告' = 'Application Error and Windows Error Reporting'
    '应用程序池故障' = 'Application pool failures'
    'Sysmon 网络连接' = 'Sysmon network connections'
    'Sysmon DNS 查询' = 'Sysmon DNS queries'
    '安全日志中命中目标 IP 的连接' = 'Connections to listed IPs in the Security log'
    '威胁家族' = 'Threat family'
    '命中指标' = 'Matched indicator'
    '事件编号' = 'Event ID'
    '同一请求包含两项漏洞相关特征，仅计一次，请复核' = 'One request matched both CVE patterns. Counted once. Review the original record.'
    '可疑请求缺少 W3C 用户、方法或状态字段，无法核实授权情况' = 'Suspicious requests lack W3C user, method or status data. Authorization could not be assessed.'
    '请求路径包含孤立引号或分隔符，仅汇总，不判为攻击' = 'Isolated quotes or separators in request paths. Inventory count only.'
    '请求包含单一会话或路径特征，仅汇总，不判为攻击' = 'Isolated session or path markers. Inventory count only.'
    '授权上下文' = 'Authorization context'
    '访问敏感资源的匿名请求，需核实授权' = 'Anonymous request for a sensitive resource. Verify authorization.'
    '配置访问线索，未证实密钥泄露' = 'Possible access to configuration. Key disclosure is unconfirmed.'
    '授权信息不足' = 'Insufficient authorization evidence'
    '记录数' = 'Records'
    '时序关联范围' = 'Timeline coverage'
    '单类证据超过 2048 条，计数保留，部分时序无法关联' = 'Over 2,048 events in a signal category. Totals are retained but some timeline matches may be missing.'
    '证据类型' = 'Signal type'
    '漏洞编号' = 'CVE identifier'
    '工作进程 PID' = 'Worker PID'
    '工作进程 GUID' = 'Worker GUID'
    'IIS 站点编号' = 'IIS site ID'
    '编译关联时长（毫秒）' = 'Compilation chain duration (ms)'
    '子进程 PID' = 'Child PID'
    'WSUS 未返回匹配的 CAB、MSU 或 EXE 地址。请核对客户端组、审批和文件同步。' = 'WSUS returned no matching CAB, MSU or EXE URL. Check client group, approvals and content sync.'
    'WSUS 文件访问被拒绝。请核对 Content 目录权限及 SSL 要求。' = 'WSUS file access denied. Check Content permissions and SSL requirements.'
    '多项主机证据相关。立即保全日志、进程与文件，核实入侵路径及密钥影响。' = 'Multiple host signals correlate. Preserve logs, processes and files now. Verify the entry point and potential key exposure.'
    '异常请求涉及配置资源。核实响应内容、授权及密钥影响，不能据此确认密钥泄露。' = 'An unusual request involved configuration data. Check the response and authorization. Key exposure is unconfirmed.'
    '核对受保护资源的授权和响应，对照 IIS 故障、工作进程及防护记录。时间相近不能证明绕过。' = 'Check protected resource access and responses against IIS faults, workers and endpoint alerts. Timing alone does not establish a bypass.'
    '对照站点请求、正常发布、编译及子进程记录，核实防护动作和执行结果。' = 'Compare site requests with deployments, compilation and child processes. Verify security actions and execution.'
    '仅发现可疑请求。请对照站点、WAF 和终端证据核实是否执行。' = 'Suspicious requests only. Check site, WAF and endpoint logs for evidence of execution.'
    '部分历史证据不可用，请从集中日志或终端平台补证。' = 'Some history is unavailable. Check central logs or endpoint telemetry.'
    '本次检查范围内未发现专项线索，不能排除历史利用。' = 'No CVE-specific indicators found in scope. Earlier exploitation cannot be ruled out.'
    '运行时编译相关请求' = 'Runtime compilation request'
    'IIS 路径异常请求' = 'Unusual IIS path'
    '同时命中两项请求规则' = 'Request matched both CVEs'
    '异常编译元数据' = 'Unusual compilation metadata'
    '孤立编译路径特征' = 'Isolated compilation path markers'
    '孤立 IIS 路径特征' = 'Isolated IIS markers'
    '异常工作进程子进程' = 'Suspicious worker child'
    '编译、加载及异常子进程关联' = 'Compiler, load and child process sequence'
    '短时间编译与子进程线索' = 'Short compilation and child process sequence'
    '可疑计划任务' = 'Suspicious scheduled task'
    '敏感排除项' = 'Sensitive exclusion'
    'IIS 故障记录' = 'IIS fault'
    'ASP.NET 漏洞防护记录' = 'ASP.NET exploit alert'
    'IIS 漏洞防护记录' = 'IIS exploit alert'
    '关联载荷告警' = 'Campaign payload alert'
    '其他相关防护记录' = 'Other relevant endpoint alert'
    'IIS 工作进程网络指标' = 'Worker network indicator'
    '其他进程网络指标' = 'Other process network indicator'
    '可疑文件线索' = 'Suspicious file evidence'
    '工作进程外联命中' = 'Worker connection match'
    'IIS 匿名访问线索' = 'Anonymous IIS access'
    '核对 Application Error、WER 和 WAS 的事件留存及应用池维护时间。' = 'Check Application Error, WER and WAS retention against pool maintenance windows.'
    '对照 Sysmon 网络和 DNS 日志、安全事件 5156 及终端外联记录。' = 'Review Sysmon network and DNS events, Security 5156 and endpoint telemetry.'
    '对照 W3C 方法、状态、用户字段和应用授权日志，不依据成功状态码推断绕过。' = 'Review W3C method, status, user and application authorization logs. A success code alone cannot establish bypass.'
    '缩短单次回溯时段，按时间窗口复查原始日志。' = 'Review shorter windows of the original records to recover the missing timeline.'
    '请核对 OSS 下载配置及本地补丁目录' = 'Check OSS download settings and the local package folder.'
    'OSS 拒绝访问，请核对对象读取权限' = 'OSS access denied. Check object read permissions.'
    'OSS 文件不存在，请核对对象路径及大小写' = 'OSS file missing. Check the case-sensitive object path.'
    '未找到匹配的 OSS 路径，请核对 CSV 中的 KB、系统版本和 x64 架构' = 'No matching OSS path. Check the KB, platform and x64 architecture in the CSV file.'
    '内置目录没有匹配的 OSS 补丁，请核对 KB、目标系统和安装包格式（CAB、MSU 或 EXE）' = 'No matching OSS package in the embedded catalog. Check the KB, target system and package format (CAB, MSU or EXE).'
    '离线自查，未配置下载' = 'Offline check. No download configuration.'
    '请检查 WSUS 地址、传输选项或本地补丁目录' = 'Check the WSUS address, transport options or local package folder.'
    '已实时查询 WSUS，未下载文件' = 'WSUS queried. No files downloaded.'
    '已返回匹配地址，尚未下载或校验文件' = 'Matching URL returned. File not downloaded or verified.'
    '无需下载补丁包' = 'No downloads needed.'
    '所需补丁包均已核验' = 'Required packages verified.'
    '部分补丁包未就绪，请按明细复核' = 'Some packages are unavailable. Review the details.'
    '适用性或安装证据不足，未下载' = 'Applicability or installation evidence is incomplete. No download.'
    'WSUS 查询失败，请核对内网地址、证书和服务权限' = 'WSUS query failed. Check the internal address, certificate and service permissions.'
    '已下载，摘要和微软签名均通过' = 'Downloaded. Hash and Microsoft signature verified.'
    '缓存包已重新核验' = 'Cached package reverified.'
    '当前安装记录已覆盖，无需下载' = 'Already covered by installed updates.'
    '组件维护待完成，请复核重启状态' = 'Servicing pending. Check reboot status.'
    '安装或适用证据待核实，已跳过' = 'Installation or applicability uncertain. Skipped.'
    'WSUS 返回的文件地址不可用，请核对该文件的缓存和访问路径' = 'The file URL advertised by WSUS was unavailable. Check the content cache and path.'
    '前置包未就绪，已跳过' = 'Prerequisite unavailable. Skipped.'
    '大小或 SHA-256 校验失败，未采用' = 'Size or SHA-256 mismatch. Rejected.'
    '下载已取消' = 'Download cancelled'
    '未能验证微软签名，未采用' = 'Microsoft signature could not be verified. Rejected.'
    '下载或本地文件操作失败' = 'Download or local file operation failed.'
    '查询失败，未下载' = 'Query failed. No download.'
    'WSUS 提供同主机 HTTP 8530 文件，默认已阻止。接受明文风险后可显式允许' = 'Same-host HTTP files on port 8530 are blocked by default. Allow only if you accept the cleartext risk.'
    '下载地址被拒绝，请核对文件类型、协议、主机和端口' = 'Download URL rejected. Check file type, protocol, host and port.'
    '内置基线中没有可核验的适用包' = 'No verifiable package for this platform in the built-in baseline.'
    '未加载 System.Web 模块' = 'No System.Web module loaded'
    '已加载的 System.Web 模块与 .NET 安装记录不一致' = 'A loaded System.Web module conflicts with .NET Framework installation records.'
    '.NET Framework 4.x 注册信息与组件证据不一致' = '.NET Framework 4.x registration conflicts with component evidence.'
    '无法确认 .NET Framework 4.x 安装状态' = 'Could not verify the .NET Framework 4.x installation state.'
    '无法确认 .NET Framework 3.5 安装状态' = 'Could not verify the .NET Framework 3.5 installation state.'
    '未能确认 .NET Framework 的安装状态或适用版本。请核对组件记录、支持范围和访问权限。' = 'Could not establish .NET Framework installation or the applicable version. Check component records, support coverage and access rights.'
    '请保全日志和主机证据，复核下方线索。' = 'Preserve logs and host evidence and review the findings below.'
    'IIS 更新已核实，请复核审计缺口。' = 'The IIS update is verified. Review the audit gaps.'
    '未安装 .NET Framework。IIS 更新和 Windows 版本已核实。' = '.NET Framework is absent. The IIS update and Windows version are verified.'
    '未安装 .NET Framework 和 IIS Web 服务，两项均不适用，无需安装对应补丁。历史审计覆盖单独列示。' = 'Neither .NET Framework nor IIS Web Server is installed. Neither check requires a patch. Historical audit coverage is shown separately.'
    'Windows 版本低于 14393.8246。安装 KB5062560 前请先确认服务堆栈至少为 14393.8232（KB5062799，推荐 KB5134638 或更新的 SSU），再安装 KB5062560 或适用的后续累积更新，整机重启并复查后再安装目标补丁。' = 'Windows is below 14393.8246. Before installing KB5062560, verify servicing stack 14393.8232 (KB5062799) or later. Microsoft recommends SSU KB5134638 or later. Then install KB5062560 or an applicable later cumulative update. Reboot and rescan before installing the target update.'
    '服务堆栈低于 14393.7692。请先安装适用的服务堆栈更新（推荐 KB5134638 或更新的 SSU），核对 Windows 版本至少为 14393.8246 后再安装目标补丁。' = 'The servicing stack is below 14393.7692. Install an applicable servicing stack update first (SSU KB5134638 or later recommended). Verify Windows is at least 14393.8246 before installing the target update.'
    '服务堆栈低于 14393.9503。请先安装适用的服务堆栈更新（推荐 KB5134638 或更新的 SSU），核对 Windows 版本至少为 14393.8246 后再安装目标补丁。' = 'The servicing stack is below 14393.9503. Install an applicable servicing stack update first (SSU KB5134638 or later recommended). Verify Windows is at least 14393.8246 before installing the target update.'
    '前置条件待核实。请确认服务堆栈至少为 14393.7692（推荐 KB5134638 或更新的 SSU），Windows 版本至少为 14393.8246（KB5062560 或后续累积更新）。' = 'Prerequisites are unverified. Check for servicing stack 14393.7692 or later (SSU KB5134638 or later recommended) and Windows 14393.8246 or later (KB5062560 or a later cumulative update).'
    '前置条件待核实。请确认服务堆栈至少为 14393.9503（推荐 KB5134638 或更新的 SSU），Windows 版本至少为 14393.8246（KB5062560 或后续累积更新）。' = 'Prerequisites are unverified. Check for servicing stack 14393.9503 or later (SSU KB5134638 or later recommended) and Windows 14393.8246 or later (KB5062560 or a later cumulative update).'
    '已达到 14393.8246 和服务堆栈 14393.7692 的最低要求。微软建议先安装 KB5134638 或更新的服务堆栈更新（SSU）。' = 'Windows meets the 14393.8246 requirement and the servicing stack meets the 14393.7692 minimum. Microsoft recommends installing servicing stack update (SSU) KB5134638 or later first.'
    '已达到 14393.8246 和服务堆栈 14393.9503 的最低要求。微软建议先安装 KB5134638 或更新的服务堆栈更新（SSU）。' = 'Windows meets the 14393.8246 requirement and the servicing stack meets the 14393.9503 minimum. Microsoft recommends installing servicing stack update (SSU) KB5134638 or later first.'
    '已达到 14393.8246，服务堆栈已达到推荐版本。请核对适用性，安装目标补丁后整机重启并复查。' = 'Windows meets the 14393.8246 requirement and the servicing stack meets the recommendation. Check applicability, install the target update, reboot and rescan.'
    'Windows 版本低于 17763.7558。暂勿直接安装 KB5143582。必要时先安装 KB5005112，再安装 KB5062557 或更高累积更新，整机重启后复查。' = 'Windows is below build 17763.7558. Do not install KB5143582 directly yet. Install KB5005112 if needed, then KB5062557 or a later cumulative update. Reboot and rescan.'
    'Windows 版本低于 17763.7558。暂勿直接安装 KB5143582。服务堆栈低于 17763.2111，请先安装 KB5005112 或适用的后续 SSU，再安装 KB5062557 或适用的后续累积更新，整机重启后复查。' = 'Windows is below build 17763.7558. Do not install KB5143582 directly yet. The servicing stack is below 17763.2111. Install KB5005112 or an applicable later SSU first, then KB5062557 or an applicable later cumulative update. Reboot and rescan.'
    'Windows 版本低于 17763.7558。暂勿直接安装 KB5143582。服务堆栈已达到 KB5005112 对应版本，请先安装 KB5062557 或适用的后续累积更新，整机重启后复查。' = 'Windows is below build 17763.7558. Do not install KB5143582 directly yet. The servicing stack already meets the KB5005112 requirement. Install KB5062557 or an applicable later cumulative update first. Reboot and rescan.'
    '服务堆栈低于 17763.7557。暂勿直接安装 KB5143582。请核对 CBS 记录和包含所需 SSU 的适用后续累积更新，避免降级或重复安装。' = 'The servicing stack is below 17763.7557. Do not install KB5143582 directly yet. Review CBS records and applicable later cumulative updates containing the required SSU. Avoid downgrading or reinstalling updates.'
    'Windows 版本低于 20348.3932。暂勿直接安装 KB5143584。请先安装 KB5062572（含 SSU KB5062793）或适用的后续累积更新，整机重启后复查。' = 'Windows is below build 20348.3932. Do not install KB5143584 directly yet. Install KB5062572 (includes SSU KB5062793) or an applicable later cumulative update first. Reboot and rescan.'
    '服务堆栈低于 20348.3920。暂勿直接安装 KB5143584。请核对 CBS 记录和包含所需 SSU 的适用后续累积更新，避免降级或重复安装。' = 'The servicing stack is below 20348.3920. Do not install KB5143584 directly yet. Review CBS records and applicable later cumulative updates containing the required SSU. Avoid downgrading or reinstalling updates.'
    'KB5143584 的前置条件待核实。请核对 Windows 版本至少为 20348.3932，已安装的服务堆栈至少为 20348.3920。复核 CBS 记录和适用更新，避免降级或重复安装。' = 'KB5143584 prerequisites are unverified. Confirm Windows build 20348.3932 or later and an installed servicing stack of at least 20348.3920. Review CBS records and applicable updates. Avoid downgrading or reinstalling updates.'
    'KB5143584 的版本前置条件已满足。请核对 Windows 更新适用性和替代包，下载成功不代表可以安装。安装适用更新后整机重启并复查。' = 'KB5143584 version prerequisites are met. Verify applicability and superseding updates with Windows Update. A successful download does not confirm applicability. Reboot and rescan after updating.'
    'KB5143582 的版本前置条件已满足。请核对 Windows 更新适用性和替代包，下载成功不代表可以安装。安装适用更新后整机重启并复查。' = 'KB5143582 version prerequisites are met. Verify applicability and superseding updates with Windows Update. A successful download does not confirm applicability. Reboot and rescan after updating.'
    'KB5143582 的前置条件待核实。请先核对 Windows 版本至少为 17763.7558，已安装的服务堆栈至少为 17763.7557。' = 'KB5143582 prerequisites are unverified. First confirm Windows build 17763.7558 or later and an installed servicing stack of at least 17763.7557.'
    'Windows 版本低于 IIS 修复基线。请安装适用的 Windows 安全更新并整机重启。' = 'The Windows version is below the IIS baseline. Install the applicable Windows security update and reboot the host.'
    '已核实 IIS 热补丁和对应系统版本，本项无需重启。' = 'The IIS hotpatch and matching OS version are verified. This fix needs no reboot.'
    '未安装 IIS Web 角色和 W3SVC，本项无需安装补丁或重启。' = 'The IIS Web Server role and W3SVC are absent. This check requires no update or reboot.'
    '未安装 .NET Framework，本项无需安装补丁或重启。' = '.NET Framework is absent. This check requires no update or reboot.'
    '不适用（未安装 Windows IIS Web 服务）' = 'Not applicable (Windows IIS web service absent)'
    '热补丁无需整机重启' = 'No reboot required for this hotpatch'
    'CVE-2026-105519 可疑请求组合，需对照 IIS 错误与授权日志复核' = 'Suspicious request pattern associated with CVE-2026-105519. Review IIS error and authorization logs.'
    '适用的 .NET 更新、磁盘组件和整机重启已核实。' = 'Applicable .NET updates, on-disk components and reboot order are verified.'
    '核对 .NET 分支、各版本 System.Web.dll 和补丁后整机启动时间。' = 'Check each .NET branch, each System.Web.dll version and the full boot after patching.'
    '未安装 IIS Web 角色和 W3SVC，无工作进程。仍建议保持 Windows 更新。' = 'The IIS Web Server role and W3SVC are absent with no workers. Keep Windows up to date.'
    '无法确定 IIS 服务适用性，请核实 Web 角色、W3SVC、工作进程及权限。' = 'IIS applicability is uncertain. Verify the Web Server role, W3SVC, workers and access rights.'
    '当前系统没有匹配的 IIS 补丁基线，请核对微软公告及支持范围。' = 'No matching IIS patch baseline for this OS. Check Microsoft guidance and support status.'
    'HTTP.sys 更新和 Windows 版本已核实' = 'HTTP.sys update and Windows version verified'
    'Windows 版本低于 HTTP.sys 修复基线' = 'Windows version below the HTTP.sys fix baseline'
    'HTTP.sys 补丁状态待核实' = 'HTTP.sys patch status unverified'
    '微软受影响产品列表未列出 Windows 版本 14393，本项不涉及。' = 'Windows build 14393 is outside the affected product list published by Microsoft.'
    '已核实 HTTP.sys 热补丁和对应系统版本，本项无需重启。' = 'Verified HTTP.sys hotpatch and active Windows revision. No reboot is required for this fix.'
    'HTTP.sys 更新安装晚于本次启动，请安排整机重启并复查。' = 'The HTTP.sys update was installed after the last boot. Reboot the host and rescan.'
    'Windows 版本低于 HTTP.sys 修复基线。即使未安装 IIS，也请安装适用的 Windows 累积更新并整机重启。' = 'Windows is below the HTTP.sys fix baseline. Install the applicable cumulative Windows update and reboot even if IIS is absent.'
    '核对 HTTP.sys 所在 Windows 版本、适用更新和重启记录。未安装 IIS 也需独立核实。' = 'Verify the Windows version, applicable HTTP.sys update and restart history, even if IIS is absent.'
    '全部适用更新和重启要求均已核实。请保留报告并复核历史审计覆盖。' = 'All applicable updates and reboot requirements are verified. Retain the report and check historical audit coverage.'
    'IIS 更新和 Windows 版本已核实' = 'IIS update and Windows version verified'
    'Windows 版本低于 IIS 修复基线' = 'Windows build below the IIS fix'
    '不涉及' = 'Not affected'
    '不涉及，建议升级补丁' = 'Not affected. Security update recommended.'
    '仅检出 IIS 组件，未安装 Web 角色和 W3SVC。不涉及此漏洞，建议升级适用的 Windows 安全补丁。' = 'IIS components are present without the Web Server role or W3SVC. This vulnerability does not apply. Updating Windows security patches is recommended.'
    '仅检出 IIS 组件，未安装 Web 角色和 W3SVC。不涉及此漏洞，已检出相关 Windows 更新记录。' = 'IIS components are present without the Web Server role or W3SVC. This vulnerability does not apply. A relevant Windows update is registered.'
    '仅检出 IIS 组件，未安装 Web 角色和 W3SVC。不涉及此漏洞。如尚未更新，建议升级适用的 Windows 安全补丁。' = 'IIS components are present without the Web Server role or W3SVC. This vulnerability does not apply. Apply the appropriate Windows security updates if still outstanding.'
    'IIS 补丁状态待核实' = 'IIS patch status unverified'
    'Windows 更新、系统版本及更新后整机重启已核实。' = 'The Windows update, OS version and subsequent reboot are verified.'
    '已核实 IIS 热补丁和对应系统版本。此项无需重启，仍须单独核对 .NET 更新。' = 'The IIS hotpatch and matching OS version are verified. This fix needs no reboot. Check .NET updates separately.'
    'Windows 版本低于 IIS 修复基线。安装适用的 Windows 安全更新并整机重启，另行核对 .NET 修复。' = 'Windows is below the IIS fix. Install the applicable Windows security update, reboot the host and check .NET separately.'
    'IIS 更新安装晚于本次启动。请在完成所有适用更新后整机重启并复查。' = 'The IIS update was installed after boot. Reboot the host after all applicable updates and check again.'
    '核对 IIS 对应的 Windows 更新或替代包、系统构建号和 UBR。常规更新还须核实补丁后整机重启。' = 'Check the Windows update for IIS or its replacement, OS build and UBR. Verify a subsequent reboot for regular updates.'
    '.NET 和 IIS 均低于修复基线。按各自适用的 KB 完成更新后，整机重启并复查。' = 'Both .NET and IIS are below their fixes. Apply the applicable KBs, reboot the host and check again.'
    '.NET 更新已生效，IIS 更新仍需核实。请核对 Windows 补丁、系统版本和重启证据。' = 'The .NET update is effective. Check the Windows update for IIS, OS version and reboot evidence.'
    '.NET 和 IIS 两项修复均已核实。保留报告，另行核对历史审计覆盖。' = 'Both .NET and IIS fixes are verified. Keep the report and check historical audit coverage separately.'
    '.NET 和 IIS 均需核实。请按两项结果分别核对组件、更新和整机重启证据。' = 'Both .NET and IIS need verification. Check the components, updates and reboot evidence for each result.'
    'Defender 历史通道不存在或为空' = 'The Defender event log is absent or empty.'
    '如使用其他防护产品，请核对其历史告警或集中日志。无需启动 Defender。' = 'Review alerts from your endpoint protection product or central logs. You do not need to start Defender.'
    '未安装 WinDefend 服务' = 'WinDefend service not installed'
    '服务未运行或已禁用' = 'Service inactive or disabled'
    '服务运行中' = 'Service running'
    '服务状态未知' = 'Service status unknown'
    '已跳过注册表读取' = 'Registry read skipped'
    '已读取注册表可见项' = 'Visible registry settings read'
    '配置不可读或受策略限制' = 'Settings unreadable or restricted by policy'
    'Defender 历史记录范围' = 'Defender history coverage'
    '无法核实 WinDefend 服务状态，已跳过实时配置检查' = 'Could not verify the WinDefend service state. The settings check was skipped.'
    '文件哈希范围' = 'File hash scope'
    '请求字段范围' = 'Request field coverage'
    '补丁与整机重启已核实。部分内容超出检查范围，请查看缺口并用终端或集中日志补证。' = 'Updates and reboot verified. Review the scope limits and consult endpoint or centralized logs for missing evidence.'
    '仅有启动日之后的安装日期，缺少开始时间' = 'Only a date after the boot day is available. Installation start time is missing.'
    '当前安装日期未核实，无法关联历史成功事件' = 'Current installation date unverified. A previous success cannot be linked to it.'
    '只有总包事件，无法确定子包安装顺序' = 'Only bundle events are available. Child package timing is uncertain.'
    '部分模块加载事件缺少进程映像' = 'Some module load records lack a process image.'
    'HTTP 子状态码' = 'HTTP substatus'
    'W3C 未记录查询字段，部分请求特征无法核实' = 'W3C query logging is unavailable. Some request indicators cannot be verified.'
    '部分近期程序超过 8 MiB，未核对其哈希' = 'Some recent programs exceed 8 MiB. Their hashes were not checked.'
    'W3C 仅输出到 ETW' = 'W3C logs sent to ETW only'
    'W3C 仅输出到 ETW，未采集事件跟踪数据' = 'W3C logs go only to ETW. Event traces were not collected.'
    '无法确认 W3C 日志输出目标' = 'Could not verify the W3C logging target.'
    '已安装 CBS 包时间与 QFE 日期一致' = 'Installed CBS package time corroborated by QFE date'
    '仅发现可疑请求，尚无关联执行证据。请核对请求时段的站点日志和主机活动。' = 'Suspicious requests only. No correlated execution evidence. Review site logs and host activity during the requests.'
    '核对应用程序日志的 ASP.NET 事件和留存时间，并与站点请求记录交叉验证。' = 'Check ASP.NET events and Application log retention against the request history.'
    '文件哈希命中已知恶意样本。请立即保全证据，核对文件来源、隔离状态及执行记录。' = 'Known malicious file hash matched. Preserve evidence immediately. Verify file origin, quarantine status and execution history.'
    '近期程序超过 8 MB，未计算 SHA-256' = 'Recent program exceeds 8 MB. SHA-256 was not computed.'
    '跳过 Windows 兼容性目录联接，目标已在辅助目录扫描范围内' = 'Skipped a Windows compatibility junction whose target is already in scope.'
    '近期 ASP.NET 编译元数据，供核对部署记录' = 'Recent ASP.NET compilation metadata. Check deployment records.'
    'ASP.NET 编译元数据中的虚拟路径出现多项异常特征' = 'The virtual path in ASP.NET compilation metadata contains multiple suspicious indicators.'
    '部分本地情报文件或条目不可读、无效或超限，已跳过' = 'Some local indicator files or entries were unreadable, invalid or over the limit and were skipped.'
    '部分认证、授权或 MachineKey 配置不可读、引用外部配置或超限' = 'Some authentication, authorization or MachineKey sections were unreadable, external or over the limit.'
    '文件 SHA-256 命中本地情报，请复核文件来源' = 'The file SHA-256 matched a local indicator. Review its origin.'
    '域名查询或外联目标命中本地情报，请复核原始事件与进程用途' = 'A DNS query or outbound destination matched a local indicator. Review the event and process.'
    '文件 SHA-256 与微软公布的 NemesIIS 相关恶意文件完全匹配' = 'The SHA-256 matches a malicious file linked to NemesIIS by Microsoft.'
    '无法读取本机更新事件 19、20 和 43' = 'Cannot read Windows Update events 19, 20 and 43.'
    '更新记录不完整或相互冲突' = 'Update evidence is incomplete or inconsistent.'
    'CBS 已安装包清单读取不完整' = 'The installed CBS package inventory is incomplete.'
    '部分 ASP.NET 请求事件缺少可用的请求路径' = 'Some ASP.NET request events lack a usable path.'
    '部分进程创建事件缺少父进程名称' = 'Some process creation events lack the parent image name.'
    'Defender 检测或处置事件缺少威胁名称' = 'Defender detection or action events lack the threat name.'
    'ASP.NET 事件 1309 中的请求路径包含多项异常特征' = 'Multiple suspicious indicators in the request path of ASP.NET event 1309.'
    'Defender 排除项变更涉及 IIS 工作进程或 ASP.NET 临时编译目录，事件 5007' = 'Defender exclusions changed for IIS workers or the ASP.NET compilation cache (5007).'
    '相关 Defender 处置严重失败，事件 1119' = 'Critical Defender remediation failure (1119).'
    '相关 Defender 处置失败，事件 1118' = 'Related Defender remediation failed (1118).'
    '相关 Defender 处置记录，事件 1117，需核对动作与状态' = 'Related Defender action (1117). Verify action and status.'
    '相关 Defender 检测，事件 1116，需核对处置结果' = 'Related Defender detection (1116). Review the action taken.'
    '无法完整读取 Windows 更新事件 19、20 和 43' = 'Incomplete Windows Update events 19, 20 and 43.'
    '工作进程审计记录缺少映像路径' = 'Worker audit records lack an image path.'
    '工作进程审计记录缺少有效的进程标识或记录号' = 'Worker audit records lack a valid process GUID or record ID.'
    '已知恶意文件哈希命中' = 'Known malicious file hash match'
    '系统启动事件' = 'System boot events'
    'ASP.NET 应用程序事件' = 'ASP.NET application events'
    '可疑调用行号' = 'Call line number'
    '关联开始时间' = 'Correlation start (UTC)'
    '子进程记录号' = 'Child process record ID'
    '加载记录号' = 'Image load record ID'
    '编译记录号' = 'Compiler record IDs'
    '更新证据冲突' = 'Conflicting update evidence'
    '安装状态待核实' = 'Installation unverified'
    '当前已安装' = 'Currently installed'
    '未见明显采集缺口' = 'No apparent coverage gaps'
    '部分检查有缺口' = 'Partial coverage'
    '范围内未发现入侵线索' = 'No indicators found in scope'
    '审计证据不足' = 'Insufficient audit evidence'
    '补丁修复完成，仅见被拦截的请求' = 'Patching complete, only blocked requests observed'
    '补丁修复完成，存在攻击尝试，入侵线索待核实' = 'Patching complete, review attempted attacks for possible impact'
    '仅见明确的拦截记录。核对同一时段的源站和其他入口，拦截一条请求不能排除其他尝试。' = 'Only explicit blocks were observed. Check origin logs and other entry points for the same period. A block does not rule out other attempts.'
    '疑似异常的 HTTP.sys 响应。保全代理和源站日志，核对请求范围、响应边界与返回内容，评估敏感数据是否外泄。' = 'Possible anomalous HTTP.sys response. Preserve proxy and origin logs. Verify the requested range, response bounds and content, then assess potential data exposure.'
    '核对 HTTP.sys 使用情况和代理、源站响应记录。仅凭访问日志无法确认内存泄露。' = 'Review HTTP.sys usage and proxy and origin responses. Access logs alone cannot establish memory disclosure.'
    '缺少可核对的 HTTP/2 范围请求和响应字段。请补充同一时段的代理或网关日志。' = 'HTTP/2 range request and response evidence is incomplete. Collect proxy or gateway logs for the same period.'
    '核对请求与源站响应，结合编译、页面变更和工作进程活动复查。' = 'Check origin responses against compilation events, page changes and worker activity.'
    '核实同一资源的身份、授权策略与源站响应，排除正常登录和重定向。' = 'Verify identity, authorization policy and origin responses for the same resource. Account for normal sign-ins and redirects.'
    '仅见日志线索，不能据此认定利用成功。' = 'Log indicators alone do not establish successful exploitation.'
    '复核共享 MachineKey 的应用边界和访问权限。如确认泄露，协调轮换密钥并使旧票据失效。' = 'Review which applications share MachineKey material and who has access. If exposure is confirmed, coordinate rotation and invalidate old tickets.'
    '复核 ViewState 异常与发布记录、请求校验失败和会话活动。如确认密钥泄露，协调轮换。' = 'Compare ViewState anomalies with deployments, request validation failures and session activity. Coordinate key rotation if disclosure is confirmed.'
    '请补充缺失时段的日志，检查字段和读取上限，再复核来源和时间线。' = 'Collect logs from missing periods, verify fields and read limits, then review sources and the timeline.'
    'HTTP.sys 响应证据' = 'HTTP.sys response evidence'
    '多来源日志' = 'Multi-source logs'
    '部分补充日志无法读取、解析或超出分析及显示上限' = 'Some log records were unreadable, malformed or beyond analysis or display limits.'
    '仅见明确拦截的请求' = 'Only explicitly blocked requests observed'
    '情报来源' = 'Indicator source'
    '自定义情报命中' = 'Custom indicator match'
    '仅见可疑请求' = 'Suspicious requests only'
    '主机线索待复核' = 'Host findings need review'
    '命中已知恶意文件哈希' = 'Known malicious file hash matched'
    '高度疑似入侵，需应急复核' = 'Likely compromise. Investigate now.'
    '无运行中的工作进程' = 'No active IIS workers'
    '加载版本待核实' = 'Loaded version unverified'
    '已加载旧版组件' = 'Older component loaded'
    '加载版本达标' = 'Loaded versions meet the baseline'
    '磁盘版本待核实' = 'Disk version unverified'
    '存在旧版组件' = 'Outdated component found'
    '适用文件均达标' = 'All applicable files meet the baseline'
    '磁盘已达标，工作进程加载了旧版本' = 'Disk version fixed, older version loaded by a worker'
    '安装早于本次启动' = 'Installed before the last boot'
    '安装晚于本次启动' = 'Installed after the last boot'
    '仅有同日安装日期，先后顺序未知' = 'Only the installation date is known. The server booted on the same day.'
    '启动后记录成功，缺少匹配的安装开始时间' = 'Success logged after boot. No matching installation start was found.'
    '安装跨越本次启动，需核实完成时间' = 'The installation spanned the last boot. Verify when it completed.'
    '安装记录时间不一致' = 'Conflicting installation timestamps'
    '仅有安装开始记录，缺少本轮成功证据' = 'Installation started. Completion of this attempt is unverified.'
    '组件维护安装成功事件 2' = 'Servicing installation success event 2'
    '已安装，生效待确认' = 'Installed. Activation needs review.'
    '仅见安装开始事件 43，未核实本轮安装完成时间。请核对组件维护记录，无需仅因此重装或再次重启。' = 'Only installation start event 43 was found for this attempt. Check servicing records for completion. This alone does not warrant reinstalling or rebooting again.'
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
    '补丁修复完成，入侵线索待核实' = 'Patching complete, intrusion indicators need review'
    '适用补丁和重启要求均已核实。入侵排查存在采集缺口，请用集中日志或终端记录补证。' = 'All applicable updates and reboot requirements are verified. Use central logs or endpoint records to fill the gaps in the intrusion assessment.'
    '适用补丁和重启要求均已核实。请保全日志和主机证据，逐项复核可疑线索。' = 'All applicable updates and reboot requirements are verified. Preserve logs and host evidence and review each indicator.'
    '适用补丁和重启要求均已核实。工作进程加载版本仍待确认，请核对模块加载记录，保全日志并复核入侵线索。' = 'All applicable updates and reboot requirements are verified. The version loaded by the worker is still unknown. Check module load records, preserve logs and review the indicators.'
    '已修复' = 'Patched'
    '通过' = 'Pass'
    '本机整改通过。未安装 IIS Web 服务器和 W3SVC，适用的 .NET 更新、组件版本和补丁后整机重启均已核实。历史审计覆盖单独列示。' = 'Local remediation passed. IIS Web Server and W3SVC are absent. Applicable .NET updates, component versions and a subsequent reboot are verified. Historical audit coverage is shown separately.'
    '本次未取得管理员权限，无法核实 IIS 与补丁状态。请以管理员身份重新运行自查。' = 'This check ran without administrator privileges. Run it again as administrator to verify IIS and patch status.'
    '未安装 W3SVC，但 IIS Web 角色或工作进程状态仍需核实。请核对 Windows 功能、IIS 组件和进程清单。' = 'W3SVC is absent. Verify the IIS Web Server role and worker status using Windows features, IIS components and the process inventory.'
    '未安装 W3SVC。尚未确认全部适用更新，请查看未核实的基线 KB 和安装记录。' = 'W3SVC is absent. Check the unverified baseline KBs and their current installation records.'
    '未安装 W3SVC，适用更新已登记。请按磁盘组件缺口核对 System.Web.dll 的版本和读取权限。' = 'W3SVC is absent and applicable updates are registered. Check System.Web.dll versions and read access for the listed component gaps.'
    '未安装 W3SVC。适用更新在本次启动后安装，请安排整机重启后复查。' = 'W3SVC is absent. An applicable update was installed after boot. Schedule a full reboot and check again.'
    '未安装 W3SVC，适用更新已登记，磁盘组件达标。仅重启顺序未确认，请查看各 KB 的安装与启动时间。' = 'W3SVC is absent. Updates are registered and on-disk versions meet the baseline. Check the installation time for each KB against the last boot.'
    '未安装 W3SVC，磁盘组件和重启顺序已核实。请查看系统与补丁采集缺口。' = 'W3SVC is absent. File versions and reboot order are verified. Review host and update collection gaps.'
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
    '非 W3C 格式' = 'Non-W3C format'
    '站点使用非 W3C 格式' = 'The site uses a format other than W3C.'
    'IIS 集中日志已关闭' = 'Centralized IIS logging is disabled.'
    '站点日志已关闭' = 'Logging is disabled for this site.'
    '无法识别 IIS 日志配置' = 'The IIS logging configuration could not be determined.'
    'IIS Web 角色与 W3SVC 证据不一致。请核对角色和服务状态，仍须检查适用的 Windows 安全更新。' = 'IIS Web Server role and W3SVC evidence disagree. Verify both and check the applicable Windows security updates.'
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
    '系统版本证据冲突，暂停推荐补丁' = 'OS version evidence conflicts. Patch recommendations are suspended.'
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
    '应用依赖检查达到数量或时间上限' = 'Application inventory reached its count or time limit.'
    '站点配置格式无法识别' = 'The site configuration format was not recognized.'
    '仅有 IIS 配置文件，需排除卸载后的残留配置' = 'Only IIS configuration files were found. Check whether they remain from a previous installation.'
    '配置引用外部文件，未展开' = 'External configuration references were not followed.'
    '集中日志模式，需核对额外日志路径' = 'Centralized logging is configured. Check additional log locations.'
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
    'GZ 仅用于补充分析，不计入 W3C 连续覆盖' = 'GZ logs are supplemental and do not establish continuous W3C coverage.'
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
        ToolVersion = '2.9.5'; CVE = 'CVE-2026-142748'; BaselineDate = '2026-12-18'
        CVEs = @('CVE-2026-142748','CVE-2026-105519','CVE-2026-145705'); UBR = $null; ServicingStackRevision = $null
        HttpSysBaseline = $null; HttpSysUpdates = @(); HttpSysRestart = 'UNKNOWN'
        Exposure = @{}; IocSummary = @{}; Hunt = @{}
        IISBaseline = $null; IISMaintenance = $null; IISUpdates = @(); IISRestart = 'UNKNOWN'
        Host = [Environment]::MachineName; StartUtc = $now.ToString('o'); Days = $Days
        SinceUtc = $now.AddDays(-$Days).ToString('o'); PSVersion = "$($PSVersionTable.PSVersion)"
        CheckMode = 'DEEP'; Elevated = $false; OS = ''; Build = 0; ProductType = 0; BootUtc = $null
        IIS = '未知'; W3SVC = '未知'; AspNet = '未知'; Net35 = $false; Net4 = ''; Release = 0
        FrameworkInstalled = $null; Net4Installed = $null; Net35Known = $null
        IISInstalled = $null; WebServiceInstalled = $null; WebRoleInstalled = $null; WebServerFeatureInstalled = $null; IISEvidence = @()
        W3CLogging = '未知'; W3CState = 'UNKNOWN'; W3CEnabled = $null
        AspNetFeature = $null; Applications = [Collections.Generic.List[object]]::new()
        Sites = [Collections.Generic.List[object]]::new()
        Modules = [Collections.Generic.List[object]]::new()
        Baseline = $null; Updates = @(); Pending = @(); PendingKnown = $false; Restart = 'UNKNOWN'
        Disk = [Collections.Generic.List[object]]::new()
        Workers = [Collections.Generic.List[object]]::new()
        Logs = [Collections.Generic.List[object]]::new()
        Channels = [Collections.Generic.List[object]]::new()
        FileCoverage = [ordered]@{ Hashed=0; ExcludedBySize=0; SkippedByBudget=0; OversizedContent=0; MissingQueryField=0 }
        Counts = [ordered]@{ Request=0; Process=0; WebShell=0; File=0; Persistence=0; Account=0; Defender=0; Incident=0; MaliciousFile=0; Inventory=0 }
        Findings = [Collections.Generic.List[object]]::new()
        Gaps = [ordered]@{}; ScannedFiles = 0; DefenderExclusions = $null; InventoryOmitted = 0
        DefenderService = 'UNKNOWN'; DefenderLive = 'SKIPPED'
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
    if ($r._TraceIndex -and ($Details.Signal -or $Kind -in 'File','WebShell','MaliciousFile')) {
        Add-TracePoint $r._TraceIndex $Kind $Details $When
    }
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
    if ($Kind -in 'Incident','MaliciousFile') {
        for ($i=0; $i -lt $r.Findings.Count; $i++) {
            if ($r.Findings[$i].Kind -notin 'Incident','MaliciousFile') { $r.Findings[$i]=$item; return }
        }
        $r.Findings[0]=$item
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
    # 按注册表 Release 值确定 .NET 更新分支，避免旧文件干扰基线选择。
    if ($ProductType -notin 1,2,3) { return }
    if ($ProductType -ne 1 -and $Build -notin 14393,17763,20348,26100) { return }
    if ($ProductType -eq 1 -and $Build -eq 20348) { return }
    $legacy = $Line -in '4.6.2','4.7','4.7.1','4.7.2'
    # A missing or unreadable 4.x registration cannot select the 3.5-only package.
    # 只有确认未安装 4.x，才可单独选用 3.5 的更新。
    $only35 = $Net35 -and $Line -eq '未安装'
    $kb = $null
    $v2 = '2.0.50727.9192'
    $v4 = if ($legacy) { '4.7.4152.0' } elseif ($Line -eq '4.8') { '4.8.4813.0' } elseif ($Line -eq '4.8.1') { '4.8.9366.0' }
    if ($only35) { $v4='' }
    switch ($Build) {
        14393 {
            $v2 = '2.0.50727.8990'
            if ($legacy -or $only35) { $kb = 'KB5134786' }
            if ($Line -eq '4.8') { $kb='KB5137295'; if ($Net35) { $kb=@($kb,'KB5134786') } }
        }
        17763 {
            $v2 = '2.0.50727.9077'
            if ($only35 -or ($legacy -and ($ProductType -ne 1 -or $Line -eq '4.7.2'))) { $kb = 'KB5137290' }
            if ($Line -eq '4.8') { $kb = 'KB5137289' }
        }
        { $_ -in 19044,19045 } {
            if ($only35 -or $Line -eq '4.8') { $kb='KB5137288' }
            if ($Line -eq '4.8.1') { $kb='KB5137285' }
        }
        20348 {
            if ($only35 -or $Line -eq '4.8') { $kb='KB5137287' }
            if ($Line -eq '4.8.1') { $kb='KB5137284' }
        }
        { $_ -in 26100,26200 } { if ($only35 -or $Line -eq '4.8.1') { $kb='KB5137282' } }
        26300 {
            if ($only35 -or $Line -eq '4.8.1') { $kb='KB5137299' }
            if ($Line -eq '4.8.1') { $v4='4.8.10011.0' }
        }
        28000 {
            if ($only35) { $kb='KB5138063' }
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
    if ($Update.EvidenceConflict) { return 'CONFLICT' }
    if ($Update.Event43 -and !$Update.Event19 -and !$Update.InstalledUtc) { return 'START_ONLY' }
    if (!$BootUtc -or $Update.Found -eq $false -or $Update.Incomplete) { return 'TIME_UNKNOWN' }
    try {
        $boot=[datetimeoffset]::Parse($BootUtc).UtcDateTime
        $now=[datetime]::UtcNow
        if ($boot -gt $now) { return 'TIME_UNKNOWN' }
        $bootDay=$boot.ToLocalTime().Date
        $date=if ($Update.QfeDate) { $Update.QfeDate } else { $Update.CbsDate }
        $day=if ($date) { [datetime]::ParseExact($date,'yyyy-MM-dd',[cultureinfo]::InvariantCulture) }
        if ($day -and $day -gt $now.ToLocalTime().Date) { return 'TIME_UNKNOWN' }
        if ($Update.Precision -eq 'Servicing') {
            if (!$Update.QFE -or !$Update.QfeDate -or $Update.ServicingId -ne 2 -or !$Update.ServicingEvent -or
                !$Update.ServicingUtc -or $Update.InstalledUtc -ne $Update.ServicingUtc) { return 'TIME_UNKNOWN' }
            $at=[datetimeoffset]::Parse($Update.ServicingUtc).UtcDateTime
            if ($at.ToLocalTime().Date -eq $day -and $at -lt $boot) { return 'BEFORE_BOOT' }
            return 'TIME_UNKNOWN'
        }
        if ($Update.Precision -eq 'CBS') {
            if (!$Update.CBS -or !$Update.QFE -or !$day -or $Update.CbsDate -ne $Update.QfeDate -or
                !$Update.CbsInstalledUtc -or $Update.InstalledUtc -ne $Update.CbsInstalledUtc) { return 'TIME_UNKNOWN' }
            $at=[datetimeoffset]::Parse($Update.CbsInstalledUtc).UtcDateTime
            if ($at.ToLocalTime().Date -eq $day -and $at -lt $boot) { return 'BEFORE_BOOT' }
            return 'TIME_UNKNOWN'
        }
        if ($Update.Precision -eq 'Day') {
            if (!$day) { return 'TIME_UNKNOWN' }
            if ($bootDay -eq $day) { return 'SAME_DAY' }
            if ($bootDay -lt $day) { return 'DATE_AFTER_BOOT' }
            if ($Update.ServicingUtc -and [datetimeoffset]::Parse($Update.ServicingUtc).LocalDateTime.Date -gt $day) { return 'TIME_UNKNOWN' }
            return 'BEFORE_BOOT'
        }
        if ($Update.Precision -ne 'Event19' -or !$Update.InstalledUtc) { return 'TIME_UNKNOWN' }
        $installed=[datetimeoffset]::Parse($Update.InstalledUtc).UtcDateTime
        if (!$day -and ($Update.QFE -or $Update.CBS)) {
            # Get-KbTimeline only emits a start after matching the update GUID and revision.
            # 无登记日期时，仅用同一已安装 KB 的最新配对事件核实重启，不借用总包或单个成功事件。
            if ($Update.QFE -and $Update.Found -eq $true -and $Update.CurrentState -eq 'INSTALLED' -and
                $Update.EvidenceKB -and $Update.EventKB -eq $Update.EvidenceKB -and
                $Update.StartedUtc -and [long]$Update.Event43 -gt 0 -and
                [long]$Update.Event43 -lt [long]$Update.Event19 -and $installed -lt $boot -and
                [datetimeoffset]::Parse($Update.StartedUtc).UtcDateTime -lt $installed) {
                return 'BEFORE_BOOT'
            }
            return 'REGISTRATION_UNDATED'
        }
        # Parent bundle events alone cannot resolve child installation order on the boot date.
        # 同日总包事件不能独立证明子包的安装顺序。
        if ($Update.EventKB -and $Update.EventKB -ne $Update.EvidenceKB -and $day -ge $bootDay) {
            if (!$Update.CbsInstalledUtc -or $Update.QfeDate -ne $Update.CbsDate -or
                [datetimeoffset]::Parse($Update.CbsInstalledUtc).UtcDateTime -ge $boot) { return 'BUNDLE_ONLY' }
        }
        if ($installed -gt $now -or $boot -eq $installed) { return 'TIME_UNKNOWN' }
        if ($day -and ($day -gt $installed.ToLocalTime().Date -or ($day -lt $bootDay -and $installed -gt $boot))) { return 'CONFLICT' }
        $started=if ($Update.StartedUtc) { [datetimeoffset]::Parse($Update.StartedUtc).UtcDateTime }
        if ($started -and $started -ge $installed) { return 'CONFLICT' }
        if ($installed -lt $boot) { return 'BEFORE_BOOT' }
        if (!$started) { return 'UNPAIRED' }
        if ($started -eq $boot) { return 'TIME_UNKNOWN' }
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
        if ($relation -eq 'CONFLICT') { $u | Add-Member -Force -NotePropertyName EvidenceConflict -NotePropertyValue $true }
        $u | Add-Member -Force -NotePropertyName BootRelation -NotePropertyValue $relation
        if ($relation -eq 'AFTER_BOOT') { $state='PENDING' }
        elseif ($relation -ne 'BEFORE_BOOT' -and $state -ne 'PENDING') { $state='UNKNOWN' }
    }
    return $state
}


# Keep remediation evidence independent of the shared incident verdict.
# 每个漏洞单独核实修复证据，入侵线索在综合结论中评估。
function New-PatchDecision($Cve,$State,$Restart,$Advice,$Base,$Updates,$Minimum,$Version) {
    $meaning=$NemesLabelsZh.PatchState[$State]
    if ($Cve -eq 'CVE-2026-105519') {
        switch ($State) {
            PATCHED { $meaning='IIS 更新和 Windows 版本已核实' }
            VULNERABLE_UNPATCHED { $meaning='Windows 版本低于 IIS 修复基线' }
            UNKNOWN { $meaning='IIS 补丁状态待核实' }
        }
    }
    if ($Cve -eq 'CVE-2026-145705') {
        switch ($State) {
            PATCHED { $meaning='HTTP.sys 更新和 Windows 版本已核实' }
            VULNERABLE_UNPATCHED { $meaning='Windows 版本低于 HTTP.sys 修复基线' }
            UNKNOWN { $meaning='HTTP.sys 补丁状态待核实' }
        }
    }
    $boot=$NemesLabelsZh.Restart[$Restart]
    $evidence=@(foreach ($u in $Updates) {
        if ($u.Found) { if ($u.EvidenceKB) { $u.EvidenceKB } else { $u.KB } }
    })
    $adviceEn=Get-CheckEnglish $Advice
    if ($State -eq 'PATCHED' -and $Restart -in 'VERIFIED','NOT_REQUIRED') {
        foreach ($u in $Updates) {
            if ($u.Found -and $u.KB -and $u.EvidenceKB -and $u.EvidenceKB -ne $u.KB) {
                $Advice="$($u.EvidenceKB) 已覆盖 $($u.KB)，无需重复安装。$Advice"
                $adviceEn="$($u.EvidenceKB) covers $($u.KB). No separate installation is needed. $adviceEn"
                break
            }
        }
    }
    [pscustomobject][ordered]@{
        CVE=$Cve; PatchState=$State; PatchStateZh=$meaning; PatchStateEn=Get-CheckEnglish $meaning
        Restart=$Restart; RestartZh=$boot; RestartEn=Get-CheckEnglish $boot
        Advice=$Advice; AdviceEn=$adviceEn
        ApplicableKBs=[string]($Base.KBs -join ','); EvidenceKBs=$evidence -join ','
        Minimum=[string]$Minimum; Version=[string]$Version
    }
}

function Get-IisScope($Data) {
    if ($Data.WebServiceInstalled -eq $true) { return 'APPLICABLE' }
    # A parent role alone can be management tools. Never infer a Web Server from log files.
    # 父角色可能只包含管理工具。不能凭日志文件判断是否安装了 Web 服务器。
    if ($Data.IISInstalled -eq $true -and $Data.WebRoleInstalled -eq $true -and
        ($Data.WebServerFeatureInstalled -eq $true -or $Data.W3CEnabled -eq $true)) { return 'APPLICABLE' }
    # Removing Web Server can leave W3C enabled in applicationHost.config.
    # 卸载 Web 服务器后，站点配置仍可能保留 W3C 开关。
    if ($Data.WebServiceInstalled -eq $false -and $Data.WebRoleInstalled -eq $false -and
        $null -ne $Data.IISInstalled -and !$Data.Workers.Count -and
        !($Data.Gaps.Keys -like 'Worker | *') -and $Data.Elevated) { return 'NOT_APPLICABLE' }
    return 'UNKNOWN'
}

# KB5143581 and KB5134786 require the July 2025 LCU and SSU 7692 (Server) or 9503 (Client).
# 两个 14393 系统包的前置条件相同，独立的 .NET 4.8 更新 KB5137295 不沿用此条件。
# Keep unknown revisions separate from numeric zero and reject malformed evidence.
function Get-NemesRevision($Value,[switch]$Stack) {
    if ($Value -isnot [int] -and $Value -isnot [long] -and $Value -isnot [uint32] -and $Value -isnot [uint64]) { return }
    if ($Value -lt 0 -or $Value -gt [uint32]::MaxValue) { return }
    if ($Stack -and ($Value -lt 1 -or $Value -gt 65535)) { return }
    [long]$Value
}

function Get-NemesStackMinimum($Build,$ProductType) {
    switch ($Build) {
        14393 { Get-Nemes14393StackMinimum $ProductType }
        17763 { 7557 }
        20348 { if ($ProductType -in 2,3) { 3920 } }
    }
}

function Get-Nemes14393StackMinimum($ProductType) {
    if ($ProductType -eq 1) { return 9503 }
    if ($ProductType -in 2,3) { return 7692 }
}

function Get-Nemes14393Readiness($Ubr,$StackRevision,$ProductType) {
    $floor=Get-Nemes14393StackMinimum $ProductType
    if (!$floor) { return }
    $Ubr=Get-NemesRevision $Ubr
    $StackRevision=Get-NemesRevision $StackRevision -Stack
    if ($null -ne $Ubr -and $Ubr -lt 8246) { return 'NEEDS_LCU' }
    if ($null -ne $StackRevision -and $StackRevision -lt $floor) { return 'NEEDS_SSU' }
    if ($null -eq $Ubr -or $null -eq $StackRevision) { return 'UNKNOWN' }
    if ($StackRevision -lt 9773) { return 'SSU_RECOMMENDED' }
    'PREREQS_MET'
}

function Get-Nemes14393Advice($Readiness,$ProductType) {
    $text=switch ($Readiness) {
        NEEDS_LCU { 'Windows 版本低于 14393.8246。安装 KB5062560 前请先确认服务堆栈至少为 14393.8232（KB5062799，推荐 KB5134638 或更新的 SSU），再安装 KB5062560 或适用的后续累积更新，整机重启并复查后再安装目标补丁。' }
        NEEDS_SSU { '服务堆栈低于 14393.7692。请先安装适用的服务堆栈更新（推荐 KB5134638 或更新的 SSU），核对 Windows 版本至少为 14393.8246 后再安装目标补丁。' }
        UNKNOWN { '前置条件待核实。请确认服务堆栈至少为 14393.7692（推荐 KB5134638 或更新的 SSU），Windows 版本至少为 14393.8246（KB5062560 或后续累积更新）。' }
        SSU_RECOMMENDED { '已达到 14393.8246 和服务堆栈 14393.7692 的最低要求。微软建议先安装 KB5134638 或更新的服务堆栈更新（SSU）。' }
        PREREQS_MET { '已达到 14393.8246，服务堆栈已达到推荐版本。请核对适用性，安装目标补丁后整机重启并复查。' }
    }
    # The intermediate KB5062560 requires SSU 8232 for both products.
    if ($Readiness -eq 'NEEDS_LCU') { return $text }
    $text.Replace('14393.7692',"14393.$(Get-Nemes14393StackMinimum $ProductType)")
}

function Test-NemesMissingUpdate($Row) {
    $Row.Found -eq $false -and $Row.Incomplete -eq $false -and $Row.BootRelation -ne 'START_ONLY' -and
        ($Row.EvidenceConflict -eq $false -or ($Row.InstallOutcome -eq 'FAILED' -and $Row.CurrentState -eq 'UNKNOWN'))
}

function Get-FrameworkDecision($Data,$State) {
    $advice=switch ($State) {
        NOT_APPLICABLE { '未安装 .NET Framework，本项无需安装补丁或重启。' }
        { $_ -eq 'UNKNOWN' -and !$Data.Baseline.KBs.Count } { '未能确认 .NET Framework 的安装状态或适用版本。请核对组件记录、支持范围和访问权限。' }
        PATCHED { '适用的 .NET 更新、磁盘组件和整机重启已核实。' }
        VULNERABLE_UNPATCHED { '发现低于修复基线的组件。核对适用 .NET 更新，完成整机重启后复查。' }
        PATCHED_PENDING_RESTART { '适用更新安装在本次启动之后。请按下方更新编号核对时间，安排整机重启后复查。' }
        PATCHED_STALE_WORKER { '请按进程号核对加载记录、模块路径和版本，确认旧模块来源并复查工作进程。' }
        default { '核对 .NET 分支、各版本 System.Web.dll 和补丁后整机启动时间。' }
    }
    $minima=@(
        if ($Data.Net35 -and $Data.Baseline.CLR2) { $Data.Baseline.CLR2 }
        if ($Data.Baseline.CLR4) { $Data.Baseline.CLR4 }
    )
    $versions=@($Data.Disk | Where-Object Version | ForEach-Object Version | Select-Object -Unique)
    $restart=if ($State -eq 'NOT_APPLICABLE') { 'NOT_APPLICABLE' } else { $Data.Restart }
    $readiness=$null
    if ($Data.Build -eq 14393 -and $Data.Elevated -and $State -eq 'VULNERABLE_UNPATCHED' -and
        'KB5134786' -in $Data.Baseline.KBs -and (Test-OutdatedBranch $Data 'KB5134786')) {
        $row=$Data.Updates | Where-Object KB -eq 'KB5134786' | Select-Object -First 1
        if (Test-NemesMissingUpdate $row) {
            $readiness=Get-Nemes14393Readiness $Data.UBR $Data.ServicingStackRevision $Data.ProductType
            if ($readiness) { $advice=Get-Nemes14393Advice $readiness $Data.ProductType }
        }
    }
    $decision=New-PatchDecision 'CVE-2026-142748' $State $restart $advice $Data.Baseline $Data.Updates ($minima -join ', ') ($versions -join ', ')
    if ($readiness) {
        Add-Member -InputObject $decision -NotePropertyMembers @{
            InstallReadiness=$readiness
            MinimumUBR=8246
            MinimumSSU=Get-NemesStackMinimum $Data.Build $Data.ProductType
        }
    }
    $decision
}

# See https://support.microsoft.com/help/5143582. Prerequisites alone do not prove applicability.
# 前置版本仅用于指导安装顺序，不能证明补丁适用或已修复。
function Get-NemesRollupReadiness($Ubr,$StackRevision,$MinimumUBR,$MinimumSSU) {
    if ($null -eq $Ubr) { return 'UNKNOWN' }
    if ($Ubr -lt $MinimumUBR) { return 'NEEDS_LCU' }
    if ($null -eq $StackRevision) { return 'UNKNOWN' }
    if ($StackRevision -lt $MinimumSSU) { return 'NEEDS_SSU' }
    'PREREQS_MET'
}

function Get-NemesRollupAdvice($Build,$Readiness,$StackRevision) {
    if ($Build -eq 20348) {
        switch ($Readiness) {
            NEEDS_LCU { 'Windows 版本低于 20348.3932。暂勿直接安装 KB5143584。请先安装 KB5062572（含 SSU KB5062793）或适用的后续累积更新，整机重启后复查。' }
            NEEDS_SSU { '服务堆栈低于 20348.3920。暂勿直接安装 KB5143584。请核对 CBS 记录和包含所需 SSU 的适用后续累积更新，避免降级或重复安装。' }
            PREREQS_MET { 'KB5143584 的版本前置条件已满足。请核对 Windows 更新适用性和替代包，下载成功不代表可以安装。安装适用更新后整机重启并复查。' }
            UNKNOWN { 'KB5143584 的前置条件待核实。请核对 Windows 版本至少为 20348.3932，已安装的服务堆栈至少为 20348.3920。复核 CBS 记录和适用更新，避免降级或重复安装。' }
        }
    } elseif ($Build -eq 17763) {
        switch ($Readiness) {
            NEEDS_LCU {
                if ($null -eq $StackRevision) { 'Windows 版本低于 17763.7558。暂勿直接安装 KB5143582。必要时先安装 KB5005112，再安装 KB5062557 或更高累积更新，整机重启后复查。' }
                elseif ($StackRevision -lt 2111) { 'Windows 版本低于 17763.7558。暂勿直接安装 KB5143582。服务堆栈低于 17763.2111，请先安装 KB5005112 或适用的后续 SSU，再安装 KB5062557 或适用的后续累积更新，整机重启后复查。' }
                else { 'Windows 版本低于 17763.7558。暂勿直接安装 KB5143582。服务堆栈已达到 KB5005112 对应版本，请先安装 KB5062557 或适用的后续累积更新，整机重启后复查。' }
            }
            NEEDS_SSU { '服务堆栈低于 17763.7557。暂勿直接安装 KB5143582。请核对 CBS 记录和包含所需 SSU 的适用后续累积更新，避免降级或重复安装。' }
            PREREQS_MET { 'KB5143582 的版本前置条件已满足。请核对 Windows 更新适用性和替代包，下载成功不代表可以安装。安装适用更新后整机重启并复查。' }
            UNKNOWN { 'KB5143582 的前置条件待核实。请先核对 Windows 版本至少为 17763.7558，已安装的服务堆栈至少为 17763.7557。' }
        }
    }
}

function Get-IisDecision($Data) {
    $scope=Get-IisScope $Data
    if ($scope -ne 'APPLICABLE') {
        if ($scope -eq 'NOT_APPLICABLE' -and $Data.IISInstalled -eq $true) {
            $refRow=$Data.IISMaintenance
            $reliable=$refRow.Incomplete -eq $false -and $refRow.EvidenceConflict -eq $false
            $recommend=$reliable -and $refRow.Found -eq $false -and $refRow.BootRelation -ne 'START_ONLY' -and $refRow.BelowBaseline -eq $true
            $advice=if ($recommend) { '仅检出 IIS 组件，未安装 Web 角色和 W3SVC。不涉及此漏洞，建议升级适用的 Windows 安全补丁。' }
                elseif ($reliable -and $refRow.Found -eq $true) { '仅检出 IIS 组件，未安装 Web 角色和 W3SVC。不涉及此漏洞，已检出相关 Windows 更新记录。' }
                else { '仅检出 IIS 组件，未安装 Web 角色和 W3SVC。不涉及此漏洞。如尚未更新，建议升级适用的 Windows 安全补丁。' }
            $decision=New-PatchDecision 'CVE-2026-105519' $scope $scope $advice $null @() '' ''
            $decision.PatchStateZh=if ($recommend) { '不涉及，建议升级补丁' } else { '不涉及' }
            $decision.PatchStateEn=Get-CheckEnglish $decision.PatchStateZh
            return $decision
        }
        $advice=if ($scope -eq 'NOT_APPLICABLE') { '未安装 IIS Web 角色和 W3SVC，本项无需安装补丁或重启。' }
            else { '无法确定 IIS 服务适用性，请核实 Web 角色、W3SVC、工作进程及权限。' }
        return New-PatchDecision 'CVE-2026-105519' $scope $scope $advice $null @() '' ''
    }
    Get-NemesWindowsDecision $Data
}

function Get-HttpSysDecision($Data,$Iis) {
    if ($Data.HttpSysScope -eq 'NOT_APPLICABLE') {
        $decision=New-PatchDecision 'CVE-2026-145705' 'NOT_APPLICABLE' 'NOT_APPLICABLE' '微软受影响产品列表未列出 Windows 版本 14393，本项不涉及。' $null @() '' ''
        $target=''
    } else {
        $decision=Get-NemesWindowsDecision $Data -HttpSys
        $row=if ($Data.HttpSysUpdates.Count) { $Data.HttpSysUpdates[0] }
        $target=if (!$Iis.ApplicableKBs -and ($row.EvidenceKB -eq $decision.ApplicableKBs -or $row.Hotpatch)) { $decision.ApplicableKBs }
            else { $Data.HttpSysBaseline.TargetKB }
    }
    Add-Member -InputObject $decision -NotePropertyName TargetKB -NotePropertyValue ([string]$target)
    $decision
}

function Get-NemesWindowsDecision($Data,[switch]$HttpSys) {
    if ($HttpSys) {
        $cve='CVE-2026-145705'; $base=$Data.HttpSysBaseline; $updates=$Data.HttpSysUpdates; $activation=$Data.HttpSysRestart
    } else {
        $cve='CVE-2026-105519'; $base=$Data.IISBaseline; $updates=$Data.IISUpdates; $activation=$Data.IISRestart
    }
    $row=if ($updates.Count) { $updates[0] }
    $kb=if ($base.KBs.Count) { $base.KBs[0] }
    $hot=$row.EvidenceKB -and $row.EvidenceKB -eq $base.HotpatchKB
    $successor=$row.EvidenceKB -and $row.EvidenceKB -eq $base.SupersedingKB
    $minimum=if ($hot) { $base.HotpatchMinimum } elseif ($successor) { $base.SupersedingMinimum } else { $base.Minimum }
    $build=[int]$Data.Build
    $ubr=if ($build -gt 0) { Get-NemesRevision $Data.UBR }
    $version=if ($null -ne $ubr) { "10.0.$build.$ubr" }
    $pattern="^10\.0\.$build\.(\d+)$"
    $floor=if ($minimum -match $pattern) { [long]$Matches[1] }
    $hotFloor=if ($base.HotpatchMinimum -match $pattern) { [long]$Matches[1] }
    $valid=$updates.Count -eq 1 -and $kb -and $row.KB -eq $kb -and $row.Found -eq $true -and
        $row.CurrentState -eq 'INSTALLED' -and ($row.EvidenceKB -eq $kb -or $hot -or $successor) -and
        ([bool]$row.Hotpatch -eq $hot) -and $row.EvidenceConflict -eq $false -and $row.Incomplete -eq $false
    $restart='UNKNOWN'
    if ($valid -and $Data.Elevated -and $row.BootRelation -ne 'START_ONLY') {
        if ($hot -and $activation -eq 'NOT_REQUIRED' -and $null -ne $ubr -and $ubr -eq $floor) { $restart='NOT_REQUIRED' }
        elseif (!$hot -and $activation -eq 'VERIFIED' -and $row.BootRelation -eq 'BEFORE_BOOT') { $restart='VERIFIED' }
        elseif (!$hot -and $activation -eq 'PENDING' -and $row.BootRelation -eq 'AFTER_BOOT') { $restart='PENDING' }
    }
    $state='UNKNOWN'
    if (!$Data.Elevated) {
        $advice='无法确定 IIS 服务适用性，请核实 Web 角色、W3SVC、工作进程及权限。'
    } elseif (!$kb -or $null -eq $floor) {
        $advice='当前系统没有匹配的 IIS 补丁基线，请核对微软公告及支持范围。'
    } elseif ($restart -eq 'PENDING') {
        $state='PATCHED_PENDING_RESTART'; $advice='IIS 更新安装晚于本次启动。请在完成所有适用更新后整机重启并复查。'
    } elseif ($restart -eq 'NOT_REQUIRED') {
        $state='PATCHED'; $advice='已核实 IIS 热补丁和对应系统版本，本项无需重启。'
    } elseif ($restart -eq 'VERIFIED' -and $null -ne $ubr -and $ubr -ge $floor) {
        $state='PATCHED'; $advice='Windows 更新、系统版本及更新后整机重启已核实。'
    } elseif ($null -ne $ubr -and $ubr -lt $floor -and ($null -eq $hotFloor -or $ubr -ne $hotFloor) -and
              (Test-NemesMissingUpdate $row)) {
        $state='VULNERABLE_UNPATCHED'; $advice='Windows 版本低于 IIS 修复基线。请安装适用的 Windows 安全更新并整机重启。'
    } else {
        $advice='核对 IIS 对应的 Windows 更新或替代包、系统构建号和 UBR。常规更新还须核实补丁后整机重启。'
    }
    $target=if ($HttpSys) { $base.TargetKB } else { $kb }
    if ($HttpSys) {
        $advice=if ($restart -eq 'NOT_REQUIRED') { '已核实 HTTP.sys 热补丁和对应系统版本，本项无需重启。' }
            elseif ($state -eq 'PATCHED') { $advice }
            elseif ($state -eq 'PATCHED_PENDING_RESTART') { 'HTTP.sys 更新安装晚于本次启动，请安排整机重启并复查。' }
            elseif ($state -eq 'VULNERABLE_UNPATCHED') { 'Windows 版本低于 HTTP.sys 修复基线。即使未安装 IIS，也请安装适用的 Windows 累积更新并整机重启。' }
            else { '核对 HTTP.sys 所在 Windows 版本、适用更新和重启记录。未安装 IIS 也需独立核实。' }
    }
    $readiness=$null
    if ($build -eq 14393 -and $target -eq 'KB5143581' -and $Data.Elevated -and
        (Test-NemesMissingUpdate $row) -and
        ($state -eq 'VULNERABLE_UNPATCHED' -or $null -eq $ubr)) {
        $minimumUBR=8246
        $readiness=Get-Nemes14393Readiness $ubr $Data.ServicingStackRevision $Data.ProductType
        if ($readiness) { $advice=Get-Nemes14393Advice $readiness $Data.ProductType }
    } elseif ((($build -eq 17763 -and $Data.ProductType -in 1,2,3 -and $target -eq 'KB5143582') -or
        ($build -eq 20348 -and $Data.ProductType -in 2,3 -and $target -eq 'KB5143584')) -and $Data.Elevated -and
        (Test-NemesMissingUpdate $row) -and
        ($state -eq 'VULNERABLE_UNPATCHED' -or $null -eq $ubr)) {
        $minimumUBR=if ($build -eq 17763) { 7558 } else { 3932 }
        $stack=Get-NemesRevision $Data.ServicingStackRevision -Stack
        $readiness=Get-NemesRollupReadiness $ubr $stack $minimumUBR (Get-NemesStackMinimum $build $Data.ProductType)
        $advice=Get-NemesRollupAdvice $build $readiness $stack
    }
    $activationReview=$valid -and $Data.Elevated -and !$hot -and $state -eq 'UNKNOWN' -and $restart -eq 'UNKNOWN'
    if ($activationReview -and $row.BootRelation -eq 'START_ONLY') {
        $advice='仅见安装开始事件 43，未核实本轮安装完成时间。请核对组件维护记录，无需仅因此重装或再次重启。'
    }
    $decision=New-PatchDecision $cve $state $restart $advice $base $updates $minimum $version
    if ($activationReview) {
        $decision.PatchStateZh='已安装，生效待确认'
        $decision.PatchStateEn=Get-CheckEnglish $decision.PatchStateZh
    }
    if ($readiness) {
        Add-Member -InputObject $decision -NotePropertyMembers @{
            InstallReadiness=$readiness
            MinimumUBR=$minimumUBR
            MinimumSSU=Get-NemesStackMinimum $Data.Build $Data.ProductType
        }
    }
    $decision
}

# Only recommend a missing package if the corresponding installed branch is old.
# 分包更新需比对对应分支的组件版本。没有登记记录时，版本达标或信息未知都需复核。
function Test-OutdatedBranch($Data,$KB) {
    foreach ($file in $Data.Disk) {
        if ($file.State -ne 'OLD') { continue }
        if ($Data.Baseline.KBs.Count -eq 1 -or
            ($KB -in 'KB5134786','KB5138063' -and $file.CLR -eq '2') -or
            ($KB -in 'KB5137295','KB5137297' -and $file.CLR -eq '4')) { return $true }
    }
    return $false
}

# Use the Windows target already selected for download. Preserve separate prerequisites.
function Get-CombinedUpdate($Data,$Decision) {
    $kb=$Decision.IIS.ApplicableKBs
    if (!$kb -or $Decision.IIS.PatchState -ne 'VULNERABLE_UNPATCHED' -or
        $kb -notin ($Decision.Plan.MissingKBs -split ',\s*')) { return }
    $http=$Decision.HttpSys
    if ($http.PatchState -eq 'VULNERABLE_UNPATCHED' -and $http.TargetKB -eq $kb -and
        $http.ApplicableKBs -and $http.ApplicableKBs -ne $kb) {
        $original=$http.ApplicableKBs
        $other='CVE-2026-145705'
        $zh="推荐 $kb，可同时修复 IIS（CVE-2026-105519）和 HTTP.sys（CVE-2026-145705），无需另装 $original。"
        $en="Use $kb for both IIS (CVE-2026-105519) and HTTP.sys (CVE-2026-145705). No separate $original is needed."
    } elseif ($Data.Build -eq 14393 -and $kb -eq 'KB5143581' -and
        $Decision.Framework.PatchState -eq 'VULNERABLE_UNPATCHED' -and
        'KB5134786' -in $Data.Baseline.KBs -and (Test-OutdatedBranch $Data 'KB5134786')) {
        $original='KB5134786'
        $other='CVE-2026-142748'
        $zh='推荐 KB5143581，同时修复 IIS（CVE-2026-105519）和系统内置 .NET（CVE-2026-142748），无需另装 KB5134786。若使用 .NET 4.8，仍需单独核对 KB5137295。'
        $en='Use KB5143581 for IIS (CVE-2026-105519) and in-box .NET (CVE-2026-142748). No separate KB5134786 is needed. For .NET 4.8, check KB5137295 separately.'
    } else { return }
    [pscustomobject][ordered]@{ KB=$kb; Includes=$original; CVEs=@('CVE-2026-105519',$other); Zh=$zh; En=$en }
}

function Get-StandardPlan($Data,$Patch,$Iis,$Http) {
    $httpOnly=!$Iis.ApplicableKBs -and $Http.TargetKB
    if ($httpOnly) {
        $osKB=$Http.TargetKB; $original=$Http.ApplicableKBs; $check=$Http; $source=$Data.HttpSysUpdates
    } else {
        $osKB=$original=$Iis.ApplicableKBs; $check=$Iis; $source=$Data.IISUpdates
    }
    $scopeKnown=($Patch -eq 'NOT_APPLICABLE' -or ($Data.Baseline.KBs.Count -and
        $Data.Net35Known -ne $false -and (!$Data.Net35Known -or $null -ne $Data.Net4Installed))) -and
        ($Iis.PatchState -eq 'NOT_APPLICABLE' -or $Iis.ApplicableKBs) -and
        (!$Data.HttpSysScope -or $Http.PatchState -eq 'NOT_APPLICABLE' -or $Http.TargetKB)
    $packages=@(); $covered=@(); $missing=@(); $unverified=@()
    $candidates=@()
    if ($Data.Baseline.KBs.Count) { $candidates+=$Data.Baseline.KBs }
    if ($osKB) { $candidates+=$osKB }
    foreach ($kb in $candidates) {
        $windows=$kb -eq $osKB
        # On build 14393 the Windows update also covers KB5134786 when IIS applies.
        # 14393 上仅在 IIS 适用时合并 KB5134786 与 KB5143581。
        $merged=$Data.Build -eq 14393 -and $kb -eq 'KB5134786' -and $osKB -eq 'KB5143581'
        if (!$merged -and $kb -notin $packages) { $packages+=$kb }
        $row=if ($windows) { $source | Where-Object KB -eq $original | Select-Object -First 1 }
            else { $Data.Updates | Where-Object KB -eq $kb | Select-Object -First 1 }
        $reliable=$Data.Elevated -and $row.Incomplete -eq $false -and $row.EvidenceConflict -eq $false
        if ($reliable -and $row.Found -and $row.CurrentState -eq 'INSTALLED' -and $row.EvidenceKB -and
            (!$row.Hotpatch -or $check.Restart -eq 'NOT_REQUIRED')) {
            if ($row.EvidenceKB -notin $covered) { $covered+=$row.EvidenceKB }
        } elseif (!$merged) {
            $old=if ($windows) { $check.PatchState -eq 'VULNERABLE_UNPATCHED' } else { Test-OutdatedBranch $Data $kb }
            if ($Data.Elevated -and (Test-NemesMissingUpdate $row) -and $old) { $missing+=$kb }
            else { $unverified+=$kb }
        }
    }
    $plan=[pscustomobject][ordered]@{
        KBs=$packages -join ', '; Count=$(if ($scopeKnown) { $packages.Count } else { $null })
        CoveredKBs=$covered -join ', '; MissingKBs=$missing -join ', '
        MissingCount=$(if ($scopeKnown -and !$unverified.Count) { $missing.Count } else { $null })
        UnverifiedKBs=$unverified -join ', '
    }
    if ($httpOnly -and $osKB -in $missing) {
        Add-Member -InputObject $plan -NotePropertyName HttpSysOnly -NotePropertyValue ([ordered]@{
            Target=$osKB; Original=$original; HotpatchKBs=$Data.HttpSysBaseline.HotpatchKBs
        })
    }
    $plan
}

# Keep the in-memory join index separate from the capped report and never export it.
# 在明细截断前计数，关联索引仅驻留内存，不包含原始请求、主机名或命令行。
function New-TraceIndex { @{ Tracks=@{}; Limited=$false } }

function Add-TracePoint($Index,$Kind,$Details,$When) {
    $signal=[string]$Details.Signal
    if (!$signal -and $Kind -in 'WebShell','File','MaliciousFile') { $signal='Drop' }
    if (!$signal) { return }
    $eventTime=$null
    if ($When) {
        try {
            $utc=([datetimeoffset]$When).UtcDateTime
            $specific=($signal -eq 'RequestIIS' -and $Details.AuthAnomaly -and $Details.Source -eq 'IISLog' -and $Details.Status -in '200','206') -or
                ($signal -eq 'RequestFramework' -and $Details.Source -eq 'IISLog' -and $Details.Status -match '^(2[0-9]{2}|500)$') -or
                ($signal -eq 'NetworkIOC' -and $Details.EventId -eq 3)
            $eventTime=@{Site=[uint32]$Details.SiteId;Guid=$Details.WorkerGuid;Specific=$specific
                ChainDuration=[long]$Details.ChainDurationMs
                Ms=[long][Math]::Floor(($utc.Ticks-621355968000000000L)/10000)
                Utc=$utc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[cultureinfo]::InvariantCulture); Worker=[long]$Details.WorkerPID}
        } catch { $Index.Limited=$true }
    }
    $n=if ($Details.Occurrences) { [long]$Details.Occurrences } else { 1 }
    $names=@(if ($signal -eq 'RequestBoth') { 'RequestFramework'; 'RequestIIS' } else { $signal }
        if ($signal -in 'RequestFramework','RequestIIS','RequestBoth') {
            foreach ($side in 'Framework','IIS') {
                if ($signal -in 'RequestBoth',("Request"+$side)) {
                    if ($Details.AuthAnomaly) { "AuthAnomaly$side" }
                    if ($Details.KeyExposure) { "KeyExposure$side" }
                }
            }
        }
        if ($signal -eq 'NetworkIOC' -and $Details.EventId -in 3,5156 -and [long]$Details.WorkerPID -gt 0) { 'Connection' }
    )
    foreach ($key in $names) {
        if (!$Index.Tracks[$key]) { $Index.Tracks[$key]=@{ Total=0L; Marks=[Collections.Generic.List[object]]::new() } }
        $track=$Index.Tracks[$key]
        $track.Total+=$n
        if ($eventTime) {
            if ($track.Marks.Count -ge 2048) { $Index.Limited=$true }
            else { $track.Marks.Add($eventTime) }
        }
    }
}

# Index specific requests by site so an interleaved record from another site
# cannot displace the relevant request. A temporal match alone stays a lead.
function Get-TraceSiteRows($Marks) {
    $sites=@{}
    foreach ($item in $Marks) {
        if (!$item.Site -or !$item.Specific) { continue }
        if (!$sites[$item.Site]) { $sites[$item.Site]=[Collections.Generic.List[object]]::new() }
        $sites[$item.Site].Add($item)
    }
    $sites
}

function Find-TracePrior($Rows,[long]$Before) {
    $lo=0; $hi=$Rows.Count
    while ($lo -lt $hi) {
        $mid=($lo+$hi) -shr 1
        if ($Rows[$mid].Ms -le $Before) { $lo=$mid+1 } else { $hi=$mid }
    }
    if ($lo) { $Rows[$lo-1] }
}

function Test-TraceScope($A,$B) {
    (!$A.Site -or !$B.Site -or $A.Site -eq $B.Site) -and
        (!$A.Worker -or !$B.Worker -or $A.Worker -eq $B.Worker) -and
        (!$A.Guid -or !$B.Guid -or $A.Guid -eq $B.Guid)
}

# Each outcome has at most one preceding anchor per signal pair.
function Join-TraceWindow($Tracks,$From,$To,[int]$Seconds,$Links) {
    $starts=$Tracks[$From].Times
    $ends=$Tracks[$To].Times
    if (!$starts.Count -or !$ends.Count) { return 0 }
    $i=0; $count=0; $latest=@{}
    foreach ($ev in $ends) {
        while ($i -lt $starts.Count -and $starts[$i].Ms -le $ev.Ms) {
            $latest[$starts[$i].Site]=$starts[$i]
            $i++
        }
        if (!$i) { continue }
        $anchor=$starts[$i-1]
        if ($ev.Site) {
            $anchor=$latest[$ev.Site]
            if (!$anchor) { $anchor=$latest[[uint32]0] }
        }
        if (!$anchor -or $ev.Ms-$anchor.Ms -gt 1000*$Seconds -or !(Test-TraceScope $anchor $ev)) { continue }
        if (!$count) { $Links.Add([ordered]@{From=$From;To=$To;FromUtc=$anchor.Utc;ToUtc=$ev.Utc
            SiteId=$anchor.Site;SameSite=($anchor.Site -gt 0 -and $ev.Site -eq $anchor.Site)}) }
        $count++
    }
    return $count
}

function Find-FrameworkTraceChain($Tracks) {
    if (!$Tracks.CompileChain.Times.Count) { return }
    $sites=Get-TraceSiteRows $Tracks.RequestFramework.Times
    foreach ($chain in $Tracks.CompileChain.Times) {
        if (!$chain.Guid -or !$sites[$chain.Site]) { continue }
        $req=Find-TracePrior $sites[$chain.Site] ($chain.Ms-$chain.ChainDuration)
        if ($req -and $chain.Ms-$req.Ms -le 120000 -and (Test-TraceScope $req $chain)) {
            return [ordered]@{From='RequestFramework';To='CompileChain';SiteId=$chain.Site
                WorkerGuid=$chain.Guid;FromUtc=$req.Utc;ToUtc=$chain.Utc}
        }
    }
}

function Find-IisTraceChain($Tracks) {
    $alerts=$Tracks.DefenderIIS.Times; $children=$Tracks.Child.Times; $access=$Tracks.AuthAnomalyIIS.Times
    if (!$children.Count -or !$access.Count) { return }
    $sites=Get-TraceSiteRows $access
    $recent=@{}; $j=0; $fallback=$null
    foreach ($conn in $Tracks.Connection.Times) {
        while ($j -lt $children.Count -and $children[$j].Ms -le $conn.Ms) {
            $recent[$children[$j].Worker]=$children[$j]
            $j++
        }
        if (!$conn.Worker) { continue }
        $child=$recent[$conn.Worker]
        if (!$child -or $conn.Ms-$child.Ms -gt 120000 -or !(Test-TraceScope $conn $child)) { continue }
        $site=[Math]::Max($child.Site,$conn.Site)
        $req=Find-TracePrior $sites[$site] $child.Ms
        $linked=[bool]$req
        if (!$req) { $req=Find-TracePrior $access $child.Ms }
        if (!$req -or $conn.Ms-$req.Ms -gt 120000 -or !(Test-TraceScope $req $child) -or !(Test-TraceScope $req $conn)) { continue }
        $lo=0; $hi=$alerts.Count
        while ($lo -lt $hi) {
            $mid=($lo+$hi) -shr 1
            if ($alerts[$mid].Ms -lt $req.Ms-2000) { $lo=$mid+1 } else { $hi=$mid }
        }
        $alert=$null
        if ($lo -lt $alerts.Count -and $alerts[$lo].Ms -le $req.Ms+120000 -and
            (Test-TraceScope $alerts[$lo] $req) -and (Test-TraceScope $alerts[$lo] $child) -and
            (Test-TraceScope $alerts[$lo] $conn)) { $alert=$alerts[$lo] }
        # A specific W3C request, an unusual child and a known outbound indicator
        # on the same site and Sysmon worker can corroborate without Defender.
        $strong=$linked -and $conn.Specific -and $child.Guid -and $child.Guid -eq $conn.Guid
        if (!$strong -and !$alert) { continue }
        $chain=[ordered]@{From='AuthAnomalyIIS';To='Connection';WorkerPID=$conn.Worker
            WorkerGuid=$conn.Guid;SiteId=$site;SameSite=$strong
            FromUtc=$req.Utc;AlertUtc=$alert.Utc;ChildUtc=$child.Utc;ToUtc=$conn.Utc}
        if ($strong) { return $chain }
        $fallback=$chain
    }
    $fallback
}

# Transfer the pool-derived site to Sysmon 3 only for a consistent GUID/PID pair.
function Set-TraceSites($Tracks) {
    $workers=@{}
    foreach ($key in 'Child','CompileChain','Connection') {
        foreach ($mark in $Tracks[$key].Marks) {
            if (!$mark.Guid -or !$mark.Worker) { continue }
            if (!$workers.ContainsKey($mark.Guid)) { $workers[$mark.Guid]=$mark; continue }
            $prior=$workers[$mark.Guid]
            if (!$prior -or $prior.Worker -ne $mark.Worker -or ($prior.Site -and $mark.Site -and $prior.Site -ne $mark.Site)) {
                $workers[$mark.Guid]=$null
            } elseif ($mark.Site) { $workers[$mark.Guid]=$mark }
        }
    }
    foreach ($track in $Tracks.Values) {
        foreach ($mark in $track.Marks) {
            if (!$mark.Guid -or !$workers.ContainsKey($mark.Guid)) { continue }
            if (!$workers[$mark.Guid]) {
                $mark.Guid=$null
                $mark.Worker=0L
            } elseif (!$mark.Site -and $workers[$mark.Guid].Worker -eq $mark.Worker) {
                $mark.Site=$workers[$mark.Guid].Site
            }
        }
    }
}

function Get-CveTrace($Index,$Gaps,$Side) {
    $t=$Index.Tracks
    $req="Request$Side"; $def="Defender$Side"
    $auth=[long]$t["AuthAnomaly$Side"].Total; $keys=[long]$t["KeyExposure$Side"].Total
    $requests=[long]$t[$req].Total; $defender=[long]$t[$def].Total; $weak=[long]$t["Weak$Side"].Total
    $limited=$Index.Limited
    foreach ($gap in $Gaps.Keys) {
        $area=($gap -split ' \| ',2)[0]
        if ($area -in 'Update','Boot','DLL','HttpSysScope') { continue }
        if ($Side -eq 'Framework' -and $area -eq 'CrashScope') { continue }
        if ($Side -eq 'IIS' -and $area -in 'ASPNET1309','Sysmon7') { continue }
        $limited=$true
    }
    $links=[Collections.Generic.List[object]]::new()
    $process=Join-TraceWindow $t $req Child 120 $links
    $network=Join-TraceWindow $t $req NetworkIOC 120 $links
    $matched=$process+$network+(Join-TraceWindow $t $req $def 120 $links)
    $strong=$false; $hostOnly=$false; $lead=0; $crash=0
    $direct=@($req,$def)
    if ($Side -eq 'Framework') {
        $chain=Find-FrameworkTraceChain $t
        if ($chain) { $strong=$true; $links.Add($chain) }
        else { $hostOnly=$t.CompileChain.Total -gt 0 }
        $lead=[long]$t.CompileLead.Total+[long]$t.Compiled.Total
        $process=[Math]::Max([long]$process,([long]$t.CompileChain.Total+[long]$t.CompileLead.Total))
        foreach ($name in 'CompileChain','CompileLead','Compiled') {
            $direct+=$name
            $matched+=Join-TraceWindow $t $req $name 120 $links
        }
    } else {
        $crash=[long]$t.Crash.Total
        $matched+=Join-TraceWindow $t $req Crash 120 $links
        $chain=Find-IisTraceChain $t
        if ($chain) { $strong=$chain.SameSite; $hostOnly=!$strong; $links.Add($chain) }
    }
    $follow=0
    foreach ($dest in 'Drop','Task','Exclusion','DefenderPayload') {
        $follow+=Join-TraceWindow $t $req $dest 300 $links
    }
    $state=if ($strong) { 'CORRELATED' }
        elseif ($hostOnly -or $auth+$keys+$defender+$lead+$matched+$follow -gt 0) { 'REVIEW' }
        elseif ($requests) { 'ATTEMPT' } elseif ($limited) { 'INCOMPLETE' } else { 'NO_INDICATORS' }
    if ($strong) {
        $attribution='SITE_LINKED'
        $why='同一站点与工作进程的证据相关，仍需核实历史配置和实际入口。'
        $whyEn='Site and worker evidence align. Verify the historical configuration and entry point.'
    } elseif ($hostOnly) {
        $attribution='HOST_ONLY'
        $why='主机行为高度可疑，未能将请求与同一站点和工作进程关联。'
        $whyEn='High host suspicion. The request could not be tied to the same site and worker.'
    } elseif ($state -in 'ATTEMPT','REVIEW') {
        $attribution='UNVERIFIED'
        $why='线索不足以确定利用入口。'
        $whyEn='The available indicators cannot establish the entry point.'
    } else {
        $attribution='NONE'
        $why='未建立漏洞利用关联。'
        $whyEn='No exploit correlation established.'
    }
    $advice=if ($strong -or $hostOnly) { '多项主机证据相关。立即保全日志、进程与文件，核实入侵路径及密钥影响。' }
        elseif ($keys) { '异常请求涉及配置资源。核实响应内容、授权及密钥影响，不能据此确认密钥泄露。' }
        elseif ($state -eq 'REVIEW' -and $Side -eq 'IIS') { '核对受保护资源的授权和响应，对照 IIS 故障、工作进程及防护记录。时间相近不能证明绕过。' }
        elseif ($state -eq 'REVIEW') { '对照站点请求、正常发布、编译及子进程记录，核实防护动作和执行结果。' }
        elseif ($requests) { '仅发现可疑请求。请对照站点、WAF 和终端证据核实是否执行。' }
        elseif ($limited) { '部分历史证据不可用，请从集中日志或终端平台补证。' }
        else { '本次检查范围内未发现专项线索，不能排除历史利用。' }
    $refs=@(foreach ($k in $direct) { if ($t[$k].Total) { $k } }
        foreach ($link in $links) { "$($link.From) → $($link.To) @ $($link.ToUtc)" })
    $coverage=if ($limited) { 'LIMITED' } else { 'COMPLETE' }
    $desc=$NemesLabelsZh.IncidentState[$state]; $cover=$NemesLabelsZh.CoverageState[$coverage]
    [ordered]@{ IncidentState=$state; IncidentStateZh=$desc; IncidentStateEn=Get-CheckEnglish $desc
        CoverageState=$coverage; CoverageStateZh=$cover; CoverageStateEn=Get-CheckEnglish $cover
        Attribution=$attribution; AttributionZh=$why; AttributionEn=$whyEn
        RequestCount=$requests; DefenderCount=$defender; WeakCount=$weak; CrashCount=$crash
        AuthCount=$auth; KeyExposureCount=$keys; NetworkCount=$network; ProcessCount=$process
        FollowOnCount=$follow; CorrelationCount=$matched+$follow+[int]$strong
        IncidentAdvice=$advice; IncidentAdviceEn=Get-CheckEnglish $advice; EvidenceRefs=$refs -join ' · '; Links=$links.ToArray() }
}


# Only existing site/worker chains can establish a correlated incident.
# 不将外部请求直接关联到本机进程，也不把通用情报归给某个漏洞。
function Add-LogTrace($Data,[string]$Side,$Trace) {
    $hunt=$Data.Hunt
    $row=$hunt.$Side
    $http=$Side -eq 'HttpSys'
    $limited=$hunt.Limited -or ($http -and !$hunt.HttpSysCoverage) -or $Trace.CoverageState -eq 'LIMITED'
    if ($http) {
        $Trace=[ordered]@{Attribution='NONE'; AttributionZh='未建立漏洞利用关联。'
            AttributionEn='No exploit correlation established.'; EvidenceRefs=''; Links=@()
            RequestCount=0; DefenderCount=0; WeakCount=0; CrashCount=0; AuthCount=0
            KeyExposureCount=0; NetworkCount=0; ProcessCount=0; FollowOnCount=0; CorrelationCount=0}
    }
    $added=[math]::Max(0,([int]$row.Attempts-[int]$row.Existing))
    $total=[long]$Trace.RequestCount+$added
    $blocked=[math]::Min([long]$row.Blocked,$total)
    $review=[int]$row.Review
    $state=if ($Trace.IncidentState -in 'CORRELATED','REVIEW') { $Trace.IncidentState }
        elseif ($review) { 'REVIEW' }
        elseif ($blocked -and $blocked -eq $total) { 'BLOCKED' }
        elseif ($total) { 'ATTEMPT' }
        elseif ($limited) { 'INCOMPLETE' }
        else { 'NO_INDICATORS' }
    $response=if ($state -eq 'CORRELATED') { '多项主机证据相关。立即保全日志、进程与文件，核实入侵路径及密钥影响。' }
        elseif ($state -eq 'BLOCKED') { '仅见明确的拦截记录。核对同一时段的源站和其他入口，拦截一条请求不能排除其他尝试。' }
        elseif ($state -eq 'REVIEW' -and $http) { '疑似异常的 HTTP.sys 响应。保全代理和源站日志，核对请求范围、响应边界与返回内容，评估敏感数据是否外泄。' }
        elseif ($state -eq 'REVIEW' -and ($Trace.KeyExposureCount -or $Trace.Attribution -eq 'HOST_ONLY')) { $Trace.IncidentAdvice }
        elseif ($state -in 'REVIEW','ATTEMPT' -and $Side -eq 'IIS') { '核实同一资源的身份、授权策略与源站响应，排除正常登录和重定向。' }
        elseif ($state -in 'REVIEW','ATTEMPT' -and $Side -eq 'Framework') { '核对请求与源站响应，结合编译、页面变更和工作进程活动复查。' }
        elseif ($state -eq 'INCOMPLETE' -and $http) { '缺少可核对的 HTTP/2 范围请求和响应字段。请补充同一时段的代理或网关日志。' }
        elseif ($http) { '核对 HTTP.sys 使用情况和代理、源站响应记录。仅凭访问日志无法确认内存泄露。' }
        else { $Trace.IncidentAdvice }
    $advice=@($response)
    if ($Side -eq 'Framework' -and $Data.Exposure.MachineKey -eq 'SHARED') {
        $advice+='复核共享 MachineKey 的应用边界和访问权限。如确认泄露，协调轮换密钥并使旧票据失效。'
    }
    if ($Side -eq 'Framework' -and $hunt.ViewState) {
        $advice+='复核 ViewState 异常与发布记录、请求校验失败和会话活动。如确认密钥泄露，协调轮换。'
    }
    if ($http -or $Trace.IncidentState -ne $state) {
        $Trace.IncidentAdvice=$response
        $Trace.IncidentAdviceEn=Get-CheckEnglish $response
    }
    if ($added) {
        if ($Trace.Attribution -eq 'NONE') {
            $Trace.Attribution='UNVERIFIED'
            $Trace.AttributionZh='仅见日志线索，不能据此认定利用成功。'
            $Trace.AttributionEn=Get-CheckEnglish $Trace.AttributionZh
        }
        $Trace.EvidenceRefs="Hunt.$Side ($added) $($Trace.EvidenceRefs)".Trim()
    }
    $Trace.ResponseZh=$advice -join ' '
    $Trace.ResponseEn=($advice | ForEach-Object { Get-CheckEnglish $_ }) -join ' '
    $Trace.RequestCount=$total
    $Trace.Blocked=$blocked
    $Trace.Review=$review
    $Trace.CoverageState=if ($limited) { 'LIMITED' } else { 'COMPLETE' }
    $Trace.IncidentState=$state
    foreach ($key in 'IncidentState','CoverageState') {
        $value=$NemesLabelsZh[$key][$Trace[$key]]
        $Trace[$key+'Zh']=$value
        $Trace[$key+'En']=Get-CheckEnglish $value
    }
    $Trace
}


# 只依据补丁与生效证据判定修复。保留旧版退出码供既有汇总脚本使用。
function New-CheckVerdict([string]$State,[string]$Zh,[string]$En) {
    [pscustomobject][ordered]@{State=$State; Zh=$Zh; En=$En}
}

function Get-RemediationVerdict([object[]]$Checks) {
    $states=@($Checks | ForEach-Object { $_.PatchState })
    if ('VULNERABLE_UNPATCHED' -in $states -or 'PATCHED_STALE_WORKER' -in $states) {
        return New-CheckVerdict FAIL '漏洞修复未完成' 'Remediation incomplete'
    }
    if ('PATCHED_PENDING_RESTART' -in $states) {
        return New-CheckVerdict FAIL '漏洞修复未完成，需整机重启' 'Remediation incomplete. Full reboot required.'
    }
    $applies=$false
    foreach ($check in $Checks) {
        if ($check.PatchState -eq 'NOT_APPLICABLE') { continue }
        if ($check.PatchState -ne 'PATCHED' -or $check.Restart -notin 'VERIFIED','NOT_REQUIRED') {
            return New-CheckVerdict REVIEW '漏洞修复待确认' 'Remediation needs review'
        }
        $applies=$true
    }
    if ($applies) { return New-CheckVerdict PASS '漏洞修复完成' 'Vulnerability remediation complete' }
    if ($Checks.Count -eq 1) { return New-CheckVerdict PASS '不涉及' 'Not applicable' }
    New-CheckVerdict PASS '无适用漏洞' 'No applicable vulnerabilities'
}

function Get-IntrusionVerdict([string]$State) {
    if ($State -in 'CORRELATED','MALICIOUS_FILE') {
        return New-CheckVerdict FAIL '检测到入侵线索，需要联系安全人员' 'Intrusion indicators detected. Contact security.'
    }
    if ($State -eq 'NO_INDICATORS') { return New-CheckVerdict PASS '入侵线索检查完成' 'Intrusion check complete' }
    New-CheckVerdict REVIEW '入侵线索待确认' 'Intrusion indicators need review'
}

function Add-CheckVerdicts($Result) {
    $checks=@($Result.Framework,$Result.IIS,$Result.HttpSys)
    $Result.RemediationVerdict=Get-RemediationVerdict $checks
    $Result.IntrusionVerdict=Get-IntrusionVerdict $Result.IncidentState
    foreach ($check in $checks) {
        Add-Member -InputObject $check -NotePropertyMembers @{
            RemediationVerdict=Get-RemediationVerdict @($check)
            IntrusionVerdict=Get-IntrusionVerdict $check.IncidentState
        }
    }
}

# Explain the latest outcome in both the per-CVE cards and the overall advice.
# 只有补丁清单和版本共同确认缺失，才直接提示重新安装。合并更新只在总览提示一次。
function Add-NemesInstallGuidance($Data,$Result) {
    $missing=$Result.Plan.MissingKBs -split ',\s*'
    $seen=@{}
    foreach ($side in 'Framework','IIS','HttpSys') {
        $check=$Result[$side]
        if ($check.PatchState -in 'NOT_APPLICABLE','PATCHED') { continue }
        $source=if ($side -eq 'Framework') { 'Updates' } else { $side+'Updates' }
        foreach ($row in $Data.$source) {
            $kb=if ($row.FailureKB) { $row.FailureKB } elseif ($row.EvidenceKB) { $row.EvidenceKB } else { $row.KB }
            $target=if ($check.TargetKB) { $check.TargetKB } else { $kb }
            if ($row.InstallOutcome -eq 'FAILED' -and $target -in $missing) {
                $title='安装失败，需重新安装'
                $note='安装失败。请先解决失败原因，按修复方案核对前置条件并重新安装适用补丁。'
            } elseif ($row.InstallOutcome -in 'FAILED','FAILED_REVIEW') {
                $title='安装失败，后续安装结果待确认'
                $note='安装失败。请核实后续是否安装成功，若仍未成功，请排除故障后重新安装适用补丁。'
            } elseif ($row.InstallOutcome -eq 'ROLLED_BACK') {
                $title='补丁已卸载或回滚'
                $note='已卸载或回滚。请核对替代更新，若仍缺少修复，请重新安装适用补丁。'
            } else { continue }
            if ($check.PatchState -in 'UNKNOWN','VULNERABLE_UNPATCHED') {
                $check.PatchStateZh=$title
                $check.PatchStateEn=Get-CheckEnglish $title
            }
            if ($check.InstallReadiness -and !$check.PrerequisiteAdvice) {
                Add-Member -InputObject $check -NotePropertyMembers @{
                    PrerequisiteAdvice=$check.Advice
                    PrerequisiteAdviceEn=$check.AdviceEn
                }
            }
            $english=Get-CheckEnglish $note
            $check.Advice="$kb $note $($check.Advice)"
            $check.AdviceEn="$kb $english $($check.AdviceEn)"
            if (!$seen[$kb]) {
                $seen[$kb]=$true
                $Result.Advice+=" $kb $note"
                $Result.AdviceEn+=" $kb $english"
            }
        }
    }
}

function Get-Decision($Data) {
    $index=$Data._TraceIndex
    if (!$index) {
        $index=New-TraceIndex
        foreach ($f in $Data.Findings) { Add-TracePoint $index $f.Kind $f.Details $f.Utc }
    }
    Set-TraceSites $index.Tracks
    foreach ($track in $index.Tracks.Values) { $track.Times=@($track.Marks | Sort-Object { $_.Ms }) }
    $netTrace=Add-LogTrace $Data Framework (Get-CveTrace $index $Data.Gaps Framework)
    $iisTrace=Add-LogTrace $Data IIS (Get-CveTrace $index $Data.Gaps IIS)
    $httpTrace=Add-LogTrace $Data HttpSys $null
    $traceStates=@($netTrace.IncidentState,$iisTrace.IncidentState,$httpTrace.IncidentState)
    $hostLinks=[Collections.Generic.List[object]]::new()
    foreach ($src in 'Child','NetworkIOC','DefenderPayload') {
        foreach ($dest in 'Drop','Task','Exclusion') { [void](Join-TraceWindow $index.Tracks $src $dest 300 $hostLinks) }
    }
    $old = @($Data.Disk | Where-Object State -eq 'OLD').Count
    $diskUnknown = !$Data.Disk.Count -or @($Data.Disk | Where-Object State -ne 'FIXED').Count
    $stale = @($Data.Workers | Where-Object State -eq 'OLD').Count
    $unknownWorker = @($Data.Workers | Where-Object State -ne 'FIXED').Count
    $patchGaps = @($Data.Gaps.Keys | Where-Object { $_ -match '^(Host|Update|DLL|Boot) \|' }).Count
    $foundKBs = @($Data.Updates | Where-Object Found | ForEach-Object KB)
    $allUpdates = $Data.Baseline -and $Data.Baseline.KBs.Count -and
        !@($Data.Baseline.KBs | Where-Object { $_ -notin $foundKBs }).Count
    $noFramework=$Data.FrameworkInstalled -eq $false -and $Data.Net35Known -eq $true -and $Data.Net35 -eq $false -and
        $Data.Net4Installed -eq $false -and $Data.Elevated -and !$Data.Baseline.KBs.Count -and !$Data.Disk.Count -and
        !($Data.Gaps.Keys -like 'DLL | *') -and !@($Data.Workers | Where-Object State -ne 'NOT_APPLICABLE').Count
    $component = if ($noFramework) { 'NOT_APPLICABLE' } elseif ($old) { 'OLD' } elseif ($diskUnknown -or ($Data.Gaps.Keys -like 'DLL | *')) { 'UNKNOWN' } else { 'FIXED' }
    $runtime = if ($stale) { 'OLD' }
        elseif ($noFramework -and $Data.Workers.Count -and !($Data.Gaps.Keys -like 'Worker | *')) { 'NOT_APPLICABLE' }
        elseif ($unknownWorker -or ($Data.Gaps.Keys -like 'Worker | *')) { 'UNKNOWN' }
        elseif (!$Data.Workers.Count) { 'NO_WORKER' } else { 'FIXED' }
    $patch = if ($noFramework) { 'NOT_APPLICABLE' }
        elseif ($old -or ($stale -and ($diskUnknown -or !$allUpdates))) { 'VULNERABLE_UNPATCHED' }
        elseif ($allUpdates -and !$diskUnknown -and $Data.Restart -eq 'PENDING') { 'PATCHED_PENDING_RESTART' }
        elseif ($stale) { 'PATCHED_STALE_WORKER' }
        elseif (!$Data.Baseline -or !$Data.Elevated -or $patchGaps -or $diskUnknown -or
                $Data.Restart -ne 'VERIFIED' -or !$allUpdates) { 'UNKNOWN' }
        else { 'PATCHED' }

    $signals = 0
    foreach ($k in $Data.Counts.Keys) { if ($k -ne 'Inventory') { $signals += $Data.Counts[$k] } }
    $coverage = if ($Data.Gaps.Count) { 'LIMITED' } else { 'COMPLETE' }
    $incident = if ($Data.Counts.Incident -or $iisTrace.Attribution -eq 'HOST_ONLY' -or 'CORRELATED' -in $netTrace.IncidentState,$iisTrace.IncidentState) { 'CORRELATED' }
        elseif ($Data.Counts.MaliciousFile) { 'MALICIOUS_FILE' }
        elseif ($signals -gt [int]$Data.Counts.Request -or 'REVIEW' -in $traceStates -or $Data.Hunt.Shared.Attempts) { 'REVIEW' }
        elseif ('BLOCKED' -in $traceStates -and 'ATTEMPT' -notin $traceStates -and $signals -eq [int]$Data.Hunt.NewBlocked) { 'BLOCKED' }
        elseif ($signals) { 'ATTEMPT' }
        elseif (@($Data.Gaps.Keys | Where-Object { $_ -notmatch '^(DLL|Update|Boot) \|' }).Count) { 'INCOMPLETE' }
        else { 'NO_INDICATORS' }
    $iis=Get-IisDecision $Data
    $os=$iis.PatchState
    $auditGap=@($Data.Gaps.Keys | Where-Object { $_ -notmatch '^(HashScope|QueryScope|DefenderScope|NetworkScope|AuthScope|TraceScope|CrashScope) \|' }).Count
    if ($incident -eq 'CORRELATED') {
        $rank='紧急'; $code=5; $action='存在关联入侵线索。立即保全证据并启动应急复核，评估隔离和 MachineKey 轮换。'
    } elseif ($incident -eq 'MALICIOUS_FILE') {
        $rank='紧急'; $code=5; $action='文件哈希命中已知恶意样本。请立即保全证据，核对文件来源、隔离状态及执行记录。'
    } elseif ($Data.WebServiceInstalled -eq $false -and $patch -eq 'VULNERABLE_UNPATCHED') {
        $rank='警告'; $code=6; $action='未安装 IIS 万维网发布服务（W3SVC），发现低于修复基线的 .NET 组件。仍需更新组件，并核对其他使用 ASP.NET 运行时编译的应用。'
    } elseif ($Data.WebServiceInstalled -ne $true -and !$Data.Elevated) {
        $rank='待核实'; $code=2; $action='本次未取得管理员权限，无法核实 IIS 与补丁状态。请以管理员身份重新运行自查。'
    } elseif ($null -eq $Data.WebServiceInstalled) {
        $rank='待核实'; $code=2; $action='无法确认 IIS Web 服务安装状态。请核对服务、角色和访问权限，再评估组件风险。'
    } elseif ($noFramework -and $signals) {
        $rank='待核实'; $code=2; $action='请保全日志和主机证据，复核下方线索。'
    } elseif ($patch -eq 'PATCHED' -and $signals) {
        $rank='待核实'; $code=2; $action='补丁与整机重启已核实。请保全日志和主机证据，按下方线索逐项复核。'
    } elseif ($Data.WebServiceInstalled -eq $false) {
        # Keep historical coverage gaps visible separately from local remediation.
        # 无 Web 服务器时单独保留历史审计缺口，不影响已核实的本机整改结果。
        if ((Get-IisScope $Data) -eq 'APPLICABLE') {
            $rank='待核实'; $code=2; $action='IIS Web 角色与 W3SVC 证据不一致。请核对角色和服务状态，仍须检查适用的 Windows 安全更新。'
        } elseif ($os -ne 'NOT_APPLICABLE') {
            $rank='待核实'; $code=2; $action='未安装 W3SVC，但 IIS Web 角色或工作进程状态仍需核实。请核对 Windows 功能、IIS 组件和进程清单。'
        } elseif ($Data.IISInstalled -eq $true -and ($noFramework -or $patch -eq 'PATCHED')) {
            $rank='通过'; $code=0; $action=$iis.Advice
        } elseif ($noFramework) {
            $rank='通过'; $code=0; $action='未安装 .NET Framework 和 IIS Web 服务，两项均不适用，无需安装对应补丁。历史审计覆盖单独列示。'
        } elseif (!$Data.Baseline.KBs.Count) {
            $rank='待核实'; $code=2; $action='未能确认 .NET Framework 的安装状态或适用版本。请核对组件记录、支持范围和访问权限。'
        } elseif ($patch -eq 'PATCHED') {
            $rank='通过'; $code=0; $action='本机整改通过。未安装 IIS Web 服务器和 W3SVC，适用的 .NET 更新、组件版本和补丁后整机重启均已核实。历史审计覆盖单独列示。'
        } else {
            $rank='待核实'; $code=2
            $action=if (!$allUpdates) { '未安装 W3SVC。尚未确认全部适用更新，请查看未核实的基线 KB 和安装记录。' }
                elseif ($component -ne 'FIXED') { '未安装 W3SVC，适用更新已登记。请按磁盘组件缺口核对 System.Web.dll 的版本和读取权限。' }
                elseif ($Data.Restart -eq 'PENDING') { '未安装 W3SVC。适用更新在本次启动后安装，请安排整机重启后复查。' }
                elseif ($Data.Restart -ne 'VERIFIED') { '未安装 W3SVC，适用更新已登记，磁盘组件达标。仅重启顺序未确认，请查看各 KB 的安装与启动时间。' }
                else { '未安装 W3SVC，磁盘组件和重启顺序已核实。请查看系统与补丁采集缺口。' }
        }
    } elseif ($noFramework -and $auditGap) {
        $rank='待核实'; $code=2; $action='IIS 更新已核实，请复核审计缺口。'
    } elseif ($noFramework) {
        $rank='已修复'; $code=0; $action='未安装 .NET Framework。IIS 更新和 Windows 版本已核实。'
    } elseif ($patch -eq 'VULNERABLE_UNPATCHED') {
        $rank='高危'; $code=1; $action='发现低于修复基线的组件。核对适用 .NET 更新，完成整机重启后复查。'
    } elseif ($patch -eq 'PATCHED_PENDING_RESTART') {
        $rank='较高'; $code=4; $action='适用更新安装在本次启动之后。请按下方更新编号核对时间，安排整机重启后复查。'
    } elseif ($patch -eq 'PATCHED_STALE_WORKER') {
        $rank='较高'; $code=4; $action='请按进程号核对加载记录、模块路径和版本，确认旧模块来源并复查工作进程。'
    } elseif ($allUpdates -and !$diskUnknown -and $Data.Restart -eq 'UNKNOWN') {
        $rank='待核实'; $code=2; $action='无法确认更新和开机的先后顺序。请按更新编号核对安装记录和上次整机启动时间。'
    } elseif ($patch -eq 'PATCHED' -and $runtime -eq 'UNKNOWN') {
        $rank='待核实'; $code=2; $action='重启顺序已核实，工作进程加载版本仍待确认。请按进程号核对模块加载记录。'
    } elseif ($patch -eq 'PATCHED' -and ($Data.AspNet -ne '有相关配置' -or $auditGap)) {
        $rank='待核实'; $code=2; $action='补丁与整机重启已核实。请按下方采集缺口和应用范围补证。'
    } elseif ($patch -ne 'PATCHED') {
        $rank='待核实'; $code=2; $action='核对适用范围、补丁证据和采集缺口，结合 HIDS、EDR、WAF 与变更记录复核线索。'
    } elseif ($Data.Gaps.Count) {
        $rank='已修复'; $code=0; $action='补丁与整机重启已核实。部分内容超出检查范围，请查看缺口并用终端或集中日志补证。'
    } else {
        $rank='已修复'; $code=0; $action='补丁与重启证据符合基线，本次范围内未发现入侵线索。保留报告并复核外部审计记录。'
    }
    if ($code -ne 5 -and $Data.WebServiceInstalled -eq $true) {
        if ($os -eq 'VULNERABLE_UNPATCHED') {
            $action=if ($code -eq 1) { '.NET 和 IIS 均低于修复基线。按各自适用的 KB 完成更新后，整机重启并复查。' } else { $iis.Advice }
            $rank='高危'; $code=1
        } elseif ($code -ne 1 -and $os -eq 'PATCHED_PENDING_RESTART') {
            $rank='较高'; $code=4; $action=$iis.Advice
        } elseif ($code -notin 1,4 -and $os -eq 'UNKNOWN') {
            $rank='待核实'; $code=2
            $action=if ($noFramework) { $iis.Advice }
                elseif ($patch -eq 'PATCHED') { '.NET 更新已生效，IIS 更新仍需核实。请核对 Windows 补丁、系统版本和重启证据。' }
                else { '.NET 和 IIS 均需核实。请按两项结果分别核对组件、更新和整机重启证据。' }
        } elseif ($code -eq 0 -and $Data.WebServerFeatureInstalled -eq $false) {
            $rank='待核实'; $code=2; $action='IIS Web 角色与 W3SVC 证据不一致。请核对角色和服务状态，仍须检查适用的 Windows 安全更新。'
        } elseif ($code -eq 0 -and $os -eq 'PATCHED' -and !$noFramework) {
            $action='.NET 和 IIS 两项修复均已核实。保留报告，另行核对历史审计覆盖。'
        }
    }
    # Only the reason for review changes. Keep exit code 2 and any urgent verdict.
    # 仅在所有适用修复已核实时区分入侵复核，保留退出码及更高优先级的结论。
    $http=Get-HttpSysDecision $Data $iis
    $httpState=if (!$Data.HttpSysScope -and !$Data.HttpSysBaseline) { 'NOT_APPLICABLE' } else { $http.PatchState }
    if ($code -notin 1,5) {
        if ($httpState -eq 'VULNERABLE_UNPATCHED') {
            $rank='高危'; $code=1; $action=$http.Advice
        } elseif ($code -notin 4,6 -and $httpState -eq 'PATCHED_PENDING_RESTART') {
            $rank='较高'; $code=4; $action=$http.Advice
        } elseif ($code -eq 0 -and $httpState -eq 'PATCHED') {
            $action='全部适用更新和重启要求均已核实。请保留报告并复核历史审计覆盖。'
        } elseif ($code -notin 4,6 -and $httpState -eq 'UNKNOWN') {
            $rank='待核实'; $code=2; $action=$http.Advice
        }
    }
    $patched=$httpState -in 'PATCHED','NOT_APPLICABLE' -and (
        ($Data.WebServiceInstalled -eq $true -and $os -eq 'PATCHED' -and
        ($noFramework -or $patch -eq 'PATCHED') -and $Data.WebServerFeatureInstalled -ne $false) -or
        ($Data.WebServiceInstalled -eq $false -and ($patch -eq 'PATCHED' -or ($noFramework -and $httpState -eq 'PATCHED')) -and $os -eq 'NOT_APPLICABLE'))
    $incidentReview=$incident -in 'REVIEW','ATTEMPT','BLOCKED' -or
        ($incident -eq 'INCOMPLETE' -and @($Data.Gaps.Keys -notlike 'Worker | *').Count)
    if (($code -eq 2 -or ($code -eq 0 -and $Data.HttpSysScope -eq 'APPLICABLE')) -and $patched -and $incidentReview) {
        $rank=if ($incident -eq 'BLOCKED') { '补丁修复完成，仅见被拦截的请求' }
            elseif ($incident -eq 'ATTEMPT' -and $Data.Hunt.NewAttempts) { '补丁修复完成，存在攻击尝试，入侵线索待核实' }
            else { '补丁修复完成，入侵线索待核实' }
        $action=if ($runtime -eq 'UNKNOWN') { '适用补丁和重启要求均已核实。工作进程加载版本仍待确认，请核对模块加载记录，保全日志并复核入侵线索。' }
            elseif ($incident -eq 'INCOMPLETE') { '适用补丁和重启要求均已核实。入侵排查存在采集缺口，请用集中日志或终端记录补证。' }
            elseif ((!$noFramework -and $Data.Restart -eq 'VERIFIED') -or $iis.Restart -eq 'VERIFIED') { '补丁与整机重启已核实。请保全日志和主机证据，按下方线索逐项复核。' }
            else { '适用补丁和重启要求均已核实。请保全日志和主机证据，逐项复核可疑线索。' }
    }
    if ($signals -and $code -ne 5 -and ($httpState -notin 'PATCHED','NOT_APPLICABLE' -or (!$noFramework -and $patch -ne 'PATCHED') -or $null -eq $Data.WebServiceInstalled -or ($Data.WebServiceInstalled -and $os -ne 'PATCHED'))) {
        $action+=" 另有 $signals 条线索需复核，请先保全日志和主机证据。"
    }
    $result=[ordered]@{ Risk=$rank; ExitCode=$code; Advice=$action; RiskEn=Get-CheckEnglish $rank; AdviceEn=Get-CheckEnglish $action
        Framework=Get-FrameworkDecision $Data $patch; IIS=$iis; HttpSys=$http; Plan=Get-StandardPlan $Data $patch $iis $http }
    $combined=Get-CombinedUpdate $Data $result
    if ($combined) {
        $result.CombinedUpdate=$combined
        $result.Advice+=" $($combined.Zh)"
        $result.AdviceEn+=" $($combined.En)"
    }
    $result.HostLinks=$hostLinks.ToArray()
    Add-Member -InputObject $result.Framework -NotePropertyMembers $netTrace
    Add-Member -InputObject $result.IIS -NotePropertyMembers $iisTrace
    Add-Member -InputObject $result.HttpSys -NotePropertyMembers $httpTrace
    $states=[ordered]@{ PatchState=$patch; ComponentState=$component; RuntimeState=$runtime; IncidentState=$incident; CoverageState=$coverage }
    foreach ($key in $states.Keys) {
        $value=$states[$key]
        $result[$key]=$value
        $result["${key}Zh"]=$NemesLabelsZh[$key][$value]
        $result["${key}En"]=Get-CheckEnglish $NemesLabelsZh[$key][$value]
    }
    Add-NemesInstallGuidance $Data $result
    Add-CheckVerdicts $result
    [pscustomobject]$result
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

function Read-Registry([string]$Key,[int]$NdpBits=0) {
    if ($NdpBits -in 32,64) {
        if ($Key -notmatch '^HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\(v3\.5|v4\\(Full|Client))$') { throw 'NDP path' }
        $view=if ($NdpBits -eq 32) { [Microsoft.Win32.RegistryView]::Registry32 } else { [Microsoft.Win32.RegistryView]::Registry64 }
        $root=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,$view)
        $sub=$null
        try {
            $sub=$root.OpenSubKey($Key.Substring(6),$false)
            if ($null -ne $sub) {
                $opt=[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
                $install=$sub.GetValue('Install',$null,$opt)
                $release=if (!$Key.EndsWith('\v3.5')) { $sub.GetValue('Release',$null,$opt) }
                if (($null -ne $install -and $install -isnot [int]) -or ($null -ne $release -and $release -isnot [int])) { throw 'NDP value' }
                @{Install=$install;Release=$release;Version=$sub.GetValue('Version',$null,$opt)}
            }
        } finally {
            if ($sub) { $sub.Dispose() }
            $root.Dispose()
        }
        return
    }
    if (Test-Path -LiteralPath $Key -ErrorAction Stop) { Get-ItemProperty -LiteralPath $Key -ErrorAction Stop }
}

# BEGIN MANAGED DOWNLOADS
$NemesCatalog = @'
[
  {"KB":"KB5134638","Build":14393,"MinimumUBR":null,"Product":"Client","Name":"windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu","UpdateID":"06a4ec28-9236-491e-a6f2-0183d6bdf169","Size":13031905,"Digest":"HFCcmscmw0nmaZ5ARnzR8wy2Vo0=","SHA256":"5B96D498CCACE67A24E9C842F989178DB157CDE47989816135F0D42714D96A24","Prerequisites":[],"MinimumSSU":9773,"WsusPayload":{"ParentID":"06a4ec28-9236-491e-a6f2-0183d6bdf169","ParentRevision":200,"ParentKB":"KB5134638","UpdateID":"8b4bd32c-7674-469e-9487-6e60ba9ca280","RevisionNumber":200,"Name":"Windows10.0-KB5134638-x64.cab","Size":12890752,"Digest":"2hOalS1goKOuFiUbKLyl8liW9kc=","SHA256":"0B6757D27F7B1AA8CF6F6A2623599FE69CC1F3A2A3DAA35302F83445DAE4B7D5"}},
  {"KB":"KB5062560","Build":14393,"MinimumUBR":8246,"Product":"Client","Name":"windows10.0-kb5062560-x64_eab2ba1274fcf4fc3169e7dcfff8be1aeca1de08.msu","UpdateID":"93670420-dcad-46a0-a52d-d311f29a2062","Size":1756681042,"Digest":"6rK6EnT89Pwxaefc//i+Guyh3gg=","SHA256":"5F75072A07E36090671C945684C23C72A8F53345507048AE3CCC934E443103AB","Prerequisites":[],"WsusPayload":{"ParentID":"93670420-dcad-46a0-a52d-d311f29a2062","ParentRevision":200,"ParentKB":"KB5062560","UpdateID":"2ee3c523-6fc5-469e-a030-05f8ceca8f78","RevisionNumber":200,"Name":"windows10.0-kb5062560-x64.cab","Size":1754342874,"Digest":"/SpMCzuor9D19+M+6dGIuzWfMhk=","SHA256":"94465851DC343326F08CCCAC5C09C87B17558FB63B0F9F94C15E894FA36FB95B"}},
  {"KB":"KB5134786","Build":14393,"Product":"Client","UpdateID":"1f766f25-02c7-4169-afa6-6a02aecebba5","Name":"windows10.0-kb5134786-x64_1498fc079b1f3c70dc69653c435792a33b606c28.msu","Digest":"FJj8B5sfPHDcaWU8Q1eSoztgbCg=","SHA256":"AB69D65887234B379F8ED43F54F2CA5D57A8187EE1AA06A6B3A4250E9A157678","Size":1735622323,"Prerequisites":["KB5062560"],"WsusPayload":{"ParentID":"1f766f25-02c7-4169-afa6-6a02aecebba5","ParentRevision":200,"ParentKB":"KB5134786","UpdateID":"242aecac-aa48-4101-a583-7ff6439f9354","RevisionNumber":200,"Name":"windows10.0-kb5134786-x64.cab","Size":1733079917,"Digest":"4PUlnTB3qoGBtURxN7ry9YQItD0=","SHA256":"4AB845EA4A30E5562934FDBE07910C5D76C0607458E63C1675256C7216B0580E"},"Recommended":["KB5134638"]},
  {"KB":"KB5137295","Build":14393,"Product":"Client","UpdateID":"b2721612-b78b-47b2-8db5-a7dd4c76d161","Name":"windows10.0-kb5137295-x64-ndp48_eb1ccfedc79b8ab6da4e1084f3139ee6e71c2205.msu","Digest":"6xzP7cebirbaThCE8xOe5uccIgU=","SHA256":"C96691F96104E025DCAFF0DAFF9C1068DE467095481CA86968C2A3A772B98AFA","Size":64113632,"Prerequisites":[],"WsusPayload":{"ParentID":"b2721612-b78b-47b2-8db5-a7dd4c76d161","ParentRevision":201,"ParentKB":"KB5137295","UpdateID":"9ce94962-0528-40c7-be8b-e51d017cb675","RevisionNumber":201,"Name":"Windows10.0-KB5137295-x64-NDP48.cab","Size":63973741,"Digest":"H9Vm3Kbsw3zdfwFO10TlYjmujTk=","SHA256":"732991A0291710482A41EED1E73CCBB512105D25C50F306B9194E54444FEE9EB"}},
  {"KB":"KB5143581","Build":14393,"Product":"Client","UpdateID":"92d57017-82d3-4fce-89f9-b23d7370992c","Name":"windows10.0-kb5143581-x64_a44a2f58c9a7b0d1d7a623987553c969d24fec47.msu","Digest":"pEovWMmnsNHXpiOYdVPJadJP7Ec=","SHA256":"5FC87B785FAD3EAA1B4D1D19978401A04BCC30533DCB220BC313EC8D7EC24667","Size":1735390582,"Prerequisites":["KB5062560"],"Supersedes":"KB5134786","WsusPayload":{"ParentID":"92d57017-82d3-4fce-89f9-b23d7370992c","ParentRevision":200,"ParentKB":"KB5143581","UpdateID":"6ae8e21e-4243-4988-a0c3-6c1c3577eb4b","RevisionNumber":200,"Name":"windows10.0-kb5143581-x64.cab","Size":1732850038,"Digest":"sUVLFhL9Lb+jmEh6O5fsvspHFZI=","SHA256":"AB4F6CB71D930ED7550946487AD6654E6E334C2F56A586743CDC786F6FDE592D"},"Recommended":["KB5134638"]},
  {"KB":"KB5005112","Build":17763,"MinimumUBR":null,"Product":"Client","Name":"windows10.0-kb5005112-x64_81d09dc6978520e1a6d44b3b15567667f83eba2c.msu","UpdateID":"2aa60267-ea74-4beb-9da4-bcb3da165726","Size":14473143,"Digest":"gdCdxpeFIOGm1Es7FVZ2Z/g+uiw=","SHA256":"34E34AC2D0AA4477C04A49E0B159E130879B217BB0C91F4167D9A37B23210D59","Prerequisites":[],"MinimumSSU":2111,"WsusPayload":{"ParentID":"2aa60267-ea74-4beb-9da4-bcb3da165726","ParentRevision":200,"ParentKB":"KB5005112","UpdateID":"05a24f43-290f-4c38-a689-52671fb069b5","RevisionNumber":200,"Name":"Windows10.0-KB5005112-x64.cab","Size":14341636,"Digest":"mZGWBtRjKx9Lm9S/9Io2Nzl3YEc=","SHA256":"2A2F49D4C94A5C7D9D030F7B82AD7A6466E6CA2D4E2516F27764971966953D51"}},
  {"KB":"KB5062557","Build":17763,"MinimumUBR":7558,"Product":"Client","Name":"windows10.0-kb5062557-x64_cf62475a0842bb1dc1f73180bc478ad7d8d9c7ab.msu","UpdateID":"3c9efba8-77e4-4219-86e9-3d63af5ed80c","Size":739196007,"Digest":"z2JHWghCux3B9zGAvEeK19jZx6s=","SHA256":"4D9DB36760F2EA5876F5212F1A977B64917061B06B257F876C8F036F629691F2","Prerequisites":["KB5005112"],"WsusPayload":{"ParentID":"3c9efba8-77e4-4219-86e9-3d63af5ed80c","ParentRevision":200,"ParentKB":"KB5062557","UpdateID":"e90da521-c07d-4239-b0bc-579a885c34a4","RevisionNumber":200,"Name":"Windows10.0-KB5062557-x64.cab","Size":722413294,"Digest":"OHiNIv2aO4/YOKcCoy7e6V40g1Q=","SHA256":"89E5DDFF88486BD4F49016ADE88E58037479D3862913535218987050594CBD05"}},
  {"KB":"KB5137289","Build":17763,"Product":"Client","UpdateID":"ebfdf6f9-a3f9-42c7-b7c4-8e729582ee2b","Name":"windows10.0-kb5137289-x64-ndp48_5d3b4f017d57280abb45c0854871a2cf447a75b4.msu","Digest":"XTtPAX1XKAq7RcCFSHGiz0R6dbQ=","SHA256":"0032FE7371AD93FAF269D6194E1CA1525E88FB1819017056FFD072711B2CDEEC","Size":96670925,"Prerequisites":[],"WsusPayload":{"ParentID":"8cebc2a2-8cf5-4de3-bc2f-40bedfc7dc5b","ParentRevision":200,"ParentKB":"KB5139772","UpdateID":"b6d12ea7-79ca-4982-80f5-b0d240fb4fd3","RevisionNumber":200,"Name":"Windows10.0-KB5137289-x64-NDP48.cab","Size":96529996,"Digest":"/rYkSZg2vBr4/bLkmjmeb4N0HW0=","SHA256":"AA29CB9F7467A11E21C3AD9C1CD964DE8BE4C0C48E05E81B320CAA161176B519"}},
  {"KB":"KB5137290","Build":17763,"Product":"Client","UpdateID":"7b6d454e-c4c4-4e31-8c9e-91e811f93467","Name":"windows10.0-kb5137290-x64_b2bf6dc14335be77b22e703848812954a6cdca6c.msu","Digest":"sr9twUM1vneyLnA4SIEpVKbNymw=","SHA256":"D1FCA8104DA41EA8D601E81B9A16B29432001D288FD93EB030DA33E4265E8E25","Size":91738084,"Prerequisites":[],"WsusPayload":{"ParentID":"8cebc2a2-8cf5-4de3-bc2f-40bedfc7dc5b","ParentRevision":200,"ParentKB":"KB5139772","UpdateID":"a99a82fd-cbfd-4bd1-962a-bbeaf9772a9b","RevisionNumber":200,"Name":"Windows10.0-KB5137290-x64.cab","Size":91576130,"Digest":"7mqj+UEw1gc8aEAJNA1Vt+cVNyg=","SHA256":"096050242533497A0BC2A356A2E36D00713D344030AD238289B974BFD3EEFAD4"}},
  {"KB":"KB5143582","Build":17763,"Product":"Client","UpdateID":"8665c9a2-c77f-4766-a156-7a1dbe6cbd9a","Name":"windows10.0-kb5143582-x64_a3fdd1b89a3ac5080ad6cf1168696b93db34c5fc.msu","Digest":"o/3RuJo6xQgK1s8RaGlrk9s0xfw=","SHA256":"2CBFD484D41D788E5AFCE487BEFA86C0529297228238719550A766D06312719F","Size":910801781,"Prerequisites":["KB5062557"],"WsusPayload":{"ParentID":"8665c9a2-c77f-4766-a156-7a1dbe6cbd9a","ParentRevision":200,"ParentKB":"KB5143582","UpdateID":"10170c42-0087-4e6e-b9e4-7653a6956d36","RevisionNumber":200,"Name":"Windows10.0-KB5143582-x64.cab","Size":893277079,"Digest":"HQRloOXJ8ndff5X2GOAG3BjOsqI=","SHA256":"B8FEA5F5E22C1FC8AB9359FA8618E62425F4D7477ADBD7F6B0A46173BB357D84"}},
  {"KB":"KB5062554","Build":19044,"MinimumUBR":6093,"Product":"Client","Name":"windows10.0-kb5062554-x64_b32d25f4c33036643e843e2079b9ce57fef91124.msu","UpdateID":"840ca2c5-047c-4641-8da9-1be69d17dc00","Size":758501019,"Digest":"sy0l9MMwNmQ+hD4gebnOV/75ESQ=","SHA256":"0D3CC4EFA520856387EB414DD42FD759C50E5E9F0B53BEC76FE09D8A86E9A8BC","Prerequisites":[],"WsusPayload":{"ParentID":"840ca2c5-047c-4641-8da9-1be69d17dc00","ParentRevision":200,"ParentKB":"KB5062554","UpdateID":"da4278ae-f1b1-46a3-a8e6-5effe65b7ec1","RevisionNumber":200,"Name":"Windows10.0-KB5062554-x64.cab","Size":741564878,"Digest":"0bjIYyJ5abb+lGN/cbcbQg60yRk=","SHA256":"A0302B0E4AFF9541A353F4CEA7209A4E12992F2DF123849083AF15690A887127"}},
  {"KB":"KB5137285","Build":19044,"Product":"Client","UpdateID":"68f2a800-c001-4b59-8504-991dcfa3761b","Name":"windows10.0-kb5137285-x64-ndp481_ec424eeaad54167700c09cf52e3b9eda1311eb41.msu","Digest":"7EJO6q1UFncAwJz1Ljue2hMR60E=","SHA256":"47BFE92B42EAC8E60B3AD4E0685DA8C1E0F4ECF96D11A07B9DF22394FEA49921","Size":97766539,"Prerequisites":[],"WsusPayload":{"ParentID":"036fad74-55e6-4c17-abd6-10dad2fb16c0","ParentRevision":200,"ParentKB":"KB5139806","UpdateID":"ce11b656-a6b7-4720-a770-4298a770040f","RevisionNumber":200,"Name":"Windows10.0-KB5137285-x64-NDP481.cab","Size":97651301,"Digest":"c56DlWH134ZRf55yi7VrL3SVcpk=","SHA256":"9D47EEED5BD1416F1F053369E79EBD42226CAF3B9C1F210E1F6EAE217A734E9C"}},
  {"KB":"KB5137288","Build":19044,"Product":"Client","UpdateID":"5b96e76b-2f11-4b95-9b62-2d87437697c8","Name":"windows10.0-kb5137288-x64-ndp48_f5f423db3fcce3985ba509bb82f489bbfbcee03b.msu","Digest":"9fQj2z/M45hbpQm7gvSJu/vO4Ds=","SHA256":"3EA969711F37AA5CCE16977BD81D0D8737C4FB5127A1B525DA3EBAD8AA4686A0","Size":82544316,"Prerequisites":[],"WsusPayload":{"ParentID":"036fad74-55e6-4c17-abd6-10dad2fb16c0","ParentRevision":200,"ParentKB":"KB5139806","UpdateID":"6a984269-ca70-4e8f-a47e-dbafbd4b5478","RevisionNumber":200,"Name":"Windows10.0-KB5137288-x64-NDP48.cab","Size":82388170,"Digest":"4+bHU3LlEo6wFALfwDQw40GM2EQ=","SHA256":"47C8C24DA1E100262DEBFE5606E235AE06171988CE5FF2A2EBB1AD1F485C04FB"}},
  {"KB":"KB5143583","Build":19044,"Product":"Client","UpdateID":"e7a1d0b2-6b31-42a2-b510-ed82ef5c141b","Name":"windows10.0-kb5143583-x64_aa262933f1ea5287f2819bf875dfdf54c2647301.msu","Digest":"qiYpM/HqUofygZv4dd/fVMJkcwE=","SHA256":"58EBCC98DBC5AE13CD4798E31260A46376DDC338234F283D6202C956E09CE570","Size":1033700528,"Prerequisites":["KB5062554"],"WsusPayload":{"ParentID":"e7a1d0b2-6b31-42a2-b510-ed82ef5c141b","ParentRevision":200,"ParentKB":"KB5143583","UpdateID":"88bea86b-40cb-4468-ac59-f435fb31199e","RevisionNumber":200,"Name":"Windows10.0-KB5143583-x64.cab","Size":1016126916,"Digest":"6jrsWNDEGRSjgwt6QGJeU9Z/ogQ=","SHA256":"6411B57A2D39D5A65BBC2598692BCD799B076D90C88BBC536F69E60146DE98F2"}},
  {"KB":"KB5062554","Build":19045,"MinimumUBR":6093,"Product":"Client","Name":"windows10.0-kb5062554-x64_b32d25f4c33036643e843e2079b9ce57fef91124.msu","UpdateID":"4c764172-70bc-4cde-95c3-adb718554138","Size":758501019,"Digest":"sy0l9MMwNmQ+hD4gebnOV/75ESQ=","SHA256":"0D3CC4EFA520856387EB414DD42FD759C50E5E9F0B53BEC76FE09D8A86E9A8BC","Prerequisites":[],"WsusPayload":{"ParentID":"4c764172-70bc-4cde-95c3-adb718554138","ParentRevision":200,"ParentKB":"KB5062554","UpdateID":"4dd480d7-9ed3-419d-8e74-7a2640feba47","RevisionNumber":200,"Name":"Windows10.0-KB5062554-x64.cab","Size":741564878,"Digest":"0bjIYyJ5abb+lGN/cbcbQg60yRk=","SHA256":"A0302B0E4AFF9541A353F4CEA7209A4E12992F2DF123849083AF15690A887127"}},
  {"KB":"KB5137285","Build":19045,"Product":"Client","UpdateID":"b3e8b335-510a-4cc2-82f7-6c47cc81a63b","Name":"windows10.0-kb5137285-x64-ndp481_ec424eeaad54167700c09cf52e3b9eda1311eb41.msu","Digest":"7EJO6q1UFncAwJz1Ljue2hMR60E=","SHA256":"47BFE92B42EAC8E60B3AD4E0685DA8C1E0F4ECF96D11A07B9DF22394FEA49921","Size":97766539,"Prerequisites":[],"WsusPayload":{"ParentID":"7894bf75-11b7-4346-870f-78b845459232","ParentRevision":200,"ParentKB":"KB5139773","UpdateID":"d5dd168c-6801-41f1-b983-a22ecac279ec","RevisionNumber":200,"Name":"Windows10.0-KB5137285-x64-NDP481.cab","Size":97651301,"Digest":"c56DlWH134ZRf55yi7VrL3SVcpk=","SHA256":"9D47EEED5BD1416F1F053369E79EBD42226CAF3B9C1F210E1F6EAE217A734E9C"}},
  {"KB":"KB5137288","Build":19045,"Product":"Client","UpdateID":"2d7f7af2-430e-488a-b0fd-6803c108107f","Name":"windows10.0-kb5137288-x64-ndp48_f5f423db3fcce3985ba509bb82f489bbfbcee03b.msu","Digest":"9fQj2z/M45hbpQm7gvSJu/vO4Ds=","SHA256":"3EA969711F37AA5CCE16977BD81D0D8737C4FB5127A1B525DA3EBAD8AA4686A0","Size":82544316,"Prerequisites":[],"WsusPayload":{"ParentID":"7894bf75-11b7-4346-870f-78b845459232","ParentRevision":200,"ParentKB":"KB5139773","UpdateID":"f76c8378-4099-4cb2-824b-1919d3eb47e9","RevisionNumber":200,"Name":"Windows10.0-KB5137288-x64-NDP48.cab","Size":82388170,"Digest":"4+bHU3LlEo6wFALfwDQw40GM2EQ=","SHA256":"47C8C24DA1E100262DEBFE5606E235AE06171988CE5FF2A2EBB1AD1F485C04FB"}},
  {"KB":"KB5143583","Build":19045,"Product":"Client","UpdateID":"de28e479-3857-4d92-9d23-b18b19bc5636","Name":"windows10.0-kb5143583-x64_aa262933f1ea5287f2819bf875dfdf54c2647301.msu","Digest":"qiYpM/HqUofygZv4dd/fVMJkcwE=","SHA256":"58EBCC98DBC5AE13CD4798E31260A46376DDC338234F283D6202C956E09CE570","Size":1033700528,"Prerequisites":["KB5062554"],"WsusPayload":{"ParentID":"de28e479-3857-4d92-9d23-b18b19bc5636","ParentRevision":200,"ParentKB":"KB5143583","UpdateID":"e02520c9-e29f-44aa-b918-39cb3db40bf2","RevisionNumber":200,"Name":"Windows10.0-KB5143583-x64.cab","Size":1016126916,"Digest":"6jrsWNDEGRSjgwt6QGJeU9Z/ogQ=","SHA256":"6411B57A2D39D5A65BBC2598692BCD799B076D90C88BBC536F69E60146DE98F2"}},
  {"KB":"KB5043080","Build":26100,"Product":"Client","UpdateID":"8cea1349-3ff8-4482-af64-9db80cb71ffb","Name":"windows11.0-kb5043080-x64_953449672073f8fb99badb4cc6d5d7849b9c83e8.msu","Digest":"lTRJZyBz+PuZuttMxtXXhJucg+g=","SHA256":"819632610A101AF11C72907FB13FF05B5FB4222C0E263EE9A03BCC1D1D5F26A4","Size":533761740,"Prerequisites":[],"MinimumUBR":1742,"WsusPayload":{"ParentID":"806457f6-4a6a-4ed3-af2a-35595960acfa","ParentRevision":100,"ParentKB":"KB5043080","UpdateID":"1aeb2be2-332e-4950-834f-256e9c75dee9","RevisionNumber":100,"Name":"Windows11.0-KB5043080-x64.msu","Size":533761740,"Digest":"lTRJZyBz+PuZuttMxtXXhJucg+g=","SHA256":"819632610A101AF11C72907FB13FF05B5FB4222C0E263EE9A03BCC1D1D5F26A4"}},
  {"KB":"KB5060842","Build":26100,"MinimumUBR":4349,"Product":"Client","Name":"windows11.0-kb5060842-x64_07871bda98c444c14691e0a90560306703b739cf.msu","UpdateID":"2609130a-fa7e-48b3-b60f-7d66b92ddefe","Size":2629410170,"Digest":"B4cb2pjERMFGkeCpBWAwZwO3Oc8=","SHA256":"D4A0CE28C647DF336CDD47CD4F4A3FB1869A5F0EB0F7A1C165C82A91E5BA3056","Prerequisites":["KB5043080"],"WsusPayload":{"ParentID":"1423492c-fbbb-4652-a5ac-01cfe0e757b6","ParentRevision":100,"ParentKB":"KB5060842","UpdateID":"8f9b7ab8-5a4d-426d-8371-122b27447a0e","RevisionNumber":100,"Name":"Windows11.0-KB5060842-x64.msu","Size":2629410170,"Digest":"B4cb2pjERMFGkeCpBWAwZwO3Oc8=","SHA256":"D4A0CE28C647DF336CDD47CD4F4A3FB1869A5F0EB0F7A1C165C82A91E5BA3056"}},
  {"KB":"KB5137282","Build":26100,"Product":"Client","UpdateID":"4b78c0df-0515-4d04-b15b-4409d01d30fc","Name":"windows11.0-kb5137282-x64-ndp481_bbcebf76a7279994641423104869a95bfff81be6.msu","Digest":"u86/dqcnmZRkFCMQSGmpW//4G+Y=","SHA256":"43579D889718FD07A850C9FC896AA0EC146D9100A2716D51A2AE35E823ED74C0","Size":97073543,"Prerequisites":[],"WsusPayload":{"ParentID":"e62c53df-97fd-4619-ab2b-6ad484f52fc5","ParentRevision":100,"ParentKB":"KB5137282","UpdateID":"99d034fa-8500-482a-b1e9-f481d240e467","RevisionNumber":100,"Name":"Windows11.0-KB5137282-x64-NDP481.cab","Size":96987551,"Digest":"/8BcOKmxgxNHxy/lBHVoph6ulLw=","SHA256":"3EDC6EB93032D33C7ECEBCEBC70784295A53B3AB5414CBAA5A774BB08EEEDD96"}},
  {"KB":"KB5143579","Build":26100,"Product":"Client","UpdateID":"21f05e97-4133-4f14-bfd3-38ba3aeb9759","Name":"windows11.0-kb5143579-x64_16114f4c9d6d0654c57d06cad1034f866d0f7c0a.msu","Digest":"FhFPTJ1tBlTFfQbK0QNPhm0PfAo=","SHA256":"12637B67905A4D601A280F931A21D959228A4666AD6753BEEECAB12F93FFC524","Size":4806205167,"Prerequisites":["KB5043080","KB5060842"],"WsusPayload":{"ParentID":"f6111a2d-4144-4091-926d-96968c66e773","ParentRevision":100,"ParentKB":"KB5143579","UpdateID":"259905ae-809e-4981-b20a-aaec0ddd1139","RevisionNumber":100,"Name":"Windows11.0-KB5143579-x64.msu","Size":4806205167,"Digest":"FhFPTJ1tBlTFfQbK0QNPhm0PfAo=","SHA256":"12637B67905A4D601A280F931A21D959228A4666AD6753BEEECAB12F93FFC524"}},
  {"KB":"KB5143899","Build":26100,"Product":"Client","UpdateID":"4b9b2937-49de-4b47-9842-356d9aa1ee50","Name":"windows11.0-kb5143899-x64_d866c29a70d6675bcaee067dc5e21d20e05c889e.msu","Digest":"2GbCmnDWZ1vK7gZ9xeIdIOBciJ4=","SHA256":"9E2EA74F98FF9C26788D9CF313F7F1666EBAA59B3410B0BAF5F7BFA2031B12FF","Size":4769295620,"Prerequisites":["KB5043080","KB5060842"],"Supersedes":"KB5143579"},
  {"KB":"KB5043080","Build":26200,"Product":"Client","UpdateID":"8cea1349-3ff8-4482-af64-9db80cb71ffb","Name":"windows11.0-kb5043080-x64_953449672073f8fb99badb4cc6d5d7849b9c83e8.msu","Digest":"lTRJZyBz+PuZuttMxtXXhJucg+g=","SHA256":"819632610A101AF11C72907FB13FF05B5FB4222C0E263EE9A03BCC1D1D5F26A4","Size":533761740,"Prerequisites":[],"MinimumUBR":0,"WsusPayload":{"ParentID":"b9b6ca9b-897e-466a-be8c-36d216d49fe3","ParentRevision":100,"ParentKB":"KB5143579","UpdateID":"f5860f4f-0bac-4f65-bee8-ba5d9c926924","RevisionNumber":100,"Name":"Windows11.0-KB5043080-x64.msu","Size":533761740,"Digest":"lTRJZyBz+PuZuttMxtXXhJucg+g=","SHA256":"819632610A101AF11C72907FB13FF05B5FB4222C0E263EE9A03BCC1D1D5F26A4"}},
  {"KB":"KB5137282","Build":26200,"Product":"Client","UpdateID":"15d98d23-a0e9-40fb-b661-aab10c5e2255","Name":"windows11.0-kb5137282-x64-ndp481_bbcebf76a7279994641423104869a95bfff81be6.msu","Digest":"u86/dqcnmZRkFCMQSGmpW//4G+Y=","SHA256":"43579D889718FD07A850C9FC896AA0EC146D9100A2716D51A2AE35E823ED74C0","Size":97073543,"Prerequisites":[],"WsusPayload":{"ParentID":"2e8c3556-98b7-4d62-9353-313aeeb108d7","ParentRevision":100,"ParentKB":"KB5137282","UpdateID":"7630c603-6514-4e09-a4a0-8c5c9c4a75f0","RevisionNumber":100,"Name":"Windows11.0-KB5137282-x64-NDP481.cab","Size":96987551,"Digest":"/8BcOKmxgxNHxy/lBHVoph6ulLw=","SHA256":"3EDC6EB93032D33C7ECEBCEBC70784295A53B3AB5414CBAA5A774BB08EEEDD96"}},
  {"KB":"KB5143579","Build":26200,"Product":"Client","UpdateID":"ed669283-8dbb-414f-87e9-e3e400eb9d48","Name":"windows11.0-kb5143579-x64_16114f4c9d6d0654c57d06cad1034f866d0f7c0a.msu","Digest":"FhFPTJ1tBlTFfQbK0QNPhm0PfAo=","SHA256":"12637B67905A4D601A280F931A21D959228A4666AD6753BEEECAB12F93FFC524","Size":4806205167,"Prerequisites":["KB5043080"],"WsusPayload":{"ParentID":"b9b6ca9b-897e-466a-be8c-36d216d49fe3","ParentRevision":100,"ParentKB":"KB5143579","UpdateID":"f5860f4f-0bac-4f65-bee8-ba5d9c926924","RevisionNumber":100,"Name":"Windows11.0-KB5143579-x64.msu","Size":4806205167,"Digest":"FhFPTJ1tBlTFfQbK0QNPhm0PfAo=","SHA256":"12637B67905A4D601A280F931A21D959228A4666AD6753BEEECAB12F93FFC524"}},
  {"KB":"KB5143899","Build":26200,"Product":"Client","UpdateID":"a43a726b-dfc5-4389-b4cb-2c655dda20af","Name":"windows11.0-kb5143899-x64_d866c29a70d6675bcaee067dc5e21d20e05c889e.msu","Digest":"2GbCmnDWZ1vK7gZ9xeIdIOBciJ4=","SHA256":"9E2EA74F98FF9C26788D9CF313F7F1666EBAA59B3410B0BAF5F7BFA2031B12FF","Size":4769295620,"Prerequisites":["KB5043080"],"Supersedes":"KB5143579"},
  {"KB":"KB5043080","Build":26300,"Product":"Client","UpdateID":"8cea1349-3ff8-4482-af64-9db80cb71ffb","Name":"windows11.0-kb5043080-x64_953449672073f8fb99badb4cc6d5d7849b9c83e8.msu","Digest":"lTRJZyBz+PuZuttMxtXXhJucg+g=","SHA256":"819632610A101AF11C72907FB13FF05B5FB4222C0E263EE9A03BCC1D1D5F26A4","Size":533761740,"Prerequisites":[],"MinimumUBR":0,"WsusPayload":{"ParentID":"c556a497-c7ad-4c7b-acb6-2fad8ec9b62a","ParentRevision":100,"ParentKB":"KB5143579","UpdateID":"825e4cf6-75c6-467d-94e7-795552ad6250","RevisionNumber":100,"Name":"Windows11.0-KB5043080-x64.msu","Size":533761740,"Digest":"lTRJZyBz+PuZuttMxtXXhJucg+g=","SHA256":"819632610A101AF11C72907FB13FF05B5FB4222C0E263EE9A03BCC1D1D5F26A4"}},
  {"KB":"KB5124010","Build":26300,"MinimumUBR":9550,"Product":"Client","Name":"windows11.0-kb5124010-x64_95a6272121df38221bfafc90b50baa8ec3e5294e.msu","UpdateID":"9937e74a-ee38-475d-ba5d-b5d72d242a88","Size":4689703377,"Digest":"laYnISHfOCIb+vyQtQuqjsPlKU4=","SHA256":"2BB0E126CCEDE1FB770BE74B2D8783AC2F941B4EFC7A388FA4A21F7EF699426A","Prerequisites":["KB5043080"]},
  {"KB":"KB5137299","Build":26300,"Product":"Client","UpdateID":"556e7fdd-6b2b-432a-a4ae-380165dabd0e","Name":"windows11.0-kb5137299-x64-ndp481_39076c826f79cf5f914c7765254f17ee244de294.msu","Digest":"OQdsgm95z1+RTHdlJU8X7iRN4pQ=","SHA256":"CE24BA9600F2CBE80ECFB77F62B7ACE19F65B5FA4AFC8C0B93C26909716FB111","Size":106604901,"Prerequisites":[],"WsusPayload":{"ParentID":"e431c2bb-a3e0-4436-a1aa-595a778e1251","ParentRevision":100,"ParentKB":"KB5137299","UpdateID":"a8ad28d2-eff2-4c3a-96ec-4a83636ca8c3","RevisionNumber":100,"Name":"Windows11.0-KB5137299-x64-NDP481.cab","Size":106487352,"Digest":"NxOxrdjkIvVIqK1H51hitJdgwGo=","SHA256":"8D24EB435883469C0BF203FD992C9F7AAA786E4DB3883414D94B21434129FF08"}},
  {"KB":"KB5143579","Build":26300,"Product":"Client","UpdateID":"9259271a-14af-4150-9684-a51836592851","Name":"windows11.0-kb5143579-x64_16114f4c9d6d0654c57d06cad1034f866d0f7c0a.msu","Digest":"FhFPTJ1tBlTFfQbK0QNPhm0PfAo=","SHA256":"12637B67905A4D601A280F931A21D959228A4666AD6753BEEECAB12F93FFC524","Size":4806205167,"Prerequisites":["KB5043080","KB5124010"],"WsusPayload":{"ParentID":"c556a497-c7ad-4c7b-acb6-2fad8ec9b62a","ParentRevision":100,"ParentKB":"KB5143579","UpdateID":"825e4cf6-75c6-467d-94e7-795552ad6250","RevisionNumber":100,"Name":"Windows11.0-KB5143579-x64.msu","Size":4806205167,"Digest":"FhFPTJ1tBlTFfQbK0QNPhm0PfAo=","SHA256":"12637B67905A4D601A280F931A21D959228A4666AD6753BEEECAB12F93FFC524"}},
  {"KB":"KB5143899","Build":26300,"Product":"Client","UpdateID":"81212b30-5f54-4b3f-8131-49f1625db979","Name":"windows11.0-kb5143899-x64_d866c29a70d6675bcaee067dc5e21d20e05c889e.msu","Digest":"2GbCmnDWZ1vK7gZ9xeIdIOBciJ4=","SHA256":"9E2EA74F98FF9C26788D9CF313F7F1666EBAA59B3410B0BAF5F7BFA2031B12FF","Size":4769295620,"Prerequisites":["KB5043080","KB5124010"],"Supersedes":"KB5143579"},
  {"KB":"KB5138063","Build":28000,"Product":"Client","UpdateID":"ca6ba9be-6004-4ca6-983b-a1909b16de0f","Name":"dotnet35setup_898f7f3a4af771eae8ebd8b24fdbaa28d6ebb20b.exe","Digest":"iY9/Okr3cero69iyT9uqKNbrsgs=","SHA256":"5DDD304A7D1CEB5F0D5DF3BA0D954EA1A356A546A50D3C3EC7E120D99014765A","Size":105534808,"Prerequisites":[],"WsusPayload":{"ParentID":"e11fc796-4524-458e-abe6-0b21ff026a70","ParentRevision":100,"ParentKB":"KB5138063","RevisionNumber":100,"UpdateID":"43a05f18-1fc6-4324-9a84-4a967d8527a5","Name":"898F7F3A4AF771EAE8EBD8B24FDBAA28D6EBB20B_DotNet35Setup.exe","Digest":"iY9/Okr3cero69iyT9uqKNbrsgs=","SHA256":"5DDD304A7D1CEB5F0D5DF3BA0D954EA1A356A546A50D3C3EC7E120D99014765A","Size":105534808}},
  {"KB":"KB5137297","Build":28000,"Product":"Client","UpdateID":"3dedfac4-b06c-4a9d-8286-07763a8a4c3b","Name":"windows11.0-kb5137297-x64-ndp481_c80237d04a5b3b1dd9ca6b962f0ce8dbe9594d82.msu","Digest":"yAI30EpbOx3ZymuWLwzo2+lZTYI=","SHA256":"6DA0332FF3E5DA6431B6574F3187EB7DCB54690F8FF23BEE44C0C54F64C1C172","Size":47180039,"Prerequisites":[],"WsusPayload":{"ParentID":"ee640b48-af47-4971-a12a-f3fd88dd321a","ParentRevision":100,"ParentKB":"KB5137297","UpdateID":"5b50a285-5362-44a6-a43b-04babe7d0859","RevisionNumber":100,"Name":"Windows11.0-KB5137297-x64-NDP481.cab","Size":47013232,"Digest":"6Kt4bUC92ZOqVbon4IcmVIHqFqg=","SHA256":"6CD19DE90848B028F787023B20EE7AC8776383CCBBCB844FC047F430E1AC6A60"}},
  {"KB":"KB5143578","Build":28000,"Product":"Client","UpdateID":"cb3addb1-87de-49f4-99d1-249fd3c0838f","Name":"windows11.0-kb5143578-x64_c368d50fa3c48896fb2f81c44af8537b8d271f5c.msu","Digest":"w2jVD6PEiJb7L4HESvhTe40nH1w=","SHA256":"268FBE44C096AA6EE8267F4E20AECC15F7669BD480EDD994A182E6059A471CB0","Size":4853475939,"Prerequisites":[],"WsusPayload":{"ParentID":"b6e366a5-4416-4785-84e9-6ec0589d1de8","ParentRevision":100,"ParentKB":"KB5143578","UpdateID":"dde96710-e779-49e8-948b-4ab2b50f4176","RevisionNumber":100,"Name":"Windows11.0-KB5143578-x64.msu","Size":4853475939,"Digest":"w2jVD6PEiJb7L4HESvhTe40nH1w=","SHA256":"268FBE44C096AA6EE8267F4E20AECC15F7669BD480EDD994A182E6059A471CB0"}},
  {"KB":"KB5143901","Build":28000,"Product":"Client","UpdateID":"8832a53e-2f6a-4f7b-9694-c8d33ad14e5f","Name":"windows11.0-kb5143901-x64_946187b81f51a4fc779565840e388f6801b8184c.msu","Digest":"lGGHuB9RpPx3lWWEDjiPaAG4GEw=","SHA256":"A23CFEDF6B4341195A93D57375003DE79259A7EFB8559975C341518A166AC34E","Size":4853662429,"Prerequisites":[],"Supersedes":"KB5143578"},
  {"KB":"KB5134638","Build":14393,"MinimumUBR":null,"Product":"Server","Name":"windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu","UpdateID":"a8f37aa9-52d2-42f2-b5e6-401183c9ad6f","Size":13031905,"Digest":"HFCcmscmw0nmaZ5ARnzR8wy2Vo0=","SHA256":"5B96D498CCACE67A24E9C842F989178DB157CDE47989816135F0D42714D96A24","Prerequisites":[],"MinimumSSU":9773,"WsusPayload":{"ParentID":"a8f37aa9-52d2-42f2-b5e6-401183c9ad6f","ParentRevision":200,"ParentKB":"KB5134638","UpdateID":"2346e4c1-d451-4a15-ac80-062ea5440f1e","RevisionNumber":200,"Name":"Windows10.0-KB5134638-x64.cab","Size":12890752,"Digest":"2hOalS1goKOuFiUbKLyl8liW9kc=","SHA256":"0B6757D27F7B1AA8CF6F6A2623599FE69CC1F3A2A3DAA35302F83445DAE4B7D5"}},
  {"KB":"KB5062560","Build":14393,"MinimumUBR":8246,"Product":"Server","Name":"windows10.0-kb5062560-x64_eab2ba1274fcf4fc3169e7dcfff8be1aeca1de08.msu","UpdateID":"2071c0f7-f5d7-42b2-a704-1dd0f4ff4582","Size":1756681042,"Digest":"6rK6EnT89Pwxaefc//i+Guyh3gg=","SHA256":"5F75072A07E36090671C945684C23C72A8F53345507048AE3CCC934E443103AB","Prerequisites":[],"WsusPayload":{"ParentID":"2071c0f7-f5d7-42b2-a704-1dd0f4ff4582","ParentRevision":200,"ParentKB":"KB5062560","UpdateID":"5f33096b-a745-4713-97cc-838ab202c95d","RevisionNumber":200,"Name":"windows10.0-kb5062560-x64.cab","Size":1754342874,"Digest":"/SpMCzuor9D19+M+6dGIuzWfMhk=","SHA256":"94465851DC343326F08CCCAC5C09C87B17558FB63B0F9F94C15E894FA36FB95B"}},
  {"KB":"KB5134786","Build":14393,"Product":"Server","UpdateID":"19968cda-e765-40c3-97a3-65ae50a8f064","Name":"windows10.0-kb5134786-x64_1498fc079b1f3c70dc69653c435792a33b606c28.msu","Digest":"FJj8B5sfPHDcaWU8Q1eSoztgbCg=","SHA256":"AB69D65887234B379F8ED43F54F2CA5D57A8187EE1AA06A6B3A4250E9A157678","Size":1735622323,"Prerequisites":["KB5062560"],"WsusPayload":{"ParentID":"19968cda-e765-40c3-97a3-65ae50a8f064","ParentRevision":200,"ParentKB":"KB5134786","UpdateID":"5360490e-ab3b-4e52-9c9c-d0f4a0980c1d","RevisionNumber":200,"Name":"windows10.0-kb5134786-x64.cab","Size":1733079917,"Digest":"4PUlnTB3qoGBtURxN7ry9YQItD0=","SHA256":"4AB845EA4A30E5562934FDBE07910C5D76C0607458E63C1675256C7216B0580E"},"Recommended":["KB5134638"]},
  {"KB":"KB5137295","Build":14393,"Product":"Server","UpdateID":"23240461-c89f-4587-b8dd-dd23ea5eefb1","Name":"windows10.0-kb5137295-x64-ndp48_eb1ccfedc79b8ab6da4e1084f3139ee6e71c2205.msu","Digest":"6xzP7cebirbaThCE8xOe5uccIgU=","SHA256":"C96691F96104E025DCAFF0DAFF9C1068DE467095481CA86968C2A3A772B98AFA","Size":64113632,"Prerequisites":[],"WsusPayload":{"ParentID":"23240461-c89f-4587-b8dd-dd23ea5eefb1","ParentRevision":200,"ParentKB":"KB5137295","UpdateID":"688242fa-1a21-4bc7-946c-3b030aed600c","RevisionNumber":200,"Name":"Windows10.0-KB5137295-x64-NDP48.cab","Size":63973741,"Digest":"H9Vm3Kbsw3zdfwFO10TlYjmujTk=","SHA256":"732991A0291710482A41EED1E73CCBB512105D25C50F306B9194E54444FEE9EB"}},
  {"KB":"KB5143581","Build":14393,"Product":"Server","UpdateID":"4f10afd9-b74f-4bf2-a41c-bba78b7188f6","Name":"windows10.0-kb5143581-x64_a44a2f58c9a7b0d1d7a623987553c969d24fec47.msu","Digest":"pEovWMmnsNHXpiOYdVPJadJP7Ec=","SHA256":"5FC87B785FAD3EAA1B4D1D19978401A04BCC30533DCB220BC313EC8D7EC24667","Size":1735390582,"Prerequisites":["KB5062560"],"Supersedes":"KB5134786","WsusPayload":{"ParentID":"4f10afd9-b74f-4bf2-a41c-bba78b7188f6","ParentRevision":200,"ParentKB":"KB5143581","UpdateID":"52cee759-6f37-4154-baab-2e46305a6f28","RevisionNumber":200,"Name":"windows10.0-kb5143581-x64.cab","Size":1732850038,"Digest":"sUVLFhL9Lb+jmEh6O5fsvspHFZI=","SHA256":"AB4F6CB71D930ED7550946487AD6654E6E334C2F56A586743CDC786F6FDE592D"},"Recommended":["KB5134638"]},
  {"KB":"KB5005112","Build":17763,"MinimumUBR":null,"Product":"Server","Name":"windows10.0-kb5005112-x64_81d09dc6978520e1a6d44b3b15567667f83eba2c.msu","UpdateID":"c93b3ce0-c637-47c6-9ba7-ca7725eb5a98","Size":14473143,"Digest":"gdCdxpeFIOGm1Es7FVZ2Z/g+uiw=","SHA256":"34E34AC2D0AA4477C04A49E0B159E130879B217BB0C91F4167D9A37B23210D59","Prerequisites":[],"MinimumSSU":2111,"WsusPayload":{"ParentID":"c93b3ce0-c637-47c6-9ba7-ca7725eb5a98","ParentRevision":200,"ParentKB":"KB5005112","UpdateID":"69649c52-95e8-4148-9e8c-6335206e7c6a","RevisionNumber":200,"Name":"Windows10.0-KB5005112-x64.cab","Size":14341636,"Digest":"mZGWBtRjKx9Lm9S/9Io2Nzl3YEc=","SHA256":"2A2F49D4C94A5C7D9D030F7B82AD7A6466E6CA2D4E2516F27764971966953D51"}},
  {"KB":"KB5062557","Build":17763,"MinimumUBR":7558,"Product":"Server","Name":"windows10.0-kb5062557-x64_cf62475a0842bb1dc1f73180bc478ad7d8d9c7ab.msu","UpdateID":"34d72c76-85c4-484c-830d-f91ab49daccd","Size":739196007,"Digest":"z2JHWghCux3B9zGAvEeK19jZx6s=","SHA256":"4D9DB36760F2EA5876F5212F1A977B64917061B06B257F876C8F036F629691F2","Prerequisites":["KB5005112"],"WsusPayload":{"ParentID":"34d72c76-85c4-484c-830d-f91ab49daccd","ParentRevision":200,"ParentKB":"KB5062557","UpdateID":"8814a26a-c764-4654-a83f-63eb10c4f551","RevisionNumber":200,"Name":"Windows10.0-KB5062557-x64.cab","Size":722413294,"Digest":"OHiNIv2aO4/YOKcCoy7e6V40g1Q=","SHA256":"89E5DDFF88486BD4F49016ADE88E58037479D3862913535218987050594CBD05"}},
  {"KB":"KB5137289","Build":17763,"Product":"Server","UpdateID":"1a4b7697-bbf5-493e-941e-d6b778e0c7bf","Name":"windows10.0-kb5137289-x64-ndp48_5d3b4f017d57280abb45c0854871a2cf447a75b4.msu","Digest":"XTtPAX1XKAq7RcCFSHGiz0R6dbQ=","SHA256":"0032FE7371AD93FAF269D6194E1CA1525E88FB1819017056FFD072711B2CDEEC","Size":96670925,"Prerequisites":[],"WsusPayload":{"ParentID":"b583461d-6581-404c-a58d-bc240f5727c8","ParentRevision":200,"ParentKB":"KB5139772","UpdateID":"2037a478-bde4-4d0f-ada6-cd9df5cf0e01","RevisionNumber":200,"Name":"Windows10.0-KB5137289-x64-NDP48.cab","Size":96529996,"Digest":"/rYkSZg2vBr4/bLkmjmeb4N0HW0=","SHA256":"AA29CB9F7467A11E21C3AD9C1CD964DE8BE4C0C48E05E81B320CAA161176B519"}},
  {"KB":"KB5137290","Build":17763,"Product":"Server","UpdateID":"5391bf79-d52b-4d5b-8fe7-237c7a31d59d","Name":"windows10.0-kb5137290-x64_b2bf6dc14335be77b22e703848812954a6cdca6c.msu","Digest":"sr9twUM1vneyLnA4SIEpVKbNymw=","SHA256":"D1FCA8104DA41EA8D601E81B9A16B29432001D288FD93EB030DA33E4265E8E25","Size":91738084,"Prerequisites":[],"WsusPayload":{"ParentID":"b583461d-6581-404c-a58d-bc240f5727c8","ParentRevision":200,"ParentKB":"KB5139772","UpdateID":"7e79b3b6-b5c7-4adf-bc23-796944078907","RevisionNumber":200,"Name":"Windows10.0-KB5137290-x64.cab","Size":91576130,"Digest":"7mqj+UEw1gc8aEAJNA1Vt+cVNyg=","SHA256":"096050242533497A0BC2A356A2E36D00713D344030AD238289B974BFD3EEFAD4"}},
  {"KB":"KB5143582","Build":17763,"Product":"Server","UpdateID":"2d034742-616e-4b29-a796-d9df05571ffc","Name":"windows10.0-kb5143582-x64_a3fdd1b89a3ac5080ad6cf1168696b93db34c5fc.msu","Digest":"o/3RuJo6xQgK1s8RaGlrk9s0xfw=","SHA256":"2CBFD484D41D788E5AFCE487BEFA86C0529297228238719550A766D06312719F","Size":910801781,"Prerequisites":["KB5062557"],"WsusPayload":{"ParentID":"2d034742-616e-4b29-a796-d9df05571ffc","ParentRevision":200,"ParentKB":"KB5143582","UpdateID":"d06de78a-ab5a-4db4-a66e-cfd32a39cc52","RevisionNumber":200,"Name":"Windows10.0-KB5143582-x64.cab","Size":893277079,"Digest":"HQRloOXJ8ndff5X2GOAG3BjOsqI=","SHA256":"B8FEA5F5E22C1FC8AB9359FA8618E62425F4D7477ADBD7F6B0A46173BB357D84"}},
  {"KB":"KB5062572","Build":20348,"MinimumUBR":3932,"Product":"Server","Name":"windows10.0-kb5062572-x64_7ec1c18060e3b03fd005a21ac3f4f7c726962c1d.msu","UpdateID":"dc75aca2-0d25-4cdb-a102-e9ae9d4953da","Size":418934396,"Digest":"fsHBgGDjsD/QBaIaw/T3xyaWLB0=","SHA256":"2AEDC5621BC3A23A36122118896915D25066E4303F1A4E266CF09E795C021C27","Prerequisites":[],"WsusPayload":{"ParentID":"dc75aca2-0d25-4cdb-a102-e9ae9d4953da","ParentRevision":200,"ParentKB":"KB5062572","UpdateID":"3c3c8a18-9079-41c2-b00b-fe488b045513","RevisionNumber":200,"Name":"Windows10.0-KB5062572-x64.cab","Size":402075816,"Digest":"2IaaWah2dzhqjb/CxAMSBn2XK3A=","SHA256":"2C68F90657B5E150AAB9586A4CDAF65A1230D43D6BA3D7AF8852A36A7D5F2C21"}},
  {"KB":"KB5137284","Build":20348,"Product":"Server","UpdateID":"f17d32aa-0ff9-4868-8696-0f198c28f5eb","Name":"windows10.0-kb5137284-x64-ndp481_5c0042077c156198fe75e13ab56d5e8fdb854723.msu","Digest":"XABCB3wVYZj+deE6tW1ej9uFRyM=","SHA256":"9DA2C7314EFE5BBFF7FF54BE6C65E0F14BC06EB976C5414944D989106238DF58","Size":96858065,"Prerequisites":[],"WsusPayload":{"ParentID":"518e8c19-88b2-4f35-b0b0-84fe4cb0cd16","ParentRevision":200,"ParentKB":"KB5139776","UpdateID":"e82354a6-bf70-4202-b4c2-5616b262bc0a","RevisionNumber":200,"Name":"Windows10.0-KB5137284-x64-NDP481.cab","Size":96745259,"Digest":"6nCuwhiGW/ge86akYOxnF15Dwqk=","SHA256":"7A91220EC04B853072E8210358680C168013264458715F471090BA305C35C9EF"}},
  {"KB":"KB5137287","Build":20348,"Product":"Server","UpdateID":"8d997c41-e732-4fd2-b566-57f18fd3bb81","Name":"windows10.0-kb5137287-x64-ndp48_f158b8233dc919e1e05eee762672afcd5d8b2904.msu","Digest":"8Vi4Iz3JGeHgXu52JnKvzV2LKQQ=","SHA256":"07BA220A6FABF1A0959D260E9D2DEBC5B46676D34078374A45672087BB4173A5","Size":80673886,"Prerequisites":[],"WsusPayload":{"ParentID":"518e8c19-88b2-4f35-b0b0-84fe4cb0cd16","ParentRevision":200,"ParentKB":"KB5139776","UpdateID":"1c5b131b-40db-4b89-9679-4dcb9b6021a9","RevisionNumber":200,"Name":"Windows10.0-KB5137287-x64-NDP48.cab","Size":80517725,"Digest":"yQMuica0IU37Uuh10h6YP7C3178=","SHA256":"0111D60D294DA4590560D766D45025A722609A7FBBE304E0E8E8990647C84443"}},
  {"KB":"KB5143584","Build":20348,"Product":"Server","UpdateID":"ea3a07d7-bf65-446d-a279-853c8a95f403","Name":"windows10.0-kb5143584-x64_435762a5ca9b4dacca31e05e72690ae41b3b19c0.msu","Digest":"Q1dipcqbTazKMeBecmkK5Bs7GcA=","SHA256":"A2E15C3DFBAC545E1EBD02AF79D1BC905CC6232635E22B038A7172E08AFAC9F5","Size":618445849,"Prerequisites":["KB5062572"],"WsusPayload":{"ParentID":"ea3a07d7-bf65-446d-a279-853c8a95f403","ParentRevision":200,"ParentKB":"KB5143584","UpdateID":"9467ca43-d07c-47d2-9879-1fd70ee46a4d","RevisionNumber":200,"Name":"Windows10.0-KB5143584-x64.cab","Size":600988566,"Digest":"T8MpmQv1sJpFlBNHAuNzqSWFMo0=","SHA256":"F6E9873C02AD8B88D0DE06E0707526814A354C04456DD6F8FB78A1C154A37E84"}},
  {"KB":"KB5043080","Build":26100,"Product":"Server","UpdateID":"fe12f49d-f2f0-4de3-a2ed-2946a5bbd7ef","Name":"windows11.0-kb5043080-x64_953449672073f8fb99badb4cc6d5d7849b9c83e8.msu","Digest":"lTRJZyBz+PuZuttMxtXXhJucg+g=","SHA256":"819632610A101AF11C72907FB13FF05B5FB4222C0E263EE9A03BCC1D1D5F26A4","Size":533761740,"Prerequisites":[],"MinimumUBR":1742,"WsusPayload":{"ParentID":"37e7f002-4e03-40d7-86f7-96c819c37499","ParentRevision":100,"ParentKB":"KB5043080","UpdateID":"6a04bded-a627-4f96-9b76-188d68868faa","RevisionNumber":100,"Name":"Windows11.0-KB5043080-x64.msu","Size":533761740,"Digest":"lTRJZyBz+PuZuttMxtXXhJucg+g=","SHA256":"819632610A101AF11C72907FB13FF05B5FB4222C0E263EE9A03BCC1D1D5F26A4"}},
  {"KB":"KB5137282","Build":26100,"Product":"Server","UpdateID":"dfefe672-6a73-4e11-8009-f99974edf6eb","Name":"windows11.0-kb5137282-x64-ndp481_bbcebf76a7279994641423104869a95bfff81be6.msu","Digest":"u86/dqcnmZRkFCMQSGmpW//4G+Y=","SHA256":"43579D889718FD07A850C9FC896AA0EC146D9100A2716D51A2AE35E823ED74C0","Size":97073543,"Prerequisites":[],"WsusPayload":{"ParentID":"5b2a09ce-2d11-42d2-a167-bbee562086e8","ParentRevision":100,"ParentKB":"KB5137282","UpdateID":"8e165382-77dc-47e9-b3ad-561355cd8a60","RevisionNumber":100,"Name":"Windows11.0-KB5137282-x64-NDP481.cab","Size":96987551,"Digest":"/8BcOKmxgxNHxy/lBHVoph6ulLw=","SHA256":"3EDC6EB93032D33C7ECEBCEBC70784295A53B3AB5414CBAA5A774BB08EEEDD96"}},
  {"KB":"KB5143580","Build":26100,"Product":"Server","UpdateID":"816c90aa-8479-4090-a723-118af930a5aa","Name":"windows11.0-kb5143580-x64_bb20f6fca5282bdfa7e60318a930a73da82e53e8.msu","Digest":"uyD2/KUoK9+n5gMYqTCnPaguU+g=","SHA256":"63786A3F68C95AD04437BBA7010D3F950573CE47FC68F49F15346736A2B4EE52","Size":2079552296,"Prerequisites":["KB5043080"],"WsusPayload":{"ParentID":"b3c68405-17bb-40e1-ab0b-ab185ecfab96","ParentRevision":100,"ParentKB":"KB5143580","UpdateID":"d5496437-4f70-4477-915f-6d92b75d0e05","RevisionNumber":100,"Name":"Windows11.0-KB5143580-x64.msu","Size":2079552296,"Digest":"uyD2/KUoK9+n5gMYqTCnPaguU+g=","SHA256":"63786A3F68C95AD04437BBA7010D3F950573CE47FC68F49F15346736A2B4EE52"}}
]
'@ | ConvertFrom-Json

# Microsoft detectoids 8b031147-1af6-460c-b9c5-fc3fd195d738 and 865e1f0e-93e6-4b26-b2a1-b8e5c18240b5.
# 14393 仅读原生架构的生效堆栈，不用 UBR、已下载或暂存的服务包推断。
function Get-Nemes14393Winner($Hive,$Architecture) {
    $identity=switch ($Architecture) {
        9 { 'amd64_microsoft-windows-servicingstack_31bf3856ad364e35_none_4a207b402ad93a1c' }
        0 { 'x86_microsoft-windows-servicingstack_31bf3856ad364e35_none_ee01dfbc727bc8e6' }
        default { return }
    }
    $key=$Hive.OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\Winners\$identity\10.0",$false)
    if (!$key) { return }
    try {
        if ($key.GetValueKind('') -ne [Microsoft.Win32.RegistryValueKind]::String) { return }
        $version=$key.GetValue('')
        if ($version -is [string] -and $version -cmatch '\A10\.0\.14393\.([0-9]{1,5})\z') {
            $revision=[int]$Matches[1]
            if ($revision -gt 0 -and $revision -le 65535) { return $revision }
        }
    } finally { $key.Dispose() }
}

# Only 14393 uses the active SideBySide winner. On 17763 and 20348 we
# inspect installed CBS package states during the package inventory instead.
function Get-NemesSSU([int]$Build) {
    if ($Build -ne 14393) { return }
    $arch=@(Get-CimInstance -ClassName Win32_Processor -Property Architecture -OperationTimeoutSec 15 -ErrorAction Stop |
        Select-Object -ExpandProperty Architecture -Unique)
    if ($arch.Count -ne 1 -or $arch[0] -notin 0,9) { return }
    $native=if ([Environment]::Is64BitOperatingSystem) { $arch[0] } else { 0 }
    return Get-Nemes14393Winner ([Microsoft.Win32.Registry]::LocalMachine) $native
}

function Test-NemesX64 {
    # Win32_Processor.Architecture reflects the native OS architecture, including under emulation.
    $cpus=@(Get-CimInstance -ClassName Win32_Processor -Property Architecture -OperationTimeoutSec 15 -ErrorAction Stop)
    return ([Environment]::Is64BitOperatingSystem -and $cpus.Count -gt 0 -and
        !@($cpus | Where-Object { $_.Architecture -ne 9 }).Count)
}

function Get-PackageStates([string[]]$KBs,$StackRevision,[int]$Build) {
    # Refresh prerequisites and replacements using exact registrations. Fail closed on incomplete inventory.
    # 重新核对前置包和替代包的精确登记，读取失败时禁止按缺失处理。
    $states=@{}
    foreach ($kb in $KBs) { $states[$kb]='ABSENT' }
    foreach ($fix in (Get-QfeInventory)) {
        $id=[string]$fix.HotFixID
        if ($states.ContainsKey($id)) { $states[$id]='INSTALLED' }
    }
    foreach ($pkg in (Get-CbsInventory $states $StackRevision $Build -Prerequisites)) {
        $id=$pkg.KB
        # A superseded, exact prerequisite registration still requires the
        # version cross-check in Add-NemesDownloadStep. Never infer a CVE fix.
        $superseded=$pkg.CurrentState -eq 0x50 -and $pkg.PrerequisiteIdentity
        $states[$id]=if ($states[$id] -eq 'PENDING' -or $pkg.CurrentState -in 0x60,0x05) { 'PENDING' }
            elseif ($states[$id] -ne 'REVIEW' -and $superseded) { 'SUPERSEDED' }
            elseif ($states[$id] -ne 'REVIEW' -and $pkg.CurrentState -in 0x70,0x80) { 'INSTALLED' }
            else { 'REVIEW' }
    }
    return $states
}

function Test-NemesMicrosoftSignature([string]$Path,[hashtable]$Detail) {
    # Verify the exact Authenticode signer selected by WinVerifyTrust. Never build a second
    # online chain, or treat an embedded certificate or a publisher string alone as proof.
    try {
        if (!('NemesIIS.OfflineTrust' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
namespace NemesIIS {
    public static class OfflineTrust {
        [StructLayout(LayoutKind.Sequential)]
        struct FileInfo {
            public uint size;
            public IntPtr path, handle, subject;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct TrustData {
            public uint size;
            public IntPtr policy, client;
            public uint ui, revocation, choice;
            public IntPtr file;
            public uint action;
            public IntPtr state, url;
            public uint flags, context;
            public IntPtr settings;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Signer {
            public uint size, verifyTimeLow, verifyTimeHigh, certificateCount;
            public IntPtr certificates;
            public uint type;
            public IntPtr signerInfo;
            public uint error, countersignerCount;
            public IntPtr countersigners, chain;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct ProviderCertificate {
            // Only the leading fields of CRYPT_PROVIDER_CERT are read.
            public uint size;
            public IntPtr cert;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct ChainPolicy {
            public uint size, flags;
            public IntPtr extra;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct ChainStatus {
            public uint size, error;
            public int chain, element;
            public IntPtr extra;
        }
        [DllImport("wintrust.dll", ExactSpelling=true)]
        static extern int WinVerifyTrust(IntPtr hwnd, ref Guid id, ref TrustData data);
        [DllImport("wintrust.dll", ExactSpelling=true)]
        static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll", ExactSpelling=true)]
        static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider, uint index, bool counter, uint counterIndex);
        [DllImport("crypt32.dll", ExactSpelling=true, SetLastError=true)]
        static extern bool CertVerifyCertificateChainPolicy(IntPtr oid, IntPtr chain, ref ChainPolicy policy, ref ChainStatus status);
        [DllImport("crypt32.dll", ExactSpelling=true, CharSet=CharSet.Unicode)]
        static extern uint CertGetNameStringW(IntPtr cert, uint type, uint flags,
            [MarshalAs(UnmanagedType.LPStr)] string oid, StringBuilder name, uint count);

        public static bool Verify(string path) {
            string code;
            uint native;
            return Verify(path, out code, out native);
        }
        public static bool Verify(string path, out string code, out uint native) {
            code = "WINTRUST";
            native = 0;
            Guid id = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
            IntPtr noUI = new IntPtr(-1);
            TrustData data = new TrustData();
            FileInfo info = new FileInfo();
            try {
                info.size = (uint)Marshal.SizeOf(typeof(FileInfo));
                info.path = Marshal.StringToCoTaskMemUni(path);
                data.size = (uint)Marshal.SizeOf(typeof(TrustData));
                data.ui = 2; // WTD_UI_NONE
                data.choice = 1; // WTD_CHOICE_FILE
                data.action = 1; // WTD_STATEACTION_VERIFY
                // WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4
                data.flags = 0x10 | 0x1000 | 0x2000;
                data.file = Marshal.AllocCoTaskMem((int)info.size);
                Marshal.StructureToPtr(info, data.file, false);
                native = unchecked((uint)WinVerifyTrust(noUI, ref id, ref data));
                if (native != 0) return false;
                code = "TRUST_STATE";
                if (data.state == IntPtr.Zero) return false;
                code = "TRUST_PROVIDER";
                IntPtr provider = WTHelperProvDataFromStateData(data.state);
                if (provider == IntPtr.Zero) return false;
                code = "TRUST_SIGNER";
                IntPtr ptr = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
                if (ptr == IntPtr.Zero || Marshal.ReadInt32(ptr) < Marshal.SizeOf(typeof(Signer))) return false;
                Signer signer = (Signer)Marshal.PtrToStructure(ptr, typeof(Signer));
                code = "SIGNER_ERROR";
                native = signer.error;
                if (native != 0) return false;
                code = "SIGNER_CHAIN";
                if (signer.chain == IntPtr.Zero) return false;
                code = "SIGNER_CERTIFICATE";
                if (signer.certificates == IntPtr.Zero || signer.certificateCount == 0 ||
                    Marshal.ReadInt32(signer.certificates) < Marshal.SizeOf(typeof(ProviderCertificate))) return false;
                ChainPolicy policy = new ChainPolicy();
                policy.size = (uint)Marshal.SizeOf(typeof(ChainPolicy));
                policy.flags = 0x40000; // MICROSOFT_ROOT_CERT_CHAIN_POLICY_DISABLE_FLIGHT_ROOT_FLAG
                ChainStatus status = new ChainStatus();
                status.size = (uint)Marshal.SizeOf(typeof(ChainStatus));
                // CERT_CHAIN_POLICY_MICROSOFT_ROOT, without test or flight roots.
                code = "ROOT_POLICY_API";
                if (!CertVerifyCertificateChainPolicy(new IntPtr(7), signer.chain, ref policy, ref status)) {
                    native = unchecked((uint)Marshal.GetLastWin32Error());
                    return false;
                }
                // Microsoft Root Certificate Authority 2011 requires CHECK_APPLICATION_ROOT.
                // https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certverifycertificatechainpolicy
                if (status.error == 0x800B0109) { // CERT_E_UNTRUSTEDROOT
                    policy.flags = 0x60000; // CHECK_APPLICATION_ROOT | DISABLE_FLIGHT_ROOT
                    status = new ChainStatus();
                    status.size = (uint)Marshal.SizeOf(typeof(ChainStatus));
                    if (!CertVerifyCertificateChainPolicy(new IntPtr(7), signer.chain, ref policy, ref status)) {
                        native = unchecked((uint)Marshal.GetLastWin32Error());
                        return false;
                    }
                }
                code = "MICROSOFT_ROOT";
                native = status.error;
                if (native != 0) return false;
                code = "SIGNER_CERTIFICATE";
                ProviderCertificate leaf = (ProviderCertificate)Marshal.PtrToStructure(signer.certificates, typeof(ProviderCertificate));
                StringBuilder org = new StringBuilder(256);
                if (leaf.cert == IntPtr.Zero) return false;
                code = "ORGANIZATION_READ";
                if (CertGetNameStringW(leaf.cert, 3, 0, "2.5.4.10", org, (uint)org.Capacity) <= 1) return false;
                code = "MICROSOFT_ORGANIZATION";
                if (!String.Equals(org.ToString(), "Microsoft Corporation", StringComparison.OrdinalIgnoreCase)) return false;
                code = "";
                return true;
            } finally {
                if (data.state != IntPtr.Zero) {
                    data.action = 2; // WTD_STATEACTION_CLOSE
                    WinVerifyTrust(noUI, ref id, ref data);
                }
                Marshal.FreeCoTaskMem(data.file);
                Marshal.FreeCoTaskMem(info.path);
            }
        }
    }
}
'@
        }
        [string]$code=''
        [uint32]$native=0
        $ok=[NemesIIS.OfflineTrust]::Verify($Path,[ref]$code,[ref]$native)
        if (!$ok -and $null -ne $Detail) {
            $Detail.Code=$code
            if ($native) { $Detail.NativeCode=$native }
        }
        return $ok
    } catch {
        if ($null -ne $Detail) { $Detail.Code='TRUST_RUNTIME' }
        return $false
    }
}

function Test-NemesTransferUrl([string]$Url,[string]$PinnedIp,[switch]$Origin,[switch]$Cab,[switch]$Oss,[switch]$Exe) {
    if ($Cab -and $Exe) { return $false }
    if ($Oss) {
        $server=$Url
        if (!$Origin) {
            $target=ConvertFrom-NemesOssUrl $Url
            if (!$target -or $Cab.IsPresent -ne $target.Cab -or $Exe.IsPresent -ne $target.Exe) { return $false }
            $server=$target.Origin
        }
        if ($server -cnotmatch '\Ahttps?://([a-z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?\z' -or [int]$Matches[2] -gt 65535) { return $false }
        $name=$Matches[1]
        if (Test-NemesOssIp $name) { return !$PinnedIp }
        return ((Test-NemesOssDomain $name) -and (Test-NemesOssIp $PinnedIp))
    }
    $addresses=$null
    if ($PinnedIp) {
        if ($Url -cnotmatch '\Ahttps?://([^:/]+)') { return $false }
        $name=$Matches[1]
        $addresses=@{ $name=$PinnedIp }
    }
    if ($Origin) { return Test-NemesOrigin $Url $addresses }
    return Test-NemesPackageUrl $Url $null $addresses -Cab:$Cab -Exe:$Exe
}

# Text from a WSUS response is untrusted, especially over HTTP. Reject a suspect
# field as a whole. Never put a response body, header list or exception into reports.
# 仅显示通过筛选的短消息，含凭据、路径、链接或控制字符的片段直接舍弃。
function Get-NemesSafeText([string]$Text) {
    $Text=$Text.Trim()
    if (!$Text -or $Text.Length -gt 240 -or $Text.StartsWith('-') -or
        $Text -cnotmatch "\A[\p{L}\p{N} .,:;!()'_，。：；！（）-]+\z" -or
        $Text -match 'cookie|authorization|proxy-auth|bearer|pass(word|wd|phrase)|credential|secret|token|private|密码|令牌|口令|凭据|密钥|会话|堆栈' -or
        $Text -match '\b(?:basic|ntlm|negotiate|pwd|key|username|user[ _-]?id|sid|ticket|signature)\b|[a-z0-9_-]{24,}' -or
        $Text -match 'api[ _-]?key|client[ _-]?id|session|encrypteddata|stack ?trace|exception at|\b\w+(?:\.\w+)+\(') { return }
    $Text
}

function Get-NemesFaultMessage($Body) {
    $fault=Get-NemesSoapElement $Body Fault -Optional
    if (!$fault) { return }
    $parts=foreach ($name in 'faultstring','Message') {
        try {
            $node=$fault
            if ($name -eq 'Message') { $node=Get-NemesSoapElement $fault detail '' -Optional }
            if (!$node) { continue }
            $field=Get-NemesSoapElement $node $name '' -Optional
            if (!$field -or $field.PSBase.ChildNodes.Count -ne 1 -or
                $field.PSBase.FirstChild.PSBase.NodeType -notin 'Text','CDATA') { continue }
            # ASP.NET can append an entire stack after the first line.
            $text=Get-NemesSafeText (($field.PSBase.InnerText -split '\r?\n',2)[0])
            if ($text) { "${name}: $text" }
        } catch { continue }
    }
    $parts -join ' | '
}

function Get-NemesErrorText([byte[]]$Bytes,[string]$Mime) {
    if (!$Bytes -or $Bytes.Length -gt 32KB) { return }
    $text=[Text.UTF8Encoding]::new($false,$true).GetString($Bytes).TrimStart([char]0xFEFF)
    if ($Mime -eq 'text/plain') { return Get-NemesSafeText $text }
    # IIS custom errors include paths and request details below the title.
    # IIS 详细错误页可能包含路径及请求信息，只读取标题。
    if ($Mime -eq 'text/html' -and
        $text -match '\A\s*(?:<!doctype\s+html[^>]*>\s*)?<html\b[^>]*>\s*(?:<head\b[^>]*>\s*)?(?:<meta\b[^>]*>\s*)*<title>([^<>]+)</title>') {
        return Get-NemesSafeText $Matches[1]
    }
}

function Stop-NemesQuery([string]$Code,[string]$ServerMessage) {
    $failure=[IO.InvalidDataException]::new('FAILED')
    $failure.Data['NemesQueryCode']=$Code
    if ($ServerMessage) { $failure.Data['NemesServerMessage']=$ServerMessage }
    throw $failure
}

function Get-NemesQueryDiagnostic([string]$Stage,[Exception]$Failure,[bool]$LiteralIp,[string]$Origin,[switch]$RegistrationAttempted) {
    # Unwrap task and PowerShell exceptions without depending on localized OS error text.
    # 逐层读取异常类型和数字代码，不解析本地化系统错误文本。
    $code='SOAP_INVALID'
    $phase=''
    $serverMessage=''
    $registrationField=''
    $native=$null
    for ($e=$Failure; $e; $e=$e.InnerException) {
        if ($e.Data['NemesServerMessage']) { $serverMessage=$e.Data['NemesServerMessage'] }
        if ($e.Data['NemesPhase']) { $phase=$e.Data['NemesPhase'] }
        if ($e.Data['NemesQueryCode']) {
            $code=$e.Data['NemesQueryCode']
            if ($code -ceq 'REGISTRATION_INFO') { $registrationField=[string]$e.Data['NemesRegistrationField'] }
            break
        }
        if ($e -is [Net.Sockets.SocketException]) {
            $native=$e.NativeErrorCode
            $code=if ($e.SocketErrorCode -eq [Net.Sockets.SocketError]::TimedOut) { 'TIMEOUT' } else { 'CONNECT' }
        } elseif ($e -is [Security.Authentication.AuthenticationException]) {
            $code='TLS'
            break
        } elseif ($e -is [TimeoutException]) { $code='TIMEOUT' }
    }
    if ($Stage -eq 'DNS' -and $code -notin 'DNS_PRIVATE','TIMEOUT') { $code='DNS_RESOLVE' }
    if ($Stage -eq 'Request') { $code='REQUEST' }
    $message=switch -CaseSensitive -Regex ($code) {
        '^DNS_RESOLVE$' {
            '无法解析 WSUS 私网 IPv4 地址。请核对完整域名和 DNS 记录。'
            'No private IPv4 address was resolved. Check the WSUS FQDN and DNS records.'
            break
        }
        '^DNS_PRIVATE$' {
            '域名解析结果包含非私网 IPv4 地址，已停止连接。请核对内部 DNS。'
            'DNS returned a non-private IPv4 address. The connection was blocked. Check internal DNS.'
            break
        }
        '^TIMEOUT$' {
            '查询超时。请核对 DNS、端口、防火墙和 WSUS 服务状态。'
            'The query timed out. Check DNS, the port, firewall and WSUS availability.'
            break
        }
        '^CONNECT$' {
            '连接失败或中断。请核对 WSUS 地址、端口和防火墙。'
            'The connection failed or was interrupted. Check the WSUS address, port and firewall.'
            break
        }
        '^TLS$' {
            if ($LiteralIp) {
                'TLS 握手失败。请优先使用证书匹配的 WSUS 完整域名。使用 IP 时证书 SAN 必须包含该 IP。核对证书链、有效期和 HTTPS 绑定。'
                'TLS failed. Use the WSUS FQDN on its certificate. An IP address needs a matching IP SAN. Check the trust chain, validity and HTTPS binding.'
            } else {
                'TLS 握手失败。请核对 WSUS 域名与证书 SAN、信任链、有效期和 HTTPS 绑定。'
                'TLS failed. Verify the WSUS name against the certificate SAN, trust chain, validity and HTTPS binding.'
            }
            break
        }
        '^TLS_SETUP$' {
            '无法为本次连接设置独立的证书选项。请核对 PowerShell 策略并使用受信的 WSUS 证书。'
            'Could not configure per-connection certificate settings. Check PowerShell policy and use a trusted WSUS certificate.'
            break
        }
        '^HTTP_(401|403|407)$' {
            '访问被拒绝。请核对 WSUS 服务的访问权限和身份验证要求。客户端不发送登录凭据。'
            'Access was denied. Check WSUS permissions and authentication requirements. The client sends no login credentials.'
            break
        }
        '^HTTP_(404|405)$' {
            '未找到 WSUS 接口或不支持 POST。请核对端口、站点绑定和对应的 ASMX 服务。'
            'The WSUS endpoint is missing or POST is disabled. Check the port, site binding and ASMX service.'
            break
        }
        '^HTTP_3[0-9]{2}$' {
            '服务返回重定向，客户端未跟随。请填写实际 WSUS 地址和端口，优先使用已验证的 HTTPS。'
            'A redirect was blocked. Enter the direct WSUS address and port. Prefer verified HTTPS.'
            break
        }
        '^HTTP_503$' {
            'WSUS 服务暂不可用。请核对 WsusPool 应用程序池状态，稍后重试。'
            'WSUS is unavailable. Check the WsusPool application pool and retry later.'
            break
        }
        '^HTTP_[1-5][0-9]{2}$' {
            'WSUS 返回 HTTP 错误。请对照状态码检查 IIS 日志和 WSUS 应用池。'
            'WSUS returned an HTTP error. Check this status in IIS logs and inspect the WSUS application pool.'
            break
        }
        '^HTTP_RESPONSE$' {
            'HTTP 响应无效或不完整。请核对响应长度、编码及网关限制。'
            'Invalid or incomplete HTTP response. Check response framing, encoding and gateway limits.'
            break
        }
        '^SOAP_RegistrationRequired$' {
            if ($RegistrationAttempted) {
                'WSUS 仍要求注册。已停止重复发送。请核对客户端记录、身份和 WSUS 日志。'
                'WSUS still requires registration. No further registration was sent. Check the client record, identity and WSUS logs.'
            } elseif ($Stage -in 'GetConfig','GetAuthorizationCookie','GetCookie') {
                'WSUS 在签发有效会话前要求注册。请管理员核对授权服务和服务器日志。'
                'WSUS requested registration before issuing a valid session cookie. Check the authorization service and server logs.'
            } else {
                'WSUS 要求注册本机。获准后可使用 -WsusUrl 和 -AllowWsusRegistration 重试，或联系 WSUS 管理员。'
                'WSUS requires registration. If authorized, retry with -WsusUrl and -AllowWsusRegistration or contact the WSUS administrator.'
            }
            break
        }
        '^REGISTRATION_INFO$' {
            $issue=@(Get-NemesRegistrationIssue $registrationField)
            if ($issue.Count -eq 2) {
                "无法核实本机$($issue[0])（$registrationField），未发送注册请求。请核对该字段及本机读取权限。"
                "Could not verify the local $($issue[1]) ($registrationField). Registration was not sent. Check this field and local read permissions."
            } else {
                $registrationField=''
                '未能核实本机注册信息，未发送注册请求。请核对本机系统信息和读取权限。'
                'Registration was not sent. Check local system information and read permissions.'
            }
            break
        }
        '^SOAP_(CookieExpired|InvalidCookie|ServerChanged|ConfigChanged|InvalidAuthorizationCookie)$' {
            'WSUS 配置或授权会话无效。请核对服务器间配置、系统时间和授权服务。'
            'WSUS configuration or session validation failed. Check server consistency, system time and authorization services.'
            break
        }
        '^SOAP_(ServerBusy|InternalServerError)$' {
            'WSUS 繁忙或内部错误。请检查 WSUS 服务日志，稍后重试。'
            'WSUS is busy or reported an internal error. Check the WSUS service logs and retry later.'
            break
        }
        '^SOAP_(FAULT|InvalidParameters|VersionMismatch|FileLocationChanged|RegistrationNotRequired)$' {
            'WSUS 返回 SOAP 故障。请核对服务接口、协议版本及 WSUS 日志。'
            'WSUS returned a SOAP fault. Check the endpoint, protocol version and WSUS logs.'
            break
        }
        '^SOAP_AUTH$' {
            'WSUS 授权配置不受支持。请核对 SimpleTargeting 和 SimpleAuthWebService。'
            'Unsupported WSUS authorization settings. Check SimpleTargeting and SimpleAuthWebService.'
            break
        }
        '^REQUEST$' {
            '无法构造查询。请核对本机 DNS 名称和补丁目录。'
            'Could not build the query. Check the local DNS host name and package catalog.'
            break
        }
        default {
            $code='SOAP_INVALID'
            '响应不符合 WSUS SOAP 1.1 格式。请核对 WSUS 服务地址、XML 字段和协议版本。'
            'The reply is not a valid WSUS SOAP 1.1 response. Check the WSUS endpoint, XML fields and protocol version.'
        }
    }
    if ($code -in 'TLS','TIMEOUT' -and $Origin -match '^https://[^/]+:8530$' -and $phase -in '','TLS') {
        $message=@('8530 通常是 HTTP。跳过证书校验无法启用 TLS。请核对 HTTP 8530 或 HTTPS 8531 绑定。'
            '8530 usually serves HTTP. Skipping certificate checks cannot enable TLS. Verify HTTP 8530 or HTTPS 8531 bindings.')
    } elseif ($code -eq 'TIMEOUT' -and $phase -eq 'Response') {
        $message=@('已发送请求，等待 WSUS 响应超时。请核对 WsusPool 和 IIS 日志。'
            'WSUS response timed out after sending. Check WsusPool and IIS logs.')
    } elseif ($code -eq 'TIMEOUT' -and $phase -eq 'TCP') {
        $message=@('TCP 连接超时，请核对端口监听、路由和防火墙。'
            'TCP connection timed out. Check the listener, route and firewall.')
    } elseif ($code -eq 'TIMEOUT' -and $phase -eq 'TLS') {
        $message=@('TCP 可达，TLS 握手超时。请核对 HTTPS 绑定和 TLS 配置。'
            'TCP reachable. TLS handshake timed out. Check HTTPS bindings and TLS configuration.')
    }
    $detail=[ordered]@{Stage=$Stage;Code=$code;Message=$message[0];MessageEn=$message[1]}
    if ($registrationField) { $detail.RegistrationField=$registrationField }
    if ($serverMessage -and $Stage -ne 'RegisterComputer' -and $code -ne 'REGISTRATION_INFO') { $detail.ServerMessage=$serverMessage }
    if ($phase) { $detail.TransportPhase=$phase }
    if ($null -ne $native) { $detail.NativeCode=$native }
    $detail
}

function Stop-NemesTruncatedBody {
    $failure=[IO.InvalidDataException]::new('HASH_ERROR')
    $failure.Data['NemesTruncated']=$true
    $failure.Data['NemesPhase']='Receive'
    throw $failure
}

function Assert-NemesRange([long]$RangeStart,[long]$RangeEnd,[long]$Size,[IO.Stream]$Destination,[bool]$Soap) {
    if (!$RangeStart -and !$RangeEnd) { return }
    if ($Soap -or $RangeStart -lt 0 -or $RangeEnd -lt $RangeStart -or $RangeEnd -ge $Size -or $Size -gt 8GB -or
        ($RangeEnd-$RangeStart) -ge 8MB -or
        !$Destination.CanSeek -or !$Destination.CanWrite -or $Destination.Length -ne $RangeStart -or
        $Destination.Position -ne $RangeStart) { throw 'FAILED' }
}

function Get-NemesPackageTimeoutMs([long]$Size) {
    if ($Size -ge 128MB) { return 7200000L }
    return 1200000L
}

function Read-NemesChunks([IO.Stream]$tls, [IO.Stream]$Destination, [Diagnostics.Stopwatch]$clock,
    [byte[]]$Buffer, [int]$Offset, [int]$Used, [long]$ResponseMs,[long]$BodyLimit,[long]$ExactSize,
    [switch]$Metadata,[switch]$Partial,[long]$PackageTimeoutMs=1200000L) {
    # XML has a bounded size. A package additionally requires an exact, independently pinned length.
    # 仅接受纯十六进制长度与 CRLF。更新文件必须与独立固定的字节数完全一致。
    $state='size'
    [long]$total=0
    [long]$remaining=0
    $chunks=0
    $line=''
    $deadline=if ($ExactSize) { $PackageTimeoutMs } else { $ResponseMs }
    $chunkLimit=if ($ExactSize) { 1048576 } else { 8192 }
    while ($true) {
        if ($Offset -ge $Used) {
            if ($line -and (($state -eq 'size' -and $line -cnotmatch '\A[a-fA-F0-9]{1,9}\r?\z') -or
                ($state -ne 'size' -and $line -cne "`r"))) { throw 'FAILED' }
            $left=[int][Math]::Min($ResponseMs,$deadline-$clock.ElapsedMilliseconds)
            if ($left -le 0) { Stop-NemesQuery 'TIMEOUT' }
            $read=$tls.ReadAsync($Buffer,0,$Buffer.Length)
            if (!$read.Wait($left)) { Stop-NemesQuery 'TIMEOUT' }
            if (!$read.Result) {
                # Only a cut payload or EOF between valid chunks can resume. Never retry a malformed boundary.
                $written=$total-$remaining
                if ($ExactSize -and ($Partial -or $written -gt 0) -and $written -lt $ExactSize -and
                    ($remaining -or ($state -eq 'size' -and !$line))) { Stop-NemesTruncatedBody }
                if ($ExactSize -and ($remaining -or $total -ne $ExactSize)) { throw 'HASH_ERROR' }
                throw 'FAILED'
            }
            $Offset=0
            $Used=$read.Result
        }
        if ($remaining) {
            $count=[int][Math]::Min($remaining,[long]($Used-$Offset))
            try { $Destination.Write($Buffer,$Offset,$count) }
            catch { $_.Exception.Data['NemesPhase']='Write'; throw }
            if ($ExactSize -and $NemesByteTask) { Show-NemesByteProgress $Destination $NemesByteTask $clock }
            $remaining-=$count
            $Offset+=$count
            continue
        }
        $next=$Buffer[$Offset]
        $Offset++
        if ($next -ne 10) {
            if ($line.Length -ge 10) { throw 'FAILED' }
            $line+=[char]$next
            continue
        }
        if ($state -eq 'size') {
            if ($line -cnotmatch '\A([a-fA-F0-9]{1,9})\r\z') { throw 'FAILED' }
            $remaining=[Convert]::ToInt64($Matches[1],16)
            if ($remaining -gt $BodyLimit-$total) {
                if ($Metadata) { Stop-NemesQuery 'METADATA_LIMIT' }
                if ($ExactSize) { throw 'HASH_ERROR' }
                throw 'FAILED'
            }
            if ($remaining) {
                $chunks++
                if ($chunks -gt $chunkLimit) { throw 'FAILED' }
                $total+=$remaining
                $state='boundary'
            } elseif ($ExactSize -and $total -ne $ExactSize) { throw 'HASH_ERROR' }
            else { $state='finish' }
        } else {
            if ($line -cne "`r") { throw 'FAILED' }
            if ($state -eq 'finish') {
                if ($Offset -ne $Used -or ($tls.CanSeek -and $tls.Position -ne $tls.Length)) { throw 'FAILED' }
                if (!$total) { throw 'FAILED' }
                return
            }
            $state='size'
        }
        $line=''
    }
}

function Read-NemesResponse([IO.Stream]$tls, [IO.Stream]$Destination, [long]$Size, [Diagnostics.Stopwatch]$clock,
    [switch]$Soap,[switch]$Metadata,[long]$GetStartMs=0,[long]$RangeStart=0,[long]$RangeEnd=0,[switch]$Oss) {
    Assert-NemesRange $RangeStart $RangeEnd $Size $Destination ($Soap -or $Metadata)
    $requested=$RangeStart -or $RangeEnd
    # SOAP retains its 60-second budget. Each GET gets 90 seconds from sending its request.
    # SOAP 仍为 60 秒。每次 GET 从发请求开始等待 90 秒，所有分段共用整包时限。
    $responseMs=if ($Soap) { 60000L } else { 90000L }
    $headerDeadline=if ($Soap) { $responseMs } else { [Math]::Min((Get-NemesPackageTimeoutMs $Size),$GetStartMs+$responseMs) }
    $header=[byte[]]::new(32KB)
    $used=0
    try {
        do {
            $left=[int]($headerDeadline-$clock.ElapsedMilliseconds)
            if ($left -le 0) { Stop-NemesQuery 'TIMEOUT' }
            if ($used -ge $header.Length) { throw 'FAILED' }
            $read=$tls.ReadAsync($header,$used,$header.Length-$used)
            if (!$read.Wait($left)) { Stop-NemesQuery 'TIMEOUT' }
            if (!$read.Result) { throw 'FAILED' }
            $used+=$read.Result
            $raw=[Text.Encoding]::ASCII.GetString($header,0,$used)
            $end=$raw.IndexOf("`r`n`r`n",[StringComparison]::Ordinal)
        } while ($end -lt 0)
    } catch {
        # Never retry an error status even if its response headers were cut short.
        $expectedStatus=if ($RangeStart) { '206' } elseif ($requested) { '20[06]' } else { '200' }
        if (!$Soap -and $used -and $raw -cnotmatch "\AHTTP/1\.[01] $expectedStatus(?: |\r\n)") { $_.Exception.Data['NemesNoRetry']=$true }
        throw
    }
    $lines=$raw.Substring(0,$end) -split '\r\n'
    if ($lines[0] -cnotmatch '\A(HTTP/1\.[01] ([1-5][0-9]{2}))(?: ([ -~]*))?\z') { throw 'FAILED' }
    $status=$Matches[2]
    if ($status -ne '200' -and !($requested -and $status -eq '206')) {
        $summary=$Matches[1]
        # An object store can echo signed query data. Keep only the protocol and numeric status.
        # 对象存储可能在错误内容中回显签名参数。只保留协议与状态码。
        $reason=if (!$Oss) { Get-NemesSafeText $Matches[3] }
        if ($reason) { $summary+=" $reason" }
        $code='HTTP_'+$status
        $soapFault=$Soap -and $status -eq '500'
        $types=@($lines -match '^Content-Type:')
        $mime=if ($types.Count -eq 1) { ($types[0].Substring(13) -split ';',2)[0].Trim() }
        $shortBody=$status -match '^[45]' -and $mime -in 'text/plain','text/html' -and
            @($lines -match '^Content-Length:').Count -eq 1 -and !($lines -match '^Transfer-Encoding:')
        if (!$Oss -and ($soapFault -or $shortBody)) {
            # Do not send error bodies to an MSU file or treat a 500 as a successful reply.
            # 错误正文不写入补丁文件，读取附加说明失败时保留原状态码。
            $errorBody=[IO.MemoryStream]::new()
            try {
                $limit=if ($soapFault) { 4MB } else { 32KB }
                $deadline=if ($soapFault) { $responseMs } else { [Math]::Min($headerDeadline,$clock.ElapsedMilliseconds+1500L) }
                Read-NemesBody $tls $errorBody 0 $clock $true $header $used $end $lines $deadline $limit
                $payload=$errorBody.ToArray()
                $extra=$null
                if ($soapFault) {
                    try {
                        $body=Get-NemesSoapBody $payload
                        $fault=Get-NemesSoapFault $body
                        if ($fault) {
                            $code=$fault
                            $extra=Get-NemesFaultMessage $body
                        }
                    } catch {}
                }
                if (!$extra -and $shortBody) { $extra=Get-NemesErrorText $payload $mime }
                if ($extra) { $summary+=" | $extra" }
            } catch {} finally { $errorBody.Dispose() }
        }
        if ($Soap) { Stop-NemesQuery $code $summary }
        $state=switch ($status) {
            { $_ -in '401','403' } { 'ACCESS_DENIED' }
            { !$RangeStart -and $_ -in '404','410' } { 'MISSING' }
            default { 'FAILED' }
        }
        $failure=[IO.InvalidDataException]::new($state)
        $failure.Data['NemesServerMessage']=$summary
        $failure.Data['NemesQueryCode']=$code
        $failure.Data['NemesNoRetry']=$true
        throw $failure
    }
    $restart=$requested -and $status -eq '200'
    try {
        Read-NemesBody $tls $Destination $Size $clock $Soap $header $used $end $lines $responseMs -Metadata:$Metadata `
            -RangeStart $RangeStart -RangeEnd $RangeEnd -Restart:$restart
    } catch {
        if ($restart -and $RangeStart) { $_.Exception.Data['NemesNoRetry']=$true }
        elseif ($restart) { $_.Exception.Data['NemesWholeFile']=$true }
        throw
    }
}

function Read-NemesBody($tls,$Destination,$Size,$clock,$Soap,$header,$used,$end,$lines,[long]$ResponseMs,
    [long]$BodyLimit=4MB,[switch]$Metadata,[long]$RangeStart=0,[long]$RangeEnd=0,[switch]$Restart) {
    $partial=($RangeStart -or $RangeEnd) -and !$Restart
    $rangeSeen=$false
    $expected=if ($partial) { $RangeEnd-$RangeStart+1L } else { [long]$Size }
    $length=$null
    $chunked=$false
    $identity=$false
    for ($i=1; $i -lt $lines.Length; $i++) {
        if ($lines[$i] -cnotmatch '\A([A-Za-z0-9_-]+):([\t -~]*)\z') { throw 'FAILED' }
        $field=$Matches[1]
        $value=$Matches[2].Trim()
        if ($field -eq 'Trailer' -or ($field -eq 'Content-Type' -and $value -match '^multipart/byteranges\b')) { Stop-NemesQuery 'HTTP_FRAMING' }
        if ($field -eq 'Content-Range') {
            if (!$partial -or $rangeSeen -or !$value.Equals("bytes $RangeStart-$RangeEnd/$Size",[StringComparison]::OrdinalIgnoreCase)) {
                Stop-NemesQuery 'HTTP_FRAMING'
            }
            $rangeSeen=$true
        } elseif ($field -eq 'Content-Encoding') {
            if ($identity -or $value -ne 'identity') { Stop-NemesQuery 'HTTP_ENCODING' }
            $identity=$true
        } elseif ($field -eq 'Transfer-Encoding') {
            if ($chunked -or $value -ne 'chunked' -or !$lines[0].StartsWith('HTTP/1.1 ')) { Stop-NemesQuery 'HTTP_FRAMING' }
            $chunked=$true
        } elseif ($field -eq 'Content-Length') {
            if ($null -ne $length -or $value -cnotmatch '\A[0-9]{1,19}\z') { throw 'FAILED' }
            $length=0L
            if (![long]::TryParse($value,[ref]$length)) { throw 'FAILED' }
        }
    }
    if ($partial -and !$rangeSeen) { Stop-NemesQuery 'HTTP_FRAMING' }
    $offset=$end+4
    $total=[long]($used-$offset)
    if ($chunked) {
        if ($null -ne $length -or (!$Soap -and ($Size -lt 1 -or $Size -gt 8GB))) { Stop-NemesQuery 'HTTP_FRAMING' }
    } else {
        if ($Metadata -and $length -gt 4MB) { Stop-NemesQuery 'METADATA_LIMIT' }
        if ($null -eq $length -or $length -lt 1 -or $length -gt 8GB -or ($Soap -and $length -gt $BodyLimit)) { throw 'FAILED' }
        if (($expected -and $length -ne $expected) -or $total -gt $length) {
            if ($Soap) { throw 'FAILED' }
            throw 'HASH_ERROR'
        }
    }
    # A 200 response to Range replaces the partial file only after validating all headers.
    # 服务器忽略范围时，先验证完整响应头，再从头覆盖本轮临时文件。
    if ($Restart -and $RangeStart) {
        try {
            $Destination.SetLength(0)
            $Destination.Position=0
            if ($NemesByteTask) {
                $NemesByteTask.Initial=$NemesByteTask.Saved=0L
                if ($NemesByteTask.Log) { $NemesByteTask.Log.SetLength(0); $NemesByteTask.Log.Position=0 }
            }
        }
        catch { $_.Exception.Data['NemesPhase']='Write'; throw }
    }
    $deadline=if ($Soap) { $ResponseMs } else { Get-NemesPackageTimeoutMs $Size }
    if ($chunked) {
        $exact=if ($Soap) { 0L } else { $expected }
        if ($exact) { $BodyLimit=$exact }
        try { Read-NemesChunks $tls $Destination $clock $header $offset $used $ResponseMs $BodyLimit $exact -Metadata:$Metadata -Partial:$partial -PackageTimeoutMs $deadline }
        catch {
            if (!$Soap -and !$_.Exception.Data['NemesPhase']) { $_.Exception.Data['NemesPhase']='Receive' }
            throw
        }
        return
    }
    if ($total) {
        try { $Destination.Write($header,$offset,[int]$total) }
        catch { $_.Exception.Data['NemesPhase']='Write'; throw }
    }
    $buffer=[byte[]]::new(128KB)
    while ($total -lt $length) {
        $timeout=[int][Math]::Min($ResponseMs,$deadline-$clock.ElapsedMilliseconds)
        if ($timeout -le 0) { Stop-NemesQuery 'TIMEOUT' }
        $limit=[int][Math]::Min([long]$buffer.Length,$length-$total)
        try {
            $read=$tls.ReadAsync($buffer,0,$limit)
            if (!$read.Wait($timeout)) { Stop-NemesQuery 'TIMEOUT' }
        } catch { if (!$Soap) { $_.Exception.Data['NemesPhase']='Receive' }; throw }
        if (!$read.Result) {
            if ($Soap) { throw 'FAILED' }
            if (($total -or $partial) -and $expected) { Stop-NemesTruncatedBody }
            throw 'HASH_ERROR'
        }
        $total+=$read.Result
        try { $Destination.Write($buffer,0,$read.Result) }
        catch { $_.Exception.Data['NemesPhase']='Write'; throw }
        if (!$Soap -and $NemesByteTask) { Show-NemesByteProgress $Destination $NemesByteTask $clock }
    }
}

function New-NemesTlsStream([IO.Stream]$Stream,[switch]$SkipCertificateCheck) {
    if (!$SkipCertificateCheck) { return [Net.Security.SslStream]::new($Stream,$false) }
    # Async TLS callbacks run without a PowerShell runspace. Scope this callback to a single stream.
    # 异步 TLS 回调没有 PowerShell 运行空间。只绑定到本次连接，禁止设置全局回调。
    try {
        if (!('NemesIIS.WsusTls' -as [type])) {
            Add-Type -TypeDefinition @'
using System.IO;
using System.Net.Security;
namespace NemesIIS {
    public static class WsusTls {
        public static SslStream WithoutIdentityCheck(Stream stream) {
            return new SslStream(stream, false, (sender, cert, chain, errors) => cert != null);
        }
    }
}
'@
        }
        return [NemesIIS.WsusTls]::WithoutIdentityCheck($Stream)
    } catch { Stop-NemesQuery 'TLS_SETUP' }
}

function Invoke-NemesRequest([string]$Origin, [string]$Path, [string]$PinnedIp, [IO.Stream]$Destination,
    [long]$Size, [string]$SoapAction, [byte[]]$Xml, [switch]$SkipCertificateCheck, [Diagnostics.Stopwatch]$PackageClock,
    [long]$RangeStart=0,[long]$RangeEnd=0,[switch]$Oss) {
    $post=![string]::IsNullOrEmpty($SoapAction)
    if ($Oss -and ($post -or $SkipCertificateCheck -or $Size -le 0 -or !$Path.StartsWith('/'))) { throw 'FAILED' }
    if (!(Test-NemesTransferUrl $Origin $PinnedIp -Origin -Oss:$Oss)) { throw 'FAILED' }
    $uri=[uri]$Origin
    if ($SkipCertificateCheck -and $uri.Scheme -ne 'https') { throw 'FAILED' }
    Assert-NemesRange $RangeStart $RangeEnd $Size $Destination $post
    if ($post) {
        if (!$Xml -or $Xml.Length -gt 4MB -or $Path -cnotmatch '\A[A-Za-z/.]+\z' -or
            $SoapAction -cnotmatch '\A[A-Za-z0-9/.:]+\z') { throw 'FAILED' }
        $prefix='http://www.microsoft.com/SoftwareDistribution/Server/'
        if ($Path -ceq '/SimpleAuthWebService/SimpleAuth.asmx') {
            if ($SoapAction -cne $prefix+'SimpleAuthWebService/GetAuthorizationCookie') { throw 'FAILED' }
        } elseif ($Path -cin '/ClientWebService/client.asmx','/ClientWebService/Client.asmx') {
            if ($SoapAction -cnotin ($prefix+'ClientWebService/GetConfig'),($prefix+'ClientWebService/GetCookie'),
                ($prefix+'ClientWebService/RegisterComputer'),
                ($prefix+'ClientWebService/SyncUpdates'),($prefix+'ClientWebService/GetExtendedUpdateInfo'),
                ($prefix+'ClientWebService/GetExtendedUpdateInfo2'),($prefix+'ClientWebService/GetFileLocations')) { throw 'FAILED' }
        } else { throw 'FAILED' }
        $method='POST'
    } else {
        # Keep the original request target byte-for-byte, including the signature.
        $extension=[IO.Path]::GetExtension(($Path -split '\?',2)[0])
        if ($null -ne $Xml -or $Size -lt 0 -or $Size -gt 8GB -or
            !(Test-NemesTransferUrl ($Origin+$Path) $PinnedIp -Cab:($extension -eq '.cab') -Exe:($extension -eq '.exe') -Oss:$Oss)) {
            throw 'FAILED'
        }
        $method='GET'
    }
    if (!$PinnedIp) { $PinnedIp=$uri.Host }
    if ($Oss) {
        if (!(Test-NemesOssIp $PinnedIp)) { throw 'FAILED' }
    } elseif (!(Test-NemesPrivateIp $PinnedIp)) { throw 'FAILED' }

    # Connect only to the numeric address. The approved host remains the SNI name,
    # certificate identity and HTTP authority. No DNS lookup, proxy or credentials.
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $deadline=Get-NemesPackageTimeoutMs $Size
    $tcp=[Net.Sockets.TcpClient]::new()
    $tls=$null
    try {
        $phase='TCP'
        $connectDeadline=30000L
        if (!$post -and $PackageClock) {
            $connectDeadline=[Math]::Min(30000L,$deadline-$PackageClock.ElapsedMilliseconds)
        }
        if ($connectDeadline -le 0) { Stop-NemesQuery 'TIMEOUT' }
        $connect=$tcp.ConnectAsync([Net.IPAddress]::Parse($PinnedIp),$uri.Port)
        $left=[int]($connectDeadline-$clock.ElapsedMilliseconds)
        if ($left -le 0 -or !$connect.Wait($left)) { Stop-NemesQuery 'TIMEOUT' }
        if ($uri.Scheme -eq 'https') {
            $phase='TLS'
            $tls=New-NemesTlsStream $tcp.GetStream() -SkipCertificateCheck:$SkipCertificateCheck
            $protocols=[Security.Authentication.SslProtocols]::Tls12
            if ([Enum]::IsDefined([Security.Authentication.SslProtocols],'Tls13')) {
                $protocols=$protocols -bor [Security.Authentication.SslProtocols]::Tls13
            }
            $empty=[Security.Cryptography.X509Certificates.X509CertificateCollection]::new()
            $auth=$tls.AuthenticateAsClientAsync($uri.Host,$empty,$protocols,$false)
            $left=[int]($connectDeadline-$clock.ElapsedMilliseconds)
            if ($left -le 0 -or !$auth.Wait($left)) { Stop-NemesQuery 'TIMEOUT' }
        } else { $tls=$tcp.GetStream() }
        $phase='Send'
        $request="$method $Path HTTP/1.1`r`nHost: $($uri.Authority)`r`nAccept-Encoding: identity`r`nConnection: close`r`n"
        if ($RangeStart -or $RangeEnd) { $request+="Range: bytes=$RangeStart-$RangeEnd`r`n" }
        if ($post) {
            $request+="Content-Type: text/xml; charset=utf-8`r`nSOAPAction: `"$SoapAction`"`r`nContent-Length: $($Xml.Length)`r`n"
        }
        $bytes=[Text.Encoding]::ASCII.GetBytes($request+"`r`n")
        $getStartMs=0L
        if (!$post) {
            if (!$PackageClock) { $PackageClock=[Diagnostics.Stopwatch]::new() }
            $PackageClock.Start()
            $clock=$PackageClock
            $getStartMs=$clock.ElapsedMilliseconds
            if ($getStartMs -ge $deadline) { Stop-NemesQuery 'TIMEOUT' }
        }
        $send=$tls.WriteAsync($bytes,0,$bytes.Length)
        $left=[int]([Math]::Min($deadline,$getStartMs+30000L)-$clock.ElapsedMilliseconds)
        if ($left -le 0 -or !$send.Wait($left)) { Stop-NemesQuery 'TIMEOUT' }
        if ($post) {
            $send=$tls.WriteAsync($Xml,0,$Xml.Length)
            $left=[int](30000L-$clock.ElapsedMilliseconds)
            if ($left -le 0 -or !$send.Wait($left)) { Stop-NemesQuery 'TIMEOUT' }
        }
        $phase='Response'
        Read-NemesResponse $tls $Destination $Size $clock -GetStartMs $getStartMs -Soap:$post -Oss:$Oss `
            -Metadata:($SoapAction -match '/(?:SyncUpdates|GetExtendedUpdateInfo2?)\z') -RangeStart $RangeStart -RangeEnd $RangeEnd
    } catch {
        if (!$_.Exception.Data['NemesPhase']) { $_.Exception.Data['NemesPhase']=$phase }
        throw
    } finally {
        if ($tls) { $tls.Dispose() }
        $tcp.Close()
    }
}

function Invoke-NemesPost([string]$Origin, [string]$PinnedIp, [string]$Path, [string]$SoapAction, [byte[]]$Xml, [switch]$SkipCertificateCheck) {
    if (!$SoapAction) { throw 'FAILED' }
    $response=[IO.MemoryStream]::new()
    try {
        Invoke-NemesRequest $Origin $Path $PinnedIp $response 0 $SoapAction $Xml -SkipCertificateCheck:$SkipCertificateCheck
        return ,$response.ToArray()
    } finally { $response.Dispose() }
}

function Test-NemesRetryableRead([Exception]$Failure) {
    $getPhase=$false
    $retry=$false
    for ($e=$Failure; $e; $e=$e.InnerException) {
        $phase=$e.Data['NemesPhase']
        if ($phase -in 'Send','Response','Receive') { $getPhase=$true }
        elseif ($phase) { return $false }
        if ($e.Data['NemesNoRetry'] -or $e.Data['NemesServerMessage']) { return $false }
        if ($e.Data['NemesTruncated'] -and $phase -eq 'Receive') { $retry=$true }
        if ($e.Data['NemesQueryCode']) {
            if ($e.Data['NemesQueryCode'] -cne 'TIMEOUT') { return $false }
            $retry=$true
        }
        if ($e -is [Net.Sockets.SocketException]) {
            if ($e.SocketErrorCode -notin [Net.Sockets.SocketError]::ConnectionReset,[Net.Sockets.SocketError]::TimedOut) { return $false }
            $retry=$true
        } elseif ($e -is [TimeoutException]) { $retry=$true }
        elseif ($e -is [Security.Authentication.AuthenticationException] -or $e -is [UnauthorizedAccessException]) { return $false }
    }
    return ($getPhase -and $retry)
}

# Persist raw bytes plus one SHA-256 per complete MiB. Neither checkpoint is
# trusted as a package. Only a full catalog and Microsoft trust check can publish.
# 续传分段仅用于恢复。整包仍须通过目录校验及微软签名验证。
function Get-NemesCheckpointKey([string]$Url,[string]$Name,[long]$Size,[bool]$Oss,[bool]$Skip) {
    $id="v1|$Name|$Size|$([int]$Oss)|$([int]$Skip)|"+$Url.Split('?')[0]
    $hash=[Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($id))).Replace('-','') }
    finally { $hash.Dispose() }
}

function Open-NemesCheckpoint([string]$Path) {
    # A best-effort Test-Path followed by truncating a resolved path is unsafe.
    # Open the leaf itself without following links and validate before writing.
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        $null=Resolve-LocalPath $Path -AllowMissing
        if (!('NemesIIS.ResumeFile' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.IO;
using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
namespace NemesIIS {
    public static class ResumeFile {
        [StructLayout(LayoutKind.Sequential)]
        struct FileData {
            public uint attrs, c1, c2, a1, a2, w1, w2, serial, high, low, links, i1, i2;
        }
        [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
        static extern SafeFileHandle CreateFileW(string p, uint access, uint share,
            IntPtr sa, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError=true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileData info);
        public static FileStream Open(string path) {
            // OPEN_ALWAYS, exclusive read/write, FILE_FLAG_OPEN_REPARSE_POINT
            var handle = CreateFileW(path, 0xc0000000, 0, IntPtr.Zero, 4, 0x00200000, IntPtr.Zero);
            try {
                if (handle.IsInvalid) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                FileData info;
                if (!GetFileInformationByHandle(handle, out info) || (info.attrs & 0x410) != 0 || info.links != 1)
                    throw new IOException("Invalid download checkpoint");
                return new FileStream(handle, FileAccess.ReadWrite);
            } catch { handle.Dispose(); throw; }
        }
    }
}
'@
        }
        return [NemesIIS.ResumeFile]::Open($Path)
    }
    # Non-Windows hosts are used only by the offline test suite.
    if ([IO.File]::Exists($Path) -and ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint)) { throw 'FAILED' }
    [IO.File]::Open($Path,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
}

function Restore-NemesCheckpoint([IO.Stream]$File,[hashtable]$Task) {
    $log=$Task.Log
    $file.Position=0
    $log.Position=0
    $proof=[byte[]]::new(32)
    while ($file.Position+1MB -le $Task.Size -and $file.Position+1MB -le $file.Length -and $log.Position+32 -le $log.Length) {
        if ($file.Read($Task.Block,0,1MB) -ne 1MB -or $log.Read($proof,0,32) -ne 32) { break }
        if ([BitConverter]::ToString($Task.Hash.ComputeHash($Task.Block)) -cne [BitConverter]::ToString($proof)) { break }
        $Task.Saved+=1MB
    }
    $file.SetLength($Task.Saved)
    $file.Position=$Task.Saved
    $log.SetLength([long]($Task.Saved/1MB*32))
    $log.Position=$log.Length
    $Task.Initial=$Task.Saved
}

function Show-NemesByteProgress([IO.Stream]$Stream,[hashtable]$Task,[Diagnostics.Stopwatch]$Clock) {
    $end=$Stream.Position
    if ($Task.Log -and $end -ge $Task.Saved+1MB) {
        try {
            $Stream.Position=$Task.Saved
            while ($end -ge $Task.Saved+1MB) {
                if ($Stream.Read($Task.Block,0,1MB) -ne 1MB) { throw 'FAILED' }
                $Task.Log.Write($Task.Hash.ComputeHash($Task.Block),0,32)
                $Task.Saved+=1MB
            }
            $Task.Log.Flush()
        } finally { $Stream.Position=$end }
    }
    $ms=$Clock.ElapsedMilliseconds
    if ($ms -lt $Task.Next -and $end -lt $Task.Size) { return }
    $Task.Next=$ms+250
    $speed=[Math]::Max(0.0,($end-$Task.Initial)*1000.0/[Math]::Max(1L,$ms))
    $percent=[Math]::Min(100.0,100.0*$end/$Task.Size)
    $status='{0:N1} / {1:N1} MiB · {2:N2} MiB/s · 重试 / Retries {3}' -f ($end/1MB),($Task.Size/1MB),($speed/1MB),$Task.Retries
    $keys='  P 暂停/继续 Pause/Resume · Q 取消 Cancel'
    $paused=$false
    do {
        if ($Task.Console) {
            try {
                if ([Console]::KeyAvailable) {
                    $key=[Console]::ReadKey($true).Key
                    if ($key -eq 'Q') { $Task.Cancelled=$true }
                    if ($key -eq 'P') {
                        $paused=!$paused
                        if ($paused) { $Clock.Stop() } else { $Clock.Start() }
                    }
                }
            } catch { $Task.Console=$false; $paused=$false; $Clock.Start() }
        }
        if ($Task.Cancelled) { throw 'CANCELLED' }
        $desc=if ($paused) { '已暂停 / Paused' } else { '正在下载 / Downloading' }
        if ($Task.Console) { $desc+=$keys }
        Write-Progress -Id 7280 -Activity $desc -Status $status -PercentComplete $percent
        if ($paused) { Start-Sleep -Milliseconds 100 }
    } while ($paused)
}

function Receive-NemesPackage([string]$Url, [IO.Stream]$Destination, [long]$Size, [string]$PinnedIp,
    [switch]$SkipCertificateCheck,[hashtable]$TransferCounts=@{},[switch]$Oss,[hashtable]$ResumeState) {
    if ($Url -cnotmatch '\A(https?://[^/]+)(/.+)\z' -or $Size -le 0 -or $Size -gt 8GB -or
        ($Oss -and $SkipCertificateCheck) -or !$Destination.CanSeek -or $Destination.Position -ne $Destination.Length -or
        ($Destination.Position -and (!$ResumeState.Log -or $Destination.Position -ne $ResumeState.Saved))) { throw 'FAILED' }
    $origin=$Matches[1]
    $path=$Matches[2]
    $budget=[Diagnostics.Stopwatch]::StartNew()
    $TransferCounts.GetAttempts=0
    $TransferCounts.RangeRequests=0
    $deadline=Get-NemesPackageTimeoutMs $Size
    $block=0
    $recoveries=0
    $stalled=$false
    # Body readers inherit this local, never the caller's path or URL.
    $NemesByteTask=$ResumeState
    if ($NemesByteTask) {
        Show-NemesByteProgress $Destination $NemesByteTask $budget
        if ($Destination.Position -eq $Size) { return }
    }
    while ($true) {
        $start=$Destination.Position
        if ($start -ne $Destination.Length -or $start -ge $Size) { throw 'HASH_ERROR' }
        if ($budget.ElapsedMilliseconds -ge $deadline) { Stop-NemesQuery 'TIMEOUT' }
        $range=$start -or $Size -ge 128MB
        $limit=if ($range) { [Math]::Min($Size,$start+8MB) } else { $Size }
        $TransferCounts.GetAttempts++
        try {
            if ($range) {
                $TransferCounts.RangeRequests++
                Invoke-NemesRequest $origin $path $PinnedIp $Destination $Size -SkipCertificateCheck:$SkipCertificateCheck -PackageClock $budget -RangeStart $start -RangeEnd ($limit-1L) -Oss:$Oss
            } else {
                Invoke-NemesRequest $origin $path $PinnedIp $Destination $Size -SkipCertificateCheck:$SkipCertificateCheck -PackageClock $budget -Oss:$Oss
            }
        } catch {
            if (!(Test-NemesRetryableRead $_.Exception) -or $budget.ElapsedMilliseconds -ge $deadline) { throw }
            # An initial 200 can already have transferred more than the requested first 8 MiB.
            if ($_.Exception.Data['NemesWholeFile']) { $limit=$Size }
            $position=$Destination.Position
            if ($position -ne $Destination.Length -or $position -lt $start -or $position -ge $limit -or
                ($stalled -and $position -eq $start)) { throw }
            $nextBlock=[Math]::Floor($position / 128MB)
            if ($nextBlock -gt $block) { $block=$nextBlock; $recoveries=0 }
            if ($recoveries -ge 4) { throw }
            $stalled=($position -eq $start)
            $recoveries++
            if ($NemesByteTask) { $NemesByteTask.Retries++ }
            continue
        }
        # A validated full 200 replaces the partial file. A 206 must finish exactly at the requested boundary.
        # 通过校验的 200 响应从头重写。206 响应必须恰好写到请求区间的末尾。
        if ($Destination.Position -ne $Destination.Length) { throw 'HASH_ERROR' }
        if ($Destination.Position -eq $Size) { return }
        if ($Destination.Position -ne $limit) { throw 'HASH_ERROR' }
        $stalled=$false
    }
}

function Assert-NemesPackageDirectory([string]$Directory) {
    # The planner supplies an administrator-controlled local root. Validate each
    # component from the drive down before creating the cache directory itself.
    if (!$Directory -or [IO.Path]::GetFullPath($Directory) -cne $Directory -or
        ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT -and $Directory -cnotmatch '\A[A-Za-z]:\\[^:]*\z')) {
        throw 'FAILED'
    }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        $null=Resolve-LocalPath $Directory -AllowMissing
    }
    $paths=[Collections.Generic.Stack[string]]::new()
    $part=[IO.DirectoryInfo]::new($Directory)
    while ($part) { $paths.Push($part.FullName); $part=$part.Parent }
    while ($paths.Count) {
        $path=$paths.Pop()
        try { $attrs=[IO.File]::GetAttributes($path) }
        catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
            if ($paths.Count) { throw 'FAILED' }
            [void][IO.Directory]::CreateDirectory($path)
            $attrs=[IO.File]::GetAttributes($path)
        }
        if (!($attrs -band [IO.FileAttributes]::Directory) -or ($attrs -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'FAILED'
        }
    }
}

# Return only fixed phase names, allowlisted codes and numbers. Never log a path, URL or OS exception.
# 诊断只使用预定义阶段、错误码和数字，不导出路径、网址或本机异常文本。
function Get-NemesTransferDiagnostic([string]$Stage,[Exception]$Failure,[string]$State,[long]$ExpectedBytes,$ReceivedBytes,[hashtable]$Signature,[hashtable]$TransferCounts) {
    $native=$null
    $phase=''
    $wire=''
    $io=$false
    $truncated=$false
    for ($e=$Failure; $e; $e=$e.InnerException) {
        if ($e.Data['NemesPhase']) { $phase=[string]$e.Data['NemesPhase'] }
        if ($e.Data['NemesTruncated']) { $truncated=$true }
        if ($e.Data['NemesQueryCode'] -cmatch '\A(?:HTTP_[1-5][0-9]{2}|HTTP_ENCODING|HTTP_FRAMING|TIMEOUT|TLS_SETUP)\z') {
            $wire=$e.Data['NemesQueryCode']
        }
        if ($e -is [Net.Sockets.SocketException]) {
            $native=$e.NativeErrorCode
            $wire=if ($e.SocketErrorCode -eq [Net.Sockets.SocketError]::TimedOut) { 'TIMEOUT' } else { 'SOCKET' }
        } elseif ($e -is [Security.Authentication.AuthenticationException]) { $wire='TLS' }
        elseif ($e -is [TimeoutException]) { $wire='TIMEOUT' }
        elseif ($e -is [ComponentModel.Win32Exception]) { $native=$e.NativeErrorCode; $io=$true }
        elseif ($e -is [IO.IOException] -or $e -is [UnauthorizedAccessException]) {
            $io=$true
            $hr=[BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$e.HResult),0)
            if (($hr -shr 16) -eq 32775) { $native=$hr -band 65535 }
        }
    }
    if ($phase -in 'TCP','TLS','Send') { $Stage='Request' }
    elseif ($phase -in 'Response','Receive','Write') { $Stage=$phase }
    if ($Stage -notin 'Request','Response','Receive','Directory','Cache','Create','Write','Verify','Publish') { $Stage='Request' }
    if ($wire -like 'HTTP_*') { $Stage='Response' }
    if ($State -eq 'CANCELLED') { $code='CANCELLED' }
    elseif ($wire) { $code=$wire }
    elseif ($State -eq 'SIGNATURE_ERROR') {
        $code='SIGNATURE_ERROR'
        if ($Signature -and $Signature.Code -cin 'WINTRUST','TRUST_STATE','TRUST_PROVIDER','TRUST_SIGNER','SIGNER_ERROR',
            'SIGNER_CHAIN','SIGNER_CERTIFICATE','ROOT_POLICY_API','MICROSOFT_ROOT','ORGANIZATION_READ','MICROSOFT_ORGANIZATION','TRUST_RUNTIME') {
            $code=$Signature.Code
            if ($Signature.NativeCode -is [uint32] -and $Signature.NativeCode) { $native=$Signature.NativeCode }
        }
    }
    elseif ($State -eq 'HASH_ERROR') {
        if ($Stage -in 'Receive','Response') { $Stage='Receive'; $code='SIZE_MISMATCH' }
        elseif ($null -ne $ReceivedBytes -and $ReceivedBytes -ne $ExpectedBytes) { $code='SIZE_MISMATCH' }
        else { $code='HASH_MISMATCH' }
    } elseif ($phase -eq 'TLS') { $code='TLS' }
    elseif ($native -in 39,112) { $code='DISK_FULL' }
    elseif ($native -eq 5) { $code='ACCESS_DENIED' }
    elseif ($native -in 32,33) { $code='FILE_IN_USE' }
    elseif ($Stage -eq 'Response' -and !$io) { $code='HTTP_FRAMING' }
    elseif ($Stage -eq 'Receive' -and !$io -and $Failure.Message -ceq 'FAILED') { $code='HTTP_CHUNK' }
    elseif ($io) { $code='IO_ERROR' }
    else { $code=$Stage.ToUpperInvariant()+'_FAILED' }
    $message=switch -Regex ($code) {
        '^CANCELLED$' { '已取消下载。再次下载时会复核已保存的分段。'; 'Download cancelled. Saved blocks will be rechecked on the next download.'; break }
        '^HTTP_40[137]$' { '文件访问被拒绝，请核对文件读取权限和 HTTPS 绑定。'; 'Access denied. Check file permissions and HTTPS bindings.'; break }
        '^HTTP_(404|410)$' { '文件不存在，请核对下载路径和服务端文件。'; 'The file is missing. Check the path and the file on the server.'; break }
        '^HTTP_3[0-9]{2}$' { '已拒绝重定向，请核对文件地址和站点绑定。'; 'Redirect blocked. Verify the file URL and site bindings.'; break }
        { $_ -eq 'HTTP_416' -or ($_ -eq 'HTTP_FRAMING' -and $TransferCounts.RangeRequests) } {
            '续传响应无效或被拒绝，请核对文件大小、响应头和网关对 Range 请求的支持。'
            'Invalid or refused resume response. Check the file size, headers and gateway support for Range requests.'
            break
        }
        '^HTTP_[0-9]{3}$' { '请对照状态码核对文件服务器访问日志。'; 'Check this HTTP status in the file server access logs.'; break }
        '^HTTP_ENCODING$' { '请关闭更新文件压缩，仅接受未编码内容或 identity。'; 'Disable content compression. Packages must be unencoded or use identity.'; break }
        '^HTTP_(FRAMING|CHUNK)$' { '请核对 HTTP 响应头和分块边界。只支持单一长度或严格的分块传输。'; 'Check HTTP headers and chunk boundaries. Use one content length or valid chunked framing.'; break }
        '^TLS' { '请核对文件服务器的 HTTPS 端口、证书名称、信任链和有效期。'; 'Check the file server HTTPS port, certificate name, trust chain and validity.'; break }
        { $truncated -or ($_ -eq 'SOCKET' -and $Stage -eq 'Receive' -and $ReceivedBytes) } {
            '文件传输中断，请核对文件服务器日志、网关超时和 Range 请求记录。未发布残缺补丁。'
            'File transfer was interrupted. Check file server logs, gateway timeouts and Range requests. No incomplete package was published.'
            break
        }
        '^(TIMEOUT|SOCKET)$' { '连接超时或中断，请核对端口、防火墙和文件服务。'; 'Connection timed out or failed. Check the port, firewall and file service.'; break }
        '^SIZE_MISMATCH$' { '字节数与预期不符，请核对文件缓存、传输中断及网关大小限制。'; 'Size mismatch. Check the cached file, interrupted transfers and gateway size limits.'; break }
        '^HASH_MISMATCH$' { '文件摘要与固定值不符，请核对本地缓存和服务端文件。'; 'Digest mismatch. Check the local cache and the file on the server.'; break }
        '^(ROOT_POLICY_API|MICROSOFT_ROOT)$' { '微软根证书策略核验失败，请核对离线根证书和本机信任策略。'; 'Microsoft root policy verification failed. Check offline roots and local trust policy.'; break }
        '^(ORGANIZATION_READ|MICROSOFT_ORGANIZATION)$' { '无法确认签名组织为微软，请核对更新包来源。'; 'Cannot confirm Microsoft as the signing organization. Check the package source.'; break }
        '^(SIGNATURE_ERROR|WINTRUST|TRUST_.*|SIGNER_.*)$' { '微软签名未通过，请核对文件完整性、本机时间和离线信任链。'; 'Microsoft signature verification failed. Check file integrity, the system clock and offline trust chain.'; break }
        '^DISK_FULL$' { '请核对补丁目录所在磁盘的剩余空间和配额。'; 'Check free space and quotas on the package volume.'; break }
        '^FILE_IN_USE$' { '请核对其他下载任务和安全软件是否占用补丁文件。'; 'Check for other downloads or security software holding the file.'; break }
        default {
            switch ($Stage) {
                'Directory' { '请核对 Packages 本机固定磁盘路径、目录权限和重解析点。'; 'Check the Packages path, local fixed drive, permissions and reparse points.' }
                'Create' { '无法创建临时文件，请核对补丁目录写入权限及磁盘空间。'; 'Cannot create a temporary file. Check package folder permissions and free space.' }
                'Cache' { '无法读取缓存，请核对文件属性、权限和占用情况。'; 'Cannot read the cache. Check file attributes, permissions and locks.' }
                'Write' { '写入临时文件失败，请核对磁盘空间、配额和权限。'; 'Cannot write the temporary file. Check free space, quotas and permissions.' }
                'Publish' { '无法保存核验后的文件，请核对同名文件、目录权限和文件占用。'; 'Cannot rename the verified file. Check for an existing file, folder permissions and locks.' }
                'Verify' { '无法核验更新包，请核对文件格式、完整性和读取权限。'; 'Cannot verify the package. Check file format, integrity and read permissions.' }
                { $_ -in 'Response','Receive' } { '读取响应失败，请核对连接稳定性和文件服务日志。'; 'Could not read the response. Check the connection and content service logs.' }
                default { '请核对更新包的固定摘要、文件地址、端口及连接。'; 'Check the pinned package digest, content URL, port and connection.' }
            }
        }
    }
    $detail=[ordered]@{Stage=$Stage;Code=$code;NativeCode=$native;Message=$message[0];MessageEn=$message[1]}
    # A confirmed short read may try the configured OSS mirror. A size or digest mismatch may not.
    if ($truncated) { $detail.Truncated=$true }
    $detail.GetAttempts=[int]$TransferCounts.GetAttempts
    $detail.RangeRequests=[int]$TransferCounts.RangeRequests
    if ($ExpectedBytes -gt 0) { $detail.ExpectedBytes=$ExpectedBytes }
    if ($null -ne $ReceivedBytes) { $detail.ReceivedBytes=[long]$ReceivedBytes }
    $detail
}

# Shared trust check for a locked source, a staged copy or a cached package.
# An x64 package can use a 32-bit setup bootstrapper. The architecture comes
# from the digest-bound catalog record. Check both PE32 and PE32+ layouts.
function Test-NemesExecutableHeader([IO.Stream]$Stream) {
    $Stream.Position=0
    $header=[byte[]]::new(64)
    if ($Stream.Read($header,0,64) -ne 64 -or [BitConverter]::ToUInt16($header,0) -ne 0x5A4D) { return $false }
    $pe=[long][BitConverter]::ToUInt32($header,60)
    if ($pe -lt 64 -or $pe+26 -gt $Stream.Length) { return $false }
    $Stream.Position=$pe
    if ($Stream.Read($header,0,26) -ne 26 -or [BitConverter]::ToUInt32($header,0) -ne 0x4550) { return $false }
    $sections=[BitConverter]::ToUInt16($header,6)
    $optional=[BitConverter]::ToUInt16($header,20)
    $flags=[BitConverter]::ToUInt16($header,22)
    $magic=[BitConverter]::ToUInt16($header,24)
    return (($flags -band 0x2002) -eq 2 -and $sections -ge 1 -and $sections -le 96 -and
        (($magic -eq 0x10b -and $optional -ge 96) -or ($magic -eq 0x20b -and $optional -ge 112)) -and
        $pe+24+$optional+$sections*40 -le $Stream.Length)
}

function Assert-NemesPackageStream([IO.FileStream]$Stream,[string]$Path,[string]$Sha256,[long]$Size,[string]$Sha1,[hashtable]$Signature,[switch]$Cab,[switch]$Exe) {
    $Stream.Position=0
    if ($stream.Length -ne $Size) { throw 'HASH_ERROR' }
    # SHA-1 identifies the requested WSUS file. Always measure SHA-256 as well,
    # compare every published digest and require Microsoft trust independently.
    $sha=[Security.Cryptography.SHA256]::Create()
    $identity=$null
    try {
        if ($Sha1) { $identity=[Security.Cryptography.SHA1]::Create() }
        $block=[byte[]]::new(1MB)
        while (($count=$stream.Read($block,0,$block.Length)) -gt 0) {
            [void]$sha.TransformBlock($block,0,$count,$block,0)
            if ($identity) { [void]$identity.TransformBlock($block,0,$count,$block,0) }
        }
        [void]$sha.TransformFinalBlock($block,0,0)
        $actual=[BitConverter]::ToString($sha.Hash).Replace('-','')
        if ($actual -ne $Sha256) { throw 'HASH_ERROR' }
        if ($identity) {
            [void]$identity.TransformFinalBlock($block,0,0)
            if ([BitConverter]::ToString($identity.Hash).Replace('-','') -ne $Sha1) { throw 'HASH_ERROR' }
        }
    } finally {
        $sha.Dispose()
        if ($identity) { $identity.Dispose() }
    }
    if (!(Test-NemesMicrosoftSignature $path $signature)) { throw 'SIGNATURE_ERROR' }
    if ($Exe) {
        if ($Cab -or !(Test-NemesExecutableHeader $stream)) { throw 'FAILED' }
        return
    }
    # Microsoft ships MSUs as cabinets and as WIM containers.
    $stream.Position=0
    $magic=[byte[]]::new(8)
    $n=$stream.Read($magic,0,8)
    $cabMagic=$n -ge 4 -and [Text.Encoding]::ASCII.GetString($magic,0,4) -ceq 'MSCF'
    $wim=$n -eq 8 -and [Text.Encoding]::ASCII.GetString($magic).Equals("MSWIM`0`0`0",[StringComparison]::Ordinal)
    if (!$cabMagic -and ($Cab -or !$wim)) { throw 'FAILED' }
}

function Invoke-NemesTransfer([string]$Directory, [string]$Url, [string]$Sha256, [long]$Size, [string]$PinnedIp, [string]$Sha1, [switch]$SkipCertificateCheck,[switch]$Cab,[switch]$Oss,[IO.FileStream]$LocalStream,[switch]$Exe) {
    $temporary=$null
    $logPath=$null
    $resume=@{Size=$Size;Saved=0L;Next=0L;Initial=0L;Retries=0;Console=$false}
    $signature=@{}
    $counts=@{GetAttempts=0;RangeRequests=0}
    $stage='Request'
    $received=$null
    try {
        if (($Sha1 -and $Sha1 -cnotmatch '\A[0-9A-Fa-f]{40}\z') -or
            $Sha256 -cnotmatch '\A[0-9A-Fa-f]{64}\z' -or
            $Size -lt 1 -or $Size -gt 8GB -or ($Oss -and $SkipCertificateCheck) -or ($Cab -and $Exe) -or
            ($LocalStream -and ($Url -or $PinnedIp -or $SkipCertificateCheck -or $Oss)) -or
            (!$LocalStream -and !(Test-NemesTransferUrl $Url $PinnedIp -Cab:$Cab -Oss:$Oss -Exe:$Exe))) {
            throw 'FAILED'
        }
        $extension=if ($Exe) { '.exe' } elseif ($Cab) { '.cab' } else { '.msu' }
        if ($Cab -or $Exe) {
            # Neither a URL nor WSUS metadata can authorize a new CAB or EXE.
            $allowed=$false
            foreach ($entry in $NemesCatalog) {
                $pin=if ($Cab) { $entry.WsusPayload } else { $entry }
                if ($pin -and [IO.Path]::GetExtension($pin.Name) -eq $extension -and $pin.Size -eq $Size -and $pin.SHA256 -eq $Sha256 -and
                    [BitConverter]::ToString([Convert]::FromBase64String($pin.Digest)).Replace('-','') -eq $Sha1) { $allowed=$true; break }
            }
            if (!$allowed) { throw 'FAILED' }
        }
        $stage='Directory'
        Assert-NemesPackageDirectory $Directory
        $stage='Cache'
        $name=$Sha256.ToUpperInvariant()+$extension
        $final=[IO.Path]::Combine($Directory,$name)
        $path=$final
        $state='CACHED'
        try { $attrs=[IO.File]::GetAttributes($final) }
        catch [IO.FileNotFoundException] {
            # CreateNew and Move (without overwrite) keep pre-existing cache entries untouched.
            $stage='Create'
            # Keep even a completed EXE non-launchable until all checks succeed.
            $tempExtension=if ($Exe) { '.part' } else { $extension }
            $path=[IO.Path]::Combine($Directory,[Guid]::NewGuid().ToString('N')+$tempExtension)
            if (!$LocalStream) {
                try { $resume.Console=$Host.Name -eq 'ConsoleHost' -and ![Console]::IsInputRedirected } catch {}
            }
            if (!$LocalStream -and $Size -gt 1MB) {
                $key=Get-NemesCheckpointKey $Url $name $Size $Oss.IsPresent $SkipCertificateCheck.IsPresent
                $partial=[IO.Path]::Combine($Directory,".$key.part")
                $stream=Open-NemesCheckpoint $partial
                $temporary=$partial
            } else {
                $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                $temporary=$path
            }
            try {
                if (!$LocalStream -and $Size -gt 1MB) {
                    $ledger=[IO.Path]::Combine($Directory,".$key.checksums")
                    $resume.Log=Open-NemesCheckpoint $ledger
                    $logPath=$ledger
                    $resume.Block=[byte[]]::new(1MB)
                    $resume.Hash=[Security.Cryptography.SHA256]::Create()
                    Restore-NemesCheckpoint $stream $resume
                }
                $stage='Receive'
                if ($LocalStream) {
                    $LocalStream.Position=0
                    $LocalStream.CopyTo($stream)
                } else {
                    # Ctrl+C can unwind through finally without entering catch.
                    $resume.Keep=[bool]$logPath
                    Receive-NemesPackage $Url $stream $Size $PinnedIp -SkipCertificateCheck:$SkipCertificateCheck -TransferCounts $counts -Oss:$Oss -ResumeState $resume
                    $resume.Keep=$false
                }
                $stage='Write'
                $stream.Flush()
            } catch {
                $resume.Keep=$false
                if ($resume.Saved -gt 0 -and ($resume.Cancelled -or (Test-NemesRetryableRead $_.Exception) -or
                    $_.Exception.Data['NemesQueryCode'] -match '^(TIMEOUT|HTTP_(408|429|5[0-9]{2}))$')) {
                    $resume.Keep=$true
                }
                throw
            } finally {
                try { $received=$stream.Position } catch {}
                $stream.Dispose()
                if ($resume.Log) { $resume.Log.Dispose() }
                if ($resume.Hash) { $resume.Hash.Dispose() }
                if (!$LocalStream) { Write-Progress -Id 7280 -Activity '下载 / Download' -Completed }
            }
            $stage='Verify'
            if ($logPath) {
                [IO.File]::Move($temporary,$path)
                $temporary=$path
            }
            $attrs=[IO.File]::GetAttributes($path)
            $state='VERIFIED'
        }
        if ($attrs -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)) { throw 'FAILED' }
        # Hold a read lock across hashing and trust verification, for both new and cached files.
        $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            $received=$stream.Length
            if ($temporary) { $stage='Verify' }
            Assert-NemesPackageStream $stream $path $Sha256 $Size $Sha1 $signature -Cab:$Cab -Exe:$Exe
        } finally { $stream.Dispose() }
        if ($temporary) {
            $stage='Publish'
            [IO.File]::Move($temporary,$final)
            $temporary=$null
        }
        return @{State=$state;File=$name;SHA256=$Sha256.ToUpperInvariant()}
    } catch {
        $reason=$_.Exception.Message
        if ($reason -cnotin 'HASH_ERROR','SIGNATURE_ERROR','MISSING','ACCESS_DENIED','CANCELLED') { $reason='FAILED' }
        if ($reason -ceq 'MISSING' -and $received -gt 0) { $reason='FAILED' }
        $result=@{State=$reason;File='';SHA256='';TransferDiagnostic=(Get-NemesTransferDiagnostic $stage $_.Exception $reason $Size $received $signature $counts)}
        if ($_.Exception.Data['NemesServerMessage']) { $result.ServerMessage=$_.Exception.Data['NemesServerMessage'] }
        return $result
    } finally {
        if (!$resume.Keep) {
            if ($temporary) { try { [IO.File]::Delete($temporary) } catch {} }
            if ($logPath) { try { [IO.File]::Delete($logPath) } catch {} }
        }
    }
}

# [MS-WUSP] §§3.1.5.2–5, 7, 9 and 10. Direct SOAP, without an update-agent session.
# 仅显式授权时按需注册。不调用更新代理、不上报事件、不申请加入计算机组。
function Read-NemesSoapXml([byte[]]$Bytes,[switch]$Metadata) {
    $limit=if ($Metadata) { 4MB } else { 1MB }
    $nodeLimit=if ($Metadata) { 80000 } else { 20000 }
    if ($Metadata -and $Bytes.Length -gt $limit) { Stop-NemesQuery 'METADATA_LIMIT' }
    if (!$Bytes -or $Bytes.Length -gt $limit) { throw 'WSUS XML size' }
    $settings=[Xml.XmlReaderSettings]::new()
    $settings.XmlResolver=$null
    $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.MaxCharactersInDocument=$limit
    # Bound the shape before allocating the DOM. / 在加载 XML 文档之前限制深度和节点数。
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    $xmlText=$utf8.GetString($Bytes).TrimStart([char]0xFEFF)
    $reader=[Xml.XmlReader]::Create([IO.StringReader]::new($xmlText),$settings)
    try {
        $nodes=0
        while ($reader.Read()) {
            $nodes+=1+$reader.AttributeCount
            if ($reader.Depth -ge 32 -or $nodes -gt $nodeLimit) { throw 'WSUS XML limits' }
        }
    } finally { $reader.Dispose() }
    $reader=[Xml.XmlReader]::Create([IO.StringReader]::new($xmlText),$settings)
    try {
        $doc=[xml]::new()
        $doc.XmlResolver=$null
        $doc.Load($reader)
        return $doc
    } finally { $reader.Dispose() }
}

function Get-NemesSoapElement($Parent,[string]$Name,[string]$Namespace=$Parent.PSBase.NamespaceURI,[switch]$Optional) {
    # Names are constants. Reject duplicate fields and lookalikes from other namespaces.
    # 字段名由本机代码指定，拒绝重复字段与冒用同名字段的其他命名空间。
    $children=$Parent.SelectNodes("*[local-name()='$Name']")
    if ($Optional -and !$children.Count) { return $null }
    if ($children.Count -ne 1 -or !$children.Item(0).PSBase.NamespaceURI.Equals($Namespace)) { throw "WSUS $Name" }
    return $children.Item(0)
}

function Get-NemesSoapValue($Parent,[string]$Name) {
    $element=Get-NemesSoapElement $Parent $Name
    if ($element.PSBase.ChildNodes.Count -ne 1 -or $element.PSBase.FirstChild.PSBase.NodeType -notin 'Text','CDATA') { throw "WSUS $Name" }
    $value=$element.PSBase.InnerText
    if ([string]::IsNullOrWhiteSpace($value)) { throw "WSUS $Name" }
    switch ($Name) {
        { $_ -in 'LastChange','Expiration' } {
            if ($value -cnotmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})?\z') { throw 'WSUS date' }
            $null=[Xml.XmlConvert]::ToDateTime($value,[Xml.XmlDateTimeSerializationMode]::RoundtripKind)
        }
        { $_ -in 'CookieData','EncryptedData','FileDigest' } {
            $value=$value -creplace '[ \t\r\n]',''
            if (!$value -or $value.Length -gt 64KB -or !$value.Equals([Convert]::ToBase64String([Convert]::FromBase64String($value)))) { throw 'WSUS base64' }
        }
    }
    return $value
}

function Get-NemesSoapBody([byte[]]$Bytes,[switch]$Metadata) {
    $doc=Read-NemesSoapXml $Bytes -Metadata:$Metadata
    $envelope=Get-NemesSoapElement $doc Envelope 'http://schemas.xmlsoap.org/soap/envelope/'
    $body=Get-NemesSoapElement $envelope Body
    if ($body.SelectNodes('*').Count -ne 1) { throw 'WSUS SOAP body' }
    return $body
}

function Get-NemesSoapFault($Body) {
    $fault=Get-NemesSoapElement $Body Fault -Optional
    if (!$fault) { return }
    # MS-WUSP 2.2.2.4. Only the fault enum can affect control flow.
    # 仅允许已知错误代码影响重试逻辑，错误原文单独处理。
    $detail=Get-NemesSoapElement $fault detail '' -Optional
    if ($detail) { $detail=Get-NemesSoapElement $detail ErrorCode '' -Optional }
    if ($detail -and $detail.PSBase.ChildNodes.Count -eq 1 -and $detail.PSBase.FirstChild.PSBase.NodeType -eq 'Text' -and
        $detail.PSBase.InnerText -cmatch '\A[A-Za-z]+\z' -and $detail.PSBase.InnerText -cin 'InvalidCookie','ConfigChanged','RegistrationRequired','ServerChanged',
        'InternalServerError','CookieExpired','InvalidParameters','InvalidAuthorizationCookie','RegistrationNotRequired',
        'ServerBusy','FileLocationChanged','ActionNotSupported') {
        return 'SOAP_'+$detail.PSBase.InnerText
    }
    $kind=$fault.SelectSingleNode('faultcode')
    if ($kind -and $kind.PSBase.InnerText -cmatch '\A(?:[a-zA-Z0-9]+:)?VersionMismatch\z') { return 'SOAP_VersionMismatch' }
    if ($kind -and $kind.PSBase.InnerText -cmatch '\A(?:[a-zA-Z0-9]+:)?ActionNotSupported\z') { return 'SOAP_ActionNotSupported' }
    'SOAP_FAULT'
}

function Invoke-NemesSoap([scriptblock]$Post,[string]$Method,[string]$Fields) {
    $soap='http://schemas.xmlsoap.org/soap/envelope/'
    if ($Method -ceq 'GetAuthorizationCookie') {
        $service='SimpleAuthWebService'
        $path='/SimpleAuthWebService/SimpleAuth.asmx'
    } elseif ($Method -cin 'GetConfig','GetCookie','RegisterComputer','SyncUpdates','GetExtendedUpdateInfo','GetExtendedUpdateInfo2','GetFileLocations') {
        $service='ClientWebService'
        $path='/ClientWebService/Client.asmx'
    } else { throw 'WSUS method' }
    $ns="http://www.microsoft.com/SoftwareDistribution/Server/$service"
    $request='<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="'+$soap+'"><s:Body><'+$Method+' xmlns="'+$ns+'">'+$Fields+'</'+$Method+'></s:Body></s:Envelope>'
    try { [byte[]]$response=& $Post $path "$ns/$Method" ([Text.Encoding]::UTF8.GetBytes($request)) }
    catch {
        if ($_.Exception.Message -ceq 'FAILED' -and !$_.Exception.Data['NemesQueryCode']) { Stop-NemesQuery 'HTTP_RESPONSE' }
        throw
    }
    $body=Get-NemesSoapBody $response -Metadata:($Method -in 'SyncUpdates','GetExtendedUpdateInfo','GetExtendedUpdateInfo2')
    $fault=Get-NemesSoapFault $body
    if ($fault) { Stop-NemesQuery $fault (Get-NemesFaultMessage $body) }
    $reply=Get-NemesSoapElement $body ($Method+'Response') $ns
    if ($Method -ceq 'RegisterComputer') {
        # This operation has a void response. Neither a Result nor arbitrary text is valid.
        if ($reply.PSBase.HasChildNodes -or $reply.SelectNodes('@*').Count) { throw 'WSUS RegisterComputer response' }
        return
    }
    return Get-NemesSoapElement $reply ($Method+'Result')
}

function Get-NemesWsusClientId {
    $id=[Guid]::Empty
    try {
        $key='HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate'
        $value=[Microsoft.Win32.Registry]::GetValue($key,'SusClientId',$null)
        if ($value -is [string] -and $value.Length -eq 36 -and [Guid]::TryParseExact($value,'D',[ref]$id) -and $id -ne [Guid]::Empty) { return $id.ToString('D') }
    } catch { }
    return [Guid]::NewGuid().ToString('D')
}

# MS-WUSP 3.1.5.7 and 3.1.5.9. The client sends only revision IDs returned by
# this WSUS. No applicability code, external URI or script in the XML is run.
# 只回送本次 WSUS 会话返回的修订编号，不执行元数据中的代码或访问其中的外部地址。
function Get-NemesRuleValue($Rule,$Machine) {
    # Three values: true, false and unknown. In particular Not(unknown) stays unknown.
    if (!$Rule -or $Rule.PSBase.NamespaceURI -or $Rule.SelectSingleNode('text()[normalize-space()]')) { return }
    $kind=$Rule.PSBase.LocalName
    $nodes=$Rule.SelectNodes('*')
    $attrs=$Rule.PSBase.Attributes
    if ($kind -cin 'And','Or','Not') {
        if ($attrs.Count -or !$nodes.Count) { return }
        if ($kind -ceq 'Not') {
            if ($nodes.Count -ne 1) { return }
            $value=Get-NemesRuleValue $nodes.Item(0) $Machine
            if ($null -ne $value) { return !$value }
            return
        }
        $unknown=$false
        foreach ($node in $nodes) {
            $value=Get-NemesRuleValue $node $Machine
            if ($null -eq $value) { $unknown=$true }
            elseif ($kind -ceq 'And' -and !$value) { return $false }
            elseif ($kind -ceq 'Or' -and $value) { return $true }
        }
        if (!$unknown) { return ($kind -ceq 'And') }
        return
    }
    if ($nodes.Count) { return }
    if ($kind -cin 'True','False' -and !$attrs.Count) { return ($kind -ceq 'True') }
    if ($kind -ceq 'b.Processor' -and $attrs.Count -eq 1 -and $Rule.GetAttribute('Architecture') -in '9','AMD64') {
        # The caller already requires a native x64 host.
        return $true
    }
    if ($kind -cne 'b.WindowsVersion' -or !$Machine.Build) { return }
    $actual=@{MajorVersion=10; MinorVersion=0; BuildNumber=$Machine.Build}
    $result=0
    $hasVersion=$false
    foreach ($attr in $attrs) {
        if ($attr.Name -cnotin 'MajorVersion','MinorVersion','BuildNumber','ProductType','Comparison') { return }
        if ($attr.Name -cne 'Comparison' -and $attr.Value -cnotmatch '\A[0-9]{1,9}\z') { return }
    }
    if ($Rule.HasAttribute('ProductType') -and [int]$Rule.GetAttribute('ProductType') -ne $Machine.ProductType) { return $false }
    foreach ($key in 'MajorVersion','MinorVersion','BuildNumber') {
        if (!$Rule.HasAttribute($key)) { continue }
        $hasVersion=$true
        if (!$result) { $result=[int]$actual[$key]-[int]$Rule.GetAttribute($key) }
    }
    if (!$hasVersion) {
        if ($Rule.HasAttribute('ProductType') -and !$Rule.HasAttribute('Comparison')) { return $true }
        return
    }
    switch -CaseSensitive ($Rule.GetAttribute('Comparison')) {
        '' { return ($result -eq 0) }
        'EqualTo' { return ($result -eq 0) }
        'LessThan' { return ($result -lt 0) }
        'LessThanOrEqualTo' { return ($result -le 0) }
        'GreaterThan' { return ($result -gt 0) }
        'GreaterThanOrEqualTo' { return ($result -ge 0) }
    }
}

function Get-NemesWsusArray($Result,$Container,$Element) {
    $list=Get-NemesSoapElement $Result $Container -Optional
    if (!$list) { return }
    foreach ($node in $list.SelectNodes('*')) {
        if ($node.PSBase.LocalName -cne $Element -or $node.PSBase.NamespaceURI -cne $list.PSBase.NamespaceURI) { throw 'WSUS array' }
        $node
    }
}

function Get-NemesRevisionId($Update) {
    $number=Get-NemesSoapValue $Update ID
    if ($number -cnotmatch '\A[1-9][0-9]{0,9}\z' -or [long]$number -gt [int]::MaxValue) { throw 'WSUS revision' }
    $number
}

function Read-NemesMetadata($Update) {
    # Fragment Xml contains a sequence of XML siblings. Parse under a synthetic root.
    $fragment=Get-NemesSoapValue $Update Xml
    $doc=Read-NemesSoapXml ([Text.Encoding]::UTF8.GetBytes('<Root>'+$fragment+'</Root>')) -Metadata
    $doc.DocumentElement
}

function Get-NemesMetadataIdentity($Root) {
    $node=Get-NemesSoapElement $Root UpdateIdentity
    $id=$node.GetAttribute('UpdateID')
    $rev=$node.GetAttribute('RevisionNumber')
    $guid=[guid]::Empty
    if (![guid]::TryParseExact($id,'D',[ref]$guid) -or $guid -eq [guid]::Empty -or
        $rev -cnotmatch '\A[1-9][0-9]{0,9}\z' -or [long]$rev -gt [int]::MaxValue) { throw 'WSUS UpdateIdentity' }
    @{UpdateID=$guid.ToString('D'); RevisionNumber=[int]$rev}
}

# Only unsupported metadata methods and explicit local limits are recoverable.
# Authentication, trust, malformed replies and registration failures still stop the request.
# 仅在接口不支持或达到本机上限时尝试其他查询。认证、证书、注册和协议错误立即终止。
function Add-NemesMetadataFallback($Trace,[string]$Reason) {
    $Trace.MetadataFallback+=@($Trace.Stage+':'+$Reason)
    if ($Reason -ne 'UNSUPPORTED') { $Trace.Trusted=$false }
    if ($Trace.Stage -in 'SyncUpdates','GetExtendedUpdateInfo' -and $Trace.SyncState -eq 'COMPLETE') {
        $Trace.SyncState=$Reason
    }
}

function Test-NemesMetadataFallback($Trace,[Exception]$Failure) {
    if ($Trace.Stage -notin 'SyncUpdates','GetExtendedUpdateInfo','GetExtendedUpdateInfo2','GetFileLocations') { return $false }
    $code=$Failure.Data['NemesQueryCode']
    if ($code -cin 'HTTP_404','HTTP_405','HTTP_501','SOAP_ActionNotSupported') {
        Add-NemesMetadataFallback $Trace UNSUPPORTED
    } elseif ($code -ceq 'SOAP_FileLocationChanged' -and $Trace.Stage -ceq 'GetExtendedUpdateInfo2') {
        Add-NemesMetadataFallback $Trace LOCATION_CHANGED
    } elseif ($code -ceq 'METADATA_LIMIT' -and $Trace.Stage -ne 'GetFileLocations') {
        Add-NemesMetadataFallback $Trace SIZE_LIMIT
    } else { return $false }
    return $true
}

function Test-NemesDeployment($Item) {
    $deployment=Get-NemesSoapElement $Item Deployment -Optional
    if (!$deployment) { return $true }
    (Get-NemesSoapValue $deployment Action) -cin 'Install','OptionalInstall','Bundle'
}

function Get-NemesSyncUpdates($Post,$Trace,[ref]$Cookie) {
    $Trace.Stage='SyncUpdates'
    $Trace.SyncState='COMPLETE'
    $cache=[ordered]@{}
    $hasher=[Security.Cryptography.SHA256]::Create()
    try {
        for ($page=0;$page -lt 32;$page++) {
            $known=[Text.StringBuilder]::new()
            $other=[Text.StringBuilder]::new()
            foreach ($id in $cache.Keys) {
                if (!$cache[$id].Leaf -and $cache[$id].Installed) { [void]$known.Append("<int>$id</int>") }
                else { [void]$other.Append("<int>$id</int>") }
            }
            $fields='<parameters><ExpressQuery>false</ExpressQuery>'+
                "<InstalledNonLeafUpdateIDs>$known</InstalledNonLeafUpdateIDs><OtherCachedUpdateIDs>$other</OtherCachedUpdateIDs>"+
                '<SkipSoftwareSync>false</SkipSoftwareSync></parameters>'
            $reply=Invoke-NemesCookieRequest $Post $Trace SyncUpdates $Cookie.Value $fields
            $newCookie=Get-NemesSoapElement $reply NewCookie -Optional
            if ($newCookie) { $Cookie.Value=Get-NemesCookieXml $newCookie }
            $truncated=[Xml.XmlConvert]::ToBoolean((Get-NemesSoapValue $reply Truncated))
            $seen=[Collections.Generic.HashSet[string]]::new()
            foreach ($item in (Get-NemesWsusArray $reply OutOfScopeRevisionIDs int)) {
                $id=$item.PSBase.InnerText
                if ($id -cnotmatch '\A[1-9][0-9]{0,9}\z' -or [long]$id -gt [int]::MaxValue) { throw 'WSUS out of scope' }
                [void]$seen.Add($id)
                $cache.Remove($id)
            }
            foreach ($item in (Get-NemesWsusArray $reply ChangedUpdates UpdateInfo)) {
                $id=Get-NemesRevisionId $item
                if (!$seen.Add($id) -or !$cache.Contains($id)) { throw 'WSUS unexpected change' }
                $cache[$id].Leaf=[Xml.XmlConvert]::ToBoolean((Get-NemesSoapValue $item IsLeaf))
                $cache[$id].Deployed=Test-NemesDeployment $item
            }
            $added=$repeated=$false
            foreach ($item in (Get-NemesWsusArray $reply NewUpdates UpdateInfo)) {
                $id=Get-NemesRevisionId $item
                if (!$seen.Add($id)) { throw 'WSUS conflicting page' }
                $hash=[Convert]::ToBase64String($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($item.PSBase.OuterXml)))
                if ($cache.Contains($id)) {
                    if ($cache[$id].Hash -cne $hash) { throw 'WSUS conflicting revision' }
                    $repeated=$true
                    continue
                }
                if ($cache.Count -ge 6400) {
                    Add-NemesMetadataFallback $Trace CACHE_LIMIT
                    return $cache
                }
                $root=Read-NemesMetadata $item
                $entry=Get-NemesMetadataIdentity $root
                $entry.Hash=$hash
                $entry.Installed=$false
                $entry.Leaf=[Xml.XmlConvert]::ToBoolean((Get-NemesSoapValue $item IsLeaf))
                $entry.Deployed=Test-NemesDeployment $item
                $rules=$root.SelectNodes('ApplicabilityRules/IsInstalled/*')
                if ($rules.Count -eq 1) { $entry.Installed=(Get-NemesRuleValue $rules.Item(0) $Trace.Machine) -eq $true }
                $entry.Supersedes=@(foreach ($n in $root.SelectNodes('Relationships/SupersededUpdates/UpdateIdentity')) { $n.GetAttribute('UpdateID') })
                $entry.Children=@(foreach ($n in $root.SelectNodes('Relationships/BundledUpdates/AtLeastOne/UpdateIdentity|Relationships/BundledUpdates/UpdateIdentity')) {
                    $n.GetAttribute('UpdateID')+'/'+$n.GetAttribute('RevisionNumber')
                })
                $cache.Add($id,$entry)
                $added=$true
            }
            if (!$added -and ($truncated -or $repeated)) {
                Add-NemesMetadataFallback $Trace NO_PROGRESS
                return $cache
            }
            # MS-WUSP 3.1.5.7: even a leaf-only page can be followed by revocations.
            # 即使新页仅含叶节点，也要继续查询，下一页可能撤销先前的部署。
            if (!$added) { return $cache }
        }
        Add-NemesMetadataFallback $Trace PAGE_LIMIT
    } catch {
        if (!(Test-NemesMetadataFallback $Trace $_.Exception)) { throw }
    } finally { $hasher.Dispose() }
    return $cache
}

function Get-NemesCookieXml($Cookie) {
    $expires=Get-NemesSoapValue $Cookie Expiration
    $encrypted=Get-NemesSoapValue $Cookie EncryptedData
    "<cookie><Expiration>$expires</Expiration><EncryptedData>$encrypted</EncryptedData></cookie>"
}

function Get-NemesLocationsMap($Result,$Requested) {
    $found=[hashtable]::new([StringComparer]::Ordinal)
    foreach ($item in (Get-NemesWsusArray $Result FileLocations FileLocation)) {
        $hash=Get-NemesSoapValue $item FileDigest
        $url=Get-NemesSoapValue $item Url
        if (($Requested -and !$Requested.Contains($hash)) -or $found.ContainsKey($hash) -or
            [Text.Encoding]::UTF8.GetByteCount($url) -gt 2048) { throw 'WSUS file binding' }
        $found.Add($hash,$url)
    }
    $found
}

function Read-NemesUpdateFiles($Record,$Root,$Locations) {
    $Record.KBs=@(foreach ($n in $Root.SelectNodes('ExtendedProperties/KBArticleID|Properties/KBArticleID')) {
        if ($n.PSBase.InnerText -cmatch '\A(?:KB)?([0-9]{7})\z') { 'KB'+$Matches[1] }
    })
    $Record.Files=@(foreach ($file in $Root.SelectNodes('Files/File')) {
        $digest=$file.GetAttribute('Digest')
        $bytes=$file.GetAttribute('Size')
        $sha256=''
        $extra=$file.SelectNodes('AdditionalDigest[@Algorithm="SHA256"]')
        if ($extra.Count -eq 1) {
            $hash=[Convert]::FromBase64String($extra.Item(0).PSBase.InnerText)
            if ($hash.Length -ne 32) { throw 'WSUS SHA-256' }
            $sha256=[BitConverter]::ToString($hash).Replace('-','')
        }
        if ($bytes -cnotmatch '\A[0-9]{1,16}\z') { throw 'WSUS file size' }
        @{Name=$file.GetAttribute('FileName'); Digest=$digest; Size=[long]$bytes; SHA256=$sha256
          SelfContained=($file.GetAttribute('PatchingType') -cin '','SelfContained' -and $file.GetAttribute('DigestAlgorithm') -cin '','SHA1')
          Url=$Locations[$digest]}
    })
}

function Get-NemesExtendedUpdates($Post,$Trace,[string]$Cookie,$Cache,$Config) {
    $targets=@{}
    foreach ($pkg in $Trace.SyncPackages) {
        $targets[$pkg.UpdateID]=$true
        if ($pkg.CatalogID) { $targets[$pkg.CatalogID]=$true }
        if ($pkg.ParentID) { $targets[$pkg.ParentID]=$true }
    }
    $selected=[ordered]@{}
    $children=@{}
    $identities=@{}
    foreach ($id in $Cache.Keys) {
        $entry=$Cache[$id]
        if (!$entry.Deployed) { continue }
        if ($targets[$entry.UpdateID] -or ($entry.Supersedes | Where-Object { $targets[$_] })) {
            $key=$entry.UpdateID+'/'+$entry.RevisionNumber
            if ($identities.ContainsKey($key)) { throw 'WSUS ambiguous revision' }
            $identities[$key]=$true
            $selected[$id]=$entry
            if ($targets[$entry.UpdateID]) { foreach ($link in $entry.Children) { $children[$link]=$true } }
        }
    }
    foreach ($id in $Cache.Keys) {
        $entry=$Cache[$id]
        if ($entry.Deployed -and $children[$entry.UpdateID+'/'+$entry.RevisionNumber]) { $selected[$id]=$entry }
    }
    $Trace.Stage='GetExtendedUpdateInfo'
    if ($selected.Count -gt 64) {
        Add-NemesMetadataFallback $Trace TARGET_LIMIT
        $exact=@($selected.Keys | Where-Object { $targets[$selected[$_].UpdateID] })
        $other=@($selected.Keys | Where-Object { !$targets[$selected[$_].UpdateID] })
        $limited=[ordered]@{}
        foreach ($id in ($exact+$other)[0..63]) { $limited[$id]=$selected[$id] }
        $selected=$limited
    }
    $batch=Get-NemesBatchSize $Config
    $types='<infoTypes><XmlUpdateFragmentType>Core</XmlUpdateFragmentType><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType></infoTypes>'
    $received=[ordered]@{}
    $ids=@($selected.Keys)
    for ($i=0;$i -lt $ids.Count;$i+=$batch) {
        $Trace.Stage='GetExtendedUpdateInfo'
        $pending=@{}
        $request=foreach ($id in $ids[$i..([Math]::Min($i+$batch,$ids.Count)-1)]) {
            $pending[$id]=$true
            "<int>$id</int>"
        }
        try { $reply=Invoke-NemesCookieRequest $Post $Trace GetExtendedUpdateInfo $Cookie ('<revisionIDs>'+($request -join '')+'</revisionIDs>'+$types) }
        catch {
            if (!(Test-NemesMetadataFallback $Trace $_.Exception)) { throw }
            break
        }
        $urls=Get-NemesLocationsMap $reply
        foreach ($item in (Get-NemesWsusArray $reply OutOfScopeRevisionIDs int)) { $pending.Remove($item.PSBase.InnerText) }
        foreach ($item in (Get-NemesWsusArray $reply Updates Update)) {
            $id=Get-NemesRevisionId $item
            if (!$pending[$id]) { throw 'WSUS unexpected revision' }
            $pending.Remove($id)
            $root=Read-NemesMetadata $item
            $entry=$selected[$id]
            if ($root.SelectSingleNode('UpdateIdentity')) {
                $identity=Get-NemesMetadataIdentity $root
                if ($entry.UpdateID -ne $identity.UpdateID -or $entry.RevisionNumber -ne $identity.RevisionNumber) { throw 'WSUS revision mismatch' }
            }
            Read-NemesUpdateFiles $entry $root $urls
            $received[$id]=$entry
        }
    }
    $received
}

function Get-NemesBatchSize($Config) {
    $batch=4
    foreach ($prop in (Get-NemesWsusArray $Config Properties ConfigurationProperty)) {
        if ((Get-NemesSoapValue $prop Name) -ceq 'MaxExtendedUpdatesPerRequest') {
            $max=Get-NemesSoapValue $prop Value
            if ($max -cnotmatch '\A[1-9][0-9]{0,8}\z') { throw 'WSUS request limit' }
            $batch=[Math]::Min($batch,[int]$max)
        }
    }
    $batch
}

function Add-NemesExtendedById($Post,$Trace,[string]$Cookie,$Selected,$Config,$Locations,$Packages=$Trace.Packages) {
    $batch=Get-NemesBatchSize $Config
    # Catalog identities are eligible only with the exact parent revision
    # from the Microsoft WSUS payload. Never invent a default revision number.
    # 仅目录 ID 与已核验父包 ID 一致时查询该父包修订，禁止猜测修订号。
    $children=@{}
    foreach ($pkg in $Packages) {
        $id=$pkg.UpdateID
        $revision=$pkg.RevisionNumber
        if (!$revision -and $pkg.WsusPayload.ParentID -eq $id) { $revision=$pkg.WsusPayload.ParentRevision }
        if (!$revision) { continue }
        # A checkpoint and a cumulative MSU can share the same revision.
        if (!$children[$id]) { $children[$id]=@{RevisionNumber=$revision;Digests=@()} }
        if ($children[$id].RevisionNumber -ne $revision) { throw 'WSUS conflicting package revisions' }
        $children[$id].Digests+=$pkg.Digest
    }
    $types='<infoTypes><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType><XmlUpdateFragmentType>FileUrl</XmlUpdateFragmentType></infoTypes>'
    $keys=@($children.Keys)
    for ($i=0;$i -lt $keys.Count;$i+=$batch) {
        $Trace.Stage='GetExtendedUpdateInfo2'
        $pending=@{}
        $pins=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $request=foreach ($id in $keys[$i..([Math]::Min($i+$batch,$keys.Count)-1)]) {
            foreach ($digest in $children[$id].Digests) { [void]$pins.Add($digest) }
            $pending[$id]=$children[$id].RevisionNumber
            "<UpdateIdentity><UpdateID>$id</UpdateID><RevisionNumber>$($pending[$id])</RevisionNumber></UpdateIdentity>"
        }
        $reply=Invoke-NemesCookieRequest $Post $Trace GetExtendedUpdateInfo2 $Cookie ('<updateIDs>'+($request -join '')+'</updateIDs>'+$types)
        $urls=Get-NemesLocationsMap $reply
        # Extended + FileUrl can omit the Core fragment containing UpdateIdentity.
        # Retain only locations for exact pins in this batch. A URL alone is not
        # evidence of a revision and cannot authorize new file hashes.
        # 缺少更新标识时，只保留与本批内置摘要匹配的地址，不推断修订号。
        foreach ($digest in $pins) {
            if (!$urls.ContainsKey($digest)) { continue }
            if ($Locations.ContainsKey($digest) -and $Locations[$digest] -cne $urls[$digest]) { throw 'WSUS conflicting locations' }
            $Locations[$digest]=$urls[$digest]
            $Trace.Metadata[$digest].Source='GET_EXTENDED_UPDATE_INFO2'
            $Trace.Metadata[$digest].SourceDigest=$digest
        }
        foreach ($item in (Get-NemesWsusArray $reply Updates Update)) {
            $xml=Get-NemesSoapElement $item Xml -Optional
            if (!$xml -or !$xml.PSBase.HasChildNodes) { continue }
            $root=Read-NemesMetadata $item
            # Never infer identity from the order of updates.
            if (!$root.SelectSingleNode('UpdateIdentity')) { continue }
            $entry=Get-NemesMetadataIdentity $root
            $id=$entry.UpdateID
            if ($pending[$id] -ne $entry.RevisionNumber) { throw 'WSUS unrequested metadata' }
            $pending.Remove($id)
            $entry.ByIdentity=$true
            Read-NemesUpdateFiles $entry $root $urls
            $selected[$id]=$entry
        }
    }
}

function Get-NemesRevisedMsu($Package,$File) {
    if (!$File.SelfContained -or $File.Digest -ceq $Package.Digest -or $File.Size -lt 1 -or $File.Size -gt 8GB -or
        $File.SHA256 -cnotmatch '\A[A-F0-9]{64}\z' -or $File.Digest -cnotmatch '\A[A-Za-z0-9+/]{27}=\z') { return }
    $sha1=[Convert]::FromBase64String($File.Digest)
    if ([Convert]::ToBase64String($sha1) -cne $File.Digest) { return }
    $hex=[BitConverter]::ToString($sha1).Replace('-','')
    $pattern='\A(windows(?:10|11)\.0-'+$Package.KB+'-x64(?:-ndp[0-9]{2,3})?)(?:_[0-9a-f]{40})?\.msu\z'
    if ($Package.Name -notmatch $pattern) { return }
    $base=[regex]::Escape($Matches[1])
    if ($File.Name -notmatch ('\A'+$base+'(?:_'+$hex+')?\.msu\z')) { return }
    @{Name=$File.Name; Digest=$File.Digest; SHA256=$File.SHA256; Size=$File.Size; KB=$Package.KB; UpdateID=$Package.UpdateID}
}

function Set-NemesMetadata($Trace,$Records,$Locations,$Packages) {
    foreach ($pkg in $Packages) {
        $meta=$Trace.Metadata[$pkg.Digest]
        $hints=[Collections.Generic.HashSet[string]]::new()
        $names=@($pkg.UpdateID)
        if ($pkg.ParentID) { $names+=$pkg.ParentID }
        if ($pkg.CatalogID) { $names+=$pkg.CatalogID }
        foreach ($record in $Records.Values) {
            if ($record.Supersedes | Where-Object { $names -contains $_ }) {
                foreach ($kb in $record.KBs) { if ($kb -ne $pkg.KB) { [void]$hints.Add($kb) } }
            }
        }
        $meta.SupersedingKBs=@($hints | Sort-Object)
        $relevant=@($Records.Values | Where-Object { $names -contains $_.UpdateID } | Sort-Object @{Expression={ [bool]$_.Files.Count };Descending=$true},@{Expression={ $_.RevisionNumber };Descending=$true})
        if (!$relevant.Count) { continue }
        $target=$relevant[0]
        $files=@()
        foreach ($entry in $relevant) {
            $files+=@($entry.Files | Where-Object { $_ })
            foreach ($child in $Records.Values) {
                if ($child.UpdateID -notin $names -and $entry.Children -contains ($child.UpdateID+'/'+$child.RevisionNumber)) {
                    $files+=@($child.Files | Where-Object { $_ })
                }
            }
            if ($entry.Files.Digest -ccontains $pkg.Digest) { $target=$entry }
        }
        $meta.UpdateID=$target.UpdateID
        $meta.RevisionNumber=$target.RevisionNumber
        $meta.Count=$target.Files.Count
        $meta.State='NO_FILES'
        if (!$files.Count) { continue }
        $meta.State='NON_MSU'
        $matchesPinned=@($files | Where-Object { $_.Digest -ceq $pkg.Digest })
        $file=$null
        if ($matchesPinned.Count) {
            $extension=[IO.Path]::GetExtension($pkg.Name)
            foreach ($candidate in $matchesPinned) {
                if (!$candidate.SelfContained -or !$candidate.Name.EndsWith($extension,[StringComparison]::OrdinalIgnoreCase) -or
                    $candidate.Size -ne $pkg.Size -or ($candidate.SHA256 -and $candidate.SHA256 -cne $pkg.SHA256) -or
                    ($file.Url -and $candidate.Url -and $file.Url -cne $candidate.Url)) { throw 'WSUS pinned file conflict' }
                if (!$file -or $candidate.Url) { $file=$candidate }
            }
            $meta.State='MATCHED'
        } elseif ($pkg.Name -match '\.exe\z') {
            # Never synthesize an executable identity from live metadata.
            $meta.State='UNVERIFIED'
        } elseif ($files.Name -match '\.msu\z') {
            $meta.State='UNVERIFIED'
            # Only an authenticated manifest may introduce a new digest.
            # 仅验证过的 HTTPS 元数据可提供同一 UpdateID、同 KB 的单个完整 MSU。
            $catalogId=if ($pkg.CatalogID) { $pkg.CatalogID } else { $pkg.UpdateID }
            if ($Trace.SyncState -eq 'COMPLETE' -and $Trace.Trusted -and $target.UpdateID -eq $catalogId -and $target.Files.Count -eq 1 -and
                $pkg.Name -match '\.msu\z' -and $target.KBs.Count -eq 1 -and $target.KBs[0] -eq $pkg.KB) {
                $variant=Get-NemesRevisedMsu $pkg $target.Files[0]
                if ($variant) {
                    $meta.Live=$variant
                    $meta.State='REVISED'
                    $file=$target.Files[0]
                }
            }
        }
        if ($file.Url) {
            if ($Locations.ContainsKey($file.Digest) -and $Locations[$file.Digest] -cne $file.Url) { throw 'WSUS conflicting locations' }
            $Locations[$file.Digest]=$file.Url
            $meta.Source=if ($target.ByIdentity) { 'GET_EXTENDED_UPDATE_INFO2' } else { 'GET_EXTENDED_UPDATE_INFO' }
            $meta.SourceDigest=$file.Digest
        }
    }
}

function Get-NemesMetadataText($Row,$State) {
    $lines=switch ($State) {
        'PINNED' { '按微软文件摘要取得 WSUS 地址'; 'WSUS returned a location for the pinned Microsoft digest.' }
        'MATCHED' { 'WSUS 文件与内置摘要一致'; 'The WSUS file matches the pinned digest.' }
        'REVISED' { '已验证 HTTPS 来源，同一更新标识下有新版完整 MSU'; 'Authenticated HTTPS metadata lists a revised full MSU for the same update.' }
        'NON_MSU' { '仅见其他组件或分包，未找到所需的完整补丁'; 'Only other components or parts were listed, with no matching complete package.' }
        'UNVERIFIED' {
            if ($Row.PackageType -ceq 'EXE') { '未找到与内置摘要匹配的 EXE'; 'No EXE matched the pinned digest.' }
            else { '无法核实其他 MSU 的来源或适用性'; 'The source or applicability of another MSU could not be verified.' }
        }
        'NO_FILES' { '发现更新记录，但没有可识别的文件清单'; 'Update metadata was found without a usable file list.' }
        'LIMITED' { '未完成元数据同步，仅接受已固定的摘要'; 'Metadata sync was incomplete. Only pinned digests were accepted.' }
        'UNSUPPORTED' { '远端不支持元数据操作，仅查询已固定的摘要'; 'The server does not support the metadata operation. Only pinned digests were queried.' }
        default { '本次同步未见目标更新，请核对产品同步范围和审批'; 'The update was not visible in this sync. Check the products synchronized and approvals.' }
    }
    foreach ($item in $Row.MetadataFallback) {
        $method,$why=$item -split ':',2
        $reason=switch ($why) {
            'SIZE_LIMIT'   { '响应超过 4 MiB 上限'; 'response exceeded 4 MiB' }
            'PAGE_LIMIT'   { '达到 32 页上限'; '32-page limit reached' }
            'CACHE_LIMIT'  { '达到 6400 条缓存上限'; '6,400-entry cache limit reached' }
            'TARGET_LIMIT' { '超过 64 个目标修订上限'; 'more than 64 matching revisions' }
            'NO_PROGRESS'  { '未返回新修订，已停止翻页'; 'no new revisions, paging stopped' }
            'LOCATION_CHANGED' { '文件位置已变更，已按摘要重新查询'; 'file location changed, queried by digest' }
            'UNSUPPORTED'  { '服务端不支持此方法'; 'method unavailable' }
        }
        if ($reason) {
            $lines[0]+=" · $method $($reason[0])"
            $lines[1]+=" · $method $($reason[1])"
        }
    }
    if ($Row.CabMissing) {
        $lines[0]+=' · 完整 CAB 返回 HTTP 404 或 410，已检查备用 MSU'
        $lines[1]+=' · CAB returned HTTP 404 or 410. Checked MSU availability.'
    }
    if ($Row.RevisionNumber) {
        $lines[0]+=" · $($Row.UpdateID) 修订 $($Row.RevisionNumber)"
        $lines[1]+=" · $($Row.UpdateID) revision $($Row.RevisionNumber)"
    }
    if ($Row.SupersedingKBs.Count) {
        $kbs=$Row.SupersedingKBs -join ', '
        $lines[0]+=" · 可能的替代更新，仅供核对 $kbs"
        $lines[1]+=" · Possible superseding updates for review only $kbs"
    }
    $available=if ($Row.ExeOffered) { 'EXE' } elseif ($Row.MsuOffered -and $Row.CabOffered) { 'MSU + CAB' } elseif ($Row.MsuOffered) { 'MSU' } elseif ($Row.CabOffered) { 'CAB' }
    if ($available) {
        $lines[0]+=" · WSUS 返回地址 $available"
        $lines[1]+=" · WSUS locations offered for $available"
    }
    if ($Row.PackageSize) {
        $size=[Math]::Ceiling($Row.PackageSize/1MB)
        $lines[0]+=" · $($Row.PackageType) $size MiB"
        $lines[1]+=" · $($Row.PackageType) $size MiB"
    }
    if ($Row.PackageType -eq 'CAB') {
        $lines[0]+=' · WSUS 完整 CAB，需按 CAB 维护流程处理'
        $lines[1]+=' · Full WSUS CAB. Use the CAB servicing procedure.'
    }
    if ($Row.MsuCatalogUrl -and ($Row.PackageType -ne 'MSU' -or $Row.CabMissing)) {
        $lines[0]+=" · 微软 MSU 目录（供管理员查阅，未联网访问） $($Row.MsuCatalogUrl)"
        $lines[1]+=" · MSU Catalog reference for administrators (not accessed) $($Row.MsuCatalogUrl)"
    }
    $Row.Metadata=$lines[0]
    $Row.MetadataEn=$lines[1]
}

# Resolve the local DNS identity without looking up a remote host. The same name
# goes to SimpleAuth and RegisterComputer, regardless of the selected package.
# 注册身份必须来自本机，授权和注册使用同一 DNS 名，不采用选包目标的信息。
function Get-NemesLocalDnsName {
    try {
        $network=[Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
        $name=$network.HostName.TrimEnd('.')
        $domain=$network.DomainName.Trim('.')
        if ($domain -and !$name.Contains('.')) { $name+='.'+$domain }
        if ($name -notmatch '\Alocalhost(?:\.|\z)' -and (Test-NemesDnsName $name.ToLowerInvariant())) { return $name }
    } catch {}
    $name=[Environment]::MachineName
    if (!$name -or $name -match '\Alocalhost(?:\.|\z)') { Stop-NemesRegistrationInfo DnsName }
    $name
}

# Registration fields are reported by name only. Never include raw firmware,
# version strings or localized CIM exceptions in the report or console.
# 诊断只标注缺失字段，不回显本机固件、版本值或系统异常原文。
function Stop-NemesRegistrationInfo([string]$Field) {
    $failure=[IO.InvalidDataException]::new('FAILED')
    $failure.Data['NemesQueryCode']='REGISTRATION_INFO'
    $failure.Data['NemesRegistrationField']=$Field
    throw $failure
}

function Get-NemesRegistrationIssue([string]$Field) {
    switch -CaseSensitive ($Field) {
        'DnsName'               { 'DNS 主机名'; 'DNS host name' }
        'ProcessorArchitecture' { '处理器架构'; 'processor architecture' }
        'OSVersion'             { '操作系统版本与内部版本号'; 'OS version and build number' }
        'OSServicePack'         { '系统服务包版本'; 'OS service pack version' }
        'SuiteMask'             { '系统套件标志'; 'OS suite mask' }
        'OldProductType'        { '系统产品类型'; 'OS product type' }
        'NewProductType'        { '系统版本 SKU'; 'OS edition SKU' }
        'BiosReleaseDate'       { 'BIOS 发布日期'; 'BIOS release date' }
        'ClientVersion'         { 'Windows 更新代理 wuaueng.dll 文件版本'; 'Windows Update Agent file version (wuaueng.dll)' }
    }
}

function ConvertTo-NemesBiosDate($Value) {
    # Preserve the date as reported. An offset conversion can change the day.
    # 保留固件给出的日期，不按时区换算。月/日/年按 SMBIOS 约定优先。
    if ($Value -is [datetime] -or $Value -is [datetimeoffset]) { $date=$Value.Date }
    else {
        $text=([string]$Value).Trim()
        if ($text -match '\A[0-9]{14}\.[0-9*]{6}[+-][0-9*]{3}\z') { $text=$text.Substring(0,8) }
        $formats=[string[]]@('yyyyMMdd','yyyy-M-d','yyyy/M/d','M/d/yyyy')
        $date=[datetime]::MinValue
        if (![datetime]::TryParseExact($text,$formats,[Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::None,[ref]$date)) { return }
    }
    if ($date.Year -ge 1753) { return $date }
}

function Get-NemesRegistryBiosDate {
    foreach ($item in @(
        @{Key='HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\BIOS';Name='BIOSReleaseDate'}
        @{Key='HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System';Name='SystemBiosDate'}
    )) {
        try {
            $date=ConvertTo-NemesBiosDate ([Microsoft.Win32.Registry]::GetValue($item.Key,$item.Name,$null))
            if ($date) { return $date }
        } catch {}
    }
}

# Called only when Win32_OperatingSystem does not expose the required fields.
# GetVersionEx and Environment.OSVersion can return compatibility-shim values.
# 必要字段缺失时读取本机内核的版本及产品信息，不用目标系统或兼容模式返回的版本。
function Get-NemesNativeOs {
    if (!('NemesIIS.NativeOs' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
namespace NemesIIS {
    public sealed class NativeOs {
        public Version Version;
        public uint BuildNumber;
        public ushort ServicePackMajorVersion, ServicePackMinorVersion, SuiteMask;
        public byte ProductType;
        public uint? OperatingSystemSKU;
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        struct VersionInfo {
            public uint size, major, minor, build, platform;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=128)] public string servicePack;
            public ushort spMajor, spMinor, suite;
            public byte product, reserved;
        }
        [DllImport("ntdll.dll", ExactSpelling=true)]
        static extern int RtlGetVersion(ref VersionInfo info);
        [DllImport("kernel32.dll", ExactSpelling=true)]
        static extern bool GetProductInfo(uint major, uint minor, uint spMajor, uint spMinor, out uint sku);
        public static NativeOs Read() {
            VersionInfo v = new VersionInfo();
            v.size = (uint)Marshal.SizeOf(typeof(VersionInfo));
            if (RtlGetVersion(ref v) != 0) return null;
            uint sku;
            bool valid = GetProductInfo(v.major, v.minor, v.spMajor, v.spMinor, out sku);
            return new NativeOs {
                Version = new System.Version((int)v.major, (int)v.minor, (int)v.build),
                BuildNumber = v.build, ServicePackMajorVersion = v.spMajor,
                ServicePackMinorVersion = v.spMinor, SuiteMask = v.suite,
                ProductType = v.product, OperatingSystemSKU = valid ? (uint?)sku : null
            };
        }
    }
}
'@
    }
    [NemesIIS.NativeOs]::Read()
}

function Get-NemesOsIssue($Os) {
    $version=$null
    if (![version]::TryParse([string]$Os.Version,[ref]$version) -or $version.Major -lt 6 -or
        $version.Build -lt 1 -or [string]$Os.BuildNumber -cne [string]$version.Build) { return 'OSVersion' }
    [uint32]$number=0
    foreach ($sp in 'ServicePackMajorVersion','ServicePackMinorVersion') {
        if (![uint32]::TryParse([string]$Os.$sp,[ref]$number) -or $number -gt 32767) { return 'OSServicePack' }
    }
    if (![uint32]::TryParse([string]$Os.SuiteMask,[ref]$number)) { return 'SuiteMask' }
    if ([string]$Os.ProductType -notin '1','2','3') { return 'OldProductType' }
    if (![uint32]::TryParse([string]$Os.OperatingSystemSKU,[ref]$number) -or $number -gt [int]::MaxValue) { return 'NewProductType' }
}

# MS-WUSP 2.2.2.2.3. Keep the outbound field set explicit. Never serialize
# CIM instances, machine IDs, serial numbers, installed updates or scan results.
# 仅在获准且服务端确实要求注册时读取这些字段，不上传序列号、补丁清单或检查结果。
function Get-NemesComputerInfoXml([string]$DnsName) {
    $ErrorActionPreference='Stop'
    if (!$DnsName -or $DnsName.Length -gt 253 -or $DnsName -match '\Alocalhost(?:\.|\z)' -or $DnsName -match '[^a-zA-Z0-9.-]') {
        Stop-NemesRegistrationInfo DnsName
    }
    $x64=try { Test-NemesX64 } catch { $false }
    if (!$x64) { Stop-NemesRegistrationInfo ProcessorArchitecture }
    $fields='Version','BuildNumber','ServicePackMajorVersion','ServicePackMinorVersion','OSLanguage',
        'SuiteMask','ProductType','OperatingSystemSKU','Caption'
    $cim=try { Get-CimInstance -ClassName Win32_OperatingSystem -Property $fields -OperationTimeoutSec 15 } catch { $null }
    $os=$cim
    $missing=Get-NemesOsIssue $os
    if ($missing) {
        $os=try { Get-NemesNativeOs } catch { $null }
        if (!$os) { Stop-NemesRegistrationInfo $missing }
        $missing=Get-NemesOsIssue $os
        if ($missing) { Stop-NemesRegistrationInfo $missing }
    }
    $version=[version]$os.Version
    $bios=try { Get-CimInstance -ClassName Win32_BIOS -Property ReleaseDate,SMBIOSBIOSVersion,Name -OperationTimeoutSec 15 } catch { $null }
    $release=ConvertTo-NemesBiosDate $bios.ReleaseDate
    if (!$release) { $release=try { Get-NemesRegistryBiosDate } catch { $null } }
    if (!$release) { Stop-NemesRegistrationInfo BiosReleaseDate }
    $system=try { Get-CimInstance -ClassName Win32_ComputerSystem -Property Manufacturer,Model -OperationTimeoutSec 15 } catch { $null }
    $locale=try { [Globalization.CultureInfo]::GetCultureInfo([int]$cim.OSLanguage).Name } catch { '' }
    # Microsoft defines the WUA version by wuaueng.dll. wuapi.dll has its own
    # file version. Only inspect the engine resource, without starting a service.
    # 仅读取更新引擎的版本资源，不启动服务，不以 API 库版本代替引擎版本。
    $agent=try { [version](Get-DllVersion ([IO.Path]::Combine([Environment]::SystemDirectory,'wuaueng.dll'))) } catch { $null }
    if (!$agent -or $agent.Major -lt 1 -or $agent.Revision -lt 0 -or
        $agent.Major -gt 32767 -or $agent.Minor -gt 32767 -or $agent.Build -gt 32767 -or $agent.Revision -gt 32767) {
        Stop-NemesRegistrationInfo ClientVersion
    }
    # Win32_OperatingSystem.SuiteMask includes flags above bit 15. WSUS
    # expects the WORD from OSVERSIONINFOEXW as an xsd:short.
    # 保留系统套件标志的低 16 位，按原位模式写入有符号 short。
    $suite=[BitConverter]::ToInt16([BitConverter]::GetBytes([uint32]$os.SuiteMask),0)
    $data=[ordered]@{
        DnsName=$DnsName
        OSMajorVersion=$version.Major; OSMinorVersion=$version.Minor; OSBuildNumber=$version.Build
        OSServicePackMajorNumber=[int16]$os.ServicePackMajorVersion; OSServicePackMinorNumber=[int16]$os.ServicePackMinorVersion
        OSLocale=$locale; ComputerManufacturer=$system.Manufacturer; ComputerModel=$system.Model
        BiosVersion=$bios.SMBIOSBIOSVersion; BiosName=$bios.Name
        BiosReleaseDate=$release.ToString("yyyy-MM-dd'T'00:00:00'Z'",[Globalization.CultureInfo]::InvariantCulture)
        ProcessorArchitecture='AMD64'; SuiteMask=$suite
        OldProductType=[byte]$os.ProductType; NewProductType=[int]$os.OperatingSystemSKU; SystemMetrics=0
        ClientVersionMajorNumber=[int16]$agent.Major; ClientVersionMinorNumber=[int16]$agent.Minor
        ClientVersionBuildNumber=[int16]$agent.Build; ClientVersionQfeNumber=[int16]$agent.Revision
        OSDescription=if ($version.Major -ge 10) { $cim.Caption }
    }
    $parts=foreach ($key in $data.Keys) {
        $text=([string]$data[$key]).Trim()
        if (!$text) { continue }
        if ($text.Length -gt 255 -or $text -match '[\p{Cc}\uFFFE\uFFFF]') { continue }
        try { $value=[Security.SecurityElement]::Escape([Xml.XmlConvert]::VerifyXmlChars($text)) } catch { continue }
        "<$key>$value</$key>"
    }
    '<computerInfo>'+($parts -join '')+'</computerInfo>'
}

function Invoke-NemesRegistration($Post,$Trace,[string]$Cookie) {
    if (!$Trace.AllowRegistration -or $Trace.Registered) { Stop-NemesQuery 'SOAP_RegistrationRequired' }
    $previous=$Trace.Stage
    $Trace.Stage='RegisterComputer'
    try { $info=Get-NemesComputerInfoXml $Trace.LocalDnsName }
    catch {
        if ($_.Exception.Data['NemesQueryCode'] -ceq 'REGISTRATION_INFO') { throw }
        Stop-NemesQuery 'REGISTRATION_INFO'
    }
    $Trace.RegistrationAttempted=$true
    try { Invoke-NemesSoap $Post RegisterComputer ($Cookie+$info) }
    catch {
        # Do not expose an echoed host profile, even in an otherwise valid SOAP fault.
        # 服务器可能回显本机资料。注册出错时仅保留错误码和传输阶段。
        for ($e=$_.Exception; $e; $e=$e.InnerException) { $e.Data.Remove('NemesServerMessage') }
        throw
    }
    $Trace.Registered=$true
    $Trace.Stage=$previous
}

function Invoke-NemesCookieRequest($Post,$Trace,[string]$Method,[string]$Cookie,[string]$Fields) {
    # Retry the exact operation once, with the cookie from that page. A status
    # line or a free-text message cannot authorize registration or a retry.
    # 仅响应结构化的 RegistrationRequired，登记成功后复用当前页的会话重试一次。
    try { return Invoke-NemesSoap $Post $Method ($Cookie+$Fields) }
    catch {
        if ($_.Exception.Data['NemesQueryCode'] -cne 'SOAP_RegistrationRequired' -or
            !$Trace.AllowRegistration -or $Trace.Registered) { throw }
        Invoke-NemesRegistration $Post $Trace $Cookie
        return Invoke-NemesSoap $Post $Method ($Cookie+$Fields)
    }
}

function Get-NemesWsusLocations([string]$ComputerName,[string[]]$Digests,[scriptblock]$Post,[hashtable]$Trace=@{}) {
    $Trace.RegistrationAttempted=$false
    $Trace.Registered=$false
    if (!$Digests.Count) { return [hashtable]::new([StringComparer]::Ordinal) }
    if ($Trace.AllowRegistration) {
        $Trace.Stage='RegisterComputer'
        try { $ComputerName=Get-NemesLocalDnsName } catch { Stop-NemesRegistrationInfo DnsName }
        if (!$ComputerName -or $ComputerName -match '\Alocalhost(?:\.|\z)' -or ($ComputerName -cnotmatch '\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z' -and
            !(Test-NemesDnsName $ComputerName.ToLowerInvariant()))) { Stop-NemesRegistrationInfo DnsName }
        $Trace.LocalDnsName=$ComputerName
    }
    $clientId=Get-NemesWsusClientId
    # One renewed exchange for stale server state. Never retry access, TLS or input failures.
    # 仅在服务状态或会话失效时重新握手一次，不重试认证、证书或输入错误。
    for ($attempt=0;$attempt -lt 2;$attempt++) {
        $Trace.Stage='Request'
        try { return Get-NemesWsusSession $ComputerName $Digests $Post $Trace $clientId }
        catch {
            if ($attempt -or $Trace.Stage -notin 'GetCookie','RegisterComputer','SyncUpdates','GetExtendedUpdateInfo','GetExtendedUpdateInfo2','GetFileLocations' -or
                $_.Exception.Data['NemesQueryCode'] -cnotin 'SOAP_ConfigChanged','SOAP_InvalidCookie','SOAP_CookieExpired','SOAP_ServerChanged') {
                throw
            }
        }
    }
}

function Get-NemesWsusSession([string]$ComputerName,[string[]]$Digests,[scriptblock]$Post,[hashtable]$Trace,[string]$ClientId) {
    $ErrorActionPreference='Stop'
    $locations=[hashtable]::new([StringComparer]::Ordinal)
    if ($Digests.Count -gt 256 -or !$Post -or $ComputerName.Length -gt 253) { throw 'WSUS request' }
    foreach ($label in $ComputerName.Split('.')) {
        if ($label -cnotmatch '\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z') { throw 'WSUS computer name' }
    }
    foreach ($digest in $Digests) {
        if ($digest -cnotmatch '\A[A-Za-z0-9+/]{27}=\z' -or !$digest.Equals([Convert]::ToBase64String([Convert]::FromBase64String($digest)))) { throw 'WSUS SHA-1' }
    }

    # Only fixed endpoints are called. Never follow a service URL supplied in a response.
    # 只访问预设接口，不跳转到响应中指定的路径。回传的时间和令牌已按 XML 类型校验。
    $version='<protocolVersion>1.8</protocolVersion>'
    $Trace.Stage='GetConfig'
    $config=Invoke-NemesSoap $Post GetConfig $version
    $change=Get-NemesSoapValue $config LastChange
    $auth=Get-NemesSoapElement $config AuthInfo
    $plugin=Get-NemesSoapElement $auth AuthPlugInInfo
    $service=Get-NemesSoapValue $plugin ServiceUrl
    $simple='SimpleAuthWebService/SimpleAuth.asmx'
    $validService=$service.Equals($simple,[StringComparison]::OrdinalIgnoreCase) -or $service.Equals('/'+$simple,[StringComparison]::OrdinalIgnoreCase)
    if (!$validService -or $auth.SelectNodes('*').Count -ne 1 -or !(Get-NemesSoapValue $plugin PlugInID).Equals('SimpleTargeting')) { Stop-NemesQuery 'SOAP_AUTH' }

    $flag=Get-NemesSoapElement $config IsRegistrationRequired -Optional
    $required=$flag -and [Xml.XmlConvert]::ToBoolean((Get-NemesSoapValue $config IsRegistrationRequired))
    $Trace.Stage='GetAuthorizationCookie'
    $ticket=Invoke-NemesSoap $Post GetAuthorizationCookie "<clientId>$clientId</clientId><targetGroupName/><dnsName>$ComputerName</dnsName>"
    if (!(Get-NemesSoapValue $ticket PlugInId).Equals('SimpleTargeting')) { Stop-NemesQuery 'SOAP_AUTH' }
    $token=Get-NemesSoapValue $ticket CookieData
    $now=[DateTime]::UtcNow.ToString('o')
    $fields="<authCookies><AuthorizationCookie><PlugInId>SimpleTargeting</PlugInId><CookieData>$token</CookieData></AuthorizationCookie></authCookies>" +
        "<lastChange>$change</lastChange><currentTime>$now</currentTime>$version"
    $Trace.Stage='GetCookie'
    $cookie=Invoke-NemesSoap $Post GetCookie $fields
    $ticketXml=Get-NemesCookieXml $cookie
    if ($required -and $Trace.AllowRegistration -and !$Trace.Registered) {
        Invoke-NemesRegistration $Post $Trace $ticketXml
    }
    if ($Trace.Packages.Count) {
        $Trace.Metadata=[hashtable]::new([StringComparer]::Ordinal)
        $Trace.MetadataFallback=@()
        Invoke-NemesPackageLookup $Post $Trace ([ref]$ticketXml) $config $locations $Trace.Groups
        $Trace.CookieXml=$ticketXml
        $Trace.Config=$config
    } else { Add-NemesFileLocations $Post $Trace ([ref]$ticketXml) $Digests $locations }
    return $locations
}

# Resolve catalog pins first, including distinct WSUS payloads of the same KB.
# An origin must supply every URL. No URL is constructed from a KB or a digest.
# 先按固定的 WSUS 标识与文件摘要查真实地址，绝不根据 KB 或文件摘要拼接地址。
function Add-NemesFileLocations($Post,$Trace,[ref]$Cookie,[string[]]$Digests,$Locations) {
    $requested=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $entries=foreach ($digest in $Digests) {
        if ($digest -and !$Locations.ContainsKey($digest) -and $requested.Add($digest)) { "<base64Binary>$digest</base64Binary>" }
    }
    if (!$requested.Count) { return }
    $Trace.Stage='GetFileLocations'
    $fields='<fileDigests>'+($entries -join '')+'</fileDigests>'
    $result=Invoke-NemesCookieRequest $Post $Trace GetFileLocations $Cookie.Value $fields
    $newCookie=Get-NemesSoapElement $result NewCookie -Optional
    if ($newCookie) { $Cookie.Value=Get-NemesCookieXml $newCookie }
    $lookup=Get-NemesLocationsMap $result $requested
    foreach ($digest in $lookup.Keys) { $locations.Add($digest,$lookup[$digest]) }
}

function Invoke-NemesPackageLookup($Post,$Trace,[ref]$Cookie,$Config,$Locations,$Groups) {
    $packages=@(foreach ($group in $Groups) { $group.Options })
    $Trace.SyncState='NOT_NEEDED'
    foreach ($pkg in $packages) {
        $Trace.Metadata[$pkg.Digest]=@{State='NOT_OFFERED';SupersedingKBs=@();SyncState='NOT_NEEDED'}
    }
    # Only request MSU identities and hashes for targets with no pinned CAB
    # location. The original cookie remains active for any later file lookup.
    # 先查固定完整 CAB。仅缺少 CAB 地址的目标继续查询 MSU，不重复授权。
    foreach ($kind in '.cab','.msu','.exe') {
        $pins=@(foreach ($group in $Groups) {
            if ($kind -eq '.msu' -and ($group.Options | Where-Object { $Locations.ContainsKey($_.Digest) })) { continue }
            foreach ($pkg in $group.Options) {
                if ([IO.Path]::GetExtension($pkg.Name) -eq $kind) {
                    $Trace.Metadata[$pkg.Digest].Queried=$true
                    $pkg
                }
            }
        })
        if (!$pins.Count) { continue }
        $records=[ordered]@{}
        if ($Trace.MetadataFallback -notcontains 'GetExtendedUpdateInfo2:UNSUPPORTED') {
            try { Add-NemesExtendedById $Post $Trace $Cookie.Value $records $Config $Locations $pins }
            catch { if (!(Test-NemesMetadataFallback $Trace $_.Exception)) { throw } }
        }
        Set-NemesMetadata $Trace $records $Locations $pins
        if ($Trace.MetadataFallback -notcontains 'GetFileLocations:UNSUPPORTED') {
            try { Add-NemesFileLocations $Post $Trace $Cookie $pins.Digest $Locations }
            catch { if (!(Test-NemesMetadataFallback $Trace $_.Exception)) { throw } }
        }
    }

    # A target and its approved alternatives share one decision. Do not sync
    # the full catalog for a target already located by a Microsoft pin.
    # 各目标独立判定。固定包已有地址的目标不再同步整个目录。
    $Trace.SyncPackages=@(foreach ($group in $Groups) {
        $located=$false
        foreach ($pkg in $group.Options) {
            if ($Locations.ContainsKey($pkg.Digest)) { $located=$true; break }
        }
        foreach ($pkg in $group.Options) {
            $meta=$Trace.Metadata[$pkg.Digest]
            $meta.MetadataFallback=@($Trace.MetadataFallback)
            if (!$located) { $pkg }
        }
    })
    if ($Trace.SyncPackages.Count) {
        $cache=Get-NemesSyncUpdates $Post $Trace $Cookie
        $records=Get-NemesExtendedUpdates $Post $Trace $Cookie.Value $cache $Config
        Set-NemesMetadata $Trace $records $Locations $Trace.SyncPackages
        # A new digest requires complete authenticated metadata for the same update.
        # 仅完整且由 HTTPS 验证的同一更新元数据可引入新摘要。
        $live=@(foreach ($pkg in $Trace.SyncPackages) { $Trace.Metadata[$pkg.Digest].Live.Digest })
        if ($live.Count -and $Trace.MetadataFallback -notcontains 'GetFileLocations:UNSUPPORTED') {
            try { Add-NemesFileLocations $Post $Trace $Cookie $live $Locations }
            catch { if (!(Test-NemesMetadataFallback $Trace $_.Exception)) { throw } }
        }
        foreach ($pkg in $Trace.SyncPackages) {
            $meta=$Trace.Metadata[$pkg.Digest]
            $meta.SyncState=$Trace.SyncState
            $meta.MetadataFallback=@($Trace.MetadataFallback)
        }
    }
    foreach ($pkg in $packages) {
        $meta=$Trace.Metadata[$pkg.Digest]
        if ($Locations.ContainsKey($pkg.Digest) -and $meta.State -ne 'MATCHED') { $meta.State='PINNED' }
        elseif ($meta.State -eq 'NOT_OFFERED' -and $meta.MetadataFallback.Count) {
            $meta.State=if ($meta.MetadataFallback -notmatch ':UNSUPPORTED$') { 'LIMITED' } else { 'UNSUPPORTED' }
        }
    }
}

function Test-NemesPrivateIp([string]$Address) {
    if ($Address -cnotmatch '\A([1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\z') { return $false }
    $first=[int]$Matches[1]; $second=[int]$Matches[2]
    if ($second -gt 255 -or [int]$Matches[3] -gt 255 -or [int]$Matches[4] -gt 255) { return $false }
    return ($first -eq 10 -or ($first -eq 172 -and $second -ge 16 -and $second -le 31) -or
        ($first -eq 192 -and $second -eq 168))
}

function Test-NemesDnsName([string]$Name) {
    if ($Name.Length -gt 253 -or !$Name.Contains('.') -or $Name -cmatch '\.(?:[0-9-]+|0x[0-9a-f]+)\z') { return $false }
    foreach ($label in $Name.Split('.')) {
        if ($label -cnotmatch '\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z') { return $false }
    }
    return $true
}

# Each local CSV row supplies one explicit endpoint. Only its host and port
# can enter the report. A signed request target stays in memory for the GET.
# 每行指定一个下载地址。仅记录协议、主机和端口，签名路径及查询参数仅用于下载。
function Test-NemesOssIp([string]$Address) {
    if ($Address -cnotmatch '\A[1-9][0-9]{0,2}(?:\.(?:0|[1-9][0-9]{0,2})){3}\z') { return $false }
    $parsed=$null
    if (![Net.IPAddress]::TryParse($Address,[ref]$parsed)) { return $false }
    $octets=$parsed.GetAddressBytes()
    return ($octets[0] -lt 224 -and $octets[0] -ne 127 -and
        !($octets[0] -eq 169 -and $octets[1] -eq 254) -and $Address -cne '100.100.100.200')
}

function Test-NemesOssDomain([string]$Name) {
    return ((Test-NemesDnsName $Name) -and !$Name.EndsWith('.localhost',[StringComparison]::Ordinal))
}

function ConvertFrom-NemesOssUrl([string]$Url) {
    if ($Url.Length -gt 2048 -or $Url -cmatch '[^\x21-\x7e]' -or
        $Url -notmatch '\A(https?)://([a-z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?(/.*)\z') { return }
    $protocol=$Matches[1].ToLowerInvariant()
    $name=$Matches[2].ToLowerInvariant()
    $port=[int]$Matches[3]
    $target=$Matches[4]
    if ($port -gt 65535 -or (!(Test-NemesOssIp $name) -and !(Test-NemesOssDomain $name))) { return }
    $origin="${protocol}://$name"
    if ($port) { $origin+=":$port" }
    else { $port=if ($protocol -ceq 'https') { 443 } else { 80 } }
    $path,$query=$target -split '\?',2
    if ($path.Length -gt 1600 -or $path -cnotmatch '\A(?:/[a-zA-Z0-9_.-]+)+\z' -or
        $path -cmatch '/\.{1,2}(?:/|\z)' -or $path -notmatch '/[^/]+\.(cab|msu|exe)\z') { return }
    if ($null -ne $query -and ($query -cnotmatch '\A[A-Za-z0-9._~%=&+/:-]+\z' -or
        $query -match '%(?![0-9a-f]{2})|%(?:[01][0-9a-f]|7f)')) { return }
    @{Name=$name;Origin=$origin;Endpoint="${protocol}://${name}:$port";Protocol=$protocol;Url=$origin+$target;Cab=($path -match '\.cab\z');Exe=($path -match '\.exe\z')}
}

function Resolve-NemesOssAddress([string]$Name) {
    if (!(Test-NemesOssDomain $Name)) { throw 'OSS_ADDRESS' }
    $query=[Net.Dns]::GetHostAddressesAsync($Name)
    if (!$query.Wait(15000)) { throw 'OSS_DNS' }
    $pin=''
    foreach ($ip in $query.Result) {
        if ($ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { continue }
        if (!(Test-NemesOssIp $ip.ToString())) { throw 'OSS_ADDRESS' }
        if (!$pin) { $pin=$ip.ToString() }
    }
    if (!$pin) { throw 'OSS_DNS' }
    $pin
}

function Read-NemesOssMap([string]$Path) {
    # Resolve relative names from the shell's file-system location. Do not let
    # a provider or UNC path start an implicit remote connection.
    if ($path -notmatch '\.csv\z' -or $path -match '\A[\\/]{2}|[\x00-\x1f]') { throw 'OSS_CONFIG' }
    if (![IO.Path]::IsPathRooted($path)) {
        if ($path.Contains(':') -or $PWD.Provider.Name -ne 'FileSystem') { throw 'OSS_CONFIG' }
        $path=[IO.Path]::Combine($PWD.ProviderPath,$path)
    }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) { $path=Resolve-LocalPath $path }
    if ([IO.File]::GetAttributes($path) -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)) { throw 'OSS_CONFIG' }
    $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($stream.Length -gt 256KB) { throw 'OSS_CONFIG' }
        $reader=[IO.BinaryReader]::new($stream)
        try {
            $bytes=$reader.ReadBytes(256KB+1)
            if ($bytes.Length -ne $stream.Length -or $bytes.Length -gt 256KB) { throw 'OSS_CONFIG' }
            $text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes)
        } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    if ($text.Length -and $text[0] -eq [char]0xfeff) { $text=$text.Substring(1) }
    $map=@{}
    $width=0
    $lineNumber=0
    foreach ($line in $text.Split([char]10)) {
        $lineNumber++
        if (!$line.Trim()) { continue }
        if (!$width) {
            # Remove only the optional architecture column before checking the original column order.
            # 仅移除可选的架构列，再按原有列顺序进行校验。
            $columns=@(foreach ($field in ($line -split ',',7)) { $field.Trim() })
            $width=$columns.Count
            if ($width -gt 6) { throw 'OSS_CONFIG' }
            $archIndex=-1
            $indices=@(for ($i=0; $i -lt $width; $i++) {
                if ($columns[$i] -in 'Arch','Architecture') {
                    if ($archIndex -ge 0) { throw 'OSS_CONFIG' }
                    $archIndex=$i
                } else { $i }
            })
            $header=$columns[$indices] -join ','
            if ($header -notmatch '\AKB,URL1?(,URL2)?(,Build,Product)?\z') { throw 'OSS_CONFIG' }
            $hasBackup=[bool]$Matches[1]
            $scoped=[bool]$Matches[2]
            $optionalBackup=$hasBackup -and !$scoped -and $columns[-1] -eq 'URL2'
            continue
        }
        $fields=@(foreach ($field in ($line -split ',',7)) { $field.Trim() })
        if ($optionalBackup -and $fields.Count -eq $width-1) { $fields+='' }
        if ($map.Count -ge 1024 -or $fields.Count -ne $width) { throw "OSS_ROW_$lineNumber" }
        $arch=$null
        if ($archIndex -ge 0) {
            $arch=switch -Regex ($fields[$archIndex]) {
                '\A\z' { $null }
                '\A(x64|amd64|x86_64)\z' { 'x64' }
                '\A(x86|i386|i686)\z' { 'x86' }
                '\A(arm64|aarch64)\z' { 'arm64' }
                default { throw "OSS_ARCH_$lineNumber" }
            }
            $fields=$fields[$indices]
        }
        $entry=ConvertFrom-NemesOssUrl $fields[1]
        if ($fields[0] -cnotmatch '\A[Kk][Bb][0-9]{7}\z' -or !$entry) { throw "OSS_ROW_$lineNumber" }
        $key=$fields[0].ToUpperInvariant()
        if ($hasBackup -and $fields[2]) {
            $backup=ConvertFrom-NemesOssUrl $fields[2]
            if (!$backup -or $entry.Cab -ne $backup.Cab -or $entry.Exe -ne $backup.Exe -or
                ($entry.Endpoint -ceq $backup.Endpoint -and $entry.Url.Substring($entry.Origin.Length) -ceq $backup.Url.Substring($backup.Origin.Length))) {
                throw "OSS_ROW_$lineNumber"
            }
            $entry.Backup=$backup
        }
        if ($scoped -and ($fields[-2] -or $fields[-1])) {
            if ($fields[-2] -cnotmatch '\A[1-9][0-9]{3,5}\z' -or $fields[-1] -notin 'Client','Server') { throw "OSS_ROW_$lineNumber" }
            $key+="/$($fields[-2])/$($fields[-1])"
        }
        if ($arch) { $key+="/$arch" }
        if ($map.ContainsKey($key)) { throw "OSS_DUPLICATE_$lineNumber" }
        $map[$key]=$entry
    }
    if (!$map.Count) { throw 'OSS_CONFIG' }
    return $map
}

function Get-NemesOssDiagnostic([string]$Code,[string]$Reason) {
    if ($Code -ceq 'OSS_ADDRESS') {
        $zh='OSS 域名解析到受限地址。已停止下载，请核对域名和 DNS 记录。'
        $en='The OSS domain resolved to a restricted address. Download stopped. Check the name and DNS records.'
    } elseif ($Code -ceq 'OSS_DNS') {
        $zh='OSS 域名无法解析到允许的 IPv4 地址，请核对域名和 DNS 记录。'
        $en='The OSS domain did not resolve to allowed IPv4 addresses. Check the name and DNS records.'
    } else {
        $zh='请核对本机 UTF-8 CSV 文件及补丁目录。默认表头为 KB,Arch,URL,URL2，区分系统时用 KB,Arch,URL,URL2,Build,Product。Arch 和 URL2 列可选。'
        $en='Check the local UTF-8 CSV file and package directory. Use KB,Arch,URL,URL2 or KB,Arch,URL,URL2,Build,Product for specific platforms. Arch and URL2 are optional.'
        if ($Reason -cmatch '\AOSS_ARCH_([0-9]{1,6})\z') {
            $zh="第 $($Matches[1]) 行架构无效。Arch 可留空或填写 x64/AMD64/x86_64、x86/i386/i686、arm64/aarch64。仅支持 x64 下载。"
            $en="Line $($Matches[1]) has an invalid architecture. Leave Arch blank or use x64/AMD64/x86_64, x86/i386/i686 or arm64/aarch64. Downloads support x64 only."
        } elseif ($Reason -cmatch '\AOSS_DUPLICATE_([0-9]{1,6})\z') {
            $zh="第 $($Matches[1]) 行的 KB、系统和架构重复。不同架构请用 Arch 列区分。同一补丁的备用地址请填在 URL2 列。"
            $en="Duplicate KB, platform and architecture on line $($Matches[1]). Use Arch to distinguish architectures. Put a backup URL for the same package in URL2."
        } elseif ($Reason -cmatch '\AOSS_ROW_([0-9]{1,6})\z') {
            $zh="第 $($Matches[1]) 行无效。请核对 KB、完整 HTTP(S) 地址（CAB、MSU 或 EXE）、系统版本和架构。URL2 可留空，或指向同一格式的另一地址。"
            $en="Line $($Matches[1]) is invalid. Check the KB, full HTTP(S) URLs for CAB, MSU or EXE files, target platform and architecture. Leave URL2 empty or specify a different URL for the same file type."
        }
    }
    [ordered]@{Stage='OSS';Code=$Code;Summary="OSS · $Code";Message=$zh;MessageEn=$en}
}

# Match only the alternatives and full payloads already approved by the local
# plan. A platform-specific entry always takes precedence over a general path.
# 只匹配本机补装计划中的候选更新和完整包。平台专用路径优先于通用路径。
function Set-NemesOssChoice($Step,$Map,[int]$Build,[string]$Product) {
    $row=$Step.Item
    $row.LocationSource='OSS'
    $mapped=$false
    foreach ($pkg in $Step.Options) {
        # Test-NemesX64 already confirmed the native architecture. Ignore every other architecture.
        # Test-NemesX64 已确认本机架构，其他架构的行不参与选包。
        $scopedKey="$($pkg.KB)/$Build/$Product"
        $entry=$Map["$scopedKey/x64"]
        if (!$entry) { $entry=$Map[$scopedKey] }
        if (!$entry) { $entry=$Map["$($pkg.KB)/x64"] }
        if (!$entry) { $entry=$Map[$pkg.KB] }
        if (!$entry) { continue }
        $mapped=$true
        $extension=if ($entry.Exe) { '.exe' } elseif ($entry.Cab) { '.cab' } else { '.msu' }
        if ($extension -ne [IO.Path]::GetExtension($pkg.Name)) { continue }
        $row.KB=$pkg.KB
        $row.PackageType=$extension.Substring(1).ToUpperInvariant()
        $row.PackageSize=$pkg.Size
        $row.ContentSHA1=[BitConverter]::ToString([Convert]::FromBase64String($pkg.Digest)).Replace('-','')
        $row.UpdateID=$pkg.UpdateID
        $row.ContentProtocol=$entry.Protocol
        $row.Metadata=$row.MetadataEn="OSS · $($row.PackageType) $([Math]::Ceiling($pkg.Size/1MB)) MiB"
        Add-Member -InputObject $row -NotePropertyName OSSUrlIndex -NotePropertyValue 0
        Add-Member -InputObject $row -NotePropertyName OSSAttempts -NotePropertyValue @()
        Add-Member -InputObject $row -NotePropertyName Build -NotePropertyValue $Build
        Add-Member -InputObject $row -NotePropertyName Product -NotePropertyValue $Product
        $step.Package=$pkg
        $step.Location=$entry
        return
    }
    $row.State=if ($mapped) { 'UNSUPPORTED' } else { 'NO_LOCATION' }
}

function Test-NemesOrigin([string]$Origin,$HostAddresses) {
    if ($Origin -cnotmatch '\Ahttps?://([a-z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?\z') { return $false }
    $name=$Matches[1]
    if ([int]$Matches[2] -gt 65535) { return $false }
    if (Test-NemesPrivateIp $name) { return ($null -eq $HostAddresses -or $null -eq $HostAddresses.$name) }
    if (!(Test-NemesDnsName $name) -or $null -eq $HostAddresses) { return $false }
    $address=$HostAddresses.$name
    return ($address -is [string] -and (Test-NemesPrivateIp $address))
}

function Test-NemesPackageUrl([string]$Url,[string[]]$AllowedOrigins,$HostAddresses,[switch]$Cab,[switch]$Exe) {
    if ($Cab -and $Exe) { return $false }
    if ($Url.Length -gt 2048 -or $Url -cnotmatch '\A(https?://[^/]+)((?:/[a-zA-Z0-9_.-]+)+)\z') { return $false }
    $origin=$Matches[1]; $path=$Matches[2]
    if (!(Test-NemesOrigin $origin $HostAddresses) -or ($null -ne $AllowedOrigins -and $origin -cnotin $AllowedOrigins)) { return $false }
    if ($path -cmatch '/\.{1,2}(?:/|\z)') { return $false }
    if ($Cab) { return $path -match '/[^/]+\.cab\z' }
    if ($Exe) { return $path -match '/[^/]+\.exe\z' }
    return $path -match '/[^/]+\.msu\z'
}

function Split-NemesKBs([string]$Csv) {
    foreach ($entry in $Csv.Split(',')) {
        $kb=$entry.Trim()
        if (!$kb) { continue }
        if ($kb -cnotmatch '\AKB[0-9]{7}\z') { throw 'Invalid KB in plan' }
        $kb
    }
}

function Get-NemesOrigin([string]$Address) {
    $value=$Address.Trim()
    if (!$value) { return '' }
    if ($value -cmatch '[^\x21-\x7e]') { throw 'WSUS address' }
    $value=$value.ToLowerInvariant()
    if ($value.EndsWith('/')) { $value=$value.Substring(0,$value.Length-1) }
    if ($value -cnotmatch '\Ahttps?://([a-z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?\z') { throw 'WSUS origin' }
    $name=$Matches[1]
    $port=[int]$Matches[2]
    if ($port -gt 65535 -or (!(Test-NemesPrivateIp $name) -and !(Test-NemesDnsName $name))) { throw 'WSUS origin' }
    if ($value.StartsWith('http://')) {
        if (!$port) { return "http://${name}:8530" }
    } elseif ($port -eq 443) { return "https://$name" }
    $value
}

function Resolve-NemesPrivateAddress([string]$Name) {
    # Reject the entire set if any IPv4 answer is public. Pin once for SOAP and MSU transfers.
    # 任一 IPv4 结果不属于私网就停止。整个会话固定使用同一内网地址。
    $query=[Net.Dns]::GetHostAddressesAsync($Name)
    if (!$query.Wait(15000)) { Stop-NemesQuery 'TIMEOUT' }
    $pin=''
    foreach ($ip in $query.Result) {
        if ($ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { continue }
        if (!(Test-NemesPrivateIp $ip.ToString())) { Stop-NemesQuery 'DNS_PRIVATE' }
        if (!$pin) { $pin=$ip.ToString() }
    }
    if (!$pin) { throw 'No private IPv4 address' }
    $pin
}

function Get-NemesContentUrl([string]$Origin,[string]$Url,[string]$PinnedIp,[switch]$AllowHttpContent,[ref]$Reason,[switch]$Cab,[switch]$Exe) {
    if ($Url.Length -gt 2048 -or $Url -cnotmatch '\A(https?://[a-zA-Z0-9.-]+(?::[1-9][0-9]{0,4})?)(/.*)\z') { return }
    $authority=$Matches[1].ToLowerInvariant()
    $path=$Matches[2]
    # A returned absolute URL uses standard URI ports. 8530 is a user-input default only.
    # 服务器返回的绝对地址按标准端口解析，8530 仅用于用户输入。
    if ($authority.StartsWith('https://')) { $authority=$authority -creplace ':443\z','' }
    elseif ($authority -cmatch '\Ahttp://[^:]+\z') { $authority+=':80' }
    $content=$authority+$path
    if (!(Test-NemesTransferUrl $content $PinnedIp -Cab:$Cab -Exe:$Exe)) { return }
    if ($authority -cne $Origin) {
        if (!$Origin.StartsWith('https://') -or $authority -cne ('http://'+([uri]$Origin).Host+':8530')) { return }
        if (!$AllowHttpContent) {
            if ($null -ne $Reason) { $Reason.Value='HTTP_CONTENT_DISABLED' }
            return
        }
    }
    $content
}

# Select only approved catalog rows. Dependencies precede the first requesting package.
# 只使用内置目录中的条目。先列前置包，每个请求的 KB 仅处理一次。
function Add-NemesDownloadStep($Context,[string]$Target,[int]$Depth,[switch]$Recommended) {
    if ($Context.Steps.Contains($Target)) {
        # An older OS prerequisite may require the same SSU that a newer update only recommends.
        if (!$Recommended) { $Context.Steps[$Target].Item.Recommended=$false }
        return
    }
    $base=$Context.Catalog[$Target]
    $dependencies=$base.Prerequisites
    $requiredSSU=$false
    if ($Target -in 'KB5143581','KB5134786' -and $Context.Data.Build -eq 14393 -and
        ($null -eq $Context.StackRevision -or $Context.StackRevision -lt (Get-Nemes14393StackMinimum $Context.Data.ProductType))) {
        # A missing or unreadable active SSU cannot satisfy the hard minimum.
        # 未达到或无法确认最低版本时，将推荐 SSU 列入硬性前置检查。
        $requiredSSU=$true
        $dependencies=@($base.Recommended)+$dependencies
    }
    if ($Target -eq 'KB5062560' -and $Context.Data.Build -eq 14393 -and
        ($null -eq $Context.StackRevision -or $Context.StackRevision -lt 8232)) {
        # The July LCU needs KB5062799 or later. Use the newer SSU in the catalog.
        $dependencies=@('KB5134638')
    }
    $actual=$Target
    $state=$Context.Inventory[$Target]
    if (!$state) { $state='REVIEW' }
    if ($state -eq 'ABSENT' -and !$base) { $state='UNSUPPORTED' }
    if (($Depth -gt 0 -and $state -eq 'ABSENT') -or
        ($Context.Data.Build -in 14393,17763,20348 -and $state -in 'INSTALLED','SUPERSEDED')) {
        # A KB registration cannot override a missing or conflicting version.
        if ($null -ne $base.MinimumUBR) {
            if ($null -eq $Context.UBR) { $state='REVIEW' }
            elseif ($Context.UBR -ge $base.MinimumUBR) { $state='INSTALLED' }
            elseif ($state -ne 'ABSENT') { $state='REVIEW' }
        }
        if ($null -ne $base.MinimumSSU) {
            if ($null -eq $Context.StackRevision) { $state='REVIEW' }
            elseif ($Context.StackRevision -ge $base.MinimumSSU) { $state='INSTALLED' }
            elseif ($state -ne 'ABSENT') { $state='REVIEW' }
        }
        # Newer LCUs can cover the July rollup. If the OS meets the floor
        # but the installed SSU does not, do not offer the older LCU again.
        if ($state -eq 'INSTALLED' -and $Target -in 'KB5062557','KB5062572') {
            $required=Get-NemesStackMinimum $Context.Data.Build $Context.Data.ProductType
            if (!$required -or $null -eq $Context.StackRevision -or $Context.StackRevision -lt $required) { $state='REVIEW' }
        }
    }
    if ($state -eq 'SUPERSEDED') { $state='REVIEW' }
    $options=@()
    if ($state -eq 'ABSENT') {
        $options=@($base)
        if ($Context.Newer.ContainsKey($Target)) { $options=$Context.Newer[$Target]+$options }
        foreach ($candidate in $options) {
            if ($Context.Inventory[$candidate.KB] -ne 'ABSENT') {
                $actual=$candidate.KB
                $state=$Context.Inventory[$actual]
                break
            }
        }
    }
    if ($state -eq 'ABSENT') {
        $state='PLANNED'
        if ($Depth -ge 8 -or $Context.Active.ContainsKey($Target)) { $state='BLOCKED' }
        else {
            $Context.Active[$Target]=$true
            # Queue recommended updates first. Only explicit prerequisites can block a dependent package.
            # 先列出建议安装的更新，仅硬性前置条件影响后续包是否可下载。
            if ($base.PSObject.Properties['Recommended']) {
                foreach ($kb in $base.Recommended) {
                    if ($kb -in $dependencies) { continue }
                    Add-NemesDownloadStep -Context $Context -Target $kb -Depth ($Depth+1) -Recommended
                }
            }
            foreach ($kb in $dependencies) {
                Add-NemesDownloadStep -Context $Context -Target $kb -Depth ($Depth+1)
                if ($Context.Steps[$kb].Item.State -notin 'INSTALLED','PLANNED') { $state='BLOCKED' }
            }
            $Context.Active.Remove($Target)
        }
        if ($state -eq 'PLANNED') {
            # Also ask for the exact WSUS payload of each applicable KB. The
            # Microsoft Update Catalog and WSUS can publish different identities.
            $options=@(foreach ($candidate in $options) {
                $pin=$candidate.WsusPayload
                if (!$pin -or $pin.Digest -cne $candidate.Digest) { $candidate }
                if ($pin) {
                    $copy=$pin.PSObject.Copy()
                    Add-Member -InputObject $copy -NotePropertyName KB -NotePropertyValue $candidate.KB
                    Add-Member -InputObject $copy -NotePropertyName CatalogID -NotePropertyValue $candidate.UpdateID
                    $copy
                }
            })
            foreach ($candidate in $options) { $null=$Context.Needs.Add($candidate.Digest) }
        }
    }
    $row=[pscustomobject][ordered]@{
        KB=$actual; ForKB=$Target; Prerequisite=($Depth -gt 0); Recommended=[bool]$Recommended; State=$state; File=''; SHA256=''
        DependsOn=[string[]]@(if ($state -ne 'INSTALLED') {
            if ($requiredSSU) { $base.Prerequisites; 'KB5134638' } elseif ($dependencies) { $dependencies }
        })
        LocationSource=''; ContentSHA1=''; ContentProtocol=''; PackageType=''; PackageSize=$null
        MsuOffered=$false; CabOffered=$false; ExeOffered=$false; MsuCatalogUrl=''; CabMissing=$false; CabServerMessage=''
        TransferDiagnostic=$null; CabTransferDiagnostic=$null
        SyncState=''; MetadataFallback=@()
        UpdateID=''; RevisionNumber=$null; MetadataState=''; SupersedingKBs=@(); Metadata=''; MetadataEn=''
    }
    $Context.Steps[$Target]=@{Item=$row; Options=$options}
}

# A cached package is still a file, not an installed update. Check its whole
# prerequisite chain before staging a dependent or showing an install command.
function Test-NemesPrerequisiteFiles($Steps,$Item,[int]$Depth=0) {
    if ($Depth -ge 8) { return $false }
    foreach ($kb in $Item.DependsOn) {
        $required=$Steps[$kb].Item
        if ($required.State -eq 'INSTALLED') { continue }
        if ($required.State -notin 'VERIFIED','CACHED' -or
            !(Test-NemesPrerequisiteFiles $Steps $required ($Depth+1))) { return $false }
    }
    $true
}

function Get-NemesDownloadPlan($Data,$Missing,$Covered,$Unverified) {
    $product=if ($Data.ProductType -eq 1) { 'Client' } else { 'Server' }
    $ctx=@{Data=$Data; Catalog=@{}; Newer=@{}; Inventory=@{}; Steps=[ordered]@{}; Active=@{}
           Needs=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)}
    foreach ($kb in $Missing) { $ctx.Inventory[$kb]='REVIEW' }
    foreach ($pkg in $NemesCatalog) {
        if ($pkg.Build -ne $Data.Build -or $pkg.Product -cne $product) { continue }
        $ctx.Catalog[$pkg.KB]=$pkg
        $ctx.Inventory[$pkg.KB]='REVIEW'
        if ($pkg.Supersedes) { $ctx.Newer[$pkg.Supersedes]+=@($pkg) }
    }
    # HTTP.sys-only work can be superseded by an earlier applicable
    # Windows fix installed after this scan. Hold it for a fresh scan.
    $http=$Data.Decision.Plan.HttpSysOnly
    $alternatives=if ($http.Target) { @($http.Original)+@($http.HotpatchKBs) }
    foreach ($kb in $alternatives) { if ($kb) { $ctx.Inventory[$kb]='REVIEW' } }
    $keys=[string[]]$ctx.Inventory.Keys
    $stack=$null
    $stackRef=if (($Data.Build -eq 17763 -and ('KB5143582' -in $Missing -or 'KB5062557' -in $Missing -or 'KB5005112' -in $Missing)) -or
        ($Data.Build -eq 20348 -and ('KB5143584' -in $Missing -or 'KB5062572' -in $Missing))) { [ref]$stack }
    $states=Get-PackageStates $keys $stackRef $Data.Build
    if ($states -isnot [Collections.IDictionary]) { throw 'Inventory unavailable' }
    foreach ($kb in $keys) {
        if ($states[$kb] -cin 'INSTALLED','PENDING','REVIEW','ABSENT','SUPERSEDED') { $ctx.Inventory[$kb]=$states[$kb] }
    }
    if ($http.Target -and $ctx.Inventory[$http.Target] -eq 'ABSENT') {
        foreach ($kb in $alternatives) {
            if ($kb -and $ctx.Inventory[$kb] -ne 'ABSENT') { $ctx.Inventory[$http.Target]='REVIEW' }
        }
    }
    foreach ($kb in $Covered) {
        if ($ctx.Inventory[$kb] -eq 'ABSENT') { $ctx.Inventory[$kb]='INSTALLED' }
    }
    foreach ($kb in $Unverified) { $ctx.Inventory[$kb]='REVIEW' }
    if ($Data.Build -eq 14393 -and ('KB5143581' -in $Missing -or 'KB5134786' -in $Missing -or 'KB5062560' -in $Missing -or 'KB5134638' -in $Missing)) {
        # Refresh once for all dependent packages.
        try { $stack=Get-NemesSSU 14393 } catch { $stack=$null }
    }
    $ctx.StackRevision=Get-NemesRevision $stack -Stack
    $ctx.UBR=Get-NemesRevision $Data.UBR
    foreach ($kb in $Missing) { Add-NemesDownloadStep -Context $ctx -Target $kb -Depth 0 }
    $ctx
}

function Get-NemesTransportWarnings($Downloads,[switch]$English,[switch]$HttpBackup) {
    if ($Downloads.Source -eq 'OSS') {
        if ($HttpBackup -or $Downloads.Items.ContentProtocol -contains 'http' -or $Downloads.Items.OSSAttempts.Origin -like 'http://*') {
            if ($English) { 'Warning! HTTP exposes OSS request paths, query parameters and files to interception or tampering. Package verification remains mandatory.' }
            else { '警告！HTTP 明文传输 OSS 请求路径、查询参数和文件，可能被截取或篡改。程序仍会核验补丁。' }
        }
        return
    }
    if ($Downloads.AllowWsusRegistration) {
        if ($English) { 'WSUS registration allowed for this run. The server may retain the local DNS name, OS, update agent, device model and BIOS details.' }
        else { '本次允许按需注册。WSUS 可能保留本机 DNS 名、操作系统、更新代理、设备型号和 BIOS 信息。' }
    }
    if ($Downloads.Server -clike 'http://*') {
        if ($English) { 'Warning! Plain HTTP exposes the host name, client ID, session and files to interception and tampering.' }
        else { '警告！HTTP 明文传输主机名、客户端标识、会话和文件，可能被截取或篡改。' }
    }
    if ($Downloads.SkipCertificateCheck) {
        if ($English) { 'Warning! WSUS certificate validation was disabled for this run. Server identity is unverified.' }
        else { '警告！本次运行跳过 WSUS 证书验证，无法核实服务器身份，可能遭遇冒充。' }
    }
    if ($Downloads.AllowHttpContent) {
        if ($English) { 'Warning! Package files on HTTP port 8530 of the same host are allowed. Cleartext can be altered. Queries still use HTTPS.' }
        else { '警告！允许同主机 HTTP 8530 端口的补丁文件，明文可能被篡改。查询仍使用 HTTPS。' }
    }
}

# Transfer only a digest-bound URL advertised by this WSUS. A missing URL does
# not imply either a missing KB or a specific layout of the WSUS content tree.
# 只访问本次 WSUS 返回的文件地址，不推测内容库路径。
function Get-NemesPackageChoice($Options,$Metadata,$Locations) {
    foreach ($candidate in $Options) {
        $info=if ($Metadata) { $Metadata[$candidate.Digest] }
        if ($info.Live -and $Locations.Contains($info.Live.Digest)) { return @{Pkg=$info.Live;Meta=$info} }
        if ($Locations.Contains($candidate.Digest)) { return @{Pkg=$candidate;Meta=$info} }
    }
}

function Set-NemesTransferResult($Row,$Pkg,$Download) {
    if ($download.ServerMessage) { Add-Member -InputObject $row -NotePropertyName ServerMessage -NotePropertyValue $download.ServerMessage }
    $name=$pkg.SHA256.ToUpperInvariant()+'.'+$row.PackageType.ToLowerInvariant()
    if ($download.State -cin 'VERIFIED','CACHED' -and $download.File -ceq $name -and $download.SHA256 -ieq $pkg.SHA256) {
        $row.State=$download.State
        $row.File=$download.File
        $row.SHA256=$download.SHA256
    } elseif ($download.State -cin 'HASH_ERROR','SIGNATURE_ERROR','MISSING','ACCESS_DENIED','CANCELLED') {
        $row.State=$download.State
    } else { $row.State='FAILED' }
    if ($row.State -cnotin 'VERIFIED','CACHED') {
        $row.TransferDiagnostic=$download.TransferDiagnostic
        if (!$row.TransferDiagnostic) {
            $row.TransferDiagnostic=Get-NemesTransferDiagnostic Verify $null $row.State $pkg.Size $null
        }
    }
}

# Fail over between explicitly configured copies only. Truncation is a transport
# failure even though the generic transfer result also flags the short size.
# 只允许切换到清单指定的副本。仅明确的读取中断可作为短包重试，不能绕过完整性检查。
function Test-NemesOssFallback([string]$State,$Detail) {
    if ($State -cnotin 'FAILED','MISSING','ACCESS_DENIED') { return $false }
    if ($Detail.Stage -ceq 'OSS' -and $Detail.Code -ceq 'OSS_DNS') { return $true }
    if ($Detail.Stage -ceq 'Receive' -and $Detail.Code -ceq 'EARLY_EOF') { return $true }
    if (!$Detail) { return ($State -cin 'MISSING','ACCESS_DENIED') }
    if ($Detail.Stage -cnotin 'Request','Response','Receive') { return $false }
    return ($Detail.Code -cmatch '\A(?:HTTP_(?:[3-5][0-9]{2}|CHUNK|FRAMING|ENCODING)|TIMEOUT|SOCKET)\z')
}

function Save-NemesOssPackage($Step,$Pins,[string]$Directory) {
    $row=$Step.Item
    $pkg=$Step.Package
    foreach ($entry in $Step.Location,$Step.Location.Backup) {
        if (!$entry) { break }
        $row.OSSUrlIndex++
        $row.ContentProtocol=$entry.Protocol
        $name=$entry.Name
        # Resolve a selected name once per run. Do not contact an unused backup.
        if (!$Pins.ContainsKey($name)) {
            $pin=@{Address='';Error=''}
            if (!(Test-NemesOssIp $name)) {
                try { $pin.Address=Resolve-NemesOssAddress $name }
                catch { $pin.Error=if ($_.Exception.Message -ceq 'OSS_ADDRESS') { 'OSS_ADDRESS' } else { 'OSS_DNS' } }
            }
            $Pins[$name]=$pin
        }
        $pin=$Pins[$name]
        if ($pin.Error) {
            $detail=Get-NemesOssDiagnostic $pin.Error
            $download=@{State='FAILED'}
        } else {
            Write-Host "下载并校验 / Downloading and verifying    $($row.KB) · URL$($row.OSSUrlIndex) $($entry.Endpoint)"
            try {
                $download=Invoke-NemesTransfer $Directory $entry.Url $pkg.SHA256 $pkg.Size $pin.Address $row.ContentSHA1 -Cab:$entry.Cab -Exe:$entry.Exe -Oss
            } catch {
                $download=@{State='FAILED';TransferDiagnostic=(Get-NemesTransferDiagnostic Request $_.Exception FAILED $row.PackageSize $null)}
            }
            if ($download.ServerMessage -and $download.ServerMessage -cnotmatch '\AHTTP/1\.[01] [1-5][0-9]{2}\z') { $download.ServerMessage='' }
            $detail=$download.TransferDiagnostic
            if ($download.State -ceq 'HASH_ERROR' -and $detail.Truncated -and
                $detail.Stage -ceq 'Receive' -and $detail.Code -ceq 'SIZE_MISMATCH') {
                $download.State='FAILED'
                $detail.Code='EARLY_EOF'
            }
        }
        $retry=$row.OSSUrlIndex -eq 1 -and $Step.Location.Backup -and (Test-NemesOssFallback $download.State $detail)
        if (!$retry) {
            if ($pin.Error) {
                $row.State='FAILED'
                Add-Member -InputObject $row -NotePropertyName Diagnostic -NotePropertyValue $detail
            } else {
                Set-NemesTransferResult $row $pkg $download
                $detail=$row.TransferDiagnostic
            }
        }
        $state=if ($retry) { $download.State } else { $row.State }
        # Never persist signed paths, query strings, raw exceptions or response bodies.
        $row.Metadata+=" · URL$($row.OSSUrlIndex) $($entry.Endpoint)"
        if ($detail.Code) { $row.Metadata+=" · $($detail.Code)" }
        if ($null -ne $detail.NativeCode) { $row.Metadata+=" ($($detail.NativeCode))" }
        $row.MetadataEn=$row.Metadata
        $row.OSSAttempts+=[pscustomobject][ordered]@{
            Slot=$row.OSSUrlIndex; Origin=$entry.Endpoint; State=$state
            Stage=$detail.Stage; Code=$detail.Code; NativeCode=$detail.NativeCode
        }
        if (!$retry) { break }
        Write-Host "$($row.KB) · URL1 $state $($detail.Code) · 正在尝试 URL2 / Trying URL2"
    }
}

function Save-NemesOssPackages($Context,$Result,[string]$OssCsv,[string]$Directory) {
    $Result.State='READY'
    if ($Context.Needs.Count) {
        try {
            $map=Read-NemesOssMap $OssCsv
            $product=if ($Context.Data.ProductType -eq 1) { 'Client' } else { 'Server' }
        } catch {
            $Result.State='CONFIG_ERROR'
            $Result.Diagnostic=Get-NemesOssDiagnostic OSS_CONFIG $_.Exception.Message
            foreach ($row in $Result.Items) {
                if ($row.State -eq 'PLANNED') { $row.State='NO_LOCATION' }
            }
            return
        }
    }
    $pins=@{}
    $httpBackup=$false
    # Display a redacted plan before any DNS lookup or download.
    foreach ($step in $Context.Steps.Values) {
        $row=$step.Item
        if ($row.State -ne 'PLANNED') { continue }
        Set-NemesOssChoice $step $map $Context.Data.Build $product
        if ($row.State -ne 'PLANNED') { continue }
        $sources="URL1 $($step.Location.Endpoint)"
        if ($step.Location.Backup) { $sources+=" · URL2 $($step.Location.Backup.Endpoint)" }
        Write-Host "下载预览 / Download preview    $($row.KB) · $($row.MetadataEn) · $sources"
        if ($step.Location.Backup.Protocol -eq 'http') { $httpBackup=$true }
    }
    foreach ($warning in (Get-NemesTransportWarnings $Result -HttpBackup:$httpBackup)) { Write-Warning $warning }
    foreach ($warning in (Get-NemesTransportWarnings $Result -HttpBackup:$httpBackup -English)) { Write-Warning $warning }
    foreach ($step in $Context.Steps.Values) {
        $row=$step.Item
        if ($row.State -ne 'PLANNED') { continue }
        if ($Result.Items.State -contains 'CANCELLED') { $row.State='CANCELLED'; continue }
        if (!(Test-NemesPrerequisiteFiles $Context.Steps $row)) { $row.State='BLOCKED'; continue }
        Save-NemesOssPackage $step $pins $Directory
        if ($row.State -in 'VERIFIED','CACHED') { $Result.Directory=$Directory }
    }
    if (@($Result.Items | Where-Object { $_.State -notin 'VERIFIED','CACHED','INSTALLED' }).Count) { $Result.State='INCOMPLETE' }
}

function Save-NemesPlannedPackage($Step,$Locations,[string]$Origin,[string]$PinnedIp,[string]$Directory,
    [switch]$SkipCertificateCheck,[switch]$AllowHttpContent,$Trace,$Post,[switch]$QueryOnly) {
    $row=$Step.Item
    $cabs=@($Step.Options | Where-Object { $_.Name -match '\.cab\z' })
    $msus=@($Step.Options | Where-Object { $_.Name -match '\.msu\z' })
    $exes=@($Step.Options | Where-Object { $_.Name -match '\.exe\z' })
    $exe=Get-NemesPackageChoice $exes $Trace.Metadata $Locations
    $row.ExeOffered=[bool]$exe
    $cab=Get-NemesPackageChoice $cabs $Trace.Metadata $Locations
    $msu=Get-NemesPackageChoice $msus $Trace.Metadata $Locations
    $row.MsuOffered=[bool]$msu
    $row.CabOffered=[bool]$cab
    $choice=if ($cab) { $cab } elseif ($msu) { $msu } elseif ($exe) { $exe }
    else {
        $fallback=$Step.Options[-1]
        foreach ($candidate in $Step.Options) {
            if ($Trace.Metadata -and $Trace.Metadata[$candidate.Digest].RevisionNumber) { $fallback=$candidate }
        }
        @{Pkg=$fallback; Meta=if ($Trace.Metadata) { $Trace.Metadata[$fallback.Digest] }}
    }

    # MISSING is emitted only for HTTP 404/410. Invalid sources, trust,
    # transport, size, digest and signature failures never try another file.
    # 仅当 CAB 文件明确返回 404/410 时改查 MSU。其余错误不重试其他包。
    foreach ($attempt in 0,1) {
        $pkg=$choice.Pkg
        $meta=$choice.Meta
        $isCab=$pkg.Name -match '\.cab\z'
        $isExe=$pkg.Name -match '\.exe\z'
        $row.KB=$pkg.KB
        $row.UpdateID=if ($meta.UpdateID) { $meta.UpdateID } else { $pkg.UpdateID }
        $row.RevisionNumber=$meta.RevisionNumber
        # Always from the embedded catalog. Never visit it automatically.
        $catalogId=if ($pkg.CatalogID) { $pkg.CatalogID } else { $pkg.UpdateID }
        if (!$isExe) { $row.MsuCatalogUrl='https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid='+$catalogId }
        if ($meta) {
            $row.MetadataState=$meta.State
            $row.SyncState=$meta.SyncState
            $row.MetadataFallback=@($meta.MetadataFallback)
        }
        $row.PackageType=if ($isExe) { 'EXE' } elseif ($isCab) { 'CAB' } else { 'MSU' }
        if (!$Locations.Contains($pkg.Digest)) { $row.State='NO_LOCATION'; break }
        $row.PackageSize=$pkg.Size
        $row.LocationSource=if ($meta.SourceDigest -ceq $pkg.Digest) { $meta.Source } else { 'GET_FILE_LOCATIONS' }
        $row.ContentProtocol=''
        $sha1=[BitConverter]::ToString([Convert]::FromBase64String($pkg.Digest)).Replace('-','')
        if ($sha1.Length -ne 40 -or $pkg.SHA256 -cnotmatch '\A[0-9a-fA-F]{64}\z') { $row.State='UNSUPPORTED'; break }
        $row.ContentSHA1=$sha1
        $reason='SOURCE_REJECTED'
        $url=Get-NemesContentUrl -Origin $Origin -Url $Locations[$pkg.Digest] -PinnedIp $PinnedIp -AllowHttpContent:$AllowHttpContent -Reason ([ref]$reason) -Cab:$isCab -Exe:$isExe
        if (!$url) { $row.State=$reason; break }
        $row.ContentProtocol=([uri]$url).Scheme
        if ($QueryOnly) { $row.State='QUERY_ONLY'; break }
        $download=Invoke-NemesTransfer $Directory $url $pkg.SHA256 $pkg.Size $PinnedIp $sha1 -SkipCertificateCheck:($SkipCertificateCheck -and $url.StartsWith('https://')) -Cab:$isCab -Exe:$isExe
        if (!$attempt -and $isCab -and $download.State -ceq 'MISSING') {
            $row.CabMissing=$true
            $row.CabTransferDiagnostic=$download.TransferDiagnostic
            if ($download.ServerMessage) { $row.CabServerMessage=$download.ServerMessage }
            # Query just this target, once, with its latest session cookie. A
            # prior full sync already considered the MSUs and must not be repeated.
            # 沿用当前会话，仅补查这一项。已查询过 MSU 的目标不重复同步。
            if (!$msu -and $Trace.Metadata -and ($msus | Where-Object { !$Trace.Metadata[$_.Digest].Queried })) {
                $Trace.RequeryActive=$true
                $ticket=$Trace.CookieXml
                Invoke-NemesPackageLookup $Post $Trace ([ref]$ticket) $Trace.Config $Locations @(@{Options=$msus})
                $Trace.CookieXml=$ticket
                $Trace.RequeryActive=$false
                $msu=Get-NemesPackageChoice $msus $Trace.Metadata $Locations
            }
            if ($msu) {
                $row.MsuOffered=$true
                $choice=$msu
                continue
            }
        }
        Set-NemesTransferResult $row $pkg $download
        break
    }
    if ($meta) {
        $hints=foreach ($item in $Step.Options) { $Trace.Metadata[$item.Digest].SupersedingKBs }
        $row.SupersedingKBs=@($hints | Sort-Object -Unique)
        Get-NemesMetadataText $row $meta.State
    }
}

# Inspect every local file. Only the embedded catalog and a fresh local plan
# can authorize a copy to Packages. No network fallback, no installer.
function Get-NemesLocalFiles([string]$Path) {
    $path=Resolve-LocalPath $Path
    $files=[Collections.Generic.List[string]]::new()
    if ([IO.Directory]::Exists($path)) {
        $entries=0
        $exeSizes=@($NemesCatalog | Where-Object { [IO.Path]::GetExtension($_.Name) -eq '.exe' } | ForEach-Object { $_.Size })
        foreach ($file in [IO.Directory]::EnumerateFileSystemEntries($path)) {
            if ((++$entries) -gt 4096) { throw '目录超过 4096 项 / Directory exceeds 4096 entries' }
            $extension=[IO.Path]::GetExtension($file)
            if ($extension -in '.msu','.cab','.exe') {
                # A folder may also contain the scanner and other unrelated applications.
                if ($extension -eq '.exe') {
                    $candidate=[IO.FileInfo]::new($file)
                    if (!$candidate.Exists -or ($candidate.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                        $candidate.Length -notin $exeSizes) { continue }
                }
                $files.Add($file)
                if ($files.Count -gt 128) { throw '每批最多 128 个包 / Limit each batch to 128 packages' }
            }
        }
    } elseif ([IO.Path]::GetExtension($path) -in '.msu','.cab','.exe') { $files.Add($path) }
    if (!$files.Count) { throw '请选择本地 CAB、MSU、EXE 或含有补丁包的目录 / Select a local CAB, MSU, EXE or directory containing packages' }
    $files.Sort([StringComparer]::Ordinal)
    $files
}

function Find-NemesLocalPin($Data,[long]$Length,[string]$Extension) {
    # Size and type narrow candidates only. Never guess among different pins.
    $selected=$null
    $product=if ($Data.ProductType -eq 1) { 'Client' } else { 'Server' }
    foreach ($entry in $NemesCatalog) {
        $pin=if ($Extension -eq '.cab') { $entry.WsusPayload } else { $entry }
        if (!$pin -or $pin.Size -ne $Length -or [IO.Path]::GetExtension($pin.Name) -ne $Extension) { continue }
        if ($selected -and ($selected.Pin.SHA256 -ne $pin.SHA256 -or $selected.Pin.Digest -cne $pin.Digest -or $selected.Key -ne $entry.KB)) { return $null }
        $matchesHost=($Data.Build -eq $entry.Build -and $product -ceq $entry.Product)
        if (!$selected -or $matchesHost) {
            $selected=@{Key=$entry.KB;Pin=$pin;MatchesHost=$matchesHost;Build=$entry.Build;Product=$entry.Product}
        }
    }
    $selected
}

function Get-NemesLocalPackages($Data,[string]$Path,[string]$Parent) {
    $ErrorActionPreference='Stop'
    $result=[ordered]@{State='INCOMPLETE';Source='Local';Mode='MANUAL';Target='Local';Server='';Directory='';Items=@();LocalChecks=@()}
    $ctx=@{Steps=[ordered]@{}}
    $plan=$Data.Decision.Plan
    $missing=@(Split-NemesKBs $plan.MissingKBs)
    if ($missing.Count -and $Data.Elevated -and $Data.ProductType -in 1,2,3 -and (Test-NemesX64)) {
        try {
            $ctx=Get-NemesDownloadPlan -Data $Data -Missing $missing -Covered @(Split-NemesKBs $plan.CoveredKBs) -Unverified @(Split-NemesKBs $plan.UnverifiedKBs)
            $result.Items=@(foreach ($step in $ctx.Steps.Values) { $step.Item })
        } catch { $ctx=@{Steps=[ordered]@{}} }
    }
    try {
        $files=@(Get-NemesLocalFiles $Path)
        $directory=Resolve-LocalPath ([IO.Path]::Combine($Parent,'Packages')) -AllowMissing
    } catch {
        $result.LocalChecks=@([pscustomobject]@{Name='CAB / MSU / EXE';State='FAILED'})
        return $result
    }
    $queue=foreach ($file in $files) {
        $extension=[IO.Path]::GetExtension($file).ToLowerInvariant()
        $check=[pscustomobject]@{Name=([IO.Path]::GetFileName($file) -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]','?');State='FAILED';Scope='CHECK_ONLY'
            KB='';PackageType=$extension.Substring(1).ToUpperInvariant();PackageSize=0;SHA256='';TransferDiagnostic=$null}
        $result.LocalChecks+=$check
        try {
            $safe=Resolve-LocalPath $file
            $info=[IO.FileInfo]::new($safe)
            if (!$info.Exists -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
            $match=Find-NemesLocalPin $Data $info.Length $extension
            if (!$match) { $check.State='UNSUPPORTED'; continue }
            $index=0
            $rank=0
            $step=$null
            foreach ($group in $ctx.Steps.Values) {
                $rank=0
                $previous=$null
                foreach ($candidate in $group.Options) {
                    if ($previous -and $previous -ne $candidate.KB) { $rank++ }
                    $previous=$candidate.KB
                    if ($candidate.SHA256 -eq $match.Pin.SHA256) { $step=$group; break }
                }
                if ($step) { break }
                $index++
            }
            [pscustomobject]@{Index=$index;Rank=$rank;NonCab=($extension -ne '.cab');Step=$step;Check=$check;Match=$match;Path=$safe}
        } catch { $check.State='FAILED' }
    }
    foreach ($entry in $queue | Sort-Object Index,Rank,NonCab,Path) {
        $check=$entry.Check
        $pin=$entry.Match.Pin
        $step=$entry.Step
        $row=$step.Item
        $stream=$null
        try {
            $applicable=$step -and $row.State -eq 'PLANNED'
            if (!$entry.Match.MatchesHost) {
                if ($Data.Build -and $Data.ProductType -in 1,2,3) { $check.Scope='OTHER_SYSTEM' }
                $applicable=$false
            } elseif (@(Split-NemesKBs $plan.CoveredKBs) -contains $entry.Match.Key) {
                $check.Scope='COVERED'
            } elseif (@(Split-NemesKBs $plan.UnverifiedKBs) -contains $entry.Match.Key -or
                (!$Data.Elevated -and $missing -contains $entry.Match.Key)) {
                $check.Scope='REVIEW'
            }
            if ($applicable -and !(Test-NemesPrerequisiteFiles $ctx.Steps $row)) {
                $check.Scope='BLOCKED'
                $applicable=$false
            }
            $identity=[BitConverter]::ToString([Convert]::FromBase64String($pin.Digest)).Replace('-','')
            $safe=Resolve-LocalPath $entry.Path
            $stream=[IO.File]::Open($safe,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            $cab=$check.PackageType -ceq 'CAB'
            $exe=$check.PackageType -ceq 'EXE'
            Assert-NemesPackageStream $stream $safe $pin.SHA256 $pin.Size $identity @{} -Cab:$cab -Exe:$exe
            $check.KB=$entry.Match.Key
            $check.PackageSize=$pin.Size
            $check.SHA256=$pin.SHA256
            $check.State='VERIFIED'
            if ($applicable) {
                $copy=Invoke-NemesTransfer $directory '' $pin.SHA256 $pin.Size '' $identity -Cab:$cab -Exe:$exe -LocalStream $stream
                $row.PackageType=$check.PackageType
                Set-NemesTransferResult $row $pin $copy
                $check.State=$row.State
                $check.TransferDiagnostic=$row.TransferDiagnostic
                if ($row.State -in 'VERIFIED','CACHED') {
                    $row.KB=$check.KB
                    $row.PackageSize=$pin.Size
                    $row.LocationSource='Local'
                    $row.ContentSHA1=$identity
                    $row.UpdateID=$pin.UpdateID
                    $check.Scope='IMPORTED'
                    $result.Directory=$directory
                }
            }
        } catch {
            $reason=$_.Exception.Message
            $check.State=if ($reason -cin 'HASH_ERROR','SIGNATURE_ERROR') { $reason } else { 'FAILED' }
        } finally { if ($stream) { $stream.Dispose() } }
    }
    foreach ($step in $ctx.Steps.Values) {
        if ($step.Item.State -ne 'PLANNED') { continue }
        $step.Item.State=if (Test-NemesPrerequisiteFiles $ctx.Steps $step.Item) { 'MISSING' } else { 'BLOCKED' }
    }
    $incomplete=@(($result.LocalChecks+$result.Items) | Where-Object { $_.State -notin 'VERIFIED','CACHED','INSTALLED' })
    if (!$incomplete.Count) { $result.State='READY' }
    $result
}

function Get-NemesDownloads($Data,[string]$Address,[string]$Parent,[switch]$SkipCertificateCheck,[switch]$AllowHttpContent,
    [switch]$QueryOnly,[switch]$AllowCab,[switch]$AllowRegistration,[string]$OssCsv) {
    $ErrorActionPreference='Stop'
    $result=[ordered]@{State='CONFIG_ERROR'; Server=''; Directory=''; Items=@()}
    if ($OssCsv) {
        $result.Source='OSS'
        if ($Address -or $SkipCertificateCheck -or $AllowHttpContent -or $QueryOnly -or $AllowCab -or $AllowRegistration) {
            $result.Diagnostic=Get-NemesOssDiagnostic OSS_CONFIG
            return $result
        }
        $origin='OSS'
    } else {
        try { $origin=Get-NemesOrigin $Address } catch { return $result }
        if (!$origin) {
            if (!$SkipCertificateCheck -and !$AllowHttpContent -and !$QueryOnly -and !$AllowCab -and !$AllowRegistration) { $result.State='OFFLINE' }
            return $result
        }
        if ($origin.StartsWith('http://') -and ($SkipCertificateCheck -or $AllowHttpContent)) { return $result }
    }
    $result.Server=$origin
    $result.QueryOnly=[bool]$QueryOnly
    $result.AllowWsusCab=!$OssCsv
    $result.AllowWsusRegistration=[bool]$AllowRegistration
    $result.RegistrationAttempted=$false
    $result.Registered=$false
    $result.SkipCertificateCheck=[bool]$SkipCertificateCheck
    $result.AllowHttpContent=[bool]$AllowHttpContent
    $result.State='REVIEW'
    try {
        $plan=$Data.Decision.Plan
        $missing=@(Split-NemesKBs $plan.MissingKBs)
        if (!$missing.Count) {
            if ($plan.MissingCount -eq 0) { $result.State='NOT_NEEDED' }
            return $result
        }
        if (!$Data.Elevated -or !(Test-NemesX64) -or $Data.ProductType -notin 1,2,3) { return $result }
        $result.State='CONFIG_ERROR'
        if (![IO.Path]::IsPathRooted($Parent)) { return $result }
        # The report destination can be elsewhere. Check the package drive independently before DNS.
        # 报告可另存，查询 WSUS 之前须独立核对补丁目录所在的固定磁盘。
        $directory=[IO.Path]::Combine($Parent,'Packages')
        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            $directory=Resolve-LocalPath $directory -AllowMissing
        }
        $result.State='REVIEW'
        $covered=@(Split-NemesKBs $plan.CoveredKBs)
        $unverified=@(Split-NemesKBs $plan.UnverifiedKBs)
        $ctx=Get-NemesDownloadPlan -Data $Data -Missing $missing -Covered $covered -Unverified $unverified
        $result.Items=@(foreach ($step in $ctx.Steps.Values) { $step.Item })
        $required=@(foreach ($row in $result.Items) {
            if ($row.Prerequisite -and $row.State -ne 'INSTALLED') {
                if ($row.Recommended) { "$($row.KB)（推荐 SSU） / $($row.KB) (recommended SSU)" }
                else { $row.KB }
            }
        })
        Write-Host "需补装 / Missing KBs  $($missing -join ', ')"
        $guidance=if ($Data.Decision.IIS.InstallReadiness) { $Data.Decision.IIS }
            elseif ($Data.Decision.HttpSys.InstallReadiness) { $Data.Decision.HttpSys }
            elseif ($Data.Decision.Framework.InstallReadiness) { $Data.Decision.Framework }
        if ($guidance) {
            Write-Host "$(Get-NemesPrerequisiteText $Data $guidance) / $(Get-NemesPrerequisiteText $Data $guidance -English)"
            Write-Host "$($guidance.Advice) / $($guidance.AdviceEn)"
        }
        Write-Host "前置包 / Prerequisites  $(if ($required.Count) { $required -join ', ' } elseif ($guidance) { '见安装建议 / See installation guidance' } else { '无 / None' })"
    } catch { return $result }

    if ($OssCsv) {
        Save-NemesOssPackages $ctx $result $OssCsv $directory
        return $result
    }
    $locations=$null
    $pinnedIp=''
    $result.State=if ($QueryOnly) { 'QUERY_ONLY' } else { 'READY' }
    if ($ctx.Needs.Count) {
        $trace=@{Stage='DNS'; Machine=$Data; AllowRegistration=[bool]$AllowRegistration; Trusted=($origin.StartsWith('https://') -and !$SkipCertificateCheck)
            Groups=@(foreach ($step in $ctx.Steps.Values) { if ($step.Item.State -eq 'PLANNED') { $step } })
            Packages=@(foreach ($step in $ctx.Steps.Values) { if ($step.Item.State -eq 'PLANNED') { $step.Options } })}
        try {
            foreach ($warning in (Get-NemesTransportWarnings $result)) { Write-Warning $warning }
            foreach ($warning in (Get-NemesTransportWarnings $result -English)) { Write-Warning $warning }
            $serverName=([uri]$origin).Host
            if (!(Test-NemesPrivateIp $serverName)) { $pinnedIp=Resolve-NemesPrivateAddress $serverName }
            $trace.Stage='GetConfig'
            $post={
                param($Path,$Action,$Bytes)
                Invoke-NemesPost $origin $pinnedIp $Path $Action $Bytes -SkipCertificateCheck:$SkipCertificateCheck
            }
            $locations=Get-NemesWsusLocations $Data.Host ([string[]]$ctx.Needs) $post $trace
            if ($locations -isnot [Collections.IDictionary]) { throw 'WSUS locations' }
        } catch {
            $result.State='WSUS_ERROR'
            $result.Diagnostic=Get-NemesQueryDiagnostic $trace.Stage $_.Exception (Test-NemesPrivateIp $serverName) $origin -RegistrationAttempted:([bool]$trace.RegistrationAttempted)
        } finally {
            $result.RegistrationAttempted=[bool]$trace.RegistrationAttempted
            $result.Registered=[bool]$trace.Registered
        }
    }
    foreach ($step in $ctx.Steps.Values) {
        $row=$step.Item
        if ($row.State -ne 'PLANNED') { continue }
        if ($Result.Items.State -contains 'CANCELLED') { $row.State='CANCELLED'; continue }
        if (!$QueryOnly -and !(Test-NemesPrerequisiteFiles $ctx.Steps $row)) { $row.State='BLOCKED'; continue }
        if ($result.State -eq 'WSUS_ERROR') { $row.State='WSUS_ERROR'; continue }
        try {
            Save-NemesPlannedPackage $step $locations $origin $pinnedIp $directory -Trace $trace -Post $post -QueryOnly:$QueryOnly -SkipCertificateCheck:$SkipCertificateCheck -AllowHttpContent:$AllowHttpContent
            if ($row.State -in 'VERIFIED','CACHED') { $result.Directory=$directory }
        } catch {
            if ($trace.RequeryActive) {
                $row.State=$result.State='WSUS_ERROR'
                $result.Diagnostic=Get-NemesQueryDiagnostic $trace.Stage $_.Exception (Test-NemesPrivateIp $serverName) $origin -RegistrationAttempted:([bool]$trace.RegistrationAttempted)
            } else {
                $row.State='FAILED'
                $row.TransferDiagnostic=Get-NemesTransferDiagnostic Request $_.Exception FAILED $row.PackageSize $null
            }
        } finally {
            $result.RegistrationAttempted=[bool]$trace.RegistrationAttempted
            $result.Registered=[bool]$trace.Registered
        }
    }
    if ($result.State -ne 'WSUS_ERROR' -and @($result.Items | Where-Object { $_.State -notin 'VERIFIED','CACHED','INSTALLED','QUERY_ONLY' }).Count) {
        $result.State='INCOMPLETE'
    }
    $result
}
# END MANAGED DOWNLOADS

# The script only displays commands for manual use. It never invokes an installer.
# 仅生成供管理员手动执行的命令文本，脚本不调用安装程序。
function Get-NemesSystemTool([ValidateSet('dism.exe','wusa.exe')][string]$Name) {
    if (![Environment]::Is64BitProcess -or [Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Platform' }
    Resolve-LocalPath ([IO.Path]::Combine([Environment]::SystemDirectory,$Name))
}

function Get-NemesPackagePath($Downloads,$Item) {
    $expected=[IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot,'Packages'))
    if ($Item.State -cnotin 'VERIFIED','CACHED' -or $Item.PackageType -cnotin 'CAB','MSU','EXE' -or
        $Item.SHA256 -cnotmatch '\A[A-Fa-f0-9]{64}\z' -or
        $Item.File -cne ($Item.SHA256.ToUpperInvariant()+'.'+$Item.PackageType.ToLowerInvariant()) -or
        !$expected.Equals([string]$Downloads.Directory,[StringComparison]::OrdinalIgnoreCase)) { throw 'Package' }
    $path=[IO.Path]::Combine($expected,$Item.File)
    if ($path -match '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}"\u2018-\u201f]' -or (Resolve-LocalPath $path) -cne $path) { throw 'Path' }
    $local=[IO.FileInfo]::new($path)
    if (!$local.Exists -or $local.Length -le 0 -or $local.Length -ne $Item.PackageSize) { throw 'Package' }
    $path
}

function Add-NemesPackageCommands($Downloads) {
    $steps=@{}
    foreach ($row in $Downloads.Items) {
        if ($row.ForKB) { $steps[$row.ForKB]=@{Item=$row} }
    }
    foreach ($row in $Downloads.Items) {
        $row.PSObject.Properties.Remove('PrecheckCommand')
        $row.PSObject.Properties.Remove('InstallCommand')
        if ($row.State -cnotin 'VERIFIED','CACHED' -or !(Test-NemesPrerequisiteFiles $steps $row)) { continue }
        try {
            $file=(Get-NemesPackagePath $Downloads $row).Replace("'","''")
            if ($row.PackageType -ceq 'CAB') {
                $tool=(Get-NemesSystemTool 'dism.exe').Replace("'","''")
                $check="& '$tool' /Online /English /Get-PackageInfo '/PackagePath:$file'"
                $install="& '$tool' /Online /Add-Package '/PackagePath:$file' /Quiet /NoRestart"
            } else {
                $check="Get-FileHash -LiteralPath '$file' -Algorithm SHA256"
                if ($row.PackageType -ceq 'EXE') {
                    $install="& '$file'"
                } else {
                    $tool=(Get-NemesSystemTool 'wusa.exe').Replace("'","''")
                    $install="& '$tool' '$file' /quiet /norestart"
                }
            }
            Add-Member -InputObject $row -Force -NotePropertyMembers @{PrecheckCommand=$check; InstallCommand=$install}
        } catch { continue }
    }
}

# The native registry provider handles normal reads. Explicit view selection
# keeps alternate .NET registrations visible even to 64-bit PowerShell.
function Read-NemesNdp([string]$Branch) {
    $key='HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\'+$Branch
    $record=[ordered]@{ Branch=$Branch; State='MATCHED'; View64=$null; View32=$null }
    $r.NdpViews+=$record
    $profiles=@{}
    foreach ($bits in 64,32) {
        if ($bits -eq 64 -and ![Environment]::Is64BitOperatingSystem) { continue }
        try {
            $value=Read-Registry $key $bits
            $profiles[$bits]=$value
            $record["View$bits"]=[ordered]@{
                Missing=($null -eq $value)
                Install=$(if ($null -eq $value) {0} elseif ($value.Install -is [int]) {$value.Install} else {$null})
                Release=$(if ($Branch -ne 'v3.5' -and $value.Release -is [int]) {$value.Release} else {$null})
            }
        } catch { $record.State='UNREADABLE' }
    }
    if ($record.State -eq 'UNREADABLE') { throw 'NDP unavailable' }
    if (!$profiles.ContainsKey(64)) { return $profiles[32] }
    $a=$profiles[64]; $b=$profiles[32]
    if ($null -eq $a -and $null -eq $b) { return }
    if ($null -eq $a -or $null -eq $b) {
        $record.State='SINGLE'
        if ($null -ne $a) { return $a }
        return $b
    }
    if ($a.Install -ne $b.Install -or ($Branch -ne 'v3.5' -and $a.Release -ne $b.Release) -or
        ($Branch -eq 'v4\Full' -and $null -eq $a.Release -and $a.Install -eq 1 -and $a.Version -ne $b.Version)) {
        $record.State='CONFLICT'
        throw 'NDP view conflict'
    }
    $a
}

function Get-NemesHostProfile([int]$Build,[int]$Product,$RegistryBuild,[string]$Display,$Ubr) {
    $display=$Display.Trim().ToUpperInvariant()
    if ($display -notmatch '^[A-Z0-9]{1,12}$') { $display='' }
    $expected=[string](@{14393='1607';17763='1809';19044='21H2';20348='21H2';19045='22H2'
        26100='24H2';26200='25H2';26300='26H2';28000='26H1'}[$Build])
    if (!$Build -or $Product -notin 1,2,3) {
        $state='UNKNOWN'; $zh='无法读取系统类型或构建号，请核对权限。'; $en='Check permissions to read the product type and build.'
    } elseif (($null -ne $RegistryBuild -and $RegistryBuild -ne $Build) -or ($expected -and $display -and $display -ne $expected)) {
        $state='CONFLICT'; $zh='版本证据冲突，暂停推荐补丁。'; $en='Version evidence conflicts. Patch recommendations are suspended.'
    } elseif ($Product -ne 1 -and $Build -in 6001,6002,6003,7600,7601,9200,9600) {
        $state='LEGACY'; $zh='常规支持已结束。请核实扩展更新资格及迁移计划。'; $en='Standard servicing has ended. Check ESU eligibility and migration plans.'
    } elseif (!(Get-IisBaseline $Build $Product)) {
        $state='UNCOVERED'; $zh='工具未收录此系统，请核对微软支持范围。'; $en='This system is outside the bundled baseline. Check Microsoft servicing coverage.'
    } elseif (!$display) {
        $state='MATCHED'; $zh='按系统类型和构建号匹配。缺少版本标签。'; $en='Matched by product type and build. DisplayVersion unavailable.'
    } else {
        $state='MATCHED'; $zh='系统类型、构建号与版本标签匹配。'; $en='Product type, build and DisplayVersion match.'
    }
    $family=switch ($Product) { 1 {'Windows Client'} 2 {'Windows Server (DC)'} 3 {'Windows Server'} default {'Windows'} }
    $id="$family · ProductType $Product · Build $Build.$(if ($null -ne $Ubr) {$Ubr} else {'?'}) · Reg $(if ($RegistryBuild) {$RegistryBuild} else {'?'}) · DisplayVersion $(if ($display) {$display} else {'?'})"
    [ordered]@{State=$state;DisplayVersion=$display;RegistryBuild=$RegistryBuild;ExpectedDisplayVersion=$expected
        ReasonZh="$id · $zh";ReasonEn="$id · $en"}
}

function Set-NemesFrameworkProfile {
    $states=@($r.NdpViews | ForEach-Object { $_.State })
    if ('CONFLICT' -in $states -or ($r.Baseline -and ($r.Disk | Where-Object { $_.State -eq 'UNKNOWN' }))) {
        $state='CONFLICT'; $zh='注册表视图或组件分支冲突，请核对两种位数。'; $en='Registry views or installed component branches disagree. Check both architectures.'
    } elseif ('UNREADABLE' -in $states -or !$r.Net35Known -or $null -eq $r.Net4Installed) {
        $state='UNKNOWN'; $zh='无法核实组件注册，请核对权限和文件。'; $en='Cannot verify registration. Check access and files.'
    } elseif ($r.FrameworkInstalled -eq $false) {
        $state='NOT_APPLICABLE'; $zh='未检出组件。'; $en='Framework not detected.'
    } elseif (!$r.Baseline) {
        $state='UNCOVERED'; $zh='未匹配组件基线，请核实版本和支持期限。'; $en='No matching component baseline. Check versions and servicing lifecycle.'
    } elseif ('SINGLE' -in $states) {
        $state='SINGLE'; $zh='仅一个注册表视图有记录，以文件和更新证据复核。'; $en='Only one registry view has a record. Cross-check files and updates.'
    } else {
        $state='MATCHED'; $zh='注册信息一致。文件版本与重启另行核实。'; $en='Registrations agree. File versions and reboot are checked separately.'
    }
    $fields=foreach ($row in $r.NdpViews) {
        $both=foreach ($bits in 64,32) {
            $v=$row["View$bits"]
            $text=if ($v.Missing) {'—'} elseif ($null -eq $v.Install) {'?'} else {[string]$v.Install}
            if ($null -ne $v.Release) { $text+="/$($v.Release)" }
            if ($bits -eq 32) { "x86 $text" } else { "x64 $text" }
        }
        "$($row.Branch) $($both -join ' · ')"
    }
    $id="Install/Release · $($fields -join '  |  ')"
    $r.HostProfile.FrameworkState=$state
    $r.HostProfile.FrameworkZh="$id · $zh"
    $r.HostProfile.FrameworkEn="$id · $en"
}

function Get-NemesPatchTimeline($Data) {
    $boot=if ($Data.BootUtc) { $Data.BootUtc } else { '?' }
    foreach ($key in 'Updates','IISUpdates','HttpSysUpdates') {
        $cve=if ($key -eq 'Updates') { 'CVE-2026-142748' } elseif ($key -eq 'IISUpdates') { 'CVE-2026-105519' } else { 'CVE-2026-145705' }
        $activation=if ($key -eq 'HttpSysUpdates') { $Data.HttpSysRestart } else { $Data.IISRestart }
        foreach ($row in $Data.$key) {
            $reason=if ($row.BootRelation) { $row.BootRelation } else { 'TIME_UNKNOWN' }
            $status=$NemesLabelsZh.InstallOutcome[[string]$row.InstallOutcome]
            if ($status -and $row.InstallOutcome -ne 'RECOVERED') {
                $zh=$status; $en=Get-CheckEnglish $zh
            } elseif ($reason -eq 'START_ONLY') {
                $zh=$NemesLabelsZh.BootRelation[$reason]; $en=Get-CheckEnglish $zh
            } elseif ($row.EvidenceConflict) {
                $zh='更新证据冲突'; $en='Conflicting update evidence'
            } elseif ($row.Incomplete) {
                $zh='更新清单或日志不完整'; $en='Incomplete update inventory or events'
            } elseif (!$row.Found) {
                $zh='未核实当前更新登记'; $en='Current registration unverified'
            } elseif ($row.Hotpatch) {
                if ($activation -eq 'NOT_REQUIRED') { $zh='已核实热补丁，无需重启'; $en='Verified hotpatch. No restart required.' }
                else { $zh='热补丁版本待核实'; $en='Verify the active hotpatch revision.' }
            } else {
                $zh=$NemesLabelsZh.BootRelation[$reason]
                $en=Get-CheckEnglish $zh
            }
            if ($status -and $row.InstallOutcome -eq 'RECOVERED') {
                $zh="$status · $zh"; $en="$(Get-CheckEnglish $status) · $en"
            }
            if ($row.FailureId -and $row.FailureRecord -and $row.FailureUtc) {
                $failedKb=if ($row.FailureKB) { $row.FailureKB } else { $row.KB }
                $cn,$us=if ($row.FailureId -eq 20) { '更新','Update' } else { '组件维护','Servicing' }
                $zh+=" · $failedKb 安装失败（${cn}事件 $($row.FailureId) #$($row.FailureRecord) $($row.FailureUtc)）"
                $en+=" · $failedKb installation failed ($us event $($row.FailureId) #$($row.FailureRecord) $($row.FailureUtc))"
                if ($row.FailureCode) {
                    $zh+=" · 错误码 $($row.FailureCode)"; $en+=" · Error code $($row.FailureCode)"
                }
            }
            $order=$row.EventOrder
            $id=$order.LatestId; $number=$order.LatestRecord
            if (!$id -and $row.Event19) { $id=19; $number=$row.Event19 }
            if (!$id -and $row.Event43) { $id=43; $number=$row.Event43 }
            if ($id -and ($id -ne 20 -or $row.FailureId -ne 20 -or $number -ne $row.FailureRecord)) {
                $cn,$us=switch ($id) {
                    19 { if ($row.Event19) { '安装成功','Installation succeeded' } else { '此前的成功记录','Prior success record' } }
                    20 { '安装失败','Installation failed' }
                    43 { if ($row.Event43) { '开始安装','Installation started' } else { '此前的安装开始记录','Prior installation start' } }
                    default { '安装结果未确认','Installation unverified' }
                }
                $zh+=" · $cn（更新事件 $id #$number）"
                $en+=" · $us (Update event $id #$number)"
            }
            if ($order.BootEventUtc) {
                $cn,$us=if ($order.EarlierBoot) { '较早启动','Earlier boot' } else { '启动','Boot' }
                $zh+=" · ${cn}事件 12 #$($order.BootRecord) $($order.BootEventUtc)"
                $en+=" · $us event 12 #$($order.BootRecord) $($order.BootEventUtc)"
            }
            if ($row.ServicingEvent -and ($row.ServicingId -ne $row.FailureId -or $row.ServicingEvent -ne $row.FailureRecord)) {
                $note=$NemesLabelsZh.ServicingState[[string]$row.ServicingState]
                if (!$note) { $note=$NemesLabelsZh.ServicingState.OTHER }
                $zh+=" · $note（组件维护事件 $($row.ServicingId) #$($row.ServicingEvent) $($row.ServicingUtc)）"
                $en+=" · $(Get-CheckEnglish $note) (Servicing event $($row.ServicingId) #$($row.ServicingEvent) $($row.ServicingUtc))"
            }
            $date=if ($row.InstalledUtc) { $row.InstalledUtc } elseif ($row.QfeDate) { "$($row.QfeDate) (local)" }
                elseif ($row.CbsDate) { "$($row.CbsDate) (local)" } else { '?' }
            $actual=if ($row.EvidenceKB) { $row.EvidenceKB } else { '?' }
            $name=if (!$row.EvidenceKB -or $actual -eq $row.KB) { $row.KB } else { "$($row.KB) ← $actual" }
            $source=if ($row.Hotpatch) { 'HOTPATCH' } elseif (!$row.EvidenceKB) { 'UNVERIFIED' }
                elseif ($actual -ne $row.KB) { 'SUPERSEDING' } else { 'DIRECT' }
            [ordered]@{CVE=$cve;KB=$row.KB;EvidenceKB=$row.EvidenceKB;Source=$source;BootRelation=$reason;InstallOutcome=$row.InstallOutcome
                InstalledUtc=$row.InstalledUtc;BootUtc=$Data.BootUtc
                ReasonZh="$name · 安装记录 $($date.Replace('(local)','(本地)')) · 启动 $boot · $zh"
                ReasonEn="$name · Install record $date · Boot $boot · $en"}
        }
    }
}

function Get-FrameworkEvidence {
    $r.NdpViews=@()
    # Read independently so a denied registry query never becomes a negative result.
    # 分别读取两个分支。访问失败不等同于未安装。
    $r.Net35Known=$false
    try {
        $v35=Read-NemesNdp 'v3.5'
        if ($null -eq $v35 -or ($v35.Install -is [int] -and $v35.Install -in 0,1)) {
            $r.Net35=($v35.Install -eq 1)
            $r.Net35Known=$true
        }
    } catch { $r.Net35Known=$false }
    if (!$r.Net35Known) { Add-Gap Host '无法确认 .NET Framework 3.5 安装状态' }

    $r.Net4='未知'
    $conflict=$false
    try {
        $full=Read-NemesNdp 'v4\Full'
        $r.Release=[int]$full.Release
        if ($null -eq $full -or ($full.Install -is [int] -and $full.Install -eq 0)) {
            # The Full key alone can be missing on a damaged installation.
            # 注册表可能损坏。确认没有 Client 记录和标准目录中的 CLR4 组件。
            $client=Read-NemesNdp 'v4\Client'
            $conflict=$null -ne $full.Release -or ($null -ne $client -and
                ($client.Install -isnot [int] -or $client.Install -ne 0 -or $null -ne $client.Release))
            foreach ($fw in 'Framework','Framework64') {
                if ($fw -eq 'Framework64' -and ![Environment]::Is64BitOperatingSystem) { continue }
                $path=Resolve-LocalPath "$env:windir\Microsoft.NET\$fw\v4.0.30319\System.Web.dll" -AllowMissing
                if (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction Stop) { $conflict=$true }
            }
            if (!$conflict) {
                $r.Net4Installed=$false
                $r.Net4='未安装'
            }
        } elseif (($null -eq $full.Release -or ($full.Release -is [int] -and $full.Release -ge 0)) -and
                  (($full.Install -is [int] -and $full.Install -eq 1) -or ($null -eq $full.Install -and $r.Release -gt 0))) {
            $r.Net4Installed=$true
            # All 4.x releases share v4.0.30319. Only trust 4.0 with an explicit version.
            # 4.x 共用 CLR 4 目录。仅在版本明确且没有 Release 时认定为 4.0。
            $r.Net4=if ($null -eq $full.Release -and $full.Version -match '^4\.0(?:\.\d+){0,2}$') {
                '4.0'
            } else { Get-NetLine $r.Release }
        }
    } catch { $r.Net4Installed=$null }
    if ($conflict) { Add-Gap Host '.NET Framework 4.x 注册信息与组件证据不一致' }
    elseif ($null -eq $r.Net4Installed) { Add-Gap Host '无法确认 .NET Framework 4.x 安装状态' }

    if ($r.Net4Installed -or $r.Net35) { $r.FrameworkInstalled=$true }
    elseif ($r.Net4Installed -eq $false -and $r.Net35Known) {
        $r.FrameworkInstalled=$false
        $r.Restart='NOT_APPLICABLE'
        return
    }
    if ($null -eq $r.Net4Installed -or !$r.Net35Known -or $null -eq $r.FrameworkInstalled -or $r.HostProfile.State -eq 'CONFLICT') { return }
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
    # Only combine UBR with the same active OS build. Missing evidence is
    # specific to the IIS update and does not invalidate the .NET result.
    # 仅使用与当前内部版本号一致的修订号。缺失时保留空值，不影响 .NET 补丁判定。
    $nt=$regBuild=$null
    try {
        $nt=Read-Registry 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        if ($nt.CurrentBuildNumber) { $regBuild=[int]$nt.CurrentBuildNumber }
        if (!$r.Build -and $regBuild) {
            $kind=(Read-Registry 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions').ProductType
            $r.Build=$regBuild
            $r.OS=$nt.ProductName
            $r.ProductType=switch ($kind) { 'WinNT' {1} 'LanmanNT' {2} 'ServerNT' {3} default {0} }
        }
        if ($r.Build -gt 0 -and $regBuild -eq $r.Build -and $nt.UBR -is [int] -and $nt.UBR -ge 0) {
            $r.UBR=$nt.UBR
        }
    } catch { $r.UBR=$null }
    $r.HostProfile=Get-NemesHostProfile $r.Build $r.ProductType $regBuild $nt.DisplayVersion $r.UBR
    if ($r.HostProfile.State -eq 'CONFLICT') { Add-Gap Host '系统版本证据冲突，暂停推荐补丁' }
    Get-FrameworkEvidence
    $r.PendingKnown=$false
    foreach ($pair in @(
        @{Label='CBS'; Key='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'},
        @{Label='WU'; Key='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'}
    )) {
        if (Test-Path -LiteralPath $pair.Key -ErrorAction Stop) { $r.Pending += $pair.Label }
    }
    $r.PendingKnown=$true
}

# MSRC 2026-Dec, CVE-2026-105519. Successors documented in /help/5143899 and /help/5143901.
# 内部版本号 26100 同时对应客户端和服务器，必须结合系统类型选择更新分支。
function Get-IisBaseline([int]$Build,[int]$ProductType,$Ubr=$null) {
    if ($ProductType -notin 1,2,3) { return }
    $hot=$next=$null
    switch ($Build) {
        14393 { $kb='KB5143581'; $revision=9784 }
        17763 { $kb='KB5143582'; $revision=9625 }
        { $_ -in 19044,19045 -and $ProductType -eq 1 } { $kb='KB5143583'; $revision=7943 }
        { $_ -eq 20348 -and $ProductType -ne 1 } { $kb='KB5143584'; $revision=6019 }
        { $_ -eq 26100 -and $ProductType -ne 1 } {
            $kb='KB5143580'; $revision=34034; $hot='KB5143588'; $hotRevision=33922
        }
        { $_ -in 26100,26200,26300 -and $ProductType -eq 1 } {
            $kb='KB5143579'; $revision=10251; $hot='KB5143587'; $hotRevision=10187
            $next='KB5143899'; $nextRevision=10253
        }
        { $_ -eq 28000 -and $ProductType -eq 1 } {
            $kb='KB5143578'; $revision=3782; $next='KB5143901'; $nextRevision=3784
        }
        default { return }
    }
    # Active cumulative hotpatches only. See support.microsoft.com/help/5143994 and /5144098.
    $other=$null
    if ($hot -eq 'KB5143588') {
        $other='KB5143994'
        if ($Ubr -eq 33923) { $hot,$other=$other,$hot; $hotRevision=33923 }
    }
    if ($hot -eq 'KB5143587') {
        $other='KB5144098'
        if ($Ubr -eq 10191) { $hot,$other=$other,$hot; $hotRevision=10191 }
    }
    [ordered]@{
        KBs=@($kb); Minimum="10.0.$Build.$revision"
        HotpatchKB=$hot; AlternateHotpatchKB=$other; HotpatchMinimum=$(if ($hot) { "10.0.$Build.$hotRevision" } else { $null })
        SupersedingKB=$next; SupersedingMinimum=$(if ($next) { "10.0.$Build.$nextRevision" } else { $null })
    }
}

# MSRC CVRF 2026-Dec. HTTP.sys is part of Windows and does not require W3SVC.
# 原始修复与后续带外包分别保留。Server 2025 热补丁链见 /help/5143588 和 /help/5143994。
function Get-HttpSysBaseline([int]$Build,[int]$ProductType,$Ubr=$null,$Inventory=@{}) {
    $rollup=Get-IisBaseline $Build $ProductType $Ubr
    if (!$rollup) { return }
    $hot=[ordered]@{}
    switch ($rollup.KBs[0]) {
        KB5143582 { $kb='KB5134640'; $revision=9623 }
        KB5143583 { $kb='KB5134642'; $revision=7940 }
        KB5143584 { $kb='KB5133464'; $revision=6016 }
        KB5143580 {
            $kb='KB5134635'; $revision=34029
            $hot=[ordered]@{KB5134633=33917; KB5143439=33919; KB5143588=33922; KB5143994=33923}
        }
        KB5143579 {
            $kb='KB5135566'; $revision=10248
            $hot=[ordered]@{KB5135659=10185; KB5143587=10187; KB5144098=10191}
        }
        KB5143578 { $kb='KB5135564'; $revision=3779 }
        default { return }
    }
    $next=$rollup.KBs[0]; $minimum=$rollup.Minimum
    if ($rollup.SupersedingKB -and ($Inventory[$rollup.SupersedingKB].QFE -or $Inventory[$rollup.SupersedingKB].CBS)) {
        $next=$rollup.SupersedingKB; $minimum=$rollup.SupersedingMinimum
    }
    $selected=$null
    foreach ($id in $hot.Keys) {
        if ($hot[$id] -eq $Ubr -and $null -ne $Ubr) { $selected=$id; break }
        if (!$selected -or $Inventory[$id].QFE -or $Inventory[$id].CBS) { $selected=$id }
    }
    [ordered]@{
        KBs=@($kb); Minimum="10.0.$Build.$revision"
        TargetKB=$rollup.KBs[0]; HotpatchKBs=@($hot.Keys); HotpatchKB=$selected
        HotpatchMinimum=$(if ($selected) { "10.0.$Build.$($hot[$selected])" } else { $null })
        SupersedingKB=$next; SupersedingMinimum=$minimum
    }
}

# Only called for KBs in the servicing baseline and verified replacements.
# 仅用于当前修复基线及其已核实的替代更新。
function Get-UpdateReleaseUtc([string]$KB) {
    $day=if ($KB -in 'KB5143994','KB5144098') { 14 }
        elseif ($KB -in 'KB5143899','KB5143901') { 11 }
        elseif ($KB -in 'KB5143578','KB5143579','KB5143580','KB5143581','KB5143582',
            'KB5143583','KB5143584','KB5143587','KB5143588') { 10 }
        else { 8 }
    [datetime]::new(2026,12,$day,0,0,0,[DateTimeKind]::Utc)
}

# Use the release and collection dates to rule out impossible interpretations.
# 仅用发布日期与本次采集日期排除不可能的日序，不能用开机时间推断。
function ConvertTo-QfeDay($Value,[string]$KB,$CapturedUtc,[ref]$OutsideWindow) {
    if ($null -ne $OutsideWindow) { $OutsideWindow.Value=$false }
    if ($Value -is [datetime]) { return $Value.Date }
    $text=([string]$Value).Trim()
    if ($text -match '^[0-9a-f]{16}$') {
        try {
            $ticks=[convert]::ToInt64($text,16)
            if ($ticks -ge 116444736000000000L) { return [datetime]::FromFileTimeUtc($ticks).ToLocalTime().Date }
        } catch { return }
        return
    }
    $p=[cultureinfo]::InvariantCulture
    $date=[datetime]::MinValue
    if ([datetime]::TryParseExact($text,[string[]]@('yyyy-M-d','yyyy/M/d','yyyyMMdd','yyyy年M月d日'),$p,0,[ref]$date)) { return $date }
    $other=[datetime]::MinValue
    $mdy=[datetime]::TryParseExact($text,'M/d/yyyy',$p,0,[ref]$date)
    $dmy=[datetime]::TryParseExact($text,'d/M/yyyy',$p,0,[ref]$other)
    if ($mdy -and $dmy -and $date -ne $other) {
        if (!$KB -or !$CapturedUtc) { return }
        $first=(Get-UpdateReleaseUtc $KB).ToLocalTime().Date
        $last=([datetimeoffset]$CapturedUtc).LocalDateTime.Date
        $firstValid=$date -ge $first -and $date -le $last
        $secondValid=$other -ge $first -and $other -le $last
        if ($firstValid -and !$secondValid) { return $date }
        if ($secondValid -and !$firstValid) { return $other }
        if (!$firstValid -and !$secondValid -and $null -ne $OutsideWindow) { $OutsideWindow.Value=$true }
        return
    }
    if ($mdy) { return $date }
    if ($dmy) { return $other }
}

function Get-QfeInventory {
    Get-CimInstance -ClassName Win32_QuickFixEngineering -Property HotFixID,InstalledOn -OperationTimeoutSec 15 -ErrorAction Stop
}

# Inspect installed CBS packages during the same enumeration. The Version key can include staged stacks.
# 复用 CBS 包清单，仅读取已安装的服务堆栈。Version 键也可能包含暂存的版本。
function Get-NemesInstalledStack($Packages,$Names,[int]$Build) {
    if ($Build -notin 17763,20348) { return }
    $pattern='\APackage_for_ServicingStack(?:_[0-9]+)?~31bf3856ad364e35~amd64~~'+$Build+'\.([0-9]{1,5})\.([0-9]{1,5})\.([0-9]{1,5})\z'
    $latest=$null
    try {
        foreach ($name in $Names) {
            if ($name -notmatch $pattern) { continue }
            $revision=[long]$Matches[1]
            if ($revision -eq 0 -or $revision -gt 65535 -or [int]$Matches[2] -gt 65535 -or [int]$Matches[3] -gt 65535) { continue }
            $key=$Packages.OpenSubKey($name,$false)
            if (!$key) { return $null }
            try { $state=$key.GetValue('CurrentState') } finally { $key.Dispose() }
            if ($state -isnot [int]) { return $null }
            if ($state -in 0x70,0x80 -and $revision -gt $latest) { $latest=$revision }
        }
    } catch { return $null }
    $latest
}

# Only these signed package identities allow prerequisite supersedence in the download plan.
function Get-NemesPrerequisiteIdentities([int]$Build) {
    $ids=@{}
    switch ($Build) {
        14393 {
            $ids['Package_for_RollupFix~31bf3856ad364e35~amd64~~14393.8246.1.20']='KB5062560'
            $ids['Package_for_KB5134638~31bf3856ad364e35~amd64~~14393.9773.1.4']='KB5134638'
        }
        17763 {
            $ids['Package_for_KB5005112~31bf3856ad364e35~amd64~~17763.2111.1.0']='KB5005112'
            $ids['Package_for_RollupFix~31bf3856ad364e35~amd64~~17763.7558.1.16']='KB5062557'
        }
        20348 {
            $ids['Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.3932.1.11']='KB5062572'
        }
    }
    $ids
}

# Full neutral x64 CBS identities from the Microsoft offline catalog and UUP LCUCompDB. The applicability
# inventory selects the KB and edition. Never use a build or revision alone.
# 仅按完整的微软包标识匹配，再与本机适用 KB 核对。19044/19045 共用 19041 维护分支。
function Get-NemesRollupIdentities([int]$Build) {
    $ids=@{}
    $prefix='Package_for_RollupFix~31bf3856ad364e35~amd64~~'
    switch ($Build) {
        14393 {
            $ids[$prefix+'14393.9782.1.25']='KB5134786'
            $ids[$prefix+'14393.9784.1.1']='KB5143581'
        }
        17763 {
            $ids[$prefix+'17763.9623.1.32']='KB5134640'
            $ids[$prefix+'17763.9625.1.1']='KB5143582'
        }
        { $_ -in 19044,19045 } {
            $ids[$prefix+'19041.7940.1.35']='KB5134642'
            $ids[$prefix+'19041.7943.1.1']='KB5143583'
        }
        20348 {
            $ids[$prefix+'20348.6016.1.32']='KB5133464'
            $ids[$prefix+'20348.6019.1.1']='KB5143584'
        }
        { $_ -in 26100,26200,26300 } {
            $ids[$prefix+'26100.10248.1.23']='KB5135566'
            $ids[$prefix+'26100.10251.1.1']='KB5143579'
            $ids[$prefix+'26100.10253.1.1']='KB5143899'
            if ($Build -eq 26100) {
                $ids[$prefix+'26100.34029.1.29']='KB5134635'
                $ids[$prefix+'26100.34034.1.1']='KB5143580'
            }
        }
        28000 {
            $ids[$prefix+'28000.3779.1.27']='KB5135564'
            $ids[$prefix+'28000.3782.1.1']='KB5143578'
            $ids[$prefix+'28000.3784.1.1']='KB5143901'
        }
    }
    $ids
}

function Open-NemesCbsPackages {
    $path='SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
    [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path,$false)
}

function Get-CbsInventory($Inventory,$StackRevision,[int]$Build,[switch]$Prerequisites) {
    # Exact Microsoft identities only. A staged package never proves installation.
    # 仅接收匹配的微软包标识，已暂存的包不能证明安装成功。
    $packages=Open-NemesCbsPackages
    if (!$packages) { throw 'CBS' }
    try {
        $names=$packages.GetSubKeyNames()
        if ($names.Count -gt 100000) { throw 'CBS' }
        if ($null -ne $StackRevision) { $StackRevision.Value=Get-NemesInstalledStack $packages $names $Build }
        $identities=if ($Prerequisites) { Get-NemesPrerequisiteIdentities $Build }
        $rollups=Get-NemesRollupIdentities $Build
        foreach ($name in $names) {
            $prerequisiteIdentity=$identities -and $identities.ContainsKey($name)
            if ($prerequisiteIdentity) { $id=$identities[$name] }
            elseif ($rollups.ContainsKey($name)) { $id=$rollups[$name] }
            elseif ($name -match '^Package_for_(KB[0-9]{7,8})~31bf3856ad364e35~') {
                $id=$Matches[1]
                if ($Prerequisites -and $id -in 'KB5134638','KB5005112','KB5062557','KB5062560','KB5062572') { continue }
            } else { continue }
            if (!$Inventory.ContainsKey($id)) { continue }
            $key=$packages.OpenSubKey($name,$false)
            if (!$key) { throw 'CBS' }
            try {
                $state=$key.GetValue('CurrentState')
                if ($null -eq $state) { throw 'CBS' }
                $hi=$key.GetValue('InstallTimeHigh')
                $lo=$key.GetValue('InstallTimeLow')
                $at=if ($state -eq 0x70 -and $null -ne $hi -and $null -ne $lo) {
                    $ticks=([long]$hi -shl 32) -bor ([long]$lo -band 4294967295L)
                    if ($ticks -ge 116444736000000000L) { [datetime]::FromFileTimeUtc($ticks) }
                }
                [pscustomobject]@{KB=$id;CurrentState=$state;Installed=($state -eq 0x70);At=$at
                    Day=if ($at) { $at.ToLocalTime().Date };PrerequisiteIdentity=$prerequisiteIdentity}
            } finally { $key.Dispose() }
        }
    } finally { $packages.Dispose() }
}

function Add-UpdateRegistration($Entry,[bool]$Cbs,[bool]$Installed,$Day,$At) {
    if (!$Installed) { $Entry.Conflict=$true; return }
    if ($Cbs) {
        if ($Entry.CBS -and $Entry.CbsAt -ne $At) { $Entry.Conflict=$true }
        $Entry.CbsAt=$At
    }
    $Entry[$(if ($Cbs) {'CBS'} else {'QFE'})]=$true
    if (!$Day) { return }
    $field=if ($Cbs) {'CbsDay'} else {'QfeDay'}
    if (($Entry.QfeDay -and $Entry.QfeDay -ne $Day) -or ($Entry.CbsDay -and $Entry.CbsDay -ne $Day)) {
        $Entry.Conflict=$true
    }
    if (!$Entry[$field] -or $Day -gt $Entry[$field]) { $Entry[$field]=$Day }
}

function Get-KbTimeline($Records,$KB,$ParentKB,$Day,$BootTime,$BootRecord) {
    $history=@($Records | Where-Object {
        $_.KBs -contains $KB -or ($ParentKB -and $_.KBs -contains $ParentKB)
    } | Sort-Object Record)
    $result=@{Start=$null;Success=$null;Conflict=$false;EarlierBoot=$false;Latest=$null;Failure=$null;OrderConflict=$false}
    if (!$history.Count) { return $result }
    $last=$history[-1]
    $result.Latest=$last
    # Retain the last failure even when a new attempt or a direct success follows it.
    # 只在同一日志内比较记录号。恢复判定还需要核对失败前后的记录顺序。
    $previous=$null
    foreach ($event in $history) {
        if ($event.Id -eq 20) { $result.Failure=$event }
        if ($event.Record -le 0 -or ($previous -and
            ($previous.Record -ge $event.Record -or $previous.At -gt $event.At))) { $result.OrderConflict=$true }
        $previous=$event
    }
    # An unresolved retry or failure prevents reuse of an old 19.
    # 若记录显示新一轮安装、失败或时间倒序，不得沿用先前的成功事件。
    if ($last.Id -notin 19,20,43 -or $last.Record -le 0 -or @($history | Where-Object { $_.At -gt $last.At }).Count -or
        ($last.KBs -notcontains $KB -and ($last.Id -eq 43 -or $Day -ne $last.At.ToLocalTime().Date))) {
        $result.Conflict=$true
        return $result
    }
    # A direct start is useful for ordering, never proof that this attempt succeeded.
    # 仅有开始事件时保留记录号和时间，不借用更早的成功事件。
    if ($last.Id -eq 43) { $result.Start=$last } elseif ($last.Id -eq 19) { $result.Success=$last }
    $parsedGuid=[guid]::Empty
    $format=if ($last.Guid -like '{*}') { 'B' } else { 'D' }
    if ($last.Id -eq 19 -and [guid]::TryParseExact($last.Guid,$format,[ref]$parsedGuid) -and $parsedGuid -ne [guid]::Empty -and
        $last.Revision -cmatch '^[0-9]+$' -and $null -ne ($last.Revision -as [uint32])) {
        for ($i=$history.Count-2; $i -ge 0; $i--) {
            $prior=$history[$i]
            # An undated registration must not reuse a start from an earlier attempt.
            # 登记日期缺失时，不可跳过最近一次尝试去匹配更早的开始记录。
            if ($prior.Id -ne 43 -or (!$Day -and $i -lt $history.Count-2)) { break }
            if ($prior.Guid -ne $last.Guid -or $prior.Revision -ne $last.Revision -or
                (($prior.KBs -contains $KB) -ne ($last.KBs -contains $KB))) { continue }
            if (!$prior.Record -or $prior.Record -ge $last.Record -or $prior.At -ge $last.At) {
                $result.Conflict=$true
            } else { $result.Start=$prior }
            break
        }
    }
    # Event 12 checks the order within this System log. WMI supplies the boot timestamp.
    # 事件 12 交叉核对同一系统日志内的先后顺序，启动时间取自 WMI。
    if ($BootTime -and $BootRecord) {
        # For a dated direct success before the boot day, an older event 12
        # checks only its own log order. Keep a five-minute guard at midnight.
        # 上次启动的记录号只与其自身时间核对，不能与本次 WMI 启动时间混用。
        $endDay=$last.At.ToLocalTime().Date
        $result.EarlierBoot=$BootRecord.Record -gt 0 -and $BootRecord.At -and $BootRecord.At -lt $last.At -and
            ($BootTime-$last.At).TotalMinutes -gt 5 -and $endDay -lt $BootTime.ToLocalTime().Date -and
            $Day -and $Day -le $endDay -and $last.KBs -contains $KB
        $boundary=if ($result.EarlierBoot) { $BootRecord.At } else { $BootTime }
        foreach ($e in $result.Start,$result.Success,$result.Failure) {
            if ($e -and ($e.Record -eq $BootRecord.Record -or (($e.Record -lt $BootRecord.Record) -ne ($e.At -lt $boundary)))) {
                if ($e.Id -eq 20) { $result.OrderConflict=$true; continue }
                $result.Conflict=$true
                if ($last.Id -eq 43) { $result.Start=$null }
            }
        }
    }
    $result
}

function ConvertTo-NemesServicingNumber([string]$Value) {
    if ($Value -match '\A0x[0-9a-f]+\z') {
        try { return [Convert]::ToUInt32($Value.Substring(2),16) } catch { return }
    }
    if ($Value -match '\A[0-9]+\z') { return ($Value -as [uint32]) }
}

# Only inspect structured Setup data. Record IDs are channel-local. A successful
# transition to an absent state is not an installation, regardless of the UI language.
# 只解析 Setup 结构化字段。记录号不能与 System 比较，不能把卸载成功当作安装成功。
function Get-NemesServicingEvents($Inventory,[ref]$Complete) {
    $latest=@{}
    if ($Complete) { $Complete.Value=$false }
    try {
        $filter=@{LogName='Setup'; ProviderName='Microsoft-Windows-Servicing'; Id=1,2,3,4,5,6
            StartTime=[datetime]::new(2026,12,8,0,0,0,[DateTimeKind]::Utc)}
        $events=@(Get-WinEvent -FilterHashtable $filter -MaxEvents 2001 -ErrorAction Stop)
        if ($events.Count -gt 2000) { return @{} }
        $previousRecord=$null
        $previousTimes=@{}
        foreach ($event in $events) {
            if ($null -eq $event) { continue }
            $record=[long]$event.RecordId
            if ($event.Id -notin $filter.Id -or $record -le 0 -or ($previousRecord -and $previousRecord -le $record)) { return @{} }
            $previousRecord=$record
            $xml=[xml]$event.ToXml()
            if ($xml.Event.System.Channel -ne 'Setup' -or $xml.Event.System.Provider.Name -ne $filter.ProviderName) { return @{} }
            $fields=@{}
            foreach ($field in $xml.Event.EventData.Data) {
                $name=$field.GetAttribute('Name')
                if ($name -eq 'identifier') { $name='packageIdentifier' }
                if ($name -notin 'packageIdentifier','targetPackageState','errorCode') { continue }
                if ($fields.ContainsKey($name) -or $field.SelectSingleNode('*')) { return @{} }
                $fields[$name]=$field.InnerText.Trim()
            }
            if (!$fields.ContainsKey('packageIdentifier')) { return @{} }
            $kb=([string]$fields.packageIdentifier).ToUpperInvariant()
            if ($kb -notmatch '\AKB[0-9]{7}\z' -or !$Inventory.ContainsKey($kb)) { continue }
            $at=$event.TimeCreated.ToUniversalTime()
            if ($previousTimes[$kb] -and $at -gt $previousTimes[$kb]) { return @{} }
            $previousTimes[$kb]=$at
            $errorCode=if (!$fields.errorCode) { 0 } else { ConvertTo-NemesServicingNumber $fields.errorCode }
            $target=ConvertTo-NemesServicingNumber $fields.targetPackageState
            $state=if ($event.Id -eq 3 -or ($event.Id -eq 2 -and $errorCode -gt 0)) { 'FAILED' }
                elseif ($event.Id -eq 2 -and $errorCode -eq 0 -and $target -in 5000,5005) { 'REMOVED' }
                elseif ($event.Id -eq 2 -and $errorCode -eq 0 -and $target -eq 5112) { 'INSTALLED' }
                else { 'OTHER' }
            if (!$latest.ContainsKey($kb)) {
                $latest[$kb]=@{Id=$event.Id;Record=$record;At=$at;State=$state}
            }
            if ($state -eq 'FAILED' -and !$latest[$kb].Failure) {
                $latest[$kb].Failure=@{Id=$event.Id;Record=$record;At=$at;KBs=@($kb);Code=$fields.errorCode}
            }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { return @{} }
    }
    if ($Complete) { $Complete.Value=$true }
    $latest
}

function Get-UpdateEvidence {
    # Resolve scope after checking the role, service and active workers.
    # 先核实 Web 角色、服务和工作进程，再选择适用的 Windows 更新。
    $iisScope=Get-IisScope $r
    $r.PatchTimeline=@()
    if ($r.HostProfile) { Set-NemesFrameworkProfile }
    $r.IISMaintenance=$null
    $maintenanceOnly=$iisScope -eq 'NOT_APPLICABLE' -and $r.IISInstalled -eq $true
    $iisBase=if (($iisScope -eq 'APPLICABLE' -or $maintenanceOnly) -and $r.HostProfile.State -ne 'CONFLICT') { Get-IisBaseline $r.Build $r.ProductType $r.UBR }
    $r.IISRestart=if ($iisScope -eq 'NOT_APPLICABLE') { 'NOT_APPLICABLE' } else { 'UNKNOWN' }
    $r.IISUpdates=@()
    $r.IISBaseline=if (!$maintenanceOnly) { $iisBase }
    $httpBase=if ($r.HostProfile.State -ne 'CONFLICT') { Get-HttpSysBaseline $r.Build $r.ProductType $r.UBR }
    $r.HttpSysBaseline=$httpBase
    $r.HttpSysScope=if ($httpBase) { 'APPLICABLE' }
        elseif ($r.HostProfile.State -ne 'CONFLICT' -and $r.Build -eq 14393 -and $r.ProductType -in 1,2,3) { 'NOT_APPLICABLE' }
        else { 'UNKNOWN' }
    $r.HttpSysRestart=if ($r.HttpSysScope -eq 'NOT_APPLICABLE') { 'NOT_APPLICABLE' } else { 'UNKNOWN' }
    $r.HttpSysUpdates=@()
    $r.ServicingStackRevision=$null
    $r.Restart=if ($r.FrameworkInstalled -eq $false) { 'NOT_APPLICABLE' } else { 'UNKNOWN' }
    $r.Updates=@()
    if (!$r.Baseline -and !$iisBase -and !$httpBase) { return }
    $inventory=@{}
    $now=([datetimeoffset]$r.StartUtc).UtcDateTime
    $complete=$true
    $windowsKB=$null
    if ($iisBase) {
        $windowsKB=$iisBase.KBs[0]
        foreach ($id in $windowsKB,$iisBase.HotpatchKB,$iisBase.SupersedingKB,$iisBase.AlternateHotpatchKB) {
            if ($id) { $inventory[$id]=@{} }
        }
    }
    $httpKB=$null
    if ($httpBase) {
        $httpKB=$httpBase.KBs[0]
        $rollup=Get-IisBaseline $r.Build $r.ProductType
        foreach ($id in (@($httpKB,$httpBase.TargetKB,$rollup.SupersedingKB)+@($httpBase.HotpatchKBs))) {
            if ($id) { $inventory[$id]=@{} }
        }
    }
    # See the System.Web.dll file lists at support.microsoft.com/help/5134786 and /5143581.
    # 14393 的系统更新替代关系仅覆盖 5134786，不覆盖 .NET 4.8 的独立包。
    foreach ($kb in $r.Baseline.KBs) {
        $inventory[$kb]=@{}
        if ($r.Build -eq 14393 -and $kb -eq 'KB5134786') { $inventory['KB5143581']=@{} }
    }
    try {
        foreach ($fix in (Get-QfeInventory)) {
            $id=[string]$fix.HotFixID
            if ($inventory.ContainsKey($id)) {
                # PowerShell can project InstalledOn as a DateTime using a guessed culture.
                # Match native WMI by parsing the original CIM value, even if blank.
                # PowerShell 可能按预设地区格式转换日期。与原生端一致，优先解析 CIM 原值，空值仍保留未知。
                $raw=if ($null -ne $fix.CimInstanceProperties) {
                    $fix.CimInstanceProperties['InstalledOn'].Value
                } else { $fix.InstalledOn }
                $outside=$false
                $qfeDay=ConvertTo-QfeDay $raw $id $now ([ref]$outside)
                if ($outside) { $inventory[$id].QfeOutsideWindow=$true }
                Add-UpdateRegistration $inventory[$id] $false $true $qfeDay
            }
        }
    } catch { $complete=$false; Add-Gap Update '无法读取本机 QFE 补丁清单' }
    try {
        $stack=$null
        $stackRef=if ($r.Build -in 17763,20348 -and ($r.IISBaseline -or $httpBase)) { [ref]$stack }
        foreach ($pkg in (Get-CbsInventory $inventory $stackRef $r.Build)) {
            Add-UpdateRegistration $inventory[$pkg.KB] $true $pkg.Installed $pkg.Day $pkg.At
        }
        $r.ServicingStackRevision=$stack
    } catch { $complete=$false; Add-Gap Update 'CBS 已安装包清单读取不完整' }
    if ($r.Build -eq 14393 -and ('KB5143581' -in $r.IISBaseline.KBs -or 'KB5134786' -in $r.Baseline.KBs)) {
        try { $r.ServicingStackRevision=Get-NemesSSU 14393 } catch { $r.ServicingStackRevision=$null }
    }
    $bootTime=if ($r.BootUtc) { [datetimeoffset]::Parse($r.BootUtc).UtcDateTime }
    $bootRecord=$null
    try {
        $filter=@{LogName='System';ProviderName='Microsoft-Windows-Kernel-General';Id=12}
        $startEvent=Get-WinEvent -FilterHashtable $filter -MaxEvents 1 -ErrorAction Stop | Select-Object -First 1
        if ($startEvent -and $startEvent.TimeCreated) {
            $bootRecord=@{Record=[long]$startEvent.RecordId;At=$startEvent.TimeCreated.ToUniversalTime()}
        }
    } catch { $bootRecord=$null }

    $records=[Collections.Generic.List[object]]::new()
    try {
        $filter=@{ LogName='System';ProviderName='Microsoft-Windows-WindowsUpdateClient';Id=19,20,43
            StartTime=[datetime]::new(2026,12,8,0,0,0,[DateTimeKind]::Utc) }
        $events=@(Get-WinEvent -FilterHashtable $filter -MaxEvents 2001 -ErrorAction Stop)
        if ($events.Count -gt 2000) { $complete=$false; Add-Gap Update '超过事件读取上限' }
        foreach ($event in $events) {
            $xml=[xml]$event.ToXml()
            $fields=@{}
            foreach ($field in $xml.Event.EventData.Data) { $fields[$field.GetAttribute('Name')]=$field.InnerText }
            $title=if ($fields.updateTitle) { $fields.updateTitle } else { $fields.Title }
            $ids=@([regex]::Matches([string]$title, '(?i)(?<![a-z0-9_])KB[0-9]{7,8}(?![a-z0-9_])') | ForEach-Object Value | Sort-Object -Unique)
            if (!$ids.Count) { continue }
            $records.Add([pscustomobject]@{
                Id=$event.Id;Record=[long]$event.RecordId;At=$event.TimeCreated.ToUniversalTime()
                KBs=$ids;Guid=([string]$fields.updateGuid).Trim();Revision=([string]$fields.updateRevisionNumber).Trim()
                Code=([string]$fields.errorCode).Trim()
            })
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            $complete=$false; Add-Gap Update '无法读取本机更新事件 19、20 和 43'
        }
    }

    $serviceComplete=$false
    $servicing=Get-NemesServicingEvents $inventory ([ref]$serviceComplete)
    $r.ServicingHistoryComplete=$serviceComplete
    $allowSupplement=$r.Elevated -and $r.PendingKnown -and !$r.Pending.Count
    # One inventory, independent KBs and event timelines for .NET and Windows.
    # 共用一次采集，分别匹配 .NET 和 Windows 的当前安装记录与时间线。
    $allKBs=@()
    if ($r.Baseline) { $allKBs+=$r.Baseline.KBs }
    if ($windowsKB) { $allKBs+=$windowsKB }
    if ($httpKB) {
        $allKBs+=$httpKB
        $httpBase=Get-HttpSysBaseline $r.Build $r.ProductType $r.UBR $inventory
        $r.HttpSysBaseline=$httpBase
    }
    # Reuse the same captured inventory and events for each candidate KB.
    $readRow={
        param($kb,$actual)
        $item=$inventory[$actual]
        $found=($item.QFE -or $item.CBS) -and !$item.Conflict
        if (!$found -and $kb -ne $windowsKB -and $kb -ne $httpKB) { Add-Gap Update "未检出 $kb，核实替代更新或安装记录" }
        $day=if ($item.QfeDay) { $item.QfeDay } else { $item.CbsDay }
        # Official bundle pages support.microsoft.com/help/5139772 and /5139776.
        # 总包事件只能补充同日本机子包的时间证据，不能证明特定子包已安装。
        $parent=if ($r.Build -eq 17763 -and $actual -in 'KB5137289','KB5137290') { 'KB5139772' }
            elseif ($r.Build -eq 19044 -and $actual -in 'KB5137285','KB5137288') { 'KB5139806' }
            elseif ($r.Build -eq 19045 -and $actual -in 'KB5137285','KB5137288') { 'KB5139773' }
            elseif ($r.Build -eq 20348 -and $actual -in 'KB5137287','KB5137284') { 'KB5139776' }
        $timeline=Get-KbTimeline $records $actual $parent $day $bootTime $bootRecord
        $end=$timeline.Success
        $begin=$timeline.Start
        # Record IDs are local to each channel. Never carry a success or a
        # matching start across a newer failure in the other channel.
        # 按 UTC 合并两个日志的失败记录，失败前的成功或开始事件不能沿用。
        $service=$servicing[$actual]
        $failure=$timeline.Failure
        if ($service.Failure -and (!$failure -or $service.Failure.At -gt $failure.At)) { $failure=$service.Failure }
        $removed=$service.State -eq 'REMOVED' -and (!$timeline.Latest -or $service.At -ge $timeline.Latest.At)
        if ($removed -or ($failure -and $end -and $service.State -eq 'OTHER' -and $service.At -ge $end.At)) {
            $begin=$end=$null
        }
        elseif ($failure) {
            if ($end -and $end.At -le $failure.At) { $end=$null }
            if ($begin -and $begin.At -le $failure.At) { $begin=$null }
        }
        # An installed CBS time can resolve a same-day tie only with dated QFE
        # corroboration. It never resolves an ambiguous or conflicting event.
        # 同日需有独立 QFE 日期佐证，CBS 安装时间不能覆盖不明确或冲突的事件。
        $at=$item.CbsAt
        $release=Get-UpdateReleaseUtc $actual
        $invalid=$item.QfeOutsideWindow -or
            ($day -and ($day -lt $release.ToLocalTime().Date -or $day -gt $now.ToLocalTime().Date)) -or
            ($begin -and ($begin.At -lt $release -or $begin.At -gt $now)) -or
            ($end -and ($end.At -lt $release -or $end.At -gt $now)) -or
            ($at -and ($at -lt $release -or $at -gt $now -or
                ($end -and $bootTime -and (($at -lt $bootTime) -ne ($end.At -lt $bootTime)))))
        # A retry needs a strictly later success. A same-day QFE entry, an OS
        # revision or the passage of a reboot alone cannot resolve a failure.
        # 同日登记、系统版本达标或重启本身都不足以证明失败后安装成功。
        $startOnly=$begin -and !$end
        $after=if ($begin) { $begin.At } elseif ($failure) { $failure.At }
        $relevant=$service -and $service.State -ne 'FAILED' -and (!$end -or $service.At -ge $end.At) -and
            (!$after -or $service.At -ge $after)
        $conflict=$item.Conflict -or $timeline.Conflict -or $invalid -or $removed
        $rowComplete=$complete -and (!$failure -or $end -or $serviceComplete)
        $outcome=$null
        if ($failure) {
            $latest=$timeline.Latest
            $ambiguous=$timeline.OrderConflict -or $failure.KBs.Count -ne 1 -or $failure.KBs -notcontains $actual -or
                $failure.Record -le 0 -or $failure.At -lt $release -or $failure.At -gt $now -or
                ($bootRecord -and ($bootRecord.Record -le 0 -or $bootRecord.At -gt $now)) -or
                ($latest -and $latest.At -ge $failure.At -and
                    ($latest.KBs.Count -ne 1 -or $latest.KBs -notcontains $actual -or
                    ($latest.Id -ne 20 -and $latest.At -eq $failure.At))) -or
                ($relevant -and $service.At -eq $failure.At)
            $conflict=$conflict -or $ambiguous
        }
        $canSupplement=$allowSupplement -and $found -and $rowComplete -and $item.QFE -and $item.QfeDay -and
            !$conflict -and !$end -and $bootTime -and $bootTime -le $now -and
            (!$at -or ($at -lt $bootTime -and (!$after -or $at -gt $after)))
        $serviceSuccess=$canSupplement -and $relevant -and $service.State -eq 'INSTALLED' -and $service.At -ge $release -and
            $service.At -lt $bootTime -and (!$after -or $service.At -gt $after) -and
            $service.At.ToLocalTime().Date -eq $item.QfeDay
        $corroborated=$at -and $found -and $rowComplete -and $item.CBS -and $item.QFE -and
            $item.QfeDay -and $item.QfeDay -eq $item.CbsDay -and !$conflict -and !$end -and
            (($after -and $canSupplement -and !$relevant) -or
            (!$after -and (!$service -or $service.At -lt $at))) -and $bootTime -and $bootTime -le $now -and
            $at -lt $bootTime -and ($after -or $day -eq $bootTime.ToLocalTime().Date)
        if ($removed) { $outcome='ROLLED_BACK' }
        elseif ($failure) {
            if ($serviceSuccess -or $corroborated -or ($end -and $found -and $rowComplete -and !$conflict)) {
                $outcome='RECOVERED'
            } elseif ($conflict -or (!$end -and !$startOnly)) {
                $outcome=if (!$conflict -and !$found -and !$relevant -and $rowComplete -and $allowSupplement -and
                    $bootTime -and $bootTime -le $now) {
                    'FAILED'
                } else { 'FAILED_REVIEW' }
                $conflict=$true
            }
        }
        # Windows PowerShell 5.1 may serialize a subexpression with no output as {}.
        # 显式写入空值，避免 5.1 将缺少的日期或 KB 导出为空对象。
        $update=[pscustomobject]@{
            KB=$kb; Found=$found; EvidenceKB=$(if ($found) { $actual } else { $null })
            CurrentState=$(if ($item.Conflict) { 'CONFLICT' } elseif ($found) { 'INSTALLED' } else { 'UNKNOWN' })
            EventKB=$(if ($startOnly -or $end.KBs -contains $actual) { $actual } elseif ($end) { $parent } else { $null })
            EvidenceConflict=$conflict; Incomplete=(!$rowComplete)
            QFE=[bool]$item.QFE; CBS=[bool]$item.CBS
            QfeDate=$(if ($item.QfeDay) { $item.QfeDay.ToString('yyyy-MM-dd',[cultureinfo]::InvariantCulture) } else { $null })
            CbsDate=$(if ($item.CbsDay) { $item.CbsDay.ToString('yyyy-MM-dd',[cultureinfo]::InvariantCulture) } else { $null })
            StartedUtc=$(if ($begin) { $begin.At.ToString('o') } else { $null })
            CbsInstalledUtc=$(if ($at) { $at.ToString('o') } else { $null })
            InstalledUtc=$(if ($end) { $end.At.ToString('o') } elseif ($serviceSuccess) { $service.At.ToString('o') } elseif ($corroborated) { $at.ToString('o') } else { $null })
            Precision=$(if ($end) { 'Event19' } elseif ($serviceSuccess) { 'Servicing' } elseif ($corroborated) { 'CBS' } elseif ($day) { 'Day' } else { 'Unknown' })
            Event19=$(if ($end) { $end.Record } else { $null })
            Event43=$(if ($begin) { $begin.Record } else { $null })
        }
        if ($service) {
            $update | Add-Member -NotePropertyMembers @{
                ServicingEvent=$service.Record; ServicingId=$service.Id; ServicingUtc=$service.At.ToString('o'); ServicingState=$service.State
            }
        }
        if ($outcome -eq 'RECOVERED' -and $end -and (Get-KbBootRelation $update $r.BootUtc) -eq 'CONFLICT') {
            $outcome='FAILED_REVIEW'
        }
        if ($outcome) { $update | Add-Member -NotePropertyName InstallOutcome -NotePropertyValue $outcome }
        if ($failure) {
            $update | Add-Member -NotePropertyMembers @{
                FailureId=$failure.Id;FailureRecord=$failure.Record;FailureUtc=$failure.At.ToString('o')
                FailureKB=$(if ($failure.KBs -contains $actual) { $actual } else { $parent })
            }
            # Never copy an arbitrary XML field into a report.
            # 报告只保留格式受限的十六进制或十进制错误码。
            $code=[string]$failure.Code
            if ($code -cmatch '\A0[xX][0-9a-fA-F]{1,8}\z' -or
                ($code -cmatch '\A[0-9]{1,10}\z' -and $null -ne ($code -as [uint32]))) {
                $update | Add-Member -NotePropertyName FailureCode -NotePropertyValue $code
            }
        }
        if ($timeline.Conflict -or $timeline.EarlierBoot -or $startOnly -or $failure -or $removed) {
            $update | Add-Member -NotePropertyName EventOrder -NotePropertyValue ([ordered]@{
                LatestId=$timeline.Latest.Id;LatestRecord=$timeline.Latest.Record
                LatestUtc=$(if ($timeline.Latest) { $timeline.Latest.At.ToString('o') } else { $null })
                BootRecord=$bootRecord.Record;BootEventUtc=$(if ($bootRecord.At) { $bootRecord.At.ToString('o') } else { $null })
                EarlierBoot=$timeline.EarlierBoot
            })
        }
        $update
    }
    foreach ($kb in $allKBs) {
        $actual=$kb
        if ($kb -eq $httpKB) {
            $active=if ("10.0.$($r.Build).$($r.UBR)" -eq $httpBase.HotpatchMinimum) { $httpBase.HotpatchKB }
            foreach ($candidate in $active,$httpBase.SupersedingKB,$httpKB,$httpBase.HotpatchKB) {
                if ($candidate -and ($inventory[$candidate].QFE -or $inventory[$candidate].CBS)) {
                    $actual=$candidate
                    break
                }
            }
        } elseif ($kb -eq $windowsKB) {
            $active=if ($iisBase.HotpatchKB -in 'KB5143994','KB5144098') { $iisBase.HotpatchKB }
            foreach ($candidate in $active,$iisBase.SupersedingKB,$windowsKB,$iisBase.HotpatchKB,$iisBase.AlternateHotpatchKB) {
                if ($candidate -and ($inventory[$candidate].QFE -or $inventory[$candidate].CBS)) {
                    $actual=$candidate
                    break
                }
            }
        } elseif ($kb -eq 'KB5134786' -and $inventory.ContainsKey('KB5143581') -and
            ($inventory['KB5143581'].QFE -or $inventory['KB5143581'].CBS)) { $actual='KB5143581' }
        $row=& $readRow $kb $actual
        # HTTP.sys may target a newer LCU even when IIS is absent. Do not recommend
        # downloading that LCU again if a matching attempt is still unresolved.
        if ($kb -eq $httpKB -and $actual -eq $httpKB -and !$row.Found -and !$row.EvidenceConflict) {
            $candidate=& $readRow $kb $httpBase.TargetKB
            if (!$candidate.Found -and ($candidate.EvidenceConflict -or ($candidate.Event43 -and !$candidate.Event19))) {
                $row=$candidate
            }
        }
        if ($kb -eq $windowsKB -or $kb -eq $httpKB) {
            $isHttp=$kb -eq $httpKB
            $activeBase=if ($isHttp) { $httpBase } else { $iisBase }
            $hot=if ($isHttp) { $actual -in $httpBase.HotpatchKBs } else { $actual -in $iisBase.HotpatchKB,$iisBase.AlternateHotpatchKB }
            $row | Add-Member -NotePropertyName Hotpatch -NotePropertyValue $hot
            if ($isHttp -and !$row.Found) {
                foreach ($id in $httpBase.HotpatchKBs) {
                    if ($inventory[$id].QFE -or $inventory[$id].CBS) { $row.EvidenceConflict=$true }
                }
            }
            # Optional maintenance evidence never enters the required update or reboot plan.
            if (!$isHttp -and $maintenanceOnly) {
                $below=$null -ne $r.UBR -and [long]$r.UBR -lt [long]($iisBase.Minimum.Split('.')[-1]) -and
                    "10.0.$($r.Build).$($r.UBR)" -ne $iisBase.HotpatchMinimum
                $row | Add-Member -NotePropertyName BootRelation -NotePropertyValue (Get-KbBootRelation $row $r.BootUtc)
                $row | Add-Member -NotePropertyName BelowBaseline -NotePropertyValue $below
                $r.IISMaintenance=$row
                continue
            }
            $activation=Get-RestartState @($row) $r.BootUtc $r.Pending
            # /help/5143587 and /help/5143588 require no restart. Match the exact active revision.
            # 仅在热补丁已登记且当前版本完全匹配时免除该补丁的重启要求。
            if ($row.Hotpatch) {
                $activation=if ($actual -eq $activeBase.HotpatchKB -and $row.Found -and !$row.Incomplete -and !$row.EvidenceConflict -and
                    $row.BootRelation -notin 'CONFLICT','START_ONLY' -and $null -ne $r.UBR -and
                    "10.0.$($r.Build).$($r.UBR)" -eq $activeBase.HotpatchMinimum) { 'NOT_REQUIRED' } else { 'UNKNOWN' }
            }
            # A pending rollup does not undo an active, independently verified HTTP.sys fix.
            # 仅在原始补丁与当前运行版本完全匹配，且两条登记的重启顺序均可核实时采用原始证据。
            if ($isHttp -and $row.EvidenceKB -eq $httpBase.SupersedingKB -and $row.BootRelation -eq 'AFTER_BOOT' -and
                "10.0.$($r.Build).$($r.UBR)" -eq $httpBase.Minimum -and ($inventory[$httpKB].QFE -or $inventory[$httpKB].CBS)) {
                $original=& $readRow $httpKB $httpKB
                if ($original.EvidenceKB -eq $httpKB -and (Get-RestartState @($original) $r.BootUtc $r.Pending) -eq 'VERIFIED') {
                    $original | Add-Member -NotePropertyName Hotpatch -NotePropertyValue $false
                    $row=$original
                    $activation='VERIFIED'
                }
            }
            if ($isHttp) { $r.HttpSysUpdates=@($row); $r.HttpSysRestart=$activation }
            else { $r.IISUpdates=@($row); $r.IISRestart=$activation }
        } else { $r.Updates+=$row }
    }
    if ($r.Baseline) {
        $r.Restart=Get-RestartState $r.Updates $r.BootUtc $r.Pending
        if ($r.Restart -eq 'UNKNOWN') { Add-Gap Update '无法证明整机启动晚于所有适用补丁' }
    }
    $r.PatchTimeline=@(Get-NemesPatchTimeline $r)
}


function Get-DllVersion([string]$Path) {
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo((Resolve-LocalPath $Path))
    "$($info.FileMajorPart).$($info.FileMinorPart).$($info.FileBuildPart).$($info.FilePrivatePart)"
}

function Get-DiskEvidence {
    $branches=@()
    if ($r.Net4Installed) { $branches+='4' }
    if ($r.Net35) { $branches+='2' }
    if (!$branches.Count) { return }
    $files = @{}
    foreach ($fw in 'Framework','Framework64') {
        foreach ($branch in $branches) {
            $ver=if ($branch -eq '2') { 'v2.0.50727' } else { 'v4.0.30319' }
            $files["$env:windir\Microsoft.NET\$fw\$ver\System.Web.dll"] = $true
        }
    }
    foreach ($branch in $branches) {
        $dir=if ($branch -eq '2') { "$env:windir\assembly" } else { "$env:windir\Microsoft.NET\assembly" }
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
            $clr = if ($path -match '\\(v?2\.0\.|v2\.0_)') { '2' } else { '4' }
            if ($clr -notin $branches) { continue }
            $safe = Resolve-LocalPath $path -AllowMissing
            if (!(Test-Path -LiteralPath $safe -PathType Leaf -ErrorAction Stop)) { continue }
            $result = Get-VersionResult (Get-DllVersion $safe) $r.Baseline
            $bits = if ($path -match '\\(GAC_64|Framework64)\\') { '64' }
                elseif ($path -match '\\(GAC_32|Framework)\\') { '32' } else { 'MSIL' }
            if (!$result.Version.StartsWith("$clr.") -or $result.State -eq 'UNKNOWN') {
                $result.State='UNKNOWN'
                Add-Gap DLL 'DLL 文件版本与可核实的分支不一致'
            }
            $r.Disk.Add([pscustomobject]@{Path=$safe; CLR=$clr; Bits=$bits; Version=$result.Version; Minimum=$result.Minimum; State=$result.State})
        } catch { Add-Gap DLL 'System.Web.dll 读取失败' }
    }
    foreach ($branch in $branches) {
        foreach ($bit in '32','64') {
            if ($bit -eq '64' -and ![Environment]::Is64BitOperatingSystem) { continue }
            if (!@($r.Disk | Where-Object { $_.CLR -eq $branch -and $_.Bits -in $bit,'MSIL' }).Count) {
                Add-Gap DLL "缺少 CLR$branch $bit 位 System.Web.dll 证据"
            }
        }
    }
}

function Read-SafeXml($Path,[long]$MaxChars=16777216) {
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = $MaxChars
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

# Report explicit declarations only. Shared or external config, encrypted values
# and inheritance require manual review. No configuration content is exported.
function Get-DeclaredAuthorization($Node,[bool]$Native) {
    $state=$null
    foreach ($item in $Node.SelectNodes('*')) {
        if ($Native) {
            if ($item.LocalName -ceq 'clear') { $state=$null; continue }
            if ($item.LocalName -cne 'add') { return $null }
            $action=$item.GetAttribute('accessType')
        } else { $action=$item.LocalName }
        $users=$item.GetAttribute('users').Trim()
        $roles=$item.GetAttribute('roles').Trim()
        if (!$users -and !$roles) { return $null }
        if ($action -eq 'allow') { $restricted=$users -ne '*' -or !!$roles -or !!$item.GetAttribute('verbs') }
        elseif ($action -eq 'deny') { $restricted=$true }
        else { return $null }
        $state=$state -or $restricted
    }
    return $state
}

function Add-ExposureConfig($State,$Xml) {
    if (!$Xml.SelectSingleNode('/configuration')) { throw 'configuration' }
    $State.Configs++
    $localKeys=@{}
    $incomplete=$false
    foreach ($scope in $Xml.SelectNodes('/configuration | /configuration/location')) {
        foreach ($node in $scope.SelectNodes('system.web/authentication | system.web/authorization | system.web/machineKey | system.webServer/security/authorization')) {
            if ($node.HasAttribute('configSource') -or $node.HasAttribute('configProtectionProvider') -or
                $node.SelectSingleNode("*[local-name()='EncryptedData']")) {
                $incomplete=$true
                continue
            }
            switch ($node.LocalName) {
                'authentication' {
                    $mode=$node.GetAttribute('mode')
                    if ($mode -eq 'forms') { $State.FormsAuth=$true }
                    elseif ($mode -in 'none','windows','passport') { if (!$State.FormsAuth) { $State.FormsAuth=$false } }
                    else { $incomplete=$true }
                }
                'authorization' {
                    $value=Get-DeclaredAuthorization $node ($node.ParentNode.LocalName -ceq 'security')
                    if ($null -eq $value) { $incomplete=$true }
                    else { $State.UrlAuthorization=$State.UrlAuthorization -or $value }
                }
                'machineKey' {
                    foreach ($field in 'validationKey','decryptionKey') {
                        if (!$node.HasAttribute($field)) { continue }
                        $value=$node.GetAttribute($field).Trim()
                        if ($value -match '^AutoGenerate(?:,|\z)') { $State.Auto=$true }
                        elseif (($field -eq 'validationKey' -and $value -cmatch '^(?:[0-9a-fA-F]{2}){20,64}\z') -or
                            ($field -eq 'decryptionKey' -and $value.Length -in 16,32,48,64 -and $value -cmatch '^[0-9a-fA-F]+\z')) {
                            # Compare only across distinct files. Hashes stay local to this scan.
                            $sha=[Security.Cryptography.SHA256]::Create()
                            try {
                                $hash=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($value.ToUpperInvariant())))
                                $localKeys[$hash]=$true
                            } finally { $sha.Dispose() }
                        } else { $incomplete=$true }
                    }
                }
            }
        }
    }
    foreach ($hash in $localKeys.Keys) {
        if ($State.Seen.ContainsKey($hash)) { $State.Shared=$true }
        $State.Seen[$hash]=$true
    }
    if ($incomplete) { $State.Gaps++ }
}

function Get-ExposureEvidence {
    $state=@{Configs=0;Gaps=0;Seen=@{}}
    if ($r.IISEvidence -contains 'applicationHost.config' -and !(Test-Expired)) {
        try { Add-ExposureConfig $state (Read-SafeXml "$env:windir\System32\inetsrv\config\applicationHost.config") }
        catch { $state.Gaps++ }
    } elseif ($r.IISInstalled -eq $true) { $state.Gaps++ }
    $left=16MB
    $i=0
    foreach ($root in $webDirs.Keys) {
        if ($i -ge 256 -or $left -le 0 -or (Test-Expired)) { $state.Gaps+=$webDirs.Count-$i; break }
        $i++
        try {
            $path=Resolve-LocalPath ([IO.Path]::Combine($root,'web.config')) -AllowMissing
            if (![IO.File]::Exists($path)) {
                if ([IO.Directory]::Exists($path)) { throw 'directory' }
                continue
            }
            $size=[IO.FileInfo]::new($path).Length
            if ($size -gt 2MB -or $size -gt $left) { throw 'size' }
            $left-=$size
            Add-ExposureConfig $state (Read-SafeXml $path 2097152)
        } catch { $state.Gaps++ }
    }
    $mode=if ($state.Shared) { 'SHARED' } elseif ($state.Seen.Count) { 'EXPLICIT' }
        elseif ($state.Auto -and !$state.Gaps) { 'AUTO' } else { 'UNKNOWN' }
    $result=[ordered]@{MachineKey=$mode;Configs=$state.Configs;Gaps=$state.Gaps}
    foreach ($field in 'FormsAuth','UrlAuthorization') {
        $result[$field]=if ($state[$field]) { 'ENABLED' }
            elseif ($state.Gaps -or $null -eq $state[$field]) { 'UNKNOWN' } else { 'DISABLED' }
    }
    if ($state.Gaps) { Add-Gap IIS '部分认证、授权或 MachineKey 配置不可读、引用外部配置或超限' }
    $r.Exposure=$result
}

# Optional, local UTF-8 lists. Parsing is exact, bounded and independent of the
# built-in indicators. Never submit data from these files to event service XPath.
function ConvertTo-LocalIocIP([string]$Text) {
    if ($Text.Length -gt 45 -or $Text -cnotmatch '^[0-9a-fA-F:.]+\z') { return }
    if ($Text.Contains('.') -and $Text.Substring($Text.LastIndexOf(':')+1) -cnotmatch '^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}\z') { return }
    if (!$Text.Contains(':') -and !$Text.Contains('.')) { return }
    $address=$null
    if (![Net.IPAddress]::TryParse($Text,[ref]$address)) { return }
    if ($address.IsIPv4MappedToIPv6) { $address=$address.MapToIPv4() }
    return $address.ToString()
}

function ConvertTo-LocalIocDomain([string]$Text) {
    $name=$Text -creplace '\.\z',''
    if ($name.Length -gt 253 -or !$name.Contains('.') -or $name -cnotmatch '[A-Za-z]' -or
        $name -cnotmatch '^[0-9a-zA-Z.-]+\z') { return }
    foreach ($part in $name.Split('.')) {
        if (!$part -or $part.Length -gt 63 -or $part.StartsWith('-') -or $part.EndsWith('-')) { return }
    }
    return $name.ToLowerInvariant()
}

function Test-LocalIocIP([string]$Address) {
    if (!$script:NemesLocalIocs.IPs.Count) { return $false }
    $key=ConvertTo-LocalIocIP $Address
    return !!$key -and $script:NemesLocalIocs.IPs.Contains($key)
}

function Test-LocalIocDomain([string]$Name) {
    if (!$script:NemesLocalIocs.Domains.Count) { return $false }
    $key=ConvertTo-LocalIocDomain $Name
    return !!$key -and $script:NemesLocalIocs.Domains.Contains($key)
}

function Add-LocalIocHit { $r.IocSummary.Hits++ }

function Load-LocalIocs([string]$Directory=$PSScriptRoot) {
    $script:NemesLocalIocs=@{}
    $r.IocSummary=[ordered]@{IPs=0;Domains=0;Hashes=0;Hits=0;Rejected=0}
    $names=@{IPs='ip';Domains='domain';Hashes='sha256'}
    foreach ($kind in $names.Keys) {
        $set=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $script:NemesLocalIocs[$kind]=$set
        try {
            $path=Resolve-LocalPath ([IO.Path]::Combine($Directory,('ioc-'+$names[$kind]+'.txt'))) -AllowMissing
            if (![IO.File]::Exists($path)) {
                if ([IO.Directory]::Exists($path)) { throw 'directory' }
                continue
            }
            $file=[IO.File]::Open((Resolve-LocalPath $path),'Open','Read','Read')
            try {
                if ($file.Length -gt 1MB) { throw 'size' }
                $bytes=[byte[]]::new($file.Length)
                $offset=0
                while ($offset -lt $bytes.Length) {
                    $n=$file.Read($bytes,$offset,$bytes.Length-$offset)
                    if (!$n) { throw 'truncated' }
                    $offset+=$n
                }
                $text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes).TrimStart([char]0xFEFF)
            } finally { $file.Dispose() }
            $lines=0
            if ($text.EndsWith("`n")) { $text=$text.Substring(0,$text.Length-1) }
            foreach ($line in $text.Split([char]10)) {
                if (++$lines -gt 16384) { $r.IocSummary.Rejected++; break }
                $item=$line.Trim()
                if (!$item -or $item.StartsWith('#')) { continue }
                $key=switch ($kind) {
                    IPs { ConvertTo-LocalIocIP $item }
                    Domains { ConvertTo-LocalIocDomain $item }
                    Hashes { if ($item -cmatch '^[A-Fa-f0-9]{64}\z') { $item.ToUpperInvariant() } }
                }
                if (!$key -or ($set.Count -ge 8192 -and !$set.Contains($key))) { $r.IocSummary.Rejected++ }
                else { [void]$set.Add($key) }
            }
        } catch { $r.IocSummary.Rejected++ }
        $r.IocSummary[$kind]=$set.Count
    }
    if ($r.IocSummary.Rejected) { Add-Gap File '部分本地情报文件或条目不可读、无效或超限，已跳过' }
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
    if ($comp.ASPNET45 -eq 1 -or $comp.ASPNET -eq 1) { $r.AspNet='有相关配置'; $r.AspNetFeature=$true }
    elseif ($comp.ASPNET45 -eq 0 -and $comp.ASPNET -eq 0) { $r.AspNetFeature=$false }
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
            if ($role.Name -eq 'IIS-WebServer') { $r.WebServerFeatureInstalled=$r.WebRoleInstalled }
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

function Get-IisLogFormat($Options) {
    $enabled=([string]$Options.enabled).Trim()
    if ($enabled -in 'false','0') { return '已关闭' }
    if ($enabled -notin 'true','1') { return '未知' }
    $format=([string]$Options.logFormat).Trim()
    switch ($format) {
        '0' { return 'IIS' }
        '1' { return 'NCSA' }
        '3' { return 'Custom' }
    }
    if ($format -in 'IIS','NCSA') { return $format.ToUpperInvariant() }
    if ($format -eq 'Custom') { return 'Custom' }
    if ($format -notin '2','W3C') { return '未知' }
    # logTargetW3C is a flag set. Only File (1) and File + ETW (3) produce a log file.
    # 仅文件或文件与 ETW 双目标会产生可供离线检查的文本日志。
    switch -Regex (([string]$Options.logTargetW3C).Trim()) {
        '^(1|File)$' { return 'W3C' }
        '^(2|ETW)$' { return 'W3C 仅输出到 ETW' }
        '^(3|File\s*,\s*ETW|ETW\s*,\s*File)$' { return 'W3C (File + ETW)' }
        default { return '无法确认 W3C 日志输出目标' }
    }
}

# Read the pool switch only. Never include worker command lines in the report.
# 仅读取应用池名。报告不保存进程命令行。
function Get-IisWorkerPool([string]$ParentCommandLine) {
    if ($ParentCommandLine -notmatch '^\s*(?:"(?:[^"\r\n]*[\\/])?w3wp\.exe"|(?:\S*[\\/])?w3wp\.exe)\s+-ap\s+(?:"([^"\r\n]{1,128})"|([^\s"]{1,128}))(?:\s|$)') { return }
    if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
}

function Get-IisPoolWorkers {
    $byPool=@{}
    if ($r.W3SVC -eq 'Running') {
        try {
            $workers=Get-CimInstance -ClassName Win32_Process -Filter "Name='w3wp.exe'" -Property ProcessId,CommandLine -OperationTimeoutSec 15 -ErrorAction Stop
            foreach ($worker in $workers) {
                $poolName=Get-IisWorkerPool $worker.CommandLine
                if ($poolName) {
                    if (!$byPool.ContainsKey($poolName)) { $byPool[$poolName]=@() }
                    $byPool[$poolName]+=[uint32]$worker.ProcessId
                }
            }
        } catch { return @{} }
    }
    return $byPool
}

function Get-IisPool($Pools,$Site,$App) {
    $poolName='DefaultAppPool'
    foreach ($source in $App,$Site.SelectSingleNode('applicationDefaults'),$Site.ParentNode.SelectSingleNode('applicationDefaults')) {
        if ($source -and $source.HasAttribute('applicationPool')) { $poolName=$source.GetAttribute('applicationPool'); break }
    }
    $details=@{Name=$poolName;CLR='Unknown';Bits='Unknown';Pipeline='Unknown'}
    if (!$Pools) { return $details }
    $entry=$null
    foreach ($candidate in $Pools.SelectNodes('add')) {
        if ($candidate.GetAttribute('name') -eq $poolName) { $entry=$candidate; break }
    }
    if (!$entry) { return $details }
    $values=@{enable32BitAppOnWin64='false';managedPipelineMode='Integrated';managedRuntimeVersion='Unknown'}
    foreach ($source in $Pools.SelectSingleNode('applicationPoolDefaults'),$entry) {
        if ($source) {
            foreach ($key in 'enable32BitAppOnWin64','managedRuntimeVersion','managedPipelineMode') {
                if ($source.HasAttribute($key)) { $values[$key]=$source.GetAttribute($key) }
            }
        }
    }
    if ($values.managedRuntimeVersion -in 'v2.0','v4.0') { $details.CLR=$values.managedRuntimeVersion.ToLowerInvariant() }
    elseif ($values.managedRuntimeVersion -eq '') { $details.CLR='None' }
    if (![Environment]::Is64BitOperatingSystem -or $values.enable32BitAppOnWin64 -in 'true','1') { $details.Bits='32' }
    elseif ($values.enable32BitAppOnWin64 -in 'false','0') { $details.Bits='64' }
    if ($values.managedPipelineMode -in 'Integrated','0') { $details.Pipeline='integratedmode' }
    elseif ($values.managedPipelineMode -in 'Classic','1') { $details.Pipeline='classicmode' }
    return $details
}

function Test-IisClassicHandler($Node,$Pool) {
    if ($Node.GetAttribute('type') -notlike 'System.Web.*' -and
        $Node.GetAttribute('scriptProcessor') -notlike '*aspnet_isapi.dll*') { return $false }
    $ok=$true
    foreach ($token in $Node.GetAttribute('preCondition').Split(',')) {
        $flag=$token.Trim()
        if (!$flag) { continue }
        if ($flag -in 'runtimeVersionv2.0','runtimeVersionv4.0') { $value=$Pool.CLR; $expected=$flag.Substring(14) }
        elseif ($flag -in 'bitness32','bitness64') { $value=$Pool.Bits; $expected=$flag.Substring(7) }
        elseif ($flag -in 'integratedMode','classicMode') { $value=$Pool.Pipeline; $expected=$flag }
        else { $ok=$null; continue }
        if ($value -eq 'Unknown') { $ok=$null }
        elseif ($value -ne $expected) { return $false }
    }
    return $ok
}

function Merge-IisHandlers($Mappings,$Root,$Scope,$Target,$Pool) {
    $locations=foreach ($location in $Root.SelectNodes('location')) {
        $path=$location.GetAttribute('path').Trim('/')
        $prefix=if (!$path -or $path -eq '.') { $Scope } else { "$Scope/$path".TrimStart('/') }
        if ($prefix -eq $Target -or ((!$prefix -or $Target.StartsWith("$prefix/",[StringComparison]::OrdinalIgnoreCase)) -and
            $location.GetAttribute('inheritInChildApplications') -notin 'false','0')) {
            [pscustomobject]@{Depth=$prefix.Length;Location=$location}
        }
    }
    $sections=@($Root)
    foreach ($item in ($locations | Sort-Object Depth)) { $sections+=$item.Location }
    foreach ($section in $sections) {
        $handlers=$section.SelectSingleNode('system.webServer/handlers')
        if (!$handlers) { continue }
        if ($handlers.HasAttribute('configSource')) { return $false }
        foreach ($op in $handlers.SelectNodes('*')) {
            $key=$op.GetAttribute('name')
            if ($op.LocalName -eq 'clear') { $Mappings.Clear() }
            elseif ($key -and $op.LocalName -eq 'remove') { $Mappings.Remove($key) }
            elseif ($key -and $op.LocalName -eq 'add' -and !$Mappings.ContainsKey($key)) {
                $Mappings[$key]=Test-IisClassicHandler $op $Pool
            } else { return $false }
        }
    }
    return $true
}

function Get-IisAppMapping($Site,$App,$Pool,$Budget) {
    $name=$Site.GetAttribute('name')
    $path=$App.GetAttribute('path').TrimEnd('/')
    if (!$name -or !$App.HasAttribute('path')) { return $null }
    $target=$name+$path
    $map=@{}
    if (!(Merge-IisHandlers $map $Site.OwnerDocument.DocumentElement '' $target $Pool)) { return $null }
    # Read only explicit local roots, never configSource or remote shares.
    # 仅读取已配置的本机根目录。外部引用、缺失的继承层和共享路径均待核实。
    $current=''
    foreach ($segment in $path.Split('/')) {
        if ($segment) { $current+="/$segment" }
        $vdir=$null
        foreach ($ancestor in $Site.SelectNodes('application')) {
            if ($ancestor.GetAttribute('path').TrimEnd('/') -eq $current) {
                $vdir=$ancestor.SelectSingleNode('virtualDirectory[not(@path) or @path="/"]')
                break
            }
        }
        if (!$vdir) { return $null }
        try {
            $folder=Resolve-LocalPath ([Environment]::ExpandEnvironmentVariables($vdir.GetAttribute('physicalPath')))
            if ($folder.Length -le 3 -or ![IO.Directory]::Exists($folder)) { return $null }
            $file=Resolve-LocalPath ([IO.Path]::Combine($folder,'web.config')) -AllowMissing
            if (!(Test-Path -LiteralPath $file -ErrorAction Stop)) { continue }
            $size=[IO.FileInfo]::new($file).Length
            if ($size -gt 1MB -or $size -gt $Budget.Remaining) { return $null }
            $Budget.Remaining-=$size
            $root=(Read-SafeXml $file).DocumentElement
            if ($root.LocalName -ne 'configuration' -or !(Merge-IisHandlers $map $root ($name+$current) $target $Pool)) { return $null }
        } catch { return $null }
    }
    if ($map.Values -contains $true) { return $true }
    if ($map.Values -contains $null) { return $null }
    return $false
}

function Get-IisDependencies($Xml) {
    $workers=Get-IisPoolWorkers
    $pools=$Xml.SelectSingleNode('/configuration/system.applicationHost/applicationPools')
    $budget=@{Remaining=16MB}
    foreach ($site in $Xml.SelectNodes('/configuration/system.applicationHost/sites/site')) {
        foreach ($app in $site.SelectNodes('application')) {
            if ($r.Applications.Count -ge 512 -or ($timer -and (Test-Expired))) {
                Add-Gap IIS '应用依赖检查达到数量或时间上限'
                return
            }
            $pool=Get-IisPool $pools $site $app
            $mapped=Get-IisAppMapping $site $app $pool $budget
            $pids=@()
            if ($workers.ContainsKey($pool.Name)) { $pids=$workers[$pool.Name] }
            $state=if ($pids.Count) { 'WORKER','观察到工作进程','Worker observed' }
                elseif ($r.W3SVC -eq 'Stopped') { 'SERVICE_STOPPED','W3SVC 已停止','W3SVC stopped' }
                else { 'UNKNOWN','未确认运行状态','Runtime unverified' }
            $mapping=if ($mapped) { 'CONFIGURED','检出经典 ASP.NET 映射','Classic ASP.NET mapping found' }
                elseif ($null -eq $mapped) { 'UNKNOWN','映射或继承关系未核实','Mapping or inheritance unverified' }
                else { 'NOT_OBSERVED','未见匹配的经典 ASP.NET 映射','No matching classic ASP.NET mapping observed' }
            $advice=switch ($pool.CLR) {
                'v2.0' { '已配置 CLR 2。核实 .NET 2.0–3.5 依赖及适用更新，停用前先验证迁移。','CLR 2 configured. Review .NET 2.0-3.5 dependencies and updates. Test migration before disabling it.' }
                'v4.0' { '已配置 CLR 4。按实际 .NET 4.x 分支核对适用更新。','CLR 4 configured. Check updates for the installed .NET 4.x branch.' }
                'None' { '无托管代码模式。核实原生映射及其他应用依赖。','No managed code mode. Check native mappings and other application dependencies.' }
                default { '核实应用池、运行时设置及继承配置。','Check the application pool, runtime and inherited settings.' }
            }
            $r.Applications.Add([pscustomobject]@{
                SiteId=$site.GetAttribute('id');Site=$site.GetAttribute('name');Path=$app.GetAttribute('path')
                Pool=$pool.Name;CLR=$pool.CLR;Bits=$pool.Bits;State=$state[0];StateZh=$state[1];StateEn=$state[2];WorkerPids=$pids
                Mapping=$mapping[0];MappingZh=$mapping[1];MappingEn=$mapping[2];AdviceZh=$advice[0];AdviceEn=$advice[1]
            })
        }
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
        else { $r.W3CLogging='不适用'; $r.W3CState='NOT_APPLICABLE'; $r.AspNet='未检出 IIS 配置' }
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
    if ($sites -and $sites.HasAttribute('configSource')) { return }
    $centralMode = ([string]$central.centralLogFileMode).Trim()
    if ($central -and $central.HasAttribute('configSource')) { $centralMode='未知' }
    elseif ($centralMode -in '','0','Site') { $centralMode=$null }
    elseif ($centralMode -in '1','CentralBinary') { $centralMode='CentralBinary' }
    elseif ($centralMode -in '2','CentralW3C') { $centralMode='CentralW3C' }
    else { $centralMode='未知' }
    if ($centralMode -in 'CentralW3C','CentralBinary') {
        $childName=if ($centralMode -eq 'CentralW3C') { 'centralW3CLogFile' } else { 'centralBinaryLogFile' }
        $target=$central.SelectSingleNode($childName)
        if ($target -and $target.HasAttribute('enabled')) {
            $enabled=$target.GetAttribute('enabled').Trim()
            if ($enabled -in 'false','0') { $centralMode='已关闭' }
            elseif ($enabled -notin 'true','1') { $centralMode='未知' }
        }
    }
    if ($centralMode -eq '未知') { Add-Gap IISLog '无法识别 IIS 日志配置' }
    elseif ($centralMode -eq '已关闭') { Add-Gap IISLog 'IIS 集中日志已关闭' }
    elseif ($centralMode) { Add-Gap IISLog '集中日志模式，需核对额外日志路径' }
    $w3cCount=0; $etwOnly=0; $otherFormat=$false; $unknown=$null
    foreach ($site in $xml.SelectNodes('/configuration/system.applicationHost/sites/site')) {
        foreach ($vdir in $site.SelectNodes('application/virtualDirectory')) {
            Add-Root $webDirs $vdir.physicalPath 'Web'
        }
        $opts=@{directory='%SystemDrive%\inetpub\logs\LogFiles';enabled='true';logFormat='W3C';logTargetW3C='File'}
        foreach ($node in $sites.SelectSingleNode('siteDefaults/logFile'),$site.SelectSingleNode('logFile')) {
            if (!$node) { continue }
            foreach ($attr in 'directory','enabled','logFormat','logTargetW3C') {
                if ($node.HasAttribute($attr)) { $opts[$attr]=$node.GetAttribute($attr) }
            }
        }
        $mode=if ($centralMode) { $centralMode } else { Get-IisLogFormat $opts }
        # Count configured W3C sites before looking for any log directories.
        # 先根据有效配置判断 W3C，目录或日志不存在只影响审计覆盖。
        $active=if ($mode -in 'W3C','W3C (File + ETW)','W3C 仅输出到 ETW','CentralW3C') { $true }
            elseif ($mode -notin '未知','无法确认 W3C 日志输出目标') { $false }
        if ($active) { $w3cCount++ }
        $r.Sites.Add([pscustomobject]@{Name=$site.GetAttribute('name'); Id=$site.id; Apps=$site.SelectNodes('application').Count; LogFormat=$mode;LogFormatEn=(Get-CheckEnglish $mode);W3CEnabled=$active})
        if ($centralMode) { continue }
        if ($mode -eq 'W3C 仅输出到 ETW') {
            $etwOnly++; Add-Gap IISLog 'W3C 仅输出到 ETW，未采集事件跟踪数据'; continue
        }
        if ($mode -eq '无法确认 W3C 日志输出目标') {
            $unknown=$mode; Add-Gap IISLog $mode; continue
        }
        if ($mode -eq '未知') { $unknown=$mode; Add-Gap IISLog '无法识别 IIS 日志配置'; continue }
        if ($mode -eq '已关闭') { Add-Gap IISLog '站点日志已关闭'; continue }
        if ($mode -notin 'W3C','W3C (File + ETW)') { $otherFormat=$true; Add-Gap IISLog '站点使用非 W3C 格式'; continue }
        if ($site.id -notmatch '^\d+$') { Add-Gap IISLog '站点缺少有效 ID'; continue }
        Add-Root $logDirs "$($opts.directory)\W3SVC$($site.id)" 'IISLog'
    }
    $logging=if ($centralMode -eq 'CentralW3C') { 'ENABLED',$true,'集中模式 CentralW3C' }
        elseif ($centralMode -eq 'CentralBinary') { 'NON_W3C',$false,'集中模式 CentralBinary' }
        elseif ($centralMode -eq '已关闭') { 'DISABLED',$false,'已关闭' }
        elseif ($centralMode) { 'UNKNOWN',$null,'未知' }
        elseif (!$r.Sites.Count) { 'NO_SITES',$null,'未配置站点' }
        elseif ($w3cCount) {
            $state=if ($w3cCount -eq $r.Sites.Count) { 'ENABLED' } else { 'MIXED' }
            $text=if ($etwOnly -eq $r.Sites.Count) { 'W3C 仅输出到 ETW' } else { "$w3cCount / $($r.Sites.Count) 个站点配置 W3C" }
            $state,$true,$text
        }
        elseif ($unknown) { 'UNKNOWN',$null,$unknown }
        elseif ($otherFormat) { 'NON_W3C',$false,'非 W3C 格式' }
        else { 'DISABLED',$false,'已关闭' }
    $r.W3CState=$logging[0]; $r.W3CEnabled=$logging[1]; $r.W3CLogging=$logging[2]
    if (!$r.Sites.Count) { Add-Gap IIS '没有可核对的站点配置' }
    Get-IisDependencies $xml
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

function Test-StagedAlias([string]$Path) {
    return $Path -match '^(?:[a-z]:[/\\]programdata|%programdata%)[/\\](?:[^/\\\r\n]+[/\\])*(?:iis|iisadmin(?:\.exe)?|dllhost|dll|sihosts)\.exe$'
}

function Test-StagedProgram([string]$Path,[switch]$FromWorker) {
    # AppData alone is weak evidence for legitimate per-user update tasks.
    # 用户更新任务经常在 AppData 中运行。仅有这个目录时需有 IIS 父进程证据。
    if ($FromWorker -and $Path -match '^(?:[a-z]:)?(?:[/\\][^/\\"]*)*[/\\]appdata[/\\][^"\r\n]{1,240}\.(?:exe|ps1|cmd|bat|vbs|hta|js|wsf|scr|com)$') { return $true }
    return $Path -match '^(?:(?:[a-z]:)?(?:[/\\][^/\\"]*)*[/\\](?:temp|users[/\\]public|inetpub[/\\]wwwroot)|%(?:temp|tmp|public)%)[/\\][^"\r\n]{1,240}\.(?:exe|ps1|cmd|bat|vbs|hta|js|wsf|scr|com)$' -or (Test-StagedAlias $Path)
}

function Test-ChildArguments([string]$Name, [string]$CommandLine, [switch]$Task) {
    # Inspect one argument at a time. A directory and another file are not one program path.
    # 逐个解析参数，不能把临时目录与后续无关文件拼成程序路径。
    $tokens=[regex]::Matches($CommandLine,'"[^"\r\n]*"|[^\s"]+')
    if (!$tokens.Count) { return $false }
    $launcher=$Name -replace '\.exe$',''
    $first=($tokens[0].Value.Trim('"') -replace '^.*[\\/]','') -replace '\.exe$',''
    $i=[int]($first -eq $launcher)
    if ($launcher -eq 'cmd') {
        while ($i -lt $tokens.Count -and $tokens[$i].Value.Trim('"') -notin '/c','/k') { $i++ }
        $i++
        if ($i -lt $tokens.Count -and $tokens[$i].Value.Trim('"') -eq 'call') { $i++ }
        if ($i -ge $tokens.Count) { return $false }
        $target=$tokens[$i].Value.Trim('"')
        if (Test-StagedProgram -FromWorker:(!$Task) $target) { return $true }
        $launcher=($target -replace '^.*[\\/]','') -replace '\.exe$',''
        if ($launcher -notin 'powershell','pwsh','powershell_ise') { return $false }
        $i++
    }
    if ($launcher -in 'powershell','pwsh','powershell_ise') {
        # Script parameters and command text after -File/-Command are not launcher switches.
        # 脚本参数和命令正文中的文字不等于解释器的启动选项。
        while ($i -lt $tokens.Count) {
            $token=$tokens[$i].Value.Trim('"')
            $i++
            $flag,$inline=$token -split ':',2
            if ($flag -in '-enc','-encodedcommand') {
                return ($inline -or ($i -lt $tokens.Count -and $tokens[$i].Value.Trim('"')))
            }
            if ($flag -in '-file','-f','-command','-c') {
                if ($inline) { return (Test-StagedProgram -FromWorker:(!$Task) $inline) }
                return ($i -lt $tokens.Count -and (Test-StagedProgram -FromWorker:(!$Task) $tokens[$i].Value.Trim('"')))
            }
            if ($flag -in '-executionpolicy','-ep','-windowstyle','-w','-inputformat','-outputformat','-workingdirectory','-configurationname') {
                if (!$inline) { $i++ }
            } elseif (!$token.StartsWith('-')) { return (Test-StagedProgram -FromWorker:(!$Task) $token) }
        }
        return $false
    }
    if ($launcher -in 'cscript','wscript') {
        while ($i -lt $tokens.Count -and $tokens[$i].Value.Trim('"').StartsWith('//')) { $i++ }
        return ($i -lt $tokens.Count -and (Test-StagedProgram -FromWorker:(!$Task) $tokens[$i].Value.Trim('"')))
    }
    $remote=$launcher -in 'mshta','regsvr32','rundll32','certutil','bitsadmin'
    for (; $i -lt $tokens.Count; $i++) {
        $token=$tokens[$i].Value.Trim('"')
        if ((Test-StagedProgram -FromWorker:(!$Task) $token) -or ($remote -and $token -match 'https?://')) { return $true }
    }
    return $false
}

function Add-ChildObservation([string]$Image, [string]$CommandLine, $ChildId, [datetime]$At, $Reference, $ParentGuid, $Record, $WorkerId) {
    # Do not export command lines. A tool name by itself is inventory, not proof of abuse.
    # 命令行仅在内存中核对。单独的工具名只进入普通清单，保留同一工作进程的关联分析。
    $name=$Image -replace '^.*[\\/]', ''
    if (!$name) { return }
    $tool=Test-ChildName $name
    $unusualPath=$Image -match '[\\/](?:Temp|Users[\\/]Public|AppData)[\\/]'
    $kind='Inventory'
    if (Test-StagedAlias $Image) {
        $kind='Process'; $reason='子进程映像位于 ProgramData，文件名与已知活动相符，需核对签名与哈希'
    } elseif ($unusualPath) {
        $kind='Process'; $reason='子进程映像位于临时、公共或用户数据目录'
    } elseif ($name -eq 'vbc.exe') {
        $reason='VB 编译器，可由正常页面编译触发'
    } elseif (!$tool) { return }
    elseif (Test-ChildArguments $name $CommandLine) {
        $kind='Process'; $reason='工具调用同时出现编码命令、临时目录程序或异常远程参数'
    } else { $reason='仅观察到工具启动，未取得其他异常证据' }

    # A compiler can be suspicious on its own but cannot also supply a separate child.
    # 编译器本身可能需要复核，不能再充当同一组关联中的独立子进程。
    if ($ParentGuid) {
        if ($name -eq 'vbc.exe') { Add-Trace $ParentGuid Compiler $At $Record $ChildId }
        elseif ($kind -eq 'Process') { Add-Trace $ParentGuid Child $At $Record $ChildId }
    }
    # Sysmon and Security use decimal and hexadecimal PIDs respectively.
    # 同一进程可能出现在多种审计源中，按名称、进程号和启动时间合并重复观察。
    $number=$ChildId -as [uint32]
    if ($null -ne $processHits -and $number) {
        $key="$number|$name"
        $prev=$processHits[$key]
        if ($prev -and [math]::Abs(($At-$prev.At).TotalSeconds) -le 2 -and
            ($prev.Kind -eq 'Process' -or $kind -eq 'Inventory')) { return }
        $processHits[$key]=@{At=$At;Kind=$kind}
    }
    $details=$null
    if ($kind -eq 'Process') {
        $details=[ordered]@{Signal='Child'}
        $workerNumber=$WorkerId -as [uint32]
        if ($workerNumber) { $details.WorkerPID=$workerNumber }
        if ($ParentGuid) {
            $details.WorkerGuid=$ParentGuid
            if ($processHits["Site:$ParentGuid"]) { $details.SiteId=$processHits["Site:$ParentGuid"] }
        }
        if ($number) { $details.ChildPID=$number }
    }
    Add-Finding $kind "w3wp.exe 启动 $name，$reason" $Reference $At.ToString('o') $details
}

# Match only the IIS worker's own pool option. Never export command lines.
function Get-TracePoolSite([string]$ParentCommandLine) {
    $pool=Get-IisWorkerPool $ParentCommandLine
    if (!$pool) { return }
    if (!$processHits.ContainsKey('PoolSites')) {
        $map=@{}
        if (!$r.Gaps['IIS | 应用依赖检查达到数量或时间上限'] -and !$r.Gaps['IIS | 配置引用外部文件，未展开']) {
            foreach ($app in $r.Applications) {
                if (!$app.Pool) { continue }
                $site=$app.SiteId -as [uint32]
                if (!$map.ContainsKey($app.Pool)) { $map[$app.Pool]=$site }
                elseif ($map[$app.Pool] -ne $site) { $map[$app.Pool]=0 }
            }
        }
        $processHits.PoolSites=$map
    }
    $processHits.PoolSites[$pool]
}

function Get-WorkerGuid([string]$Text, $Record, $Channel, $WorkerId) {
    $value=[guid]::Empty
    $valid=[guid]::TryParseExact($Text,'B',[ref]$value) -or [guid]::TryParseExact($Text,'D',[ref]$value)
    if (!$valid -or $value -eq [guid]::Empty -or !$Record) {
        Add-Gap $Channel '工作进程审计记录缺少有效的进程标识或记录号'
        return
    }
    $guid=$value.ToString('B')
    # A single GUID cannot describe two known worker PIDs. Preserve standalone findings.
    # 同一标识对应两个工作进程号时停止关联，保留单项线索。
    if ($null -ne $processHits) {
        $key="Worker:$guid"
        $number=$WorkerId -as [uint32]
        if ($processHits.ContainsKey($key)) {
            if (!$processHits[$key]) { return }
            if ($number -and $number -ne $processHits[$key]) {
                $processHits[$key]=0
                $traces.Remove($guid)
                Add-Gap $Channel '工作进程审计记录缺少有效的进程标识或记录号'
                return
            }
        } elseif ($number) { $processHits[$key]=$number }
    }
    $guid
}

function Add-Trace($Guid, $Type, [datetime]$At, [uint64]$Record, $ChildId) {
    if (!$traces.ContainsKey($Guid)) { $traces[$Guid]=[Collections.Generic.List[object]]::new() }
    $traces[$Guid].Add([pscustomobject]@{ Type=$Type; At=$At; Record=$Record; ChildId=$ChildId })
}

function Find-Correlations {
    # A review threshold, not proof of exploitation. Only correlate within the same Sysmon process identity.
    # 仅按同一 Sysmon 进程标识关联事件。达到阈值需复核，不能直接确认入侵。
    foreach ($guid in $traces.Keys) {
        $starts=@{}
        $compilers=[Collections.Generic.Queue[object]]::new()
        $sources=$null
        $lastStart=$null
        $lead=$null
        $workerNumber=if ($null -ne $processHits) { $processHits["Worker:$guid"] }
        foreach ($t in ($traces[$guid] | Sort-Object At,Record)) {
            $childNumber=[uint32]0
            if ([uint32]::TryParse([string]$t.ChildId,[ref]$childNumber) -and $childNumber) {
                if ($starts.ContainsKey($childNumber) -and ($t.At-$starts[$childNumber]).TotalSeconds -le 2) { continue }
                $starts[$childNumber]=$t.At
            }
            # Freeze three preceding launches at load time. A later compilation cannot complete an earlier chain.
            # 只取加载前的三次编译，不能用事后的编译补足前面的证据。
            if ($t.Type -in 'Compiler','Image') { $lastStart=$t }
            if ($t.Type -eq 'Compiler') {
                if ($compilers.Count -eq 3) { [void]$compilers.Dequeue() }
                $compilers.Enqueue($t)
            } elseif ($t.Type -eq 'Image' -and $compilers.Count -eq 3) {
                $sources=$compilers.ToArray()
                $imageRecord=$t.Record
            } elseif ($t.Type -eq 'Child' -and $sources -and ($t.At-$sources[0].At).TotalSeconds -le 60) {
                $details=[ordered]@{
                    Signal='CompileChain'; CVE='CVE-2026-142748'; WorkerGuid=$guid
                    WindowStartUtc=$sources[0].At.ToString('o')
                    ChainDurationMs=[long][math]::Floor(($t.At-$sources[0].At).TotalMilliseconds)
                    CompilerRecords=($sources | ForEach-Object { "Sysmon1 #$($_.Record)" }) -join ', '
                    ImageRecord="Sysmon7 #$imageRecord"
                    ChildRecord="Sysmon1 #$($t.Record)"
                }
                if ($processHits["Site:$guid"]) { $details.SiteId=$processHits["Site:$guid"] }
                if ($workerNumber) { $details.WorkerPID=$workerNumber }
                if ($childNumber) { $details.ChildPID=$childNumber }
                Add-Finding Incident '同一 IIS 工作进程 60 秒内出现多次 VB 编译、动态页面程序集加载及可疑子进程' "Sysmon $guid" $t.At.ToString('o') $details
                $lead=$null
                break
            } elseif ($t.Type -eq 'Child' -and !$lead -and $lastStart -and ($t.At-$lastStart.At).TotalSeconds -le 10) {
                # Only keep a weak lead when no stronger sequence exists in this worker.
                # 弱线索只用于关联复核，同一工作进程已出现强关联时不重复报告。
                $lead=[ordered]@{
                    Signal='CompileLead'; CVE='CVE-2026-142748'; WorkerGuid=$guid
                    WindowStartUtc=$lastStart.At.ToString('o'); ChildRecord="Sysmon1 #$($t.Record)"
                }
                if ($lastStart.Type -eq 'Compiler') { $lead.CompilerRecords="Sysmon1 #$($lastStart.Record)" }
                else { $lead.ImageRecord="Sysmon7 #$($lastStart.Record)" }
                if ($processHits["Site:$guid"]) { $lead.SiteId=$processHits["Site:$guid"] }
                if ($workerNumber) { $lead.WorkerPID=$workerNumber }
                if ($childNumber) { $lead.ChildPID=$childNumber }
                $leadUtc=$t.At.ToString('o')
            }
        }
        if ($lead) {
            Add-Finding Inventory '同一 IIS 工作进程编译或加载动态程序集后 10 秒内启动可疑子进程，仅供关联复核' "Sysmon $guid" $leadUtc $lead
        }
    }
}

function Read-AuditEvent([int]$Id, [datetime]$At, $Fields, $Record, $Channel) {
    $stamp = $At.ToString('o')
    $ref = "$Channel #$Record"
    if ($Id -in 1000,1001,5002,5009,5011,3,22,5156) {
        Read-NemesAuxEvent $Id $Fields $Channel $ref $stamp
        return
    }
    if ($Id -in 1,7,4688) {
        $worker=$Fields.ParentImage
        $path=$Fields.Image
        if ($Id -eq 4688) { $worker=$Fields.ParentProcessName; $path=$Fields.NewProcessName }
        if ($Id -eq 7) { $worker=$Fields.Image; $path=$Fields.ImageLoaded }
        if (!$worker -or $worker -notmatch '(^|[\\/])w3wp\.exe$') { return }
        # Sysmon 1 and 7 share a channel and record numbers. Security has its own.
        # Sysmon 1 和 7 共用事件记录号，安全日志单独去重。
        $recordId=[uint64]0
        if ([uint64]::TryParse([string]$Record,[ref]$recordId) -and $recordId -and $null -ne $processHits) {
            $key=if ($Id -eq 4688) { "Security:$recordId" } else { "Sysmon:$recordId" }
            if ($processHits.ContainsKey($key)) { return }
            $processHits[$key]=$true
        }
        $guid=if ($Id -eq 1) { Get-WorkerGuid $Fields.ParentProcessGuid $recordId $Channel $Fields.ParentProcessId }
            elseif ($Id -eq 7) { Get-WorkerGuid $Fields.ProcessGuid $recordId $Channel $Fields.ProcessId }
        if (!$path -or $path -match '(^|[\\/])\s*[-?]?\s*$') {
            Add-Gap $Channel '工作进程审计记录缺少映像路径'
            return
        }
        if ($Id -eq 1 -and $guid -and $Fields.ParentCommandLine -and $null -ne $processHits) {
            $site=Get-TracePoolSite $Fields.ParentCommandLine
            if (!$processHits.ContainsKey("Site:$guid")) { $processHits["Site:$guid"]=$site }
            elseif ($processHits["Site:$guid"] -ne $site) { $processHits["Site:$guid"]=0 }
        }
        if ($Id -eq 1) { Add-ChildObservation $path $Fields.CommandLine $Fields.ProcessId $At $ref $guid $recordId $Fields.ParentProcessId; return }
        if ($Id -eq 4688) { Add-ChildObservation $path $Fields.CommandLine $Fields.NewProcessId $At $ref $null $null $Fields.ProcessId; return }
        if ($guid -and $path -match '(^|[\\/])App_Web_[^/\\:\r\n]{1,240}\.dll$') { Add-Trace $guid Image $At $recordId $null }
        if ($path -match '[\\/]System\.Web(?:\.ni)?\.dll$') {
            $ver = [regex]::Match([string]$Fields.FileVersion,'^\s*(\d+\.\d+\.\d+\.\d+)\b').Groups[1].Value
            $procKey = [string]$Fields.ProcessId
            if (!$loads.ContainsKey($procKey)) { $loads[$procKey]=[Collections.Generic.List[object]]::new() }
            $loads[$procKey].Add([pscustomobject]@{
                At=$At; LoadedUtc=ConvertTo-LoadTime $Fields.UtcTime; Path=$path; Version=$ver
                Record=$recordId; ProcessId=$procKey; Guid=$guid
            })
        }
    } elseif ($Id -in 4728,4732,4756 -and $Fields.TargetSid -match '^S-1-5-(?:32-544|21-[\d-]+-(?:512|518|519))$') {
        Add-Finding Account "高权限组新增成员，事件 $Id" $ref $stamp
    } elseif ($Id -in 4698,4702 -and $Fields.SuspiciousTask) {
        Add-Finding Persistence '任务创建或更新记录包含可疑操作，需核实' $ref $stamp ([ordered]@{Signal='Task';EventId=$Id})
    } elseif ($Id -in 4720,4728,4732,4756,4698,4702) {
        Add-Finding Inventory "账户、组或计划任务变更，事件 $Id，供核对变更记录" $ref $stamp
    } elseif ($Id -eq 1102) {
        Add-Finding Persistence '安全日志被清除，事件 1102' $ref $stamp
        Add-Gap Security '审计窗口内安全日志被清除'
    } elseif ($Id -in 1116,1117,1118,1119) {
        $threat = $Fields['Threat Name']
        if (!$threat) { $threat=$Fields.ThreatName }
        if ([string]::IsNullOrWhiteSpace($threat)) { Add-Gap Defender 'Defender 检测或处置事件缺少威胁名称'; return }
        $details=Get-NemesDetection $Id $threat
        if (!$details) { return }
        $rule = switch ($Id) {
            1116 { '相关 Defender 检测，事件 1116，需核对处置结果' }
            1117 { '相关 Defender 处置记录，事件 1117，需核对动作与状态' }
            1118 { '相关 Defender 处置失败，事件 1118' }
            1119 { '相关 Defender 处置严重失败，事件 1119' }
        }
        Add-Finding Defender $rule $ref $stamp $details
    } elseif ($Id -eq 5007) {
        # Only the new exclusion matters. Never export registry values or excluded paths.
        # 仅识别新值中的特定排除项，不导出注册表值或被排除的路径。
        $value = $Fields['New Value']
        if (!$value) { $value = $Fields.NewValue }
        $key = (([string]$value).Replace('/','\') -split '=',2)[0].TrimEnd([char[]]' "\')
        if ($key -match '\\Exclusions\\Processes\\(?:.*\\)?w3wp\.exe$' -or
            $key -match '\\Exclusions\\Paths\\(?:.*\\)?Temporary ASP\.NET Files(?:\\|$)') {
            Add-Finding Defender 'Defender 排除项变更涉及 IIS 工作进程或 ASP.NET 临时编译目录，事件 5007' $ref $stamp ([ordered]@{Signal='Exclusion';EventId=$Id})
        }
    } elseif ($Id -eq 1309 -and $Channel -eq 'ASPNET1309') {
        if ($Fields.RequestSignal -eq 'match') {
            Add-Finding Request 'ASP.NET 事件 1309 中的请求路径包含多项异常特征' $ref $stamp ([ordered]@{Signal='RequestFramework';CVE='CVE-2026-142748';EventId=$Id})
        } elseif ($Fields.RequestSignal -eq 'missing') {
            Add-Gap ASPNET1309 '部分 ASP.NET 请求事件缺少可用的请求路径'
        }
    }
}

# Only match a provider's documented structured fields. Never search crash
# messages or issue live DNS queries. Microsoft IOC update, 15 December 2026.
# 仅检查提供程序的结构化字段。不检索错误正文，不查询在线 DNS。
$NemesNetworkIps=@('103.169.206.73','177.104.169.18')
$NemesNetworkNames=@('i.jiancai008.com','i.zhzy999.net','x.trustx.cc','i.vietnam852.com','site.jiancai008.com')

function Get-EventScope($Label) {
    if ($Label -in 'IISFault','WAS') { return 'CrashScope' }
    if ($Label -in 'Sysmon3','Sysmon22','Security5156') { return 'NetworkScope' }
    return $Label
}

function Read-NemesAuxEvent([int]$Id, $Fields, $Channel, $Reference, $Stamp) {
    $details=[ordered]@{EventId=$Id}
    $kind='Inventory'
    $worker=$false
    if ($Channel -in 'IISFault','WAS') {
        $details.Signal='Crash'
        switch ($Id) {
            1000 {
                if ($Fields.Provider -ne 'Application Error' -or $Channel -ne 'IISFault') { return }
                $image=$Fields.AppName
                $rule='IIS 工作进程崩溃记录，需对照请求时序'
                $worker=$true
            }
            1001 {
                if ($Fields.Provider -ne 'Windows Error Reporting' -or $Channel -ne 'IISFault') { return }
                if (!$Fields.EventName) { Add-Gap CrashScope 'IIS 故障日志缺少必要字段，部分记录无法核实'; return }
                if ($Fields.EventName -notin 'APPCRASH','BEX','BEX64','CLR20r3','MoAppCrash') { return }
                $image=$Fields.P1
                $rule='Windows 错误报告记录 IIS 工作进程故障，需对照请求时序'
            }
            default {
                if ($Fields.Provider -notin 'Microsoft-Windows-WAS','WAS' -or $Channel -ne 'WAS') { return }
                $image=$Fields.AppPoolID
                $worker=$Id -ne 5002
                $rule=switch ($Id) {
                    5002 { '应用程序池反复故障后停用，需核实运维记录' }
                    5009 { 'IIS 工作进程异常退出，需对照请求时序' }
                    5011 { 'IIS 工作进程与 WAS 通信异常，需对照请求时序' }
                }
                if (!$rule) { return }
            }
        }
        if (([string]$image).Trim() -in '','-','?') { Add-Gap CrashScope 'IIS 故障日志缺少必要字段，部分记录无法核实'; return }
        if ($Channel -eq 'IISFault' -and $image -notmatch '(^|[\\/])w3wp\.exe\z') { return }
    } else {
        $ip=$null; $domain=$null
        if ($Id -eq 5156) {
            if ($Channel -ne 'Security5156' -or $Fields.Provider -ne 'Microsoft-Windows-Security-Auditing') { return }
            if ($Fields.Direction -in '%%14592','Inbound') { return }
            if ($Fields.Direction -notin '%%14593','Outbound') { Add-Gap NetworkScope '网络事件缺少方向或目标，部分记录无法核实'; return }
            $ip=$Fields.DestAddress
            $image=$Fields.Application
        } else {
            if ($Fields.Provider -ne 'Microsoft-Windows-Sysmon') { return }
            $image=$Fields.Image
            if ($Id -eq 3 -and $Channel -eq 'Sysmon3') {
                if ($Fields.Initiated -eq 'false') { return }
                if ($Fields.Initiated -ne 'true') { Add-Gap NetworkScope '网络事件缺少方向或目标，部分记录无法核实'; return }
                $domain=$Fields.DestinationHostname
                $ip=$Fields.DestinationIp
            } elseif ($Id -eq 22 -and $Channel -eq 'Sysmon22') { $domain=$Fields.QueryName }
            else { return }
        }
        if (([string]$ip).Trim() -in '','-','?' -and ([string]$domain).Trim() -in '','-','?') {
            Add-Gap NetworkScope '网络事件缺少方向或目标，部分记录无法核实'; return
        }
        # Ordinal comparisons prevent Unicode lookalikes and culture-dependent matches.
        # 严格按字符比较，避免区域设置影响。
        $localName=$domain; $localIP=$ip
        $domain=([string]$domain).ToLowerInvariant() -replace '\.\z',''
        $ip=([string]$ip) -creplace '^::(?:ffff|FFFF):',''
        if ([Array]::IndexOf($NemesNetworkNames,$domain) -ge 0) { $details.Indicator=$domain }
        elseif ([Array]::IndexOf($NemesNetworkIps,$ip) -ge 0) { $details.Indicator=$ip }
        elseif ($Id -in 3,22 -and ($r.IocSummary.IPs -or $r.IocSummary.Domains)) {
            if (Test-LocalIocDomain $localName) { $details.IocSource='ioc-domain.txt' }
            elseif (Test-LocalIocIP $localIP) { $details.IocSource='ioc-ip.txt' }
            else { return }
            Add-LocalIocHit
            $details.Signal='CustomIOC'
            Add-Finding Process '域名查询或外联目标命中本地情报，请复核原始事件与进程用途' $Reference $Stamp $details
            return
        } else { return }
        $details.IocSource='Microsoft'
        if ($image -match '(^|[\\/])w3wp\.exe\z') {
            $worker=$true
            $kind='Process'
            $details.Signal='NetworkIOC'
            if ($Id -eq 3 -and $Reference -match '#[1-9][0-9]*\z') {
                $value=[guid]::Empty
                if (([guid]::TryParseExact([string]$Fields.ProcessGuid,'B',[ref]$value) -or
                    [guid]::TryParseExact([string]$Fields.ProcessGuid,'D',[ref]$value)) -and $value -ne [guid]::Empty) {
                    $details.WorkerGuid=$value.ToString('B')
                }
            }
            $rule=if ($Id -eq 22) { 'IIS 工作进程查询了微软通报的域名，不能证明已连接' }
                else { 'IIS 工作进程外联目标命中微软公开指标，需复核' }
        } else {
            $details.Signal='NetworkOther'
            $rule='其他或未知进程的目标命中微软公开指标，未关联 IIS'
        }
    }
    if ($worker) {
        $workerNumber=[uint32]0
        $raw=[string]$Fields.ProcessId
        if ($raw -match '^0x[0-9a-f]+\z') {
            [void][uint32]::TryParse($raw.Substring(2),[Globalization.NumberStyles]::HexNumber,[Globalization.CultureInfo]::InvariantCulture,[ref]$workerNumber)
        } elseif ($raw -cmatch '^[0-9]+\z') { [void][uint32]::TryParse($raw,[ref]$workerNumber) }
        if ($workerNumber) { $details.WorkerPID=$workerNumber }
    }
    Add-Finding $kind $rule $Reference $Stamp $details
}

function Get-NemesDetection([int]$Id, [string]$Threat) {
    # Store only an allowlisted family name. A remediation event alone does not prove execution.
    # 仅记录白名单中的威胁家族，不会将处置记录当作执行成功的证据。
    $name=$Threat.Trim().ToLowerInvariant()
    $short=($name -split '/')[-1]
    $family=($short -split '[.!]',2)[0]
    $d=[ordered]@{EventId=$Id;Signal='DefenderOther'}
    if ($family -eq 'iisnemes' -and $name.StartsWith('worm:')) {
        $d.Signal='DefenderPayload'; $d.ThreatFamily='Worm.IISNemes'
    } elseif ($family -in 'iisnemes','nemesiis') {
        $d.Signal='DefenderFramework'; $d.ThreatFamily='IISNemes'; $d.CVE='CVE-2026-142748'
    } elseif ($family -in 'iismemleak','iisleak','iisauthbypass') {
        $d.Signal='DefenderIIS'; $d.CVE='CVE-2026-105519'
        $d.ThreatFamily=switch ($family) {
            'iismemleak' { 'IISMemLeak' }
            'iisleak' { 'IISLeak' }
            'iisauthbypass' { 'IISAuthBypass' }
        }
    } elseif ($short -match '^convagent\.d[ab](?:!|\z)') {
        $d.Signal='DefenderPayload'; $d.ThreatFamily='Convagent'
    } elseif ($short -eq 'suspsharepointinstance.g') { $d.ThreatFamily='SuspSharePointInstance.G' }
    elseif ($short -eq 'sharepointloadshell.g') { $d.ThreatFamily='SharePointLoadShell.G' }
    elseif ($name.Contains('webshell') -or $name.StartsWith('backdoor:asp')) { $d.ThreatFamily='WebShell/ASP' }
    else { return }
    return $d
}

function Get-AspNetRequestSignal([xml]$Entry) {
    # ASP.NET health monitoring emits unnamed insertion strings. Inspect only the
    # request slots, never stack traces, exception text, credentials or query data.
    # 原生 ASP.NET 事件使用无字段名的插入字符串，仅检查请求位置，不分析堆栈、异常正文、凭据或查询串。
    if ($Entry.Event.System.Provider.Name -notmatch '^ASP\.NET(?: [24][\d.]*)?$') { return }
    $items = $Entry.SelectNodes('/*[local-name()="Event"]/*[local-name()="EventData"]/*[local-name()="Data"]')
    $expected = $items.Count -gt 0 -and !$items[0].GetAttribute('Name') -and $items[0].InnerText.Trim() -eq '3005'
    $found = $false
    for ($i=0; $i -lt $items.Count; $i++) {
        $name = $items[$i].GetAttribute('Name').Replace(' ','')
        if ($name -notin 'RequestPath','RequestUrl' -and !($expected -and !$name -and $i -in 18,19)) { continue }
        $path = ($items[$i].InnerText -split '[?#]',2)[0].TrimStart() -replace '^https?://[^/]+(?=/)',''
        if (!$path.StartsWith('/')) { continue }
        $found = $true
        if (Get-RequestSignal $path) { return 'match' }
    }
    if ($expected -and !$found) { return 'missing' }
}

function Get-AuditChannel($Label, $Channel, [int[]]$Ids) {
    $area=Get-EventScope $Label
    $row = [pscustomobject]@{ Name=$Label; Count=0; OldestUtc=$null; WithParent=0; State='未完成' }
    $r.Channels.Add($row)
    if (Test-Expired) { return }
    # WinEvent history may still exist after the Defender service has stopped or been removed.
    # Defender 服务停止或已卸载后仍可保留历史事件，先通过事件日志核对。
    $archiveOnly=$Label -eq 'Defender' -and $r.DefenderService -in 'ABSENT','STOPPED'
    $retentionArea=if ($archiveOnly) { 'DefenderScope' } else { $area }
    try {
        $first = Get-WinEvent -LogName $Channel -Oldest -MaxEvents 1 -ErrorAction Stop
        if ($archiveOnly -and $null -eq $first) {
            Add-Gap $retentionArea 'Defender 历史通道不存在或为空'
            return
        }
        $oldest = $first.TimeCreated.ToUniversalTime()
        $row.OldestUtc=$oldest.ToString('o')
        if ($oldest -gt $since) { Add-Gap $retentionArea '通道保留时间不足' }
    } catch {
        if ($archiveOnly) {
            $id=($_.FullyQualifiedErrorId -split ',',2)[0]
            $absent=$id -in 'NoMatchingEventsFound','NoMatchingLogsFound'
            $denied=$_.CategoryInfo.Category -in 'PermissionDenied','SecurityError'
            for ($errorDetail=$_.Exception; $null -ne $errorDetail; $errorDetail=$errorDetail.InnerException) {
                if ($errorDetail -is [UnauthorizedAccessException] -or $errorDetail -is [Security.SecurityException]) { $denied=$true }
                if ($errorDetail.GetType().FullName -eq 'System.Diagnostics.Eventing.Reader.EventLogNotFoundException') { $absent=$true }
            }
            if ($absent -and !$denied) { Add-Gap $retentionArea 'Defender 历史通道不存在或为空'; return }
        }
        Add-Gap $area '事件通道未启用、为空或不可读'
        return
    }
    $missingParent = $false
    $missingModuleProcess = $false
    $incomplete = $false
    try {
        $filter = @{LogName=$Channel; Id=$Ids; StartTime=$since; EndTime=$until}
        $query=@{FilterHashtable=$filter}
        if ($Label -eq 'Security5156') {
            # Filter high-volume WFP permits inside Windows. Only constant IOC values enter XPath.
            # 在 Windows 事件服务内筛选高频 WFP 记录，仅将内置指标值用于 XPath。
            $start=$since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[Globalization.CultureInfo]::InvariantCulture)
            $end=$until.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[Globalization.CultureInfo]::InvariantCulture)
            $targets=foreach ($address in $NemesNetworkIps) {
                foreach ($prefix in '','::ffff:','::FFFF:') { "Data[@Name='DestAddress']='$prefix$address'" }
            }
            $xpath="*[System[(EventID=5156) and TimeCreated[@SystemTime>='$start' and @SystemTime<='$end']] and EventData[$($targets -join ' or ')]]"
            $query=@{LogName=$Channel;FilterXPath=$xpath}
        }
        Get-WinEvent @query -MaxEvents ($MaxEvents+1) -ErrorAction Stop | ForEach-Object {
            if ($row.Count -ge $MaxEvents) { $row.State='截断'; Add-Gap $area '超过事件读取上限'; return }
            if (($row.Count % 128) -eq 0 -and (Test-Expired)) { throw '超时' }
            $row.Count++
            try {
                $entry = [xml]$_.ToXml()
                $fields = @{}
                if ($Label -eq 'ASPNET1309') {
                    $fields.RequestSignal = Get-AspNetRequestSignal $entry
                } elseif ($_.Id -in 4698,4702) {
                    foreach ($d in $entry.Event.EventData.Data) {
                        if ($d.Name -in 'TaskContent','TaskContentNew' -and (Test-TaskXml $d.InnerText)) {
                            $fields.SuspiciousTask=$true
                        }
                    }
                } else {
                    $slot=-1
                    foreach ($d in $entry.Event.EventData.Data) {
                        $slot++ # Empty WER insertions still occupy a slot. 空值也占用一个位置。
                        if (!$d) { continue }
                        if ($Label -eq 'IISFault' -and ($d -is [string] -or !$d.GetAttribute('Name'))) {
                            # Classic records use positional insertions for application identity.
                            # 旧版事件用固定位置保存应用标识。
                            $value=if ($d -is [string]) { $d } else { $d.InnerText }
                            if ($_.Id -eq 1000 -and $slot -eq 0) { $fields.AppName=$value }
                            if ($_.Id -eq 1000 -and $slot -eq 8) { $fields.ProcessId=$value }
                            if ($_.Id -eq 1001 -and $slot -eq 2) { $fields.EventName=$value }
                            if ($_.Id -eq 1001 -and $slot -eq 5) { $fields.P1=$value }
                        } elseif ($d.Name) { $fields[$d.Name]=$d.InnerText }
                    }
                    if ($area -in 'CrashScope','NetworkScope') {
                        $fields.Provider=[string]$entry.Event.System.Provider.Name
                    }
                }
                # Check coverage before selecting IIS events. A placeholder is not a usable image.
                # 筛选 IIS 事件前先核对映像字段，占位符不能证明父进程可识别。
                if ($_.Id -in 1,4688) {
                    $parentName=if ($_.Id -eq 1) { $fields.ParentImage } else { $fields.ParentProcessName }
                    if (([string]$parentName).Trim() -notin '','-','?') { $row.WithParent++ }
                    else {
                        $parentNumber=if ($_.Id -eq 1) { $fields.ParentProcessId } else { $fields.ProcessId }
                        if (([string]$parentNumber).Trim() -notmatch '^(?:0x)?0*[04]$') { $missingParent=$true }
                    }
                } elseif ($_.Id -eq 7 -and ([string]$fields.Image).Trim() -in '','-','?') {
                    $missingModuleProcess=$true
                }
                Read-AuditEvent $_.Id $_.TimeCreated.ToUniversalTime() $fields $_.RecordId $Label
            } catch {
                # Keep older records usable if one event has malformed data.
                # 单条记录解析失败不影响后续历史记录的检查。
                $incomplete = $true
            }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            Add-Gap $area '历史事件读取或解析中断'; return
        }
    }
    if ($incomplete) { Add-Gap $area '历史事件读取或解析中断' }
    elseif ($row.State -ne '截断') { $row.State='已读取' }
    if (!$row.Count -and !$incomplete -and $area -eq 'NetworkScope') {
        # A query with no matching indicators is normal. Verify that this audit type was retained.
        # 指标无匹配是正常结果，另行确认是否保留了该类事件。
        $retained=$false
        if ($Label -eq 'Security5156') {
            try { $retained=$null -ne (Get-WinEvent -FilterHashtable $filter -MaxEvents 1 -ErrorAction Stop) }
            catch { $retained=$false }
        }
        if ($Label -eq 'Sysmon22') { Add-Gap $area '未见 DNS 查询审计事件，无法确认覆盖' }
        elseif (!$retained) { Add-Gap $area '未见网络连接审计事件，无法确认覆盖' }
    }
    if ($Label -in 'Security4688','Sysmon1' -and !$row.WithParent) { Add-Gap $area '无可用的父进程审计记录' }
    elseif ($missingParent) { Add-Gap $area '部分进程创建事件缺少父进程名称' }
    if ($Label -eq 'Sysmon7' -and !$row.Count) { Add-Gap $area '未见模块加载事件' }
    elseif ($missingModuleProcess) { Add-Gap $area '部分模块加载事件缺少进程映像' }
}

function ConvertTo-LoadTime([string]$Text) {
    # Sysmon UtcTime is the load instant. TimeCreated can be delayed past PID reuse.
    # 使用 Sysmon 的实际加载时间。日志可能在进程号被重复使用后才写入。
    $value=$Text.Trim()
    if ($value -cnotmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z?$') { return }
    $formats=[string[]]@('yyyy-MM-dd HH:mm:ss','yyyy-MM-dd HH:mm:ss.FFFFFFF')
    $styles=[Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    $stamp=[datetime]::MinValue
    if ([datetime]::TryParseExact($value.TrimEnd('Z').Replace('T',' '),$formats,[cultureinfo]::InvariantCulture,$styles,[ref]$stamp)) {
        $stamp
    }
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
    # Require consistent CLR generations across the module path, file and load.
    # 核对路径、磁盘文件和加载版本所属的 CLR 分支是否一致。
    $clr=([string]$PathVersion).Split('.')[0]
    $unknown=$Started -lt $since -or $current.State -eq 'UNKNOWN' -or
        $clr -notin '2','4' -or ($clr -eq '2' -and !$r.Net35)
    foreach ($hint in [regex]::Matches($ModulePath,'(?i)[\\/](?:NativeImages_v|Framework(?:64)?[\\/]v|System\.Web[\\/]v?)([24])\.0(?:[._\\/])')) {
        if ($hint.Groups[1].Value -ne $clr) { $unknown=$true }
    }
    $now=[datetime]::UtcNow
    $identity=$null
    $hits=[Collections.Generic.List[object]]::new()
    foreach ($item in $Events) {
        if (!$item -or $item.At -lt $since -or $item.At -gt $now -or $item.ProcessId -ne $ProcessId) { continue }
        $matching=$item.Path -eq $ModulePath
        if ($item.LoadedUtc -and $item.LoadedUtc -lt $since) { continue }
        if (!$item.LoadedUtc -or $item.LoadedUtc -gt $item.At -or !$item.Guid -or !$item.Record) {
            if ($matching) { $unknown=$true }
            continue
        }
        if ($identity -and $identity -ne $item.Guid) { $unknown=$true }
        $workerKey="Worker:$($item.Guid)"
        if ($null -ne $processHits -and $processHits.ContainsKey($workerKey) -and $processHits[$workerKey] -ne $ProcessId) {
            $unknown=$true
        }
        $identity=$item.Guid
        if (!$matching) { continue }
        if (([string]$item.Version).Split('.')[0] -ne $clr) { $unknown=$true }
        $hits.Add($item)
    }
    $versions = @($hits | ForEach-Object { Get-VersionResult $_.Version $r.Baseline })
    $conflict=($versions.State -contains 'OLD' -and $versions.State -contains 'FIXED')
    $state = if ($conflict -or $unknown -or $versions.State -contains 'UNKNOWN') { 'UNKNOWN' }
        elseif ($versions.State -contains 'OLD') { 'OLD' }
        elseif (!$versions.Count -or @($versions | Where-Object State -ne 'FIXED').Count -or $current.State -ne 'FIXED') { 'UNKNOWN' }
        else { 'FIXED' }
    [pscustomobject]@{ WorkerPID=$ProcessId; StartedUtc=$Started.ToString('o'); Module=$ModulePath
        PathVersion=$PathVersion; LoadVersion=($versions.Version -join ','); State=$state
        Sysmon7=($hits.Record -join ','); ConflictingVersions=$conflict }
}

function Resolve-WorkerFramework($Entry) {
    # Live module evidence can contradict otherwise negative installation checks.
    # 若实际加载的模块与注册表不一致，不把缺少安装记录视为不适用。
    $versions=@($Entry.PathVersion) + @([string]$Entry.LoadVersion -split ',')
    $clr2=($versions -match '^2\.').Count -gt 0
    $clr4=($versions -match '^4\.').Count -gt 0
    $absent=$r.FrameworkInstalled -eq $false
    $unidentified=$absent -and !$clr2 -and !$clr4
    $conflict2=$r.Net35Known -and !$r.Net35 -and $clr2
    $conflict4=$r.Net4Installed -eq $false -and $clr4
    if (!$absent -and !$conflict2 -and !$conflict4) { return }
    if ($unidentified -or $conflict2) { $r.Net35Known=$false }
    if ($unidentified -or $conflict4) {
        $r.Net4Installed=$null
        $r.Net4='未知'
        $r.Baseline=$null
    }
    if ($absent) {
        $r.FrameworkInstalled=$null
        $r.Restart='UNKNOWN'
    }
    Add-Gap Host '已加载的 System.Web 模块与 .NET 安装记录不一致'
}

function Get-LiveProcesses {
    $procs = @(Get-CimInstance -ClassName Win32_Process -Property Name,ProcessId,ParentProcessId,CreationDate,ExecutablePath -OperationTimeoutSec 15 -ErrorAction Stop)
    if (!$procs.Count) { Add-Gap Worker '进程清单为空'; return }
    foreach ($worker in ($procs | Where-Object Name -eq 'w3wp.exe')) {
        if ($r.IISEvidence -notcontains 'w3wp.exe 进程') { $r.IISEvidence+='w3wp.exe 进程' }
        if ($r.IISInstalled -ne $true) {
            $r.IISInstalled=$null; $r.IIS='检出 w3wp.exe，安装状态待核实'
            if ($r.W3CLogging -eq '不适用') { $r.W3CLogging='未知'; $r.W3CState='UNKNOWN' }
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
            Add-ChildObservation $image $command $child.ProcessId $child.CreationDate.ToUniversalTime() "PID $procId -> $($child.ProcessId)" $null $null $procId
        }
        try {
            $proc = Get-Process -Id $procId -ErrorAction Stop
            if ($proc.ProcessName -ne 'w3wp') { throw '进程变更' }
            $start = $proc.StartTime.ToUniversalTime()
            # CIM creation times have microsecond precision. Reject a recycled PID.
            # 比较微秒精度的 CIM 创建时间，排除进程号复用。
            if (!$worker.CreationDate -or [Math]::Abs(($start-$worker.CreationDate.ToUniversalTime()).Ticks) -ge 10) { throw '进程变更' }
            $paths = @($proc.Modules | Where-Object { $_.ModuleName -match '^System\.Web(?:\.ni)?\.dll$' } | ForEach-Object FileName)
            if (!$paths.Count -and $r.FrameworkInstalled -eq $false) {
                $r.Workers.Add([pscustomobject]@{ WorkerPID=$procId; StartedUtc=$start.ToString('o')
                    Module='未加载 System.Web 模块'; PathVersion=$null; LoadVersion=$null; State='NOT_APPLICABLE'
                    Sysmon7=$null; ConflictingVersions=$false })
                continue
            }
            if (!$paths.Count) { throw '未枚举到 System.Web 模块' }
            foreach ($path in $paths) {
                $diskVersion = $null
                try { $diskVersion=Get-DllVersion $path } catch { Add-Gap Worker '无法读取模块路径版本' }
                $entry = Get-WorkerRow $procId $start $path $diskVersion $loads[[string]$procId]
                Resolve-WorkerFramework $entry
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

function Get-DefenderServiceState {
    # Query the local service controller only. Never load a Defender provider.
    # 只查询本机服务管理器，不加载 Defender 提供程序。
    try {
        $service=Get-Service -Name WinDefend -ErrorAction Stop
        if ($null -eq $service) { return 'ABSENT' }
        if ($service.Status -eq 'Running') {
            $mode=[string]$service.StartType
            if ($mode -eq 'Disabled') { return 'STOPPED' }
            if ($mode -notin 'Automatic','Manual','Boot','System') { return 'UNKNOWN' }
            return 'RUNNING'
        }
        if ($service.Status -in 'Stopped','Paused','StartPending','StopPending','PausePending','ContinuePending') { return 'STOPPED' }
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') { return 'ABSENT' }
    }
    return 'UNKNOWN'
}

function Get-DefenderRegistryExclusions($BaseKey) {
    # Read value names from the local and Group Policy keys. These are not a
    # complete effective policy. Hidden settings must stay hidden.
    # 仅枚举本机和组策略注册表值名，不代表完整的生效策略。尊重排除项隐藏设置。
    $policy=$null; $local=$null
    try {
        $policy=$BaseKey.OpenSubKey('SOFTWARE\Policies\Microsoft\Windows Defender',$false)
        if ($policy -and $policy.GetValue('HideExclusionsFromLocalAdmins',0) -eq 1) { return }
        $policyOnly=$policy -and $policy.GetValue('DisableLocalAdminMerge',0) -eq 1
        if (!$policyOnly) {
            $local=$BaseKey.OpenSubKey('SOFTWARE\Microsoft\Windows Defender',$false)
            if (!$local) { throw [IO.IOException]::new() }
        }
        $groups=@{Paths=@{}; Processes=@{}; Extensions=@{}}
        foreach ($root in $local,$policy) {
            if (!$root) { continue }
            foreach ($category in $groups.Keys) {
                $subkey=$root.OpenSubKey("Exclusions\$category",$false)
                if (!$subkey) { continue }
                try {
                    foreach ($name in $subkey.GetValueNames()) {
                        if (![string]::IsNullOrWhiteSpace($name)) { $groups[$category][$name.Trim()]=$true }
                    }
                } finally { $subkey.Dispose() }
            }
        }
        [pscustomobject]@{ExclusionPath=@($groups.Paths.Keys); ExclusionProcess=@($groups.Processes.Keys)
            ExclusionExtension=@($groups.Extensions.Keys); DisableLocalAdminMerge=$policyOnly}
    } finally {
        if ($local) { $local.Dispose() }
        if ($policy) { $policy.Dispose() }
    }
}

function Read-DefenderRegistry {
    $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
    try { Get-DefenderRegistryExclusions $base } finally { $base.Dispose() }
}

function Get-DefenderEvidence {
    $r.DefenderLive='SKIPPED'
    $r.DefenderExclusions=$null
    # A service that was not running at the start stays out of scope for the entire scan.
    # 首次未确认服务运行时，本次检查始终跳过配置采集。
    if ($r.DefenderService -eq 'RUNNING') { $r.DefenderService=Get-DefenderServiceState }
    if ($r.DefenderService -in 'STOPPED','ABSENT') { return }
    if ($r.DefenderService -ne 'RUNNING') {
        Add-Gap Defender '无法核实 WinDefend 服务状态，已跳过实时配置检查'
        return
    }
    $r.DefenderLive='UNAVAILABLE'
    try {
        $p = Read-DefenderRegistry
        if (!$p) { Add-Gap Defender '需核对集中管理的排除策略'; return }
        $r.DefenderExclusions = [pscustomobject]@{ Paths=$p.ExclusionPath.Count
            Processes=$p.ExclusionProcess.Count; Extensions=$p.ExclusionExtension.Count }
        $r.DefenderLive='READ'
        if ($p.DisableLocalAdminMerge) { Add-Gap Defender '需核对集中管理的排除策略' }
        if ($p.ExclusionPath -or $p.ExclusionProcess -or $p.ExclusionExtension) {
            $sensitive=($p.ExclusionProcess -match '(?:^|[\\/])w3wp\.exe"?$') -or ($p.ExclusionExtension -match '^\*?\.?(?:aspx?|ashx|asmx)$') -or
                ($p.ExclusionPath -match '^(?:[A-Z]:[\\/]\*?|.*[\\/](?:inetpub[\\/]wwwroot|Windows[\\/]Temp|Users[\\/]Public)[\\/]?\*?)$|[\\/]Temporary ASP\.NET Files(?:[\\/]|$)')
            if (!$sensitive) {
                foreach ($item in @($p.ExclusionProcess)+@($p.ExclusionPath)) {
                    if ($item -and (Test-StagedAlias $item.Trim().Trim('"'))) { $sensitive=$true; break }
                }
            }
            if ($sensitive) {
                $details=[ordered]@{Signal='Exclusion'; Paths=$p.ExclusionPath.Count
                    Processes=$p.ExclusionProcess.Count; Extensions=$p.ExclusionExtension.Count}
                Add-Finding Defender 'Defender 排除范围涉及站点、工作进程、脚本类型或敏感目录' '仅记录各类数量' $null $details
            }
            else { Add-Finding Inventory '已配置 Defender 排除项，供核对策略' '仅记录各类数量' $null $r.DefenderExclusions }
        }
    } catch { Add-Gap Defender '无法读取 Defender 排除项' }
}

function Test-TaskAction([string]$Command,[string]$Arguments) {
    $command=$Command.Trim().Trim('"')
    if (Test-StagedProgram $command) { return $true }
    $name=$command -replace '^.*[\\/]',''
    if ($name -notmatch '^(?:powershell(?:_ise)?|pwsh|cmd|cscript|wscript|mshta|rundll32|regsvr32|certutil|bitsadmin)(?:\.exe)?$') { return $false }
    return (Test-ChildArguments $name $Arguments -Task)
}

function Test-TaskXml([string]$Text) {
    # Read direct Exec actions only. Never export command lines or the task XML.
    # 只读取任务的直接执行动作，不导出命令行或原始任务 XML。
    if (!$Text -or $Text.Length -gt 262144) { return $false }
    $settings=[Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver=$null
    $settings.MaxCharactersInDocument=262144
    $reader=[Xml.XmlReader]::Create([IO.StringReader]::new($Text),$settings)
    try {
        $doc=[xml]::new()
        $doc.XmlResolver=$null
        $doc.Load($reader)
        $ns=$doc.DocumentElement.NamespaceURI
        if ($ns -cnotin '','http://schemas.microsoft.com/windows/2004/02/mit/task') { return $false }
        $names=[Xml.XmlNamespaceManager]::new($doc.NameTable)
        $names.AddNamespace('task',$ns)
        $prefix=if ($ns) { 'task:' } else { '' }
        foreach ($exec in $doc.SelectNodes("/$($prefix)Task/$($prefix)Actions/$($prefix)Exec",$names)) {
            $command=$exec.SelectSingleNode("$($prefix)Command",$names)
            $arguments=$exec.SelectSingleNode("$($prefix)Arguments",$names)
            if ($command -and (Test-TaskAction $command.InnerText $arguments.InnerText)) { return $true }
        }
    } catch { return $false }
    finally { $reader.Dispose() }
    return $false
}

function Get-OtherEvidence {
    Get-DefenderEvidence
    try {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            foreach ($a in $_.Actions) {
                if (Test-TaskAction $a.Execute $a.Arguments) {
                    Add-Finding Persistence '计划任务从敏感目录执行或通过解释器调用可疑参数' "$($_.TaskPath)$($_.TaskName)" $null @{Signal='Task'}
                    break
                }
            }
        }
    } catch { Add-Gap Tasks '无法完整读取计划任务' }
}

# Enumerate lazily, including hidden files. Do not descend through junctions or symlinks.
# 逐项遍历并包含隐藏文件，跳过目录联接点和符号链接。
function Test-CompatibilityLink($Entry,[string]$Root,[string]$Area) {
    if ($Area -notin 'ProgramData','Public' -or !($Entry.Attributes -band [IO.FileAttributes]::Directory)) { return $false }
    $relative=$Entry.FullName.Substring($Root.TrimEnd('\').Length).TrimStart('\')
    $expected=if ($Area -eq 'ProgramData') {
        switch ($relative) {
            'Application Data' { $Root }
            'Start Menu' { [IO.Path]::Combine($Root,'Microsoft\Windows\Start Menu') }
            'Templates' { [IO.Path]::Combine($Root,'Microsoft\Windows\Templates') }
            default {
                if ($relative -notin 'Desktop','Documents','Favorites' -or !$env:PUBLIC -or $otherDirs[$env:PUBLIC] -ne 'Public') { return $false }
                [IO.Path]::Combine($env:PUBLIC,$relative)
            }
        }
    } elseif ($relative -in 'Documents\My Music','Documents\My Pictures','Documents\My Videos') {
        [IO.Path]::Combine($Root,$relative.Substring('Documents\My '.Length))
    }
    if (!$expected) { return $false }
    try {
        $target=if ($Entry.PSObject.Properties['LinkTarget']) { $Entry.LinkTarget } else { $Entry.Target }
        return (([string]$target -replace '^\\\\\?\\','') -eq $expected)
    } catch { return $false }
}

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
                if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    if (Test-CompatibilityLink $f $Root $Area) {
                        Add-Finding Inventory '跳过 Windows 兼容性目录联接，目标已在辅助目录扫描范围内' $f.FullName $null @{Area=$Area}
                    } else { Add-Gap $Area '跳过重解析点' }
                    continue
                }
                if ($f.Attributes -band [IO.FileAttributes]::Directory) {
                    if ($Budget.CoveredRoots -and $Budget.CoveredRoots.ContainsKey($f.FullName)) {
                        $Budget.Overlapped=$true
                        continue
                    }
                    if ($node[1] -lt $Depth) { $stack.Push(@($f.FullName,($node[1]+1))) }
                    else { Add-Gap $Area '目录超出扫描深度' }
                } else { $f }
            }
        } catch { Add-Gap $Area '读取目录时出错，部分文件未覆盖' }
    }
}

# Only derived, pseudonymous event summaries enter the report. Never emit URLs,
# request bodies, credentials, IP addresses, request headers or a raw log line.
# 报告仅包含脱敏事件摘要，不保留请求、客户地址、请求头及原始日志。
function New-HuntIndex {
    $summary=[ordered]@{ Files=0; Records=0; Duplicates=0; Skipped=0; Limited=$false
        MissingContext=0; HttpSysCoverage=$false; ViewState=0; NewAttempts=0; NewBlocked=0
        Timeline=[Collections.Generic.List[object]]::new()
        Sources=[Collections.Generic.List[object]]::new() }
    foreach ($side in 'Framework','IIS','HttpSys','Shared') {
        $summary[$side]=[ordered]@{ Attempts=0; Blocked=0; Review=0; Before=0; After=0; UnknownTime=0; Existing=0 }
    }
    $summary.Shared.Standalone=0
    @{
        Summary=$summary; Seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        Archive=[Collections.Generic.List[string]]::new()
        Events=[Collections.Generic.List[object]]::new()
        Hash=[Security.Cryptography.SHA256]::Create()
        CsvPattern=[regex]::new('\G(?:"((?>[^"]+|"")*)"|([^",]*))(,|\z)')
        InvalidRange=$false; NativeLimit=if ($HuntLogs) { 50000 } else { 100000 }
        InputBytes=[long]$MaxLogMB*1MB; OutputBytes=[long]$MaxLogMB*1MB
        Entries=$MaxFiles; CoveredRoots=@{}; Imported=0
    }
}

# Return $true only for an exact duplicate. Legacy W3C detection still runs
# after exhaustion of the separate multi-source budget.
function Add-HuntRecord([datetime]$At,[string]$Client,[string]$Site,[string]$Method,[string]$Uri,
    [string]$Query,[string]$Status,[string]$Protocol,[string]$Range,[string]$ContentRange,
    $Hit,[string]$Waf,[bool]$Blocked,[bool]$ViewState,[bool]$Native,[string]$RequestId,[string]$Raw,
    [string]$User,[string]$SubStatus) {
    $summary=$huntState.Summary
    if ($summary.Records -ge 100000 -or ($Native -and $summary.Records -ge $huntState.NativeLimit)) {
        $summary.Limited=$true; $summary.Skipped++; return $false
    }
    $ip=$null
    if ($Client.Length -gt 64 -or $Client -notmatch '^[a-f0-9:.]+$' -or
        (!$Client.Contains(':') -and $Client -notmatch '^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$') -or
        ![Net.IPAddress]::TryParse($Client,[ref]$ip)) { $Client='' } else { $Client=$ip.ToString() }
    if ($ip -and $ip.IsIPv4MappedToIPv6) { $Client=$ip.MapToIPv4().ToString() }
    $Site=$Site.ToLowerInvariant()
    if ($Site.Length -gt 512 -or $Site -match '[\x00-\x1f]|\|.*\|') { $Site='' }
    if ($Status -notmatch '^[1-5][0-9]{2}$') { $Status='' }
    if ($Method -notmatch '^[a-z]{1,16}$') { $Method='' }
    $Method=$Method.ToUpperInvariant()
    if ($Query -eq '-') { $Query='' }
    $Protocol=$Protocol.ToLowerInvariant()
    $Range=$Range.ToLowerInvariant()
    $ContentRange=$ContentRange.ToLowerInvariant()
    $custom=$r.IocSummary.IPs -gt 0 -and $Client -and (Test-LocalIocIP $Client)
    $rest=0L
    $ms=[Math]::DivRem($At.Ticks,10000L,[ref]$rest)
    if ($Query) { $UriForHash=$Uri+'?'+$Query } else { $UriForHash=$Uri }
    if ($RequestId -eq '-') { $RequestId='' }
    if ($Protocol -eq '-') { $Protocol='' }
    if ($Range -eq '-') { $Range='' }
    if ($ContentRange -eq '-') { $ContentRange='' }
    # Preserve query distinctions in the in-memory fingerprint, never in output.
    if ($Client -and $Site) { $Raw='' }
    $stamp=@($At.Ticks,$Client,$Site,$Method,$UriForHash,$Status,$Protocol,$Range,$ContentRange,$Waf,$Blocked,$ViewState,$RequestId,$User,$SubStatus,$Raw) -join [char]0
    $signature=[Convert]::ToBase64String($huntState.Hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($stamp)))
    if (!$huntState.Seen.Add($signature)) { $summary.Duplicates++; return $true }
    $summary.Records++
    if (!$Client -or !$Site -or !$Status) { $summary.MissingContext++ }
    if ($custom) { Add-LocalIocHit }
    $rangeGet=$Method -eq 'GET' -and $Status -eq '206' -and $Protocol -in 'http/2','http/2.0','h2' -and $Range -match '^bytes=.+'
    $anomaly=$false
    if ($Status -eq '206') {
        if ($rangeGet -and $ContentRange -match '^bytes[ +]+([0-9]{1,19})-([0-9]{1,19})/([0-9]{1,19}|\*)$') {
            $summary.HttpSysCoverage=$true
            $anomaly=[uint64]$Matches[1] -gt [uint64]$Matches[2] -or ($Matches[3] -ne '*' -and [uint64]$Matches[2] -ge [uint64]$Matches[3])
        } else { $huntState.InvalidRange=$true }
    }
    $framework=$Waf -eq 'Framework' -or $Hit.Signal -in 'RequestFramework','RequestBoth'
    $iis=$Waf -eq 'IIS' -or $Hit.Signal -in 'RequestIIS','RequestBoth'
    $path=($Uri -split '[?#]',2)[0]
    for ($i=0; $i -lt 2 -and $path.Contains('%'); $i++) { $path=[Uri]::UnescapeDataString($path) }
    $path=$path.ToLowerInvariant()
    if (!$path.StartsWith('/') -or $path -match '[?#\\]') { $path=''; $ViewState=$false }
    $dynamic=$path -match '\.(?:aspx?|ashx|asmx)$'
    $probe=$Method -eq 'GET' -and $Status -eq '404' -and $path -match '~[1-9][0-9]*\.con$'
    $partial=$rangeGet -and $path -match '/(?:(?:web|machine)\.config|[^/]*~[1-9][0-9]*\.con)$'
    $denied=$Method -eq 'GET' -and $Status -in '401','403'
    if (!$framework -and !$iis -and !$custom -and !$ViewState -and !$anomaly -and
        !$dynamic -and !$probe -and !$partial -and !$denied) { return $false }
    $key=[Convert]::ToBase64String($huntState.Hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($path)))
    if (!$path) { $key='' }
    $suffix=''
    if ($iis -and $path.Contains('/../') -and $path -notmatch '//|\\') {
        $tail=$path.Substring($path.LastIndexOf('/../',[StringComparison]::Ordinal)+3)
        if ($tail.Length -gt 1 -and $tail -notmatch '/\.{1,2}(?:/|$)') {
            $suffix=[Convert]::ToBase64String($huntState.Hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($tail)))
        }
    }
    $folder=''
    if ($probe -or $partial) {
        $dir=$path.Substring(0,$path.LastIndexOf('/')+1)
        $folder=[Convert]::ToBase64String($huntState.Hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($dir)))
    }
    $huntState.Events.Add([pscustomobject]@{
        Ms=$ms; Client=$Client; Site=$Site; Method=$Method; Code=[int]$Status; Native=$Native -and [bool]$Hit.Rule
        PathKey=$key; Suffix=$suffix; Folder=$folder; Waf=$Waf; Blocked=$Blocked; Framework=$framework; IIS=$iis
        Denied=$denied; Dynamic=$dynamic; Probe=$probe; Config=$path -match '/(?:web|machine)\.config$'; Partial=$partial; Anomaly=$anomaly
        ViewState=$ViewState; Custom=$custom; Order=$summary.Records
    })
    return $false
}

function ConvertTo-HuntTime($Stamp) {
    if ($Stamp -is [datetime]) {
        if ($Stamp.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Stamp,[DateTimeKind]::Utc) }
        return $Stamp.ToUniversalTime()
    }
    if ($Stamp -is [datetimeoffset]) { return $Stamp.UtcDateTime }
    if ($Stamp -notmatch '^\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)?$') { return }
    $parsed=[datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse($Stamp,[Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal,[ref]$parsed)) { return $parsed.UtcDateTime }
}

function Get-HuntField([hashtable]$Fields,[string[]]$Names) {
    foreach ($key in $Names) {
        $item=$Fields[$key]
        if ($null -ne $item -and $item -ne '' -and $item -ne '-') { return $item }
    }
}

function Import-HuntRow([hashtable]$Fields,[string]$FallbackSite,[string]$Raw) {
    $stamp=Get-HuntField $Fields 'timestamp','timeGenerated','datetime','utc','@timestamp'
    if ($Fields.date -and $Fields.time) { $stamp="$($Fields.date) $($Fields.time)Z" }
    elseif (!$stamp) { $stamp=$Fields.time }
    $at=ConvertTo-HuntTime $stamp
    if (!$at) { throw 'HuntTime' }
    if ($at -lt $since -or $at -gt $until) { return }
    $client=Get-HuntField $Fields 'clientIp','c-ip','client_ip','clientip_s','remote_addr','srcip'
    $site=Get-HuntField $Fields 's-sitename','site','siteid'
    $domain=Get-HuntField $Fields 'cs-host','host','hostname','host_s','hostname_s','server_name'
    $requestId=Get-HuntField $Fields 'requestId','trackingReference','eventId'
    $method=Get-HuntField $Fields 'cs-method','method','requestMethod','httpMethod','request_method'
    $uri=Get-HuntField $Fields 'cs-uri-stem','cs-uri','requestUri','url','uri','path','requesturi_s','request_uri'
    $query=Get-HuntField $Fields 'cs-uri-query','query','queryString'
    $status=Get-HuntField $Fields 'sc-status','httpStatus','status','statusCode','httpStatusCode'
    $protocol=Get-HuntField $Fields 'cs-version','protocol','httpVersion','server_protocol'
    $range=Get-HuntField $Fields 'Range','cs(Range)','http_range','requestRange'
    $content=Get-HuntField $Fields 'Content-Range','sc(Content-Range)','contentRange','sent_http_content_range'
    # Do not use System.Uri here. It can collapse dot segments before detection.
    if ($uri -match '^https?://([^/?#]+)(/.*)$') {
        if (!$domain) { $domain=$Matches[1] }
        $uri=$Matches[2]
    }
    if (!$site -and !$domain) { $site=$FallbackSite }
    if ($site -or $domain) { $site="$site|$domain" }
    $waf=''
    if ($Fields.category -eq 'FrontDoorWebApplicationFirewallLog') {
        $rule=Get-HuntField $Fields 'ruleId','ruleid_s'
        if (!$rule) { $rule=((Get-HuntField $Fields 'ruleName','rulename_s') -split '[-_/]')[-1] }
        if ($rule -match '^99001022$') { $waf='Framework' }
        elseif ($rule -match '^99001023$') { $waf='IIS' }
    }
    if (!$waf -and !$uri) { throw 'HuntUri' }
    if ($uri.Length -gt 65536 -or $query.Length -gt 65536) { throw 'HuntLength' }
    $action=Get-HuntField $Fields 'action','action_s'
    $blocked=$action -in 'Block','Blocked','Deny','Denied'
    $viewState=$false
    if ($method -eq 'POST' -and $uri -match '\.aspx(?:[?#]|$)') {
        $length=0L
        $large=([long]::TryParse($Fields.ViewStateLength,[ref]$length) -and $length -ge 65536) -or
            ([string]$Fields.__VIEWSTATE).Length -ge 65536
        $viewState=($large -and $status -in '400','500') -or [string]$Fields.ViewStateError -in 'true','1'
    }
    $hit=Get-RequestSignal $uri -LogRecord -AsRecord -Query $query
    $null=Add-HuntRecord $at $client $site $method $uri $query $status $protocol $range $content $hit $waf $blocked $viewState $false $requestId $Raw $Fields['cs-username'] $Fields['sc-substatus']
}

function Add-HuntFields($Record,[hashtable]$Fields,[string]$Context='') {
    if ($Record -isnot [pscustomobject]) { throw 'HuntType' }
    foreach ($p in $Record.PSObject.Properties) {
        $key=$p.Name.Trim()
        if ((!$Context -and $key -eq 'properties') -or
            ($Context -in '','properties' -and $key -in 'headers','requestHeaders','responseHeaders')) {
            if ($p.Value -is [pscustomobject]) { Add-HuntFields $p.Value $Fields $key }
            continue
        }
        if ($Context -eq 'requestHeaders' -and $key -notin 'Range','http_range','cs(Range)','requestRange') { continue }
        if ($Context -eq 'responseHeaders' -and $key -notin 'Content-Range','sc(Content-Range)','contentRange','sent_http_content_range') { continue }
        if ($Context -eq 'headers' -and $key -notin 'Range','http_range','cs(Range)','requestRange','Content-Range','sc(Content-Range)','contentRange','sent_http_content_range') { continue }
        if (!$Fields.ContainsKey($key) -and ($p.Value -is [string] -or $p.Value -is [ValueType])) {
            $Fields[$key]=$p.Value
        }
    }
}

function Split-HuntCsv([string]$Line) {
    # One bounded record per physical line, with CSV-escaped quotes.
    $start=0
    $width=0
    do {
        $cell=$huntState.CsvPattern.Match($Line,$start)
        if (!$cell.Success -or ++$width -gt 512) { throw 'HuntCsv' }
        if ($cell.Groups[1].Success) { $cell.Groups[1].Value.Replace('""','"') }
        else { $cell.Groups[2].Value }
        $start+=$cell.Length
    } while ($cell.Groups[3].Value)
}

function Import-HuntLine([string]$Line,$Layout) {
    $line=$Line.Trim()
    if (!$line) { return }
    if ($line[0] -in '{','[') {
        # Reject extreme nesting before ConvertFrom-Json, including on PS 5.1.
        $depth=0
        foreach ($token in [regex]::Matches($line,'"(?>[^"\\]+|\\.)*"|[{}\[\]]')) {
            if ($token.Value -in '{','[') { if (++$depth -gt 16) { throw 'HuntDepth' } }
            elseif ($token.Value -in '}',']') { $depth-- }
        }
        $parsed=ConvertFrom-Json -InputObject $line -ErrorAction Stop
        if ($parsed -is [pscustomobject] -and $parsed.records -is [array]) { $parsed=$parsed.records }
        if (!$parsed) { throw 'HuntJson' }
        foreach ($obj in $parsed) {
            if ($huntState.Summary.Records -ge 100000 -or (Test-Expired)) { throw 'HuntLimit' }
            $fields=@{}
            try { Add-HuntFields $obj $fields; Import-HuntRow $fields $Layout.Site $line }
            catch { $huntState.Summary.Skipped++ }
        }
        return
    }
    if ($line[0] -eq '#') {
        if ($line -notlike '#Fields:*') { return }
        $Layout.Csv=$false
        $Layout.Header=$null
        $columns=$line.Substring(8).Trim() -split '\s+'
    } elseif (!$Layout.Header) {
        $Layout.Csv=$true
        $columns=@(Split-HuntCsv $line)
    } else {
        if ($Layout.Csv) { $values=@(Split-HuntCsv $line) } else { $values=$line -split '\s+' }
        if ($values.Length -ne $Layout.Header.Length) { throw 'HuntWidth' }
        $fields=@{}
        for ($i=0;$i -lt $values.Length;$i++) { $fields[$Layout.Header[$i]]=$values[$i].Trim() }
        Import-HuntRow $fields $Layout.Site $line
        return
    }
    $known=@{}
    if ($columns.Length -lt 2 -or $columns.Length -gt 512) { throw 'HuntHeader' }
    for ($i=0;$i -lt $columns.Length;$i++) {
        $key=$columns[$i].Trim()
        if (!$key -or $known.ContainsKey($key)) { throw 'HuntHeader' }
        $known[$key]=$true; $columns[$i]=$key
    }
    $Layout.Header=$columns
}

function Read-HuntFile([string]$Path) {
    $path=Resolve-LocalPath $Path
    $summary=$huntState.Summary
    $layout=@{ Header=$null; Csv=$false; Site='' }
    if ($path -match '[\\/]W3SVC([0-9]{1,10})[\\/][^\\/]+\z') { $layout.Site='w3svc'+$Matches[1] }
    $source=[IO.File]::Open($path,'Open','Read','Read')
    $gzip=$null
    try {
        if (!$source.Length -or $source.Length -gt $huntState.InputBytes) { throw 'HuntSize' }
        $huntState.InputBytes-=$source.Length
        $stream=$source
        if ($path -like '*.gz') {
            # GZipStream on old .NET may silently stop at a truncated trailer.
            # Verify the stored byte count for the supported single-member files.
            if ($source.Length -lt 18) { throw 'HuntGzip' }
            $trailer=[byte[]]::new(4)
            $source.Position=$source.Length-4
            if ($source.Read($trailer,0,4) -ne 4) { throw 'HuntGzip' }
            $expected=[BitConverter]::ToUInt32($trailer,0)
            $source.Position=0
            $gzip=[IO.Compression.GZipStream]::new($source,[IO.Compression.CompressionMode]::Decompress,$true)
            $stream=$gzip
        }
        $huntState.Imported++
        $count=0L
        $buf=[byte[]]::new(65536)
        $latin=[Text.Encoding]::GetEncoding(28591)
        $utf8=[Text.UTF8Encoding]::new($false,$true)
        $carry=''; $drop=$false
        do {
            if (Test-Expired) { throw 'HuntLimit' }
            $n=$stream.Read($buf,0,[int][Math]::Min($huntState.OutputBytes+1L,65536L))
            if ($n -gt $huntState.OutputBytes) { $huntState.OutputBytes=0; throw 'HuntSize' }
            $count+=$n; $huntState.OutputBytes-=$n
            $lines=($carry+$latin.GetString($buf,0,$n)).Split([char]10)
            $last=$lines.Length-1
            $carry=$lines[$last]
            if (!$n -and $carry) { $last++ }
            for ($i=0;$i -lt $last;$i++) {
                if ($drop) { $drop=$false; continue }
                if (!$lines[$i]) { continue }
                if ($summary.Records -ge 100000 -or (($i % 128) -eq 0 -and (Test-Expired))) { throw 'HuntLimit' }
                if ($lines[$i].Length -gt 128KB) { $summary.Skipped++; continue }
                try { Import-HuntLine ($utf8.GetString($latin.GetBytes($lines[$i])).TrimStart([char]0xfeff)) $layout }
                catch { $summary.Skipped++ }
            }
            if ($carry.Length -gt 128KB) {
                if (!$drop) { $summary.Skipped++ }
                $drop=$true; $carry=''
            }
        } while ($n)
        if (($gzip -and $expected -ne $count) -or (!$gzip -and $source.Length -ne $count)) { throw 'HuntSize' }
        $summary.Files++
    } finally {
        if ($gzip) { $gzip.Dispose() }
        $source.Dispose()
    }
}

function Get-HuntInstallTime($Updates) {
    $latest=$null
    foreach ($update in $Updates) {
        if ($update.Found -ne $true -or $update.Incomplete -ne $false -or $update.EvidenceConflict -ne $false -or
            $update.BootRelation -notin 'BEFORE_BOOT','AFTER_BOOT') { return }
        $date=ConvertTo-HuntTime $update.InstalledUtc
        if (!$date) { return }
        if ($date -gt $latest) { $latest=$date }
    }
    if ($latest) { $rest=0L; [Math]::DivRem($latest.Ticks,10000L,[ref]$rest) }
}

function Complete-HuntIndex {
    $summary=$huntState.Summary
    $patch=@{ Framework=(Get-HuntInstallTime $r.Updates); IIS=(Get-HuntInstallTime $r.IISUpdates)
              HttpSys=(Get-HuntInstallTime $r.HttpSysUpdates) }
    $clients=@{}; $sites=@{}; $sourceCounts=@{}
    $denials=@{}; $probes=@{}; $accepted=@{}; $pages=@{}
    $position=0
    foreach ($item in ($huntState.Events | Sort-Object Ms,Order)) {
        if ((++$position % 256) -eq 0 -and (Test-Expired)) { $summary.Skipped+=$huntState.Events.Count-$position+1; break }
        $scope="$($item.Client)|$($item.Site)"
        $full="$scope|$($item.PathKey)"
        $page="$($item.Site)|$($item.PathKey)"
        $directory="$scope|$($item.Folder)"
        $canJoin=$item.Client -and $item.Site -and $item.PathKey
        $signals=[ordered]@{}
        $review=@{}
        if ($item.Framework) { $signals.Framework=if ($item.Waf -eq 'Framework') { 'WAF' } else { 'Request' } }
        if ($item.IIS) { $signals.IIS=if ($item.Waf -eq 'IIS') { 'WAF' } else { 'Request' } }
        if ($item.Anomaly) { $signals.HttpSys='RangeAnomaly'; $review.HttpSys=$true }
        if ($item.ViewState) { $summary.ViewState++; $signals.Shared='ViewState'; $review.Shared=$true }
        elseif ($item.Custom) { $signals.Shared='CustomIP'; $review.Shared=$true }
        # Always compare in event time, not file order. A filter action, matching IP
        # alone, or a timestamp tie must never promote a request to possible success.
        if ($canJoin -and !$item.Blocked) {
            $begin=$item.Ms-300000L
            if ($item.Method -eq 'GET' -and $item.Code -in 200,206) {
                if ($item.IIS) {
                    foreach ($key in $item.PathKey,$item.Suffix) {
                        if (!$key) { continue }
                        $refused=$denials["$scope|$key"]
                        if ($refused -ge $begin -and $refused -lt $item.Ms) {
                            $signals.IIS='DeniedThenAllowed'; $review.IIS=$true; break
                        }
                    }
                }
                if ($item.Dynamic -and !$item.Framework -and !$item.IIS -and !$pages.ContainsKey($page)) {
                    $prior=$accepted[$scope]
                    if ($prior -and $prior.Ms -ge $begin -and $prior.Ms -lt $item.Ms -and $item.PathKey -cne $prior.PathKey) {
                        $signals.Framework='NewPage'; $review.Framework=$true
                    }
                }
                if ($item.Partial -and !$item.Anomaly) {
                    $prior=$probes[$directory]
                    if ($prior -and $prior.Ms -ge $begin -and $prior.Ms -lt $item.Ms -and ($item.Config -or $prior.PathKey -ceq $item.PathKey)) {
                        $signals.HttpSys='ProbeSequence'
                    }
                }
            }
            if ($item.Denied -and $item.PathKey) { $denials[$full]=$item.Ms }
            if ($item.Probe) { $probes[$directory]=$item }
            if ($item.Framework -and (($item.Code -ge 200 -and $item.Code -lt 300) -or $item.Code -eq 500)) {
                $accepted[$scope]=$item
            }
        }
        if ($item.Dynamic -and $item.Site) { $pages[$page]=$true }
        if (!$signals.Count) { continue }
        if ($item.Client -and !$clients.ContainsKey($item.Client)) { $clients[$item.Client]='Client-'+($clients.Count+1) }
        if ($item.Site -and !$sites.ContainsKey($item.Site)) { $sites[$item.Site]='Site-'+($sites.Count+1) }
        $client=if ($item.Client) { $clients[$item.Client] } else { 'Unknown' }
        $site=if ($item.Site) { $sites[$item.Site] } else { 'Unknown' }
        if (!$sourceCounts.ContainsKey($scope)) { $sourceCounts[$scope]=[pscustomobject]@{ Client=$client; Site=$site; Count=0 } }
        $sourceCounts[$scope].Count++
        if ($signals.Shared -and $signals.Count -eq 1) { $summary.Shared.Standalone++ }
        elseif (!$item.Native) { $summary.NewAttempts++; if ($item.Blocked) { $summary.NewBlocked++ } }
        foreach ($side in $signals.Keys) {
            $row=$summary[$side]
            $row.Attempts++
            if ($item.Native -and (($side -eq 'Framework' -and $item.Framework) -or ($side -eq 'IIS' -and $item.IIS))) { $row.Existing++ }
            if ($item.Blocked -and $side -ne 'Shared') { $row.Blocked++; $outcome='BLOCKED' }
            elseif ($review[$side]) { $row.Review++; $outcome='REVIEW' }
            else { $outcome='ATTEMPT' }
            if (!$patch[$side] -or $patch[$side] -eq $item.Ms) { $row.UnknownTime++ }
            elseif ($item.Ms -lt $patch[$side]) { $row.Before++ } else { $row.After++ }
            if ($summary.Timeline.Count -lt 256) {
                $summary.Timeline.Add([pscustomobject]@{ Utc=[datetime]::new($item.Ms*10000L,[DateTimeKind]::Utc).ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[Globalization.CultureInfo]::InvariantCulture)
                    Client=$client; Site=$site; Signal=$signals[$side]; Outcome=$outcome
                    Status=if ($item.Code) { $item.Code } else { $null }; Side=$side })
            } else { $summary.Limited=$true }
        }
    }
    foreach ($entry in ($sourceCounts.Values | Sort-Object @{Expression='Count';Descending=$true},Client,Site)) {
        if ($summary.Sources.Count -ge 64) { $summary.Limited=$true; break }
        $summary.Sources.Add($entry)
    }
    if ($summary.Skipped) { $summary.Limited=$true }
    if ($summary.Limited -or $huntState.InvalidRange) { $summary.HttpSysCoverage=$false }
    if ($summary.Limited) { Add-Gap Hunt '部分补充日志无法读取、解析或超出分析及显示上限' }
    $r.Hunt=$summary
}

function Get-HuntLogEvidence {
    if (!$huntState) { $huntState=New-HuntIndex }
    $summary=$huntState.Summary
    try {
        $roots=@($HuntLogs | Select-Object -First 16)
        if ($HuntLogs.Count -gt 16) { $summary.Skipped+=$HuntLogs.Count-16 }
        $roots+=$huntState.Archive.ToArray()
        foreach ($root in $roots) {
            if ((Test-Expired) -or $summary.Records -ge 100000) { $summary.Skipped++; break }
            try {
                $root=Resolve-LocalPath $root
                if ([IO.Directory]::Exists($root)) {
                    if ([IO.Path]::GetPathRoot($root) -eq $root) { throw 'HuntRoot' }
                    $files=@(Get-TreeFiles $root Hunt 3 $huntState | Where-Object { $_.Name -match '\.(?:csv|jsonl?|ndjson|txt|log|w3c)(?:\.gz)?$|\.gz$' } | Select-Object -First 129)
                    if (!$files.Count -or ($r.Gaps.Keys -like 'Hunt | *')) { $summary.Limited=$true }
                } else { $files=@([IO.FileInfo]::new($root)) }
                foreach ($file in $files) {
                    if ($huntState.Imported -ge 128 -or $summary.Records -ge 100000 -or !$huntState.OutputBytes -or (Test-Expired)) { $summary.Skipped++; break }
                    if ($file.Name -notmatch '\.(?:csv|jsonl?|ndjson|txt|log|w3c)(?:\.gz)?$|\.gz$') { $summary.Skipped++; continue }
                    try { Read-HuntFile $file.FullName }
                    catch { $summary.Skipped++ }
                }
            } catch { $summary.Skipped++ }
        }
        if ($roots.Count -and !$summary.Records) { $summary.Limited=$true; Add-Gap Hunt '回溯窗口内没有可解析记录，无法验证覆盖' }
        Complete-HuntIndex
    } finally {
        $huntState.Hash.Dispose()
        $huntState.Events.Clear()
        $huntState.Seen.Clear()
        $huntState.Archive.Clear()
    }
}

function Get-RequestTarget([string]$Path) {
    # A route name is a hint, not proof of an ACL. Never open the configuration or the response.
    # 路径名仅提示需核实授权，不读取配置内容或响应。
    if ($Path -match '(?:^|[/\\])(?:web|machine)\.config\z') { return 2 }
    if ($Path -match '(?:^|[/\\])(?:trace|elmah)\.axd\z') { return 1 }
    if ($Path -match '(?:^|[/\\])(?:admin|private|protected|secure|app_data)(?:[/\\]|\z)' -and
        $Path -notmatch '(?:^|[/\\])(?:login|logon|sign-?in|logout|sign-?out|auth)(?:[/\\.]|\z)' -and
        ($Path -notmatch '\.[^/\\]*\z' -or $Path -match '\.(?:aspx?|ashx|asmx|svc)\z')) { return 1 }
    return 0
}

function Get-RequestSignal([string]$Uri,[switch]$LogRecord,[switch]$AsRecord,[string]$Query) {
    # Split before decoding so search text cannot become a path indicator.
    # 先分离请求路径与查询内容，搜索词中的引号、换行或技术术语不单独判为攻击。
    if (!$Uri -or $Uri.Length -gt 65536 -or $Query.Length -gt 65536) { return }
    $parts=($Uri -split '#',2)[0] -split '\?',2
    if ($Query) { $parts += $Query }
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
    $compile = ($vb -and ($dot -or $punct -or $newline)) -or ($punct -and $newline) -or ($dot -and ($punct -or $newline))
    $suspect=$false; $target=0; $signal=$null; $rule=$null
    if ($LogRecord) {
        # Never combine indicators from unrelated parameters. Ordinary handlers do not trigger alerts.
        # 不跨参数拼接请求特征，常规资源请求不触发告警。
        $markerPattern='[/\\]\(x\('
        $parentPattern='[/\\]\.\.(?:[/\\?]|\z)'
        $marker=$path -match $markerPattern
        $parent=$path -match $parentPattern
        $suspect=$marker -and $parent
        if ($marker -or $parent) { $signal='WeakIIS' }
        elseif ($punct -or $newline) { $signal='WeakFramework' }
        if ($path -match '[/\\]webresource\.axd(?:[/\\?]|\z)') {
            for ($q=1; $q -lt $parts.Count; $q++) {
                foreach ($field in $parts[$q].Split('&')) {
                    $value=$field.Substring($field.IndexOf('=')+1)
                    $queryMarker=$value -match $markerPattern
                    $queryParent=$value -match $parentPattern
                    if (!$queryMarker -and !$queryParent) { continue }
                    $signal='WeakIIS'
                    if (($marker -or $queryMarker) -and ($parent -or $queryParent)) {
                        $suspect=$true
                        $target=[math]::Max($target,(Get-RequestTarget $value))
                    }
                }
            }
        }
    }
    if ($compile -and $suspect) {
        $signal='RequestBoth'; $rule='同一请求包含两项漏洞相关特征，仅计一次，请复核'
    } elseif ($suspect) {
        $signal='RequestIIS'; $rule='CVE-2026-105519 可疑请求组合，需对照 IIS 错误与授权日志复核'
    } elseif ($compile) {
        $signal='RequestFramework'; $rule='路径中存在多项运行时编译异常特征'
    } elseif (($token -and $dot) -or ($path -match '[/\\]winsxs[/\\]' -and ($dot -or $punct))) {
        $signal='RequestFramework'; $rule='异常路径组合特征'
    }
    if ($AsRecord -and $signal) {
        if ($rule) { $target=[math]::Max($target,(Get-RequestTarget $path)) }
        return @{ Signal=$signal; Rule=$rule; Target=$target }
    }
    if ($rule) { return $rule }
}

function Get-RequestColumns([string]$Header) {
    $names=$Header.Substring(8).Trim() -split '\s+'
    $idx=@{}
    for ($j=0;$j -lt $names.Length;$j++) {
        if ($idx.ContainsKey($names[$j])) { return }
        $idx[$names[$j]]=$j
    }
    if (!$idx.ContainsKey('date') -or !$idx.ContainsKey('time') -or
        !($idx.ContainsKey('cs-uri-stem') -or $idx.ContainsKey('cs-uri'))) { return }
    $useStem=$idx.ContainsKey('cs-uri-stem') -and ($idx.ContainsKey('cs-uri-query') -or !$idx.ContainsKey('cs-uri'))
    return @{
        Width=$names.Length; Date=$idx['date']; Time=$idx['time']
        Client=$idx['c-ip']; HostName=$idx['cs-host']; SiteName=$idx['s-sitename']; Protocol=$idx['cs-version']
        Range=$idx['cs(Range)']; ContentRange=$idx['sc(Content-Range)']; RequestId=$idx['requestId']
        ViewLength=$idx['ViewStateLength']; ViewError=$idx['ViewStateError']
        Uri=if ($useStem) { $idx['cs-uri-stem'] } else { $idx['cs-uri'] }
        Query=$idx['cs-uri-query']; Status=$idx['sc-status']; SubStatus=$idx['sc-substatus']
        Method=$idx['cs-method']; User=$idx['cs-username']
        MissingQuery=$useStem -and !$idx.ContainsKey('cs-uri-query')
    }
}

function Read-RequestLog($File, $Row, $Budget, $Dates) {
    foreach ($field in 'MissingQueryField','MissingAuthField','WeakFramework','WeakIIS') {
        if (!$Row.PSObject.Properties[$field]) {
            Add-Member -InputObject $Row -NotePropertyName $field -NotePropertyValue 0L
        }
    }
    $path = Resolve-LocalPath $File.FullName
    $stream = [IO.File]::Open($path,'Open','Read','ReadWrite, Delete')
    try {
        $bytes = $stream.Length
        if ($bytes -gt $Budget.Bytes) {
            # Seek near the tail of oversized files. Retain the W3C field header, discard a partial line.
            # 大文件保留 W3C 字段头并读取尾部，跳过起始处不完整的行。
            Add-Gap $Row.Type '日志字节预算不足，仅检查文件尾部'
            $prefix = [byte[]]::new([int][math]::Min(8192L,([long]$Budget.Bytes -shr 2)))
            $got=$stream.Read($prefix,0,$prefix.Length)
            $Row.Bytes += $got
            $header = [regex]::Match([Text.Encoding]::UTF8.GetString($prefix,0,$got),'(?im)^\uFEFF?#Fields:[^\r\n]+(?=\r?\n)').Value.TrimStart([char]0xfeff)
            $Budget.Bytes=[math]::Max(0L,([long]$Budget.Bytes-$got))
            [void]$stream.Seek(($bytes-$Budget.Bytes),[IO.SeekOrigin]::Begin)
            $tail=$true
        } else { $header=''; $tail=$false }
        $left=[math]::Min([long]$bytes,[long]$Budget.Bytes)
        $Budget.Bytes -= $left
        $Row.Bytes += $left
        $Row.Files++
        $buf = [byte[]]::new(65536)
        $layout = $null
        $isHttpErr=($Row.Type -eq 'HTTPERR')
        if (!$isHttpErr -and $huntState) { $huntState.Summary.Files++ }
        $site=if (!$isHttpErr -and $path -match '[\\/]W3SVC([0-9]{1,10})[\\/][^\\/]+\z') { $Matches[1] -as [uint32] }
        $httpLegacy=@{Date=0;Time=1;Uri=7;Status=8}
        $httpCurrent=@{Date=0;Time=1;Uri=8;Status=9}
        $validDay=$null
        $parsedDate=[datetime]::MinValue
        $carry = ''
        $drop=$tail
        $lineNo=0
        $bad=0
        if ($header) {
            $layout=Get-RequestColumns $header
            if (!$layout) { $bad++ }
        }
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
            for ($i=0; $i -lt $last; $i++) {
                $lineNo++
                if ($drop) { $drop=$false; continue }
                $line=$lines[$i].TrimEnd("`r")
                if (!$line) { continue }
                if ($line[0] -eq [char]0xef) { $line=$line -replace '^\xEF\xBB\xBF','' }
                if ($line.Length -gt 65536) { $bad++; continue }
                if ($line.StartsWith('#')) {
                    if ($line -like '#Fields:*') {
                        $layout=Get-RequestColumns $line
                        if (!$layout) { $bad++ }
                    }
                    continue
                }
                $fields=$line.Split([char[]]@(32,9),[StringSplitOptions]::RemoveEmptyEntries)
                $idx=$layout
                if ($layout) {
                    if ($fields.Length -ne $idx.Width) { $bad++; continue }
                } elseif ($isHttpErr) {
                    # Older HTTPERR records may omit cs-version. A connection timeout can have no URI.
                    # 旧版 HTTPERR 可能没有 cs-version，连接超时也可能没有 URI。
                    $idx=if ($fields[6] -match '^HTTP/' -or ($fields[6] -eq '-' -and $fields[7] -match '^[a-z]+$')) { $httpCurrent } else { $httpLegacy }
                    if ($fields.Length -le $idx.Status) { $bad++; continue }
                } else { $bad++; continue }
                $uri=$fields[$idx.Uri]
                if (!$isHttpErr -and $uri -eq '-') { $bad++; continue }
                $status=$null; $subStatus=$null
                if ($null -ne $idx.Status) {
                    $status=$fields[$idx.Status]
                    if ($isHttpErr -and $status -eq '-') { $status=$null }
                    elseif ($status -notmatch '^[0-9]{3}$') { $bad++; continue }
                }
                if ($null -ne $idx.SubStatus) {
                    $subStatus=$fields[$idx.SubStatus]
                    if ($subStatus -eq '-') { $subStatus=$null }
                    elseif ($subStatus -notmatch '^[0-9]{1,5}$') { $bad++; continue }
                }
                $day=$fields[$idx.date]
                $clock=$fields[$idx.time]
                if ($validDay -ne $day) {
                    if (![datetime]::TryParseExact($day,'yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture,
                        [Globalization.DateTimeStyles]::None,[ref]$parsedDate)) { $bad++; continue }
                    $validDay=$day
                }
                if ($clock -notmatch '^(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?$') { $bad++; continue }
                $utc="$day $($clock.Substring(0,8))"
                if ([string]::CompareOrdinal($utc,$fromText) -lt 0 -or [string]::CompareOrdinal($utc,$toText) -gt 0) { continue }
                $Dates[$day]=$true
                $Row.Lines++
                if (!$Row.FirstUtc -or $utc -lt $Row.FirstUtc) { $Row.FirstUtc=$utc }
                if (!$Row.LastUtc -or $utc -gt $Row.LastUtc) { $Row.LastUtc=$utc }
                if (!$isHttpErr -and $idx.MissingQuery) { $Row.MissingQueryField++ }
                $query=if ($null -ne $idx.Query) { $fields[$idx.Query] } else { '' }
                $check=$uri -match '%|"|/[(]|\\|\.\.|[^\x00-\x7F]' -or
                    ($uri -match '[/\\]webresource\.axd(?:[/\\?]|\z)' -and $query -match '%|/[(]|\\|\.\.')
                $collectHunt=$huntState -and !$isHttpErr
                if ($collectHunt -and $huntState.Summary.Records -ge $huntState.NativeLimit) {
                    $huntState.Summary.Skipped++
                    $collectHunt=$false
                }
                if (!$check -and !$collectHunt) { continue }
                if ($uri -match '[^\x00-\x7F]') { $uri=[Text.Encoding]::UTF8.GetString([Text.Encoding]::GetEncoding(28591).GetBytes($uri)) }
                if ($query -match '[^\x00-\x7F]') { $query=[Text.Encoding]::UTF8.GetString([Text.Encoding]::GetEncoding(28591).GetBytes($query)) }
                $hit=if ($check) { Get-RequestSignal $uri -LogRecord -AsRecord -Query $query }
                if ($collectHunt) {
                    try {
                        $client=if ($null -ne $idx.Client) { $fields[$idx.Client] }
                        $domain=if ($null -ne $idx.HostName -and $fields[$idx.HostName] -ne '-') { $fields[$idx.HostName] }
                        $name=if ($null -ne $idx.SiteName -and $fields[$idx.SiteName] -ne '-') { $fields[$idx.SiteName] }
                        if (!$name -and !$domain -and $site) { $name="w3svc$site" }
                        $scope=if ($domain -or $name) { "$name|$domain" }
                        $method=if ($null -ne $idx.Method) { $fields[$idx.Method] }
                        $protocol=if ($null -ne $idx.Protocol) { $fields[$idx.Protocol] }
                        $range=if ($null -ne $idx.Range) { $fields[$idx.Range] }
                        $content=if ($null -ne $idx.ContentRange) { $fields[$idx.ContentRange] }
                        $requestId=if ($null -ne $idx.RequestId) { $fields[$idx.RequestId] }
                        $user=if ($null -ne $idx.User) { $fields[$idx.User] }
                        $rawSubStatus=if ($null -ne $idx.SubStatus) { $fields[$idx.SubStatus] }
                        $view=$method -eq 'POST' -and $uri -match '\.aspx(?:[?#]|$)' -and
                            (($null -ne $idx.ViewLength -and ($fields[$idx.ViewLength] -as [long]) -ge 65536 -and $status -in '400','500') -or
                            ($null -ne $idx.ViewError -and $fields[$idx.ViewError] -in 'true','1'))
                        $at=ConvertTo-HuntTime "$day ${clock}Z"
                        if (!$at) { $huntState.Summary.Skipped++ }
                        elseif (Add-HuntRecord $at $client $scope $method $uri $query $status $protocol $range $content $hit '' $false $view $true $requestId $line $user $rawSubStatus) {
                            # 原始弱特征按文件行数统计，可疑请求和跨来源时间线才去重。
                            if ($hit.Rule) { continue }
                        }
                    } catch { $huntState.Summary.Skipped++ }
                }
                if (!$hit) { continue }
                if (!$hit.Rule) {
                    if ($hit.Signal -eq 'WeakIIS') { $Row.WeakIIS++ }
                    else { $Row.WeakFramework++ }
                    continue
                }
                $details=@{Status=$status;SubStatus=$subStatus;Source=$Row.Type;Signal=$hit.Signal}
                if ($site) { $details.SiteId=$site }
                if ($hit.Signal -eq 'RequestIIS') { $details.CVE='CVE-2026-105519' }
                elseif ($hit.Signal -eq 'RequestFramework') { $details.CVE='CVE-2026-142748' }
                # HTTPERR cannot establish application authorization. Status alone does not establish disclosure.
                # HTTPERR 无法验证应用授权，单凭状态码无法认定泄露。
                if (!$isHttpErr -and ($hit.Signal -ne 'RequestFramework' -or $hit.Target)) {
                    $method=if ($null -ne $idx.Method) { $fields[$idx.Method] }
                    if ($null -eq $idx.User -or !$method -or $method -eq '-' -or !$status) {
                        $Row.MissingAuthField++
                        $details.AuthUnavailable=$true
                    }
                    if ($method -eq 'GET' -and $status -in '200','206' -and
                        (!$subStatus -or $subStatus -eq '0') -and $hit.Target) {
                        if ($null -ne $idx.User -and $fields[$idx.User] -eq '-') { $details.AuthAnomaly=$true }
                        if ($hit.Target -eq 2) { $details.KeyExposure=$true }
                    }
                }
                $location = if ($tail) { '尾部片段' } else { "行 $lineNo" }
                Add-Finding Request $hit.Rule "$path ($location)" $utc $details
            }
        }
        $Row.Malformed+=$bad
        if ($bad) { Add-Gap $Row.Type '存在过长、缺少字段或不可解析的日志行' }
    } finally { $stream.Dispose() }
}

function Get-LogEvidence {
    $budgets=@{ IISLog=@{Bytes=([long]$MaxLogMB*1MB);Entries=$MaxFiles;CoveredRoots=@{}}
                HTTPERR=@{Bytes=([long]$MaxLogMB*1MB);Entries=$MaxFiles;CoveredRoots=@{}} }
    $fromText=$since.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
    $toText=$until.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
    if ($logDirs.Values -notcontains 'IISLog' -and $r.IISInstalled -ne $false -and !($r.Gaps.Keys -like 'IISLog | *')) {
        Add-Gap IISLog '没有可读的站点日志目录'
    }
    if ($logDirs.Values -notcontains 'HTTPERR') { Add-Gap HTTPERR '没有可读的 HTTPERR 目录' }
    foreach ($dir in ($logDirs.Keys | Sort-Object Length -Descending)) {
        $type=$logDirs[$dir]
        $b=$budgets[$type]
        $row=[pscustomobject]@{Type=$type; Directory=$dir; Files=0; Bytes=0L; Lines=0; Malformed=0; FirstUtc=$null; LastUtc=$null; DaysSeen=0
            MissingQueryField=0L; MissingAuthField=0L; WeakFramework=0L; WeakIIS=0L}
        $dates=@{}
        $b.Overlapped=$false
        $b.OwnLogs=$false
        $logs = @(Get-TreeFiles $dir $type 4 $b | Where-Object {
            if ($_.Extension -in '.log','.txt','.gz','.zip','.bz2') {
                $b.OwnLogs=$true
                $_.LastWriteTimeUtc -ge $since
            }
        } | Sort-Object LastWriteTimeUtc -Descending)
        $b.CoveredRoots[$dir]=$true
        # An extra parent of an already counted log root is not another site.
        # 额外提供的上级目录仅包含已检查的日志根时，不重复判缺口。独立站点仍单独核对。
        if ($b.Overlapped -and !$b.OwnLogs -and [IO.Path]::GetFileName($dir) -notmatch '^W3SVC[0-9]+$') { continue }
        $r.Logs.Add($row)
        foreach ($f in $logs) {
            if (Test-Expired) { break }
            if ($f.Extension -notin '.log','.txt') {
                if ($huntState -and $type -eq 'IISLog' -and $f.Extension -eq '.gz') {
                    if ($huntState.Archive.Count -lt 128) { $huntState.Archive.Add($f.FullName) }
                    else { $huntState.Summary.Skipped++ }
                    Add-Gap $type 'GZ 仅用于补充分析，不计入 W3C 连续覆盖'
                    continue
                }
                Add-Gap $type '压缩日志未展开'; continue
            }
            if ($b.Bytes -le 0) { Add-Gap $type '已达到日志字节上限'; break }
            try { Read-RequestLog $f $row $b $dates }
            catch { Add-Gap $type '读取日志失败' }
        }
        $row.DaysSeen=$dates.Count
        $r.FileCoverage.MissingQueryField+=$row.MissingQueryField
        if ($row.MissingAuthField) { Add-Gap AuthScope '可疑请求缺少 W3C 用户、方法或状态字段，无法核实授权情况' }
        if ($row.WeakFramework) {
            Add-Finding Inventory '请求路径包含孤立引号或分隔符，仅汇总，不判为攻击' $dir $null @{Signal='WeakFramework';Occurrences=$row.WeakFramework;Source=$type}
        }
        if ($row.WeakIIS) {
            Add-Finding Inventory '请求包含单一会话或路径特征，仅汇总，不判为攻击' $dir $null @{Signal='WeakIIS';Occurrences=$row.WeakIIS;Source=$type}
        }
        # HTTP.sys only records errors. Quiet days can be normal.
        # HTTP.sys 仅记录错误，连续无错误不代表日志不完整。
        if ($type -eq 'HTTPERR') { continue }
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

function Get-ScriptSignal([string]$Text, [string]$Extension, [ref]$SignalLine) {
    $call = switch -Regex ($Extension) {
        '^\.php\d*$' { '(?<![\w.])(?:eval|system|shell_exec|passthru|exec)\s*\(' }
        '^\.jsp$' { '\b(?:Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec|ProcessBuilder)\s*\(' }
        '^\.(asp|asa|cer)$' { '(?<![\w.])(?:Execute(?:Global)?\s+|Eval\s*\()|\bWScript\.Shell\b' }
        default { '\b(?:Process\s*\.\s*Start|ProcessStartInfo|Assembly\s*\.\s*Load(?:File|From)?)\s*\(' }
    }
    $inputRef='(?:\bRequest\s*(?:[\[(]|\.\s*(?:Form|QueryString|Params|Cookies|Files|InputStream|Item)\b)|\$_(?:POST|REQUEST|GET|COOKIE)\s*\[|\bgetParameter\s*\()'
    $decode='\b(?:FromBase64String|base64_decode|GZipStream|gzinflate|CreateDecryptor)\s*\('
    $options=[Text.RegularExpressions.RegexOptions]::IgnoreCase
    $timeout=[timespan]::FromMilliseconds(500)
    if (![regex]::IsMatch($Text,$call,$options,$timeout) -or
        ![regex]::IsMatch($Text,"$inputRef|$decode",$options,$timeout)) { return }

    # Ignore markup, client-side scripts, comments and string literals. Keep offsets for local review.
    # 只在同一服务端代码段内判断，忽略页面正文、客户端脚本、注释和字符串，保留原始行号。
    $php=$Extension -like '.php*'
    $vb=$Extension -in '.asp','.asa','.cer','.vbhtml' -or $Text -match '\blanguage\s*=\s*["'']?vb(?:script)?\b'
    $mask=if ($vb) { '(?ms)"(?:[^"\r\n]|"")*"|''[^\r\n]*|^[ \t]*rem\b[^\r\n]*|@\*.*?(?:\*@|\z)|<!--.*?(?:-->|\z)|<%--.*?(?:--%>|\z)' }
        else { '(?s)"(?:\\.|[^"\\])*"|''(?:\\.|[^''\\\r\n])*''|//[^\r\n]*|/\*.*?(?:\*/|\z)|@\*.*?(?:\*@|\z)|<!--.*?(?:-->|\z)|<%--.*?(?:--%>|\z)' }
    $block=if ($php) { '(?s)<\?(?:php\b|=)(?<code>.*?)(?:\?>|\z)' }
        elseif ($Extension -in '.ashx','.asmx') { '(?s)\A(?:\s*<%@.*?%>)?(?<code>.*)\z' }
        else { '(?s)<%--.*?(?:--%>|\z)|<%@.*?(?:%>|\z)|<%(?<code>.*?)(?:%>|\z)|<script\b[^>]*\brunat\s*=\s*["'']?server\b[^>]*>(?<code>.*?)(?:</script\s*>|\z)' }
    if (![regex]::IsMatch($Text,$block,$options,$timeout)) {
        if ($Extension -notin '.cshtml','.vbhtml') { return }
        $block='(?s)@\*.*?(?:\*@|\z)|(?<code>@\{.*?(?:\}|\z)|@code\b.*?(?:\bend\s+code\b|\z)|@[\w(][^<\r\n]*)'
    }
    $near='[\s\S]{0,384}?'
    $blank=[Text.RegularExpressions.MatchEvaluator]{ param($m) ' ' * $m.Length }
    foreach ($match in [regex]::Matches($Text,$block,$options,$timeout)) {
        $part=$match.Groups['code']
        if (!$part.Success -or ![regex]::IsMatch($part.Value,$call,$options,$timeout)) { continue }
        $code=[regex]::Replace($part.Value,$mask,$blank,$options,$timeout)
        if ($php) { $code=[regex]::Replace($code,'#[^\r\n]*',$blank,$options,$timeout) }
        foreach ($hint in $inputRef,$decode) {
            $found=[regex]::Match($code,"(?<call>$call)$near$hint|$hint$near(?<call>$call)",$options,$timeout)
            if (!$found.Success) { continue }
            if ($null -ne $SignalLine) {
                $before=$Text.Substring(0,($part.Index+$found.Groups['call'].Index))
                $SignalLine.Value=1+$before.Length-$before.Replace("`n",'').Length
            }
            if ($hint -eq $inputRef) { return '脚本执行或程序集加载调用附近出现请求输入，需核对数据流' }
            return '脚本执行或程序集加载调用附近出现解码操作'
        }
    }
}

function Test-MaliciousFileHash([string]$Digest) {
    # Microsoft Security Blog, 2026-12-11. Exact SHA-256 matches only.
    # 微软 2026-12-11 安全博客披露的四个 SHA-256，仅按完整哈希值匹配。
    if ($Digest -cnotmatch '\A[0-9A-Fa-f]{64}\z') { return $false }
    return $Digest -in @(
        '3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647',
        '9a58148e4e1c76300bfb963558d0c8a66bee0a7f8a724ec91b6b3b05c0081b83',
        '02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41',
        '31ded54b265bfca16fcf092de87066e39c57c492a80ad967b5d4cc21998c7ac3'
    )
}

function Test-CompiledSignal([byte[]]$Bytes) {
    # Never follow file dependencies or include virtual paths in results.
    # 仅读取根元素的虚拟路径，不打开依赖项，不在报告中保存虚拟路径。
    $settings=[Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver=$null
    $settings.MaxCharactersInDocument=8MB
    $stream=[IO.MemoryStream]::new($Bytes)
    try {
        $reader=[Xml.XmlReader]::Create($stream,$settings)
        try {
            [void]$reader.MoveToContent()
            if ($reader.LocalName -cne 'preserve') { return $false }
            $path=$reader.GetAttribute('virtualPath')
            if ($path.Length -gt 65536) { throw 'Invalid metadata length' }
            $nodes=1
            while ($reader.Read()) {
                $nodes++
                if ($nodes -gt 65536) { throw 'Metadata node limit' }
            }
            return [bool](Get-RequestSignal $path)
        } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}

function Get-FileEvidence($File, $Area, $Budget) {
    $web = $Area -eq 'Web'
    $recent = $File.LastWriteTimeUtc -ge $since -or $File.CreationTimeUtc -ge $since
    $page = $File.Name -match '\.(?:aspx?|ashx|asmx|asax|ascx|cshtml|vbhtml|php\d*|jsp|cer|asa)$'
    $compiled = $File.Extension -eq '.compiled' -and $Area -in 'Web','Temp'
    $program = $File.Extension -in '.exe','.dll','.scr','.com','.bin','.tmp'
    $inventory = $File.Extension -in '.hta','.ps1','.bat','.vbs','.js','.cmd','.zip','.7z','.rar','.dmp'
    if (!($web -and $page) -and !($recent -and ($page -or $inventory -or $program -or $compiled -or $File.Name -eq 'web.config'))) { return }
    $r.ScannedFiles++
    $path = Resolve-LocalPath $File.FullName
    $kind='Inventory'; $rule='近期新增或修改的文件，核对发布记录'
    if ($recent -and $File.Name -match '\.(?:jpg|jpeg|gif|png|pdf|docx?|xlsx?|txt)\.(?:exe|scr|com|hta|vbs|cmd|bat|ps1|aspx?|ashx|php\d*|jsp)$') {
        $kind='File'; $rule='近期文件使用文档或图片后缀加可执行后缀，需核对实际用途'
    }
    $digest=$null; $signer=$null; $signalLine=$null
    if ($page -or $compiled -or $program -or $kind -eq 'File') {
        if ($program -and $kind -eq 'Inventory' -and $File.Length -gt 8MB) {
            $r.FileCoverage.ExcludedBySize++
            $rule='近期程序超过 8 MB，未计算 SHA-256'
        } elseif ($File.Length -gt 8MB -or $File.Length -gt $Budget.Bytes) {
            if ($File.Length -gt 8MB) { $r.FileCoverage.OversizedContent++ }
            else { $r.FileCoverage.SkippedByBudget++ }
            Add-Gap $Area '单文件超过 8 MB 或内容预算不足，未读取内容或哈希'
        } else {
            $stream=[IO.File]::Open($path,'Open','Read','ReadWrite, Delete')
            try {
                if ($stream.Length -ne $File.Length) { throw '扫描期间文件大小变化' }
                $Budget.Bytes -= [long]$File.Length
                $buf = [byte[]]::new([int]$File.Length)
                $offset=0
                while ($offset -lt $buf.Length) {
                    $n=$stream.Read($buf,$offset,($buf.Length-$offset))
                    if (!$n) { throw '文件被截断' }
                    $offset+=$n
                }
                if ($stream.Length -ne $File.Length -or [IO.File]::GetLastWriteTimeUtc((Resolve-LocalPath $path)) -ne $File.LastWriteTimeUtc) {
                    throw '扫描期间文件时间或大小变化'
                }
            } finally { $stream.Dispose() }
            $sha=[Security.Cryptography.SHA256]::Create()
            try { $digest=[BitConverter]::ToString($sha.ComputeHash($buf)).Replace('-','') }
            finally { $sha.Dispose() }
            $r.FileCoverage.Hashed++
            if (Test-MaliciousFileHash $digest) {
                $kind='MaliciousFile'; $rule='文件 SHA-256 与微软公布的 NemesIIS 相关恶意文件完全匹配'
            } elseif ($compiled) {
                if (Test-CompiledSignal $buf) {
                    $kind='File'; $rule='ASP.NET 编译元数据中的虚拟路径出现多项异常特征'
                } else { $rule='近期 ASP.NET 编译元数据，供核对部署记录' }
            } elseif ($page) {
                $textReader=[IO.StreamReader]::new([IO.MemoryStream]::new($buf),[Text.Encoding]::UTF8,$true)
                try { $signal=Get-ScriptSignal $textReader.ReadToEnd() $File.Extension ([ref]$signalLine) } finally { $textReader.Dispose() }
                if ($signal) { $kind='WebShell'; $rule=$signal }
            }
            if ($program -and $kind -ne 'Inventory' -and $buf.Length -ge 2 -and $buf[0] -eq 77 -and $buf[1] -eq 90) {
                $signer=Get-EmbeddedSigner (Resolve-LocalPath $path)
            }
        }
    }
    $custom=$digest -and $kind -ne 'MaliciousFile' -and $r.IocSummary.Hashes -and $script:NemesLocalIocs.Hashes.Contains($digest)
    if ($custom) { Add-LocalIocHit }
    if ($kind -eq 'Inventory' -and !$recent -and !$custom) { return }
    $meta=[pscustomobject]@{ Area=$Area; Size=$File.Length; CreatedUtc=$File.CreationTimeUtc.ToString('o')
        WrittenUtc=$File.LastWriteTimeUtc.ToString('o'); SHA256=$digest; EmbeddedSigner=$signer }
    if ($kind -eq 'File' -and $compiled) {
        Add-Member -InputObject $meta -NotePropertyName Signal -NotePropertyValue Compiled
        Add-Member -InputObject $meta -NotePropertyName CVE -NotePropertyValue 'CVE-2026-142748'
    }
    if ($custom) {
        Add-Member -InputObject $meta -NotePropertyName IocSource -NotePropertyValue 'ioc-sha256.txt'
        if ($kind -eq 'Inventory') {
            $kind='File'; $rule='文件 SHA-256 命中本地情报，请复核文件来源'
            Add-Member -InputObject $meta -NotePropertyName Signal -NotePropertyValue CustomIOC
        }
    } elseif ($kind -eq 'MaliciousFile') {
        Add-Member -InputObject $meta -NotePropertyName IocSource -NotePropertyValue Microsoft
    }
    if ($signalLine) { Add-Member -InputObject $meta -NotePropertyName SignalLine -NotePropertyValue $signalLine }
    Add-Finding $kind $rule $path $meta.WrittenUtc $meta
}

function Get-FileScan {
    if (!$webDirs.Count -and $r.IISInstalled -ne $false) { Add-Gap Web '未定位网站目录' }
    $budget=@{Entries=$MaxFiles;Bytes=128MB}
    $seen=@{}
    $caches=@{}
    if ($r.IISInstalled -eq $true -and $env:windir) {
        foreach ($tree in 'Framework','Framework64') {
            foreach ($v in 'v2.0.50727','v4.0.30319') {
                try {
                    $cache=Resolve-LocalPath "$env:windir\Microsoft.NET\$tree\$v\Temporary ASP.NET Files" -AllowMissing
                    if ([IO.Directory]::Exists($cache)) { $caches[$cache]='Temp' }
                } catch { Add-Gap Temp '目录不可访问、为盘根、非本地固定盘或含重解析点，已跳过' }
            }
        }
        $r.OtherRoots=@($otherDirs.Keys)+@($caches.Keys)
    }
    foreach ($map in $webDirs,$caches,$otherDirs) {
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
            '^TraceScope$' { '缩短单次回溯时段，按时间窗口复查原始日志。' }
            '^AuthScope$' { '对照 W3C 方法、状态、用户字段和应用授权日志，不依据成功状态码推断绕过。' }
            '^NetworkScope$' { '对照 Sysmon 网络和 DNS 日志、安全事件 5156 及终端外联记录。' }
            '^CrashScope$' { '核对 Application Error、WER 和 WAS 的事件留存及应用池维护时间。' }
            '^Host$' { '核对管理员权限、Windows 版本和 .NET 分支。旧系统请查微软支持范围。' }
            '^ASPNET1309$' { '核对应用程序日志的 ASP.NET 事件和留存时间，并与站点请求记录交叉验证。' }
            '^(Update|Boot)$' { '对照更新管理记录、替代更新与上次开机时间。仅回收应用池无法证明已整机重启。' }
            '^DLL$' { '核对 32 位和 64 位 Framework 及全局程序集缓存（GAC）中的 System.Web.dll。' }
            '^(Worker|Sysmon7)$' { '核对工作进程启动后的 Sysmon 事件 7 或终端模块加载记录。磁盘版本无法证明加载时的版本。' }
            '^IIS$' { '分别核对 Windows 的 IIS 角色、W3SVC 服务及站点配置。权限不足时请用管理员身份复查。' }
            '^Modules$' { '核对站点、应用、模块清单和共享配置。对照已批准的部署记录。' }
            '^(Hunt|HttpSysScope)$' { '请补充缺失时段的日志，检查字段和读取上限，再复核来源和时间线。' }
            '^(IISLog|HTTPERR|QueryScope)$' { '检查日志目录、留存天数与归档。可用 -LogPath 补充本机 W3C 日志目录，并对照防火墙记录。' }
            '^(Security|Security4688|Sysmon1|Account)$' { '核对安全审计设置和留存时间，向集中日志平台查询同一时间段的记录。' }
            '^DefenderScope$' { '如使用其他防护产品，请核对其历史告警或集中日志。无需启动 Defender。' }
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
    $logGap=$limit -or $Data.Hunt.Limited -or ($gapAreas -match '^(IIS|IISLog|HTTPERR|ASPNET1309|QueryScope|HttpSysScope|Hunt)$').Count
    $procGap=$limit -or ($gapAreas -match '^(Worker|Security4688|Sysmon1|Sysmon7|Security)$').Count
    $fileGap=$limit -or ($gapAreas -match '^(Web|IIS|Temp|ProgramData|Public|File|HashScope)$').Count
    $auditGap=$logGap -or $procGap -or ($gapAreas -match '^(Defender|DefenderScope|Account|NetworkScope|CrashScope|AuthScope|TraceScope)$').Count
    $persGap=$limit -or ($gapAreas -match '^(Tasks|IIS|Modules|Account|Defender|DefenderScope)$').Count
    $c=$Data.Counts
    $total=0
    foreach ($kind in $c.Keys) { if ($kind -ne 'Inventory') { $total+=$c[$kind] } }
    $missing=@($Data.Updates | Where-Object { !$_.Found } | ForEach-Object KB)
    $restart=if ($Data.Decision.Framework.Restart) { $Data.Decision.Framework.Restart } else { $Data.Restart }
    $dll=if ($Data.Decision.ComponentState -eq 'NOT_APPLICABLE') { '不适用' }
        elseif (@($Data.Disk | Where-Object State -eq 'OLD').Count) { '低于基线' }
        elseif (!$Data.Disk.Count -or $gapAreas -contains 'DLL' -or @($Data.Disk | Where-Object State -eq 'UNKNOWN').Count) { '未核实' }
        else { '达到基线' }
    $loaded=if ($Data.Decision.RuntimeState -eq 'NOT_APPLICABLE') { '不适用' }
        elseif (@($Data.Workers | Where-Object State -eq 'OLD').Count) { '发现旧版本' }
        elseif ($gapAreas -contains 'Worker' -or @($Data.Workers | Where-Object State -eq 'UNKNOWN').Count) { '未核实' }
        elseif (!$Data.Workers.Count) { '未见运行中的 w3wp' } else { '已见达标加载记录' }
    $net35=if ($Data.Net35Known -ne $false) { $Data.Net35 }
    $summary=[ordered]@{
        主机=$Data.Host; 采集UTC=$Data.StartUtc; CVE=$Data.CVE; 等级=$Data.Decision.Risk; 补丁状态=$Data.Decision.PatchState
        操作系统=$Data.OS; IIS=$Data.IIS; W3SVC=$Data.W3SVC; ASPNET=$Data.AspNet; Net35=$net35; Net4=$Data.Net4
        适用KB=($Data.Baseline.KBs -join ','); 检出KB=(($Data.Updates | Where-Object Found | ForEach-Object KB) -join ',')
        未检出KB=($missing -join ','); DLL版本=$dll; 整机启动UTC=$Data.BootUtc; 重启验证=$restart
        待重启标志=($Data.Pending -join ','); 加载版本=$loaded; 回溯天数=$Data.Days
        可疑请求=(Get-StatusText $c.Request $logGap); 入侵关联线索=(Get-StatusText $c.Incident ($auditGap -or $fileGap))
        异常进程=(Get-StatusText $c.Process $procGap); 可疑WebShell=(Get-StatusText $c.WebShell $fileGap)
        可疑文件=(Get-StatusText ($c.File+$c.MaliciousFile) $fileGap); 持久化等线索=(Get-StatusText ($c.Persistence+$c.Account+$c.Defender) $persGap)
        日志覆盖=if ($auditGap) { '有缺口' } else { '未见明显缺口' }
        缺口种类=$Data.Gaps.Count; 建议=$Data.Decision.Advice; 退出码=$Data.Decision.ExitCode; 工具版本=$Data.ToolVersion
        补丁状态说明=$Data.Decision.PatchStateZh
        重启验证说明=if ($Data.Decision.Framework.RestartZh) { $Data.Decision.Framework.RestartZh }
            elseif ($restart -and $NemesLabelsZh.Restart[$restart]) { $NemesLabelsZh.Restart[$restart] } else { '未核实' }
        W3SVC说明=if ($NemesLabelsZh.W3SVC[$Data.W3SVC]) { $NemesLabelsZh.W3SVC[$Data.W3SVC] } else { $Data.W3SVC }
        Net35说明=if ($null -eq $net35) { '待核实' } elseif ($net35) { '检出安装记录' } else { '未检出安装记录' }
        待重启标志说明=(($Data.Pending | ForEach-Object { $NemesLabelsZh.Pending[$_] }) -join '、')
        IIS组件=if ($null -eq $Data.IISInstalled) { '待核实' } elseif ($Data.IISInstalled) { '已检出' } else { '未检出' }
        Web服务安装=if ($null -eq $Data.WebServiceInstalled) { '待核实' } elseif ($Data.WebServiceInstalled) { '已安装' } else { '未安装' }
        IIS识别依据=($Data.IISEvidence -join '、'); W3C日志配置=$Data.W3CLogging
        普通清单条数=$c.Inventory; 清单省略条数=$Data.InventoryOmitted
    }
    foreach ($key in $EvidenceStates.Keys) {
        $name=$EvidenceStates[$key]
        $summary[$name]=if ($Data.Decision.$key) { $Data.Decision.$key } else { 'UNKNOWN' }
        $label=$Data.Decision.("${key}Zh")
        $summary["${name}说明"]=if ($label) { $label } else { '未核实' }
    }
    # 跨通道关联不一定有独立 Incident 条目。 / Cross-channel evidence may lack a standalone finding.
    if (!$c.Incident -and $Data.Decision.IncidentState -eq 'CORRELATED') {
        $summary.入侵关联线索=$summary.入侵线索状态说明
    }
    $summary['需复核线索数']=$total
    $summary['已知恶意文件数']=[int]$c.MaliciousFile
    Add-CveSummary $Data $summary
    [pscustomobject]$summary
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

$EvidenceStates = [ordered]@{
    ComponentState='组件状态'; RuntimeState='运行时状态'; IncidentState='入侵线索状态'; CoverageState='采集覆盖状态'
}
$EvidenceNames = [ordered]@{
    组件状态='ComponentState';组件状态说明='ComponentDescription'
    运行时状态='RuntimeState';运行时状态说明='RuntimeDescription'
    入侵线索状态='IncidentState';入侵线索状态说明='IncidentDescription'
    采集覆盖状态='CoverageState';采集覆盖状态说明='CoverageDescription'
    需复核线索数='FindingCount';已知恶意文件数='MaliciousFileCount'
}

# Keep .NET legacy columns unchanged. Each new block identifies the CVE explicitly.
# 保留既有 .NET 列。新增分组明确区分每个漏洞的补丁、重启和证据。
$CveChecks=[ordered]@{框架='Framework';IIS='IIS';'HTTP.sys'='HttpSys'}
$CveIds=@{Framework='CVE-2026-142748';IIS='CVE-2026-105519';HttpSys='CVE-2026-145705'}
$CveComponents=@{Framework='.NET Framework';IIS='Windows IIS';HttpSys='Windows HTTP.sys'}
$PrerequisiteNames=[ordered]@{框架前置条件='FrameworkPrerequisites';IIS前置条件='IISPrerequisites';'HTTP.sys前置条件'='HttpSysPrerequisites'}
$InstallationNames=[ordered]@{安装顺序与重启='InstallationOrder'}

function Get-NemesPrerequisiteText($Data,$Check,[switch]$English) {
    if (!$Check.InstallReadiness -or !$Check.MinimumUBR -or !$Check.MinimumSSU -or !$Data.Build) { return '' }
    $build=$Data.Build
    $ubr=Get-NemesRevision $Data.UBR
    $stack=Get-NemesRevision $Data.ServicingStackRevision -Stack
    $missing=if ($English) { 'unverified' } else { '未核实' }
    $os=if ($null -ne $ubr) { "$build.$ubr" } else { $missing }
    $ssu=if ($null -ne $stack) { "$build.$stack" } else { $missing }
    if ($English) { "Current Windows $os, SSU $ssu. Minimum Windows $build.$($Check.MinimumUBR), SSU $build.$($Check.MinimumSSU)." }
    else { "本机 Windows ${os}，SSU ${ssu}。最低要求 Windows $build.$($Check.MinimumUBR)，SSU $build.$($Check.MinimumSSU)。" }
}

$CveFields=[ordered]@{
    漏洞编号='CVE';补丁状态='PatchState';补丁状态说明='PatchDescription'
    重启验证='Restart';重启验证说明='RestartDescription'
    适用KB='ApplicableKBs';实装KB='EvidenceKBs';修复基线='Minimum';实际版本='ObservedVersion';建议='Advice'
}
$CveNames=& {
    $names=[ordered]@{}
    foreach ($zh in $CveChecks.Keys) {
        foreach ($field in $CveFields.Keys) {
            $names[$zh+$field]=$CveChecks[$zh]+$CveFields[$field]
        }
    }
    $names['常规补丁组合']='StandardKBs'
    $names['常规补丁数量']='StandardKBCount'
    $names
}
$ActionNames=[ordered]@{
    已安装KB='CoveredKBs';需补装KB='MissingKBs';需补装数量='MissingCount';待核实KB='UnverifiedKBs'
}

$DownloadNames=[ordered]@{
    下载状态='DownloadState';前置包='PrerequisiteKBs';补丁包结果='PackageResults';补丁包目录='PackageDirectory'
}

# Keep the incident columns after all existing CSV fields.
# 利用线索在 CSV 末尾按漏洞追加，原有列位置不变。
$IncidentFields=[ordered]@{
    入侵线索状态='IncidentState'
    入侵线索状态说明='IncidentDescription'
    采集覆盖状态='CoverageState'
    采集覆盖状态说明='CoverageDescription'
    可疑请求数='RequestCount'
    关联证据数='CorrelationCount'
    防病毒告警数='DefenderCount'
    异常进程数='ProcessCount'
    异常崩溃数='CrashCount'
    外联线索数='NetworkCount'
    授权异常数='AuthCount'
    密钥风险数='KeyExposureCount'
    后续行为数='FollowOnCount'
    弱线索数='WeakCount'
    证据索引='EvidenceRefs'
    排查建议='IncidentAdvice'
    入口关联='Attribution'
    入口关联说明='AttributionDescription'
}
$IncidentNames=& {
    $names=[ordered]@{}
    foreach ($zh in $CveChecks.Keys) {
        foreach ($field in $IncidentFields.Keys) {
            $names[$zh+$field]=$CveChecks[$zh]+$IncidentFields[$field]
        }
    }
    $names.主机关联='HostLinks'
    $names
}

# 新增字段统一追加，避免改变原 CSV 的列位置。 / Keep earlier CSV positions.
$HuntFields=[ordered]@{
    分析文件数='HuntFiles|Hunt|Files';分析记录数='HuntRecords|Hunt|Records';重复记录数='HuntDuplicates|Hunt|Duplicates'
    跳过记录数='HuntSkipped|Hunt|Skipped';分析受限='HuntLimited|Hunt|Limited'
    'HTTP.sys响应覆盖'='HuntHttpSysCoverage|Hunt|HttpSysCoverage';ViewState异常数='HuntViewState|Hunt|ViewState'
    通用线索数='SharedHuntAttempts|Shared|Attempts';仅通用线索数='SharedHuntStandalone|Shared|Standalone'
    上下文缺失数='HuntMissingContext|Hunt|MissingContext'
    表单身份验证='FormsAuth|Exposure|FormsAuth';URL授权='UrlAuthorization|Exposure|UrlAuthorization'
    MachineKey配置='MachineKeyState|Exposure|MachineKey';配置数='ExposureConfigs|Exposure|Configs';配置缺口数='ExposureGaps|Exposure|Gaps'
    情报IP数='IocIPs|IocSummary|IPs';情报域名数='IocDomains|IocSummary|Domains';情报哈希数='IocHashes|IocSummary|Hashes'
    情报命中数='IocHits|IocSummary|Hits';拒绝情报数='IocRejected|IocSummary|Rejected'
}
$ResponseFields=[ordered]@{拦截数='Blocked';复核数='Review';应急建议='Response'}
$HuntSideFields=[ordered]@{分析可疑数='Attempts';分析拦截数='Blocked';分析复核数='Review';安装前='Before';安装后='After';时序未知='UnknownTime'}
$HuntNames=& {
    $names=[ordered]@{}
    foreach ($group in $CveNames,$IncidentNames,$PrerequisiteNames) {
        foreach ($key in $group.Keys) { if ($key.StartsWith('HTTP.sys')) { $names[$key]=$group[$key] } }
    }
    $names['HTTP.sys推荐KB']='HttpSysTargetKB'
    foreach ($zh in $CveChecks.Keys) {
        foreach ($field in $ResponseFields.Keys) { $names[$zh+$field]=$CveChecks[$zh]+$ResponseFields[$field] }
        foreach ($field in $HuntSideFields.Keys) { $names[$zh+$field]=$CveChecks[$zh]+'Hunt'+$HuntSideFields[$field] }
    }
    foreach ($zh in $HuntFields.Keys) { $names[$zh]=$HuntFields[$zh].Split('|')[0] }
    $names
}
# 两项结论独立显示。旧版等级和退出码仅供既有汇总程序使用。
$VerdictFields=[ordered]@{修复结论='RemediationVerdict';入侵结论='IntrusionVerdict'}
$VerdictNames=& {
    $names=[ordered]@{}
    foreach ($prefix in @('')+@($CveChecks.Keys)) {
        $en=if ($prefix) { $CveChecks[$prefix] } else { '' }
        foreach ($label in $VerdictFields.Keys) {
            $names[$prefix+$label+'代码']=$en+$VerdictFields[$label]+'State'
            $names[$prefix+$label]=$en+$VerdictFields[$label]
        }
    }
    $names
}
function Get-ReportVerdict($Decision,[string]$Field) {
    $v=$Decision.$Field
    if ($v.State -cin 'PASS','FAIL','REVIEW' -and $v.Zh -and $v.En) { return $v }
    if ($Field -eq 'RemediationVerdict') { return New-CheckVerdict REVIEW '漏洞修复待确认' 'Remediation needs review' }
    New-CheckVerdict REVIEW '入侵线索待确认' 'Intrusion indicators need review'
}
function Add-VerdictSummary($Data,$OutputFields,[switch]$English) {
    foreach ($prefix in @('')+@($CveChecks.Keys)) {
        $scope=if ($prefix) { $Data.Decision.($CveChecks[$prefix]) } else { $Data.Decision }
        foreach ($label in $VerdictFields.Keys) {
            $verdict=Get-ReportVerdict $scope $VerdictFields[$label]
            if ($English) {
                $OutputFields[$VerdictNames[$prefix+$label+'代码']]=$verdict.State
                $OutputFields[$VerdictNames[$prefix+$label]]=$verdict.En
            } else {
                $OutputFields[$prefix+$label+'代码']=$verdict.State
                $OutputFields[$prefix+$label]=$verdict.Zh
            }
        }
    }
}
function Write-VerdictLine($Verdict,[string]$Line) {
    if ([Console]::IsOutputRedirected -or $null -ne $env:NO_COLOR -or $env:TERM -eq 'dumb') {
        Write-Host $Line
        return
    }
    $color=switch ($Verdict.State) { 'PASS' { 'Green' } 'FAIL' { 'Red' } default { 'Yellow' } }
    Write-Host $Line -ForegroundColor $color
}

function Add-HuntSummary($Data,$OutputFields,[switch]$English) {
    $name=if ($English) { 'HttpSysTargetKB' } else { 'HTTP.sys推荐KB' }
    # The target identifies the servicing branch. Only recommend an actual missing update.
    $http=$Data.Decision.HttpSys
    $OutputFields[$name]=if ($http.PatchState -eq 'VULNERABLE_UNPATCHED' -and
        $http.TargetKB -in ($Data.Decision.Plan.MissingKBs -split ',\s*')) { $http.TargetKB } else { '' }
    foreach ($zh in $CveChecks.Keys) {
        $scope=$CveChecks[$zh]
        foreach ($field in $ResponseFields.Keys) {
            $name=if ($English) { $HuntNames[$zh+$field] } else { $zh+$field }
            $prop=$ResponseFields[$field]
            if ($prop -eq 'Response') { $prop=if ($English) { 'ResponseEn' } else { 'ResponseZh' } }
            $OutputFields[$name]=$Data.Decision.$scope.$prop
        }
        foreach ($field in $HuntSideFields.Keys) {
            $name=if ($English) { $HuntNames[$zh+$field] } else { $zh+$field }
            $OutputFields[$name]=$Data.Hunt.$scope.($HuntSideFields[$field])
        }
    }
    foreach ($zh in $HuntFields.Keys) {
        $en,$section,$prop=$HuntFields[$zh].Split('|')
        $name=if ($English) { $en } else { $zh }
        if ($section -eq 'Shared') { $OutputFields[$name]=$Data.Hunt.Shared.$prop }
        else { $OutputFields[$name]=$Data.$section.$prop }
    }
}

function Format-NemesServerMessage([string]$ServerMessage,[switch]$English) {
    if ($ServerMessage) {
        if ($English) { return "Server response    $ServerMessage" }
        return "服务端原文    $ServerMessage"
    }
    if ($English) { return 'No server error text received' }
    '未收到服务端错误原文'
}

function Format-NemesTransferDiagnostic($Detail,[string]$Type,[switch]$English) {
    $label=if ($English) { 'Transfer' } else { '传输诊断' }
    $message=if ($English) { $Detail.MessageEn } else { $Detail.Message }
    $number=if ($null -ne $Detail.NativeCode) { " ($($Detail.NativeCode))" }
    $bytes=if ($null -ne $Detail.ReceivedBytes -and $Detail.ExpectedBytes) {
        "    $($Detail.ReceivedBytes) / $($Detail.ExpectedBytes) B"
    }
    $attempts=if ($Detail.GetAttempts) {
        if ($English) { "    Total GET attempts $($Detail.GetAttempts) · Including Range requests $($Detail.RangeRequests)" }
        else { "    GET 尝试总数 $($Detail.GetAttempts) 次 · 其中范围请求 $($Detail.RangeRequests) 次" }
    }
    "$Type $label    $($Detail.Stage) / $($Detail.Code)$number$bytes$attempts    $message"
}

function Get-NemesManualSteps([switch]$English) {
    if ($English) {
        'Manual installation · The script does not install updates or reboot the host.'
        '1. For a missing or unverified file, retry the download or obtain the full package by KB from Microsoft Update Catalog. Never install a partial file or a package that failed verification.'
        '2. In elevated PowerShell, check the OS build, architecture, .NET branch and applicable KBs. Verify SHA-256 and the Microsoft signature. Install missing prerequisites first.'
        '3. CAB precheck · Use DISM /Get-PackageInfo. Use /Add-Package only after a successful check with Applicable set to Yes and no installed or pending state. If uncertain, obtain a full MSU.'
        '4. MSU · Double-click the verified standalone package or use Windows Update Standalone Installer (WUSA). Choose one format per update.'
        '5. EXE · Confirm the KB and target first. Run the verified installer interactively and follow its prompts.'
        '6. Stop on failure or a pending reboot. Schedule a full manual reboot after patching and rescan all three vulnerabilities.'
    } else {
        '手动安装 · 脚本不会安装补丁或重启主机。'
        '1. 缺少文件或核验未通过时，先重试下载，或按 KB 从微软更新目录获取完整补丁包。切勿安装残缺或核验失败的文件。'
        '2. 在管理员 PowerShell 中核对系统版本、架构、.NET 分支及适用 KB。验证 SHA-256 和微软签名，先安装缺失的前置包。'
        '3. CAB 预检 · 使用 DISM /Get-PackageInfo。仅在预检成功、Applicable 为 Yes、尚未安装且无挂起状态时使用 /Add-Package。无法核实时请获取完整 MSU。'
        '4. MSU · 双击核验通过的独立安装包，或使用 Windows 更新独立安装程序（WUSA）。同一更新只选一种格式。'
        '5. EXE · 核对 KB 和目标系统后，手动运行已验证的安装程序并按向导操作。'
        '6. 出错或需要重启时停止。补丁安装后请安排手动重启整机，再复扫三个漏洞。'
    }
}

function Add-DownloadSummary($Data,$OutputFields,[switch]$English) {
    $deps=[Collections.Generic.List[string]]::new()
    $state=if ($Data.Downloads.State) { $Data.Downloads.State } else { 'OFFLINE' }
    $shown=$false
    $oss=$Data.Downloads.Source -eq 'OSS'
    $local=$Data.Downloads.Source -eq 'Local'
    $results=foreach ($item in $Data.Downloads.Items) {
        if ($item.Prerequisite -and !$deps.Contains($item.KB)) { $deps.Add($item.KB) }
        $name=if ($item.ForKB -and $item.ForKB -ne $item.KB) { "$($item.ForKB) -> $($item.KB)" } else { $item.KB }
        if ($item.Recommended) {
            $name=if ($English) { "$name (recommended SSU)" } else { "$name（推荐 SSU）" }
        }
        $status=$NemesLabelsZh.DownloadItem[$item.State]
        if ($oss) {
            switch ($item.State) {
                'ACCESS_DENIED' { $status='OSS 拒绝访问，请核对对象读取权限' }
                'MISSING' { $status='OSS 文件不存在，请核对对象路径及大小写' }
                'NO_LOCATION' { $status='未找到匹配的 OSS 路径，请核对 CSV 中的 KB、系统版本和 x64 架构' }
                'UNSUPPORTED' { $status='内置目录没有匹配的 OSS 补丁，请核对 KB、目标系统和安装包格式（CAB、MSU 或 EXE）' }
            }
        }
        if ($English) { $status=Get-CheckEnglish $status }
        if ($local -and $item.State -eq 'VERIFIED') { $status=if ($English) { 'Verified and imported' } else { '已校验并导入' } }
        if ($local -and $item.State -eq 'MISSING') { $status=if ($English) { 'No verified local package found' } else { '未找到通过校验的本地包' } }
        "$name $status $($item.File)".TrimEnd()
        if ($item.Metadata) {
            if ($English) { "Metadata    $($item.MetadataEn)" }
            else { "元数据    $($item.Metadata)" }
        }
        if ($oss -and $item.OSSUrlIndex -eq 2) {
            $why=$item.OSSAttempts[0].Code
            if (!$why) { $why=$item.OSSAttempts[0].State }
            if ($English) { "URL1 failed ($why). Tried URL2 for the same package." }
            else { "URL1 失败（$why），已尝试通过 URL2 获取同一补丁。" }
        }
        if ($item.CabTransferDiagnostic -and ($item.PackageType -eq 'MSU' -or !$item.TransferDiagnostic)) {
            Format-NemesTransferDiagnostic $item.CabTransferDiagnostic CAB -English:$English
        }
        if ($item.CabMissing -and $item.CabServerMessage -and
            ($item.PackageType -eq 'MSU' -or $item.CabServerMessage -cne $item.ServerMessage)) {
            Format-NemesServerMessage ("CAB    "+$item.CabServerMessage) -English:$English
        }
        if ($item.TransferDiagnostic) {
            Format-NemesTransferDiagnostic $item.TransferDiagnostic $item.PackageType -English:$English
        }
        if ($oss -and $item.Diagnostic) {
            if ($English) { "$($item.Diagnostic.Summary)    $($item.Diagnostic.MessageEn)" }
            else { "$($item.Diagnostic.Summary)    $($item.Diagnostic.Message)" }
        } elseif (!$local -and $item.State -in 'MISSING','ACCESS_DENIED','FAILED') {
            Format-NemesServerMessage $item.ServerMessage -English:$English
        }
        if ($item.State -cnotin 'VERIFIED','CACHED' -or !$item.InstallCommand -or !$item.PrecheckCommand) { continue }
        if (!$shown) {
            Get-NemesManualSteps -English:$English
            $shown=$true
        }
        if ($item.KB -eq 'KB5143582') {
            if ($English) { 'Before installing KB5143582, verify Windows build 17763.7558 or later and installed SSU 17763.7557 or later. If Windows is older, verify SSU 17763.2111 (KB5005112) or later before installing KB5062557 or an applicable later cumulative update. Reboot and rescan.' }
            else { '安装 KB5143582 前，确认 Windows 版本至少为 17763.7558，已安装的 SSU 至少为 17763.7557。系统版本不足时，先核对 SSU 至少为 17763.2111（KB5005112），再安装 KB5062557 或适用的后续累积更新，整机重启后复查。' }
        } elseif ($item.KB -eq 'KB5143584') {
            if ($English) { 'Before installing KB5143584, verify Windows build 20348.3932 or later and installed SSU 20348.3920 or later. If Windows is older, install KB5062572 (includes SSU KB5062793) or an applicable later cumulative update first. Reboot and rescan.' }
            else { '安装 KB5143584 前，确认 Windows 版本至少为 20348.3932，已安装的 SSU 至少为 20348.3920。系统版本不足时，先安装 KB5062572（含 SSU KB5062793）或适用的后续累积更新，整机重启后复查。' }
        } elseif ($item.KB -eq 'KB5062557') {
            if ($English) { 'Before installing KB5062557, verify servicing stack 17763.2111 or later. If it is older, install KB5005112 or an applicable later SSU first.' }
            else { '安装 KB5062557 前，确认服务堆栈至少为 17763.2111。低于此版本时先安装 KB5005112 或适用的后续 SSU。' }
        } elseif ($item.KB -eq 'KB5062560') {
            if ($English) { 'Before installing KB5062560, verify servicing stack 14393.8232 (KB5062799) or later. SSU KB5134638 or later is recommended.' }
            else { '安装 KB5062560 前，确认服务堆栈至少为 14393.8232（KB5062799）。推荐 KB5134638 或更新的 SSU。' }
        } elseif ($item.KB -in 'KB5143581','KB5134786' -and $Data.ProductType -in 1,2,3) {
            $minimum=Get-Nemes14393StackMinimum $Data.ProductType
            if ($English) { "Before installing $($item.KB), verify Windows build 14393.8246 or later and active SSU 14393.$minimum or later. On an older build, KB5062560 requires SSU 14393.8232 (KB5062799) or later. SSU KB5134638 or later is recommended." }
            else { "安装 $($item.KB) 前，确认 Windows 版本至少为 14393.8246，生效的 SSU 至少为 14393.$minimum。系统版本不足时，安装 KB5062560 前需 SSU 14393.8232（KB5062799）或更新版本，推荐 KB5134638 或更新的 SSU。" }
        }
        if ($English) { "$($item.KB) $($item.PackageType) · Precheck" }
        else { "$($item.KB) $($item.PackageType) · 预检" }
        $item.PrecheckCommand
        if ($item.PackageType -eq 'CAB') {
            if ($English) { 'Install only if DISM succeeds, Applicable is Yes and the package is neither installed nor pending. If uncertain, obtain a complete MSU.' }
            else { '仅在 DISM 预检成功、Applicable 为 Yes、尚未安装且无挂起状态时安装。无法核实时请获取完整 MSU。' }
        } elseif ($item.PackageType -eq 'EXE') {
            if ($English) { 'Verify the hash against the filename, confirm applicability and follow the EXE setup wizard manually.' }
            else { '核对哈希与文件名一致并确认适用性后，手动运行 EXE 并按向导操作。' }
        } elseif ($English) { 'Verify that the hash matches the filename before installing the MSU.' }
        else { '核对哈希与文件名一致后再安装 MSU。' }
        $item.InstallCommand
    }
    if (!$shown -and $state -ne 'NOT_NEEDED' -and ($state -ne 'OFFLINE' -or $Data.Decision.Plan.MissingKBs)) {
        $results=@($results)+@(Get-NemesManualSteps -English:$English)
    }
    if ($Data.Downloads.Registered) {
        $registration=if ($English) { 'RegisterComputer succeeded. No update status was reported.' } else { '本机注册成功，未上报补丁状态。' }
        $results=@($registration)+@($results)
    }
    $detail=$Data.Downloads.Diagnostic
    if ($detail) {
        $message=if ($English) { $detail.MessageEn } else { $detail.Message }
        $number=if ($detail.NativeCode) { " ($($detail.NativeCode))" }
        $lines=@("$($detail.Stage) / $($detail.Code)$number    $message")
        if (!$oss -and $detail.Code -ne 'REGISTRATION_INFO') { $lines+=Format-NemesServerMessage $detail.ServerMessage -English:$English }
        $results=$lines + @($results)
    }
    if ($local) {
        $messages=foreach ($check in $Data.Downloads.LocalChecks) {
            $status=$NemesLabelsZh.DownloadItem[$check.State]
            if ($English) { $status=Get-CheckEnglish $status }
            if ($check.State -in 'CACHED','VERIFIED') {
                $scope=switch ($check.Scope) {
                    'IMPORTED' { if ($English) { 'Verified and imported' } else { '已校验并导入' } }
                    'OTHER_SYSTEM' { if ($English) { 'Other system' } else { '适用于其他系统' } }
                    'COVERED' { if ($English) { 'Already covered on this host' } else { '本机已覆盖，无需导入' } }
                    'REVIEW' { if ($English) { 'Verification only, host applicability unconfirmed' } else { '本机适用性待核实，仅校验' } }
                    'BLOCKED' { if ($English) { 'Missing prerequisite' } else { '前置包未就绪' } }
                    default { if ($English) { 'Verification only, outside the current plan' } else { '不在本机可执行计划内，仅校验' } }
                }
                $status="$($check.KB) $($check.PackageType) · $scope"
            }
            "• $($check.Name)    $($check.State) · $status"
        }
        $source=if ($English) { 'Offline verification. Only required packages with a verified identity are copied. No installation.' }
            else { '离线校验。仅将本机计划所需且核验通过的包复制到补丁目录，不执行安装。' }
        $results=@($source)+@($messages)+@($results)
    }
    $results=@(Get-NemesTransportWarnings $Data.Downloads -English:$English) + @($results)
    if ($oss) {
        $source=if ($English) { 'Download source    OSS' } else { '下载来源    OSS' }
        $results=@($source)+@($results)
    }
    $values=@($state,($deps -join ', '),($results -join "`n"),([string]$Data.Downloads.Directory))
    $index=0
    foreach ($zh in $DownloadNames.Keys) {
        $key=if ($English) { $DownloadNames[$zh] } else { $zh }
        $OutputFields[$key]=$values[$index++]
    }
}

function Get-DownloadLines($Data) {
    $en=$Data.SummaryEn
    $status=$NemesLabelsZh.Download[$en.DownloadState]
    if ($Data.Downloads.Source -eq 'Local') {
        if ($en.DownloadState -eq 'READY') { '离线校验完成 / Offline verification complete' }
        else { '离线校验或导入未完成 / Offline verification or import incomplete' }
    } elseif ($Data.Downloads.Source -eq 'OSS') {
        if ($en.DownloadState -eq 'CONFIG_ERROR') { $status='请核对 OSS 下载配置及本地补丁目录' }
        "OSS 补丁包 / OSS packages    $status / $(Get-CheckEnglish $status)"
    } elseif ($Data.Downloads.Diagnostic.Code -eq 'REGISTRATION_INFO') {
        '内网补丁包 / Intranet packages    本机注册资料未核实，未发送注册请求 / Local information unverified. Registration was not sent.'
    } else { "内网补丁包 / Intranet packages    $status / $(Get-CheckEnglish $status)" }
    if ($en.PrerequisiteKBs) { "前置包 / Prerequisites    $($en.PrerequisiteKBs)" }
    if ($en.PackageResults) {
        $chinese=$Data.Summary.补丁包结果 -split '\n'
        $english=$en.PackageResults -split '\n'
        for ($i=0; $i -lt $chinese.Count; $i++) {
            if ($chinese[$i].StartsWith('服务端原文    ')) {
                '服务端原文 / '+$english[$i]
            } else {
                $chinese[$i]
                if ($english[$i] -cne $chinese[$i]) { $english[$i] }
            }
        }
    }
    if ($en.PackageDirectory) { "补丁包目录 / Package folder    $($en.PackageDirectory)" }
}

function Format-PackageCount($Count, $Ids) {
    if ($null -eq $Count) {
        if ($Ids) { return "$Ids · 数量待核实 / Count unverified" }
        return '数量待核实 / Count unverified'
    }
    if ($Ids) { return "$Count · $Ids" }
    if ($Count -eq 0) { return '0 · 无 / None' }
    '数量待核实 / Count unverified'
}

function Get-PackageLines($SummaryEn) {
    $partial=$null -eq $SummaryEn.StandardKBCount -or $null -eq $SummaryEn.MissingCount
    [ordered]@{
        '需补装 / Missing KBs'=Format-PackageCount $SummaryEn.MissingCount $SummaryEn.MissingKBs
        '本机适用 / Applicable KBs'=Format-PackageCount $SummaryEn.StandardKBCount $SummaryEn.StandardKBs
        '已安装 / Installed KBs'=if ($SummaryEn.CoveredKBs) { $SummaryEn.CoveredKBs }
            elseif ($partial) { '未确认 / Unconfirmed' } else { '无 / None' }
        '待核实 / Unverified KBs'=if ($SummaryEn.UnverifiedKBs) { $SummaryEn.UnverifiedKBs }
            elseif ($partial) { '范围待核实 / Scope unverified' } else { '无 / None' }
    }
}

function Add-CveSummary($Data, $OutputFields, [switch]$English) {
    foreach ($zh in $CveChecks.Keys) {
        $key=$CveChecks[$zh]
        $check=$Data.Decision.$key
        foreach ($field in $CveFields.Keys) {
            $name=if ($English) { $CveNames[$zh+$field] } else { $zh+$field }
            $prop=$CveFields[$field]
            $OutputFields[$name]=switch ($prop) {
                'CVE' { $CveIds[$key] }
                'PatchDescription' { if ($English) { $check.PatchStateEn } else { $check.PatchStateZh } }
                'RestartDescription' { if ($English) { $check.RestartEn } else { $check.RestartZh } }
                'ObservedVersion' { $check.Version }
                'Advice' { if ($English) { $check.AdviceEn } else { $check.Advice } }
                default { $check.$prop }
            }
        }
    }
    if ($English) {
        $OutputFields.StandardKBs=$Data.Decision.Plan.KBs
        $OutputFields.StandardKBCount=$Data.Decision.Plan.Count
    } else {
        $OutputFields.常规补丁组合=$Data.Decision.Plan.KBs
        $OutputFields.常规补丁数量=$Data.Decision.Plan.Count
    }
    foreach ($zh in $ActionNames.Keys) {
        $key=$ActionNames[$zh]
        $name=if ($English) { $key } else { $zh }
        $OutputFields[$name]=$Data.Decision.Plan.$key
    }
    Add-DownloadSummary $Data $OutputFields -English:$English
    # 主机时间关联独立列出，不归因到单个漏洞。 / Keep host activity separate from CVE attribution.
    $name=if ($English) { 'HostLinks' } else { '主机关联' }
    $labels=if ($English) { $Data.LabelsEn.Signal } else { $NemesLabelsZh.Signal }
    $links=foreach ($link in $Data.Decision.HostLinks) {
        $from=if ($labels -and $labels[$link.From]) { $labels[$link.From] } else { $link.From }
        $to=if ($labels -and $labels[$link.To]) { $labels[$link.To] } else { $link.To }
        "$from @ $($link.FromUtc) → $to @ $($link.ToUtc)"
    }
    $OutputFields[$name]=$links -join ' | '
    foreach ($zh in $CveChecks.Keys) {
        $check=$Data.Decision.($CveChecks[$zh])
        $key=if ($English) { $PrerequisiteNames[$zh+'前置条件'] } else { $zh+'前置条件' }
        $OutputFields[$key]=Get-NemesPrerequisiteText $Data $check -English:$English
        foreach ($field in $IncidentFields.Keys) {
            $name=if ($English) { $IncidentNames[$zh+$field] } else { $zh+$field }
            $prop=$IncidentFields[$field]
            $OutputFields[$name]=switch ($prop) {
                'IncidentDescription' { if ($English) { $check.IncidentStateEn } else { $check.IncidentStateZh } }
                'CoverageDescription' { if ($English) { $check.CoverageStateEn } else { $check.CoverageStateZh } }
                'AttributionDescription' { if ($English) { $check.AttributionEn } else { $check.AttributionZh } }
                'IncidentAdvice' { if ($English) { $check.IncidentAdviceEn } else { $check.IncidentAdvice } }
                default { $check.$prop }
            }
        }
    }
    $name=if ($English) { 'InstallationOrder' } else { '安装顺序与重启' }
    $OutputFields[$name]=Format-NemesInstallationOrder $Data.InstallationPlan -English:$English
    Add-HuntSummary $Data $OutputFields -English:$English
    Add-VerdictSummary $Data $OutputFields -English:$English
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
        if ($CveNames.Contains($field.Name) -or $ActionNames.Contains($field.Name) -or $DownloadNames.Contains($field.Name) -or $IncidentNames.Contains($field.Name) -or $PrerequisiteNames.Contains($field.Name) -or $InstallationNames.Contains($field.Name) -or $HuntNames.Contains($field.Name) -or $VerdictNames.Contains($field.Name)) { continue }
        $val=$field.Value
        if ($val -is [string] -and $field.Name -notin '主机','操作系统') { $val=Get-CheckEnglish $val }
        $key=if ($EvidenceNames.Contains($field.Name)) { $EvidenceNames[$field.Name] } else { $SummaryNames[$field.Name] }
        $en[$key]=$val
    }
    foreach ($key in $EvidenceStates.Keys) {
        $description=$Data.Decision.("${key}En")
        if ($description) { $en[$EvidenceNames[$EvidenceStates[$key]+'说明']]=$description }
    }
    if (!$Data.Counts.Incident -and $Data.Decision.IncidentState -eq 'CORRELATED') {
        $en.CorrelatedIndicators=$en.IncidentDescription
    }
    if ($Data.Decision.AdviceEn) { $en.Advice=$Data.Decision.AdviceEn }
    if ($Data.Decision.Framework.RestartEn) { $en.RestartDescription=$Data.Decision.Framework.RestartEn }
    Add-CveSummary $Data $en -English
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
    # Append each pair of new language blocks after all existing columns.
    # 原有中英文列位置不变，新增列全部追加到末尾。
    foreach ($names in $SummaryNames,$EvidenceNames,$CveNames,$ActionNames,$DownloadNames,$IncidentNames,$PrerequisiteNames,$InstallationNames,$HuntNames,$VerdictNames) {
        foreach ($record in $Row,$English) {
            if (!$record) { continue }
            $prefix=if ($record -eq $English) { 'EN_' } else { '' }
            foreach ($key in $names.Keys) {
                if ($names -ne $HuntNames -and $HuntNames.Contains($key)) { continue }
                $name=if ($prefix) { $names[$key] } else { $key }
                $value=([string]$record.$name) -replace '\p{Cc}',' '
                if ($value -match '^[\s﻿]*[=+@＝＋＠－-]') { $value="'$value" }
                $safe[$prefix+$name]=$value
            }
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
    if ($Value -is [bool]) { return Format-Pair $NemesLabelsZh.Boolean[[string]$Value] (Get-CheckEnglish $NemesLabelsZh.Boolean[[string]$Value]) }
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
            elseif ($field -eq 'Signal' -and $NemesLabelsZh.Signal -and $valueText) { Format-ReportValue $valueText Signal }
            elseif ([string]::IsNullOrEmpty([string]$valueText)) { '未记录 / Not recorded' }
            else { Format-ReportValue $valueText }
        "<div class='detail'><b>$label</b><div>$content</div></div>"
    }
    $lines -join ''
}

function Format-HuntField([string]$Field,$Raw) {
    if ($Field -eq 'Side' -and $Raw -and $CveIds.ContainsKey($Raw)) { return $CveIds[$Raw] }
    switch ($Raw) {
        'Shared' { Format-Pair '通用线索' 'Shared indicator' }
        'Request' { Format-Pair '可疑请求' 'Suspicious request' }
        'WAF' { Format-Pair 'WAF 规则命中' 'WAF rule match' }
        'RangeAnomaly' { Format-Pair '响应范围异常' 'Inconsistent response range' }
        'ProbeSequence' { Format-Pair '探测后出现范围响应' 'Range response after a probe' }
        'DeniedThenAllowed' { Format-Pair '拒绝后返回成功' 'Success after denial' }
        'NewPage' { Format-Pair '窗口内首次访问动态页面，需核对发布' 'First page access in scope. Check deployments.' }
        'ViewState' { Format-Pair 'ViewState 异常' 'ViewState anomaly' }
        'CustomIP' { Format-Pair '自定义 IP 命中' 'Custom IP match' }
        'ATTEMPT' { Format-Pair '尝试' 'Attempt' }
        'BLOCKED' { Format-Pair '已拦截' 'Blocked' }
        'REVIEW' { Format-Pair '待复核' 'Needs review' }
        'Unknown' { Format-Pair '未知' 'Unknown' }
        default { Format-Pair $Raw '' }
    }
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
                elseif ($Labels[$col] -eq 'Hunt') { Format-HuntField $col $val }
                elseif ($col -in 'Path','Directory' -or ($col -eq 'Module' -and $val -ne '未核实') -or ($col -eq 'Name' -and !$Labels[$col])) { ConvertTo-SafeText $val }
                elseif ($col -in 'StatusZh','MetricZh','ReasonZh','MappingZh','AdviceZh','StateZh','ActionZh','RebootZh') { Format-Pair $val $row.($col.Substring(0,$col.Length-2)+'En') }
                elseif ($col -eq 'InstalledUtc' -and $row.Precision -ne 'Event19') { '—' }
                else { Format-ReportValue $val $Labels[$col] }
            [void]$Builder.Append("<td>$cell</td>")
        }
        [void]$Builder.Append('</tr>')
    }
    [void]$Builder.Append('</tbody></table></div>')
}

function Format-DefenderStatus($Data, [string]$Field, [switch]$Html) {
    $code=$Data.$Field
    $zh='未采集'
    $en='Not collected'
    if ($code -and $Data.LabelsZh.$Field.$code -and $Data.LabelsEn.$Field.$code) {
        $zh=$Data.LabelsZh.$Field.$code
        $en=$Data.LabelsEn.$Field.$code
    }
    if ($Html) { return Format-Pair $zh $en }
    "$zh / $en"
}

function Get-HuntMeasure($Row,[string]$Field) {
    $number=[string]$Row.$Field
    if ($number -match '^[0-9]+$') { return $number }
    '—'
}

function Get-HuntSummaryLines($Data) {
    $log=$Data.Hunt
    $files,$records,$duplicates,$skipped,$missing=foreach ($field in 'Files','Records','Duplicates','Skipped','MissingContext') {
        Get-HuntMeasure $log $field
    }
    $zh,$en=if ($log.Limited -eq $true) { '分析受限','Limited analysis' }
        elseif (!$log.Records) { '没有可分析的记录','No usable records' }
        elseif ($log.Limited -eq $false) { '范围内分析完成','Analyzed in scope' }
        else { '覆盖待核实','Coverage unverified' }
    [pscustomobject]@{
        Zh="$zh · 文件 $files · 去重后记录 $records · 重复 $duplicates · 跳过文件或记录 $skipped · 缺少来源、站点或状态 $missing"
        En="$en · Files $files · Unique records $records · Duplicates $duplicates · Skipped files or records $skipped · Missing client, site or status $missing"
    }
    $view=Get-HuntMeasure $log ViewState
    $shared=Get-HuntMeasure $log.Shared Attempts
    $standalone=Get-HuntMeasure $log.Shared Standalone
    $range,$rangeEn=if ($log.HttpSysCoverage -eq $true) { '已见','Observed' }
        elseif ($log.HttpSysCoverage -eq $false) { '不足','Insufficient' }
        else { '未核实','Unverified' }
    [pscustomobject]@{
        Zh="HTTP/2 范围响应字段 $range · ViewState 异常 $view · 通用线索 $shared（其中仅通用线索 $standalone）"
        En="HTTP/2 range response fields $rangeEn · ViewState anomalies $view · Shared indicators $shared ($standalone without a CVE signal)"
    }
    $config=$Data.Exposure
    $states=@{
        ENABLED='已启用','Enabled'; DISABLED='已关闭','Disabled'; SHARED='跨配置复用','Reused across configurations'
        EXPLICIT='显式配置','Explicit'; AUTO='自动生成','Automatic'; UNKNOWN='未核实','Unverified'
    }
    $auth,$url,$key=foreach ($field in 'FormsAuth','UrlAuthorization','MachineKey') {
        $value=[string]$config.$field
        if ($states.ContainsKey($value)) { ,$states[$value] } else { ,$states.UNKNOWN }
    }
    $configs=Get-HuntMeasure $config Configs
    $gaps=Get-HuntMeasure $config Gaps
    [pscustomobject]@{
        Zh="本机配置 $configs · 缺口 $gaps · 表单身份验证 $($auth[0]) · URL 授权 $($url[0]) · MachineKey $($key[0])"
        En="Local configurations $configs · Gaps $gaps · Forms authentication $($auth[1]) · URL authorization $($url[1]) · MachineKey $($key[1])"
    }
    [pscustomobject]@{
        Zh='仅反映本机 applicationHost.config 和根目录 web.config 的显式设置。请核对有效配置，密钥复用不能证明泄露。'
        En='Only explicit settings in local applicationHost.config and root web.config files are shown. Verify effective settings. Key reuse alone cannot establish disclosure.'
    }
    $ips,$domains,$hashes,$hits,$rejected=foreach ($field in 'IPs','Domains','Hashes','Hits','Rejected') {
        Get-HuntMeasure $Data.IocSummary $field
    }
    [pscustomobject]@{
        Zh="自定义情报 · IP $ips · 域名 $domains · SHA-256 $hashes · 命中 $hits · 拒绝 $rejected"
        En="Custom indicators · IP $ips · Domains $domains · SHA-256 $hashes · Hits $hits · Rejected $rejected"
    }
}

function Add-HuntHtml($Builder,$Data) {
    [void]$Builder.Append("<h2>多来源日志分析 / Multi-source log analysis</h2><div class='note'>")
    foreach ($line in Get-HuntSummaryLines $Data) { [void]$Builder.Append("<p>$(Format-Pair $line.Zh $line.En)</p>") }
    [void]$Builder.Append('<p>可疑总数包含已拦截和需复核的记录，各漏洞可能共享证据。按可核实的补丁安装时间比较，安装后出现请求不能证明绕过补丁。来源和站点代号仅在本次扫描中有效。<span lang="en">Suspicious totals include blocks and records for review. Evidence can overlap across CVEs. Timing uses verified update installation times. Later activity alone does not establish bypass. Client and site aliases apply to this scan only.</span></p></div>')
    $log=$Data.Hunt
    $rows=foreach ($side in $CveChecks.Values) {
        $row=[ordered]@{CVE=$CveIds[$side]}
        foreach ($field in $HuntSideFields.Values) { $row[$field]=Get-HuntMeasure $log.$side $field }
        [pscustomobject]$row
    }
    Add-Table $Builder '各漏洞的请求记录 / Requests by CVE' $rows ([ordered]@{
        CVE='CVE|CVE';Attempts='可疑总数|Suspicious';Blocked='已拦截|Blocked';Review='需复核|Review'
        Before='补丁安装前|Before update';After='补丁安装后|After update';UnknownTime='时序未知|Timing unknown'
    })
    if ($log.Sources.Count) {
        Add-Table $Builder '来源汇总 / Source summary' $log.Sources ([ordered]@{
            Client='来源|Client';Site='站点|Site';Count='数量|Count'
        }) @{Client='Hunt';Site='Hunt'}
    }
    if ($log.Timeline.Count) {
        Add-Table $Builder '请求时间线 / Request timeline' $log.Timeline ([ordered]@{
            Utc='时间|UTC';Client='来源|Client';Site='站点|Site';Side='分类|Scope';Signal='线索|Signal';Outcome='结果|Outcome';Status='状态码|Status'
        }) @{Client='Hunt';Site='Hunt';Side='Hunt';Signal='Hunt';Outcome='Hunt'}
    }
}

function Format-CveIndicators($Check,[switch]$Html) {
    $blocked=if ([string]$Check.Blocked -match '^[0-9]+$') { $Check.Blocked } else { '—' }
    $review=if ([string]$Check.Review -match '^[0-9]+$') { $Check.Review } else { '—' }
    $requests=if ([string]$Check.RequestCount -match '^[0-9]+$') { $Check.RequestCount } else { '—' }
    $correlations=if ([string]$Check.CorrelationCount -match '^[0-9]+$') { $Check.CorrelationCount } else { '—' }
    if ($Html) {
        return @"
<div class="incident" data-state="$(ConvertTo-SafeText $Check.IncidentState)" data-verdict="$((Get-ReportVerdict $Check IntrusionVerdict).State)"><small>利用线索 / Exploitation indicators</small><strong>$(Format-Pair $Check.IncidentStateZh $Check.IncidentStateEn)</strong>
<span>可疑请求 / Requests <b>$requests</b>　关联 / Correlations <b>$correlations</b></span>
<span>已拦截 / Blocked <b>$blocked</b>　需复核 / Review <b>$review</b></span>
<span class="audit" data-state="$(ConvertTo-SafeText $Check.CoverageState)">审计 / Audit　$(Format-Pair $Check.CoverageStateZh $Check.CoverageStateEn)</span></div>
"@
    }
    $state=if ($Check.IncidentStateZh) { "$($Check.IncidentStateZh) / $($Check.IncidentStateEn)" } else { '—' }
    $audit=if ($Check.CoverageStateZh) { "$($Check.CoverageStateZh) / $($Check.CoverageStateEn)" } else { '—' }
    "  利用线索 / Exploitation indicators  $state`n  可疑请求 / Requests  $requests    关联 / Correlations  $correlations    审计 / Audit  $audit"
}

# Project the same plan that drives downloads. Old reports never supply update or installation data.
# Installation guidance stays independent of the CVE decision and file commands.
# 安装建议不改变漏洞结论，也不调用安装程序。脚本独立运行，无需外部语言文件。
$NemesInstallationText=@{
    SSU=@('先安装必需的服务堆栈更新（SSU）。','Install the required servicing stack update (SSU) first.')
    RECOMMENDED=@('推荐的 SSU，可跳过。','Recommended SSU. This step is optional.')
    CHECKPOINT=@('安装前置检查点更新。','Install the prerequisite checkpoint update.')
    LCU=@('安装前置累积更新（LCU）或适用的后续更新。','Install the prerequisite cumulative update (LCU) or an applicable later update.')
    TARGET=@('确认仍缺少且适用后，手动安装目标补丁。','Manually install the target update only if still missing and applicable.')
    TARGET_DEP=@('前置条件满足后复查，仍缺少且适用时手动安装目标补丁。','Recheck after prerequisites are met. Install the target update manually only if still missing and applicable.')
    BLOCKED=@('前置包尚未就绪，暂缓安装此项。','Wait for the prerequisites before installing this update.')
    REVIEW=@('安装状态或适用性待核实，暂缓安装。','Verify installation status and applicability before proceeding.')
    REVIEW_DEP=@('前置条件待核实，暂停依赖此项的安装。','Verify this prerequisite before installing dependent updates.')
    REBOOT=@('已有待重启项，先暂停安装。','A reboot is pending. Pause installation.')
    NONE=@('此项无需单独重启。','No separate reboot needed.')
    IF_PROMPTED=@('如提示重启，先整机重启并复查再继续。','If prompted, reboot and rescan before continuing.')
    FINAL_RESCAN=@('目标补丁装完后整机重启，再次扫描确认修复。','After installing the target updates, reboot and rescan to verify remediation.')
    REBOOT_NOW=@('先整机重启并重新扫描，再按新结果继续。','Reboot and rescan first. Follow the refreshed plan.')
    VERIFY=@('先核实，勿仅因证据不足而重启。','Verify first. Missing evidence alone does not justify a reboot.')
    VERIFY_AFTER_REBOOT=@('按上方待重启步骤复查后，再决定下一步。','Follow the reboot step above and rescan before proceeding.')
    NOT_READY=@('暂不执行。补齐前置后复扫，按新结果继续。','Wait until prerequisites are ready, then rescan and follow the refreshed plan.')
    FILE_UNAVAILABLE=@('尚未取得已核验的文件。','No verified file is available yet.')
    FILE_READY=@('文件已校验，尚未安装。','File verified. Installation remains outstanding.')
    TITLE=@('安装顺序与重启','Installation order and reboots')
    NOTE=@('下载全部缺项会一并获取确认缺少的必要前置包，跳过已满足的项。下载不会安装补丁或重启。任一步提示重启时，请先整机重启并复扫。','Download missing includes confirmed missing prerequisites and skips satisfied ones. Downloading does not install updates or reboot. If prompted at any step, reboot and rescan before continuing.')
    REQUIRED_RESCAN=@('安装后整机重启并复扫，确认前置版本生效再继续。','Reboot and rescan after installation. Confirm the prerequisite versions before continuing.')
    IF_PROMPTED_NET=@('如文件被占用或系统提示重启，先整机重启并复查。','If files are in use or a reboot is requested, reboot and rescan before continuing.')
    CHECKPOINT_REBOOT=@('单独安装按提示重启，合并安装后统一重启复查。','Follow reboot prompts if installed separately. For a combined install, reboot and rescan at the end.')
    LCU_DEP=@('确认前面的必需步骤已完成，再安装前置累积更新（LCU）或适用的后续更新。','Complete the required steps above before installing this prerequisite cumulative update (LCU) or an applicable later update.')
    WIN11=@('安装前另核实 SSU 至少为 26100.9971，仅安装检查点更新不足以证明已满足条件。','Verify SSU 26100.9971 or later before installation. Checkpoints alone cannot confirm this requirement.')
    WIN10=@('如尚未安装 KB5003173 或后续累积更新，先核对 KB5005260 或更新的 SSU。','If KB5003173 or a later cumulative update is absent, check for KB5005260 or a newer SSU first.')
}

# Transport failures do not change local installation evidence. Keep the same
# allow-list for the installation sequence and the remediation rows.
$NemesUnavailableFileStates=@('ACCESS_DENIED','NO_LOCATION','MISSING','CANCELLED','HASH_ERROR','SIGNATURE_ERROR',
    'FAILED','WSUS_ERROR','HTTP_CONTENT_DISABLED','SOURCE_REJECTED')
$NemesMissingPackageStates=@('PLANNED','QUERY_ONLY','OFFERED','AVAILABLE','VERIFIED','CACHED')+$NemesUnavailableFileStates

function Get-NemesInstallationItems($Data) {
    # An attempted transfer already has an ordered, refreshed inventory. Use
    # it, including failures. Without a source, only preview local evidence.
    if ($Data.Downloads.Items.Count) { return $Data.Downloads.Items }
    $plan=$Data.Decision.Plan
    if (!$plan.MissingKBs -or !$Data.Elevated -or $Data.ProductType -notin 1,2,3) { return }
    try {
        if (!(Test-NemesX64)) { return }
        $ctx=Get-NemesDownloadPlan -Data $Data -Missing @(Split-NemesKBs $plan.MissingKBs) -Covered @(Split-NemesKBs $plan.CoveredKBs) -Unverified @(Split-NemesKBs $plan.UnverifiedKBs)
        foreach ($step in $ctx.Steps.Values) { $step.Item }
    } catch {
        # An unreadable inventory is not proof that any package is missing.
        # The renderer adds review rows for unresolved targets.
        return
    }
}

# Follow Decision.Plan. HTTP.sys-only targets use the original KB as a lookup
# key. An older update included in an IIS rollup is not the rollup itself.
function Get-NemesTargetUpdate($Data,[string]$KB) {
    $wanted=$KB
    if ($Data.Decision.HttpSys.TargetKB -eq $KB -and $Data.Decision.IIS.ApplicableKBs -ne $KB -and
        $Data.Decision.HttpSys.ApplicableKBs) { $wanted=$Data.Decision.HttpSys.ApplicableKBs }
    foreach ($entry in @($Data.Updates)+@($Data.IISUpdates)+@($Data.HttpSysUpdates)) {
        if ($entry.KB -eq $wanted) { return $entry }
    }
}

function Test-NemesPlanReboot($Data) {
    if ($Data.Decision.Framework.Restart -eq 'PENDING' -or $Data.Decision.IIS.Restart -eq 'PENDING' -or
        $Data.Decision.HttpSys.Restart -eq 'PENDING') { return $true }
    if ('CBS' -in $Data.Pending -or 'WU' -in $Data.Pending) {
        if ($Data.Decision.Plan.MissingKBs) { return $true }
        foreach ($kb in (Split-NemesKBs $Data.Decision.Plan.UnverifiedKBs)) {
            if ((Get-NemesTargetUpdate $Data $kb).InstallOutcome -in 'FAILED','FAILED_REVIEW','ROLLED_BACK') { return $true }
        }
    }
    $false
}

function Get-NemesInstallIssue($Update,[string]$KB,[bool]$Missing,[bool]$Pending) {
    if ($Update.InstallOutcome -notin 'FAILED','FAILED_REVIEW','ROLLED_BACK') {
        if ($Update.BootRelation -eq 'START_ONLY') {
            if ($Update.FailureId) {
                '此前安装失败，本轮重试尚未确认完成。请先核实结果，避免重复安装。','An earlier installation failed. Verify that the retry finished before attempting another installation.'
            } elseif (!$Update.Found) {
                '安装已开始，尚未确认完成。请先核实本轮结果，避免重复安装。','Installation started. Verify completion before retrying.'
            }
        }
        return
    }
    $label=if ($Update.FailureKB -and $Update.FailureKB -ne $KB) { "$($Update.FailureKB) " }
    $removed=$Update.InstallOutcome -eq 'ROLLED_BACK'
    $zh,$en=if ($removed) { '补丁已卸载。','Update uninstalled.' }
        elseif ($Update.Found) { '安装失败，但已有安装登记。','Installation failed despite an existing registration.' }
        elseif ($Update.InstallOutcome -eq 'FAILED') { '安装失败，未查到安装登记。','Installation failed. No current registration found.' }
        else { '安装失败。','Installation failed.' }
    if ($Pending) {
        $zh+='系统待重启，请先整机重启并复扫。'
        $en+=' A restart is pending. Reboot and rescan first.'
    }
    if ($removed) {
        $zh+='请核实卸载原因。若仍缺少且适用，需重新安装。'
        $en+=' Verify why it was removed. Reinstall only if still missing and applicable.'
    } elseif ($Missing -and $Update.InstallOutcome -eq 'FAILED') {
        $zh+='排查失败原因并满足前置条件后，若仍缺少且适用，需重新安装。'
        $en+=' Resolve the failure and meet the prerequisites, then reinstall if still missing and applicable.'
    } else {
        $zh+='请先核实当前安装状态。若确认未安装成功且仍适用，需重新安装。'
        $en+=' Verify the current installation status. Only reinstall if the update is confirmed unsuccessful and still applicable.'
    }
    "$label$zh","$label$en"
}

# Keep the download state and dependency graph intact. Only an unconfirmed
# prerequisite of a missing update can become a conditional install step.
function Get-NemesQuickSteps($Data,[object[]]$Steps,[object[]]$Items,[string[]]$Missing) {
    $lines=[Collections.Generic.List[object]]::new()
    function Add-QuickStep([string]$Zh,[string]$En) {
        $lines.Add([pscustomobject][ordered]@{Order=$lines.Count+1;TextZh=$Zh;TextEn=$En})
    }
    if ('REBOOT' -in $Steps.Role) {
        Add-QuickStep '先重启并复扫，按新结果继续' 'Reboot and rescan first. Follow the updated steps.'
        return $lines.ToArray()
    }

    $decision=$Data.Decision
    $readiness=@($decision.IIS.InstallReadiness,$decision.HttpSys.InstallReadiness,$decision.Framework.InstallReadiness)
    $parents=@{}
    foreach ($item in $Items) {
        if ($item.Prerequisite -and $item.ForKB -and !$parents[$item.ForKB]) { $parents[$item.ForKB]=$item }
    }
    $unknown=@{}
    $conditional=@{}
    $held=@{}
    $seenFallbacks=@{}
    $finish=$false
    $rescan=$false
    foreach ($step in $Steps) {
        $id=$step.ForKB
        $kb=$step.KB
        $parent=$parents[$id]
        if ($step.Role -eq 'RECOMMENDED' -or $parent.Recommended) { continue }
        $target=!$parent
        if (!$target -and $step.State -eq 'REVIEW' -and (Get-NemesPrerequisiteReboot $id) -ne 'REVIEW') {
            # Do not recommend downgrading to an older cumulative update
            # when a newer build has a known, insufficient servicing stack.
            if ('NEEDS_SSU' -in $readiness -and $id -in 'KB5062557','KB5062572') {
                $held[$id]=$true
                $floor=if ($id -eq 'KB5062557') { '17763.7557' } else { '20348.3920' }
                Add-QuickStep "先用适用的累积更新将服务堆栈升至 $floor 或更高" "First update the servicing stack to $floor or later using an applicable cumulative update."
                Add-QuickStep '重启并复扫' 'Reboot and rescan.'
                continue
            }
            if (('NEEDS_LCU' -in $readiness -and $id -in 'KB5062560','KB5062557','KB5062572') -or
                ('NEEDS_SSU' -in $readiness -and $id -eq 'KB5134638')) {
                $held[$id]=$true
                Add-QuickStep "先核实并补装适用的 $kb 或更新版本" "Verify and install $kb or a later applicable update first."
                if ($id -ne 'KB5134638') { Add-QuickStep '重启并复扫' 'Reboot and rescan.' }
                continue
            }
            $unknown[$id]=$step
            continue
        }
        $update=if ($target -or $step.Role -eq 'REVIEW') { Get-NemesTargetUpdate $Data $id }
        if ($step.Role -eq 'REVIEW' -or ($target -and $id -notin $Missing)) {
            $held[$id]=$true
            if ($update.InstallOutcome -in 'FAILED','FAILED_REVIEW','ROLLED_BACK') {
                Add-QuickStep "核实 $kb 的安装结果，确认仍缺失后再重装" "Verify $kb. Reinstall only if still missing."
            } else {
                Add-QuickStep "核实 $kb 的安装状态和适用性，暂缓安装" "Verify installation and applicability of $kb before proceeding."
            }
            continue
        }

        # A cached package cannot bypass a missing or invalid upstream file.
        $wait=$false
        $canTry=$false
        $fallback=@(foreach ($dep in $step.DependsOn) {
            if ($held[$dep]) { $wait=$true }
            if ($unknown[$dep] -or $conditional[$dep]) { $canTry=$true }
            elseif ($step.State -eq 'BLOCKED' -and $parents[$dep].State -notin 'PLANNED','OFFERED','AVAILABLE','QUERY_ONLY','CACHED','VERIFIED') {
                $wait=$true
            }
            if ($unknown[$dep] -and !$seenFallbacks[$dep]) { $dep }
        })
        if ($wait -or ($step.State -eq 'BLOCKED' -and !$canTry)) {
            $held[$id]=$true
            Add-QuickStep "前置包未就绪，暂缓安装 $kb" "Wait for the prerequisites before installing $kb."
            continue
        }
        $reboot=if ($target) { $step.RebootAfter } else { Get-NemesPrerequisiteReboot $kb }
        if ($step.State -eq 'BLOCKED') {
            $conditional[$id]=$true
            $step.ActionZh='自动下载已暂停。请按简明步骤使用已核验的适用包手动安装。'
            $step.ActionEn='Automatic download is paused. Follow the quick steps with a verified, applicable package.'
            $prompt=if ($target) { 'FINAL_RESCAN' } elseif ($kb -eq 'KB5043080') { 'CHECKPOINT_REBOOT' }
                elseif ($reboot -eq 'REVIEW') { 'VERIFY' } else { $reboot }
            $step.RebootZh,$step.RebootEn=$NemesInstallationText[$prompt]
        }
        if ($step.State -in 'HASH_ERROR','SIGNATURE_ERROR') {
            $held[$id]=$true
            Add-QuickStep "$kb 校验失败，请重新获取并核验，暂勿安装" "Verification failed for $kb. Obtain and verify a new copy before installation."
            continue
        }
        if ($step.State -in $NemesUnavailableFileStates) {
            $held[$id]=$true
            Add-QuickStep "先获取并核验 $kb 的安装包" "Obtain and verify the $kb package first."
            continue
        }
        $zh,$en=if ($target -and $update.InstallOutcome -eq 'FAILED') { "排除失败原因后重新安装 $kb","Resolve the failure and reinstall $kb." }
            elseif ($fallback.Count) { "先尝试安装 $kb","Try installing $kb first." }
            elseif ($rescan) { "复扫后仍缺失时，安装 $kb","Install $kb if still missing after the rescan." }
            else { "安装 $kb","Install $kb." }
        if ($reboot -eq 'IF_PROMPTED') {
            $zh+='（按提示重启）'
            $en+=' Reboot if prompted.'
        }
        Add-QuickStep $zh $en
        if ($fallback.Count) {
            $mustRestart=$false
            foreach ($dep in $fallback) {
                if ((Get-NemesPrerequisiteReboot $dep) -eq 'REQUIRED_RESCAN') { $mustRestart=$true }
                $seenFallbacks[$dep]=$true
                $unknown[$dep].ActionZh='前置条件未确认。若后续补丁因缺少此前置项无法安装，再补装此项。'
                $unknown[$dep].ActionEn='Prerequisite unconfirmed. Install it if the next update reports it missing.'
            }
            $cn,$us=if ($mustRestart) { '，重启并复扫后',' Reboot and rescan, then ' } else { '，再',' Then ' }
            Add-QuickStep "若因缺少前置更新无法安装，先装 $($fallback -join ' → ')${cn}重试 $kb" "If a prerequisite is missing, install $($fallback -join ' -> ').${us}retry $kb."
        }
        if ($target) { $finish=$true }
        elseif ($reboot -eq 'REQUIRED_RESCAN') {
            Add-QuickStep '重启并复扫' 'Reboot and rescan.'
            $rescan=$true
        }
    }
    if ($finish) {
        Add-QuickStep '安装成功后重启并复扫' 'After installation succeeds, reboot and rescan.'
    } elseif (!$lines.Count) {
        if ($decision.RemediationVerdict.State -eq 'PASS') {
            Add-QuickStep '无需安装补丁或重启' 'No installation or reboot needed.'
        } else {
            Add-QuickStep '请核实下方补丁和重启记录，暂勿重复安装' 'Review the update and boot records below before reinstalling.'
        }
    }
    $lines.ToArray()
}

function Get-NemesPrerequisiteReboot([string]$KB) {
    if ($KB -eq 'KB5005112') { return 'NONE' }
    if ($KB -in 'KB5134638','KB5043080','KB5124010') { return 'IF_PROMPTED' }
    if ($KB -in 'KB5062560','KB5062557','KB5062572','KB5062554','KB5060842') { return 'REQUIRED_RESCAN' }
    'REVIEW'
}

function Get-NemesInstallationPlan($Data,[object[]]$Items) {
    $text=$NemesInstallationText
    $plan=$Data.Decision.Plan
    $missing=@(Split-NemesKBs $plan.MissingKBs)
    $unverified=@(Split-NemesKBs $plan.UnverifiedKBs)
    $pending=Test-NemesPlanReboot $Data
    $seen=@{}
    $installed=@{}
    foreach ($item in $Items) {
        if ($item.State -notin 'PENDING','INSTALLED') { continue }
        foreach ($kb in $item.KB,$item.ForKB) {
            if (!$kb) { continue }
            $seen[$kb]=$true
            if ($item.State -eq 'INSTALLED') { $installed[$kb]=$true }
        }
        if ($item.State -eq 'PENDING') { $pending=$true }
    }
    # Preserve the dependency traversal order within each group, but list
    # every prerequisite before independent .NET and Windows targets.
    $ordered=@(
        if ($pending) { [pscustomobject]@{KB='';ForKB='';State='PENDING'} }
        foreach ($prerequisite in $true,$false) {
            foreach ($item in $Items) {
                if ([bool]$item.Prerequisite -ne $prerequisite -or !$item.KB -or $seen[$item.KB] -or
                    ($item.ForKB -and $seen[$item.ForKB])) { continue }
                # A prior download cannot put a recovered update back in the queue.
                if (!$prerequisite -and (Get-NemesTargetUpdate $Data $item.ForKB).InstallOutcome -eq 'RECOVERED') { continue }
                $seen[$item.KB]=$true
                if ($item.ForKB) { $seen[$item.ForKB]=$true }
                $item
            }
        }
        foreach ($kb in ($missing+$unverified)) {
            if ($seen[$kb]) { continue }
            $seen[$kb]=$true
            [pscustomobject]@{KB=$kb;ForKB=$kb;State='REVIEW'}
        }
    )
    $lastTarget=$null
    $steps=[Collections.Generic.List[object]]::new()
    foreach ($item in $ordered) {
        $kb=[string]$item.KB
        $forKB=if ($item.ForKB) { $item.ForKB } else { $kb }
        $dependencies=[string[]]@($item.DependsOn | Where-Object { $_ -and !$installed[$_] } | Select-Object -Unique)
        $role=if (!$item.Prerequisite) { 'TARGET' } elseif ($item.Recommended) { 'RECOMMENDED' } else { 'REQUIRED' }
        $state=if ($item.State) { [string]$item.State } else { 'REVIEW' }
        $prefix=if ($state -in 'CACHED','VERIFIED') { 'FILE_READY' }
            elseif ($state -in $NemesUnavailableFileStates) { 'FILE_UNAVAILABLE' }
        $reboot='IF_PROMPTED'
        $message=$null
        $note=$null
        $update=if (!$item.Prerequisite -and $forKB) { Get-NemesTargetUpdate $Data $forKB }
        $issue=Get-NemesInstallIssue $update $forKB ($forKB -in $missing) $pending
        if ($state -eq 'PENDING') {
            $role=$action='REBOOT'
            $reboot='REBOOT_NOW'
        } elseif ($issue -and ($forKB -notin $missing -or $update.InstallOutcome -ne 'FAILED' -or $state -eq 'REVIEW')) {
            # A cached file does not resolve a conflicting installation record.
            $role=$action=$reboot='REVIEW'
            $message=if ($pending) { 'VERIFY_AFTER_REBOOT' } else { 'VERIFY' }
            $prefix=$null
        } elseif ($state -eq 'BLOCKED') {
            $action='BLOCKED'
            $reboot='REVIEW'
            $message='NOT_READY'
        } elseif ($state -notin $NemesMissingPackageStates) {
            $role='REVIEW'
            $action=if ($item.Prerequisite) { 'REVIEW_DEP' } else { 'REVIEW' }
            $reboot='REVIEW'
            $message='VERIFY'
        } elseif ($role -eq 'RECOMMENDED') {
            $action='RECOMMENDED'
        } elseif ($role -eq 'TARGET') {
            $action=if ($dependencies.Count) { 'TARGET_DEP' } else { 'TARGET' }
            if ($forKB -like 'KB513*' -and $forKB -ne 'KB5134786') { $message='IF_PROMPTED_NET' }
            if ($Data.ProductType -eq 1 -and $kb -in 'KB5143579','KB5143899') { $note='WIN11' }
            $lastTarget=$steps.Count
        } elseif ($kb -in 'KB5005112','KB5134638') {
            $action='SSU'
            $reboot=Get-NemesPrerequisiteReboot $kb
        } elseif ($kb -eq 'KB5043080') {
            $action='CHECKPOINT'
            $message='CHECKPOINT_REBOOT'
        } elseif ($kb -in 'KB5062560','KB5062557','KB5062572','KB5062554','KB5060842','KB5124010') {
            $action=if ($dependencies.Count) { 'LCU_DEP' } else { 'LCU' }
            if ($kb -eq 'KB5062554') { $note='WIN10' }
            $reboot=Get-NemesPrerequisiteReboot $kb
        } else {
            $role='REVIEW'
            $action='REVIEW_DEP'
            $reboot='REVIEW'
            $message='VERIFY'
            $prefix=$null
        }
        if (!$message) { $message=$reboot }
        $zh,$en=if ($issue) { $issue } else { $text[$action] }
        foreach ($extra in $note,$prefix) {
            if (!$extra) { continue }
            $zh=$text[$extra][0]+' '+$zh
            $en=$text[$extra][1]+' '+$en
        }
        $steps.Add([pscustomobject][ordered]@{
            Order=$steps.Count+1;KB=$kb;ForKB=$forKB;DependsOn=$dependencies;Role=$role;State=$state
            ActionZh=$zh;ActionEn=$en;RebootAfter=$reboot;RebootZh=$text[$message][0];RebootEn=$text[$message][1]
        })
    }
    if ($null -ne $lastTarget) {
        $last=$steps[$lastTarget]
        $last.RebootAfter='FINAL_RESCAN'
        $last.RebootZh,$last.RebootEn=$text.FINAL_RESCAN
    }
    $orderedSteps=$steps.ToArray()
    $quick=@(Get-NemesQuickSteps $Data $orderedSteps $Items $missing)
    [pscustomobject]@{Steps=$orderedSteps;QuickSteps=$quick}
}

function Format-NemesInstallationOrder($Plan,[switch]$English) {
    $lines=foreach ($step in $Plan.Steps) {
        $label=if ($step.KB) { "$($step.KB) " } else { '' }
        if ($English) { "$($step.Order). $label$($step.ActionEn) $($step.RebootEn)" }
        else { "$($step.Order). $label$($step.ActionZh) $($step.RebootZh)" }
    }
    $lines -join ' | '
}

function Get-NemesRemediation($Data,[object[]]$Items=$Data.Downloads.Items) {
    # Preserve the planner's prerequisite order without changing CVE counts.
    # Version coverage can satisfy a prerequisite without an exact KB registration.
    $seen=@{}
    foreach ($item in $Items) {
        $kb=$item.ForKB
        if (!$item.Prerequisite -or !$kb -or $seen[$kb]) { continue }
        $seen[$kb]=$true
        $component=if ($kb -in 'KB5005112','KB5134638') { 'SSU' }
            elseif ($kb -eq 'KB5043080') { 'Checkpoint' }
            else { 'LCU' }
        $recommended=[bool]$item.Recommended
        $roleZh,$roleEn=if ($recommended) { '建议前置','Recommended prerequisite' }
            else { '必需前置','Required prerequisite' }
        $state,$zh,$en=if ($item.State -eq 'INSTALLED') { 'REGISTERED','已满足','Satisfied' }
            elseif ($item.State -eq 'PENDING') { 'PENDING','待重启','Pending restart' }
            elseif ($item.State -eq 'BLOCKED') { 'MISSING','需补装，先处理上游前置条件','Missing. Resolve earlier prerequisites first' }
            elseif ($item.State -in $NemesMissingPackageStates) {
                if ($recommended) { 'MISSING','未安装，可选','Not installed (optional)' }
                else { 'MISSING','需补装','Missing' }
            }
            else { 'REVIEW','待核实','Review' }
        [ordered]@{ KB=$kb; Components=$component; State=$state; StatusZh="$roleZh $zh"; StatusEn="$roleEn $en"
            EvidenceKB=$null; Includes=''; Prerequisite=$true; Recommended=$recommended }
    }
    $plan=$Data.Decision.Plan
    $net=$Data.Decision.Framework.ApplicableKBs -split ',\s*'
    $pending=Test-NemesPlanReboot $Data
    foreach ($kb in ($plan.KBs -split ',\s*')) {
        if (!$kb) { continue }
        $merged=$kb -eq 'KB5143581' -and $Data.Build -eq 14393 -and 'KB5134786' -in $net
        $parts=@()
        if ($merged -or $kb -in $net) {
            if ($Data.Net35 -and ($net.Count -lt 2 -or $kb -in 'KB5143581','KB5134786','KB5138063')) { $parts+='.NET 3.5' }
            if ($Data.Net4Installed -and ($net.Count -lt 2 -or $kb -in 'KB5137295','KB5137297')) { $parts+='.NET 4.x' }
        }
        $iis=$kb -in ($Data.Decision.IIS.ApplicableKBs -split ',\s*')
        if ($iis) { $parts+='Windows IIS' }
        $http=$kb -eq $Data.Decision.HttpSys.TargetKB
        if ($http) { $parts+='Windows HTTP.sys' }
        $includes=if ($merged) { 'KB5134786' }
            elseif ($http -and $kb -ne $Data.Decision.HttpSys.ApplicableKBs) { $Data.Decision.HttpSys.ApplicableKBs }
            else { '' }
        $row=Get-NemesTargetUpdate $Data $kb
        $combined=$Data.Decision.CombinedUpdate
        $applicableStates=@(
            if ($merged -or $kb -in $net) { $Data.Decision.Framework.PatchState }
            if ($iis) { $Data.Decision.IIS.PatchState }
            if ($http) { $Data.Decision.HttpSys.PatchState }
        )
        $active=if ($row.EvidenceKB) {
            if ('PATCHED_PENDING_RESTART' -in $applicableStates) { 'PENDING' }
            elseif ('UNKNOWN' -in $applicableStates) { 'REVIEW' }
            elseif ($applicableStates.Count -and !@($applicableStates | Where-Object { $_ -ne 'PATCHED' }).Count) { 'VERIFIED' }
        }
        $state,$zh,$en=if ($kb -in ($plan.MissingKBs -split ',\s*')) {
                if ($row.Found -eq $false) { 'MISSING','未安装，需补装','Not installed. Installation required' }
                else { 'MISSING','需补装','Missing' }
            }
            elseif ($kb -in ($plan.UnverifiedKBs -split ',\s*')) {
                if ($row.EvidenceKB) {
                    'REVIEW','已有安装登记，安装结果待核实。','Registered. Verify the installation result.'
                } elseif ($row.Incomplete -or $row.EvidenceConflict) {
                    'REVIEW','证据不足或有冲突，安装状态待核实。','Incomplete or conflicting evidence. Verify installation status.'
                } elseif ($row.Found -eq $false) {
                    'REVIEW','未查到安装登记，请核实安装状态和适用性。','No registration found. Verify installation status and applicability.'
                } else { 'REVIEW','待核实','Review' }
            }
            elseif ($active -eq 'PENDING') { 'REGISTERED','已安装，待重启','Installed. Restart required.' }
            elseif ($active -eq 'REVIEW' -and $row.Precision -eq 'Day' -and $row.BootRelation -in 'SAME_DAY','DATE_AFTER_BOOT','TIME_UNKNOWN') {
                'REGISTERED','已安装，仅有登记日期，生效待确认','Installed. Only the registration date is known. Verify activation.'
            }
            elseif ($active -eq 'REVIEW') { 'REGISTERED','已安装，生效待确认','Installed. Activation needs review.' }
            elseif ($http -and $active -eq 'VERIFIED') {
                'REGISTERED',$Data.Decision.HttpSys.Advice,$Data.Decision.HttpSys.AdviceEn
            }
            elseif ($active -eq 'VERIFIED') { 'REGISTERED','已安装，已核实生效','Installed and verified' }
            else { 'REGISTERED','已登记，另核对生效状态','Registered. Check activation separately' }
        $issue=Get-NemesInstallIssue $row $kb ($state -eq 'MISSING') ($pending -or $active -eq 'PENDING')
        if ($issue) { $zh,$en=$issue }
        if ($row.InstallOutcome -eq 'RECOVERED') {
            $zh="此前安装失败，后续已恢复。$zh"
            $en="Installation recovered after an earlier failure. $en"
        }
        if ($state -eq 'MISSING' -and $kb -eq $combined.KB) {
            $zh=$zh.TrimEnd('。')+'。'+$combined.Zh
            $en=$en.TrimEnd('.')+'. '+$combined.En
        }
        $guidance=if ($http -and !$Data.Decision.IIS.InstallReadiness) { $Data.Decision.HttpSys }
            elseif ($kb -in 'KB5143581','KB5143582','KB5143584') { $Data.Decision.IIS }
            elseif ($kb -eq 'KB5134786') { $Data.Decision.Framework }
        if ($guidance.InstallReadiness) {
            $zh=$zh.TrimEnd('。')
            $en=$en.TrimEnd('.')
            $advice=if ($guidance.PrerequisiteAdvice) { $guidance.PrerequisiteAdvice } else { $guidance.Advice }
            $adviceEn=if ($guidance.PrerequisiteAdviceEn) { $guidance.PrerequisiteAdviceEn } else { $guidance.AdviceEn }
            $zh+="。$(Get-NemesPrerequisiteText $Data $guidance)$advice"
            $en+=". $(Get-NemesPrerequisiteText $Data $guidance -English) $adviceEn"
        }
        $result=[ordered]@{ KB=$kb; Components=$parts -join ' + '; State=$state; StatusZh=$zh; StatusEn=$en
            EvidenceKB=$row.EvidenceKB; Includes=$includes; Activation=$(if ($state -eq 'REGISTERED' -and $active) { $active } else { $null })
            Prerequisite=$false; Recommended=$false }
        if ($row.InstallOutcome) {
            $result.InstallOutcome=$row.InstallOutcome
            if ($row.FailureKB) { $result.FailureKB=$row.FailureKB }
        }
        $result
    }
}

function Get-NemesDiffValue($Data,[string]$Path) {
    $v=$Data
    foreach ($key in $Path.Split('.')) { $v=$v.$key }
    if ($null -eq $v -or "$v" -cnotmatch '\A[a-zA-Z0-9 _.,-]{0,192}\z') { return 'UNKNOWN' }
    if ("$v" -eq '') { return '—' }
    return "$v"
}

function Compare-NemesResult($Data,$Prior) {
    if (!$Data.Host -or $Data.Host -eq 'localhost' -or $Prior.Host -isnot [string] -or $Prior.Host -ne $Data.Host) {
        throw '主机名不同或不可核实 / Host names differ or cannot be verified'
    }
    if (!$Prior.StartUtc -or "$($Prior.StartUtc)" -notmatch '^\d{4}-\d{2}-\d{2}T.*(Z|[+-]\d\d:\d\d)$' -or
        [datetimeoffset]$Prior.StartUtc -ge [datetimeoffset]$Data.StartUtc) { throw '请选择较早的报告 / Select an earlier report' }
    foreach ($key in 'Framework','IIS','HttpSys') {
        $d=$Prior.Decision.$key
        if ($key -eq 'HttpSys' -and $null -eq $d) { continue }
        if ($d.CVE -isnot [string] -or $d.CVE -cne $Data.Decision.$key.CVE -or $d.PatchState -isnot [string]) {
            throw '请选择兼容的自查报告 / Select a compatible assessment'
        }
    }
    $metrics=[ordered]@{
        ToolVersion='工具版本|Tool version'; BaselineDate='基线日期|Baseline'; CheckMode='扫描模式|Scan mode'
        Days='回溯天数|Days'; Build='系统内部版本|Build'; UBR='系统修订号|UBR'; 'Decision.ExitCode'='综合退出码|Overall exit code'
        'Decision.Framework.PatchState'='142748 补丁|142748 patch'; 'Decision.Framework.Restart'='142748 重启|142748 reboot'
        'Decision.Framework.IncidentState'='142748 线索|142748 indicators'; 'Decision.IIS.PatchState'='105519 补丁|105519 patch'
        'Decision.IIS.Restart'='105519 重启|105519 reboot'; 'Decision.IIS.IncidentState'='105519 线索|105519 indicators'
        'Decision.HttpSys.PatchState'='145705 补丁|145705 patch'; 'Decision.HttpSys.Restart'='145705 重启|145705 reboot'
        'Decision.HttpSys.IncidentState'='145705 线索|145705 indicators'
        'Decision.Plan.MissingCount'='缺失补丁数|Missing packages'; 'Decision.Plan.MissingKBs'='缺失补丁|Missing KBs'
        'Decision.Plan.UnverifiedKBs'='待核实补丁|Unverified KBs'; 'Counts.Request'='可疑请求|Requests'
        'Counts.WebShell'='可疑脚本|Web shells'; 'Counts.Process'='异常进程|Processes'; 'Decision.CoverageState'='审计覆盖|Coverage'
    }
    $rows=foreach ($k in $metrics.Keys) {
        $zh,$en=$metrics[$k] -split '\|'
        $old=Get-NemesDiffValue $Prior $k
        $new=Get-NemesDiffValue $Data $k
        [ordered]@{MetricZh=$zh; MetricEn=$en; Before=$old; After=$new; Changed=($old -cne $new)}
    }
    [ordered]@{PreviousUtc=([datetimeoffset]$Prior.StartUtc).UtcDateTime.ToString('o'); Rows=$rows}
}

function Read-NemesComparison($Data,[string]$Path) {
    $file=Resolve-LocalPath $Path
    if ([IO.Path]::GetExtension($file) -ne '.json') { throw '请选择本机 JSON 文件 / Choose a local JSON file' }
    $stream=[IO.File]::OpenRead($file)
    try {
        if ($stream.Length -gt 16MB) { throw '报告超过 16 MiB / Report exceeds 16 MiB' }
        $reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true))
        try { $raw=$reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    $options=@{}
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $options.DateKind='String' }
    try { $prior=ConvertFrom-Json -InputObject $raw @options -ErrorAction Stop }
    catch { throw '报告不是有效的 JSON / Invalid report JSON' }
    if ($prior.StartUtc -is [datetime]) { $prior.StartUtc=$prior.StartUtc.ToUniversalTime().ToString('o') }
    Compare-NemesResult $Data $prior
}

function Add-NemesReviewHtml($Builder,$Data) {
    if ($Data.InstallationPlan.QuickSteps.Count) {
        [void]$Builder.Append("<h2>简明操作步骤 / Quick steps</h2><div class='note'><ol>")
        foreach ($step in $Data.InstallationPlan.QuickSteps) {
            [void]$Builder.Append("<li>$(Format-Pair $step.TextZh $step.TextEn)</li>")
        }
        [void]$Builder.Append('</ol></div>')
    }
    $p=$Data.HostProfile
    if ($p) {
        [void]$Builder.Append("<h2>版本识别依据 / System identification</h2><p>$(Format-Pair $p.ReasonZh $p.ReasonEn)</p><p>$(Format-Pair $p.FrameworkZh $p.FrameworkEn)</p>")
    }
    if ($Data.Remediation.Count) {
        Add-Table $Builder '本机修复方案 / Local remediation' $Data.Remediation ([ordered]@{
            KB='补丁|Update'; Components='组件|Components'; Includes='合并覆盖|Includes'
            EvidenceKB='已登记|Registered'; StatusZh='操作|Action'})
    }
    if ($Data.InstallationPlan.Steps.Count) {
        Add-Table $Builder ($NemesInstallationText.TITLE -join ' / ') $Data.InstallationPlan.Steps ([ordered]@{
            Order='顺序|Order'; KB='补丁|Update'; ActionZh='操作|Action'; RebootZh='重启与复查|Reboot and rescan'})
        [void]$Builder.Append("<p class='note'>$(Format-Pair $NemesInstallationText.NOTE[0] $NemesInstallationText.NOTE[1])</p>")
    }
    if ($Data.PatchTimeline.Count) {
        Add-Table $Builder '补丁生效时间线 / Patch timeline' $Data.PatchTimeline ([ordered]@{
            CVE='漏洞|CVE'; Source='类型|Source'; ReasonZh='安装与启动顺序|Installation and boot order'})
    }
    if ($Data.Comparison) {
        [void]$Builder.Append("<p class='note'>$(ConvertTo-SafeText $Data.Comparison.PreviousUtc) · 按主机名匹配，请核对基线、时段及覆盖范围。线索减少不能证明入侵已清除。<span lang='en'>Matched by host name. Check baseline, period and coverage. Fewer findings do not prove eradication.</span></p>")
        Add-Table $Builder '整改前后对比 / Before and after' $Data.Comparison.Rows ([ordered]@{
            MetricZh='项目|Check'; Before='上次|Previous'; After='本次|Current'; Changed='有变化|Changed'}) @{Changed='Boolean'}
    }
}

function New-ReportHtml($Data) {
    $h=[Text.StringBuilder]::new()
    $s=$Data.Summary
    $en=$Data.SummaryEn
    $hostName=ConvertTo-SafeText $Data.Host
    $fix=Get-ReportVerdict $Data.Decision RemediationVerdict
    $audit=Get-ReportVerdict $Data.Decision IntrusionVerdict
    $service=Format-ReportValue $s.W3SVC W3SVC
    $plan=Get-PackageLines $en
    $packageLines=@(Get-DownloadLines $Data | ForEach-Object { ConvertTo-SafeText $_ }) -join '<br>'
    $planRows=foreach ($label in $plan.Keys) {
        "<div><small>$(ConvertTo-SafeText $label)</small><strong>$(ConvertTo-SafeText $plan[$label])</strong></div>"
    }
    $osVersion=if ($Data.Build -and $null -ne $Data.UBR) { "10.0.$($Data.Build).$($Data.UBR)" } else { $en.IISObservedVersion }
    $when=ConvertTo-SafeText ($Data.StartUtc.Substring(0,19).Replace('T',' '))
    [void]$h.Append(@"
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>$(ConvertTo-SafeText $fix.Zh) · $hostName · NemesIIS</title>
<style>
*{box-sizing:border-box}
body{--line:#dbe4ea;--ink:#193047;--muted:#526b7f;--teal:#006f6d;--navy:#142d43;--red:#a52c36;--ochre:#955500;
  background:#f1f5f8;color:var(--ink);font:14px/1.45 "Segoe UI","Microsoft YaHei",sans-serif;margin:0 auto;padding:18px 24px 36px;max-width:1340px;overflow-wrap:anywhere}
h1,h2,p,dl,dd{margin:0}header,nav,.bar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px 16px}
header{margin-bottom:12px}h1{font-size:17px;font-weight:600}h1 b{font-size:21px;color:var(--teal);margin-right:14px}
small,dt,.muted{font-size:13px;color:var(--muted)}span[lang=en]{display:block;font-size:.94em;color:#445f70;line-height:1.36;margin-top:2px}
.overview,.table,dl,.note,.empty,details{background:white;border:1px solid var(--line);border-radius:10px;overflow:hidden}
.overview{box-shadow:0 3px 12px #1932480a}.bar{padding:10px 20px;background:var(--navy);color:white}
.bar strong{font-size:17px}.bar time{color:#d8e9f4;font-variant-numeric:tabular-nums}
.results,.checks,dl{display:grid;gap:1px;background:var(--line)}
.verdicts{display:grid;grid-template-columns:minmax(0,1fr);gap:1px;background:var(--line);border-bottom:1px solid var(--line)}
[data-verdict=PASS]{--tone:#146034;--wash:#e9f8ee}
[data-verdict=REVIEW]{--tone:#794c02;--wash:#fff4cc}
[data-verdict=FAIL]{--tone:#a42031;--wash:#ffedef}
.verdicts>div{border-left:6px solid var(--tone);padding:13px 18px;background:var(--wash);color:var(--tone)}
.verdicts small,.verdicts span[lang=en]{color:inherit;font-weight:600}
.verdicts strong{display:block;margin-top:4px;font-size:22px;line-height:1.3;text-wrap:balance}
.verdicts span[lang=en]{font-size:15px}
@media(min-width:701px){
  .verdicts>div{display:grid;grid-template-columns:220px minmax(0,1fr);align-items:center;padding:10px 18px}
  .verdicts strong{margin:0}.verdicts>div:first-child strong{font-size:24px}
}
.results{grid-template-columns:repeat(3,minmax(0,1fr)) .65fr}
.results .counts{display:grid;gap:1px;padding:0;background:var(--line)}
.counts a{padding:10px 12px;background:white}
.results .cve{font-weight:500;color:var(--ink)}
.cve>small{color:var(--ink);font-weight:700}
.cve>strong,.cve>strong span[lang=en]{color:var(--tone,var(--muted))}
.cve>div{border-top:1px solid var(--line);padding-top:6px;margin-top:6px;font-size:13px}
.cve>div small{display:block;margin-bottom:2px}
.cve .incident{--alert:var(--tone)}
.cve .incident strong,.cve .incident strong span[lang=en]{color:var(--alert);margin:0 0 3px}
.incident>span{display:block;line-height:1.4;font-variant-numeric:tabular-nums}
.incident .audit,.incident .audit span[lang=en]{color:var(--muted)}
.incident .audit[data-state=LIMITED],.incident .audit[data-state=LIMITED] span[lang=en]{color:var(--ochre)}
.incident .audit span[lang=en]{display:inline;margin-left:5px}
.incident-grid{table-layout:fixed;min-width:750px}
.incident-grid th:first-child{width:22%}
.incident-grid th[scope=row]{color:var(--muted);background:#f5f9fc;border-top:1px solid var(--line);font-weight:500}
.incident-grid td{font-variant-numeric:tabular-nums}
.incident-grid+dl{margin-top:14px}
.comparison>div:last-child{grid-column:1/-1}
.results>*,.checks>div,dl>div{min-width:0;background:white;padding:13px 18px}
.results strong,.checks strong{display:block;margin-top:5px;font-size:16px;line-height:1.35}
code{font-family:Consolas,monospace;font-size:12px;color:#426071;display:block;margin-top:4px}
.results .metric{font-size:28px;font-variant-numeric:tabular-nums;color:var(--teal)}
.results a{text-decoration:none}.results a:hover,.results a:focus-visible{background:#edf8f7;text-decoration:underline}
.action{padding:12px 20px;background:#e9f6f4;border-block:1px solid #cbdfdd;font-size:15px}
.action b{display:block;color:#005a58;font-size:13px;margin-bottom:3px}
.plan{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:1px;background:var(--line);border-top:1px solid var(--line)}
.plan>div{background:white;padding:9px 18px}
.plan strong{display:block;margin-top:3px;font-variant-numeric:tabular-nums}
.plan>div:first-child{background:#f6fafc;border-left:5px solid var(--navy);padding-left:15px}
.plan>div:first-child small{font-weight:700;color:var(--navy)}
.checks{grid-template-columns:repeat(3,minmax(0,1fr))}
.checks>div{position:relative;padding:12px 18px 12px 36px}
.checks>div:before{content:"";position:absolute;left:18px;top:18px;width:9px;height:9px;border-radius:50%;background:var(--tone,#8296a7)}
.checks small,.checks code{display:block}
.checks [data-state=VERIFIED],.checks [data-state=FIXED],.checks [data-state=COMPLETE],.checks [data-state=NO_INDICATORS]{--tone:var(--teal)}
.checks [data-state=UNKNOWN],.checks [data-state=LIMITED],.checks [data-state=INCOMPLETE],.checks [data-state=PENDING],
.checks [data-state=BLOCKED],.checks [data-state=REVIEW],.checks [data-state=ATTEMPT]{--tone:var(--ochre)}
.checks [data-state=OLD],.checks [data-state=CORRELATED],.checks [data-state=MALICIOUS_FILE]{--tone:var(--red)}
nav{justify-content:flex-start;gap:6px;margin:12px 0}a{color:var(--teal);text-underline-offset:3px;font-weight:600}
nav a{padding:6px 11px;border-radius:6px;background:white;border:1px solid var(--line);text-decoration:none}
nav a:hover,nav a:focus-visible{background:#e1f4f1;border-color:#a9dcd6}
a:focus-visible,summary:focus-visible{outline:2px solid #2375ea;outline-offset:-2px}
h2{font-size:17px;margin:22px 0 9px}.table{overflow:auto}table{border-collapse:collapse;width:100%;font-size:14px}
td,th{padding:9px 12px;text-align:left;vertical-align:top;min-width:80px}td{border-top:1px solid #dee6eb}
th{background:#e5edf2;font-size:13px}th span[lang=en]{font-weight:500}tr:nth-child(even){background:#f8fafb}
td:has(.detail){min-width:230px}.detail+.detail{border-top:1px dashed #d4dfe3;margin-top:6px;padding-top:6px}
dl{grid-template-columns:repeat(auto-fit,minmax(210px,1fr))}dl>div{padding:10px 14px}dd{margin-top:4px;font-weight:600}
@media(min-width:960px){#signals dl{grid-template-columns:repeat(4,1fr)}#host dl{grid-template-columns:repeat(3,1fr)}}
.note,.empty,details{padding:12px 16px}.note p+p{margin-top:10px}.note{margin-top:12px}details{margin-top:16px}summary{cursor:pointer;font-weight:600}
@media(max-width:1070px){
  .results{grid-template-columns:repeat(3,minmax(0,1fr))}
  .results .counts{grid-column:1/-1;grid-template-columns:1fr 1fr}.results .counts a{padding:8px}
}
@media(max-width:920px){
  .plan{grid-template-columns:repeat(2,minmax(0,1fr))}.plan>div{padding:7px 10px}.plan>div:first-child{padding-left:6px}
  body{padding:12px}.results>*{padding:10px}.results .metric{font-size:22px}
  .checks>div{padding:10px 12px 10px 24px}.checks>div:before{left:10px;top:15px;width:8px;height:8px}
}
@media(max-width:700px){
  body{padding:8px;font-size:13px}header{margin-bottom:8px;gap:2px}h1{font-size:15px}h1 b{font-size:18px;margin-right:8px}
  small,dt,.bar,.action b{font-size:12px}.bar,.action{padding:8px 10px}.action{font-size:14px}
  .bar strong{font-size:15px}.results{grid-template-columns:1fr}.checks{grid-template-columns:repeat(2,minmax(0,1fr))}
  .results strong,.checks strong{font-size:14px;margin-top:2px}.verdicts{grid-template-columns:1fr}.verdicts strong{font-size:19px}.verdicts>div{padding:9px 11px}.verdicts span[lang=en]{font-size:14px}
  .results>*,.checks>div{padding:7px 9px}.checks>div:before{display:none}
  .results .counts{grid-column:1/-1}.results .counts{grid-row:auto;grid-template-columns:1fr 1fr}.counts a{padding:6px 8px}
  .results .metric{font-size:19px;margin-left:5px;display:inline}nav a{padding:5px 8px}
  code{font-size:11px}dl{grid-template-columns:1fr 1fr}.cve>div{font-size:12px}
}
@media(max-width:410px){
  .bar,.action,.plan>div{padding:6px 8px;line-height:1.3}.bar{gap:3px}.action{font-size:13px}
  .results strong,.checks strong{font-size:13px;margin-top:1px;line-height:1.28}
  .results>*,.checks>div{padding:5px 7px}
  .overview span[lang=en]{line-height:1.25}.results .metric{font-size:18px}
}
@media print{
  body{padding:0;background:white;font-size:10pt}.table{overflow:visible}.incident-grid{min-width:0}td,th{font-size:8pt;padding:3px;min-width:0}
  .verdicts{print-color-adjust:exact}.bar,.bar time{color:var(--ink)}tr,.overview{break-inside:avoid}nav{display:none}h2{break-after:avoid}
}
</style></head>
<body>
<header><h1><b>NemesIIS</b>漏洞修复与入侵排查 / Remediation and intrusion checks</h1><small>内部资料 / Internal use</small></header>
<section class="overview" id="result" aria-label="检查结果 / Results">
<div class="bar"><strong>$hostName</strong><time>$when UTC　·　回溯 / Lookback　$(ConvertTo-SafeText $Data.Days) 天 / days</time></div>
<div class="verdicts">
<div data-verdict="$($fix.State)"><small>漏洞修复 / Remediation</small><strong>$(Format-Pair $fix.Zh $fix.En)</strong></div>
<div data-verdict="$($audit.State)"><small>入侵线索 / Intrusion indicators</small><strong>$(Format-Pair $audit.Zh $audit.En)</strong></div>
</div>
<div class="results">
<a class="cve" href="#patch" data-state="$(ConvertTo-SafeText $s.补丁状态)" data-verdict="$( (Get-ReportVerdict $Data.Decision.Framework RemediationVerdict).State )"><small>CVE-2026-142748 · .NET Framework</small><strong>$(Format-Pair $s.补丁状态说明 $en.PatchDescription)</strong><code>$(ConvertTo-SafeText $s.补丁状态)</code>
$(Format-CveIndicators $Data.Decision.Framework -Html)
<div data-state="$(ConvertTo-SafeText $s.重启验证)"><small>整机重启 / Server reboot</small>$(Format-Pair $s.重启验证说明 $en.RestartDescription)<code>$(ConvertTo-SafeText $s.重启验证)</code></div></a>
<a class="cve" href="#patch" data-state="$(ConvertTo-SafeText $s.IIS补丁状态)" data-verdict="$( (Get-ReportVerdict $Data.Decision.IIS RemediationVerdict).State )"><small>CVE-2026-105519 · Windows IIS</small><strong>$(Format-Pair $s.IIS补丁状态说明 $en.IISPatchDescription)</strong><code>$(ConvertTo-SafeText $s.IIS补丁状态)</code>
$(Format-CveIndicators $Data.Decision.IIS -Html)
<div data-state="$(ConvertTo-SafeText $s.IIS重启验证)"><small>整机重启 / Server reboot</small>$(Format-Pair $s.IIS重启验证说明 $en.IISRestartDescription)<code>$(ConvertTo-SafeText $s.IIS重启验证)</code></div></a>
<a class="cve" href="#patch" data-state="$(ConvertTo-SafeText $s.'HTTP.sys补丁状态')" data-verdict="$( (Get-ReportVerdict $Data.Decision.HttpSys RemediationVerdict).State )"><small>CVE-2026-145705 · Windows HTTP.sys</small><strong>$(Format-Pair $s.'HTTP.sys补丁状态说明' $en.HttpSysPatchDescription)</strong><code>$(ConvertTo-SafeText $s.'HTTP.sys补丁状态')</code>
$(Format-CveIndicators $Data.Decision.HttpSys -Html)
<div data-state="$(ConvertTo-SafeText $s.'HTTP.sys重启验证')"><small>整机重启 / Server reboot</small>$(Format-Pair $s.'HTTP.sys重启验证说明' $en.HttpSysRestartDescription)<code>$(ConvertTo-SafeText $s.'HTTP.sys重启验证')</code></div></a>
<div class="counts">
<a href="#signals"><small>需复核线索 / Findings</small><strong class="metric">$(ConvertTo-SafeText $s.需复核线索数)</strong></a>
<a href="#gaps"><small>采集缺口 / Coverage gaps</small><strong class="metric">$(ConvertTo-SafeText $s.缺口种类)</strong></a></div>
</div>
<div class="plan">$($planRows -join '')</div>
<div class="action">$packageLines</div>
<div class="action"><b>处置建议 / Next steps</b>$(Format-Pair $s.建议 $en.Advice)</div>
<div class="checks">
<div><small>IIS Web 服务 / IIS web service</small><strong>$(Format-Pair $s.Web服务安装 $en.WebServiceInstalled)</strong><code>W3SVC　$service</code><small>W3C　$(Format-Pair $s.W3C日志配置 $en.W3CLogging)</small></div>
<div data-state="$(ConvertTo-SafeText $s.组件状态)"><small>磁盘组件 / On-disk component</small><strong>$(Format-Pair $s.组件状态说明 $en.ComponentDescription)</strong><code>System.Web.dll</code></div>
<div><small>系统版本 / Windows build</small><strong>$(Format-Pair $osVersion $osVersion)</strong><code>Build + UBR</code></div>
<div data-state="$(ConvertTo-SafeText $s.运行时状态)"><small>加载版本 / Loaded version</small><strong>$(Format-Pair $s.运行时状态说明 $en.RuntimeDescription)</strong></div>
<div data-state="$(ConvertTo-SafeText $s.入侵线索状态)"><small>入侵线索 / Indicators of compromise</small><strong>$(Format-Pair $s.入侵线索状态说明 $en.IncidentDescription)</strong></div>
<div data-state="$(ConvertTo-SafeText $s.采集覆盖状态)"><small>采集覆盖 / Coverage</small><strong>$(Format-Pair $s.采集覆盖状态说明 $en.CoverageDescription)</strong></div>
</div>
</section>
<nav aria-label="报告目录 / Report sections"><a href="#signals">线索 / Findings</a><a href="#hunt">日志分析 / Log analysis</a><a href="#gaps">缺口 / Gaps</a><a href="#host">主机 / Host</a><a href="#patch">补丁 / Updates</a><a href="#logs">日志 / Logs</a><a href="#sites">站点 / Sites</a><a href="#remediation">修复方案 / Remediation</a><a href="#guide">说明 / Guide</a></nav>
"@)

    [void]$h.Append('<section id="signals"><h2>检查结果 / Check results</h2>')
    [void]$h.Append('<p class="note">可疑请求或 HTTP 200 单独出现时，无法确认利用成功。各列可能共享证据，计数不可相加。请结合审计覆盖和原始记录复核。<span lang="en">A request or HTTP 200 alone cannot establish successful exploitation. Evidence can overlap across columns. Check coverage and the original records before drawing conclusions.</span></p>')
    [void]$h.Append("<div class='table'><table class='incident-grid'><thead><tr><th scope='col'>利用线索 / Exploitation indicators</th><th scope='col'>CVE-2026-142748</th><th scope='col'>CVE-2026-105519</th><th scope='col'>CVE-2026-145705</th></tr></thead><tbody>")
    $indicatorLabels=[ordered]@{
        入侵线索状态说明='利用线索 / Exploitation indicators'
        入口关联说明='入口关联 / Entry point attribution'
        采集覆盖状态说明='审计覆盖 / Audit coverage'
        可疑请求数='可疑请求 / Suspicious requests'
        关联证据数='关联证据 / Correlations'
        防病毒告警数='Defender 记录 / Defender events'
        异常进程数='异常进程 / Unusual processes'
        异常崩溃数='IIS 异常退出 / IIS failures'
        外联线索数='异常外联 / Network indicators'
        授权异常数='授权异常 / Authorization anomalies'
        密钥风险数='MachineKey 风险线索 / Key exposure indicators'
        后续行为数='后续行为 / Follow-on activity'
        弱线索数='低置信度线索 / Low-confidence signals'
        证据索引='证据索引 / Evidence references'
        排查建议='排查建议 / Investigation steps'
        拦截数='已拦截 / Blocked'
        复核数='需复核 / Needs review'
        应急建议='应急建议 / Incident response'
    }
    foreach ($suffix in $indicatorLabels.Keys) {
        [void]$h.Append("<tr><th scope='row'>$($indicatorLabels[$suffix])</th>")
        foreach ($zh in $CveChecks.Keys) {
            $field=$zh+$suffix
            $name=if ($IncidentNames.Contains($field)) { $IncidentNames[$field] } else { $HuntNames[$field] }
            $value=Format-Pair $s.$field $en.$name
            [void]$h.Append("<td>$value</td>")
        }
        [void]$h.Append('</tr>')
    }
    [void]$h.Append('</tbody></table></div>')
    if ($Data.Decision.HostLinks.Count) {
        Add-Table $h '主机行为时间线 / Host activity timeline' $Data.Decision.HostLinks ([ordered]@{
            FromUtc='起始时间|Start (UTC)'; From='起始行为|Initial activity'
            ToUtc='后续时间|End (UTC)'; To='后续行为|Follow-on activity'
        }) @{From='Signal';To='Signal'}
        [void]$h.Append("<p class='note'>时间相近不能单独证明因果关系或归因到某个漏洞。<span lang='en'>Timing alone cannot establish causation or identify the vulnerability involved.</span></p>")
    }
    [void]$h.Append('<dl>')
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
    $items=@($Data.Findings | Where-Object Kind -ne Inventory | Sort-Object @{Expression={$_.Kind -notin 'Incident','MaliciousFile'}}, Utc)
    $inventory=@($Data.Findings | Where-Object Kind -eq Inventory)
    $cols=[ordered]@{Kind='分类|Category';Rule='依据|Reason';Utc='时间|Time (UTC)';Evidence='证据位置|Evidence';Details='补充信息|Details'}
    Add-Table $h '需复核的线索 / Findings' $items $cols @{Kind='Kind'}
    if ($Data.Counts.Inventory) {
        [void]$h.Append("<details><summary>普通清单 / Inventory　$($inventory.Count) / $($Data.Counts.Inventory) · 不计入风险 / Excluded from risk rating</summary>")
        Add-Table $h '文件、进程与配置变更记录 / File, process and configuration records' $inventory $cols @{Kind='Kind'}
        [void]$h.Append('</details>')
    }
    [void]$h.Append('</section><section id="hunt">')
    Add-HuntHtml $h $Data
    [void]$h.Append('</section><section id="gaps">')
    [void]$h.Append('<h2>文件与日志采集统计 / File and log coverage</h2><dl>')
    $coverageFields=[ordered]@{
        Hashed='已计算 SHA-256 的文件|Files hashed with SHA-256'
        ExcludedBySize='超 8 MiB 未计算哈希的普通程序|Unhashed program files over 8 MiB'
        SkippedByBudget='因读取预算不足跳过的文件|Files skipped due to the read limit'
        OversizedContent='超出大小限制的页面或可疑文件|Pages or suspicious files over the size limit'
        MissingQueryField='未启用 cs-uri-query 的 W3C 日志行|W3C rows without the cs-uri-query field'
    }
    foreach ($field in $coverageFields.Keys) {
        $zh,$english=$coverageFields[$field] -split '\|',2
        $label=Format-Pair $zh $english
        $count=$Data.FileCoverage.$field
        $value=if ([string]$count -match '^[0-9]+$') { ConvertTo-SafeText $count } else { Format-Pair '未采集' 'Not collected' }
        [void]$h.Append("<div><dt>$label</dt><dd>$value</dd></div>")
    }
    [void]$h.Append('</dl>')
    if ($Data.Gaps.Count) {
        Add-Table $h '采集缺口 / Coverage gaps' $Data.GapGuide ([ordered]@{Area='检查项|Check';Reason='缺口原因|Reason';Count='次数|Count';NextStepZh='建议如何补证|How to verify'}) @{Area='Area'}
    } else { [void]$h.Append('<h2>采集缺口 / Coverage gaps</h2><p class="empty">本次检查未记录采集缺口。<span lang="en">No coverage gaps were recorded during this check.</span></p>') }
    [void]$h.Append('</section><section id="host"><h2>主机与服务 / Host and services</h2><dl>')
    $fields=[ordered]@{
        主机='主机|Host'; 操作系统='操作系统|Operating system'; IIS='IIS 版本|IIS version'
        IIS组件='IIS 组件|IIS components'; W3C日志配置='W3C 日志|W3C logging'; Web服务安装='Web 服务安装|Web service installation'
        IIS识别依据='IIS 识别依据|IIS detection evidence'; ASPNET='ASP.NET 配置|ASP.NET configuration'
        Net35说明='.NET Framework 3.5|Installation'; Net4='.NET Framework 4.x|Version'
        整机启动UTC='上次开机时间|Last boot (UTC)'; 待重启标志='系统重启标志|System reboot flags'; 待重启标志说明='标志说明|Flag details'
        DLL版本='磁盘版本|On-disk version'; 加载版本='加载版本|Loaded version'; 适用KB='.NET 适用更新|.NET applicable KBs'
        检出KB='.NET 已覆盖的基线 KB|.NET covered baseline KBs'; 未检出KB='.NET 未核实的基线 KB|.NET unverified baseline KBs'; 工具版本='工具版本|Tool version'; 清单省略条数='省略的清单条数|Omitted inventory entries'
    }
    foreach ($field in $fields.Keys) {
        $zh,$english=$fields[$field] -split '\|',2
        $label=Format-Pair $zh $english
        $value=Format-Pair $s.$field $en.($SummaryNames[$field])
        [void]$h.Append("<div><dt>$label</dt><dd>$value</dd></div>")
    }
    [void]$h.Append(@"
</dl>
<h2>Microsoft Defender</h2>
<dl>
<div><dt>Defender 服务 / Defender service</dt><dd>$(Format-DefenderStatus $Data DefenderService -Html)</dd></div>
<div><dt>Defender 配置 / Defender settings</dt><dd>$(Format-DefenderStatus $Data DefenderLive -Html)</dd></div>
<div><dt>历史事件日志 / Event history</dt><dd>单独检查，详见<a href="#logs">审计通道</a>。<span lang="en">Checked separately. See <a href="#logs">Audit channels</a>.</span></dd></div>
</dl></section><section id="patch">
"@)
    Add-NemesReviewHtml $h $Data
    $labels=[ordered]@{
        适用KB='基线 KB / Baseline KBs'; 实装KB='实装 KB / Observed KBs'; 修复基线='修复基线 / Fixed version'
        实际版本='实际版本 / Observed version'; 建议='处置建议 / Next steps'
    }
    foreach ($zh in $CveChecks.Keys) {
        $component=$CveComponents[$CveChecks[$zh]]
        $id=ConvertTo-SafeText $s.($zh+'漏洞编号')
        [void]$h.Append("<h2>$id · $component</h2><dl class='comparison'>")
        foreach ($suffix in $labels.Keys) {
            $field=$zh+$suffix
            $value=Format-Pair $s.$field $en.($CveNames[$field])
            [void]$h.Append("<div><dt>$($labels[$suffix])</dt><dd>$value</dd></div>")
        }
        if ($zh -eq 'HTTP.sys' -and $en.HttpSysTargetKB) {
            [void]$h.Append("<div><dt>推荐 KB / Target KB</dt><dd>$(ConvertTo-SafeText $en.HttpSysTargetKB)</dd></div>")
        }
        $field=$zh+'前置条件'
        if ($s.$field) {
            $value=Format-Pair $s.$field $en.($PrerequisiteNames[$field])
            [void]$h.Append("<div><dt>安装前置条件 / Installation prerequisites</dt><dd>$value</dd></div>")
        }
        [void]$h.Append('</dl>')
    }
    $updateColumns=[ordered]@{
        KB='基线 KB|Baseline KB';EvidenceKB='检出 KB|Observed KB';CurrentState='本机安装登记|Registration'
        InstallOutcome='失败与后续结果|Failure and follow-up'
        Found='有记录|Found';QFE='本机补丁清单|QFE inventory';CBS='组件维护包清单|CBS inventory'
        CbsInstalledUtc='CBS 安装时间|CBS install time (UTC)'
        Precision='来源或精度|Source or precision';BootRelation='与本次启动的关系|Reboot evidence'
    }
    $eventColumns=[ordered]@{
        KB='基线 KB|Baseline KB';EventKB='事件 KB|Event KB'
        Event43='开始安装（事件 43）|Installation started (43)';StartedUtc='安装开始|Start (UTC)'
        Event19='安装成功（事件 19）|Installation succeeded (19)';InstalledUtc='事件 19 时间|Event 19 time (UTC)'
        ServicingState='组件维护结果|Servicing result'
        FailureKB='安装失败的 KB|Failed KB';FailureUtc='失败时间|Failure time (UTC)';FailureCode='错误码|Error code'
        ServicingUtc='组件维护时间|Servicing time (UTC)'
        QfeDate='QFE 日期（本地）|QFE date (local)';CbsDate='CBS 日期（本地）|CBS date (local)'
    }
    foreach ($scope in $CveChecks.Values) {
        $updateKey=if ($scope -eq 'Framework') { 'Updates' } else { $scope+'Updates' }
        if (!$Data.$updateKey.Count -and (!$Data.Decision.$scope -or $Data.Decision.$scope.PatchState -eq 'NOT_APPLICABLE')) { continue }
        $component=$CveComponents[$scope]
        Add-Table $h "$component · 更新与重启依据 / Update and reboot evidence" $Data.$updateKey $updateColumns @{CurrentState='CurrentState';Precision='Precision';BootRelation='BootRelation';InstallOutcome='InstallOutcome'}
        if ($Data.$updateKey.Count) {
            Add-Table $h '更新事件与本机日期 / Update events and local dates' $Data.$updateKey $eventColumns @{ServicingState='ServicingState'}
        }
    }
    [void]$h.Append("<div class='note'><p><b>上次整机启动 / Last boot (UTC)　$(Format-Pair $s.整机启动UTC $en.BootUTC)</b></p>")
    [void]$h.Append('<p>按基线 KB 核对本机安装记录和更新事件。捆绑更新的事件 KB 可能与检出的 KB 不同。事件记录号可用于定位本机 Windows 更新日志。<span lang="en">Compare each baseline KB with the local installation and update events. A bundled update may use a different KB in the event log. Use record IDs to locate the original Windows Update events.</span></p><p>系统标志 CBS 和 WU 也可能由其他更新触发，仅供参考。仅有本地安装日期时，同日重启的先后顺序无法确认。<span lang="en">CBS and WU are system-wide flags and may relate to other updates. A local installation date alone cannot establish the order of events on the same day.</span></p><p>已确认当前安装但 QFE 日期缺失时，可用本次启动前同一 KB、更新标识和修订号的配对事件 43 和 19 核实安装顺序。更新成功事件可能在启动时补记。若事件 19 晚于开机，需核对同一更新的安装开始事件 43。<span lang="en">If the current QFE registration has no usable date, matching events 43 and 19 for the same KB, update ID and revision before boot can verify the order. Windows may log installation success during startup. If event 19 follows boot, check the matching installation start event 43.</span></p></div>')
    Add-Table $h '磁盘文件 / System.Web.dll on disk' $Data.Disk ([ordered]@{Path='文件|File';CLR='运行时|CLR';Bits='位数|Architecture';Version='版本|Version';Minimum='修复基线|Minimum fixed version';State='核对结果|Result'}) @{State='State'}
    [void]$h.Append('<p class="note">.NET Framework 3.5 使用 CLR 2，4.x 使用 CLR 4。仅凭 IIS 应用池的 v4.0 或目录名 v4.0.30319 无法确定具体的 4.x 版本。<span lang="en">.NET Framework 3.5 uses CLR 2 and 4.x uses CLR 4. Neither the IIS pool setting v4.0 nor the v4.0.30319 folder identifies the exact 4.x release.</span></p>')
    Add-Table $h '运行中的工作进程 / Active IIS workers' $Data.Workers ([ordered]@{WorkerPID='进程号|PID';StartedUtc='启动时间|Start (UTC)';Module='模块|Module';PathVersion='磁盘路径版本|File version';LoadVersion='加载时版本|Loaded version';Sysmon7='记录号|Sysmon 7 record';State='核对结果|Result'}) @{State='State'}
    [void]$h.Append('<p class="note">以进程启动后同一 PID 和模块路径的 Sysmon 事件 7 核对加载版本。缺少加载记录时，仅凭磁盘版本无法确认运行中的版本。<span lang="en">The loaded version comes from Sysmon event 7 for the same PID and module path after process startup. Without these records, the disk version alone cannot confirm the running version.</span></p></section><section id="logs">')
    Add-Table $h '日志回溯 / Request logs' $Data.Logs ([ordered]@{Type='类型|Source';Directory='目录|Folder';Files='文件数|Files';Lines='窗口内行数|Rows in scope';Malformed='解析异常|Malformed';DaysSeen='有记录天数|Days seen';FirstUtc='最早记录|First (UTC)';LastUtc='最晚记录|Last (UTC)'}) @{Type='Area'}
    Add-Table $h '审计通道 / Audit channels' $Data.Channels ([ordered]@{Name='检查项|Channel';OldestUtc='通道最早记录|Oldest record (UTC)';Count='检查事件|Events checked';State='读取情况|Read status'}) @{Name='Area'}
    [void]$h.Append('</section><section id="sites">')
    if ($Data.Applications.Count) {
        Add-Table $h '站点依赖 / Application dependencies' $Data.Applications ([ordered]@{
            Site='站点|Site'; Path='路径|Path'; Pool='应用程序池|Pool'; CLR='运行时|CLR'; Bits='位数|Bitness'
            StateZh='运行证据|Activity'; MappingZh='映射|Mapping'; AdviceZh='依赖核实|Dependency check'})
    }
    Add-Table $h '站点 / Sites' $Data.Sites ([ordered]@{Id='编号|ID';Name='名称|Name';Apps='应用数|Applications';LogFormat='日志配置|Logging'})
    Add-Table $h 'IIS 全局模块 / IIS global modules' $Data.Modules ([ordered]@{Name='名称|Name';Path='路径|Path';EmbeddedSigner='嵌入证书主体|Embedded certificate subject'})
    [void]$h.Append(@'
</section><section id="remediation">
<h2>云安全中心漏洞修复 / Alibaba Cloud Security Center · CVE-2026-142748</h2>
<div class="note">
<p>使用 -OssCsv 选择本机清单，默认表头为 KB,Arch,URL,URL2，填写完整 HTTP(S) 下载地址。程序按本机系统和适用组件选择缺失补丁及前置包，校验大小、摘要和微软签名。OSS 模式不查询或登记 WSUS。<span lang="en">Use -OssCsv to select a local CSV with the default header KB,Arch,URL,URL2 and full HTTP(S) URLs. The client selects missing updates and prerequisites for this host, verifies file sizes, hashes and Microsoft signatures, and never queries or registers with WSUS in OSS mode.</span></p>
<p>默认离线。填写 WSUS 地址后优先下载已固定摘要的完整 CAB。仅有独立 MSU 或 CAB 返回 HTTP 404、410 时，可下载独立 MSU。EXE 仅支持与内置目录完全匹配的安装包。下载不会安装补丁、更改更新源或重启。以下操作由管理员执行。<span lang="en">Offline by default. With a WSUS address, a pinned full CAB takes priority. A standalone MSU can be downloaded if it is the only option or the CAB returns HTTP 404 or 410. An EXE must match a pinned installer in the embedded catalog. Downloading does not install patches, change update sources or reboot. The following steps are for administrators.</span></p>
<p>在云安全中心选择资产地域，进入“风险治理 → 漏洞管理”。一键扫描时勾选应用漏洞，在任务管理中核对成功和失败的主机，再在应用漏洞中搜索 CVE-2026-142748。此项需手动修复。修复后复扫并设置周期扫描。<span lang="en">Select the asset region. In Risk Management → Vulnerability Management, include application vulnerabilities in the scan. Review successful and failed hosts in Task Management, then search for CVE-2026-142748 under Application Vulnerabilities. Apply the fix manually, rescan and schedule periodic checks.</span></p>
</div>
<h2>手动修复方案 / Manual remediation</h2>
<div class="note">
<p>先保全可疑主机证据，优先处理公网服务、Exchange 和 SharePoint。备份应用和数据，按系统版本与每个 .NET 分支核对上方 KB，再通过 Windows Update 或微软离线安装包安装缺失更新。同步更新部署镜像和模板。<span lang="en">Preserve evidence on suspicious hosts first. Prioritize internet-facing services, Exchange and SharePoint. Back up applications and data. Match KBs to the OS and each .NET branch, install missing updates through Windows Update or Microsoft offline packages, and refresh deployment images and templates.</span></p>
<p>按已安装的 .NET Framework 分支核对安全更新。IIS Web 服务和 Windows HTTP.sys 分别判断适用性。若推荐 KB 已覆盖多个漏洞，缺项中只列一次，请按安装顺序操作。<span lang="en">Check each installed .NET Framework branch. Assess IIS and Windows HTTP.sys separately. A recommended KB that covers multiple fixes appears once in the missing list. Follow the installation order.</span></p>
<p>“需补装”列出修复目标。请先核对前置条件、替代更新和本机适用性。“已安装”显示实际检出的 KB，可能包含替代更新或适用热补丁。数量待核实时，请核对组件状态和更新记录。缺项为零时，仍需查看三项检查的版本和重启结论。<span lang="en">Missing KBs lists remediation targets. Check prerequisites, replacements and local applicability first. Installed KBs shows the actual packages found, including verified replacements or eligible hotpatches. If the count is unverified, check component and update records. Even with zero missing KBs, review version and reboot results for all three checks.</span></p>
<p>按更新要求整机重启。如需先安装前置包，请重启后复查，再确认目标补丁是否适用。仅重启 IIS 或回收应用池无法完成验证。复扫并核对安装记录、系统版本、System.Web.dll 和启动顺序。Visual Studio 与 IIS Express 需单独检查。<span lang="en">Reboot as required. If prerequisites are needed, reboot and rescan after installing them, then reassess applicability. Restarting IIS or recycling application pools is insufficient. Rescan and check update records, Windows build, System.Web.dll and boot order. Check Visual Studio and IIS Express separately.</span></p>
</div>
<h2>临时缓解措施（无法立即升级时） / Temporary mitigations · CVE-2026-142748</h2>
<div class="note">
<p>核对各站点的应用池、CLR、位数和处理程序映射。映射只反映可读配置，不能证明外部可访问。工作进程可能按需启动或由多个应用共用。即使没有活动进程，也应核对服务、计划任务和其他应用的 .NET 3.5 依赖。<span lang="en">Review each site's pool, CLR, bitness and handler mappings. Readable configuration cannot prove external reachability. Workers can start on demand or serve several applications. Check services, scheduled tasks and other applications for .NET 3.5 dependencies even when no worker is active.</span></p>
<p>临时配置缓解仅适用于兼容的 CLR 4 应用，不能保护 CLR 2 应用。变更前备份原配置及权限，记录站点和应用池设置，在隔离环境验证登录、授权、重定向及核心业务。核对 IIS、WAF 和应用错误日志。若功能异常，先限制入口访问，再恢复备份的配置及权限并复测。<span lang="en">This temporary configuration change is for compatible CLR 4 apps only. It does not protect CLR 2 apps. Back up the configuration and permissions, record site and pool settings and test sign-in, authorization, redirects and critical workflows in isolation. Review IIS, WAF and application errors. If functionality regresses, restrict access, restore the saved configuration and permissions, then repeat the tests.</span></p>
<p>安装更新并按要求重启后，复扫三个漏洞并验证业务。经审批撤销临时措施时逐项复测，保留变更记录。本工具不会修改 IIS、禁用 .NET 或自动回滚。<span lang="en">After applying updates and any required reboot, rescan all three vulnerabilities and verify service health. Retest each approved removal of a temporary protection and retain change records. This tool does not modify IIS, disable .NET or perform automatic rollback.</span></p>
<p>以下措施仅降低部分 ASP.NET 风险，无法替代补丁。先在测试环境验证 URL 处理和请求校验的兼容性，再考虑在 web.config 中显式设置 httpRuntime 的 targetFramework 为 4.6.2 或以上，以关闭旧版路径处理。<span lang="en">These measures reduce some ASP.NET risks. Updates are still required. Test URL handling and request validation for compatibility before setting httpRuntime targetFramework to 4.6.2 or later in web.config to disable legacy path handling.</span></p>
<p>为公网资产开启云防火墙互联网边界防护，在 IPS 虚拟补丁中核实规则 41000616。WAF 防护模板应覆盖所有对外站点及默认站点，按规则名称检索虚拟补丁，确认已启用拦截。<span lang="en">Enable internet firewall protection for public assets. Verify virtual patch rule 41000616 under Cloud Firewall IPS. Apply the WAF template to every public site including the default site. Search by rule name and verify that blocking is enabled.</span></p>
<p>在入口过滤异常路径穿越、编码引号和行分隔符，启用并保留 IIS 访问日志，核对 WAF 拦截记录。<span lang="en">Filter path traversal, encoded quotes and line separators at the edge. Enable and retain IIS access logs and review WAF blocks.</span></p>
</div>
</section><section id="guide"><h2>判读说明 / Interpretation guide</h2>
<div class="note">
<p>表单身份验证和 URL 授权配置帮助评估 CVE-2026-105519 的暴露风险。未启用这些功能也要为适用的 IIS 安装更新。CVE-2026-145705 涉及 Windows HTTP.sys，未安装 IIS 时仍需核对系统更新。单独的 HTTP 206 响应不能证明数据泄露。<span lang="en">Forms authentication and URL authorization settings help assess exposure to CVE-2026-105519. Applicable IIS updates are required even when these features are disabled. CVE-2026-145705 affects Windows HTTP.sys. Check Windows updates even without IIS. An HTTP 206 response alone cannot establish disclosure.</span></p>
<p>漏洞修复和入侵线索分别判断。PATCHED 表示补丁证据达标，不能排除历史入侵。请结合采集覆盖、变更记录和终端日志复核可疑活动。<span lang="en">Remediation and intrusion indicators are assessed separately. PATCHED verifies the update only. Review coverage, change records and endpoint logs for evidence of earlier compromise.</span></p>
<p>PATCHED_STALE_WORKER 表示磁盘文件达到修复基线，但发现工作进程加载了旧版本。请核对进程号、模块路径和加载记录。<span lang="en">PATCHED_STALE_WORKER means the files on disk meet the baseline and a worker loaded an older version. Verify the process ID, module path and load records.</span></p>
<p>W3SVC 是 IIS 万维网发布服务，W3C 是日志格式。已安装 IIS Web 服务时，无论是否启用 W3C、有没有生成日志，都要核对并安装缺失的适用安全更新。缺少日志会影响入侵排查，不能证明漏洞不涉及。<span lang="en">W3SVC is the IIS web service. W3C is a logging format. Check and install missing security updates for an installed IIS web server even when W3C is disabled or no logs exist. Missing logs limit incident analysis and do not establish that a vulnerability is inapplicable.</span></p>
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
    $r.HttpSysScope='UNKNOWN'
    $r._TraceIndex=New-TraceIndex
    $since=[datetimeoffset]::Parse($r.SinceUtc).UtcDateTime
    $until=[datetimeoffset]::Parse($r.StartUtc).UtcDateTime
    $logDirs=@{}; $webDirs=@{}; $otherDirs=@{}
    $loads=@{}; $traces=@{}; $processHits=@{}
    $outputRoot=if ($OutputDirectory) { Resolve-LocalPath $OutputDirectory -AllowMissing } else { Resolve-LocalPath $PSScriptRoot }

    Write-Host "[1/4] Checking the host, .NET Framework and IIS / 正在核对本机环境、.NET Framework 和 IIS"
    Invoke-Collection Host { Get-HostEvidence }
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

    Write-Host "[2/4] Checking workers, applicable updates and $Days day(s) of audit history / 正在检查工作进程、适用补丁和近 $Days 天的审计事件"
    $sysmon='Microsoft-Windows-Sysmon/Operational'
    Invoke-Collection File { Load-LocalIocs }
    Invoke-Collection IIS { Get-ExposureEvidence }
    Invoke-Collection Sysmon1 { Get-AuditChannel Sysmon1 $sysmon @(1) }
    Invoke-Collection Sysmon7 { Get-AuditChannel Sysmon7 $sysmon @(7) }
    Invoke-Collection Worker { Get-LiveProcesses }
    Invoke-Collection Update { Get-UpdateEvidence }
    Invoke-Collection Sysmon7 { Find-Correlations }
    Invoke-Collection Account { Get-AuditChannel Account Security @(4720,4728,4732,4756,4698,4702,1102) }
    Invoke-Collection Security4688 { Get-AuditChannel Security4688 Security @(4688) }
    Invoke-Collection Defender { $r.DefenderService=Get-DefenderServiceState }
    Invoke-Collection Defender { Get-AuditChannel Defender 'Microsoft-Windows-Windows Defender/Operational' @(1116,1117,1118,1119,5007) }
    Invoke-Collection ASPNET1309 { Get-AuditChannel ASPNET1309 Application @(1309) }
    Invoke-Collection CrashScope { Get-AuditChannel IISFault Application @(1000,1001) }
    Invoke-Collection CrashScope { Get-AuditChannel WAS System @(5002,5009,5011) }
    Invoke-Collection NetworkScope { Get-AuditChannel Sysmon3 $sysmon @(3) }
    Invoke-Collection NetworkScope { Get-AuditChannel Sysmon22 $sysmon @(22) }
    Invoke-Collection NetworkScope { Get-AuditChannel Security5156 Security @(5156) }
    Invoke-Collection Tasks { Get-OtherEvidence }
    Write-Host "[3/4] Checking request logs, site folders and recent file changes / 正在检查请求日志、网站目录和近期文件变更"
    $huntState=New-HuntIndex
    Invoke-Collection IISLog { Get-LogEvidence }
    Invoke-Collection Hunt { Get-HuntLogEvidence }
    $r.Counts.Request+=[int]$r.Hunt.NewAttempts+[int]$r.Hunt.Shared.Standalone
    if ($r.HttpSysScope -eq 'APPLICABLE' -and !$r.Hunt.HttpSysCoverage) {
        Add-Gap HttpSysScope '缺少可核对的 HTTP/2 范围请求和响应字段。请补充同一时段的代理或网关日志。'
    }
    Invoke-Collection File { Get-FileScan }
    if ($r.FileCoverage.MissingQueryField -gt 0) { Add-Gap QueryScope 'W3C 未记录查询字段，部分请求特征无法核实' }
    if ($r.FileCoverage.ExcludedBySize -gt 0) { Add-Gap HashScope '部分近期程序超过 8 MiB，未核对其哈希' }
    $r.FinishedUtc=[datetime]::UtcNow.ToString('o')
    if ($r._TraceIndex.Limited) { Add-Gap TraceScope '单类证据超过 2048 条，计数保留，部分时序无法关联' }
    $r.Decision=Get-Decision $r
    if ($CompareReport) { $r.Comparison=Read-NemesComparison $r $CompareReport }
    $r.Remove('_TraceIndex')
    Write-Host "[4/4] 补丁清单与可选下载 / Package plan and optional downloads"
    if ($LocalPackagePath) {
        $r.Downloads=Get-NemesLocalPackages $r $LocalPackagePath $PSScriptRoot
    } else {
        $r.Downloads=Get-NemesDownloads $r $WsusUrl $PSScriptRoot -OssCsv $OssCsv -QueryOnly:$WsusQueryOnly -AllowCab:$AllowWsusCab -AllowRegistration:$AllowWsusRegistration -SkipCertificateCheck:$SkipWsusCertificateCheck -AllowHttpContent:$AllowWsusHttpContent
    }
    Add-NemesPackageCommands $r.Downloads
    $items=@(Get-NemesInstallationItems $r)
    $r.Remediation=@(Get-NemesRemediation -Data $r -Items $items)
    $r.InstallationPlan=Get-NemesInstallationPlan -Data $r -Items $items
    $r.Summary=New-Summary $r
    $folder=Write-ReportFiles $r $outputRoot
    $zh=$r.Summary
    $en=$r.SummaryEn
    $fix=Get-ReportVerdict $r.Decision RemediationVerdict
    $audit=Get-ReportVerdict $r.Decision IntrusionVerdict
    Write-VerdictLine $fix "漏洞修复 / Remediation  $($fix.Zh) / $($fix.En)"
    Write-VerdictLine $audit "入侵线索 / Intrusion indicators  $($audit.Zh) / $($audit.En)"
    Write-Host "主机 / Host  $($r.Host)"
    Write-VerdictLine $r.Decision.Framework.RemediationVerdict "CVE-2026-142748 · .NET Framework  补丁状态 / Patch status  $($en.PatchState)  $($zh.补丁状态说明) / $($en.PatchDescription)"
    Write-Host "  整机重启 / Server reboot  $($en.Restart)  $($zh.重启验证说明) / $($en.RestartDescription)"
    Write-VerdictLine $r.Decision.Framework.IntrusionVerdict (Format-CveIndicators $r.Decision.Framework)
    Write-VerdictLine $r.Decision.IIS.RemediationVerdict "CVE-2026-105519 · Windows IIS  补丁状态 / Patch status  $($en.IISPatchState)  $($zh.IIS补丁状态说明) / $($en.IISPatchDescription)"
    Write-Host "  整机重启 / Server reboot  $($en.IISRestart)  $($zh.IIS重启验证说明) / $($en.IISRestartDescription)"
    Write-VerdictLine $r.Decision.IIS.IntrusionVerdict (Format-CveIndicators $r.Decision.IIS)
    Write-VerdictLine $r.Decision.HttpSys.RemediationVerdict "CVE-2026-145705 · Windows HTTP.sys  补丁状态 / Patch status  $($en.HttpSysPatchState)  $($zh.'HTTP.sys补丁状态说明') / $($en.HttpSysPatchDescription)"
    Write-Host "  整机重启 / Server reboot  $($en.HttpSysRestart)  $($zh.'HTTP.sys重启验证说明') / $($en.HttpSysRestartDescription)"
    Write-VerdictLine $r.Decision.HttpSys.IntrusionVerdict (Format-CveIndicators $r.Decision.HttpSys)
    foreach ($side in $CveChecks.Values) {
        $total,$blocked,$review,$before,$after,$unknown=foreach ($field in $HuntSideFields.Values) { Get-HuntMeasure $r.Hunt.$side $field }
        Write-Host "$($CveIds[$side]) · 可疑 / Suspicious $total · 已拦截 / Blocked $blocked · 需复核 / Review $review · 安装前 / Before $before · 安装后 / After $after · 时序未知 / Unknown $unknown"
        $check=$r.Decision.$side
        if ($check.ResponseZh) { Write-Host "$($check.ResponseZh) / $($check.ResponseEn)" }
    }
    Get-HuntSummaryLines $r | ForEach-Object { Write-Host "$($_.Zh) / $($_.En)" }
    if ($zh.主机关联) {
        Write-Host "主机行为时间线 / Host activity timeline"
        Write-Host $zh.主机关联
        if ($zh.主机关联 -ne $en.HostLinks) { Write-Host $en.HostLinks }
        Write-Host '时间相近不能单独归因。 / Timing alone cannot establish attribution.'
    }
    Write-Host "需复核线索 / Findings  $($en.FindingCount)    采集缺口 / Coverage gaps  $($en.GapTypes)"
    if ($r.InstallationPlan.QuickSteps.Count) {
        Write-Host '简明操作步骤 / Quick steps'
        foreach ($step in $r.InstallationPlan.QuickSteps) {
            Write-Host "$($step.Order)、$($step.TextZh) / $($step.TextEn)"
        }
    }
    $plan=Get-PackageLines $en
    foreach ($label in $plan.Keys) { Write-Host "$label  $($plan[$label])" }
    Write-Host "$($r.HostProfile.ReasonZh)  $($r.HostProfile.ReasonEn)"
    foreach ($item in $r.Remediation) { Write-Host "$($item.KB)  $($item.Components)  $($item.StatusZh) / $($item.StatusEn)" }
    if ($r.InstallationPlan.Steps.Count) {
        Write-Host ($NemesInstallationText.TITLE -join ' / ')
        Write-Host $zh.安装顺序与重启
        Write-Host $en.InstallationOrder
        Write-Host ($NemesInstallationText.NOTE -join ' / ')
    }
    foreach ($item in $r.PatchTimeline) { Write-Host "$($item.ReasonZh)  $($item.ReasonEn)" }
    foreach ($item in $r.Comparison.Rows) {
        if ($item.Changed) { Write-Host "$($item.MetricZh) / $($item.MetricEn)   $($item.Before) -> $($item.After)" }
    }
    Get-DownloadLines $r | ForEach-Object { Write-Host $_ }
    Write-Host "处置建议  $($zh.建议)"
    Write-Host "Next steps  $($en.Advice)"
    Write-Host "IIS Web 服务 / IIS web service  $($zh.Web服务安装) / $($en.WebServiceInstalled)    W3SVC  $($zh.W3SVC说明) / $($en.ServiceDescription)"
    Write-Host "磁盘组件 / On-disk component  $($zh.组件状态说明) / $($en.ComponentDescription)"
    Write-Host "加载版本 / Loaded version  $($zh.运行时状态说明) / $($en.RuntimeDescription)"
    Write-Host "入侵线索 / Indicators of compromise  $($zh.入侵线索状态说明) / $($en.IncidentDescription)"
    Write-Host "采集覆盖 / Coverage  $($zh.采集覆盖状态说明) / $($en.CoverageDescription)"
    $iisText=if ($zh.IIS -eq $en.IISVersion) { $zh.IIS } else { "$($zh.IIS) / $($en.IISVersion)" }
    $w3cText=if ($zh.W3C日志配置 -eq $en.W3CLogging) { $zh.W3C日志配置 } else { "$($zh.W3C日志配置) / $($en.W3CLogging)" }
    Write-Host "IIS  $iisText    W3C  $w3cText"
    Write-Host "Defender 服务 / Defender service  $(Format-DefenderStatus $r DefenderService)"
    Write-Host "Defender 配置 / Defender settings  $(Format-DefenderStatus $r DefenderLive)"
    Write-Host 'Defender 历史日志单独检查。 / Defender event history is checked separately.'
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
