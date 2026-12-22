# NemesIIS Local · Windows 桌面版 / Desktop edition

[下载独立版 / Download](https://github.com/crazyvv/x2shell-check/releases?q=nemes-local) · [操作与判读 / Operator guide](../../release/nemes-local/START-HERE.txt)

2.9.5 的首屏先显示漏洞修复，再显示入侵线索，随后列出 CVE-2026-142748（.NET Framework）、CVE-2026-105519（Windows IIS）、CVE-2026-145705（HTTP.sys）各自的修复状态和利用迹象。先看本机适用及缺失的 KB，再核对重启、线索和采集覆盖。详见[补丁对照与处置 / Update comparison and actions](../../release/nemes-local/START-HERE.txt)。

Version 2.9.5 shows remediation first, followed by the intrusion check and remediation and exploitation indicators for each CVE. Check applicable and missing KBs for this host, then review reboot status, incident indicators and coverage.

下方为 2.1.x 版 GPUI 操作示意，使用虚构的 WEB-LAB-01 数据。新版分别检查三项漏洞，提供“下载配置”和“下载补丁”两个独立按钮，报告按钮及 Win32 兼容窗口布局也有变化。

The screenshots illustrate the earlier 2.1.x GPUI workflow with synthetic WEB-LAB-01 data. The current version checks three CVEs and provides separate **Download settings** and **Download patches** buttons. The report button has changed. The native Win32 window has a different layout.

2.8.8 独立版移除了对 Windows ICU 的静态导入。仍需在实际 Server 2016 主机上验证启动和下载。

The 2.8.8 standalone build removes static Windows ICU imports. Startup and downloads still require verification on an actual Server 2016 host.

### 2.9.5 多来源日志与 HTTP.sys / Multi-source logs and HTTP.sys

两项修复都缺失时，“修复方案”只列一个可同时覆盖两项的 Windows 累积更新。表中列出各系统可合并的基线，前置包、独立 .NET 包和热补丁适用性另行核对。安装登记、系统版本和重启要求均核实后，不再推荐旧包。旧包单独安装不能证明已修复 IIS。

When both fixes are missing, Remediation lists one cumulative Windows update for the pair. Verify prerequisites, separate .NET packages and hotpatch eligibility independently. A verified successor covers the earlier fix. The earlier package alone does not establish IIS coverage.

| 系统 / System | Build | 较早修复 / Earlier fix | 合并推荐 / One cumulative update | 已核实后继包 / Verified successor |
| --- | --- | --- | --- | --- |
| Server 2016 / Windows 10 1607 | 14393 | KB5134786 · 内置 .NET | [KB5143581](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=4f10afd9-b74f-4bf2-a41c-bba78b7188f6) | — |
| Server 2019 / Windows 10 1809 | 17763 | KB5134640 · HTTP.sys | [KB5143582](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=2d034742-616e-4b29-a796-d9df05571ffc) | — |
| Windows 10 21H2 / 22H2 | 19044 / 19045 | KB5134642 · HTTP.sys | [KB5143583](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=de28e479-3857-4d92-9d23-b18b19bc5636) | — |
| Server 2022 | 20348 | KB5133464 · HTTP.sys | [KB5143584](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=ea3a07d7-bf65-446d-a279-853c8a95f403) | — |
| Server 2025 | 26100 | KB5134635 · HTTP.sys | [KB5143580](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=816c90aa-8479-4090-a723-118af930a5aa) | — |
| Windows 11 24H2 / 25H2 / 26H2 | 26100 / 26200 / 26300 | KB5135566 · HTTP.sys | [KB5143579](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=9259271a-14af-4150-9684-a51836592851) | [KB5143899](https://support.microsoft.com/help/5143899) |
| Windows 11 26H1 | 28000 | KB5135564 · HTTP.sys | [KB5143578](https://support.microsoft.com/help/5143578) | [KB5143901](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=8832a53e-2f6a-4f7b-9694-c8d33ad14e5f) |

Build 14393 未列入 HTTP.sys（CVE-2026-145705）受影响产品。该行合并的是 IIS（CVE-2026-105519）和内置 .NET（CVE-2026-142748）。若 .NET 4.8 也缺修复，仍需 KB5137295。其他行合并 IIS 和 HTTP.sys。无 IIS 时仍须独立核对 HTTP.sys。Windows 10 还需确认 LTSC 或 ESU 等适用条件。

On Build 14393, KB5143581 combines IIS and in-box .NET fixes. Check KB5137295 separately for .NET 4.8. HTTP.sys is outside the affected products for that build. All other rows combine IIS and HTTP.sys. Check HTTP.sys even without IIS. Verify Windows 10 servicing eligibility, including LTSC or ESU where applicable.

`Decision.CombinedUpdate` 记录本次合并推荐的 KB、覆盖的旧 KB 和两个 CVE。缺项以 `Decision.Plan.MissingKBs` 为准。仅在 HTTP.sys 确认缺少目标更新时，汇总和 CSV 才填写 `HTTP.sys推荐KB` / `EN_HttpSysTargetKB`。完整目标保留在 `Decision.HttpSys.TargetKB`。

`Decision.CombinedUpdate` identifies the single recommended update, earlier KB and both CVEs. Use `Decision.Plan.MissingKBs` for installation. Summary and CSV show a target only for a confirmed missing HTTP.sys fix. The servicing target remains available in `Decision.HttpSys.TargetKB`.

在 **日志分析** 中选择仅属于本机的 WAF 或代理日志，再扫描。命令行可用 `--hunt-logs` 或 PowerShell 的 `-HuntLogs`。文件使用 UTF-8，可读取 W3C、CSV、JSON、JSONL 和单流 GZ。查看 `Hunt.Timeline`、`Hunt.Sources` 和每项的 `ResponseZh`。来源及站点代号仅在当前报告内有效。拦截、孤立的 206、ViewState 异常和自定义情报命中均不能单独证明利用成功。

Use **Log analysis** to select authorized exports scoped to the host. Rescan before exporting. Supply local logs through `--hunt-logs` or `-HuntLogs` in PowerShell. Review `Hunt.Timeline`, `Hunt.Sources` and `ResponseEn`. Aliases apply to one run only. A blocked request, partial response, ViewState anomaly or indicator match alone cannot establish compromise.

[MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705) · [Front Door WAF](https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-drs)

### 2.9.5 本机复验 / Verify remediation

Windows 更新事件 20 或 Setup 日志中的组件维护事件 3 表示当次安装失败。请以管理员身份复扫，在“修复方案”和“补丁生效时间线”按 KB 核对。对常规更新，若同一 KB 随后安装成功（事件 19），当前仍登记为已安装，安装完成后已整机重启且系统或组件版本达标，无需因历史失败重装。

Windows Update event 20 or Servicing event 3 in the Setup log records a failed attempt. Rescan as administrator. Check the KB in Remediation and the Patch timeline. For a regular update, look for later success (event 19) for the same KB. No reinstall is needed if that KB remains installed, Windows rebooted after installation and the OS or component meets the version baseline.

看到“已安装，生效待确认”时，请留意事件 43 只表示安装开始。缺少本轮事件 19 时，请按同一 KB 核对 CBS 的精确安装时间（仅限已安装的包），或 Setup 中确认安装成功的组件维护事件 2。完成时间须与 QFE 登记日期在本地同一天，早于本次启动。如有失败或重试，完成时间还须晚于最近的失败和重试开始时间。还须确认采集完整、记录顺序无冲突且无待重启标志。仅有同日日期无法确认先后顺序。

Event 43 only records the start of an attempt. If event 19 is missing, check the exact installation time of a package marked installed in CBS or Servicing event 2 confirming installation in Setup. The evidence must match the same KB and local QFE date. Completion must precede boot and follow any failure or retry start. Records must be complete and consistent, with no pending reboot flags. A date alone cannot prove same-day order.

若最新尝试失败、更新已卸载或回退，或记录相互矛盾，请按时间和错误码核对更新历史及 CBS.log。确认待重启时，在维护窗口整机重启并复扫。排除失败原因、补齐必要前置包后，仅在确认仍缺少适用修复且无生效的替代更新时，才重新安装经核验的适用包。请勿仅为消除黄色提示重复安装或重启。

If the latest attempt failed, the update was removed or rolled back, or records conflict, check the time and error code in update history and CBS.log. If a restart is required, reboot Windows in a maintenance window and rescan. Resolve the cause and install missing prerequisites. Reinstall a verified, applicable package only if the fix is still missing and no active successor covers it. Do not reinstall or reboot solely to clear a yellow status.

如果已安装的累积更新仍显示“待核实”，请用本版重新扫描，查看“补丁生效时间线”。当更新成功事件早于本次启动日、间隔超过 5 分钟，且安装登记日期与该 KB 的成功记录相符时，程序会按较早启动事件 12 自身的时间核对记录顺序，再用 WMI 的最近启动时间判断更新是否生效。已核实覆盖的补丁无需重复安装。入侵线索仍须单独核对。

If an installed cumulative update still shows “Needs review”, rescan with this version and check the update timeline. When the registered KB succeeded before the current boot day, more than five minutes before boot, and the registration date agrees with that history, the checker compares an earlier event 12 with its own timestamp. It uses the last boot time from WMI to verify activation. A verified cumulative update covers the earlier fix. Review intrusion indicators separately.

W3C 是日志格式。程序从 IIS 配置读取开关、继承和集中日志设置。已安装 IIS Web 服务时，即使没有产生任何 W3C 文件、仅输出到 ETW 或关闭日志，也要核查并安装缺失的适用安全更新。已核实覆盖的更新无需重复安装。日志缺失会影响入侵排查。

W3C is a logging format. The checker reads site settings, inherited defaults and central logging configuration. An installed IIS web server still needs applicable missing security updates when no W3C files exist, only ETW is used or logging is disabled. Verified updates need no repeat installation. Missing logs can limit incident analysis.

如果只检出 IIS 组件，且确认没有 Web 角色、W3SVC 和工作进程，IIS 项显示“不涉及”。系统版本低于基线且未检出相关安全更新时，另提示“建议升级补丁”。这条建议不计入必装清单，不影响综合等级。停止服务或关闭 W3C 日志不能据此判定为不涉及。

When IIS components are present without the web role, W3SVC or workers, the IIS result reads “Not affected”. If the OS is below baseline and the update is missing, the recommendation to update does not change the required KBs or the overall rating. Stopping a service or disabling W3C logging does not qualify.

程序以当前权限打开，等待操作。点击“开始扫描”或在就绪窗口按 Enter 运行深度扫描。需要提权时，Windows 会请求确认。取消授权或管理员进程启动失败时，原窗口保留。管理员进程启动成功后，原窗口自动退出，管理员窗口按所选回溯天数继续扫描。

The app opens with your current permissions. Select Start scan or press Enter in the ready window to run a deep scan. Windows prompts for elevation when needed. If you cancel or the elevated process fails to start, the original window stays open. Once the elevated process starts, the original window closes automatically and the administrator window runs the scan for the selected period.

**点击“开始扫描”时提示“跳过重解析点” / Reparse point warning at scan start**

从目录联接启动独立版时，2.9.5 会优先核实当前进程实际运行的本机 `IIS-check.exe` 路径，再通过该路径请求 Windows 提权（UAC）。若无法安全核实，请将发行包重新解压到本机固定盘上、未同步且不经过目录联接或符号链接的普通目录，从那里重试。此处理仅用于提权启动。扫描、配置文件、补丁目录和报告路径仍执行原有安全检查。

When launched through a directory junction, the standalone app first tries to verify the actual local image path of the running `IIS-check.exe` and uses the verified path to request UAC elevation. If verification fails, extract the release again into a regular, unsynced folder on a fixed local drive with no junctions or symbolic links in the path, then retry. This change applies only to elevation. Existing path checks for scanning, configuration files, packages and reports remain in place.

提权时只传递回溯天数。管理员进程会重新读取 `IIS-check.exe` 同目录的 OSS 配置。如需手动选择外部 CSV 或设置 WSUS，请在管理员窗口中操作。

Only the lookback period carries over. The elevated process repeats the OSS configuration lookup beside `IIS-check.exe`. Select any external CSV or configure WSUS in the administrator window.

图形版、命令行和 PowerShell 脚本均执行深度扫描，核对系统、IIS、.NET 和适用更新，并排查应用映射、进程、日志、持久化和近期文件。请用管理员权限运行命令行或脚本。

The GUI, CLI and PowerShell script all run a deep scan. They check Windows, IIS, .NET and applicable updates and inspect application mappings, processes, logs, persistence and recent files. Run the CLI or script as administrator.

先看第一行“漏洞修复”。完成适用更新及必要重启后重新扫描。
绿色“漏洞修复完成”表示所有适用修复均已核实。已验证的热补丁可按要求免重启。
全部不适用时显示“无适用漏洞”。红色“漏洞修复未完成”时，请核对缺失更新、待重启或仍在使用的旧组件。
黄色“漏洞修复待确认”时，请补充安装、版本或启动证据。

第二行“入侵线索”单独判定，检查结果只覆盖本次可用的证据和时间范围。

- 绿色“入侵线索检查完成”　范围内未发现线索，请保留复验报告。
- 黄色“入侵线索待确认”　补齐日志或核实拦截记录、可疑请求与主机证据。
- 红色“检测到入侵线索，需要联系安全人员”　即使补丁已生效也请立即保全证据。

Read remediation first. After applicable updates and required reboots, rescan.
Green indicates verified fixes or no applicable vulnerabilities. Red means remediation
is incomplete. Yellow means more evidence is needed.
Read the intrusion check independently. Green means no indicators in scope.
Yellow means review is needed. Red means preserve evidence and contact security,
even on a fully patched host.

自动汇总请分别读取 Decision.RemediationVerdict 和 Decision.IntrusionVerdict。
每项的 State 取 PASS（绿）、REVIEW（黄）或 FAIL（红）。中英文文案为 Zh 和 En。
旧版 Risk、RiskEn 和 ExitCode 保留供兼容，退出码不能单独作为修复结论。

For automation use both verdict objects and read State, Zh and En.
Legacy risk fields and process exit codes remain available for older consumers.

已确认没有 IIS Web 服务、.NET 已达标或不适用且无待复核线索时，仅有历史审计缺口仍可判为**通过**（退出码 `0`）。报告会单列缺口。

If the IIS web service is absent, .NET is verified or inapplicable and there are no findings to review, historical audit gaps alone still allow **Pass** (exit code `0`). The report lists those gaps separately.

- **环境检测 / Environment**　核对系统识别依据、两个注册表视图、各站点与应用池依赖。Check build evidence, both registry views and site-to-pool dependencies.
- **入侵排查 / Investigation**　分别查看主机风险与漏洞归因。Verify the affected host and the suspected entry point separately.
- **修复方案 / Remediation**　每个 KB 只列一次。核对实际版本、目标版本、替代更新和重启时间。Check the deduplicated KBs, version floors, supersedence and reboot timeline.
- **下载配置 / Downloads**　可使用 OSS 清单或 WSUS，也可校验本地 CAB、MSU、EXE 或目录。仅已验证且本机缺失的离线包可以导入。Use an OSS mapping or WSUS, or verify a local CAB, MSU, EXE or folder. Only verified packages needed by this machine can be imported.
- **日志分析 / Log analysis**　添加本机日志文件或目录，复扫后按来源和时间线复核。Add local logs or folders, rescan and review sources and the timeline.
- **复验报告 / Verification**　选择同名主机较早的 `result.json`，最大 16 MiB。请核实主机是否重名、基线和时间范围是否一致。历史内容不会改变当前结论。Select an earlier report from the same host name, up to 16 MiB. Check for reused names and different baselines or time windows. History cannot change the verdict.

**下载全部缺项会带上前置包吗？ / Does Download missing include prerequisites?**

**会。** 扫描后在 **修复方案** 点击 **下载全部缺项**，或在选包窗口点击 **下载缺项**。OSS 和 WSUS 都会先获取本机确认缺少的必要前置包，跳过已满足的条件，复用重新核验通过的本地文件。OSS 清单中每个需下载的 KB 都要有独立一行。**下载所选** 只取勾选的文件，为其他主机备包时请自行勾选前置包。手动选包不会改变本机安装顺序。

**Yes.** After scanning, choose **Download missing** in **Remediation** or in the package picker. Both OSS and WSUS retrieve confirmed missing prerequisites first, skip satisfied requirements and reuse local files after verification. List each required download on its own OSS CSV row. **Download selected** stages only the checked files. Select prerequisites yourself when staging for another computer. Manual selection leaves the local installation order unchanged.

必要前置包待重启、状态未核实、下载失败或校验失败时，依赖它的包会被阻止（`BLOCKED`）。即使中间包已有缓存，也要先解决更早的缺项。Server 2016 的 KB5134638 仅标为“推荐”时，下载失败不阻止后续包。若当前服务堆栈低于必需版本，程序会将它列为必要前置包。

A required prerequisite awaiting reboot, unverified or unavailable after download checks blocks dependent packages (`BLOCKED`), even when an intermediate package is cached. On Server 2016, a failed KB5134638 download does not block later packages when marked **Recommended**. The plan requires it when the installed servicing stack is below the required minimum.

**本机安装顺序 / Installation order for this device**

先看 **修复方案 → 简明操作步骤**。按编号安装，看到“重启并复扫”时，按复扫后的新清单继续。已确认缺少的前置包会排在依赖它的补丁之前。若只有前置条件不明，可先手动尝试已核验的目标包。若因缺少前置更新无法安装，按提示补装相应 KB 后重试。自动下载仍会跳过前置条件未核实的包。

Start with **Remediation → Quick steps**. Follow the numbered list and use the refreshed plan after each reboot and rescan. Confirmed missing prerequisites come first. When only a prerequisite is uncertain, try the verified target package manually. If installation fails because that prerequisite is missing, install the indicated KB and retry. Automatic download continues to skip packages with unresolved prerequisites.

GPUI 和 Win32 的 **修复方案**、控制台和 HTML 均保留详细步骤。Rust 和 PowerShell 离线扫描也能生成计划。JSON 的 `InstallationPlan.QuickSteps` 保存简明步骤，`InstallationPlan.Steps` 保存详细步骤。CSV 末尾两列 `安装顺序与重启` 和 `EN_InstallationOrder` 保留详细步骤。程序不会自动安装或重启。

Open **Remediation** in either GPUI or Win32 to see each step and its reboot requirements. Rust and PowerShell can plan offline. Review the order in the console, HTML, JSON under `InstallationPlan.QuickSteps` and `InstallationPlan.Steps`, or the final two CSV columns `安装顺序与重启` and `EN_InstallationOrder`. The tool never installs updates or reboots automatically.

**桌面版按 KB 下载 / Download by KB in the desktop app**

扫描后打开 **修复方案**。每个相关前置 KB 单独列在目标补丁之前，标明**必需**或**建议**。Win32 窗口每页最多显示 3 行，超过 3 行可翻页查看。已满足的前置条件无需重复安装。先核对每一行的状态，再按**本机安装顺序**操作。程序不会自动安装或重启。

After scanning, open **Remediation**. Each relevant prerequisite has its own row before the target updates, labeled **Required** or **Recommended**. Win32 shows up to three rows per page. Use the page controls to see additional rows. Skip satisfied prerequisites and follow **Installation order for this device**. The tool never installs updates or reboots automatically.

**例 / Example**　Server 2019 缺少 KB5005112、KB5062557 和 KB5143582 时，点击 **KB5062557** 行的 **下载补丁** 会先取必要的 KB5005112，再取 KB5062557。此操作不会下载依赖它的 KB5143582。只需 KB5005112 时，点击它自己的下载按钮。

On Server 2019 with all three packages missing, the **KB5062557** row retrieves its required KB5005112 first, then KB5062557. This action excludes the dependent KB5143582. To retrieve only KB5005112, use its own row.

| 安装状态 / State | 按钮和操作 | Button and action |
| --- | --- | --- |
| `MISSING` 缺少 / Missing | 该行可单独下载此 KB 和它所需的前置包。已下载时，点击 **已下载** 打开 `Packages`，点击 **复制安装命令** 复核并复制该 KB 的命令。 | Download this KB and its required prerequisites from its row. For a verified local file, **Downloaded** opens `Packages`. **Copy install command** rechecks the file and copies this KB’s command. |
| `REGISTERED` 已满足或已登记 / Satisfied or registered | 较新的 Windows 或 SSU 版本也可满足前置条件，无需补装原 KB。已安装的目标包另查重启及生效状态。 | A newer Windows build or SSU can satisfy a prerequisite. Skip the older KB. Check reboot and activation separately for installed or superseded targets. |
| `REVIEW` 待核实 / Review | 先核实版本及安装证据。此行不提供快捷下载。 | Verify version and installation evidence first. No download shortcut is offered. |
| `PENDING` 待重启 / Restart pending | 先整机重启并复扫，再按新计划继续。 | Reboot Windows and rescan before following the refreshed plan. |

**报告字段 / Report fields**　Rust 和 PowerShell 的 HTML 报告也逐行列出前置包。在 `result.json` 的 `Remediation` 数组中，按 `KB` 识别补丁。前置行的 `Prerequisite=true`，其中 `Recommended=true` 表示建议项。原有的 `Components`、`StatusZh`、`StatusEn`、`EvidenceKB` 和 `Includes` 字段保留。`State` 表示本机安装状态。文件已下载或暂时因更早的前置项受阻时，未安装项仍可显示为 `MISSING`。汇总修复目标和数量时仍使用 `Decision.Plan`，前置包不计入目标数。

Rust and PowerShell also list prerequisites individually in HTML. In the JSON `Remediation` array, identify each row by `KB`. Prerequisite rows have `Prerequisite=true`, with `Recommended=true` for optional recommendations. Existing component, status text, evidence and coverage fields remain available. `State` describes installation status. A package can remain `MISSING` when its file is cached or a required earlier step blocks the download. Continue to use `Decision.Plan` for the target list and counts, which exclude prerequisites.

桌面版启动时不自动扫描。重新打开后点击 **开始扫描**，程序在制定本机补丁计划时只读检查 `Packages`。只有匹配本机系统和内置目录、通过校验的完整包才会被识别，避免重复下载。前置包和目标包都会重新核验。**已安装** 优先于 **已下载**。

The desktop app waits for **Start scan** on each launch. When preparing the local patch plan, it checks `Packages` in read-only mode. To avoid duplicate downloads, it recognizes verified full packages matching this system and the built-in catalog. This recheck covers both prerequisites and target packages. **Installed** takes priority over **Downloaded**.

**复制安装命令** 生成单行 PowerShell 命令，行首没有 `#`。CAB 使用 DISM，MSU 使用 WUSA，均含 `/NoRestart`。EXE 命令仅包含调用符和核验后的路径，手动运行时会打开安装向导。程序只复制，不执行。请先核实适用性并安装必要的前置包。全局 **复制命令** 仍提供每行以 `#` 开头的多行指引。

**Copy install command** copies one PowerShell line without a leading `#`. It uses DISM for CAB or WUSA for MSU with `/NoRestart`. The EXE command contains only the call operator and verified path. Running it manually starts the installation wizard. The app never runs the command. Check applicability and install prerequisites first. The global **Copy commands** action still prefixes each line with `#`.

主窗口可切换中文、英文和双语。报告始终双语。下列命令行选项只用于脚本及完整版 CLI，各行是独立的示例。
The main window supports Chinese, English and bilingual views. Reports stay bilingual. These independent examples apply to the script and the full CLI.

```powershell
.\check-nemesiis.ps1
.\check-nemesiis.ps1 -CompareReport 'C:\Audit\previous\result.json'
.\check-nemesiis.ps1 -LocalPackagePath 'C:\Audit\incoming'
.\x2shell-check.exe nemes-local
.\x2shell-check.exe nemes-local --compare-report 'C:\Audit\previous\result.json'
.\x2shell-check.exe nemes-local --local-package-path 'C:\Audit\incoming'
```

以下截图来自早期双语版本，操作位置以当前七个标签为准。
The screenshots below show an earlier bilingual layout. Use the seven tabs in this release.

## 开始扫描 / Start scan

解压 `nemes-local-v2.9.5-windows-x86_64.zip` 后，双击独立版 `IIS-check.exe`。完整版的命令行程序仍为 `x2shell-check.exe`。

Extract `nemes-local-v2.9.5-windows-x86_64.zip` and double-click `IIS-check.exe` for the standalone GUI. The full CLI remains `x2shell-check.exe`.

窗口以当前权限打开，等待操作。选择 7、14、30 或 90 天，点击 **开始扫描 / Start scan**。就绪时也可以直接按 Enter。关闭待命窗口不会创建报告或给出通过结论。

Choose a lookback of 7, 14, 30 or 90 days. Click **Start scan** or press Enter in the ready window. Closing before a scan creates no report or pass result.

![开始前选择回溯天数 / Select the lookback before scanning](start.png)

## 下载配置 / Download settings

GPUI 和 Win32 窗口空闲时，**下载补丁** 始终可用。无需先扫描。即使本机未检出漏洞或上次已显示 `READY`，也可以为其他服务器下载补丁。

In GPUI and Win32, **Download patches** is available whenever the window is idle. You can prepare packages for another server before scanning, after a clean scan or after a previous download returned `READY`.

### EXE 补丁 / EXE updates

当前[内置目录](../../src/nemes_local/wsus-catalog.json)支持的 EXE 为 [KB5138063](https://support.microsoft.com/en-us/servicing/dotnetframework/windows-11/3-5/december-8-2026-5138063)，对应 **Windows 11 26H1 x64（Build 28000）已安装的 .NET Framework 3.5**。未安装 3.5 时，“下载缺项”会跳过此包。.NET 4.8.1 和 IIS 的更新单独核对。

The EXE supported by the current catalog is **KB5138063 for an existing .NET Framework 3.5 installation on Windows 11 26H1 x64 (build 28000)**. **Download missing** skips this file when 3.5 is absent. Check .NET Framework 4.8.1 and IIS updates separately.

可通过 OSS、WSUS 或离线导入取得同一安装包。将 `.exe` 链接写入 CSV 后，其他机器也能加载整张表。下载或导入仍须匹配内置目录的 KB、目标系统、格式和文件摘要，并通过微软签名校验。若需其他 EXE，须先核实对应微软更新和文件信息并更新内置目录。[查看文件信息和复核方法](REVIEW.md#kb5138063)。

Use OSS, WSUS or local import for the same installer. Other hosts can load a shared CSV containing `.exe` links. Downloads and imports require a matching catalog entry, target, format, digest and Microsoft signature. Additional EXEs need verified Microsoft update and file details in the built-in catalog. [See verification details](REVIEW.md#kb5138063).

### OSS

首次打开下载配置时，第一项 **OSS** 默认选中，第二项为 **WSUS**。同一份 CSV 可供所有系统使用。选择“下载缺项”后，程序按本机缺失的 KB 及其前置包匹配地址，只请求需要的文件。其他系统的行和目录外的 KB 可以保留。单独配置地址不会触发下载。

**OSS** is the first and default source, followed by **WSUS**. Share one CSV across all systems. **Download missing** looks up URLs for this host’s missing KBs and prerequisites. Rows for other systems and unknown KBs can remain in the file. Loading the CSV does not start a transfer.

**启动时自动加载 / Load at startup**

独立图形版启动时只从 `IIS-check.exe` 同目录的 `oss-packages.csv` 自动加载 OSS 映射。即使目录中只有一份自定义 CSV，程序也不会自动将它用于 OSS。程序在本机读取并应用有效配置，启动时不联网、不下载。

On startup the standalone GUI loads OSS mappings only from `oss-packages.csv` beside `IIS-check.exe`. It ignores other filenames for OSS, even if a custom CSV is the only file of its kind in the folder. Startup applies valid settings locally without network requests or downloads.

文件缺失、校验失败或需要使用自定义文件名时，在 **下载配置 → OSS** 中手动选择 CSV。自动和手动加载使用相同的路径、内容和摘要检查。使用 OSS 时，Rust 命令行仍需指定 `--oss-csv`，PowerShell 脚本仍需指定 `-OssCsv`。

If the file is missing, fails validation or has a custom name, choose a CSV manually in **Download settings → OSS**. Automatic and manual loading use the same path, content and digest checks. For OSS, pass the CSV path explicitly with `--oss-csv` in the Rust CLI or `-OssCsv` in PowerShell.

1. 用 ZIP 中的 [`oss-packages.example.csv`](../../release/nemes-local/oss-packages.example.csv) 制作配置表，或另建本地 CSV。为每个 KB 和所需前置包填写完整 URL。在本机固定盘上的 `IIS-check.exe` 旁另存为 `oss-packages.csv`。下列示例使用虚构地址。

   Edit [`oss-packages.example.csv`](../../release/nemes-local/oss-packages.example.csv) from the ZIP or create a local CSV. Provide a full URL for each KB and prerequisite. Save as `oss-packages.csv` beside `IIS-check.exe` on a local fixed drive. Replace the fictional addresses below.

   默认表头为 `KB,Arch,URL,URL2`。A 列为 KB，B 列为架构，C 列为完整下载地址，D 列留空或填写同一完整 CAB、MSU 或 EXE 文件的另一地址。每个前置包单独一行。以下地址和文件名仅作格式示例。表中可保留其他架构，当前版本只下载 x64 包。

   The default header is `KB,Arch,URL,URL2`. Enter the KB in A, the architecture in B and the full download URL in C. Leave D blank or supply a different URL for the same complete CAB, MSU or EXE. List each prerequisite separately. The sample URLs and filenames are fictional. This release downloads only x64 packages, even if the CSV lists other architectures.

   ```csv
   KB,Arch,URL,URL2
   kb5134638,x64,https://patches.corp.example/x64/KB5134638.msu,
   KB5134638,x86,https://patches.corp.example/x86/KB5134638.msu,
   KB5137299,x64,https://patches.corp.example/updates/KB5137299.cab,https://mirror.corp.example/KB5137299.cab
   KB5138063,x64,https://patches.corp.example/updates/DotNet35Setup.exe,https://mirror.corp.example/DotNet35Setup.exe
   ```

   `Arch` 可写作 `Architecture`，可放在任意位置。去掉这一列后，其余表头须符合旧格式，例如 `KB,URL`、`KB,URL,URL2` 或 `KB,URL,URL2,Build,Product`。可省略整列 `URL2`，`URL` 也可写作 `URL1`。未指定架构的旧表和架构值留空的行均可用。表头、KB 和架构值不区分大小写。

   The optional `Arch` column (alias `Architecture`) can appear anywhere if removing it leaves a valid legacy header such as `KB,URL`, `KB,URL,URL2` or `KB,URL,URL2,Build,Product`. You can omit `URL2` and use `URL1` for `URL`. A blank or absent architecture is valid. Headers, KBs and architecture names are case-insensitive.

   架构别名 / Architecture aliases

   - `x64` = `AMD64` = `x86_64`
   - `x86` = `i386` = `i686`
   - `arm64` = `aarch64`

   同一 KB、Build、Product 和归一化架构的组合只能出现一次。例如，同一系统和 KB 下的 `x64` 和 `AMD64` 会被判为重复。CSV 只指定下载位置，不能向内置目录添加 KB 或改变适用性。

   Each combination of KB, Build, Product and normalized architecture must be unique. For example, `x64` and `AMD64` count as duplicates for the same KB and system. CSV rows supply locations only. They cannot add KBs to the catalog or change applicability.

   主地址无法解析、超时、访问被拒绝、文件不存在或传输中断且恢复失败时，客户端尝试一次备用来源。成功后不再访问其他来源。取消任务、证书或来源策略错误、本地文件错误、摘要或微软签名校验失败时停止，不换源。报告列出尝试顺序与脱敏后的主机，不显示签名查询串。

   If the primary host cannot be resolved or reached, returns an HTTP error, or the transfer cannot recover, the client tries the backup once. A successful download ends the search. Cancellation, TLS or source policy errors, local file errors, and digest or Microsoft signature failures stop the transfer without switching. Reports show the attempted hosts and their order without signed query strings.

   按系统区分文件时，用 `KB,Arch,URL,URL2,Build,Product`。E 列 Build 和 F 列 Product 同时填写或同时留空。对同一 KB，依次查找 **系统精确匹配且架构为 x64 → 系统精确匹配且架构为空 → 通用 x64 → 通用且架构为空**。按首个匹配行选取地址。其余行不作为失败时的备用来源。详见[格式要求和六列示例](../../README.md#oss)。

   Use `KB,Arch,URL,URL2,Build,Product` for system-specific packages. Fill in Build (E) and Product (F) together or leave both blank. For each KB, the client uses the first match in the sequence **exact build and product with x64 → exact with blank architecture → generic x64 → generic with blank architecture**. Other rows are never used as mirrors. See the [format rules and six-column example](../../README.md#oss).

2. 手动加载时，在 **下载配置 → OSS** 中点击 **选择 CSV**，或粘贴本机固定盘中的 CSV 路径再点 **载入**。核对预览中的主机和映射，再点击 **应用**。每行可以使用不同的主机、协议和端口。程序会复核文件摘要。修改后需重新加载并应用。手动选择仅在本次运行有效。

   To load a file manually, open **Download settings → OSS** and click **Choose CSV** or paste a path on a local fixed drive and click **Load**. Check the hosts and mappings in the preview before selecting **Apply**. Each row can use its own host, protocol and port. The app checks the file digest. Reload and reapply the CSV after edits. The selection lasts for this session.

3. **开始扫描 → 下载补丁 → 下载缺项** 会复核本机适用的 KB，跳过已覆盖项，按需处理前置包。也可在扫描前用 **下载所选** 备包。在选包窗口点击 **核对清单** 离线核对映射。文件能否读取及是否完整仍需下载时核验。

   Choose **Start scan → Download patches → Download missing** to recheck applicable KBs, skip covered updates and include required prerequisites. Use **Download selected** for manual staging even before a scan. Use **Review CSV** in the picker to check matches offline. The download verifies file access and integrity.

请限制配置文件的读写权限。使用签名链接时建议选 HTTPS，并为大文件预留有效期。HTTP 会暴露签名参数。OSS 不跳过 HTTPS 证书检查，不跟随重定向，不登记本机或切换到 WSUS。文件仍须匹配内置目录的大小和摘要，并通过微软签名检查。

Restrict read and write access to the CSV. Prefer HTTPS and allow enough time for large transfers before signed URLs expire. HTTP exposes signed parameters. OSS validates HTTPS certificates, follows no redirects and never registers with or falls back to WSUS. Files must match the embedded sizes and digests and pass Microsoft signature checks.

PowerShell 可在脚本目录运行以下命令获取本机缺项。不要混用 WSUS 参数。

For PowerShell, run the following from the script folder to get missing updates. Use OSS separately from WSUS.

```powershell
.\check-nemesiis.ps1 -OssCsv 'D:\Updates\packages.csv'
```

### WSUS 地址 / WSUS endpoint

点击 **下载配置 → WSUS**。尚未设置地址时，**下载补丁** 也会打开此窗口。GPUI 和 Win32 使用相同的设置。**新地址默认 HTTP 8530，传输为明文。** 服务器已启用 TLS 时建议选择 HTTPS。

Select **Download settings → WSUS**. **Download patches** also opens this dialog when no address is set. GPUI and Win32 share the same settings. **New addresses default to HTTP 8530, which sends traffic in cleartext.** Prefer HTTPS when TLS is available.

**只读 WSUS 机房列表 / Read-only WSUS location list**

在 **下载配置 → WSUS** 中，下拉框首项始终为 **手动输入 / Manual**。选择该项可填写内网 IPv4 或完整 DNS 域名，即使列表缺失或无效也可使用。选择机房（IDC）会自动填入对应 IP，保留当前协议和端口。选择机房不联网、不登记主机、不改 Windows 更新策略。点击 **应用** 仅在本次运行中使用当前设置。

In **Download settings → WSUS**, the first option is always **Manual**. Select it to enter a private IPv4 address or a fully qualified DNS name, even when the list is missing or invalid. Selecting a data center (IDC) fills in its IP and keeps the current protocol and port. Selection makes no network request, registers no computer and leaves Windows Update policy unchanged. **Apply** uses the settings for this session only.

GPUI 和 Win32 只从 `IIS-check.exe` 同目录的 `wsus-list.csv` 读取机房列表。程序不会创建或修改列表。此文件可选，采用 UTF-8 编码，可带 BOM。首行为 `idc,ip`。IDC 名称须唯一，比较时忽略 ASCII 字母大小写。IP 列仅填 RFC 1918 私网 IPv4，不带协议、端口或路径。PowerShell 仍用 `-WsusUrl` 指定完整地址。

Both GPUI and Win32 read the location list only from `wsus-list.csv` beside `IIS-check.exe`. The app never creates or modifies the list. This optional file uses UTF-8 with an optional BOM and the header `idc,ip`. IDC names must be unique, ignoring ASCII letter case. Use only RFC 1918 private IPv4 addresses in the IP column. Omit the protocol, port and path. PowerShell still takes a full URL through `-WsusUrl`.

```csv
idc,ip
华东一号,10.10.1.20
华南二号,172.20.2.30
```

| 字段 / Field | 设置示例 | Example |
| --- | --- | --- |
| 协议 / Protocol | 选择 HTTP 或 HTTPS。切换时保留已有 IP 或域名。 | Select HTTP or HTTPS. Switching keeps the existing IP or hostname. |
| IP 或域名 / IP or hostname | 选择 IDC 自动填入 IP，或手动填写完整域名（如 `wsus.corp.example`）或私网 IPv4。不要附带协议、端口、路径或凭据。 | Select an IDC to fill in its IP or manually enter an FQDN such as `wsus.corp.example` or a private IPv4 address. Omit the scheme, port, path and credentials. |
| 端口 / Port | 切换到 HTTP 自动填 8530，切换到 HTTPS 自动填 8531。可手动指定 1 至 65535 的端口，例如 8443。 | Switching to HTTP fills 8530 and switching to HTTPS fills 8531. You can then enter a port from 1 to 65535, such as 8443. |

**应用** 后，本次运行内重新打开窗口会恢复协议、主机、端口和上次的登记选择。**取消** 保留原设置，**清空** 清除本次运行的设置。编辑地址会清除旧测试结果和两项传输例外。改动已应用地址的协议、主机或端口还会取消登记授权。填写或切换协议不会联网。WSUS 仅支持 RFC 1918 私网 IPv4。

After **Apply**, reopening the dialog during this session restores the protocol, host, port and registration choice. **Cancel** keeps the previous settings and **Clear** clears the session settings. Edits clear the previous test and both transport exceptions. Changing the protocol, host or port of an applied address also revokes registration permission. Typing and switching protocols stay offline. WSUS requires RFC 1918 private IPv4 addresses.

WSUS 模式下，PowerShell 和完整版 Rust 命令行使用[完整 URL](../../README.md#内网下载--wsus-downloads)。使用 HTTPS 8531 时须显式填写 `https://wsus.corp.example:8531`。PowerShell 可搭配 `-WsusUrl` 和 `-WsusQueryOnly`，只查询本机缺项与必要前置包，不下载补丁。独立图形版无需参数。

For WSUS, PowerShell and the full Rust CLI require a [full URL](../../README.md#内网下载--wsus-downloads). For HTTPS 8531 enter `https://wsus.corp.example:8531` explicitly. In PowerShell, combine `-WsusUrl` with `-WsusQueryOnly` to look up local missing updates and required prerequisites without downloading them. No arguments are required to open the desktop app.

### 本机登记信息 / Local registration details

**打开 WSUS 标签页时，程序自动读取本机信息。** 读取在后台离线进行，不连接 WSUS、不登记。可以继续填写地址或单独测试连接。**测试连接** 不发送登记信息或补录值。

**Opening the WSUS tab starts a local check in the background.** The check runs offline without contacting WSUS or registering the host. You can keep editing the address or start a separate connection test. **Test connection** sends no registration details or manual entries.

保持 **允许 WSUS 按需登记本机** 勾选，待读取完成后点击 **查看 / 补录**。**自动** 项为只读，程序始终优先使用自动读取的值。**补录** 项只填写当前运行程序的计算机上已核实的真实信息。即使为其他服务器选包，也不能用目标系统的参数填补缺项。

With **Allow WSUS registration if required** checked, wait for the local check to finish and select **View / Fill in**. **Auto** fields are read-only and their values take precedence. Enter only verified details of the computer running the app in **Manual** fields. Never substitute values from a different package target.

| 诊断字段 / Diagnostic field | 本机信息及格式 | Local value and format |
| --- | --- | --- |
| `DnsName` | 本机名或完整 DNS 名称 | Hostname or FQDN |
| `OSVersion` | Windows 主版本.次版本.内部版本号 | Windows major.minor.build |
| `OSServicePack` | 服务包主版本.次版本，确认无服务包时填 `0.0` | Service pack major.minor, or `0.0` if none |
| `SuiteMask` | 十进制系统套件标志 | Decimal suite mask |
| `OldProductType` | `1` 工作站、`2` 域控制器、`3` 服务器 | `1` workstation, `2` domain controller, `3` server |
| `NewProductType` | `OperatingSystemSKU` 十进制值 | Decimal `OperatingSystemSKU` |
| `ProcessorArchitecture` | 本机架构 `AMD64`、`ARM64` 或 `x86` | Native architecture `AMD64`, `ARM64` or `x86` |
| `BiosReleaseDate` | BIOS 发布日期，年-月-日 | BIOS release date in YYYY-MM-DD format |
| `ClientVersion` | `System32\wuaueng.dll` 四段文件版本 | Four-part file version of `System32\wuaueng.dll` |

从 **查看 / 补录** 进入时，补齐缺项后点 **保存**，再在地址窗口点 **应用**。全部自动获取时点 **关闭** 即可。若程序已发现缺项，勾选登记并点 **应用** 会直接打开补录窗口，保存后完成应用。取消补录可返回地址窗口。无法核实缺项时，请取消勾选登记后再应用。

If you opened **View / Fill in**, enter the missing details, press **Save**, then select **Apply** in the address dialog. If all fields were detected, select **Close**. If registration is checked and gaps are known, **Apply** opens the form directly. Saving then completes the application of the settings. **Cancel** returns without saving edits. If you cannot verify the details, uncheck registration before applying.

后台读取超过 15 秒时，窗口会允许手动补录。读取期间也可先应用地址。实际登记时程序会再次核对本机信息，后续自动获取的值优先于补录值。若仍缺必要字段，请按 `REGISTRATION_INFO` 提示返回此处核对。

If the background read times out after 15 seconds, the form allows manual entry. You may also apply the address while the read is pending. Registration checks local information again, with newly detected values taking precedence. If a required field is still missing, follow `REGISTRATION_INFO` back to this form.

补录值仅保存在本次运行的内存中，用于同一 WSUS 的按需登记。修改已应用的协议、主机或端口后，旧补录值不转给新地址。清空设置、取消勾选登记并应用或退出程序会清除补录值。取消整个地址窗口则保留原先已应用的设置。补录值不写入配置文件或报告，不影响扫描结果或补丁适用性。PowerShell 和完整版 Rust 命令行不支持补录，登记仍需显式授权。

Manual values stay in memory for registration with the same WSUS during this session. They never carry over to a changed protocol, host or port. Clearing the settings, applying with registration unchecked or exiting the app discards them. Canceling the entire address dialog preserves the previously applied settings. Manual values stay out of configuration files and reports and have no effect on scan results or patch applicability. PowerShell and the full Rust CLI have no manual entry and still require explicit registration permission.

### 测试连接 / Test connection

1. 优先填写 WSUS 证书使用者备用名称（SAN）覆盖的内网完整域名。使用 IP 时，证书需要匹配的 IP SAN。若名称正确仍有 TLS 错误，请核对内网 CA 信任链、证书有效期和客户端与服务器的时间。

   Prefer the internal fully qualified domain name covered by the WSUS certificate's Subject Alternative Name (SAN). An IP requires a matching IP SAN. If the name matches but TLS fails, check the internal CA trust chain, certificate validity and both clocks.
2. 点击 **测试连接**。先测试输入的私网 IP 或为该域名固定的一个私网 IP 和所选端口，TCP 超时 8 秒。连通后仅向同一地址调用 `GetConfig`。测试不发送本机名称和客户端 ID，不请求授权、不登记本机、不下载文件。配置可读时仍需单独核实下载权限及包可用性。

   Select **Test connection**. The app checks TCP on the entered private IP or one pinned private IP for the hostname, using the selected port and an eight-second timeout. It then calls only `GetConfig` on the same endpoint. It sends no client name or ID and does not request authorization, register the host or download files. A readable configuration leaves download permissions and package availability untested.
3. 测试失败时，查看可用的服务端摘要，再按[阶段和错误码](../../README.md#wsus-查询排障--wsus-troubleshooting)区分 WinHTTP、HTTP 和 SOAP 问题。若连接超时、没有收到服务端响应，请以本地诊断为准。

   If the test fails, review any server excerpt and use the [stage and code](../../README.md#wsus-查询排障--wsus-troubleshooting) to distinguish WinHTTP, HTTP and SOAP errors. If the connection times out before a response arrives, use the local diagnostics.

| 测试提示 / Result | 如何处理 | What to check |
| --- | --- | --- |
| HTTPS 8530 · 12175 | 该端口通常为 HTTP。请核对是否启用 TLS。跳过证书校验不能启用 TLS。 | Port 8530 often serves HTTP. Check for a TLS binding. Skipping certificate checks cannot enable TLS. |
| HTTPS 8531 · 12002 | 区分 TCP 不通、连接或 TLS 超时和响应超时。若请求已发送，请核对 `WsusPool`、`ClientWebService` 和 IIS 日志。SOAP 响应超时为 60 秒。 | Distinguish TCP failure, a connection or TLS timeout and a response timeout. If the request was sent, check `WsusPool`, `ClientWebService` and IIS logs. The SOAP response timeout is 60 seconds. |

### 选择连接方式 / Connection options

选择 HTTPS 时，默认只接受同主机、同端口的 HTTPS 文件。下列两项默认关闭，应用后仅对本次运行的当前地址有效。编辑地址会清除两项。

When HTTPS is selected, the app accepts HTTPS files on the same host and port by default. Both options below are off by default. Once applied, they last for this address and session. Editing the address clears both.

**跳过证书校验** 会影响测试、实时查询和下载。请优先修复证书。跳过校验时无法可靠确认服务器身份，冒充 WSUS 的第三方可能在查询或下载时获取主机名、客户端 ID 和登记信息。系统仍可能拒绝已吊销的证书。

**Skip certificate checks** affects testing, queries and downloads. Fix the certificate first. Without reliable server authentication, a party impersonating WSUS could capture the hostname, client ID and any registration data during a query or download. Windows may still reject revoked certificates.

**允许同机 HTTP 8530 下载** 适用于 HTTPS 查询成功、WSUS 返回同主机 HTTP 8530 文件地址而出现 `HTTP_CONTENT_DISABLED` 的情况。开启后只额外允许该来源，元数据仍走 HTTPS。若显示 `SOURCE_REJECTED`，请核对文件的协议、主机、端口和路径。

**Allow HTTP content on port 8530** covers the common case where an HTTPS query succeeds but the same host serves files over HTTP on port 8530, causing `HTTP_CONTENT_DISABLED`. This option permits that additional source only. Metadata still uses HTTPS. For `SOURCE_REJECTED`, check the file's protocol, host, port and path.

选择 HTTP 时，两项 HTTPS 选项均不可用，只允许同主机同端口的 HTTP 文件。HTTP 流量可能被读取或篡改。通过 HTTP 请求元数据时，实时查询和下载还会暴露主机名和客户端 ID。

Selecting HTTP disables both HTTPS options. Only HTTP files on the same host and port are allowed. HTTP traffic can be read or modified in transit. Using HTTP for metadata exposes the hostname and client ID during live queries and downloads.

### WSUS 按需登记 / WSUS registration on request

1. 新地址默认勾选 **允许 WSUS 按需登记本机**，清空后重新打开也一样。首次填写协议、主机和端口时保留当前选择。如不允许登记，请在 **应用** 前取消勾选。首次填写其他字段不会重新勾选。

   **Allow WSUS registration if required** starts checked for new addresses, including after clearing and reopening the dialog. Initial protocol, host and port entry preserves your choice. To prevent registration, clear the box before **Apply**. Completing the other fields keeps it unchecked.
2. 只有勾选并应用后，**实时查询 WSUS** 或下载才会在服务器要求时调用 `RegisterComputer`。**测试连接** 不登记。服务器要求以 `GetConfig.IsRegistrationRequired=true` 或结构化的 `SOAP_RegistrationRequired` 故障为准。PowerShell 和完整版 Rust 仍需指定地址并分别添加 `-AllowWsusRegistration` 或 `--allow-wsus-registration`。获准后，`-WsusQueryOnly` 也可能触发登记。

   **Query WSUS** and downloads call `RegisterComputer` only when the applied option is checked and the server requires it through `GetConfig.IsRegistrationRequired=true` or a structured `SOAP_RegistrationRequired` fault. **Test connection** never registers the host. PowerShell and the full Rust CLI still require a WSUS URL plus `-AllowWsusRegistration` or `--allow-wsus-registration` respectively. When permitted, even `-WsusQueryOnly` may trigger registration.
3. 登记发送的是运行工具的本机真实信息，包括 DNS 名称、操作系统及版本、架构、硬件厂商和型号、BIOS 信息及 Windows 更新客户端版本等。选择其他系统备包不影响登记内容。该 WSUS 可能留存记录。HTTP 明文可被截取和篡改，建议使用证书校验通过的 HTTPS。

   Registration sends the actual local DNS name, OS and version, architecture, hardware manufacturer and model, BIOS details and Windows Update client version. Changing the target for package selection does not change the registered host. WSUS may retain the record. Prefer certificate-validated HTTPS because HTTP traffic can be intercepted or altered.

**如何理解 `Windows 0.0` 和“尚未上报状态”。** 普通查询或下载的身份验证就可能在 WSUS 留下不完整的计算机记录。允许登记后，身份验证可能使用本机完整 DNS 名称。登记提供主机信息。程序不上报补丁安装状态或自查结果，不更改 Windows 更新源。登记成功后仍可能没有状态报告。能否下载完整补丁包还取决于服务器实际返回的文件。

**What `Windows 0.0` and “Not yet reported” mean.** Authentication for a query or download can leave a partial computer record in WSUS. Once registration is allowed, authentication may use the local fully qualified DNS name. Registration supplies host information. The tool never reports patch installation status or scan results and leaves the Windows Update source unchanged. Status may remain unreported even after successful registration. Package availability depends on the files actually offered.

下载后导出 `result.json`，可在 `Downloads` 中分别核对是否授权（`AllowWsusRegistration`）、是否尝试过登记（`RegistrationAttempted`）和服务器是否确认接受（`Registered`）。

After a download, export `result.json` and check `Downloads` for permission (`AllowWsusRegistration`), an attempted registration (`RegistrationAttempted`) and confirmation from WSUS (`Registered`).

若出现 `REGISTRATION_INFO`，请查看界面提示或 `Downloads.Diagnostic.RegistrationField`。诊断只显示失败字段名。WMI 缺少系统信息时，Rust 和 PowerShell 均可通过 `RtlGetVersion` 和 `GetProductInfo` 核实。`BiosReleaseDate` 请核对 WMI 和本机注册表，`ClientVersion` 请核对 `System32\wuaueng.dll` 的文件版本及读取权限。必要信息仍不全时，程序不编造数值、不发登记请求。

For `REGISTRATION_INFO`, check the message or `Downloads.Diagnostic.RegistrationField`. The diagnostic names the field without revealing its value. If WMI lacks OS details, both Rust and PowerShell can use `RtlGetVersion` and `GetProductInfo`. For `BiosReleaseDate` check WMI and the local registry. For `ClientVersion` check the file version and read access to `System32\wuaueng.dll`. Missing required details prevent registration. The app never fabricates values.

登记成功后仍被要求登记时，请管理员核对客户端记录、权限和负载均衡节点。

If WSUS still requires registration after accepting it, ask the administrator to check the client record, permissions and load balancing.

### 选择下载方式 / Choose packages

选包窗口按本机 Windows 产品类型（服务器或客户端）和 Build 选中匹配的系统，标记为 **本机推荐**。无需先扫描，可以切换系统。若显示 **请选择系统**，请手动选择。程序不会自动勾选 KB。

The picker selects the matching Windows product type (server or client) and build and marks it **Recommended**, even before a scan. Switch systems as needed. If you see **Select a system**, choose one manually. All KBs start unchecked.

选择 OSS 时，点击 **核对清单** 查看目标系统的映射和来源。选择 WSUS 时，**内置离线基线** 列出首选文件格式及参考大小。**实时查询 WSUS** 显示内网服务器提供的更新和文件位置。两者可能不同。建议先查询再下载。

For OSS, choose **Review CSV** to check mappings and sources for the target system. For WSUS, the **Built-in offline baseline** shows the preferred package format and reference size. **Query WSUS** checks the updates and file locations offered by your intranet server. These may differ from the baseline. Check availability before downloading.

- **实时查询 WSUS** 无需先勾选 KB。窗口会单独显示所选系统各基线 KB 的查询结果，可滚动查看。切换系统会清空结果。此操作查询元数据和位置，不下载补丁。实际文件可读性和完整性仍需下载时验证。

  **Query WSUS** checks every baseline KB for the target system without requiring any checkboxes. Scroll through the separate results area. Switching systems clears the results. This action retrieves metadata and locations without downloading packages. A download is required to verify actual file access and integrity.

  看到“已返回地址”时，先核对修订、文件类型与大小。未查到某个 KB 时，请区分“本次同步未见目标更新”和“未返回匹配地址”。即使同步结果中未列出该项，服务器仍可能按已知摘要返回位置。

  For **URL returned**, check the revision, file type and size when shown. An update missing from one synchronization may still have a URL available by known digest. **No matching URL** means no eligible location was returned.

- **下载所选** 可按目标系统和 Build 勾选具体 KB，包括本机已安装或不适用的补丁。请自行勾选所需前置包。程序仅获取所选包，不自动追加前置包或改用替代包。

  **Download selected** retrieves the exact KBs you check for the target system and build, even if already installed or inapplicable here. Select any required prerequisites yourself. The app makes no automatic additions or substitutions.

- **下载缺项** 仅在本机扫描有可下载的缺项时显示。程序复核安装记录，跳过已覆盖的更新，下载仍缺失的补丁和必要前置包。`PLANNED` 表示已列入计划、尚未下载。

  **Download missing** appears when the local scan finds eligible missing updates. The app rechecks installation records, skips covered updates and downloads outstanding updates and required prerequisites. `PLANNED` means a package is still awaiting download.

**Server 2022** 的 [KB5143584](https://support.microsoft.com/help/5143584) 要求 Windows 至少为 `20348.3932` 且已安装的 SSU 至少为 `20348.3920`。系统版本不足时，先安装 [KB5062572](https://support.microsoft.com/help/5062572)（含 SSU KB5062793）或适用的后续累积更新，整机重启后复扫。若系统版本已达标但 SSU 偏低或未知，请核对 CBS 和适用更新，勿降级或重复安装旧包。

**Server 2022** requires Windows `20348.3932` and installed SSU `20348.3920` or later before KB5143584. On older builds install KB5062572 (includes SSU KB5062793) or an applicable later cumulative update first, reboot and rescan. If Windows meets the minimum but the SSU is older or unknown, check CBS records and applicable updates. Avoid downgrading or reinstalling older packages.

**Server 2019 提示 KB5143582 不适用时**，先查看“修复方案”。例如，`17763.107` 需要先核对 KB5005112 或覆盖它的服务堆栈更新（至少 `17763.2111`），再按需安装 KB5062557 或适用的后续累积更新。整机重启后重新扫描，确认系统至少为 `17763.7558`，已安装的服务堆栈至少为 `17763.7557`。再由 Windows 评估 KB5143582 或已核实的替代更新。WSUS 可下载不保证本机适用。遇到“不适用”请勿强装，也不能判定已修复。

**If Server 2019 reports that KB5143582 is inapplicable**, open **Remediation**. For example, on `17763.107`, check for KB5005112 or a superseding servicing stack update (at least `17763.2111`), then install KB5062557 or a later applicable cumulative update if needed. Reboot and rescan. Verify that Windows is at least `17763.7558` and the installed servicing stack is at least `17763.7557`. Have Windows reassess KB5143582 or a verified replacement. A WSUS download cannot establish applicability. If Windows rejects the update, do not force it or mark the fix complete.

在“修复方案”和三项 CVE 的报告中分别核对本机 Windows、SSU 与最低要求。未核实的版本请先查证。安装前置条件满足后，仍须核实适用性，安装后按要求重启再扫描。

In **Remediation** and each CVE report, compare local Windows and SSU versions with the minimums. Resolve unverified versions first. Once prerequisites are met, check applicability, install applicable updates, reboot as required and rescan.

**Server 2016 和 Windows 10 1607 的安装顺序 / Installation order for build 14393**

安装 [KB5134786](https://support.microsoft.com/help/5134786) 或 [KB5143581](https://support.microsoft.com/help/5143581) 前，在“修复方案”核对系统版本和当前生效的服务堆栈（SSU）。为其他机器备包时，在“下载所选”中按目标机的情况手动勾选缺项。

Before installing KB5134786 or KB5143581, check the OS build and active servicing stack (SSU) in **Remediation**. When staging for another machine, use **Download selected** to choose its missing packages manually.

| x64 目标系统 / Target | Windows 最低版本 / Minimum OS | 最低 SSU / Minimum SSU | 推荐 SSU / Recommended SSU |
| --- | --- | --- | --- |
| Windows Server 2016 | `14393.8246` | `10.0.14393.7692` | [KB5134638](https://support.microsoft.com/help/5134638) · `10.0.14393.9773` |
| Windows 10 1607 | `14393.8246` | `10.0.14393.9503` | KB5134638 · `10.0.14393.9773` |

1. 先按需更新 SSU。微软建议使用 KB5134638 或适用的后续版本。系统低于 `14393.8246` 时，先确认 SSU 至少为 `14393.8232`（KB5062799），再安装 [KB5062560](https://support.microsoft.com/help/5062560) 或适用的后续累积更新，整机重启后复查。
   Update the servicing stack as needed. Microsoft recommends KB5134638 or a later applicable SSU. On systems below `14393.8246`, verify at least SSU `14393.8232` (KB5062799) before installing KB5062560 or a later applicable cumulative update, reboot and rescan.
2. 由 Windows 确认目标包适用后再安装。两项都需要时，KB5143581 可覆盖 KB5134786。[.NET Framework 4.8 的 KB5137295](https://support.microsoft.com/help/5137295) 仍须单独核对。仅缺该 .NET 包时，无需追加上表的 Windows 前置包。
   Have Windows confirm applicability before installing the target. When both updates are needed, KB5143581 covers KB5134786. Check KB5137295 for .NET Framework 4.8 separately. If only that .NET package is missing, the Windows prerequisites above do not apply.

**通过 WSUS 下载时，KB5138063 使用 EXE。** 其他更新优先获取内置目录中已核验的完整 x64 CAB。WSUS 只提供匹配的完整 MSU 时，直接下载 MSU。如果首次请求 CAB 返回 HTTP 404/410，程序会尝试同一更新的可用 MSU。续传失败、来源被拒或校验失败均不改取 MSU。下载成功不代表文件适用于本机，也不会触发安装。

**WSUS downloads use an EXE for KB5138063.** For other updates, both clients prefer a verified full x64 CAB from the built-in catalog. If WSUS offers only a matching full MSU, the client downloads that MSU directly. If the initial CAB request returns HTTP 404/410, the client tries an available MSU for the same update. Failed range requests, source rejections and failed verification never trigger a switch to MSU. A successful download neither establishes local applicability nor starts installation.

**WSUS 下载时重新查询。** 下载所选和下载缺项都会重新查询 WSUS。WSUS 可能记录主机名和客户端 ID。服务器的客户端分组、审批和查询上限会影响可见内容。实时发现的直接替代更新仅作提示，不会自动代替所选 KB，也不计入本机修复判定。除测试连接、实时查询和确认下载外，图形版操作均无需联系 WSUS。

**Both WSUS download actions use a fresh query.** WSUS may log the hostname and client ID. Client groups, approvals and query limits affect the results. Newly observed direct successors are advisory only. They do not replace a selected KB or affect local remediation decisions. Only connection tests, live queries and confirmed downloads contact WSUS.

**WSUS 文件来源与校验。** 只采用 WSUS 实际返回且符合连接设置的同机地址。每个文件只向对应的主机请求，禁止自动降级和重定向。CAB 和 EXE 仅接受预先核验的完整 x64 目标包。请按企业流程核实部署条件。差分文件不接受。若完整 MSU 修订发生变化，须通过证书验证的 HTTPS 连接获取元数据，确认 UpdateID、KB 一致且文件信息有效。所有文件均须通过大小、SHA-256 和微软签名校验。

**WSUS sources and verification.** Only same-host file locations returned by WSUS and permitted by the connection settings qualify. Requests stay on the designated host for that file. The client blocks automatic downgrades and redirects. For CABs and EXEs, only preverified full packages for x64 targets qualify. Verify deployment requirements through your enterprise process. Deltas are excluded. A different revision of a full MSU requires metadata over validated HTTPS, a matching UpdateID and KB, and verified file details. All files must pass size, SHA-256 and Microsoft signature checks.

点击 **下载补丁** 旁的 **打开补丁目录** 可查看 EXE 旁的 `Packages`。首次打开时按需在安全路径下创建目录。程序不调用 Windows 更新代理（WUA），不改更新源、不自动重启或导出报告。详见[操作指南](../../release/nemes-local/START-HERE.txt)。

Select **Open packages** beside **Download patches** to view `Packages` next to the EXE. The first click creates the folder if needed after checking the path. The app never invokes Windows Update Agent (WUA), changes the update source, reboots the host or exports reports automatically. See the [operator guide](../../release/nemes-local/START-HERE.txt).

**Server 2019 示例 / Server 2019 example**　`17763.107`，IIS 适用，SSU 低于 `17763.2111`，确认缺少以下三包。

Assume IIS applies, the SSU is below `17763.2111` and all three packages are confirmed missing.

| 步骤 / Step | 手动操作与重启 | Manual action and reboot |
| --- | --- | --- |
| 1 · [KB5005112](https://support.microsoft.com/help/5005112) | 先装服务堆栈更新（SSU），此包本身无需重启。 | Install the servicing stack update (SSU). This package requires no reboot. |
| 2 · [KB5062557](https://support.microsoft.com/help/5062557) | 安装此累积更新或适用的后续版本，**整机重启并复扫**。 | Install this cumulative update or an applicable later one. **Reboot Windows and rescan.** |
| 3 · [KB5143582](https://support.microsoft.com/help/5143582) | 若复扫仍缺少且 Windows 确认适用，再安装目标更新。装完适用目标包后**整机重启并复扫**。 | Install only if still missing and applicable. **Reboot and rescan** after completing the applicable target updates. |

.NET Framework 4.8 的 KB5137289 单独判断，无需为安装 KB5143582 先装它。任何一步若 Windows 提示重启，请先整机重启、复扫，再按新计划继续。

Assess KB5137289 for .NET Framework 4.8 independently. It is not a prerequisite for KB5143582. If Windows requests a restart at any step, reboot and rescan before following the refreshed plan.

**其他重启节点 / Other restart points**

- [KB5134638](https://support.microsoft.com/help/5134638) 可能需要重启，按 Windows 提示操作。KB5062560（Server 2016）、KB5062557（Server 2019）或 KB5062572（Server 2022）作为前置累积更新安装后，先整机重启并复扫，再继续。
  KB5134638 may require a reboot. Follow Windows prompts. After installing a prerequisite cumulative update such as KB5062560 (Server 2016), KB5062557 (2019) or KB5062572 (2022), reboot Windows and rescan before continuing.
- [KB5043080](https://support.microsoft.com/help/5043080) 是检查点更新。在 Windows 允许时，可与后续累积更新合并重启。只要出现重启提示，就先重启复扫。
  KB5043080 is a checkpoint update. If Windows permits, a single reboot can cover it and the following cumulative update. Honor any earlier restart prompt and rescan.

### 手动安装 / Manual install

**图形版、Rust 命令行和 PowerShell 脚本均不会调用安装程序或重启主机。** GPUI 和无 GPU 的 Win32 主窗口都能查看手动安装指引。`READY` 表示下载就绪，安装并按要求重启后请复扫核实。

**The GUI, Rust CLI and PowerShell script never launch installers or reboot the host.** Both GPUI and Win32 provide manual instructions. `READY` describes download readiness. Rescan after installation and any required reboot.

| 按钮 / Button | 用途 | Action |
| --- | --- | --- |
| **手动安装 / Manual install** | 无需下载成功即可查看并滚动阅读双语步骤和 CAB、MSU、EXE 命令模板。 | View scrollable bilingual steps and command templates for CAB, MSU and EXE packages before downloading or after a failure. |
| **复制命令 / Copy commands** | 每包只写一次路径。在新的管理员 PowerShell 会话中逐行核实，去掉行首 `#`。先设置该包的路径变量，再预检，核实适用性后再决定是否安装。报告中的各条命令仍带完整路径。 | Each package path appears once. In a fresh elevated PowerShell session, review and uncomment one line at a time. Assign the package path, run its precheck, then decide whether to install it. Each report command retains the full path. |
| **复制 MSU 地址 / Copy MSU link** | 只复制 MSU 的微软更新目录条目链接，去重后每行一个。复制时不访问公网。 | Copy unique Microsoft Update Catalog links for MSUs only, one per line. Copying makes no internet request. |

**未下载或下载失败。** 请联系安全团队取得完整包，或用获准联网的设备从 Microsoft Update Catalog 获取适用的完整包。请勿使用临时文件或校验失败的文件。先核对系统版本、架构、前置包、SHA-256 和微软签名，再将模板中的路径替换为核验后的实际路径。

**Before a download or after a failure.** Ask the security team for a full package or use an approved internet-connected device to obtain a matching full package from Microsoft Update Catalog. Avoid temporary files and packages that failed verification. Check Windows version, architecture, prerequisites, SHA-256 and Microsoft signature before substituting the verified path in a template.

**手动安装。** 对 `VERIFIED` 或 `CACHED` 的文件，如有 `PrecheckCommand` 请先预检，再核对 `InstallCommand`。先安装必要前置包。在管理员 PowerShell 中用 DISM `/Get-PackageInfo` 预检 CAB。仅预检成功、`Applicable` 为 `Yes`、尚未安装且无挂起状态时才运行 `/Add-Package`。也可双击已核验的完整 MSU。同一更新只选一种方式。[查看命令示例](../../README.md#补丁安装--install-packages)。剪贴板可能包含本机路径。

**Manual installation.** For `VERIFIED` or `CACHED` files, check `PrecheckCommand` where available before using `InstallCommand`. Install prerequisites first. In elevated PowerShell, check the CAB with DISM `/Get-PackageInfo`. Use `/Add-Package` only if that check succeeds, `Applicable` is `Yes`, the package is absent and nothing is pending. You can also double-click a verified full MSU. Use one method per update. [See example commands](../../README.md#补丁安装--install-packages). The clipboard may contain local paths.

**EXE 安装向导。** 对已核验的 KB5138063，核对 `PrecheckCommand` 的 SHA-256 输出与[目录记录](REVIEW.md#kb5138063)一致后，可手动打开 `Packages` 下对应的 `.exe` 或执行 `InstallCommand`。按安装向导的提示处理重启并复扫。EXE 命令没有静默或禁止重启参数。

**EXE installer.** For verified KB5138063, compare the SHA-256 returned by `PrecheckCommand` with the [catalog record](REVIEW.md#kb5138063). Open the matching `.exe` in `Packages` or manually run `InstallCommand`. Follow the wizard’s restart instructions and rescan. The EXE command includes no silent or restart suppression options.

### 定位下载失败 / Locate a download failure

下载失败或部分失败时，窗口会自动滚动到错误位置。先看具体 KB 和状态。`WSUS_ERROR` 查看查询阶段和错误码。`INCOMPLETE` 查看失败项及其前置包，`BLOCKED` 需先解决缺失的前置条件。出现 `HASH_ERROR` 或 `SIGNATURE_ERROR` 时，该包未通过完整性或签名校验，不应使用。

If some or all downloads fail, the window scrolls to the error. Start with the affected KB and status. For `WSUS_ERROR` review the query stage and error code. For `INCOMPLETE` inspect each failed item and prerequisite. For `BLOCKED` resolve the unmet prerequisite first. Avoid packages marked `HASH_ERROR` or `SIGNATURE_ERROR` because integrity or signature checks failed.

**2.8.8 独立版 OSS 域名实测 / Standalone OSS hostname test**

在 Server 2019 x64 的全新可写目录中，将 `oss-packages.csv` 放在 `IIS-check.exe` 旁。为 KB5143582 的 x64 行填写使用域名的主 URL。打开该目录中的 PowerShell，运行以下命令。它会实际下载完整包到 `Packages` 并核验，可能产生较大流量。无需先扫描，不安装、不重启、不生成扫描报告。

On Server 2019 x64, use a fresh writable folder. Place `oss-packages.csv` beside `IIS-check.exe` and set a hostname-based primary URL for KB5143582 x64. Run the following in PowerShell from that folder. It downloads and verifies the full package in `Packages`, which may use substantial bandwidth. It requires no scan and performs no installation, reboot or scan report export.

```powershell
.\IIS-check.exe --test-oss KB5143582 | ConvertFrom-Json
```

仅 `Result=PRIMARY_VERIFIED`（退出码 0）证明主地址完成整包传输并通过校验。缓存命中、仅备用地址成功或部分传输均不算通过。`Recovered12009` 统计兼容路径触发次数，数值为零也可能成功。现场网络仍需实测，下载结果不能判定补丁适用性。

Only `Result=PRIMARY_VERIFIED` (exit 0) confirms a complete verified transfer from the primary URL. A cache hit, backup-only success or partial transfer does not qualify. `Recovered12009` counts uses of the compatibility path and may be zero on success. The local network still needs testing. This result cannot establish patch applicability.

**域名下载在 0 B 报 `WinHttpSetOption(RESOLUTION_HOSTNAME) 12009`。** [微软文档](https://learn.microsoft.com/windows/win32/winhttp/option-flags#winhttp_option_resolution_hostname)列出该选项从 Windows 10 21H1 开始支持。v2.8.7 起，独立版在发送前遇到此错误会自动直连已核验的 IPv4，保留原域名、端口、HTTPS 校验和签名查询参数。OSS 和 WSUS 均适用。无需改 CSV、关闭证书校验或切换更新源。PowerShell 已使用固定 IP 直连。

**WinHTTP error 12009 at 0 B.** For OSS and WSUS hostnames, version 2.8.7 handles the unsupported `RESOLUTION_HOSTNAME` option before sending the request. The native client connects to the validated IPv4 address and preserves the HTTP host, TLS server name, certificate policy and signed URL. PowerShell already connects to the pinned address.

**示例 · `WinHttpReadData 12030`。** KB5137299 的 `31911097 / 106487352 B` 表明已读取部分 CAB。连接可能重置或终止，错误码无法确定断开位置。对照同一时段的 IIS、代理和防火墙日志，查看是否反复在相近字节数或耗时处断开。失败诊断中的 `GetAttempts` 为文件 GET 总次数，`RangeRequests` 为其中的范围请求次数。详见[复核示例](REVIEW.md#wsus-12030)。

**Example · `WinHttpReadData 12030`.** For KB5137299, `31911097 / 106487352 B` shows part of the CAB arrived. The connection may have reset or closed. The code cannot identify where. Compare IIS, proxy and firewall logs for repeated interruptions after similar byte counts or elapsed times. In failure diagnostics, `GetAttempts` counts file GETs and `RangeRequests` counts the range requests among them. [Review the example](REVIEW.md#wsus-12030).

**WSUS 和 OSS 续传。** 128 MiB 及以上的文件从首字节起分段请求，单段最多 8 MiB，整包总时限 2 小时。小文件先请求整包，总时限 20 分钟。GET 等待响应及读取各限 90 秒。超时、重置或已写入部分内容后提前中断时，可在同一 URL 从已保存位置续传。每个 128 MiB 区间最多恢复 4 次，连续无进展只重试一次。正常分段不消耗恢复次数。

**WSUS and OSS recovery.** Files of 128 MiB or more start with range requests of up to 8 MiB and a two-hour total limit. Smaller files start with a full GET and a 20-minute limit. GET response waits and reads each allow 90 seconds. After a timeout, reset or early end following a partial write, recovery can resume at the saved offset on the same URL. Each 128 MiB block allows four recoveries with only one consecutive retry without progress. Normal segments do not consume retries.

HTTP `206` 须匹配请求范围和文件总长。若服务器忽略 `Range` 返回有效整包 `200`，已有部分可从头覆盖一次。取消或网络中断后，再次请求相同来源及补丁时会复核 `.part` 中的完整分段，逐个核对 `.checksums` 中对应的 SHA-256，从首个损坏或不完整的 1 MiB 分段重新下载。

HTTP `206` must match the range and total length. If the server ignores `Range` and sends a valid full `200` response, it can replace the partial file once from byte zero. After cancellation or a network interruption, requesting the same package and source rechecks each full 1 MiB block of the `.part` file against its SHA-256 in `.checksums` and resumes at the first incomplete or damaged block.

**已找到 CAB 仍显示 `FAILED`。** KB5137299 等条目返回文件地址后，接收、存盘和校验仍可能失败。查看 `Downloads.Items[].TransferDiagnostic` 的 `Stage`、`Code`、`NativeCode`（如有）。`Request`、`Response`、`Receive` 查网络、HTTP 状态和 `ReceivedBytes` 与 `ExpectedBytes` 的差异。`Directory`、`Create`、`Write`、`Publish` 查 `Packages` 权限、磁盘空间和占用。`Cache`、`Verify` 查缓存、摘要与微软签名。标准 `chunked` 传输仍需精确核对解码后的大小。

**CAB found, then `FAILED`.** A returned URL for a package such as KB5137299 leaves transfer, storage and verification to complete. Review `Stage`, `Code` and any `NativeCode` in `Downloads.Items[].TransferDiagnostic`. For `Request`, `Response` or `Receive`, check connectivity, HTTP status and any difference between `ReceivedBytes` and `ExpectedBytes`. For `Directory`, `Create`, `Write` or `Publish`, check `Packages` permissions, free space and locks. For `Cache` or `Verify`, check cached files, digests and Microsoft signatures. Standard chunked transfers still require an exact size match after decoding.

若 WSUS 的首次 CAB 请求返回 HTTP 404/410 后改取 MSU，`Downloads.Items[]` 中的 `CabMissing` 会记录原 CAB 缺失。查看 `CabTransferDiagnostic` 和可用的 `CabServerMessage` 了解首次报错，再按 `PackageType` 和 `State` 判断最终下载结果。

If the client tries an MSU after HTTP 404/410 on the initial WSUS CAB request, `CabMissing` in `Downloads.Items[]` records the missing CAB. Check `CabTransferDiagnostic` and any `CabServerMessage` for the initial failure, then `PackageType` and `State` for the final result.

服务器返回错误且有可显示内容时，**服务端原文 / Server response** 保留原语言。摘要可能来自 HTTP 状态行、SOAP Fault 的 `faultstring` 或 `detail.Message`、简短纯文本或 IIS HTML 标题。导出后，可在 `result.json` 查 `Downloads.Diagnostic.ServerMessage`（查询失败）或 `Downloads.Items[].ServerMessage`（文件失败）。服务端响应、编码、长度限制和敏感内容过滤会影响可显示的文字。无摘要时仍可核对客户端错误码或文件状态。

**Server response** appears only for a server error with displayable content, in the original language. It can come from the HTTP status line, SOAP Fault `faultstring` or `detail.Message`, short plain text or an IIS HTML title. After export, check `Downloads.Diagnostic.ServerMessage` for a query failure or `Downloads.Items[].ServerMessage` for a file failure in `result.json`. The response, encoding, length limit and filtering determine how much text can be shown. Without an excerpt, check the client error code or file status.

**仅供内部排障。** 程序不回显整段响应，会省略识别出的凭据、Cookie 等敏感内容。服务端文字不可信，不参与重试或判定。不要按其中的提示执行操作。先向管理员提供阶段和错误码，确需分享摘要时请人工脱敏。

**For internal troubleshooting only.** The app omits full responses and detected sensitive content such as credentials and cookies. Server text is untrusted and cannot trigger retries or affect the verdict. Do not act on instructions in it. Send the administrator the stage and error code first. Redact excerpts manually before sharing.

**同一 KB 可对应不同文件。** 例如 [KB5137299](REVIEW.md#wsus-kb5137299) 的 Catalog x64 MSU 和 WSUS 可分发的 CAB 大小、摘要均不同。2.5.0 的 `NO_LOCATION` 如附带 404，仅表示按摘要推测的路径没有文件，无法据此判断该 KB 是否已同步。2.6.0 不再猜测路径。请管理员核对产品 `Windows 11, version 26H2`、分类 `Security Updates`、客户端组、审批和文件缓存。

**A KB can have different files.** For [KB5137299](REVIEW.md#wsus-kb5137299), the Catalog x64 MSU and WSUS CAB differ in size and digest. In 2.5.0 a 404 accompanying `NO_LOCATION` applied only to a guessed path. It could not determine whether the KB had synchronized. Version 2.6.0 makes no such requests. Ask the administrator to check `Windows 11, version 26H2`, `Security Updates`, client group, approval and cached content.

| 文件状态 / File status | 查看项 | What to check |
| --- | --- | --- |
| `NO_LOCATION` | OSS 核对 CSV 中的 KB、Build、Product 和 Arch。WSUS 核对分组、审批和同步。 | For OSS, check the CSV mapping for this KB, build, product and architecture. For WSUS, check grouping, approvals and synchronization. |
| `ACCESS_DENIED` | 文件返回 401 或 403，核对内容目录权限。 | File access returned 401 or 403. Check content permissions. |
| `MISSING` | 返回的文件地址报 404 或 410，核对缓存和路径。 | The advertised file URL returned 404 or 410. Verify the cache and path. |

如需 KB5137299 的 MSU 且 WSUS 未提供，请在允许联网的设备上核对 [Microsoft Update Catalog 的 26H2 x64 条目](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=556e7fdd-6b2b-432a-a4ae-380165dabd0e)，从[下载列表](https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137299)获取对应的 MSU，验证 SHA-256 和微软签名后按企业流程转入内网。程序不会自动访问这些链接。

If you need the KB5137299 MSU and WSUS does not provide it, use an approved internet-connected device to confirm the [26H2 x64 entry in Microsoft Update Catalog](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=556e7fdd-6b2b-432a-a4ae-380165dabd0e) and obtain its MSU from the [download list](https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137299). Verify SHA-256 and the Microsoft signature before importing it through your enterprise process. The app never opens those links automatically.

## 查看结果 / Read the result

![未安装 IIS、已更新且已重启的通过示例 / Sample pass with IIS absent and reboot verified](overview.png)

在新版中，此类主机的 IIS 判定为“不适用 / NOT_APPLICABLE”。首屏将磁盘版本与实际加载版本、入侵线索与采集覆盖分别展示。示例主机没有安装 IIS Web 服务器或 W3SVC，适用的 .NET 补丁和整机重启均已核实，也没有需复核线索。**通过 / Pass** 表示本机整改条件已满足。历史审计缺口仍保留在“缺口”页，供运维人员继续核实。

The updated IIS verdict for this example is NOT_APPLICABLE. Separate fields show on-disk and loaded versions, incident assessment and coverage. The sample host has no IIS web server or W3SVC. Its applicable .NET updates and reboot are verified, with no findings to review. **Pass** confirms local remediation. Historical gaps remain available for follow-up.

2.9.5 分别识别 .NET Framework 3.5、4.x 和 IIS Web 服务。仅安装 3.5 时选择对应的 3.5 更新，共存时分别核对两个分支。已确认缺少某组件时，该项不要求补丁。安装情况不明时保留待核实。三项均不适用时，适用与缺失数量均为 0。

Version 2.9.5 checks .NET Framework 3.5, 4.x and the IIS web service separately. It selects the matching update for 3.5 alone and checks both branches when they coexist. A confirmed absence removes that requirement. Uncertain installation evidence needs review. Both applicable and missing counts are zero when none of the three CVEs applies.

导出后，在 `result.json` 的 `Decision.Plan` 中，`KBs` 是本机适用组合，`CoveredKBs` 为已确认安装的实际更新。请按 `MissingKBs` 安排补丁并复核 `UnverifiedKBs`。`MissingCount` 为 `null` 表示缺失数量尚未核实。即使缺失为 0，也要确认版本和重启。

In the exported `result.json`, `Decision.Plan.KBs` gives the applicable package set and `CoveredKBs` lists verified installations. Schedule the packages in `MissingKBs` and investigate `UnverifiedKBs`. A null `MissingCount` means the total is unknown. Check versions and reboot even when zero packages are missing.

| 标签 / Tab | 用途 / What to review |
| --- | --- |
| 本机 / Host | 分别核对 IIS 组件、W3SVC 和 W3C 日志。Check components, the web service and logging separately. |
| 修复证据 / Updates | 核对适用更新、启动顺序、系统与 DLL 版本。Check applicable updates, reboot order, OS and DLL versions. |
| 线索 / Findings | 普通清单单列，预览最多 20 条留存线索。Inventory is separate. Preview up to 20 retained findings. |
| 缺口 / Gaps | 查看采集不全的原因及补证方法。Review missing evidence and how to obtain it. |

### 三项漏洞的利用迹象 / Exploitation indicators by CVE

在首屏分别看 `Framework` 与 `IIS` 两项。`PATCHED` 可以与 `REVIEW` 或 `CORRELATED` 同时出现。先保全紧急线索，再核对时间、发布记录、授权和实际执行情况。单独的可疑请求、成功响应、进程故障或 DNS 查询不能证明入侵。

Read the `Framework` and `IIS` entries separately on the overview. `PATCHED` can appear alongside `REVIEW` or `CORRELATED`. Preserve urgent evidence first, then check times, deployments, authorization and actual execution. An isolated suspicious request, success status, worker failure or DNS lookup cannot prove compromise.

- **.NET** 核对请求、相关 Defender 记录、编译与页面程序集加载顺序及独立异常子进程。正常编译不会单独触发紧急结论。

  **.NET** checks requests, relevant Defender events, compilation and page assembly load order, and a distinct suspicious child. Normal compilation alone does not trigger urgent review.
- **IIS** 核对敏感资源访问、Defender 家族记录、工作进程外联，以及 WER、WAS 故障。出现 MachineKey 风险线索时，需另查实际授权和响应内容。工具不会提取或导出密钥。

  **IIS** checks access to sensitive resources, Defender family events, worker network activity, and WER and WAS faults. A MachineKey indicator requires separate checks of actual authorization and response content. The tool does not extract or export keys.

导出后查看 `Decision.Framework` 和 `Decision.IIS` 的 `EvidenceRefs`、`Links` 与 `IncidentAdvice`。同一请求可计入两个专项，主机只计一次。关联计数可能包含同一请求后出现的多项证据。弱特征只统计。缺少 W3C、Sysmon 或 Defender 时会使用其他可用证据并标出缺口。详见[关联条件与限制](REVIEW.md)。

After export, inspect `EvidenceRefs`, `Links` and `IncidentAdvice` under `Decision.Framework`, `Decision.IIS` and `Decision.HttpSys`. A request can appear in both CVE counts but counts once per host. One request may have several correlated observations. Weak markers are counted only. If W3C, Sysmon or Defender is unavailable, the tool uses remaining evidence and shows gaps. See [correlation criteria and limits](REVIEW.md).

## 启动与复查 / Launch and rescan

默认回溯 30 天。扫描期间可最小化窗口。扫描按钮暂时停用，窗口显示当前阶段和耗时。**扫描完成后，结果仅保留在内存中，窗口可直接查看。** 未导出就重新扫描或退出会丢弃本次结果。已下载的补丁包仍保留在磁盘上。

The default lookback is 30 days. During a scan, the window shows the current stage and elapsed time. You can minimize it while scan controls are disabled. **The app displays results from memory.** Rescanning or exiting without exporting discards the current results. Downloaded packages remain on disk.

![四个检查阶段 / Four stages](progress.png)

## 生成报告与重新检查 / Generate a report or rescan

如需保留本次结果，请在结果页点击 **生成并查看报告 / Generate and view report** 或按 **F8**。此时程序才在 EXE 旁新建独立子目录，写入 `result.json`、`summary.csv` 和 `report.html`，然后打开 HTML 报告。导出成功后，可用 **目录 / Folder** 或 **复制路径 / Copy path**。结果未变化时可直接重开报告。如需记录后续下载结果，请再次导出。新报告保存在另一子目录，先前的报告保持不变。

To keep the current results, select **Generate and view report** or press **F8** on the results screen. This creates a new folder beside the EXE, writes `result.json`, `summary.csv` and `report.html`, then opens the HTML report. After export, use **Folder** or **Copy path**. If the results are unchanged, repeating the action reopens the report. Export again after a download to save the updated results in a new folder. The earlier report stays intact.

**报告另存为** 可以在指定的本机固定盘目录下新建一份报告，保留原有文件。遇到“拒绝访问（os error 5）”时，保持结果窗口打开，选择有写权限的目录即可，无需重新扫描。另存后按 **F8** 可打开新副本。取消选择或保存失败均保留本次结果。补丁包仍在程序旁的 `Packages` 中。

**Save report as** creates a separate copy in a folder on a local fixed drive. On access denied (OS error 5), keep the results window open and choose a writable folder. Press **F8** to open the new copy. Canceling or failing to save preserves the current scan. Downloaded updates stay in `Packages` beside the app.

点击 **回溯 / Days** 在 7、14、30、90 天之间循环切换。点击 **重新扫描 / Rescan** 才会应用新天数。向下滚动查看详细记录，也可用 Tab、Shift+Tab、Enter、Page Up、Page Down、Home 和 End。

Cycle through **Days** to select 7, 14, 30 or 90 days. **Rescan** applies the selection. Scroll for details or use Tab, Shift+Tab, Enter, Page Up, Page Down, Home and End.

![采集缺口和核对建议 / Coverage gaps and next steps](gaps.png)

## 运行环境 / Desktop requirements

独立版使用 [Zed GPUI 0.3.0](https://github.com/zed-industries/gpui) 和 Direct3D 11。Rust 在后台线程读取本机数据，窗口与报告读取同一份判定。本机扫描全程离线，无需 PowerShell。启动时先核实本机 DXGI 硬件和 D3D11 功能。只有软件或远程适配器、硬件不可用、无法确认或初始化失败时，使用原生 Win32 控件。点击“回溯”切换四档天数，手动扫描后可查看摘要、按需生成报告或复查。请在有桌面的 Windows x64 系统上运行。

The standalone edition uses GPUI 0.3.0 and Direct3D 11. A Rust worker reads local data. The window and reports share one assessment. Local scans run entirely offline and require no PowerShell. The app checks DXGI hardware and D3D11 capabilities first. Software or remote adapters, missing or unverified hardware support and initialization failures lead to native Win32 controls with the same four lookbacks. Start the check manually, review the summary, generate a report on demand or rescan. Run it in a Windows x64 desktop session.
