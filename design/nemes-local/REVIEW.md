# 本机自查复核 / Local check review

**补丁是否达标、是否有入侵线索、能否归因于特定漏洞是三个问题。** 本机报告提供前两项证据。即使命中紧急规则，也要独立核实执行与入侵途径。

Patch compliance, signs of compromise and attribution are separate questions. Verify execution and the entry point independently, including for critical findings.

## 2.8.10 前置包操作和提权 / Prerequisite actions and elevation

以下是复核步骤。请分别在 GPUI 和 Win32 验证按钮操作，另对照 Rust 和 PowerShell 的 JSON 与 HTML。实际目录联接和同步环境仍需在目标系统上验证。

Run these acceptance checks in GPUI and Win32. Compare JSON and HTML from both Rust and PowerShell. Validate actual junction and synchronization behavior on each target system.

| 用例 / Case | 预期结果 | Expected result |
| --- | --- | --- |
| 前置行 / Prerequisite rows | `Remediation` 中每个前置 KB 单独出现在目标之前。核对 `KB`、`Prerequisite`、`Recommended` 和原有 `Components`、`StatusZh`、`StatusEn`、`EvidenceKB`、`Includes`。 | Check required and recommended rows in the array and HTML. Verify the listed fields and ensure `Decision.Plan` still counts only targets. |
| 本机状态 / Host status | 分别模拟 `MISSING`、`REGISTERED`、`REVIEW` 和 `PENDING`。前置条件已满足、待核实或待重启时不重复下载。 | Check missing, satisfied, unverified and pending-reboot states. A verified download alone must leave the installation state unchanged. |
| 单项下载 / Per-row download | 在 Server 2019 的三包缺失样例中，点击 KB5062557，应按需取 KB5005112 和 KB5062557，不应请求 KB5143582。 | Check both OSS and WSUS. Selecting a prerequisite includes only that KB and any missing prerequisites it requires. |
| 缓存与命令 / Cache and commands | 重开程序、重新扫描。核对有效前置包可打开目录、复制单项命令。文件被修改或移除后，复核失败不得复制新命令。 | Relaunch and rescan. Verify that a validated prerequisite opens its folder and supports per-KB command copying. Reject changed or missing files. |
| Win32 分页 / Pagination | 用四行以上的清单翻页，检查每页最多三行。核对下载、打开目录和复制命令都对应当前页选中的 KB。 | Use at least four rows. Check the three-row page limit and verify that every action uses the selected KB on the current page. |

从未提权窗口点击“开始扫描”。分别用普通本机目录、经目录联接启动但实际映像可核实的路径，以及无法安全核实的路径复核 UAC。只允许通过已核实的本机程序路径请求提权。不能安全启动时确认原窗口保留，提示移到未同步、无联接的本机普通目录。另测扫描范围、CSV、补丁目录和报告另存路径，确认原有重解析点限制不变。

Select **Start scan** without prior elevation. Test a normal local folder, a junction with a verifiable local image and an unverifiable path. Request elevation only with a verified local executable path. If a safe launch is impossible, check that the original window stays open and the guidance recommends an unsynced local folder without junctions. Retest reparse point restrictions for scans, CSV files, packages and report exports.

## 2.8.9 下载依赖和安装顺序 / Dependencies and installation order

以下为验收用例。可用模拟清单和本地测试源比对 Rust 与 PowerShell。无需执行安装或重启，结果只反映计划和备包逻辑。

Use these acceptance cases with synthetic inventories and local sources in both Rust and PowerShell. They exercise planning and staging only. They require no installation or reboot.

| 场景 / Case | 预期结果 | Expected result |
| --- | --- | --- |
| Server 2019 `17763.107`，IIS 适用且缺少 SSU / Missing SSU on applicable IIS host | OSS、WSUS 的“下载全部缺项”都按 KB5005112 → KB5062557 → KB5143582 处理。KB5137289 仅按 .NET 4.8 独立判断。 | **Download missing** on OSS and WSUS follows the same chain. KB5137289 belongs to a separate .NET 4.8 assessment. |
| 已满足或已缓存 / Satisfied or cached | 已安装或已覆盖项跳过。已缓存文件复核通过后复用。 | Skip installed or superseded requirements. Recheck cached files before reuse. |
| 中间包已缓存 / Cached intermediate | 预置有效 KB5062557，令必需的 KB5005112 下载失败。检查 KB5143582 仍被阻止。对待重启和未核实的必要前置项重复测试。 | With a valid KB5062557 cache, fail the required KB5005112 transfer. Verify KB5143582 remains blocked. Repeat for pending reboot and unverified prerequisite evidence. |
| Server 2016 KB5134638 | 仅推荐时下载失败不阻止目标。低于必需 SSU 门槛时应按必要前置处理。 | A failed recommendation does not block the target. Below the required SSU floor, verify that the dependency becomes mandatory. |
| 手动备包 / Manual staging | 仅请求勾选的 KB。切换目标系统后核对本机安装顺序未被替换。 | Download only selected KBs. Switching targets must preserve the original host plan. |

核对 JSON `InstallationPlan.Steps` 中的 `Order`、`KB`、`DependsOn`、`Role`、`State`、`ActionZh`、`ActionEn`、`RebootAfter`、`RebootZh` 和 `RebootEn`。对照 GPUI、Win32 的“修复方案”、控制台及 HTML 中的操作和重启要求。Rust 与 PowerShell 离线扫描也应提供适用步骤。确认 CSV 仅在原有列后追加 `安装顺序与重启` 和 `EN_InstallationOrder`。

Check the JSON step order, KBs, dependencies, roles, states and reboot guidance. Compare the displayed actions and reboot instructions across GPUI, Win32, console and HTML. Check applicable steps after offline scans in both engines. Verify that the two installation-order CSV fields follow all prior columns.

[KB5005112](https://support.microsoft.com/help/5005112) 本身无需重启。[KB5134638](https://support.microsoft.com/help/5134638) 可能需要重启。三个前置累积更新 KB5062560、KB5062557、KB5062572 均要求先整机重启复扫再继续。[KB5043080](https://support.microsoft.com/help/5043080) 检查点在 Windows 允许时可与后续更新合并重启。目标包安装完成后整机重启复扫。任何一步出现重启提示都应先重启复扫。

KB5005112 requires no restart. KB5134638 may require one. Each of the three prerequisite cumulative updates requires a reboot and rescan before proceeding. Where Windows permits, a single reboot can cover the KB5043080 checkpoint and the next update. Reboot and rescan after the target updates, or sooner whenever prompted.

## 2.8.8 前置条件和 OSS 实测 / Prerequisites and OSS field test

Windows Server 2022 下载测试 (50261310921) 使用微软 HTTPS 主机作为 CSV 主地址，模拟 WinHTTP 设置解析主机名时返回 12009。109 次兼容连接完成 KB5143582 x64 MSU 的 910,801,781 字节传输，未命中缓存，SHA-256 和微软签名核验通过。Server 2022 系统版本为 `20348.6019`，两个引擎和 DISM 读取的 SSU 都是 `20348.6004`。独立版工作流 (50261312230) 核对了 ICU 导入和命令行的目标不符、配置缺失分支。实测范围不含 Server 2016、2019、企业内网 OSS 或补丁安装。

Windows Server 2022 download test (50261310921) used a Microsoft HTTPS host as the CSV primary URL and simulated error 12009 when setting the WinHTTP resolution hostname. 109 fallback GETs transferred the 910,801,781-byte KB5143582 x64 MSU without a cache hit. SHA-256 and Microsoft signature verification passed. On build `20348.6019`, both engines and DISM reported SSU `20348.6004`. The standalone workflow (50261312230) checked ICU imports and both the wrong-target and missing-config CLI cases. This does not verify Server 2016 or 2019, private OSS or installation.

- Server 2016 检查独立版 PE 导入表中没有 `icu.dll`、`icuuc.dll` 和 `icuin.dll`。这项静态检查不覆盖真机启动、证书或下载。另见下方 Build 14393 条件。
  On Server 2016 check for the absence of these ICU DLLs in the standalone PE import table. This static check cannot verify startup, TLS or downloads on a real host. See the build 14393 checks below.
- Server 2019 在安装 KB5062557 前先检查 SSU。对照 `17763.2110` 与 `17763.2111`，仅低于门槛时明确要求先装 KB5005112 或适用的替代 SSU。版本未知时先核实。
  Before KB5062557 on Server 2019, compare SSU `17763.2110` with `17763.2111`. Only the lower version requires KB5005112 or an applicable superseding SSU first. Check unknown versions separately.
- Server 2022（ProductType 2、3）仅对适用且确认缺失的 [KB5143584](https://support.microsoft.com/help/5143584) 检查前置条件，最低版本分别为 Windows `20348.3932`、SSU `20348.3920`。Windows UBR 低于 3932 时为 `NEEDS_LCU`，核对 [KB5062572](https://support.microsoft.com/help/5062572)（包含 SSU KB5062793）或后续累积更新。UBR 达标时，CBS 已安装 SSU 3919、3920、未知分别应为 `NEEDS_SSU`、`PREREQS_MET`、`UNKNOWN`。不可用下载文件中的 SSU 替代已安装证据。
  On Server 2022 (product type 2 or 3), check only a confirmed missing applicable KB5143584. The minimums are Windows `20348.3932` and SSU `20348.3920`. UBR below 3932 requires the earlier LCU (KB5062572 including SSU KB5062793, or a later applicable LCU). Once Windows meets the floor, test installed SSU revisions 3919, 3920 and unknown for the three states above. Count only installed CBS evidence.
- 核对 `Decision.IIS` 或 `Decision.Framework` 的 `MinimumUBR`、`MinimumSSU` 与实际 `UBR`、`ServicingStackRevision`。对照修复行、HTML 和 CSV 中的四个前置条件字段。版本缺失应明确标为未核实，勿降级或重复安装。
  Compare the two minimums with the recorded OS and SSU revisions in remediation rows, HTML and the four CSV prerequisite columns. Check that missing evidence remains unverified. Avoid downgrading or reinstalling packages.

**2.8.8 独立版 OSS 域名实测 / Standalone OSS hostname test**

在 Server 2019 x64 的全新可写目录中，将 `oss-packages.csv` 放在 `IIS-check.exe` 旁。为 KB5143582 的 x64 行填写使用域名的主 URL。打开该目录中的 PowerShell，运行以下命令。它会实际下载完整包到 `Packages` 并核验，可能产生较大流量。无需先扫描，不安装、不重启、不生成扫描报告。

On Server 2019 x64, use a fresh writable folder. Place `oss-packages.csv` beside `IIS-check.exe` and set a hostname-based primary URL for KB5143582 x64. Run the following in PowerShell from that folder. It downloads and verifies the full package in `Packages`, which may use substantial bandwidth. It requires no scan and performs no installation, reboot or scan report export.

```powershell
.\IIS-check.exe --test-oss KB5143582 | ConvertFrom-Json
```

仅 `Result=PRIMARY_VERIFIED`（退出码 0）证明主地址完成整包传输并通过校验。缓存命中、仅备用地址成功或部分传输均不算通过。`Recovered12009` 统计兼容路径触发次数，数值为零也可能成功。现场网络仍需实测，下载结果不能判定补丁适用性。

Only `Result=PRIMARY_VERIFIED` (exit 0) confirms a complete verified transfer from the primary URL. A cache hit, backup-only success or partial transfer does not qualify. `Recovered12009` counts uses of the compatibility path and may be zero on success. The local network still needs testing. This result cannot establish patch applicability.

对照 `Build=17763`、`UrlIndex=1`、`NetworkBytes=ExpectedBytes`、`PackageVerified=true`。指定其他系统的 KB 应报 `TARGET_MISMATCH`，主 URL 使用 IP 应报 `PRIMARY_DOMAIN_REQUIRED`。复测请用新目录，保留原缓存和证据。

Check the fields above for the Server 2019 example. A KB for another build should return `TARGET_MISMATCH`. An IP-based primary URL should return `PRIMARY_DOMAIN_REQUIRED`. Repeat in a fresh directory to preserve previous files.

<a id="kb5138063"></a>
## 2.8.7 EXE 补丁核验 / EXE verification

[微软 KB5138063 公告](https://support.microsoft.com/en-us/servicing/dotnetframework/windows-11/3-5/december-8-2026-5138063)要求已安装 .NET Framework 3.5。本工具的 EXE 下载范围为 Windows 11 26H1 x64（Client，Build 28000）的 KB5138063。它对应 CVE-2026-142748。单独检查 4.8.1 分支和 IIS 的补丁。

[Microsoft’s bulletin](https://support.microsoft.com/en-us/servicing/dotnetframework/windows-11/3-5/december-8-2026-5138063) requires .NET Framework 3.5 to be installed. The current EXE package covers KB5138063 for Windows 11 26H1 x64 (Client, build 28000) and addresses CVE-2026-142748. Check the .NET Framework 4.8.1 and IIS updates independently.

| 核对项 / Field | 微软文件和更新记录 / Microsoft package and update records |
| --- | --- |
| [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=ca6ba9be-6004-4ca6-983b-a1909b16de0f) UpdateID | `ca6ba9be-6004-4ca6-983b-a1909b16de0f` |
| WSUS 父更新 / Parent | `e11fc796-4524-458e-abe6-0b21ff026a70` · Revision 100 |
| WSUS 子更新 / Child | `43a05f18-1fc6-4324-9a84-4a967d8527a5` · Revision 100 · `SelfContained` |
| Catalog 文件 / File | `dotnet35setup_898f7f3a4af771eae8ebd8b24fdbaa28d6ebb20b.exe` |
| WSUS 文件 / File | `898F7F3A4AF771EAE8EBD8B24FDBAA28D6EBB20B_DotNet35Setup.exe` |
| 字节数 / Bytes | `105534808` |
| SHA-256 | `5DDD304A7D1CEB5F0D5DF3BA0D954EA1A356A546A50D3C3EC7E120D99014765A` |
| 签名者 / Signer | Microsoft Corporation · Microsoft Code Signing PCA 2024 |

已将微软原始安装包与 2026-12-14 的签名离线目录 `wsusscn2.cab` 比对。两个文件名对应相同大小和 SHA-256，原包 Authenticode 签名验证通过。安装程序本身为 PE32，适用架构以更新的 `Microsoft.NETFX35.amd64` 元数据为准。未运行安装程序，未验证特定内网 WSUS 是否提供该文件。

The original Microsoft installer matched the size and SHA-256 in the signed December 14, 2026 offline catalog. Its Authenticode signature verified. Although the installer is PE32, the target follows the `Microsoft.NETFX35.amd64` metadata. Verification did not run the installer or establish availability on any private WSUS server.

**验收用例 / Acceptance checks**

- OSS 载入混合表时，其他系统的 EXE 行不影响本机 CAB、MSU。主 EXE 链接返回 404 时尝试同包备用链接。拒绝主备格式混用。若将 KB5137299 的链接指向 EXE，应出现 `UNSUPPORTED`，不发起文件下载。
  Load a mixed CSV. EXE rows for other systems should leave local CAB and MSU mappings usable. Expect one mirror attempt after a primary EXE returns 404. Reject different primary and backup formats. An EXE supplied for KB5137299 should yield `UNSUPPORTED` without a download.
- WSUS 按上述子更新及文件摘要查找。返回匹配地址后，检查 `PackageType=EXE`、`ExeOffered=true`，无 `MsuCatalogUrl`。拒绝把同一摘要指向 MSU 的响应。
  Check the child identity and digest used for WSUS. A matching offer should show `PackageType=EXE`, `ExeOffered=true` and no `MsuCatalogUrl`. Reject an MSU location for that EXE digest.
- 离线导入和缓存复查均应校验大小、摘要、微软签名和 PE 文件头。仅验证通过后才可保存为 `Packages\<SHA-256>.exe`。确认预检使用 `Get-FileHash`，手动安装命令仅调用核验后的路径，不带静默或重启选项。测试中只核对文本，不执行命令。
  Verify size, digests, Microsoft signature and PE headers for local import and cache reuse. Publish as `Packages\<SHA-256>.exe` only after verification. Check for `Get-FileHash` and a manual command containing just the verified path and call operator. Check command text without executing it.

## 2.8.6 Server 2019 前置更新 / Server 2019 prerequisites

在 IIS Web 服务已安装、KB5143582 确认缺失且无证据冲突的测试机上，对比 Rust 与 PowerShell 的 `Decision.IIS.InstallReadiness`。从 CBS 读取本机已安装的服务堆栈修订号 `ServicingStackRevision`，排除仅暂存或待安装的包。

Compare `Decision.IIS.InstallReadiness` in Rust and PowerShell on a host with the IIS web service installed, KB5143582 confirmed missing and no conflicting evidence. Check `ServicingStackRevision` against the installed servicing stack in CBS. Exclude staged and pending packages.

| 系统版本 / OS build | 已安装 SSU / Installed SSU | 预期结果 / Expected |
| --- | --- | --- |
| 17763.107 或 17763.7557 / either build | 任意或未知 / Any or unknown | `NEEDS_LCU` |
| 17763.7558 | 17763.7556 | `NEEDS_SSU` |
| 17763.7558 | 不可核实 / Unverified | `UNKNOWN` |
| 17763.7558 | 17763.7557 | `PREREQS_MET` |

`PREREQS_MET` 仅说明达到安装前置版本。四种结果均不能据此判定修复完成。确认 WSUS 可取包、缓存命中或安装程序返回“不适用”均不会触发自动安装或改变修复结论。

`PREREQS_MET` confirms only the prerequisite versions. None of these results establishes remediation. Verify that WSUS availability, a cached file or an installer reporting “not applicable” never triggers installation or changes the verdict.

## 2.8.5 桌面版已下载补丁与单项命令 / Downloaded packages and per-KB commands

- 在 GPUI 和 Win32 中重新打开程序。确认启动时不自动扫描。点击“开始扫描”，核对制定本机补丁计划时以只读方式检查程序旁的 `Packages`。仅匹配本机和内置目录且通过校验的完整包应显示“已下载”，点击后打开目录且不重复下载。已安装或被替代更新覆盖时应优先显示“已安装”。
  Relaunch both desktop interfaces and confirm they wait for Start scan. Verify that local patch planning checks the adjacent `Packages` folder read-only. Only verified full packages matching this system and the built-in catalog should show Downloaded. Clicking it should open the folder without downloading again. Installed takes precedence for installed or covered KBs.
- 点击右侧“复制安装命令”，核对后台复核成功后仅复制所选 KB 的单行 PowerShell 命令，行首无 `#`。CAB 用 DISM，MSU 用 WUSA，均含 `/NoRestart`。EXE 命令只调用核验后的路径。删除或修改文件后复核应失败，不复制新命令。确认程序不执行命令，并提示先核实适用性和安装前置包。全局“复制命令”仍应逐行带 `#`。
  Click Copy install command on the right. After successful background verification, check that only one PowerShell line for that KB is copied without a leading `#`. Check DISM for CAB, WUSA for MSU and `/NoRestart` for both. The EXE command should invoke the verified path without arguments. Remove or modify the file and verify that no new command is copied. Confirm the app never executes the command and advises checking applicability and installing prerequisites first. Global Copy commands should still prefix each line with `#`.

## 2.8.4 启动配置、提权与单项下载 / Startup settings, elevation and individual downloads

- 分别在 GPUI 和 Win32 中，从其他工作目录启动独立版。在 EXE 旁放置有效的 `oss-packages.csv`、另一份 CSV、模板和 `summary.csv`。确认只离线加载 `oss-packages.csv`。改为只保留一份自定义名称的有效 CSV 后重启程序，确认程序未自动加载，且可以手动选择该文件。
  Launch the standalone GPUI and Win32 interfaces from a different working directory. Place a valid `oss-packages.csv`, a second CSV, `oss-packages.example.csv` and `summary.csv` beside the EXE. Verify that only `oss-packages.csv` loads offline. Leave just one valid custom-named CSV and relaunch. Verify that it loads only when selected manually.
- 分别测试文件缺失、`oss-packages.csv` 无效但另有有效文件的情况。确认程序等待手动选择。检查自动加载和手动加载都拒绝不安全路径。加载后修改文件，确认程序要求重新载入并应用。核对命令行和 PowerShell 仍使用显式 OSS 参数。
  Test a missing file and an invalid `oss-packages.csv` alongside a valid alternative. Verify that each case allows manual selection without choosing a file automatically. Check both paths reject unsafe locations and require reloading and applying after the file changes. Confirm explicit OSS parameters are still required for the CLI and PowerShell.
- 分别点击“开始扫描”和按 Enter。取消 UAC 或启动失败时原窗口应保留，可重试。授权成功后应只保留管理员扫描窗口。核对回溯天数、同目录 CSV 重新加载及手动配置未传递。已提权时再次扫描应复用窗口。
  Test Start scan and Enter. Cancel UAC or simulate a launch failure and verify that the original window remains available for retry. After successful elevation, only the administrator window should remain. Check that it scans for the selected period, reloads the adjacent CSV and inherits no manual settings. Repeat the scan while elevated and confirm that the window is reused.
- 在两个桌面界面的“修复方案”中核对每行。已安装或被替代更新覆盖时应显示“已安装”，待重启或尚未生效的提示应保留。安装证据未核实时应无快捷下载。选中一项缺失的 KB，核对仅下载该 KB 和必要前置包，未配置来源时先提示选择。确认未启动安装程序。
  Check each Remediation row in both desktop interfaces. A KB installed directly or covered by an installed superseding update should show Installed. Check that any pending reboot or activation notices remain visible. Unverified rows should offer no download shortcut. Download one missing KB and confirm that only that KB and its required prerequisites are retrieved. With no source configured, verify that source selection comes first. Confirm no installer starts.

## 2.8.3 深度扫描与综合结论 / Deep scan and overall verdict

- 普通账号打开桌面程序时应等待操作。分别点击“开始扫描”和按 Enter，确认均在需要时请求提权。取消授权应保持待命。确认授权后，在管理员窗口核对回溯天数和深度检查结果。
  Open the desktop app as a standard user. Confirm it waits for input. Test both Start scan and Enter. Each should prompt for elevation when needed. Cancel to confirm the app stays idle, then approve and verify the lookback and deep scan results in the administrator window.
- 在图形版、Rust 命令行和 PowerShell 中对照首屏、退出码及导出报告。适用补丁及必要的重启已核实，但仍需复核线索时，应显示“补丁修复完成，入侵线索待核实”（退出码 `2`）。未能核实重启时不能显示修复完成。已知恶意文件哈希或关联入侵线索优先判为紧急（退出码 `5`）。
  Compare the initial results, exit codes and reports from the GUI, Rust CLI and PowerShell. With all applicable updates and required reboots verified, unresolved indicators should yield “Patching complete, intrusion indicators need review” (exit code `2`). Missing reboot evidence must prevent that verdict. A known malicious hash or correlated indicators take priority as Critical (exit code `5`).
- 无 IIS Web 服务、.NET 已核实或不适用且无可疑线索时，只有历史审计缺口应为通过（退出码 `0`）。
  With no IIS web service, .NET verified or inapplicable and no suspicious indicators, historical audit gaps alone should allow Pass (exit code `0`).

## 2.8.2 交付检查 / Package checks

- 在 GPUI 和 Win32 窗口核对六个标签、语言切换、扫描和按需导出。核对程序、随附说明、CSV 示例和独立脚本不含项目仓库链接。
  Check the six tabs, language selection, scanning and on-demand export in GPUI and Win32. Verify that the executable, guides, CSV example and standalone script contain no project repository links.
- 对比上一版 EXE 和 ZIP 的字节数。只构建 Windows x64 图形版和独立 PowerShell 脚本。Server 2008、2012 及其 R2 版本缺少已核实的修复基线，不能据此判为安全。
  Compare the EXE and ZIP byte counts with the previous version. Ship only the Windows x64 GUI and standalone PowerShell script. A missing baseline for Server 2008, 2012 or their R2 releases cannot establish safety.

## 2.8.1 新增复核 / Additional checks

- 在一次性托管机上用 Defender 扫描 ZIP、独立脚本和解压后的 EXE。核对引擎版本、定义日期、实时防护状态、处置事件及扫描前后摘要。按需扫描不能排除其他终端的实时或行为告警。
  The isolated runner checks the ZIP, script and extracted EXE with Defender. Inspect engine and signature versions, real-time status, detections and before/after hashes. A file scan cannot clear real-time or behavioral alerts on other endpoints.
- 开启站点 W3C 后，在首次请求前确认空目录不影响 IIS 的适用和缺失补丁。Verify the same IIS KBs with logging disabled and enabled before the first request.
- 先用 HTTP 403 测试备用地址，再以错误摘要测试拒绝入库。Simulate HTTP 403 and verify backup selection. Reject a file with the wrong digest.
- 用旧构建号验证不匹配新系统 KB。实机兼容性仍需独立验证。Legacy build fixtures check that newer KBs are never selected. They do not establish runtime compatibility.

## 2.8.0 验证范围 / Verification scope

1. 以管理员权限核对站点、CLR、处理程序映射和事件来源。权限不足时确认缺失证据仍标为未知。
   Verify site, CLR, handler and event evidence as administrator. Confirm that inaccessible evidence remains unknown.
2. 分别选择旧报告、其他主机的报告、更新的报告和无效文件，仅接受先前同主机的双漏洞快照。检查报告转义和未导出时的磁盘状态。
   Test older, foreign, newer and malformed snapshots. Accept only an earlier dual-CVE report for the same host name. Confirm output escaping and no automatic GUI export.
3. 隔离网络后校验本地文件和目录。下载中断后重新启动，验证续传、篡改检测、整包签名和前置包。不得启动安装或改写系统更新策略。
   Verify local files and folders offline. Interrupt a transfer, relaunch and check resume, tampering, signature checks and prerequisites. Do not install or change update policy.

## 2.7.0 下载配置与大文件 / Download settings and large packages

检查独立版 `nemes-local-v2.7.0-windows-x86_64.zip` 内的 `IIS-check.exe`、`START-HERE.txt`、`NOTICES.txt` 和 [`oss-packages.example.csv`](../../release/nemes-local/oss-packages.example.csv)。示例使用占位地址。复核时使用已授权的测试源及与内置摘要匹配的完整文件。避免将真实签名链接写入测试记录。

Check `IIS-check.exe`, `START-HERE.txt`, `NOTICES.txt` and [`oss-packages.example.csv`](../../release/nemes-local/oss-packages.example.csv) in `nemes-local-v2.7.0-windows-x86_64.zip`. The example contains placeholder URLs. Use an authorized test source and full files that match the embedded digests. Keep live signed URLs out of test records.

### OSS 复核 / OSS checks

| 复核项 / Check | 预期行为 | Expected behavior |
| --- | --- | --- |
| 下载配置 / Download settings | 在 GPUI 和 Win32 的 **下载配置** 切换 WSUS 与 OSS。选取本机固定盘上的 CSV，或粘贴路径后点 **载入**。核对主机与映射，再点 **应用**。此过程不查询 WSUS 或下载文件。 | In GPUI and Win32, switch between WSUS and OSS under **Download settings**. Choose a local CSV or paste a path and select **Load**. Check hosts and mappings before selecting **Apply**. This does not query WSUS or download files. |
| 格式 / Format | 先检验默认表头 `KB,Arch,URL,URL2`，再测试[两至六列的 CSV](../../README.md#oss)，含小写 kb、空 URL2 和目录外 KB。将 `Arch` 或 `Architecture` 放在开头、中间或末尾。拒绝重复架构列、未知架构、缺一项系统字段、不合规路径、网络共享和重解析点。 | Verify the default header `KB,Arch,URL,URL2` and check [two- to six-column CSVs](../../README.md#oss) with lowercase kb, blank URL2 and unlisted KBs. Try `Arch` or `Architecture` first, last and in the middle. Reject duplicate architecture columns, unknown architectures, incomplete scope pairs, invalid paths, shares and reparse points. |
| 架构 / Architecture | 同一 KB 和系统可有 x64、x86、arm64 及架构留空的行。别名归一化后相同则拒绝，如 x64 与 AMD64。只下载 x64 包。依次移除优先行，检查选择顺序为系统精确匹配 x64、精确匹配架构空、通用 x64、通用架构空。仅剩其他架构时应无匹配。 | Allow x64, x86, arm64 and blank rows for one KB and system. Reject duplicates after normalization, such as x64 and AMD64. Download only x64 packages. Remove rows in turn and check selection in order of exact x64, exact blank, generic x64 and generic blank. Other architectures alone must give no match. |
| 变更 / Changes | 应用后修改 CSV。下次使用前，图形版核对摘要，内容已变更需重新加载并复核。 | Edit the CSV after applying. The GUI checks its digest before reuse. Changed files must be reloaded and reviewed. |
| 来源 / Sources | 为不同 KB 配置不同主机或端口。逐项验证 HTTPS 证书、禁止重定向、无 WSUS 登记或回退。确认预览与报告不含签名参数。 | Use different hosts or ports for different KBs. Check HTTPS certificate validation per source, rejection of redirects and absence of WSUS registration or fallback. Check that signed query parameters stay out of previews and reports. |
| 本机计划 / Host plan | 对照 `Decision.Plan`，自动模式跳过已覆盖项，按需处理前置包。必需前置项未满足且无法备妥时，依赖项为 `BLOCKED`。手动模式只取所选包。 | Compare with `Decision.Plan`. Automatic mode skips covered updates and handles required prerequisites. An unmet, unavailable required prerequisite leaves its dependent item `BLOCKED`. Manual selection retrieves only checked packages. |
| 文件 / Files | 在配置里分别指定完整 CAB、MSU 和 EXE。同名但内容不符的文件不应通过内置大小、摘要和微软签名校验。仅通过校验的文件可以保存在程序旁的 `Packages`。 | Map full CAB, MSU and EXE files. Check that changed content fails verification even with the same name. Only files that pass embedded size, digest and Microsoft signature checks qualify for `Packages` beside the app. |
| 命令 / Commands | 对比 `VERIFIED`、`CACHED` 和失败项。图形版每包只复制一次路径，赋值、预检和安装三行均带 `#` 注释。报告命令仍各带完整路径。只检查文本，不执行安装。 | Compare `VERIFIED`, `CACHED` and failed items. The GUI copies each eligible path once. Assignment, precheck and installation lines start with `#`. Individual report commands retain full paths. Inspect text only. Do not run installation commands. |

PowerShell 使用 `-OssCsv`，完整版 Rust 命令行使用 `--oss-csv`。两者都读取指定 CSV，分别与图形版同一主机的“下载缺项”结果对照。不要同时指定 WSUS 参数。扫描本身仍可离线运行，下载不改变 Windows 更新源或扫描判定。

PowerShell uses `-OssCsv` and the full Rust CLI uses `--oss-csv`. Compare each run with the GUI's **Download missing** result for the same host and CSV. Keep WSUS options separate. Scans still work offline. Downloads preserve Windows Update settings and the security verdict.

### 大文件边界 / Large file boundaries

| 文件大小 / File size | 首次请求 / First request | 总时限 / Total limit | 中断恢复 / Recoveries |
| --- | --- | --- | --- |
| < 128 MiB | 整包 GET / Full GET | 20 分钟 / 20 min | 最多 4 次 / Up to 4 |
| ≥ 128 MiB | `Range: bytes=0-8388607` | 2 小时 / 2 hours | 每个 128 MiB 区间最多 4 次 / Up to 4 per 128 MiB block |

对两种来源均核对首次及后续 `206` 的范围、总长和实际字节数。单段最多 8 MiB。模拟服务器忽略首个范围请求时，完整 `200` 可以直接接收。已有部分文件时，完整 `200` 只能从头覆盖一次。连续无进展只重试一次。正常分段也增加 `RangeRequests`，不占用恢复次数。WSUS 首次请求 CAB 收到 404/410 时，才可尝试同一更新的可用 MSU。中途失败或 OSS 文件缺失时不会切换格式。

For both sources, check the first and subsequent `206` responses for exact ranges, total size and actual bytes. Segments are at most 8 MiB. A valid full `200` can satisfy the initial request if the server ignores the range. With bytes already saved, a full `200` may replace them once from byte zero. Allow one consecutive retry without progress. Normal segments increment `RangeRequests` without consuming retries. An initial WSUS CAB request returning 404/410 can trigger a matching MSU attempt. An interrupted transfer or missing OSS file cannot trigger a change of format.

## 2.6.5 下载中断恢复 / Recovering interrupted downloads

以下记录 2.6.5 的恢复规则。2.7.0 起，128 MiB 及以上文件的首次请求和恢复次数按上表核对。

The following describes 2.6.5. From 2.7.0 onward use the table above for first requests and recovery limits on files of at least 128 MiB.

独立版 `nemes-local-v2.6.5-windows-x86_64.zip` 内为 `IIS-check.exe`、`START-HERE.txt` 和 `NOTICES.txt`。完整版仍使用 `x2shell-check.exe`。Rust 与 PowerShell 均只提供手动安装指引，不启动安装程序、不重启主机。

The standalone `nemes-local-v2.6.5-windows-x86_64.zip` contains `IIS-check.exe`, `START-HERE.txt` and `NOTICES.txt`. The full edition still uses `x2shell-check.exe`. Rust and PowerShell provide manual installation instructions and never launch an installer or reboot the host.

### WSUS 12030

KB5137299 的 CAB 在 `31911097 / 106487352 B` 处报 `WinHttpReadData 12030`。这表明已收到部分文件。[微软将 12030 定义为连接错误](https://learn.microsoft.com/en-us/windows/win32/winhttp/error-messages#ERROR_WINHTTP_CONNECTION_ERROR)，可能涉及连接重置、终止或 SSL 协议兼容性。错误码无法确定哪一端或哪台中间设备中断了传输。请对齐客户端和 IIS、代理、防火墙日志的时区与时间，检查是否反复在相近的偏移或耗时处断开，以及 `Range` 与 `206` 是否被中间设备改写。

For KB5137299, `WinHttpReadData 12030` at `31911097 / 106487352 B` shows the client had read part of the CAB. [Microsoft lists connection reset, termination or SSL incompatibility for 12030](https://learn.microsoft.com/en-us/windows/win32/winhttp/error-messages#ERROR_WINHTTP_CONNECTION_ERROR). The code cannot identify which endpoint or intermediary interrupted the transfer. Align timestamps and time zones across client, IIS, proxy and firewall logs. Check for repeated failures near a specific offset or duration and whether intermediaries change `Range` requests or `206` responses.

| 复核项 / Check | 预期行为 | Expected behavior |
| --- | --- | --- |
| 恢复条件 / Eligibility | 首次完整 GET。仅网络超时、连接重置，或写入部分有效正文后提前结束，才可恢复。保持同一 URL 和更新源，不额外登记。 | Start with a full GET. Recover only on a network timeout, reset or premature end after a partial write of a valid body. Keep the same URL and update source without additional registration. |
| `206` | 从已保存的下一字节开始，每段最多 8 MiB。若已保存 31,911,097 字节，下一完整分段应为 `bytes 31911097-40299704/106487352`。核对 `Content-Range` 起止偏移、总长及实际字节数。 | Request up to 8 MiB from the next unsaved byte. After 31,911,097 saved bytes the next full segment is `bytes 31911097-40299704/106487352`. Check `Content-Range` bounds, total size and actual bytes. |
| `200` | 若服务器忽略 `Range`，只允许一次从头接收完整文件，不能追加到已有数据。 | If the server ignores `Range`, permit one complete replacement from byte zero. Never append a full response to saved bytes. |
| 请求上限 / Limits | GET 等待响应和读取各限 90 秒，单个文件共用 20 分钟。连续无进展只重试一次。最多 4 次中断恢复，正常后续分段不计。 | GET response waits and reads have a 90-second timeout within a 20-minute limit per file. Allow one retry without progress and up to four recoveries overall, excluding normal subsequent segments. |
| 诊断 / Diagnostics | 失败时 `TransferDiagnostic.GetAttempts` 为文件 GET 总次数，`RangeRequests` 为其中的范围请求次数。两者都可能超过恢复次数。 | On failure, `TransferDiagnostic.GetAttempts` counts file GETs and `RangeRequests` counts the subset using byte ranges. Both counts can exceed the number of recoveries. |
| 续传失败 / Failed recovery | 范围响应无效或续传请求报错时，不改取 MSU。只有完整 CAB 请求明确返回 404/410 才触发缺文件处理。 | Invalid range responses and failed range requests never trigger a switch to MSU. Only HTTP 404/410 on a full CAB request triggers missing-file handling. |
| 完整性 / Integrity | 最终核验整包长度、摘要和微软签名。取消或断网后可恢复已复核的完整分段。校验失败的文件不得发布。 | Verify the length, digest and Microsoft signature of the complete package. Resume from rechecked full blocks after cancellation or network loss. Never publish a file that fails verification. |

**计数示例。** 本例若只中断一次，剩余 74,576,255 字节顺利分 9 段完成，则共发出 10 次 GET，含 9 次范围请求，仅消耗 1 次中断恢复。此为按偏移计算的示例，实际结果以复测为准。

**Example counts.** If the remaining 74,576,255 bytes arrive in nine segments without further interruption, the ten GETs include nine range requests and use one recovery. This calculation illustrates the offset. Verify the actual outcome on the target network.

## 2.6.4 文件传输诊断与手动安装 / Transfer diagnostics and manual installation

KB5137299 已返回 CAB 地址，随后显示 `FAILED`，无服务端原文。仅凭旧版结果无法判断是网络、文件权限、缓存还是校验问题。请在目标 WSUS 上复测，以新诊断和同期日志为准。

A KB5137299 lookup returned a CAB URL, then the download showed `FAILED` without a server excerpt. This earlier result cannot distinguish network, permissions, cache or verification failures. Recheck on the target WSUS and compare the new diagnostics with logs from the same period.

| 复核项 / Check | 预期与排障 | Expected behavior and troubleshooting |
| --- | --- | --- |
| 独立版 / Standalone | 检查 `nemes-local-v2.6.4-windows-x86_64.zip` 中的 `IIS-check.exe`、`START-HERE.txt` 和 `NOTICES.txt`。完整版仍使用 `x2shell-check.exe`。 | Verify that `nemes-local-v2.6.4-windows-x86_64.zip` contains `IIS-check.exe`, `START-HERE.txt` and `NOTICES.txt`. The full edition still uses `x2shell-check.exe`. |
| `Downloads.Items[].TransferDiagnostic` | 核对 `Stage`、`Code`，以及可用的 `NativeCode`、`ReceivedBytes` 和 `ExpectedBytes`。`ServerMessage` 只摘录实际服务端错误，不用本机错误填充。 | Inspect `Stage`, `Code` and any `NativeCode`, `ReceivedBytes` and `ExpectedBytes`. Only actual server errors supply `ServerMessage`. Local failures never populate it. |
| `Request` / `Response` / `Receive` | 对照 IIS 日志和传输字节数，检查超时、截断和错误响应。标准 HTTP `chunked` 解码后必须精确匹配预期大小。 | Compare IIS logs and byte counts for timeouts, truncated bodies or error responses. Standard HTTP chunked transfers must match the expected size exactly after decoding. |
| 旧版重试 / Historical retry behavior | 2.6.4 只在尚未写入文件数据时允许重试，2.6.5 起按上文恢复。 | Version 2.6.4 retried only before file data was written. From 2.6.5 onward, use the recovery rules above. |
| `Directory` / `Create` / `Write` / `Publish` | 核对目录安全性、创建及重命名权限、空间与文件占用。写入失败不可将临时文件作为可安装包。 | Check directory safety, create and rename permissions, space and file locks. A failed write must never make a temporary file eligible for installation. |
| `Cache` / `Verify` | 复查缓存及新文件的大小、SHA-256 和微软签名。校验失败停止，不变更系统设置。 | Recheck size, SHA-256 and Microsoft signature for cached and new files. Failed verification stops the item without changing system settings. |
| CAB 返回 404/410 / CAB returns 404/410 | 若改取 MSU，查看 `CabTransferDiagnostic` 和可用的 `CabServerMessage` 了解首次失败，再核对最终文件状态。 | When trying an MSU next, review `CabTransferDiagnostic` and any `CabServerMessage` for the initial failure, then check the final file status. |
| 手动安装 / Manual install | GPUI 和 Win32 在未下载或下载失败时也能打开双语指引，展示 CAB、MSU 和 EXE 的手动安装模板。Rust 程序与 PowerShell 脚本均不调用安装程序或重启主机。 | GPUI and Win32 show bilingual CAB, MSU and EXE instructions and templates even before downloading or after a failure. Neither the Rust application nor the PowerShell script launches an installer or reboots the host. |

**微软签名根核验。** 仅当 `WinVerifyTrust` 成功且常规 `CERT_CHAIN_POLICY_MICROSOFT_ROOT` 返回 `CERT_E_UNTRUSTEDROOT` 时，Rust 和 PowerShell 才按[微软文档](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certverifycertificatechainpolicy)使用 `MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG`，对同一签名链重查应用签名根 `Microsoft Root Certificate Authority 2011`。两版均排除测试根和预览版（Flight）根，仍须核对微软签名组织及 SHA-256。

**Microsoft signing roots.** Only when `WinVerifyTrust` succeeds and the standard `CERT_CHAIN_POLICY_MICROSOFT_ROOT` check returns `CERT_E_UNTRUSTEDROOT` do Rust and PowerShell recheck the same signer chain for `Microsoft Root Certificate Authority 2011`. They use `MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG` as described in [Microsoft’s documentation](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certverifycertificatechainpolicy). Both exclude test and flight roots and still verify the Microsoft signer organization and SHA-256.

## 2.6.3 文件选择 / File selection

### 查询顺序 / Query order

1. 按已知 WSUS 子包的 UpdateID 与修订号调用 `GetExtendedUpdateInfo2`。如果内置 Catalog UpdateID 与 WSUS 父包 ID 相同，也可按父包修订号核对。再用 `GetFileLocations` 按摘要补查地址。`GetExtendedUpdateInfo2:LOCATION_CHANGED` 表示文件位置已变动，程序按摘要重新查询。已有固定包地址的目标无需同步（`Downloads.Items[].SyncState=NOT_NEEDED`）。`MetadataState=PINNED` 表示已有固定摘要对应的地址，但未确认精确的更新身份。下载后仍须校验文件。

   Call `GetExtendedUpdateInfo2` using a known WSUS child UpdateID and revision. If the built-in Catalog UpdateID matches the WSUS parent ID, the client can also check the parent revision. Request remaining URLs by digest via `GetFileLocations`. `GetExtendedUpdateInfo2:LOCATION_CHANGED` indicates that a file location changed and the client queried by digest. Targets with pinned file locations can skip synchronization (`Downloads.Items[].SyncState=NOT_NEEDED`). `MetadataState=PINNED` indicates a URL for a known digest without an exact update identity match. The file still requires verification after download.
2. 仅对尚无固定包地址的目标执行 `SyncUpdates` 和 `GetExtendedUpdateInfo`。同步上限为 32 页、6,400 条缓存修订、64 个相关修订。`COMPLETE` 表示本次同步完成，可见性仍受审批与分组影响。重复页或无进展、超限、接口不支持时，核对 `SyncState` 与 `MetadataFallback` 中的阶段和原因，如 `SyncUpdates:NO_PROGRESS`。同步受限时保留已知包及直接替代线索，不采信新 MSU 摘要。替代线索不改变选包或本机修复结论。

   Run `SyncUpdates` and `GetExtendedUpdateInfo` only for targets without pinned locations. Limits are 32 pages, 6,400 cached revisions and 64 relevant revisions. `COMPLETE` covers the current synchronization, subject to approvals and group visibility. For repeated pages, stalled progress, limits or unsupported operations, inspect `SyncState` and `MetadataFallback` for the stage and reason, such as `SyncUpdates:NO_PROGRESS`. Limited synchronization preserves known packages and direct supersedence hints but cannot introduce a new MSU digest. Hints change neither file selection nor the local verdict.

### 复核清单 / Review checklist

| 场景 / Scenario | 预期行为 | Expected behavior |
| --- | --- | --- |
| 文件选择 / File selection | 当前版本的 KB5138063 使用 EXE。其他更新有匹配的完整 x64 WSUS CAB 时直接下载。只有对应的完整 MSU 时下载 MSU。若 CAB 地址返回 HTTP 404/410，可尝试同一更新的 MSU。其他传输错误、来源被拒或校验失败均不改取 MSU。 | In the current release, use the EXE for KB5138063. For other updates, download the pinned full x64 WSUS CAB first. If only a full MSU matches, download it directly. If the CAB URL returns HTTP 404/410, try an available MSU for the same update. Do not switch to an MSU for other transfer errors, rejected sources or failed verification. |
| 文件缺失 / Missing file | CAB 返回 404/410 后改取 MSU 时，核对 `CabMissing` 与 `CabServerMessage`（如有），再看 `PackageType` 与 `State`。 | When the client tries an MSU after a CAB returns 404/410, check `CabMissing` and any `CabServerMessage`, then `PackageType` and `State`. |
| 复制 / Copy | **复制命令** 仅取 `VERIFIED` 或 `CACHED` 文件的命令。每行以 `#` 开头，核实后逐条执行。**复制 MSU 地址** 仅复制去重后的微软更新目录链接。 | **Copy commands** takes commands only for `VERIFIED` or `CACHED` files. Each line starts with `#`. Review and uncomment one at a time. **Copy MSU link** copies unique Microsoft Update Catalog links without opening them. |

## 2.6.2 图形版登记默认值与字段诊断 / GUI registration default and field diagnostics

- 新地址和清空后重新打开的地址默认勾选 **允许 WSUS 按需登记本机**。分别保持勾选和手动取消勾选，核对首次输入协议、主机和端口均保留当前选择。

  **Allow WSUS registration if required** starts checked for new addresses and after clearing and reopening. Check that entering the initial protocol, host and port preserves both a checked and a manually cleared choice.
- 应用后重开应恢复上次选择。修改已应用地址的协议、主机或端口应撤销旧登记授权。两项传输例外仍默认关闭，编辑时清除。

  Reopening restores the last applied choice. Changing the protocol, host or port of an applied address revokes the previous registration permission. Both transport exceptions remain off by default and clear on edits.
- **测试连接** 不登记。仅在勾选并应用后，实时查询或下载才会在服务器要求时登记。HTTP 可能泄露主机及硬件信息。PowerShell 和完整版 Rust 命令行仍需显式传入下表中的登记参数。

  **Test connection** never registers the host. Live queries and downloads register only when the applied option is checked and the server requires it. HTTP can expose host and hardware details. PowerShell and the full Rust CLI still require the explicit registration flags below.
- 打开 **WSUS 地址** 后核对后台只读、离线采集。通过 **查看 / 补录** 核对[九项本机信息](README.md#本机登记信息--local-registration-details)。自动值只读且优先使用，只能填本机真实缺项，不使用选包目标信息。连接测试不发送补录值。

  Open **WSUS** and verify that the background check runs locally, offline and read-only. Use **View / Fill in** to review [nine local fields](README.md#本机登记信息--local-registration-details). Automatic values are read-only and take precedence. Only missing fields accept verified local data. Keep package target details separate. Test that no manual entry is sent by a connection test.
- 分别核对 **保存** 后 **应用**、取消补录、取消整个地址窗口。补录仅用于本次运行同一 WSUS 的按需登记。更换已应用的地址、清空、关闭登记并应用或退出后不得沿用。不写入配置文件或报告，不改变扫描结果和补丁适用性。PowerShell 和完整版命令行无补录功能。

  Check **Save** followed by **Apply**, canceling the form and canceling the address dialog separately. Manual entries are for registration with the same WSUS during this session only. Verify that changing the applied address, clearing settings, applying with registration disabled or exiting discards them. They stay out of configuration files and reports and have no effect on scan results or patch applicability. PowerShell and the full CLI have no manual entry.
- 模拟 WMI 缺少系统信息，核对 Rust 和 PowerShell 能否通过 `RtlGetVersion` 和 `GetProductInfo` 核实系统版本和产品信息。`BiosReleaseDate` 可取自 WMI 或本机注册表。自动采集 `ClientVersion` 时只读 `System32\wuaueng.dll` 的文件版本。

  Simulate missing OS details in WMI. In Rust and PowerShell, check the fallback to `RtlGetVersion` and `GetProductInfo`. Validate `BiosReleaseDate` against WMI or the local registry and automatic `ClientVersion` collection against the file version of `System32\wuaueng.dll` only.
- 必要字段仍无法核实时，核对 `REGISTRATION_INFO` 和 `Downloads.Diagnostic.RegistrationField`。诊断只显示失败字段名，不回显字段值。不得用猜测值补缺或发送登记请求。图形版应提示返回 **WSUS 地址** 补录。

  When a required field remains unverified, check `REGISTRATION_INFO` and `Downloads.Diagnostic.RegistrationField`. Expect the field name without its value, no invented data and no registration request. The GUI should direct the user back to **WSUS** to fill the gap.

## 2.6.1 WSUS 按需登记 / WSUS registration on request

**复核场景。** 2.6.0 在 `SyncUpdates` 阶段收到 `SOAP_RegistrationRequired`。控制台可能已有 `Windows 0.0` 或“尚未上报状态”的记录。普通查询或下载期间的身份验证就可能留下不完整的客户端记录。仅凭它无法判断客户端是否完成了 `RegisterComputer`，也不能据此推断主机的真实版本或补丁状态。

**Review scenario.** A 2.6.0 query failed with `SOAP_RegistrationRequired` at `SyncUpdates`. The console may already show `Windows 0.0` or “Not yet reported.” Authentication during a query or download can leave a partial client record. That entry alone cannot establish successful `RegisterComputer`, actual Windows version or patch status.

| 操作 / Action | 复核要点 | Expected behavior |
| --- | --- | --- |
| 2.6.1 默认设置 / 2.6.1 defaults | **WSUS 地址** 中的 **允许 WSUS 按需登记本机** 默认关闭。PowerShell 的 `-AllowWsusRegistration` 和完整版 Rust 的 `--allow-wsus-registration` 均需指定 WSUS 地址。未允许时不发送登记请求。编辑地址重置授权。 | **Allow WSUS registration if required** in **WSUS** is off by default. Use `-AllowWsusRegistration` with `-WsusUrl` in PowerShell, or `--allow-wsus-registration` with `--wsus-url` in the full Rust CLI. Without permission the client never registers. Editing the endpoint resets permission. |
| 测试连接 / Test connection | 即使允许登记或 `GetConfig.IsRegistrationRequired=true`，测试仍止于 `GetConfig`。不发送本机名或客户端 ID，不登记。 | Even with permission or `GetConfig.IsRegistrationRequired=true`, the test stops after `GetConfig`. It omits the hostname and client ID and never registers the host. |
| 触发条件 / Triggers | 实时查询或下载时，需同时满足用户允许和服务器要求。分别测试 `GetConfig.IsRegistrationRequired=true`、结构化 `SOAP_RegistrationRequired` 和普通错误文字。错误摘要中的文字不能触发登记。 | A live query or download requires both user permission and a server requirement for registration. Check the configuration flag and a structured `SOAP_RegistrationRequired` fault separately. Matching text in an error excerpt cannot trigger registration. |
| 晚到的登记要求 / Late requirement | `SyncUpdates` 等请求收到结构化登记要求后，若用户已允许，登记成功后重试触发请求一次。再次要求登记时停止，核对客户端记录、权限及负载均衡。 | If a request such as `SyncUpdates` receives a structured registration requirement and permission is present, register and retry that request once. On a second requirement, stop and check client records, access rights and load balancing. |
| 登记内容 / Registration data | 即使选择其他系统备包，发送的仍是本机 DNS 名称、操作系统及版本、架构、硬件厂商和型号、BIOS 信息及 Windows 更新客户端版本等真实信息。仅发送至指定 WSUS。 | Even if a different package target is selected, the designated WSUS receives the actual local DNS name, OS and version, architecture, hardware manufacturer and model, BIOS details and Windows Update client version. |
| 本机信息不全 / Local details unavailable | 核对 `REGISTRATION_INFO` 和 `RegisterComputer` 阶段，确保无法核实必要字段时不发登记请求。读取 `wuaueng.dll` 文件版本无需调用 Windows 更新代理。 | Check for `REGISTRATION_INFO` at `RegisterComputer`. Verify that missing mandatory details prevent the registration request. Reading the version resource of `wuaueng.dll` requires no Windows Update Agent call. |
| 仅查询 / Query only | 允许登记时，`-WsusQueryOnly` 也可能按需登记，但不会下载文件。 | If permitted, `-WsusQueryOnly` can register the host when required. It never downloads package files. |
| 授权与记录 / Permission and records | 允许登记后，鉴权可能发送本机完整 DNS 名称。在 `Downloads` 下分别核对 `AllowWsusRegistration`、`RegistrationAttempted` 和 `Registered`。测试登记成功但后续同步失败的情况。 | Authentication may send the local fully qualified DNS name when registration is allowed. Check `AllowWsusRegistration`, `RegistrationAttempted` and `Registered` separately under `Downloads`. Test successful registration followed by failed synchronization. |
| 结果 / Outcome | 登记不会上报更新安装状态或自查结果，也不改变系统更新源。仍需检查后续同步和文件位置。2.6.1 默认仅下载完整 MSU。2.6.3 起按上文选择文件。 | Registration never reports installation status or scan results and leaves the Windows Update source unchanged. Check subsequent synchronization and file locations. Version 2.6.1 defaulted to full MSUs only. See the 2.6.3 rules above for current behavior. |

登记信息可能保留在目标 WSUS。若采用 HTTP，主机名、客户端 ID 和登记数据可能被读取或篡改。跳过证书校验也无法可靠识别服务器。请优先使用证书验证通过的 HTTPS。登记成功后，控制台仍可能显示“尚未上报状态”，服务器也可能没有可用的 MSU。

The designated WSUS may retain registration data. HTTP can expose the hostname, client ID and registration details to interception or alteration. Skipping certificate checks also prevents reliable server authentication. Prefer certificate-validated HTTPS. Even after successful registration, the console may still show “Not yet reported” and the server may have no eligible MSU.

## 2.6.0 实时查询与文件核验 / Live WSUS queries and file verification

### 旧版查询边界 / Historical query scope

下面记录 2.6.0 至 2.6.2 的查询顺序、CAB 备包选项及旧版安装限制。2.7.0 用户请查看[现行操作指南](../../release/nemes-local/START-HERE.txt)。

The following records the query order, CAB staging option and installation restrictions in 2.6.0 through 2.6.2. For 2.7.0, follow the [current operator guide](../../release/nemes-local/START-HERE.txt).

| 操作 / Action | 复核要点 | Expected behavior |
| --- | --- | --- |
| 离线 / Offline | 扫描、填写地址、切换目标系统或勾选 KB 均不请求 WSUS。核对“内置离线基线”列出的 MSU 与大小。 | Scanning, entering an address, switching targets and selecting KBs make no WSUS requests. Check that the offline baseline lists the reference MSUs and sizes. |
| 实时查询 WSUS / Query WSUS | 无需勾选即可查询所选系统全部基线 KB。结果独立滚动，切换系统时清除。查询元数据和位置，不获取补丁文件。 | Query all baseline KBs for the target system without selecting any. Results scroll independently and clear on a target change. Fetch metadata and locations without downloading packages. |
| PowerShell | `-WsusQueryOnly` 需与 `-WsusUrl` 搭配。仅查询本机缺项计划及所需前置包。没有缺项时无需查询。地址符合规则时，MSU 与 CAB 均记为 `QUERY_ONLY`，不下载。 | Use `-WsusQueryOnly` with `-WsusUrl` for the local missing-update plan and required prerequisites. No lookup is needed when nothing is missing. Eligible MSU and CAB locations return `QUERY_ONLY` without a transfer. |
| 旧版下载 / Historical download | 2.6.0 至 2.6.2 默认只下载 MSU，备存 CAB 需另行允许。2.6.3 起优先下载完整 CAB，不再提供格式开关。 | Versions 2.6.0 through 2.6.2 downloaded MSUs by default with optional CAB staging. Version 2.6.3 prioritizes full CABs and removes the format switch. |
| 下载 / Download | “下载所选”和“下载缺项”均重新查询。实时发现的直接替代项仅作提示，不自动改选或安装，不计入离线修复判定。 | Both download actions query again. Newly observed direct successors are advisory. They never trigger substitutions, installation or changes to the offline verdict. |

**[MS-WUSP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wusp/b8a2ad1d-11c4-4b64-a2cc-12771fcb079b) 核对顺序 / Protocol checks**

1. 建立会话后，按目标 Windows 产品类型和版本限量执行 `SyncUpdates`。用 `GetExtendedUpdateInfo` 核对返回的更新身份和直接替代关系。会话内的数字标识仅供当前同步使用。跨服务器核对请用 `UpdateID` 和 `RevisionNumber`。

   After establishing a session, run a bounded `SyncUpdates` for the target Windows product type and build. Use `GetExtendedUpdateInfo` to inspect the offered identities and direct supersedence. Numeric IDs are local to the current synchronization. Use `UpdateID` and `RevisionNumber` across servers.
2. 已知的 WSUS 子项缺少文件信息时，按身份及修订号调用 `GetExtendedUpdateInfo2`。对仍无地址的候选文件，按摘要调用 `GetFileLocations`。文件位置按摘要匹配，无论响应中各项顺序如何。仅接受服务器实际返回且满足传输限制的同机地址。

   If file metadata for a known WSUS child is missing, query its identity and revision with `GetExtendedUpdateInfo2`. Use `GetFileLocations` by digest for remaining candidates without URLs. Match locations by digest regardless of response order. Accept only same-host URLs advertised by the server and permitted by transport settings.
3. 检查 `Downloads.Items[]` 中的 `MetadataState`、`SupersedingKBs`、`PackageType` 和 `LocationSource`。`MsuOffered` 和 `CabOffered` 分别表示服务器是否返回匹配位置。只提供 CAB 时，`MsuCatalogUrl` 给出供人工核对的微软目录链接。客户端组、审批及同步上限会影响结果。一次同步未见某项，仍可按已知摘要查询。即使返回位置，也需下载后才能验证文件内容。

   Inspect `MetadataState`, `SupersedingKBs`, `PackageType` and `LocationSource` in `Downloads.Items[]`. `MsuOffered` and `CabOffered` record matching locations returned by WSUS. For CAB-only offers, `MsuCatalogUrl` supplies a Microsoft Catalog reference for manual use. Visibility depends on client groups, approvals and synchronization limits. A known digest may still resolve when its update is absent from one sync. A location alone cannot establish file integrity.
4. 2.6.0 至 2.6.2 将 [内置目录](../../src/nemes_local/wsus-catalog.json) 中预先核验的完整 x64 WSUS CAB 用于可选备包。完整 MSU 的不同修订要求通过证书验证的 HTTPS 元数据、同一 UpdateID 与 KB，以及可核验的单个 MSU 文件名、架构、大小和摘要。HTTP 元数据或跳过证书校验时仅允许内置文件。文件传输仍须遵守来源限制。所有文件均需匹配大小、SHA-256 和微软签名。

   Versions 2.6.0 through 2.6.2 supported optional staging of preverified full x64 WSUS CABs from the [built-in catalog](../../src/nemes_local/wsus-catalog.json). A revised full MSU requires metadata over validated HTTPS, the same UpdateID and KB, and one MSU with verified name, architecture, size and digests. HTTP metadata and TLS exceptions restrict selection to pinned files. File transfers still follow the origin rules. Verify size, SHA-256 and the Microsoft signature for every file.

**判读限制。** 清单外的 CAB 和 EXE、元数据包及差分包不属于可下载项。`NO_LOCATION` 表示未返回匹配地址，`MISSING` 表示实际返回的地址报 404 或 410，`ACCESS_DENIED` 表示文件请求报 401 或 403。程序不猜文件路径，不使用 WUA，不改变系统更新源、审批或策略。

**Interpretation.** Unlisted CABs and EXEs, metadata packages and deltas are ineligible. `NO_LOCATION` means no matching URL was returned. `MISSING` requires a 404 or 410 at an advertised URL. `ACCESS_DENIED` indicates a file request returned 401 or 403. The client never guesses file paths, invokes WUA or changes the update source, approvals or policy.

### WSUS KB5137299

[KB5137299](https://support.microsoft.com/en-us/servicing/dotnetframework/windows-11/26h2/december-8-2026-5137299) 对应 Windows 11 26H2（Build 26300）适用的 .NET Framework 3.5 和 4.8.1。核对产品 `Windows 11, version 26H2` 和分类 `Security Updates`。微软 [Update Catalog](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=556e7fdd-6b2b-432a-a4ae-380165dabd0e) 的 x64 MSU 包含 WSUS 可分发的 `Windows11.0-KB5137299-x64-NDP481.cab`。二者的更新标识、长度和摘要分别如下。

This update covers applicable .NET Framework 3.5 and 4.8.1 components on Windows 11 26H2 (build 26300). Verify the `Windows 11, version 26H2` product and `Security Updates` classification. The x64 Catalog MSU contains the `Windows11.0-KB5137299-x64-NDP481.cab` payload that WSUS can distribute. The table compares their identities, sizes and digests.

| 项目 / Field | Catalog MSU | WSUS CAB |
| --- | --- | --- |
| UpdateID | `556e7fdd-6b2b-432a-a4ae-380165dabd0e` | 子项 / Child `a8ad28d2-eff2-4c3a-96ec-4a83636ca8c3` rev 100 |
| WSUS 父项 / Parent | — | `e431c2bb-a3e0-4436-a1aa-595a778e1251` rev 100 |
| 字节 / Bytes | 106,604,901 | 106,487,352 |
| SHA-1 | `39076C826F79CF5F914C7765254F17EE244DE294` | `3713B1ADD8E422F548A8AD47E75862B49760C06A` |
| SHA-256 | `CE24BA9600F2CBE80ECFB77F62B7ACE19F65B5FA4AFC8C0B93C26909716FB111` | `8D24EB435883469C0BF203FD992C9F7AAA786E4DB3883414D94B21434129FF08` |

**手动取得 MSU。** 若 WSUS 只提供 CAB，在获准访问外网的设备上核对上方 Catalog UpdateID，从[微软下载列表](https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137299)选择 Windows 11 26H2 x64 对应的 MSU。确认文件大小、SHA-256 和微软签名，再按企业流程导入。程序不会自动向公网发起请求。

**Obtaining an MSU manually.** If WSUS offers only a CAB, use an approved internet-connected device to confirm the [Microsoft Update Catalog entry](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=556e7fdd-6b2b-432a-a4ae-380165dabd0e) and choose the corresponding Windows 11 26H2 x64 MSU from [Microsoft's download list](https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137299). Check size, SHA-256 and the Microsoft signature before importing via the enterprise process. The client never initiates public internet requests.

**核验依据。** 对照微软签名的 `wsusscn2.cab`（包时间 `2026-12-14T20:18:24Z`，SHA-256 `9807CDF383991D4332BA07171FE7ACF98C25877D9D060FD1335FBB454AFF784F`）的父子关系和文件记录，并对本例的完整 Catalog MSU 及解出的 CAB 分别计算大小和摘要。SHA-1 仅用于定位。离线包记录无法证明任一内网 WSUS 已审批或缓存文件。

**Evidence.** The Microsoft-signed `wsusscn2.cab` snapshot identified above provided the parent and child identities and file records. Sizes and digests were calculated separately for the Catalog MSU and its extracted CAB. SHA-1 is used only for lookup. Offline records cannot establish approval or caching on a specific WSUS server.

本版[内置目录](../../src/nemes_local/wsus-catalog.json)按客户端或服务器、Build 和 KB 共列 53 项（52 项 MSU、1 项 EXE），其中 48 项关联了额外的 WSUS 身份（37 项 CAB、10 项 MSU、1 项 EXE）。其余 5 项涉及 `KB5143899`、`KB5143901` 和 `KB5124010`，没有预置 WSUS 文件映射。条目数包含跨版本重复的 KB。请在目标 WSUS 实测客户端分组、审批、文件位置和下载校验。

The [embedded catalog](../../src/nemes_local/wsus-catalog.json) contains 53 product, build and KB combinations (52 MSUs and one EXE). Of these, 48 have additional WSUS identities, covering 37 CABs, 10 MSUs and one EXE. The remaining five entries involve `KB5143899`, `KB5143901` and `KB5124010` without pinned WSUS mappings. Counts include KBs repeated across builds. Verify client groups, approvals, file locations and download integrity on the intended server.

## 2.5.0 双漏洞证据与 WSUS 排障 / Evidence by CVE and WSUS troubleshooting

### 判定边界 / Assessment criteria

Rust 和 PowerShell 首屏分别列出 `Decision.Framework` 和 `Decision.IIS` 的补丁状态与利用迹象。对照 [Rust 关联规则](../../src/nemes_local/incident.rs)与 [PowerShell](../../scripts/check-nemesiis.ps1) 复核以下条件。每项保留 `IncidentState`、`CoverageState`、`IncidentAdvice` 和证据索引，即使事件早于修复或当前组件已卸载也应查看。

Rust and PowerShell show patch status and signs of exploitation separately for `Decision.Framework` and `Decision.IIS` on the first screen. Review the [Rust rules](../../src/nemes_local/incident.rs) and [PowerShell implementation](../../scripts/check-nemesiis.ps1) against the criteria below. Check each `IncidentState`, `CoverageState`, `IncidentAdvice` and evidence reference, including earlier activity on hosts since patched or decommissioned as web servers.

| 核对项 / Check | 判定依据 | Evidence and limits |
| --- | --- | --- |
| 请求 / Requests | W3C、HTTPERR 以同一条记录内的组合特征筛查。ASP.NET 1309 可补充 .NET 请求。普通资源处理程序、单一会话标记或引号不会单独触发告警。 | Evaluate combinations within one W3C or HTTPERR record. ASP.NET 1309 adds .NET request evidence. Ordinary resource handlers, isolated session markers and isolated quotes alone do not raise an alert. |
| .NET · CVE-2026-142748 | 同一有效 Sysmon 工作进程 GUID 内，60 秒内按顺序出现三次去重 VB 编译、任一业务页的 `App_Web_*.dll` 加载、独立异常子进程才构成强关联。重复记录、标识冲突、编译器兼作异常子进程均不满足。仅编译或加载后 10 秒内出现异常子进程，保留为复核线索。 | Strong evidence requires three distinct VB compiler launches, an `App_Web_*.dll` page assembly load across supported application pages, then an independent suspicious child, within 60 seconds on the same valid Sysmon worker GUID. Reject duplicates, conflicting identities or reuse of the compiler as the child. A suspicious child within 10 seconds of just compilation or a load warrants review. |
| IIS · CVE-2026-105519 | 从匿名敏感资源请求起 120 秒内，异常子进程后出现命中已知指标的外联。站点、工作进程 GUID 和非零 PID 均匹配时，可独立于 Defender 关联。仅有 PID 时，还需请求前 2 秒至请求后 120 秒内的专项 Defender 记录才能触发主机紧急复核。DNS、崩溃或单独 PID 均不够。 | Within 120 seconds after suspicious anonymous access to a sensitive resource, an unusual child must precede an outbound connection to a listed target. Matching site, worker GUID and nonzero PID allow correlation independently of Defender. With only a PID, urgent host review also requires an IIS-specific Defender event between two seconds before and 120 seconds after the request. DNS, crashes or a PID alone are insufficient. |
| 授权与密钥 / Access and keys | 仅针对可疑 W3C 记录核对敏感路径、GET、200 或 206、子状态为零或未记录。匿名用户增加授权线索，配置资源增加 MachineKey 间接风险。HTTPERR 不用于推断访问成功。 | For suspicious W3C entries check sensitive resource hints, GET, status 200 or 206 and zero or absent substatus. Anonymous access adds an authorization lead. Configuration resources indicate possible MachineKey risk. HTTPERR cannot establish application access. |
| Defender | 初筛 1116 至 1119 的相关家族，区分检测、处置与失败。IISNemes 和 NemesIIS 属于 .NET 线索，IISMemLeak、IISLeak、IISAuthBypass 属于 IIS 线索。蠕虫型 IISNemes 和相关 Convagent 变体只提供载荷背景。 | Separate detections, actions and failures in events 1116–1119. IISNemes and NemesIIS are .NET leads. IISMemLeak, IISLeak and IISAuthBypass are IIS leads. Worm detections for IISNemes and selected Convagent variants supply payload context. |
| 故障 / Failures | 核对来源和字段。Application Error 1000、WER 1001 限 IIS 工作进程故障，WAS 5002、5009、5011 提供应用池和进程状态。单独出现只列清单。 | Check providers and fields. Application Error 1000 and WER 1001 are limited to IIS worker failures. WAS 5002, 5009 and 5011 add pool and worker context. Isolated events remain inventory. |
| 历史网络 / Network history | 离线核对 Sysmon 3 外联、22 域名查询与 Security 5156 出站许可中的目标字段。仅工作进程命中计入 IIS 相关网络线索。其他或未知进程命中列清单。 | Compare Sysmon 3 outbound, Sysmon 22 DNS and Security 5156 permitted outbound destination fields offline. Only worker matches contribute IIS-related network leads. Other or unknown processes remain inventory. |
| 后续行为 / Later activity | 比对可疑落地文件、任务操作（4698、4702）、相关排除项变更（5007）和载荷告警。普通任务、计划变更或无时间的当前配置不能单独形成时序关联。 | Review suspicious files, task actions (4698, 4702), relevant exclusion changes (5007) and payload alerts. Ordinary maintenance and current settings without timestamps cannot establish a sequence. |

**入口关联 / Entry point attribution**

`SITE_LINKED` 要求 W3C 站点目录的编号与 Sysmon 父进程应用池对应的唯一站点一致。两项同时命中的请求不单独用于确认入口。.NET 还要求在首个编译事件之前或同时出现专项请求，状态为 2xx 或 500，请求到异常子进程不超过 120 秒。`HOST_ONLY` 表示主机需紧急复核，入口待确认。`UNVERIFIED` 表示线索不足，`NONE` 表示未建立关联。共享应用池、缺失标识及历史配置变动均限制归因。

`SITE_LINKED` requires the W3C site directory ID to match the unique site associated with the Sysmon parent worker's pool. Requests matching both CVEs do not establish an entry point. For .NET a specific request with status 2xx or 500 must precede or coincide with the first compiler event and fall within 120 seconds of the unusual child. `HOST_ONLY` warrants urgent host review with an unconfirmed entry point. `UNVERIFIED` indicates insufficient evidence and `NONE` indicates no correlation. Shared pools, missing identifiers and historical configuration changes limit attribution.

**结论限制。** 强关联触发 `CORRELATED`。精确命中已知恶意哈希也需紧急复核。两者均需独立核实入侵路径。时间窗口无法证明请求、站点和写入进程属于同一事件。工作进程 PID 可能复用。路径名称不能代替真实 ACL，匿名字段也无法还原应用内会话。核实授权、响应内容和密钥影响需另取应用审计证据。本机扫描不读取 MachineKey 或站点响应正文。

**Limits.** Strong evidence produces `CORRELATED`. An exact known-malicious hash match also warrants urgent review. Investigate the entry point independently in either case. Timing cannot bind a request, site and writer to a single incident. Worker PIDs can be reused. Path names do not describe actual ACLs and anonymous fields cannot reconstruct application sessions. Check application audits for authorization, returned data and key exposure. The local scan does not inspect MachineKey values or site response bodies.

### 如何核对计数 / How to reconcile counts

| 字段 / Field | 计数方式 | Counting rule |
| --- | --- | --- |
| `RequestCount` · `WeakCount` | 同一记录命中两项时分别计入两项，主机 `Counts.Request` 只计一次。孤立弱特征仅汇总。 | A record matching both CVEs contributes once to each and once to the host request total. Isolated weak markers are counted only. |
| `DefenderCount` · `CrashCount` | 统计专项 Defender 事件和 IIS 故障记录。多条记录可能来自同一次检测或故障。 | Counts relevant family events and IIS fault records. Multiple records may describe one detection or failure. |
| `AuthCount` · `KeyExposureCount` | 统计上述授权与配置资源提示，两项可重叠。 | Counts the access and configuration indicators above. Both can apply to a single request. |
| `ProcessCount` · `NetworkCount` | 按专项请求后 120 秒内的异常子进程和工作进程网络指标计数，网络包含 DNS。框架进程数取子进程匹配数和强弱编译关联总数的较大值。 | Counts suspicious children and worker network indicators, including DNS, within 120 seconds of a relevant request. The Framework process count uses the larger of matched children and total strong and partial compilation sequences. |
| `FollowOnCount` · `CorrelationCount` | 前者为请求后 300 秒内的后续行为。后者合计前者、120 秒内的进程、网络、对应家族和专项编译或故障匹配，以及强关联标记（0 或 1）。 | Follow-on activity uses a 300-second window after a request. Correlations include those matches, 120-second matches for child, network, related family and compilation or crash evidence, and a strong-correlation flag (0 or 1). |
| `EvidenceRefs` · `Links` · `Decision.HostLinks` | 每种时间关联保留首个匹配样例。主机层另列子进程、网络或载荷告警后 300 秒内的文件、任务或排除项关联。 | Keep the first example of each time match. Separately show host file, task and exclusion activity within 300 seconds of a child process, network match or payload alert. |

同一专项、同一种时序关系内，重叠请求窗口对同一后续记录只计一次。不同类别和两项专项可能重叠。**计数不能换算成成功利用次数。** 时间索引在明细截断前建立。每类最多保留 2,048 个时间点，超过后总数继续累计并产生 `TraceScope`，关联可能遗漏。无时间记录不参与时间匹配。

Overlapping requests count a later record once for each relationship within a CVE. Categories and CVEs can overlap. **Counts cannot measure successful exploits.** The timeline is built before report detail truncation. Each signal retains up to 2,048 timestamps. Further observations still count and produce a `TraceScope` gap. Some matches may be missed. Undated records cannot contribute to time matches.

未安装 Sysmon、Defender 或未启用 W3C 时，仅依据剩余证据评估，缺失的证据不能当作未发生。`NetworkScope`、`CrashScope`、`AuthScope` 和 `TraceScope` 描述覆盖限制，本身不触发紧急结论。`Update`、`Boot` 和 `DLL` 缺口单独影响修复核实。两项专项分别考虑适用的审计缺口。

When Sysmon, Defender or W3C is unavailable, assess the remaining sources and record gaps. Missing evidence cannot exclude prior activity. `NetworkScope`, `CrashScope`, `AuthScope` and `TraceScope` represent limitations and alone cannot trigger urgent review. `Update`, `Boot` and `DLL` gaps affect remediation evidence separately. Each CVE considers its relevant audit gaps.

### WSUS 连接与文件 / WSUS connectivity and content

- **机房列表 / IDC list** 在 GPUI 和 Win32 中，从其他工作目录启动程序。在 EXE 旁放置 UTF-8 的 `wsus-list.csv`，表头为 `idc,ip`，数据为 `华东一号,10.10.1.20`。分别测试有无 BOM。切换 IDC 只应填入对应 IP，并保留协议和自定义端口。核对没有网络请求、登记或 Windows 更新策略变更，仅 EXE 旁的 `wsus-list.csv` 可提供机房条目。

  Launch both GPUI and Win32 from another directory. Test UTF-8 `wsus-list.csv` beside the EXE with and without a BOM, using `idc,ip` and `华东一号,10.10.1.20`. Confirm that selecting an IDC fills only its IP, preserves the protocol and custom port, and makes no network request, registration or Windows Update policy change. Only `wsus-list.csv` beside the EXE may supply IDC entries.
- **只读 / Read-only** 核对 **应用** 仅本次运行有效。操作前后对比目录和文件摘要，确认没有创建或修改列表。

  Confirm that **Apply** affects only the current session. Compare the directory contents and file hashes before and after use to verify no list was created or modified.
- **手动输入 / Manual** 首项始终为“手动输入”。测试文件缺失、仅 ASCII 大小写不同的重复机房名、非私网 IPv4、域名或带协议、端口、路径的地址。列表不可用时仍应能手动输入 RFC 1918 私网 IPv4 或完整 DNS 域名。PowerShell 继续使用 `-WsusUrl`。

  Confirm that Manual always appears first. Test a missing file, names differing only in ASCII case, public IPs, DNS names and values containing a scheme, port or path. When the list is unavailable, confirm manual entry still accepts a private RFC 1918 IPv4 address or a fully qualified DNS name. PowerShell still uses `-WsusUrl`.
- **图形版 / Desktop** 地址窗口包含协议、IP 或域名、端口。新地址默认 HTTP 8530，会明文传输。具备 TLS 时建议使用 HTTPS。选 HTTP 或 HTTPS 分别填入 8530 或 8531，保留主机并允许手动修改端口。再次打开保留本次运行已应用的地址及自定义端口。

  Check the protocol, IP or hostname, and port fields. A new address defaults to cleartext HTTP 8530. Prefer HTTPS when TLS is available. Selecting HTTP or HTTPS fills 8530 or 8531, respectively, keeps the host and permits a custom port. Reopening restores the address and port applied for this session.
- **PowerShell / Rust CLI** 使用完整 URL。仅填 IP 或域名会被拒绝。HTTPS 8531 需明确指定，例如 `https://wsus.corp.example:8531`。URL 省略端口时，HTTPS 使用 443，HTTP 使用 8530。

  Both require a full URL and reject bare IPs or hostnames. For HTTPS 8531 specify `https://wsus.corp.example:8531`. An omitted port defaults to 443 for HTTPS and 8530 for HTTP.
- **测试连接 / Test connection** 仅对输入的私网 IP 或域名固定的一个私网 IPv4 和指定端口建立 TCP 连接，超时 8 秒。成功后调用同一地址的 `GetConfig`。修改协议、主机或端口清除已选例外和上次结果，无自动重试。

  Test TCP only on the entered private IP or one pinned private IPv4 for the hostname and the selected port, with an eight-second timeout. Call `GetConfig` on the same endpoint after success. Editing the protocol, host or port clears exceptions and the previous result without retrying.
- **错误定位 / Error visibility** 复核查询失败、下载部分失败和前置项未就绪的情况，核对界面自动滚动到可见错误。查询失败提供 `Downloads.Diagnostic`，文件级问题逐项核对 `Downloads.Items[]` 的 KB 和状态。

  Check automatic scrolling to visible errors on query failure, partial downloads and unmet prerequisites. Use `Downloads.Diagnostic` for failed queries and the KB and status in `Downloads.Items[]` for file issues.
- **服务端错误 / Server errors** 有可用文字时，优先显示保留原语言且有长度上限的摘录。查询失败检查 `Downloads.Diagnostic.ServerMessage`，文件失败检查对应的 `Downloads.Items[].ServerMessage`。分别核对 HTTP 状态行、SOAP Fault 的 `faultstring` 与 `detail.Message`、符合条件的简短纯文本和 IIS HTML 标题。

  When available, display a length-limited excerpt in its original language first. Check `Downloads.Diagnostic.ServerMessage` for query failures and `Downloads.Items[].ServerMessage` for file failures. Test the HTTP status line, SOAP Fault `faultstring` and `detail.Message`, eligible short plain text and IIS HTML titles separately.
- **无可用原文 / Unavailable excerpts** 服务端未提供文字、编码不支持或内容触发敏感信息过滤时，核对保留的状态和本地说明。超时且未收到响应时，应显示客户端诊断。禁止把本地说明当作服务端原文。

  Check the retained status and local guidance when the server omits text, the encoding is unsupported or sensitive content is filtered. A timeout before a response should yield client diagnostics. Keep client guidance distinct from server text.
- **仅限内部排障 / Internal use only** 验证整段响应、凭据和 Cookie 不会被回显。服务端文字不可信，检查其仅用于展示，不改变重试逻辑、包校验或安全判定。摘要仍可能含内部信息。请先提供阶段和错误码，分享必要摘录前须人工脱敏。

  Verify that full responses, credentials and cookies are excluded. Treat server text as untrusted and check that it never controls retries, package verification or the security verdict. Excerpts may still contain internal details. Provide the stage and error code first. Redact any necessary excerpt manually before sharing.
- **12175 / 12002** 在 HTTPS 8530 上遇到 12175，先核对 TLS 绑定。跳过证书验证无法启用 TLS。在 HTTPS 8531 上遇到 12002，区分连接、TLS 或发送超时及等待响应超时。SOAP 响应超时为 60 秒。请按阶段核对监听、防火墙、`WsusPool` 和 IIS 日志。

  For 12175 on HTTPS 8530, verify the TLS binding. Skipping certificate checks cannot enable TLS. For 12002 on HTTPS 8531, distinguish connection, TLS or send timeouts from response timeouts. The SOAP response timeout is 60 seconds. Check the listener, firewall, `WsusPool` and IIS logs at the corresponding stage.
- **旧版路径推测 / Historical path inference.** 2.5.0 的 [KB5137299](#wsus-kb5137299) 记录只有完整 Catalog MSU。若 `GetFileLocations` 未返回位置，旧版依据 [MS-WUSP §3.1.5.10 附注 57](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wusp/b8a2ad1d-11c4-4b64-a2cc-12771fcb079b) 推测同机内容库路径。`LocationSource=WSUS_CONTENT`、`NO_LOCATION` 伴随 404 或 410 仅说明推测路径无文件。2.6.0 移除此逻辑。

  The 2.5.0 entry for [KB5137299](#wsus-kb5137299) covered only the Catalog MSU. If `GetFileLocations` omitted a location, that release inferred a same-host content path using MS-WUSP §3.1.5.10, note 57. A 404 or 410 with `LocationSource=WSUS_CONTENT` and `NO_LOCATION` applied only to that inferred path. Version 2.6.0 removed this behavior.

## 2.4.3 WSUS 连接诊断与系统推荐 / WSUS diagnostics and system selection

| 场景 / Scenario | 预期结果 | Expected behavior |
| --- | --- | --- |
| 本机系统 / Local OS | 未扫描时也按服务器或客户端及 Build 推荐系统。同为 26100 时区分 Server 2025 与 Windows 11。可切换，未匹配时手动选。初始 KB 均未勾选。 | Suggest the local product and build before a scan. Distinguish Server 2025 and Windows 11 on build 26100. Allow changes and require manual selection for an unknown build. Start with no KBs checked. |
| 协议 / Protocol | 2.4.3 的单行图形地址框省略协议时默认 HTTPS 8531。2.5.0 已换为三行，首次默认 HTTP 8530。 | In the 2.4.3 single-field dialog, an omitted scheme implied HTTPS 8531. The three-row dialog in 2.5.0 starts with HTTP 8530. |
| 测试连接 / Test connection | 两个窗口均由用户主动触发。2.5.0 增加 TCP 测试后，仍仅调用 `GetConfig` 这一项 WSUS 接口。不发送客户端主机名或 ID，不取授权 Cookie，不下载文件。 | Both windows require explicit input. Since 2.5.0 a TCP check precedes `GetConfig`, still the only WSUS method used by the test. Omit the client hostname and ID, authorization cookies and file downloads. |
| 证书 / Certificates | 默认验证名称和信任链。优先使用证书 SAN 覆盖的完整域名，核对内网 CA 和时钟。单独测试证书名称错误和过期。 | Validate names and trust by default. Prefer the FQDN covered by the certificate SAN. Check the internal CA and clocks. Test a name mismatch and an expired certificate separately. |
| 跳过证书校验 / Skip certificate checks | 仅用户勾选后影响测试，应用后限当前地址和本次运行。编辑地址或重启程序后恢复校验。跳过校验不改变下载协议。 | The option affects the test only when explicitly selected. Apply scopes it to the current address and session. Editing or restarting restores validation. Skipping checks leaves the download protocol unchanged. |
| PowerShell | 支持 `-WsusUrl http://wsus.corp.example:8530`。`-SkipWsusCertificateCheck` 和 `-AllowWsusHttpContent` 仅配合显式 HTTPS 地址使用。 | Test an explicit HTTP URL with `-WsusUrl`. Use `-SkipWsusCertificateCheck` or `-AllowWsusHttpContent` only with an explicit HTTPS URL. |
| 完整版 / Full CLI | 支持 `--wsus-url http://wsus.corp.example:8530`。`--skip-wsus-certificate-check` 和 `--allow-wsus-http-content` 仅配合显式 HTTPS 地址使用。 | Test an explicit HTTP URL with `--wsus-url`. Use `--skip-wsus-certificate-check` or `--allow-wsus-http-content` only with an explicit HTTPS URL. |
| 失败定位 / Failure stage | 分别模拟 DNS、WinHTTP、HTTP 状态和 SOAP 故障。仅下载查询失败时记录 `Downloads.Diagnostic`，核对 `Stage`、`Code`、`Message` 和 `MessageEn`，不回显整段响应、凭据或 Cookie。2.5.0 的受限服务端摘录规则见上文。 | Simulate DNS, WinHTTP, HTTP status and SOAP failures separately. Only failed download queries should have `Downloads.Diagnostic`. Check the stage, code and bilingual messages. Exclude full responses, credentials and cookies. See the 2.5.0 excerpt rules above. |
| 文件来源 / File source | 默认要求协议、主机和端口均相同。HTTPS 源返回同主机 HTTP 8530 文件时默认显示 `HTTP_CONTENT_DISABLED`。勾选“允许同机 HTTP 8530 下载”可放行，元数据仍走 HTTPS。编辑地址会清除选项。跨主机文件始终为 `SOURCE_REJECTED`。 | Match protocol, host and port by default. For HTTPS, expect `HTTP_CONTENT_DISABLED` for same-host HTTP 8530 files unless **Allow HTTP content on port 8530** is selected. Metadata stays on HTTPS. Editing the address clears the option. Cross-host files always return `SOURCE_REJECTED`. |
| 下载校验 / Validation | 每种模式都禁止自动降级、跨主机和重定向，校验大小、SHA-256 和微软签名，不改更新策略。 | Block automatic downgrades, cross-host requests and redirects in every mode. Check size, SHA-256 and the Microsoft signature. Leave update policy unchanged. |
| 打开补丁目录 / Open packages | 按钮位于下载按钮旁。首次点击时按需在安全路径下创建 EXE 旁的 `Packages`，不生成报告。 | Place the button next to **Download patches**. Check the path and create `Packages` beside the EXE on first use if needed. Do not export a report. |

测试连接成功只表示可获取配置。仍需单独核对下载授权和完整包可用性。HTTP 流量可能被读取或篡改。跳过证书校验可能使冒充服务器的第三方获取下载请求中的主机名和客户端 ID。系统仍可能拒绝已吊销的证书。向管理员求助时先提供阶段和错误码，避免分享内网截图、完整报告或凭据。

A successful test confirms configuration access only. Verify download authorization and full package availability separately. HTTP traffic can be read or modified in transit. Skipping certificate checks may expose the hostname and client ID in download requests to a server impersonator. Windows may still reject revoked certificates. Share the stage and error code with administrators first. Keep internal screenshots, full reports and credentials private.

[排障步骤 / Troubleshooting](../../README.md#wsus-查询排障--wsus-troubleshooting) · [微软 WSUS TLS 配置指南 / Microsoft WSUS TLS guidance](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus#23-secure-wsus-with-the-tls-protocol)

## 2.4.2 手动选包与地址预览 / Manual selection and address preview

[GPUI](../../release/nemes-local/ui.rs) 和 [Win32](../../release/nemes-local/compat.rs) 共用[地址窗口](../../release/nemes-local/address.rs)和[选包窗口](../../release/nemes-local/picker.rs)。复核两个窗口时分别检查以下场景。

[GPUI](../../release/nemes-local/ui.rs) and [Win32](../../release/nemes-local/compat.rs) share the [address dialog](../../release/nemes-local/address.rs) and [package picker](../../release/nemes-local/picker.rs). Check these scenarios in both interfaces.

| 场景 / Scenario | 预期结果 | Expected behavior |
| --- | --- | --- |
| 按钮 / Button | 未扫描、未检出漏洞、上次下载为 `READY` 时，空闲窗口仍能打开“下载补丁”。未填地址时先打开地址窗口。 | **Download patches** works when idle, including before scanning, after a pass or after `READY`. An unset server opens the address dialog first. |
| 地址 / Address | 2.4.2 采用单行输入和三栏预览。协议、地址和端口见 2.5.0 说明，仍仅限 RFC 1918 私网 IPv4。 | Version 2.4.2 used one input with a three-part preview. See 2.5.0 above for protocol, host and port. RFC 1918 private IPv4 restrictions still apply. |
| 手动选包 / Manual selection | 核对目标系统及 Build，仅请求勾选的 KB。前置包可单选。已安装或本机不适用的更新也可选择。 | **Download selected** requests the exact KBs checked for the target OS and build. Prerequisites can be selected separately. Local installation and applicability do not filter manual choices. |
| 本机缺项 / Missing updates | 仅扫描确认有可下载项时提供“下载缺项”。复核安装记录和前置条件，跳过已覆盖的更新。 | **Download missing** is offered for an actionable scan plan. Recheck installation records and prerequisites, and skip covered updates. |
| 离线与报告 / Offline and reporting | 取消选包、修改或应用地址、扫描和复查均离线。下载不改写 `Decision.Plan`、风险、重启证据或退出码，不自动导出报告。 | Canceling, editing or applying the address and scanning stay offline. Downloads preserve `Decision.Plan`, risk, reboot evidence and the exit code. Report export remains explicit. |

## 2.4.1 独立下载按钮 / Separate download button

扫描在本机生成补丁及前置包计划。有可下载项时，`Downloads.State` 和各待下载项的 `State` 为 `PLANNED`。自 2.4.2 起，**下载补丁** 打开选包窗口。指定 WSUS 地址后，PowerShell 和完整版命令行默认下载本机缺项。2.6.0 起 PowerShell 也支持 `-WsusQueryOnly`。

Scans plan packages and prerequisites locally. With eligible packages, `Downloads.State` and the `State` of each item awaiting download are `PLANNED`. From 2.4.2, **Download patches** opens the picker. PowerShell and the full CLI download missing updates by default when given a WSUS address. Starting with 2.6.0, PowerShell also supports `-WsusQueryOnly`.

## 2.4.0 直接查询内网 WSUS / Direct intranet WSUS queries

所有入口[默认离线](../../README.md#内网下载--wsus-downloads)。**下载缺项** 以 `Decision.Plan.MissingKBs` 为起点，按系统版本、产品类型及[内置目录](../../src/nemes_local/wsus-catalog.json)核对替代包与前置包。重新读取 QFE 和 CBS，必要时检查系统修订号或服务堆栈版本。已满足的前置条件跳过下载，待核实或失败的必需前置项会阻止对应包下载。**下载所选** 按指定 KB 精确匹配内置目录，不自动添加前置包或替代包。

All editions [default to offline](../../README.md#内网下载--wsus-downloads). **Download missing** starts from `Decision.Plan.MissingKBs`. The [embedded catalog](../../src/nemes_local/wsus-catalog.json) identifies replacements and dependencies by Windows build and product. The tool rechecks QFE and CBS and, where relevant, the OS revision or servicing stack. Satisfied prerequisites need no download. An uncertain or failed required prerequisite blocks its dependent package. **Download selected** matches exact catalog entries without automatically adding prerequisites or substitutions.

2.4.0 的 [WSUS 客户端](../../src/nemes_local/wsus.rs)按 MS-WUSP §3.1.5.2–4、§3.1.5.10 依次调用 `GetConfig`、`GetAuthorizationCookie`、`GetCookie` 和 `GetFileLocations`。只用内置摘要查询位置。服务器可能记录主机名和客户端 ID。沿用有效的 `SusClientId`，否则生成临时 UUID。2.4.0 不调用 WUA、不改更新策略、不登记计算机、不上报扫描结果。2.6.1 起可明确允许按需登记本机。文件来源、大小、摘要和微软签名由[下载模块](../../src/nemes_local/transfer.rs)核验。

The 2.4.0 [WSUS client](../../src/nemes_local/wsus.rs) used the four MS-WUSP operations above to request file locations by known digest. The server may log the hostname and client ID. The client reuses a valid `SusClientId` or generates a temporary UUID. Version 2.4.0 did not call WUA, change update policy, invoke `RegisterComputer` or send scan reports. Version 2.6.1 adds optional on-demand registration. The [transfer module](../../src/nemes_local/transfer.rs) verifies the source, size, digests and Microsoft signature.

协议测试使用模拟响应。上线前请在目标 WSUS 按实际协议验证证书、客户端接口及适用的完整 CAB、MSU 和 EXE 下载。仅元数据可用时，按[操作指南](../../release/nemes-local/START-HERE.txt)核对下载状态。

Protocol tests use simulated responses. Before rollout, verify certificates, client services and applicable full CAB, MSU and EXE downloads using the protocols configured on the intended WSUS server. If only metadata is available, review the download status in the [operator guide](../../release/nemes-local/START-HERE.txt).

## 2.3.0 组件适用性与按需导出 / Component scope and on-demand export

先确认 IIS Web 服务、.NET Framework 3.5 和 4.x 的安装状态。仅为适用的组件列出基线，按已确认的替代关系合并。已覆盖、明确缺失和待核实分别列出。缺少关键证据时，数量未知与零项有明确区别。即使两项漏洞均不适用，仍保留独立的入侵线索判定。

Check the IIS web service and .NET Framework 3.5 and 4.x independently. Include only applicable baselines and merge verified replacements. Report covered, missing and unverified updates separately. An unknown total is distinct from zero. Evidence of compromise is assessed even if neither CVE applies.

桌面版扫描结果保留在内存中。点击“生成并查看报告”或按 F8 后，才创建本次报告目录，写入 HTML、JSON 和 CSV 并打开 HTML。关闭或重新扫描会丢弃未导出的结果。PowerShell 和命令行版本仍自动导出。

The desktop app keeps scan results in memory. Select **Generate and view report** or press F8 to create the report folder, save HTML, JSON and CSV, and open the HTML report. Closing or rescanning discards unsaved results. PowerShell and command-line checks still export automatically.

## 2.2.0 补丁关系与独立判定 / Update relationships and independent checks

基线采用 [MSRC 2026 年 12 月 CVRF](https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec) 的 12 月 16 日快照。完整对照表及处置步骤见[双语指南第 5、6 节](../../release/nemes-local/START-HERE.txt)。

The baseline uses the 16 December 2026 MSRC snapshot. Sections 5 and 6 of the [operator guide](../../release/nemes-local/START-HERE.txt) list the packages and remediation steps.

| 核查项 / Check | CVE-2026-142748 | CVE-2026-105519 |
| --- | --- | --- |
| 更新来源 / Servicing | [12 月 8 日 .NET Framework 更新 / December 8 .NET updates](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update) | [12 月 10 日 IIS 带外更新 / December 10 Windows updates](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) |
| 版本证据 / Version | 已安装分支的 System.Web.dll 和工作进程加载记录。System.Web.dll per branch and worker load records. | Windows 产品、Build 和 UBR。Windows product, OS build and update revision. |
| 安装与启动 / Timing | `Updates[]`、`Restart` | `IISUpdates[]`、`IISRestart` |
| 独立判定 / Verdict | `Decision.Framework` | `Decision.IIS` |

`Decision.Plan.KBs` 和 `Decision.Plan.Count` 给出标准补丁组合与数量，具体缺项取决于已有更新和有效替代包。两项分别核对当前安装和更新时序。先按前置包要求分阶段重启，常规修复完成后再整机重启。使用 `Decision.Risk`、`Decision.RiskEn` 和 `Decision.ExitCode` 汇总。旧字段 `Decision.PatchState` 仅表示 .NET 状态。无 IIS Web 服务时仍需核实 .NET，且不能忽略告警。

Compare the standard package list and count in `Decision.Plan` with installed updates and verified replacements to identify missing items. Each check verifies current registration and installation order. Follow prerequisite reboot instructions, then reboot the host after the standard fixes. Aggregate using `Decision.RiskEn` and `Decision.ExitCode`. Legacy `Decision.PatchState` reflects .NET alone. Even without Windows IIS, verify .NET and review any alerts.

### Build 14393 前置核查 / Build 14393 prerequisite checks

[KB5134786](https://support.microsoft.com/help/5134786) 和 [KB5143581](https://support.microsoft.com/help/5143581) 要求已装 [KB5062560](https://support.microsoft.com/help/5062560) 或适用的后续累积更新。微软建议先装 [KB5134638](https://support.microsoft.com/help/5134638) 或后续服务堆栈更新（SSU）。其[文件版本](https://go.microsoft.com/fwlink/?LinkId=2390816)为 `10.0.14393.9773`，高于下列最低要求。

KB5134786 and KB5143581 require KB5062560 or a later applicable cumulative update. Microsoft recommends KB5134638 or a later SSU first. Its file version `10.0.14393.9773` exceeds the minimum versions below.

对照[微软离线扫描目录](https://learn.microsoft.com/en-us/windows/win32/wua_sdk/using-wua-to-scan-for-updates-offline)的签名快照（本文记录的 `2026-12-14T20:18:24Z` 版），检查 x64 父、子更新的 `Prerequisites` 和对应 Detectoid 的 `IsInstalled`。在线目录会更新，复核时记录所用快照日期和摘要。

Check the x64 parent and child prerequisites and the matching Detectoid rules in the Microsoft-signed `wsusscn2.cab` snapshot dated `2026-12-14T20:18:24Z` identified above. Microsoft refreshes the download, so record the snapshot date and digest when repeating this check.

| 检查项 / Check | Detectoid UpdateID | 最低版本 / Minimum |
| --- | --- | --- |
| KB5134786、KB5143581 的系统版本 / OS for both targets | `37e8543b-fc3d-41a7-824c-d167fcc149ac` | `14393.8246` |
| Server 2016 目标包的 SSU / Server target SSU | `8b031147-1af6-460c-b9c5-fc3fd195d738` | `10.0.14393.7692` |
| Windows 10 1607 目标包的 SSU / Client targets | `865e1f0e-93e6-4b26-b2a1-b8e5c18240b5` | `10.0.14393.9503` |

[KB5062560 的安装说明](https://support.microsoft.com/help/5062560)另要求在安装该中间累积更新前，Server 2016 和 Windows 10 1607 均已有 KB5062799（SSU `14393.8232`）或更新的 SSU。对照低 UBR 下的 8231 和 8232 边界。已满足系统版本的机器仍按上表核对目标包。

When KB5062560 itself is needed, its installation instructions require KB5062799 (SSU `14393.8232`) or later for both products. Test 8231 and 8232 on older OS builds. Keep the target-specific thresholds above for systems that already meet the OS floor.

系统版本取 `CurrentVersion\UBR`。独立核对 `ServicingStackRevision`，它来自 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\Winners` 下原生架构的 `microsoft-windows-servicingstack` 项中 `10.0` 的默认值。拒绝其他 Build、格式错误或缺失的值。只读到补丁登记、已下载文件或暂存包时，不能推断堆栈已生效。

Check the OS UBR independently. Verify the active SSU revision against the default value of the native architecture’s servicing stack `10.0` key under `Winners`. Reject malformed values and values from another build. Registration, downloaded files and staged packages alone cannot establish the active revision.

在管理员权限、适用目标包确认缺失且证据完整无冲突时，对照 Rust 和 PowerShell 的 `Decision.IIS.InstallReadiness`（KB5143581）和 `Decision.Framework.InstallReadiness`（KB5134786 对应组件仍旧）。以下为回放验收用例。真实 Server 2016 的安装与重启仍需隔离验证。

Use elevated replay cases with a confirmed missing applicable target and consistent evidence. Compare Rust and PowerShell results for IIS (KB5143581) and for a below-baseline .NET component serviced by KB5134786. Actual Server 2016 installation and reboot still require lab validation.

| x64 系统 / System | UBR | SSU 修订号 / Revision | 预期 / Expected |
| --- | --- | --- | --- |
| 两者 / Both | 8245 | 任意或未知 / Any or unknown | `NEEDS_LCU` |
| Server 2016 | 8246 | 7691 | `NEEDS_SSU` |
| Server 2016 | 8246 | 7692 | `SSU_RECOMMENDED` |
| Windows 10 1607 | 8246 | 9502 | `NEEDS_SSU` |
| Windows 10 1607 | 8246 | 9503 | `SSU_RECOMMENDED` |
| 两者 / Both | 8246 | 未核实 / Unverified | `UNKNOWN` |
| 两者 / Both | 8246 | 9772 | `SSU_RECOMMENDED` |
| 两者 / Both | 8246 | 9773 | `PREREQS_MET` |

两项前置均缺失时，核对本机缺项计划的顺序为 KB5134638 → KB5062560 → 目标包。已达系统版本门槛时跳过 KB5062560，仍检查 SSU 下限。仅缺 KB5137295 时不附加这两个前置包。以上状态均不能证明漏洞已修复。

With both prerequisites missing, check the local plan for KB5134638 → KB5062560 → target. Skip KB5062560 when the OS meets the floor and still check the SSU. Neither prerequisite applies to KB5137295 alone. Readiness does not establish remediation.

### 如何核对替代记录 / How to check supersedence

1. **Build 14393.** [KB5134786 文件清单](https://go.microsoft.com/fwlink/?LinkId=2391715) 与 [KB5143581 文件清单](https://go.microsoft.com/fwlink/?LinkId=2392239) 中 System.Web.dll 的 2.0.50727.8990 和 4.7.4152.0 版本及 SHA-256 相同。[微软更新目录](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=4f10afd9-b74f-4bf2-a41c-bba78b7188f6)列明 KB5143581 替代 KB5134786。对 .NET 4.8，仍须核对 [KB5137295](https://support.microsoft.com/help/5137295) 和 4.8.4813.0。
   The two Microsoft file lists contain identical hashes for the fixed CLR 2 and earlier CLR 4 files. KB5143581 covers the old system package on this build. .NET 4.8 still requires its own package and file check.
2. **Windows 11.** 更新目录的“程序包详细信息”列出 [KB5143899](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=81212b30-5f54-4b3f-8131-49f1625db979) 替代 KB5143579（24H2、25H2、26H2），[KB5143901](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=8832a53e-2f6a-4f7b-9694-c8d33ad14e5f) 替代 KB5143578（26H1）。这些关系仅用于 Windows 更新。
   Microsoft Update Catalog package details show the superseded Windows KBs. Check the corresponding .NET package separately.
3. **热补丁 / Hotpatch.** [KB5143587](https://support.microsoft.com/help/5143587) 和 [KB5143588](https://support.microsoft.com/help/5143588) 可免重启生效。按适用系统、当前登记和精确的 Build.UBR 识别。缺信息时核对部署回执。普通累积更新和 .NET 的重启要求保持独立。
   Use hotpatch status only with matching current registration and exact OS revision. Check deployment records when uncertain. Verify ordinary Windows and .NET reboot requirements separately.

[阿里云修复指引](https://help.aliyun.com/zh/security-center/use-cases/asp-net-vulnerability-cve-2026-142748-remediation-best-practices#title-fix-sas) 涵盖 CVE-2026-142748 的云端检查、手动修复和临时缓解。程序提供操作说明，不调用云平台。常规更新后的重启按[微软联合公告](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)核实。WAF、云防火墙、目标框架和应用池回收均不能直接作为修复证据。

Alibaba Cloud guidance covers cloud assessment, manual remediation and temporary protection for CVE-2026-142748. These are operator steps. The local checker follows Microsoft reboot guidance. WAF rules, perimeter controls, a runtime target change or pool recycling alone cannot establish remediation.

## 2.1.2 补丁后重启 / Verifying a reboot after installation

2.1.1 在 QFE 日期空缺时会丢弃已配对的安装时序。[KB5137299](https://support.microsoft.com/help/5137299) 回归样例覆盖 Windows 11 26H2、.NET 4.8.1、无 IIS、组件达标、无异常线索的主机。有效的安装事件对早于开机时，两版应给出 `BEFORE_BOOT`、`VERIFIED`、`PATCHED` 和“通过 / Pass”（退出码 0）。历史审计缺口另列。

Version 2.1.1 discarded paired installation evidence when the QFE date was missing. The KB5137299 regression covers Windows 11 26H2 with .NET 4.8.1, no IIS, fixed components and no alerts. A valid pair before boot results in Pass (exit 0) in both editions. Historical coverage remains separate.

**QFE 未提供可用日期时**，只有本机清单确认当前已安装、最近的事件 43 和 19 直接匹配同一 KB、更新标识及修订号、记录号和时间顺序一致，且成功早于整机启动时，才用这对事件确认已重启。采集不全、证据冲突、后续失败或重试都会阻止这项判断。支持直接读取中文日期，如 `2026年12月9日`。QFE 原日期缺失时仍留空。对于月日顺序有歧义的日期，只在发布日期至采集日之间有唯一合理读法时才采用。

**If QFE has no usable date**, the checker requires current QFE registration and a matching latest start (43) and success (19) for the exact KB, update ID and revision. Record IDs and timestamps must increase, and success must precede boot. Incomplete collection, conflicts, subsequent failures or retries prevent this fallback. The checker also accepts dates written in Chinese, such as `2026年12月9日` (9 December 2026). A missing QFE date stays blank. Ambiguous numeric dates are resolved only when exactly one interpretation falls between release and collection.

## 2.1.1 逐项核对 / Findings

| 检查项 / Area | 2.1.0 复核 / Review | 2.1.1 变更及边界 / Changes and limits |
| --- | --- | --- |
| [启动与报告](README.md) / Startup | 打开窗口就采集，首次无法选择天数。Collection started on launch. | 就绪后按需开始，可先选 7、14、30、90 天。Each GUI waits for input and offers four lookbacks. |
| [图形设备](../../release/nemes-local/platform.rs) / Graphics | 先启动 GPUI，软件适配器也可能成功。GPUI could start on a software adapter. | 启动前按渲染器顺序核实 DXGI 适配器和 D3D11 功能，排除软件、远程和 Basic Render Driver。硬件不明时直接走 Win32，保留初始化失败回退。Only verified hardware starts GPUI. Uncertain or unsupported graphics use Win32 controls. |
| [Defender](../../src/nemes_local/persistence.rs) | 主动调用配置提供程序。A management provider was queried. | 先查服务，复核运行后仅查可见注册表项。工具不会启动 Defender。历史日志单独读取，未安装或停用时，通道缺失或留存不足仅限制覆盖度。Two active service checks gate read-only registry access. No service start. Windows event history remains independent. Missing history on inactive hosts affects coverage only. |
| [IIS 配置](../../src/nemes_local/iis.rs) / IIS | 已区分服务、角色和 W3C。数字配置与 ETW 目标未完全覆盖。Service and logging were separate. Some numeric modes and ETW targets were missed. | 核对数字枚举与继承。仅 ETW 标为缺口，文件与 ETW 并用时读文件。The checker reads file logs when configured and flags ETW-only sites. It does not read ETW traces. |
| [更新时序](../../src/nemes_local/host.rs) / Updates | 已核实当前登记并按适用 KB 判断。无日期的登记可能和旧成功事件组合，同日总包时间也可能被当成子包时间。An older success or bundle timestamp could be assigned to the current installation. | 缺少登记日期、仅有同日总包、只有启动日之后的日期均保留待核实。需核实匹配的更新标识、修订号与开始、成功顺序才提示待重启。Date and bundle ambiguities remain unverified. Pending requires matching start and success records after boot. |
| [运行版本](../../src/nemes_local/process.rs) / Loaded version | 已区分磁盘和加载证据。旧进程迟写的加载记录或不同 CLR 的版本存在错配风险。Late records and mismatched CLR branches could distort the result. | 核对加载时刻、进程生命周期、标识、路径和 CLR。缺失或冲突时运行版本待核实，保留独立的重启结论。Missing or inconsistent load evidence leaves the runtime unknown. |
| [进程关联](../../tests/nemes-process.json) / Process correlation | 已校验工作进程标识和时序。普通命令的多段参数仍可能拼成风险线索。Unrelated arguments could jointly trigger an alert. | 区分程序与参数，拒绝身份冲突。合成样例中，6 条正常命令由 6 条进程告警、1 条关联告警降为 0，另 3 组预期关联仍命中。Six benign commands no longer produce alerts. Three positive controls still correlate. |
| [文件与请求](../../tests/nemes-files.ps1) / Files and requests | 已区分注释、已知哈希和一般清单。无代码标记的说明文字可能误报，部分截断行未计入缺口。Plain text and incomplete rows were edge cases. | 强化服务端代码区和 W3C 列校验，保留响应子状态。区分独立站点与已扫描子目录。Stricter code context and W3C validation, with response substatus and overlapping directory checks. |
| [覆盖和结论](../../tests/nemes-decisions.json) / Coverage | 首屏已有六项结果。超大程序和缺少可选查询字段的范围限制不明显。Some scope limits were hard to see. | 在“缺口”和 JSON 中显示计数。这些范围限制可与补丁达标并存。缺失实际审计来源、预算耗尽等仍须补证。Scope limits remain visible independently of patch status. Review unavailable audit sources and exhausted budgets. |

## 仍需外部验证 / Remaining work

- **事件归因。** Defender 事件按记录展示，尚未依检测标识和资源完整还原处置过程。站点、应用池、写入进程与加载记录还不能稳定串成完整证据链。单一时间窗口、请求状态、文件哈希或变更记录均不足以证明利用成功。
  **Attribution.** Defender records are individual observations. Linking detection IDs and resources through remediation, and linking sites, pools, writers and loaded modules, remain open.
- **数据完整性。** 缺少可靠进程标识时不拼接紧急结论。不同记录号的重复活动仍可能重复计数。内置哈希仅涵盖已登记的样本。报告不导出完整命令行、请求查询值或密钥。
  **Completeness.** Missing identities limit correlation. Duplicate activities with distinct record IDs may still be counted. The local hash list covers only registered samples.
- **更新来源。** 使用本地 QFE、CBS、Windows Update 事件和启动记录。尚未串联完整 WUA 历史、Setup 事务或经过验证的补丁平台回执。证据不全时请逐项核查 `Updates[].BootRelation` 和 `IISUpdates[].BootRelation`。不要因证据不足反复重启。
  **Update sources.** Full WUA history, Setup transactions and verified deployment receipts are outside the current evidence set. Check unresolved KBs against authoritative deployment records.
- **验收范围。** Windows Server 2022、2025 的自动化覆盖真实角色、服务、站点、普通文件和编译。GUI 工作流运行于 2022。回放用例没有安装补丁或执行整机重启。2016、2019、混合位数应用池以及真实安装、卸载、重启仍需隔离环境验证。
  **Validation.** The Windows workflows exercise IIS and normal compilation. Update scenarios use replay. Server 2016 and 2019, mixed-bitness pools and actual servicing cycles need separate lab validation.
- **准确率。** 合成反例仅验证确定的判定规则。生产精确率、召回率、每百台误报数和未知比例需在独立、经人工确认的样本集上分系统和日志覆盖率统计。
  **Accuracy.** Synthetic regressions do not establish production precision, recall, false positives per 100 hosts or unknown rates. Measure these with independently labeled data by OS and audit coverage.

[双语指引 / Guide](../../release/nemes-local/START-HERE.txt) · [Windows 验证脚本 / Windows verification](../../tests/windows-nemesiis.ps1) · [微软 IIS 日志配置 / Microsoft IIS logging](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/sites/site/logfile/) · [微软处置指引 / Microsoft guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)
