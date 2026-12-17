# NemesIIS Local · Windows 桌面版 / Desktop edition

[下载独立版 / Download](https://github.com/crazyvv/x2shell-check/releases/tag/nemes-local-v2.4.0) · [操作与判读 / Operator guide](../../release/nemes-local/START-HERE.txt)

2.4.0 的首屏同时显示综合结论、CVE-2026-142748（.NET Framework）和 CVE-2026-105519（Windows IIS）。先看本机适用及缺失的 KB，再核对重启、线索和采集覆盖。详见[补丁对照与处置 / Update comparison and actions](../../release/nemes-local/START-HERE.txt)。

Version 2.4.0 shows the overall verdict and both CVEs together. Check applicable and missing KBs for this host, then review reboot status, incident indicators and coverage.

下方为 2.1.x 版 GPUI 操作示意，使用虚构的 WEB-LAB-01 数据。新版增加了第二项漏洞判定和 WSUS 地址按钮，报告按钮及 Win32 兼容窗口布局也有变化。

The screenshots illustrate the earlier 2.1.x GPUI workflow with synthetic WEB-LAB-01 data. The current version adds a second CVE and the WSUS address control, and changes the report button. The native Win32 window has a different layout.

## 开始扫描 / Start scan

确认管理员权限后，窗口等待操作。选择 7、14、30 或 90 天，点击 **开始扫描 / Start scan**。就绪时也可以直接按 Enter。关闭待命窗口不会创建报告或给出通过结论。

Approve elevation and choose a lookback of 7, 14, 30 or 90 days. Click **Start scan** or press Enter in the ready window. Closing before a scan creates no report or pass result.

![开始前选择回溯天数 / Select the lookback before scanning](start.png)

## 可选的 WSUS 下载 / Optional WSUS downloads

默认离线。GPUI 与 Win32 窗口都可在扫描前点击 **WSUS 地址**，在弹窗中填入可信内网地址，例如 `https://wsus.corp.example:8531`，点击 **应用**，再点 **开始扫描**。点击 **取消** 保留原设置，**清空** 恢复离线。关闭程序后地址设置失效。WSUS 可能记录主机名和客户端 ID。

The app starts offline. In either GPUI or Win32, select **WSUS** before scanning, enter a trusted intranet address such as `https://wsus.corp.example:8531`, select **Apply**, then **Start scan**. **Cancel** keeps the previous setting. **Clear** restores offline mode. The app forgets the setting on exit. WSUS may log the computer name and client ID.

启用后，程序列出确认缺失的 KB 和前置包，只从相同 HTTPS 主机和端口获取支持的完整 MSU。校验通过的包保存在 EXE 旁的 `Packages` 中。下载不触发报告导出、安装或重启。请独立核对综合结论和下载状态。详见[地址限制与结果判读](../../release/nemes-local/START-HERE.txt)。

When enabled, the app lists confirmed missing KBs and prerequisites. It retrieves supported full MSUs from the same HTTPS host and port and keeps verified packages in `Packages` beside the EXE. Downloading never triggers report export, installation or a reboot. Review download status separately from the verdict. See the [operator guide](../../release/nemes-local/START-HERE.txt) for address limits and status codes.

## 查看结果 / Read the result

![未安装 IIS、已更新且已重启的通过示例 / Sample pass with IIS absent and reboot verified](overview.png)

在新版中，此类主机的 IIS 判定为“不适用 / NOT_APPLICABLE”。首屏将磁盘版本与实际加载版本、入侵线索与采集覆盖分别展示。示例主机没有安装 IIS Web 服务器或 W3SVC，适用的 .NET 补丁和整机重启均已核实，也没有需复核线索。**通过 / Pass** 表示本机整改条件已满足。历史审计缺口仍保留在“缺口”页，供运维人员继续核实。

The updated IIS verdict for this example is NOT_APPLICABLE. Separate fields show on-disk and loaded versions, incident assessment and coverage. The sample host has no IIS web server or W3SVC. Its applicable .NET updates and reboot are verified, with no findings to review. **Pass** confirms local remediation. Historical gaps remain available for follow-up.

2.4.0 分别识别 .NET Framework 3.5、4.x 和 IIS Web 服务。仅安装 3.5 时选择对应的 3.5 更新，共存时分别核对两个分支。已确认缺少某组件时，该项不要求补丁。安装情况不明时保留待核实。两项均不适用时，适用与缺失数量均为 0。

Version 2.4.0 checks .NET Framework 3.5, 4.x and the IIS web service separately. It selects the matching update for 3.5 alone and checks both branches when they coexist. A confirmed absence removes that requirement. Uncertain installation evidence needs review. Both applicable and missing counts are zero when neither CVE applies.

导出后，在 `result.json` 的 `Decision.Plan` 中，`KBs` 是本机适用组合，`CoveredKBs` 为已确认安装的实际更新。请按 `MissingKBs` 安排补丁并复核 `UnverifiedKBs`。`MissingCount` 为 `null` 表示缺失数量尚未核实。即使缺失为 0，也要确认版本和重启。

In the exported `result.json`, `Decision.Plan.KBs` gives the applicable package set and `CoveredKBs` lists verified installations. Schedule the packages in `MissingKBs` and investigate `UnverifiedKBs`. A null `MissingCount` means the total is unknown. Check versions and reboot even when zero packages are missing.

| 标签 / Tab | 用途 / What to review |
| --- | --- |
| 本机 / Host | 分别核对 IIS 组件、W3SVC 和 W3C 日志。Check components, the web service and logging separately. |
| 修复证据 / Updates | 核对适用更新、启动顺序、系统与 DLL 版本。Check applicable updates, reboot order, OS and DLL versions. |
| 线索 / Findings | 普通清单单列，预览最多 20 条留存线索。Inventory is separate. Preview up to 20 retained findings. |
| 缺口 / Gaps | 查看采集不全的原因及补证方法。Review missing evidence and how to obtain it. |

## 启动与复查 / Launch and rescan

默认回溯 30 天。扫描期间可最小化窗口。扫描按钮暂时停用，窗口显示当前阶段和耗时。**扫描完成后，结果仅保留在内存中，窗口可直接查看。** 未导出就重新扫描或退出会丢弃本次结果。已下载的补丁包仍保留在磁盘上。

The default lookback is 30 days. During a scan, the window shows the current stage and elapsed time. You can minimize it while scan controls are disabled. **The app displays results from memory.** Rescanning or exiting without exporting discards the current results. Downloaded packages remain on disk.

![四个检查阶段 / Four stages](progress.png)

## 生成报告与重新检查 / Generate a report or rescan

如需保留本次结果，请在结果页点击 **生成并查看报告 / Generate and view report** 或按 **F8**。此时程序才在 EXE 旁新建独立子目录，写入 `result.json`、`summary.csv` 和 `report.html`，然后打开 HTML 报告。导出成功后，可用 **目录 / Folder** 或 **复制路径 / Copy path**。再次点击生成按钮或按 F8 会重新打开本次报告，无需重扫。

To keep the current results, select **Generate and view report** or press **F8** on the results screen. This creates a new folder beside the EXE, writes `result.json`, `summary.csv` and `report.html`, then opens the HTML report. After export, use **Folder** or **Copy path**. Repeating the action reopens the report without another scan.

点击 **回溯 / Days** 在 7、14、30、90 天之间循环切换。点击 **重新检查 / Rescan** 才会应用新天数。向下滚动查看详细记录，也可用 Tab、Shift+Tab、Enter、Page Up、Page Down、Home 和 End。

Cycle through **Days** to select 7, 14, 30 or 90 days. **Rescan** applies the selection. Scroll for details or use Tab, Shift+Tab, Enter, Page Up, Page Down, Home and End.

![采集缺口和核对建议 / Coverage gaps and next steps](gaps.png)

## 运行环境 / Desktop requirements

独立版使用 [Zed GPUI 0.3.0](https://github.com/zed-industries/gpui) 和 Direct3D 11。Rust 在后台线程读取本机数据，窗口与报告读取同一份判定。本机自查无需 PowerShell，默认离线。启动时先核实本机 DXGI 硬件和 D3D11 功能。只有软件或远程适配器、硬件不可用、无法确认或初始化失败时，使用原生 Win32 控件。点击“回溯”切换四档天数，手动扫描后可查看摘要、按需生成报告或复查。请在有桌面的 Windows x64 系统上运行。

The standalone edition uses GPUI 0.3.0 and Direct3D 11. A Rust worker reads local data. The window and reports share one assessment. Local checks run offline by default and require no PowerShell. The app checks DXGI hardware and D3D11 capabilities first. Software or remote adapters, missing or unverified hardware support and initialization failures lead to native Win32 controls with the same four lookbacks. Start the check manually, review the summary, generate a report on demand or rescan. Run it in a Windows x64 desktop session.
