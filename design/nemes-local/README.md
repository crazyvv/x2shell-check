# NemesIIS Local · Windows 桌面版 / Desktop edition

[下载独立版 / Download](https://github.com/crazyvv/x2shell-check/releases/tag/nemes-local-v2.2.0) · [操作与判读 / Operator guide](../../release/nemes-local/START-HERE.txt)

2.2.0 的首屏同时显示综合结论、CVE-2026-142748（.NET Framework）和 CVE-2026-105519（Windows IIS）。先看两项补丁与重启，再核对线索和采集覆盖。详见[补丁对照与处置 / Update comparison and actions](../../release/nemes-local/START-HERE.txt)。

Version 2.2.0 shows the overall verdict and both CVEs together. Check each update and its reboot status before reviewing incident indicators and coverage.

下方为 2.1.x 版 GPUI 操作示意，使用虚构的 WEB-LAB-01 数据。新版增加了第二项漏洞判定，Win32 兼容窗口的布局也有差异。

The screenshots illustrate the earlier 2.1.x GPUI workflow with synthetic WEB-LAB-01 data. The current version adds the second CVE. The native Win32 window has a different layout.

## 开始扫描 / Start scan

确认管理员权限后，窗口等待操作。选择 7、14、30 或 90 天，点击 **开始扫描 / Start scan**。就绪时也可以直接按 Enter。关闭待命窗口不会创建报告或给出通过结论。

Approve elevation and choose a lookback of 7, 14, 30 or 90 days. Click **Start scan** or press Enter in the ready window. Closing before a scan creates no report or pass result.

![开始前选择回溯天数 / Select the lookback before scanning](start.png)

## 查看结果 / Read the result

![未安装 IIS、已更新且已重启的通过示例 / Sample pass with IIS absent and reboot verified](overview.png)

在新版中，此类主机的 IIS 判定为“不适用 / NOT_APPLICABLE”。首屏将磁盘版本与实际加载版本、入侵线索与采集覆盖分别展示。示例主机没有安装 IIS Web 服务器或 W3SVC，适用的 .NET 补丁和整机重启均已核实，也没有需复核线索。**通过 / Pass** 表示本机整改条件已满足。历史审计缺口仍保留在“缺口”页，供运维人员继续核实。

The updated IIS verdict for this example is NOT_APPLICABLE. Separate fields show on-disk and loaded versions, incident assessment and coverage. The sample host has no IIS web server or W3SVC. Its applicable .NET updates and reboot are verified, with no findings to review. **Pass** confirms local remediation. Historical gaps remain available for follow-up.

| 标签 / Tab | 用途 / What to review |
| --- | --- |
| 本机 / Host | 分别核对 IIS 组件、W3SVC 和 W3C 日志。Check components, the web service and logging separately. |
| 修复证据 / Updates | 核对两项更新、启动顺序、系统与 DLL 版本。Check both update records, reboot order, OS and DLL versions. |
| 线索 / Findings | 普通清单单列，预览最多 20 条留存线索。Inventory is separate. Preview up to 20 retained findings. |
| 缺口 / Gaps | 查看采集不全的原因及补证方法。Review missing evidence and how to obtain it. |

## 启动与复查 / Launch and rescan

默认回溯 30 天。开始后按钮停用，避免重复扫描。窗口逐步显示当前阶段和耗时。写完全部三个报告文件后才显示结果。检查期间可以最小化，结束后可关闭。

The default lookback is 30 days. Scan controls are unavailable during a check. The window shows the active stage and elapsed time. It displays the result once all three files are written. Minimize during collection and close after it finishes.

![四个检查阶段 / Four stages](progress.png)

点击 **回溯 / Days** 在 7、14、30、90 天之间循环切换。点击 **重新检查 / Rescan** 才会应用新天数。每次检查在 EXE 旁生成独立报告目录。底部按钮可复制路径、打开目录或查看完整 HTML 报告。向下滚动查看详细记录，也可用 Tab、Shift+Tab、Enter、Page Up、Page Down、Home 和 End。

Cycle through **Days** to select 7, 14, 30 or 90 days. **Rescan** applies the selection. Each run creates its own folder beside the EXE. Use the bottom bar to copy the path, open the folder or read the full HTML report. Scroll for details or use the keyboard.

![采集缺口和核对建议 / Coverage gaps and next steps](gaps.png)

## 运行环境 / Desktop requirements

独立版使用 [Zed GPUI 0.3.0](https://github.com/zed-industries/gpui) 和 Direct3D 11。Rust 在后台线程读取本机数据，窗口与报告读取同一份判定。检查无需 PowerShell 或网络。启动时先核实本机 DXGI 硬件和 D3D11 功能。只有软件或远程适配器、硬件不可用、无法确认或初始化失败时，使用原生 Win32 控件。点击“回溯”切换四档天数，手动扫描后可查看摘要、复查或打开报告。请在有桌面的 Windows x64 系统上运行。

The standalone edition uses GPUI 0.3.0 and Direct3D 11. A Rust worker reads local data. The window and reports share one assessment. The check requires neither PowerShell nor network access. The app checks DXGI hardware and D3D11 capabilities first. Software or remote adapters, missing or unverified hardware support and initialization failures lead to native Win32 controls with the same four lookbacks. Start the check manually, review the summary, rescan or open the report. Run it in a Windows x64 desktop session.
