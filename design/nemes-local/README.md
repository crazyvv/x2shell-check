# NemesIIS Local · Windows 桌面版 / Desktop edition

[下载独立版 / Download](https://github.com/crazyvv/x2shell-check/releases/tag/nemes-local-v2.5.0) · [操作与判读 / Operator guide](../../release/nemes-local/START-HERE.txt)

2.5.0 的首屏同时显示综合结论，以及 CVE-2026-142748（.NET Framework）和 CVE-2026-105519（Windows IIS）各自的修复状态和利用迹象。先看本机适用及缺失的 KB，再核对重启、线索和采集覆盖。详见[补丁对照与处置 / Update comparison and actions](../../release/nemes-local/START-HERE.txt)。

Version 2.5.0 shows the overall verdict alongside remediation and exploitation indicators for each CVE. Check applicable and missing KBs for this host, then review reboot status, incident indicators and coverage.

下方为 2.1.x 版 GPUI 操作示意，使用虚构的 WEB-LAB-01 数据。新版增加了第二项漏洞判定，以及“WSUS 地址”和“下载补丁”两个独立按钮，报告按钮及 Win32 兼容窗口布局也有变化。

The screenshots illustrate the earlier 2.1.x GPUI workflow with synthetic WEB-LAB-01 data. The current version adds a second CVE, separates **WSUS** and **Download patches**, and changes the report button. The native Win32 window has a different layout.

## 开始扫描 / Start scan

确认管理员权限后，窗口等待操作。选择 7、14、30 或 90 天，点击 **开始扫描 / Start scan**。就绪时也可以直接按 Enter。关闭待命窗口不会创建报告或给出通过结论。

Approve elevation and choose a lookback of 7, 14, 30 or 90 days. Click **Start scan** or press Enter in the ready window. Closing before a scan creates no report or pass result.

![开始前选择回溯天数 / Select the lookback before scanning](start.png)

## 可选的 WSUS 下载 / Optional WSUS downloads

GPUI 和 Win32 窗口空闲时，**下载补丁** 始终可用。无需先扫描。即使本机未检出漏洞或上次已显示 `READY`，也可以为其他服务器下载补丁。

In GPUI and Win32, **Download patches** is available whenever the window is idle. You can prepare packages for another server before scanning, after a clean scan or after a previous download returned `READY`.

### 设置地址 / Set the address

点击 **WSUS 地址**。尚未设置地址时，**下载补丁** 也会打开此窗口。GPUI 和 Win32 使用相同的三行设置。**新地址默认 HTTP 8530，传输为明文。** 服务器已启用 TLS 时建议选择 HTTPS。

Select **WSUS**. **Download patches** also opens this dialog when no address is set. GPUI and Win32 share three fields. **New addresses default to HTTP 8530, which sends traffic in cleartext.** Prefer HTTPS when TLS is available.

| 行 / Row | 设置示例 | Example |
| --- | --- | --- |
| 1 · 协议 / Protocol | 选择 HTTP 或 HTTPS。切换时保留已有 IP 或域名。 | Select HTTP or HTTPS. Switching keeps the existing IP or hostname. |
| 2 · IP 或域名 / IP or hostname | 仅填 `wsus.corp.example` 或私网 IPv4。不要附带协议、端口、路径或凭据。 | Enter just `wsus.corp.example` or a private IPv4. Omit the scheme, port, path and credentials. |
| 3 · 端口 / Port | 切换到 HTTP 自动填 8530，切换到 HTTPS 自动填 8531。可手动指定 1 至 65535 的端口，例如 8443。 | Switching to HTTP fills 8530 and switching to HTTPS fills 8531. You can then enter a port from 1 to 65535, such as 8443. |

**应用** 保存本次运行的设置，再次打开时保留所选协议、地址和端口。**取消** 保留原设置，**清空** 删除设置。修改连接地址会清除旧测试结果和两项传输例外。填写或切换协议不会联网。仅支持 RFC 1918 私网 IPv4。

**Apply** saves the protocol, host and port for this session and restores them when you reopen the dialog. **Cancel** keeps the previous settings and **Clear** removes them. Editing the endpoint clears the previous test result and both transport exceptions. Typing and switching protocols stay offline. Only RFC 1918 private IPv4 addresses are supported.

PowerShell 和完整版 Rust 命令行仍使用[完整 URL](../../README.md#内网下载--wsus-downloads)。使用 HTTPS 8531 时须显式填写 `https://wsus.corp.example:8531`。独立图形版无需参数。

PowerShell and the full Rust CLI still require a [full URL](../../README.md#内网下载--wsus-downloads). For HTTPS 8531 enter `https://wsus.corp.example:8531` explicitly. The standalone desktop app takes no arguments.

### 测试连接 / Test connection

1. 优先填写 WSUS 证书使用者备用名称（SAN）覆盖的内网完整域名。使用 IP 时，证书需要匹配的 IP SAN。若名称正确仍有 TLS 错误，请核对内网 CA 信任链、证书有效期和客户端与服务器的时间。

   Prefer the internal fully qualified domain name covered by the WSUS certificate's Subject Alternative Name (SAN). An IP requires a matching IP SAN. If the name matches but TLS fails, check the internal CA trust chain, certificate validity and both clocks.
2. 点击 **测试连接**。先测试输入的私网 IP 或为该域名固定的一个私网 IP 和所选端口，TCP 超时 8 秒。连通后仅向同一地址调用 `GetConfig`。测试不发送本机名称和客户端 ID，不请求授权、不下载文件。配置可读时仍需单独核实下载权限及包可用性。

   Select **Test connection**. The app checks TCP on the entered private IP or one pinned private IP for the hostname, using the selected port and an eight-second timeout. It then calls only `GetConfig` on the same endpoint. It sends no client name or ID and does not request authorization or download files. A readable configuration leaves download permissions and package availability untested.
3. 测试失败时，查看可用的服务端摘要，再按[阶段和错误码](../../README.md#wsus-查询排障--wsus-troubleshooting)区分 WinHTTP、HTTP 和 SOAP 问题。若连接超时、没有收到服务端响应，请以本地诊断为准。

   If the test fails, review any server excerpt and use the [stage and code](../../README.md#wsus-查询排障--wsus-troubleshooting) to distinguish WinHTTP, HTTP and SOAP errors. If the connection times out before a response arrives, use the local diagnostics.

| 测试提示 / Result | 如何处理 | What to check |
| --- | --- | --- |
| HTTPS 8530 · 12175 | 该端口通常为 HTTP。请核对是否启用 TLS。跳过证书校验不能启用 TLS。 | Port 8530 often serves HTTP. Check for a TLS binding. Skipping certificate checks cannot enable TLS. |
| HTTPS 8531 · 12002 | 区分 TCP 不通、连接或 TLS 超时和响应超时。若请求已发送，请核对 `WsusPool`、`ClientWebService` 和 IIS 日志。SOAP 响应超时为 60 秒。 | Distinguish TCP failure, a connection or TLS timeout and a response timeout. If the request was sent, check `WsusPool`, `ClientWebService` and IIS logs. The SOAP response timeout is 60 seconds. |

### 选择连接方式 / Connection options

选择 HTTPS 时，默认只接受同主机、同端口的 HTTPS 文件。下列两项默认关闭，应用后仅对本次运行的当前地址有效。编辑地址会清除两项。

When HTTPS is selected, the app accepts HTTPS files on the same host and port by default. Both options below are off by default. Once applied, they last for this address and session. Editing the address clears both.

**跳过证书校验** 会影响测试和下载。请优先修复证书。跳过校验时无法可靠确认服务器身份，冒充 WSUS 的第三方可能在下载时获取主机名和客户端 ID。系统仍可能拒绝已吊销的证书。

**Skip certificate checks** affects testing and downloading. Fix the certificate first. Without reliable server authentication, a party impersonating WSUS could capture the hostname and client ID during download. Windows may still reject revoked certificates.

**允许同机 HTTP 8530 下载** 适用于 HTTPS 查询成功、WSUS 返回同主机 HTTP 8530 文件地址而出现 `HTTP_CONTENT_DISABLED` 的情况。开启后只额外允许该来源，元数据仍走 HTTPS。若显示 `SOURCE_REJECTED`，请核对完整 MSU 的协议、主机、端口和路径。

**Allow HTTP content on port 8530** covers the common case where an HTTPS query succeeds but the same host serves files over HTTP on port 8530, causing `HTTP_CONTENT_DISABLED`. This option permits that additional source only. Metadata still uses HTTPS. For `SOURCE_REJECTED`, check the protocol, host, port and path of the full MSU.

选择 HTTP 时，两项 HTTPS 选项均不可用，只允许同主机同端口的 HTTP 文件。HTTP 流量可能被读取或篡改。通过 HTTP 查询时，下载请求中的主机名和客户端 ID 也会暴露。

Selecting HTTP disables both HTTPS options. Only HTTP files on the same host and port are allowed. HTTP traffic can be read or modified in transit. HTTP queries also expose the hostname and client ID during downloads.

### 选择下载方式 / Choose packages

选包窗口按本机 Windows 产品类型（服务器或客户端）和 Build 选中匹配的系统，标记为 **本机推荐**。无需先扫描，可以切换系统。若显示 **请选择系统**，请手动选择。程序不会自动勾选 KB。

The picker selects the matching Windows product type (server or client) and build and marks it **Recommended**, even before a scan. Switch systems as needed. If you see **Select a system**, choose one manually. All KBs start unchecked.

- **下载所选** 可按目标系统和 Build 勾选具体 KB，包括本机已安装或不适用的补丁。请自行勾选所需前置包。程序仅获取所选包，不自动追加前置包或改用替代包。

  **Download selected** retrieves the exact KBs you check for the target system and build, even if already installed or inapplicable here. Select any required prerequisites yourself. The app makes no automatic additions or substitutions.

- **下载缺项** 仅在本机扫描有可下载的缺项时显示。程序复核安装记录，跳过已覆盖的更新，下载仍缺失的补丁和必要前置包。`PLANNED` 表示已列入计划、尚未下载。

  **Download missing** appears when the local scan finds eligible missing updates. The app rechecks installation records, skips covered updates and downloads outstanding updates and required prerequisites. `PLANNED` means a package is still awaiting download.

只有点击 **测试连接** 或确认下载才会联系 WSUS。扫描、复查、输入或应用地址、选包和取消均离线。下载时 WSUS 可能记录主机名和客户端 ID。下载不改变本机适用性判定或漏洞结论。

Only **Test connection** and confirmed downloads contact WSUS. Scanning, rescanning, editing or applying the address, selecting packages and canceling stay offline. WSUS may log the hostname and client ID during download. Downloads leave the host's applicability checks and security verdict unchanged.

点击 **下载补丁** 旁的 **打开补丁目录** 可查看 EXE 旁的 `Packages`。首次打开时按需在安全路径下创建目录，不生成报告。所有模式都禁止自动降级、跨主机和重定向。仅保存通过大小、SHA-256 和微软签名校验的完整 MSU。下载不修改更新源、不安装、不重启，也不会自动导出报告。详见[操作指南](../../release/nemes-local/START-HERE.txt)。

Select **Open packages** beside **Download patches** to view `Packages` next to the EXE. The first click creates the folder if needed after checking the path, without exporting a report. All modes block automatic downgrades, cross-host requests and redirects. The app saves full MSUs only after checking the size, SHA-256 and Microsoft signature. Downloading leaves the update source unchanged and never triggers installation, a reboot or report export. See the [operator guide](../../release/nemes-local/START-HERE.txt).

### 定位下载失败 / Locate a download failure

下载失败或部分失败时，窗口会自动滚动到错误位置。先看具体 KB 和状态。`WSUS_ERROR` 查看查询阶段和错误码。`INCOMPLETE` 查看失败项及其前置包，`BLOCKED` 需先解决缺失的前置条件。出现 `HASH_ERROR` 或 `SIGNATURE_ERROR` 时，该包未通过完整性或签名校验，不应使用。

If some or all downloads fail, the window scrolls to the error. Start with the affected KB and status. For `WSUS_ERROR` review the query stage and error code. For `INCOMPLETE` inspect each failed item and prerequisite. For `BLOCKED` resolve the unmet prerequisite first. Avoid packages marked `HASH_ERROR` or `SIGNATURE_ERROR` because integrity or signature checks failed.

有可用消息时，优先查看 **服务端原文 / Server response**。程序保留原语言。 摘要可能来自 HTTP 状态行、SOAP Fault 的 `faultstring` 或 `detail.Message`、简短纯文本或 IIS HTML 标题。导出后，可在 `result.json` 查 `Downloads.Diagnostic.ServerMessage`（查询失败）或 `Downloads.Items[].ServerMessage`（文件失败）。服务端响应、编码、长度限制和敏感内容过滤会影响可显示的文字。无摘要时仍可核对客户端错误码或文件状态。

When available, review **Server response** first. The excerpt keeps the original language. It can come from the HTTP status line, SOAP Fault `faultstring` or `detail.Message`, short plain text or an IIS HTML title. After export, check `Downloads.Diagnostic.ServerMessage` for a query failure or `Downloads.Items[].ServerMessage` for a file failure in `result.json`. The response, encoding, length limit and filtering determine how much text can be shown. Without an excerpt, check the client error code or file status.

**仅供内部排障。** 程序不回显整段响应，会省略识别出的凭据、Cookie 等敏感内容。服务端文字不可信，不参与重试或判定。不要按其中的提示执行操作。先向管理员提供阶段和错误码，确需分享摘要时请人工脱敏。

**For internal troubleshooting only.** The app omits full responses and detected sensitive content such as credentials and cookies. Server text is untrusted and cannot trigger retries or affect the verdict. Do not act on instructions in it. Send the administrator the stage and error code first. Redact excerpts manually before sharing.

例如 `KB5137299` 在内置目录中只有一个 x64 完整包。请管理员核对产品 `Windows 11, version 26H2`、分类 `Security Updates` 和实际文件缓存。当 `GetFileLocations` 成功却缺少候选摘要位置时，程序按内置摘要查同源内容库。只有推导地址返回 404 或 410，才可能再查已经明确允许的同机 HTTP 8530。不会自动切换更新源。

For example, the catalog has one full x64 package for `KB5137299`. Ask the administrator to check the `Windows 11, version 26H2` product, the `Security Updates` classification and the cached file. When `GetFileLocations` succeeds without a location for any candidate digest, the app checks the same-origin content store by built-in digest. Only a 404 or 410 there permits an additional check on explicitly allowed same-host HTTP 8530. The update source stays unchanged.

| 文件状态 / File status | 查看项 | What to check |
| --- | --- | --- |
| `NO_LOCATION` | 查询未提供位置，允许的内容库也未找到文件。核对同步、缓存及摘要。 | No advertised location and no file at the permitted store locations. Check synchronization, cache and digest. |
| `ACCESS_DENIED` | 文件返回 401 或 403，核对内容目录权限。 | File access returned 401 or 403. Check content permissions. |
| `MISSING` | 返回的文件地址报 404 或 410，核对缓存和路径。 | The advertised file URL returned 404 or 410. Verify the cache and path. |

## 查看结果 / Read the result

![未安装 IIS、已更新且已重启的通过示例 / Sample pass with IIS absent and reboot verified](overview.png)

在新版中，此类主机的 IIS 判定为“不适用 / NOT_APPLICABLE”。首屏将磁盘版本与实际加载版本、入侵线索与采集覆盖分别展示。示例主机没有安装 IIS Web 服务器或 W3SVC，适用的 .NET 补丁和整机重启均已核实，也没有需复核线索。**通过 / Pass** 表示本机整改条件已满足。历史审计缺口仍保留在“缺口”页，供运维人员继续核实。

The updated IIS verdict for this example is NOT_APPLICABLE. Separate fields show on-disk and loaded versions, incident assessment and coverage. The sample host has no IIS web server or W3SVC. Its applicable .NET updates and reboot are verified, with no findings to review. **Pass** confirms local remediation. Historical gaps remain available for follow-up.

2.5.0 分别识别 .NET Framework 3.5、4.x 和 IIS Web 服务。仅安装 3.5 时选择对应的 3.5 更新，共存时分别核对两个分支。已确认缺少某组件时，该项不要求补丁。安装情况不明时保留待核实。两项均不适用时，适用与缺失数量均为 0。

Version 2.5.0 checks .NET Framework 3.5, 4.x and the IIS web service separately. It selects the matching update for 3.5 alone and checks both branches when they coexist. A confirmed absence removes that requirement. Uncertain installation evidence needs review. Both applicable and missing counts are zero when neither CVE applies.

导出后，在 `result.json` 的 `Decision.Plan` 中，`KBs` 是本机适用组合，`CoveredKBs` 为已确认安装的实际更新。请按 `MissingKBs` 安排补丁并复核 `UnverifiedKBs`。`MissingCount` 为 `null` 表示缺失数量尚未核实。即使缺失为 0，也要确认版本和重启。

In the exported `result.json`, `Decision.Plan.KBs` gives the applicable package set and `CoveredKBs` lists verified installations. Schedule the packages in `MissingKBs` and investigate `UnverifiedKBs`. A null `MissingCount` means the total is unknown. Check versions and reboot even when zero packages are missing.

| 标签 / Tab | 用途 / What to review |
| --- | --- |
| 本机 / Host | 分别核对 IIS 组件、W3SVC 和 W3C 日志。Check components, the web service and logging separately. |
| 修复证据 / Updates | 核对适用更新、启动顺序、系统与 DLL 版本。Check applicable updates, reboot order, OS and DLL versions. |
| 线索 / Findings | 普通清单单列，预览最多 20 条留存线索。Inventory is separate. Preview up to 20 retained findings. |
| 缺口 / Gaps | 查看采集不全的原因及补证方法。Review missing evidence and how to obtain it. |

### 双漏洞利用迹象 / Exploitation indicators by CVE

在首屏分别看 `Framework` 与 `IIS` 两项。`PATCHED` 可以与 `REVIEW` 或 `CORRELATED` 同时出现。先保全紧急线索，再核对时间、发布记录、授权和实际执行情况。单独的可疑请求、成功响应、进程故障或 DNS 查询不能证明入侵。

Read the `Framework` and `IIS` entries separately on the overview. `PATCHED` can appear alongside `REVIEW` or `CORRELATED`. Preserve urgent evidence first, then check times, deployments, authorization and actual execution. An isolated suspicious request, success status, worker failure or DNS lookup cannot prove compromise.

- **.NET** 核对请求、相关 Defender 记录、编译与页面程序集加载顺序及独立异常子进程。正常编译不会单独触发紧急结论。

  **.NET** checks requests, relevant Defender events, compilation and page assembly load order, and a distinct suspicious child. Normal compilation alone does not trigger urgent review.
- **IIS** 核对敏感资源访问、Defender 家族记录、工作进程外联，以及 WER、WAS 故障。出现 MachineKey 风险线索时，需另查实际授权和响应内容。工具不会读取密钥。

  **IIS** checks access to sensitive resources, Defender family events, worker network activity, and WER and WAS faults. A MachineKey indicator requires separate checks of actual authorization and response content. The tool does not read keys.

导出后查看 `Decision.Framework` 和 `Decision.IIS` 的 `EvidenceRefs`、`Links` 与 `IncidentAdvice`。同一请求可计入两个专项，主机只计一次。关联计数可能包含同一请求后出现的多项证据。弱特征只统计。缺少 W3C、Sysmon 或 Defender 时会使用其他可用证据并标出缺口。详见[关联条件与限制](REVIEW.md)。

After export, inspect `EvidenceRefs`, `Links` and `IncidentAdvice` under `Decision.Framework` and `Decision.IIS`. A request can appear in both CVE counts but counts once per host. One request may have several correlated observations. Weak markers are counted only. If W3C, Sysmon or Defender is unavailable, the tool uses remaining evidence and shows gaps. See [correlation criteria and limits](REVIEW.md).

## 启动与复查 / Launch and rescan

默认回溯 30 天。扫描期间可最小化窗口。扫描按钮暂时停用，窗口显示当前阶段和耗时。**扫描完成后，结果仅保留在内存中，窗口可直接查看。** 未导出就重新扫描或退出会丢弃本次结果。已下载的补丁包仍保留在磁盘上。

The default lookback is 30 days. During a scan, the window shows the current stage and elapsed time. You can minimize it while scan controls are disabled. **The app displays results from memory.** Rescanning or exiting without exporting discards the current results. Downloaded packages remain on disk.

![四个检查阶段 / Four stages](progress.png)

## 生成报告与重新检查 / Generate a report or rescan

如需保留本次结果，请在结果页点击 **生成并查看报告 / Generate and view report** 或按 **F8**。此时程序才在 EXE 旁新建独立子目录，写入 `result.json`、`summary.csv` 和 `report.html`，然后打开 HTML 报告。导出成功后，可用 **目录 / Folder** 或 **复制路径 / Copy path**。结果未变化时可直接重开报告。如需记录后续下载结果，请再次导出。新报告保存在另一子目录，先前的报告保持不变。

To keep the current results, select **Generate and view report** or press **F8** on the results screen. This creates a new folder beside the EXE, writes `result.json`, `summary.csv` and `report.html`, then opens the HTML report. After export, use **Folder** or **Copy path**. If the results are unchanged, repeating the action reopens the report. Export again after a download to save the updated results in a new folder. The earlier report stays intact.

点击 **回溯 / Days** 在 7、14、30、90 天之间循环切换。点击 **重新检查 / Rescan** 才会应用新天数。向下滚动查看详细记录，也可用 Tab、Shift+Tab、Enter、Page Up、Page Down、Home 和 End。

Cycle through **Days** to select 7, 14, 30 or 90 days. **Rescan** applies the selection. Scroll for details or use Tab, Shift+Tab, Enter, Page Up, Page Down, Home and End.

![采集缺口和核对建议 / Coverage gaps and next steps](gaps.png)

## 运行环境 / Desktop requirements

独立版使用 [Zed GPUI 0.3.0](https://github.com/zed-industries/gpui) 和 Direct3D 11。Rust 在后台线程读取本机数据，窗口与报告读取同一份判定。本机扫描全程离线，无需 PowerShell。启动时先核实本机 DXGI 硬件和 D3D11 功能。只有软件或远程适配器、硬件不可用、无法确认或初始化失败时，使用原生 Win32 控件。点击“回溯”切换四档天数，手动扫描后可查看摘要、按需生成报告或复查。请在有桌面的 Windows x64 系统上运行。

The standalone edition uses GPUI 0.3.0 and Direct3D 11. A Rust worker reads local data. The window and reports share one assessment. Local scans run entirely offline and require no PowerShell. The app checks DXGI hardware and D3D11 capabilities first. Software or remote adapters, missing or unverified hardware support and initialization failures lead to native Win32 controls with the same four lookbacks. Start the check manually, review the summary, generate a report on demand or rescan. Run it in a Windows x64 desktop session.
