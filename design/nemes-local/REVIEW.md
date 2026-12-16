# 本机自查复核 / Local check review

对照 [2.1.0 专项源码](https://github.com/crazyvv/x2shell-check/tree/nemes-local-v2.1.0) 和 2.1.1 的实现及回归样例。**补丁是否达标、是否有入侵线索、能否归因于特定漏洞是三个问题。** 本机报告能提供前两项证据。即使命中紧急规则，也要独立核实执行与入侵途径。

This review compares the 2.1.0 source with the 2.1.1 implementation and regression cases. Patch compliance, signs of compromise and attribution are separate questions. Verify execution and the entry point independently, including for critical findings.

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
- **更新来源。** 使用本地 QFE、CBS、Windows Update 事件和启动记录。尚未串联完整 WUA 历史、Setup 事务或经过验证的补丁平台回执。证据不全时请逐项核查 `Updates[].BootRelation`。不要因证据不足反复重启。
  **Update sources.** Full WUA history, Setup transactions and verified deployment receipts are outside the current evidence set. Check unresolved KBs against authoritative deployment records.
- **验收范围。** Windows Server 2022、2025 的自动化覆盖真实角色、服务、站点、普通文件和编译。GUI 工作流运行于 2022。回放用例没有安装补丁或执行整机重启。2016、2019、混合位数应用池以及真实安装、卸载、重启仍需隔离环境验证。
  **Validation.** The Windows workflows exercise IIS and normal compilation. Update scenarios use replay. Server 2016 and 2019, mixed-bitness pools and actual servicing cycles need separate lab validation.
- **准确率。** 合成反例仅验证确定的判定规则。生产精确率、召回率、每百台误报数和未知比例需在独立、经人工确认的样本集上分系统和日志覆盖率统计。
  **Accuracy.** Synthetic regressions do not establish production precision, recall, false positives per 100 hosts or unknown rates. Measure these with independently labeled data by OS and audit coverage.

[双语指引 / Guide](../../release/nemes-local/START-HERE.txt) · [Windows 验证脚本 / Windows verification](../../tests/windows-nemesiis.ps1) · [微软 IIS 日志配置 / Microsoft IIS logging](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/sites/site/logfile/) · [微软处置指引 / Microsoft guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)
