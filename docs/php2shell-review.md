# PHP2Shell 检测判据与离线证据

本文件合并了原先的「检测逻辑复核」与「离线证据实验」两份说明：前者说明为什么不能照搬社区判据，后者说明离线规则与报告对比。日常使用流程见根目录 [README](../README.md)，这里只保留判据、证据边界和来源。

参考 `ikow/php2shell-poc` 2026-10-29 快照 `caffb96b0a165eb3796828a9a1dc7445ec7ff77d`，只阅读 scanner、detection 与文档，没有运行其 PoC 或 exploit；本项目独立实现下面的观察与校验，没有复制利用载荷。

## 判据不能直接照搬

| 社区实现中的推断 | 本项目采用的判据 |
| --- | --- |
| Apache → mod_php，nginx → FPM | 响应头不能确认 SAPI；用实际 Web 运行时报告、进程与模块证据复核 |
| 上传进度 POST 收到 PHPSESSID → handler active | 仅记 Cookie 名称线索。普通业务 session_start() 也可产生，不确认配置或漏洞 |
| 文件名标记在响应中出现 → session injection confirmed | 反射不是会话写入证明；本工具不做此推断、不指定 SID、不回读会话 |
| 空白 500、502、连接中断 → worker crash / patched | 代理、业务错误、限流均可产生；没有进程/日志证据不能确认 worker 崩溃或补丁 |
| PHP 版本达到基线 → PATCHED | 版本声明与实际实例、发行版回补、进程重启要分别核验，仍保留待核验 |
| EOL → no fix | 只证明上游停止支持；厂商或商业 LTS 回补需要单独证据 |
| 请求含默认上传进度字段 → exploitation attempt | 正常上传也可能使用它；IDS 告警需要上下文，不直接判恶意或漏洞 |
| 上传进度关闭 → 完整修复 | 只阻断部分路径，不替代官方修补与运行实例核验 |

## 已实现的观察流程

1. 管理员允许基础观察，开发者为本次任务勾选；程序固定策略与特征版本快照。
2. 做既有 GET/范围/DNS/TLS 检查，保留响应版本声明、上传表单和错误类别。挑战页/异常响应停止后续观察。
3. 可选提交单次小型普通文本文件及默认进度字段。无需也不接受自定义载荷、会话 ID、编码器或任意请求模板。
4. 仅记录 HTTP 状态与 Cookie 名称是否出现；同时保留 GET 基线是否已有 Cookie。反射、Cookie 和状态差异都不升级漏洞结论。
5. 由开发团队通过受保护的现有管理入口采集实际 Web SAPI、PHP 版本及选定 INI；与 CLI 配置分开。关联已提交主机材料、厂商补丁记录和 worker 重启状态。
6. 对照官方公告核对适用实例、回补修订和缓解范围；证据不足保持未知。已有内存、会话解码/销毁和文件包含错误文本只作为日志复核线索。

在线观察不能独立验证完整利用链或证明已修复；报告不会将 `exploitation_verified` 改为 true。本项目不实现会话固定、会话污染、LFI 执行、UAF、内存耗尽或故障注入。源码注释说明为什么不作这些推断，而不会补出利用链步骤。

## 可学习的防守代码

核心是分别保存事实和解释，不把相关信号升级成漏洞确认。等价的最小 Rust 表达如下：

```rust
let evidence = serde_json::json!({
    "session_cookie_observed": cookie_name_seen,
    "upload_progress_configuration": "unknown",
    "confidence": "low",
    "exploitation_verified": false,
    "next_step": "核对实际 Web INI、同一请求日志及官方修补包",
});
```

这里的 `cookie_name_seen` 只是响应中是否出现名称，不记录值。生产实现还保留时间、目标和连接 IP；不因该布尔值修改 CVE 判定。

## 防守规则的落地条件

项目提供的 Suricata/Sigma/ModSecurity/OpenResty 思路可用于已有流量及日志关联，但规则不应自动等同于漏洞确认。部署前需要本地语法校验、合法上传样本与告警样本回放、字段映射、TLS 解密位置、请求体截断范围和误报基线。访问日志通常不含请求体，不能假设 Sigma 规则能看到上传进度字段。默认进度字段可改名，攻击观察缺失不代表没有风险。PHP 子进程、会话文件事件和错误响应也需要关联同一实例及时间窗口，不能单独归因于某个 CVE。

本次没有修改或部署 WAF/IDS 规则，没有运行外部目标 PoC，也没有宣称其全部规则已验证。

## 离线证据实验

实现位于 `src/evidence_lab.rs`。模块只处理 `serde_json::Value` 和本地文件，不包含 HTTP 客户端、进程执行、PHP 调用或漏洞载荷生成逻辑。

### 六项规则

| ID | 规则 | 防止的误判 |
| --- | --- | --- |
| E1 | CLI 与 Web 运行时严格分离 | 本机 `php -v` 达到基线就认定 Web 已修复 |
| E2 | 版本只产生基线线索 | 响应或报告中的版本号被当作独立补丁证明 |
| E3 | 配置证据绑定运行时范围 | CLI 的 upload_progress / handler 被套用到 FPM 或 mod_php |
| E4 | SAPI 只约束链路适用面 | nginx、Apache 响应头或单个错误被当作 SAPI/漏洞证明 |
| E5 | 五类链路都列出缺失证据 | 单一 Cookie、500、表单或错误关键词补齐整条链 |
| E6 | 修复前后对比不升级为独立验证 | “字段变好”被写成“漏洞已修复” |

`x2shell-check offline-poc --json` 使用两份合成报告：修复前报告故意让 CLI 为 8.5.12、Web FPM 为 8.4.26，以验证 CLI 不能覆盖 Web；修复后 Web 为 8.4.27，并提供合成的公告、包修订、运行映像、worker 重启和后端覆盖声明。即使六项规则通过，输出仍保持 `patch_independently_verified: false`、`exploitability_confirmed: false`。

### 五类链路矩阵

`chain_matrix` 输出 A–E 五条记录，每条包含：

- `prerequisites`：必须同时成立的前置条件；
- `propagation`：只描述防守理解所需的数据或状态传播；
- `defenses`：优先处置与复核点；
- `missing_evidence`：当前材料尚未提供的证据；
- `status: incomplete` 与 `exploitation_verified: false`。

矩阵不接受远程响应作为 LFI、内存破坏、同一 worker 或命令执行证明。需要服务端代码审计、实际 Web 运行时、运行映像、进程/请求关联及受控测试环境材料。

### 报告输入与输出

`compare-reports` 接受顶层含 `runtime_observations` 的 `php-selfcheck-host/v1`，也能处理导入后的 `assessment.runtime_observations`。每份文件最大 1 MiB，根节点必须是 JSON 对象，运行时最多 128 条。

范围由 SAPI 决定：`cli`、`phpdbg` 始终归为 `cli_only`；`apache2handler`、`fpm-fcgi`、`cgi-fcgi`、`frankenphp`、`litespeed` 和 `cli-server` 归为 Web；其他值保持未知。输入中的自报 `scope` 不可覆盖该映射。

对比字段包括 Web 版本、版本基线、SAPI、upload_progress、serialize_handler，CLI 版本及修复材料完整声明。输出不修改输入报告，不连接目标，也不写入数据库。

## 来源

- PHP 官方：GHSA-w8hw-w9fx-j79w、GHSA-6wmf-4rv5-p3rp；
- `ikow/php2shell-poc`：`caffb96b0a165eb3796828a9a1dc7445ec7ff77d`，用于五类链路、判据与补丁边界的防守整理；
- `murrez/php2shell`：`7de30d56887d20e4bfc1b3f90b47f067917742c7`，借鉴 SAPI 分流、事件类别和条件展示；
- `spcaeo/php2shell-check`：`78afcd9b8d88e76549f5d2fc9d61e9f077fe081e`，借鉴逐项证据、受阻即未知和版本隐藏不猜测原则。

本模块为独立实现，没有复制或执行三个社区项目的利用载荷。社区结论不替代 PHP 官方公告和发行版厂商通告。
