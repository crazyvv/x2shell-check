# 与社区项目的能力对照

参考快照：Ta0ing/EMN_NemesIIS `7a1d626e9809dc1bcc7d608f94083c718068b5ba`（NemesIIS 专项）、ikow/php2shell-poc `caffb96b0a165eb3796828a9a1dc7445ec7ff77d`、murrez/php2shell `7de30d56887d20e4bfc1b3f90b47f067917742c7`、spcaeo/php2shell-check `78afcd9b8d88e76549f5d2fc9d61e9f077fe081e`。仅阅读源码与文档，没有运行其探测代码；以下实现为本项目独立编写，没有复制其利用载荷。

| 对方能力 | 本项目处理 |
| --- | --- |
| 单目标与批量评估 | 已有 CLI 单目标与页面最多 50 目标任务、全局/用户限流、当前用户隔离、管理员汇总 |
| 上传处理入口与表单发现 | 新增已有响应的有界表单提取、处理路径、文件字段与外部引用标识 |
| 上传及执行验证、扩展名绕过 | 页面提供鉴权、类型校验、隔离存储与执行权限复核建议 |
| SAPI 画像 | 已有主机进程、模块、PHP 命令与 Web 运行时报告；不凭 nginx/Apache 头推断 FPM/mod_php，不以故障请求识别 SAPI |
| 会话序列化处理器探测 | 新增 PHP 命令/Web 报告选定配置采集，以及响应已有错误文本识别；不操纵处理器、不污染会话 |
| OOM、worker 故障、时间异常 | 新增已有内存耗尽文本识别；不进行压力校准、堆喷射、worker 固定或故障注入；500/慢响应不能证明漏洞 |
| 自动 LFI 发现与利用链 | 新增已有文件包含错误分类供代码复核；不枚举敏感文件 |
| 严格 CVE 分类 | 继续使用本项目已核对的官方基线；对方 README 新增 CVE-2026-115560 及 8.2.36/8.3.37/8.4.28/8.5.13 基线本次未获官方来源核验，不纳入判定 |
| 自适应、ASLR、FPM 两阶段利用 | 不加入；本项目通过实际实例、厂商包修订和进程重启证据辅助复核 |
| 进度、结果落盘、结构化导出 | 已有任务状态、SQLite、JSON/CSV、规则版本追踪与审计；新增表单/错误可视化与 JSON 字段 |
| 代理轮换、身份伪装与 TLS 跳过 | 不加入代理轮换与身份伪装；可显式配置单个 `proxy` 或 `--proxy-env`，范围校验仍在发送前执行；注入原始请求保持直连 |
| 技术识别 | 已有 51 条内置规则，管理员可维护特征 JSON，按提交任务固定规则快照 |
| 五类漏洞链知识 | 知识页和 Rust `chain_matrix` 提供前置、传播、防守点及缺失证据；任何链均不由单一远程线索确认 |
| Web／CLI 范围 | 按实际 SAPI 强制分组；输入中的 scope 声明不能把 CLI 冒充为 Web |
| 修复前后报告 | 页面自动比较同一目标最近两份主机材料，CLI 可离线比较本地 JSON；变化不升级为独立验证 |

## NemesIIS（CVE-2026-142748）

参考实现 Ta0ing/EMN_NemesIIS（固定 `7a1d626e9809dc1bcc7d608f94083c718068b5ba`）对 IIS + 经典 ASP.NET 做「指纹识别 → 影响匹配 → PoC 注入验证」，注入阶段通过原始 socket 原样发送含 VB 源码、Unicode 引号与行分隔符的请求，让目标编译并执行代码。**本版本完整移植这三段能力**，按下表逐项对齐。

| 对方能力 | 本项目实现 |
| --- | --- |
| IIS / ASP.NET / CLR / Cookie / ViewState / 产品指纹 | `fingerprint`：只读本次响应头与已有页面标记；Cookie 只保留名称，不保留值 |
| 五档影响结论 | `impact_level`：`CONFIRMED` / `LIKELY` / `NOT_AFFECTED` / `UNKNOWN` / `UNREACHABLE`，附分支、修复线、来源与理由数组 |
| 3.5 分支 build 比较 | `2.0.50727.9192` 参考线；4.x 的 `4.0.30319` 一律标为补丁级别未知 |
| 4.6.2–4.8.1 修复线 | `4.7.4152.0` / `4.8.4813.0` / `4.8.9366.0`，4.8 与 4.8.1 以 build ≥ 9000 分界；Windows 11 26H2 用 `4.8.10011.0` |
| Release 键 → 分支（19 项） | `--nemes-versions` 文件支持 `host<TAB>release=528372` 折算分支 |
| 服务器侧 `mscorlib.dll` ProductVersion 导入 | `--nemes-versions`：每行 `host<TAB>版本`；不合规行直接报错而不静默跳过；站点结论与机器结论分开，非 ASP.NET 站点不改判 |
| 路径前置条件（`(X(A))` token、三点遍历） | `run_poc` 前三次请求：基线、`/(X(A))/page`、`/<填充>/.../page`，按状态码判定 生效/未生效/接受/拒绝/被拦截 |
| WinSxS 目录名枚举 | 内置 51 条 `aspnet_webadmin` 候选（与 `scripts/CVE-2026-142748/winsxs.txt` 同步；amd64 优先 → 现役 Server → 离线包 → netfx → arm64），`init` 写入配置，支持 `--nemes-winsxs` 覆盖；条目也可以是 `Windows/WinSxS/<dir>/default.aspx` 完整相对路径（对应 `--page-path`） |
| 批量目标文件与并发（`-in`/`-c`/`-poc-c`） | `--input targets.txt` 每行一个 URL，`--concurrency 1–32` 控制并发；Web 端任务内按 `nemes_concurrency` 分块并发，任务间由 workers 限流 |
| 目标展开（裸 IP / CIDR / IP 段 / `-ports`） | `--ports` 与 Web 端口框；IPv4 最多 /16、IPv6 最多 /112，跳过 IPv4 网络号与广播地址，单次展开上限 65536 个 URL；裸 IP 默认展开 10 个常用端口 |
| 注入技术（`--technique`） | `universal`（默认）、`page-cookieless`、`page`；`page` 按 250 字符填充并插入 `/..%20/` |
| 段长度上限（`--max-segment`） | 按参考实现校验**解码后**的注入段长度，默认 260；超限在发包前报错 |
| 固定 nonce（`--nonce`） | `--nemes-nonce` / Web「固定 nonce」；只保留字母数字，最多 64 位，便于复现 |
| 失败即停（`--stop-on-first`） | `--nemes-stop-on-first`；首个候选落点失败后不再尝试其余 WinSxS 目录 |
| 命令执行验证（`exec`） | `run_exec`：spawn 请求用 `X-C` 头启动 `cmd /c`，把 stdout/stderr 重定向到 `%TEMP%`，再以 `r.WriteFile` 读回；只有读到 `NEMESIIS-END` 才算 `EXEC_CONFIRMED`。CLI 为 `check --nemes-exec --nemes-exec-ack --nemes-exec-cmd` 或独立 `nemes-exec`，Web 需管理员允许且逐次勾选授权 |
| 读回重试（`--read-retries`） | `--read-retries 1–10` 与 `--read-delay` 毫秒；Web 表单同样可调 |
| 请求超时（`--timeout`） | `--nemes-timeout 1–120` 秒，作用于原始注入与执行请求；Web 表单与管理员策略同样可调 |
| 自定义前置页面（`-aspx`） | `--nemes-poc-page` 或策略 `nemes_poc.page`：同时决定前置探测与注入的应用前缀 |
| Host 头覆盖（`-hosthdr`） | `--nemes-poc-host` 或策略 `nemes_poc.host_header`，逐字节写入请求行下游的 `Host:` |
| 只打印请求模板（`-raw-dump`） | `--nemes-poc-dump` 输出整段请求（Host 用 `TARGET-HOST`、canary 用等长占位符）；结果里的 `nemes_iis.template` 给出同一模板的摘要 |
| 跳过 TLS 校验（`-k`，默认开） | `nemes_poc.insecure_tls` 默认 true；`--nemes-poc-verify-tls` 收紧为强制校验证书链 |
| 协议回退（`-fallback`，默认开） | 抓取阶段把实际成功的协议与 URL 写入 `effective_url`，注入沿用它，避免向错误端口发起请求；原始传输层回退时按另一种协议的默认端口连接，显式自定义端口保持不变。结果标记 `scheme_fallback`；`--no-fallback` 关闭 |
| 请求预算 | 被动判定只发一次 GET：PHP、Java/JVM、NGINX、Apache、IIS 全部复用同一响应，回归测试 `passive_scan_uses_one_response_for_all_specialties` 断言连接数为 1；只有授权注入、multipart 与上传进度观察会按需额外发请求 |
| 原始 socket 逐字节请求行 | `raw`：自建 HTTP/1.1，不经 reqwest / url 归一化；保留 `\`、`?`、`%E2%80%A8`、连续 `...`；chunked / Content-Length / EOF 三种正文，512 KiB 上限 |
| `Shared Sub New` 注入、`NEMESIIS-RCE` 回显、`X-NemesiIS` canary | `poc`：VB 源码以 `%E2%80%A8` 拼接、引号用 `%E2%80%9C/%E2%80%9D`；正文分两半写标记 + 主机名，响应头回写本次随机 canary；canary 或标记出现才算确认 |
| 判定分类与优先级 | `classify_injection` + `status_rank`：确认 > 疑似 > 被拦截 > 未复现；命中即停，reset/超时退避 800ms 重试一次 |
| 前置条件排查清单 | `hints`：按 cookieless / legacy / PATCHED / BLOCKED / SUSPECT 给出可执行排查项 |
| 本地演示与回归 | `nemes-lab <vuln\|patched\|core\|waf>` 起靶场；`nemes-self-test` 四种模式各跑一次注入验证，全部在 127.0.0.1 |
| Web 界面、历史库、CSV/JSON 导出 | 复用现有任务、SQLite、导出与管理员汇总，新增 `nemes_iis` 字段、专项卡片、请求明细、执行输出、停止按钮与最近 30 条任务历史 |

与参考实现的差异（均为安全边界，不减少能力）：

- 注入验证默认关闭，且需要**管理员允许**（`nemes_poc.enabled`）与**每次运行授权确认**（`--nemes-poc-ack` / 页面勾选）同时成立；`ack` 拒绝写入运行时策略，避免一次确认长期生效。
- TLS 校验默认跳过、协议回退默认开启，与参考实现一致；`--nemes-poc-verify-tls` 与 `--no-fallback` 用于收紧。
- 回环与链路本地目标默认允许，便于对本地靶场与本机站点自查；云厂商元数据地址仍强制拒绝。
- 未复现不下调等级：`PATCHED` 只表示本次未复现，`impact_level` 保持原判定并在理由里说明。
- 参考实现只用 `-versions` 文件导入服务器侧版本、没有本地模式；本项目保持一致，另加 `nemes-lab` 靶场仅绑定回环地址，用于演示与回归。

参考平台能力已全部移植（目标展开、Web 并发/停止、历史列表、代理、三种注入技术、exec、nonce、max-segment、stop-on-first、读回重试）。仍保留的边界：

- **命令执行默认关闭**：管理员允许（`nemes_poc.exec_enabled`）与每次运行授权（`--nemes-exec-ack` / 页面勾选）同时成立才会发包；命令只来自本次请求，不写入策略。执行结果只用于证明可利用性，不提供交互式 shell、文件上传或持久化。
- **代理只覆盖扫描 HTTP 请求**：`--proxy`、`--proxy-env` 与配置 `proxy` 作用于被动扫描和前置探测；注入/exec 的原始 socket 请求保持直连，避免代理改写请求行或伪造执行证据。白名单仍在发送前校验。
- **停止是协作式的**：页面停止接口设置任务标记，当前目标请求完成后不再发起新目标；单个目标内部的传输超时仍按原有 5/13/15 秒边界结束。
- **执行证据口径**：只有读回 `NEMESIIS-END` 才算命令执行确认；`EXEC_FAILED` / `EXEC_BLOCKED` 只说明本次未取得输出，不据此判定“已修复”。

指纹判定已与参考实现对齐：`WebResource.axd` / `ScriptResource.axd` 计入强证据，URL 或正文出现 `.aspx` 计入弱证据（疑似），IIS/HTTPAPI/产品线索保持疑似。

2026-12-10 已复核微软 12 月安全更新对应的公开信息、Searchlight Cyber 技术分析与 VulnCheck RCA；社区声明不替代官方证据，后续公告变化仍应重新核对适用条件与修复版本。

管理员可在后台管理在线配置、范围和检测权限；允许 multipart 后仍由开发者选择本次启用。配置和特征库均有持久化、冲突保护与审计。
