use anyhow::{Context, Result, bail};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};
use subtle::ConstantTimeEq;

/// NemesIIS 注入验证参数。
///
/// 注入验证会把构造好的 `Shared Sub New` 源码送上目标，因此分成两层开关：
/// `enabled` 由管理员在策略里长期允许，`ack` 由操作者每次显式确认；两者都为真
/// 才会真正发请求。`ack` 不进入运行时策略，避免"一次确认、长期生效"。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NemesPoc {
    #[serde(default)]
    pub enabled: bool,
    /// 逐次授权确认。
    #[serde(default, skip_serializing_if = "skip_false")]
    pub ack: bool,
    /// 注入路径里 `...` 的段数；参考实现默认 8。
    #[serde(default = "default_nemes_dots")]
    pub dots: usize,
    /// 覆盖 WinSxS 目录名候选（空表示用仓库内 `nemes-winsxs.txt` 的默认 51 条）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub winsxs: Vec<String>,
    /// 服务器侧版本核对文件：每行 `host <TAB> 4.8.4813.0` 或 `host 528372`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versions_file: Option<String>,
    /// 本次扫描内联的版本核对文本；只来自请求，不写入策略或配置文件。
    #[serde(skip)]
    pub versions_inline: Option<String>,
    /// 注入验证时跳过 TLS 证书校验；与参考实现一致默认跳过，`--nemes-poc-verify-tls` 可收紧。
    #[serde(default = "default_true")]
    pub insecure_tls: bool,
    /// 前置探测与注入使用的页面路径（参考实现 `-aspx`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    /// 覆盖注入与前置探测请求的 Host 头（参考实现 `-hosthdr`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_header: Option<String>,
    /// `https` 握手失败时回退 `http`（反之亦然），与参考实现 `-fallback` 一致默认开启。
    #[serde(default = "default_true")]
    pub fallback: bool,
    /// 批量目标的注入验证并发数（参考实现 `-poc-c`）。
    #[serde(default = "default_nemes_concurrency")]
    pub concurrency: usize,
    /// 注入技术：universal / page-cookieless / page。
    #[serde(default = "default_nemes_technique")]
    pub technique: String,
    /// http.sys UrlSegmentMaxLength，默认 260。
    #[serde(default = "default_nemes_max_segment")]
    pub max_segment: usize,
    /// 第一个注入落点失败后停止（参考实现 `--stop-on-first`）。
    #[serde(default, skip_serializing_if = "skip_false")]
    pub stop_on_first: bool,
    /// exec 读回输出重试次数与间隔。
    #[serde(default = "default_nemes_read_retries")]
    pub read_retries: usize,
    #[serde(default = "default_nemes_read_delay")]
    pub read_delay_ms: u64,
    /// 原始 socket 请求超时（参考实现 `--timeout`）。
    #[serde(default = "default_nemes_timeout")]
    pub timeout_secs: u64,
    /// 管理员允许命令执行验证；默认关闭。
    #[serde(default, skip_serializing_if = "skip_false")]
    pub exec_enabled: bool,
    /// 本次运行的 exec 授权确认，不写入策略。
    #[serde(skip)]
    pub exec_ack: bool,
    /// 本次要执行的命令；只来自请求/命令行，不写入策略。
    #[serde(skip)]
    pub exec_command: String,
    /// 本次运行的固定 nonce，不写入策略。
    #[serde(skip)]
    pub nonce: Option<String>,
}

pub fn default_nemes_dots() -> usize {
    8
}

pub fn default_nemes_concurrency() -> usize {
    2
}

pub fn default_nemes_technique() -> String {
    "universal".into()
}

pub fn default_nemes_max_segment() -> usize {
    260
}

pub fn default_nemes_read_retries() -> usize {
    3
}

pub fn default_nemes_read_delay() -> u64 {
    500
}

pub fn default_nemes_timeout() -> u64 {
    15
}

pub fn default_true() -> bool {
    true
}

fn skip_false(value: &bool) -> bool {
    !*value
}

impl Default for NemesPoc {
    fn default() -> Self {
        NemesPoc {
            enabled: false,
            ack: false,
            dots: default_nemes_dots(),
            winsxs: Vec::new(),
            versions_file: None,
            versions_inline: None,
            insecure_tls: true,
            page: None,
            host_header: None,
            fallback: true,
            concurrency: default_nemes_concurrency(),
            technique: default_nemes_technique(),
            max_segment: default_nemes_max_segment(),
            stop_on_first: false,
            read_retries: default_nemes_read_retries(),
            read_delay_ms: default_nemes_read_delay(),
            timeout_secs: default_nemes_timeout(),
            exec_enabled: false,
            exec_ack: false,
            exec_command: String::new(),
            nonce: None,
        }
    }
}

impl NemesPoc {
    /// 校验管理员可编辑部分；`ack` 不允许来自策略。
    pub fn validate(&self) -> Result<()> {
        self.validate_params()?;
        anyhow::ensure!(
            !self.ack,
            "注入验证授权确认不能写入策略，需每次单独提供（命令行 --nemes-poc-ack 或页面勾选）"
        );
        anyhow::ensure!(
            !self.exec_ack,
            "命令执行授权确认不能写入策略，需每次单独提供（--nemes-exec-ack）"
        );
        Ok(())
    }

    /// 校验本次运行参数；授权确认由调用方单独处理。
    pub fn validate_params(&self) -> Result<()> {
        anyhow::ensure!(
            (1..=32).contains(&self.dots),
            "nemes_poc.dots 需在 1–32 之间"
        );
        anyhow::ensure!(
            matches!(
                self.technique.as_str(),
                "universal" | "page-cookieless" | "page"
            ),
            "nemes_poc.technique 需为 universal / page-cookieless / page"
        );
        anyhow::ensure!(
            (1..=4096).contains(&self.max_segment),
            "nemes_poc.max_segment 需在 1–4096 之间"
        );
        anyhow::ensure!(
            (1..=10).contains(&self.read_retries),
            "nemes_poc.read_retries 需在 1–10 之间"
        );
        anyhow::ensure!(
            self.read_delay_ms <= 5000,
            "nemes_poc.read_delay_ms 不能超过 5000"
        );
        anyhow::ensure!(
            (1..=120).contains(&self.timeout_secs),
            "nemes_poc.timeout_secs 需在 1–120 之间"
        );
        if !self.exec_command.is_empty() {
            anyhow::ensure!(
                self.exec_command.chars().count() <= 2048,
                "命令不能超过 2048 字符"
            );
            anyhow::ensure!(
                !self
                    .exec_command
                    .bytes()
                    .any(|b| matches!(b, b'\r' | b'\n' | 0)),
                "命令不能包含换行或 NUL"
            );
        }
        anyhow::ensure!(
            self.winsxs.len() <= 64 && self.winsxs.iter().all(|d| d.len() <= 300),
            "nemes_poc.winsxs 最多 64 条且单条不超过 300 字符"
        );
        // 目录名或 `Windows/WinSxS/<dir>/default.aspx` 形式的相对路径都接受。
        anyhow::ensure!(
            self.winsxs.iter().all(|entry| {
                !entry.is_empty()
                    && !entry.starts_with('/')
                    && !entry.contains('\\')
                    && entry.split('/').all(|part| {
                        !part.is_empty()
                            && part != "."
                            && part != ".."
                            && part.len() <= 160
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                    })
            }),
            "nemes_poc.winsxs 只允许字母、数字、下划线、点和横线；完整路径须为不含 .. 的相对路径"
        );
        anyhow::ensure!(
            (1..=32).contains(&self.concurrency),
            "nemes_poc.concurrency 需在 1–32 之间"
        );
        if let Some(page) = &self.page {
            anyhow::ensure!(
                page.starts_with('/') && page.len() <= 512,
                "nemes_poc.page 需以 / 开头且不超过 512 字符"
            );
            anyhow::ensure!(
                !page
                    .bytes()
                    .any(|b| b.is_ascii_control() || b == b' ' || b == b'\r' || b == b'\n'),
                "nemes_poc.page 不能包含空白或控制字符"
            );
        }
        if let Some(host) = &self.host_header {
            anyhow::ensure!(
                !host.is_empty() && host.len() <= 255,
                "nemes_poc.host_header 长度需在 1–255 之间"
            );
            anyhow::ensure!(
                host.bytes().all(|b| (0x21..=0x7e).contains(&b)),
                "nemes_poc.host_header 只允许可打印 ASCII，且不能含空格"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub public_origin: String,
    #[serde(default)]
    pub collection_defaults: crate::settings::CollectionDefaults,
    /// Optional JSON rules, resolved relative to the configuration directory.
    #[serde(default)]
    pub fingerprint_file: Option<String>,
    #[serde(skip)]
    pub fingerprint_library: Option<std::sync::Arc<crate::fingerprints::Library>>,
    #[serde(default)]
    pub allow_anonymous: bool,
    #[serde(default)]
    pub probe_multipart: bool,
    /// Optional ordinary text upload with the default progress field; never a CVE confirmation.
    #[serde(default)]
    pub probe_upload_progress: bool,
    /// Three plain page paths for NemesIIS preconditions; never an injection payload.
    #[serde(default)]
    pub probe_nemes_iis: bool,
    /// NemesIIS 注入验证相关参数：默认全部关闭，只有 `enabled` 与 `ack` 同时为真才发送注入请求。
    #[serde(default)]
    pub nemes_poc: NemesPoc,
    /// HEAD first, GET only for 405/501, no redirects or response bodies.
    #[serde(default)]
    pub headers_only: bool,
    #[serde(default)]
    pub allow_without_whitelist: bool,
    /// 允许回环与链路本地地址作为目标；默认开启，便于对本地靶场与本机站点自查。
    #[serde(default = "default_true")]
    pub allow_local_targets: bool,
    #[serde(default)]
    pub allowed_networks: Vec<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub allowed_ports: Vec<u16>,
    /// 扫描 HTTP(S) 请求使用的代理；只支持 http/https 代理 URL。空表示直连。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    pub database: String,
    #[serde(default)]
    pub users: BTreeMap<String, String>,
    #[serde(default)]
    pub admins: BTreeMap<String, String>,
}
pub fn token(bytes: usize) -> String {
    let mut buf = vec![0; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}
pub fn password_hash(password: &str, salt: Option<&str>) -> Result<String> {
    let salt = salt.map(str::to_owned).unwrap_or_else(|| token(16));
    let decoded = hex::decode(&salt)?;
    anyhow::ensure!(decoded.len() == 16, "密码盐格式错误");
    let mut hash = [0; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), &decoded, 260_000, &mut hash);
    Ok(format!("{salt}:{}", hex::encode(hash)))
}
pub fn verify(password: &str, stored: &str) -> bool {
    let Some((salt, _)) = stored.split_once(':') else {
        return false;
    };
    password_hash(password, Some(salt))
        .map(|h| bool::from(h.as_bytes().ct_eq(stored.as_bytes())))
        .unwrap_or(false)
}
pub fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && user
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

/// 代理只支持 http/https URL；扫描请求经代理转发，本地白名单仍在发送前校验。
/// 参考实现接受 `host:port`，这里补全为 `http://host:port`。
pub fn proxy_url(value: &str) -> String {
    let value = value.trim();
    if value.contains("://") {
        value.to_owned()
    } else {
        format!("http://{value}")
    }
}

pub fn validate_proxy(value: &str) -> Result<()> {
    let url = url::Url::parse(&proxy_url(value)).context("代理 URL 格式错误")?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https") && url.host_str().is_some(),
        "代理只支持 http:// 或 https:// URL"
    );
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "代理 URL 不能包含账号密码"
    );
    Ok(())
}
pub fn write_config(path: &Path, config: &Config, create: bool) -> Result<()> {
    // Exclusive creation prevents init from overwriting existing configuration.
    let mut options = OpenOptions::new();
    options.write(true);
    if create {
        options.create_new(true);
    } else {
        options.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(serde_json::to_string_pretty(config)?.as_bytes())?;
    file.sync_all()?;
    Ok(())
}
pub fn load(path: &Path) -> Result<Config> {
    Ok(serde_json::from_slice(
        &fs::read(path).context("请先执行 init")?,
    )?)
}
impl Config {
    /// Pure validation for administrator-editable fields; no file or database access.
    pub fn validate_online_fields(&mut self) -> Result<()> {
        self.collection_defaults.validate()?;
        for n in &self.allowed_networks {
            let net: ipnet::IpNet = n.parse()?;
            anyhow::ensure!(net.addr() == net.network(), "CIDR 必须使用网络地址: {n}");
        }
        anyhow::ensure!(
            (self.allow_anonymous || !self.users.is_empty())
                && self.users.keys().all(|u| valid_user(u)),
            "账号配置错误"
        );
        anyhow::ensure!(
            self.admins.keys().all(|u| valid_user(u)),
            "管理员账号配置错误"
        );
        anyhow::ensure!(
            (self.allow_without_whitelist || !self.allowed_ports.is_empty())
                && !self.allowed_ports.contains(&0),
            "端口配置错误"
        );
        if let Some(proxy) = &self.proxy {
            validate_proxy(proxy)?;
        }
        for domain in &mut self.allowed_domains {
            let u = url::Url::parse(&format!("https://{domain}"))?;
            anyhow::ensure!(
                u.username().is_empty()
                    && u.password().is_none()
                    && u.port().is_none()
                    && u.path() == "/"
                    && u.query().is_none()
                    && u.fragment().is_none(),
                "域名配置错误"
            );
            *domain = u
                .host_str()
                .context("域名为空")?
                .trim_end_matches('.')
                .to_lowercase();
        }
        Ok(())
    }
    pub fn validate(&mut self, path: &Path, bind: std::net::IpAddr) -> Result<()> {
        self.validate_online_fields()?;
        let origin = url::Url::parse(&self.public_origin)?;
        if !matches!(origin.scheme(), "http" | "https")
            || origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || origin.path() != "/"
            || self.public_origin.ends_with('/')
        {
            bail!("public_origin 只能是 scheme://host[:port]，不能带路径或尾斜线");
        }
        if !bind.is_loopback() && origin.scheme() != "https" {
            bail!("非回环监听须配置 HTTPS public_origin，并通过 HTTPS 反向代理访问");
        }
        let db = Path::new(&self.database);
        if !db.is_absolute() {
            self.database = path
                .parent()
                .unwrap_or(Path::new("."))
                .join(db)
                .to_string_lossy()
                .into();
        }
        self.fingerprint_library = if let Some((_, document)) =
            crate::rulebook::saved_document(Path::new(&self.database))?
        {
            Some(crate::fingerprints::Library::from_json(&document)?)
        } else if let Some(file) = &self.fingerprint_file {
            let file = Path::new(file);
            let resolved = if file.is_absolute() {
                file.to_path_buf()
            } else {
                path.parent().unwrap_or(Path::new(".")).join(file)
            };
            Some(crate::fingerprints::Library::load(&resolved)?)
        } else {
            Some(crate::fingerprints::builtin())
        };
        self.nemes_poc.validate()?;
        if let Some(file) = &self.nemes_poc.versions_file {
            let file = Path::new(file);
            if !file.is_absolute() {
                self.nemes_poc.versions_file = Some(
                    path.parent()
                        .unwrap_or(Path::new("."))
                        .join(file)
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
        Ok(())
    }
}
