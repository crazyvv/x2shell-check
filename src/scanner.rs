//! Bounded HTTP observations. Every request is scoped before connecting to a pinned IP.
use crate::config::Config;
use anyhow::{Result, bail, ensure};
use regex::Regex;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    sync::LazyLock,
    time::Duration,
};
use url::Url;
pub const RULE_DATE: &str = "2026-10-23";
pub const SOURCE: &str = "https://www.php.net/archive/2026.php#2026-10-21-5";
pub const MAX_BODY: usize = 131072;
static PHP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bPHP\b").unwrap());
static VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bPHP[/\s]+([^\s,;)]+)").unwrap());
static WEAK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:href|src|action)\s*=\s*["'][^"']{0,500}\.php(?:[?"'/])"#).unwrap()
});
pub fn normalize(value: &str) -> Result<Url> {
    let value = value.trim();
    ensure!(
        !value.is_empty()
            && value.len() <= 2048
            && !value
                .chars()
                .any(|c| c <= ' ' || c == '\u{7f}' || c == '\\'),
        "目标为空、过长或包含控制字符"
    );
    let value = if value.contains("://") {
        value.to_owned()
    } else {
        format!("https://{value}")
    };
    let mut u = Url::parse(&value)?;
    ensure!(
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && !value
                .split("://")
                .nth(1)
                .unwrap_or("")
                .split('/')
                .next()
                .unwrap_or("")
                .contains('@'),
        "仅支持不含账号密码的 HTTP/HTTPS URL"
    );
    ensure!(u.fragment().is_none(), "请去掉 URL 中的 # 片段");
    if let Some(url::Host::Domain(host)) = u.host() {
        let host = host.trim_end_matches('.').to_owned();
        ensure!(
            !host.is_empty()
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
            "域名格式错误"
        );
        u.set_host(Some(&host))?;
    }
    Ok(u)
}
/// 裸 IP 未指定端口时先探测的常用端口（参考实现默认列表）。
pub const DEFAULT_PORTS: [u16; 10] = [80, 443, 8080, 8443, 8000, 8888, 9090, 3000, 5000, 7001];
/// 单次目标清单最多展开的 URL 数，避免误填大网段拖垮进程。
pub const MAX_EXPANDED_TARGETS: usize = 65_536;

/// 解析逗号分隔的端口；为空或全部非法时回退默认列表。
pub fn parse_ports(value: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for part in value.split(',') {
        let Ok(port) = part.trim().parse::<u16>() else {
            continue;
        };
        if port != 0 && !out.contains(&port) {
            out.push(port);
        }
    }
    if out.is_empty() {
        DEFAULT_PORTS.to_vec()
    } else {
        out
    }
}

fn ip_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn ip_port_url(ip: IpAddr, port: u16) -> String {
    match port {
        80 => format!("http://{}", ip_host(ip)),
        443 => format!("https://{}", ip_host(ip)),
        _ => format!("http://{}:{port}", ip_host(ip)),
    }
}

fn push_ip_urls(out: &mut Vec<String>, ip: IpAddr, ports: &[u16]) -> bool {
    out.extend(ports.iter().map(|port| ip_port_url(ip, *port)));
    out.len() <= MAX_EXPANDED_TARGETS
}

fn expand_cidr(net: ipnet::IpNet, ports: &[u16]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    match net {
        ipnet::IpNet::V4(net) => {
            let prefix = net.prefix_len();
            if prefix < 16 {
                return None;
            }
            let total = 1u64 << (32 - prefix);
            let base = u32::from(net.network());
            let (lo, hi) = if total >= 4 {
                (1, total - 1)
            } else {
                (0, total)
            };
            for offset in lo..hi {
                let ip = IpAddr::V4(std::net::Ipv4Addr::from(base + offset as u32));
                if !push_ip_urls(&mut out, ip, ports) {
                    return None;
                }
            }
        }
        ipnet::IpNet::V6(net) => {
            let prefix = net.prefix_len();
            if prefix < 112 {
                return None;
            }
            let total = 1u128 << (128 - prefix);
            let base = u128::from(net.network());
            for offset in 0..total {
                let ip = IpAddr::V6(std::net::Ipv6Addr::from(base + offset));
                if !push_ip_urls(&mut out, ip, ports) {
                    return None;
                }
            }
        }
    }
    Some(out)
}

fn expand_range(start: IpAddr, end: IpAddr, ports: &[u16]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    match (start, end) {
        (IpAddr::V4(start), IpAddr::V4(end)) => {
            let (start, end) = (u32::from(start), u32::from(end));
            if end < start || u64::from(end) - u64::from(start) + 1 > 65_536 {
                return None;
            }
            for value in start..=end {
                let ip = IpAddr::V4(std::net::Ipv4Addr::from(value));
                if !push_ip_urls(&mut out, ip, ports) {
                    return None;
                }
            }
        }
        (IpAddr::V6(start), IpAddr::V6(end)) => {
            let (start, end) = (u128::from(start), u128::from(end));
            if end < start || end - start + 1 > 65_536 {
                return None;
            }
            for value in start..=end {
                let ip = IpAddr::V6(std::net::Ipv6Addr::from(value));
                if !push_ip_urls(&mut out, ip, ports) {
                    return None;
                }
            }
        }
        _ => return None,
    }
    Some(out)
}

/// 把一行目标展开成 URL：URL 原样保留，CIDR/范围/裸 IP 按端口列表展开。
pub fn expand_target_line(line: &str, ports: &[u16]) -> std::result::Result<Vec<String>, String> {
    let line = line.trim();
    if line.contains("://") {
        return Ok(vec![line.to_owned()]);
    }
    if let Ok(net) = line.parse::<ipnet::IpNet>() {
        return expand_cidr(net, ports).ok_or_else(|| {
            format!("CIDR {line} 过大：IPv4 最多 /16、IPv6 最多 /112，且展开后不超过 {MAX_EXPANDED_TARGETS} 个 URL")
        });
    }
    if let Some((start, end)) = line.split_once('-')
        && let (Ok(start), Ok(end)) = (start.trim().parse::<IpAddr>(), end.trim().parse::<IpAddr>())
    {
        return expand_range(start, end, ports).ok_or_else(|| {
            format!("地址范围 {line} 非法、过大或超过 {MAX_EXPANDED_TARGETS} 个 URL")
        });
    }
    if let Ok(ip) = line.parse::<IpAddr>() {
        let mut out = Vec::new();
        if !push_ip_urls(&mut out, ip, ports) {
            return Err(format!("端口列表过多：超过 {MAX_EXPANDED_TARGETS} 个 URL"));
        }
        return Ok(out);
    }
    Ok(vec![line.to_owned()])
}

/// 回环与链路本地地址：默认允许（`allow_local_targets`），用于本机站点与靶场自查。
/// 换一种协议再试：`https` ↔ `http`，端口仅在其为原协议默认端口时改回默认。
fn scheme_swapped(u: &Url) -> Option<Url> {
    let mut v = u.clone();
    let (next, was_default) = match v.scheme() {
        "https" => ("http", 443),
        "http" => ("https", 80),
        _ => return None,
    };
    if v.port() == Some(was_default) {
        v.set_port(None).ok()?;
    }
    v.set_scheme(next).ok()?;
    Some(v)
}

pub fn local_target(ip: IpAddr) -> bool {
    match ip {
        // 云厂商元数据地址是链路本地地址，必须始终拒绝，否则等于把凭据服务暴露给网页。
        IpAddr::V4(a) => {
            (a.is_loopback() || a.is_link_local()) && a.to_string() != "169.254.169.254"
        }
        IpAddr::V6(a) => a.is_loopback() || a.is_unicast_link_local(),
    }
}
pub fn forbidden(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    match ip {
        IpAddr::V4(a) => {
            let b = a.octets();
            a.is_link_local()
                || a.is_broadcast()
                || b[0] >= 240
                || b[0] == 0
                || (b[0] == 192 && b[1] == 0 && b[2] == 0)
                || ["100.100.100.200", "168.63.129.16"].contains(&a.to_string().as_str())
        }
        IpAddr::V6(a) => {
            // Conservatively allow only global unicast and private ULA. No mapped IPv4.
            let n = u128::from(a);
            a.to_ipv4_mapped().is_some()
                || a.is_unicast_link_local()
                || !((n >> 125 == 1) || (n >> 121 == 0x7e))
                || a.to_string() == "fd00:ec2::254"
        }
    }
}
pub fn validate_addresses(u: &Url, cfg: &Config, ips: &[IpAddr]) -> Result<()> {
    ensure!(
        (cfg.allow_without_whitelist && cfg.allowed_ports.is_empty())
            || cfg
                .allowed_ports
                .contains(&u.port_or_known_default().unwrap_or(0)),
        "端口不在管理员允许范围"
    );
    if let Some(url::Host::Domain(host)) = u.host() {
        ensure!(
            cfg.allowed_domains.is_empty()
                || cfg
                    .allowed_domains
                    .iter()
                    .any(|d| host == d || host.ends_with(&format!(".{d}"))),
            "域名不在允许范围"
        );
    }
    ensure!(
        cfg.allow_without_whitelist || !cfg.allowed_networks.is_empty(),
        "未配置资产网段；默认禁止扫描"
    );
    let nets = cfg
        .allowed_networks
        .iter()
        .map(|n| n.parse::<ipnet::IpNet>())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(!ips.is_empty(), "DNS 没有返回地址");
    for ip in ips {
        ensure!(
            !forbidden(*ip) || (cfg.allow_local_targets && local_target(*ip)),
            "目标包含禁止访问的特殊地址"
        );
        ensure!(
            (cfg.allow_without_whitelist && nets.is_empty()) || nets.iter().any(|n| n.contains(ip)),
            "目标或 DNS 地址不在资产网段白名单"
        );
    }
    Ok(())
}
async fn resolve(u: &Url, cfg: &Config) -> Result<Vec<IpAddr>> {
    // Check non-DNS scope before resolving; empty scope is denied unless explicitly allowed.
    ensure!(
        cfg.allow_without_whitelist || !cfg.allowed_networks.is_empty(),
        "未配置资产网段；默认禁止扫描"
    );
    ensure!(
        (cfg.allow_without_whitelist && cfg.allowed_ports.is_empty())
            || cfg
                .allowed_ports
                .contains(&u.port_or_known_default().unwrap_or(0)),
        "端口不在管理员允许范围"
    );
    let host = match u.host().unwrap() {
        url::Host::Domain(h) => h.to_owned(),
        url::Host::Ipv4(a) => a.to_string(),
        url::Host::Ipv6(a) => a.to_string(),
    };
    if matches!(u.host(), Some(url::Host::Domain(_))) && !cfg.allowed_domains.is_empty() {
        ensure!(
            cfg.allowed_domains
                .iter()
                .any(|d| host == *d || host.ends_with(&format!(".{d}"))),
            "域名不在允许范围"
        );
    }
    let ips: Vec<_> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), u.port_or_known_default().unwrap())),
    )
    .await??
    .map(|s| s.ip())
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();
    validate_addresses(u, cfg, &ips)?;
    Ok(ips)
}
pub struct Reply {
    pub status: u16,
    pub protocol: Option<&'static str>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
}
async fn request_pinned(cfg: &Config, u: &Url, ip: IpAddr) -> Result<Reply> {
    request_method(cfg, u, ip, RequestKind::Get).await
}
#[derive(Clone, Copy)]
enum RequestKind {
    Get,
    Head,
    GetHeaders,
    Multipart,
    Progress,
}
fn progress_control_body() -> String {
    // Ordinary text only. No PHP bytes, serializer syntax, supplied SID, or stress fields.
    format!(
        "--PHPSELFCheckProgress\r\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\r\n\r\nselfcheck_{}\r\n--PHPSELFCheckProgress\r\nContent-Disposition: form-data; name=\"selfcheck_text\"; filename=\"php-selfcheck.txt\"\r\nContent-Type: text/plain\r\n\r\nselfcheck\r\n--PHPSELFCheckProgress--\r\n",
        crate::config::token(8)
    )
}
fn progress_observation(reply: &Reply, baseline_cookie: bool) -> Value {
    let cookie = reply.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("set-cookie")
            && value
                .split_once('=')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("PHPSESSID"))
    });
    // This observation omits session fixation/readback, LFI and fault requests.
    // See docs/php2shell-review.md for the defensive verification workflow.
    // Application session_start(), proxies and normal business logic can all set this cookie.
    // Neither a cookie nor a reflected marker proves parser reachability, a session write or CVE.
    let mut out = crate::assessment::observation(
        if cookie {
            "session_cookie_hint"
        } else {
            "unknown"
        },
        "minimal_upload_progress_observation",
        "low",
        "小型普通文本文件 POST；Cookie、反射或 HTTP 状态均不能确认 upload_progress 配置、会话写入、漏洞或修复。未指定会话 ID、不回读文件、不跟随跳转。",
    );
    out["http_status"] = json!(reply.status);
    out["session_cookie_observed"] = json!(cookie);
    out["baseline_session_cookie_observed"] = json!(baseline_cookie);
    out["exploitation_verified"] = json!(false);
    out
}
/// 服务器侧版本核对表；未配置返回 `None`，读取失败由调用方记入结果。
fn load_nemes_versions(
    cfg: &Config,
) -> std::result::Result<Option<std::sync::Arc<crate::nemes_iis::Versions>>, String> {
    if let Some(text) = cfg.nemes_poc.versions_inline.as_deref() {
        let table = crate::nemes_iis::Versions::parse(text)?;
        return Ok(Some(std::sync::Arc::new(table)));
    }
    let Some(file) = cfg.nemes_poc.versions_file.as_deref() else {
        return Ok(None);
    };
    let table = crate::nemes_iis::Versions::load(std::path::Path::new(file))
        .map_err(|error| error.to_string())?;
    Ok(Some(std::sync::Arc::new(table)))
}

/// 注入验证的准入条件：管理员允许 + 本次授权 + 完整响应 + 目标落在影响面内。
fn nemes_poc_applies(cfg: &Config, result: &Value) -> bool {
    cfg.probe_nemes_iis
        && cfg.nemes_poc.enabled
        && cfg.nemes_poc.ack
        && !cfg.headers_only
        && result["verdict"] != "无法完成检测"
        && matches!(
            result["nemes_iis"]["impact_level"].as_str(),
            Some("CONFIRMED" | "LIKELY")
        )
        && matches!(
            result["nemes_iis"]["verdict_kind"].as_str(),
            Some("ASPNET-CONFIRMED" | "ASPNET-SUSPECT")
        )
}

/// 说明为什么没有执行注入验证，避免把"未测"读成"安全"。
fn nemes_poc_skip_reason(cfg: &Config, result: &Value) -> &'static str {
    if cfg.headers_only {
        return "未执行：仅响应头模式不发送注入请求";
    }
    if result["verdict"] == "无法完成检测" {
        return "未执行：目标响应来自拦截层或传输失败，不能据此验证";
    }
    if !cfg.nemes_poc.enabled {
        return "未执行：管理员未允许 NemesIIS 注入验证";
    }
    if !cfg.nemes_poc.ack {
        return "未执行：缺少本次授权确认（--nemes-poc-ack 或页面勾选）";
    }
    if !result["nemes_iis"]["verdict_kind"]
        .as_str()
        .is_some_and(|kind| matches!(kind, "ASPNET-CONFIRMED" | "ASPNET-SUSPECT"))
    {
        return "未执行：未观察到 IIS 或经典 ASP.NET 特征，不在影响面内";
    }
    "未执行：版本指纹显示该目标不受影响，无需注入验证"
}

/// 抓取阶段可能因协议回退改用另一个 URL；后续原始请求必须沿用它。
fn effective_url(result: &Value) -> Result<Url> {
    let raw = result["effective_url"]
        .as_str()
        .or_else(|| result["final_url"].as_str())
        .ok_or_else(|| anyhow::anyhow!("缺少目标"))?;
    normalize(raw)
}

/// 注入仍连扫描确认可达的地址；只有结果缺字段时才退回本次解析。
fn poc_connected_ip(result: &Value, resolved: IpAddr) -> IpAddr {
    result["connected_ip"]
        .as_str()
        .and_then(|value| value.parse().ok())
        .unwrap_or(resolved)
}

/// 按结果页与目标构造原始 socket 请求并执行注入验证。
async fn nemes_poc_run(
    u: &Url,
    ip: IpAddr,
    cfg: &Config,
    result: &Value,
) -> Result<crate::nemes_iis::PoCResult> {
    let page = cfg
        .nemes_poc
        .page
        .clone()
        .unwrap_or_else(|| crate::nemes_iis::pick_page(&[Some(u.as_str())]));
    let eligible = result["nemes_iis"]["verdict_kind"]
        .as_str()
        .is_some_and(|kind| matches!(kind, "ASPNET-CONFIRMED" | "ASPNET-SUSPECT"));
    let impact_level = result["nemes_iis"]["impact_level"]
        .as_str()
        .unwrap_or("UNKNOWN")
        .to_owned();
    let options = crate::nemes_iis::PocOptions {
        page: Some(page.clone()),
        dots: cfg.nemes_poc.dots,
        winsxs: cfg.nemes_poc.winsxs.clone(),
        host_header: cfg.nemes_poc.host_header.clone(),
        ack: cfg.nemes_poc.ack,
        technique: crate::nemes_iis::Technique::parse(&cfg.nemes_poc.technique)
            .unwrap_or(crate::nemes_iis::Technique::Universal),
        max_segment: cfg.nemes_poc.max_segment,
        stop_on_first: cfg.nemes_poc.stop_on_first,
        nonce: cfg.nemes_poc.nonce.clone(),
        read_retries: cfg.nemes_poc.read_retries,
        read_delay_ms: cfg.nemes_poc.read_delay_ms,
    };
    let target = crate::nemes_iis::Target {
        https: u.scheme() == "https",
        host: u.host_str().unwrap_or_default().to_owned(),
        ip,
        port: u.port_or_known_default().unwrap_or(80),
        explicit_port: u.port(),
        insecure: cfg.nemes_poc.insecure_tls,
        fallback: cfg.nemes_poc.fallback,
        timeout: Duration::from_secs(cfg.nemes_poc.timeout_secs),
        user_agent: format!("x2shell-check/{}", env!("CARGO_PKG_VERSION")),
    };
    Ok(crate::nemes_iis::run_poc(&target, &page, eligible, &impact_level, &options).await)
}

/// 命令执行的准入条件：管理员允许 + 本次授权 + 完整响应 + 目标落在影响面内。
///
/// 不要求先跑注入验证：spawn/read 本身就能独立证明代码执行。
fn nemes_exec_applies(cfg: &Config, result: &Value) -> bool {
    cfg.probe_nemes_iis
        && cfg.nemes_poc.exec_enabled
        && cfg.nemes_poc.exec_ack
        && !cfg.nemes_poc.exec_command.trim().is_empty()
        && !cfg.headers_only
        && result["verdict"] != "无法完成检测"
        && matches!(
            result["nemes_iis"]["impact_level"].as_str(),
            Some("CONFIRMED" | "LIKELY")
        )
        && matches!(
            result["nemes_iis"]["verdict_kind"].as_str(),
            Some("ASPNET-CONFIRMED" | "ASPNET-SUSPECT")
        )
}

fn nemes_exec_skip_reason(cfg: &Config, result: &Value) -> &'static str {
    if cfg.headers_only {
        return "未执行：仅响应头模式不发送命令执行请求";
    }
    if result["verdict"] == "无法完成检测" {
        return "未执行：目标响应来自拦截层或传输失败，不能据此执行命令";
    }
    if !cfg.nemes_poc.exec_enabled {
        return "未执行：管理员未允许 NemesIIS 命令执行";
    }
    if !cfg.nemes_poc.exec_ack {
        return "未执行：缺少本次命令执行授权确认（--nemes-exec-ack）";
    }
    if !result["nemes_iis"]["verdict_kind"]
        .as_str()
        .is_some_and(|kind| matches!(kind, "ASPNET-CONFIRMED" | "ASPNET-SUSPECT"))
    {
        return "未执行：未观察到 IIS 或经典 ASP.NET 特征，不在影响面内";
    }
    "未执行：版本指纹显示该目标不受影响，无需执行命令"
}

/// 按结果页与目标构造原始 socket 请求并执行命令。
async fn nemes_exec_run(
    u: &Url,
    ip: IpAddr,
    cfg: &Config,
    result: &Value,
) -> Result<crate::nemes_iis::ExecResult> {
    let page = cfg
        .nemes_poc
        .page
        .clone()
        .unwrap_or_else(|| crate::nemes_iis::pick_page(&[Some(u.as_str())]));
    let eligible = result["nemes_iis"]["verdict_kind"]
        .as_str()
        .is_some_and(|kind| matches!(kind, "ASPNET-CONFIRMED" | "ASPNET-SUSPECT"));
    let impact_level = result["nemes_iis"]["impact_level"]
        .as_str()
        .unwrap_or("UNKNOWN")
        .to_owned();
    let options = crate::nemes_iis::PocOptions {
        page: Some(page.clone()),
        dots: cfg.nemes_poc.dots,
        winsxs: cfg.nemes_poc.winsxs.clone(),
        host_header: cfg.nemes_poc.host_header.clone(),
        ack: cfg.nemes_poc.exec_ack,
        technique: crate::nemes_iis::Technique::parse(&cfg.nemes_poc.technique)
            .unwrap_or(crate::nemes_iis::Technique::Universal),
        max_segment: cfg.nemes_poc.max_segment,
        stop_on_first: cfg.nemes_poc.stop_on_first,
        nonce: cfg.nemes_poc.nonce.clone(),
        read_retries: cfg.nemes_poc.read_retries,
        read_delay_ms: cfg.nemes_poc.read_delay_ms,
    };
    let target = crate::nemes_iis::Target {
        https: u.scheme() == "https",
        host: u.host_str().unwrap_or_default().to_owned(),
        ip,
        port: u.port_or_known_default().unwrap_or(80),
        explicit_port: u.port(),
        insecure: cfg.nemes_poc.insecure_tls,
        fallback: cfg.nemes_poc.fallback,
        timeout: Duration::from_secs(cfg.nemes_poc.timeout_secs),
        user_agent: format!("x2shell-check/{}", env!("CARGO_PKG_VERSION")),
    };
    Ok(crate::nemes_iis::run_exec(
        &target,
        &page,
        eligible,
        &impact_level,
        &options,
        &cfg.nemes_poc.exec_command,
    )
    .await)
}

/// 把命令执行结果写回结果树；读回输出是最高级别的可利用证据。
fn merge_nemes_exec(result: &mut Value, exec: &crate::nemes_iis::ExecResult) {
    let confirmed = exec.status == crate::nemes_iis::EXEC_CONFIRMED;
    if let Some(nemes) = result["nemes_iis"].as_object_mut() {
        nemes.insert("exec".into(), json!(exec));
        if confirmed {
            nemes.insert("impact_level".into(), json!("CONFIRMED"));
            nemes.insert("impact_label".into(), json!("确实受影响"));
            nemes.insert("impact_source".into(), json!("exec"));
            nemes.insert("review_priority".into(), json!("high"));
            nemes.insert("command_execution_confirmed".into(), json!(true));
        }
        if let Some(impact) = nemes.get_mut("impact").and_then(|v| v.as_object_mut()) {
            let mut reasons = impact
                .get("reasons")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if confirmed {
                impact.insert("level".into(), json!("CONFIRMED"));
                impact.insert("source".into(), json!("exec"));
                reasons.push(json!(format!(
                    "命令执行验证通过：`{}` 已在目标上执行并读回输出",
                    exec.command
                )));
            } else {
                reasons.push(json!(format!(
                    "命令执行验证：{}（{}）",
                    exec.label(),
                    exec.message
                )));
            }
            impact.insert("reasons".into(), json!(reasons));
        }
    }
    if confirmed {
        result["verdict"] = json!("确认 NemesIIS 命令执行");
        let stdout = exec.stdout.lines().next().unwrap_or("").trim();
        result["reason"] = json!(if stdout.is_empty() {
            exec.message.clone()
        } else {
            format!("{}；stdout: {stdout}", exec.message)
        });
        result["exploitation_verified"] = json!(true);
    }
}

/// 把注入结果写回结果树；只有"确认执行"才升级影响等级与总判定。
fn merge_nemes_poc(result: &mut Value, poc: &crate::nemes_iis::PoCResult) {
    let confirmed = poc.exploitation_confirmed;
    let tested = !matches!(poc.status.as_str(), "SKIPPED" | "NOT_RUN");
    if let Some(nemes) = result["nemes_iis"].as_object_mut() {
        nemes.insert("poc".into(), json!(poc));
        nemes.insert("preconditions_verified".into(), json!(tested));
        nemes.insert("patch_verified".into(), json!(poc.status == "PATCHED"));
        nemes.insert("exploitability_confirmed".into(), json!(confirmed));
        if confirmed {
            nemes.insert("impact_level".into(), json!("CONFIRMED"));
            nemes.insert("impact_label".into(), json!("确实受影响"));
            nemes.insert("impact_source".into(), json!("poc"));
            nemes.insert("review_priority".into(), json!("high"));
        }
        if let Some(impact) = nemes.get_mut("impact").and_then(|v| v.as_object_mut()) {
            let mut reasons = impact
                .get("reasons")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if confirmed {
                impact.insert("level".into(), json!("CONFIRMED"));
                impact.insert("source".into(), json!("poc"));
                reasons.push(json!(
                    "代码执行验证通过：注入的 Shared Sub New 已执行并回显 NEMESIIS-RCE:<主机名>"
                ));
            } else if tested {
                reasons.push(json!(format!(
                    "注入验证：{}（{}）",
                    poc.label(),
                    poc.message
                )));
            }
            impact.insert("reasons".into(), json!(reasons));
        }
    }
    if confirmed {
        result["verdict"] = json!("确认 NemesIIS 代码注入执行");
        result["reason"] = json!(poc.message.clone());
        result["exploitation_verified"] = json!(true);
    }
}
async fn request_method(cfg: &Config, u: &Url, ip: IpAddr, kind: RequestKind) -> Result<Reply> {
    let host = u.host_str().unwrap();
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(13));
    builder = match cfg.proxy.as_deref() {
        // 显式代理：目标域名交给代理解析，本地不再固定 IP。
        Some(proxy) => builder.proxy(reqwest::Proxy::all(crate::config::proxy_url(proxy))?),
        None => builder.no_proxy(),
    };
    let client = builder
        .resolve(
            host,
            SocketAddr::new(ip, u.port_or_known_default().unwrap()),
        )
        .build()?;
    let request = if matches!(kind, RequestKind::Multipart) {
        client.post(u.clone()).header("Content-Type","multipart/form-data; boundary=PHPSELFCheckControl")
            .body("--PHPSELFCheckControl\r\nContent-Disposition: form-data; name=\"selfcheck_control\"\r\n\r\n1\r\n--PHPSELFCheckControl--\r\n")
    } else if matches!(kind, RequestKind::Progress) {
        client
            .post(u.clone())
            .header(
                "Content-Type",
                "multipart/form-data; boundary=PHPSELFCheckProgress",
            )
            .body(progress_control_body())
    } else if matches!(kind, RequestKind::Head) {
        client.head(u.clone())
    } else {
        client.get(u.clone())
    };
    let mut response = request
        .header(
            "User-Agent",
            format!("x2shell-check/{}", env!("CARGO_PKG_VERSION")),
        )
        .header("Accept", "text/html,application/json")
        .header("Accept-Encoding", "identity")
        .send()
        .await?;
    let status = response.status().as_u16();
    let protocol = match response.version() {
        reqwest::Version::HTTP_2 => Some("h2"),
        reqwest::Version::HTTP_11 => Some("http/1.1"),
        reqwest::Version::HTTP_10 => Some("http/1.0"),
        _ => None,
    };
    let headers = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    if matches!(kind, RequestKind::Head | RequestKind::GetHeaders) {
        return Ok(Reply {
            status,
            protocol,
            headers,
            body: vec![],
            truncated: false,
        });
    }
    let body = tokio::time::timeout(Duration::from_secs(8), async {
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            let take = chunk.len().min(MAX_BODY + 1 - body.len());
            body.extend_from_slice(&chunk[..take]);
            if body.len() > MAX_BODY {
                break;
            }
        }
        Ok::<_, reqwest::Error>(body)
    })
    .await??;
    let truncated = body.len() > MAX_BODY;
    Ok(Reply {
        status,
        protocol,
        headers,
        body: body.into_iter().take(MAX_BODY).collect(),
        truncated,
    })
}
/// Preserve the raw banner; distro revisions are not evidence of a vendor backport.
pub fn stable_version(value: &str) -> Option<[u32; 3]> {
    static STABLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(\d+)\.(\d+)\.(\d+)([-+~][A-Za-z0-9.+~:_-]+)?$").unwrap());
    static PRE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)(?:^|[-+~._])(?:dev|alpha|beta|rc)").unwrap());
    let c = STABLE.captures(value)?;
    if c.get(4).is_some_and(|s| PRE.is_match(s.as_str())) {
        return None;
    }
    Some([c[1].parse().ok()?, c[2].parse().ok()?, c[3].parse().ok()?])
}
pub fn check_exit_code(result: &Value) -> u8 {
    match result["verdict"].as_str() {
        Some("版本达到修复基线（待核验）") => 0,
        // 注入验证确认、或 3.5 分支 build 低于公开修复参考，与 PHP 的“疑似受影响”同级。
        Some(
            "疑似受影响"
            | "发现旧版 ASP.NET，需优先核验 NemesIIS"
            | "确认 NemesIIS 代码注入执行"
            | "确认 NemesIIS 命令执行",
        ) => 1,
        _ => 3,
    }
}
pub fn version_risk(v: &str) -> (&'static str, &'static str) {
    let Some(p) = stable_version(v) else {
        return (
            "无法判断",
            "预发布、格式不明或未识别的版本声明，不按正式修复版判断",
        );
    };
    let fix = match (p[0], p[1]) {
        (8, 2) => Some(35),
        (8, 3) => Some(36),
        (8, 4) => Some(27),
        (8, 5) => Some(12),
        _ => None,
    };
    if let Some(fix) = fix {
        if p[2] < fix {
            return (
                "疑似受影响",
                "披露版本低于官方修复基线；需排除发行版回补补丁",
            );
        }
        return (
            "版本达到修复基线（待核验）",
            "仅为远程版本声明；需核验实际 Web 实例与厂商补丁",
        );
    }
    if matches!((p[0], p[1]), (5, 4..=6) | (7, 0..=4) | (8, 0..=1)) {
        return (
            "疑似受影响",
            "已停止上游维护的 PHP；补丁状态未知，需核验厂商或源码回补",
        );
    }
    ("无法判断", "规则未覆盖此版本，不推断安全状态")
}
pub(crate) fn http2_screening(
    cve: &str,
    version_status: Option<&str>,
    protocol: Option<&str>,
    headers: &[(String, String)],
    blocked: bool,
) -> Value {
    let intermediary_hint = headers.iter().any(|(name, value)| {
        !value.trim().is_empty()
            && ["via", "cf-ray", "x-amz-cf-id"]
                .iter()
                .any(|header| name.eq_ignore_ascii_case(header))
    });
    let (status, reason) = if blocked || intermediary_hint {
        ("insufficient_evidence", "intermediary_response")
    } else {
        match version_status {
            Some("potential") if protocol == Some("h2") => {
                ("potential", "affected_version_and_http2")
            }
            Some("potential") if protocol.is_some() => {
                ("insufficient_evidence", "http2_not_observed")
            }
            Some("potential") => ("insufficient_evidence", "protocol_unknown"),
            Some(
                "meets_vendor_reference" | "meets_upstream_reference" | "outside_upstream_range",
            ) => ("version_reference", "version_reference"),
            _ => ("insufficient_evidence", "version_unknown"),
        }
    };
    json!({"cve": cve, "status": status, "reason": reason})
}

pub fn inspect(headers: &[(String, String)], body: &[u8]) -> Value {
    inspect_with_library(headers, body, None, &crate::fingerprints::builtin())
}
pub fn inspect_with_library(
    headers: &[(String, String)],
    body: &[u8],
    url: Option<&Url>,
    library: &crate::fingerprints::Library,
) -> Value {
    inspect_response(headers, body, url, library, None, None)
}
fn inspect_response(
    headers: &[(String, String)],
    body: &[u8],
    url: Option<&Url>,
    library: &crate::fingerprints::Library,
    protocol: Option<&str>,
    server_versions: Option<&crate::nemes_iis::Versions>,
) -> Value {
    let fingerprints = library.detect(url, headers, body);
    let mut evidence = vec![];
    let mut versions = BTreeSet::new();
    let mut strong = false;
    for (name, value) in headers {
        let low = name.to_ascii_lowercase();
        if matches!(low.as_str(), "x-powered-by" | "server") && PHP.is_match(value) {
            strong = true;
            evidence.push(json!({"kind":"response_header","detail":format!("{name}: {}",value.chars().take(300).collect::<String>())}));
            for c in VERSION.captures_iter(value) {
                versions.insert(c[1].to_owned());
            }
        }
        if low == "set-cookie"
            && value
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("phpsessid=")
        {
            strong = true;
            evidence.push(
                json!({"kind":"cookie_name","detail":"PHPSESSID（值已省略，可自定义或伪造）"}),
            );
        }
    }
    let weak = WEAK.is_match(&String::from_utf8_lossy(body));
    if weak {
        evidence.push(json!({"kind":"page_reference","detail":"页面引用 .php 路径，仅为弱线索"}));
    }
    let versions: Vec<_> = versions.into_iter().collect();
    let (mut verdict, mut reason) = if versions.len() > 1 {
        ("无法判断", "检测到多个版本声明，请核查代理头与后端实例")
    } else if let Some(v) = versions.first() {
        version_risk(v)
    } else if strong {
        (
            "已识别 PHP 特征，版本未知",
            "需主机侧核验；特征可被隐藏或伪造",
        )
    } else if weak || fingerprints["php_hint"] == true {
        (
            "疑似使用 PHP",
            "页面路径或 CMS/框架特征仅为线索；PHP 版本及实际实例仍需核实",
        )
    } else {
        ("未发现 PHP 特征", "不代表未使用 PHP，也不代表无漏洞")
    };
    let mut assessment = crate::assessment::remote(headers, body, &versions);
    assessment["surfaces"] = crate::surfaces::inspect(url, body);
    let java4shell = crate::java4shell::remote(&fingerprints);
    let nginx2root =
        crate::nginx2root::remote(headers, fingerprints["blocked_hint"] == true, protocol);
    let apache2root =
        crate::apache2root::remote(headers, fingerprints["blocked_hint"] == true, protocol);
    let observation = crate::nemes_iis::Observation {
        headers,
        body,
        url,
        protocol,
        blocked: fingerprints["blocked_hint"] == true,
    };
    let mut nemes = crate::nemes_iis::assess(&observation);
    if let Some(server) = server_versions.and_then(|table| url.and_then(|u| table.lookup(u))) {
        nemes.apply_server(server);
    }
    let nemes_iis = nemes.to_json(&observation, None);
    if verdict == "未发现 PHP 特征" && java4shell["status"] == "java_product_hint" {
        verdict = "发现 Java 服务线索，需核验 Java4Shell";
        reason = "网页特征不能确认 JVM build、CPU 或启动参数；请提交主机核验材料";
    }
    // 版本已达标或不在影响面内时，不因为"是 IIS"而抬高总判定。
    if verdict == "未发现 PHP 特征" && nemes.impact.level != crate::nemes_iis::LEVEL_NOT_AFFECTED
    {
        match (nemes.impact.level, nemes.verdict) {
            (crate::nemes_iis::LEVEL_CONFIRMED, _) => {
                verdict = "发现旧版 ASP.NET，需优先核验 NemesIIS";
                reason = "版本信息显示该 ASP.NET 补丁级别低于修复基线；请核对实际补丁与运行实例";
            }
            (_, crate::nemes_iis::Verdict::AspnetConfirmed) => {
                verdict = "发现 IIS 与经典 ASP.NET，需核验 NemesIIS";
                reason = "4.x 的 X-AspNet-Version 只是 CLR 版本；补丁级别需服务器侧核对，或由管理员允许后执行注入验证";
            }
            (_, crate::nemes_iis::Verdict::AspnetSuspect) => {
                verdict = "疑似 IIS 与经典 ASP.NET，需核验 NemesIIS";
                reason = "仅观察到 IIS 或 .aspx 线索；需确认应用框架，再决定是否做注入验证";
            }
            _ => {}
        }
    }
    if nemes.impact.level == crate::nemes_iis::LEVEL_CONFIRMED {
        assessment["review_priority"] = json!("high");
    }
    let warnings: Vec<_> = versions
        .iter()
        .filter(|v| version_risk(v).0 == "疑似受影响")
        .cloned()
        .collect();
    if !warnings.is_empty() {
        assessment["review_priority"] = json!("high");
    }

    if fingerprints["blocked_hint"] == true {
        verdict = "无法完成检测";
        reason = "命中挑战页特征，响应可能来自防护层；不能据此判断业务实例，不自动绕过";
        assessment["patch"] = crate::assessment::observation(
            "unknown",
            "intermediary_response",
            "none",
            "挑战页响应不能确认业务实例的补丁状态；版本声明仅作为原始线索保留",
        );
    }
    json!({"fingerprints":fingerprints,"java4shell":java4shell,"nginx2root":nginx2root,"apache2root":apache2root,"nemes_iis":nemes_iis,"version_warnings":warnings,"assessment":assessment,"verdict":verdict,"reason":reason,"versions":versions,"evidence":evidence,"cves":["CVE-2026-109618","CVE-2026-109619"],"rule_date":RULE_DATE,"source":SOURCE,"rule_provenance":"2026-10-23 已核对 PHP 官方 GHSA 与 php-src NEWS；Java4Shell 独立证据见 java4shell 字段","exploitation_verified":false})
}
async fn headers_using<F, Fut>(mut fetch: F) -> Result<(Reply, IpAddr, Vec<Value>)>
where
    F: FnMut(RequestKind) -> Fut,
    Fut: std::future::Future<Output = Result<(Reply, IpAddr)>>,
{
    let (mut reply, mut ip) = fetch(RequestKind::Head).await?;
    let mut trace = vec![
        json!({"method":"HEAD","http_status":reply.status,"ip":ip.to_string(),"body_read":false}),
    ];
    if matches!(reply.status, 405 | 501) {
        let (mut fallback, next_ip) = fetch(RequestKind::GetHeaders).await?;
        trace.push(json!({"method":"GET","http_status":fallback.status,"ip":next_ip.to_string(),"body_read":false}));
        // The fallback has its own protocol. Do not merge negotiation across requests.
        fallback.headers.extend(reply.headers);
        reply = fallback;
        ip = next_ip;
    }
    Ok((reply, ip, trace))
}
pub async fn scan(target: &str, cfg: &Config) -> Value {
    let library = cfg
        .fingerprint_library
        .clone()
        .unwrap_or_else(crate::fingerprints::builtin);
    let (server_versions, versions_error) = match load_nemes_versions(cfg) {
        Ok(table) => (table, None),
        Err(error) => (None, Some(error)),
    };
    let trace = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let fallback: std::sync::Arc<std::sync::Mutex<Option<(String, String, String)>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let mut result = if cfg.headers_only {
        let trace = trace.clone();
        let mark = fallback.clone();
        scan_using_library(
            target,
            move |u: Url| {
                let trace = trace.clone();
                let mark = mark.clone();
                async move {
                    let (reply, ip, requests) = headers_using(|kind| {
                        let u = u.clone();
                        let mark = mark.clone();
                        async move {
                            let ips = resolve(&u, cfg).await?;
                            match request_method(cfg, &u, ips[0], kind).await {
                                Ok(reply) => Ok((reply, ips[0])),
                                Err(first) => {
                                    // 与参考实现 `-fallback` 一致：换协议再试一次。
                                    let Some(alt) =
                                        scheme_swapped(&u).filter(|_| cfg.nemes_poc.fallback)
                                    else {
                                        return Err(first);
                                    };
                                    let ips = resolve(&alt, cfg).await?;
                                    match request_method(cfg, &alt, ips[0], kind).await {
                                        Ok(reply) => {
                                            *mark.lock().unwrap() = Some((
                                                u.scheme().to_owned(),
                                                alt.scheme().to_owned(),
                                                alt.to_string(),
                                            ));
                                            Ok((reply, ips[0]))
                                        }
                                        Err(_) => Err(first),
                                    }
                                }
                            }
                        }
                    })
                    .await?;
                    *trace.lock().unwrap() = requests;
                    Ok((reply, ip))
                }
            },
            false,
            library,
            server_versions.clone(),
        )
        .await
    } else {
        let mark = fallback.clone();
        scan_using_library(
            target,
            move |u: Url| {
                let mark = mark.clone();
                async move {
                    let ips = resolve(&u, cfg).await?;
                    match request_pinned(cfg, &u, ips[0]).await {
                        Ok(reply) => Ok((reply, ips[0])),
                        Err(first) => {
                            // 与参考实现 `-fallback` 一致：换协议再试一次，仍失败返回原始错误。
                            let Some(alt) = scheme_swapped(&u).filter(|_| cfg.nemes_poc.fallback)
                            else {
                                return Err(first);
                            };
                            let ips = resolve(&alt, cfg).await?;
                            match request_pinned(cfg, &alt, ips[0]).await {
                                Ok(reply) => {
                                    *mark.lock().unwrap() = Some((
                                        u.scheme().to_owned(),
                                        alt.scheme().to_owned(),
                                        alt.to_string(),
                                    ));
                                    Ok((reply, ips[0]))
                                }
                                Err(_) => Err(first),
                            }
                        }
                    }
                }
            },
            true,
            library,
            server_versions.clone(),
        )
        .await
    };
    if cfg.headers_only {
        result["requests"] = json!(*trace.lock().unwrap());
    }
    if let Some((from, to, effective)) = fallback.lock().unwrap().clone() {
        result["scheme_fallback"] = json!(true);
        result["scheme_note"] = json!(format!("{from} 传输失败，已回退 {to}"));
        result["effective_url"] = json!(effective);
    }
    result["scan_mode"] = json!(if cfg.headers_only {
        "headers_only"
    } else {
        "full"
    });
    if cfg.headers_only {
        result["assessment"]["multipart"] = crate::assessment::observation(
            "unknown",
            "not_tested",
            "none",
            "仅响应头模式，不读取页面或发送 multipart POST",
        );
    }
    if cfg.probe_multipart
        && !cfg.headers_only
        && result["http_status"]
            .as_u64()
            .is_some_and(|s| (200..300).contains(&s))
        && result["verdict"] != "无法完成检测"
    {
        let probe: Result<(Reply, IpAddr, Url)> = async {
            let u = normalize(
                result["final_url"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("缺少目标"))?,
            )?;
            let ips = resolve(&u, cfg).await?;
            Ok((
                request_method(cfg, &u, ips[0], RequestKind::Multipart).await?,
                ips[0],
                u,
            ))
        }
        .await;
        result["assessment"]["multipart"] = match probe {
            Ok((reply, ip, u)) => {
                let status = if (200..300).contains(&reply.status) {
                    "responded"
                } else if matches!(reply.status, 405 | 415) {
                    "rejected"
                } else {
                    "unknown"
                };
                let mut observation = crate::assessment::observation(
                    status,
                    "minimal_multipart_control",
                    "low",
                    "一次小型普通表单 POST；响应不证明 PHP 解析、upload_progress 开启或漏洞存在；不跟随 POST 跳转",
                );
                observation["http_status"] = json!(reply.status);
                observation["connected_ip"] = json!(ip.to_string());
                observation["url"] = json!(u.as_str());
                observation["checked_at"] = json!(chrono::Utc::now().to_rfc3339());
                observation
            }
            Err(_) => crate::assessment::observation(
                "unknown",
                "minimal_multipart_control",
                "none",
                "范围、TLS、DNS 或传输失败，不能据此认定不支持 multipart",
            ),
        };
    }
    if cfg.probe_nemes_iis && result["nemes_iis"].is_object() {
        if let Some(error) = versions_error.clone() {
            result["nemes_iis"]["versions_note"] = json!(format!(
                "服务器侧版本核对文件读取失败：{}",
                error.chars().take(200).collect::<String>()
            ));
        }
        // 与 `-raw-dump` 对齐：把本次将要使用的注入模板放进结果，便于现场复核。
        if cfg.nemes_poc.enabled {
            let host = cfg
                .nemes_poc
                .host_header
                .clone()
                .or_else(|| {
                    result["final_url"]
                        .as_str()
                        .and_then(|v| Url::parse(v).ok())
                        .and_then(|u| u.host_str().map(str::to_owned))
                })
                .unwrap_or_default();
            let page = cfg
                .nemes_poc
                .page
                .clone()
                .unwrap_or_else(|| crate::nemes_iis::pick_page(&[Some(target)]));
            result["nemes_iis"]["template"] = crate::nemes_iis::template_summary(
                &host,
                &page,
                cfg.nemes_poc.dots,
                &cfg.nemes_poc.winsxs,
            );
        }
        if nemes_poc_applies(cfg, &result) {
            let probe: Result<crate::nemes_iis::PoCResult> = async {
                let u = effective_url(&result)?;
                let ips = resolve(&u, cfg).await?;
                // 复用扫描实际连通的地址：多 A 记录或轮询 DNS 下，重新解析可能
                // 拿到另一个不可达的地址，导致基线连接超时。
                let ip = poc_connected_ip(&result, ips[0]);
                nemes_poc_run(&u, ip, cfg, &result).await
            }
            .await;
            match probe {
                Ok(poc) => merge_nemes_poc(&mut result, &poc),
                Err(error) => {
                    result["nemes_iis"]["poc"] = json!({
                        "status":"ERROR",
                        "message":error.to_string().chars().take(300).collect::<String>(),
                    });
                    result["nemes_iis"]["preconditions_verified"] = json!(false);
                }
            }
        } else {
            result["nemes_iis"]["poc_note"] = json!(nemes_poc_skip_reason(cfg, &result));
        }
        if nemes_exec_applies(cfg, &result) {
            let probe: Result<crate::nemes_iis::ExecResult> = async {
                let u = effective_url(&result)?;
                let ips = resolve(&u, cfg).await?;
                let ip = poc_connected_ip(&result, ips[0]);
                nemes_exec_run(&u, ip, cfg, &result).await
            }
            .await;
            match probe {
                Ok(exec) => merge_nemes_exec(&mut result, &exec),
                Err(error) => {
                    result["nemes_iis"]["exec"] = json!({
                        "status":"EXEC_ERROR",
                        "message":error.to_string().chars().take(300).collect::<String>(),
                    });
                }
            }
        } else if cfg.nemes_poc.exec_ack || !cfg.nemes_poc.exec_command.trim().is_empty() {
            result["nemes_iis"]["exec_note"] = json!(nemes_exec_skip_reason(cfg, &result));
        }
    }
    if cfg.probe_upload_progress {
        let mut observation = crate::assessment::observation(
            "unknown",
            "not_tested",
            "none",
            "未执行：需要完整 GET 成功、无挑战/拦截且未强制仅响应头模式",
        );
        if !cfg.headers_only
            && result["http_status"]
                .as_u64()
                .is_some_and(|s| (200..300).contains(&s))
            && result["verdict"] != "无法完成检测"
        {
            let probe: Result<(Reply, IpAddr, Url)> = async {
                let u = effective_url(&result)?;
                let ips = resolve(&u, cfg).await?;
                Ok((
                    request_method(cfg, &u, ips[0], RequestKind::Progress).await?,
                    ips[0],
                    u,
                ))
            }
            .await;
            observation = match probe {
                Ok((reply, ip, u)) => {
                    let baseline_cookie = result["evidence"]
                        .as_array()
                        .is_some_and(|v| v.iter().any(|e| e["kind"] == "cookie_name"));
                    let mut o = progress_observation(&reply, baseline_cookie);
                    o["connected_ip"] = json!(ip.to_string());
                    o["url"] = json!(u.as_str());
                    o["checked_at"] = json!(chrono::Utc::now().to_rfc3339());
                    o
                }
                Err(_) => crate::assessment::observation(
                    "unknown",
                    "minimal_upload_progress_observation",
                    "none",
                    "范围、TLS、DNS 或传输失败；不能据此判断是否开启、存在漏洞或已修复",
                ),
            };
        }
        result["assessment"]["upload_progress_probe"] = observation;
    }
    result
}
#[cfg(test)]
async fn scan_using<F, Fut>(target: &str, fetch: F) -> Value
where
    F: FnMut(Url) -> Fut,
    Fut: std::future::Future<Output = Result<(Reply, IpAddr)>>,
{
    scan_using_mode(target, fetch, true).await
}
#[cfg(test)]
async fn scan_using_mode<F, Fut>(target: &str, fetch: F, follow_redirects: bool) -> Value
where
    F: FnMut(Url) -> Fut,
    Fut: std::future::Future<Output = Result<(Reply, IpAddr)>>,
{
    scan_using_library(
        target,
        fetch,
        follow_redirects,
        crate::fingerprints::builtin(),
        None,
    )
    .await
}
async fn scan_using_library<F, Fut>(
    target: &str,
    mut fetch: F,
    follow_redirects: bool,
    library: std::sync::Arc<crate::fingerprints::Library>,
    server_versions: Option<std::sync::Arc<crate::nemes_iis::Versions>>,
) -> Value
where
    F: FnMut(Url) -> Fut,
    Fut: std::future::Future<Output = Result<(Reply, IpAddr)>>,
{
    let mut result = json!({"target":target,"checked_at":chrono::Utc::now().to_rfc3339(),"hops":[],"fingerprints":library.detect(None,&[],&[]),"assessment":crate::assessment::remote(&[],&[],&[])});
    let outcome: Result<()> = async {
        let mut u = normalize(target)?;
        for hop in 0..4 {
            let (r, ip) = fetch(u.clone()).await?;
            let findings = inspect_response(
                &r.headers,
                &r.body,
                Some(&u),
                &library,
                r.protocol,
                server_versions.as_deref(),
            );
            result["hops"].as_array_mut().unwrap().push(
                json!({"url":u.as_str(),"ip":ip.to_string(),"status":r.status,"findings":findings}),
            );
            for (k, v) in findings.as_object().unwrap() {
                result[k] = v.clone();
            }
            result["final_url"] = json!(u.as_str());
            result["connected_ip"] = json!(ip.to_string());
            result["http_status"] = json!(r.status);
            result["body_truncated"] = json!(r.truncated);
            if result["fingerprints"]["blocked_hint"] == true {
                result["verdict"] = json!("无法完成检测");
                result["reason"] =
                    json!("命中挑战页特征，响应可能来自防护层；不能据此判断业务实例，不自动绕过");
                result["assessment"]["patch"] = crate::assessment::observation(
                    "unknown",
                    "intermediary_response",
                    "none",
                    "挑战页响应不能确认业务实例的补丁状态；版本声明仅作为原始线索保留",
                );
                break;
            }
            let location = r
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"));
            if follow_redirects
                && matches!(r.status, 301 | 302 | 303 | 307 | 308)
                && let Some((_, loc)) = location
            {
                if hop == 3 {
                    bail!("重定向次数超过限制")
                }
                u = normalize(u.join(loc)?.as_str())?;
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            if matches!(r.status, 401 | 403 | 407 | 429) || r.status >= 500 {
                result["verdict"] = json!("无法完成检测");
                result["reason"] = json!("HTTP 状态提示认证、拦截、限流或服务异常；已保留可见特征");
            }
            break;
        }
        Ok(())
    }
    .await;
    if let Err(e) = outcome {
        result["verdict"] = json!("无法完成检测");
        result["reason"] = json!(e.to_string().chars().take(300).collect::<String>());
        result["exploitation_verified"] = json!(false);
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;

    fn direct_config() -> Config {
        serde_json::from_value(serde_json::json!({
            "public_origin": "http://localhost",
            "database": "unused",
        }))
        .unwrap()
    }
    #[test]
    fn target_expansion_matches_the_reference_rules() {
        let ports = parse_ports("");
        assert_eq!(ports, DEFAULT_PORTS.to_vec());
        let urls = expand_target_line("192.0.2.1", &ports).unwrap();
        assert_eq!(urls.len(), DEFAULT_PORTS.len());
        assert!(urls.contains(&"http://192.0.2.1".to_owned()));
        assert!(urls.contains(&"https://192.0.2.1".to_owned()));
        assert!(urls.contains(&"http://192.0.2.1:8080".to_owned()));

        // /30 共 4 个地址，跳过网络号与广播地址。
        assert_eq!(
            expand_target_line("192.0.2.0/30", &[80]).unwrap(),
            vec!["http://192.0.2.1", "http://192.0.2.2"]
        );
        // /31 与 /32 按 RFC 3021 不跳过。
        assert_eq!(
            expand_target_line("192.0.2.4/31", &[80]).unwrap(),
            vec!["http://192.0.2.4", "http://192.0.2.5"]
        );
        assert_eq!(
            expand_target_line("192.0.2.9/32", &[443]).unwrap(),
            vec!["https://192.0.2.9"]
        );
        // 范围包含两端，IPv6 同样支持。
        assert_eq!(
            expand_target_line("192.0.2.1-192.0.2.3", &[8080])
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            expand_target_line("2001:db8::/126", &[80]).unwrap(),
            vec![
                "http://[2001:db8::]",
                "http://[2001:db8::1]",
                "http://[2001:db8::2]",
                "http://[2001:db8::3]",
            ]
        );
        // 过大的网段拒绝，避免误填。
        assert!(expand_target_line("192.0.2.0/8", &[80]).is_err());
        assert!(expand_target_line("2001:db8::/64", &[80]).is_err());
        // URL、域名与含连字符的主机名原样保留。
        assert_eq!(
            expand_target_line("https://example.com/a", &ports).unwrap(),
            vec!["https://example.com/a"]
        );
        assert_eq!(
            expand_target_line("my-host.example.com", &ports).unwrap(),
            vec!["my-host.example.com"]
        );
    }

    #[test]
    fn target_expansion_is_bounded_by_the_url_budget() {
        // /16 × 10 个默认端口超过单次展开上限。
        assert!(expand_target_line("192.0.2.0/16", &DEFAULT_PORTS).is_err());
        // 同样的网段只用一个端口可以展开。
        assert_eq!(
            expand_target_line("192.0.2.0/16", &[80]).unwrap().len(),
            65_534
        );
    }

    #[test]
    fn inline_nemes_versions_take_precedence_over_file() {
        let mut cfg = Config {
            collection_defaults: Default::default(),
            public_origin: "http://localhost".into(),
            admins: Default::default(),
            allow_anonymous: false,
            probe_multipart: false,
            probe_upload_progress: false,
            probe_nemes_iis: false,
            nemes_poc: Default::default(),
            headers_only: false,
            fingerprint_file: None,
            fingerprint_library: None,
            allow_without_whitelist: false,
            allow_local_targets: true,
            allowed_networks: vec![],
            allowed_domains: vec![],
            allowed_ports: vec![80, 443],
            proxy: None,
            database: String::new(),
            users: Default::default(),
        };
        cfg.nemes_poc.versions_file = Some("Z:/does/not/exist".into());
        cfg.nemes_poc.versions_inline = Some("10.1.1.1\t4.8.4813.0".into());
        let table = load_nemes_versions(&cfg).unwrap().unwrap();
        let impact = table
            .lookup(&Url::parse("https://10.1.1.1/").unwrap())
            .unwrap();
        assert_eq!(impact.level, "NOT_AFFECTED");
    }
    #[test]
    fn scheme_fallback_swaps_protocol_and_default_ports_only() {
        let https = Url::parse("https://a.example.com/login.aspx").unwrap();
        assert_eq!(
            scheme_swapped(&https).unwrap().as_str(),
            "http://a.example.com/login.aspx"
        );
        let custom = Url::parse("https://a.example.com:8443/login.aspx").unwrap();
        assert_eq!(
            scheme_swapped(&custom).unwrap().as_str(),
            "http://a.example.com:8443/login.aspx"
        );
        let explicit_default = Url::parse("https://a.example.com:443/x").unwrap();
        assert_eq!(
            scheme_swapped(&explicit_default).unwrap().as_str(),
            "http://a.example.com/x"
        );
        let up = Url::parse("http://a.example.com:80/x").unwrap();
        assert_eq!(
            scheme_swapped(&up).unwrap().as_str(),
            "https://a.example.com/x"
        );
        assert!(scheme_swapped(&Url::parse("ftp://a.example.com/x").unwrap()).is_none());
    }

    #[tokio::test]
    async fn passive_scan_uses_one_response_for_all_specialties() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let body = b"<html><input type=\"hidden\" name=\"__VIEWSTATE\" value=\"x\"></html>";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\nX-AspNet-Version: 4.0.30319\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body).await;
            }
        });
        let cfg = Config {
            collection_defaults: Default::default(),
            public_origin: "http://localhost".into(),
            admins: Default::default(),
            allow_anonymous: false,
            probe_multipart: false,
            probe_upload_progress: false,
            probe_nemes_iis: true,
            nemes_poc: Default::default(),
            headers_only: false,
            fingerprint_file: None,
            fingerprint_library: None,
            allow_without_whitelist: true,
            allow_local_targets: true,
            allowed_networks: vec![],
            allowed_domains: vec![],
            allowed_ports: vec![port],
            proxy: None,
            database: String::new(),
            users: Default::default(),
        };
        let result = scan(&format!("http://127.0.0.1:{port}/"), &cfg).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        server.abort();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "PHP/Java/NGINX/Apache/IIS 判定必须复用同一次 GET 响应"
        );
        assert_eq!(result["nemes_iis"]["verdict_kind"], "ASPNET-CONFIRMED");
        assert_eq!(
            result["verdict"],
            "发现 IIS 与经典 ASP.NET，需核验 NemesIIS"
        );
    }

    #[test]
    fn local_targets_are_allowed_but_metadata_endpoints_are_not() {
        assert!(local_target("127.0.0.1".parse().unwrap()));
        assert!(local_target("::1".parse().unwrap()));
        assert!(local_target("169.254.10.10".parse().unwrap()));
        assert!(!local_target("169.254.169.254".parse().unwrap()));
        assert!(!local_target("10.0.0.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn passive_nginx_screening_combines_version_and_connection_evidence() {
        for (server, protocol, via, expected_status, expected_reason) in [
            (
                "nginx/1.31.8",
                Some("h2"),
                None,
                "potential",
                "affected_version_and_http2",
            ),
            (
                "nginx/1.31.8",
                Some("http/1.1"),
                None,
                "insufficient_evidence",
                "http2_not_observed",
            ),
            (
                "nginx/1.31.8",
                None,
                None,
                "insufficient_evidence",
                "protocol_unknown",
            ),
            (
                "nginx",
                Some("h2"),
                None,
                "insufficient_evidence",
                "version_unknown",
            ),
            (
                "nginx/1.31.8",
                Some("h2"),
                Some("2.0 edge"),
                "insufficient_evidence",
                "intermediary_response",
            ),
            (
                "nginx/1.31.9",
                Some("h2"),
                None,
                "version_reference",
                "version_reference",
            ),
        ] {
            let mut calls = 0;
            let result = scan_using("https://example.test", |_| {
                calls += 1;
                async move {
                    let mut headers = vec![("server".into(), server.into())];
                    if let Some(value) = via {
                        headers.push(("Via".into(), value.into()));
                    }
                    Ok((
                        Reply {
                            status: 200,
                            protocol,
                            headers,
                            body: vec![],
                            truncated: false,
                        },
                        "192.0.2.1".parse().unwrap(),
                    ))
                }
            })
            .await;
            assert_eq!(calls, 1);
            let nginx = &result["nginx2root"];
            assert_eq!(nginx["response_protocol"], json!(protocol));
            assert_eq!(
                nginx["http2_negotiated"],
                json!(protocol.map(|v| v == "h2"))
            );
            assert_eq!(nginx["http2_screening"]["status"], expected_status);
            assert_eq!(nginx["http2_screening"]["reason"], expected_reason);
            assert_eq!(nginx["patch_verified"], false);
            assert_eq!(nginx["exploitability_confirmed"], false);
            assert_eq!(*nginx, result["hops"][0]["findings"]["nginx2root"]);
        }
    }

    #[tokio::test]
    async fn passive_apache_report_preserves_negotiated_protocol() {
        let result = scan_using_library(
            "https://example.test",
            |_| async {
                Ok((
                    Reply {
                        status: 200,
                        protocol: Some("h2"),
                        headers: vec![("server".into(), "Apache/2.4.70".into())],
                        body: vec![],
                        truncated: false,
                    },
                    "192.0.2.1".parse().unwrap(),
                ))
            },
            false,
            crate::fingerprints::builtin(),
            None,
        )
        .await;
        assert_eq!(result["apache2root"]["version_status"], "potential");
        assert_eq!(result["apache2root"]["http2_negotiated"], true);
        assert_eq!(result["apache2root"]["patch_verified"], false);
        assert_eq!(
            result["apache2root"]["http2_screening"]["status"],
            "potential"
        );
    }

    #[tokio::test]
    async fn configured_fingerprints_use_only_fetched_responses_and_stop_at_challenges() {
        let library=crate::fingerprints::Library::from_json(r#"{"schema":"php-selfcheck-fingerprints/v1","version":"custom","mode":"extend","rules":[{"id":"own","name":"Our PHP app","category":"framework","runtime":"php","any":[{"source":"header","header":"x-app","pattern":"^our-app$"}]}]}"#).unwrap();
        let mut calls = 0;
        let r = scan_using_library(
            "https://example.com",
            |_| {
                calls += 1;
                async {
                    Ok((
                        Reply {
                            protocol: None,
                            status: 200,
                            headers: vec![("x-app".into(), "our-app".into())],
                            body: vec![],
                            truncated: false,
                        },
                        "10.0.0.1".parse().unwrap(),
                    ))
                }
            },
            true,
            library,
            None,
        )
        .await;
        assert_eq!(calls, 1);
        assert_eq!(r["verdict"], "疑似使用 PHP");
        assert_eq!(r["fingerprints"]["library"]["version"], "custom");
        assert_eq!(
            r["hops"][0]["findings"]["fingerprints"]["matches"][0]["evidence"][0]["url"],
            "https://example.com/"
        );
        let mut calls = 0;
        let r = scan_using_library(
            "https://example.com",
            |_| {
                calls += 1;
                async {
                    Ok((
                        Reply {
                            protocol: None,
                            status: 302,
                            headers: vec![
                                ("cf-mitigated".into(), "challenge".into()),
                                ("location".into(), "https://elsewhere.invalid/".into()),
                            ],
                            body: vec![],
                            truncated: false,
                        },
                        "10.0.0.1".parse().unwrap(),
                    ))
                }
            },
            true,
            crate::fingerprints::builtin(),
            None,
        )
        .await;
        assert_eq!(calls, 1);
        assert_eq!(r["verdict"], "无法完成检测");
    }
    #[tokio::test]
    async fn headers_mode_falls_back_only_on_405_501_and_never_reads_body() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        for fallback_status in [405, 501] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                for method in ["HEAD", "GET"] {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut bytes = [0; 4096];
                    let n = socket.read(&mut bytes).await.unwrap();
                    let text = String::from_utf8_lossy(&bytes[..n]);
                    assert!(text.starts_with(&format!("{method} / ")));
                    assert!(!text.to_lowercase().contains("authorization:"));
                    if method == "HEAD" {
                        socket.write_all(format!("HTTP/1.1 {fallback_status} Unsupported\r\nX-Powered-By: PHP/8.4.26\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
                    } else {
                        socket.write_all(b"HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.4.27\r\nContent-Length: 999999\r\n\r\nPHP/8.2.34").await.unwrap();
                    }
                }
            });
            let u = Url::parse(&format!("http://headers.invalid:{port}/")).unwrap();
            let cfg = direct_config();
            let (reply, _, trace) = tokio::time::timeout(
                Duration::from_secs(2),
                headers_using(|kind| {
                    let u = u.clone();
                    let cfg = cfg.clone();
                    async move {
                        Ok((
                            request_method(&cfg, &u, "127.0.0.1".parse().unwrap(), kind).await?,
                            "127.0.0.1".parse().unwrap(),
                        ))
                    }
                }),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(reply.body.is_empty());
            assert_eq!(trace.len(), 2);
            assert_eq!(trace[1]["method"], "GET");
            let finding = inspect(&reply.headers, &reply.body);
            assert_eq!(finding["verdict"], "无法判断");
            assert_eq!(finding["version_warnings"][0], "8.4.26");
            server.await.unwrap();
        }
        for status in [200, 302, 403, 500] {
            let mut calls = 0;
            let (reply, _, trace) = headers_using(|kind| {
                calls += 1;
                assert!(matches!(kind, RequestKind::Head));
                async move {
                    Ok((
                        Reply {
                            protocol: None,
                            status,
                            headers: vec![],
                            body: vec![],
                            truncated: false,
                        },
                        "10.0.0.1".parse().unwrap(),
                    ))
                }
            })
            .await
            .unwrap();
            assert_eq!(calls, 1);
            assert_eq!(trace.len(), 1);
            assert_eq!(reply.status, status);
        }
    }
    #[tokio::test]
    async fn headers_mode_does_not_follow_redirects() {
        let mut calls = 0;
        let result = scan_using_mode(
            "https://example.com",
            |_| {
                calls += 1;
                async {
                    Ok((
                        Reply {
                            protocol: None,
                            status: 302,
                            headers: vec![("Location".into(), "https://elsewhere.invalid/".into())],
                            body: vec![],
                            truncated: false,
                        },
                        "10.0.0.1".parse().unwrap(),
                    ))
                }
            },
            false,
        )
        .await;
        assert_eq!(calls, 1);
        assert_eq!(result["hops"].as_array().unwrap().len(), 1);
        assert_eq!(result["final_url"], "https://example.com/");
    }
    #[tokio::test]
    async fn redirect_revalidates_scope() {
        let cfg = Config {
            collection_defaults: Default::default(),
            public_origin: "http://localhost".into(),
            admins: Default::default(),
            allow_anonymous: false,
            probe_multipart: false,
            probe_upload_progress: false,
            probe_nemes_iis: false,
            nemes_poc: Default::default(),
            headers_only: false,
            fingerprint_file: None,
            fingerprint_library: None,
            allow_without_whitelist: false,
            allow_local_targets: true,
            allowed_networks: vec!["10.0.0.0/8".into()],
            allowed_domains: vec![],
            allowed_ports: vec![80],
            proxy: None,
            database: String::new(),
            users: Default::default(),
        };
        let result = scan_using("http://example.com", |u: Url| {
            let cfg = cfg.clone();
            async move {
                if u.host_str() == Some("example.com") {
                    Ok((
                        Reply {
                            protocol: None,
                            status: 302,
                            headers: vec![(
                                "Location".into(),
                                "http://169.254.169.254/latest".into(),
                            )],
                            body: vec![],
                            truncated: false,
                        },
                        "10.1.1.1".parse().unwrap(),
                    ))
                } else {
                    validate_addresses(&u, &cfg, &["169.254.169.254".parse().unwrap()])?;
                    panic!("metadata address must be rejected before transport")
                }
            }
        })
        .await;
        assert_eq!(result["verdict"], "无法完成检测");
        assert_eq!(result["hops"].as_array().unwrap().len(), 1);
    }
    #[tokio::test]
    async fn blocked_http_status_and_redirect_limit() {
        for status in [401, 403, 407, 429, 503] {
            let result = scan_using("https://example.com", move |_| async move {
                Ok((
                    Reply {
                        protocol: None,
                        status,
                        headers: vec![],
                        body: vec![],
                        truncated: false,
                    },
                    "10.1.1.1".parse().unwrap(),
                ))
            })
            .await;
            assert_eq!(result["verdict"], "无法完成检测");
        }
        let result = scan_using("https://example.com", |_| async {
            Ok((
                Reply {
                    protocol: None,
                    status: 302,
                    headers: vec![("location".into(), "/again".into())],
                    body: vec![],
                    truncated: false,
                },
                "10.1.1.1".parse().unwrap(),
            ))
        })
        .await;
        assert_eq!(result["hops"].as_array().unwrap().len(), 4);
        assert_eq!(result["reason"], "重定向次数超过限制");
    }
    #[test]
    fn nemes_poc_only_runs_on_eligible_authorised_targets() {
        let mut cfg = Config {
            collection_defaults: Default::default(),
            public_origin: "http://localhost".into(),
            admins: Default::default(),
            allow_anonymous: false,
            probe_multipart: false,
            probe_upload_progress: false,
            probe_nemes_iis: true,
            nemes_poc: Default::default(),
            headers_only: false,
            fingerprint_file: None,
            fingerprint_library: None,
            allow_without_whitelist: true,
            allow_local_targets: true,
            allowed_networks: vec![],
            allowed_domains: vec![],
            allowed_ports: vec![],
            proxy: None,
            database: String::new(),
            users: Default::default(),
        };
        let clr = json!({"nemes_iis":{"impact_level":"LIKELY","verdict_kind":"ASPNET-CONFIRMED"},"verdict":"发现 IIS 与经典 ASP.NET，需核验 NemesIIS"});
        // 默认策略：未允许、未授权 → 不执行
        assert!(!nemes_poc_applies(&cfg, &clr));
        cfg.nemes_poc.enabled = true;
        assert!(!nemes_poc_applies(&cfg, &clr));
        cfg.nemes_poc.ack = true;
        assert!(nemes_poc_applies(&cfg, &clr));
        let below = json!({"nemes_iis":{"impact_level":"CONFIRMED","verdict_kind":"ASPNET-CONFIRMED"},"verdict":"发现旧版 ASP.NET，需优先核验 NemesIIS"});
        assert!(nemes_poc_applies(&cfg, &below));
        let offline = json!({"nemes_iis":{"impact_level":"UNREACHABLE","verdict_kind":"UNREACHABLE"},"verdict":"无法完成检测"});
        assert!(!nemes_poc_applies(&cfg, &offline));
        assert!(nemes_poc_skip_reason(&cfg, &offline).contains("拦截层"));
        let nginx = json!({"nemes_iis":{"impact_level":"NOT_AFFECTED","verdict_kind":"NOT-ASPNET"},"verdict":"未发现 PHP 特征"});
        assert!(!nemes_poc_applies(&cfg, &nginx));
        let missing = json!({"verdict":"未发现 PHP 特征"});
        assert!(!nemes_poc_applies(&cfg, &missing));
        let no_fingerprints = Config {
            probe_nemes_iis: false,
            ..cfg.clone()
        };
        assert!(!nemes_poc_applies(&no_fingerprints, &clr));
        let headers = Config {
            headers_only: true,
            ..cfg.clone()
        };
        assert!(!nemes_poc_applies(&headers, &clr));
        let mut unacked = cfg.clone();
        unacked.nemes_poc.ack = false;
        assert_eq!(
            nemes_poc_skip_reason(&unacked, &clr),
            "未执行：缺少本次授权确认（--nemes-poc-ack 或页面勾选）"
        );
    }
    #[test]
    fn post_scan_requests_prefer_the_effective_fallback_url() {
        let result = json!({
            "final_url": "https://a.example.com/login.aspx",
            "effective_url": "http://a.example.com/login.aspx",
        });
        assert_eq!(
            effective_url(&result).unwrap().as_str(),
            "http://a.example.com/login.aspx"
        );
        let legacy = json!({"final_url": "https://a.example.com/login.aspx"});
        assert_eq!(
            effective_url(&legacy).unwrap().as_str(),
            "https://a.example.com/login.aspx"
        );
    }

    #[test]
    fn poc_reuses_the_scanned_connected_ip() {
        let resolved: IpAddr = "192.0.2.10".parse().unwrap();
        let scanned: IpAddr = "192.0.2.99".parse().unwrap();
        assert_eq!(
            poc_connected_ip(&json!({"connected_ip":"192.0.2.99"}), resolved),
            scanned
        );
        assert_eq!(poc_connected_ip(&json!({}), resolved), resolved);
        assert_eq!(
            poc_connected_ip(&json!({"connected_ip":"not-an-ip"}), resolved),
            resolved
        );
    }
    #[tokio::test]
    async fn nemes_poc_confirms_against_the_local_lab() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        tokio::spawn(async move {
            let _ = crate::serve_nemes_lab("vuln", "127.0.0.1", port).await;
        });
        // 等靶场起来
        for _ in 0..40 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut cfg = Config {
            collection_defaults: Default::default(),
            public_origin: "http://localhost".into(),
            admins: Default::default(),
            allow_anonymous: false,
            probe_multipart: false,
            probe_upload_progress: false,
            probe_nemes_iis: true,
            nemes_poc: Default::default(),
            headers_only: false,
            fingerprint_file: None,
            fingerprint_library: None,
            allow_without_whitelist: true,
            allow_local_targets: true,
            allowed_networks: vec![],
            allowed_domains: vec![],
            allowed_ports: vec![port],
            proxy: None,
            database: String::new(),
            users: Default::default(),
        };
        cfg.nemes_poc.enabled = true;
        cfg.nemes_poc.ack = true;
        cfg.nemes_poc.winsxs =
            vec!["x86_netfx4-aspnet_webadmin_test_4.0.30319.0_none_0000000000000000".to_owned()];
        let u = Url::parse(&format!("http://127.0.0.1:{port}/default.aspx")).unwrap();
        let result = json!({
            "final_url": u.as_str(),
            "verdict": "发现 IIS 与经典 ASP.NET，需核验 NemesIIS",
            "nemes_iis": {"impact_level":"LIKELY","verdict_kind":"ASPNET-CONFIRMED"},
        });
        let poc = nemes_poc_run(&u, "127.0.0.1".parse().unwrap(), &cfg, &result)
            .await
            .unwrap();
        assert_eq!(poc.status, "INJECTION_CONFIRMED", "{}", poc.message);
        let mut merged = result.clone();
        merge_nemes_poc(&mut merged, &poc);
        assert_eq!(merged["verdict"], "确认 NemesIIS 代码注入执行");
        assert_eq!(merged["exploitation_verified"], true);
        assert_eq!(merged["nemes_iis"]["impact_level"], "CONFIRMED");
        assert_eq!(merged["nemes_iis"]["preconditions_verified"], true);
        assert_eq!(check_exit_code(&merged), 1);
    }
    #[tokio::test]
    async fn tls_does_not_accept_plaintext_endpoint() {
        use tokio::{io::AsyncWriteExt, net::TcpListener};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        });
        assert!(
            request_pinned(
                &direct_config(),
                &Url::parse(&format!("https://test.invalid:{port}/")).unwrap(),
                "127.0.0.1".parse().unwrap()
            )
            .await
            .is_err()
        );
        server.await.unwrap();
    }
    #[test]
    fn progress_cookie_and_reflection_never_confirm_configuration_or_cve() {
        let reply = Reply {
            protocol: None,
            status: 200,
            headers: vec![("set-cookie".into(), "PHPSESSID=SECRET; HttpOnly".into())],
            body: b"selfcheck marker reflected".to_vec(),
            truncated: false,
        };
        let o = progress_observation(&reply, true);
        assert_eq!(o["status"], "session_cookie_hint");
        assert_eq!(o["confidence"], "low");
        assert_eq!(o["baseline_session_cookie_observed"], true);
        assert_eq!(o["exploitation_verified"], false);
        assert!(!o.to_string().contains("SECRET"));
        assert!(!o.to_string().contains("marker reflected"));
        let empty = Reply {
            protocol: None,
            headers: vec![],
            ..reply
        };
        assert_eq!(progress_observation(&empty, false)["status"], "unknown");
    }
    #[tokio::test]
    async fn progress_probe_is_bounded_plain_text_without_session_fixation_or_redirects() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = vec![];
            loop {
                let mut buf = [0; 2048];
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
                if data.ends_with(b"--PHPSELFCheckProgress--\r\n") {
                    break;
                }
            }
            let text = String::from_utf8(data).unwrap();
            assert!(text.len() < 2048);
            assert!(text.starts_with("POST /check "));
            assert!(text.contains("PHP_SESSION_UPLOAD_PROGRESS"));
            assert!(text.contains("filename=\"php-selfcheck.txt\""));
            assert!(!text.contains("<?"));
            assert!(!text.contains("PHPSESSID"));
            assert!(!text.to_lowercase().contains("\r\ncookie:"));
            assert!(!text.to_lowercase().contains("\r\nauthorization:"));
            assert!(!text.contains("serialize_handler"));
            stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        });
        let reply = request_method(
            &direct_config(),
            &Url::parse(&format!("http://progress.invalid:{port}/check")).unwrap(),
            "127.0.0.1".parse().unwrap(),
            RequestKind::Progress,
        )
        .await
        .unwrap();
        assert_eq!(reply.status, 302);
        server.await.unwrap();
    }
    #[tokio::test]
    async fn multipart_control_is_small_and_does_not_follow_redirect() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = vec![];
            loop {
                let mut buf = [0; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
                if data.ends_with(b"--PHPSELFCheckControl--\r\n") {
                    break;
                }
            }
            let text = String::from_utf8(data).unwrap();
            assert!(text.starts_with("POST /check "));
            assert!(text.len() < 1024);
            assert!(text.contains("selfcheck_control"));
            assert!(!text.contains("PHP_SESSION_UPLOAD_PROGRESS"));
            assert!(!text.contains("filename="));
            stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        });
        let reply = request_method(
            &direct_config(),
            &Url::parse(&format!("http://control.invalid:{port}/check")).unwrap(),
            "127.0.0.1".parse().unwrap(),
            RequestKind::Multipart,
        )
        .await
        .unwrap();
        assert_eq!(reply.status, 302);
        server.await.unwrap();
    }
    #[tokio::test]
    async fn pinned_transport_keeps_host_and_limits_body() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 8192];
            let n = s.read(&mut request).await.unwrap();
            assert!(
                String::from_utf8_lossy(&request[..n])
                    .to_lowercase()
                    .contains(&format!("host: test.invalid:{port}"))
            );
            let body = vec![b'x'; MAX_BODY + 100];
            s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nX-Powered-By: PHP/8.2.34\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let _ = s.write_all(&body).await;
        });
        // Injection is private to this unit test. Production always runs scope checks.
        let r = request_pinned(
            &direct_config(),
            &Url::parse(&format!("http://test.invalid:{port}/")).unwrap(),
            "127.0.0.1".parse().unwrap(),
        )
        .await
        .unwrap();
        assert!(r.truncated);
        assert_eq!(r.body.len(), MAX_BODY);
        assert_eq!(inspect(&r.headers, &r.body)["verdict"], "疑似受影响");
        server.await.unwrap();
    }
}
