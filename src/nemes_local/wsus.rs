//! MS-WUSP §§3.1.5.2–4 and 3.1.5.10. One short-lived SOAP 1.1 exchange
//! resolves catalog file identifiers. No computer registration, synchronization,
//! event reporting, persisted cookies, or changes to the Windows Update Agent.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use roxmltree::{Document, Node, ParsingOptions};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug)]
pub(crate) struct TransportSecurity {
    pub https: bool,
    pub skip_certificate_check: bool,
}

// Classification uses only static identifiers and numeric codes. Displayable
// server text travels separately from the transport error and session data.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TransportError(pub &'static str, pub u32);
impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.0, self.1)
    }
}
impl std::error::Error for TransportError {}

#[derive(Debug)]
struct Phase(&'static str);
impl std::fmt::Display for Phase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

pub(super) fn diagnostic(error: &anyhow::Error) -> Value {
    let TransportError(op, native) = error
        .downcast_ref::<TransportError>()
        .copied()
        .unwrap_or(TransportError("SOAP_INVALID", 0));
    let stage = error.downcast_ref::<Phase>().map_or_else(
        || {
            if op.starts_with("DNS_") {
                "DNS"
            } else {
                "Request"
            }
        },
        |p| p.0,
    );
    let code = match (op, native) {
        ("HTTP", n) => format!("HTTP_{n}"),
        (op, _) if op.starts_with("TCP_") => op.to_owned(),
        (op, _) if op.starts_with("SOAP_") || op.starts_with("DNS_") || op.starts_with("TLS_") => {
            op.to_owned()
        }
        ("WinHttpSetOption(RESOLUTION_HOSTNAME)", _) => "DNS_PIN".into(),
        (_, 12002) => "TIMEOUT".into(),
        (_, 12007) => "DNS_RESOLVE".into(),
        (_, 12029..=12031) => "CONNECT".into(),
        (_, 12037) => "TLS_CERT_DATE_INVALID".into(),
        (_, 12038) => "TLS_CERT_CN_INVALID".into(),
        (_, 12045) => "TLS_INVALID_CA".into(),
        (_, 12175 | 12157) => "TLS".into(),
        (_, 0) => op.to_owned(),
        (_, n) => format!("WINHTTP_{n}"),
    };
    let (zh, en) = match code.as_str() {
        "TLS_CERT_CN_INVALID" => (
            "证书名称不匹配。请填写证书 SAN 中的完整域名。使用 IP 时证书须包含对应 IP。",
            "Certificate name mismatch. Use the DNS name in the certificate SAN or an IP listed in its IP SAN.",
        ),
        "TLS_INVALID_CA" => (
            "证书颁发机构不受信任，请核对内网 CA 和中间证书链。",
            "Untrusted certificate authority. Check the internal CA and intermediate chain.",
        ),
        "TLS_CERT_DATE_INVALID" => (
            "请检查证书有效期和本机时间。",
            "Check certificate validity dates and the local clock.",
        ),
        "TLS_CERT_REVOKED" => (
            "证书已吊销，请联系管理员更换。",
            "The certificate was revoked. Ask the administrator to replace it.",
        ),
        "TLS_CERT_REV_FAILED" => (
            "无法验证证书吊销状态，请核对内网证书服务。",
            "Could not verify certificate revocation. Check the internal certificate services.",
        ),
        "TLS_CERT_WRONG_USAGE" => (
            "证书用途不符，请核对服务器身份验证用途。",
            "Check the certificate's server authentication usage.",
        ),
        "TLS" | "TLS_SECURITY_CHANNEL_ERROR" | "TLS_INVALID_CERT" => (
            "TLS 验证或协商失败，请核对 HTTPS 端口、证书域名、信任链和 TLS 版本。",
            "TLS failed. Check the HTTPS port, certificate DNS name, trust chain and TLS version.",
        ),
        "CONNECT" | "TIMEOUT" => (
            "请核对 WSUS 监听端口、网络和防火墙。HTTPS 常用 8531，HTTP 常用 8530。",
            "Check the WSUS listener and firewall. Typical ports are 8531 for HTTPS and 8530 for HTTP.",
        ),
        "DNS_PIN" => (
            "系统无法固定 DNS 解析结果。请核对 WinHTTP 版本，或使用证书覆盖的私网 IP。",
            "Cannot pin the resolved address. Check WinHTTP support or use a private IP listed in the certificate.",
        ),
        "DNS_PRIVATE" => (
            "域名必须解析到内网私有 IPv4 地址。",
            "The hostname must resolve only to private IPv4 addresses.",
        ),
        "DNS_RESOLVE" => (
            "无法解析内网域名，请检查 DNS。",
            "Cannot resolve the internal name. Check DNS.",
        ),
        "HTTP_401" | "HTTP_403" => (
            "服务拒绝请求，请检查 IIS 身份验证、SSL 要求和客户端访问权限。",
            "Access denied. Check IIS authentication, SSL requirements and client permissions.",
        ),
        "HTTP_404" | "HTTP_410" => (
            "找不到 WSUS 服务端点，请核对站点绑定、端口和虚拟目录。",
            "WSUS endpoint not found. Check site bindings, port and virtual directories.",
        ),
        "HTTP_503" | "SOAP_ServerBusy" => (
            "WSUS 暂不可用，请核对 WsusPool 状态并稍后重试。",
            "WSUS unavailable. Check WsusPool and retry later.",
        ),
        "HTTP_500" | "SOAP_InternalServerError" => (
            "WSUS 内部错误，请按失败阶段检查 IIS 与 WSUS 日志。",
            "Server error. Check IIS and WSUS logs for the failed operation.",
        ),
        "CLIENT_NAME" => (
            "本机名不符合 DNS 标签格式，无法生成 WSUS 客户端请求。",
            "The local computer name is not a valid DNS name for WSUS.",
        ),
        "SOAP_RegistrationRequired" => (
            "服务端要求注册，请联系 WSUS 管理员。程序未注册此主机。",
            "WSUS requires registration. Contact its administrator. This tool does not register clients.",
        ),
        "SOAP_InvalidCookie"
        | "SOAP_CookieExpired"
        | "SOAP_ConfigChanged"
        | "SOAP_ServerChanged"
        | "SOAP_InvalidAuthorizationCookie" => (
            "请核对服务器时间、配置及负载均衡节点的会话一致性。",
            "Check server time, configuration and session consistency across load-balanced nodes.",
        ),
        "SOAP_AUTH" => (
            "请核对 SimpleAuthWebService 和 SimpleTargeting 配置。",
            "Check SimpleAuthWebService and SimpleTargeting configuration.",
        ),
        "SOAP_INVALID" | "SOAP_FAULT" | "SOAP_InvalidParameters" => (
            "返回内容不符合 WSUS SOAP 协议，请核对端口、服务类型和 WSUS 日志。",
            "Unexpected WSUS SOAP response. Check the endpoint, port and WSUS logs.",
        ),
        s if s.starts_with("HTTP_3") => (
            "为防止跨站请求，程序不跟随重定向。请填写 WSUS 的直接地址。",
            "Redirects are blocked. Enter the direct WSUS origin.",
        ),
        _ => (
            "请按步骤和错误码核对客户端、端口及 WSUS 日志。",
            "Use the stage and code to check the client, port and WSUS logs.",
        ),
    };
    let mut d = json!({"Stage":stage,"Operation":op,"NativeCode":native,"Code":code,"Message":zh,"MessageEn":en});
    if let Some(text) = server_message(error) {
        d["ServerMessage"] = json!(text);
    }
    d["Summary"] = json!(failure_line(&d));
    d
}

// An exception to certificate validation does not enable TLS on an HTTP listener.
// Preserve the OS error and avoid diagnosing a blocked port from a timeout alone.
pub(super) fn endpoint_diagnostic(error: &anyhow::Error, origin: &str) -> Value {
    let mut d = diagnostic(error);
    let code = d["Code"].as_str().unwrap_or_default();
    let op = d["Operation"].as_str().unwrap_or_default();
    let (phase, zh, en) = if code.starts_with("TCP_") {
        d["Stage"] = json!("TCP");
        (
            "TCP",
            "无法建立 TCP 连接。核对目标端口的监听、路由和防火墙。WSUS 常用 HTTP 8530、HTTPS 8531。",
            "TCP connection failed. Check listener, routing and firewall. WSUS typically uses HTTP 8530 or HTTPS 8531.",
        )
    } else if (matches!(code, "TLS" | "TLS_SECURITY_CHANNEL_ERROR")
        || (code == "TIMEOUT" && op == "WinHttpSendRequest"))
        && origin.starts_with("https://")
        && origin.ends_with(":8530")
    {
        (
            "TLS",
            "8530 通常是 HTTP。跳过证书校验无法启用 TLS。核对绑定后选择 HTTP 8530 或 HTTPS 8531。",
            "8530 usually serves HTTP. Skipping certificate checks cannot enable TLS. Verify the binding before choosing HTTP 8530 or HTTPS 8531.",
        )
    } else if code == "TIMEOUT"
        && matches!(
            op,
            "WinHttpReceiveResponse" | "WinHttpReadData" | "WinHttpQueryDataAvailable"
        )
    {
        (
            "Response",
            "已发送请求，等待 WSUS 响应超时。请核对 WsusPool、客户端 Web 服务及 IIS 日志。",
            "The request was sent. WSUS response timed out. Check WsusPool, ClientWebService and IIS logs.",
        )
    } else if code == "TIMEOUT" && op == "WinHttpSendRequest" && origin.starts_with("https://") {
        (
            "Connect/TLS",
            "连接、TLS 协商或发送超时。请核对 HTTPS 监听、证书域名、TLS 和防火墙。跳过证书校验不能解决端口超时。",
            "Connect, TLS or send timed out. Check the HTTPS binding, DNS name, TLS and firewall. Skipping certificate checks cannot fix a port timeout.",
        )
    } else {
        return d;
    };
    d["Message"] = json!(zh);
    d["MessageEn"] = json!(en);
    d["TransportPhase"] = json!(phase);
    d["Summary"] = json!(failure_line(&d));
    d
}

pub(super) fn failure_line(d: &Value) -> String {
    let stage = d["Stage"].as_str().unwrap_or("WSUS");
    let code = d["Code"].as_str().unwrap_or("WSUS_ERROR");
    let native = d["NativeCode"].as_u64().unwrap_or(0);
    let operation = d["Operation"].as_str().unwrap_or_default();
    let detail = if native > 0 && operation != "HTTP" {
        format!(" · {native}")
    } else {
        String::new()
    };
    format!("WSUS 查询失败 / Query failed    {stage} · {code}{detail}")
}

const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const CLIENT: &str = "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService";
const SIMPLE: &str = "http://www.microsoft.com/SoftwareDistribution/Server/SimpleAuthWebService";
const CLIENT_PATH: &str = "/ClientWebService/Client.asmx";
const SIMPLE_PATH: &str = "/SimpleAuthWebService/SimpleAuth.asmx";
const VERSION: &str = "<protocolVersion>1.8</protocolVersion>";

fn client_id() -> String {
    #[cfg(windows)]
    if let Some(id) = super::reg_string(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate",
        "SusClientId",
    ) && id.len() == 36
        && id != "00000000-0000-0000-0000-000000000000"
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
    {
        return id.to_ascii_lowercase();
    }
    let mut bytes: [u8; 16] = rand::random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let id = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    )
}

fn dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// WSDL uses qualified elements. Inspect direct children only, rejecting duplicate
// fields and namespace substitutions instead of searching the whole response.
fn optional<'a, 's>(parent: Node<'a, 's>, name: &str) -> Result<Option<Node<'a, 's>>> {
    let mut fields = parent
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == name);
    let field = fields.next();
    ensure!(
        fields.next().is_none()
            && field
                .is_none_or(|node| node.tag_name().namespace() == parent.tag_name().namespace()),
        "Invalid WSUS field"
    );
    Ok(field)
}

fn required<'a, 's>(parent: Node<'a, 's>, name: &str) -> Result<Node<'a, 's>> {
    optional(parent, name)?.context("Missing WSUS field")
}

fn text<'a, 's>(parent: Node<'a, 's>, name: &str) -> Result<&'a str> {
    let node = required(parent, name)?;
    ensure!(
        node.children().count() == 1 && node.first_child().is_some_and(|n| n.is_text()),
        "Invalid WSUS value"
    );
    node.text().context("Empty WSUS value")
}

fn timestamp(parent: Node<'_, '_>, name: &str) -> Result<String> {
    let value = text(parent, name)?;
    // Preserve the server's original precision and time zone, including
    // XML dateTime values without an explicit time zone.
    ensure!(
        value.len() <= 40
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || b"T:-+.Z".contains(&b))
            && (DateTime::parse_from_rfc3339(value).is_ok()
                || NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").is_ok()),
        "Invalid WSUS time"
    );
    Ok(value.to_owned())
}

fn binary(parent: Node<'_, '_>, name: &str, limit: usize) -> Result<String> {
    let value: String = text(parent, name)?
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    ensure!(
        !value.is_empty() && value.len() <= limit && STANDARD.decode(&value).is_ok(),
        "Invalid WSUS binary"
    );
    Ok(value)
}

fn parse_response(raw: &[u8]) -> Result<Document<'_>> {
    ensure!(raw.len() <= 1024 * 1024, "WSUS response too large");
    let response = std::str::from_utf8(raw)?;
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: 20_000,
        entity_resolver: None,
    };
    let doc = Document::parse_with_options(response, options)
        .map_err(|_| anyhow::anyhow!("Invalid WSUS XML"))?;
    let envelope = doc.root_element();
    ensure!(
        envelope.has_tag_name((SOAP, "Envelope"))
            && envelope
                .descendants()
                .filter(Node::is_element)
                .all(|n| n.ancestors().nth(33).is_none()),
        "Invalid WSUS envelope"
    );
    Ok(doc)
}

// Server-provided text is untrusted. Never use it to choose a KB, retry,
// follow a URL or classify an error. Keep a single short line per field.
fn safe_excerpt(input: &str) -> Option<&str> {
    use regex::Regex;
    use std::sync::LazyLock;
    static SENSITIVE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)cookie|authorization|proxy-auth|bearer|pass(word|wd|phrase)|credential|secret|token|private|",
            r"\b(basic|ntlm|negotiate|user(name|[ _-]?id)|pwd|key|sid|ticket|signature)\b|",
            r"api[ _-]?key|client[ _-]?id|session|encrypteddata|stack ?trace|exception at|",
            r"\b\w+(\.\w+)+\(|密码|凭据|令牌|密钥|会话|口令|堆栈|[a-z0-9_\-]{24,}",
        )).unwrap()
    });
    let text = input.trim();
    if text.is_empty()
        || text.chars().count() > 240
        || text.starts_with('-')
        || !text
            .chars()
            .all(|c| c.is_alphanumeric() || " .,:;!()'_-，。：；！（）".contains(c))
        || SENSITIVE.is_match(text)
    {
        return None;
    }
    Some(text)
}

fn fault_text(fault: Node<'_, '_>) -> Option<String> {
    // SOAP 1.1 fault children are unqualified. Neither nested elements nor
    // duplicate fields can substitute for a simple, direct text node.
    fn field<'a, 'b>(parent: Node<'a, 'b>, name: &str) -> Option<Node<'a, 'b>> {
        let mut matches = parent
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == name);
        let node = matches.next()?;
        (matches.next().is_none() && node.tag_name().namespace().is_none()).then_some(node)
    }
    let mut parts = Vec::new();
    for (name, node) in [
        ("faultstring", field(fault, "faultstring")),
        (
            "Message",
            field(fault, "detail").and_then(|detail| field(detail, "Message")),
        ),
    ] {
        if let Some(n) = node
            && n.children().count() == 1
            && n.first_child().is_some_and(|x| x.is_text())
            && let Some(s) = n
                .text()
                .and_then(|text| text.lines().next())
                .and_then(safe_excerpt)
        {
            parts.push(format!("{name}: {s}"));
        }
    }
    (!parts.is_empty()).then(|| parts.join(" | "))
}

fn short_body(mime: &str, raw: &[u8]) -> Option<String> {
    if raw.len() > 32 * 1024 {
        return None;
    }
    let input = std::str::from_utf8(raw)
        .ok()?
        .trim_start_matches('\u{feff}');
    let mime = mime.split(';').next()?.trim();
    let text = if mime.eq_ignore_ascii_case("text/plain") {
        input
    } else if mime.eq_ignore_ascii_case("text/html") {
        // Read only the title of a short IIS error page. Never interpret HTML.
        static TITLE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r"(?i)\A\s*(?:<!doctype\s+html[^>]*>\s*)?<html\b[^>]*>\s*(?:<head\b[^>]*>\s*)?(?:<meta\b[^>]*>\s*)*<title>([^<>]+)</title>").unwrap()
        });
        TITLE.captures(input)?.get(1)?.as_str()
    } else {
        return None;
    };
    safe_excerpt(text).map(str::to_owned)
}

#[derive(Debug)]
struct ServerMessage(String);
impl std::fmt::Display for ServerMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WSUS returned an error")
    }
}

pub(super) fn server_message(error: &anyhow::Error) -> Option<&str> {
    error.downcast_ref::<ServerMessage>().map(|m| m.0.as_str())
}

// HTTP errors remain failures even if their bodies look like a success.
// Only MS-WUSP's defined ErrorCode on a SOAP fault can affect session retry.
pub(super) fn http_error(
    code: u32,
    version: &str,
    reason: &str,
    mime: &str,
    raw: &[u8],
    soap: bool,
) -> anyhow::Error {
    let version = match version {
        "HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/2.0" | "HTTP/3" => version,
        _ => "HTTP",
    };
    let mut line = format!("{version} {code}");
    if let Some(reason) = safe_excerpt(reason) {
        line.push(' ');
        line.push_str(reason);
    }
    let (fault, detail) = if soap && code == 500 {
        soap_fault(raw).unwrap_or_default()
    } else {
        (None, None)
    };
    if let Some(detail) = detail.or_else(|| short_body(mime, raw)) {
        line.push_str(" | ");
        line.push_str(&detail);
    }
    let op = fault.unwrap_or("HTTP");
    anyhow::Error::new(TransportError(op, code)).context(ServerMessage(line))
}

// MS-WUSP 2.2.2.4. Accept only the enumerated direct ErrorCode.
fn fault_code(fault: Node<'_, '_>) -> Option<&'static str> {
    if !fault.has_tag_name((SOAP, "Fault")) {
        return None;
    }
    let mut details = fault
        .children()
        .filter(|n| n.has_tag_name("detail") && n.tag_name().namespace().is_none());
    let first = details.next()?;
    if details.next().is_some() {
        return None;
    }
    let value = text(first, "ErrorCode").ok()?;
    [
        "SOAP_InvalidCookie",
        "SOAP_ConfigChanged",
        "SOAP_RegistrationRequired",
        "SOAP_ServerChanged",
        "SOAP_InternalServerError",
        "SOAP_CookieExpired",
        "SOAP_InvalidParameters",
        "SOAP_InvalidAuthorizationCookie",
        "SOAP_RegistrationNotRequired",
        "SOAP_ServerBusy",
        "SOAP_FileLocationChanged",
    ]
    .into_iter()
    .find(|code| code.strip_prefix("SOAP_") == Some(value))
}
fn soap_fault(raw: &[u8]) -> Option<(Option<&'static str>, Option<String>)> {
    let doc = parse_response(raw).ok()?;
    let body = required(doc.root_element(), "Body").ok()?;
    let mut elements = body.children().filter(Node::is_element);
    let fault = elements.next()?;
    if elements.next().is_some() {
        return None;
    }
    fault
        .has_tag_name((SOAP, "Fault"))
        .then(|| (fault_code(fault), fault_text(fault)))
}

fn call<T>(
    post: &mut impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
    method: &'static str,
    parameters: &str,
    parse: impl FnOnce(Node<'_, '_>) -> Result<T>,
) -> Result<T> {
    exchange(post, method, parameters, parse).context(Phase(method))
}

fn exchange<T>(
    post: &mut impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
    method: &str,
    parameters: &str,
    parse: impl FnOnce(Node<'_, '_>) -> Result<T>,
) -> Result<T> {
    let (namespace, path) = match method {
        "GetConfig" | "GetCookie" | "GetFileLocations" => (CLIENT, CLIENT_PATH),
        "GetAuthorizationCookie" => (SIMPLE, SIMPLE_PATH),
        _ => bail!("Unsupported WSUS method"),
    };
    // Only validated DNS labels, UUIDs, timestamps and Base64 are interpolated.
    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="{SOAP}"><s:Body><{method} xmlns="{namespace}">{parameters}</{method}></s:Body></s:Envelope>"#
    );
    let raw = post(path, &format!("{namespace}/{method}"), xml.as_bytes())?;
    let doc = parse_response(&raw)?;
    let envelope = doc.root_element();
    let body = required(envelope, "Body")?;
    let mut elements = body.children().filter(Node::is_element);
    let reply = elements.next().context("Empty SOAP body")?;
    ensure!(elements.next().is_none(), "Unexpected SOAP body");
    if reply.has_tag_name((SOAP, "Fault")) {
        let err = anyhow::Error::new(TransportError(fault_code(reply).unwrap_or("SOAP_FAULT"), 0));
        return Err(match fault_text(reply) {
            Some(msg) => err.context(ServerMessage(msg)),
            None => err,
        });
    }
    ensure!(
        reply.has_tag_name((namespace, format!("{method}Response").as_str())),
        "WSUS SOAP fault or unexpected response"
    );
    let result = required(reply, &format!("{method}Result"))?;
    parse(result)
}

/// Resolve only known, canonical SHA-1 identifiers from the local catalog.
/// A location is untrusted until the caller validates its origin and contents.
pub(super) fn locations(
    hostname: &str,
    digests: &[String],
    mut post: impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
) -> Result<HashMap<String, String>> {
    if digests.is_empty() {
        return Ok(HashMap::new());
    }
    ensure!(digests.len() <= 256, "Invalid WSUS request");
    ensure!(dns_name(hostname), TransportError("CLIENT_NAME", 0));
    let mut requested = HashSet::new();
    let mut files = String::new();
    for digest in digests {
        ensure!(
            digest.len() == 28 && STANDARD.decode(digest).is_ok_and(|bytes| bytes.len() == 20),
            "Invalid WSUS digest"
        );
        if requested.insert(digest.as_str()) {
            files.push_str(&format!("<base64Binary>{digest}</base64Binary>"));
        }
    }

    let id = client_id();
    for attempt in 0..=1 {
        let result = resolve_files(hostname, &id, &files, requested.clone(), &mut post);
        if attempt == 0
            && result.as_ref().is_err_and(|err| {
                matches!(
                    err.downcast_ref::<Phase>(),
                    Some(Phase("GetCookie" | "GetFileLocations"))
                ) && matches!(
                    err.downcast_ref::<TransportError>(),
                    Some(TransportError(
                        "SOAP_InvalidCookie"
                            | "SOAP_CookieExpired"
                            | "SOAP_ConfigChanged"
                            | "SOAP_ServerChanged",
                        _
                    ))
                )
            })
        {
            continue;
        }
        return result;
    }
    unreachable!()
}

pub(super) fn get_config(
    post: &mut impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
) -> Result<String> {
    call(post, "GetConfig", VERSION, |config| {
        let auth = required(config, "AuthInfo")?;
        let plugin = required(auth, "AuthPlugInInfo")?;
        let service = text(plugin, "ServiceUrl")?;
        // The server may only confirm the fixed in-origin SimpleAuth endpoint.
        // Never resolve a new destination supplied by a SOAP response.
        ensure!(
            auth.children().filter(Node::is_element).count() == 1
                && text(plugin, "PlugInID")? == "SimpleTargeting"
                && (service.eq_ignore_ascii_case(SIMPLE_PATH)
                    || service.eq_ignore_ascii_case(&SIMPLE_PATH[1..])),
            TransportError("SOAP_AUTH", 0)
        );
        timestamp(config, "LastChange")
    })
}

fn resolve_files(
    hostname: &str,
    id: &str,
    files: &str,
    mut requested: HashSet<&str>,
    post: &mut impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
) -> Result<HashMap<String, String>> {
    let last_change = get_config(post)?;
    let auth = format!("<clientId>{id}</clientId><targetGroupName/><dnsName>{hostname}</dnsName>");
    let cookie = call(post, "GetAuthorizationCookie", &auth, |reply| {
        ensure!(
            text(reply, "PlugInId")? == "SimpleTargeting",
            "Unexpected WSUS authorization"
        );
        binary(reply, "CookieData", 65536)
    })?;

    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let params = format!(
        "<authCookies><AuthorizationCookie><PlugInId>SimpleTargeting</PlugInId><CookieData>{cookie}</CookieData></AuthorizationCookie></authCookies><lastChange>{last_change}</lastChange><currentTime>{now}</currentTime>{VERSION}"
    );
    let (expiration, encrypted) = call(post, "GetCookie", &params, |reply| {
        Ok((
            timestamp(reply, "Expiration")?,
            binary(reply, "EncryptedData", 65536)?,
        ))
    })?;

    let params = format!(
        "<cookie><Expiration>{expiration}</Expiration><EncryptedData>{encrypted}</EncryptedData></cookie><fileDigests>{files}</fileDigests>"
    );
    call(post, "GetFileLocations", &params, |reply| {
        let mut map = HashMap::new();
        let Some(rows) = optional(reply, "FileLocations")? else {
            return Ok(map);
        };
        for row in rows.children().filter(Node::is_element) {
            ensure!(
                row.has_tag_name((CLIENT, "FileLocation")),
                "Unexpected WSUS row"
            );
            let digest = binary(row, "FileDigest", 28)?;
            let url = text(row, "Url")?;
            ensure!(
                requested.remove(digest.as_str()) && !url.is_empty() && url.len() <= 2048,
                "Unexpected WSUS location"
            );
            map.insert(digest, url.to_owned());
        }
        Ok(map)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const SECOND: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const CONFIG: &str = "<LastChange>2025-01-31T04:16:35.24Z</LastChange>\
        <IsRegistrationRequired>true</IsRegistrationRequired>\
        <AuthInfo><AuthPlugInInfo><PlugInID>SimpleTargeting</PlugInID>\
        <ServiceUrl>SimpleAuthWebService/SimpleAuth.asmx</ServiceUrl></AuthPlugInInfo></AuthInfo>";
    const AUTH: &str = "<PlugInId>SimpleTargeting</PlugInId><CookieData>YW\nJj</CookieData>";
    const SESSION: &str =
        "<Expiration>2099-05-26T16:58:01.8749472</Expiration><EncryptedData>eHl6</EncryptedData>";

    fn envelope(ns: &str, method: &str, data: &str) -> Vec<u8> {
        format!(r#"<soap:Envelope xmlns:soap="{SOAP}"><soap:Body><{method}Response xmlns="{ns}"><{method}Result>{data}</{method}Result></{method}Response></soap:Body></soap:Envelope>"#).into_bytes()
    }

    fn exchange(fields: [&str; 4]) -> Result<HashMap<String, String>> {
        let digests = [FIRST.to_owned(), SECOND.to_owned(), FIRST.to_owned()];
        let mut calls = [
            "GetConfig",
            "GetAuthorizationCookie",
            "GetCookie",
            "GetFileLocations",
        ]
        .into_iter()
        .zip(fields);
        let result = locations("NODE-1.test", &digests, |path, action, request| {
            let (method, data) = calls.next().expect("unexpected WSUS operation");
            let ns = if method == "GetAuthorizationCookie" {
                SIMPLE
            } else {
                CLIENT
            };
            assert_eq!(action, format!("{ns}/{method}"));
            assert_eq!(
                path,
                if ns == SIMPLE {
                    SIMPLE_PATH
                } else {
                    CLIENT_PATH
                }
            );
            let doc = Document::parse(std::str::from_utf8(request)?)?;
            let body = required(doc.root_element(), "Body")?;
            let root = body.first_element_child().unwrap();
            assert!(root.has_tag_name((ns, method)));
            match method {
                "GetConfig" => assert_eq!(text(root, "protocolVersion")?, "1.8"),
                "GetAuthorizationCookie" => {
                    assert_eq!(text(root, "dnsName")?, "NODE-1.test");
                    assert_eq!(text(root, "clientId")?.len(), 36);
                    assert!(required(root, "targetGroupName")?.text().is_none());
                }
                "GetCookie" => {
                    let auth = required(required(root, "authCookies")?, "AuthorizationCookie")?;
                    assert_eq!(text(auth, "CookieData")?, "YWJj");
                    assert_eq!(text(root, "lastChange")?, "2025-01-31T04:16:35.24Z");
                    assert_eq!(text(root, "protocolVersion")?, "1.8");
                    timestamp(root, "currentTime")?;
                    assert!(optional(root, "oldCookie")?.is_none());
                }
                "GetFileLocations" => {
                    let session = required(root, "cookie")?;
                    assert_eq!(text(session, "EncryptedData")?, "eHl6");
                    assert_eq!(text(session, "Expiration")?, "2099-05-26T16:58:01.8749472");
                    let ids: Vec<_> = required(root, "fileDigests")?
                        .children()
                        .filter(Node::is_element)
                        .map(|n| {
                            assert!(n.has_tag_name((CLIENT, "base64Binary")));
                            n.text().unwrap()
                        })
                        .collect();
                    assert_eq!(ids, [FIRST, SECOND]);
                }
                _ => unreachable!(),
            }
            Ok(envelope(ns, method, data))
        })?;
        assert!(calls.next().is_none());
        Ok(result)
    }

    #[test]
    fn resolves_only_available_requested_files_with_one_exchange() -> Result<()> {
        let rows = format!(
            "<FileLocations><FileLocation><FileDigest>{SECOND}</FileDigest>\
            <Url>https://wsus.test:8531/Content/01/file.msu</Url></FileLocation></FileLocations>"
        );
        let result = exchange([CONFIG, AUTH, SESSION, &rows])?;
        assert_eq!(result.len(), 1);
        assert_eq!(result[SECOND], "https://wsus.test:8531/Content/01/file.msu");
        assert!(exchange([CONFIG, AUTH, SESSION, "<FileLocations/>"])?.is_empty());
        assert!(exchange([CONFIG, AUTH, SESSION, ""])?.is_empty());
        Ok(())
    }

    #[test]
    fn rejects_mismatched_and_ambiguous_locations() {
        let row = format!(
            "<FileLocation><FileDigest>{FIRST}</FileDigest><Url>https://wsus.test/a.msu</Url></FileLocation>"
        );
        for rows in [
            row.repeat(2),
            row.replace(FIRST, &STANDARD.encode([2; 20])),
            row.replace(FIRST, "bad"),
            row.replace("</Url>", "</Url><Url>other</Url>"),
            row.replace("<Url>", r#"<Url xmlns="urn:other">"#),
        ] {
            let data = format!("<FileLocations>{rows}</FileLocations>");
            assert!(exchange([CONFIG, AUTH, SESSION, &data]).is_err());
        }
    }

    #[test]
    fn rejects_unsupported_authentication_and_invalid_cookies() {
        for bad in [
            CONFIG.replace("SimpleTargeting", "Other"),
            CONFIG.replace("SimpleAuthWebService/", "https://other.test/"),
            CONFIG.replace("2025-01-31", "&lt;invalid&gt;"),
            CONFIG.replace("</AuthInfo>", "<AuthPlugInInfo/></AuthInfo>"),
        ] {
            assert!(exchange([&bad, AUTH, SESSION, ""]).is_err());
        }
        assert!(exchange([CONFIG, &AUTH.replace("YW", "!*"), SESSION, ""]).is_err());
        assert!(
            exchange([
                CONFIG,
                AUTH,
                &SESSION.replace("eHl6", &"A".repeat(65540)),
                ""
            ])
            .is_err()
        );
    }

    #[test]
    fn rejects_soap_faults_dtd_and_excessive_responses_without_retry() {
        let valid = String::from_utf8(envelope(CLIENT, "GetConfig", CONFIG)).unwrap();
        for data in [
            format!(r#"<s:Envelope xmlns:s="{SOAP}"><s:Body><s:Fault/></s:Body></s:Envelope>"#),
            format!("<!DOCTYPE Envelope>{valid}"),
            valid.replace("</soap:Body>", "</soap:Body><soap:Body/>"),
            valid.replace(CLIENT, "urn:invalid"),
            format!("{valid}{}", " ".repeat(1024 * 1024)),
            valid.replace(
                CONFIG,
                &format!("{}{}{}", "<x>".repeat(34), "</x>".repeat(34), CONFIG),
            ),
        ] {
            let mut calls = 0;
            let result = locations("node", &[FIRST.into()], |_, _, _| {
                calls += 1;
                Ok(data.as_bytes().to_vec())
            });
            assert!(result.is_err());
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn config_probe_sends_only_protocol_version_once() -> Result<()> {
        let mut count = 0;
        let changed = get_config(&mut |path, action, request| {
            count += 1;
            assert_eq!(path, CLIENT_PATH);
            assert_eq!(action, format!("{CLIENT}/GetConfig"));
            // Pin the entire probe, including the absence of SOAP headers, client
            // identifiers, hostname and cookies. Other methods may send these.
            assert_eq!(
                std::str::from_utf8(request)?,
                format!(
                    r#"<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="{SOAP}"><s:Body><GetConfig xmlns="{CLIENT}"><protocolVersion>1.8</protocolVersion></GetConfig></s:Body></s:Envelope>"#
                )
            );
            Ok(envelope(CLIENT, "GetConfig", CONFIG))
        })?;
        assert_eq!(changed, "2025-01-31T04:16:35.24Z");
        assert_eq!(count, 1);
        Ok(())
    }

    fn fault(detail: &str) -> Vec<u8> {
        format!(r#"<s:Envelope xmlns:s="{SOAP}"><s:Body><s:Fault><faultstring>PRIVATE_RESPONSE</faultstring><detail>{detail}<Message>PRIVATE_RESPONSE</Message></detail></s:Fault></s:Body></s:Envelope>"#).into_bytes()
    }

    fn check_failure(err: anyhow::Error, phase: &str, code: &str, native: u32) {
        let report = diagnostic(&err);
        assert_eq!(report["Stage"], phase);
        assert_eq!(report["Code"], code);
        assert_eq!(report["NativeCode"], native);
        for field in ["Message", "MessageEn"] {
            assert!(!report[field].as_str().unwrap().is_empty());
        }
        let line = failure_line(&report);
        assert!(line.contains(phase) && line.contains(code));
        assert!(!line.contains("PRIVATE_RESPONSE"));
        assert!(!report.to_string().contains("PRIVATE_RESPONSE"));
    }

    #[test]
    fn probe_diagnostics_keep_tls_and_http_codes_without_error_context() {
        for (op, native, code) in [
            ("TLS_CERT_CN_INVALID", 12175, "TLS_CERT_CN_INVALID"),
            ("WinHttpSendRequest", 12045, "TLS_INVALID_CA"),
            ("WinHttpSendRequest", 12037, "TLS_CERT_DATE_INVALID"),
            ("WinHttpReceiveResponse", 12002, "TIMEOUT"),
            ("HTTP", 403, "HTTP_403"),
            ("HTTP", 503, "HTTP_503"),
            ("SOAP_ServerBusy", 500, "SOAP_ServerBusy"),
        ] {
            let err = get_config(&mut |_, _, _| {
                Err(TransportError(op, native)).context("PRIVATE_RESPONSE")
            })
            .unwrap_err();
            assert_eq!(diagnostic(&err)["Operation"], op);
            check_failure(err, "GetConfig", code, native);
        }
        let err = get_config(&mut |_, _, _| Ok(b"<PRIVATE_RESPONSE>".to_vec())).unwrap_err();
        check_failure(err, "GetConfig", "SOAP_INVALID", 0);
    }

    #[test]
    fn only_a_single_direct_allowlisted_error_code_drives_fault_handling() {
        for (detail, expected) in [
            (
                "<ErrorCode>RegistrationRequired</ErrorCode>",
                Some("SOAP_RegistrationRequired"),
            ),
            ("<ErrorCode>ServerBusy</ErrorCode>", Some("SOAP_ServerBusy")),
            ("<ErrorCode>PRIVATE_RESPONSE</ErrorCode>", None),
            ("<ErrorCode>ServerBusy:PRIVATE_RESPONSE</ErrorCode>", None),
            (
                "<ErrorCode>ServerBusy</ErrorCode><ErrorCode>InvalidCookie</ErrorCode>",
                None,
            ),
            ("<Other><ErrorCode>CookieExpired</ErrorCode></Other>", None),
            (
                r#"<ErrorCode xmlns="urn:other">InvalidCookie</ErrorCode>"#,
                None,
            ),
        ] {
            let body = fault(detail);
            // The same parser handles HTTP 500 and SOAP faults returned with HTTP 200.
            assert_eq!(soap_fault(&body).unwrap(), (expected, None));
            let err = get_config(&mut |_, _, _| Ok(body.clone())).unwrap_err();
            check_failure(err, "GetConfig", expected.unwrap_or("SOAP_FAULT"), 0);
        }
    }

    #[test]
    fn only_session_faults_restart_the_exchange_at_most_once() {
        let steps = [
            ("GetConfig", CLIENT, CONFIG),
            ("GetAuthorizationCookie", SIMPLE, AUTH),
            ("GetCookie", CLIENT, SESSION),
            ("GetFileLocations", CLIENT, "<FileLocations/>"),
        ];
        for (failed, reason, http, retry) in [
            (2, "ConfigChanged", 500, true),
            (3, "CookieExpired", 0, true),
            (2, "ServerChanged", 0, true),
            (3, "InvalidCookie", 500, true),
            (0, "ConfigChanged", 0, false),
            (1, "InvalidCookie", 500, false),
            (2, "RegistrationRequired", 0, false),
            (3, "ServerBusy", 500, false),
        ] {
            for persistent in [false, true] {
                let body = fault(&format!("<ErrorCode>{reason}</ErrorCode>"));
                let label = soap_fault(&body).unwrap().0.unwrap();
                let mut calls = 0;
                // A retry must restart at GetConfig, even for a failure at GetFileLocations.
                let mut expected = steps[..=failed].iter().chain(steps.iter());
                let result = locations("node", &[FIRST.to_owned()], |_, action, _| {
                    let &(method, ns, fields) = expected.next().expect("unexpected WSUS retry");
                    assert_eq!(action, format!("{ns}/{method}"));
                    calls += 1;
                    if method == steps[failed].0 && (persistent || calls == failed + 1) {
                        if http == 500 {
                            return Err(TransportError(label, http).into());
                        }
                        return Ok(body.clone());
                    }
                    Ok(envelope(ns, method, fields))
                });
                if retry && !persistent {
                    assert!(result.unwrap().is_empty());
                    assert_eq!(calls, failed + 1 + steps.len());
                } else {
                    check_failure(result.unwrap_err(), steps[failed].0, label, http);
                    assert_eq!(calls, (failed + 1) * if retry { 2 } else { 1 });
                }
            }
        }
    }

    #[test]
    fn never_posts_empty_or_invalid_local_input() {
        assert!(
            locations("node", &[], |_, _, _| unreachable!())
                .unwrap()
                .is_empty()
        );
        for (host, digest) in [
            ("host<", FIRST),
            ("a..b", FIRST),
            ("node", "AQ=="),
            ("node", "</fileDigests>"),
        ] {
            assert!(locations(host, &[digest.to_owned()], |_, _, _| unreachable!()).is_err());
        }
    }

    #[test]
    fn timeout_and_tls_messages_follow_the_selected_endpoint() {
        for (op, number, port, phase) in [
            ("WinHttpSendRequest", 12002, 8531, "Connect/TLS"),
            ("WinHttpReceiveResponse", 12002, 8531, "Response"),
            ("WinHttpReceiveResponse", 12002, 8530, "Response"),
            ("TLS_SECURITY_CHANNEL_ERROR", 12175, 8530, "TLS"),
            ("TCP_TIMEOUT", 10060, 8531, "TCP"),
        ] {
            let d = endpoint_diagnostic(
                &anyhow::Error::new(TransportError(op, number)),
                &format!("https://wsus.example.test:{port}"),
            );
            assert_eq!(d["TransportPhase"], phase);
            assert_eq!(d["NativeCode"], number);
            assert!(d["MessageEn"].as_str().unwrap().is_ascii());
            if phase == "TLS" {
                assert!(d["MessageEn"].as_str().unwrap().contains("HTTP 8530"));
            }
        }
    }
    #[test]
    fn soap_messages_keep_original_language_and_never_select_a_retry() {
        let response = |code: &str, detail: &str| {
            format!(r#"<s:Envelope xmlns:s="{SOAP}"><s:Body><s:Fault><faultstring>Server error: request denied.</faultstring><detail><ErrorCode>{code}</ErrorCode><Message>{detail}</Message></detail></s:Fault></s:Body></s:Envelope>"#).into_bytes()
        };
        let body = response("ServerBusy", "服务暂时不可用。");
        let err = get_config(&mut |_, _, _| Ok(body.clone())).unwrap_err();
        let d = diagnostic(&err);
        assert_eq!(d["Code"], "SOAP_ServerBusy");
        assert_eq!(
            d["ServerMessage"],
            "faultstring: Server error: request denied. | Message: 服务暂时不可用。"
        );
        let err = get_config(&mut |_, _, _| {
            Err(http_error(
                500,
                "HTTP/1.1",
                "Internal Server Error",
                "text/xml",
                &body,
                true,
            ))
        })
        .unwrap_err();
        let d = diagnostic(&err);
        assert_eq!(d["Code"], "SOAP_ServerBusy");
        assert_eq!(
            d["ServerMessage"],
            "HTTP/1.1 500 Internal Server Error | faultstring: Server error: request denied. | Message: 服务暂时不可用。"
        );
        assert_eq!(d["NativeCode"], 500);
        let body = response("Other", "InvalidCookie");
        let err = get_config(&mut |_, _, _| Ok(body.clone())).unwrap_err();
        assert_eq!(diagnostic(&err)["Code"], "SOAP_FAULT");
        let err = http_error(
            500,
            "HTTP/1.1",
            "Internal Server Error",
            "text/xml",
            &body,
            false,
        );
        assert_eq!(diagnostic(&err)["Code"], "HTTP_500");
        assert_eq!(
            server_message(&err),
            Some("HTTP/1.1 500 Internal Server Error")
        );
        let timeout = anyhow::Error::new(TransportError("WinHttpReceiveResponse", 12002));
        assert!(diagnostic(&timeout)["ServerMessage"].is_null());
    }

    #[test]
    fn only_safe_short_error_fields_survive() {
        let html=br#"<!DOCTYPE html><html><head><title>IIS 10.0 Detailed Error - 403.14 - Forbidden</title></head><body>Cookie: PRIVATE_RESPONSE</body></html>"#;
        let err = http_error(
            403,
            "HTTP/1.1",
            "Forbidden",
            "text/html; charset=utf-8",
            html,
            false,
        );
        assert_eq!(
            server_message(&err),
            Some("HTTP/1.1 403 Forbidden | IIS 10.0 Detailed Error - 403.14 - Forbidden")
        );
        let err = http_error(
            503,
            "HTTP/1.1",
            "Service Unavailable",
            "text/plain",
            "正在维护。".as_bytes(),
            true,
        );
        assert_eq!(
            server_message(&err),
            Some("HTTP/1.1 503 Service Unavailable | 正在维护。")
        );
        for bad in [
            "Set-Cookie: SID value",
            "Authorization: Basic test",
            "password=abc",
            "bearer value",
            "token abc",
            "https://example.test/?key=a",
            r"C:\private\a",
            "bad\r\nHeader",
            "=formula",
            "a\u{202e}b",
            "<html><body><title>arbitrary</title></body></html>",
            "ABCDEF0123456789ABCDEF0123456789",
            &"s".repeat(241),
        ] {
            let err = http_error(404, "HTTP/1.1", bad, "text/plain", bad.as_bytes(), false);
            assert_eq!(server_message(&err), Some("HTTP/1.1 404"));
            assert!(short_body("text/html", bad.as_bytes()).is_none());
        }
        assert!(short_body("application/octet-stream", b"file content").is_none());
        let raw = format!(
            r#"<s:Envelope xmlns:s="{SOAP}"><s:Body><s:Fault><faultstring>one</faultstring><faultstring>two</faultstring><detail><Message><Text>nested</Text></Message></detail></s:Fault></s:Body></s:Envelope>"#
        );
        assert_eq!(soap_fault(raw.as_bytes()), Some((None, None)));
    }
}
