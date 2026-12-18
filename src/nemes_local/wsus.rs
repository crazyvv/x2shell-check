//! MS-WUSP metadata and file lookups, with explicit opt-in for registration.
//! In-memory sessions only. No event reports or Windows Update Agent changes.
use super::registration::{RegistrationField, Supplement};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use roxmltree::{Document, Node, ParsingOptions};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

#[path = "wsus/sync.rs"]
mod sync;
pub(super) use sync::{LiveFile, LiveUpdate};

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

// Only a closed set of field identifiers may reach the diagnostic. The values
// from the machine and any underlying collector errors stay out of reports.
fn registration_guidance(field: RegistrationField) -> (&'static str, &'static str) {
    match field {
        RegistrationField::ComputerName => (
            "请核对本机计算机名和主 DNS 后缀。",
            "Check the local computer name and primary DNS suffix.",
        ),
        RegistrationField::WindowsVersion => (
            "请核对 Windows 版本和内部版本号，确认可读取 Win32_OperatingSystem 的 Version 与 BuildNumber。",
            "Check the Windows version and build. Verify read access to Version and BuildNumber in Win32_OperatingSystem.",
        ),
        RegistrationField::ProductType => (
            "请核对本机角色（工作站、域控制器或服务器），并检查 Win32_OperatingSystem.ProductType 的读取权限。",
            "Check the local role (workstation, domain controller or server) and read access to Win32_OperatingSystem.ProductType.",
        ),
        RegistrationField::ServicePack => (
            "请确认可读取 Win32_OperatingSystem 的 ServicePackMajorVersion 与 ServicePackMinorVersion。",
            "Verify read access to ServicePackMajorVersion and ServicePackMinorVersion in Win32_OperatingSystem.",
        ),
        RegistrationField::SuiteMask => (
            "请检查系统套件标志 Win32_OperatingSystem.SuiteMask 的值及读取权限。",
            "Check the OS suite flags and read access to Win32_OperatingSystem.SuiteMask.",
        ),
        RegistrationField::OperatingSystemSKU => (
            "请核对 Windows 版本及 Win32_OperatingSystem.OperatingSystemSKU 的读取权限。",
            "Check the Windows edition and read access to Win32_OperatingSystem.OperatingSystemSKU.",
        ),
        RegistrationField::Architecture => (
            "请在“系统信息”中核对本机系统类型和处理器架构。",
            "Check System Type and processor architecture in System Information on this machine.",
        ),
        RegistrationField::BiosReleaseDate => (
            "请核对 BIOS 发布日期，并检查 Win32_BIOS.ReleaseDate 和注册表 BIOSReleaseDate 的读取权限。",
            "Check the BIOS release date and read access to Win32_BIOS.ReleaseDate and the BIOSReleaseDate registry value.",
        ),
        RegistrationField::UpdateAgentVersion => (
            r"请检查 Windows 更新代理文件 System32\wuaueng.dll 的文件版本及读取权限。",
            r"Check the file version and read permissions of the Windows Update Agent file System32\wuaueng.dll.",
        ),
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
        ("PinnedConnect" | "PinnedTls", 10060) => "TIMEOUT".into(),
        ("PinnedConnect", _) => "CONNECT".into(),
        ("PinnedTls", _) => "TLS".into(),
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
        "SOAP_RegistrationRequired"
            if stage == "RegisterComputer" || registration_status(error).0 =>
        {
            (
                "已尝试登记本机，但 WSUS 仍要求登记。已停止重试，请核对客户端记录、权限和负载均衡配置。",
                "WSUS still requires registration. Retries stopped. Check the client record, permissions and load balancer.",
            )
        }
        "SOAP_RegistrationRequired"
            if matches!(stage, "GetConfig" | "GetAuthorizationCookie" | "GetCookie") =>
        {
            (
                "WSUS 在签发有效会话前要求登记。请管理员核对授权服务和服务器日志。",
                "WSUS requested registration before issuing a session cookie. Check the authorization service and server logs.",
            )
        }
        "SOAP_RegistrationRequired" => (
            "WSUS 要求登记本机。确认地址可信后，重新打开“WSUS 地址”，勾选“允许 WSUS 按需登记本机”并重试。PowerShell 请添加 -AllowWsusRegistration。",
            "WSUS requires client registration. Verify the server, reopen WSUS address, select Allow WSUS registration if required and retry. In PowerShell add -AllowWsusRegistration.",
        ),
        "REGISTRATION_INFO" => (
            "无法核实本机信息，未发送登记请求。请检查系统信息的读取权限。",
            "Could not verify local details. No registration request was sent. Check access to system information.",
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
    if code == "REGISTRATION_INFO" {
        if let Some(&field) = error.downcast_ref::<RegistrationField>() {
            let (step, step_en) = registration_guidance(field);
            #[cfg(feature = "desktop")]
            let (step, step_en) = (
                format!("{step} 打开“WSUS 地址 → 查看 / 补录”，核实后补录缺失字段。"),
                format!(
                    "{step_en} Open WSUS address → View / Fill in and enter the verified missing value."
                ),
            );
            d["RegistrationField"] = json!(field.to_string());
            d["Message"] = json!(format!(
                "无法核实本机字段 {field}，本次未发送登记请求。{step}"
            ));
            d["MessageEn"] = json!(format!(
                "Could not verify {field}. No registration request was sent on this attempt. {step_en}"
            ));
        }
    } else if let Some(text) = server_message(error) {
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
        || (code == "TIMEOUT" && matches!(op, "WinHttpSendRequest" | "PinnedTls" | "PinnedSend")))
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
            "WinHttpReceiveResponse"
                | "WinHttpReadData"
                | "WinHttpQueryDataAvailable"
                | "PinnedRead"
        )
    {
        (
            "Response",
            "已发送请求，等待 WSUS 响应超时。请核对 WsusPool、客户端 Web 服务及 IIS 日志。",
            "The request was sent. WSUS response timed out. Check WsusPool, ClientWebService and IIS logs.",
        )
    } else if code == "TIMEOUT"
        && matches!(op, "WinHttpSendRequest" | "PinnedTls" | "PinnedSend")
        && origin.starts_with("https://")
    {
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
    let detail = if code == "REGISTRATION_INFO"
        && let Some(field) = d["RegistrationField"].as_str()
    {
        format!(" · {field}")
    } else if native > 0 && operation != "HTTP" {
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
    // A missing SusClientId must not create a fresh WSUS record on every
    // query in the same process. Never write this fallback to the registry.
    static TRANSIENT_ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TRANSIENT_ID
        .get_or_init(|| {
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
        })
        .clone()
}

pub(super) fn dns_name(name: &str) -> bool {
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

fn metadata_method(method: &str) -> bool {
    matches!(
        method,
        "SyncUpdates" | "GetExtendedUpdateInfo" | "GetExtendedUpdateInfo2"
    )
}

// Only explicit method/size failures can trigger a different lookup. A TLS,
// authorization, registration, cookie or XML failure must surface unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MetadataIssue {
    Unsupported,
    LocationChanged,
    SizeLimit,
    PageLimit,
    CacheLimit,
    TargetLimit,
    NoProgress,
}

pub(super) fn metadata_fallback(error: &anyhow::Error) -> Option<(&'static str, MetadataIssue)> {
    let method = error.downcast_ref::<Phase>()?.0;
    if !metadata_method(method) && method != "GetFileLocations" {
        return None;
    }
    let reason = match error.downcast_ref::<TransportError>()? {
        TransportError("HTTP", 404 | 405 | 501) | TransportError("SOAP_ActionNotSupported", _) => {
            MetadataIssue::Unsupported
        }
        TransportError("SOAP_SIZE_LIMIT", 0) if metadata_method(method) => MetadataIssue::SizeLimit,
        // MS-WUSP §2.2.2.4 directs the client to refresh locations. Only
        // the first identity query is followed by an unconditional digest lookup.
        TransportError("SOAP_FileLocationChanged", 0 | 500)
            if method == "GetExtendedUpdateInfo2" =>
        {
            MetadataIssue::LocationChanged
        }
        _ => return None,
    };
    Some((method, reason))
}

fn parse_response(raw: &[u8], metadata: bool) -> Result<Document<'_>> {
    // The outer SOAP XML embeds escaped CBS manifests in metadata responses.
    let limit = if metadata { 4 << 20 } else { 1 << 20 };
    ensure!(raw.len() <= limit, TransportError("SOAP_SIZE_LIMIT", 0));
    let response = std::str::from_utf8(raw)?;
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: if metadata { 80_000 } else { 20_000 },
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
    let Some(first) = details.next() else {
        // WS-Addressing exposes this machine code even when no WSUS detail
        // exists. Never enable fallback based on localized fault text.
        let mut fields = fault
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "faultcode");
        let code = fields.next()?;
        if fields.next().is_some()
            || code.tag_name().namespace().is_some()
            || code.children().count() != 1
        {
            return None;
        }
        let (prefix, value) = code.text()?.split_once(':')?;
        return (value == "ActionNotSupported"
            && matches!(
                code.lookup_namespace_uri(Some(prefix)),
                Some(
                    "http://www.w3.org/2005/08/addressing"
                        | "http://schemas.xmlsoap.org/ws/2004/08/addressing"
                )
            ))
        .then_some("SOAP_ActionNotSupported");
    };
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
        "SOAP_ActionNotSupported",
    ]
    .into_iter()
    .find(|code| code.strip_prefix("SOAP_") == Some(value))
}
fn soap_fault(raw: &[u8]) -> Option<(Option<&'static str>, Option<String>)> {
    let doc = parse_response(raw, false).ok()?;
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
        "GetConfig" | "GetCookie" | "GetFileLocations" | "RegisterComputer" => {
            (CLIENT, CLIENT_PATH)
        }
        "GetAuthorizationCookie" => (SIMPLE, SIMPLE_PATH),
        _ if metadata_method(method) => (CLIENT, CLIENT_PATH),
        _ => bail!("Unsupported WSUS method"),
    };
    // Parameters are built locally from validated fields and escaped XML.
    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="{SOAP}"><s:Body><{method} xmlns="{namespace}">{parameters}</{method}></s:Body></s:Envelope>"#
    );
    let raw = post(path, &format!("{namespace}/{method}"), xml.as_bytes())?;
    let doc = parse_response(&raw, metadata_method(method))?;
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
    if method == "RegisterComputer" {
        // MS-WUSP §2.2.2.2.3 defines an empty response, with no Result node.
        ensure!(
            reply.attributes().len() == 0
                && reply
                    .children()
                    .all(|n| n.is_text() && n.text().unwrap_or_default().trim().is_empty())
                && body.children().filter(Node::is_text).all(|n| n
                    .text()
                    .unwrap_or_default()
                    .trim()
                    .is_empty()),
            "Invalid RegisterComputer response"
        );
        return parse(reply);
    }
    let result = required(reply, &format!("{method}Result"))?;
    parse(result)
}

#[derive(Clone, Copy)]
enum Registration<'a> {
    Disabled,
    Allowed(&'a dyn Fn(&str) -> Result<String, RegistrationField>),
    Complete,
}

#[derive(Debug)]
struct RegistrationAttempt {
    completed: bool,
}

impl std::fmt::Display for RegistrationAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.completed {
            "WSUS registration completed"
        } else {
            "WSUS registration attempted"
        })
    }
}

// Keep successful registration visible even if a subsequent read fails.
// Only the two flags leave this session, never the registration payload.
pub(super) fn registration_status(error: &anyhow::Error) -> (bool, bool) {
    error
        .downcast_ref::<RegistrationAttempt>()
        .map_or((false, false), |a| (true, a.completed))
}

// One authorization per query. Keep the same client identity and updated
// cookie across sync, direct identity lookup and the final digest request.
pub(super) struct Session<'a, F> {
    post: &'a mut F,
    hostname: &'a str,
    client_id: &'a str,
    ticket: Option<(String, usize)>,
    registration: Registration<'a>,
    attempted: bool,
}

impl<F> Session<'_, F>
where
    F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
{
    pub(super) fn registered(&self) -> bool {
        matches!(self.registration, Registration::Complete)
    }

    // A late MSU lookup can trigger registration after the initial offers
    // have been returned. Preserve its status even if the transfer layer
    // handles this particular failure as an item-level error.
    pub(super) fn with_registration_status<T>(&self, result: Result<T>) -> Result<T> {
        if self.attempted {
            result.context(RegistrationAttempt {
                completed: self.registered(),
            })
        } else {
            result
        }
    }

    fn connect(&mut self) -> Result<usize> {
        if self.ticket.is_none() {
            let (cookie, max, required) = session(self.hostname, self.client_id, self.post)?;
            self.ticket = Some((cookie, max));
            if required && matches!(self.registration, Registration::Allowed(_)) {
                self.register()?;
            }
        }
        Ok(self.ticket.as_ref().unwrap().1)
    }

    fn register(&mut self) -> Result<()> {
        let Registration::Allowed(info) = self.registration else {
            bail!("WSUS registration not enabled");
        };
        let details = info(self.hostname)
            .context(TransportError("REGISTRATION_INFO", 0))
            .context(Phase("RegisterComputer"))?;
        let cookie = &self.ticket.as_ref().context("Missing WSUS session")?.0;
        self.attempted = true;
        call(
            self.post,
            "RegisterComputer",
            &format!("{cookie}{details}"),
            |_| Ok(()),
        )
        .map_err(|err| {
            // A server may echo host details. Keep only typed error codes,
            // also preserving the existing stale-cookie recovery path.
            let code = err
                .downcast_ref::<TransportError>()
                .copied()
                .unwrap_or(TransportError("SOAP_INVALID", 0));
            anyhow::Error::new(code).context(Phase("RegisterComputer"))
        })?;
        self.registration = Registration::Complete;
        Ok(())
    }

    // MS-WUSP §§3.1.5.5 and 2.2.2.4: a late, structured RegistrationRequired
    // allows replay of just this request once, with the same active cookie.
    fn request<T>(
        &mut self,
        method: &'static str,
        fields: &str,
        mut parse: impl FnMut(Node<'_, '_>) -> Result<T>,
    ) -> Result<T> {
        self.connect()?;
        let params = format!("{}{fields}", self.ticket.as_ref().unwrap().0);
        let mut decode = |reply: Node<'_, '_>| {
            let next = if matches!(method, "SyncUpdates" | "GetFileLocations") {
                optional(reply, "NewCookie")?.map(cookie_xml).transpose()?
            } else {
                None
            };
            Ok((parse(reply)?, next))
        };
        let mut result = call(self.post, method, &params, &mut decode);
        if matches!(self.registration, Registration::Allowed(_))
            && result.as_ref().is_err_and(registration_required)
        {
            self.register()?;
            result = call(self.post, method, &params, decode);
        }
        let (value, next) = result?;
        if let Some(next) = next {
            self.ticket.as_mut().unwrap().0 = next;
        }
        Ok(value)
    }

    pub(super) fn locations(&mut self, digests: &[String]) -> Result<HashMap<String, String>> {
        if digests.is_empty() {
            return Ok(HashMap::new());
        }
        ensure!(digests.len() <= 256, "Invalid WSUS request");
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

        let params = format!("<fileDigests>{files}</fileDigests>");
        self.request("GetFileLocations", &params, |reply| {
            let map = file_locations(reply)?;
            ensure!(
                map.keys().all(|digest| requested.contains(digest.as_str())),
                "Unexpected WSUS location"
            );
            Ok(map)
        })
    }
}

fn registration_required(err: &anyhow::Error) -> bool {
    matches!(
        err.downcast_ref::<TransportError>(),
        Some(TransportError("SOAP_RegistrationRequired", 0 | 500))
    )
}

// A session restart must discard all revision IDs, file locations and cookies
// from the previous attempt. The retry reuses the same client identity.
pub(super) fn with_session<T, F>(
    hostname: &str,
    registration: Option<&Supplement>,
    post: &mut F,
    query: impl FnMut(&mut Session<'_, F>) -> Result<T>,
) -> Result<T>
where
    F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
{
    let Some(fields) = registration else {
        return run_session(hostname, Registration::Disabled, post, query);
    };
    // Borrow the operator's supplement for this one session. The collector
    // runs only after WSUS actually requests registration.
    let collect = |name: &str| super::registration::computer_info_with(name, fields);
    run_session(hostname, Registration::Allowed(&collect), post, query)
}

fn run_session<T, F>(
    hostname: &str,
    registration: Registration<'_>,
    post: &mut F,
    mut query: impl FnMut(&mut Session<'_, F>) -> Result<T>,
) -> Result<T>
where
    F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
{
    ensure!(dns_name(hostname), TransportError("CLIENT_NAME", 0));
    let id = client_id();
    let mut client = Session {
        post,
        hostname,
        client_id: &id,
        ticket: None,
        registration,
        attempted: false,
    };
    for attempt in 0..=1 {
        client.ticket = None;
        let result = query(&mut client);
        if attempt == 0
            && result.as_ref().is_err_and(|err| {
                matches!(
                    err.downcast_ref::<Phase>(),
                    Some(Phase(op)) if matches!(*op, "GetCookie" | "GetFileLocations" | "RegisterComputer") || metadata_method(op)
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
        return client.with_registration_status(result);
    }
    unreachable!()
}

#[cfg(any(feature = "desktop", test))]
pub(super) fn get_config(
    post: &mut impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
) -> Result<bool> {
    configuration(post).map(|(_, _, required)| required)
}

fn configuration(
    post: &mut impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
) -> Result<(String, usize, bool)> {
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
        let mut max = None;
        if let Some(props) = optional(config, "Properties")? {
            for prop in props
                .children()
                .filter(|p| p.has_tag_name((CLIENT, "ConfigurationProperty")))
            {
                if text(prop, "Name")? == "MaxExtendedUpdatesPerRequest" {
                    let n = text(prop, "Value")?.parse::<usize>()?;
                    ensure!(
                        n > 0 && max.replace(n).is_none(),
                        "Invalid WSUS request limit"
                    );
                }
            }
        }
        // Some older endpoints omit this flag. Never infer consent or a
        // registration requirement from a missing field or server prose.
        let registration_required = match optional(config, "IsRegistrationRequired")? {
            None => false,
            Some(_) => match text(config, "IsRegistrationRequired")? {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => bail!("Invalid WSUS registration flag"),
            },
        };
        Ok((
            timestamp(config, "LastChange")?,
            max.unwrap_or(4).min(4),
            registration_required,
        ))
    })
}

fn session(
    hostname: &str,
    id: &str,
    post: &mut impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
) -> Result<(String, usize, bool)> {
    let (last_change, max, required) = configuration(post)?;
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
    Ok((call(post, "GetCookie", &params, cookie_xml)?, max, required))
}

fn cookie_xml(reply: Node<'_, '_>) -> Result<String> {
    let expiration = timestamp(reply, "Expiration")?;
    let encrypted = binary(reply, "EncryptedData", 65536)?;
    Ok(format!(
        "<cookie><Expiration>{expiration}</Expiration><EncryptedData>{encrypted}</EncryptedData></cookie>"
    ))
}

fn file_locations(reply: Node<'_, '_>) -> Result<HashMap<String, String>> {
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
            STANDARD.decode(&digest)?.len() == 20
                && !map.contains_key(&digest)
                && !url.is_empty()
                && url.len() <= 2048,
            "Unexpected WSUS location"
        );
        map.insert(digest, url.to_owned());
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locations(
        host: &str,
        digests: &[String],
        mut post: impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
    ) -> Result<HashMap<String, String>> {
        with_session(host, None, &mut post, |c| c.locations(digests))
    }
    fn discover(
        host: &str,
        ids: &[String],
        build: u64,
        server: bool,
        mut post: impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<LiveUpdate>> {
        with_session(host, None, &mut post, |c| c.discover(ids, build, server)).map(|d| d.updates)
    }
    fn extended_by_id(
        host: &str,
        ids: &[(String, u32)],
        mut post: impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<LiveUpdate>> {
        with_session(host, None, &mut post, |c| {
            c.extended_by_id(ids, &HashMap::new())
                .map(|result| result.updates)
        })
    }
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
    fn duplicate_catalog_and_wsus_exe_digest_is_requested_once() -> Result<()> {
        const EXE: &str = "iY9/Okr3cero69iyT9uqKNbrsgs=";
        let url =
            "http://wsus.example.test:8530/Content/0B/898F7F3A4AF771EAE8EBD8B24FDBAA28D6EBB20B.exe";
        let reply = |digest| {
            locations(
                "node",
                &[EXE.to_owned(), EXE.to_owned()],
                server(4, |method, req| {
                    assert_eq!(method, "GetFileLocations");
                    assert_eq!(text(required(req, "fileDigests")?, "base64Binary")?, EXE);
                    Ok(envelope(
                        CLIENT,
                        method,
                        &format!(
                            "<FileLocations><FileLocation><FileDigest>{digest}</FileDigest><Url>{url}</Url></FileLocation></FileLocations>"
                        ),
                    ))
                }),
            )
        };
        assert_eq!(reply(EXE)?[EXE], url);
        assert!(reply(FIRST).is_err());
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
        let registration_required = get_config(&mut |path, action, request| {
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
        assert!(registration_required);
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
            ("PinnedTls", 0x800b0109, "TLS"),
            ("PinnedConnect", 10061, "CONNECT"),
            ("PinnedRead", 12002, "TIMEOUT"),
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

    const PARENT: &str = "aaaaaaaa-1111-1111-1111-111111111111";
    const CHILD: &str = "bbbbbbbb-2222-2222-2222-222222222222";
    const LATER: &str = "cccccccc-3333-3333-3333-333333333333";
    const NEXT: &str =
        "<Expiration>2099-05-27T16:58:01Z</Expiration><EncryptedData>YWJj</EncryptedData>";
    const ARTICLE: &str =
        "<ExtendedProperties><KBArticleID>5137299</KBArticleID></ExtendedProperties>";

    fn server(
        max: usize,
        mut response: impl FnMut(&str, Node<'_, '_>) -> Result<Vec<u8>>,
    ) -> impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>> {
        move |path, action, body| {
            let method = action.rsplit('/').next().unwrap();
            let (expected, ns) = if method == "GetAuthorizationCookie" {
                (SIMPLE_PATH, SIMPLE)
            } else {
                (CLIENT_PATH, CLIENT)
            };
            assert_eq!(path, expected);
            assert_eq!(action, format!("{ns}/{method}"));
            let doc = Document::parse(std::str::from_utf8(body)?)?;
            let req = required(doc.root_element(), "Body")?
                .first_element_child()
                .unwrap();
            assert!(req.has_tag_name((ns, method)));
            let config = format!(
                "{CONFIG}<Properties><ConfigurationProperty><Name>MaxExtendedUpdatesPerRequest</Name><Value>{max}</Value></ConfigurationProperty></Properties>"
            );
            let fields = match method {
                "GetConfig" => &config,
                "GetAuthorizationCookie" => AUTH,
                "GetCookie" => SESSION,
                _ => return response(method, req),
            };
            Ok(envelope(ns, method, fields))
        }
    }

    fn mock_info(hostname: &str) -> Result<String, RegistrationField> {
        Ok(format!(
            "<computerInfo><DnsName>{hostname}</DnsName><OSMajorVersion>10</OSMajorVersion><OSMinorVersion>0</OSMinorVersion><OSBuildNumber>26300</OSBuildNumber><OSServicePackMajorNumber>0</OSServicePackMajorNumber><OSServicePackMinorNumber>0</OSServicePackMinorNumber></computerInfo>"
        ))
    }

    fn registered_response() -> Vec<u8> {
        format!(r#"<s:Envelope xmlns:s="{SOAP}"><s:Body><RegisterComputerResponse xmlns="{CLIENT}"/></s:Body></s:Envelope>"#).into_bytes()
    }

    fn registration_fault() -> anyhow::Error {
        http_error(
            500,
            "HTTP/1.1",
            "Internal Server Error",
            "text/xml",
            &fault("<ErrorCode>RegistrationRequired</ErrorCode>"),
            true,
        )
    }

    fn optional_server(
        reply: impl FnMut(&str, Node<'_, '_>) -> Result<Vec<u8>>,
    ) -> impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>> {
        let mut post = server(4, reply);
        move |path, action, body| {
            if action.ends_with("/GetConfig") {
                return Ok(envelope(
                    CLIENT,
                    "GetConfig",
                    &CONFIG.replace(">true<", ">false<"),
                ));
            }
            post(path, action, body)
        }
    }

    // Exercise the real Windows inventory with a simulated server. The WSUS
    // callback never opens a socket, logs host details or writes to the registry.
    #[cfg(windows)]
    #[test]
    fn native_registration_uses_this_host_when_staging_for_another_target() -> Result<()> {
        let hostname = super::super::registration::client_name(true);
        let build = super::super::reg_string(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "CurrentBuildNumber",
        )
        .context("Missing local Windows build")?;
        let mut methods = vec![];
        with_session(
            &hostname,
            Some(&Supplement::default()),
            &mut optional_server(|method, req| {
                methods.push(method.to_owned());
                match method {
                    "SyncUpdates" if methods.len() == 1 => Err(registration_fault()),
                    "RegisterComputer" => {
                        let info = required(req, "computerInfo")?;
                        assert!(text(info, "DnsName")? == hostname);
                        assert!(text(info, "OSBuildNumber")? == build);
                        assert!(text(info, "OSMajorVersion")? != "0");
                        assert!(!text(info, "ProcessorArchitecture")?.is_empty());
                        assert!(!text(info, "BiosReleaseDate")?.is_empty());
                        assert!(text(info, "ClientVersionMajorNumber")? != "0");
                        Ok(registered_response())
                    }
                    "SyncUpdates" => Ok(envelope(CLIENT, method, "<Truncated>false</Truncated>")),
                    _ => panic!("unexpected WSUS method"),
                }
            }),
            |session| {
                session.discover(&[PARENT.into()], 26300, false)?;
                assert!(session.registered());
                Ok(())
            },
        )?;
        assert_eq!(methods, ["SyncUpdates", "RegisterComputer", "SyncUpdates"]);
        Ok(())
    }

    #[test]
    fn registration_is_opt_in_and_proactive_once_for_the_same_client() -> Result<()> {
        let mut methods = Vec::new();
        run_session(
            "node.test",
            Registration::Allowed(&mock_info),
            &mut server(4, |method, req| {
                methods.push(method.to_owned());
                assert_eq!(text(required(req, "cookie")?, "EncryptedData")?, "eHl6");
                match method {
                    "RegisterComputer" => {
                        let fields = req
                            .children()
                            .filter(Node::is_element)
                            .map(|n| n.tag_name().name())
                            .collect::<Vec<_>>();
                        assert_eq!(fields, ["cookie", "computerInfo"]);
                        let info = required(req, "computerInfo")?;
                        assert_eq!(text(info, "DnsName")?, "node.test");
                        assert_eq!(text(info, "OSBuildNumber")?, "26300");
                        Ok(registered_response())
                    }
                    "SyncUpdates" => Ok(envelope(CLIENT, method, "<Truncated>false</Truncated>")),
                    "GetFileLocations" => Ok(envelope(CLIENT, method, "<FileLocations/>")),
                    _ => panic!("unexpected WSUS method"),
                }
            }),
            |session| {
                assert!(!session.registered());
                session.discover(&[PARENT.into()], 26300, false)?;
                assert!(session.registered());
                session.locations(&[FIRST.into()])?;
                Ok(())
            },
        )?;
        assert_eq!(
            methods,
            ["RegisterComputer", "SyncUpdates", "GetFileLocations"]
        );

        // Even a server that asks for registration in GetConfig may allow
        // these reads. The default path neither collects nor sends host info.
        let err = discover(
            "node.test",
            &[PARENT.into()],
            26300,
            false,
            server(4, |method, _| {
                assert_eq!(method, "SyncUpdates");
                Err(registration_fault())
            }),
        )
        .unwrap_err();
        let d = diagnostic(&err);
        assert_eq!(d["Code"], "SOAP_RegistrationRequired");
        assert_eq!(d["NativeCode"], 500);
        assert!(
            d["Message"]
                .as_str()
                .unwrap()
                .contains("允许 WSUS 按需登记本机")
        );
        assert!(
            d["MessageEn"]
                .as_str()
                .unwrap()
                .contains("Allow WSUS registration if required")
        );
        assert_eq!(registration_status(&err), (false, false));
        assert!(
            d["MessageEn"]
                .as_str()
                .unwrap()
                .contains("-AllowWsusRegistration")
        );
        Ok(())
    }

    #[test]
    fn late_registration_replays_only_the_failed_page_with_current_cookie() -> Result<()> {
        let mut calls = 0;
        let mut failed = String::new();
        run_session(
            "node",
            Registration::Allowed(&mock_info),
            &mut optional_server(|method, req| {
                calls += 1;
                let encrypted = text(required(req, "cookie")?, "EncryptedData")?;
                assert_eq!(encrypted, if calls == 1 { "eHl6" } else { "YWJj" });
                match calls {
                    1 => {
                        assert_eq!(method, "SyncUpdates");
                        let row = entry(777, true, &identity(CHILD));
                        Ok(envelope(
                            CLIENT,
                            method,
                            &format!(
                                "<NewUpdates>{row}</NewUpdates><Truncated>true</Truncated><NewCookie>{NEXT}</NewCookie>"
                            ),
                        ))
                    }
                    2 => {
                        assert_eq!(method, "SyncUpdates");
                        failed = req.document().input_text().to_owned();
                        assert!(failed.contains("<int>777</int>"));
                        Err(registration_fault())
                    }
                    3 => {
                        assert_eq!(method, "RegisterComputer");
                        Ok(registered_response())
                    }
                    4 => {
                        assert_eq!(failed, req.document().input_text());
                        Ok(envelope(CLIENT, method, "<Truncated>false</Truncated>"))
                    }
                    _ => panic!("registration loop"),
                }
            }),
            |s| {
                s.discover(&[PARENT.into()], 26300, false)?;
                assert!(s.registered());
                Ok(())
            },
        )?;
        assert_eq!(calls, 4);
        Ok(())
    }

    #[test]
    fn registration_requires_a_structured_fault_and_stops_on_repeat() {
        for message in [
            "<Other><ErrorCode>RegistrationRequired</ErrorCode></Other>",
            "<ErrorCode>RegistrationRequired</ErrorCode><ErrorCode>RegistrationRequired</ErrorCode>",
            "<ErrorCode>Other</ErrorCode><Message>need to call RegisterComputer</Message>",
        ] {
            let err = run_session(
                "node",
                Registration::Allowed(&|_| panic!("unrequested collection")),
                &mut optional_server(|method, _| {
                    assert_eq!(method, "GetFileLocations");
                    Ok(fault(message))
                }),
                |s| s.locations(&[FIRST.into()]),
            )
            .unwrap_err();
            assert_eq!(diagnostic(&err)["Code"], "SOAP_FAULT");
        }
        let mut sequence = Vec::new();
        let err = run_session(
            "node",
            Registration::Allowed(&mock_info),
            &mut optional_server(|method, _| {
                sequence.push(method.to_owned());
                match sequence.len() {
                    1 | 3 => Err(registration_fault()),
                    2 => Ok(registered_response()),
                    _ => panic!("unbounded registration retry"),
                }
            }),
            |s| s.extended_by_id(&[(PARENT.into(), 501)], &HashMap::new()),
        )
        .unwrap_err();
        assert_eq!(
            sequence,
            [
                "GetExtendedUpdateInfo2",
                "RegisterComputer",
                "GetExtendedUpdateInfo2"
            ]
        );
        let d = diagnostic(&err);
        assert_eq!(d["Code"], "SOAP_RegistrationRequired");
        assert_eq!(d["Stage"], "GetExtendedUpdateInfo2");
        assert!(d["Message"].as_str().unwrap().contains("已停止重试"));
        assert_eq!(registration_status(&err), (true, true));
    }

    #[test]
    fn registration_inventory_failures_report_only_the_field_and_guidance() {
        use RegistrationField::*;
        type ComputerInfo = fn(&str) -> Result<String, RegistrationField>;
        let cases: [(ComputerInfo, &str, &str); 9] = [
            (|_| Err(ComputerName), "DnsName", "DNS"),
            (|_| Err(WindowsVersion), "OSVersion", "BuildNumber"),
            (
                |_| Err(ProductType),
                "OldProductType",
                "Win32_OperatingSystem.ProductType",
            ),
            (
                |_| Err(ServicePack),
                "OSServicePack",
                "ServicePackMinorVersion",
            ),
            (
                |_| Err(SuiteMask),
                "SuiteMask",
                "Win32_OperatingSystem.SuiteMask",
            ),
            (
                |_| Err(OperatingSystemSKU),
                "NewProductType",
                "OperatingSystemSKU",
            ),
            (
                |_| Err(Architecture),
                "ProcessorArchitecture",
                "System Type",
            ),
            (
                |_| Err(BiosReleaseDate),
                "BiosReleaseDate",
                "Win32_BIOS.ReleaseDate",
            ),
            (|_| Err(UpdateAgentVersion), "ClientVersion", "wuaueng.dll"),
        ];
        for (collect, field, action) in cases {
            let err = run_session(
                "private-host.test",
                Registration::Allowed(&collect),
                &mut server(4, |_, _| panic!("invalid host data sent")),
                |s| s.locations(&[FIRST.into()]),
            )
            .context("PRIVATE_RESPONSE")
            .unwrap_err();
            assert_eq!(registration_status(&err), (false, false));
            let d = endpoint_diagnostic(&err, "https://wsus.example.test:8531");
            assert_eq!(d["RegistrationField"], field);
            assert_eq!(d["Summary"], failure_line(&d));
            for key in ["Summary", "Message", "MessageEn"] {
                assert!(d[key].as_str().unwrap().contains(field));
            }
            assert!(d["Message"].as_str().unwrap().contains("未发送登记请求"));
            assert!(d["MessageEn"].as_str().unwrap().contains(action));
            assert_eq!(
                d["Message"]
                    .as_str()
                    .unwrap()
                    .contains("WSUS 地址 → 查看 / 补录"),
                cfg!(feature = "desktop")
            );
            assert_eq!(
                d["MessageEn"]
                    .as_str()
                    .unwrap()
                    .contains("WSUS address → View / Fill in"),
                cfg!(feature = "desktop")
            );
            assert!(d.get("ServerMessage").is_none());
            assert!(!d.to_string().contains("private-host.test"));
            check_failure(err, "RegisterComputer", "REGISTRATION_INFO", 0);
        }
    }

    #[test]
    fn local_field_failure_supersedes_the_initial_registration_fault() {
        let mut calls = 0;
        let err = run_session(
            "node",
            Registration::Allowed(&|_| Err(RegistrationField::UpdateAgentVersion)),
            &mut optional_server(|method, _| {
                calls += 1;
                assert_eq!(method, "SyncUpdates");
                Err(registration_fault())
            }),
            |s| s.discover(&[PARENT.into()], 26300, false),
        )
        .unwrap_err();
        assert_eq!(calls, 1);
        assert_eq!(registration_status(&err), (false, false));
        assert!(server_message(&err).is_none());
        assert_eq!(diagnostic(&err)["RegistrationField"], "ClientVersion");
        check_failure(err, "RegisterComputer", "REGISTRATION_INFO", 0);
    }

    #[test]
    fn registration_failures_never_proceed_or_echo_computer_details() {
        for invalid in [
            envelope(CLIENT,"RegisterComputer",""),
            b"<RegisterComputerResponse/>".to_vec(),
            format!(r#"<s:Envelope xmlns:s="{SOAP}"><s:Body><RegisterComputerResponse xmlns="{SIMPLE}"/></s:Body></s:Envelope>"#).into_bytes(),
            format!(r#"<s:Envelope xmlns:s="{SOAP}"><s:Body><RegisterComputerResponse xmlns="{CLIENT}">ok</RegisterComputerResponse></s:Body></s:Envelope>"#).into_bytes(),
            format!(r#"<s:Envelope xmlns:s="{SOAP}"><s:Body><RegisterComputerResponse xmlns="{CLIENT}"/><s:Fault/></s:Body></s:Envelope>"#).into_bytes(),
        ] {
            let err=run_session("node",Registration::Allowed(&mock_info),&mut server(4,|method,_|{
                assert_eq!(method,"RegisterComputer");
                Ok(invalid.clone())
            }),|s|s.locations(&[FIRST.into()])).unwrap_err();
            check_failure(err,"RegisterComputer","SOAP_INVALID",0);
        }
        let err = run_session(
            "host.test",
            Registration::Allowed(&mock_info),
            &mut server(4, |method, _| {
                assert_eq!(method, "RegisterComputer");
                Err(http_error(
                    403,
                    "HTTP/1.1",
                    "Forbidden",
                    "text/plain",
                    b"host.test Windows Server 2022",
                    true,
                ))
            }),
            |s| s.locations(&[FIRST.into()]),
        )
        .unwrap_err();
        assert!(server_message(&err).is_none());
        assert!(!diagnostic(&err).to_string().contains("host.test"));
        assert!(diagnostic(&err).get("RegistrationField").is_none());
        assert_eq!(registration_status(&err), (true, false));
        check_failure(err, "RegisterComputer", "HTTP_403", 403);
    }

    #[test]
    fn stale_cookie_renews_once_without_repeating_successful_registration() -> Result<()> {
        assert_eq!(client_id(), client_id());
        for stale in ["RegisterComputer", "GetFileLocations"] {
            let mut raised = false;
            let mut registrations = 0;
            run_session(
                "node",
                Registration::Allowed(&mock_info),
                &mut server(4, |method, _| {
                    if method == "RegisterComputer" {
                        registrations += 1;
                    }
                    if method == stale && !raised {
                        raised = true;
                        return Ok(fault("<ErrorCode>CookieExpired</ErrorCode>"));
                    }
                    match method {
                        "RegisterComputer" => Ok(registered_response()),
                        "GetFileLocations" => Ok(envelope(CLIENT, method, "<FileLocations/>")),
                        _ => panic!("unexpected method"),
                    }
                }),
                |s| s.locations(&[FIRST.into()]),
            )?;
            assert!(raised);
            assert_eq!(
                registrations,
                if stale == "RegisterComputer" { 2 } else { 1 }
            );
        }
        Ok(())
    }

    fn identity(id: &str) -> String {
        format!(r#"<UpdateIdentity UpdateID="{id}" RevisionNumber="501"/>"#)
    }

    fn entry(id: u32, leaf: bool, xml: &str) -> String {
        let xml = xml
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        format!("<UpdateInfo><ID>{id}</ID><IsLeaf>{leaf}</IsLeaf><Xml>{xml}</Xml></UpdateInfo>")
    }

    fn update(id: u32, xml: &str) -> String {
        format!("<Update><ID>{id}</ID><Xml><![CDATA[{xml}]]></Xml></Update>")
    }

    fn cab() -> String {
        format!(
            r#"<Files><File Digest="{FIRST}" DigestAlgorithm="SHA1" FileName="Windows11.0-KB5137299-x64-NDP481.cab" Size="106487352" PatchingType="SelfContained"><AdditionalDigest Algorithm="SHA256">{}</AdditionalDigest></File><File PatchingType="Express"/></Files>"#,
            STANDARD.encode([0xa5; 32])
        )
    }

    fn file_url(digest: &str) -> String {
        format!(
            "<FileLocations><FileLocation><FileDigest>{digest}</FileDigest><Url>https://wsus.example.test/Content/01/file.cab</Url></FileLocation></FileLocations>"
        )
    }

    #[test]
    fn sync_uses_cookie_target_and_only_exact_or_direct_relationships() -> Result<()> {
        let mut calls = 0;
        let live = discover(
            "node",
            &[PARENT.to_uppercase()],
            26300,
            false,
            server(4, |method, req| {
                calls += 1;
                let cookie = text(required(req, "cookie")?, "EncryptedData")?;
                assert_eq!(cookie, if calls == 1 { "eHl6" } else { "YWJj" });
                if method == "SyncUpdates" {
                    let p = required(req, "parameters")?;
                    assert_eq!(text(p, "SkipSoftwareSync")?, "false");
                    let ints = |name| -> Result<Vec<_>> {
                        Ok(required(p, name)?
                            .children()
                            .filter(Node::is_element)
                            .map(|i| i.text().unwrap())
                            .collect())
                    };
                    let installed = ints("InstalledNonLeafUpdateIDs")?;
                    let other = ints("OtherCachedUpdateIDs")?;
                    let mut rows = String::new();
                    match calls {
                        1 => {
                            assert!(installed.is_empty() && other.is_empty());
                            let success = r#"<ApplicabilityRules><IsInstalled><And><b.Processor Architecture="9"/><b.WindowsVersion MajorVersion="10" MinorVersion="0" BuildNumber="26300" ProductType="1"/></And></IsInstalled></ApplicabilityRules>"#;
                            for (id,rule) in [(1,success.to_string()),(2,success.replace("26300","26100")),(3,success.replace("Architecture=\"9\"","Architecture=\"0\"")),(4,success.replace("ProductType=\"1\"","ProductType=\"3\"")),(5,"<ApplicabilityRules><IsInstalled><Not><b.Unknown/></Not></IsInstalled></ApplicabilityRules>".into())] {
                            rows+=&entry(id,false,&(identity(&format!("dddddddd-4444-4444-4444-{id:012}"))+&rule));
                        }
                        }
                        2 => {
                            assert_eq!(installed, ["1"]);
                            assert_eq!(other, ["2", "3", "4", "5"]);
                            rows += &entry(30, true, &identity(PARENT));
                            rows += &entry(
                                31,
                                true,
                                &format!(
                                    "{}<Relationships><SupersededUpdates>{}</SupersededUpdates></Relationships>",
                                    identity(LATER),
                                    identity(PARENT)
                                ),
                            );
                            rows += &entry(
                                32,
                                true,
                                &format!(
                                    "{}<Relationships><Prerequisites>{}</Prerequisites><SupersededUpdates>{}</SupersededUpdates></Relationships>",
                                    identity(CHILD),
                                    identity(PARENT),
                                    identity(LATER)
                                ),
                            );
                        }
                        3 => {
                            assert_eq!(installed, ["1"]);
                            assert_eq!(other, ["2", "3", "4", "5", "30", "31", "32"]);
                        }
                        _ => panic!("unbounded sync"),
                    }
                    Ok(envelope(
                        CLIENT,
                        method,
                        &format!(
                            "<NewUpdates>{rows}</NewUpdates><Truncated>{}</Truncated><NewCookie>{NEXT}</NewCookie>",
                            calls == 1
                        ),
                    ))
                } else {
                    assert_eq!(calls, 4);
                    assert_eq!(method, "GetExtendedUpdateInfo");
                    let ids = required(req, "revisionIDs")?
                        .children()
                        .filter(Node::is_element)
                        .map(|n| n.text().unwrap())
                        .collect::<Vec<_>>();
                    assert_eq!(ids, ["30", "31"]);
                    let info = required(req, "infoTypes")?
                        .children()
                        .filter(Node::is_element)
                        .map(|n| n.text().unwrap())
                        .collect::<Vec<_>>();
                    assert_eq!(info, ["Core", "Extended"]);
                    Ok(envelope(
                        CLIENT,
                        method,
                        &format!(
                            "<Updates>{}{}{}</Updates>{}",
                            update(31, &ARTICLE.replace("5137299", "5137400")),
                            update(30, &identity(PARENT)),
                            update(30, &(ARTICLE.to_string() + &cab())),
                            file_url(SECOND)
                        ),
                    ))
                }
            }),
        )?;
        assert_eq!(calls, 4);
        assert_eq!(live.len(), 2);
        assert_eq!(live[0].id, PARENT);
        assert_eq!(live[0].revision, 501);
        assert_eq!(live[0].files.len(), 1);
        assert!(live[0].files[0].url.is_none());
        assert_eq!(live[1].id, LATER);
        assert_eq!(live[1].kb.as_deref(), Some("KB5137400"));
        assert_eq!(live[1].supersedes, [PARENT]);
        Ok(())
    }

    #[test]
    fn global_lookup_batches_bound_parent_and_child_using_exact_identities() -> Result<()> {
        let ids = [(PARENT.to_uppercase(), 501), (CHILD.to_owned(), 501)];
        let mut count = 0;
        let live = extended_by_id(
            "node",
            &ids,
            server(1, |method, req| {
                count += 1;
                assert_eq!(method, "GetExtendedUpdateInfo2");
                let item = required(required(req, "updateIDs")?, "UpdateIdentity")?;
                assert_eq!(text(item, "RevisionNumber")?, "501");
                let id = text(item, "UpdateID")?;
                let info = required(req, "infoTypes")?
                    .children()
                    .filter(Node::is_element)
                    .map(|n| n.text().unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(info, ["Extended", "FileUrl"]);
                let data = if id == PARENT {
                    format!(
                        "{}<Relationships><BundledUpdates>{}</BundledUpdates></Relationships>{ARTICLE}",
                        identity(id),
                        identity(CHILD)
                    )
                } else {
                    assert_eq!(id, CHILD);
                    format!(
                        "{}<Properties UpdateType=\"Software\"/>{}",
                        identity(id),
                        cab()
                    )
                };
                Ok(envelope(
                    CLIENT,
                    method,
                    &format!(
                        "<Updates>{}</Updates>{}",
                        update(5000 + count, &data),
                        file_url(FIRST)
                    ),
                ))
            }),
        )?;
        assert_eq!(count, 2);
        assert_eq!(live.len(), 2);
        let file = &live[0].files[0];
        assert_eq!(live[0].id, PARENT);
        assert_eq!(live[0].kb.as_deref(), Some("KB5137299"));
        assert_eq!(file.name, "Windows11.0-KB5137299-x64-NDP481.cab");
        assert_eq!(file.size, 106487352);
        assert_eq!(file.sha256, "A5".repeat(32));
        assert_eq!(file.digest, FIRST);
        assert_eq!(
            file.url.as_deref(),
            Some("https://wsus.example.test/Content/01/file.cab")
        );
        Ok(())
    }

    #[test]
    fn empty_identity_lookup_never_connects_and_partial_batches_keep_only_safe_results()
    -> Result<()> {
        let never = |_: &str, _: &str, _: &[u8]| -> Result<Vec<u8>> { panic!("empty lookup") };
        assert!(extended_by_id("node", &[], never)?.is_empty());

        let ids = [(PARENT.to_owned(), 501), (CHILD.to_owned(), 501)];
        let pins = HashMap::from([(ids[0].clone(), vec![FIRST.to_owned()])]);
        for error in [
            TransportError("SOAP_SIZE_LIMIT", 0),
            TransportError("HTTP", 403),
        ] {
            let mut calls = 0;
            let result = with_session(
                "node",
                None,
                &mut server(1, |method, _| {
                    calls += 1;
                    if calls == 1 {
                        Ok(envelope(CLIENT, method, &file_url(FIRST)))
                    } else {
                        Err(error.into())
                    }
                }),
                |s| s.extended_by_id(&ids, &pins),
            );
            assert_eq!(calls, 2);
            if error.0 == "HTTP" {
                assert_eq!(diagnostic(&result.unwrap_err())["Code"], "HTTP_403");
            } else {
                let partial = result?;
                assert_eq!(
                    partial.issues,
                    [("GetExtendedUpdateInfo2", MetadataIssue::SizeLimit)]
                );
                assert!(partial.direct.contains_key(FIRST));
                assert!(partial.updates.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn excessive_replacement_hints_do_not_crowd_out_exact_targets() -> Result<()> {
        let mut page = 0;
        let mut ids = Vec::new();
        let result = with_session(
            "node",
            None,
            &mut server(4, |method, request| {
                if method == "SyncUpdates" {
                    page += 1;
                    let mut rows = String::new();
                    if page == 1 {
                        for n in 1..=65 {
                            let key = identity(&format!("dddddddd-4444-4444-4444-{n:012}"));
                            rows += &entry(
                                n,
                                true,
                                &format!(
                                    "{key}<Relationships><SupersededUpdates>{}</SupersededUpdates></Relationships>",
                                    identity(PARENT)
                                ),
                            );
                        }
                        rows += &entry(100, true, &identity(PARENT));
                    }
                    return Ok(envelope(
                        CLIENT,
                        method,
                        &format!("<NewUpdates>{rows}</NewUpdates><Truncated>false</Truncated>"),
                    ));
                }
                assert_eq!(method, "GetExtendedUpdateInfo");
                for n in required(request, "revisionIDs")?
                    .children()
                    .filter(Node::is_element)
                {
                    ids.push(n.text().unwrap().to_string());
                }
                Ok(envelope(CLIENT, method, "<Updates/>"))
            }),
            |s| s.discover(&[PARENT.into()], 26300, false),
        )?;
        assert_eq!(page, 2);
        assert_eq!(ids.len(), 64);
        assert_eq!(ids[0], "100");
        assert_eq!(
            result.issues,
            [("GetExtendedUpdateInfo", MetadataIssue::TargetLimit)]
        );
        Ok(())
    }

    #[test]
    fn metadata_ignores_unbound_files_and_rejects_conflicting_or_unsafe_data() -> Result<()> {
        let run = |data: &str| {
            extended_by_id(
                "node",
                &[(PARENT.into(), 501)],
                server(4, |method, _| {
                    Ok(envelope(
                        CLIENT,
                        method,
                        &format!(
                            "<Updates>{}</Updates>{}",
                            update(777, data),
                            file_url(FIRST)
                        ),
                    ))
                }),
            )
        };
        assert!(run(&cab())?.is_empty());
        let good = identity(PARENT) + &cab();
        for bad in [
            good.replace(PARENT, CHILD),
            good.replace("501", "500"),
            good.replace(FIRST, "BAD"),
            good.replace("KB5137299", "../KB5137299"),
            good.replace("UpdateIdentity", "UpdateIdentity xmlns=\"urn:unexpected\""),
            format!("<!DOCTYPE foo>{good}"),
            format!("{}{good}", identity(PARENT)),
            format!("{good}{}", " ".repeat(4 << 20)),
        ] {
            let err = run(&bad).unwrap_err();
            assert!(!matches!(
                metadata_fallback(&err),
                Some((_, MetadataIssue::Unsupported))
            ));
            assert_eq!(diagnostic(&err)["Stage"], "GetExtendedUpdateInfo2");
        }
        assert_eq!(run(&format!("{good}{}", " ".repeat(1 << 20)))?.len(), 1);
        let never = |_: &str, _: &str, _: &[u8]| -> Result<Vec<u8>> { panic!("invalid request") };
        assert!(extended_by_id("node", &[(PARENT.into(), 0)], never).is_err());
        assert!(discover("node", &["<xml/>".into()], 26300, false, never).is_err());
        Ok(())
    }

    #[test]
    fn sync_invalidates_stale_cookie_removes_out_of_scope_and_bounds_paging() -> Result<()> {
        let mut count = 0;
        let live = discover(
            "node",
            &[PARENT.into()],
            26300,
            false,
            server(4, |method, _| {
                assert_eq!(method, "SyncUpdates");
                count += 1;
                if count == 2 {
                    return Ok(fault("<ErrorCode>InvalidCookie</ErrorCode>"));
                }
                let fields = if count == 4 {
                    "<OutOfScopeRevisionIDs><int>14</int></OutOfScopeRevisionIDs>".to_string()
                } else {
                    format!(
                        "<NewUpdates>{}</NewUpdates>",
                        entry(14, true, &identity(PARENT))
                    )
                };
                Ok(envelope(
                    CLIENT,
                    method,
                    &format!("{fields}<Truncated>false</Truncated><NewCookie>{NEXT}</NewCookie>"),
                ))
            }),
        )?;
        assert_eq!(count, 4);
        assert!(live.is_empty());
        let mut pages = 0;
        let discovery = with_session(
            "node",
            None,
            &mut server(4, |method, _| {
                pages += 1;
                let rows = entry(pages, true, &identity(CHILD));
                Ok(envelope(
                    CLIENT,
                    method,
                    &format!(
                        "<NewUpdates>{rows}</NewUpdates><Truncated>true</Truncated><NewCookie>{NEXT}</NewCookie>"
                    ),
                ))
            }),
            |s| s.discover(&[PARENT.into()], 26300, false),
        )?;
        assert_eq!(pages, 32);
        assert_eq!(
            discovery.issues,
            [("SyncUpdates", MetadataIssue::PageLimit)]
        );
        Ok(())
    }

    #[test]
    fn fallback_requires_machine_code_during_metadata_request() {
        for (op, code, expected) in [
            ("HTTP", 404, true),
            ("HTTP", 405, true),
            ("HTTP", 501, true),
            ("HTTP", 500, false),
            ("HTTP", 403, false),
            ("TLS", 12175, false),
            ("SOAP_ActionNotSupported", 500, true),
            ("SOAP_FileLocationChanged", 500, true),
            ("SOAP_InvalidParameters", 500, false),
            ("SOAP_RegistrationRequired", 500, false),
        ] {
            let fail = || Err(anyhow::Error::new(TransportError(op, code)));
            let err = extended_by_id("node", &[(PARENT.into(), 501)], server(1, |_, _| fail()))
                .unwrap_err();
            assert_eq!(metadata_fallback(&err).is_some(), expected);
            let err =
                extended_by_id("node", &[(PARENT.into(), 501)], |_, _, _| fail()).unwrap_err();
            assert!(!matches!(
                metadata_fallback(&err),
                Some((_, MetadataIssue::Unsupported))
            ));
        }
    }
}
