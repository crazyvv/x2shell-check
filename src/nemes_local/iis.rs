//! Local IIS inventory. A stopped service or missing W3C logs do not imply an absent role.
mod dependencies;

use super::{Scan, expand_env, reg_dword, reg_exists, reg_string, safe_path};
use roxmltree::{Document, Node, ParsingOptions};
use serde_json::json;
use std::{
    ffi::c_void,
    fs::File,
    io::{self, Read},
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, GetLastError},
    Security::Cryptography::{
        CERT_FIND_SUBJECT_CERT, CERT_NAME_RDN_TYPE, CERT_NAME_STR_REVERSE_FLAG,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
        CERT_QUERY_OBJECT_FILE, CERT_X500_NAME_STR, CMSG_SIGNER_CERT_INFO_PARAM, CertCloseStore,
        CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW, CryptMsgClose,
        CryptMsgGetParam, CryptQueryObject, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    },
    System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_CONTINUE_PENDING, SERVICE_PAUSE_PENDING, SERVICE_PAUSED, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP_PENDING,
        SERVICE_STOPPED,
    },
};

struct SignedImage {
    store: HCERTSTORE,
    message: *mut c_void,
}

impl Drop for SignedImage {
    fn drop(&mut self) {
        // SAFETY: these are the two owned outputs of a successful CryptQueryObject call.
        unsafe {
            CryptMsgClose(self.message);
            CertCloseStore(self.store, 0);
        }
    }
}

/// Inspect the first embedded signer on a prechecked local file. No trust decision,
/// certificate chain building, catalog lookup or revocation requests.
pub(super) fn embedded_signer(path: &Path) -> Option<String> {
    let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut store = null_mut();
    let mut message = null_mut();
    // SAFETY: the file name is NUL terminated. Optional outputs are null, the two
    // requested handles are immediately placed in an owning guard on success.
    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut store,
            &mut message,
            null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    let image = SignedImage { store, message };
    let mut size = 0;
    // SAFETY: this first call only requests the byte count.
    let ok = unsafe {
        CryptMsgGetParam(
            image.message,
            CMSG_SIGNER_CERT_INFO_PARAM,
            0,
            null_mut(),
            &mut size,
        )
    };
    if ok == 0 || size == 0 || size > 1024 * 1024 {
        return None;
    }
    // Use pointer alignment for CERT_INFO and its trailing data.
    let mut info = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
    // SAFETY: the buffer covers size bytes and remains live for the store lookup.
    let ok = unsafe {
        CryptMsgGetParam(
            image.message,
            CMSG_SIGNER_CERT_INFO_PARAM,
            0,
            info.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: the provider populated the issuer and serial number of signer 0.
    let cert = unsafe {
        CertFindCertificateInStore(
            image.store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_CERT,
            info.as_ptr().cast(),
            null(),
        )
    };
    if cert.is_null() {
        return None;
    }
    let flags = CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG;
    let mut subject = [0u16; 4096];
    // SAFETY: RDN mode takes a string-format DWORD and a UTF-16 output buffer.
    // Release the certificate exactly once before closing its store.
    let n = unsafe {
        let n = CertGetNameStringW(
            cert,
            CERT_NAME_RDN_TYPE,
            0,
            (&raw const flags).cast(),
            subject.as_mut_ptr(),
            subject.len() as u32,
        );
        CertFreeCertificateContext(cert);
        n as usize
    };
    (n > 1 && n < subject.len()).then(|| String::from_utf16_lossy(&subject[..n - 1]))
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Service {
    Missing,
    Unreadable,
    Present(&'static str),
}

impl Service {
    // Require both sources and sufficient privileges before lowering the IIS risk.
    fn presence(self, registered: Option<bool>, elevated: bool) -> Option<(bool, &'static str)> {
        match self {
            Self::Present(state) => Some((true, state)),
            Self::Unreadable if registered == Some(true) => Some((true, "已注册，状态未知")),
            Self::Missing if registered == Some(false) && elevated => Some((false, "未安装")),
            _ => None,
        }
    }
}

fn w3svc() -> Service {
    // SAFETY: null machine and database select the local active SCM database.
    // Each successful open is paired with a close, including on query failure.
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Service::Unreadable;
        }
        let handle = OpenServiceW(scm, windows_sys::core::w!("W3SVC"), SERVICE_QUERY_STATUS);
        let missing = handle.is_null() && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
        CloseServiceHandle(scm);
        if handle.is_null() {
            return if missing {
                Service::Missing
            } else {
                Service::Unreadable
            };
        }
        let mut status = SERVICE_STATUS::default();
        let ok = QueryServiceStatus(handle, &mut status);
        CloseServiceHandle(handle);
        Service::Present(match (ok != 0, status.dwCurrentState) {
            (true, SERVICE_RUNNING) => "Running",
            (true, SERVICE_STOPPED) => "Stopped",
            (true, SERVICE_PAUSED) => "Paused",
            (true, SERVICE_START_PENDING) => "StartPending",
            (true, SERVICE_STOP_PENDING) => "StopPending",
            (true, SERVICE_PAUSE_PENDING) => "PausePending",
            (true, SERVICE_CONTINUE_PENDING) => "ContinuePending",
            _ => "已注册，状态未知",
        })
    }
}

// An unreadable key or a disagreement must never be treated as a verified absence.
fn web_service(s: &mut Scan, status: Service, registration: io::Result<bool>) {
    let key = registration
        .map_err(|_| s.gap("IIS", "W3SVC 服务注册表不可读"))
        .ok();
    match status {
        Service::Present(state) => {
            s.push("IISEvidence", json!("W3SVC 服务"));
            if state == "已注册，状态未知" {
                s.gap("IIS", "服务管理器无法读取 W3SVC");
            }
        }
        Service::Missing if key == Some(true) => {
            s.gap("IIS", "W3SVC 注册表与服务管理器结果不一致");
        }
        Service::Unreadable => s.gap("IIS", "服务管理器无法读取 W3SVC"),
        Service::Missing => {}
    }
    if key == Some(true) {
        s.push("IISEvidence", json!("W3SVC 注册表"));
    }
    if let Some((installed, state)) = status.presence(key, s.data["Elevated"] == true) {
        s.data["WebServiceInstalled"] = json!(installed);
        s.data["W3SVC"] = json!(state);
    } else {
        s.gap("IIS", "无法核实 W3SVC 是否安装");
    }
}

#[derive(serde::Deserialize)]
struct Role {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "InstallState")]
    state: u32,
}

// IIS-WebServerRole can remain enabled for management tools alone. Prefer
// the Web Server subfeature when Windows supplies an explicit state for it.
fn web_role(roles: &[Role]) -> Option<bool> {
    let feature = roles
        .iter()
        .find(|r| r.name.eq_ignore_ascii_case("IIS-WebServer"));
    match feature.or_else(|| roles.first()).map(|r| r.state) {
        Some(1) => Some(true),
        None | Some(2 | 3) => Some(false),
        _ => None,
    }
}

fn installation(s: &mut Scan) {
    const INFO: &str = r"SOFTWARE\Microsoft\InetStp";
    const COMPONENTS: &str = r"SOFTWARE\Microsoft\InetStp\Components";
    let status = w3svc();
    web_service(
        s,
        status,
        reg_exists(r"SYSTEM\CurrentControlSet\Services\W3SVC"),
    );
    let info = reg_exists(INFO)
        .map_err(|_| s.gap("IIS", "无法读取 IIS 版本注册表"))
        .ok();
    let components = reg_exists(COMPONENTS)
        .map_err(|_| s.gap("IIS", "无法读取 IIS 组件清单"))
        .ok();
    if info == Some(true) {
        s.push("IISEvidence", json!("InetStp 安装信息"));
        if let (Some(major), Some(minor)) = (
            reg_dword(INFO, "MajorVersion"),
            reg_dword(INFO, "MinorVersion"),
        ) {
            s.data["IIS"] = json!(format!("{major}.{minor}"));
        } else if let Some(version) = reg_string(INFO, "VersionString") {
            s.data["IIS"] = json!(version);
        }
    }
    if components == Some(true) {
        let installed = |name| reg_dword(COMPONENTS, name) == Some(1);
        let features = [
            reg_dword(COMPONENTS, "ASPNET45"),
            reg_dword(COMPONENTS, "ASPNET"),
        ];
        let asp = features.contains(&Some(1));
        if asp || features == [Some(0), Some(0)] {
            s.data["AspNetFeature"] = json!(asp);
        }
        if asp || installed("W3SVC") || installed("WebServer") {
            s.push("IISEvidence", json!("InetStp 组件"));
        }
        if asp {
            s.data["AspNet"] = json!("有相关配置");
        }
    }
    // The default WMI namespace is local ROOT\CIMV2. Do not infer an active service
    // from an optional role or a leftover configuration.
    let mut complete = info.is_some() && components.is_some();
    if !matches!(status, Service::Present(_)) || info != Some(true) {
        match wmi::WMIConnection::new().and_then(|db| {
            db.raw_query::<Role>(
                "SELECT Name,InstallState FROM Win32_OptionalFeature WHERE \
                 (Name='IIS-WebServerRole' OR Name='IIS-WebServer')",
            )
        }) {
            Ok(roles) => {
                let installed = web_role(&roles);
                if roles
                    .iter()
                    .any(|r| r.name.eq_ignore_ascii_case("IIS-WebServer"))
                {
                    s.data["WebServerFeatureInstalled"] = json!(installed);
                }
                s.data["WebRoleInstalled"] = json!(installed);
                if installed.is_none() {
                    complete = false;
                    s.gap("IIS", "无法读取 Windows 的 IIS 可选功能状态");
                }
                for role in roles.iter().filter(|r| r.state == 1) {
                    s.push("IISEvidence", json!(format!("Windows 功能 {}", role.name)));
                }
            }
            Err(_) => {
                complete = false;
                s.gap("IIS", "无法读取 Windows 的 IIS 可选功能状态");
            }
        }
    }
    if s.data["IISEvidence"]
        .as_array()
        .is_some_and(|v| !v.is_empty())
    {
        s.data["IISInstalled"] = json!(true);
        if s.data["IIS"] == "未知" {
            s.data["IIS"] = json!("已检出组件，版本未知");
        }
    } else if complete && s.data["WebServiceInstalled"] == false {
        s.data["IISInstalled"] = json!(false);
        s.data["IIS"] = json!("未检出");
    }
}

pub(super) fn decode_xml(bytes: &[u8]) -> anyhow::Result<String> {
    let le = bytes.starts_with(&[0xff, 0xfe]);
    if le || bytes.starts_with(&[0xfe, 0xff]) {
        anyhow::ensure!(bytes.len().is_multiple_of(2), "invalid UTF-16");
        let words = bytes[2..].as_chunks::<2>().0.iter().map(|&word| {
            if le {
                u16::from_le_bytes(word)
            } else {
                u16::from_be_bytes(word)
            }
        });
        Ok(char::decode_utf16(words).collect::<Result<String, _>>()?)
    } else {
        Ok(std::str::from_utf8(bytes)?
            .trim_start_matches('\u{feff}')
            .to_owned())
    }
}

pub(super) fn read_config(path: &Path) -> anyhow::Result<Option<String>> {
    const LIMIT: u64 = 16 * 1024 * 1024;
    let path = safe_path(path, true)?;
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() as u64 <= LIMIT, "IIS configuration size limit");
    decode_xml(&bytes).map(Some)
}

pub(super) fn parse_xml(text: &str) -> Result<Document<'_>, roxmltree::Error> {
    Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 500_000,
            ..Default::default()
        },
    )
}

fn child<'a, 'i>(parent: Node<'a, 'i>, tag: &str) -> Option<Node<'a, 'i>> {
    parent.children().find(|n| n.has_tag_name(tag))
}

fn add_root(s: &mut Scan, path: &str, area: &str) {
    // Use the same path policy and deduplication as operator-supplied roots.
    s.add_root(area, &expand_env(path).unwrap_or_default());
}

fn module(s: &mut Scan, entry: Node<'_, '_>) {
    let path = entry
        .attribute("image")
        .and_then(expand_env)
        .and_then(|p| safe_path(&p, false).ok())
        .filter(|p| p.is_file());
    let Some(path) = path else {
        s.gap("Modules", "全局模块文件不可读或不在本机");
        return;
    };
    let subject =
        embedded_signer(&path).unwrap_or_else(|| "无可读嵌入证书（含可能的目录签名）".to_owned());
    let path = path.to_string_lossy();
    s.push(
        "Modules",
        json!({
            "Name": entry.attribute("name").unwrap_or_default(),
            "Path": path, "EmbeddedSigner": subject,
        }),
    );
    let normalized = path.replace('/', "\\").to_ascii_lowercase();
    if [r"\temp\", r"\users\public\", r"\appdata\"]
        .iter()
        .any(|p| normalized.contains(p))
    {
        s.finding(
            "Persistence",
            "IIS 全局模块从临时、公共或用户数据目录加载",
            &path,
            None,
            json!(subject),
        );
    } else if !subject
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case("O=Microsoft Corporation"))
    {
        s.finding(
            "Inventory",
            "第三方模块或无可读嵌入证书，供核对模块清单",
            &path,
            None,
            json!(subject),
        );
    }
}

const ETW_ONLY: &str = "W3C 仅输出到 ETW";
const FILE_AND_ETW: &str = "W3C (File + ETW)";
const UNKNOWN_TARGET: &str = "无法确认 W3C 日志输出目标";

fn central_logging(mode: Option<&str>) -> Option<&'static str> {
    match mode?.trim() {
        "" | "0" => None,
        name if name.eq_ignore_ascii_case("Site") => None,
        name if name == "1" || name.eq_ignore_ascii_case("CentralBinary") => Some("CentralBinary"),
        name if name == "2" || name.eq_ignore_ascii_case("CentralW3C") => Some("CentralW3C"),
        _ => Some("未知"),
    }
}

fn effective_central(host: Node<'_, '_>) -> Option<&'static str> {
    let log = child(host, "log")?;
    if log.has_attribute("configSource") {
        return Some("未知");
    }
    let mode = central_logging(log.attribute("centralLogFileMode"))?;
    let target = match mode {
        "CentralW3C" => "centralW3CLogFile",
        "CentralBinary" => "centralBinaryLogFile",
        _ => return Some("未知"),
    };
    match child(log, target)
        .and_then(|n| n.attribute("enabled"))
        .unwrap_or("true")
        .trim()
    {
        v if v == "0" || v.eq_ignore_ascii_case("false") => Some("已关闭"),
        v if v == "1" || v.eq_ignore_ascii_case("true") => Some(mode),
        _ => Some("未知"),
    }
}

// IIS logTargetW3C is a flags attribute. File (1) is the default, ETW (2)
// alone cannot supply a W3SVC directory to the offline file reader.
fn w3c_target(target: &str) -> &'static str {
    let target = target.trim();
    if target == "1" || target.eq_ignore_ascii_case("File") {
        "W3C"
    } else if target == "2" || target.eq_ignore_ascii_case("ETW") {
        ETW_ONLY
    } else if target == "3"
        || target.split_once(',').is_some_and(|(a, b)| {
            let (a, b) = (a.trim(), b.trim());
            (a.eq_ignore_ascii_case("File") && b.eq_ignore_ascii_case("ETW"))
                || (a.eq_ignore_ascii_case("ETW") && b.eq_ignore_ascii_case("File"))
        })
    {
        FILE_AND_ETW
    } else {
        UNKNOWN_TARGET
    }
}

fn site_logging<'a>(
    defaults: Option<Node<'a, '_>>,
    site: Node<'a, '_>,
    central: Option<&'a str>,
) -> (&'a str, &'a str) {
    let specific = child(site, "logFile");
    let setting = |name| {
        specific
            .and_then(|n| n.attribute(name))
            .or_else(|| defaults.and_then(|n| n.attribute(name)))
    };
    let enabled = setting("enabled").unwrap_or("true").trim();
    let format = if let Some(mode) = central {
        mode
    } else if enabled.eq_ignore_ascii_case("false") || enabled == "0" {
        "已关闭"
    } else if enabled.eq_ignore_ascii_case("true") || enabled == "1" {
        match setting("logFormat").unwrap_or("W3C").trim() {
            "0" => "IIS",
            "1" => "NCSA",
            fmt if fmt == "2" || fmt.eq_ignore_ascii_case("W3C") => {
                w3c_target(setting("logTargetW3C").unwrap_or("File"))
            }
            "3" => "Custom",
            name if name.eq_ignore_ascii_case("IIS") => "IIS",
            name if name.eq_ignore_ascii_case("NCSA") => "NCSA",
            name if name.eq_ignore_ascii_case("Custom") => "Custom",
            _ => "未知",
        }
    } else {
        "未知"
    };
    let directory = setting("directory").unwrap_or(r"%SystemDrive%\inetpub\logs\LogFiles");
    (format, directory)
}

fn sites(s: &mut Scan, host: Node<'_, '_>) {
    let container = child(host, "sites");
    let defaults = container
        .and_then(|n| child(n, "siteDefaults"))
        .and_then(|n| child(n, "logFile"));
    let central = effective_central(host);
    if container.is_some_and(|n| n.has_attribute("configSource")) {
        // External site definitions are intentionally not read.
        return;
    }
    match central {
        Some("未知") => s.gap("IISLog", "无法识别 IIS 日志配置"),
        Some("已关闭") => s.gap("IISLog", "IIS 集中日志已关闭"),
        Some(_) => s.gap("IISLog", "集中日志模式，需核对额外日志路径"),
        None => {}
    }
    let mut count = 0;
    let mut w3c = 0;
    let mut etw_only = 0;
    let mut other_format = false;
    let mut unknown = None;
    for site in container
        .into_iter()
        .flat_map(|n| n.children())
        .filter(|n| n.has_tag_name("site"))
    {
        if s.expired() {
            s.gap("IIS", "超时未采集");
            return;
        }
        let mut apps = 0;
        for app in site.children().filter(|n| n.has_tag_name("application")) {
            apps += 1;
            for dir in app
                .children()
                .filter(|n| n.has_tag_name("virtualDirectory"))
            {
                if s.expired() {
                    s.gap("Web", "超时未采集");
                    return;
                }
                add_root(s, dir.attribute("physicalPath").unwrap_or_default(), "Web");
            }
        }
        count += 1;
        let id = site.attribute("id").unwrap_or_default();
        let (mode, directory) = site_logging(defaults, site, central);
        // Configuration and file coverage are independent.
        let enabled = match mode {
            "W3C" | FILE_AND_ETW | ETW_ONLY | "CentralW3C" => Some(true),
            UNKNOWN_TARGET | "未知" => None,
            _ => Some(false),
        };
        if enabled == Some(true) {
            w3c += 1;
        }
        s.push(
            "Sites",
            json!({
                "Name": site.attribute("name").unwrap_or_default(), "Id": id,
                "Apps": apps, "LogFormat": mode, "LogFormatEn": super::en(mode),
                "W3CEnabled": enabled,
            }),
        );
        if central.is_some() {
            continue;
        }
        match mode {
            "W3C" | FILE_AND_ETW => {}
            ETW_ONLY => {
                etw_only += 1;
                s.gap("IISLog", "W3C 仅输出到 ETW，未采集事件跟踪数据");
                continue;
            }
            UNKNOWN_TARGET | "未知" => {
                unknown = Some(mode);
                s.gap(
                    "IISLog",
                    if mode == UNKNOWN_TARGET {
                        UNKNOWN_TARGET
                    } else {
                        "无法识别 IIS 日志配置"
                    },
                );
                continue;
            }
            "已关闭" => {
                s.gap("IISLog", "站点日志已关闭");
                continue;
            }
            _ => {
                other_format = true;
                s.gap("IISLog", "站点使用非 W3C 格式");
                continue;
            }
        }
        if id.is_empty() || !id.bytes().all(|c| c.is_ascii_digit()) {
            s.gap("IISLog", "站点缺少有效 ID");
            continue;
        }
        add_root(s, &format!(r"{directory}\W3SVC{id}"), "IISLog");
    }
    if count == 0 {
        s.gap("IIS", "没有可核对的站点配置");
    }
    let (state, enabled, text) = match central {
        Some("CentralW3C") => ("ENABLED", Some(true), json!("集中模式 CentralW3C")),
        Some("CentralBinary") => ("NON_W3C", Some(false), json!("集中模式 CentralBinary")),
        Some("已关闭") => ("DISABLED", Some(false), json!("已关闭")),
        Some(_) => ("UNKNOWN", None, json!("未知")),
        None if count == 0 => ("NO_SITES", None, json!("未配置站点")),
        None if w3c > 0 => {
            let state = if w3c == count { "ENABLED" } else { "MIXED" };
            let text = if etw_only == count {
                json!(ETW_ONLY)
            } else {
                json!(format!("{w3c} / {count} 个站点配置 W3C"))
            };
            (state, Some(true), text)
        }
        None if unknown.is_some() => ("UNKNOWN", None, json!(unknown)),
        None if other_format => ("NON_W3C", Some(false), json!("非 W3C 格式")),
        None => ("DISABLED", Some(false), json!("已关闭")),
    };
    s.data["W3CState"] = json!(state);
    s.data["W3CEnabled"] = json!(enabled);
    s.data["W3CLogging"] = text;
}

fn read_sites(s: &mut Scan, xml: &Document<'_>) {
    let root = xml.root_element();
    let Some(host) =
        child(root, "system.applicationHost").filter(|_| root.has_tag_name("configuration"))
    else {
        s.gap("IIS", "站点配置格式无法识别");
        return;
    };
    s.push("IISEvidence", json!("applicationHost.config"));
    if s.data["IISInstalled"] != true {
        s.data["IIS"] = json!("检出 IIS 配置，安装状态待核实");
        s.data["IISInstalled"] = json!(null);
        s.gap("IIS", "仅有 IIS 配置文件，需排除卸载后的残留配置");
    }
    if root.descendants().any(|n| n.has_attribute("configSource")) {
        s.gap("IIS", "配置引用外部文件，未展开");
    }
    let asp = s.data["AspNet"] == "有相关配置"
        || root
            .descendants()
            .filter(|n| n.has_tag_name("handlers"))
            .flat_map(|n| n.children())
            .filter(|n| n.has_tag_name("add"))
            .any(|handler| {
                handler
                    .attribute("type")
                    .is_some_and(|t| t.to_ascii_lowercase().starts_with("system.web."))
                    || handler
                        .attribute("scriptProcessor")
                        .is_some_and(|p| p.to_ascii_lowercase().contains("aspnet_isapi.dll"))
            });
    s.data["AspNet"] = json!(if asp {
        "有相关配置"
    } else {
        "未检出全局 ASP.NET 注册，需核对应用配置"
    });
    sites(s, host);
    dependencies::collect(s, host);
    if let Some(modules) = child(root, "system.webServer").and_then(|n| child(n, "globalModules")) {
        for entry in modules.children().filter(|n| n.has_tag_name("add")) {
            if s.expired() {
                s.gap("Modules", "超时未采集");
                break;
            }
            module(s, entry);
        }
    }
}

fn configuration(s: &mut Scan) -> anyhow::Result<()> {
    let config = s.windows.join(r"System32\inetsrv\config");
    if let Some(text) = read_config(&config.join("redirection.config"))? {
        let xml = parse_xml(&text)?;
        let root = xml.root_element();
        anyhow::ensure!(
            root.has_tag_name("configuration"),
            "invalid redirection.config"
        );
        if let Some(node) = child(root, "configurationRedirection") {
            let enabled = node.attribute("enabled").unwrap_or("false");
            if enabled.eq_ignore_ascii_case("true") || enabled == "1" {
                s.gap("IIS", "IIS 使用共享配置，未访问外部位置");
                return Ok(());
            }
            anyhow::ensure!(
                enabled.eq_ignore_ascii_case("false") || enabled == "0",
                "invalid redirection state"
            );
        }
    }
    if let Some(text) = read_config(&config.join("applicationHost.config"))? {
        read_sites(s, &parse_xml(&text)?);
    } else if s.data["IISInstalled"] == false {
        s.data["W3CLogging"] = json!("不适用");
        s.data["W3CState"] = json!("NOT_APPLICABLE");
        s.data["AspNet"] = json!("未检出 IIS 配置");
    } else {
        s.gap("IIS", "未找到 applicationHost.config，无法核对站点");
    }
    Ok(())
}

pub(super) fn collect(s: &mut Scan) {
    s.data["Applications"] = json!([]);
    s.data["AspNetFeature"] = json!(null);
    s.data["WebServerFeatureInstalled"] = json!(null);
    s.data["W3CState"] = json!("UNKNOWN");
    s.data["W3CEnabled"] = json!(null);
    installation(s);
    if configuration(s).is_err() {
        s.gap_en(
            "IIS",
            "本机 IIS 配置不可读、过大或 XML 无效",
            "The local IIS configuration is unreadable, too large, or invalid XML.",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stopped_service_is_installed_and_missing_evidence_is_inconclusive() {
        use Service::*;
        assert_eq!(
            Present("Stopped").presence(Some(true), true),
            Some((true, "Stopped"))
        );
        assert_eq!(Missing.presence(Some(false), true), Some((false, "未安装")));
        assert_eq!(Missing.presence(Some(false), false), None);
        assert_eq!(Missing.presence(Some(true), true), None);
        assert_eq!(Missing.presence(None, true), None);
        assert_eq!(Unreadable.presence(Some(false), true), None);
        assert_eq!(
            Unreadable.presence(Some(true), true),
            Some((true, "已注册，状态未知"))
        );
    }

    #[test]
    fn optional_features_distinguish_management_tools_from_the_web_server() {
        let feature = |name: &str, state| Role {
            name: name.into(),
            state,
        };
        let parent = || feature("IIS-WebServerRole", 1);
        let web = |state| feature("IIS-WebServer", state);
        assert_eq!(web_role(&[]), Some(false));
        assert_eq!(web_role(&[parent()]), Some(true));
        assert_eq!(web_role(&[parent(), web(1)]), Some(true));
        assert_eq!(web_role(&[parent(), web(2)]), Some(false));
        assert_eq!(web_role(&[web(3)]), Some(false));
        assert_eq!(web_role(&[parent(), web(4)]), None);
    }

    #[test]
    fn per_site_overrides_keep_the_other_defaults() {
        let xml = parse_xml(
            r#"<sites>
            <siteDefaults><logFile enabled="false" directory="D:\logs dir" /></siteDefaults>
            <site/><site><logFile enabled="1"/></site>
            <site><logFile enabled="true" logFormat="NCSA" directory="E:\local"/></site>
        </sites>"#,
        )
        .unwrap();
        let root = xml.root_element();
        let defaults = child(child(root, "siteDefaults").unwrap(), "logFile");
        let rows: Vec<_> = root.children().filter(|n| n.has_tag_name("site")).collect();
        assert_eq!(
            site_logging(defaults, rows[0], None),
            ("已关闭", r"D:\logs dir")
        );
        assert_eq!(
            site_logging(defaults, rows[1], None),
            ("W3C", r"D:\logs dir")
        );
        assert_eq!(site_logging(defaults, rows[2], None), ("NCSA", r"E:\local"));
        assert_eq!(
            site_logging(defaults, rows[0], Some("CentralW3C")).0,
            "CentralW3C"
        );
        assert_eq!(site_logging(None, rows[0], None).0, "W3C");
    }

    #[test]
    fn numeric_iis_log_settings_match_names_and_preserve_site_overrides() {
        for (mode, expected) in [
            ("0", None),
            ("Site", None),
            ("1", Some("CentralBinary")),
            ("2", Some("CentralW3C")),
        ] {
            assert_eq!(central_logging(Some(mode)), expected);
        }
        for (target, expected) in [
            ("File", "W3C"),
            ("1", "W3C"),
            ("ETW", ETW_ONLY),
            ("2", ETW_ONLY),
            ("File,ETW", FILE_AND_ETW),
            ("etw, File", FILE_AND_ETW),
            ("3", FILE_AND_ETW),
            ("0", UNKNOWN_TARGET),
            ("File,Other", UNKNOWN_TARGET),
        ] {
            assert_eq!(w3c_target(target), expected);
        }
        let doc = parse_xml(
            r#"<sites><siteDefaults><logFile directory="D:\logs" logFormat="2" logTargetW3C="ETW"/></siteDefaults>
            <site id="1"/><site id="2"><logFile logTargetW3C="3"/></site>
            <site id="3"><logFile enabled="0" logTargetW3C="File"/></site>
            <site id="4"><logFile logFormat="1"/></site></sites>"#,
        ).unwrap();
        let root = doc.root_element();
        let defaults = child(child(root, "siteDefaults").unwrap(), "logFile");
        let modes: Vec<_> = root
            .children()
            .filter(|n| n.has_tag_name("site"))
            .map(|site| site_logging(defaults, site, None))
            .collect();
        assert_eq!(
            modes,
            [
                (ETW_ONLY, r"D:\logs"),
                (FILE_AND_ETW, r"D:\logs"),
                ("已关闭", r"D:\logs"),
                ("NCSA", r"D:\logs")
            ]
        );
    }

    #[test]
    fn etw_only_sites_do_not_schedule_local_log_directories() {
        let doc = parse_xml(
            r#"<system.applicationHost><log centralLogFileMode="0"/><sites>
            <site id="1"><logFile logFormat="2" logTargetW3C="2"/></site>
            </sites></system.applicationHost>"#,
        )
        .unwrap();
        let mut scan = Scan::new(Default::default(), r"C:\Windows".into());
        scan.data["WebServiceInstalled"] = json!(true);
        sites(&mut scan, doc.root_element());
        assert_eq!(scan.data["WebServiceInstalled"], true);
        assert_eq!(scan.data["W3CLogging"], ETW_ONLY);
        assert_eq!(scan.data["Sites"][0]["LogFormat"], ETW_ONLY);
        assert_eq!(scan.data["GapGuide"][0]["Area"], "IISLog");
        assert!(scan.log_roots.is_empty());
    }

    #[test]
    fn effective_w3c_settings_do_not_depend_on_log_availability() {
        let samples: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../tests/nemes-w3c.json")).unwrap();
        for sample in samples {
            let text = format!(
                "<system.applicationHost>{}</system.applicationHost>",
                sample["xml"].as_str().unwrap()
            );
            let doc = parse_xml(&text).unwrap();
            let mut scan = Scan::new(Default::default(), r"C:\Windows".into());
            scan.data["WebServiceInstalled"] = json!(true);
            scan.data["W3CState"] = json!("UNKNOWN");
            sites(&mut scan, doc.root_element());
            assert_eq!(scan.data["W3CState"], sample["state"], "{sample}");
            assert_eq!(scan.data["W3CEnabled"], sample["enabled"], "{sample}");
            let flags: Vec<_> = scan.data["Sites"]
                .as_array()
                .unwrap()
                .iter()
                .map(|site| &site["W3CEnabled"])
                .collect();
            assert_eq!(json!(flags), sample["sites"], "{sample}");
            assert_eq!(scan.data["WebServiceInstalled"], true);
            if sample["enabled"] != true {
                assert!(scan.log_roots.is_empty());
            }
        }
    }

    #[test]
    fn deep_inventory_reads_site_roots_and_local_mappings() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let log_dir = root.join("W3SVC1");
        std::fs::create_dir(&log_dir).unwrap();
        std::fs::write(
            root.join("web.config"),
            r#"<configuration><system.webServer><handlers><add name="Web" type="System.Web.Handler"/></handlers></system.webServer></configuration>"#,
        )
        .unwrap();
        let path = root.to_str().unwrap().replace('&', "&amp;");
        let xml = format!(
            r#"<configuration><system.applicationHost>
            <applicationPools><add name="Pool" managedRuntimeVersion="v4.0"/></applicationPools>
            <sites><site name="Test" id="1"><application path="/" applicationPool="Pool">
            <virtualDirectory path="/" physicalPath="{path}"/></application>
            <logFile directory="{path}"/></site></sites></system.applicationHost></configuration>"#
        );
        let doc = parse_xml(&xml).unwrap();
        let mut scan = Scan::new(Default::default(), r"C:\Windows".into());
        scan.data["Applications"] = json!([]);
        scan.data["IISInstalled"] = json!(true);
        scan.data["W3SVC"] = json!("Stopped");
        read_sites(&mut scan, &doc);
        assert_eq!(scan.data["CheckMode"], "DEEP");
        assert_eq!(scan.web_roots, [root.to_owned()]);
        assert_eq!(scan.log_roots, [log_dir]);
        assert_eq!(scan.data["Applications"][0]["Mapping"], "CONFIGURED");
        assert_eq!(scan.data["Applications"][0]["State"], "SERVICE_STOPPED");
    }

    #[test]
    fn config_supports_utf16_and_rejects_dtd() {
        let doc = "<configuration name=\"自查\"/>";
        let bytes: Vec<_> = [0xfeffu16]
            .into_iter()
            .chain(doc.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode_xml(&bytes).unwrap(), doc);
        assert!(decode_xml(&bytes[..3]).is_err());
        assert!(parse_xml("<!DOCTYPE configuration><configuration/>").is_err());
        assert!(
            parse_xml("<!DOCTYPE configuration [<!ENTITY a 'local'>]><configuration/>").is_err()
        );
    }
}
