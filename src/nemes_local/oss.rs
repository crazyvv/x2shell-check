//! Explicitly selected local CSV. A row supplies one or two file URLs. Package
//! identity, supersedence, digest and prerequisites remain in the catalog.
//! Never display a signed query, include it in a report, or send WSUS metadata.
use super::super::{package_inventory, transfer};
use super::{
    FetchResult, Order, Package, PreparedOrder, add_commands, dns_name, prepare_order, result,
    success,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::Read,
    net::{Ipv4Addr, ToSocketAddrs},
    path::Path,
};

const MAX_BYTES: u64 = 256 * 1024;
const MAX_ROWS: usize = 1024;
const BAD_FILE: &str =
    "请选择可读的本机 CSV，最大 256 KiB / Select a readable local CSV file up to 256 KiB.";
const BAD_CSV: &str = "请使用 UTF-8，表头为 KB,Arch,URL,URL2，可追加 Build,Product。URL2 和 Arch 可选，URL 可写作 URL1 / Use UTF-8 with KB,Arch,URL,URL2. URL2, Arch and the Build,Product pair are optional. URL1 is an alias for URL.";

fn unicast(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 127 | 224..=255, ..] | [169, 254, ..] | [100, 100, 100, 200]
    )
}
fn domain(host: &str) -> bool {
    dns_name(host) && !host.ends_with(".localhost")
}
pub(crate) fn valid_oss_address(host: &str, pinned: &str) -> bool {
    match host.parse::<Ipv4Addr>() {
        Ok(ip) => pinned.is_empty() && unicast(ip),
        Err(_) => domain(host) && pinned.parse().is_ok_and(unicast),
    }
}
fn endpoint(origin: &str) -> Option<(&str, u16)> {
    let (scheme, authority) = origin.split_once("://")?;
    let default = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let (host, port) = match authority.split_once(':') {
        Some((host, p)) if !p.starts_with('0') && p.bytes().all(|c| c.is_ascii_digit()) => {
            (host, p.parse::<u16>().ok()?)
        }
        Some(_) => return None,
        None => (authority, default),
    };
    (domain(host) || valid_oss_address(host, "")).then_some((host, port))
}
fn valid_path(path: &str) -> bool {
    let Some(suffix) = path.strip_prefix('/') else {
        return false;
    };
    let file = suffix.rsplit('/').next().unwrap_or_default();

    path.len() <= 1600
        && file.len() > 4
        && super::package_kind(file).is_some()
        && suffix.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

fn valid_query(query: &str) -> bool {
    if query.is_empty() {
        return false;
    }
    let mut bytes = query.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let (Some(a), Some(c)) = (bytes.next(), bytes.next()) else {
                return false;
            };
            let (Some(hi), Some(lo)) = ((a as char).to_digit(16), (c as char).to_digit(16)) else {
                return false;
            };
            if ((hi * 16 + lo) as u8).is_ascii_control() {
                return false;
            }
        } else if !b.is_ascii_alphanumeric() && !b"-._~=&+/:".contains(&b) {
            return false;
        }
    }
    true
}

pub(crate) fn parse_oss_url(url: &str) -> Option<(&str, u16, &str)> {
    if url.len() > 2048 || !url.is_ascii() {
        return None;
    }
    let (_, suffix) = url.split_once("://")?.1.split_once('/')?;
    let (origin, target) = url.split_at(url.len() - suffix.len() - 1);
    let (host, port) = endpoint(origin)?;
    let path = match target.split_once('?') {
        Some((path, q)) if valid_query(q) => path,
        Some(_) => return None,
        None => target,
    };
    valid_path(path).then_some((host, port, target))
}

// Preserve the exact case of the object key and any signature. This type
// deliberately has no Debug, Serialize or Display implementation.
struct Object {
    url: String,
    origin: String,
    kind: &'static str,
}
impl Object {
    fn parse(value: &str) -> Option<Self> {
        let (_, suffix) = value.split_once("://")?.1.split_once('/')?;
        let (authority, target) = value.split_at(value.len() - suffix.len() - 1);
        let origin = authority.to_ascii_lowercase();
        let url = format!("{origin}{target}");
        parse_oss_url(&url)?;
        let kind = super::package_kind(target.split('?').next()?)?;
        Some(Self { url, origin, kind })
    }

    fn same_location(&self, other: &Self) -> bool {
        // Compare effective ports, while keeping request paths and signatures
        // byte-for-byte. A signed query can change independently of its host.
        self.url.starts_with("https://") == other.url.starts_with("https://")
            && parse_oss_url(&self.url) == parse_oss_url(&other.url)
    }
}

struct Sources {
    primary: Object,
    backup: Option<Object>,
}

impl Sources {
    #[cfg(feature = "desktop")]
    fn origins(&self, compact: bool) -> String {
        match &self.backup {
            None => self.primary.origin.clone(),
            Some(_) if compact => format!("URL1+2 · {}", self.primary.origin),
            Some(backup) => format!("URL1 {} · URL2 {}", self.primary.origin, backup.origin),
        }
    }
}

fn resolve(host: &str, port: u16) -> Result<String, &'static str> {
    if valid_oss_address(host, "") {
        return Ok(String::new());
    }
    if !domain(host) {
        return Err("OSS_ADDRESS");
    }
    let mut chosen = None;
    for address in (host, port).to_socket_addrs().map_err(|_| "OSS_DNS")? {
        if let std::net::IpAddr::V4(ip) = address.ip() {
            if !unicast(ip) {
                return Err("OSS_ADDRESS");
            }
            chosen.get_or_insert(ip);
        }
    }
    chosen.map(|ip| ip.to_string()).ok_or("OSS_DNS")
}

// A fleet CSV can include other CPU architectures. This catalog pins only
// x64 packages, so a foreign row must never become an x64 fallback.
type Target = Option<(u64, &'static str)>;
type Key = (String, Target, Option<&'static str>);

fn architecture(value: &str, line: usize) -> Result<Option<&'static str>> {
    Ok(match value.to_ascii_lowercase().as_str() {
        "" => None,
        "x64" | "amd64" | "x86_64" => Some("x64"),
        "x86" | "i386" | "i686" => Some("x86"),
        "arm64" | "aarch64" => Some("ARM64"),
        _ => anyhow::bail!(
            "第 {line} 行架构无效，请填写 x64、x86、ARM64 或留空 / Invalid Arch on line {line}. Use x64, x86, ARM64 or leave it blank."
        ),
    })
}

struct Mapping(HashMap<Key, Sources>);

impl Mapping {
    fn read(input: &str, expected: Option<[u8; 32]>) -> Result<(Self, [u8; 32])> {
        let path = Path::new(input);
        ensure!(
            path.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("csv")),
            BAD_FILE
        );
        let path = std::path::absolute(path).context(BAD_FILE)?;
        #[cfg(windows)]
        let path = super::super::safe_path(&path, false).map_err(|_| anyhow::anyhow!(BAD_FILE))?;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            };
            options
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .share_mode(FILE_SHARE_READ);
        }
        let file = options.open(&path).context(BAD_FILE)?;
        let meta = file.metadata().context(BAD_FILE)?;
        ensure!(meta.is_file() && meta.len() <= MAX_BYTES, BAD_FILE);
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            ensure!(
                meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                BAD_FILE
            );
        }
        let mut buf = Vec::new();
        file.take(MAX_BYTES + 1)
            .read_to_end(&mut buf)
            .context(BAD_FILE)?;
        ensure!(buf.len() as u64 <= MAX_BYTES, BAD_FILE);
        let hash: [u8; 32] = Sha256::digest(&buf).into();
        ensure!(
            expected.is_none_or(|pin| pin == hash),
            "CSV 已变更，请重新加载并核对来源 / The CSV changed. Reload it and review the sources."
        );
        Ok((
            Self::parse(std::str::from_utf8(&buf).context(BAD_CSV)?)?,
            hash,
        ))
    }
    fn pinned(input: &str, hash: [u8; 32]) -> Result<Self> {
        // A CLI invocation reads a single snapshot. The GUI also checks that
        // the bytes match the preview explicitly approved by the user.
        Self::read(input, cfg!(feature = "desktop").then_some(hash)).map(|(map, _)| map)
    }
    fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() as u64 <= MAX_BYTES, BAD_FILE);
        let mut lines = text
            .trim_start_matches('\u{feff}')
            .lines()
            .enumerate()
            .filter(|(_, s)| !s.trim().is_empty());
        let header = lines.next().context(BAD_CSV)?.1.trim().to_ascii_lowercase();
        let mut columns = header.split(',').take(7).map(str::trim).collect::<Vec<_>>();
        let arch_column = columns
            .iter()
            .position(|s| matches!(*s, "arch" | "architecture"));
        if let Some(index) = arch_column {
            columns.remove(index);
        }
        let (with_backup, scoped) = match columns.as_slice() {
            ["kb", "url" | "url1"] => (false, false),
            ["kb", "url" | "url1", "url2"] => (true, false),
            ["kb", "url" | "url1", "build", "product"] => (false, true),
            ["kb", "url" | "url1", "url2", "build", "product"] => (true, true),
            _ => anyhow::bail!(BAD_CSV),
        };
        let mut map = HashMap::new();
        for (i, line) in lines {
            let n = i + 1;
            ensure!(
                map.len() < MAX_ROWS,
                "OSS 清单最多 1024 行数据 / Maximum 1024 OSS entries."
            );
            // A missing trailing URL2 is allowed for legacy files. An Arch
            // header requires an explicit cell, even for a generic row.
            let mut cells = line.split(',').take(7).map(str::trim).collect::<Vec<_>>();
            let arch = if let Some(index) = arch_column {
                ensure!(
                    index < cells.len(),
                    "第 {n} 行缺少 Arch 列 / Missing Arch column on line {n}."
                );
                architecture(cells.remove(index), n)?
            } else {
                None
            };
            let mut parts = cells.into_iter();
            let kb = parts.next().unwrap_or_default().to_ascii_uppercase();
            ensure!(
                kb.len() == 9
                    && kb.starts_with("KB")
                    && kb[2..].bytes().all(|c| c.is_ascii_digit()),
                "第 {n} 行的 KB 无效 / Invalid KB on line {n}."
            );
            let parse = |value: &str, slot: usize| {
                Object::parse(value).with_context(|| format!(
                    "第 {n} 行的 URL{slot} 需要完整的 HTTP 或 HTTPS 补丁地址（CAB、MSU 或 EXE） / Line {n} needs a full HTTP or HTTPS CAB, MSU or EXE address for URL{slot}."
                ))
            };
            let primary = parse(parts.next().unwrap_or_default(), 1)?;
            let backup = if with_backup {
                parts
                    .next()
                    .filter(|s| !s.is_empty())
                    .map(|s| parse(s, 2))
                    .transpose()?
            } else {
                None
            };
            if let Some(other) = &backup {
                ensure!(
                    primary.kind == other.kind && !primary.same_location(other),
                    "第 {n} 行的 URL1 和 URL2 须为同一补丁格式的不同地址 / Line {n} requires distinct URLs for the same package format."
                );
            }
            let scope = if scoped {
                let (build, product) = (parts.next(), parts.next());
                match (build, product) {
                    (Some(""), Some("")) => None,
                    (Some(b), Some(p))
                        if (4..=6).contains(&b.len())
                            && !b.starts_with('0')
                            && b.bytes().all(|c| c.is_ascii_digit())
                            && (p.eq_ignore_ascii_case("Server")
                                || p.eq_ignore_ascii_case("Client")) =>
                    {
                        Some((
                            b.parse()?,
                            if p.eq_ignore_ascii_case("Server") {
                                "Server"
                            } else {
                                "Client"
                            },
                        ))
                    }
                    _ => anyhow::bail!(
                        "第 {n} 行需同时填写 Build 与 Server 或 Client，或两项均留空 / Line {n} requires a build and Server or Client, or two blank fields."
                    ),
                }
            } else {
                None
            };
            ensure!(
                parts.next().is_none(),
                "第 {n} 行列数不正确 / Wrong column count on line {n}."
            );
            ensure!(
                map.insert((kb, scope, arch), Sources { primary, backup })
                    .is_none(),
                "第 {n} 行的 KB、系统和架构重复。不同架构请用 Arch 列区分 / Duplicate KB, system and architecture on line {n}. Use Arch to distinguish architectures."
            );
        }
        ensure!(
            !map.is_empty(),
            "请在 CSV 中填写 KB 和 URL / Add KB and URL rows to the CSV."
        );
        Ok(Self(map))
    }

    fn sources(&self, p: &Package) -> Option<&Sources> {
        let product = if p.product == "Server" {
            "Server"
        } else {
            "Client"
        };
        for scope in [Some((p.build, product)), None] {
            for arch in [Some("x64"), None] {
                if let Some(sources) = self.0.get(&(p.kb.clone(), scope, arch)) {
                    return Some(sources);
                }
            }
        }
        None
    }

    // Explain valid CSV rows that cannot be used even for manual staging.
    // Report only validated identity fields, never paths or signed queries.
    #[cfg(feature = "desktop")]
    fn catalog_note(&self) -> String {
        let mut unmatched = Vec::new();
        for ((kb, scope, arch), sources) in &self.0 {
            let mut targets = super::CATALOG
                .iter()
                .filter(|p| {
                    p.kb == *kb
                        && scope
                            .is_none_or(|(build, product)| p.build == build && p.product == product)
                })
                .peekable();
            let reason = if arch.is_some_and(|a| a != "x64") {
                "已跳过非 x64 架构 / Non-x64 row skipped"
            } else if targets.peek().is_none() {
                "未收录该 KB 或目标系统 / Unknown KB or target"
            } else if sources.primary.kind == "CAB"
                && targets.peek().is_some_and(|p| p.kind() == "MSU")
                && !targets.clone().any(|p| p.payload().is_some())
            {
                "无可验证的 CAB，请使用 MSU / No verified CAB. Use the MSU."
            } else if !targets.any(|p| {
                p.kind() == sources.primary.kind
                    || (sources.primary.kind == "CAB" && p.payload().is_some())
            }) {
                "文件类型与内置目录不符 / Package type does not match the catalog"
            } else {
                continue;
            };
            let target = scope.map_or_else(String::new, |(build, product)| {
                format!(" {product} {build}")
            });
            let arch = arch.map_or_else(String::new, |a| format!(" {a}"));
            unmatched.push(format!("{kb}{target}{arch} · {reason}"));
        }
        if unmatched.is_empty() {
            return String::new();
        }
        let n = unmatched.len();
        unmatched.sort_unstable();
        unmatched.truncate(3);
        format!(
            "\r\n备注 · 内置目录未匹配 {n} 条映射 / Note · {n} {} outside the embedded catalog.\r\n{}{}",
            if n == 1 { "mapping" } else { "mappings" },
            unmatched.join("\r\n"),
            if n > unmatched.len() { "\r\n…" } else { "" }
        )
    }

    // Candidate priority and supersedence come only from the embedded catalog.
    fn select(&self, packages: &[&Package]) -> Result<(&Sources, Package), &'static str> {
        let mut status = if packages.is_empty() {
            "UNSUPPORTED"
        } else {
            "NO_LOCATION"
        };
        for &base in packages {
            let Some(sources) = self.sources(base) else {
                continue;
            };
            if sources.primary.kind == base.kind() {
                return Ok((sources, base.clone()));
            }
            if sources.primary.kind == "CAB"
                && let Some(cab) = base.payload()
            {
                return Ok((sources, cab));
            }
            status = "UNSUPPORTED";
        }
        Err(status)
    }
}

// Explicit field test, independent of vulnerability scope. Use the same
// catalog, DNS, cache, transfer and verification paths as the Download button.
// Return only fixed identifiers, counters and hashes. Never serialize the row.
#[cfg(feature = "desktop")]
pub(crate) fn test_oss_download(host: &Value, kb: &str) -> Value {
    use super::{Selection, WsusOptions, find};
    let failed = |code: &str| json!({"Result":code});
    if !package_inventory::x64()
        || !matches!(host["ProductType"].as_u64(), Some(2 | 3))
        || !matches!(
            (host["Build"].as_u64(), kb),
            (Some(14393), "KB5143581") | (Some(17763), "KB5143582") | (Some(20348), "KB5143584")
        )
    {
        return failed("TARGET_MISMATCH");
    }
    let Some(target) = find(host, kb) else {
        return failed("TARGET_MISMATCH");
    };
    let Some(file) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("oss-packages.csv")))
    else {
        return failed("CONFIG_UNAVAILABLE");
    };
    let Some(input) = file.to_str() else {
        return failed("CONFIG_UNAVAILABLE");
    };
    let Ok((map, hash)) = Mapping::read(input, None) else {
        return failed("CONFIG_UNAVAILABLE");
    };
    let Ok((sources, package)) = map.select(&[target]) else {
        return failed("PACKAGE_NOT_MAPPED");
    };
    if !endpoint(&sources.primary.origin)
        .is_some_and(|(name, _)| domain(name) && name.parse::<Ipv4Addr>().is_err())
    {
        return failed("PRIMARY_DOMAIN_REQUIRED");
    }
    let selection = Selection {
        target: kb.to_owned(),
        packages: vec![target],
    };
    transfer::reset_download();
    let before = transfer::pinned_fallbacks();
    let outcome = selection.download(
        input,
        WsusOptions {
            oss: true,
            oss_hash: hash,
            ..Default::default()
        },
        |_| {},
    );
    let progress = transfer::download_progress();
    let mut report = probe_summary(&outcome["Items"][0], &package, progress.network_bytes);
    report["Recovered12009"] = json!(transfer::pinned_fallbacks().saturating_sub(before));
    report["Retries"] = json!(progress.retries);
    report
}

#[cfg(feature = "desktop")]
fn probe_summary(row: &Value, package: &Package, received: u64) -> Value {
    let verified = row["State"] == "VERIFIED"
        && row["SHA256"] == package.sha256
        && row["PackageSize"] == package.size;
    let result = if row["State"] == "CACHED" {
        "CACHE_ONLY"
    } else if !verified {
        "FAILED"
    } else if row["OSSUrlIndex"] == 2 {
        "BACKUP_ONLY"
    } else if row["OSSUrlIndex"] != 1 || received == 0 {
        "NO_NETWORK_PROOF"
    } else if received != package.size {
        "PARTIAL_TRANSFER"
    } else {
        "PRIMARY_VERIFIED"
    };
    let mut report = json!({"Result":result,"KB":package.kb,"PackageType":package.kind(),
        "ExpectedBytes":package.size,"NetworkBytes":received,"PackageVerified":verified,
        "UrlIndex":row["OSSUrlIndex"], "Protocol":row["ContentProtocol"]});
    if verified {
        report["SHA256"] = json!(package.sha256);
    }
    if let Some(attempts) = row["OSSAttempts"].as_array() {
        report["Attempts"] = Value::Array(
            attempts
                .iter()
                .map(|a| {
                    json!({
            "Slot":a["Slot"], "State":a["State"],"Stage":a["Stage"],
            "Code":a["Code"],"NativeCode":a["NativeCode"]})
                })
                .collect(),
        );
    }
    report
}

#[cfg(feature = "desktop")]
pub(crate) fn oss_config_summary(path: &str) -> Result<(String, [u8; 32])> {
    let (map, hash) = Mapping::read(path, None)?;
    let n = map.0.len();
    let mut matches = Vec::new();
    for base in super::CATALOG.iter() {
        if let Ok((object, p)) = map.select(&[base]) {
            let kind = p.kind();
            matches.push(format!(
                "{} {} · {} {kind} · x64 · {}",
                p.product,
                p.build,
                p.kb,
                object.origins(false)
            ));
        }
    }
    let m = matches.len();
    // A fleet-wide file can be valid even when this catalog version has
    // no corresponding pins. Selection and transfer still require a pin.
    if matches.is_empty() {
        matches.push("CSV 可应用。当前内置目录没有匹配的下载地址。 / You can apply this CSV. No download addresses match the current catalog.".to_owned());
    }
    Ok((
        format!(
            "{n} 条映射，匹配 {m} 个系统补丁组合 / {n} {}, {m} supported {}.\r\n{}{}",
            if n == 1 { "mapping" } else { "mappings" },
            if m == 1 { "target" } else { "targets" },
            matches.join("\r\n"),
            map.catalog_note()
        ),
        hash,
    ))
}

#[cfg(feature = "desktop")]
pub(crate) fn oss_labels(
    input: &str,
    hash: [u8; 32],
    groups: &[super::CatalogGroup],
) -> Result<Vec<Vec<(String, bool)>>> {
    labels(input, hash, groups, true)
}

#[cfg(feature = "desktop")]
fn labels(
    input: &str,
    hash: [u8; 32],
    groups: &[super::CatalogGroup],
    compact: bool,
) -> Result<Vec<Vec<(String, bool)>>> {
    let map = Mapping::pinned(input, hash)?;
    Ok(groups
        .iter()
        .map(|g| {
            g.packages
                .iter()
                .map(|&base| match map.select(&[base]) {
                    Ok((object, p)) => (
                        format!(
                            "{}   ·   {} {} MiB   ·   {}",
                            p.kb,
                            p.kind(),
                            p.size.div_ceil(1024 * 1024),
                            object.origins(compact)
                        ),
                        true,
                    ),
                    Err("NO_LOCATION") => (format!("{}   ·   未配置 / Not mapped", base.kb), false),
                    _ => (
                        format!(
                            "{}   ·   无匹配的内置摘要 / No matching pinned digest",
                            base.kb
                        ),
                        false,
                    ),
                })
                .collect()
        })
        .collect())
}

#[cfg(feature = "desktop")]
pub(super) fn query_summary(group: &super::CatalogGroup, input: &str, hash: [u8; 32]) -> String {
    match labels(input, hash, std::slice::from_ref(group), false) {
        Ok(lines) => format!(
            "{} · 本地匹配 / Local matches\r\n{}",
            group.label,
            lines[0]
                .iter()
                .map(|(label, _)| label.as_str())
                .collect::<Vec<_>>()
                .join("\r\n")
        ),
        Err(error) => error.to_string(),
    }
}
fn error(origin: &str, code: &str, reason: &str) -> Value {
    let mut outcome = result("CONFIG_ERROR", origin, &[], "");
    outcome["Source"] = json!("OSS");
    outcome["Diagnostic"] = json!({"Stage":"OSS","Code":code,"Summary":format!("OSS · {code}"),
        "Message":reason.split_once(" / ").map_or(reason,|s|s.0),
        "MessageEn":reason.split_once(" / ").map_or(reason,|s|s.1)});
    outcome
}
pub(super) fn invalid_origin() -> Value {
    error("", "OSS_CONFIG", BAD_FILE)
}

pub(super) fn transfer_order(
    input: &str,
    hash: [u8; 32],
    order: Order<'_>,
    mut announce: impl FnMut(String),
) -> Value {
    let prepared = prepare_order(order, &mut announce);
    let map = match Mapping::pinned(input, hash) {
        Ok(m) => m,
        Err(e) => return error("", "OSS_CONFIG", &e.to_string()),
    };
    let Ok(dir) = package_inventory::folder() else {
        return error(
            "",
            "OSS_CONFIG",
            "请检查程序同级 Packages 目录 / Check the Packages folder beside the application.",
        );
    };
    let mut pins = HashMap::new();
    let name = Path::new(input)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    stage(name, &dir, &map, prepared, announce, |object, p, sha1| {
        let Some((host, port)) = endpoint(&object.origin) else {
            return Err("OSS_CONFIG");
        };
        // Resolve lazily. A backup with the same host on another port must
        // use the same pinned IP. Unused hosts never trigger a DNS request.
        let ip = pins
            .entry(host.to_owned())
            .or_insert_with(|| resolve(host, port))
            .as_ref()
            .map_err(|code| *code)?;
        Ok(transfer::fetch_oss(
            &dir,
            &object.url,
            sha1,
            &p.sha256,
            p.size,
            ip,
        ))
    })
}

// Only transport failures qualify. Unknown operations, local I/O, URL policy,
// TLS, integrity and publisher failures all stop the job for this package.
fn can_switch(state: &str, detail: &Value) -> bool {
    if !matches!(state, "FAILED" | "MISSING" | "ACCESS_DENIED") {
        return false;
    }
    let stage = detail["Stage"].as_str().unwrap_or_default();
    let code = detail["Code"].as_str().unwrap_or_default();
    let native = detail["NativeCode"].as_u64().unwrap_or_default();
    match (stage, code) {
        ("OSS", "OSS_DNS")
        | ("Receive", "EarlyEof" | "Deadline")
        | (
            "Response",
            "MissingStatus" | "InvalidHeader" | "DuplicateHeader" | "ResponseEncoding"
            | "ResponseLength" | "ContentRange",
        ) => true,
        ("Response", "HTTP_ERROR") => (300..=599).contains(&native),
        (
            "Request",
            "WinHttpConnect"
            | "WinHttpSendRequest"
            | "WinHttpReceiveResponse"
            | "PinnedConnect"
            | "PinnedSend",
        )
        | ("Response", "WinHttpQueryHeaders")
        | ("Receive", "WinHttpReadData" | "PinnedRead") => {
            matches!(
                native,
                // WinHTTP and Winsock timeout, resolution, connection and
                // interrupted response codes. Explicitly exclude TLS errors.
                10050..=10054 | 10060 | 10061 | 10065 | 12002 | 12007 | 12029..=12032 | 12152 | 12182 | 12183
            )
        }
        _ => false,
    }
}

impl Sources {
    fn download(
        &self,
        row: &mut Value,
        mut metadata: String,
        mut fetch: impl FnMut(usize, &Object) -> Result<FetchResult, &'static str>,
    ) -> FetchResult {
        let mut attempts = Vec::new();
        for (i, object) in std::iter::once(&self.primary)
            .chain(&self.backup)
            .enumerate()
        {
            if !transfer::accepting_requests() {
                break;
            }
            let slot = i + 1;
            let result = fetch(slot, object).unwrap_or_else(|code| {
                let reason = if code == "OSS_ADDRESS" {
                    "解析出的地址不符合 OSS 安全策略 / Resolved address blocked by OSS policy."
                } else {
                    "请核对 OSS 域名和 IPv4 解析 / Check the OSS host and IPv4 resolution."
                };
                (
                    "FAILED",
                    String::new(),
                    String::new(),
                    None,
                    Some(error("", code, reason)["Diagnostic"].take()),
                )
            });
            let d = result.4.as_ref().unwrap_or(&Value::Null);
            let code = d["Code"].as_str().unwrap_or_default();
            let native = d["NativeCode"].as_u64();
            attempts.push(json!({"Slot":slot,"Origin":object.origin,"State":result.0,
                "Stage":d["Stage"],"Code":d["Code"],"NativeCode":native}));
            row["OSSUrlIndex"] = json!(slot);
            row["ContentProtocol"] = json!(if object.origin.starts_with("https://") {
                "https"
            } else {
                "http"
            });
            metadata.push_str(&format!(" · URL{slot} {}", object.origin));
            if !code.is_empty() {
                metadata.push_str(&format!(" · {code}"));
                if let Some(number) = native {
                    metadata.push_str(&format!(" ({number})"));
                }
            }
            row["Metadata"] = json!(metadata);
            row["MetadataEn"] = row["Metadata"].clone();
            if slot == 1 && self.backup.is_some() && can_switch(result.0, d) {
                continue;
            }
            row["OSSAttempts"] = Value::Array(attempts);
            return result;
        }
        row["OSSAttempts"] = Value::Array(attempts);
        ("CANCELLED", String::new(), String::new(), None, None)
    }
}

fn stage(
    name: &str,
    dir: &Path,
    map: &Mapping,
    mut prepared: PreparedOrder,
    mut announce: impl FnMut(String),
    mut fetch: impl FnMut(&Object, &Package, &str) -> Result<FetchResult, &'static str>,
) -> Value {
    // A manual selection requests the CSV's exact format. The automatic
    // plan can use either verified local format without contacting an origin.
    let mut files = prepared.automatic && prepared.restore(dir, &mut announce);
    let PreparedOrder {
        automatic,
        mut items,
        choices,
    } = prepared;
    for (n, packages) in choices.iter().enumerate() {
        let (prior, rest) = items.split_at_mut(n);
        let row = &mut rest[0];
        if row["State"] != "PLANNED" {
            continue;
        }
        if transfer::cancelled() {
            row["State"] = json!("CANCELLED");
            continue;
        }
        if automatic
            && packages
                .last()
                .is_some_and(|p| !super::dependencies_met(p, row, prior))
        {
            row["State"] = json!("BLOCKED");
            continue;
        }
        let (sources, p) = match map.select(packages) {
            Ok(pair) => pair,
            Err(code) => {
                row["State"] = json!(code);
                continue;
            }
        };
        if !automatic && super::cache::restore_file(row, &p, dir, &mut announce) {
            files = true;
            continue;
        }
        let Ok(digest) = STANDARD.decode(&p.digest) else {
            row["State"] = json!("UNSUPPORTED");
            continue;
        };
        if digest.len() != 20 || p.sha256.len() != 64 {
            row["State"] = json!("UNSUPPORTED");
            continue;
        }
        let sha1 = hex::encode_upper(digest);
        let kb = &p.kb;
        let kind = p.kind();
        let mib = p.size.div_ceil(1024 * 1024);
        row["KB"] = json!(kb);
        row["Build"] = json!(p.build);
        row["Product"] = json!(p.product);
        row["UpdateID"] = json!(p.update_id);
        row["PackageType"] = json!(kind);
        row["PackageSize"] = json!(p.size);
        row["ContentSHA1"] = json!(sha1);
        row["LocationSource"] = json!("OSS");
        let (state, file, hash, _, detail) = sources.download(row, format!("OSS · {kind} {mib} MiB"), |slot, object| {
            announce(format!(
                "OSS · URL{slot} · 正在下载并核验 / Downloading and verifying {kb} {kind} · {mib} MiB"
            ));
            fetch(object, &p, &sha1)
        });
        row["State"] = json!(state);
        if let Some(d) = detail {
            // Server-provided text can echo either object's signed query or path.
            if d["Code"] == "HTTP_ERROR"
                && let Some(status) = d["NativeCode"].as_u64()
            {
                row["ServerMessage"] = json!(format!("HTTP {status}"));
            }
            let field = if d["Stage"] == "OSS" {
                "Diagnostic"
            } else {
                "TransferDiagnostic"
            };
            row[field] = d;
        }
        if matches!(state, "VERIFIED" | "CACHED") {
            files = true;
            row["File"] = json!(file);
            row["SHA256"] = json!(hash);
            add_commands(row, dir);
        }
    }
    let state = if items.iter().all(success) {
        "READY"
    } else {
        "INCOMPLETE"
    };
    let mut outcome = result(
        state,
        name,
        &items,
        if files {
            dir.to_str().unwrap_or_default()
        } else {
            ""
        },
    );
    outcome["Source"] = json!("OSS");
    outcome
}

#[cfg(test)]
mod tests {
    use super::super::{CATALOG, Plan, WsusOptions, find};
    use super::*;

    #[test]
    fn example_maps_every_supported_product_and_build_to_the_catalog_file() {
        let template = include_str!("../../release/nemes-local/oss-packages.example.csv");
        assert_eq!(template.lines().next(), Some("KB,Arch,URL,URL2"));
        assert!(
            template
                .lines()
                .skip(1)
                .all(|s| s.split(',').nth(1) == Some("x64"))
        );
        let map = Mapping::parse(template).unwrap();
        let mut files = HashMap::new();
        for p in CATALOG.iter() {
            let (file, chosen) = map.select(&[p]).unwrap();
            assert_eq!(
                file.primary.url,
                format!("https://patches.example.com/patches/{}", p.name)
            );
            assert!(file.backup.is_none());
            // A generic KB row is safe only when the file is identical across targets.
            assert_eq!(*files.entry(&p.kb).or_insert(&p.sha256), &p.sha256);
            assert_eq!(chosen.sha256, p.sha256);
            assert_eq!(chosen.build, p.build);
            assert_eq!(chosen.product, p.product);
        }
        assert_eq!(map.0.len(), files.len());
    }
    #[test]
    fn dotnet35_exe_is_selected_by_identity_and_can_use_its_own_mirror() {
        let data =
            json!({"Build":28000,"ProductType":1,"Decision":{"Plan":{"MissingKBs":"KB5138063"}}});
        let csv = "KB,Arch,URL,URL2\n\
            KB5137299,x64,https://oss.example/other.msu,\n\
            KB5138063,arm64,https://foreign.example/setup.exe,\n\
            KB5138063,x64,https://oss.example/dotnet35setup_898f7f3a4af771eae8ebd8b24fdbaa28d6ebb20b.exe,https://mirror.example/setup.EXE?sig=PRIVATE";
        let map = Mapping::parse(csv).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut count = 0;
        let result = stage(
            "map.csv",
            dir.path(),
            &map,
            prepared(&data, "ABSENT"),
            |_| {},
            |object, p, sha1| {
                count += 1;
                assert_eq!(p.kb, "KB5138063");
                assert_eq!(p.size, 105534808);
                assert_eq!(sha1, "898F7F3A4AF771EAE8EBD8B24FDBAA28D6EBB20B");
                if count == 1 {
                    assert_eq!(object.origin, "https://oss.example");
                    return Err("OSS_DNS");
                }
                assert_eq!(object.origin, "https://mirror.example");
                Ok((
                    "VERIFIED",
                    format!("{}.exe", p.sha256),
                    p.sha256.clone(),
                    None,
                    None,
                ))
            },
        );
        assert_eq!(count, 2);
        let row = &result["Items"][0];
        assert_eq!(row["PackageType"], "EXE");
        assert!(row["InstallCommand"].as_str().unwrap().ends_with(".exe'"));
        assert!(!result.to_string().contains("PRIVATE"));
        assert!(!row["InstallCommand"].as_str().unwrap().contains("wusa"));
        assert!(Mapping::parse(&csv.replace("setup.EXE", "setup.msu")).is_err());
        let wrong = Mapping::parse("KB,URL\nKB5138063,https://oss.example/setup.msu\nKB5137299,https://oss.example/setup.exe").unwrap();
        for p in CATALOG
            .iter()
            .filter(|p| matches!(p.kb.as_str(), "KB5138063" | "KB5137299"))
        {
            assert!(matches!(wrong.select(&[p]), Err("UNSUPPORTED")));
        }
    }

    #[test]
    fn a_shared_kb_selects_one_architecture_and_its_own_mirror() {
        let data =
            json!({"Build":26300,"ProductType":1,"Decision":{"Plan":{"MissingKBs":"KB5137299"}}});
        let mut lines = String::from(
            "KB,Arch,URL,URL2\n\
            kb5137299,ARM64,https://foreign.example/arm.msu,\n\
            KB5137299,i386,https://foreign.example/x86.msu,\n",
        );
        let others = Mapping::parse(&lines).unwrap();
        let no_match = stage(
            "map.csv",
            Path::new("."),
            &others,
            prepared(&data, "ABSENT"),
            |_| {},
            |_, _, _| panic!("an incompatible architecture must never be fetched"),
        );
        assert_eq!(no_match["Items"][0]["State"], "NO_LOCATION");
        lines.push_str("KB5137299,AmD64,https://oss.example/a.cab,https://backup.example/b.cab\n");
        let map = Mapping::parse(&lines).unwrap();
        let mut requests = Vec::new();
        let result = stage(
            "map.csv",
            Path::new("."),
            &map,
            prepared(&data, "ABSENT"),
            |_| {},
            |obj, p, _| {
                requests.push(obj.url.to_owned());
                if requests.len() == 1 {
                    return Err("OSS_DNS");
                }
                Ok((
                    "VERIFIED",
                    format!("{}.cab", p.sha256),
                    p.sha256.clone(),
                    None,
                    None,
                ))
            },
        );
        assert_eq!(
            requests,
            ["https://oss.example/a.cab", "https://backup.example/b.cab"]
        );
        assert_eq!(result["Items"][0]["State"], "VERIFIED");
    }

    #[test]
    fn scope_then_architecture_precedence_is_independent_of_row_order() {
        let entry = find(&json!({"Build":17763,"ProductType":3}), "KB5143582").unwrap();
        let mut csv = String::from(
            "KB,URL1,URL2,Build,Product,Architecture\nKB5143582,https://oss.example/client.msu,,17763,Client,x64\n",
        );
        for (name, selectors) in [
            ("any", ",,"),
            ("generic-x64", ",,x86_64"),
            ("server", "17763,Server,"),
            ("server-x64", "17763,server,X64"),
        ] {
            let expected = format!("https://oss.example/{name}.msu");
            csv.push_str(&format!("KB5143582,{expected},,{selectors}\n"));
            let mut reversed = csv.lines().collect::<Vec<_>>();
            reversed[1..].reverse();
            for input in [&csv, &reversed.join("\n")] {
                let map = Mapping::parse(input).unwrap();
                assert_eq!(map.sources(entry).unwrap().primary.url, expected);
            }
        }
        let map =
            Mapping::parse("KB, Arch, URL,URL2\nKB5143582, x64 ,https://oss.example/server.msu")
                .unwrap();
        assert!(map.sources(entry).is_some());
    }

    #[test]
    fn rejects_duplicate_architecture_aliases_and_invalid_rows_without_disclosing_urls() {
        let good = "KB5143582,https://oss.example/file.msu?sig=SECRET";
        for (arch, alias) in [
            ("x64", "amd64"),
            ("X86_64", "x64"),
            ("x86", "i686"),
            ("ARM64", "AArch64"),
            ("", ""),
        ] {
            let csv = format!("KB,URL,Arch\n{good},{arch}\n{good},{alias}");
            let e = Mapping::parse(&csv).err().unwrap().to_string();
            assert!(e.contains("line 3") && e.contains("Arch") && !e.contains("SECRET"));
        }
        for csv in [
            format!("KB,URL,Arch\n{good},not-an-arch"),
            format!("KB,URL,URL2,Arch\n{good},"),
            format!("KB,URL,Arch,Architecture\n{good},x64,x86"),
            "KB,URL,Arch\nKB5143582,http://127.0.0.1/SECRET.msu,x86".into(),
        ] {
            assert!(
                !Mapping::parse(&csv)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("SECRET")
            );
        }
    }

    #[test]
    fn csv_is_bounded_and_ambiguous_or_unsafe_entries_abort_the_load() {
        let good = "KB5137299,https://bucket.example.org/object.msu";
        for text in [
            String::new(),
            format!("KB,URL\n{good}\n{good}"),
            format!("KB,URL\n{good}\n{good},extra"),
            format!("KB,URL,Build,Product\n{good},,Server"),
            format!("KB,URL,Build,Product\n{good},0100,Server"),
            format!("KB,URL\n{good}\nKB5137299,//attacker.example.org/file.msu"),
            format!("KB,URL\n{}", "a".repeat(262144)),
            format!(
                "KB,URL\n{}",
                (0..=1024)
                    .map(|i| format!("KB{i:07},http://10.0.0.2/a.msu\n"))
                    .collect::<String>()
            ),
        ] {
            assert!(Mapping::parse(&text).is_err());
        }
        for url in [
            "http://127.0.0.1/a.cab",
            "http://169.254.169.254/a.cab",
            "http://100.100.100.200/a.cab",
            "http://localhost/a.msu",
            "http://host.localhost/a.cab",
            "http://224.0.0.1/a.cab",
            "http://0x7f000001/a.msu",
            "http://user:pass@host.example.com/a.msu",
            "http://10.1.1.1:0/a.msu",
            "http://10.1.1.1:4433//a.msu",
            "http://10.1.1.1/../a.msu",
            "http://10.1.1.1/a.msu#x",
            "http://10.1.1.1/a.cab?secret=%0a",
            "http://10.1.1.1/a.cab?secret=%zz",
            "http://10.1.1.1/a.cab?secret=1,2",
            "file://10.1.1.1/a.cab",
            "https://10.1.1.1/notanmsu.cmd?name=ok.msu",
        ] {
            assert!(Object::parse(url).is_none(), "{url}");
        }
        assert!(valid_oss_address("bucket.example.com", "203.0.113.25"));
        assert!(!valid_oss_address("bucket.example.com", ""));
        assert!(!valid_oss_address("bucket.example.com", "169.254.169.254"));
        assert!(!valid_oss_address("10.2.3.4", "10.2.3.5"));
        assert!(super::super::parse_url("https://203.0.113.25/file.cab").is_none());
        let settings = WsusOptions {
            oss: true,
            skip_certificate_check: true,
            allow_registration: true,
            ..Default::default()
        };
        assert!(settings.origin("example.csv").is_err());
        assert!(settings.registration().is_none());
    }

    fn missing_plan(data: &Value) -> Plan<'_> {
        Plan {
            data,
            inventory: CATALOG.iter().map(|p| (p.kb.clone(), "ABSENT")).collect(),
            ssu: None,
            items: vec![],
            needs: vec![],
        }
    }

    fn prepared(data: &Value, current: &'static str) -> PreparedOrder {
        let mut plan = missing_plan(data);
        plan.inventory.insert("KB5137299".to_owned(), current);
        prepare_order(Order::Missing(plan), |_| {})
    }

    #[test]
    fn same_fleet_csv_only_fetches_missing_packages_for_the_selected_host() {
        let map = Mapping::parse(
            "KB,URL,URL2,Build,Product\n\
             kb5134638,https://oss.example/ssu.msu,,,\n\
             KB5062560,https://oss.example/baseline.msu,,14393,Server\n\
             KB5143581,https://oss.example/server.msu,,14393,Server\n\
             KB5143581,https://oss.example/client.msu,,14393,Client\n\
             KB5137295,https://oss.example/net48.msu,,,\n\
             KB5137299,https://oss.example/net481.msu,,26300,Client\n\
             KB9999999,https://unrelated.example/other.msu,,,",
        )
        .unwrap();
        for (build, product, ubr, missing, expected) in [
            (
                14393,
                3,
                8245,
                "KB5143581",
                vec!["ssu.msu", "baseline.msu", "server.msu"],
            ),
            (14393, 1, 8246, "KB5143581", vec!["ssu.msu", "client.msu"]),
            (26300, 1, 0, "KB5137299", vec!["net481.msu"]),
            (14393, 3, 8245, "", vec![]),
        ] {
            let data = json!({"Build":build,"ProductType":product,"UBR":ubr,
                "Decision":{"Plan":{"MissingKBs":missing}}});
            let mut plan = missing_plan(&data);
            plan.ssu = Some(9772);
            let mut requested = Vec::new();
            let result = stage(
                "fleet.csv",
                Path::new("."),
                &map,
                prepare_order(Order::Missing(plan), |_| {}),
                |_| {},
                |object, pkg, _| {
                    requested.push(
                        object
                            .url
                            .strip_prefix("https://oss.example/")
                            .unwrap()
                            .to_owned(),
                    );
                    Ok(("VERIFIED", pkg.name.clone(), pkg.sha256.clone(), None, None))
                },
            );
            assert_eq!(result["State"], "READY");
            assert_eq!(requested, expected);
        }
    }

    #[test]
    #[cfg(feature = "desktop")]
    fn primary_must_account_for_every_byte_before_claiming_success() {
        let package = find(&json!({"Build":17763,"ProductType":3}), "KB5143582").unwrap();
        let mut row = json!({"State":"VERIFIED","PackageSize":package.size,"SHA256":package.sha256,
            "OSSUrlIndex":1,"ContentProtocol":"https","OSSAttempts":[{"Origin":"private.example","Slot":1,"State":"VERIFIED"}],
            "Metadata":"secret-signature","ServerMessage":"private content"});
        let summary = probe_summary(&row, package, 910_801_781);
        assert_eq!(summary["Result"], "PRIMARY_VERIFIED");
        assert!(
            !summary.to_string().contains("private") && !summary.to_string().contains("secret")
        );
        assert_eq!(
            probe_summary(&row, package, 120)["Result"],
            "PARTIAL_TRANSFER"
        );
        assert_eq!(
            probe_summary(&row, package, 0)["Result"],
            "NO_NETWORK_PROOF"
        );
        row["OSSUrlIndex"] = json!(2);
        assert_eq!(
            probe_summary(&row, package, package.size)["Result"],
            "BACKUP_ONLY"
        );
        row["State"] = json!("CACHED");
        assert_eq!(probe_summary(&row, package, 0)["Result"], "CACHE_ONLY");
        row["State"] = json!("FAILED");
        assert_eq!(probe_summary(&row, package, 0)["Result"], "FAILED");
    }

    #[test]
    fn absent_ssu_mapping_blocks_only_updates_that_require_it() {
        let map = Mapping::parse("KB,URL\nKB5062560,https://oss.example/prereq.msu\nKB5143581,https://oss.example/target.msu").unwrap();
        for (ubr, ssu, expected) in [
            (8245, 8231, "BLOCKED"),
            (8245, 8232, "VERIFIED"),
            (8246, 7692, "VERIFIED"),
        ] {
            let data = json!({"Build":14393, "UBR":ubr, "ProductType":3,
                "Decision":{"Plan":{"MissingKBs":"KB5143581"}}});
            let mut plan = missing_plan(&data);
            plan.ssu = Some(ssu);
            let result = stage(
                "ssu.csv",
                Path::new("."),
                &map,
                prepare_order(Order::Missing(plan), |_| {}),
                |_| {},
                |_, pkg, _| {
                    assert!(matches!(pkg.kb.as_str(), "KB5062560" | "KB5143581"));
                    Ok(("VERIFIED", pkg.name.clone(), pkg.sha256.clone(), None, None))
                },
            );
            assert_eq!(result["State"], "INCOMPLETE");
            assert_eq!(result["Items"][0]["State"], "NO_LOCATION");
            assert_eq!(
                result["Items"][0]["Recommended"],
                ubr >= 8246 || ssu >= 8232
            );
            assert_eq!(result["Items"][2]["State"], expected);
        }
    }

    #[test]
    fn only_a_verified_plan_uses_the_selected_url_without_exposing_the_signature() {
        let data =
            json!({"Build":26300,"ProductType":1,"Decision":{"Plan":{"MissingKBs":"KB5137299"}}});
        let map=Mapping::parse("\u{feff}KB,URL,Build,Product\r\nKB5137299,http://10.0.0.3/file.msu,,\r\nKB5137299,https://EXAMPLE.com:9443/Patch.cab?Signature=SECRET%2B%2F%3D,26300,Client\r\n").unwrap();
        for state in ["PENDING", "INSTALLED", "REVIEW"] {
            let result = stage(
                "map.csv",
                Path::new("."),
                &map,
                prepared(&data, state),
                |_| {},
                |_, _, _| panic!("no request"),
            );
            assert_eq!(result["Items"][0]["State"], state);
        }
        let mut count = 0;
        let result = stage(
            "map.csv",
            Path::new("."),
            &map,
            prepared(&data, "ABSENT"),
            |m| assert!(!m.contains("SECRET")),
            |object, p, sha1| {
                count += 1;
                assert_eq!(
                    object.url,
                    "https://example.com:9443/Patch.cab?Signature=SECRET%2B%2F%3D"
                );
                assert_eq!(
                    parse_oss_url(&object.url),
                    Some(("example.com", 9443, "/Patch.cab?Signature=SECRET%2B%2F%3D"))
                );
                assert_eq!(
                    p.sha256,
                    find(&data, "KB5137299").unwrap().payload().unwrap().sha256
                );
                assert_eq!(p.size, 106487352);
                assert_eq!(sha1.len(), 40);
                Ok((
                    "VERIFIED",
                    format!("{}.cab", p.sha256),
                    p.sha256.clone(),
                    None,
                    None,
                ))
            },
        );
        assert_eq!(count, 1);
        assert_eq!(result["State"], "READY");
        assert_eq!(result["Source"], "OSS");
        assert_eq!(result["Items"][0]["PackageType"], "CAB");
        assert!(!result.to_string().contains("SECRET"));
    }

    #[test]
    fn oss_cached_bridge_still_checks_its_own_required_ssu() {
        let data = json!({"Build":14393,"ProductType":3,"UBR":8245,
            "Decision":{"Plan":{"MissingKBs":"KB5143581, KB5137295"}}});
        let map = Mapping::parse(
            "KB,URL\n\
             KB5134638,https://oss.example/stack.msu\n\
             KB5143581,https://oss.example/server.msu\n\
             KB5137295,https://oss.example/net48.msu",
        )
        .unwrap();
        for (ssu, fail, blocked) in [
            (8231, true, true),
            (8231, false, false),
            (8232, true, false),
        ] {
            // 8231 meets the target's 7692 floor but not the bridge's 8232.
            // At 8232 the SSU is recommended only and cannot block the target.
            let mut plan = missing_plan(&data);
            plan.ssu = Some(ssu);
            let mut prepared = prepare_order(Order::Missing(plan), |_| {});
            assert_eq!(prepared.items[0]["Recommended"], ssu >= 8232);
            assert_eq!(prepared.items[1]["ForKB"], "KB5062560");
            assert_eq!(
                prepared.items[1]["DependsOn"],
                if ssu < 8232 {
                    json!(["KB5134638"])
                } else {
                    json!([])
                }
            );
            assert_eq!(prepared.items[2]["DependsOn"], json!(["KB5062560"]));
            prepared.items[1]["State"] = json!("CACHED");
            let mut requests = Vec::new();
            let result = stage(
                "fleet.csv",
                Path::new("."),
                &map,
                prepared,
                |_| {},
                |_, p, _| {
                    requests.push(p.kb.clone());
                    if fail && p.kb == "KB5134638" {
                        Ok(("HASH_ERROR", String::new(), String::new(), None, None))
                    } else {
                        Ok((
                            "VERIFIED",
                            format!("{}.msu", p.sha256),
                            p.sha256.clone(),
                            None,
                            None,
                        ))
                    }
                },
            );
            let rows = &result["Items"];
            assert_eq!(rows[1]["State"], "CACHED");
            assert_eq!(
                rows[2]["State"],
                if blocked { "BLOCKED" } else { "VERIFIED" }
            );
            assert_eq!(rows[3]["State"], "VERIFIED");
            assert_eq!(result["State"], if fail { "INCOMPLETE" } else { "READY" });
            if blocked {
                assert_eq!(requests, ["KB5134638", "KB5137295"]);
            } else {
                assert_eq!(requests, ["KB5134638", "KB5143581", "KB5137295"]);
            }
        }
    }

    #[test]
    fn no_network_for_unmapped_unsupported_or_blocked_dependency() {
        let data = json!({"Build":20348,"ProductType":3,"UBR":0,"Decision":{"Plan":{"MissingKBs":"KB5143584"}}});
        let map = Mapping::parse("KB,URL\nKB5143584,http://10.2.3.4/a.msu").unwrap();
        let result = stage(
            "map.csv",
            Path::new("."),
            &map,
            prepared(&data, "ABSENT"),
            |_| {},
            |_, _, _| panic!(),
        );
        assert_eq!(result["Items"][0]["State"], "NO_LOCATION");
        assert_eq!(result["Items"][1]["State"], "BLOCKED");
        let p = CATALOG.iter().find(|p| p.payload().is_none()).unwrap();
        let map =
            Mapping::parse(&format!("KB,URL\n{},https://oss.example.org/a.cab", p.kb)).unwrap();
        assert!(matches!(map.select(&[p]), Err("UNSUPPORTED")));
    }

    const CSV: &str = "KB,URL1,URL2,Build,Product\nKB5137299,http://first.example/private.cab?token=FIRST,https://second.example/private.cab?token=SECOND,26300,Client";

    #[test]
    fn both_urls_follow_the_same_policy_and_neither_can_change_format() {
        let good = "KB5137299,https://first.example/a.cab";
        for suffix in ["", ","] {
            let map = Mapping::parse(&format!("KB,URL,URL2\n{good}{suffix}")).unwrap();
            assert!(map.0.values().next().unwrap().backup.is_none());
        }
        assert!(Mapping::parse(&format!("KB,URL1\n{good}")).is_ok());
        for bad in [
            "https://FIRST.example/a.cab",
            "https://FIRST.example:443/a.cab",
            "http://127.0.0.1/b.cab",
            "http://169.254.169.254/b.cab",
            "https://second.example/b.msu",
            "https://second.example/b.cab?secret=%0a",
            "https://attacker:secret@second.example/b.cab",
            "https://second.example/b.cab,extra",
        ] {
            let Err(e) = Mapping::parse(&format!("KB,URL1,URL2\n{good},{bad}")) else {
                panic!("unexpectedly accepted URL2")
            };
            assert!(!e.to_string().contains("secret"));
        }
        for header in ["KB,URL2", "KB,URL2,URL1", "KB,URL,URL1", "KB,URL,URL2,URL3"] {
            assert!(Mapping::parse(&format!("{header}\n{good}")).is_err());
        }
        let map = Mapping::parse(&format!(
            "KB,URL,URL2\n{good},https://first.example/a.cab?token=other"
        ))
        .unwrap();
        assert!(map.0.values().next().unwrap().backup.is_some());
    }

    #[test]
    #[cfg(feature = "desktop")]
    fn generic_ssu_msu_with_empty_backup_is_selectable_on_both_14393_targets() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ssu.csv");
        let path = file.to_str().unwrap();
        std::fs::write(&file, "KB,URL,URL2\r\nkb5134638,https://oss.example.com/patches/windows10.0-kb5134638-x64_1c509c9ac726c349e6699e40467cd1f30cb6568d.msu,\r\n").unwrap();
        let (summary, hash) = oss_config_summary(path).unwrap();
        assert!(summary.contains("Client 14393 · KB5134638 MSU"));
        assert!(summary.contains("Server 14393 · KB5134638 MSU"));
        assert!(!summary.contains("did not match"));
        let groups = super::super::catalog_groups();
        let labels = oss_labels(path, hash, &groups).unwrap();
        for (group, rows) in groups.iter().zip(labels) {
            let enabled: Vec<_> = rows.iter().enumerate().filter(|(_, (_, on))| *on).collect();
            if group.build == 14393 {
                assert_eq!(enabled.len(), 1);
                let selected = group.select(&[enabled[0].0]).unwrap();
                assert_eq!(selected.packages.len(), 1);
                assert_eq!(selected.packages[0].kb, "KB5134638");
            } else {
                assert!(enabled.is_empty());
            }
        }
    }

    #[test]
    #[cfg(feature = "desktop")]
    fn valid_global_csv_can_be_applied_even_if_no_target_has_a_matching_download() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mixed.csv");
        let path = file.to_str().unwrap();
        let mut rows = String::from(
            "KB,URL,Build,Product\nKB5143580,https://hidden.example/path.cab?sig=SECRET,26100,Server\nKB5134638,https://hidden.example/path.msu,26300,Client\n",
        );
        for i in 1..=7 {
            rows.push_str(&format!("KB990000{i},https://hidden.example/path.msu,,\n"));
        }
        std::fs::write(&file, &rows).unwrap();
        let (empty, hash) = oss_config_summary(path).unwrap();
        assert!(empty.contains("CSV 可应用") && empty.contains("9 mappings outside"));
        assert!(empty.contains("KB5143580 Server 26100") && empty.contains("No verified CAB"));
        assert!(empty.contains("KB5134638 Client 26300") && empty.contains("Unknown KB or target"));
        assert!(empty.contains("KB9900001") && !empty.contains("KB9900007"));
        assert!(!empty.contains("hidden") && !empty.contains("SECRET"));
        let groups = super::super::catalog_groups();
        let labels = oss_labels(path, hash, &groups).unwrap();
        assert!(!labels.iter().flatten().any(|(_, enabled)| *enabled));

        rows.push_str("KB5137299,https://allowed.example/good.msu,,\n");
        std::fs::write(&file, &rows).unwrap();
        let (summary, _) = oss_config_summary(path).unwrap();
        assert!(summary.find("KB5137299 MSU").unwrap() < summary.find("备注").unwrap());
        assert!(!summary.contains("hidden") && !summary.contains("SECRET"));
        std::fs::write(&file, "KB,URL\nKB9900001,not-a-url\n").unwrap();
        assert!(oss_config_summary(path).is_err());
    }

    #[test]
    #[cfg(feature = "desktop")]
    fn preview_exposes_origins_only_and_pins_the_backup_too() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("chosen.csv");
        let path = file.to_str().unwrap();
        std::fs::write(&file, CSV).unwrap();
        let (summary, hash) = oss_config_summary(path).unwrap();
        let groups = super::super::catalog_groups();
        let group = groups.iter().find(|g| g.build == 26300).unwrap();
        for preview in [summary, query_summary(group, path, hash)] {
            assert!(preview.contains("URL1 http://first.example"));
            assert!(preview.contains("URL2 https://second.example"));
            assert!(!preview.contains("private") && !preview.contains("token"));
        }
        let compact = oss_labels(path, hash, std::slice::from_ref(group)).unwrap();
        assert!(
            compact[0]
                .iter()
                .any(|(s, enabled)| *enabled && s.contains("URL1+2"))
        );
        std::fs::write(&file, CSV.replace("SECOND", "changed")).unwrap();
        assert!(oss_labels(path, hash, &groups).is_err());
    }

    fn staged(
        mut fetch: impl FnMut(&Object, &Package, &str) -> Result<FetchResult, &'static str>,
    ) -> Value {
        let data =
            json!({"Build":26300,"ProductType":1,"Decision":{"Plan":{"MissingKBs":"KB5137299"}}});
        let map = Mapping::parse(CSV).unwrap();
        let result = stage(
            "map.csv",
            Path::new("."),
            &map,
            prepared(&data, "ABSENT"),
            |m| assert!(!m.contains("private") && !m.contains("token")),
            |object, p, sha1| {
                assert_eq!(
                    p.sha256,
                    find(&data, "KB5137299").unwrap().payload().unwrap().sha256
                );
                assert_eq!(p.size, 106487352);
                assert_eq!(sha1, "3713B1ADD8E422F548A8AD47E75862B49760C06A");
                fetch(object, p, sha1)
            },
        );
        let text = result.to_string();
        for private in ["private.cab", "token=", "FIRST", "SECOND"] {
            assert!(!text.contains(private));
        }
        result
    }

    fn failure(state: &'static str, stage: &str, code: &str, native: u32) -> FetchResult {
        (
            state,
            String::new(),
            String::new(),
            Some("private.cab?token=FIRST".to_owned()),
            Some(json!({"Stage":stage,"Code":code,"NativeCode":native})),
        )
    }

    #[test]
    fn try_the_configured_backup_once_for_transport_failures_without_exposing_urls() {
        for problem in [
            Err("OSS_DNS"),
            Ok(failure("FAILED", "Request", "WinHttpSendRequest", 12002)),
            Ok(failure("ACCESS_DENIED", "Response", "HTTP_ERROR", 403)),
            Ok(failure("MISSING", "Response", "HTTP_ERROR", 404)),
            Ok(failure("FAILED", "Response", "HTTP_ERROR", 503)),
            Ok(failure("FAILED", "Response", "HTTP_ERROR", 416)),
            Ok(failure("FAILED", "Response", "ContentRange", 0)),
            Ok(failure("FAILED", "Receive", "WinHttpReadData", 12030)),
            Ok(failure("FAILED", "Receive", "WinHttpReadData", 10054)),
            Ok(failure("FAILED", "Request", "PinnedConnect", 10061)),
            Ok(failure("FAILED", "Receive", "PinnedRead", 12030)),
            Ok(failure("FAILED", "Receive", "EarlyEof", 0)),
        ] {
            let mut calls = 0;
            let result = staged(|object, p, _| {
                calls += 1;
                if calls == 1 {
                    assert!(object.url.ends_with("token=FIRST"));
                    problem.clone()
                } else {
                    assert!(object.url.ends_with("token=SECOND"));
                    Ok((
                        "VERIFIED",
                        format!("{}.cab", p.sha256),
                        p.sha256.clone(),
                        None,
                        None,
                    ))
                }
            });
            assert_eq!(calls, 2);
            assert_eq!(result["State"], "READY");
            let row = &result["Items"][0];
            assert_eq!(row["OSSUrlIndex"], 2);
            assert_eq!(row["ContentProtocol"], "https");
            assert_eq!(row["OSSAttempts"][1]["State"], "VERIFIED");
            assert_eq!(row["OSSAttempts"][0]["Slot"], 1);
            let code = row["OSSAttempts"][0]["Code"].as_str().unwrap();
            assert!(row["MetadataEn"].as_str().unwrap().contains(code));
            assert!(row.get("ServerMessage").is_none());
            assert!(row.get("TransferDiagnostic").is_none());
            assert!(row.get("Diagnostic").is_none());
        }
    }

    #[test]
    fn local_policy_trust_cancellation_and_cache_outcomes_are_final() {
        for problem in [
            Err("OSS_ADDRESS"),
            Ok(("CACHED", "a.cab".to_owned(), "123".to_owned(), None, None)),
            Ok(failure("CANCELLED", "Receive", "CANCELLED", 0)),
            Ok(failure("FAILED", "Request", "URL_POLICY", 0)),
            Ok(failure("FAILED", "Request", "WinHttpSendRequest", 12175)),
            Ok(failure("FAILED", "Request", "TLS_INVALID_CA", 12175)),
            Ok(failure("FAILED", "Request", "PinnedTls", 12175)),
            Ok(failure("FAILED", "Request", "PinnedTls", 10060)),
            Ok(failure("HASH_ERROR", "Verify", "HASH_MISMATCH", 0)),
            Ok(failure("HASH_ERROR", "Receive", "SizeMismatch", 0)),
            Ok(failure("SIGNATURE_ERROR", "Verify", "MICROSOFT_ROOT", 0)),
            Ok(failure("FAILED", "Write", "WriteBody", 112)),
            Ok(failure("FAILED", "Cache", "OPEN_CACHE", 5)),
            Ok(failure("FAILED", "Unknown", "Unknown", 0)),
        ] {
            let result = staged(|object, _, _| {
                assert!(object.url.ends_with("token=FIRST"));
                problem.clone()
            });
            let row = &result["Items"][0];
            assert_eq!(row["OSSUrlIndex"], 1);
            assert_eq!(row["OSSAttempts"].as_array().unwrap().len(), 1);
        }
    }

    #[test]
    fn final_error_is_from_url2_and_the_url1_reason_survives() {
        let result = staged(|object, _, _| {
            if object.url.ends_with("token=FIRST") {
                Err("OSS_DNS")
            } else {
                Ok(failure("ACCESS_DENIED", "Response", "HTTP_ERROR", 403))
            }
        });
        let row = &result["Items"][0];
        assert_eq!(result["State"], "INCOMPLETE");
        assert_eq!(row["OSSAttempts"][0]["Code"], "OSS_DNS");
        assert_eq!(row["OSSAttempts"][1]["NativeCode"], 403);
        assert_eq!(row["TransferDiagnostic"]["NativeCode"], 403);
        assert_eq!(row["ServerMessage"], "HTTP 403");
        assert_eq!(row["State"], "ACCESS_DENIED");
        assert!(row.get("Diagnostic").is_none());
    }

    #[cfg(windows)]
    #[test]
    fn winhttp_primary_403_reaches_backup_but_bad_bytes_never_publish() {
        let result = staged(|object, _, _| {
            let (target, status) = if object.url.ends_with("token=FIRST") {
                ("/private.cab?token=FIRST", 403)
            } else {
                ("/private.cab?token=SECOND", 200)
            };
            assert!(object.url.ends_with(target));
            Ok(transfer::oss_fixture(target, status))
        });
        let row = &result["Items"][0];
        assert_eq!(row["OSSAttempts"][0]["NativeCode"], 403);
        assert_eq!(row["OSSAttempts"][1]["Stage"], "Verify");
        assert_eq!(row["State"], "HASH_ERROR");
        // The shared download plan initializes both output fields to empty strings.
        assert_eq!(row["File"], "");
        assert_eq!(row["SHA256"], "");
        assert!(row.get("InstallCommand").is_none());
        assert!(row.get("PrecheckCommand").is_none());
        assert_eq!(result["State"], "INCOMPLETE");
    }

    #[test]
    fn selected_file_stays_bound_to_the_previewed_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chosen list.csv");
        let input = path.to_str().unwrap();
        std::fs::write(&path, "KB,URL\nKB5137299,http://10.0.0.2/a.msu").unwrap();
        let (_, hash) = Mapping::read(input, None).unwrap();
        assert!(Mapping::read(input, Some(hash)).is_ok());
        std::fs::write(&path, "KB,URL\nKB5137299,http://10.0.0.3/a.msu").unwrap();
        assert!(Mapping::read(input, Some(hash)).is_err());
    }
}
