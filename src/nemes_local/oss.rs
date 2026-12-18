//! Explicitly selected local CSV. A row supplies a file URL only. Package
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
const BAD_HOST: &str = "请填写 OSS 的 HTTP 或 HTTPS 来源，仅含域名或 IPv4 和端口 / Enter the OSS HTTP or HTTPS origin with a DNS name or IPv4 and optional port.";
const BAD_FILE: &str =
    "请选择可读的本机 CSV，最大 256 KiB / Select a readable local CSV file up to 256 KiB.";
const BAD_CSV: &str = "请使用 UTF-8，表头为 KB,URL 或 KB,URL,Build,Product / Use UTF-8 with header KB,URL or KB,URL,Build,Product.";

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
    let lower = file.to_ascii_lowercase();
    path.len() <= 1600
        && file.len() > 4
        && (lower.ends_with(".cab") || lower.ends_with(".msu"))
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
    cab: bool,
}
impl Object {
    fn parse(value: &str) -> Option<Self> {
        let (_, suffix) = value.split_once("://")?.1.split_once('/')?;
        let (authority, target) = value.split_at(value.len() - suffix.len() - 1);
        let origin = authority.to_ascii_lowercase();
        let url = format!("{origin}{target}");
        parse_oss_url(&url)?;
        let cab = target
            .split('?')
            .next()?
            .to_ascii_lowercase()
            .ends_with(".cab");
        Some(Self { url, origin, cab })
    }
}

fn resolve(host: &str, port: u16) -> Result<String> {
    if valid_oss_address(host, "") {
        return Ok(String::new());
    }
    ensure!(domain(host), BAD_HOST);
    let mut chosen = None;
    for address in (host, port).to_socket_addrs()? {
        if let std::net::IpAddr::V4(ip) = address.ip() {
            ensure!(unicast(ip), BAD_HOST);
            chosen.get_or_insert(ip);
        }
    }
    Ok(chosen.context(BAD_HOST)?.to_string())
}

type Key = (String, Option<(u64, &'static str)>);
struct Mapping(HashMap<Key, Object>);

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
        let scoped = header == "kb,url,build,product";
        ensure!(scoped || header == "kb,url", BAD_CSV);
        let mut map = HashMap::new();
        for (i, line) in lines {
            let n = i + 1;
            ensure!(
                map.len() < MAX_ROWS,
                "OSS 清单最多 1024 行数据 / Maximum 1024 OSS entries."
            );
            let mut parts = line.split(',').map(str::trim);
            let kb = parts.next().unwrap_or_default().to_ascii_uppercase();
            ensure!(
                kb.len() == 9
                    && kb.starts_with("KB")
                    && kb[2..].bytes().all(|c| c.is_ascii_digit()),
                "第 {n} 行的 KB 无效 / Invalid KB on line {n}."
            );
            let object=Object::parse(parts.next().unwrap_or_default()).with_context(||format!("第 {n} 行需要完整的 HTTP 或 HTTPS 补丁 URL / Line {n} needs a full HTTP or HTTPS CAB or MSU URL."))?;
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
                map.insert((kb, scope), object).is_none(),
                "第 {n} 行重复指定 KB 和目标系统 / Duplicate KB and target on line {n}."
            );
        }
        ensure!(
            !map.is_empty(),
            "请在 CSV 中填写 KB 和 URL / Add KB and URL rows to the CSV."
        );
        Ok(Self(map))
    }

    fn object(&self, p: &Package) -> Option<&Object> {
        let product = if p.product == "Server" {
            "Server"
        } else {
            "Client"
        };
        self.0
            .get(&(p.kb.clone(), Some((p.build, product))))
            .or_else(|| self.0.get(&(p.kb.clone(), None)))
    }

    // Candidate priority and supersedence come only from the embedded catalog.
    fn select(&self, packages: &[&Package]) -> Result<(&Object, Package), &'static str> {
        let mut status = if packages.is_empty() {
            "UNSUPPORTED"
        } else {
            "NO_LOCATION"
        };
        for &base in packages {
            let Some(object) = self.object(base) else {
                continue;
            };
            if !object.cab {
                return Ok((object, base.clone()));
            }
            if let Some(cab) = base.payload() {
                return Ok((object, cab));
            }
            status = "UNSUPPORTED";
        }
        Err(status)
    }
}

#[cfg(feature = "desktop")]
pub(crate) fn oss_config_summary(path: &str) -> Result<(String, [u8; 32])> {
    let (map, hash) = Mapping::read(path, None)?;
    let n = map.0.len();
    let mut matches = Vec::new();
    for base in super::CATALOG.iter() {
        if let Ok((object, p)) = map.select(&[base]) {
            let kind = if p.is_cab() { "CAB" } else { "MSU" };
            matches.push(format!(
                "{} {} · {} {kind} · {}",
                p.product, p.build, p.kb, object.origin
            ));
        }
    }
    let m = matches.len();
    ensure!(
        m > 0,
        "清单中未找到可验证的补丁 / No verifiable package matches the mapping."
    );
    Ok((
        format!(
            "{n} 条映射，匹配 {m} 个系统补丁组合 / {n} mappings, {m} supported targets.\r\n{}",
            matches.join("\r\n")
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
                            if p.is_cab() { "CAB" } else { "MSU" },
                            p.size.div_ceil(1024 * 1024),
                            object.origin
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
    match oss_labels(input, hash, std::slice::from_ref(group)) {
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
        let Ok(ip) = pins
            .entry(object.origin.clone())
            .or_insert_with(|| resolve(host, port))
        else {
            return Err("OSS_DNS");
        };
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

fn stage(
    name: &str,
    dir: &Path,
    map: &Mapping,
    prepared: PreparedOrder,
    mut announce: impl FnMut(String),
    mut fetch: impl FnMut(&Object, &Package, &str) -> Result<FetchResult, &'static str>,
) -> Value {
    let PreparedOrder {
        automatic,
        mut items,
        choices,
    } = prepared;
    let mut files = false;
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
            && packages.last().is_some_and(|p| {
                !p.prerequisites.iter().all(|dep| {
                    prior
                        .iter()
                        .any(|item| item["ForKB"] == *dep && success(item))
                })
            })
        {
            row["State"] = json!("BLOCKED");
            continue;
        }
        let (object, p) = match map.select(packages) {
            Ok(pair) => pair,
            Err(code) => {
                row["State"] = json!(code);
                continue;
            }
        };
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
        let kind = if p.is_cab() { "CAB" } else { "MSU" };
        let mib = p.size.div_ceil(1024 * 1024);
        let origin = &object.origin;
        announce(format!(
            "OSS · 正在下载并核验 / Downloading and verifying {kb} {kind} · {mib} MiB"
        ));
        row["KB"] = json!(kb);
        row["Build"] = json!(p.build);
        row["Product"] = json!(p.product);
        row["UpdateID"] = json!(p.update_id);
        row["PackageType"] = json!(kind);
        row["PackageSize"] = json!(p.size);
        row["ContentSHA1"] = json!(sha1);
        row["ContentProtocol"] = json!(if origin.starts_with("https://") {
            "https"
        } else {
            "http"
        });
        row["LocationSource"] = json!("OSS");
        row["Metadata"] = json!(format!("OSS · {kind} {mib} MiB · {origin}"));
        row["MetadataEn"] = row["Metadata"].clone();
        let (state, file, hash, raw, detail) = match fetch(object, &p, &sha1) {
            Ok(result) => result,
            Err(code) => {
                row["Diagnostic"] = error(
                    "",
                    code,
                    "请核对 OSS 域名和 IPv4 解析 / Check the OSS host and IPv4 resolution.",
                )["Diagnostic"]
                    .take();
                row["State"] = json!("FAILED");
                continue;
            }
        };
        row["State"] = json!(state);
        if let Some(msg) = raw {
            row["ServerMessage"] = json!(msg)
        }
        if let Some(d) = detail {
            row["TransferDiagnostic"] = d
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
    fn example_maps_every_supported_product_and_build_to_the_original_msu() {
        let map = Mapping::parse(include_str!(
            "../../release/nemes-local/oss-packages.example.csv"
        ))
        .unwrap();
        assert_eq!(map.0.len(), CATALOG.len());
        for p in CATALOG.iter() {
            let (file, chosen) = map.select(&[p]).unwrap();
            assert_eq!(file.origin, "https://patches.example.com");
            assert_eq!(chosen.sha256, p.sha256);
            assert_eq!(chosen.build, p.build);
            assert_eq!(chosen.product, p.product);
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
            "https://10.1.1.1/notanmsu.exe?name=ok.msu",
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

    fn prepared(data: &Value, current: &'static str) -> PreparedOrder {
        let mut plan = Plan {
            data,
            inventory: CATALOG.iter().map(|p| (p.kb.clone(), "ABSENT")).collect(),
            ssu: None,
            items: vec![],
            needs: vec![],
        };
        plan.inventory.insert("KB5137299".to_owned(), current);
        prepare_order(Order::Missing(plan), |_| {})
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
