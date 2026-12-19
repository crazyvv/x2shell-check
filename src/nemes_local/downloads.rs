//! Target-scoped WSUS and OSS file queries. Nothing is registered with Windows Update.
//! WSUS returns explicit locations. An OSS mapping only chooses an object path for an embedded package.
#[path = "package_cache.rs"]
mod cache;
#[cfg(feature = "desktop")]
pub(crate) use cache::{CachedPatch, link_cached};
#[path = "offers.rs"]
mod offers;
#[path = "offline.rs"]
mod offline;
#[path = "oss.rs"]
mod oss;
use super::wsus::{TransportError, TransportSecurity};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use offers::{MsuLookup, Offers};
pub(crate) use offline::verify_offline;
#[cfg(feature = "desktop")]
pub(crate) use oss::{oss_config_summary, oss_labels, test_oss_download};
pub(super) use oss::{parse_oss_url, valid_oss_address};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, ToSocketAddrs},
    path::Path,
    sync::LazyLock,
};

#[derive(Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WsusPayload {
    #[serde(rename = "ParentID")]
    parent_id: String,
    parent_revision: u32,
    #[serde(rename = "UpdateID")]
    update_id: String,
    revision_number: u32,
    name: String,
    digest: String,
    #[serde(rename = "SHA256")]
    sha256: String,
    size: u64,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Package {
    #[serde(rename = "KB")]
    kb: String,
    #[serde(rename = "UpdateID")]
    update_id: String,
    name: String,
    wsus_payload: Option<WsusPayload>,
    build: u64,
    product: String,
    digest: String,
    #[serde(rename = "SHA256")]
    sha256: String,
    size: u64,
    #[serde(rename = "MinimumUBR")]
    minimum_ubr: Option<u64>,
    #[serde(rename = "MinimumSSU")]
    minimum_ssu: Option<u64>,
    supersedes: Option<String>,
    prerequisites: Vec<String>,
    #[serde(default)]
    recommended: Vec<String>,
}

// The catalog is part of the tested executable. No remote configuration is loaded.
static CATALOG: LazyLock<Vec<Package>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("wsus-catalog.json")).expect("embedded package catalog")
});

pub(super) fn package_kind(name: &str) -> Option<&'static str> {
    let (_, ext) = name.rsplit_once('.')?;
    ["CAB", "MSU", "EXE"]
        .into_iter()
        .find(|kind| kind.eq_ignore_ascii_case(ext))
}

impl Package {
    fn kind(&self) -> &'static str {
        package_kind(&self.name).expect("supported package in trusted catalog")
    }

    #[cfg(any(feature = "desktop", test))]
    fn recommended_ssu(&self) -> bool {
        self.minimum_ssu.is_some()
            && CATALOG.iter().any(|p| {
                p.build == self.build
                    && p.product == self.product
                    && p.recommended.contains(&self.kb)
            })
    }
}

// Manual selection is an exact list of trusted catalog entries, separate from
// the local machine's applicability verdict, CBS registrations and prerequisites.
#[cfg(any(feature = "desktop", test))]
pub(crate) struct CatalogGroup {
    pub label: String,
    build: u64,
    product: &'static str,
    packages: Vec<&'static Package>,
}

#[cfg(any(feature = "desktop", test))]
pub(crate) struct Selection {
    target: String,
    packages: Vec<&'static Package>,
}

#[cfg(any(feature = "desktop", test))]
pub(crate) fn catalog_groups() -> Vec<CatalogGroup> {
    let mut groups: Vec<CatalogGroup> = Vec::new();
    for package in CATALOG.iter() {
        if let Some(group) = groups
            .iter_mut()
            .find(|g| g.build == package.build && g.product == package.product)
        {
            group.packages.push(package);
            continue;
        }
        let name = match (package.product.as_str(), package.build) {
            ("Server", 14393) => "Windows Server 2016",
            ("Server", 17763) => "Windows Server 2019",
            ("Server", 20348) => "Windows Server 2022",
            ("Server", 26100) => "Windows Server 2025",
            ("Client", 14393) => "Windows 10 1607",
            ("Client", 17763) => "Windows 10 1809",
            ("Client", 19044) => "Windows 10 21H2",
            ("Client", 19045) => "Windows 10 22H2",
            ("Client", 26100) => "Windows 11 24H2",
            ("Client", 26200) => "Windows 11 25H2",
            ("Client", 26300) => "Windows 11 26H2",
            ("Client", 28000) => "Windows 11 26H1",
            _ => continue,
        };
        groups.push(CatalogGroup {
            label: format!("{name}   ·   Build {}   ·   x64", package.build),
            build: package.build,
            product: &package.product,
            packages: vec![package],
        });
    }
    groups.sort_by_key(|g| (g.product != "Server", g.build));
    groups
}

#[cfg(any(feature = "desktop", test))]
impl CatalogGroup {
    pub fn matches(&self, data: &Value) -> bool {
        data["Build"] == self.build
            && matches!(
                (self.product, data["ProductType"].as_u64()),
                ("Server", Some(2 | 3)) | ("Client", Some(1))
            )
    }

    pub fn labels(&self) -> Vec<String> {
        self.packages
            .iter()
            .map(|p| {
                let role = match p.kb.as_str() {
                    "KB5138063" => ".NET 3.5",
                    "KB5134786" => ".NET 3.5 / 4.6.2–4.7.2",
                    "KB5137290" => ".NET 3.5 / 4.7.2",
                    "KB5137287" | "KB5137288" => ".NET 3.5 / 4.8",
                    "KB5137282" | "KB5137299" => ".NET 3.5 / 4.8.1",
                    "KB5137295" | "KB5137289" => ".NET 4.8",
                    "KB5137284" | "KB5137285" | "KB5137297" => ".NET 4.8.1",
                    _ if p.recommended_ssu() => "推荐 SSU / Recommended SSU",
                    _ if p.minimum_ssu.is_some() || p.minimum_ubr.is_some() => {
                        "前置包 / Prerequisite"
                    }
                    _ if p.build == 14393 => "Windows / IIS",
                    _ => "Windows / IIS + HTTP.sys",
                };
                let replaces = p
                    .supersedes
                    .as_ref()
                    .map_or_else(String::new, |kb| format!("   ·   替代 / Replaces {kb}"));
                let (kind, bytes) = p
                    .wsus_payload
                    .as_ref()
                    .filter(|cab| cab.name.to_ascii_lowercase().ends_with(".cab"))
                    .map_or((p.kind(), p.size), |cab| ("CAB", cab.size));
                format!(
                    "{}   ·   {role}   ·   {kind} {} MiB{replaces}",
                    p.kb,
                    bytes.div_ceil(1024 * 1024)
                )
            })
            .collect()
    }

    pub fn select(&self, indices: &[usize]) -> Result<Selection> {
        let invalid = "请选择有效的补丁 / Select valid packages";
        ensure!(
            !indices.is_empty() && indices.len() <= self.packages.len(),
            invalid
        );
        let packages: Vec<_> = self
            .packages
            .iter()
            .enumerate()
            .filter_map(|(i, p)| indices.contains(&i).then_some(*p))
            .collect();
        ensure!(packages.len() == indices.len(), invalid);
        Ok(Selection {
            target: self.label.clone(),
            packages,
        })
    }
}

fn private_ip(host: &str) -> bool {
    host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_private())
}

fn dns_name(host: &str) -> bool {
    let Some((_, last)) = host.rsplit_once('.') else {
        return false;
    };
    host.len() <= 253
        && last.bytes().any(|b| b.is_ascii_lowercase())
        && !last
            .strip_prefix("0x")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_hexdigit()))
        && host.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WsusOptions {
    pub oss: bool,
    pub oss_hash: [u8; 32],
    pub skip_certificate_check: bool,
    pub allow_http_content: bool,
    pub allow_registration: bool,
    pub supplement: super::registration::Supplement,
}

impl WsusOptions {
    // None denies registration. A permitted session can still have zero
    // manual entries and collect every required field from this host.
    fn registration(&self) -> Option<&super::registration::Supplement> {
        (!self.oss && self.allow_registration).then_some(&self.supplement)
    }

    fn origin(&self, input: &str) -> Result<String> {
        if self.oss {
            ensure!(
                !self.skip_certificate_check
                    && !self.allow_http_content
                    && !self.allow_registration,
                "OSS 不能使用 WSUS 选项 / WSUS options are invalid for OSS"
            );
            ensure!(!input.is_empty(), "请选择 CSV / Select a CSV file");
            return Ok(input.to_owned());
        }
        let origin = wsus_origin(input)?;
        ensure!(
            (!self.allow_http_content && !self.skip_certificate_check)
                || origin.starts_with("https://"),
            "WSUS 例外选项仅适用于 HTTPS / WSUS exceptions require HTTPS."
        );
        Ok(origin)
    }

    fn security(&self, origin: &str) -> TransportSecurity {
        let https = origin.starts_with("https://");
        TransportSecurity {
            https,
            skip_certificate_check: https && self.skip_certificate_check,
        }
    }
}

fn origin_parts(origin: &str) -> Option<(&str, u16)> {
    let (scheme, authority) = origin.split_once("://")?;
    let default = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => {
            if port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (host, port.parse::<u16>().ok()?)
        }
        None => (authority, default),
    };
    (private_ip(host) || dns_name(host)).then_some((host, port))
}

// Use the very same parser for allowlist checks and the WinHTTP connection.
// Never normalize an origin, resolve a hostname or decode URL escapes.
pub(super) fn parse_url(url: &str) -> Option<(&str, u16, &str)> {
    if url.len() > 2048 {
        return None;
    }
    let (_, suffix) = url.split_once("://")?.1.split_once('/')?;
    let path = &url[url.len() - suffix.len() - 1..];
    let (host, port) = origin_parts(&url[..url.len() - path.len()])?;
    let file = suffix.rsplit('/').next()?;
    if file.len() <= 4
        || package_kind(file).is_none()
        || suffix.split('/').any(|part| {
            matches!(part, "" | "." | "..")
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        })
    {
        return None;
    }
    Some((host, port, path))
}

pub(crate) fn wsus_origin(input: &str) -> Result<String> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(String::new());
    }
    let origin = input
        .strip_suffix('/')
        .unwrap_or(input)
        .to_ascii_lowercase();
    ensure!(
        origin_parts(&origin).is_some(),
        "请填写内网 WSUS HTTP 或 HTTPS 地址 / Enter an internal WSUS HTTP or HTTPS address."
    );
    if let Some(host) = origin.strip_prefix("http://") {
        // The WSUS input defaults to 8530. File URLs always use HTTP's
        // standard port 80 when the server omits a port.
        return Ok(if host.contains(':') {
            origin
        } else {
            format!("{origin}:8530")
        });
    }
    Ok(origin.strip_suffix(":443").unwrap_or(&origin).to_owned())
}

fn resolve(host: &str, port: u16) -> Result<String> {
    if private_ip(host) {
        return Ok(String::new());
    }
    // Pin the chosen private address for the entire transaction. Never follow
    // another host or a redirect, even when an update server requests it.
    let mut pin = None;
    for address in (host, port)
        .to_socket_addrs()
        .map_err(|e| TransportError("DNS_RESOLVE", e.raw_os_error().unwrap_or_default() as u32))?
    {
        if let std::net::IpAddr::V4(ip) = address.ip() {
            ensure!(ip.is_private(), TransportError("DNS_PRIVATE", 0));
            pin.get_or_insert(ip);
        }
    }
    Ok(pin.ok_or(TransportError("DNS_PRIVATE", 0))?.to_string())
}

fn content_url_for(
    origin: &str,
    raw: &str,
    allow_http_content: bool,
    kind: &str,
) -> Result<String, &'static str> {
    const REJECTED: &str = "SOURCE_REJECTED";
    let (host, port) = origin_parts(origin).ok_or(REJECTED)?;
    let (prefix, suffix) = raw.split_once("://").ok_or(REJECTED)?;
    let (authority, path) = suffix.split_once('/').ok_or(REJECTED)?;
    let canonical = format!("{prefix}://{}/{path}", authority.to_ascii_lowercase());
    let (source, source_port, path) = parse_url(&canonical).ok_or(REJECTED)?;
    if host != source || package_kind(path) != Some(kind) {
        return Err(REJECTED);
    }
    let tls = origin.starts_with("https://");
    let source_tls = raw.starts_with("https://");
    if tls == source_tls && port == source_port {
        return Ok(format!("{origin}{path}"));
    }
    if tls && !source_tls && source_port == 8530 {
        return if allow_http_content {
            Ok(format!("http://{host}:8530{path}"))
        } else {
            Err("HTTP_CONTENT_DISABLED")
        };
    }
    Err(REJECTED)
}

fn find(data: &Value, kb: &str) -> Option<&'static Package> {
    let product = match data["ProductType"].as_u64()? {
        1 => "Client",
        2 | 3 => "Server",
        _ => return None,
    };
    CATALOG
        .iter()
        .find(|p| p.kb == kb && data["Build"] == p.build && p.product == product)
}

fn candidates(data: &Value, kb: &str) -> Vec<&'static Package> {
    let Some(base) = find(data, kb) else {
        return Vec::new();
    };
    CATALOG
        .iter()
        .filter(|p| {
            p.build == base.build
                && p.product == base.product
                && p.supersedes.as_deref() == Some(kb)
        })
        .chain([base])
        .collect()
}

fn list(value: &Value) -> Vec<&str> {
    value
        .as_str()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

// A prerequisite is not itself a CVE target. Only allow rows linked to a
// missing target on this product/build. Recheck dynamic requirements in the
// download worker, where the current installed servicing stack is available.
#[cfg(any(feature = "desktop", test))]
fn missing_row<'a>(data: &Value, row: &'a Value) -> Option<&'a str> {
    fn supports(data: &Value, target: &str, kb: &str, recommended: bool, depth: usize) -> bool {
        if depth >= 8 {
            return false;
        }
        find(data, target).is_some_and(|p| {
            // A recommendation may become mandatory on an older stack.
            p.recommended.iter().any(|dep| dep == kb)
                || p.prerequisites.iter().any(|dep| {
                    (!recommended && dep == kb) || supports(data, dep, kb, recommended, depth + 1)
                })
        })
    }
    let kb = row["KB"].as_str()?;
    let plan = &data["Decision"]["Plan"];
    let missing = list(&plan["MissingKBs"]);
    let targets = list(&plan["KBs"]);
    let uncertain = list(&plan["UnverifiedKBs"]);
    let covered = list(&plan["CoveredKBs"]);
    let confirmed = |id: &str| !uncertain.contains(&id) && !covered.contains(&id);
    if row["State"] != "MISSING" || !confirmed(kb) {
        return None;
    }
    let recommended = row["Recommended"] == true;
    let eligible = if row["Prerequisite"] == true {
        !targets.contains(&kb)
            && !missing.contains(&kb)
            && missing.iter().any(|target| {
                targets.contains(target)
                    && confirmed(target)
                    && supports(data, target, kb, recommended, 0)
            })
    } else {
        !recommended
            && missing.contains(&kb)
            && (plan.get("KBs").is_none() || targets.contains(&kb))
    };
    eligible.then_some(kb)
}

// Use the displayed row's identity. Only older snapshots without Remediation
// are indexed by Decision.Plan.KBs, which never includes prerequisites.
#[cfg(feature = "desktop")]
pub(crate) fn remediation_input(mut input: Value, index: usize) -> Result<Value> {
    use anyhow::Context;
    const ERR: &str = "该补丁不是已确认的缺项，请重新扫描。 / This update is not a confirmed missing package. Rescan this device.";
    ensure!(input["Elevated"] == true, ERR);
    let legacy;
    let row = if let Some(rows) = input.get("Remediation") {
        rows.get(index).context(ERR)?
    } else {
        let ids = list(&input["Decision"]["Plan"]["KBs"]);
        let kb = ids.get(index).context(ERR)?;
        legacy = json!({"KB":kb, "State":"MISSING"});
        &legacy
    };
    let requested = json!(missing_row(&input, row).context(ERR)?);
    if row["Prerequisite"] == true {
        // Retain the original targets so a newly installed target or bridge
        // can make the selected prerequisite unnecessary before any GET.
        let recommended = row["Recommended"] == true;
        input["RequestedPrerequisite"] = json!(true);
        input["RequestedRecommended"] = json!(recommended);
    } else {
        input["Decision"]["Plan"]["MissingKBs"] = requested.clone();
        input["Decision"]["Plan"]["MissingCount"] = json!(1);
    }
    input["RequestedKB"] = requested;
    // A previous batch may already be staged. This explicit request still
    // refreshes the installed inventory and checks cached files before I/O.
    input["MissingPlanAvailable"] = json!(true);
    Ok(input)
}

type Inventory = HashMap<String, &'static str>;

fn required_kbs<'a>(
    package: &'a Package,
    required_ssu: Option<&'a str>,
) -> impl Iterator<Item = &'a str> {
    package
        .prerequisites
        .iter()
        .map(String::as_str)
        .chain(required_ssu)
}

struct Plan<'a> {
    data: &'a Value,
    inventory: Inventory,
    ssu: Option<u64>,
    items: Vec<Value>,
    needs: Vec<String>,
}

impl Plan<'_> {
    fn stack(&self) -> Option<u64> {
        self.ssu.filter(|n| (1..=u16::MAX as u64).contains(n))
    }

    // A bridge LCU and the target it enables can have different minimum
    // stacks. KB5062560 itself requires KB5062799 or a newer SSU.
    fn requires_14393_ssu(&self, package: &Package) -> bool {
        if package.build != 14393 {
            return false;
        }
        let floor = match package.kb.as_str() {
            "KB5062560" => Some(8232),
            "KB5143581" | "KB5134786" => self.data["ProductType"]
                .as_u64()
                .and_then(super::decision::ssu_floor_14393),
            _ => return false,
        };
        floor
            .zip(self.stack())
            .is_none_or(|(minimum, actual)| actual < minimum)
    }

    fn prerequisite_state(&self, p: &Package, registration: &'static str) -> &'static str {
        let ubr = self.data["UBR"].as_u64().filter(|n| *n <= u32::MAX as u64);
        let (minimum, actual) = if let Some(n) = p.minimum_ubr {
            (n, ubr)
        } else if let Some(n) = p.minimum_ssu {
            (n, self.stack())
        } else {
            return registration;
        };
        let Some(current) = actual else {
            return "REVIEW";
        };
        if current < minimum {
            return if registration == "ABSENT" {
                "ABSENT"
            } else {
                "REVIEW"
            };
        }
        // A recent OS alone cannot prove the servicing stack was installed.
        // Do not reinstall an old bridge on a newer OS with contradictory
        // evidence. Keep manual staging independent of local applicability.
        let floor = match (p.build, p.kb.as_str()) {
            (17763, "KB5062557") => Some(7557),
            (20348, "KB5062572") => Some(3920),
            _ => None,
        };
        if floor.is_some_and(|minimum| self.stack().is_none_or(|actual| actual < minimum)) {
            return "REVIEW";
        }
        "INSTALLED"
    }

    // Resolve dependencies only within the trusted catalog for this OS.
    fn visit(&mut self, kb: &str, depth: usize, recommended: bool) {
        if let Some(row) = self.items.iter_mut().find(|i| i["ForKB"] == kb) {
            // A missing older rollup can turn a recommended SSU into a requirement.
            if !recommended {
                row["Recommended"] = json!(false);
            }
            return;
        }
        let package = find(self.data, kb);
        let mut state = self.inventory.get(kb).copied().unwrap_or("REVIEW");
        let mut evidence = kb;
        let mut required_ssu = false;
        let mut depends_on = Vec::new();
        if let Some(p) = package {
            if depth > 0 && matches!(state, "ABSENT" | "INSTALLED" | "SUPERSEDED") {
                state = self.prerequisite_state(p, state);
            }
            if state == "ABSENT" {
                for alt in candidates(self.data, kb) {
                    let registered = self.inventory.get(&alt.kb).copied().unwrap_or("REVIEW");
                    if registered != "ABSENT" {
                        state = registered;
                        evidence = &alt.kb;
                        break;
                    }
                }
            }
            if state != "INSTALLED" {
                required_ssu = self.requires_14393_ssu(p);
                depends_on.extend(required_kbs(p, required_ssu.then_some("KB5134638")));
            }
            if state == "ABSENT" {
                state = "BLOCKED";
                if depth < 8 {
                    // A shortcut skips recommendations unless that recommendation
                    // is itself the selected prerequisite.
                    if required_ssu {
                        self.visit("KB5134638", depth + 1, false);
                    } else {
                        for dependency in &p.recommended {
                            if self.data.get("RequestedKB").is_none()
                                || self.data["RequestedKB"] == *dependency
                            {
                                self.visit(dependency, depth + 1, true);
                            }
                        }
                    }
                    for dependency in &p.prerequisites {
                        self.visit(dependency, depth + 1, false);
                    }
                    if depends_on.iter().all(|&dep| {
                        self.items.iter().any(|i| {
                            i["ForKB"] == dep
                                && matches!(i["State"].as_str(), Some("PLANNED" | "INSTALLED"))
                        })
                    }) {
                        for item in candidates(self.data, kb) {
                            if !self.needs.contains(&item.digest) {
                                self.needs.push(item.digest.clone());
                            }
                        }
                        state = "PLANNED";
                    }
                }
            }
        } else if state == "ABSENT" {
            state = "UNSUPPORTED";
        }
        let mut row = json!({"ForKB":kb,"KB":evidence,"Prerequisite":depth>0,"Recommended":recommended,
            "DependsOn":depends_on,"State":state,"File":"","SHA256":""});
        if required_ssu {
            row["RequiredSSU"] = json!("KB5134638");
        }
        self.items.push(row);
    }
    fn prepare(&mut self, mut announce: impl FnMut(String)) {
        let missing = list(&self.data["Decision"]["Plan"]["MissingKBs"]);
        for target in &missing {
            self.visit(target, 0, false)
        }
        let selected = if self.data["RequestedPrerequisite"] == true {
            let kb = self.data["RequestedKB"].as_str().unwrap_or_default();
            let recommended = self.data["RequestedRecommended"] == true;
            let current = self
                .items
                .iter()
                .find(|item| item["ForKB"] == kb && item["Prerequisite"] == true)
                .map(|row| (row["State"] == "PLANNED", row["Recommended"] == true));
            // The target may have been serviced after the scan. Only a
            // prerequisite still present in the fresh graph can be staged.
            // Start at depth one so version evidence remains authoritative.
            self.items.clear();
            self.needs.clear();
            match current {
                Some((planned, optional)) if !planned || optional == recommended => {
                    self.visit(kb, 1, optional);
                }
                _ => self
                    .items
                    .push(json!({"ForKB":kb, "KB":kb, "State":"REVIEW",
                    "Prerequisite":true, "Recommended":recommended, "DependsOn":[],
                    "File":"", "SHA256":""})),
            }
            Some(kb)
        } else {
            None
        };
        let deps = self
            .items
            .iter()
            .filter(|i| i["Prerequisite"] == true && i["State"] != "INSTALLED")
            .filter_map(|i| {
                let kb = i["KB"].as_str()?;
                if selected == Some(kb) {
                    return None;
                }
                Some(if i["Recommended"] == true {
                    format!("{kb} (推荐 / Recommended)")
                } else {
                    kb.to_owned()
                })
            })
            .collect::<Vec<_>>()
            .join(", ");
        let title = selected.map_or_else(
            || format!("需补装 / Missing KBs  {}", missing.join(", ")),
            |kb| format!("所选前置包 / Selected prerequisite  {kb}"),
        );
        announce(format!(
            "{title}\n前置包 / Prerequisites  {}",
            if deps.is_empty() { "—" } else { &deps }
        ));
    }

    #[cfg(any(feature = "desktop", test))]
    fn preview(self, dir: Option<&Path>, mut announce: impl FnMut(String)) -> Value {
        let mut prepared = prepare_order(Order::Missing(self), &mut announce);
        let cached_dir = dir.filter(|d| prepared.restore(d, &mut announce));
        let items = prepared.items;
        let state = if items.iter().any(|item| item["State"] == "PLANNED") {
            "PLANNED"
        } else if !items.iter().all(success) {
            "INCOMPLETE"
        } else if cached_dir.is_some() {
            "READY"
        } else {
            "NOT_NEEDED"
        };
        result(
            state,
            "",
            &items,
            cached_dir.and_then(Path::to_str).unwrap_or_default(),
        )
    }
}

fn result(state: &str, server: &str, items: &[Value], directory: &str) -> Value {
    json!({"State":state,"Server":server,"Items":items,"Directory":directory})
}
fn dependencies_met(p: &Package, row: &Value, prior: &[Value]) -> bool {
    required_kbs(p, row["RequiredSSU"].as_str()).all(|kb| {
        let Some(index) = prior.iter().position(|i| i["ForKB"] == kb) else {
            return false;
        };
        // Installed packages satisfy the requirement by themselves. A cached
        // or newly verified file still needs its own mandatory chain. The
        // prefix shrinks on every step, enforcing the planner's ordering.
        let dependency = &prior[index];
        match dependency["State"].as_str() {
            Some("INSTALLED") => true,
            Some("CACHED" | "VERIFIED") => CATALOG
                .iter()
                .find(|child| {
                    child.kb == kb && child.build == p.build && child.product == p.product
                })
                .is_some_and(|child| dependencies_met(child, dependency, &prior[..index])),
            _ => false,
        }
    })
}

fn success(item: &Value) -> bool {
    matches!(
        item["State"].as_str(),
        Some("INSTALLED" | "CACHED" | "VERIFIED")
    )
}

enum Order<'a> {
    Missing(Plan<'a>),
    #[cfg(any(feature = "desktop", test))]
    Manual(&'a Selection),
}

// Keep the literal server excerpt separate from the local cause and guidance.
// Neither diagnostic field is used to decide whether to retry or trust a file.
pub(super) type FetchResult = (&'static str, String, String, Option<String>, Option<Value>);

// Keep the optional MSU lookup inside the original authorization session.
// A normal CAB download never queries an MSU or repeats registration.
type ProcessOffers<'a> = dyn FnMut(&Offers, &mut MsuLookup<'_>) + 'a;

fn retrieve(
    row: &mut Value,
    origin: &str,
    settings: WsusOptions,
    packages: &[&Package],
    (offers, lookup_msu): (&Offers, &mut MsuLookup<'_>),
    announce: &mut impl FnMut(String),
    fetch: &mut impl FnMut(&str, &Package) -> FetchResult,
) -> Result<(), &'static str> {
    let mut selected = offers.select(row, packages, origin, settings)?;
    loop {
        let (url, package) = selected;
        let kb = &package.kb;
        let kind = package.kind();
        announce(format!(
            "正在获取并校验 {kb} {kind} / Retrieving and verifying {kb} {kind}"
        ));
        let (state, file, hash, message, diagnostic) = fetch(&url, &package);
        // Only retry an explicit HTTP 404/410, with the MSU for this KB.
        // Never substitute another KB or bypass integrity or policy errors.
        if state == "MISSING" && package.is_cab() && !super::transfer::cancelled() {
            row["CabMissing"] = json!(true);
            if let Some(raw) = message {
                row["CabServerMessage"] = Value::String(raw);
            }
            if let Some(detail) = diagnostic {
                row["CabTransferDiagnostic"] = detail;
            }
            let base = packages
                .iter()
                .copied()
                .find(|p| p.kb == *kb)
                .ok_or("UNSUPPORTED")?;
            let msu = lookup_msu(&[base]).map_err(|err| {
                row["Diagnostic"] = super::wsus::endpoint_diagnostic(&err, origin);
                "WSUS_ERROR"
            })?;
            let alternative = msu.select_msu(row, &[base], origin, settings);
            row["CabOffered"] = json!(true);
            selected = match alternative {
                Err("NO_LOCATION") => {
                    // No MSU transfer took place. The missing CAB is still
                    // the final file failure, so retain its original cause.
                    if let Some(raw) = row.get("CabServerMessage") {
                        row["ServerMessage"] = raw.clone();
                    }
                    if let Some(detail) = row.get("CabTransferDiagnostic") {
                        row["TransferDiagnostic"] = detail.clone();
                    }
                    return Err("MISSING");
                }
                result => result?,
            };
            for (key, hint) in [
                ("Metadata", "CAB 文件不存在，改取独立 MSU"),
                (
                    "MetadataEn",
                    "CAB missing. Retrying with the standalone MSU.",
                ),
            ] {
                row[key] = json!(format!(
                    "{} · {hint}",
                    row[key].as_str().unwrap_or_default()
                ));
            }
            continue;
        }
        if !matches!(state, "CACHED" | "VERIFIED") {
            if let Some(raw) = message {
                row["ServerMessage"] = Value::String(raw);
            }
            if let Some(detail) = diagnostic {
                row["TransferDiagnostic"] = detail;
            }
            return Err(state);
        }
        row["Build"] = json!(package.build);
        row["Product"] = json!(package.product);
        row["State"] = json!(state);
        row["File"] = json!(file);
        row["SHA256"] = json!(hash);
        return Ok(());
    }
}

// Both the clipboard and reports need the same safe, single-quoted
// PowerShell literal. Never use a file name supplied by a server.
pub(crate) fn manual_package_path(row: &Value, dir: &Path) -> Option<String> {
    if !matches!(row["State"].as_str(), Some("VERIFIED" | "CACHED")) {
        return None;
    }
    let hash = row["SHA256"].as_str()?;
    let file = row["File"].as_str()?;
    let kind = row["PackageType"].as_str()?;
    if !matches!(kind, "MSU" | "CAB" | "EXE")
        || (kind == "EXE"
            && !CATALOG
                .iter()
                .any(|p| p.kind() == "EXE" && row["KB"] == p.kb && p.sha256 == hash))
        || hash.len() != 64
        || !hash.bytes().all(|c| c.is_ascii_hexdigit())
        || file != format!("{hash}.{}", kind.to_ascii_lowercase())
        || !dir.is_absolute()
    {
        return None;
    }
    let path = dir.join(file);
    let raw = path.to_str()?;
    // Reject line breaks, smart quote tokens and invisible direction changes.
    if raw.chars().any(|c| {
        c.is_control()
            || matches!(c,
        '"' | '\u{2018}'..='\u{201f}' | '\u{200b}'..='\u{200f}' |
        '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    }) {
        return None;
    }
    Some(raw.replace('\'', "''"))
}

// Keep each report command self-contained for use independently of the GUI.
fn add_commands(row: &mut Value, dir: &Path) {
    let Some(path) = manual_package_path(row, dir) else {
        return;
    };
    if row["PackageType"] == "CAB" {
        let exe = r#"& "$env:SystemRoot\System32\dism.exe""#;
        row["PrecheckCommand"] = json!(format!(
            "{exe} /English /Online /Get-PackageInfo '/PackagePath:{path}'"
        ));
        row["InstallCommand"] = json!(format!(
            "{exe} /Online /Add-Package '/PackagePath:{path}' /Quiet /NoRestart"
        ));
    } else {
        row["PrecheckCommand"] = json!(format!(
            "Get-FileHash -LiteralPath '{path}' -Algorithm SHA256"
        ));
        row["InstallCommand"] = json!(if row["PackageType"] == "EXE" {
            format!("& '{path}'")
        } else {
            format!(r#"& "$env:SystemRoot\System32\wusa.exe" '{path}' /quiet /norestart"#)
        });
    }
}

#[cfg(test)]
// Most tests supply a single set of file locations. They must not
// request a second lookup unless the test explicitly models a missing CAB.
fn stage(
    origin: &str,
    dir: &Path,
    order: Order<'_>,
    settings: WsusOptions,
    announce: impl FnMut(String),
    lookup: impl FnOnce(&[&Package]) -> Result<Offers>,
    fetch: impl FnMut(&str, &Package) -> FetchResult,
) -> Value {
    stage_session(
        origin,
        dir,
        order,
        settings,
        announce,
        |packages, process| {
            process(&lookup(packages)?, &mut |_| panic!("unexpected MSU lookup"));
            Ok(())
        },
        fetch,
    )
}

struct PreparedOrder {
    automatic: bool,
    items: Vec<Value>,
    choices: Vec<Vec<&'static Package>>,
}

fn prepare_order(order: Order<'_>, mut announce: impl FnMut(String)) -> PreparedOrder {
    let automatic = matches!(order, Order::Missing(_));
    let (items, choices) = match order {
        Order::Missing(mut plan) => {
            plan.prepare(&mut announce);
            let choices = plan
                .items
                .iter()
                .map(|item| {
                    let kb = item["ForKB"].as_str().unwrap_or_default();
                    candidates(plan.data, kb)
                })
                .collect::<Vec<_>>();
            (plan.items, choices)
        }
        #[cfg(any(feature = "desktop", test))]
        Order::Manual(selection) => {
            announce(format!(
                "手动选择 / Manual selection    {}",
                selection.target
            ));
            let items: Vec<Value> = selection.packages.iter().map(|p| {
                let recommended = p.recommended_ssu()
                    && !selection.packages.iter().any(|other| other.prerequisites.contains(&p.kb));
                json!({"ForKB":p.kb,"KB":p.kb,"Prerequisite":p.minimum_ubr.is_some() || p.minimum_ssu.is_some(),"Recommended":recommended,"State":"PLANNED","File":"","SHA256":""})
            }).collect();
            let choices = selection.packages.iter().map(|p| vec![*p]).collect();
            (items, choices)
        }
    };
    PreparedOrder {
        automatic,
        items,
        choices,
    }
}

fn stage_session(
    origin: &str,
    dir: &Path,
    order: Order<'_>,
    settings: WsusOptions,
    mut announce: impl FnMut(String),
    lookup: impl FnOnce(&[&Package], &mut ProcessOffers<'_>) -> Result<()>,
    mut fetch: impl FnMut(&str, &Package) -> FetchResult,
) -> Value {
    let mut prepared = prepare_order(order, &mut announce);
    let mut files = prepared.restore(dir, &mut announce);
    let PreparedOrder {
        automatic,
        mut items,
        choices,
    } = prepared;
    let mut needs = Vec::new();
    for (row, packages) in items.iter().zip(&choices) {
        if row["State"] == "PLANNED" {
            for &p in packages {
                if !needs
                    .iter()
                    .any(|known: &&Package| known.update_id == p.update_id)
                {
                    needs.push(p);
                }
            }
        }
    }
    let mut registered = false;
    let mut attempted = false;
    let locations = if needs.is_empty() {
        Ok(())
    } else {
        if origin.starts_with("http://") {
            announce("HTTP 明文连接，无法验证服务器身份 / HTTP is unencrypted. Server identity is not verified.".into());
        }
        if settings.skip_certificate_check {
            announce(
                "本次跳过 WSUS 证书校验 / WSUS certificate verification skipped for this request."
                    .into(),
            );
        }
        if settings.allow_http_content {
            announce("允许同主机 HTTP 8530 明文下载 / Cleartext package downloads allowed from this host on port 8530.".into());
        }
        announce("实时查询 WSUS 部署、修订和文件地址 / Querying WSUS deployments, revisions and file locations".into());
        lookup(&needs, &mut |urls, lookup_msu| {
            registered = urls.registered;
            let mut fallback = |p: &[&Package]| {
                let result = lookup_msu(p);
                match &result {
                    Ok(offers) => registered |= offers.registered,
                    Err(error) => {
                        let (tried, accepted) = super::wsus::registration_status(error);
                        attempted |= tried;
                        registered |= accepted;
                    }
                }
                result
            };
            for (n, packages) in choices.iter().enumerate() {
                if items[n]["State"] != "PLANNED" {
                    continue;
                }
                if super::transfer::cancelled() {
                    items[n]["State"] = json!("CANCELLED");
                    continue;
                }
                // Only the automatic plan has prerequisite ordering. A manual request
                // can retrieve a single file even for a different, already patched host.
                if automatic {
                    let Some(package) = packages.last() else {
                        items[n]["State"] = json!("UNSUPPORTED");
                        continue;
                    };
                    if !dependencies_met(package, &items[n], &items[..n]) {
                        items[n]["State"] = json!("BLOCKED");
                        continue;
                    }
                }
                match retrieve(
                    &mut items[n],
                    origin,
                    settings,
                    packages,
                    (urls, &mut fallback),
                    &mut announce,
                    &mut fetch,
                ) {
                    Ok(()) => files = true,
                    Err(reason) => items[n]["State"] = json!(reason),
                }
            }
        })
    };
    let stopped = super::transfer::cancelled();
    if locations.is_err() || stopped {
        for row in &mut items {
            if row["State"] == "PLANNED" || (stopped && row["State"] == "WSUS_ERROR") {
                row["State"] = json!(if stopped { "CANCELLED" } else { "WSUS_ERROR" });
            }
        }
    }
    let state =
        if !stopped && (locations.is_err() || items.iter().any(|i| i["State"] == "WSUS_ERROR")) {
            "WSUS_ERROR"
        } else if items.iter().all(success) {
            "READY"
        } else {
            "INCOMPLETE"
        };
    let mut outcome = result(
        state,
        origin,
        &items,
        if files {
            dir.to_str().unwrap_or_default()
        } else {
            ""
        },
    );
    if files {
        for row in outcome["Items"].as_array_mut().unwrap() {
            add_commands(row, dir);
        }
    }
    outcome["SkipCertificateCheck"] = json!(settings.skip_certificate_check);
    outcome["AllowHttpContent"] = json!(settings.allow_http_content);
    let (attempted, registered) = match &locations {
        Ok(()) => (attempted || registered, registered),
        Err(error) => super::wsus::registration_status(error),
    };
    outcome["AllowWsusRegistration"] = json!(settings.allow_registration);
    outcome["RegistrationAttempted"] = json!(attempted);
    outcome["Registered"] = json!(registered);
    if !stopped && let Err(error) = locations {
        outcome["Diagnostic"] = super::wsus::endpoint_diagnostic(&error, origin);
    } else if let Some(problem) = items.iter().find_map(|i| i.get("Diagnostic")) {
        outcome["Diagnostic"] = problem.clone();
    }
    outcome
}

fn check_http_refresh(http: &Value, alternatives: &[&str], inventory: &mut Inventory) {
    if let Some(target) = http["Target"].as_str()
        && inventory.get(target) == Some(&"ABSENT")
        && alternatives
            .iter()
            .any(|kb| inventory.get(*kb) != Some(&"ABSENT"))
    {
        inventory.insert(target.into(), "REVIEW");
    }
}

// Only read local inventory here. The desktop scan has no WSUS origin or transport.
// When the operator clicks Download, refresh registrations before contacting WSUS.
fn inventory(data: &Value) -> Result<Plan<'_>, &'static str> {
    use super::package_inventory;
    let decision = &data["Decision"]["Plan"];
    let missing = list(&decision["MissingKBs"]);
    if missing.is_empty() {
        return Err(if decision["MissingCount"] == 0 {
            "NOT_NEEDED"
        } else {
            "REVIEW"
        });
    }
    if data["Elevated"] != true
        || !matches!(data["ProductType"].as_u64(), Some(1..=3))
        || !package_inventory::x64()
    {
        return Err("REVIEW");
    }
    // Prerequisite coverage depends on the running OS revision as well as
    // the refreshed CBS/SSU evidence. Do not use a pre-servicing snapshot.
    #[cfg(windows)]
    if data["RequestedPrerequisite"] == true {
        const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let build = super::reg_string(NT, "CurrentBuildNumber").and_then(|s| s.parse::<u32>().ok());
        let ubr = super::reg_dword(NT, "UBR");
        if !build
            .zip(ubr)
            .is_some_and(|(build, ubr)| data["Build"] == build && data["UBR"] == ubr)
        {
            return Err("REVIEW");
        }
    }
    let mut keys: Vec<_> = CATALOG
        .iter()
        .filter(|p| p.build == data["Build"].as_u64().unwrap_or_default())
        .map(|p| p.kb.clone())
        .collect();
    // An HTTP.sys-only target can become unnecessary if the original
    // fix or its hotpatch was registered after the scan. Recheck these
    // before resolving any prerequisites, without crediting them to IIS.
    let http = &decision["HttpSysOnly"];
    let alternatives = http["Original"]
        .as_str()
        .into_iter()
        .chain(
            http["HotpatchKBs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        )
        .collect::<Vec<_>>();
    keys.extend(alternatives.iter().map(|kb| (*kb).to_owned()));
    keys.extend(missing.into_iter().map(str::to_owned));
    let package_inventory::Inventory {
        states: mut inventory,
        stack: ssu,
    } = package_inventory::states(&keys, data["Build"].as_u64().unwrap_or_default())
        .map_err(|_| "REVIEW")?;
    check_http_refresh(http, &alternatives, &mut inventory);
    for kb in list(&decision["CoveredKBs"]) {
        if inventory.get(kb) == Some(&"ABSENT") {
            inventory.insert(kb.into(), "INSTALLED");
        }
    }
    for kb in list(&decision["UnverifiedKBs"]) {
        inventory.insert(kb.into(), "REVIEW");
    }
    Ok(Plan {
        data,
        inventory,
        ssu,
        items: vec![],
        needs: vec![],
    })
}

// Local installation guidance needs the same ordered inventory even if no
// source is configured. Do not touch the package directory or the network.
#[cfg(any(not(feature = "desktop"), test))]
pub(super) fn installation_items(data: &Value) -> Vec<Value> {
    let Ok(mut plan) = inventory(data) else {
        return Vec::new();
    };
    plan.prepare(|_| {});
    plan.items
}

#[cfg(any(feature = "desktop", test))]
pub(super) fn preview(data: &Value, announce: impl FnMut(String)) -> Value {
    match inventory(data) {
        Ok(plan) => plan.preview(super::package_inventory::folder().ok().as_deref(), announce),
        Err(state) => result(state, "", &[], ""),
    }
}

#[cfg(any(feature = "desktop", test))]
pub(super) fn actionable(downloads: &Value) -> bool {
    // Transient failures can be retried, but covered, pending and unknown
    // packages must not independently enable a new request.
    match downloads["State"].as_str() {
        Some("CONFIG_ERROR" | "WSUS_ERROR") => true,
        Some("PLANNED" | "INCOMPLETE") => downloads["Items"].as_array().is_some_and(|rows| {
            rows.iter().any(|row| {
                matches!(
                    row["State"].as_str(),
                    Some(
                        "PLANNED"
                            | "MISSING"
                            | "NO_LOCATION"
                            | "WSUS_ERROR"
                            | "ACCESS_DENIED"
                            | "SOURCE_REJECTED"
                            | "HTTP_CONTENT_DISABLED"
                            | "CANCELLED"
                            | "HASH_ERROR"
                            | "SIGNATURE_ERROR"
                            | "FAILED"
                    )
                )
            })
        }),
        _ => false,
    }
}

pub(crate) fn run(
    data: &Value,
    input: &str,
    settings: WsusOptions,
    announce: impl FnMut(String),
) -> Value {
    let Ok(origin) = settings.origin(input) else {
        return if settings.oss {
            oss::invalid_origin()
        } else {
            result("CONFIG_ERROR", "", &[], "")
        };
    };
    if origin.is_empty() {
        return result("OFFLINE", "", &[], "");
    }
    let plan = match inventory(data) {
        Ok(plan) => plan,
        Err(state) => {
            let mut value = result(state, if settings.oss { "" } else { &origin }, &[], "");
            if settings.oss {
                value["Source"] = json!("OSS");
            }
            return value;
        }
    };
    transfer_order(&origin, Order::Missing(plan), settings, announce)
}

#[cfg(any(feature = "desktop", test))]
impl Selection {
    pub fn download(
        &self,
        input: &str,
        settings: WsusOptions,
        announce: impl FnMut(String),
    ) -> Value {
        let Ok(origin) = settings.origin(input) else {
            return if settings.oss {
                oss::invalid_origin()
            } else {
                result("CONFIG_ERROR", "", &[], "")
            };
        };
        if origin.is_empty() {
            return result("OFFLINE", "", &[], "");
        }
        let mut outcome = transfer_order(&origin, Order::Manual(self), settings, announce);
        outcome["Mode"] = json!("MANUAL");
        outcome["Target"] = json!(self.target);
        outcome
    }
}

#[cfg(feature = "desktop")]
pub(crate) fn test_wsus_connection(input: &str, settings: WsusOptions) -> String {
    use super::{transfer, wsus};
    if settings.oss {
        return "OSS 不使用 WSUS 连接测试 / OSS does not use the WSUS probe.".into();
    }
    let Ok(origin) = settings.origin(input) else {
        return "请核对 WSUS 地址和协议选项 / Check the WSUS address and protocol settings.".into();
    };
    let Some((host, port)) = origin_parts(&origin) else {
        return "请填写 WSUS 地址 / Enter the WSUS address.".into();
    };
    // Only the explicit test opens a short TCP probe. Connect to the same
    // private IP used for GetConfig, never a second DNS result or another port.
    // The probe never receives a registration session or manual fields.
    let security = settings.security(&origin);
    let mut connected = false;
    let response = resolve(host, port).and_then(|ip| {
        use std::{
            io::ErrorKind,
            net::{SocketAddr, TcpStream},
            time::Duration,
        };
        let target = if ip.is_empty() { host } else { ip.as_str() };
        let addr = target
            .parse::<Ipv4Addr>()
            .ok()
            .filter(Ipv4Addr::is_private)
            .ok_or(TransportError("DNS_PRIVATE", 0))?;
        let endpoint = SocketAddr::from((addr, port));
        let probe =
            TcpStream::connect_timeout(&endpoint, Duration::from_secs(8)).map_err(|err| {
                let op = match err.kind() {
                    ErrorKind::TimedOut | ErrorKind::WouldBlock => "TCP_TIMEOUT",
                    ErrorKind::ConnectionRefused => "TCP_REFUSED",
                    _ => "TCP_CONNECT",
                };
                TransportError(op, err.raw_os_error().unwrap_or_default() as u32)
            })?;
        drop(probe);
        connected = true;
        wsus::get_config(&mut |path, action, xml| {
            transfer::post(host, port, &ip, path, action, xml, security)
        })
    });
    match response {
        Ok(true) => "GetConfig 成功。WSUS 要求登记本机。本次测试未登记。\r\n请先核对服务器地址及“允许 WSUS 按需登记本机”选项。\r\nGetConfig succeeded. WSUS requires registration. This test did not register the host.\r\nCheck the address and the Allow WSUS registration if required setting.".into(),
        Ok(false) => "GetConfig 成功。仅读取了服务配置，未测试授权或下载。\r\nGetConfig succeeded. Authorization and package downloads were not tested.".into(),
        Err(err) => {
            let d = wsus::endpoint_diagnostic(&err, &origin);
            let prefix = if connected { "TCP 可达 / TCP reachable    " } else { "" };
            let reply = super::server_response(&d, true).unwrap_or_default();
            format!(
                "{prefix}{}\r\n{reply}\r\n{}\r\n{}",
                d["Summary"].as_str().unwrap_or_default(),
                d["Message"].as_str().unwrap_or_default(),
                d["MessageEn"].as_str().unwrap_or_default(),
            )
        }
    }
}

fn probe_host<T>(
    packages: &[&Package],
    origin: &str,
    settings: WsusOptions,
    ip: &str,
    download: bool,
    inspect: impl FnOnce(&Offers, &mut MsuLookup<'_>) -> Result<T>,
) -> Result<T> {
    let (host, port) = origin_parts(origin).ok_or(TransportError("DNS_PRIVATE", 0))?;
    let security = settings.security(origin);
    let registration = settings.registration();
    let computer = match registration {
        Some(fields) => super::registration::client_name_with(true, fields),
        None => super::registration::client_name(false),
    };
    offers::with_probe(
        &computer,
        packages,
        security.https && !security.skip_certificate_check,
        registration,
        |path, action, xml| {
            if download && !super::transfer::accepting_requests() {
                return Err(TransportError("Cancelled", 0).into());
            }
            super::transfer::post(host, port, ip, path, action, xml, security)
        },
        inspect,
    )
}

#[cfg(feature = "desktop")]
impl CatalogGroup {
    pub fn query(&self, input: &str, settings: WsusOptions) -> String {
        if settings.oss {
            return oss::query_summary(self, input, settings.oss_hash);
        }
        let Ok(origin) = settings.origin(input) else {
            return "请核对 WSUS 地址和协议选项 / Check WSUS address and protocol settings.".into();
        };
        let Some((host, port)) = origin_parts(&origin) else {
            return "请填写 WSUS 地址 / Enter a WSUS address.".into();
        };
        let mut summary = match resolve(host, port).and_then(|ip| {
            probe_host(
                &self.packages,
                &origin,
                settings,
                &ip,
                false,
                |offers, _| Ok(self.query_summary(offers, &origin, settings)),
            )
        }) {
            Ok(summary) => summary,
            Err(err) => {
                let d = super::wsus::endpoint_diagnostic(&err, &origin);
                let mut lines = vec![];
                if super::wsus::registration_status(&err).1 {
                    lines.push("WSUS 已接受本机登记，后续查询失败。 / WSUS accepted registration. A subsequent query failed.");
                }
                for key in ["Summary", "ServerMessage", "Message", "MessageEn"] {
                    if let Some(s) = d[key].as_str() {
                        lines.push(s);
                    }
                }
                lines.join("\r\n")
            }
        };
        for (zh, en) in super::report::MANUAL_STEPS {
            summary.push_str(&format!("\r\n{zh}\r\n{en}"));
        }
        summary
    }

    fn query_summary(&self, offers: &Offers, origin: &str, settings: WsusOptions) -> String {
        let mut lines = vec![format!(
            "{} · 仅查询，未下载或验证文件 / Query only. No downloads or file verification.",
            self.label
        )];
        if !origin.starts_with("https://") || settings.skip_certificate_check {
            lines.push("未验证服务器身份，仅采用内置摘要 / Unverified endpoint. Only pinned digests are eligible.".into());
        }
        if offers.registered {
            lines.push("WSUS 已接受本机登记，未上报更新状态。 / WSUS accepted registration. No update status was reported.".into());
        }
        for p in &self.packages {
            let mut row = json!({});
            let status = match offers.select(&mut row, &[*p], origin, settings) {
                Ok(_) => "已返回地址 / URL returned",
                Err("NO_LOCATION") => "未返回匹配地址 / No matching URL",
                Err("HTTP_CONTENT_DISABLED") => "同主机 HTTP 下载未授权 / HTTP content disabled",
                Err(_) => "下载地址被拒绝 / Source rejected",
            };
            lines.push(format!("{}   {status}", p.kb));
            for key in ["Metadata", "MetadataEn", "MsuCatalogUrl"] {
                if let Some(detail) = row[key].as_str() {
                    lines.push(detail.to_owned());
                }
            }
        }
        lines.join("\r\n")
    }
}

fn transfer_order(
    origin: &str,
    order: Order<'_>,
    settings: WsusOptions,
    announce: impl FnMut(String),
) -> Value {
    if settings.oss {
        return oss::transfer_order(origin, settings.oss_hash, order, announce);
    }
    use super::{package_inventory, transfer};
    let Ok(dir) = package_inventory::folder() else {
        return result("CONFIG_ERROR", origin, &[], "");
    };
    let (host, port) = origin_parts(origin).unwrap();
    // DNS and all network traffic start only after the local plan is finalized.
    let pin = std::cell::OnceCell::<String>::new();
    stage_session(
        origin,
        &dir,
        order,
        settings,
        announce,
        |packages, process| {
            pin.set(resolve(host, port)?).unwrap();
            probe_host(
                packages,
                origin,
                settings,
                pin.get().unwrap(),
                true,
                |offers, msu| {
                    process(offers, msu);
                    Ok(())
                },
            )
        },
        |url, p| {
            let digest = STANDARD.decode(&p.digest).expect("validated WSUS digest");
            transfer::fetch(
                &dir,
                url,
                &hex::encode(digest),
                &p.sha256,
                p.size,
                pin.get().unwrap(),
                settings.security(url).skip_certificate_check,
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn content_url(origin: &str, url: &str, allow: bool) -> Result<String, &'static str> {
        content_url_for(origin, url, allow, "MSU")
    }
    fn advertised(pkgs: &[&Package], url: &str) -> Offers {
        Offers::mock(
            pkgs.iter()
                .map(|p| (p.digest.clone(), url.to_owned()))
                .collect(),
        )
    }

    const ORIGIN: &str = "https://wsus.example.test:8531";

    fn server(ubr: Option<u64>) -> Value {
        json!({"Build":20348,"ProductType":3,"UBR":ubr,
            "Decision":{"Plan":{"MissingKBs":"KB5143584"}}})
    }

    fn plan(data: &Value) -> Plan<'_> {
        Plan {
            data,
            inventory: CATALOG.iter().map(|p| (p.kb.clone(), "ABSENT")).collect(),
            ssu: if data["Build"] == 20348 {
                Some(3920)
            } else {
                None
            },
            items: vec![],
            needs: vec![],
        }
    }

    #[test]
    fn shared_cve_targets_download_once_and_skip_newly_installed_successors() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/nemes-dual.json")).unwrap();
        for case in cases.iter().filter(|case| case["combined"].is_string()) {
            let data = json!({"Build":case["build"],"ProductType":case["product"],"UBR":case["ubr"],
                "Decision":{"Plan":case["plan"]}});
            let target = case["rollup"].as_str().unwrap();
            let mut order = plan(&data);
            order.ssu = Some(9999);
            order.prepare(|_| {});
            let matching = |row: &&Value| row["ForKB"] == target;
            assert_eq!(
                order.items.iter().filter(matching).count(),
                1,
                "{}",
                case["name"]
            );
            assert_eq!(
                order.items.iter().find(matching).unwrap()["State"],
                "PLANNED"
            );
            assert!(
                order
                    .items
                    .iter()
                    .all(|row| row["ForKB"] != case["combined"])
            );
            for replacement in candidates(&data, target) {
                let mut refreshed = plan(&data);
                refreshed.ssu = Some(9999);
                refreshed
                    .inventory
                    .insert(replacement.kb.clone(), "INSTALLED");
                refreshed.prepare(|_| {});
                assert_eq!(
                    refreshed.items.iter().find(matching).unwrap()["State"],
                    "INSTALLED"
                );
            }
        }
    }

    #[test]
    fn a_new_http_only_registration_stops_the_entire_prerequisite_chain() {
        let data = server(Some(2100));
        let http = json!({"Target":"KB5143584"});
        for state in ["INSTALLED", "PENDING", "REVIEW"] {
            let mut plan = plan(&data);
            plan.inventory.insert("KB5133464".into(), state);
            check_http_refresh(&http, &["KB5133464"], &mut plan.inventory);
            plan.prepare(|_| {});
            assert!(plan.needs.is_empty());
            assert_eq!(plan.items.len(), 1);
            assert_eq!(plan.items[0]["State"], "REVIEW");
        }
        let mut combined = plan(&data);
        combined.inventory.insert("KB5133464".into(), "INSTALLED");
        check_http_refresh(&Value::Null, &[], &mut combined.inventory);
        combined.prepare(|_| {});
        assert_eq!(combined.items.last().unwrap()["State"], "PLANNED");
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn remediation_shortcut_narrows_a_copy_and_reuses_the_dependency_planner() {
        let mut data = server(Some(5800));
        data["Elevated"] = json!(true);
        data["Decision"]["Plan"] = json!({
            "KBs":"KB5137287, KB5143584","MissingKBs":"KB5137287, KB5143584","MissingCount":2
        });
        for (index, id, other) in [(0, "KB5137287", "KB5143584"), (1, "KB5143584", "KB5137287")] {
            let focused = remediation_input(data.clone(), index).unwrap();
            assert_eq!(focused["RequestedKB"], id);
            assert_eq!(focused["Decision"]["Plan"]["MissingKBs"], id);
            let preview = plan(&focused).preview(None, |_| {});
            let rows = preview["Items"].as_array().unwrap();
            assert!(
                rows.iter()
                    .any(|r| r["ForKB"] == id && r["State"] == "PLANNED")
            );
            assert!(!rows.iter().any(|r| r["ForKB"] == other));
        }
        assert_eq!(data["Decision"]["Plan"]["MissingCount"], 2);
        assert!(remediation_input(data.clone(), 2).is_err());
        for field in ["CoveredKBs", "UnverifiedKBs"] {
            let mut conflict = data.clone();
            conflict["Decision"]["Plan"][field] = json!("KB5143584");
            assert!(remediation_input(conflict, 1).is_err());
        }
        data["Decision"]["Plan"]["MissingKBs"] = json!("KB5143584");
        assert!(remediation_input(data.clone(), 0).is_err());
        data["Elevated"] = json!(false);
        assert!(remediation_input(data, 1).is_err());
    }

    #[cfg(feature = "desktop")]
    fn remediation_2019() -> Value {
        json!({"Elevated":true,"Build":17763,"ProductType":3,"UBR":107,
        "Decision":{"Plan":{"KBs":"KB5137289, KB5143582","MissingKBs":"KB5137289, KB5143582"}},
        "Remediation":[
            {"KB":"KB5005112","State":"MISSING","Prerequisite":true,"Recommended":false},
            {"KB":"KB5062557","State":"MISSING","Prerequisite":true,"Recommended":false},
            {"KB":"KB5137289","State":"MISSING"},
            {"KB":"KB5143582","State":"MISSING"}
        ]})
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn displayed_row_selects_only_that_package_and_its_mandatory_ancestors() {
        for (index, expected) in [
            (0, vec!["KB5005112"]),
            (1, vec!["KB5005112", "KB5062557"]),
            (2, vec!["KB5137289"]),
            (3, vec!["KB5005112", "KB5062557", "KB5143582"]),
        ] {
            let focused = remediation_input(remediation_2019(), index).unwrap();
            assert_eq!(focused["RequestedKB"], *expected.last().unwrap());
            let mut order = plan(&focused);
            order.ssu = Some(2110);
            let mut requests = Vec::new();
            let result = stage(
                ORIGIN,
                Path::new("Packages"),
                Order::Missing(order),
                WsusOptions::default(),
                |_| {},
                |ids| {
                    assert_eq!(
                        ids.iter().map(|p| p.kb.as_str()).collect::<Vec<_>>(),
                        expected
                    );
                    Ok(advertised(ids, &format!("{ORIGIN}/Content/test.msu")))
                },
                |_, p| {
                    requests.push(p.kb.clone());
                    (
                        "VERIFIED",
                        format!("{}.msu", p.sha256),
                        p.sha256.clone(),
                        None,
                        None,
                    )
                },
            );
            assert_eq!(requests, expected);
            let selected = result["Items"].as_array().unwrap().last().unwrap();
            assert_eq!(selected["Prerequisite"], index < 2);
            assert_eq!(selected["Recommended"], false);
        }
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn single_prerequisite_rechecks_the_target_bridge_and_stack_before_lookup() {
        for (index, kb, status, ssu, expected) in [
            (0, "KB5005112", "ABSENT", Some(2111), "INSTALLED"),
            (0, "KB5005112", "PENDING", Some(2110), "PENDING"),
            (0, "KB5005112", "ABSENT", None, "REVIEW"),
            (0, "KB5062557", "PENDING", Some(2110), "REVIEW"),
            (1, "KB5005112", "PENDING", Some(2110), "BLOCKED"),
            (1, "KB5062557", "REVIEW", Some(2110), "REVIEW"),
            (1, "KB5143582", "INSTALLED", Some(2110), "REVIEW"),
            (1, "KB5143582", "PENDING", Some(2110), "REVIEW"),
        ] {
            let focused = remediation_input(remediation_2019(), index).unwrap();
            let mut order = plan(&focused);
            order.ssu = ssu;
            order.inventory.insert(kb.into(), status);
            let result = stage(
                ORIGIN,
                Path::new("Packages"),
                Order::Missing(order),
                WsusOptions::default(),
                |_| {},
                |_| panic!("unexpected WSUS query"),
                |_, _| panic!("unexpected GET"),
            );
            let row = result["Items"].as_array().unwrap().last().unwrap();
            assert_eq!(row["ForKB"], focused["RequestedKB"]);
            assert_eq!(row["State"], expected);
            assert_eq!(row["Prerequisite"], true);
        }
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn recommended_stack_can_be_selected_separately_without_pulling_the_target() {
        let data = json!({"Elevated":true,"Build":14393,"ProductType":3,"UBR":8246,
            "Decision":{"Plan":{"KBs":"KB5143581","MissingKBs":"KB5143581"}},
            "Remediation":[{"KB":"KB5134638","State":"MISSING","Prerequisite":true,"Recommended":true},
                {"KB":"KB5143581","State":"MISSING"}]});
        let focused = remediation_input(data, 0).unwrap();
        for (ssu, state) in [(9772, "PLANNED"), (9773, "INSTALLED"), (7691, "REVIEW")] {
            let mut order = plan(&focused);
            order.ssu = Some(ssu);
            let prepared = prepare_order(Order::Missing(order), |_| {});
            assert_eq!(prepared.items.len(), 1);
            let row = &prepared.items[0];
            assert_eq!(row["ForKB"], "KB5134638");
            assert_eq!(row["Prerequisite"], true);
            assert_eq!(row["Recommended"], true);
            assert_eq!(row["State"], state);
        }
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn prerequisite_shortcut_rejects_uncertain_unrelated_and_stale_rows() {
        for state in ["REGISTERED", "REVIEW", "PENDING", "BLOCKED"] {
            let mut data = remediation_2019();
            data["Remediation"][0]["State"] = json!(state);
            assert!(remediation_input(data, 0).is_err());
        }
        for kb in ["KB5134638", "KB5137289", "KB5143582", "KB5062572"] {
            let mut data = remediation_2019();
            data["Remediation"][0]["KB"] = json!(kb);
            assert!(remediation_input(data, 0).is_err());
        }
        let mut data = remediation_2019();
        data["Decision"]["Plan"]["MissingKBs"] = json!("KB5137289");
        assert!(remediation_input(data.clone(), 0).is_err());
        data["Remediation"] = json!([]);
        assert!(remediation_input(data, 0).is_err());
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn server_2019_row_stages_prerequisites_first_even_if_dotnet_is_covered() {
        let data = json!({"Elevated":true,"Build":17763,"ProductType":3,"UBR":107,
            "Decision":{"Plan":{"KBs":"KB5137289, KB5143582","CoveredKBs":"KB5137289","MissingKBs":"KB5143582"}}});
        let focused = remediation_input(data, 1).unwrap();
        let mut order = plan(&focused);
        order.ssu = Some(2110);
        order.prepare(|_| {});
        let targets = order
            .items
            .iter()
            .map(|r| {
                assert_eq!(r["State"], "PLANNED");
                r["ForKB"].as_str().unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(targets, ["KB5005112", "KB5062557", "KB5143582"]);
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn row_includes_an_ssu_only_when_required_by_a_missing_rollup() {
        for (ubr, ssu, required) in [(8245, 8231, true), (8245, 8232, false), (8246, 7692, false)] {
            let data = json!({"Elevated":true,"Build":14393,"ProductType":3,"UBR":ubr,
                "Decision":{"Plan":{"KBs":"KB5137295, KB5143581","MissingKBs":"KB5143581"}}});
            let focused = remediation_input(data, 1).unwrap();
            let mut order = plan(&focused);
            order.ssu = Some(ssu);
            order.prepare(|_| {});
            let targets = order
                .items
                .iter()
                .filter(|r| r["State"] == "PLANNED")
                .map(|r| r["ForKB"].as_str().unwrap())
                .collect::<Vec<_>>();
            if required {
                assert_eq!(targets, ["KB5134638", "KB5062560", "KB5143581"]);
            } else if ubr < 8246 {
                assert_eq!(targets, ["KB5062560", "KB5143581"]);
            } else {
                assert_eq!(targets, ["KB5143581"]);
            }
        }
    }

    #[test]
    fn manual_fields_are_borrowed_only_with_registration_consent() {
        use super::super::registration::{RegistrationDraft, RegistrationField};
        let mut draft = RegistrationDraft::default();
        let value = "1512.2611.3032.0";
        draft
            .set(RegistrationField::UpdateAgentVersion, value)
            .unwrap();
        let mut settings = WsusOptions {
            supplement: draft.supplement(),
            ..Default::default()
        };
        assert!(settings.supplement != WsusOptions::default().supplement);
        assert!(!format!("{settings:?}").contains(value));
        assert!(settings.registration().is_none());

        settings.allow_registration = true;
        assert!(std::ptr::eq(
            settings.registration().unwrap(),
            &settings.supplement
        ));
        settings.allow_registration = false;
        assert!(settings.registration().is_none());
    }

    #[test]
    fn manual_picker_scopes_every_entry_to_one_build_and_product() -> Result<()> {
        let groups = catalog_groups();
        let mut rows = 0;
        for group in &groups {
            let labels = group.labels();
            assert!((1..=5).contains(&labels.len()));
            assert!(group.select(&[]).is_err());
            assert!(group.select(&[0, 0]).is_err());
            assert!(group.select(&[labels.len()]).is_err());
            for (i, label) in labels.iter().enumerate() {
                let selected = group.select(&[i])?;
                let p = selected.packages[0];
                assert_eq!(selected.packages.len(), 1);
                assert!(label.contains(&p.kb));
                assert!(label.contains("MiB"));
                if p.kb == "KB5137299" {
                    assert!(label.contains("CAB "));
                }
                if p.kb == "KB5138063" {
                    assert!(label.contains("EXE ") && label.contains(".NET 3.5"));
                }
                if p.kb == "KB5143580" {
                    assert!(label.contains("MSU "));
                }
                assert_eq!(group.build, p.build);
                assert_eq!(group.product, p.product);
                assert!(selected.target.contains(&p.build.to_string()));
                rows += 1;
            }
        }
        assert_eq!(rows, CATALOG.len());
        // The same build is shared by Server 2025 and Windows 11.
        for (product, expected) in [(1, "Windows 11"), (2, "Server 2025"), (3, "Server 2025")] {
            let host = json!({"Build":26100,"ProductType":product});
            let mut matches = groups.iter().filter(|g| g.matches(&host));
            assert!(matches.next().unwrap().label.contains(expected));
            assert!(matches.next().is_none());
        }
        Ok(())
    }

    #[test]
    fn manual_download_needs_no_scan_and_requests_only_the_exact_selection() -> Result<()> {
        let groups = catalog_groups();
        let server = groups
            .iter()
            .find(|g| g.label.contains("Server 2016"))
            .unwrap();
        // The automatic plan would prefer KB5143581 and check both prerequisites.
        // A manual selection must never substitute or add packages.
        let row = server
            .labels()
            .iter()
            .position(|s| s.starts_with("KB5134786"))
            .unwrap();
        let selected = server.select(&[row])?;
        assert_eq!(
            selected.download("", WsusOptions::default(), |_| unreachable!())["State"],
            "OFFLINE"
        );
        assert_eq!(
            selected.download(
                "https://192.1.1.1:8531",
                WsusOptions::default(),
                |_| unreachable!()
            )["State"],
            "CONFIG_ERROR"
        );
        for (source, expected) in [
            (
                "https://wsus.example.test:8531/Content/aa/full.msu",
                "CACHED",
            ),
            (
                "https://wsus.example.test:443/Content/aa/full.msu",
                "SOURCE_REJECTED",
            ),
            (
                "https://other.example.test:8531/full.msu",
                "SOURCE_REJECTED",
            ),
            (
                "https://wsus.example.test:8531/delta.cab",
                "SOURCE_REJECTED",
            ),
            ("", "NO_LOCATION"),
        ] {
            let mut fetched = 0;
            let result = stage(
                ORIGIN,
                Path::new("Packages"),
                Order::Manual(&selected),
                WsusOptions::default(),
                |_| {},
                |needs| {
                    assert_eq!(needs.len(), 1);
                    assert_eq!(needs[0].digest, selected.packages[0].digest);
                    Ok(if source.is_empty() {
                        Offers::default()
                    } else {
                        advertised(needs, source)
                    })
                },
                |_, package| {
                    fetched += 1;
                    assert_eq!(package.kb, "KB5134786");
                    (
                        "CACHED",
                        "checked.msu".into(),
                        package.sha256.clone(),
                        None,
                        None,
                    )
                },
            );
            assert_eq!(fetched, usize::from(expected == "CACHED"));
            assert_eq!(result["Items"].as_array().unwrap().len(), 1);
            assert_eq!(result["Items"][0]["KB"], "KB5134786");
            assert_eq!(result["Items"][0]["State"], expected);
        }
        Ok(())
    }

    #[test]
    fn manual_26h2_empty_response_never_guesses_a_content_path() -> Result<()> {
        let group = catalog_groups()
            .into_iter()
            .find(|g| g.build == 26300)
            .unwrap();
        let index = group
            .packages
            .iter()
            .position(|p| p.kb == "KB5137299")
            .unwrap();
        let selected = group.select(&[index])?;
        let out = stage(
            ORIGIN,
            Path::new("Packages"),
            Order::Manual(&selected),
            WsusOptions::default(),
            |_| {},
            |_| Ok(Offers::default()),
            |_, _| unreachable!(),
        );
        let item = &out["Items"][0];
        assert_eq!(item["State"], "NO_LOCATION");
        assert_eq!(item["MetadataState"], "NOT_OFFERED");
        assert!(item["ServerMessage"].is_null());
        assert!(out["Directory"] == "");
        assert!(actionable(&out));
        Ok(())
    }

    #[test]
    fn prefer_cab_and_retry_only_after_missing_file() {
        let p = CATALOG.iter().find(|p| p.kb == "KB5137299").unwrap();
        let cab = p.wsus_payload.as_ref().unwrap();
        let urls = Offers::mock(HashMap::from([
            (p.digest.clone(), format!("{ORIGIN}/content/file.msu")),
            (cab.digest.clone(), format!("{ORIGIN}/content/file.cab")),
        ]));
        for state in [
            "MISSING",
            "ACCESS_DENIED",
            "HASH_ERROR",
            "SIGNATURE_ERROR",
            "FAILED",
            "VERIFIED",
        ] {
            let mut row = json!({});
            let mut calls = 0;
            let mut lookups = 0;
            let out = retrieve(
                &mut row,
                ORIGIN,
                WsusOptions::default(),
                &[p],
                (&urls, &mut |group| {
                    lookups += 1;
                    assert_eq!(group.len(), 1);
                    assert_eq!(group[0].kb, p.kb);
                    Ok(advertised(group, &format!("{ORIGIN}/content/file.msu")))
                }),
                &mut |_| {},
                &mut |url, file| {
                    calls += 1;
                    if calls == 1 {
                        assert!(url.ends_with(".cab") && file.sha256 == cab.sha256);
                        if state == "FAILED" {
                            return (
                                state,
                                String::new(),
                                String::new(),
                                None,
                                Some(json!({"Stage":"Write","Code":"WriteBody","NativeCode":112,
                                    "ReceivedBytes":512,"ExpectedBytes":file.size})),
                            );
                        }
                        return (
                            state,
                            format!("{}.cab", file.sha256),
                            file.sha256.clone(),
                            Some("HTTP failure".into()),
                            Some(json!({"Stage":"Response","Code":"HTTP_ERROR"})),
                        );
                    }
                    assert!(url.ends_with(".msu") && file.sha256 == p.sha256);
                    (
                        "VERIFIED",
                        format!("{}.msu", file.sha256),
                        file.sha256.clone(),
                        None,
                        None,
                    )
                },
            );
            assert_eq!(lookups, usize::from(state == "MISSING"));
            assert_eq!(calls, 1 + lookups);
            if state == "MISSING" {
                assert!(out.is_ok());
                assert_eq!(row["PackageType"], "MSU");
                assert_eq!(row["CabServerMessage"], "HTTP failure");
                assert_eq!(row["CabTransferDiagnostic"]["Code"], "HTTP_ERROR");
                assert!(row.get("ServerMessage").is_none());
                assert!(row.get("TransferDiagnostic").is_none());
                assert_eq!(row["CabMissing"], true);
                assert_eq!(row["Build"], 26300);
            } else if state != "VERIFIED" {
                assert_eq!(out, Err(state));
                if state == "FAILED" {
                    assert_eq!(row["TransferDiagnostic"]["NativeCode"], 112);
                    assert_eq!(row["TransferDiagnostic"]["ReceivedBytes"], 512);
                    assert_eq!(row["TransferDiagnostic"]["ExpectedBytes"], cab.size);
                    assert!(row.get("ServerMessage").is_none());
                } else {
                    assert_eq!(row["TransferDiagnostic"]["Stage"], "Response");
                    assert_eq!(row["ServerMessage"], "HTTP failure");
                }
            } else {
                assert_eq!(row["PackageType"], "CAB");
                assert!(row.get("TransferDiagnostic").is_none());
                assert!(row.get("ServerMessage").is_none());
            }
        }
    }

    #[test]
    fn missing_cab_keeps_original_error_when_msu_cannot_be_located() {
        let p = CATALOG.iter().find(|p| p.kb == "KB5137299").unwrap();
        let cab = p.wsus_payload.as_ref().unwrap();
        let selected = Selection {
            target: "test".into(),
            packages: vec![p],
        };
        for (failed, expected) in [(false, "MISSING"), (true, "WSUS_ERROR")] {
            let mut gets = 0;
            let result = stage_session(
                ORIGIN,
                Path::new("Packages"),
                Order::Manual(&selected),
                WsusOptions::default(),
                |_| {},
                |_, process| {
                    let urls = Offers::mock(HashMap::from([(
                        cab.digest.clone(),
                        format!("{ORIGIN}/file.cab"),
                    )]));
                    process(&urls, &mut |_| {
                        if failed {
                            anyhow::bail!("Lookup failed");
                        }
                        Ok(Offers::default())
                    });
                    Ok(())
                },
                |_, package| {
                    gets += 1;
                    assert!(package.is_cab());
                    (
                        "MISSING",
                        String::new(),
                        String::new(),
                        Some("HTTP/1.1 404 Not Found".into()),
                        Some(json!({"Stage":"Response","Code":"HTTP_404"})),
                    )
                },
            );
            assert_eq!(gets, 1);
            assert_eq!(result["Items"][0]["State"], expected);
            assert_eq!(
                result["Items"][0]["CabServerMessage"],
                "HTTP/1.1 404 Not Found"
            );
            let row = &result["Items"][0];
            assert_eq!(row["CabTransferDiagnostic"]["Code"], "HTTP_404");
            assert_eq!(row["TransferDiagnostic"].is_object(), !failed);
            assert_eq!(result["Diagnostic"].is_object(), failed);
            assert!(result["Items"][0]["InstallCommand"].is_null());
        }
    }

    #[test]
    fn commands_only_use_verified_local_hash_paths_and_quote_apostrophes() {
        let hash = "A".repeat(64);
        let root = if cfg!(windows) {
            Path::new(r"C:\User's Folder\$dir\Packages")
        } else {
            Path::new("/User's Folder/$dir/Packages")
        };
        for kind in ["MSU", "CAB"] {
            let mut row = json!({"State":"VERIFIED","SHA256":hash,"File":format!("{hash}.{}",kind.to_ascii_lowercase()),"PackageType":kind});
            add_commands(&mut row, root);
            let install = row["InstallCommand"].as_str().unwrap();
            assert!(
                install.contains("User''s Folder") && install.to_lowercase().contains("/norestart")
            );
            let check = row["PrecheckCommand"].as_str().unwrap();
            assert_eq!(check.contains("Get-FileHash"), kind == "MSU");
            assert_eq!(check.contains("/Get-PackageInfo"), kind == "CAB");
            assert_eq!(install.contains("wusa.exe"), kind == "MSU");
        }
        for name in ["../other.cab", "payload.msu", "; x.cab"] {
            let mut row = json!({"State":"VERIFIED","SHA256":hash,"File":name,"PackageType":"CAB"});
            add_commands(&mut row, root);
            assert!(row["InstallCommand"].is_null());
        }
    }

    #[test]
    fn supplied_location_is_never_overridden_even_when_unavailable() {
        let p = CATALOG.iter().find(|p| p.kb == "KB5137299").unwrap();
        let settings = WsusOptions {
            allow_http_content: true,
            ..Default::default()
        };
        for (raw, expected) in [
            ("https://wsus.example.test:8531/item.msu", "MISSING"),
            (
                "https://elsewhere.example.test:8531/item.msu",
                "SOURCE_REJECTED",
            ),
            ("http://wsus.example.test:8530/item.cab", "SOURCE_REJECTED"),
        ] {
            let mut row = json!({});
            let mut calls = 0;
            let result = retrieve(
                &mut row,
                ORIGIN,
                settings,
                &[p],
                (&advertised(&[p], raw), &mut |_| {
                    panic!("unexpected fallback")
                }),
                &mut |_| {},
                &mut |url, _| {
                    assert_eq!(url, raw);
                    calls += 1;
                    ("MISSING", String::new(), String::new(), None, None)
                },
            );
            assert_eq!(result, Err(expected));
            assert_eq!(calls, usize::from(expected == "MISSING"));
            assert_eq!(row["LocationSource"], "GET_FILE_LOCATIONS");
        }
    }

    #[test]
    fn manual_download_keeps_multiple_selections_independent() -> Result<()> {
        let groups = catalog_groups();
        let server = groups
            .iter()
            .find(|g| g.label.contains("Server 2022"))
            .unwrap();
        let rows: Vec<_> = server
            .labels()
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                (s.starts_with("KB5062572") || s.starts_with("KB5143584")).then_some(i)
            })
            .collect();
        let selected = server.select(&rows)?;
        let result = stage(
            ORIGIN,
            Path::new("Packages"),
            Order::Manual(&selected),
            WsusOptions::default(),
            |_| {},
            |needs| {
                assert_eq!(needs.len(), 2);
                Ok(advertised(needs, &format!("{ORIGIN}/Content/aa/full.msu")))
            },
            |_, p| {
                if p.kb == "KB5062572" {
                    ("HASH_ERROR", String::new(), String::new(), None, None)
                } else {
                    ("VERIFIED", "full.msu".into(), p.sha256.clone(), None, None)
                }
            },
        );
        assert_eq!(result["State"], "INCOMPLETE");
        assert_eq!(result["Items"][0]["Prerequisite"], true);
        assert_eq!(result["Items"][0]["State"], "HASH_ERROR");
        assert_eq!(result["Items"][1]["State"], "VERIFIED");
        Ok(())
    }

    #[test]
    fn desktop_preview_is_local_and_only_offers_actionable_packages() {
        let data = server(Some(3000));
        let mut messages = Vec::new();
        let pending = plan(&data).preview(None, |m| messages.push(m));
        assert_eq!(pending["State"], "PLANNED");
        assert_eq!(pending["Server"], "");
        assert_eq!(pending["Directory"], "");
        assert!(actionable(&pending));
        assert!(messages[0].contains("KB5062572"));
        assert_eq!(pending["Items"][0]["KB"], "KB5062572");
        assert_eq!(pending["Items"][1]["KB"], "KB5143584");
        for state in ["INSTALLED", "PENDING", "REVIEW"] {
            let mut local = plan(&data);
            local.inventory.insert("KB5143584".into(), state);
            assert!(!actionable(&local.preview(None, |_| {})));
        }
        let unknown = server(None);
        let blocked = plan(&unknown).preview(None, |_| {});
        assert_eq!(blocked["Items"][1]["State"], "BLOCKED");
        assert!(!actionable(&blocked));
        let covered = json!({"Decision":{"Plan":{"MissingKBs":"","MissingCount":0}}});
        let empty = preview(&covered, |_| unreachable!());
        assert_eq!(empty["State"], "NOT_NEEDED");
        assert!(!actionable(&empty));
        assert!(actionable(&result("WSUS_ERROR", ORIGIN, &[], "")));
        assert!(!actionable(&result("READY", ORIGIN, &[], "")));
        for state in [
            "MISSING",
            "NO_LOCATION",
            "ACCESS_DENIED",
            "SOURCE_REJECTED",
            "HASH_ERROR",
            "SIGNATURE_ERROR",
            "FAILED",
        ] {
            assert!(actionable(&result(
                "INCOMPLETE",
                ORIGIN,
                &[json!({"State":state})],
                ""
            )));
        }
    }

    #[test]
    fn all_catalog_entries_are_scoped_pinned_and_consistent() {
        let mut keys = HashSet::new();
        let mut hashes = HashMap::new();
        for p in CATALOG.iter() {
            assert!(keys.insert((p.build, &p.product, &p.kb)));
            assert_eq!(STANDARD.decode(&p.digest).unwrap().len(), 20);
            assert_eq!(hex::decode(&p.sha256).unwrap().len(), 32);
            assert!(p.size > 0 && p.size <= 8 << 30);
            let identity = (&p.kb, &p.sha256, p.size);
            assert_eq!(hashes.entry(&p.digest).or_insert(identity), &identity);
            let product = match p.product.as_str() {
                "Client" => 1,
                "Server" => 3,
                _ => panic!("unknown product"),
            };
            let data = json!({"ProductType":product,"Build":p.build,"UBR":0});
            if let Some(kb) = &p.supersedes {
                assert_eq!(find(&data, kb).unwrap().prerequisites, p.prerequisites);
                assert_eq!(find(&data, kb).unwrap().recommended, p.recommended);
            }
            let mut test = plan(&data);
            test.ssu = Some(1);
            test.visit(&p.kb, 0, false);
            assert!(
                test.items
                    .iter()
                    .all(|i| matches!(i["State"].as_str(), Some("PLANNED" | "INSTALLED")))
            );
            assert!(test.needs.contains(&p.digest));
        }
    }
    #[test]
    fn only_same_origin_full_msu_urls_are_eligible_by_default() {
        assert_eq!(
            wsus_origin(" HTTPS://WSUS.Example.Test:443/ ").unwrap(),
            "https://wsus.example.test"
        );
        assert_eq!(
            wsus_origin("https://10.9.8.7:8531").unwrap(),
            "https://10.9.8.7:8531"
        );
        for invalid in [
            "ftp://wsus.example.test",
            "https://wsus.example.test:0",
            "https://10.0.0.1:65536",
            "https://user@wsus.example.test",
            "https://10.0.0.1?x",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://1.1.1.1",
            "https://wsus.example.test/path",
        ] {
            assert!(wsus_origin(invalid).is_err());
        }
        for invalid in [
            "http://wsus.example.test:8531/abc.msu",
            "https://wsus.example.test:8531:443/abc.msu",
            "https://wsus.example.test/abc.msu",
            "https://other.example.test:8531/x.msu",
            "https://wsus.example.test:8531/../abc.msu",
            "https://wsus.example.test:8531/file.cab",
            "https://wsus.example.test:8531/x%2fy.msu",
            "https://wsus.example.test:8531/x.msu?y",
        ] {
            assert!(content_url(ORIGIN, invalid, false).is_err());
        }
        assert_eq!(
            content_url(
                ORIGIN,
                "https://WSUS.example.test:8531/Content/88/file.MSU",
                false
            )
            .unwrap(),
            format!("{ORIGIN}/Content/88/file.MSU")
        );
    }

    #[test]
    fn no_network_for_offline_covered_pending_and_ambiguous_updates() {
        let mut data = server(None);
        assert_eq!(
            run(&data, "", WsusOptions::default(), |_| unreachable!())["State"],
            "OFFLINE"
        );
        for (kb, state) in [
            ("KB5143584", "INSTALLED"),
            ("KB5143584", "PENDING"),
            ("KB5143584", "REVIEW"),
            ("KB5062572", "PENDING"),
            ("KB5062572", "ABSENT"),
        ] {
            let mut p = plan(&data);
            p.inventory.insert(kb.into(), state);
            let status = stage(
                ORIGIN,
                Path::new("Packages"),
                Order::Missing(p),
                WsusOptions::default(),
                |_| {},
                |_| unreachable!(),
                |_, _| unreachable!(),
            );
            assert_eq!(
                status["State"],
                if state == "INSTALLED" {
                    "READY"
                } else {
                    "INCOMPLETE"
                }
            );
        }
        data["Decision"]["Plan"] = json!({"MissingKBs":"","MissingCount":0});
        assert_eq!(
            run(&data, ORIGIN, WsusOptions::default(), |_| unreachable!())["State"],
            "NOT_NEEDED"
        );
    }

    #[test]
    fn http_does_not_enable_implicit_downgrades_or_relax_local_source_checks() {
        let origin = wsus_origin(" HTTP://WSUS.Example.Test/ ").unwrap();
        assert_eq!(origin, "http://wsus.example.test:8530");
        let file = format!("{origin}/Content/01/full.msu");
        assert_eq!(content_url(&origin, &file, false).unwrap(), file);
        assert_eq!(
            content_url(ORIGIN, &file, false),
            Err("HTTP_CONTENT_DISABLED")
        );
        assert_eq!(content_url(ORIGIN, &file, true).unwrap(), file);
        let settings = WsusOptions {
            skip_certificate_check: true,
            allow_http_content: true,
            ..Default::default()
        };
        assert!(!settings.security(&file).skip_certificate_check);
        assert!(settings.security(ORIGIN).skip_certificate_check);
        assert!(
            !WsusOptions::default()
                .security(ORIGIN)
                .skip_certificate_check
        );
        assert!(!settings.security(&file).https);
        for invalid in [
            "http://8.8.8.8",
            "http://127.0.0.1",
            "http://wsus.example.test:0",
            "http://user@wsus.example.test",
        ] {
            assert!(wsus_origin(invalid).is_err());
        }
        for bad in [
            "http://wsus.example.test/x.msu",
            "http://other.example.test:8530/x.msu",
            "http://wsus.example.test:8531/x.msu",
            "https://wsus.example.test:8530/x.msu",
            "http://wsus.example.test:8530/x.cab",
        ] {
            assert!(content_url(ORIGIN, bad, true).is_err());
            assert!(content_url(&origin, bad, false).is_err());
        }
        for input in ["", &origin] {
            assert_eq!(
                run(&Value::Null, input, settings, |_| unreachable!())["State"],
                "CONFIG_ERROR"
            );
        }
    }

    #[test]
    fn combined_lcus_require_corroborating_os_and_installed_ssu_versions() {
        for (build, kb, lcu, ubr, stack) in [
            (17763, "KB5143582", "KB5062557", 7558u64, 7557u64),
            (20348, "KB5143584", "KB5062572", 3932, 3920),
        ] {
            for product in [2, 3] {
                let input = json!({"Build":build,"ProductType":product,"UBR":ubr});
                for registration in ["ABSENT", "SUPERSEDED", "INSTALLED"] {
                    for revision in [
                        None,
                        Some(0),
                        Some(stack - 1),
                        Some(stack),
                        Some(stack + 1),
                        Some(65536),
                    ] {
                        let mut order = plan(&input);
                        order.ssu = revision;
                        order.inventory.insert(lcu.into(), registration);
                        order.visit(kb, 0, false);
                        let ready = matches!(revision,Some(n) if (stack..=65535).contains(&n));
                        assert_eq!(order.items[0]["ForKB"], lcu);
                        assert_eq!(
                            order.items[0]["State"],
                            if ready { "INSTALLED" } else { "REVIEW" }
                        );
                        assert_eq!(
                            order.items[1]["State"],
                            if ready { "PLANNED" } else { "BLOCKED" }
                        );
                        assert_eq!(order.needs.is_empty(), !ready);
                    }
                }
                for (actual, registration, state) in [
                    (Some(ubr - 1), "INSTALLED", "REVIEW"),
                    (Some(ubr), "PENDING", "PENDING"),
                    (Some(ubr), "REVIEW", "REVIEW"),
                    (None, "INSTALLED", "REVIEW"),
                    (Some(u64::MAX), "ABSENT", "REVIEW"),
                ] {
                    let mut data = input.clone();
                    data["UBR"] = json!(actual);
                    let mut order = plan(&data);
                    order.ssu = Some(stack);
                    order.inventory.insert(lcu.into(), registration);
                    order.visit(kb, 0, false);
                    assert_eq!(order.items[0]["State"], state);
                    assert_eq!(order.items[1]["State"], "BLOCKED");
                    assert!(order.needs.is_empty());
                }
            }
        }
    }

    #[test]
    fn server_2019_old_os_needs_the_ssu_before_the_bridge_lcu() {
        let data = json!({"Build":17763,"ProductType":3,"UBR":107});
        for (ssu, registration, first, last) in [
            (Some(2110), "ABSENT", "PLANNED", "PLANNED"),
            (Some(2111), "ABSENT", "INSTALLED", "PLANNED"),
            (Some(2110), "INSTALLED", "REVIEW", "BLOCKED"),
            (None, "INSTALLED", "REVIEW", "BLOCKED"),
            (Some(2111), "PENDING", "PENDING", "BLOCKED"),
        ] {
            let mut order = plan(&data);
            order.ssu = ssu;
            order.inventory.insert("KB5005112".into(), registration);
            order.visit("KB5143582", 0, false);
            assert_eq!(order.items[0]["ForKB"], "KB5005112");
            assert_eq!(order.items[0]["State"], first);
            assert_eq!(order.items[1]["State"], last);
            assert_eq!(order.items[2]["State"], last);
        }
    }

    #[test]
    fn installation_items_omit_unavailable_inventory_and_keep_only_required_edges() {
        assert!(installation_items(&json!({})).is_empty());
        assert!(installation_items(&server(Some(3000))).is_empty());

        let data = json!({"Build":14393,"ProductType":3,"UBR":8246,
            "Decision":{"Plan":{"MissingKBs":"KB5143581"}}});
        for (ssu, required) in [(7691, true), (7692, false)] {
            let mut order = plan(&data);
            order.ssu = Some(ssu);
            order.prepare(|_| {});
            let rows = order.items;
            assert_eq!(rows[0]["Recommended"], !required);
            assert_eq!(rows[0]["DependsOn"], json!([]));
            assert_eq!(rows[1]["State"], "INSTALLED");
            assert_eq!(rows[1]["DependsOn"], json!([]));
            let deps = if required {
                json!(["KB5062560", "KB5134638"])
            } else {
                json!(["KB5062560"])
            };
            assert_eq!(rows[2]["DependsOn"], deps);
        }
    }

    #[test]
    fn wsus_cached_bridge_still_requires_the_ssu_but_installed_bridge_does_not() {
        for (ubr, stack, first, expected) in [
            (107, 2110, "FAILED", vec!["KB5005112", "KB5137289"]),
            (
                107,
                2110,
                "VERIFIED",
                vec!["KB5005112", "KB5143582", "KB5137289"],
            ),
            (107, 2111, "INSTALLED", vec!["KB5143582", "KB5137289"]),
            (7558, 7557, "INSTALLED", vec!["KB5143582", "KB5137289"]),
        ] {
            let data = json!({"Build":17763,"ProductType":3,"UBR":ubr,
                "Decision":{"Plan":{"MissingKBs":"KB5143582, KB5137289"}}});
            let mut order = plan(&data);
            order.ssu = Some(stack);
            order.prepare(|_| {});
            let bridge = order
                .items
                .iter_mut()
                .find(|r| r["ForKB"] == "KB5062557")
                .unwrap();
            if ubr < 7558 {
                assert_eq!(bridge["DependsOn"], json!(["KB5005112"]));
                // Model a prior cache hit after both prerequisites were planned.
                bridge["State"] = json!("CACHED");
            } else {
                assert_eq!(bridge["State"], "INSTALLED");
                assert_eq!(bridge["DependsOn"], json!([]));
                assert!(!order.items.iter().any(|r| r["ForKB"] == "KB5005112"));
            }
            let mut requests = Vec::new();
            let result = stage(
                ORIGIN,
                Path::new("Packages"),
                Order::Missing(order),
                WsusOptions::default(),
                |_| {},
                |ids| {
                    assert!(!ids.iter().any(|p| p.kb == "KB5062557"));
                    Ok(advertised(ids, &format!("{ORIGIN}/Content/test.msu")))
                },
                |_, p| {
                    requests.push(p.kb.clone());
                    if p.kb == "KB5005112" && first == "FAILED" {
                        ("FAILED", String::new(), String::new(), None, None)
                    } else {
                        (
                            "VERIFIED",
                            format!("{}.msu", p.sha256),
                            p.sha256.clone(),
                            None,
                            None,
                        )
                    }
                },
            );
            assert_eq!(requests, expected);
            let rows = result["Items"].as_array().unwrap();
            let target = rows.iter().find(|r| r["ForKB"] == "KB5143582").unwrap();
            assert_eq!(target["DependsOn"], json!(["KB5062557"]));
            assert_eq!(
                target["State"],
                if first == "FAILED" {
                    "BLOCKED"
                } else {
                    "VERIFIED"
                }
            );
            assert_eq!(
                result["State"],
                if first == "FAILED" {
                    "INCOMPLETE"
                } else {
                    "READY"
                }
            );
        }
    }

    #[test]
    fn server_2022_only_missing_iis_update_and_necessary_prerequisites() {
        for (ubr, first, expected) in [
            (5800, "KB5143584", "READY"),
            (3000, "KB5062572", "INCOMPLETE"),
        ] {
            let data = server(Some(ubr));
            let mut calls = Vec::new();
            let outcome = stage(
                ORIGIN,
                Path::new("Packages"),
                Order::Missing(plan(&data)),
                WsusOptions::default(),
                |_| {},
                |ids| {
                    assert_eq!(ids.len(), if ubr == 5800 { 1 } else { 2 });
                    Ok(advertised(ids, &format!("{ORIGIN}/Content/aa/example.msu")))
                },
                |_, p| {
                    calls.push(p.kb.clone());
                    if ubr == 3000 {
                        ("HASH_ERROR", String::new(), String::new(), None, None)
                    } else {
                        (
                            "VERIFIED",
                            format!("{}.msu", p.sha256),
                            p.sha256.clone(),
                            None,
                            None,
                        )
                    }
                },
            );
            assert_eq!(calls, [first]);
            assert_eq!(outcome["State"], expected);
            if ubr == 3000 {
                assert_eq!(outcome["Items"][1]["State"], "BLOCKED");
            }
        }
    }
    #[test]
    fn build_14393_checks_the_servicing_stack_separately_from_the_rollup() {
        for product in [1, 2, 3] {
            for target in ["KB5134786", "KB5143581"] {
                for (ssu, ubr, stack, rollup, update) in [
                    (Some(9772), 8245, "PLANNED", "PLANNED", "PLANNED"),
                    (Some(9772), 9999, "PLANNED", "INSTALLED", "PLANNED"),
                    (Some(9773), 8245, "INSTALLED", "PLANNED", "PLANNED"),
                    (Some(9774), 8246, "INSTALLED", "INSTALLED", "PLANNED"),
                    (None, 8245, "REVIEW", "BLOCKED", "BLOCKED"),
                    (None, 9999, "REVIEW", "INSTALLED", "BLOCKED"),
                ] {
                    let data = json!({"Build":14393,"ProductType":product,"UBR":ubr});
                    let mut test = plan(&data);
                    test.ssu = ssu;
                    test.visit(target, 0, false);
                    assert_eq!(test.items.len(), 3);
                    assert_eq!(test.items[0]["Prerequisite"], true);
                    assert_eq!(test.items[0]["Recommended"], ssu.is_some());
                    for (item, (kb, state)) in test.items.iter().zip([
                        ("KB5134638", stack),
                        ("KB5062560", rollup),
                        (target, update),
                    ]) {
                        assert_eq!(item["ForKB"], kb);
                        assert_eq!(item["State"], state);
                        assert_eq!(
                            test.needs.contains(&find(&data, kb).unwrap().digest),
                            state == "PLANNED"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn build_14393_shortcut_requires_the_stack_only_below_the_product_floor() {
        for (product, floor) in [(1, 9503), (2, 7692), (3, 7692)] {
            for kb in ["KB5134786", "KB5143581"] {
                let data = json!({"Build":14393,"ProductType":product,"UBR":8246,"RequestedKB":kb});
                for actual in [floor - 1, floor] {
                    let mut test = plan(&data);
                    test.ssu = Some(actual);
                    test.visit(kb, 0, false);
                    let last = test.items.len() - 1;
                    let (prior, row) = test.items.split_at_mut(last);
                    assert_eq!(row[0]["State"], "PLANNED");
                    assert_eq!(last, if actual < floor { 2 } else { 1 });
                    if actual < floor {
                        assert_eq!(prior[0]["Recommended"], false);
                        assert_eq!(prior[0]["ForKB"], "KB5134638");
                        prior[0]["State"] = json!("FAILED");
                        assert!(!dependencies_met(find(&data, kb).unwrap(), &row[0], prior));
                        prior[0]["State"] = json!("VERIFIED");
                    }
                    assert!(dependencies_met(find(&data, kb).unwrap(), &row[0], prior));
                }
                let mut conflict = plan(&data);
                conflict.ssu = Some(floor - 1);
                conflict.inventory.insert("KB5134638".into(), "INSTALLED");
                conflict.visit(kb, 0, false);
                assert_eq!(conflict.items[0]["State"], "REVIEW");
                assert_eq!(conflict.items[2]["State"], "BLOCKED");
            }
        }
    }

    #[test]
    fn build_14393_respects_registration_and_does_not_require_ssu_for_net48_alone() {
        let data = json!({"Build":14393,"ProductType":3,"UBR":8246});
        for status in ["INSTALLED", "PENDING", "REVIEW"] {
            let mut test = plan(&data);
            test.ssu = Some(9773);
            test.inventory.insert("KB5134638".into(), status);
            test.visit("KB5143581", 0, false);
            assert_eq!(test.items[0]["State"], status);
            assert_eq!(test.items[2]["State"], "PLANNED");
        }
        let mut test = plan(&data);
        test.inventory.insert("KB5143581".into(), "INSTALLED");
        test.visit("KB5134786", 0, false);
        assert_eq!(test.items.len(), 1);
        assert_eq!(test.items[0]["KB"], "KB5143581");
        assert!(test.needs.is_empty());
        test.visit("KB5137295", 0, false);
        assert_eq!(test.items.len(), 2);
        assert_eq!(test.items[1]["State"], "PLANNED");
        assert_eq!(
            test.needs,
            [find(&data, "KB5137295").unwrap().digest.as_str()]
        );
    }

    #[test]
    fn prefer_known_replacement_and_fail_closed_on_transport_errors() {
        let data = json!({"Build":14393,"UBR":9000,"ProductType":3,"Decision":{"Plan":{"MissingKBs":"KB5134786"}}});
        for (response, expected) in [
            ("https://wsus.example.test:8531/a.msu", "SIGNATURE_ERROR"),
            (
                "http://wsus.example.test:8530/a.msu",
                "HTTP_CONTENT_DISABLED",
            ),
            ("empty", "NO_LOCATION"),
            ("error", "WSUS_ERROR"),
        ] {
            let mut calls = 0;
            let mut order = plan(&data);
            order.ssu = Some(9773);
            let result = stage(
                ORIGIN,
                Path::new("Packages"),
                Order::Missing(order),
                WsusOptions::default(),
                |_| {},
                |ids| {
                    assert_eq!(ids.len(), 2);
                    match response {
                        "error" => anyhow::bail!("unavailable"),
                        "empty" => Ok(Offers::default()),
                        _ => Ok(advertised(ids, response)),
                    }
                },
                |_, p| {
                    calls += 1;
                    assert_eq!(p.kb, "KB5143581");
                    ("SIGNATURE_ERROR", String::new(), String::new(), None, None)
                },
            );
            assert_eq!(
                calls,
                match expected {
                    "SIGNATURE_ERROR" => 1,

                    _ => 0,
                }
            );
            assert_eq!(result["Items"][2]["State"], expected);
            assert_eq!(result["Directory"], "");
        }
    }
}
