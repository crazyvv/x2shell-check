//! Direct WSUS client for known x64 MSUs. Nothing is registered with Windows Update.
//! File locations are server responses, never generated from KB numbers.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, ToSocketAddrs},
    path::Path,
    sync::LazyLock,
};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Package {
    #[serde(rename = "KB")]
    kb: String,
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
}

// The catalog is part of the tested executable. No remote configuration is loaded.
static CATALOG: LazyLock<Vec<Package>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("wsus-catalog.json")).expect("embedded MSU catalog")
});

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
fn origin_parts(origin: &str) -> Option<(&str, u16)> {
    let authority = origin.strip_prefix("https://")?;
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => {
            if port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (host, port.parse::<u16>().ok()?)
        }
        None => (authority, 443),
    };
    (private_ip(host) || dns_name(host)).then_some((host, port))
}

// Use the very same parser for allowlist checks and the WinHTTP connection.
// Never normalize an origin, resolve a hostname or decode URL escapes.
pub(super) fn parse_url(url: &str) -> Option<(&str, u16, &str)> {
    if url.len() > 2048 {
        return None;
    }
    let (_, suffix) = url.strip_prefix("https://")?.split_once('/')?;
    let path = &url[url.len() - suffix.len() - 1..];
    let (host, port) = origin_parts(&url[..url.len() - path.len()])?;
    let file = suffix.rsplit('/').next()?;
    if file.len() <= 4
        || !file.to_ascii_lowercase().ends_with(".msu")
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
        "请填写内网 WSUS HTTPS 地址 / Enter an internal WSUS HTTPS address."
    );
    Ok(origin.strip_suffix(":443").unwrap_or(&origin).to_owned())
}

fn resolve(host: &str, port: u16) -> Result<String> {
    if private_ip(host) {
        return Ok(String::new());
    }
    // Pin the chosen private address for the entire transaction. Never follow
    // another host, port, or a redirect, even when an update server requests it.
    let mut pin = None;
    for address in (host, port).to_socket_addrs()? {
        if let std::net::IpAddr::V4(ip) = address.ip() {
            ensure!(ip.is_private(), "non-private WSUS address");
            pin.get_or_insert(ip);
        }
    }
    Ok(pin.context("no private WSUS address")?.to_string())
}

fn content_url(origin: &str, raw: &str) -> Option<String> {
    let (source, path) = raw.strip_prefix("https://")?.split_once('/')?;
    let authority = format!("https://{}", source.to_ascii_lowercase());
    if origin_parts(&authority)? != origin_parts(origin)? {
        return None;
    }
    let url = format!("{origin}/{path}");
    parse_url(&url)?;
    Some(url)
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

type Inventory = HashMap<String, &'static str>;
type Locations = HashMap<String, String>;

struct Plan<'a> {
    data: &'a Value,
    inventory: Inventory,
    ssu: Option<u64>,
    items: Vec<Value>,
    needs: Vec<String>,
}

impl Plan<'_> {
    // Dependencies come exclusively from the finite, acyclic embedded catalog.
    fn visit(&mut self, kb: &str, depth: usize) {
        if self.items.iter().any(|i| i["ForKB"] == kb) {
            return;
        }
        let package = find(self.data, kb);
        let mut state = self.inventory.get(kb).copied().unwrap_or("REVIEW");
        let mut evidence = kb;
        if let Some(p) = package {
            if depth > 0 && state == "ABSENT" {
                for (minimum, actual) in [
                    (p.minimum_ubr, self.data["UBR"].as_u64()),
                    (p.minimum_ssu, self.ssu),
                ] {
                    if let Some(threshold) = minimum {
                        state = match actual {
                            Some(current) if current >= threshold => "INSTALLED",
                            Some(_) => "ABSENT",
                            None => "REVIEW",
                        };
                    }
                }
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
            if state == "ABSENT" {
                state = "BLOCKED";
                if depth < 8 {
                    for dependency in &p.prerequisites {
                        self.visit(dependency, depth + 1);
                    }
                    if p.prerequisites.iter().all(|dep| {
                        self.items.iter().any(|i| {
                            i["ForKB"] == *dep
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
        self.items.push(json!({"ForKB":kb,"KB":evidence,"Prerequisite":depth>0,"State":state,"File":"","SHA256":""}));
    }
    fn prepare(&mut self, mut announce: impl FnMut(String)) {
        let missing = list(&self.data["Decision"]["Plan"]["MissingKBs"]);
        for target in &missing {
            self.visit(target, 0)
        }
        let deps = self
            .items
            .iter()
            .filter(|i| i["Prerequisite"] == true && i["State"] != "INSTALLED")
            .filter_map(|i| i["KB"].as_str())
            .collect::<Vec<_>>()
            .join(", ");
        announce(format!(
            "需补装 / Missing KBs  {}\n前置包 / Prerequisites  {}",
            missing.join(", "),
            if deps.is_empty() { "—" } else { &deps }
        ));
    }

    #[cfg(any(feature = "desktop", test))]
    fn preview(mut self, announce: impl FnMut(String)) -> Value {
        self.prepare(announce);
        let state = if !self.needs.is_empty() {
            "PLANNED"
        } else if self.items.iter().all(success) {
            "NOT_NEEDED"
        } else {
            "INCOMPLETE"
        };
        result(state, "", &self.items, "")
    }
}

fn result(state: &str, server: &str, items: &[Value], directory: &str) -> Value {
    json!({"State":state,"Server":server,"Items":items,"Directory":directory})
}
fn success(item: &Value) -> bool {
    matches!(
        item["State"].as_str(),
        Some("INSTALLED" | "CACHED" | "VERIFIED")
    )
}

fn stage(
    data: &Value,
    origin: &str,
    dir: &Path,
    mut plan: Plan<'_>,
    mut announce: impl FnMut(String),
    lookup: impl FnOnce(&[String]) -> Result<Locations>,
    mut fetch: impl FnMut(&str, &Package) -> (&'static str, String, String),
) -> Value {
    plan.prepare(&mut announce);
    let mut items = plan.items;
    let locations = if plan.needs.is_empty() {
        Ok(Locations::new())
    } else {
        lookup(&plan.needs)
    };
    let mut files = false;
    for n in 0..items.len() {
        if items[n]["State"] != "PLANNED" {
            continue;
        }
        let kb = items[n]["ForKB"].as_str().unwrap();
        let Some(package) = find(data, kb) else {
            unreachable!()
        };
        if !package
            .prerequisites
            .iter()
            .all(|dep| items[..n].iter().any(|i| i["ForKB"] == *dep && success(i)))
        {
            items[n]["State"] = json!("BLOCKED");
            continue;
        }
        let Ok(ref urls) = locations else {
            items[n]["State"] = json!("WSUS_ERROR");
            continue;
        };
        let Some((selected, raw)) = candidates(data, kb)
            .into_iter()
            .find_map(|p| urls.get(&p.digest).map(|url| (p, url)))
        else {
            items[n]["State"] = json!("MISSING");
            continue;
        };
        let Some(url) = content_url(origin, raw) else {
            items[n]["State"] = json!("SOURCE_REJECTED");
            continue;
        };
        items[n]["KB"] = json!(selected.kb);
        if selected.sha256.len() != 64 {
            items[n]["State"] = json!("UNSUPPORTED");
            continue;
        }
        announce(format!(
            "正在获取并校验 {} / Retrieving and verifying {}",
            selected.kb, selected.kb
        ));
        let (state, file, hash) = fetch(&url, selected);
        items[n]["State"] = json!(state);
        if matches!(state, "CACHED" | "VERIFIED") {
            files = true;
            items[n]["File"] = json!(file);
            items[n]["SHA256"] = json!(hash);
        }
    }
    let state = if locations.is_err() {
        "WSUS_ERROR"
    } else if items.iter().all(success) {
        "READY"
    } else {
        "INCOMPLETE"
    };
    result(
        state,
        origin,
        &items,
        if files {
            dir.to_str().unwrap_or_default()
        } else {
            ""
        },
    )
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
    let mut keys: Vec<_> = CATALOG
        .iter()
        .filter(|p| p.build == data["Build"].as_u64().unwrap_or_default())
        .map(|p| p.kb.clone())
        .collect();
    keys.extend(missing.into_iter().map(str::to_owned));
    let Ok(mut inventory) = package_inventory::states(&keys) else {
        return Err("REVIEW");
    };
    for kb in list(&decision["CoveredKBs"]) {
        if inventory.get(kb) == Some(&"ABSENT") {
            inventory.insert(kb.into(), "INSTALLED");
        }
    }
    for kb in list(&decision["UnverifiedKBs"]) {
        inventory.insert(kb.into(), "REVIEW");
    }
    let ssu = if data["Build"] == 17763 {
        package_inventory::ssu(17763)
    } else {
        None
    };
    Ok(Plan {
        data,
        inventory,
        ssu,
        items: vec![],
        needs: vec![],
    })
}

#[cfg(any(feature = "desktop", test))]
pub(super) fn preview(data: &Value, announce: impl FnMut(String)) -> Value {
    match inventory(data) {
        Ok(plan) => plan.preview(announce),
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
                            | "SOURCE_REJECTED"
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

pub(crate) fn run(data: &Value, input: &str, announce: impl FnMut(String)) -> Value {
    use super::{package_inventory, transfer, wsus};
    let Ok(origin) = wsus_origin(input) else {
        return result("CONFIG_ERROR", "", &[], "");
    };
    if origin.is_empty() {
        return result("OFFLINE", "", &[], "");
    }
    let plan = match inventory(data) {
        Ok(plan) => plan,
        Err(state) => return result(state, &origin, &[], ""),
    };
    let Ok(dir) = package_inventory::folder() else {
        return result("CONFIG_ERROR", &origin, &[], "");
    };
    let (host, port) = origin_parts(&origin).unwrap();
    // DNS and all network traffic start only after the local plan is finalized.
    let pin = std::cell::OnceCell::<String>::new();
    stage(
        data,
        &origin,
        &dir,
        plan,
        announce,
        |digests| {
            let ip = resolve(host, port)?;
            pin.set(ip).unwrap();
            wsus::locations(
                data["Host"].as_str().unwrap_or_default(),
                digests,
                |path, action, xml| {
                    transfer::post(host, port, pin.get().unwrap(), path, action, xml)
                },
            )
        },
        |url, p| {
            let digest = STANDARD.decode(&p.digest).expect("embedded WSUS digest");
            transfer::fetch(
                &dir,
                url,
                &hex::encode(digest),
                &p.sha256,
                p.size,
                pin.get().unwrap(),
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const ORIGIN: &str = "https://wsus.example.test:8531";

    fn server(ubr: Option<u64>) -> Value {
        json!({"Build":20348,"ProductType":3,"UBR":ubr,
            "Decision":{"Plan":{"MissingKBs":"KB5143584"}}})
    }

    fn plan(data: &Value) -> Plan<'_> {
        Plan {
            data,
            inventory: CATALOG.iter().map(|p| (p.kb.clone(), "ABSENT")).collect(),
            ssu: None,
            items: vec![],
            needs: vec![],
        }
    }

    #[test]
    fn desktop_preview_is_local_and_only_offers_actionable_packages() {
        let data = server(Some(3000));
        let mut messages = Vec::new();
        let pending = plan(&data).preview(|m| messages.push(m));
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
            assert!(!actionable(&local.preview(|_| {})));
        }
        let unknown = server(None);
        let blocked = plan(&unknown).preview(|_| {});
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
            }
            let mut test = plan(&data);
            test.ssu = Some(0);
            test.visit(&p.kb, 0);
            assert!(
                test.items
                    .iter()
                    .all(|i| matches!(i["State"].as_str(), Some("PLANNED" | "INSTALLED")))
            );
            assert!(test.needs.contains(&p.digest));
        }
    }
    #[test]
    fn only_same_origin_https_full_msu_urls_are_eligible() {
        assert_eq!(
            wsus_origin(" HTTPS://WSUS.Example.Test:443/ ").unwrap(),
            "https://wsus.example.test"
        );
        assert_eq!(
            wsus_origin("https://10.9.8.7:8531").unwrap(),
            "https://10.9.8.7:8531"
        );
        for invalid in [
            "http://wsus.example.test",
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
            assert!(content_url(ORIGIN, invalid).is_none());
        }
        assert_eq!(
            content_url(ORIGIN, "https://WSUS.example.test:8531/Content/88/file.MSU").unwrap(),
            format!("{ORIGIN}/Content/88/file.MSU")
        );
    }

    #[test]
    fn no_network_for_offline_covered_pending_and_ambiguous_updates() {
        let mut data = server(None);
        assert_eq!(run(&data, "", |_| unreachable!())["State"], "OFFLINE");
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
                &data,
                ORIGIN,
                Path::new("Packages"),
                p,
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
            run(&data, ORIGIN, |_| unreachable!())["State"],
            "NOT_NEEDED"
        );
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
                &data,
                ORIGIN,
                Path::new("Packages"),
                plan(&data),
                |_| {},
                |ids| {
                    assert_eq!(ids.len(), if ubr == 5800 { 1 } else { 2 });
                    Ok(ids
                        .iter()
                        .map(|d| (d.clone(), format!("{ORIGIN}/Content/aa/example.msu")))
                        .collect())
                },
                |_, p| {
                    calls.push(p.kb.clone());
                    if ubr == 3000 {
                        ("HASH_ERROR", String::new(), String::new())
                    } else {
                        ("VERIFIED", format!("{}.msu", p.sha256), p.sha256.clone())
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
    fn prefer_known_replacement_and_fail_closed_on_transport_errors() {
        let data = json!({"Build":14393,"UBR":9000,"ProductType":3,"Decision":{"Plan":{"MissingKBs":"KB5134786"}}});
        for (response, expected) in [
            ("https://wsus.example.test:8531/a.msu", "SIGNATURE_ERROR"),
            ("http://wsus.example.test:8530/a.msu", "SOURCE_REJECTED"),
            ("empty", "MISSING"),
            ("error", "WSUS_ERROR"),
        ] {
            let mut calls = 0;
            let result = stage(
                &data,
                ORIGIN,
                Path::new("Packages"),
                plan(&data),
                |_| {},
                |ids| {
                    assert_eq!(ids.len(), 2);
                    match response {
                        "error" => anyhow::bail!("unavailable"),
                        "empty" => Ok(Locations::new()),
                        _ => Ok(ids.iter().map(|s| (s.clone(), response.into())).collect()),
                    }
                },
                |_, p| {
                    calls += 1;
                    assert_eq!(p.kb, "KB5143581");
                    ("SIGNATURE_ERROR", String::new(), String::new())
                },
            );
            assert_eq!(calls, usize::from(expected == "SIGNATURE_ERROR"));
            assert_eq!(result["Items"][1]["State"], expected);
            assert_eq!(result["Directory"], "");
        }
    }
}
