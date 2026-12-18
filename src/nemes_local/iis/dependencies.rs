//! Read-only application inventory. A configured handler, pool or live worker
//! does not establish reachability. Never infer patch status from these fields.
use super::super::process::worker_pool;
use super::{Scan, child, decode_xml, expand_env, parse_xml, safe_path};
use roxmltree::Node;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read},
};

const MAX_APPS: usize = 512;
const MAX_CONFIG: u64 = 1024 * 1024;

#[derive(serde::Deserialize)]
struct Worker {
    #[serde(rename = "ProcessId")]
    pid: u32,
    #[serde(rename = "CommandLine")]
    command: Option<String>,
}

// Keep only the pool linkage. Never retain or export a process command line.
fn pool_workers(rows: Vec<Worker>) -> HashMap<String, Vec<u32>> {
    let mut out = HashMap::<String, Vec<u32>>::new();
    for row in rows {
        if let Some(name) = row.command.as_deref().and_then(worker_pool) {
            out.entry(name.to_lowercase()).or_default().push(row.pid);
        }
    }
    out
}

struct Pool<'a> {
    name: &'a str,
    clr: &'static str,
    bits: &'static str,
    pipeline: &'static str,
}
fn pool<'a>(host: Node<'a, '_>, site: Node<'a, '_>, app: Node<'a, '_>) -> Pool<'a> {
    let site_defaults = child(host, "sites").and_then(|n| child(n, "applicationDefaults"));
    let name = [Some(app), child(site, "applicationDefaults"), site_defaults]
        .into_iter()
        .flatten()
        .find_map(|n| n.attribute("applicationPool"))
        .unwrap_or("DefaultAppPool");
    let pools = child(host, "applicationPools");
    let defaults = pools.and_then(|n| child(n, "applicationPoolDefaults"));
    let entry = pools.and_then(|n| {
        n.children().find(|p| {
            p.has_tag_name("add")
                && p.attribute("name")
                    .is_some_and(|v| v.eq_ignore_ascii_case(name))
        })
    });
    let option = |key| {
        entry.and_then(|n| {
            n.attribute(key)
                .or_else(|| defaults.and_then(|d| d.attribute(key)))
        })
    };
    let clr = match option("managedRuntimeVersion")
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("v2.0") => "v2.0",
        Some("v4.0") => "v4.0",
        Some("") => "None",
        _ => "Unknown",
    };
    let bits = match option("enable32BitAppOnWin64")
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("true" | "1") => "32",
        Some("false" | "0") | None if entry.is_some() => "64",
        _ => "Unknown",
    };
    let pipeline = match option("managedPipelineMode")
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("classic" | "1") => "classicmode",
        Some("integrated" | "0") | None if entry.is_some() => "integratedmode",
        _ => "Unknown",
    };
    Pool {
        name,
        clr,
        bits,
        pipeline,
    }
}

// Some(true) = matching classic ASP.NET handler, Some(false) = unrelated
// or ruled out by a known precondition, None = insufficient evidence.
fn handler(node: Node<'_, '_>, pool: &Pool<'_>) -> Option<bool> {
    let ty = node.attribute("type").unwrap_or("").to_ascii_lowercase();
    let image = node
        .attribute("scriptProcessor")
        .unwrap_or("")
        .to_ascii_lowercase();
    if !ty.starts_with("system.web.") && !image.contains("aspnet_isapi.dll") {
        return Some(false);
    }
    let mut matched = Some(true);
    for condition in node.attribute("preCondition").unwrap_or("").split(',') {
        let flag = condition.trim().to_ascii_lowercase();
        let (want, actual) = match flag.as_str() {
            "" => continue,
            "runtimeversionv2.0" => ("v2.0", pool.clr),
            "runtimeversionv4.0" => ("v4.0", pool.clr),
            "bitness32" => ("32", pool.bits),
            "bitness64" => ("64", pool.bits),
            "classicmode" | "integratedmode" => (flag.as_str(), pool.pipeline),
            _ => {
                matched = None;
                continue;
            }
        };
        if actual == "Unknown" {
            matched = None;
        } else if actual != want {
            return Some(false);
        }
    }
    matched
}

#[derive(Default)]
struct Mappings(HashMap<String, Option<bool>>);

impl Mappings {
    fn apply(&mut self, parent: Node<'_, '_>, pool: &Pool<'_>) -> Option<()> {
        let Some(section) = child(parent, "system.webServer").and_then(|n| child(n, "handlers"))
        else {
            return Some(());
        };
        if section.has_attribute("configSource") {
            return None;
        }
        for op in section.children().filter(Node::is_element) {
            match op.tag_name().name() {
                "clear" => self.0.clear(),
                "remove" => {
                    self.0.remove(&op.attribute("name")?.to_lowercase());
                }
                "add" => {
                    let name = op.attribute("name")?.to_lowercase();
                    if self.0.insert(name, handler(op, pool)).is_some() {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        Some(())
    }

    // Apply matching location overrides from the least specific scope. Skip
    // blocks explicitly excluded from inheritance into child applications.
    fn layer(
        &mut self,
        root: Node<'_, '_>,
        scope: &str,
        target: &str,
        pool: &Pool<'_>,
    ) -> Option<()> {
        self.apply(root, pool)?;
        let mut locations = Vec::new();
        for n in root.children().filter(|n| n.has_tag_name("location")) {
            let path = n.attribute("path").unwrap_or("").trim_matches('/');
            let name = if path.is_empty() || path == "." {
                scope.to_string()
            } else {
                format!("{scope}/{path}")
                    .trim_start_matches('/')
                    .to_lowercase()
            };
            let ancestor = name.is_empty()
                || target
                    .strip_prefix(&name)
                    .is_some_and(|p| p.starts_with('/'));
            if name == target
                || (ancestor
                    && !n
                        .attribute("inheritInChildApplications")
                        .is_some_and(|v| v == "0" || v.eq_ignore_ascii_case("false")))
            {
                locations.push((name.len(), n));
            }
        }
        locations.sort_by_key(|(n, _)| *n);
        for (_, loc) in locations {
            self.apply(loc, pool)?;
        }
        Some(())
    }
}

fn local_config(app: Node<'_, '_>, budget: &mut u64) -> Option<String> {
    let dir = app.children().find(|n| {
        n.has_tag_name("virtualDirectory") && n.attribute("path").unwrap_or("/") == "/"
    })?;
    let root = safe_path(&expand_env(dir.attribute("physicalPath")?)?, false).ok()?;
    if root.parent().is_none() || !root.is_dir() {
        return None;
    }
    let path = safe_path(&root.join("web.config"), true).ok()?;
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Some(String::new()),
        Err(_) => return None,
    };
    let size = file.metadata().ok()?.len();
    if size > MAX_CONFIG || size > *budget {
        return None;
    }
    *budget -= size;
    let mut buf = Vec::new();
    file.take(size + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 != size || size == 0 {
        return None;
    }
    decode_xml(&buf).ok()
}

fn mappings(
    host: Node<'_, '_>,
    site: Node<'_, '_>,
    app: Node<'_, '_>,
    pool: &Pool<'_>,
    mut config: impl FnMut(Node<'_, '_>) -> Option<String>,
) -> Option<bool> {
    let name = site.attribute("name")?.to_lowercase();
    let path = app.attribute("path")?.trim_end_matches('/').to_lowercase();
    let target = format!("{name}{path}");
    let mut map = Mappings::default();
    map.layer(host.parent_element()?, "", &target, pool)?;
    // Only walk explicitly configured, local application roots. A missing
    // intermediate directory may carry inherited settings we cannot verify.
    let mut current = String::new();
    for segment in path.split('/') {
        if !segment.is_empty() {
            current.push('/');
            current.push_str(segment);
        }
        let ancestor = site.children().find(|n| {
            n.has_tag_name("application")
                && n.attribute("path")
                    .is_some_and(|v| v.trim_end_matches('/').to_lowercase() == current)
        })?;
        let text = config(ancestor)?;
        if !text.is_empty() {
            let doc = parse_xml(&text).ok()?;
            let root = doc.root_element();
            if !root.has_tag_name("configuration") {
                return None;
            }
            map.layer(root, &format!("{name}{current}"), &target, pool)?;
        }
    }
    if map.0.values().any(|m| *m == Some(true)) {
        Some(true)
    } else if map.0.values().any(Option::is_none) {
        None
    } else {
        Some(false)
    }
}

fn row(
    site: Node<'_, '_>,
    app: Node<'_, '_>,
    pool: &Pool<'_>,
    mapping: Option<bool>,
    service: &str,
    pids: Option<&Vec<u32>>,
) -> Value {
    let (state, zh, en) = if pids.is_some() {
        ("WORKER", "观察到工作进程", "Worker observed")
    } else if service == "Stopped" {
        ("SERVICE_STOPPED", "W3SVC 已停止", "W3SVC stopped")
    } else {
        ("UNKNOWN", "未确认运行状态", "Runtime unverified")
    };
    let (map, map_zh, map_en) = match mapping {
        Some(true) => (
            "CONFIGURED",
            "检出经典 ASP.NET 映射",
            "Classic ASP.NET mapping found",
        ),
        Some(false) => (
            "NOT_OBSERVED",
            "未见匹配的经典 ASP.NET 映射",
            "No matching classic ASP.NET mapping observed",
        ),
        None => (
            "UNKNOWN",
            "映射或继承关系未核实",
            "Mapping or inheritance unverified",
        ),
    };
    let (advice, advice_en) = match pool.clr {
        "v2.0" => (
            "已配置 CLR 2。核实 .NET 2.0–3.5 依赖及适用更新，停用前先验证迁移。",
            "CLR 2 configured. Review .NET 2.0-3.5 dependencies and updates. Test migration before disabling it.",
        ),
        "v4.0" => (
            "已配置 CLR 4。按实际 .NET 4.x 分支核对适用更新。",
            "CLR 4 configured. Check updates for the installed .NET 4.x branch.",
        ),
        "None" => (
            "无托管代码模式。核实原生映射及其他应用依赖。",
            "No managed code mode. Check native mappings and other application dependencies.",
        ),
        _ => (
            "核实应用池、运行时设置及继承配置。",
            "Check the application pool, runtime and inherited settings.",
        ),
    };
    json!({"SiteId":site.attribute("id").unwrap_or(""), "Site":site.attribute("name").unwrap_or(""),
        "Path":app.attribute("path").unwrap_or(""), "Pool":pool.name, "CLR":pool.clr, "Bits":pool.bits,
        "State":state, "StateZh":zh, "StateEn":en, "WorkerPids":pids.map(Vec::as_slice).unwrap_or_default(),
        "Mapping":map, "MappingZh":map_zh, "MappingEn":map_en, "AdviceZh":advice, "AdviceEn":advice_en})
}

pub(super) fn collect(s: &mut Scan, host: Node<'_, '_>) {
    let Some(sites) = child(host, "sites") else {
        return;
    };
    let service = s.data["W3SVC"].as_str().unwrap_or("").to_string();
    let workers = if !s.options.quick && service == "Running" && !s.expired() {
        pool_workers(
            wmi::WMIConnection::new()
                .and_then(|db| {
                    db.raw_query::<Worker>(
                        "SELECT ProcessId,CommandLine FROM Win32_Process WHERE Name='w3wp.exe'",
                    )
                })
                .unwrap_or_default(),
        )
    } else {
        HashMap::new()
    };
    let mut budget = 16 * MAX_CONFIG;
    let mut count = 0;
    for site in sites.children().filter(|n| n.has_tag_name("site")) {
        for app in site.children().filter(|n| n.has_tag_name("application")) {
            if s.expired() || count >= MAX_APPS {
                s.gap_en(
                    "IIS",
                    "应用依赖检查达到数量或时间上限",
                    "Application inventory reached its count or time limit.",
                );
                return;
            }
            count += 1;
            let pool = pool(host, site, app);
            // Quick mode stays inside applicationHost.config and never
            // assumes that local web.config overrides are absent.
            let evidence = if s.options.quick {
                None
            } else {
                mappings(host, site, app, &pool, |n| local_config(n, &mut budget))
            };
            let pids = workers.get(&pool.name.to_lowercase());
            s.push(
                "Applications",
                row(site, app, &pool, evidence, &service, pids),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_pool_dependencies_and_handlers_follow_shared_fixtures() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../tests/nemes-applications.json")).unwrap();
        let xml = parse_xml(fixture["host"].as_str().unwrap()).unwrap();
        let host = child(xml.root_element(), "system.applicationHost").unwrap();
        let workers = pool_workers(vec![
            Worker {
                pid: 123,
                command: Some(r#"w3wp.exe -ap "Old Pool" -other NEVER_EXPORT"#.into()),
            },
            Worker {
                pid: 234,
                command: Some("w3wp.exe -ap Modern".into()),
            },
            Worker {
                pid: 345,
                command: None,
            },
        ]);
        let mut actual = Vec::new();
        for site in child(host, "sites")
            .unwrap()
            .children()
            .filter(|n| n.has_tag_name("site"))
        {
            for app in site.children().filter(|n| n.has_tag_name("application")) {
                let pool = pool(host, site, app);
                let evidence = mappings(host, site, app, &pool, |n| {
                    let name = child(n, "virtualDirectory")?.attribute("physicalPath")?;
                    (name != "Denied")
                        .then(|| fixture["config"][name].as_str().unwrap_or("").to_string())
                });
                let pids = workers.get(&pool.name.to_lowercase());
                let stopped = row(site, app, &pool, evidence, "Stopped", None);
                assert_eq!(stopped["State"], "SERVICE_STOPPED");
                assert_eq!(stopped["CLR"], pool.clr);
                actual.push(row(site, app, &pool, evidence, "Running", pids));
            }
        }
        assert_eq!(actual.len(), fixture["rows"].as_array().unwrap().len());
        for (i, got) in actual.iter().enumerate() {
            for (key, want) in fixture["rows"][i].as_object().unwrap() {
                assert_eq!(&got[key], want, "application {i} field {key}");
            }
            assert!(!got.to_string().contains("NEVER_EXPORT"));
        }
    }
}
