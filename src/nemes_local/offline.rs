//! A local file never supplies a KB, an expected digest or a command.
//! Match only fixed catalog identities, in the same prerequisite order as downloads.
use super::super::{package_inventory, safe_path, transfer};
use super::{CATALOG, Package, add_commands, candidates, inventory, result, success};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn kind(path: &Path) -> Option<&'static str> {
    super::package_kind(path.file_name()?.to_str()?)
}

fn inputs(path: &Path) -> Result<Vec<PathBuf>> {
    let path = safe_path(path, false)?;
    let mut files = vec![];
    if path.is_dir() {
        for (i, entry) in fs::read_dir(path)?.enumerate() {
            ensure!(
                i < 4096,
                "目录超过 4096 项 / Directory exceeds 4096 entries"
            );
            let entry = entry?;
            let file = entry.path();
            let Some(format) = kind(&file) else {
                continue;
            };
            // A shared directory may contain IIS-check.exe or other tools.
            // Explicitly selected EXEs still get an UNSUPPORTED result.
            if format == "EXE" {
                let meta = entry.metadata()?;
                if !meta.is_file()
                    || !CATALOG
                        .iter()
                        .any(|p| p.kind() == format && p.size == meta.len())
                {
                    continue;
                }
            }
            files.push(file);
            ensure!(
                files.len() <= 128,
                "每批最多 128 个包 / Limit each batch to 128 packages"
            );
        }
        files.sort();
    } else if kind(&path).is_some() {
        files.push(path);
    }
    ensure!(
        !files.is_empty(),
        "请选择 CAB、MSU、EXE 或含有补丁包的本地目录 / Select a CAB, MSU, EXE or local directory containing packages"
    );
    Ok(files)
}

fn payload(base: &Package, kind: &str) -> Option<Package> {
    if base.kind() == kind {
        Some(base.clone())
    } else {
        base.payload().filter(|p| p.kind() == kind)
    }
}

// The file length and extension narrow the candidates only. Any new size
// collision with distinct pins is ambiguous and fails closed.
fn identify(data: &Value, length: u64, kind: &str) -> Option<Package> {
    let mut options = CATALOG
        .iter()
        .filter_map(|p| payload(p, kind))
        .filter(|p| p.size == length);
    let mut selected = options.next()?;
    for p in options {
        if p.sha256 != selected.sha256 || p.digest != selected.digest || p.kb != selected.kb {
            return None;
        }
        if super::find(data, &p.kb)
            .is_some_and(|wanted| wanted.build == p.build && wanted.product == p.product)
        {
            selected = p;
        }
    }
    Some(selected)
}

fn position(data: &Value, items: &[Value], package: &Package) -> Option<(usize, usize)> {
    for (i, item) in items.iter().enumerate() {
        let kb = item["ForKB"].as_str().unwrap_or_default();
        for (j, p) in candidates(data, kb).iter().enumerate() {
            if payload(p, package.kind()).is_some_and(|p| {
                p.kb == package.kb
                    && p.build == package.build
                    && p.product == package.product
                    && p.sha256 == package.sha256
                    && p.digest == package.digest
                    && p.size == package.size
            }) {
                return Some((i, j));
            }
        }
    }
    None
}

fn eligible(items: &[Value], index: usize, p: &Package) -> bool {
    items[index]["State"] == "PLANNED" && super::dependencies_met(p, &items[index], &items[..index])
}

fn check_scope(data: &Value, p: &Package) -> &'static str {
    if !data["Build"].is_number() || !matches!(data["ProductType"].as_u64(), Some(1..=3)) {
        return "CHECK_ONLY";
    }
    if data["Build"] != p.build
        || super::find(data, &p.kb).is_none_or(|base| base.product != p.product)
    {
        return "OTHER_SYSTEM";
    }
    let plan = &data["Decision"]["Plan"];
    if super::list(&plan["CoveredKBs"]).contains(&p.kb.as_str()) {
        "COVERED"
    } else if super::list(&plan["UnverifiedKBs"]).contains(&p.kb.as_str())
        || (data["Elevated"] != true && super::list(&plan["MissingKBs"]).contains(&p.kb.as_str()))
    {
        "REVIEW"
    } else {
        "CHECK_ONLY"
    }
}

fn display_name(file: &Path) -> String {
    file.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                '?'
            } else {
                c
            }
        })
        .collect()
}

pub(crate) fn verify_offline(
    input: Option<&Value>,
    path: &Path,
    mut progress: impl FnMut(String),
) -> Result<Value> {
    let data = input.unwrap_or(&Value::Null);
    let files = inputs(path).context("无法读取本地补丁 / Could not read local packages")?;
    let items = match inventory(data) {
        Ok(mut plan) => {
            plan.prepare(&mut progress);
            plan.items
        }
        Err(_) => vec![],
    };
    import_files(data, files, items, &package_inventory::folder()?, progress)
}

fn import_files(
    data: &Value,
    files: Vec<PathBuf>,
    mut items: Vec<Value>,
    dir: &Path,
    mut progress: impl FnMut(String),
) -> Result<Value> {
    let mut checks = vec![];
    let mut queue = vec![];
    for file in files {
        let meta = safe_path(&file, false)
            .ok()
            .and_then(|p| fs::symlink_metadata(p).ok())
            .filter(|m| m.is_file());
        let Some(package) = meta
            .as_ref()
            .and_then(|m| identify(data, m.len(), kind(&file)?))
        else {
            let code = if meta.is_some() {
                "UNSUPPORTED"
            } else {
                "FAILED"
            };
            checks.push(json!({"Name": display_name(&file), "State":code}));
            continue;
        };
        let pos = position(data, &items, &package).unwrap_or((usize::MAX, usize::MAX));
        queue.push((pos, package.kind() != "CAB", file, package));
    }
    queue.sort_by_key(|(pos, fallback, ..)| (*pos, *fallback));
    let mut copied = false;
    for ((i, _), _, file, p) in queue {
        let kind = p.kind();
        progress(format!(
            "校验本地补丁 / Verifying local package    {} {kind}",
            p.kb
        ));
        let stage = i < items.len() && eligible(&items, i, &p);
        let sha1 = hex::encode_upper(STANDARD.decode(&p.digest)?);
        let (state, name, measured, _, detail) =
            transfer::local_package(&file, stage.then_some(dir), &sha1, &p.sha256, p.size, kind);
        let imported = stage && matches!(state, "CACHED" | "VERIFIED");
        let scope = if imported {
            "IMPORTED"
        } else if i < items.len() && !eligible(&items, i, &p) && items[i]["State"] == "PLANNED" {
            "BLOCKED"
        } else {
            check_scope(data, &p)
        };
        checks.push(
            json!({"Name":display_name(&file),"State":state,"Scope":scope,"KB":p.kb,
            "PackageType":kind,"PackageSize":p.size,"SHA256":measured,"TransferDiagnostic":detail}),
        );
        if imported {
            copied = true;
            let row = &mut items[i];
            row["KB"] = json!(p.kb);
            row["PackageType"] = json!(kind);
            row["PackageSize"] = json!(p.size);
            row["Product"] = json!(p.product);
            row["Build"] = json!(p.build);
            row["State"] = json!(state);
            row["File"] = json!(name);
            row["SHA256"] = json!(measured);
            row["LocationSource"] = json!("Local");
            add_commands(row, dir);
        }
    }
    for i in 0..items.len() {
        if items[i]["State"] == "PLANNED" {
            let blocked = items[i]["ForKB"]
                .as_str()
                .and_then(|kb| super::find(data, kb))
                .is_some_and(|p| !eligible(&items, i, p));
            items[i]["State"] = json!(if blocked { "BLOCKED" } else { "MISSING" });
        }
    }
    let ready = items.iter().all(success) && checks.iter().all(success);
    let mut outcome = result(
        if ready { "READY" } else { "INCOMPLETE" },
        "",
        &items,
        if copied {
            dir.to_str().unwrap_or_default()
        } else {
            ""
        },
    );
    outcome["Source"] = json!("Local");
    outcome["Mode"] = json!("MANUAL");
    outcome["Target"] = json!("Local");
    outcome["LocalChecks"] = Value::Array(checks);
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    #[ignore = "requires the pinned Microsoft EXE from the optional Windows verification workflow"]
    fn kb5138063_real_exe_import() -> Result<()> {
        use super::super::{
            Plan,
            cache::{CachedPatch, link_cached},
        };
        let source = PathBuf::from(std::env::var_os("NEMES_TEST_EXE").unwrap());
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("Packages");
        let data = json!({"Build":28000,"ProductType":1,"Net35":true,
            "Decision":{"Plan":{"MissingKBs":"KB5138063"}},
            "Remediation":[{"KB":"KB5138063","State":"MISSING"}]});
        let plan = || Plan {
            data: &data,
            inventory: [("KB5138063".to_owned(), "ABSENT")].into(),
            ssu: None,
            items: vec![],
            needs: vec![],
        };
        let mut initial = plan();
        initial.prepare(|_| {});
        let imported = import_files(&data, inputs(&source)?, initial.items, &dir, |_| {})?;
        let row = &imported["Items"][0];
        assert_eq!(row["State"], "VERIFIED", "{imported}");
        assert_eq!(row["PackageType"], "EXE");
        assert_eq!(
            row["File"],
            "5DDD304A7D1CEB5F0D5DF3BA0D954EA1A356A546A50D3C3EC7E120D99014765A.exe"
        );
        let mut fresh = data.clone();
        fresh["Downloads"] = plan().preview(Some(&dir), |_| {});
        link_cached(&mut fresh);
        assert_eq!(fresh["Downloads"]["Items"][0]["State"], "CACHED");
        let command = CachedPatch::for_row(&fresh, 0)?.install_command(&dir)?;
        let path = super::super::manual_package_path(row, &dir).unwrap();
        assert_eq!(command, format!("& '{path}'"));
        assert_eq!(row["InstallCommand"], command);
        println!("Microsoft EXE imported and reverified from disk. Only checked command text.");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "requires the pinned Microsoft CAB from the optional Windows verification workflow"]
    fn kb5137299_real_cab_import() -> Result<()> {
        let source = PathBuf::from(std::env::var_os("NEMES_TEST_CAB").unwrap());
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("Packages");
        let data =
            json!({"Build":26300,"ProductType":1,"Decision":{"Plan":{"MissingKBs":"KB5137299"}}});
        for state in ["VERIFIED", "CACHED"] {
            let mut plan = super::super::Plan {
                data: &data,
                inventory: [("KB5137299".to_owned(), "ABSENT")].into(),
                ssu: None,
                items: vec![],
                needs: vec![],
            };
            plan.prepare(|_| {});
            let value = import_files(&data, inputs(&source)?, plan.items, &dir, |_| {})?;
            let row = &value["Items"][0];
            assert_eq!(value["State"], "READY", "{value}");
            assert_eq!(value["LocalChecks"][0]["Scope"], "IMPORTED");
            assert_eq!(row["State"], state);
            assert_eq!(row["PackageType"], "CAB");
            assert_eq!(
                row["File"],
                "8D24EB435883469C0BF203FD992C9F7AAA786E4DB3883414D94B21434129FF08.cab"
            );
            assert!(
                row["PrecheckCommand"]
                    .as_str()
                    .unwrap()
                    .contains("Get-PackageInfo")
            );
            assert!(
                row["InstallCommand"]
                    .as_str()
                    .unwrap()
                    .contains("/NoRestart")
            );
        }
        // Simulate a fresh launch with only the on-disk package and a new
        // host assessment. No earlier result.json or download state survives.
        use super::super::{
            Order, Plan, WsusOptions,
            cache::{CachedPatch, link_cached},
            stage,
        };
        let plan = || Plan {
            data: &data,
            inventory: [("KB5137299".to_owned(), "ABSENT")].into(),
            ssu: None,
            items: vec![],
            needs: vec![],
        };
        let mut fresh = data.clone();
        fresh["Remediation"] = json!([{"KB":"KB5137299","State":"MISSING"}]);
        fresh["Downloads"] = plan().preview(Some(&dir), |_| {});
        link_cached(&mut fresh);
        assert_eq!(fresh["Downloads"]["State"], "READY");
        assert_eq!(fresh["Remediation"][0]["State"], "MISSING");
        let patch = CachedPatch::for_row(&fresh, 0)?;
        let command = patch.install_command(&dir)?;
        assert!(command.contains("dism.exe") && command.contains("/NoRestart"));
        assert!(command.contains(fresh["Downloads"]["Items"][0]["File"].as_str().unwrap()));
        assert!(!command.contains(['\r', '\n']) && !command.starts_with('#'));
        let outcome = stage(
            "https://wsus.example.test:8531",
            &dir,
            Order::Missing(plan()),
            WsusOptions::default(),
            |_| {},
            |_| panic!("cache hit queried WSUS"),
            |_, _| panic!("cache hit downloaded again"),
        );
        assert_eq!(outcome["Items"][0]["State"], "CACHED");
        assert_eq!(outcome["Directory"], dir.to_str().unwrap());
        // A byte changed between scan and copy must suppress the command,
        // even with the same name, size and extension.
        let file = dir.join(outcome["Items"][0]["File"].as_str().unwrap());
        std::io::Write::write_all(
            &mut std::fs::OpenOptions::new().write(true).open(&file)?,
            b"X",
        )?;
        let error = patch.install_command(&dir).unwrap_err();
        assert!(CachedPatch::invalid_content(&error));
        fresh["Downloads"] = plan().preview(Some(&dir), |_| {});
        assert_eq!(fresh["Downloads"]["State"], "PLANNED");
        link_cached(&mut fresh);
        assert!(fresh["Remediation"][0]["CachedPackage"].is_null());
        std::fs::remove_file(file)?;
        assert!(patch.check_path(&dir).is_err());
        println!(
            "Restart cache verified, one CAB command rebuilt, no WSUS request, modified and deleted files rejected."
        );
        Ok(())
    }

    #[test]
    fn local_identity_is_unambiguous_and_never_guessed_from_filename() {
        assert_eq!(kind(Path::new("x.CaB")), Some("CAB"));
        assert_eq!(kind(Path::new("x.MSU.exe")), Some("EXE"));
        assert_eq!(kind(Path::new("x.exe.part")), None);
        assert!(identify(&Value::Null, 0, "CAB").is_none());
        for p in CATALOG.iter() {
            let data = json!({"Build":p.build,"ProductType":if p.product=="Server" {3} else {1}});
            for item in [Some(p.clone()), p.payload()].into_iter().flatten() {
                let pin = identify(&data, item.size, item.kind()).unwrap();
                assert_eq!(
                    (pin.kb, pin.sha256, pin.product, pin.build),
                    (item.kb, item.sha256, item.product, item.build)
                );
            }
        }
    }

    #[test]
    fn exe_import_requires_the_pinned_format_and_target() -> Result<()> {
        let data = json!({"Build":28000,"ProductType":1,"Net35":true});
        let package = super::super::find(&data, "KB5138063").unwrap();
        assert_eq!(kind(Path::new("DotNet35Setup.ExE")), Some("EXE"));
        let pin = identify(&data, package.size, "EXE").unwrap();
        assert_eq!(pin.kb, "KB5138063");
        for wrong in ["CAB", "MSU"] {
            assert!(identify(&data, package.size, wrong).is_none());
        }
        let plan = [json!({"ForKB":"KB5138063","State":"PLANNED"})];
        assert_eq!(position(&data, &plan, &pin), Some((0, 0)));
        assert_eq!(
            position(&json!({"Build":14393,"ProductType":3}), &plan, &pin),
            None
        );

        let tmp = tempfile::tempdir()?;
        let other = tmp.path().join("IIS-check.exe");
        let exe = tmp.path().join("DotNet35Setup.exe");
        fs::write(&other, b"unrelated")?;
        fs::File::create(&exe)?.set_len(package.size)?;
        assert_eq!(inputs(tmp.path())?, [exe]);
        let dir = tmp.path().join("Packages");
        let result = import_files(&data, inputs(&other)?, plan.to_vec(), &dir, |_| {})?;
        assert_eq!(result["LocalChecks"][0]["State"], "UNSUPPORTED");
        assert_eq!(result["Items"][0]["State"], "MISSING");
        assert!(result["Items"][0]["InstallCommand"].is_null());
        assert!(!dir.exists());
        Ok(())
    }

    #[test]
    fn server_2016_offline_import_waits_for_a_required_servicing_stack() {
        let data = json!({"Build":14393,"ProductType":3});
        let update = super::super::find(&data, "KB5143581").unwrap();
        let mut items = [
            json!({"ForKB":"KB5134638","State":"PLANNED"}),
            json!({"ForKB":"KB5062560","State":"INSTALLED"}),
            json!({"ForKB":"KB5143581","State":"PLANNED","RequiredSSU":"KB5134638"}),
        ];
        assert!(!eligible(&items, 2, update));
        items[0]["State"] = json!("VERIFIED");
        assert!(eligible(&items, 2, update));
    }

    #[test]
    fn offline_matches_only_planned_host_and_respects_dependencies() {
        let data = json!({"Build":20348,"ProductType":3});
        let p = super::super::find(&data, "KB5143584").unwrap();
        assert_eq!(check_scope(&Value::Null, p), "CHECK_ONLY");
        assert_eq!(
            check_scope(&json!({"Build":20348,"ProductType":1}), p),
            "OTHER_SYSTEM"
        );
        assert_eq!(
            check_scope(
                &json!({"Build":20348,"ProductType":3,"Decision":{"Plan":{"CoveredKBs":"KB5143584"}}}),
                p
            ),
            "COVERED"
        );
        let mut items = vec![
            json!({"ForKB":"KB5062572","State":"PLANNED"}),
            json!({"ForKB":p.kb,"State":"PLANNED"}),
        ];
        assert_eq!(position(&data, &items, p), Some((1, 0)));
        assert_eq!(position(&data, &items, &p.payload().unwrap()), Some((1, 0)));
        assert_eq!(
            position(&json!({"Build":20348,"ProductType":1}), &items, p),
            None
        );
        assert!(!eligible(&items, 1, p));
        items[0]["State"] = json!("CACHED");
        assert!(eligible(&items, 1, p));
        items[1]["State"] = json!("VERIFIED");
        assert!(!eligible(&items, 1, p));
    }
}
