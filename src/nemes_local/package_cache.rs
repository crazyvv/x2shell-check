//! Read-only lookup in the EXE's Packages directory. No manifest or report
//! is used as proof that a previously downloaded file is still trusted.
use super::super::{safe_path, transfer};
use super::{Package, PreparedOrder, add_commands};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::path::Path;

fn variants<'a>(packages: &'a [&Package]) -> impl Iterator<Item = Package> + 'a {
    packages
        .iter()
        .flat_map(|base| base.payload().into_iter().chain([(*base).clone()]))
}

fn filename(p: &Package) -> String {
    format!(
        "{}.{}",
        p.sha256.to_ascii_uppercase(),
        p.kind().to_ascii_lowercase()
    )
}

fn present(dir: &Path, p: &Package) -> bool {
    safe_path(&dir.join(filename(p)), false)
        .ok()
        .and_then(|path| std::fs::symlink_metadata(path).ok())
        .is_some_and(|m| m.is_file() && m.len() == p.size)
}

fn verify(dir: &Path, p: &Package) -> bool {
    let Ok(digest) = STANDARD.decode(&p.digest) else {
        return false;
    };
    if digest.len() != 20 {
        return false;
    }
    let (state, _, measured, _, _) = transfer::local_package(
        &dir.join(filename(p)),
        None,
        &hex::encode_upper(digest),
        &p.sha256,
        p.size,
        p.kind(),
    );
    state == "VERIFIED" && measured.eq_ignore_ascii_case(&p.sha256)
}

fn record(item: &mut Value, p: &Package, dir: &Path) {
    item["KB"] = json!(p.kb);
    item["State"] = json!("CACHED");
    item["Product"] = json!(p.product);
    item["Build"] = json!(p.build);
    item["PackageType"] = json!(p.kind());
    item["PackageSize"] = json!(p.size);
    item["File"] = json!(filename(p));
    item["SHA256"] = json!(p.sha256.to_ascii_uppercase());
    item["LocationSource"] = json!("Local");
    add_commands(item, dir);
}

// This check never creates directories, follows server-supplied file names,
// or treats .part files and matching sizes as proof of a completed download.
pub(super) fn restore_file(
    item: &mut Value,
    p: &Package,
    dir: &Path,
    progress: &mut impl FnMut(String),
) -> bool {
    if !present(dir, p) {
        return false;
    }
    progress(format!(
        "复核本地补丁 / Checking local package    {} {}",
        p.kb,
        p.kind()
    ));
    if !verify(dir, p) {
        // A later transport failure must not keep this exact file marked
        // downloaded. Do not revoke a different KB or the other format.
        let mut rejected = item["RejectedCacheFiles"].take();
        if !rejected.is_array() {
            rejected = json!([]);
        }
        rejected.as_array_mut().unwrap().push(json!(filename(p)));
        item["RejectedCacheFiles"] = rejected;
        return false;
    }
    record(item, p, dir);
    true
}

impl PreparedOrder {
    pub(super) fn restore(&mut self, dir: &Path, mut progress: impl FnMut(String)) -> bool {
        if !dir.is_dir() {
            return false;
        }
        let mut hit = false;
        for (item, candidates) in self.items.iter_mut().zip(&self.choices) {
            if item["State"] == "PLANNED"
                && variants(candidates).any(|p| restore_file(item, &p, dir, &mut progress))
            {
                hit = true;
            }
        }
        hit
    }
}

#[cfg(any(feature = "desktop", test))]
mod desktop {
    use super::super::{candidates, missing_row};
    use super::*;
    use anyhow::{Context, Result, ensure};

    // A completed operation might be a pre-staging request for another OS.
    // Never link its command text, path or even the KB number alone to a row.
    fn matching(data: &Value, kb: &str, item: &Value) -> Option<Package> {
        if !matches!(item["State"].as_str(), Some("CACHED" | "VERIFIED")) {
            return None;
        }
        variants(&candidates(data, kb)).find(|p| {
            item["KB"] == p.kb
                && item["Build"] == p.build
                && item["Product"] == p.product
                && item["PackageType"] == p.kind()
                && item["File"] == filename(p)
                && item["SHA256"]
                    .as_str()
                    .is_some_and(|h| h.eq_ignore_ascii_case(&p.sha256))
        })
    }

    // Only called with the live scan and the built-in transfer/verification worker's outcome.
    // Independent per-KB actions must not lose the results of earlier downloads.
    pub(crate) fn link_cached(data: &mut Value) {
        let Some(rows) = data["Remediation"].as_array() else {
            return;
        };
        for index in 0..rows.len() {
            let row = &data["Remediation"][index];
            let Some(kb) = missing_row(data, row) else {
                if let Some(fields) = data["Remediation"][index].as_object_mut() {
                    fields.remove("CachedPackage");
                }
                continue;
            };
            let items = data["Downloads"]["Items"].as_array().into_iter().flatten();
            let package = items.clone().find_map(|item| matching(data, kb, item));
            if let Some(p) = package {
                data["Remediation"][index]["CachedPackage"] = json!({
                    "State":"CACHED", "KB":p.kb, "Build":p.build, "Product":p.product,
                    "SHA256":p.sha256, "File":filename(&p), "PackageType":p.kind()
                });
            } else if let Some(file) = row["CachedPackage"]["File"].as_str()
                && items
                    .flat_map(|i| i["RejectedCacheFiles"].as_array().into_iter().flatten())
                    .any(|rejected| rejected == file)
            {
                data["Remediation"][index]
                    .as_object_mut()
                    .unwrap()
                    .remove("CachedPackage");
            }
        }
    }

    const GONE: &str = "本地补丁不存在或校验失败，请重新扫描。 / Local package missing or invalid. Rescan this device.";
    #[derive(Debug)]
    struct InvalidContent;
    impl std::fmt::Display for InvalidContent {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(GONE)
        }
    }
    impl std::error::Error for InvalidContent {}

    pub(crate) struct CachedPatch(Package);
    impl CachedPatch {
        pub(crate) fn for_row(data: &Value, index: usize) -> Result<Self> {
            let row = &data["Remediation"][index];
            let kb = missing_row(data, row).context(GONE)?;
            Ok(Self(
                matching(data, kb, &row["CachedPackage"]).context(GONE)?,
            ))
        }

        pub(crate) fn check_path(&self, dir: &Path) -> Result<()> {
            ensure!(present(dir, &self.0), GONE);
            Ok(())
        }

        pub(crate) fn invalid_content(err: &anyhow::Error) -> bool {
            err.is::<InvalidContent>()
        }

        pub(crate) fn install_command(&self, dir: &Path) -> Result<String> {
            if !present(dir, &self.0) || !verify(dir, &self.0) {
                return Err(InvalidContent.into());
            }
            // Derive the single PowerShell command from the trusted catalog.
            let mut item = json!({});
            record(&mut item, &self.0, dir);
            let text = item["InstallCommand"]
                .as_str()
                .context("无法安全引用文件路径 / Cannot quote this package path safely")?;
            Ok(text.to_owned())
        }
    }
}
#[cfg(any(feature = "desktop", test))]
pub(crate) use desktop::{CachedPatch, link_cached};

#[cfg(test)]
mod tests {
    use super::super::find;
    use super::*;

    fn scan() -> Value {
        json!({"Build":26300,"ProductType":1,"Elevated":true,
            "Decision":{"Plan":{"MissingKBs":"KB5137299, KB5143579"}},
            "Remediation":[{"KB":"KB5137299","State":"MISSING"},{"KB":"KB5143579","State":"MISSING"}]})
    }

    #[test]
    fn cache_links_verified_local_cab_and_superseding_msu_across_operations() {
        let dir = tempfile::tempdir().unwrap();
        let mut data = scan();
        let base = find(&data, "KB5137299").unwrap();
        let mut item = json!({});
        record(&mut item, &base.payload().unwrap(), dir.path());
        item["State"] = json!("VERIFIED");
        item["InstallCommand"] = json!("untrusted");
        data["Downloads"] = json!({"Items":[item]});
        link_cached(&mut data);
        assert!(CachedPatch::for_row(&data, 0).is_ok());
        assert!(CachedPatch::for_row(&data, 1).is_err());
        assert!(data["Remediation"][0]["CachedPackage"]["InstallCommand"].is_null());

        let replacement = find(&data, "KB5143899").unwrap();
        record(&mut item, replacement, dir.path());
        data["Downloads"] = json!({"Items":[item]});
        link_cached(&mut data);
        let rows = &data["Remediation"];
        assert_eq!(rows[0]["CachedPackage"]["PackageType"], "CAB");
        assert_eq!(rows[1]["CachedPackage"]["PackageType"], "MSU");
        assert_eq!(rows[1]["CachedPackage"]["KB"], "KB5143899");
        assert_eq!(rows[1]["State"], "MISSING");
        assert_eq!(data["Decision"], scan()["Decision"]);
        let patch = CachedPatch::for_row(&data, 1).unwrap();
        assert!(patch.check_path(dir.path()).is_err());
        let error = patch.install_command(dir.path()).unwrap_err();
        assert!(CachedPatch::invalid_content(&error));
        data["Downloads"] =
            json!({"Items":[{"State":"HASH_ERROR","RejectedCacheFiles":[filename(base)]}]});
        link_cached(&mut data);
        assert!(CachedPatch::for_row(&data, 0).is_ok()); // Only the MSU failed.
        data["Downloads"] = json!({"Items":[{"State":"HASH_ERROR","RejectedCacheFiles":[filename(&base.payload().unwrap())]}]});
        link_cached(&mut data);
        assert!(CachedPatch::for_row(&data, 0).is_err());
        assert!(CachedPatch::for_row(&data, 1).is_ok());
    }

    #[test]
    fn prerequisite_cache_links_only_to_a_current_missing_dependency() {
        let dir = tempfile::tempdir().unwrap();
        for (build, target, kb, recommended) in [
            (17763, "KB5143582", "KB5005112", false),
            (17763, "KB5143582", "KB5062557", false),
            (14393, "KB5143581", "KB5134638", true),
        ] {
            let mut data = json!({"Build":build,"ProductType":3,"Elevated":true,
                "Decision":{"Plan":{"KBs":target,"MissingKBs":target}},
                "Remediation":[{"KB":kb,"State":"MISSING","Prerequisite":true,"Recommended":recommended},
                    {"KB":target,"State":"MISSING"}]});
            let mut item = json!({});
            record(&mut item, find(&data, kb).unwrap(), dir.path());
            data["Downloads"] = json!({"RequestedKB":kb,"Items":[item]});
            link_cached(&mut data);
            let patch = CachedPatch::for_row(&data, 0).unwrap();
            assert!(patch.install_command(dir.path()).is_err()); // Metadata alone cannot authorize use.
            assert!(CachedPatch::for_row(&data, 1).is_err());
            assert_eq!(data["Remediation"][0]["CachedPackage"]["KB"], kb);
            assert_eq!(data["Remediation"][0]["Recommended"], recommended);
            assert_eq!(data["Decision"]["Plan"]["MissingKBs"], target);
            let mut pending = data.clone();
            pending["Remediation"][0]["State"] = json!("PENDING");
            assert!(CachedPatch::for_row(&pending, 0).is_err());
            link_cached(&mut pending);
            assert!(pending["Remediation"][0]["CachedPackage"].is_null());
            data["Decision"]["Plan"]["MissingKBs"] = json!("");
            assert!(CachedPatch::for_row(&data, 0).is_err());
            link_cached(&mut data);
            assert!(data["Remediation"][0]["CachedPackage"].is_null());
        }
    }

    #[test]
    fn cached_exe_keeps_its_format_and_requires_reverification() {
        let dir = tempfile::tempdir().unwrap();
        let mut data = json!({"Build":28000,"ProductType":1,"Net35":true,
            "Decision":{"Plan":{"MissingKBs":"KB5138063"}},
            "Remediation":[{"KB":"KB5138063","State":"MISSING"}]});
        let exe = find(&data, "KB5138063").unwrap();
        let mut item = json!({});
        record(&mut item, exe, dir.path());
        assert_eq!(item["PackageType"], "EXE");
        assert_eq!(item["File"], format!("{}.exe", exe.sha256));
        let path = super::super::manual_package_path(&item, dir.path()).unwrap();
        assert_eq!(item["InstallCommand"], format!("& '{path}'"));
        data["Downloads"] = json!({"Items":[item]});
        link_cached(&mut data);
        let patch = CachedPatch::for_row(&data, 0).unwrap();
        let err = patch.install_command(dir.path()).unwrap_err();
        assert!(CachedPatch::invalid_content(&err));
        data["Remediation"][0]["CachedPackage"]["PackageType"] = json!("MSU");
        assert!(CachedPatch::for_row(&data, 0).is_err());
    }

    #[test]
    fn reject_wrong_host_unverified_and_misnamed_package_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let mut item = json!({});
        record(&mut item, find(&scan(), "KB5137299").unwrap(), dir.path());
        for (field, bad) in [
            ("Build", json!(26100)),
            ("Product", json!("Server")),
            ("File", json!("KB5137299.msu")),
            ("PackageType", json!("CAB")),
            ("SHA256", json!("0".repeat(64))),
            ("State", json!("PLANNED")),
            ("State", json!("HASH_ERROR")),
            ("State", json!("SIGNATURE_ERROR")),
        ] {
            let mut data = scan();
            let mut wrong = item.clone();
            wrong[field] = bad;
            data["Downloads"] = json!({"Items":[wrong]});
            link_cached(&mut data);
            assert!(data["Remediation"][0]["CachedPackage"].is_null(), "{field}");
        }
        for state in ["REGISTERED", "REVIEW"] {
            let mut data = scan();
            data["Remediation"][0]["State"] = json!(state);
            data["Downloads"] = json!({"Items":[item]});
            link_cached(&mut data);
            assert!(data["Remediation"][0]["CachedPackage"].is_null());
        }
    }

    #[test]
    fn offline_discovery_never_creates_the_folder_or_accepts_partial_files() {
        use super::super::{Order, Plan, prepare_order};
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("Packages");
        let mut data = scan();
        data["Decision"]["Plan"]["MissingKBs"] = json!("KB5137299");
        let plan = Plan {
            data: &data,
            inventory: [("KB5137299".to_owned(), "ABSENT")].into(),
            ssu: None,
            items: vec![],
            needs: vec![],
        };
        let mut order = prepare_order(Order::Missing(plan), |_| {});
        assert!(!order.restore(&dir, |_| panic!("no file")));
        assert!(!dir.exists());
        std::fs::create_dir(&dir).unwrap();
        let p = find(&data, "KB5137299").unwrap();
        for name in [
            filename(p),
            filename(&p.payload().unwrap()),
            format!(".{}.part", p.sha256),
        ] {
            std::fs::write(dir.join(name), b"truncated").unwrap();
        }
        assert!(!order.restore(&dir, |_| panic!("partial file")));
        assert_eq!(order.items[0]["State"], "PLANNED");
    }
}
