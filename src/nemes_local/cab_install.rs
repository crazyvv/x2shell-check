//! CAB servicing is separate from discovery and download. The desktop calls
//! this only after confirmation. Never parse or execute a displayed command.
use super::{CATALOG, Package};
use serde_json::{Value, json};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Installed,
    AlreadyInstalled,
    Reboot,
    Blocked,
    Failed,
}

fn downloaded_cabs(
    download: &Value,
    build: u64,
    product: &str,
    folder: &Path,
) -> Option<Vec<&'static Package>> {
    if download["State"] != "READY"
        || download["CabInstall"]["Requested"] == true
        || download["Directory"].as_str()? != folder.to_str()?
    {
        return None;
    }
    let mut packages = Vec::<&Package>::new();
    for item in download["Items"].as_array()? {
        if item["State"] == "INSTALLED" {
            continue;
        }
        if !matches!(item["State"].as_str(), Some("VERIFIED" | "CACHED"))
            || item["Build"] != build
            || item["Product"] != product
        {
            return None;
        }
        if item["PackageType"] == "MSU" {
            continue;
        }
        let p = CATALOG
            .iter()
            .find(|p| p.build == build && p.product == product && item["KB"] == p.kb)?;
        let cab = p.wsus_payload.as_ref()?;
        if item["PackageType"] != "CAB"
            || item["CabOffered"] != true
            || item["CabMissing"] == true
            || !cab.name.to_ascii_lowercase().ends_with(".cab")
            || item["PackageSize"] != cab.size
            || item["SHA256"] != cab.sha256
            || item["File"] != format!("{}.cab", cab.sha256)
            || !matches!(item["ForKB"].as_str(), Some(k) if k==p.kb || p.supersedes.as_deref()==Some(k))
        {
            return None;
        }
        if !packages.iter().any(|known| known.kb == p.kb) {
            packages.push(p);
        }
    }
    (!packages.is_empty()).then_some(packages)
}

enum Applicability {
    Applicable,
    AlreadyInstalled,
    Blocked,
}

fn preflight(output: &str) -> Applicability {
    let values = |field: &'static str| {
        output
            .lines()
            .filter_map(move |line| {
                let (key, value) = line.split_once(':')?;
                key.trim().eq_ignore_ascii_case(field).then(|| value.trim())
            })
            .collect::<Vec<_>>()
    };
    let applicable = values("Applicable");
    let state = values("State");
    if state.len() > 1 || applicable.len() > 1 {
        return Applicability::Blocked;
    }
    if let [name] = state.as_slice() {
        if name.eq_ignore_ascii_case("Installed") {
            return Applicability::AlreadyInstalled;
        }
        if !name.eq_ignore_ascii_case("Not Present") {
            return Applicability::Blocked;
        }
    }
    // A positive test allows the caller to run Add-Package. No other output
    // or localized/free-form message is taken as proof of applicability.
    if matches!(applicable.as_slice(), [v] if v.eq_ignore_ascii_case("Yes")) {
        Applicability::Applicable
    } else {
        Applicability::Blocked
    }
}

struct Step {
    status: Status,
    code: Option<u32>,
    reason: &'static str,
    english: &'static str,
}

impl Step {
    fn blocked(reason: &'static str, english: &'static str) -> Self {
        Self {
            status: Status::Blocked,
            code: None,
            reason,
            english,
        }
    }
    fn already() -> Self {
        Self {
            status: Status::AlreadyInstalled,
            code: None,
            reason: "当前已安装或已覆盖，跳过",
            english: "Already installed or covered. Skipped.",
        }
    }
}

fn service(
    mut run: impl FnMut(bool) -> Option<(u32, String)>,
    mut pending: impl FnMut() -> bool,
) -> Step {
    let Some((code, info)) = run(false) else {
        return Step::blocked("无法启动 DISM 预检", "Could not start DISM preflight.");
    };
    if code != 0 {
        return Step {
            code: Some(code),
            ..Step::blocked(
                "DISM 预检失败，请核对完整 MSU 和前置包",
                "DISM preflight failed. Check the full MSU and prerequisites.",
            )
        };
    }
    match preflight(&info) {
        Applicability::AlreadyInstalled => return Step::already(),
        Applicability::Applicable => (),
        Applicability::Blocked => {
            return Step::blocked(
                "DISM 未确认本机适用，请核对完整 MSU 和前置包",
                "DISM did not confirm applicability. Check the full MSU and prerequisites.",
            );
        }
    }
    if pending() {
        return Step::blocked(
            "存在待重启标志或状态不可读，请先核对",
            "A restart is pending or restart status is unavailable.",
        );
    }
    let Some((code, _)) = run(true) else {
        return Step {
            status: Status::Failed,
            code: None,
            reason: "无法执行 DISM 安装",
            english: "Could not run DISM installation.",
        };
    };
    let (status, reason, english) = match code {
        0 if !pending() => (
            Status::Installed,
            "DISM 已成功处理",
            "DISM completed successfully.",
        ),
        0 | 3010 => (
            Status::Reboot,
            "安装成功，需要手动重启",
            "Installed. Restart the computer manually.",
        ),
        _ => (
            Status::Failed,
            "DISM 安装失败，请核对 DISM 日志",
            "Installation failed. Check the DISM log.",
        ),
    };
    Step {
        status,
        reason,
        english,
        code: Some(code),
    }
}

fn install_queue(packages: &[&Package], mut apply: impl FnMut(&Package) -> Step) -> Value {
    let mut items = Vec::new();
    let mut state = "COMPLETED";
    for p in packages {
        let step = apply(p);
        let item = match step.status {
            Status::AlreadyInstalled => "ALREADY_INSTALLED",
            Status::Installed => "INSTALLED",
            Status::Reboot => "REBOOT_REQUIRED",
            Status::Blocked => "BLOCKED",
            Status::Failed => "FAILED",
        };
        items.push(json!({"KB":p.kb,"State":item,"Message":step.reason,"MessageEn":step.english,"ExitCode":step.code}));
        if !matches!(step.status, Status::Installed | Status::AlreadyInstalled) {
            state = item;
            break;
        }
    }
    let (zh, en) = match state {
        "COMPLETED" => (
            "CAB 处理完毕。请重新扫描核实结果。",
            "CAB processing finished. Scan again to verify.",
        ),
        "REBOOT_REQUIRED" => (
            "请按计划手动重启后重新扫描，剩余包已暂停。",
            "Restart manually and scan again. Remaining packages paused.",
        ),
        "BLOCKED" => (
            "CAB 安装已停止，请核对明细。",
            "CAB installation stopped. Review the details.",
        ),
        _ => (
            "CAB 安装失败，请核对退出码及 DISM 日志。",
            "CAB installation failed. Check the exit code and DISM log.",
        ),
    };
    json!({"Requested":true,"State":state,"Message":zh,"MessageEn":en,"Items":items})
}

#[cfg(all(windows, feature = "desktop"))]
mod native {
    use super::super::super::{
        host, package_inventory, reg_dword, reg_exists, reg_string, safe_path, transfer,
        windows_directory,
    };
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::{
        os::windows::process::CommandExt,
        path::PathBuf,
        process::{Command, Stdio},
    };

    const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    fn plan(downloads: &Value) -> Option<(PathBuf, Vec<&'static Package>)> {
        if !host::is_admin() || !package_inventory::x64() {
            return None;
        }
        let dir = package_inventory::folder().ok()?;
        let build = reg_string(NT, "CurrentBuildNumber")?.parse().ok()?;
        let product = match reg_string(
            r"SYSTEM\CurrentControlSet\Control\ProductOptions",
            "ProductType",
        )?
        .to_ascii_lowercase()
        .as_str()
        {
            "winnt" => "Client",
            "lanmannt" | "servernt" => "Server",
            _ => return None,
        };
        let cabs = downloaded_cabs(downloads, build, product, &dir)?;
        Some((dir, cabs))
    }

    pub(crate) fn cab_install_prompt(downloads: &Value) -> Option<String> {
        let (_, packages) = plan(downloads)?;
        let list = packages
            .iter()
            .map(|p| p.kb.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        Some(format!(
            "确认在本机安装以下 CAB？\r\nInstall these CAB packages on this computer?\r\n\r\n{list}\r\n\r\n将重新核验签名、哈希和适用性。安装会修改本机系统，可能中断服务。遇到错误或需要重启时停止。不会安装 MSU 或自动重启。\r\nSignatures, hashes and applicability will be rechecked. Servicing changes Windows and may interrupt services. Processing stops on errors or a required restart. MSUs are skipped. No automatic restart."
        ))
    }

    // PendingFileRenameOperations can reflect unrelated application work.
    fn pending() -> bool {
        [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        ]
        .iter()
        .any(|key| reg_exists(key).unwrap_or(true))
    }

    fn apply(dir: &Path, package: &Package) -> Step {
        let Some(cab) = package.wsus_payload.as_ref() else {
            return Step::blocked("未匹配内置 CAB 清单", "Missing CAB catalog entry.");
        };
        let path = dir.join(format!("{}.cab", cab.sha256));
        let Some(_guards) = STANDARD.decode(&cab.digest).ok().and_then(|digest| {
            transfer::lock_cab(&path, &hex::encode(digest), &cab.sha256, cab.size).ok()
        }) else {
            return Step::blocked(
                "CAB 路径、签名或哈希复核失败",
                "CAB path, signature or hash recheck failed.",
            );
        };
        if pending() {
            return Step::blocked(
                "存在待重启标志或状态不可读，请先核对",
                "A restart is pending or restart status is unavailable.",
            );
        }
        let catalog = CATALOG
            .iter()
            .filter(|p| p.build == package.build && p.product == package.product)
            .collect::<Vec<_>>();
        let keys = catalog.iter().map(|p| p.kb.clone()).collect::<Vec<_>>();
        let Ok(states) = package_inventory::states(&keys) else {
            return Step::blocked(
                "本机更新清单读取失败",
                "Cannot read local update inventory.",
            );
        };
        let covered = |p: &Package| {
            match states.get(&p.kb) {
                Some(&"INSTALLED") => return true,
                Some(&"ABSENT") => (),
                _ => return false,
            }
            p.minimum_ubr
                .is_some_and(|n| reg_dword(NT, "UBR").is_some_and(|u| u as u64 >= n))
                || p.minimum_ssu
                    .is_some_and(|n| package_inventory::ssu(p.build).is_some_and(|v| v >= n))
                || catalog.iter().any(|alt| {
                    alt.supersedes.as_deref() == Some(&p.kb)
                        && states.get(&alt.kb) == Some(&"INSTALLED")
                })
        };
        if covered(package) {
            return Step::already();
        }
        if states.get(&package.kb) != Some(&"ABSENT")
            || !package
                .prerequisites
                .iter()
                .all(|kb| catalog.iter().any(|p| p.kb == *kb && covered(p)))
        {
            return Step::blocked(
                "请核对本机更新状态或先安装前置包",
                "Check local servicing status and install any missing prerequisites first.",
            );
        }

        let Some(sys) = windows_directory()
            .ok()
            .and_then(|w| safe_path(&w.join("System32"), false).ok())
        else {
            return Step::blocked("系统目录不可用", "System directory unavailable.");
        };
        let Ok(dism) = safe_path(&sys.join("dism.exe"), false) else {
            return Step::blocked("系统 DISM 不可用", "System DISM unavailable.");
        };
        let mut argument = std::ffi::OsString::from("/PackagePath:");
        argument.push(path);
        service(
            |install| {
                let mut command = Command::new(&dism);
                command
                    .current_dir(&sys)
                    .creation_flags(0x08000000)
                    .stdin(Stdio::null())
                    .args(["/English", "/Online"]);
                if install {
                    let result = command
                        .arg("/Add-Package")
                        .arg(&argument)
                        .args(["/Quiet", "/NoRestart"])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .ok()?;
                    Some((result.code()? as u32, String::new()))
                } else {
                    let result = command
                        .arg("/Get-PackageInfo")
                        .arg(&argument)
                        .output()
                        .ok()?;
                    Some((
                        result.status.code()? as u32,
                        String::from_utf8_lossy(&result.stdout).into_owned(),
                    ))
                }
            },
            pending,
        )
    }

    pub(crate) fn install_cabs(mut downloads: Value, mut progress: impl FnMut(String)) -> Value {
        downloads["CabInstall"] = match plan(&downloads) {
            None => json!({"Requested":true,"State":"BLOCKED","Items":[],
                "Message":"请核对管理员权限、当前本机版本和已下载的 CAB，请勿跨系统安装。",
                "MessageEn":"Check elevation, the local OS and CAB downloads. Do not install packages for another system."}),
            Some((dir, packages)) => install_queue(&packages, |p| {
                progress(format!(
                    "正在复核并安装 {} / Checking and installing {}",
                    p.kb, p.kb
                ));
                apply(&dir, p)
            }),
        };
        downloads
    }
}
#[cfg(all(windows, feature = "desktop"))]
pub(crate) use native::{cab_install_prompt, install_cabs};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_target_and_verified_filename_must_match_the_local_catalog() {
        let package = CATALOG.iter().find(|p| p.kb == "KB5137299").unwrap();
        let cab = package.wsus_payload.as_ref().unwrap();
        let folder = Path::new("Packages");
        let download = json!({"State":"READY","Directory":"Packages","Items":[
            {"State":"CACHED","Build":26300,"Product":"Client","ForKB":"KB5137299","KB":"KB5137299","PackageType":"CAB","CabOffered":true,
            "File":format!("{}.cab",cab.sha256),"SHA256":cab.sha256,"PackageSize":cab.size}]});
        let plan = |d: &Value| downloaded_cabs(d, 26300, "Client", folder);
        assert_eq!(plan(&download).unwrap()[0].kb, package.kb);
        assert!(downloaded_cabs(&download, 26300, "Server", folder).is_none());
        assert!(downloaded_cabs(&download, 26100, "Client", folder).is_none());
        for (key, value) in [
            ("State", "FAILED"),
            ("SHA256", "unverified"),
            ("File", "other.cab"),
            ("KB", "KB5137282"),
            ("PackageType", "MSU"),
        ] {
            let mut wrong = download.clone();
            wrong["Items"][0][key] = json!(value);
            assert!(plan(&wrong).is_none());
        }
        let mut missing = download.clone();
        missing["Items"][0]["CabMissing"] = json!(true);
        assert!(plan(&missing).is_none());
        let mut previous = download.clone();
        previous["CabInstall"] = json!({"Requested":true});
        assert!(plan(&previous).is_none());
        previous = download;
        previous["State"] = json!("INCOMPLETE");
        assert!(plan(&previous).is_none());
    }

    #[test]
    fn refuse_unconfirmed_or_ambiguous_applicability() {
        for output in [
            "",
            "Applicable : No",
            "Not Applicable : Yes",
            "Applicable : Yes\nApplicable : No",
            "Applicable : Yes\nState : Install Pending",
            "Applicable : Yes\nState : Superseded",
            "Applicable : Yes\nState : Staged",
            "Applicable : Yes\nState : Not Present\nState : Installed",
        ] {
            let step = service(
                |adding| {
                    assert!(!adding);
                    Some((0, output.into()))
                },
                || false,
            );
            assert_eq!(step.status, Status::Blocked);
        }
        assert_eq!(
            service(
                |adding| {
                    assert!(!adding);
                    Some((0, "State : Installed".into()))
                },
                || false
            )
            .status,
            Status::AlreadyInstalled
        );
        assert_eq!(
            service(
                |adding| {
                    assert!(!adding);
                    Some((87, "Applicable : Yes".into()))
                },
                || false
            )
            .code,
            Some(87)
        );
    }

    #[test]
    fn recheck_restart_flags_before_and_after_servicing() {
        let blocked = service(
            |adding| {
                assert!(!adding);
                Some((0, "Applicable : Yes".into()))
            },
            || true,
        );
        assert_eq!(blocked.status, Status::Blocked);

        let mut flags = [false, true].into_iter();
        let step = service(
            |_| Some((0, "Applicable : Yes".into())),
            || flags.next().unwrap(),
        );
        assert_eq!(step.code, Some(0));
        assert_eq!(step.status, Status::Reboot);
    }

    #[test]
    fn installation_stops_at_reboot_or_first_error() {
        let cases = [
            ("COMPLETED", 0, 2),
            ("REBOOT_REQUIRED", 3010, 1),
            ("FAILED", 87, 1),
        ];
        for (state, code, count) in cases {
            let mut actions = Vec::new();
            let result = install_queue(&[&CATALOG[0], &CATALOG[1]], |_| {
                service(
                    |adding| {
                        actions.push(adding);
                        if adding {
                            Some((code, String::new()))
                        } else {
                            Some((0, "State : Not Present\r\nApplicable : Yes\r\n".into()))
                        }
                    },
                    || false,
                )
            });
            assert_eq!(result["State"], state);
            assert_eq!(result["Items"].as_array().unwrap().len(), count);
            assert_eq!(result["Items"][0]["ExitCode"], code);
            assert_eq!(actions, [false, true].repeat(count));
        }
    }
}
