//! Windows-native local inventory and pinned intranet packages. Installation is manual only.
mod decision;
mod downloads;
pub(crate) use downloads::verify_offline;
#[cfg(feature = "desktop")]
pub(super) mod elevation;
mod events;
mod exposure;
mod files;
mod host;
mod hunt;
mod iis;
mod installation;
mod locale;
mod package_inventory;
mod persistence;
mod process;
mod registration;
mod report;
mod review;
#[cfg(feature = "desktop")]
pub(super) use host::is_admin;
#[cfg(feature = "desktop")]
pub(super) use review::compare_report;
pub(crate) mod transfer;
mod wsus;

#[cfg(feature = "desktop")]
pub(super) use downloads::{
    CachedPatch, Selection, WsusOptions, catalog_groups, manual_package_path, oss_config_summary,
    oss_labels, remediation_input, run as download_packages, test_oss_download,
    test_wsus_connection, wsus_origin,
};

#[cfg(feature = "desktop")]
pub(super) use registration::{RegistrationDraft, RegistrationField};

#[cfg(feature = "desktop")]
pub(super) use report::{
    download_lines, hunt_lines, oss_item_message, package_lines, package_precheck, server_response,
    summarize_downloads, transfer_lines,
};

#[cfg(feature = "desktop")]
pub(super) fn download_label(group: &str, code: &str) -> String {
    let Some(zh) = labels()[group][code].as_str() else {
        return code.into();
    };
    format!("{zh}\n{}", en(zh))
}

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use locale::{en, labels};
use serde_json::{Value, json};
use std::{
    env,
    ffi::OsString,
    fs, io,
    os::windows::{ffi::OsStringExt, fs::MetadataExt},
    path::{Component, Path, PathBuf, Prefix},
    time::Instant,
};
use windows_sys::Win32::{
    Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, GetDriveTypeW},
    System::{
        Environment::ExpandEnvironmentStringsW, SystemInformation::GetWindowsDirectoryW,
        WindowsProgramming::DRIVE_FIXED,
    },
};
use winreg::{
    RegKey,
    enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY},
};

#[derive(Debug)]
#[cfg_attr(not(feature = "desktop"), derive(clap::Args))]
#[cfg_attr(
    not(feature = "desktop"),
    command(
        after_help = "使用管理员权限运行。仅检查本机，无需 PowerShell、URL 或配置文件。\nRun as administrator. Local checks only. No PowerShell, URL or config required.\n退出码 / Exit codes  0 通过/Pass 或已修复/Patched, 1 高危/High, 2 待核实/Review, 3 失败/Failed, 4 较高/Elevated, 5 紧急/Critical, 6 警告/Warning"
    )
)]
pub(super) struct Options {
    /// 回溯天数 / Lookback in days (1–365)
    #[cfg_attr(not(feature = "desktop"), arg(long, default_value_t = Options::default().days, value_parser = clap::value_parser!(u32).range(1..=365)))]
    pub(super) days: u32,
    /// 与同一主机的旧 result.json 比较 / Compare an older result.json from this host
    #[cfg(not(feature = "desktop"))]
    #[arg(long)]
    pub(super) compare_report: Option<PathBuf>,
    /// 内网 WSUS 地址。HTTP 为明文，查询会发送主机名和客户端标识 / WSUS origin. HTTP is plaintext. Queries send host name and client ID.
    #[cfg(not(feature = "desktop"))]
    #[arg(long, default_value = "")]
    pub(super) wsus_url: String,
    /// 本地 KB 与完整 URL 的 CSV 清单 / Local CSV mapping KBs to full OSS URLs
    #[cfg(not(feature = "desktop"))]
    #[arg(long, conflicts_with_all = ["wsus_url", "skip_wsus_certificate_check", "allow_wsus_http_content", "allow_wsus_registration"])]
    pub(super) oss_csv: Option<String>,
    /// 核验本地 CAB、MSU、EXE 或目录，仅导入本机所需的已验证包 / Verify a local CAB, MSU, EXE or directory and import verified missing packages
    #[cfg(not(feature = "desktop"))]
    #[arg(long, value_parser = local_path, conflicts_with_all = ["oss_csv", "wsus_url", "skip_wsus_certificate_check", "allow_wsus_http_content", "allow_wsus_registration"])]
    pub(super) local_package_path: Option<PathBuf>,
    /// 仅对本次 WSUS 请求跳过 HTTPS 证书检查 / Skip HTTPS certificate checks for this WSUS session only
    #[cfg(not(feature = "desktop"))]
    #[arg(long, requires = "wsus_url")]
    pub(super) skip_wsus_certificate_check: bool,
    /// 允许 HTTPS WSUS 使用同主机 8530 端口的 HTTP 内容 / Allow HTTP package files on port 8530 of this HTTPS WSUS host
    #[cfg(not(feature = "desktop"))]
    #[arg(long, requires = "wsus_url")]
    pub(super) allow_wsus_http_content: bool,
    /// 允许指定 WSUS 按需登记本机系统及硬件信息 / Allow this WSUS server to request local OS and hardware details for registration
    #[cfg(not(feature = "desktop"))]
    #[arg(long, requires = "wsus_url")]
    pub(super) allow_wsus_registration: bool,
    /// 报告父目录，默认 EXE 所在目录 / Report parent, defaults to the EXE directory
    #[cfg(not(feature = "desktop"))]
    #[arg(long, value_parser = local_path)]
    pub(super) output_directory: Option<PathBuf>,
    /// 附加网站根目录，可重复 / Extra site directory (repeatable)
    #[cfg_attr(not(feature = "desktop"), arg(long, value_parser = local_path))]
    pub(super) web_root: Vec<PathBuf>,
    /// 附加 W3C 日志目录，可重复 / Extra W3C log directory (repeatable)
    #[cfg_attr(not(feature = "desktop"), arg(long, value_parser = local_path))]
    pub(super) log_path: Vec<PathBuf>,
    /// 可选的本机 WAF、代理等日志文件或目录，可重复 / Additional local logs or folders (repeatable)
    #[cfg_attr(not(feature = "desktop"), arg(long, value_parser = local_path))]
    pub(super) hunt_logs: Vec<PathBuf>,
    /// 每类日志读取上限 / Read limit per log type in MiB (1–8192)
    #[cfg_attr(not(feature = "desktop"), arg(long, default_value_t = Options::default().max_log_mb, value_parser = clap::value_parser!(u32).range(1..=8192)))]
    pub(super) max_log_mb: u32,
    /// 目录项上限 / Directory entry limit (100–1000000)
    #[cfg_attr(not(feature = "desktop"), arg(long, default_value_t = Options::default().max_files, value_parser = clap::value_parser!(u32).range(100..=1_000_000)))]
    pub(super) max_files: u32,
    /// 每组事件上限 / Event limit per group (100–500000)
    #[cfg_attr(not(feature = "desktop"), arg(long, default_value_t = Options::default().max_events, value_parser = clap::value_parser!(u32).range(100..=500_000)))]
    pub(super) max_events: u32,
    /// 证据明细上限 / Finding details to retain (10–5000)
    #[cfg_attr(not(feature = "desktop"), arg(long, default_value_t = Options::default().max_findings, value_parser = clap::value_parser!(u32).range(10..=5000)))]
    pub(super) max_findings: u32,
    /// 采集软时限，秒 / Soft collection limit in seconds (30–3600)
    #[cfg_attr(not(feature = "desktop"), arg(long, default_value_t = Options::default().time_limit_seconds, value_parser = clap::value_parser!(u32).range(30..=3600)))]
    pub(super) time_limit_seconds: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            days: 30,
            #[cfg(not(feature = "desktop"))]
            compare_report: None,
            #[cfg(not(feature = "desktop"))]
            wsus_url: String::new(),
            #[cfg(not(feature = "desktop"))]
            oss_csv: None,
            #[cfg(not(feature = "desktop"))]
            local_package_path: None,
            #[cfg(not(feature = "desktop"))]
            skip_wsus_certificate_check: false,
            #[cfg(not(feature = "desktop"))]
            allow_wsus_http_content: false,
            #[cfg(not(feature = "desktop"))]
            allow_wsus_registration: false,
            #[cfg(not(feature = "desktop"))]
            output_directory: None,
            web_root: Vec::new(),
            log_path: Vec::new(),
            hunt_logs: Vec::new(),
            max_log_mb: 256,
            max_files: 50_000,
            max_events: 20_000,
            max_findings: 300,
            time_limit_seconds: 300,
        }
    }
}

pub(super) struct Assessment {
    pub data: Value,
    #[cfg(feature = "desktop")]
    pub folder: Option<PathBuf>,
    pub code: i32,
}

#[cfg(feature = "desktop")]
impl Assessment {
    fn can_download_missing(&self) -> bool {
        let prior = &self.data["Downloads"];
        if prior["Mode"] == "MANUAL" || prior["RequestedKB"].is_string() {
            prior["MissingPlanAvailable"] == true
        } else {
            downloads::actionable(prior)
        }
    }

    // Keep logs and host findings out of the worker. Only the fields needed
    // for a fresh local KB inventory and the WSUS query cross this boundary.
    pub(super) fn download_input(&self) -> Value {
        let mut input = json!({"Decision": {"Plan": self.data["Decision"]["Plan"]},"MissingPlanAvailable":self.can_download_missing()});
        for key in ["Host", "Elevated", "Build", "ProductType", "UBR"] {
            input[key] = self.data[key].clone();
        }
        if let Some(rows) = self.data["Remediation"].as_array() {
            input["Remediation"] = Value::Array(rows.iter().map(|r| json!({
                "KB":r["KB"], "State":r["State"], "Prerequisite":r["Prerequisite"] == true,
                "Recommended":r["Recommended"] == true
            })).collect());
        }
        input
    }

    pub(super) fn apply_downloads(&mut self, mut downloads: Value) {
        // Manual selections and one-row downloads do not exhaust the local
        // plan. Keep the other missing KBs available until a batch or rescan.
        if downloads["Mode"] == "MANUAL" || downloads["RequestedKB"].is_string() {
            downloads["MissingPlanAvailable"] = json!(self.can_download_missing());
        }
        // A package could have been moved or truncated since the last
        // action. Keep filesystem reads on the UI thread limited to metadata.
        if let Some(rows) = self.data["Remediation"].as_array() {
            let dir = existing_packages().ok();
            let stale: Vec<_> = rows
                .iter()
                .enumerate()
                .filter_map(|(i, row)| {
                    if row["CachedPackage"].is_null() {
                        return None;
                    }
                    let valid = dir.as_ref().is_some_and(|path| {
                        CachedPatch::for_row(&self.data, i)
                            .and_then(|patch| patch.check_path(path))
                            .is_ok()
                    });
                    (!valid).then_some(i)
                })
                .collect();
            for index in stale {
                self.forget_cached(index);
            }
        }
        installation::refresh(&mut self.data, &downloads);
        self.data["Downloads"] = downloads;
        downloads::link_cached(&mut self.data);
        report::summarize_downloads(&mut self.data);
        // An earlier export is a snapshot. Do not mutate it or silently
        // reopen it as if it contained the new package results.
        self.folder = None;
    }

    // The old export is a snapshot. Neither an invalid file nor a stale
    // clipboard action may change the scanner's installation verdict.
    pub(super) fn forget_cached(&mut self, index: usize) {
        let Some(row) = self.data["Remediation"].get_mut(index) else {
            return;
        };
        let Some(cached) = row.as_object_mut().and_then(|r| r.remove("CachedPackage")) else {
            return;
        };
        let prior = &mut self.data["Downloads"];
        let mut changed = false;
        if let Some(items) = prior["Items"].as_array_mut() {
            for item in items {
                if item["File"] == cached["File"] && item["File"].is_string() {
                    item["State"] = json!("PLANNED");
                    item["File"] = json!("");
                    item["SHA256"] = json!("");
                    if let Some(obj) = item.as_object_mut() {
                        obj.remove("InstallCommand");
                        obj.remove("PrecheckCommand");
                    }
                    changed = true;
                }
            }
        }
        if changed {
            prior["State"] = json!("INCOMPLETE");
            prior["MissingPlanAvailable"] = json!(true);
        }
        installation::invalidate_file(&mut self.data, index);
        report::summarize_downloads(&mut self.data);
        self.folder = None;
    }

    pub(super) fn report_path(&mut self, folder_only: bool) -> Result<PathBuf> {
        if folder_only {
            let path = self.folder.as_deref().context("尚未导出 / Not exported")?;
            return safe_path(path, false).context("报告目录不可用 / Report folder unavailable");
        }
        let exe = env::current_exe().context(
            "无法定位程序，请用“报告另存为” / Cannot locate the app. Use Save report as.",
        )?;
        let parent = exe
            .parent()
            .context("无法确定报告目录，请用“报告另存为” / Cannot determine report folder. Use Save report as.")?;
        self.export(parent)
    }

    fn export(&mut self, parent: &Path) -> Result<PathBuf> {
        // F8 may reopen a prior export, including a copy made with Save as.
        if let Some(folder) = &self.folder
            && let Some(path) = self.reusable_report(folder)
                .with_context(|| format!(
                    "无法复核上次的报告，请用“报告另存为” / Cannot recheck the previous report. Use Save report as.\n{}",
                    folder.display()
                ))?
        {
            return Ok(path);
        }
        self.save_report_as(parent)
    }

    fn reusable_report(&self, folder: &Path) -> Result<Option<PathBuf>> {
        let path = safe_path(&folder.join("report.html"), true)?;
        Ok((path.try_exists()?
            && report::matches_html(&self.data, &path)?
            && safe_path(&folder.join("summary.csv"), true)?.is_file()
            && safe_path(&folder.join("result.json"), true)?.is_file())
        .then_some(path))
    }

    // Explicit Save as always creates a separate snapshot. Never consult an
    // inaccessible old location or forget a good export if this one fails.
    pub(super) fn save_report_as(&mut self, parent: &Path) -> Result<PathBuf> {
        let path = self.publish_report(parent).map_err(|err| {
            let denied = err.chain().any(|cause| cause.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::PermissionDenied));
            err.context(if denied {
                "Windows 拒绝访问，请用“报告另存为”选择可写的本机目录。 / Access denied. Use Save report as to choose a writable local folder."
            } else {
                "报告未保存，请检查磁盘空间或用“报告另存为”更换目录。 / Report not saved. Check free space or use Save report as."
            })
        })?;
        self.folder = path.parent().map(Path::to_path_buf);
        Ok(path)
    }

    fn publish_report(&self, parent: &Path) -> Result<PathBuf> {
        let parent = safe_path(parent, false).with_context(|| {
            format!("检查报告目录 / Check report folder    {}", parent.display())
        })?;
        ensure!(
            fs::metadata(&parent)
                .with_context(|| format!(
                    "读取报告目录 / Read report folder    {}",
                    parent.display()
                ))?
                .is_dir(),
            "请选择本机目录 / Select a local folder    {}",
            parent.display()
        );
        let folder = parent.join(report_name(
            self.data["Host"].as_str().unwrap_or("localhost"),
        ));
        report::publish(&self.data, &folder)?;
        safe_path(&folder.join("report.html"), false).with_context(|| {
            format!(
                "检查已导出的报告 / Check exported report    {}",
                folder.display()
            )
        })
    }
}

fn drive(path: &Path) -> Option<u8> {
    match path.components().next()? {
        Component::Prefix(p) if path.is_absolute() => match p.kind() {
            Prefix::Disk(letter) => Some(letter),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(not(feature = "desktop"))]
fn local_path(value: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(value);
    // The scanner rechecks the drive type and each component before opening the path.
    if drive(&path).is_none() || value[2..].contains([':', '*', '?', '"', '<', '>', '|']) {
        return Err("请使用本地磁盘绝对路径 / Expected an absolute local drive path".into());
    }
    Ok(path)
}

pub(super) fn safe_path(path: &Path, allow_missing: bool) -> Result<PathBuf> {
    let mut missing = false;
    check_local_path(path, |current| {
        if !missing {
            match fs::symlink_metadata(current) {
                Ok(info) => ensure!(
                    info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                    "跳过重解析点 / Reparse point rejected"
                ),
                Err(e) if allow_missing && e.kind() == io::ErrorKind::NotFound => missing = true,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    })
}

fn check_local_path(path: &Path, mut inspect: impl FnMut(&Path) -> Result<()>) -> Result<PathBuf> {
    let letter = drive(path).context("需要本机绝对路径 / Expected a local drive path")?;
    let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
    // SAFETY: root is a NUL-terminated drive root, valid for the entire call.
    ensure!(
        unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_FIXED,
        "需要本机固定盘 / Expected a fixed drive"
    );
    let mut current = PathBuf::new();
    for part in path.components() {
        current.push(part);
        match part {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => bail!("不接受父目录跳转 / Parent traversal is not allowed"),
            Component::Normal(name) => {
                let text = name.to_string_lossy();
                let device = text
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .trim_end()
                    .to_ascii_uppercase();
                ensure!(
                    !text.ends_with([' ', '.'])
                        && !text.contains([':', '*', '?', '"', '<', '>', '|'])
                        && !text.chars().any(char::is_control)
                        && !matches!(
                            device.as_str(),
                            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                        )
                        && !matches!(
                            device.as_bytes(),
                            [b'C', b'O', b'M', b'0'..=b'9'] | [b'L', b'P', b'T', b'0'..=b'9']
                        ),
                    "路径包含设备名或无效字符 / Invalid path or device name"
                );
            }
        }
        inspect(&current)?;
    }
    Ok(current)
}

#[cfg(feature = "desktop")]
pub(super) fn wsus_sites() -> Result<Vec<(String, String)>> {
    let exe = env::current_exe().context("无法定位程序 / Cannot locate the executable.")?;
    wsus_sites_beside(&exe)
}

#[cfg(feature = "desktop")]
fn wsus_sites_beside(exe: &Path) -> Result<Vec<(String, String)>> {
    use std::{io::Read, os::windows::fs::OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};

    const LIMIT: u64 = 256 * 1024;
    const BAD_FILE: &str = "无法安全读取文件 / Cannot safely read file.";
    const TOO_LARGE: &str = "文件超过 256 KiB / File exceeds 256 KiB.";
    let path = safe_path(&exe.with_file_name("wsus-list.csv"), true).context(BAD_FILE)?;
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(FILE_SHARE_READ)
        .open(path)
    {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        result => result.context(BAD_FILE)?,
    };
    let meta = file.metadata().context(BAD_FILE)?;
    ensure!(
        meta.is_file() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        BAD_FILE
    );
    ensure!(meta.len() <= LIMIT, TOO_LARGE);
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .context(BAD_FILE)?;
    ensure!(bytes.len() as u64 <= LIMIT, TOO_LARGE);
    let text = std::str::from_utf8(&bytes).map_err(|error| {
        let line = 1 + bytes[..error.valid_up_to()]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        anyhow::anyhow!("第 {line} 行不是 UTF-8 / Invalid UTF-8 on line {line}.")
    })?;
    parse_wsus_sites(text)
}

#[cfg(feature = "desktop")]
fn parse_wsus_sites(text: &str) -> Result<Vec<(String, String)>> {
    use std::{collections::HashSet, net::Ipv4Addr};

    ensure!(
        text.len() <= 256 * 1024,
        "文件超过 256 KiB / File exceeds 256 KiB."
    );
    let mut sites = Vec::new();
    let mut names = HashSet::new();
    let mut header = false;
    for (i, row) in text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .lines()
        .enumerate()
    {
        if row.trim().is_empty() {
            continue;
        }
        let n = i + 1;
        let Some((name, ip)) = row.split_once(',') else {
            bail!("第 {n} 行应为 idc,ip 两列 / Expected idc,ip on line {n}.");
        };
        let (name, ip) = (name.trim(), ip.trim());
        if !header {
            ensure!(
                name.eq_ignore_ascii_case("idc") && ip.eq_ignore_ascii_case("ip"),
                "第 {n} 行表头应为 idc,ip / Expected idc,ip header on line {n}."
            );
            header = true;
            continue;
        }
        ensure!(
            sites.len() < 1024,
            "第 {n} 行超过 1024 条上限 / Over 1024 entries on line {n}."
        );
        ensure!(
            !name.starts_with('-')
                && name.encode_utf16().count() <= 48
                && name.chars().any(char::is_alphanumeric)
                && name
                    .chars()
                    .all(|c| c.is_alphanumeric() || "-._ ()（）".contains(c)),
            "第 {n} 行 IDC 名称无效 / Invalid IDC name on line {n}."
        );
        ensure!(
            names.insert(name.to_ascii_lowercase()),
            "第 {n} 行 IDC 名称重复 / Duplicate IDC name on line {n}."
        );
        ensure!(
            ip.parse::<Ipv4Addr>().is_ok_and(|addr| addr.is_private()),
            "第 {n} 行应为内网 IPv4 / Expected private IPv4 on line {n}."
        );
        sites.push((name.to_owned(), ip.to_owned()));
    }
    ensure!(
        header,
        "第 1 行缺少 idc,ip 表头 / Missing idc,ip header on line 1."
    );
    Ok(sites)
}

#[cfg(feature = "desktop")]
pub(super) fn existing_packages() -> Result<PathBuf> {
    safe_path(&package_inventory::folder()?, false)
}

#[cfg(feature = "desktop")]
pub(super) fn packages_directory() -> Result<PathBuf> {
    ensure_packages_directory(&package_inventory::folder()?)
}

#[cfg(feature = "desktop")]
fn ensure_packages_directory(path: &Path) -> Result<PathBuf> {
    let path = safe_path(path, true)?;
    match fs::create_dir(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let path = safe_path(&path, false)?;
    ensure!(
        path.is_dir(),
        "补丁路径不是目录 / Package path is not a folder"
    );
    Ok(path)
}

fn windows_directory() -> Result<PathBuf> {
    let mut buf = [0u16; 1024];
    // SAFETY: buf can hold the stated number of UTF-16 code units.
    let n = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    ensure!(
        n > 0 && n < buf.len(),
        "Windows 目录不可读 / Windows folder unavailable"
    );
    safe_path(Path::new(&OsString::from_wide(&buf[..n])), false)
}

fn expand_env(input: &str) -> Option<PathBuf> {
    if input.is_empty() || input.contains('\0') {
        return None;
    }
    if !input.contains('%') {
        return Some(PathBuf::from(input));
    }
    let raw: Vec<_> = input.encode_utf16().chain([0]).collect();
    let mut out = vec![0u16; 32768];
    // SAFETY: raw is NUL-terminated, out is writable for its full length.
    let n = unsafe { ExpandEnvironmentStringsW(raw.as_ptr(), out.as_mut_ptr(), out.len() as u32) }
        as usize;
    if n <= 1 || n > out.len() {
        return None;
    }
    Some(OsString::from_wide(&out[..n - 1]).into())
}

fn registry(key: &str) -> io::Result<RegKey> {
    RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(key, KEY_READ | KEY_WOW64_64KEY)
}
pub(super) fn reg_string(key: &str, name: &str) -> Option<String> {
    registry(key).ok()?.get_value(name).ok()
}
pub(super) fn reg_dword(key: &str, name: &str) -> Option<u32> {
    registry(key).ok()?.get_value(name).ok()
}
fn reg_exists(key: &str) -> io::Result<bool> {
    match registry(key) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

struct Scan {
    options: Options,
    start: Instant,
    since: DateTime<Utc>,
    until: DateTime<Utc>,
    windows: PathBuf,
    web_roots: Vec<PathBuf>,
    log_roots: Vec<PathBuf>,
    other_roots: Vec<(PathBuf, String)>,
    inventory_slots: Vec<usize>,
    traces: decision::Evidence,
    hunt: hunt::Hunt,
    iocs: exposure::Iocs,
    data: Value,
}

impl Scan {
    fn new(options: Options, windows: PathBuf) -> Self {
        let until = Utc::now();
        let since = until - chrono::Duration::days(i64::from(options.days));
        let mut data = json!({
            "ToolVersion":"2.9.5","Engine":"Rust","EngineVersion":env!("CARGO_PKG_VERSION"),"CVE":"CVE-2026-142748","BaselineDate":"2026-12-18",
            "Host":env::var("COMPUTERNAME").unwrap_or_else(|_|"localhost".into()),"StartUtc":until,"Days":options.days,"SinceUtc":since,
            "Elevated":false,"OS":"","Build":0,"ProductType":0,"BootUtc":null,
            "IIS":"未知","W3SVC":"未知","AspNet":"未知","Net35":false,"Net4":"","Release":0,
            "IISInstalled":null,"WebServiceInstalled":null,"WebRoleInstalled":null,
            "W3CLogging":"未知",
            "Baseline":null,"Restart":"UNKNOWN","Gaps":{},"ScannedFiles":0,"InventoryOmitted":0,"DefenderExclusions":null,
            "Counts":{"Request":0,"Process":0,"WebShell":0,"File":0,"Persistence":0,"Account":0,"Defender":0,"Incident":0,"MaliciousFile":0,"Inventory":0},
            "Limits":{"LogMBPerType":options.max_log_mb,"DirectoryEntries":options.max_files,"EventsPerChannel":options.max_events,"Findings":options.max_findings,"Seconds":options.time_limit_seconds,"FileReadMB":128}
        });
        data["CheckMode"] = json!("DEEP");
        data["CVEs"] = json!(["CVE-2026-142748", "CVE-2026-105519", "CVE-2026-145705"]);
        data["W3CState"] = json!("UNKNOWN");
        data["W3CEnabled"] = Value::Null;
        data["WebServerFeatureInstalled"] = Value::Null;
        data["UBR"] = Value::Null;
        data["IISBaseline"] = Value::Null;
        data["HttpSysBaseline"] = Value::Null;
        data["HttpSysRestart"] = json!("UNKNOWN");
        data["IISRestart"] = json!("UNKNOWN");
        data["DefenderService"] = json!("UNKNOWN");
        data["DefenderLive"] = json!("SKIPPED");
        data["FileCoverage"] = json!({"Hashed":0,"ExcludedBySize":0,"SkippedByBudget":0,"OversizedContent":0,"MissingQueryField":0});
        for field in [
            "IISEvidence",
            "Sites",
            "Modules",
            "Updates",
            "IISUpdates",
            "HttpSysUpdates",
            "Pending",
            "Disk",
            "Workers",
            "Logs",
            "Channels",
            "Findings",
            "GapGuide",
        ] {
            data[field] = json!([])
        }
        data["LabelsZh"] = labels().clone();
        let mut english = labels().clone();
        for values in english.as_object_mut().unwrap().values_mut() {
            for value in values.as_object_mut().unwrap().values_mut() {
                *value = json!(en(value.as_str().unwrap()));
            }
        }
        data["LabelsEn"] = english;
        Self {
            options,
            start: Instant::now(),
            since,
            until,
            windows,
            web_roots: vec![],
            log_roots: vec![],
            other_roots: vec![],
            inventory_slots: vec![],
            traces: decision::Evidence::default(),
            hunt: Default::default(),
            iocs: Default::default(),
            data,
        }
    }
    fn expired(&self) -> bool {
        self.start.elapsed().as_secs() >= u64::from(self.options.time_limit_seconds)
    }
    fn push(&mut self, key: &str, row: Value) {
        self.data[key]
            .as_array_mut()
            .expect("initialized evidence array")
            .push(row);
    }
    fn gap(&mut self, area: &str, reason: &str) {
        self.gap_en(area, reason, &en(reason));
    }
    fn gap_en(&mut self, area: &str, reason: &str, reason_en: &str) {
        let key = format!("{area} | {reason}");
        let n = self.data["Gaps"][&key].as_u64().unwrap_or_default() + 1;
        self.data["Gaps"][&key] = json!(n);
        if n > 1 {
            if let Some(entry) = self.data["GapGuide"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|g| g["Area"] == area && g["Reason"] == reason)
            {
                entry["Count"] = json!(n)
            }
            return;
        }
        let next = locale::next_step(area);
        self.push("GapGuide",json!({"Area":area,"AreaZh":labels()["Area"][area],"AreaEn":self.data["LabelsEn"]["Area"][area],
            "Reason":reason,"ReasonEn":reason_en,"Count":1,"NextStepZh":next,"NextStepEn":en(next)}))
    }

    fn finding(
        &mut self,
        kind: &str,
        rule: &str,
        evidence: &str,
        at: Option<DateTime<Utc>>,
        details: Value,
    ) {
        self.finding_en(kind, rule, &en(rule), evidence, at, details);
    }
    fn finding_en(
        &mut self,
        kind: &str,
        rule: &str,
        rule_en: &str,
        evidence: &str,
        at: Option<DateTime<Utc>>,
        details: Value,
    ) {
        if !details["Signal"].is_null() || matches!(kind, "WebShell" | "File" | "MaliciousFile") {
            self.traces.observe(
                kind,
                &details,
                at.map(|t| {
                    (
                        t.timestamp_millis(),
                        t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    )
                }),
            );
        }
        let counter = &mut self.data["Counts"][kind];
        *counter = json!(counter.as_u64().unwrap_or_default() + 1);
        let max = self.options.max_findings as usize;
        let used = self.data["Findings"].as_array().unwrap().len();
        // Record replaceable positions once. Don't search every retained detail
        // again for each additional log match once the report is full.
        let index = if used < max {
            if kind == "Inventory" {
                self.inventory_slots.push(used);
            }
            None
        } else if kind == "Inventory" || !self.inventory_slots.is_empty() {
            self.data["InventoryOmitted"] =
                json!(self.data["InventoryOmitted"].as_u64().unwrap_or(0) + 1);
            if kind == "Inventory" {
                return;
            }
            self.inventory_slots.pop()
        } else {
            self.gap("Limit", "风险明细超出保留上限，汇总仍计数");
            if !matches!(kind, "Incident" | "MaliciousFile") {
                return;
            }
            // A large batch of ordinary findings must not hide critical evidence.
            self.data["Findings"]
                .as_array()
                .unwrap()
                .iter()
                .position(|row| !matches!(row["Kind"].as_str(), Some("Incident" | "MaliciousFile")))
                .or(Some(0))
        };
        let row = json!({"Kind":kind,"KindZh":labels()["Kind"][kind],"KindEn":self.data["LabelsEn"]["Kind"][kind],
            "Rule":rule,"RuleEn":rule_en,"Evidence":evidence,"EvidenceEn":en(evidence),"Utc":at,"Details":details});
        if let Some(i) = index {
            self.data["Findings"][i] = row
        } else {
            self.push("Findings", row)
        }
    }

    fn add_root(&mut self, area: &str, path: &Path) {
        let Some(path) = safe_path(path, false)
            .ok()
            .filter(|p| p.parent().is_some() && p.is_dir())
        else {
            self.gap(
                area,
                "目录不可访问、为盘根、非本地固定盘或含重解析点，已跳过",
            );
            return;
        };
        let roots = match area {
            "IISLog" => &mut self.log_roots,
            "Web" => &mut self.web_roots,
            _ => {
                self.other_roots.push((path, area.into()));
                return;
            }
        };
        if !roots
            .iter()
            .any(|p| p.as_os_str().eq_ignore_ascii_case(path.as_os_str()))
        {
            roots.push(path)
        }
    }

    fn prepare_roots(&mut self) {
        for path in self.options.web_root.clone() {
            self.add_root("Web", &path)
        }
        for path in self.options.log_path.clone() {
            self.add_root("IISLog", &path)
        }
        if let Some(root) = self.windows.parent().map(Path::to_owned) {
            if self.web_roots.is_empty() && self.data["IISInstalled"] != false {
                self.add_root("Web", &root.join(r"inetpub\wwwroot"));
            }
            if self.log_roots.is_empty() && self.data["W3CLogging"] == "未知" {
                self.add_root("IISLog", &root.join(r"inetpub\logs\LogFiles"));
            }
        }
        self.add_root("Temp", &self.windows.join("Temp"));
        for (area, key) in [("Public", "PUBLIC"), ("ProgramData", "ProgramData")] {
            if let Some(dir) = env::var_os(key) {
                self.add_root(area, Path::new(&dir))
            } else {
                self.gap(
                    area,
                    "目录不可访问、为盘根、非本地固定盘或含重解析点，已跳过",
                )
            }
        }
        self.data["WebRoots"] = json!(self.web_roots);
        self.data["OtherRoots"] =
            json!(self.other_roots.iter().map(|(p, _)| p).collect::<Vec<_>>());
    }

    fn collect(&mut self, progress: &mut impl FnMut(u8)) {
        progress(1);
        self.data["DefenderService"] = json!(persistence::defender_service());
        exposure::load_iocs(self);
        let mut events = events::collect(self);
        let host = host::inventory(self);
        progress(2);
        iis::collect(self);
        process::collect(self, &events);
        // Setup ID 1 must never enter the Sysmon process history.
        events::servicing_history(self, &mut events);
        host::collect_updates(self, &events, host);
        drop(events);
        if !self.expired() {
            persistence::collect(self)
        } else {
            self.gap("Tasks", "超时未采集");
            self.gap("Defender", "超时未采集")
        }
        progress(3);
        self.prepare_roots();
        exposure::collect(self);
        files::collect(self);
        hunt::collect(self);
        let hunt = &self.data["Hunt"];
        let extra = hunt["NewAttempts"].as_u64().unwrap_or_default()
            + hunt["Shared"]["Standalone"].as_u64().unwrap_or_default();
        self.data["Counts"]["Request"] =
            json!(self.data["Counts"]["Request"].as_u64().unwrap_or_default() + extra);
        if self.data["HttpSysScope"] == "APPLICABLE" && self.data["Hunt"]["HttpSysCoverage"] != true
        {
            self.gap(
                "HttpSysScope",
                "缺少可核对的 HTTP/2 范围请求和响应字段。请补充同一时段的代理或网关日志。",
            );
        }
        if self.data["FileCoverage"]["MissingQueryField"]
            .as_u64()
            .unwrap_or(0)
            > 0
        {
            self.gap("QueryScope", "W3C 未记录查询字段，部分请求特征无法核实");
        }
        if self.data["FileCoverage"]["ExcludedBySize"]
            .as_u64()
            .unwrap_or(0)
            > 0
        {
            self.gap("HashScope", "部分近期程序超过 8 MiB，未核对其哈希");
        }
        self.data["FinishedUtc"] = json!(Utc::now());
        if self.traces.limited {
            self.gap(
                "TraceScope",
                "单类证据超过 2048 条，计数保留，部分时序无法关联",
            );
        }
        self.traces.sort();
        self.data["Decision"] = decision::evaluate(&self.data, &self.traces);
    }
}

fn report_name(host: &str) -> String {
    let clean: String = host
        .chars()
        .take(64)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    format!(
        "NemesIIS-{clean}-{}-{:08x}",
        Utc::now().format("%Y%m%dT%H%M%SZ"),
        rand::random::<u32>()
    )
}

#[cfg(any(not(feature = "desktop"), test))]
fn report_folder(parent: &Path, host: &str) -> Result<PathBuf> {
    let parent = safe_path(parent, true)?;
    fs::create_dir_all(&parent)?;
    let parent = safe_path(&parent, false)?;
    let folder = parent.join(report_name(host));
    fs::create_dir(&folder)?;
    safe_path(&folder, false)
}

/// Collect local evidence and prepare the in-memory assessment. Progress callbacks run synchronously
/// before host, IIS, file, and report processing respectively.
pub(super) fn assess(
    options: Options,
    mut progress: impl FnMut(u8),
    announce: impl FnMut(String),
) -> Result<Assessment> {
    ensure!(
        cfg!(target_pointer_width = "64"),
        "请使用 64 位版本 / Use the 64-bit executable"
    );
    // Desktop callers construct Options directly, without clap's range checks.
    ensure!(
        (1..=365).contains(&options.days)
            && (1..=8192).contains(&options.max_log_mb)
            && (100..=1_000_000).contains(&options.max_files)
            && (100..=500_000).contains(&options.max_events)
            && (10..=5000).contains(&options.max_findings)
            && (30..=3600).contains(&options.time_limit_seconds),
        "自查参数超出范围 / Check options are out of range"
    );
    let mut scan = Scan::new(options, windows_directory()?);
    scan.collect(&mut progress);
    progress(4);
    let mut data = scan.data;
    review::add_remediation(&mut data);
    #[cfg(not(feature = "desktop"))]
    if let Some(path) = scan.options.compare_report.as_deref() {
        data["Comparison"] = review::compare_report(&data, path)?;
    }
    #[cfg(feature = "desktop")]
    let packages = downloads::preview(&data, announce);
    #[cfg(not(feature = "desktop"))]
    let packages = if let Some(path) = scan.options.local_package_path.as_deref() {
        verify_offline(Some(&data), path, announce)?
    } else {
        downloads::run(
            &data,
            scan.options
                .oss_csv
                .as_deref()
                .unwrap_or(&scan.options.wsus_url),
            downloads::WsusOptions {
                oss: scan.options.oss_csv.is_some(),
                oss_hash: [0; 32],
                skip_certificate_check: scan.options.skip_wsus_certificate_check,
                allow_http_content: scan.options.allow_wsus_http_content,
                allow_registration: scan.options.allow_wsus_registration,
                supplement: Default::default(),
            },
            announce,
        )
    };
    // Offline CLI scans also need the local installation sequence. Reuse
    // the prepared inventory whenever the downloader already collected it.
    let items = packages["Items"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    #[cfg(not(feature = "desktop"))]
    let preview;
    #[cfg(not(feature = "desktop"))]
    let items = if items.is_empty() {
        preview = downloads::installation_items(&data);
        &preview[..]
    } else {
        items
    };
    review::update_prerequisites(&mut data, items, false);
    data["InstallationPlan"] = installation::build(&data, items);
    data["Downloads"] = packages;
    #[cfg(feature = "desktop")]
    downloads::link_cached(&mut data);
    report::add_summary(&mut data);
    let code = data["Decision"]["ExitCode"]
        .as_i64()
        .context("缺少退出码 / Missing exit code")? as i32;
    Ok(Assessment {
        data,
        #[cfg(feature = "desktop")]
        folder: None,
        code,
    })
}

#[cfg(not(feature = "desktop"))]
fn execute(options: Options) -> Result<i32> {
    let exe = env::current_exe()?;
    let parent = options
        .output_directory
        .as_deref()
        .or_else(|| exe.parent())
        .context("无法确定报告目录 / Cannot determine report folder")?;
    let parent = safe_path(parent, true)?;
    let Assessment { data, code } = assess(
        options,
        |stage| match stage {
            1 => println!("[1/4] 系统、事件与 .NET / Host, events and .NET"),
            2 => println!(
                "[2/4] IIS、工作进程、适用更新与持久化 / IIS, workers, applicable updates and persistence"
            ),
            3 => println!("[3/4] 访问日志与文件 / Request logs and files"),
            4 => println!("[4/4] 补丁清单与可选下载 / Package plan and optional downloads"),
            _ => {}
        },
        |plan| println!("{plan}"),
    )?;
    let folder = report_folder(&parent, data["Host"].as_str().unwrap_or("localhost"))?;
    report::write(&data, &folder)?;
    println!("{}", report::console(&data));
    println!(
        "报告目录 / Report folder  {}\nreport.html   summary.csv   result.json",
        folder.display()
    );
    Ok(code)
}

#[cfg(not(feature = "desktop"))]
pub(super) fn run(options: Options) -> i32 {
    match execute(options) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("本机自查失败 / Local check failed\n{error:#}");
            3
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "desktop"))]
    use clap::Parser;

    #[test]
    fn tool_version_tracks_the_standalone_package_in_both_builds() {
        // The command-line EngineVersion tracks the main crate independently.
        let manifest = include_str!("../release/nemes-local/Cargo.toml");
        let version = manifest
            .lines()
            .find_map(|line| line.strip_prefix("version = "))
            .unwrap();
        let scan = Scan::new(Options::default(), PathBuf::new());
        assert_eq!(scan.data["ToolVersion"], version.trim_matches('"'));
    }

    #[cfg(not(feature = "desktop"))]
    #[test]
    fn rejects_remote_inputs_and_invalid_limits() {
        assert!(crate::Cli::try_parse_from(["x2shell-check", "nemes-local", "--quick"]).is_err());
        for args in [
            ["--web-root", r"\\server\share"],
            ["--local-package-path", r"\\server\packages"],
            ["--log-path", r"..\logs"],
            ["--output-directory", r"\\?\C:\Temp"],
            ["--days", "0"],
            ["--days", "366"],
            ["--max-log-mb", "8193"],
            ["--max-files", "99"],
            ["--max-events", "0"],
            ["--max-findings", "5001"],
            ["--time-limit-seconds", "29"],
            ["--url", "https://example.invalid"],
        ] {
            assert!(
                crate::Cli::try_parse_from(["x2shell-check", "nemes-local", args[0], args[1]])
                    .is_err()
            );
        }
    }
    #[cfg(not(feature = "desktop"))]
    #[test]
    fn offline_packages_exclude_network_sources() {
        let args = [
            "x2shell-check",
            "nemes-local",
            "--local-package-path",
            r"C:\离线补丁",
        ];
        assert!(crate::Cli::try_parse_from(args).is_ok());
        for source in [
            ["--wsus-url", "http://wsus.example:8530"],
            ["--oss-csv", r"C:\oss.csv"],
        ] {
            assert!(crate::Cli::try_parse_from(args.into_iter().chain(source)).is_err());
        }
    }

    #[cfg(not(feature = "desktop"))]
    #[test]
    fn cli_preserves_extra_roots_and_limits() {
        let cmd = crate::Cli::try_parse_from([
            "x2shell-check",
            "nemes-local",
            "--web-root",
            r"C:\站点 A",
            "--web-root",
            r"C:\站点 B",
            "--max-findings",
            "10",
        ])
        .unwrap();
        let crate::Command::NemesLocal(options) = cmd.command else {
            unreachable!()
        };
        assert_eq!(options.web_root.len(), 2);
        assert_eq!(options.max_findings, 10);
    }

    #[test]
    fn invalid_options_fail_before_collecting() {
        for options in [
            Options {
                days: 366,
                ..Default::default()
            },
            Options {
                max_findings: 0,
                ..Default::default()
            },
        ] {
            let mut stages = Vec::new();
            assert!(assess(options, |stage| stages.push(stage), |_| unreachable!()).is_err());
            assert!(stages.is_empty());
        }
    }

    #[test]
    fn native_check_preserves_extra_roots_and_prioritizes_findings() {
        let options = Options {
            web_root: vec![r"C:\站点 A".into(), r"C:\站点 B".into()],
            max_findings: 10,
            ..Default::default()
        };
        let mut scan = Scan::new(options, windows_directory().unwrap());
        assert_eq!(scan.options.web_root.len(), 2);
        for _ in 0..12 {
            scan.finding("Inventory", "test", "fixture", None, Value::Null)
        }
        scan.finding("Request", "test", "fixture", None, Value::Null);
        assert_eq!(scan.data["InventoryOmitted"], 3);
        assert_eq!(scan.data["Findings"].as_array().unwrap().len(), 10);
        assert_eq!(scan.data["Counts"]["Request"], 1);
        assert_eq!(scan.data["Gaps"], json!({}));
        for _ in 0..25 {
            scan.finding("Request", "test", "fixture", None, Value::Null)
        }
        scan.finding("Incident", "test", "fixture", None, Value::Null);
        assert_eq!(scan.data["InventoryOmitted"], 12);
        assert_eq!(scan.data["Findings"].as_array().unwrap().len(), 10);
        assert_eq!(scan.data["Counts"]["Request"], 26);
        assert_eq!(scan.data["GapGuide"][0]["Count"], 17);
        assert_eq!(scan.data["Findings"][0]["Kind"], "Incident");
    }
    // Called only by the disposable Windows test after IIS role removal.
    // Replay the actual inventory without changing the server or the source report.
    #[test]
    #[ignore = "requires the Windows Server integration report"]
    fn replay_patched_host_without_iis() {
        let file = env::var_os("NEMESIIS_ABSENT_REPORT").unwrap();
        let mut data: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
        assert_eq!(data["Engine"], "Rust");
        assert_eq!(data["WebServiceInstalled"], false);
        assert_eq!(data["WebRoleInstalled"], false);
        assert!(data["IISInstalled"].is_boolean());
        assert_eq!(data["Workers"], json!([]));
        assert!(!data["Disk"].as_array().unwrap().is_empty());
        let boot = data["BootUtc"]
            .as_str()
            .unwrap()
            .parse::<DateTime<Utc>>()
            .unwrap();
        let baseline = data["Baseline"].clone();
        for dll in data["Disk"].as_array_mut().unwrap() {
            let key = format!("CLR{}", dll["CLR"].as_str().unwrap());
            let fixed = baseline[key].as_str().unwrap();
            dll["Version"] = json!(fixed);
            dll["State"] = json!(host::version_state(fixed, &baseline));
        }
        for update in data["Updates"].as_array_mut().unwrap() {
            *update = json!({"KB": update["KB"], "EvidenceKB":update["KB"], "Found": true,
                "CurrentState":"INSTALLED","EvidenceConflict":false,"Incomplete":false,
                "InstalledUtc":boot - chrono::Duration::days(1),
                "BootRelation":"BEFORE_BOOT","Precision":"Event19"});
        }
        data["Restart"] = json!("VERIFIED");
        let http = &data["HttpSysBaseline"];
        let revision = http["Minimum"]
            .as_str()
            .unwrap()
            .rsplit('.')
            .next()
            .unwrap()
            .parse::<u32>()
            .unwrap();
        data["HttpSysUpdates"] = json!([{"KB":http["KBs"][0],"EvidenceKB":http["KBs"][0],
            "CurrentState":"INSTALLED","Found":true,"Incomplete":false,"EvidenceConflict":false,
            "Hotpatch":false,"BootRelation":"BEFORE_BOOT","InstalledUtc":boot - chrono::Duration::days(1)}]);
        data["UBR"] = json!(revision);
        data["HttpSysRestart"] = json!("VERIFIED");
        data["GapGuide"]
            .as_array_mut()
            .unwrap()
            .retain(|gap| !matches!(gap["Area"].as_str(), Some("DLL" | "Update")));
        data["Counts"] = json!({"Inventory":data["Counts"]["Inventory"]});
        data["Findings"]
            .as_array_mut()
            .unwrap()
            .retain(|f| f["Kind"] == "Inventory");
        data["Decision"] = decision::decide(&data);
        assert_eq!(data["Decision"]["PatchState"], "PATCHED");
        assert_eq!(data["Decision"]["IIS"]["PatchState"], "NOT_APPLICABLE");
        assert_eq!(data["Decision"]["HttpSys"]["PatchState"], "PATCHED");
        assert_eq!(data["Decision"]["Plan"]["MissingCount"], 0);
        assert_eq!(data["Decision"]["ExitCode"], 0);
        let folder = tempfile::tempdir().unwrap();
        report::add_summary(&mut data);
        report::write(&data, folder.path()).unwrap();
        let (zh, en) = if data["Decision"]["IncidentState"] == "INCOMPLETE"
            && data["GapGuide"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["Area"] != "Worker")
        {
            (
                "补丁修复完成，入侵线索待核实",
                "Patching complete, intrusion indicators need review",
            )
        } else {
            ("通过", "Pass")
        };
        assert_eq!(data["Summary"]["等级"], zh);
        assert_eq!(data["SummaryEn"]["Risk"], en);
        let html = fs::read_to_string(folder.path().join("report.html")).unwrap();
        let overview = html.split("</section>").next().unwrap();
        let (fix, audit) = overview
            .split_once("入侵线索 / Intrusion indicators")
            .expect("independent intrusion verdict");
        assert!(fix.contains("漏洞修复 / Remediation"));
        assert_eq!(data["Decision"]["RemediationVerdict"]["State"], "PASS");
        let audit_state = match data["Decision"]["IncidentState"].as_str() {
            Some("INCOMPLETE") => "REVIEW",
            Some("NO_INDICATORS") => "PASS",
            other => panic!("unexpected incident state with zero alerts: {other:?}"),
        };
        assert_eq!(data["Decision"]["IntrusionVerdict"]["State"], audit_state);
        let csv = fs::read_to_string(folder.path().join("summary.csv")).unwrap();
        for (key, banner) in [("RemediationVerdict", fix), ("IntrusionVerdict", audit)] {
            for lang in ["Zh", "En"] {
                let label = data["Decision"][key][lang].as_str().unwrap();
                assert!(
                    banner.contains(label) && csv.contains(label),
                    "{key} {lang}"
                );
            }
        }
        // The combined risk label is retained for machine-readable exports only.
        assert!(csv.contains(zh) && csv.contains(en));
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn package_folder_is_created_only_on_request_and_never_replaces_a_file() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("Packages");
        assert!(!path.exists());
        assert_eq!(ensure_packages_directory(&path)?, path);
        assert_eq!(ensure_packages_directory(&path)?, path);
        assert_eq!(fs::read_dir(&path)?.count(), 0);
        let file = path.join("existing");
        fs::write(&file, b"keep")?;
        assert!(ensure_packages_directory(&file).is_err());
        assert_eq!(fs::read(file)?, b"keep");
        Ok(())
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn desktop_actions_select_the_displayed_prerequisite_or_target() -> Result<()> {
        let mut check = Assessment {
            code: 1,
            folder: None,
            data: json!({"Elevated":true, "Build":17763, "ProductType":3, "UBR":107,
                "Decision":{"Plan":{"KBs":"KB5137289, KB5143582",
                    "MissingKBs":"KB5137289, KB5143582","MissingCount":2}}}),
        };
        review::add_remediation(&mut check.data);
        let items = json!([
            {"KB":"KB5137289","ForKB":"KB5137289","State":"PLANNED"},
            {"KB":"KB5005112","ForKB":"KB5005112","State":"PLANNED","Prerequisite":true},
            {"KB":"KB5062557","ForKB":"KB5062557","State":"PLANNED","Prerequisite":true,"DependsOn":["KB5005112"]},
            {"KB":"KB5143582","ForKB":"KB5143582","State":"PLANNED","DependsOn":["KB5062557"]}
        ]);
        installation::refresh(&mut check.data, &json!({"Items":items}));
        let expected = ["KB5005112", "KB5062557", "KB5137289", "KB5143582"];
        for (index, kb) in expected.iter().enumerate() {
            let input = check.download_input();
            let row = &input["Remediation"][index];
            assert_eq!(row.as_object().unwrap().len(), 4);
            assert_eq!(row["KB"], *kb);
            let selected = remediation_input(input, index)?;
            assert_eq!(selected["RequestedKB"], *kb);
            assert_eq!(selected["RequestedPrerequisite"] == true, index < 2);
        }
        assert_eq!(check.data["Decision"]["Plan"]["MissingCount"], 2);
        Ok(())
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn desktop_download_keeps_the_scan_and_previous_export_intact() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut check = Assessment {
            code: 1,
            folder: None,
            data: json!({"Host":"example","Elevated":false,"Build":20348,"ProductType":3,
                "UBR":5800,"Findings":[],
                "Decision":{"Risk":"高危","RiskEn":"High risk","ExitCode":1,
                "Plan":{"MissingKBs":"KB5143584","MissingCount":1}}}),
        };
        report::add_summary(&mut check.data);
        check.apply_downloads(
            json!({"State":"PLANNED","Items":[{"KB":"KB5143584","State":"PLANNED"}]}),
        );
        assert!(check.can_download_missing());
        let input = check.download_input();
        assert_eq!(input["Decision"]["Plan"], check.data["Decision"]["Plan"]);
        assert!(input.get("Findings").is_none());
        assert!(
            crate::start_download(
                crate::DownloadRequest::Missing(check.download_input()),
                "",
                WsusOptions::default()
            )
            .is_err()
        );
        assert!(
            crate::start_download(
                crate::DownloadRequest::Missing(check.download_input()),
                "ftp://wsus.example.test",
                WsusOptions::default()
            )
            .is_err()
        );

        // The worker must recheck eligibility before attempting any network I/O.
        let server = "https://wsus.example.test";
        let receiver = crate::start_download(
            crate::DownloadRequest::Missing(check.download_input()),
            server,
            WsusOptions::default(),
        )?;
        let crate::DownloadUpdate::Finished(outcome) =
            receiver.recv_timeout(std::time::Duration::from_secs(5))?
        else {
            panic!("ineligible worker attempted a download")
        };
        assert_eq!(outcome?["State"], "REVIEW");
        check.data["Elevated"] = json!(true);
        let decision = check.data["Decision"].clone();
        let first = check.export(root.path())?;
        let snapshot = fs::read(&first)?;
        check.apply_downloads(json!({"State":"READY","RequestedKB":"KB5143584",
            "Items":[{"KB":"KB5143584","State":"VERIFIED","File":"package.cab"}]}));
        assert!(check.can_download_missing());
        for _ in 0..2 {
            check.apply_downloads(
                json!({"Mode":"MANUAL","State":"READY","Target":"Windows Server 2019",
                "Items":[{"KB":"KB5143582","State":"CACHED"}]}),
            );
            assert!(check.can_download_missing());
            assert_eq!(check.data["Decision"], decision);
            assert_eq!(check.data["SummaryEn"]["MissingKBs"], "KB5143584");
            assert!(report::download_lines(&check.data).contains("Windows Server 2019"));
        }
        assert!(String::from_utf8_lossy(&snapshot).contains("Awaiting download"));
        check.apply_downloads(json!({"State":"READY","Server":server,
            "Items":[{"KB":"KB5143584","State":"VERIFIED","File":"package.msu"}]}));
        assert!(check.folder.is_none());
        assert!(!check.can_download_missing());
        assert!(
            crate::start_download(
                crate::DownloadRequest::Missing(check.download_input()),
                server,
                WsusOptions::default()
            )
            .is_err()
        );
        assert_eq!(check.code, 1);
        assert_eq!(check.data["Decision"], decision);
        assert_eq!(check.data["SummaryEn"]["DownloadState"], "READY");
        assert_eq!(fs::read_dir(root.path())?.count(), 1);
        let second = check.export(root.path())?;
        assert_ne!(first, second);
        assert_eq!(fs::read(first)?, snapshot);
        assert!(fs::read_to_string(second)?.contains("package.msu"));
        Ok(())
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn desktop_export_only_on_request_and_once_per_scan() -> Result<()> {
        let root = tempfile::tempdir()?;
        let assessment = || {
            let mut data = json!({"Host":"example", "Decision":{"Risk":"通过","RiskEn":"Pass"}});
            report::add_summary(&mut data);
            Assessment {
                data,
                code: 0,
                folder: None,
            }
        };
        let mut check = assessment();
        assert!(check.report_path(true).is_err());
        assert_eq!(fs::read_dir(root.path())?.count(), 0);
        assert!(check.export(&root.path().join("no-such-parent")).is_err());
        assert!(check.folder.is_none());
        let first = check.export(root.path())?;
        assert_eq!(check.export(root.path())?, first);
        assert_eq!(fs::read_dir(root.path())?.count(), 1);
        assert_eq!(fs::read_dir(check.report_path(true)?)?.count(), 3);
        fs::write(&first, "externally modified")?;
        assert_ne!(check.export(root.path())?, first);
        assert_eq!(fs::read_to_string(&first)?, "externally modified");
        let mut next = assessment();
        assert!(next.folder.is_none());
        assert_ne!(next.export(root.path())?, first);
        assert_eq!(fs::read_dir(root.path())?.count(), 3);
        Ok(())
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn save_as_survives_an_inaccessible_export_without_changing_the_verdict() -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        let root = tempfile::tempdir()?;
        let other = tempfile::tempdir()?;
        let mut data = json!({"Host":"example","Decision":{"Risk":"警告","RiskEn":"Warning"}});
        report::add_summary(&mut data);
        let mut check = Assessment {
            data: data.clone(),
            code: 6,
            folder: None,
        };
        let invalid = root.path().join("not-a-directory");
        fs::write(&invalid, "keep")?;
        let err = check.export(&invalid).unwrap_err();
        assert!(format!("{err:#}").contains("Save report as"));
        assert!(check.folder.is_none());
        let first = check.save_report_as(root.path())?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&first)?;
        let error = check.export(root.path()).unwrap_err();
        assert!(format!("{error:#}").contains("previous report"));
        assert_eq!(check.folder.as_deref(), first.parent());
        let second = check.save_report_as(other.path())?;
        assert!(second.starts_with(other.path()));
        assert_eq!(check.report_path(false)?, second);
        assert_eq!(fs::read_dir(check.report_path(true)?)?.count(), 3);
        assert!(check.save_report_as(&invalid).is_err());
        assert_eq!(check.folder.as_deref(), second.parent());
        assert_eq!(check.code, 6);
        assert_eq!(check.data, data);
        drop(lock);
        assert_eq!(fs::read(&first)?, fs::read(&second)?);
        assert_eq!(fs::read_to_string(invalid)?, "keep");
        let third = check.save_report_as(other.path())?;
        assert_ne!(third, second);
        assert!(second.is_file());
        Ok(())
    }

    #[test]
    fn report_directories_are_unique_and_local() {
        let parent = tempfile::tempdir().unwrap();
        let first = report_folder(parent.path(), "Test").unwrap();
        let second = report_folder(parent.path(), "Test").unwrap();
        assert_ne!(first, second);
        assert!(first.is_dir() && second.is_dir());
        assert!(safe_path(Path::new(r"\\server\external"), true).is_err());
        assert!(safe_path(Path::new(r"C:\folder\..\outside"), true).is_err());
        assert!(safe_path(Path::new(r"C:\folder\readme:stream"), true).is_err());
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn wsus_csv_preserves_order_and_requires_unique_idcs_and_private_ipv4() {
        assert!(parse_wsus_sites("idc,ip\n").unwrap().is_empty());
        let csv = "\u{feff}\r\n IdC , IP \r\n 华东（主） , 10.0.0.1 \r\n\r\nB-2 (a)_1.0,10.0.0.1\nC,172.31.0.2\nD,192.168.2.1";
        let sites = parse_wsus_sites(csv).unwrap();
        assert_eq!(sites.len(), 4);
        assert_eq!(sites[0], ("华东（主）".into(), "10.0.0.1".into()));
        assert_eq!(sites[1], ("B-2 (a)_1.0".into(), "10.0.0.1".into()));
        for ip in [
            "127.0.0.1",
            "172.32.1.1",
            "192.169.0.1",
            "8.8.8.8",
            "10.0.0.1:8530",
            "http://10.0.0.1",
            "10.0.0.1/",
            "10.0.0.1,extra",
            "::1",
            "example.com",
        ] {
            let err = parse_wsus_sites(&format!("idc,ip\n\nsecret,{ip}"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("line 3") && !err.contains("secret") && !err.contains(ip));
        }
        for name in ["", "Ａ\u{202e}b", "X\tY", "=A", "-1", "+A", "@X", "aBc"] {
            assert!(parse_wsus_sites(&format!("idc,ip\nABC,10.1.2.3\n{name},10.1.2.4")).is_err());
        }
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn wsus_csv_bounds_use_utf16_units_bytes_and_data_rows() {
        for (n, valid) in [(24, true), (25, false)] {
            assert_eq!(
                parse_wsus_sites(&format!("idc,ip\n{},10.0.0.1", "𠮷".repeat(n))).is_ok(),
                valid
            );
        }
        let mut rows = String::from("idc,ip\n");
        for i in 0..1024 {
            rows.push_str(&format!("{i},10.0.0.1\n"));
        }
        assert_eq!(parse_wsus_sites(&rows).unwrap().len(), 1024);
        assert!(parse_wsus_sites(&(rows + "extra,10.0.0.1")).is_err());
        assert!(parse_wsus_sites(&("idc,ip\n".to_string() + &" ".repeat(256 * 1024))).is_err());
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn wsus_list_is_optional_read_only_and_fixed_to_the_executable_folder() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let exe = temp.path().join("IIS-check.exe");
        let path = temp.path().join("wsus-list.csv");
        fs::write(temp.path().join("other.csv"), "idc,ip\nOther,10.0.0.42")?;
        assert!(wsus_sites_beside(&exe)?.is_empty());
        assert!(!path.exists());
        let original = "idc,ip\r\nEast,10.0.0.1\r\n";
        fs::write(&path, original)?;
        assert_eq!(
            wsus_sites_beside(&exe)?,
            [("East".to_string(), "10.0.0.1".to_string())]
        );
        assert_eq!(fs::read_to_string(&path)?, original);
        fs::write(&path, b"idc,ip\n\xff")?;
        assert!(
            wsus_sites_beside(&exe)
                .unwrap_err()
                .to_string()
                .contains("line 2")
        );
        assert_eq!(fs::read_dir(temp.path())?.count(), 2);
        Ok(())
    }
}
