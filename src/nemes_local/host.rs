//! Local Windows servicing evidence. The CLR directory names do not identify
//! the installed .NET servicing branch. Read the product registration instead.
use super::{Scan, events::Event, reg_dword, reg_exists, reg_string, safe_path};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, FixedOffset, Local, NaiveDate, NaiveDateTime, Utc};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap, fs, io, mem::size_of_val, os::windows::ffi::OsStrExt, path::Path,
    ptr::null_mut,
};
use windows_sys::Win32::{
    Security::{
        CheckTokenMembership, CreateWellKnownSid, SECURITY_MAX_SID_SIZE,
        WinBuiltinAdministratorsSid,
    },
    Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FFI_SIGNATURE, VS_FIXEDFILEINFO,
        VerQueryValueW,
    },
    System::WindowsProgramming::GetComputerNameW,
};
use winreg::{
    RegKey,
    enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY},
};
use wmi::WMIConnection;

pub(super) fn computer_name() -> Option<String> {
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: the input capacity is in UTF-16 units, the returned length excludes NUL.
    if unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    String::from_utf16(buf.get(..len as usize)?).ok()
}

pub(crate) fn is_admin() -> bool {
    let mut sid = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
    let mut len = size_of_val(&sid) as u32;
    let mut member = 0;
    // SAFETY: SID storage is DWORD aligned. A null token asks about the current
    // effective token, so a filtered UAC administrator is not elevated.
    unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            sid.as_mut_ptr().cast(),
            &mut len,
        ) != 0
            && CheckTokenMembership(null_mut(), sid.as_mut_ptr().cast(), &mut member) != 0
            && member != 0
    }
}

fn framework_line(release: Option<u32>, installed: bool, version: &str) -> &'static str {
    match release {
        Some(533320..) => "4.8.1",
        Some(528040..) => "4.8",
        Some(461808..) => "4.7.2",
        Some(461308..) => "4.7.1",
        Some(460798..) => "4.7",
        Some(394802..) => "4.6.2",
        None if installed
            && (version == "4.0"
                || version.strip_prefix("4.0.").is_some_and(|tail| {
                    tail.split('.').count() <= 2
                        && tail
                            .split('.')
                            .all(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                })) =>
        {
            "4.0"
        }
        _ => "未知或早于 4.6.2",
    }
}

// A missing key and an existing key with missing or contradictory values
// are different states. The latter must never exempt a component from review.
fn ndp_state(install: Option<u32>, release: Option<u32>) -> Option<bool> {
    match (install, release) {
        (Some(0), None) => Some(false),
        (Some(1), _) | (None, Some(1..)) => Some(true),
        _ => None,
    }
}

fn framework_installed(net35: Option<bool>, net4: Option<bool>) -> Option<bool> {
    match (net35, net4) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

// Match the per-product CVRF snapshot bundled with the standalone checker.
// Keep the CLR 2 and CLR 4 floors separate, including split servicing packages.
struct Baseline {
    kbs: &'static [&'static str],
    clr2: &'static str,
    clr4: &'static str,
}

fn baseline(build: u32, product: u32, line: &str, net35: bool) -> Option<Baseline> {
    if !matches!(product, 1..=3)
        || product != 1 && !matches!(build, 14393 | 17763 | 20348 | 26100)
        || product == 1 && build == 20348
    {
        return None;
    }
    let legacy = matches!(line, "4.6.2" | "4.7" | "4.7.1" | "4.7.2");
    let kbs: &'static [&'static str] = match (build, line) {
        // With no 4.x registration or files, use the OS's in-box servicing
        // package for 3.5 only. An unknown 4.x state must not enter this path.
        (14393, "未安装") if net35 => &["KB5134786"],
        (17763, "未安装") if net35 => &["KB5137290"],
        (19044 | 19045, "未安装") if net35 => &["KB5137288"],
        (20348, "未安装") if net35 => &["KB5137287"],
        (26100 | 26200, "未安装") if net35 => &["KB5137282"],
        (26300, "未安装") if net35 => &["KB5137299"],
        (28000, "未安装") if net35 => &["KB5138063"],
        (14393, _) if legacy => &["KB5134786"],
        (14393, "4.8") if net35 => &["KB5137295", "KB5134786"],
        (14393, "4.8") => &["KB5137295"],
        (17763, _) if legacy && (product != 1 || line == "4.7.2") => &["KB5137290"],
        (17763, "4.8") => &["KB5137289"],
        (19044 | 19045, "4.8") => &["KB5137288"],
        (19044 | 19045, "4.8.1") => &["KB5137285"],
        (20348, "4.8") => &["KB5137287"],
        (20348, "4.8.1") => &["KB5137284"],
        (26100 | 26200, "4.8.1") => &["KB5137282"],
        (26300, "4.8.1") => &["KB5137299"],
        (28000, "4.8.1") if net35 => &["KB5137297", "KB5138063"],
        (28000, "4.8.1") => &["KB5137297"],
        _ => return None,
    };
    let clr2 = match build {
        14393 => "2.0.50727.8990",
        17763 => "2.0.50727.9077",
        _ => "2.0.50727.9192",
    };
    let clr4 = match line {
        "未安装" => "",
        "4.8" => "4.8.4813.0",
        "4.8.1" if build == 26300 => "4.8.10011.0",
        "4.8.1" => "4.8.9366.0",
        _ => "4.7.4152.0",
    };
    Some(Baseline { kbs, clr2, clr4 })
}

pub(super) fn parse_version(input: &str) -> Option<[u16; 4]> {
    let mut parts = input.split('.');
    let mut version = [0; 4];
    for part in &mut version {
        *part = parts.next()?.parse().ok()?;
    }
    parts.next().is_none().then_some(version)
}

fn minimum<'a>(version: &str, baseline: &'a Value) -> Option<&'a str> {
    let branch = match parse_version(version)? {
        [2, 0, 50727, _] => "CLR2",
        [4, 6..=8, _, _] => "CLR4",
        _ => return None,
    };
    baseline.get(branch)?.as_str()
}

pub(super) fn version_state(version: &str, baseline: &Value) -> &'static str {
    let (Some(v), Some(floor)) = (
        parse_version(version),
        minimum(version, baseline).and_then(parse_version),
    ) else {
        return "UNKNOWN";
    };
    if v < floor {
        return "OLD";
    }
    match floor {
        [4, 7, _, _] if v[1] != 7 => "UNKNOWN",
        [4, 8, 4813, _] if v[2] >= 9000 => "UNKNOWN",
        [4, 8, 9366, _] if v[2] >= 10000 => "UNKNOWN",
        _ => "FIXED",
    }
}

pub(super) fn dll_version(path: &Path) -> Option<String> {
    file_version(&safe_path(path, false).ok()?).ok()
}

fn file_version(path: &Path) -> Result<String> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: wide is NUL-terminated. The version resource is read as data only.
    let bytes = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), null_mut()) };
    ensure!(
        (1..=4 * 1024 * 1024).contains(&bytes),
        "invalid version resource size"
    );
    let mut buffer = vec![0u32; (bytes as usize).div_ceil(4)];
    let mut fixed = null_mut();
    let mut len = 0;
    // SAFETY: buffer has the requested capacity. VerQueryValueW returns a borrowed
    // pointer into that same buffer, checked below before reading the structure.
    unsafe {
        ensure!(
            GetFileVersionInfoW(wide.as_ptr(), 0, bytes, buffer.as_mut_ptr().cast()) != 0,
            "cannot read version resource"
        );
        ensure!(
            VerQueryValueW(
                buffer.as_ptr().cast(),
                windows_sys::w!("\\"),
                &mut fixed,
                &mut len
            ) != 0,
            "no fixed version data"
        );
    }
    let size = size_of::<VS_FIXEDFILEINFO>();
    let offset = (fixed as usize)
        .checked_sub(buffer.as_ptr() as usize)
        .context("invalid resource pointer")?;
    ensure!(
        len as usize >= size
            && offset
                .checked_add(size)
                .is_some_and(|end| end <= bytes as usize),
        "truncated version resource"
    );
    // SAFETY: bounds checked above. VS_FIXEDFILEINFO contains only DWORDs.
    let info = unsafe { fixed.cast::<VS_FIXEDFILEINFO>().read_unaligned() };
    ensure!(
        info.dwSignature == VS_FFI_SIGNATURE as u32,
        "invalid version signature"
    );
    let (ms, ls) = (info.dwFileVersionMS, info.dwFileVersionLS);
    Ok(format!(
        "{}.{}.{}.{}",
        ms >> 16,
        ms & 0xffff,
        ls >> 16,
        ls & 0xffff
    ))
}

fn disk_state(version: &str, base: &Value, clr: &str, net35: bool) -> &'static str {
    // Servicing can leave files behind when a Windows feature is removed.
    if version.split('.').next() != Some(clr) || (clr == "2" && !net35) {
        return "UNKNOWN";
    }
    version_state(version, base)
}

fn inspect_dll(s: &mut Scan, path: &Path, clr: &str, bits: &str) {
    let Ok(path) = safe_path(path, true) else {
        s.gap("DLL", "System.Web.dll 读取失败");
        return;
    };
    match path.try_exists() {
        Ok(false) => return,
        Ok(true) => {}
        Err(_) => {
            s.gap("DLL", "System.Web.dll 读取失败");
            return;
        }
    }
    let Some(version) = dll_version(&path) else {
        s.gap("DLL", "System.Web.dll 读取失败");
        return;
    };
    let net35 = s.data["Net35"] == true;
    let state = disk_state(&version, &s.data["Baseline"], clr, net35);
    if state == "UNKNOWN" {
        s.gap("DLL", "DLL 文件版本与可核实的分支不一致");
    }
    s.push(
        "Disk",
        json!({
            "Path":path.to_string_lossy(), "Bits":bits, "CLR":clr,
            "Minimum":minimum(&version, &s.data["Baseline"]), "Version":version, "State":state,
        }),
    );
}

fn disk_evidence(s: &mut Scan) {
    let windows = s.windows.clone();
    let clr2 = s.data["Net35"] == true;
    let clr4 = s.data["Net4Installed"] == true;
    let active = |clr: &str| if clr == "2" { clr2 } else { clr4 };
    for (framework, bits) in [("Framework", "32"), ("Framework64", "64")] {
        for (version, clr) in [("v2.0.50727", "2"), ("v4.0.30319", "4")] {
            if !active(clr) {
                continue;
            }
            let path = windows
                .join("Microsoft.NET")
                .join(framework)
                .join(version)
                .join("System.Web.dll");
            inspect_dll(s, &path, clr, bits);
        }
    }
    let mut count = 4;
    'gac: for dir in ["assembly", r"Microsoft.NET\assembly"] {
        if (dir == "assembly" && !clr2) || (dir != "assembly" && !clr4) {
            continue;
        }
        for (location, bits) in [
            ("GAC_32", "32"),
            ("GAC_64", "64"),
            ("GAC_MSIL", "MSIL"),
            ("GAC", "MSIL"),
        ] {
            let root = windows.join(dir).join(location).join("System.Web");
            let Ok(root) = safe_path(&root, true) else {
                s.gap("DLL", "GAC 路径不可读或存在重解析点");
                continue;
            };
            let entries = match fs::read_dir(root) {
                Ok(entries) => entries,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    s.gap("DLL", "GAC 路径不可读或存在重解析点");
                    continue;
                }
            };
            for entry in entries {
                if count >= 100 || s.expired() {
                    s.gap(
                        "DLL",
                        if s.expired() {
                            "超时未采集"
                        } else {
                            "GAC 目录过多"
                        },
                    );
                    break 'gac;
                }
                count += 1;
                let Ok(entry) = entry else {
                    s.gap("DLL", "GAC 路径不可读或存在重解析点");
                    continue;
                };
                if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                    s.gap("DLL", "GAC 路径不可读或存在重解析点");
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                let clr = if name.starts_with("2.0.") || name.starts_with("v2.0_") {
                    "2"
                } else {
                    "4"
                };
                if active(clr) {
                    inspect_dll(s, &entry.path().join("System.Web.dll"), clr, bits);
                }
            }
        }
    }
    for clr in ["4", "2"] {
        if !active(clr) {
            continue;
        }
        for bits in ["32", "64"] {
            if bits == "64" && cfg!(target_pointer_width = "32") {
                continue;
            }
            let found = s.data["Disk"].as_array().is_some_and(|rows| {
                rows.iter()
                    .any(|row| row["CLR"] == clr && (row["Bits"] == bits || row["Bits"] == "MSIL"))
            });
            if !found {
                s.gap(
                    "DLL",
                    &format!("缺少 CLR{clr} {bits} 位 System.Web.dll 证据"),
                );
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct OsInfo {
    caption: String,
    version: String,
    build_number: String,
    product_type: u32,
    last_boot_up_time: Option<String>,
}

#[derive(Deserialize)]
struct HotFix {
    #[serde(rename = "HotFixID")]
    kb: Option<String>,
    #[serde(rename = "InstalledOn")]
    installed: Option<String>,
}

fn dmtf_time(input: &str) -> Option<DateTime<Utc>> {
    // DMTF timestamps carry six fractional digits and a signed UTC offset in minutes.
    if input.len() != 25 || !input.is_ascii() || !matches!(input.as_bytes()[21], b'+' | b'-') {
        return None;
    }
    let local = NaiveDateTime::parse_from_str(&input[..21], "%Y%m%d%H%M%S%.6f").ok()?;
    let minutes = input[21..].parse::<i32>().ok()?;
    let offset = FixedOffset::east_opt(minutes * 60)?;
    Some(local.and_local_timezone(offset).single()?.to_utc())
}

fn filetime(ticks: u64) -> Option<DateTime<Utc>> {
    let delta = ticks.checked_sub(116_444_736_000_000_000)?;
    DateTime::from_timestamp(
        (delta / 10_000_000) as i64,
        ((delta % 10_000_000) * 100) as u32,
    )
}

// Only for KBs selected by the bundled baseline and its verified replacements.
fn release_utc(kb: &str) -> DateTime<Utc> {
    let release_day = match kb {
        "KB5143994" | "KB5144098" => 14,
        "KB5143899" | "KB5143901" => 11,
        "KB5143578" | "KB5143579" | "KB5143580" | "KB5143581" | "KB5143582" | "KB5143583"
        | "KB5143584" | "KB5143587" | "KB5143588" => 10,
        _ => 8,
    };
    NaiveDate::from_ymd_opt(2026, 12, release_day)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .unwrap()
        .and_utc()
}

#[derive(Debug, PartialEq)]
enum QfeDate {
    Day(NaiveDate),
    Unknown,
    OutsideWindow,
}

fn qfe_day(input: &str, window: Option<(DateTime<Utc>, DateTime<Utc>)>) -> QfeDate {
    let text = input.trim();
    if text.len() == 16 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return u64::from_str_radix(text, 16)
            .ok()
            .and_then(filetime)
            .map_or(QfeDate::Unknown, |t| {
                QfeDate::Day(t.with_timezone(&Local).date_naive())
            });
    }
    for fmt in ["%Y-%m-%d", "%Y/%m/%d", "%Y%m%d", "%Y年%m月%d日"] {
        if let Ok(date) = NaiveDate::parse_from_str(text, fmt) {
            return QfeDate::Day(date);
        }
    }
    // Resolve MDY vs DMY only if the KB release and this scan exclude exactly
    // one reading. Never use the boot time or an old success to select a date.
    let mdy = NaiveDate::parse_from_str(text, "%m/%d/%Y").ok();
    let dmy = NaiveDate::parse_from_str(text, "%d/%m/%Y").ok();
    match (mdy, dmy) {
        (Some(a), Some(b)) if a != b => {
            let Some((release, captured)) = window else {
                return QfeDate::Unknown;
            };
            let days = release.with_timezone(&Local).date_naive()
                ..=captured.with_timezone(&Local).date_naive();
            match (days.contains(&a), days.contains(&b)) {
                (true, false) => QfeDate::Day(a),
                (false, true) => QfeDate::Day(b),
                (false, false) => QfeDate::OutsideWindow,
                (true, true) => QfeDate::Unknown,
            }
        }
        _ => mdy.or(dmy).map_or(QfeDate::Unknown, QfeDate::Day),
    }
}

const CBS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing";

// The December 10 Windows Server 2016 rollup carries the same four System.Web.dll
// version/SHA-256 pairs as the December 8 OS update. It never covers .NET 4.8's
// separate KB5137295. File lists: https://support.microsoft.com/help/5134786
// and https://support.microsoft.com/help/5143581 .
fn replacement(build: u32, kb: &str) -> Option<&'static str> {
    (build == 14393 && kb == "KB5134786").then_some("KB5143581")
}

// MSRC CVRF 2026-Dec, CVE-2026-105519. The Windows 11 and Server 2025
// servicing branches share build 26100 but have different KBs and revisions.
// Cumulative successors: https://support.microsoft.com/help/5143899 and /5143901.
type OsUpdate = (&'static str, u32);

#[derive(Clone, Copy)]
struct WindowsBaseline {
    standard: OsUpdate,
    hotpatch: Option<OsUpdate>,
    superseding: Option<OsUpdate>,
}

fn iis_baseline(build: u32, product: u32) -> Option<WindowsBaseline> {
    let (standard, hotpatch, superseding) = match (build, product) {
        (14393, 1..=3) => (("KB5143581", 9784), None, None),
        (17763, 1..=3) => (("KB5143582", 9625), None, None),
        (19044 | 19045, 1) => (("KB5143583", 7943), None, None),
        (20348, 2 | 3) => (("KB5143584", 6019), None, None),
        (26100, 2 | 3) => (("KB5143580", 34034), Some(("KB5143588", 33922)), None),
        (26100 | 26200 | 26300, 1) => (
            ("KB5143579", 10251),
            Some(("KB5143587", 10187)),
            Some(("KB5143899", 10253)),
        ),
        (28000, 1) => (("KB5143578", 3782), None, Some(("KB5143901", 3784))),
        _ => return None,
    };
    Some(WindowsBaseline {
        standard,
        hotpatch,
        superseding,
    })
}

// MSRC CVRF 2026-Dec, CVE-2026-145705. HTTP.sys can be used without
// W3SVC. The standard 105519 rollups supersede these older fixes. Keep the
// original floor for devices on the earlier security update.
#[derive(Clone, Copy)]
struct HttpBaseline {
    original: OsUpdate,
    hotpatches: &'static [OsUpdate],
    rollup: WindowsBaseline,
}

fn http_baseline(build: u32, product: u32) -> Option<HttpBaseline> {
    let rollup = iis_baseline(build, product)?;
    let (original, hotpatches): (_, &[OsUpdate]) = match rollup.standard.0 {
        "KB5143582" => (("KB5134640", 9623), &[]),
        "KB5143583" => (("KB5134642", 7940), &[]),
        "KB5143584" => (("KB5133464", 6016), &[]),
        // /help/5143588 and /help/5143994 explicitly include the December 8
        // hotpatches. Never mix this server chain with Windows 11 build 26100.
        "KB5143580" => (
            ("KB5134635", 34029),
            &[
                ("KB5134633", 33917),
                ("KB5143439", 33919),
                ("KB5143588", 33922),
                ("KB5143994", 33923),
            ],
        ),
        "KB5143579" => (
            ("KB5135566", 10248),
            &[
                ("KB5135659", 10185),
                ("KB5143587", 10187),
                ("KB5144098", 10191),
            ],
        ),
        "KB5143578" => (("KB5135564", 3779), &[]),
        _ => return None,
    };
    Some(HttpBaseline {
        original,
        hotpatches,
        rollup,
    })
}

impl HttpBaseline {
    fn keys(self) -> impl Iterator<Item = OsUpdate> {
        [self.original, self.rollup.standard]
            .into_iter()
            .chain(self.rollup.superseding)
            .chain(self.hotpatches.iter().copied())
    }

    fn selected(
        self,
        ubr: Option<u32>,
        inventory: &HashMap<String, Registration>,
    ) -> WindowsBaseline {
        let registered = |(kb, _): &OsUpdate| inventory.get(*kb).is_some_and(|r| r.qfe || r.cbs);
        let superseding = self
            .rollup
            .superseding
            .filter(registered)
            .unwrap_or(self.rollup.standard);
        // A known hotpatch build with no usable registration is inconclusive.
        // An inactive registration is insufficient for a restart waiver.
        let hotpatch = self
            .hotpatches
            .iter()
            .copied()
            .find(|u| Some(u.1) == ubr)
            .or_else(|| self.hotpatches.iter().copied().rev().find(registered))
            .or_else(|| self.hotpatches.first().copied());
        WindowsBaseline {
            standard: self.original,
            hotpatch,
            superseding: Some(superseding),
        }
    }

    fn evidence(
        self,
        ubr: Option<u32>,
        inventory: &HashMap<String, Registration>,
        read: impl Fn(&str) -> Value,
    ) -> (WindowsBaseline, Value) {
        let base = self.selected(ubr, inventory);
        let registered = |(kb, _): &OsUpdate| inventory.get(*kb).is_some_and(|r| r.qfe || r.cbs);
        let active = base.hotpatch.filter(|(_, rev)| Some(*rev) == ubr);
        let chosen = [active, base.superseding, Some(self.original), base.hotpatch]
            .into_iter()
            .flatten()
            .find(registered)
            .unwrap_or(self.original);
        let mut row = read(chosen.0);
        // Before registration appears, a start or failed attempt for the actual
        // download target still rules out a confirmed missing update.
        if chosen == self.original
            && !registered(&chosen)
            && row["EvidenceConflict"] == false
            && row["Event43"].is_null()
        {
            let target = read(self.rollup.standard.0);
            if target["BootRelation"] == "START_ONLY" || target["EvidenceConflict"] == true {
                row = target;
            }
        }
        // A post-boot rollup still needs a reboot for IIS. It does not undo
        // an independently verified HTTP.sys fix on the exact running build.
        // update_row suppresses boot ordering for incomplete or conflicting evidence.
        if base.superseding == Some(chosen)
            && row["EvidenceKB"] == chosen.0
            && row["BootRelation"] == "AFTER_BOOT"
            && ubr == Some(self.original.1)
            && registered(&self.original)
        {
            let original = read(self.original.0);
            if original["EvidenceKB"] == self.original.0
                && original["BootRelation"] == "BEFORE_BOOT"
            {
                row = original;
            }
        }
        row["KB"] = json!(self.original.0);
        row["Hotpatch"] = json!(self.hotpatches.contains(&chosen));
        if row["Found"] == false && self.hotpatches.iter().any(registered) {
            row["EvidenceConflict"] = json!(true);
        }
        (base, row)
    }

    fn report(self, build: u32, selected: WindowsBaseline) -> Value {
        let mut value = selected.report(build);
        value["TargetKB"] = json!(self.rollup.standard.0);
        value["HotpatchKBs"] = json!(self.hotpatches.iter().map(|u| u.0).collect::<Vec<_>>());
        value
    }
}

impl WindowsBaseline {
    // Verified cumulative hotpatches only. See Microsoft Support /help/5143994
    // (Server 2025 includes KB5143588) and /help/5144098 (client includes
    // KB5143587). Require exact registration as well as this running revision.
    fn companion(self) -> Option<OsUpdate> {
        match self.hotpatch?.0 {
            "KB5143588" => Some(("KB5143994", 33923)),
            "KB5143587" => Some(("KB5144098", 10191)),
            "KB5143994" => Some(("KB5143588", 33922)),
            "KB5144098" => Some(("KB5143587", 10187)),
            _ => None,
        }
    }

    fn for_revision(mut self, ubr: Option<u32>) -> Self {
        if let Some(other) = self.companion().filter(|u| Some(u.1) == ubr) {
            self.hotpatch = Some(other);
        }
        self
    }

    fn report(self, build: u32) -> Value {
        let version = |(_, ubr): OsUpdate| format!("10.0.{build}.{ubr}");
        json!({
            "KBs":[self.standard.0], "Minimum":version(self.standard),
            "HotpatchKB":self.hotpatch.map(|u| u.0), "HotpatchMinimum":self.hotpatch.map(version),
            "SupersedingKB":self.superseding.map(|u| u.0), "SupersedingMinimum":self.superseding.map(version)
        })
    }

    // Select only among applicable, currently registered updates. Neither
    // a matching revision nor a historical event proves current installation.
    fn evidence(
        self,
        build: u32,
        inventory: &HashMap<String, Registration>,
        events: &[Event],
        boot: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
        complete: bool,
    ) -> Value {
        // A matching cumulative hotpatch can coexist with an older registration.
        let active = self
            .hotpatch
            .filter(|(id, _)| matches!(*id, "KB5143994" | "KB5144098"));
        // A registered but inactive hotpatch is inconclusive. Do not treat it
        // as either a confirmed reboot exemption or proof of a missing package.
        let selected = [
            active,
            self.superseding,
            Some(self.standard),
            self.hotpatch,
            self.companion(),
        ]
        .into_iter()
        .flatten()
        .find(|(kb, _)| inventory.get(*kb).is_some_and(|r| r.qfe || r.cbs))
        .unwrap_or(self.standard);
        let mut row = update_row(selected.0, build, inventory, events, boot, now, complete);
        row["KB"] = json!(self.standard.0);
        row["Hotpatch"] =
            json!(self.hotpatch == Some(selected) || self.companion() == Some(selected));
        row
    }

    fn restart(self, row: &Value, ubr: Option<u32>) -> &'static str {
        if row["Hotpatch"] != true {
            return restart_state(std::slice::from_ref(row));
        }
        // /help/5143587 and /help/5143588 explicitly require no restart.
        // Verify *this* hotpatch and its active OS revision, never infer hotpatch
        // enrollment or skip reboot from the build number alone.
        if self
            .hotpatch
            .is_some_and(|(kb, revision)| row["EvidenceKB"] == kb && ubr == Some(revision))
            && row["Found"] == true
            && row["Incomplete"] == false
            && row["EvidenceConflict"] == false
            && row["BootRelation"] != "CONFLICT"
            && row["BootRelation"] != "START_ONLY"
        {
            "NOT_REQUIRED"
        } else {
            "UNKNOWN"
        }
    }
}

// A bundle title can identify timing only if the applicable child has a current
// registration dated the same local day. Never use the bundle as proof of installation.
// https://support.microsoft.com/help/5139772 and https://support.microsoft.com/help/5139776
fn parent_kb(build: u32, kb: &str) -> Option<&'static str> {
    match (build, kb) {
        (17763, "KB5137289" | "KB5137290") => Some("KB5139772"),
        // Both Win10 rollup IDs are listed in /help/5137285 and /help/5137288.
        (19044, "KB5137285" | "KB5137288") => Some("KB5139806"),
        (19045, "KB5137285" | "KB5137288") => Some("KB5139773"),
        (20348, "KB5137287" | "KB5137284") => Some("KB5139776"),
        _ => None,
    }
}

#[derive(Default, Clone, Copy)]
struct Registration {
    // Supplementary proof requires a privileged scan and readable, clear reboot flags.
    allow_supplement: bool,
    servicing_incomplete: bool,
    qfe: bool,
    cbs: bool,
    qfe_day: Option<NaiveDate>,
    qfe_outside_window: bool,
    cbs_day: Option<NaiveDate>,
    cbs_at: Option<DateTime<Utc>>,
    conflict: bool,
}

impl Registration {
    fn add_qfe(&mut self, kb: &str, raw: &str, captured: DateTime<Utc>) {
        let day = match qfe_day(raw, Some((release_utc(kb), captured))) {
            QfeDate::Day(day) => Some(day),
            QfeDate::Unknown => None,
            QfeDate::OutsideWindow => {
                self.qfe_outside_window = true;
                None
            }
        };
        self.add(false, true, day);
    }

    fn add_cbs(&mut self, installed: bool, time: Option<DateTime<Utc>>) {
        if installed {
            if self.cbs && self.cbs_at != time {
                self.conflict = true;
            }
            self.cbs_at = time;
        }
        self.add(
            true,
            installed,
            time.map(|t| t.with_timezone(&Local).date_naive()),
        );
    }

    fn add(&mut self, cbs: bool, installed: bool, day: Option<NaiveDate>) {
        if !installed {
            // Keep a contrary CBS state even when another source claims success.
            self.conflict = true;
            return;
        }
        if day.is_some() && self.day().is_some() && day != self.day() {
            self.conflict = true;
        }
        if cbs {
            self.cbs = true;
            self.cbs_day = self.cbs_day.max(day);
        } else {
            self.qfe = true;
            self.qfe_day = self.qfe_day.max(day);
        }
    }

    fn day(&self) -> Option<NaiveDate> {
        self.qfe_day.or(self.cbs_day)
    }
}

#[derive(Default)]
pub(super) struct ServicingStack {
    highest: Option<u32>,
    incomplete: bool,
}

impl ServicingStack {
    fn revision(identity: &str, suffix: &str, build: u32) -> Option<u32> {
        let tail = identity.strip_prefix("PACKAGE_FOR_SERVICINGSTACK")?;
        if !tail.is_empty() {
            let number = tail.strip_prefix('_')?;
            if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        let version = suffix.strip_prefix("31bf3856ad364e35~amd64~~")?;
        if version.contains('+') {
            return None;
        }
        let [branch, revision, _, _] = parse_version(version)?;
        (u32::from(branch) == build && revision > 0).then_some(u32::from(revision))
    }

    fn record(&mut self, revision: u32, state: Option<u32>) {
        match state {
            Some(0x70 | 0x80) => self.highest = self.highest.max(Some(revision)),
            Some(_) => {}
            None => self.incomplete = true,
        }
    }

    pub(super) fn installed(&self) -> Option<u32> {
        self.highest.filter(|_| !self.incomplete)
    }
}

// Exact neutral x64 CBS identities from the signed offline update catalog.
// Map only the three prerequisite LCUs and two SSUs. Neither a partial version nor the identity
// of a different cumulative update establishes its registration or state.
fn prerequisite_kb(identity: &str, suffix: &str) -> Option<&'static str> {
    if identity != "PACKAGE_FOR_ROLLUPFIX" {
        return match (identity, suffix) {
            ("PACKAGE_FOR_KB5005112", "31bf3856ad364e35~amd64~~17763.2111.1.0") => {
                Some("KB5005112")
            }
            ("PACKAGE_FOR_KB5134638", "31bf3856ad364e35~amd64~~14393.9773.1.4") => {
                Some("KB5134638")
            }
            _ => None,
        };
    }
    match suffix {
        "31bf3856ad364e35~amd64~~14393.8246.1.20" => Some("KB5062560"),
        "31bf3856ad364e35~amd64~~17763.7558.1.16" => Some("KB5062557"),
        "31bf3856ad364e35~amd64~~20348.3932.1.11" => Some("KB5062572"),
        _ => None,
    }
}

// Neutral x64 Package_for_RollupFix versions from the December 2026
// WSUS offline catalog (through 20348) and the MSUs' LCUCompDB metadata
// (26100 and newer). The servicing branch can differ from the OS build:
// 19044/19045 use 19041, and 26200/26300 use the client 26100 packages.
// Only look up the result in the host's applicable inventory. Never infer
// a hotpatch, a later LCU, or a KB from the first two version fields.
fn rollup_kb(identity: &str, suffix: &str) -> Option<&'static str> {
    if identity != "PACKAGE_FOR_ROLLUPFIX" {
        return None;
    }
    match suffix.strip_prefix("31bf3856ad364e35~amd64~~")? {
        "14393.9782.1.25" => Some("KB5134786"),
        "14393.9784.1.1" => Some("KB5143581"),
        "17763.9623.1.32" => Some("KB5134640"),
        "17763.9625.1.1" => Some("KB5143582"),
        "19041.7940.1.35" => Some("KB5134642"),
        "19041.7943.1.1" => Some("KB5143583"),
        "20348.6016.1.32" => Some("KB5133464"),
        "20348.6019.1.1" => Some("KB5143584"),
        "26100.34029.1.29" => Some("KB5134635"),
        "26100.34034.1.1" => Some("KB5143580"),
        "26100.10248.1.23" => Some("KB5135566"),
        "26100.10251.1.1" => Some("KB5143579"),
        "26100.10253.1.1" => Some("KB5143899"),
        "28000.3779.1.27" => Some("KB5135564"),
        "28000.3782.1.1" => Some("KB5143578"),
        "28000.3784.1.1" => Some("KB5143901"),
        _ => None,
    }
}

pub(super) fn visit_cbs<T>(
    inventory: &mut HashMap<String, T>,
    mut stack: Option<(u32, &mut ServicingStack)>,
    expired: impl Fn() -> bool,
    mut visit: impl FnMut(&mut T, u32, &RegKey, bool),
) -> Result<()> {
    // Exact Microsoft package identities only. InstallTime is never read as
    // installation evidence for a staged, pending or superseded package.
    let packages = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(format!(r"{CBS}\Packages"), KEY_READ | KEY_WOW64_64KEY)?;
    for (index, key) in packages.enum_keys().enumerate() {
        ensure!(index < 100_000 && !expired(), "CBS inventory incomplete");
        let key = key?;
        let Some((identity, suffix)) = key.split_once('~') else {
            continue;
        };
        let suffix = suffix.to_ascii_lowercase();
        if !suffix.starts_with("31bf3856ad364e35~") {
            continue;
        }
        let upper = identity.to_ascii_uppercase();
        if let Some((build, stack)) = &mut stack
            && let Some(revision) = ServicingStack::revision(&upper, &suffix, *build)
        {
            // Missing SSU state must not invalidate independent .NET evidence.
            let state = packages
                .open_subkey_with_flags(&key, KEY_READ | KEY_WOW64_64KEY)
                .and_then(|package| package.get_value("CurrentState"));
            stack.record(revision, state.ok());
            continue;
        }
        let prerequisite = prerequisite_kb(&upper, &suffix);
        let Some(item) = prerequisite
            .or_else(|| rollup_kb(&upper, &suffix))
            .or_else(|| {
                upper.strip_prefix("PACKAGE_FOR_").filter(|code| {
                    !matches!(
                        *code,
                        "KB5005112" | "KB5134638" | "KB5062560" | "KB5062557" | "KB5062572"
                    )
                })
            })
            .and_then(|code| inventory.get_mut(code))
        else {
            continue;
        };
        let package = packages.open_subkey_with_flags(&key, KEY_READ | KEY_WOW64_64KEY)?;
        visit(
            item,
            package.get_value("CurrentState")?,
            &package,
            prerequisite.is_some(),
        );
    }
    Ok(())
}

fn cbs_records(
    s: &Scan,
    inventory: &mut HashMap<String, Registration>,
    stack: Option<(u32, &mut ServicingStack)>,
) -> Result<()> {
    visit_cbs(
        inventory,
        stack,
        || s.expired(),
        |item, state, package, _| {
            let installed = state == 0x70;
            let hi = package.get_value::<u32, _>("InstallTimeHigh").ok();
            let lo = package.get_value::<u32, _>("InstallTimeLow").ok();
            let date = hi
                .zip(lo)
                .and_then(|(high, low)| filetime((u64::from(high) << 32) | u64::from(low)));
            item.add_cbs(installed, date);
        },
    )
}

fn machine(s: &mut Scan, wmi: Option<&WMIConnection>) -> Option<DateTime<Utc>> {
    if let Some(name) = computer_name() {
        s.data["Host"] = json!(name);
    } else {
        s.gap_en("Host", "主机名不可读", "Cannot read the computer name.");
    }
    let admin = is_admin();
    s.data["Elevated"] = json!(admin);
    if !admin {
        s.gap("Host", "当前未提权，使用管理员权限复查");
    }
    s.data["PendingKnown"] = json!(true);
    for (label, key) in [
        ("CBS", format!(r"{CBS}\RebootPending")),
        (
            "WU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
                .to_owned(),
        ),
    ] {
        match reg_exists(&key) {
            Ok(true) => s.push("Pending", json!(label)),
            Ok(false) => {}
            Err(_) => {
                s.data["PendingKnown"] = json!(false);
                s.gap_en(
                    "Host",
                    "系统重启标志不可读",
                    "Could not read system restart indicators.",
                );
            }
        }
    }
    let info = wmi?.raw_query::<OsInfo>("SELECT Caption,Version,BuildNumber,ProductType,LastBootUpTime FROM Win32_OperatingSystem")
        .ok()?.into_iter().next()?;
    s.data["OS"] = json!(format!("{} {}", info.caption, info.version));
    s.data["Build"] = json!(info.build_number.parse::<u32>().ok()?);
    s.data["ProductType"] = json!(info.product_type);
    let boot = dmtf_time(info.last_boot_up_time.as_deref()?)?;
    if boot > s.until {
        return None;
    }
    s.data["BootUtc"] = json!(boot);
    Some(boot)
}

#[derive(Default, Debug, PartialEq)]
struct Ndp {
    missing: bool,
    install: Option<u32>,
    release: Option<u32>,
    version: String,
}

fn ndp_view(branch: &str, view: u32) -> io::Result<Ndp> {
    let path = format!(r"SOFTWARE\Microsoft\NET Framework Setup\NDP\{branch}");
    let key =
        match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(&path, KEY_READ | view) {
            Ok(key) => key,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(Ndp {
                    missing: true,
                    install: Some(0),
                    ..Default::default()
                });
            }
            Err(e) => return Err(e),
        };
    let dword = |name| match key.get_value::<u32, _>(name) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    };
    let install = dword("Install")?;
    let release = if branch == "v3.5" {
        None
    } else {
        dword("Release")?
    };
    let version = if branch == r"v4\Full" && install == Some(1) && release.is_none() {
        key.get_value("Version").unwrap_or_default()
    } else {
        String::new()
    };
    Ok(Ndp {
        missing: false,
        install,
        release,
        version,
    })
}

// A view with a missing key can be supplemented by a readable second view.
// An explicit Install=0 or a denied read is never treated as a missing key.
fn merge_views(a: Option<Ndp>, b: Option<Ndp>) -> (&'static str, Option<Ndp>) {
    let (Some(a), Some(b)) = (a, b) else {
        return ("UNREADABLE", None);
    };
    if a == b {
        return ("MATCHED", Some(a));
    }
    if a.missing {
        return ("SINGLE", Some(b));
    }
    if b.missing {
        return ("SINGLE", Some(a));
    }
    ("CONFLICT", None)
}

fn ndp(s: &mut Scan, branch: &str) -> Option<Ndp> {
    let a = ndp_view(branch, KEY_WOW64_64KEY).ok();
    let b = ndp_view(branch, KEY_WOW64_32KEY).ok();
    let view = |item: &Option<Ndp>| {
        item.as_ref().map(|v| {
            json!({
                "Missing":v.missing, "Install":v.install, "Release":v.release
            })
        })
    };
    let (left, right) = (view(&a), view(&b));
    let (state, value) = merge_views(a, b);
    s.push(
        "NdpViews",
        json!({"Branch":branch,"State":state,"View64":left,"View32":right}),
    );
    value
}

// A missing Full key alone does not prove that 4.x was uninstalled.
fn clr4_absent(s: &mut Scan) -> Result<bool> {
    let client = ndp(s, r"v4\Client").context("CLR4 Client registration")?;
    let windows = &s.windows;
    if ndp_state(client.install, client.release) != Some(false) {
        return Ok(false);
    }
    for dir in ["Framework", "Framework64"] {
        let path = windows
            .join("Microsoft.NET")
            .join(dir)
            .join(r"v4.0.30319\System.Web.dll");
        if safe_path(&path, true)?.try_exists()? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn framework(s: &mut Scan) -> Option<Baseline> {
    s.data["NdpViews"] = json!([]);
    let net35 = ndp(s, "v3.5").and_then(|reg| ndp_state(reg.install, None));
    if net35.is_none() {
        s.gap("Host", "无法确认 .NET Framework 3.5 安装状态");
    }
    let full = ndp(s, r"v4\Full").unwrap_or_default();
    let mut installed = ndp_state(full.install, full.release);
    if full.install == Some(0) {
        match clr4_absent(s) {
            Ok(true) if full.release.is_none() => {}
            Ok(_) => {
                s.gap("Host", ".NET Framework 4.x 注册信息与组件证据不一致");
                installed = None;
            }
            Err(_) => {
                s.gap("Host", "无法确认 .NET Framework 4.x 安装状态");
                installed = None;
            }
        }
    } else if installed.is_none() {
        s.gap("Host", "无法确认 .NET Framework 4.x 安装状态");
    }
    let net4 = match installed {
        Some(true) => framework_line(full.release, full.install == Some(1), &full.version),
        Some(false) => "未安装",
        None => "未知",
    };
    let presence = framework_installed(net35, installed);
    s.data["FrameworkInstalled"] = json!(presence);
    s.data["Net35Known"] = json!(net35.is_some());
    s.data["Net35"] = json!(net35 == Some(true));
    s.data["Net4Installed"] = json!(installed);
    s.data["Net4"] = json!(net4);
    s.data["Release"] = json!(full.release.unwrap_or_default());
    if presence == Some(false) {
        s.data["Restart"] = json!("NOT_APPLICABLE");
        return None;
    }
    // An unreadable 4.x registration must not fall back to the CLR 2-only KB.
    if presence.is_none()
        || installed.is_none()
        || net35.is_none()
        || s.data["HostProfile"]["State"] == "CONFLICT"
    {
        return None;
    }
    let base = baseline(
        s.data["Build"].as_u64().unwrap_or_default() as u32,
        s.data["ProductType"].as_u64().unwrap_or_default() as u32,
        net4,
        net35 == Some(true),
    );
    if let Some(b) = &base {
        s.data["Baseline"] = json!({"KBs":b.kbs,"CLR2":b.clr2,"CLR4":b.clr4});
    } else if net4 == "4.0" {
        s.gap(
            "Host",
            "检出 .NET Framework 4.0，当前基线未覆盖此版本，请核对系统支持状态和适用更新",
        );
    } else {
        s.gap(
            "Host",
            "未匹配 MSRC 产品与 .NET 分支，旧版系统需单独核实支持状态",
        );
    }
    base
}

fn title_has(event: &Event, kb: &str) -> bool {
    event
        .get("updateTitle")
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|item| item.eq_ignore_ascii_case(kb))
}

// A bundle or a title naming several different updates cannot establish
// which individual package failed or subsequently succeeded.
fn direct_update(event: &Event, kb: &str) -> bool {
    title_has(event, kb)
        && !event
            .get("updateTitle")
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|token| {
                matches!(token.len(), 9 | 10)
                    && token.as_bytes()[..2].eq_ignore_ascii_case(b"KB")
                    && token[2..].bytes().all(|b| b.is_ascii_digit())
                    && !token.eq_ignore_ascii_case(kb)
            })
}

fn servicing_state(event: &Event) -> &'static str {
    if event.id == 3 || event.get("failed") == "true" {
        "FAILED"
    } else if event.id == 2 && event.get("removed") == "true" {
        "REMOVED"
    } else if event.id == 2 && event.get("installed") == "true" {
        "INSTALLED"
    } else {
        "OTHER"
    }
}

#[derive(Default)]
struct Timeline<'a> {
    start: Option<&'a Event>,
    success: Option<&'a Event>,
    failure: Option<&'a Event>,
    latest: Option<&'a Event>,
    servicing: Option<&'a Event>,
    boot_record: Option<&'a Event>,
    earlier_boot: bool,
    conflict: bool,
    invalid_history: bool,
    removed: bool,
}

fn invalid_order(history: &[&Event]) -> bool {
    history.iter().any(|e| e.record == 0)
        || history
            .windows(2)
            .any(|p| p[0].record >= p[1].record || p[0].at > p[1].at)
}

impl<'a> Timeline<'a> {
    fn include_servicing(&mut self, events: &'a [Event], kb: &str) {
        // Record IDs order events only within a channel. Keep the most recent
        // failure even if an independent channel confirms a later installation.
        let mut history: Vec<_> = events
            .iter()
            .filter(|e| {
                e.channel == "Servicing" && e.get("packageIdentifier").eq_ignore_ascii_case(kb)
            })
            .collect();
        history.sort_unstable_by_key(|e| e.record);
        self.servicing = history.last().copied();
        self.invalid_history |= invalid_order(&history);
        let setup_failure = history
            .iter()
            .rev()
            .copied()
            .find(|e| servicing_state(e) == "FAILED");
        self.failure = setup_failure
            .into_iter()
            .chain(self.failure)
            .max_by_key(|e| e.at);
        self.removed = self.servicing.is_some_and(|e| {
            servicing_state(e) == "REMOVED" && self.latest.is_none_or(|last| e.at >= last.at)
        });
        // A later Setup failure invalidates an older 19, including its matching
        // start. A fresh 43 remains an open attempt until separately completed.
        let retry = self.failure.is_some()
            && self
                .servicing
                .zip(self.success)
                .is_some_and(|(e, success)| servicing_state(e) == "OTHER" && e.at >= success.at);
        let current = |e: &&Event| {
            !self.removed && !retry && self.failure.is_none_or(|failed| e.at > failed.at)
        };
        self.start = self.start.filter(current);
        self.success = self.success.filter(current);
    }
}

fn update_events<'a>(
    events: &'a [Event],
    kb: &str,
    parent: Option<&str>,
    day: Option<NaiveDate>,
    boot: Option<DateTime<Utc>>,
) -> Timeline<'a> {
    let boot_record = events
        .iter()
        .filter(|e| e.channel == "Boot" && e.id == 12)
        .max_by_key(|e| e.record);
    let mut relevant: Vec<_> = events
        .iter()
        .filter(|e| {
            e.channel == "Update"
                && matches!(e.id, 19 | 20 | 43)
                && (title_has(e, kb) || parent.is_some_and(|p| title_has(e, p)))
        })
        .collect();
    relevant.sort_unstable_by_key(|e| e.record);
    let mut result = Timeline {
        boot_record,
        ..Default::default()
    };
    let Some(&last) = relevant.last() else {
        return result;
    };
    result.latest = Some(last);
    result.failure = relevant.iter().rev().copied().find(|e| e.id == 20);
    result.invalid_history = invalid_order(&relevant);
    // A new retry or failed installation supersedes the older success as
    // evidence of the latest operation. Do not reuse an earlier attempt's start.
    if last.record == 0
        || relevant.iter().any(|e| e.at > last.at)
        || (last.id == 43 && !title_has(last, kb))
        || (!title_has(last, kb) && day != Some(last.at.with_timezone(&Local).date_naive()))
    {
        result.conflict = true;
        return result;
    }
    if last.id == 19 {
        result.success = Some(last);
    }
    // Event 12 may be missing for the current boot. Never combine a previous
    // session's record ID with WMI's timestamp. Require a dated direct event
    // on an earlier day, with a five-minute guard around midnight/boot skew.
    result.earlier_boot = boot.zip(boot_record).is_some_and(|(t, b)| {
        let end_day = last.at.with_timezone(&Local).date_naive();
        b.record > 0
            && b.at < last.at
            && t - last.at > chrono::Duration::minutes(5)
            && end_day < t.with_timezone(&Local).date_naive()
            && day.is_some_and(|d| d <= end_day)
            && title_has(last, kb)
    });
    let crosses_boot = |e: &Event| {
        boot.zip(boot_record).is_some_and(|(t, b)| {
            let boundary = if result.earlier_boot { b.at } else { t };
            e.record == b.record || (e.record < b.record) != (e.at < boundary)
        })
    };
    result.invalid_history |= result.failure.is_some_and(crosses_boot);
    if crosses_boot(last) {
        result.conflict = true;
        return result;
    }
    // A failed attempt has no matching success in System. Only separate
    // evidence strictly later than the failure can resolve it in update_row.
    if last.id == 20 {
        return result;
    }
    // A direct start without a later success is incomplete, not contradictory.
    // Never pair this attempt with an older success (even for the same KB).
    if last.id == 43 {
        result.start = Some(last);
        return result;
    }
    let guid = last.get("updateGuid").trim();
    let revision = last.get("updateRevisionNumber").trim();
    // A placeholder shared by two events cannot identify an installation.
    static GUID: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$").unwrap()
    });
    let id = guid
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(guid);
    if !GUID.is_match(id)
        || id == "00000000-0000-0000-0000-000000000000"
        || !revision.bytes().all(|c| c.is_ascii_digit())
        || revision.parse::<u32>().is_err()
    {
        return result;
    }
    let previous = relevant
        .iter()
        .rev()
        .skip(1)
        .take_while(|e| e.id == 43)
        // With no registration date, never reach past a newer attempt
        // to find a matching start from an older installation.
        .take(if day.is_none() { 1 } else { relevant.len() })
        .find(|e| {
            title_has(e, kb) == title_has(last, kb)
                && guid.eq_ignore_ascii_case(e.get("updateGuid").trim())
                && revision == e.get("updateRevisionNumber").trim()
        });
    if let Some(&previous) = previous {
        if previous.record == 0
            || previous.record >= last.record
            || previous.at >= last.at
            || crosses_boot(previous)
        {
            result.conflict = true;
        } else {
            result.start = Some(previous);
        }
    }
    result
}

fn boot_relation(
    now: DateTime<Utc>,
    boot: Option<DateTime<Utc>>,
    day: Option<NaiveDate>,
    start: Option<DateTime<Utc>>,
    success: Option<DateTime<Utc>>,
) -> &'static str {
    let Some(boot) = boot else {
        return "TIME_UNKNOWN";
    };
    if boot > now || day.is_some_and(|d| d > now.with_timezone(&Local).date_naive()) {
        return "TIME_UNKNOWN";
    }
    let boot_day = boot.with_timezone(&Local).date_naive();
    let Some(end) = success else {
        // A QFE calendar date is not a midnight timestamp.
        return match day {
            None => "TIME_UNKNOWN",
            Some(d) if d == boot_day => "SAME_DAY",
            Some(d) if d < boot_day => "BEFORE_BOOT",
            Some(_) => "DATE_AFTER_BOOT",
        };
    };
    if end > now || end == boot {
        return "TIME_UNKNOWN";
    }
    if start.is_some_and(|t| t >= end) {
        return "CONFLICT";
    }
    if day.is_some_and(|d| d > end.with_timezone(&Local).date_naive() || d < boot_day && end > boot)
    {
        return "CONFLICT";
    }
    if end < boot {
        return "BEFORE_BOOT";
    }
    // Event 19 can be recorded during startup. Only a matching event 43
    // after the boot proves that this installation began in the new session.
    match start {
        None => "UNPAIRED",
        Some(t) if t == boot => "TIME_UNKNOWN",
        Some(t) if t < boot => "ACROSS_BOOT",
        Some(_) => "AFTER_BOOT",
    }
}

fn update_row(
    kb: &str,
    build: u32,
    inventory: &HashMap<String, Registration>,
    events: &[Event],
    boot: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    complete: bool,
) -> Value {
    let actual = replacement(build, kb)
        .filter(|id| inventory.get(*id).is_some_and(|r| r.qfe || r.cbs))
        .unwrap_or(kb);
    let registration = inventory.get(actual).copied().unwrap_or_default();
    let Registration {
        allow_supplement,
        servicing_incomplete,
        qfe,
        cbs,
        qfe_day,
        qfe_outside_window,
        cbs_day,
        cbs_at,
        conflict,
    } = registration;
    let day = registration.day();
    let parent = parent_kb(build, actual);
    let mut timeline = update_events(events, actual, parent, day, boot);
    timeline.include_servicing(events, actual);
    let Timeline {
        failure,
        servicing,
        removed,
        ..
    } = timeline;
    let found = (qfe || cbs) && !conflict;
    let release = release_utc(actual);
    let invalid_failure = failure.is_some_and(|failed| {
        failed.at < release
            || failed.at > now
            || (failed.channel == "Update" && !direct_update(failed, actual))
            || timeline.invalid_history
            || timeline
                .boot_record
                .is_some_and(|b| b.record == 0 || b.at > now)
            || timeline.latest.is_some_and(|last| {
                (last.at == failed.at && last.id != 20)
                    || (last.at > failed.at && !direct_update(last, actual))
            })
    });
    let started = timeline.start.map(|e| e.at);
    let ended = timeline.success.map(|e| e.at);
    let event_kb = timeline.success.or(timeline.start).and_then(|e| {
        if title_has(e, actual) {
            Some(actual)
        } else {
            parent
        }
    });
    // The exact CBS time is supplementary. It must agree with a separate
    // dated registration, have a plausible release date and not contradict
    // the event timeline. It cannot by itself prove a reboot is pending.
    let invalid_time = qfe_outside_window
        || day.is_some_and(|d| {
            d < release.with_timezone(&Local).date_naive()
                || d > now.with_timezone(&Local).date_naive()
        })
        || [started, ended, cbs_at]
            .into_iter()
            .flatten()
            .any(|t| t < release || t > now)
        || boot
            .zip(ended)
            .zip(cbs_at)
            .is_some_and(|((b, end), at)| (at < b) != (end < b));
    let start_only = started.is_some() && ended.is_none();
    let after = ended.or(started).or_else(|| failure.map(|e| e.at));
    let relevant_service = servicing
        .filter(|e| servicing_state(e) != "FAILED" && after.is_none_or(|last| e.at >= last));
    let complete = complete && (failure.is_none() || ended.is_some() || !servicing_incomplete);
    let conflict_evidence =
        conflict || timeline.conflict || invalid_time || invalid_failure || removed;
    let can_supplement = allow_supplement
        && found
        && complete
        && qfe
        && qfe_day.is_some()
        && !conflict_evidence
        && ended.is_none()
        && boot.is_some_and(|b| b <= now)
        && cbs_at
            .is_none_or(|at| after.is_none_or(|start| at > start) && boot.is_some_and(|b| at < b));
    let service_success = relevant_service.filter(|e| {
        can_supplement
            && servicing_state(e) == "INSTALLED"
            && e.record > 0
            && e.at >= release
            && boot.is_some_and(|b| e.at < b)
            && after.is_none_or(|at| e.at > at)
            && Some(e.at.with_timezone(&Local).date_naive()) == qfe_day
    });
    let corroborated = cbs_at.filter(|&at| {
        found
            && complete
            && qfe
            && cbs
            && qfe_day == cbs_day
            && qfe_day.is_some()
            && !conflict_evidence
            && ended.is_none()
            && if failure.is_some() || start_only {
                // A newer, unfinished or ambiguous Setup transition precludes
                // recovery by CBS alone. A prior failure is the lower bound.
                can_supplement && relevant_service.is_none()
            } else {
                relevant_service.is_none_or(|e| e.at < at)
            }
            && boot.is_some_and(|b| {
                at < b
                    && b <= now
                    && (failure.is_some()
                        || start_only
                        || day == Some(b.with_timezone(&Local).date_naive()))
            })
    });
    let installed = ended
        .or_else(|| service_success.map(|e| e.at))
        .or(corroborated);
    // A bundle title identifies the rollup only. Its exact time cannot
    // establish when this child package was installed on the boot date.
    let bundle_only = event_kb.is_some() && event_kb != Some(actual);
    let unresolved = failure.is_some() && installed.is_none() && !start_only;
    let relation = if conflict_evidence || unresolved {
        "CONFLICT"
    } else if start_only && installed.is_none() {
        "START_ONLY"
    } else if !found
        || !complete
        || (installed.is_none()
            && relevant_service.is_some_and(|e| {
                day.zip(boot).is_some_and(|(d, b)| {
                    d < b.with_timezone(&Local).date_naive()
                        && d < e.at.with_timezone(&Local).date_naive()
                })
            }))
    {
        // A later servicing attempt makes an older day-only registration inconclusive.
        "TIME_UNKNOWN"
    } else if day.is_none() && ended.is_some() {
        // An exact, current QFE registration can lack InstalledOn. update_events
        // has already paired the latest 43/19 by KB, GUID, revision, record ID
        // and time. Only a direct pair completed before boot resolves this gap.
        if qfe
            && event_kb == Some(actual)
            && started.is_some()
            && ended.zip(boot).is_some_and(|(at, b)| at < b && b <= now)
        {
            "BEFORE_BOOT"
        } else {
            "REGISTRATION_UNDATED"
        }
    } else if bundle_only
        && !boot.zip(day).is_some_and(|(b, d)| {
            d < b.with_timezone(&Local).date_naive()
                || (qfe_day == cbs_day && cbs_at.is_some_and(|at| at < b))
        })
    {
        "BUNDLE_ONLY"
    } else {
        boot_relation(now, boot, day, started, installed)
    };
    let precision = if ended.is_some() {
        "Event19"
    } else if service_success.is_some() {
        "Servicing"
    } else if corroborated.is_some() {
        "CBS"
    } else if day.is_some() {
        "Day"
    } else {
        "Unknown"
    };
    let current = if conflict {
        "CONFLICT"
    } else if found {
        "INSTALLED"
    } else {
        "UNKNOWN"
    };
    // A historical 19 does not establish current registration. A date-only
    // inventory must never be serialized as an exact midnight installation.
    let mut row = json!({
        "KB":kb, "EvidenceKB":found.then_some(actual),"CurrentState":current,
        "EvidenceConflict":relation == "CONFLICT","Incomplete":!complete,
        "EventKB":event_kb,"Found":found,"QFE":qfe,"QfeDate":qfe_day,"CBS":cbs,"CbsDate":cbs_day,
        "CbsInstalledUtc":cbs_at,"StartedUtc":started,"InstalledUtc":installed,"Precision":precision,"BootRelation":relation,
        "Event19":timeline.success.map(|e| e.record),"Event43":timeline.start.map(|e| e.record),
    });
    if let Some(event) = servicing {
        row["ServicingEvent"] = json!(event.record);
        row["ServicingId"] = json!(event.id);
        row["ServicingUtc"] = json!(event.at);
        row["ServicingState"] = json!(servicing_state(event));
    }
    if let Some(failed) = failure {
        let failure_kb = if failed.channel == "Update" && !title_has(failed, actual) {
            parent
        } else {
            Some(actual)
        };
        row["FailureId"] = json!(failed.id);
        row["FailureRecord"] = json!(failed.record);
        row["FailureUtc"] = json!(failed.at);
        row["FailureKB"] = json!(failure_kb);
        let code = failed.get("errorCode");
        if !code.is_empty() {
            row["FailureCode"] = json!(code);
        }
        if relation == "CONFLICT" {
            // A registration, ambiguous timing or a newer Setup action all
            // require review before suggesting another installation.
            let confirmed = allow_supplement
                && complete
                && !conflict_evidence
                && !qfe
                && !cbs
                && boot.is_some_and(|b| b <= now)
                && relevant_service.is_none();
            row["InstallOutcome"] = json!(if confirmed { "FAILED" } else { "FAILED_REVIEW" });
        } else if installed.is_some() && found && complete {
            row["InstallOutcome"] = json!("RECOVERED");
        }
    }
    if removed {
        row["InstallOutcome"] = json!("ROLLED_BACK");
    }
    if timeline.conflict || timeline.earlier_boot || start_only || failure.is_some() || removed {
        row["EventOrder"] = json!({
            "LatestId":timeline.latest.map(|e| e.id),
            "LatestRecord":timeline.latest.map(|e| e.record),
            "LatestUtc":timeline.latest.map(|e| e.at),
            "BootRecord":timeline.boot_record.map(|e| e.record),
            "BootEventUtc":timeline.boot_record.map(|e| e.at),
            "EarlierBoot":timeline.earlier_boot,
        });
    }
    row
}

// Verify every applicable KB. One confirmed post-boot installation takes
// precedence over missing evidence for another KB.
fn restart_state(rows: &[Value]) -> &'static str {
    if rows.iter().any(|row| row["BootRelation"] == "AFTER_BOOT") {
        "PENDING"
    } else if !rows.is_empty() && rows.iter().all(|row| row["BootRelation"] == "BEFORE_BOOT") {
        "VERIFIED"
    } else {
        "UNKNOWN"
    }
}

fn updates(
    s: &mut Scan,
    wmi: Option<&WMIConnection>,
    events: &[Event],
    kbs: &[&str],
    iis: Option<WindowsBaseline>,
    http: Option<HttpBaseline>,
    boot: Option<DateTime<Utc>>,
) {
    let build = s.data["Build"].as_u64().unwrap_or_default() as u32;
    let mut inventory = HashMap::<String, Registration>::new();
    for &kb in kbs {
        inventory.entry(kb.to_owned()).or_default();
        if let Some(extra) = replacement(build, kb) {
            inventory.entry(extra.to_owned()).or_default();
        }
    }
    if let Some(base) = iis {
        for (kb, _) in [
            Some(base.standard),
            base.superseding,
            base.hotpatch,
            base.companion(),
        ]
        .into_iter()
        .flatten()
        {
            inventory.entry(kb.to_owned()).or_default();
        }
    }
    if let Some(base) = http {
        for (kb, _) in base.keys() {
            inventory.entry(kb.to_owned()).or_default();
        }
    }
    let mut complete = !s.data["GapGuide"]
        .as_array()
        .is_some_and(|g| g.iter().any(|row| row["Area"] == "Update"));
    let fixes = wmi.and_then(|w| {
        w.raw_query::<HotFix>("SELECT HotFixID,InstalledOn FROM Win32_QuickFixEngineering")
            .ok()
    });
    if let Some(fixes) = fixes {
        for fix in fixes {
            if let Some(kb) = fix.kb.map(|kb| kb.to_ascii_uppercase())
                && let Some(row) = inventory.get_mut(&kb)
            {
                row.add_qfe(&kb, fix.installed.as_deref().unwrap_or_default(), s.until);
            }
        }
    } else {
        complete = false;
        s.gap("Update", "无法读取本机 QFE 补丁清单");
    }
    let mut stack = ServicingStack::default();
    let check_stack =
        matches!(build, 17763 | 20348) && (http.is_some() || !s.data["IISBaseline"].is_null());
    if cbs_records(
        s,
        &mut inventory,
        check_stack.then_some((build, &mut stack)),
    )
    .is_err()
    {
        complete = false;
        s.gap_en(
            "Update",
            "CBS 已安装包清单读取不完整",
            "The installed CBS package inventory is incomplete.",
        );
    } else if check_stack {
        s.data["ServicingStackRevision"] = json!(stack.installed());
    }
    let allow_supplement = s.data["Elevated"] == true
        && s.data["PendingKnown"] == true
        && s.data["Pending"].as_array().is_some_and(Vec::is_empty);
    for item in inventory.values_mut() {
        item.allow_supplement = allow_supplement;
        item.servicing_incomplete = s.data["ServicingHistoryComplete"] != true;
    }
    // Share the raw inventory and System log only. Missing .NET registrations
    // must not make an independently verified OS update inconclusive, or vice versa.
    if let Some(base) = iis {
        let row = base.evidence(build, &inventory, events, boot, s.until, complete);
        let ubr = s.data["UBR"].as_u64().and_then(|n| u32::try_from(n).ok());
        if s.data["IISRestart"] == "NOT_APPLICABLE" {
            // A maintenance recommendation must never add a required KB or reboot.
            let mut reference = row;
            reference["BelowBaseline"] = json!(ubr.is_some_and(
                |u| u < base.standard.1 && !base.hotpatch.is_some_and(|(_, h)| u == h)
            ));
            s.data["IISMaintenance"] = reference;
        } else {
            s.data["IISRestart"] = json!(base.restart(&row, ubr));
            s.data["IISUpdates"] = json!([row]);
        }
    }
    if let Some(base) = http {
        let ubr = s.data["UBR"].as_u64().and_then(|n| u32::try_from(n).ok());
        let (selected, row) = base.evidence(ubr, &inventory, |id| {
            update_row(id, build, &inventory, events, boot, s.until, complete)
        });
        s.data["HttpSysBaseline"] = base.report(build, selected);
        s.data["HttpSysRestart"] = json!(selected.restart(&row, ubr));
        s.data["HttpSysUpdates"] = json!([row]);
    }
    if kbs.is_empty() {
        return;
    }
    for &kb in kbs {
        let row = update_row(kb, build, &inventory, events, boot, s.until, complete);
        if row["Found"] != true {
            s.gap("Update", &format!("未检出 {kb}，核实替代更新或安装记录"));
        }
        s.push("Updates", row);
    }
    // System-wide CBS/WU reboot flags do not identify the affected KBs.
    let restart = restart_state(s.data["Updates"].as_array().unwrap());
    if restart == "UNKNOWN" {
        s.gap("Update", "无法证明整机启动晚于所有适用补丁");
    }
    s.data["Restart"] = json!(restart);
}

// DisplayVersion corroborates a product/build pair. It can never select a
// different package by itself, even for clients sharing a build with Server.
fn os_profile(
    build: u32,
    product: u32,
    registry_build: Option<u32>,
    display: &str,
    ubr: Option<u32>,
) -> Value {
    let display = display.trim().to_ascii_uppercase();
    let display = if display.len() <= 12 && display.bytes().all(|c| c.is_ascii_alphanumeric()) {
        display.as_str()
    } else {
        ""
    };
    let expected = match build {
        14393 => "1607",
        17763 => "1809",
        19044 | 20348 => "21H2",
        19045 => "22H2",
        26100 => "24H2",
        26200 => "25H2",
        26300 => "26H2",
        28000 => "26H1",
        _ => "",
    };
    let conflict = registry_build.is_some_and(|n| n != build)
        || (!expected.is_empty() && !display.is_empty() && display != expected);
    let (state, zh, en) = if build == 0 || !matches!(product, 1..=3) {
        (
            "UNKNOWN",
            "无法读取系统类型或构建号，请核对权限。",
            "Check permissions to read the product type and build.",
        )
    } else if conflict {
        (
            "CONFLICT",
            "版本证据冲突，暂停推荐补丁。",
            "Version evidence conflicts. Patch recommendations are suspended.",
        )
    } else if matches!(product, 2 | 3)
        && matches!(build, 6001 | 6002 | 6003 | 7600 | 7601 | 9200 | 9600)
    {
        (
            "LEGACY",
            "常规支持已结束。请核实扩展更新资格及迁移计划。",
            "Standard servicing has ended. Check ESU eligibility and migration plans.",
        )
    } else if iis_baseline(build, product).is_none() {
        (
            "UNCOVERED",
            "工具未收录此系统，请核对微软支持范围。",
            "This system is outside the bundled baseline. Check Microsoft servicing coverage.",
        )
    } else if display.is_empty() {
        (
            "MATCHED",
            "按系统类型和构建号匹配。缺少版本标签。",
            "Matched by product type and build. DisplayVersion unavailable.",
        )
    } else {
        (
            "MATCHED",
            "系统类型、构建号与版本标签匹配。",
            "Product type, build and DisplayVersion match.",
        )
    };
    let family = match product {
        1 => "Windows Client",
        2 => "Windows Server (DC)",
        3 => "Windows Server",
        _ => "Windows",
    };
    let id = format!(
        "{family} · ProductType {product} · Build {build}.{} · Reg {} · DisplayVersion {}",
        ubr.map_or_else(|| "?".into(), |n| n.to_string()),
        registry_build.map_or_else(|| "?".into(), |n| n.to_string()),
        if display.is_empty() { "?" } else { display }
    );
    json!({"State": state,"DisplayVersion":display,"RegistryBuild":registry_build, "ExpectedDisplayVersion":expected,
        "ReasonZh":format!("{id} · {zh}"), "ReasonEn":format!("{id} · {en}")})
}

fn profile_framework(data: &mut Value) {
    let views = data["NdpViews"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let has = |state: &str| views.iter().any(|v| v["State"] == state);
    let mismatch = data["Disk"]
        .as_array()
        .is_some_and(|a| a.iter().any(|d| d["State"] == "UNKNOWN"))
        && !data["Baseline"].is_null();
    let (state, zh, en) = if has("CONFLICT") || mismatch {
        (
            "CONFLICT",
            "注册表视图或组件分支冲突，请核对两种位数。",
            "Registry views or installed component branches disagree. Check both architectures.",
        )
    } else if has("UNREADABLE") || data["Net35Known"] != true || !data["Net4Installed"].is_boolean()
    {
        (
            "UNKNOWN",
            "无法核实组件注册，请核对权限和文件。",
            "Cannot verify registration. Check access and files.",
        )
    } else if data["FrameworkInstalled"] == false {
        ("NOT_APPLICABLE", "未检出组件。", "Framework not detected.")
    } else if data["Baseline"].is_null() {
        (
            "UNCOVERED",
            "未匹配组件基线，请核实版本和支持期限。",
            "No matching component baseline. Check versions and servicing lifecycle.",
        )
    } else if has("SINGLE") {
        (
            "SINGLE",
            "仅一个注册表视图有记录，以文件和更新证据复核。",
            "Only one registry view has a record. Cross-check files and updates.",
        )
    } else {
        (
            "MATCHED",
            "注册信息一致。文件版本与重启另行核实。",
            "Registrations agree. File versions and reboot are checked separately.",
        )
    };
    let mut fields = vec![];
    for v in views {
        let short = |key: &str| {
            let reg = &v[key];
            if reg.is_null() {
                return "?".to_owned();
            }
            if reg["Missing"] == true {
                return "—".to_owned();
            }
            let install = reg["Install"]
                .as_u64()
                .map_or_else(|| "?".into(), |n| n.to_string());
            if let Some(n) = reg["Release"].as_u64() {
                format!("{install}/{n}")
            } else {
                install
            }
        };
        fields.push(format!(
            "{} x64 {} · x86 {}",
            v["Branch"].as_str().unwrap_or(""),
            short("View64"),
            short("View32")
        ));
    }
    let id = format!("Install/Release · {}", fields.join("  |  "));
    let profile = &mut data["HostProfile"];
    profile["FrameworkState"] = json!(state);
    profile["FrameworkZh"] = json!(format!("{id} · {zh}"));
    profile["FrameworkEn"] = json!(format!("{id} · {en}"));
}

fn patch_timeline(data: &Value) -> Value {
    let mut timeline = vec![];
    let boot = data["BootUtc"].as_str().unwrap_or("?");
    for (source, cve) in [
        ("Updates", "CVE-2026-142748"),
        ("IISUpdates", "CVE-2026-105519"),
        ("HttpSysUpdates", "CVE-2026-145705"),
    ] {
        for row in data[source].as_array().into_iter().flatten() {
            let kb = row["KB"].as_str().unwrap_or("?");
            let evidence = row["EvidenceKB"].as_str().unwrap_or("?");
            let reason = row["BootRelation"].as_str().unwrap_or("TIME_UNKNOWN");
            let outcome = row["InstallOutcome"].as_str().unwrap_or_default();
            let status = super::labels()["InstallOutcome"][outcome].as_str();
            let (zh, en) = if let Some(note) = status.filter(|_| outcome != "RECOVERED") {
                (note, super::en(note))
            } else if reason == "START_ONLY" {
                let note = super::labels()["BootRelation"][reason]
                    .as_str()
                    .unwrap_or("安装已开始，尚未确认完成");
                (note, super::en(note))
            } else if row["EvidenceConflict"] == true {
                ("更新证据冲突", "Conflicting update evidence".to_owned())
            } else if row["Incomplete"] == true {
                (
                    "更新清单或日志不完整",
                    "Incomplete update inventory or events".to_owned(),
                )
            } else if row["Found"] != true {
                (
                    "未核实当前更新登记",
                    "Current registration unverified".to_owned(),
                )
            } else if row["Hotpatch"] == true {
                let restart = if source == "HttpSysUpdates" {
                    "HttpSysRestart"
                } else {
                    "IISRestart"
                };
                if data[restart] == "NOT_REQUIRED" {
                    (
                        "已核实热补丁，无需重启",
                        "Verified hotpatch. No restart required.".to_owned(),
                    )
                } else {
                    (
                        "热补丁版本待核实",
                        "Verify the active hotpatch revision.".to_owned(),
                    )
                }
            } else {
                let note = super::labels()["BootRelation"][reason]
                    .as_str()
                    .unwrap_or("?");
                (note, super::en(note))
            };
            let date = row["InstalledUtc"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| {
                    row["QfeDate"]
                        .as_str()
                        .or(row["CbsDate"].as_str())
                        .map(|d| format!("{d} (local)"))
                })
                .unwrap_or_else(|| "?".to_owned());
            let step = if row["Hotpatch"] == true {
                "HOTPATCH"
            } else if evidence == "?" {
                "UNVERIFIED"
            } else if evidence != kb {
                "SUPERSEDING"
            } else {
                "DIRECT"
            };
            let key = if evidence == kb || evidence == "?" {
                kb.to_owned()
            } else {
                format!("{kb} ← {evidence}")
            };
            let order = &row["EventOrder"];
            let (mut zh, mut en) = (zh.to_owned(), en);
            if let Some(note) = status.filter(|_| outcome == "RECOVERED") {
                zh = format!("{note} · {zh}");
                en = format!("{} · {en}", super::en(note));
            }
            if let (Some(id), Some(record), Some(at)) = (
                row["FailureId"].as_u64(),
                row["FailureRecord"].as_u64(),
                row["FailureUtc"].as_str(),
            ) {
                let failed_kb = row["FailureKB"].as_str().unwrap_or(kb);
                let (cn, us) = if id == 20 {
                    ("更新", "Update")
                } else {
                    ("组件维护", "Servicing")
                };
                zh.push_str(&format!(
                    " · {failed_kb} 安装失败（{cn}事件 {id} #{record} {at}）"
                ));
                en.push_str(&format!(
                    " · {failed_kb} installation failed ({us} event {id} #{record} {at})"
                ));
                if let Some(code) = row["FailureCode"].as_str() {
                    zh.push_str(&format!(" · 错误码 {code}"));
                    en.push_str(&format!(" · Error code {code}"));
                }
            }
            let latest = order["LatestId"]
                .as_u64()
                .zip(order["LatestRecord"].as_u64())
                .or_else(|| row["Event19"].as_u64().map(|n| (19, n)))
                .or_else(|| row["Event43"].as_u64().map(|n| (43, n)));
            if let Some((id, record)) = latest
                .filter(|&(id, n)| id != 20 || row["FailureId"] != 20 || row["FailureRecord"] != n)
            {
                let (cn, us) = match id {
                    19 if row["Event19"].is_null() => ("此前的成功记录", "Prior success record"),
                    19 => ("安装成功", "Installation succeeded"),
                    20 => ("安装失败", "Installation failed"),
                    43 if row["Event43"].is_null() => {
                        ("此前的安装开始记录", "Prior installation start")
                    }
                    43 => ("开始安装", "Installation started"),
                    _ => ("安装结果未确认", "Installation unverified"),
                };
                zh.push_str(&format!(" · {cn}（更新事件 {id} #{record}）"));
                en.push_str(&format!(" · {us} (Update event {id} #{record})"));
            }
            if let (Some(number), Some(at)) =
                (order["BootRecord"].as_u64(), order["BootEventUtc"].as_str())
            {
                let (cn, us) = if order["EarlierBoot"] == true {
                    ("较早启动", "Earlier boot")
                } else {
                    ("启动", "Boot")
                };
                zh.push_str(&format!(" · {cn}事件 12 #{number} {at}"));
                en.push_str(&format!(" · {us} event 12 #{number} {at}"));
            }
            if let (Some(id), Some(number), Some(at)) = (
                row["ServicingId"].as_u64(),
                row["ServicingEvent"].as_u64(),
                row["ServicingUtc"].as_str(),
            ) && (row["FailureId"] != id || row["FailureRecord"] != number)
            {
                let state = row["ServicingState"].as_str().unwrap_or("OTHER");
                let note = super::labels()["ServicingState"][state]
                    .as_str()
                    .unwrap_or("组件维护操作，未确认安装成功");
                zh.push_str(&format!(" · {note}（组件维护事件 {id} #{number} {at}）"));
                en.push_str(&format!(
                    " · {} (Servicing event {id} #{number} {at})",
                    super::en(note)
                ));
            }
            timeline.push(json!({"CVE":cve,"KB":kb,"EvidenceKB":row["EvidenceKB"],"Source":step,
                "BootRelation":reason,"InstallOutcome":row["InstallOutcome"],"InstalledUtc":row["InstalledUtc"], "BootUtc":data["BootUtc"],
                "ReasonZh":format!("{key} · 安装记录 {} · 启动 {boot} · {zh}",date.replace("(local)","(本地)")),
                "ReasonEn":format!("{key} · Install record {date} · Boot {boot} · {en}")}));
        }
    }
    Value::Array(timeline)
}

pub(super) struct Inventory {
    wmi: Option<WMIConnection>,
    boot: Option<DateTime<Utc>>,
    net: Option<Baseline>,
}

// The worker checks need the boot time and installed CLR branches. Defer the
// update queries until the web service, role and active workers are known.
pub(super) fn inventory(s: &mut Scan) -> Inventory {
    const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    // Both fixed WQL queries use the local ROOT\CIMV2 namespace.
    let wmi = WMIConnection::new().ok();
    let boot = machine(s, wmi.as_ref());
    if boot.is_none() {
        s.gap("Host", "系统版本或上次启动时间不可读");
        // WMI may be disabled. The registry can still identify the product,
        // but cannot establish the last full boot time.
        if s.data["Build"] == 0 {
            const PRODUCT: &str = r"SYSTEM\CurrentControlSet\Control\ProductOptions";
            let product = reg_string(PRODUCT, "ProductType").unwrap_or_default();
            let build = reg_string(NT, "CurrentBuildNumber").and_then(|s| s.parse::<u32>().ok());
            s.data["Build"] = json!(build.unwrap_or_default());
            s.data["OS"] = json!(reg_string(NT, "ProductName").unwrap_or_default());
            s.data["ProductType"] = json!(match product.to_ascii_lowercase().as_str() {
                "winnt" => 1,
                "lanmannt" => 2,
                "servernt" => 3,
                _ => 0,
            });
        }
    }
    let build = s.data["Build"].as_u64().unwrap_or_default() as u32;
    let registry_build =
        reg_string(NT, "CurrentBuildNumber").and_then(|text| text.parse::<u32>().ok());
    let ubr = reg_dword(NT, "UBR").filter(|_| registry_build == Some(build));
    s.data["UBR"] = json!(ubr);
    let display = reg_string(NT, "DisplayVersion").unwrap_or_default();
    let product = s.data["ProductType"].as_u64().unwrap_or_default() as u32;
    s.data["HostProfile"] = os_profile(build, product, registry_build, &display, ubr);
    if s.data["HostProfile"]["State"] == "CONFLICT" {
        s.gap_en(
            "Host",
            "系统版本证据冲突，暂停推荐补丁",
            "OS version evidence conflicts. Patch recommendations are suspended.",
        );
    }
    let net = framework(s);
    if s.data["FrameworkInstalled"] == true {
        if s.expired() {
            s.gap("DLL", "超时未采集");
        } else {
            disk_evidence(s);
        }
    }
    Inventory { wmi, boot, net }
}

pub(super) fn collect_updates(s: &mut Scan, events: &[Event], host: Inventory) {
    let Inventory { wmi, boot, net } = host;
    // A loaded CLR 4 module can invalidate a provisional 3.5-only baseline.
    let net = net.filter(|_| !s.data["Baseline"].is_null());
    let build = s.data["Build"].as_u64().unwrap_or_default() as u32;
    let product = s.data["ProductType"].as_u64().unwrap_or_default() as u32;
    let scope = super::decision::iis_scope(&s.data);
    if scope == "NOT_APPLICABLE" {
        s.data["IISRestart"] = json!("NOT_APPLICABLE");
    }
    let consistent = s.data["HostProfile"]["State"] != "CONFLICT";
    let http = http_baseline(build, product).filter(|_| consistent);
    s.data["HttpSysScope"] = json!(if http.is_some() {
        "APPLICABLE"
    } else if consistent && build == 14393 && matches!(product, 1..=3) {
        s.data["HttpSysRestart"] = json!("NOT_APPLICABLE");
        "NOT_APPLICABLE"
    } else {
        "UNKNOWN"
    });
    if let Some(base) = http {
        let ubr = s.data["UBR"].as_u64().and_then(|n| u32::try_from(n).ok());
        s.data["HttpSysBaseline"] = base.report(build, base.selected(ubr, &HashMap::new()));
    }
    s.data["IISMaintenance"] = Value::Null;
    // Only installed components qualify for optional maintenance guidance.
    let iis = if (scope == "APPLICABLE"
        || (scope == "NOT_APPLICABLE" && s.data["IISInstalled"] == true))
        && s.data["HostProfile"]["State"] != "CONFLICT"
    {
        iis_baseline(build, product).map(|base| {
            base.for_revision(s.data["UBR"].as_u64().and_then(|n| u32::try_from(n).ok()))
        })
    } else {
        None
    };
    s.data["IISBaseline"] = json!(
        iis.filter(|_| scope == "APPLICABLE")
            .map(|base| base.report(build))
    );
    if matches!(build, 17763 | 20348) && (http.is_some() || !s.data["IISBaseline"].is_null()) {
        s.data["ServicingStackRevision"] = Value::Null;
    } else if build == 14393
        && (!s.data["IISBaseline"].is_null()
            || net
                .as_ref()
                .is_some_and(|base| base.kbs.contains(&"KB5134786")))
    {
        // Only the Windows rollups require this check. KB5137295 services
        // .NET 4.8 separately, including when IIS is absent.
        s.data["ServicingStackRevision"] = json!(super::package_inventory::active_14393_ssu());
    }
    if net.is_some() || iis.is_some() || http.is_some() {
        if s.expired() {
            s.gap("Update", "超时未采集");
        } else {
            updates(
                s,
                wmi.as_ref(),
                events,
                net.map_or(&[][..], |base| base.kbs),
                iis,
                http,
                boot,
            );
        }
    }
    profile_framework(&mut s.data);
    s.data["PatchTimeline"] = patch_timeline(&s.data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn prerequisites_require_the_full_neutral_cbs_identity() {
        assert_eq!(
            prerequisite_kb(
                "PACKAGE_FOR_KB5005112",
                "31bf3856ad364e35~amd64~~17763.2111.1.0"
            ),
            Some("KB5005112")
        );
        assert_eq!(
            prerequisite_kb(
                "PACKAGE_FOR_KB5134638",
                "31bf3856ad364e35~amd64~~14393.9773.1.4"
            ),
            Some("KB5134638")
        );
        assert_eq!(
            prerequisite_kb(
                "PACKAGE_FOR_KB5134638",
                "31bf3856ad364e35~x86~~14393.9773.1.4"
            ),
            None
        );
        for (version, kb) in [
            ("14393.8246.1.20", "KB5062560"),
            ("17763.7558.1.16", "KB5062557"),
            ("20348.3932.1.11", "KB5062572"),
        ] {
            let value = format!("31bf3856ad364e35~amd64~~{version}");
            let id = "PACKAGE_FOR_ROLLUPFIX";
            assert_eq!(prerequisite_kb(id, &value), Some(kb));
            assert_eq!(prerequisite_kb("PACKAGE_FOR_DOTNETROLLUP", &value), None);
            for bad in [
                value.replace("amd64", "x86"),
                value.replace("~~", "~en-us~"),
                format!("{value}0"),
            ] {
                assert_eq!(prerequisite_kb(id, &bad), None);
            }
        }
    }

    #[test]
    fn rollups_require_an_exact_neutral_identity_for_each_servicing_branch() {
        let id = "PACKAGE_FOR_ROLLUPFIX";
        for (build, product, version, kb) in [
            (14393, 3, "14393.9782.1.25", "KB5134786"),
            (14393, 3, "14393.9784.1.1", "KB5143581"),
            (17763, 3, "17763.9623.1.32", "KB5134640"),
            (17763, 3, "17763.9625.1.1", "KB5143582"),
            (19044, 1, "19041.7940.1.35", "KB5134642"),
            (19045, 1, "19041.7943.1.1", "KB5143583"),
            (20348, 2, "20348.6016.1.32", "KB5133464"),
            (20348, 3, "20348.6019.1.1", "KB5143584"),
            (26100, 3, "26100.34029.1.29", "KB5134635"),
            (26100, 2, "26100.34034.1.1", "KB5143580"),
            (26100, 1, "26100.10248.1.23", "KB5135566"),
            (26200, 1, "26100.10251.1.1", "KB5143579"),
            (26300, 1, "26100.10253.1.1", "KB5143899"),
            (28000, 1, "28000.3779.1.27", "KB5135564"),
            (28000, 1, "28000.3782.1.1", "KB5143578"),
            (28000, 1, "28000.3784.1.1", "KB5143901"),
        ] {
            let suffix = format!("31bf3856ad364e35~amd64~~{version}");
            assert_eq!(rollup_kb(id, &suffix), Some(kb));
            assert_eq!(prerequisite_kb(id, &suffix), None);
            assert_eq!(rollup_kb("PACKAGE_FOR_DOTNETROLLUP", &suffix), None);
            for invalid in [
                suffix.replace("amd64", "arm64"),
                suffix.replace("31bf", "0000"),
                suffix.replace("~~", "~en-us~"),
                format!("{suffix}0"),
            ] {
                assert_eq!(rollup_kb(id, &invalid), None, "{invalid}");
            }
            if let Some(http) = http_baseline(build, product) {
                let revision = u32::from(parse_version(version).unwrap()[1]);
                assert!(http.keys().any(|u| u == (kb, revision)));
                if build == 26100 {
                    let other = http_baseline(build, if product == 1 { 3 } else { 1 }).unwrap();
                    assert!(!other.keys().any(|u| u.0 == kb));
                }
            }
        }
        for invalid in [
            "17763.9625",
            "17763.9625.1.2",
            "17763.7558.1.16",
            "26100.33922.1.1",
            "26200.10251.1.1",
            "19045.7943.1.1",
        ] {
            assert_eq!(
                rollup_kb(id, &format!("31bf3856ad364e35~amd64~~{invalid}")),
                None
            );
        }
    }

    #[test]
    fn servicing_stack_uses_exact_native_microsoft_package_versions() {
        let name = "PACKAGE_FOR_SERVICINGSTACK";
        let suffix = "31bf3856ad364e35~amd64~~17763.7557.1.0";
        let revision = |id, version| ServicingStack::revision(id, version, 17763);
        assert_eq!(revision(name, suffix), Some(7557));
        let server_2022 = "31bf3856ad364e35~amd64~~20348.3920.1.0";
        assert_eq!(
            ServicingStack::revision("PACKAGE_FOR_SERVICINGSTACK_3920", server_2022, 20348),
            Some(3920)
        );
        assert_eq!(ServicingStack::revision(name, suffix, 20348), None);
        assert_eq!(ServicingStack::revision(name, server_2022, 17763), None);
        assert_eq!(
            revision("PACKAGE_FOR_SERVICINGSTACK_7557", suffix),
            Some(7557)
        );
        for tail in ["_", "_XX", "_7557_HELPER", "FOO"] {
            assert_eq!(
                ServicingStack::revision(&format!("{name}{tail}"), suffix, 17763),
                None
            );
        }
        for (old, new) in [
            ("31bf", "abcd"),
            ("amd64", "x86"),
            ("~~", "~en-US~"),
            ("17763", "20348"),
            ("7557", "+7557"),
            ("7557", "0"),
            (".1.0", ".1"),
            (".1.0", ".1.0.1"),
        ] {
            assert_eq!(
                ServicingStack::revision(name, &suffix.replace(old, new), 17763),
                None
            );
        }
    }

    #[test]
    fn only_proven_installed_stack_revisions_count() {
        let mut stack = ServicingStack::default();
        for state in [0x05, 0x40, 0x50, 0x60] {
            stack.record(8000, Some(state));
        }
        assert_eq!(stack.installed(), None);
        stack.record(7557, Some(0x70));
        assert_eq!(stack.installed(), Some(7557));
        stack.record(7600, Some(0x80));
        stack.record(7000, Some(0x70));
        assert_eq!(stack.installed(), Some(7600));
        stack.record(7700, None);
        assert_eq!(stack.installed(), None);
    }

    #[test]
    fn host_profiles_separate_uncovered_versions_from_conflicting_evidence() {
        for (build, product, display, expected) in [
            (26100, 3, "24H2", "MATCHED"),
            (26100, 1, "24h2", "MATCHED"),
            (20348, 2, "", "MATCHED"),
            (26300, 1, "26H1", "CONFLICT"),
            (9600, 3, "", "LEGACY"),
            (28001, 1, "26H1", "UNCOVERED"),
            (0, 0, "", "UNKNOWN"),
        ] {
            let p = os_profile(build, product, Some(build), display, None);
            assert_eq!(p["State"], expected);
            assert!(!p["ReasonEn"].as_str().unwrap().is_empty());
        }
        assert_eq!(
            os_profile(26300, 1, Some(26100), "26H2", Some(10253))["State"],
            "CONFLICT"
        );
    }

    #[test]
    fn registry_views_distinguish_an_absent_key_from_denied_and_conflicting_evidence() {
        let missing = || {
            Some(Ndp {
                missing: true,
                install: Some(0),
                ..Default::default()
            })
        };
        let installed = |r| {
            Some(Ndp {
                install: Some(1),
                release: Some(r),
                ..Default::default()
            })
        };
        assert_eq!(
            merge_views(missing(), installed(528049)),
            ("SINGLE", installed(528049))
        );
        assert_eq!(merge_views(installed(528049), None), ("UNREADABLE", None));
        assert_eq!(
            merge_views(installed(528049), installed(533320)),
            ("CONFLICT", None)
        );
        assert_eq!(
            merge_views(
                installed(528049),
                Some(Ndp {
                    install: Some(0),
                    ..Default::default()
                })
            ),
            ("CONFLICT", None)
        );
        let mut data = json!({"HostProfile":{},"NdpViews":[{"State":"CONFLICT","Branch":"v4\\Full","View64":{"Install":1,"Release":528049},"View32":{"Install":1,"Release":533320}}]});
        profile_framework(&mut data);
        assert_eq!(data["HostProfile"]["FrameworkState"], "CONFLICT");
        let reason = data["HostProfile"]["FrameworkEn"].as_str().unwrap();
        assert!(reason.contains("528049") && reason.contains("533320"));
    }

    #[test]
    fn manifest_versions_follow_system_web_on_both_clr_branches() {
        let fixture: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/nemes-host-manifests.json")).unwrap();
        assert_eq!(fixture.len(), 13);
        for case in fixture {
            let build = case["Build"].as_u64().unwrap() as u32;
            let base = baseline(
                build,
                case["ProductType"].as_u64().unwrap() as u32,
                case["Line"].as_str().unwrap(),
                case["Mscorwks"].is_string(),
            )
            .unwrap();
            let kb = case["KB"].as_str().unwrap();
            assert!(
                base.kbs.contains(&kb)
                    || base.kbs.iter().any(|id| replacement(build, id) == Some(kb))
            );
            let data = json!({"CLR2":base.clr2,"CLR4":base.clr4});
            for version in case["SystemWeb"].as_array().unwrap() {
                let v = version.as_str().unwrap();
                assert_eq!(minimum(v, &data), Some(v), "{kb}");
                assert_eq!(version_state(v, &data), "FIXED");
            }
        }
    }

    #[test]
    fn cumulative_hotpatch_requires_correct_registration_branch_and_revision() {
        assert_eq!(parent_kb(19044, "KB5137288"), Some("KB5139806"));
        assert_eq!(parent_kb(19045, "KB5137285"), Some("KB5139773"));
        let now = dmtf_time("20261217120000.000000+000").unwrap();
        for (product, rev, kb) in [(3, 33923, "KB5143994"), (1, 10191, "KB5144098")] {
            let base = iis_baseline(26100, product)
                .unwrap()
                .for_revision(Some(rev));
            let mut reg = Registration::default();
            reg.add_qfe(kb, "2026-12-15", now);
            let row = base.evidence(
                26100,
                &HashMap::from([(kb.to_string(), reg)]),
                &[],
                None,
                now,
                true,
            );
            assert_eq!(base.restart(&row, Some(rev)), "NOT_REQUIRED");
            assert_eq!(base.restart(&row, Some(rev + 1)), "UNKNOWN");
            assert_eq!(
                base.restart(
                    &base.evidence(26100, &HashMap::new(), &[], None, now, true),
                    Some(rev)
                ),
                "UNKNOWN"
            );
            let mismatched = iis_baseline(26100, product).unwrap();
            let pending = mismatched.evidence(
                26100,
                &HashMap::from([(kb.to_string(), reg)]),
                &[],
                None,
                now,
                true,
            );
            assert_eq!(pending["Hotpatch"], true);
            assert_eq!(mismatched.restart(&pending, Some(rev + 1)), "UNKNOWN");
            let other = iis_baseline(26100, 4 - product)
                .unwrap()
                .for_revision(Some(rev));
            assert_eq!(other.restart(&row, Some(rev)), "UNKNOWN");
            let timeline = patch_timeline(&json!({"IISRestart":"NOT_REQUIRED","IISUpdates":[row]}));
            assert_eq!(timeline[0]["Source"], "HOTPATCH");
            assert!(timeline[0]["ReasonEn"].as_str().unwrap().contains(kb));
        }
    }

    #[test]
    fn absence_needs_two_negative_registrations() {
        assert_eq!(ndp_state(Some(0), None), Some(false));
        assert_eq!(ndp_state(Some(1), None), Some(true));
        assert_eq!(ndp_state(None, Some(528040)), Some(true));
        assert_eq!(ndp_state(None, None), None);
        assert_eq!(ndp_state(Some(0), Some(528040)), None);
        assert_eq!(ndp_state(Some(2), None), None);
        for v in [Some(true), Some(false), None] {
            assert_eq!(framework_installed(Some(false), v), v);
            assert_eq!(framework_installed(v, Some(false)), v);
            assert_eq!(framework_installed(v, Some(true)), Some(true));
            assert_eq!(framework_installed(Some(true), v), Some(true));
        }
        assert_eq!(framework_installed(None, None), None);
    }

    #[test]
    fn confirmed_clr2_only_uses_the_in_box_package_without_a_clr4_requirement() {
        for (build, product, kb) in [
            (14393, 3, "KB5134786"),
            (17763, 2, "KB5137290"),
            (19044, 1, "KB5137288"),
            (19045, 1, "KB5137288"),
            (20348, 3, "KB5137287"),
            (26100, 3, "KB5137282"),
            (26100, 1, "KB5137282"),
            (26200, 1, "KB5137282"),
            (26300, 1, "KB5137299"),
            (28000, 1, "KB5138063"),
        ] {
            let base = baseline(build, product, "未安装", true).unwrap();
            assert_eq!(base.kbs, &[kb]);
            assert_eq!(base.clr4, "");
            let data = json!({"CLR2":base.clr2,"CLR4":base.clr4});
            assert_eq!(disk_state(base.clr2, &data, "2", true), "FIXED");
            assert_eq!(version_state("4.8.4813.0", &data), "UNKNOWN");
            assert!(baseline(build, product, "未安装", false).is_none());
            assert!(baseline(build, product, "未知", true).is_none());
            assert!(baseline(build, product, "4.0", true).is_none());
        }
        assert!(baseline(9600, 3, "未安装", true).is_none());
    }

    #[test]
    fn old_server_builds_never_borrow_a_newer_os_or_framework_update() {
        for build in [6001, 6002, 6003, 7600, 7601, 9200, 9600] {
            for product in [2, 3] {
                assert_eq!(
                    os_profile(build, product, Some(build), "", None)["State"],
                    "LEGACY"
                );
                assert!(iis_baseline(build, product).is_none());
                for net in ["3.5", "4.7.2", "4.8"] {
                    assert!(baseline(build, product, net, true).is_none());
                }
            }
        }
    }

    #[test]
    fn http_sys_roots_and_successors_require_the_correct_product() {
        for (build, product, original, oob) in [
            (17763, 3, "KB5134640", "KB5143582"),
            (19044, 1, "KB5134642", "KB5143583"),
            (20348, 2, "KB5133464", "KB5143584"),
            (26100, 3, "KB5134635", "KB5143580"),
            (26100, 1, "KB5135566", "KB5143579"),
            (26200, 1, "KB5135566", "KB5143579"),
            (26300, 1, "KB5135566", "KB5143579"),
            (28000, 1, "KB5135564", "KB5143578"),
        ] {
            let base = http_baseline(build, product).unwrap();
            let mut inv = HashMap::new();
            let selected = base.selected(None, &inv);
            assert_eq!(selected.standard.0, original);
            assert_eq!(selected.superseding.unwrap().0, oob);
            for &(id, rev) in base.hotpatches {
                inv.insert(
                    id.to_owned(),
                    Registration {
                        qfe: true,
                        ..Default::default()
                    },
                );
                let (selected, row) = base.evidence(Some(rev), &inv, |id| {
                    update_row(id, build, &inv, &[], None, Utc::now(), true)
                });
                assert_eq!(row["EvidenceKB"], id);
                assert_eq!(selected.restart(&row, Some(rev)), "NOT_REQUIRED");
                assert_eq!(selected.restart(&row, Some(rev + 1)), "UNKNOWN");
            }
        }
        for (build, product) in [(14393, 3), (14393, 1), (20348, 1), (26300, 3), (17763, 0)] {
            assert!(http_baseline(build, product).is_none());
        }
    }

    #[test]
    fn earlier_kernel_start_is_not_the_wmi_boot_for_a_superseding_rollup() {
        let boot = dmtf_time("20261217070000.000000+000").unwrap();
        let now = boot + Duration::days(2);
        let event = |id, record, time| Event {
            channel: if id == 12 { "Boot" } else { "Update" }.into(),
            id,
            record,
            at: dmtf_time(time).unwrap(),
            fields: HashMap::from([
                ("updateTitle".into(), "Windows (KB5143579)".into()),
                (
                    "updateGuid".into(),
                    "e3c4ad5d-9483-4047-bf60-7241ca82a751".into(),
                ),
                ("updateRevisionNumber".into(), "3".into()),
            ]),
        };
        let mut events = vec![
            event(19, 300, "20261216020034.000000+480"),
            event(12, 200, "20261216020000.000000+480"),
            event(12, 150, "20261215180000.000000+480"),
            event(43, 100, "20261211120000.000000+480"),
        ];
        let mut reg = Registration::default();
        reg.add_qfe("KB5143579", "2026-12-15", now);
        let inventory = HashMap::from([("KB5143579".to_owned(), reg)]);
        let http = http_baseline(26300, 1).unwrap();
        let read = |events: &[Event]| {
            http.evidence(Some(10251), &inventory, |kb| {
                update_row(kb, 26300, &inventory, events, Some(boot), now, true)
            })
        };
        let (selected, row) = read(&events);
        assert_eq!(row["BootRelation"], "BEFORE_BOOT");
        assert_eq!(row["EvidenceConflict"], false);
        assert_eq!(row["Event19"], 300);
        assert_eq!(row["Event43"], 100);
        assert_eq!(row["EventOrder"]["EarlierBoot"], true);
        assert_eq!(row["EventOrder"]["BootRecord"], 200);
        assert_eq!(row["KB"], "KB5135566");
        assert_eq!(row["EvidenceKB"], "KB5143579");
        assert_eq!(selected.restart(&row, Some(10251)), "VERIFIED");
        let mut data = json!({
            "Elevated":true, "Build":26300, "ProductType":1, "UBR":10251,
            "WebServiceInstalled":false,"WebRoleInstalled":false,"IISInstalled":false,
            "Net35":false,"Net35Known":true,"Net4Installed":true,"FrameworkInstalled":true,"Net4":"4.8.1",
            "Baseline":{"KBs":["KB5137299"],"CLR4":"4.8.10011.0"},
            "Updates":[{"KB":"KB5137299","EvidenceKB":"KB5137299","CurrentState":"INSTALLED",
                "Found":true,"EvidenceConflict":false,"Incomplete":false,"BootRelation":"BEFORE_BOOT"}],
            "Disk":[{"CLR":"4","Version":"4.8.10011.0","State":"FIXED"}],
            "Restart":"VERIFIED", "IISRestart":"NOT_APPLICABLE","Pending":[],
            "HttpSysScope":"APPLICABLE","HttpSysBaseline":http.report(26300,selected),
            "HttpSysUpdates":[row], "HttpSysRestart":"VERIFIED", "BootUtc":boot,
            "Counts":{"Defender":2},"GapGuide":[{"Area":"NetworkScope"}]
        });
        let timeline = patch_timeline(&data);
        assert!(
            timeline[1]["ReasonZh"]
                .as_str()
                .unwrap()
                .contains("较早启动事件 12 #200")
        );
        assert!(
            timeline[1]["ReasonEn"]
                .as_str()
                .unwrap()
                .contains("Update event 19 #300")
        );
        let decision = super::super::decision::decide(&data);
        assert_eq!(decision["Framework"]["PatchState"], "PATCHED");
        assert_eq!(decision["IIS"]["PatchState"], "NOT_APPLICABLE");
        assert_eq!(decision["HttpSys"]["PatchState"], "PATCHED");
        assert_eq!(decision["RemediationVerdict"]["State"], "PASS");
        assert_eq!(decision["IntrusionVerdict"]["State"], "REVIEW");
        assert_eq!(decision["Plan"]["CoveredKBs"], "KB5137299, KB5143579");
        assert_eq!(decision["Plan"]["MissingCount"], 0);
        assert_eq!(decision["Plan"]["UnverifiedKBs"], "");
        data["UBR"] = json!(10248);
        assert_ne!(
            super::super::decision::decide(&data)["HttpSys"]["PatchState"],
            "PATCHED"
        );

        // Latest failed or unfinished attempts and genuine boot order conflicts still block a pass.
        for id in [20, 43] {
            events.push(event(id, 301, "20261216020500.000000+480"));
            let blocked = read(&events).1;
            assert_eq!(
                blocked["BootRelation"],
                if id == 20 { "CONFLICT" } else { "START_ONLY" }
            );
            assert_eq!(blocked["EventOrder"]["LatestId"], id);
            assert!(blocked["Event19"].is_null());
            events.pop();
        }
        events[1].record = 400;
        assert_eq!(read(&events).1["BootRelation"], "CONFLICT");
        events[1].record = 200;
        events[1].at = boot;
        assert_eq!(read(&events).1["BootRelation"], "CONFLICT");
        events[1].record = 400;
        assert_eq!(read(&events).1["BootRelation"], "BEFORE_BOOT");
    }

    #[test]
    fn installation_start_needs_independent_completion_before_boot() {
        let boot = "2026-12-21T03:55:10.500Z".parse::<DateTime<Utc>>().unwrap();
        let now = boot + Duration::minutes(12);
        for (build, product) in [
            (14393, 3),
            (17763, 3),
            (19044, 1),
            (19045, 1),
            (20348, 2),
            (26100, 3),
            (26100, 1),
            (26200, 1),
            (26300, 1),
            (28000, 1),
        ] {
            let base = iis_baseline(build, product).unwrap();
            let (kb, ubr) = base.standard;
            let completion = boot - Duration::minutes(3);
            let day = completion.with_timezone(&Local).date_naive();
            let mut reg = Registration {
                allow_supplement: true,
                ..Default::default()
            };
            reg.add_qfe(kb, &day.to_string(), now);
            let start = || Event {
                channel: "Update".into(),
                id: 43,
                record: 238331,
                at: boot - Duration::minutes(8),
                fields: HashMap::from([("updateTitle".into(), format!("Windows ({kb})"))]),
            };
            let kernel = || Event {
                channel: "Boot".into(),
                id: 12,
                record: 239521,
                at: boot + Duration::nanoseconds(288113100),
                fields: HashMap::new(),
            };
            let setup = |id, record, at| Event {
                channel: "Servicing".into(),
                id,
                record,
                at,
                fields: HashMap::from([
                    ("packageIdentifier".into(), kb.to_owned()),
                    ("installed".into(), (id == 2).to_string()),
                ]),
            };
            let success = || setup(2, 15, completion);
            let read = |reg, events: &[Event], complete| {
                let inv = HashMap::from([(kb.to_owned(), reg)]);
                base.evidence(build, &inv, events, Some(boot), now, complete)
            };
            if let Some(http) = http_baseline(build, product) {
                let (_, row) = http.evidence(None, &HashMap::new(), |id| {
                    update_row(
                        id,
                        build,
                        &HashMap::new(),
                        &[start(), kernel()],
                        Some(boot),
                        now,
                        true,
                    )
                });
                assert_eq!(row["KB"], http.original.0);
                assert!(row["EvidenceKB"].is_null());
                assert_eq!(row["EventKB"], kb);
                assert_eq!(row["BootRelation"], "START_ONLY");
            }
            let row = read(reg, &[start(), kernel()], true);
            assert_eq!(row["CurrentState"], "INSTALLED");
            assert_eq!(row["Event43"], 238331);
            assert_eq!(row["EventOrder"]["BootRecord"], 239521);
            assert_eq!(row["BootRelation"], "START_ONLY");
            assert_eq!(row["EvidenceConflict"], false);
            assert_eq!(base.restart(&row, Some(ubr)), "UNKNOWN");
            assert!(row["InstalledUtc"].is_null());
            let msg = patch_timeline(&json!({"IISUpdates":[row],"BootUtc":boot}));
            assert!(
                msg[0]["ReasonZh"]
                    .as_str()
                    .unwrap()
                    .contains("缺少本轮成功证据")
            );

            let events = [success(), kernel(), start()];
            let verified = read(reg, &events, true);
            assert_eq!(verified["Precision"], "Servicing");
            assert_eq!(verified["ServicingEvent"], 15);
            assert!(verified["Event19"].is_null());
            assert_eq!(base.restart(&verified, Some(ubr)), "VERIFIED");
            assert_eq!(read(reg, &[success()], true)["BootRelation"], "BEFORE_BOOT");
            assert_ne!(read(reg, &events, false)["BootRelation"], "BEFORE_BOOT");
            let mut cbs = reg;
            cbs.add_cbs(true, Some(completion));
            let row = read(cbs, &[start(), kernel()], true);
            assert_eq!(row["Precision"], "CBS");
            assert_eq!(base.restart(&row, Some(ubr)), "VERIFIED");
            cbs.allow_supplement = false;
            assert_eq!(read(cbs, &events, true)["BootRelation"], "START_ONLY");
            assert_eq!(read(cbs, &[start()], true)["BootRelation"], "START_ONLY");
            let mut wrong = success();
            wrong
                .fields
                .insert("packageIdentifier".into(), format!("{kb}0"));
            for invalid in [
                wrong,
                setup(2, 16, start().at),
                setup(2, 16, boot),
                setup(2, 16, now),
            ] {
                assert_eq!(
                    read(reg, &[start(), invalid], true)["BootRelation"],
                    "START_ONLY"
                );
            }
            for newer in [
                setup(3, 16, completion + Duration::seconds(1)),
                setup(1, 17, completion + Duration::minutes(1)),
            ] {
                let blocked = read(reg, &[start(), success(), newer], true);
                assert_ne!(blocked["BootRelation"], "BEFORE_BOOT");
            }
            let mut rollback = setup(2, 16, boot);
            rollback.fields = HashMap::from([
                ("packageIdentifier".into(), kb.into()),
                ("removed".into(), "true".into()),
            ]);
            assert_eq!(
                read(reg, &[start(), success(), rollback], true)["BootRelation"],
                "CONFLICT"
            );
        }
    }

    #[test]
    fn update_failure_requires_later_direct_proof_before_boot() {
        let boot = "2026-12-21T14:05:30.500Z".parse::<DateTime<Utc>>().unwrap();
        let now = boot + Duration::minutes(25);
        let completion = boot - Duration::minutes(5);
        let day = completion.with_timezone(&Local).date_naive();
        for (build, product) in [
            (14393, 3),
            (17763, 3),
            (19044, 1),
            (19045, 1),
            (20348, 2),
            (20348, 3),
            (26100, 3),
            (26100, 1),
            (26200, 1),
            (26300, 1),
            (28000, 1),
        ] {
            let base = iis_baseline(build, product).unwrap();
            let (kb, ubr) = base.standard;
            let failure = || Event {
                channel: "Update".into(),
                id: 20,
                record: 5500,
                at: boot - Duration::minutes(25),
                fields: HashMap::from([
                    ("updateTitle".into(), format!("Windows ({kb})")),
                    ("errorCode".into(), "0x800F0922".into()),
                ]),
            };
            let kernel = || Event {
                channel: "Boot".into(),
                id: 12,
                record: 6500,
                at: boot + Duration::nanoseconds(150000000),
                fields: HashMap::new(),
            };
            let installed = |at| Event {
                channel: "Servicing".into(),
                id: 2,
                record: 15,
                at,
                fields: HashMap::from([
                    ("packageIdentifier".into(), kb.into()),
                    ("installed".into(), "true".into()),
                ]),
            };
            let evaluate = |reg, events: &[Event], complete| {
                let inventory = HashMap::from([(kb.to_owned(), reg)]);
                let row = base.evidence(build, &inventory, events, Some(boot), now, complete);
                if let Some(http) = http_baseline(build, product) {
                    let (_, proof) = http.evidence(Some(ubr), &inventory, |id| {
                        update_row(id, build, &inventory, events, Some(boot), now, complete)
                    });
                    assert_eq!(proof["KB"], http.original.0);
                    for key in ["EvidenceKB", "FailureKB", "InstallOutcome", "BootRelation"] {
                        assert_eq!(proof[key], row[key], "{kb} {key}");
                    }
                }
                row
            };
            let mut reg = Registration {
                allow_supplement: true,
                ..Default::default()
            };
            let attempts = [failure(), kernel()];
            let missing = evaluate(reg, &attempts, true);
            assert_eq!(missing["InstallOutcome"], "FAILED");
            assert_eq!(missing["EvidenceConflict"], true);
            assert_eq!(missing["FailureKB"], kb);
            assert_eq!(missing["FailureCode"], "0x800F0922");
            assert_eq!(missing["EventOrder"]["BootRecord"], 6500);
            assert_eq!(
                evaluate(reg, &attempts, false)["InstallOutcome"],
                "FAILED_REVIEW"
            );
            reg.add_qfe(kb, &day.to_string(), now);
            let unresolved = evaluate(reg, &attempts, true);
            assert_eq!(unresolved["InstallOutcome"], "FAILED_REVIEW");
            assert_eq!(unresolved["BootRelation"], "CONFLICT");
            assert_eq!(base.restart(&unresolved, Some(ubr)), "UNKNOWN");
            let history = patch_timeline(&json!({"IISUpdates":[unresolved],"BootUtc":boot}));
            let text = history[0]["ReasonZh"].as_str().unwrap();
            assert!(text.contains("安装失败，后续安装结果待确认"));
            assert!(text.contains("错误码 0x800F0922"));
            assert_eq!(text.matches("更新事件 20 #5500").count(), 1);
            assert!(
                history[0]["ReasonEn"]
                    .as_str()
                    .unwrap()
                    .contains("installation failed (Update event 20 #5500")
            );

            let setup = [installed(completion), failure(), kernel()];
            let mut cbs = reg;
            cbs.add_cbs(true, Some(completion));
            for (proof, precision) in [
                (evaluate(reg, &setup, true), "Servicing"),
                (evaluate(cbs, &attempts, true), "CBS"),
                (evaluate(cbs, &setup, true), "Servicing"),
            ] {
                assert_eq!(proof["InstallOutcome"], "RECOVERED");
                assert_eq!(proof["FailureId"], 20);
                assert_eq!(proof["FailureRecord"], 5500);
                assert_eq!(proof["FailureUtc"], json!(failure().at));
                assert_eq!(proof["EventOrder"]["LatestId"], 20);
                assert_eq!(proof["EvidenceKB"], kb);
                assert_eq!(proof["Precision"], precision);
                assert_eq!(proof["InstalledUtc"], json!(completion));
                assert_eq!(proof["EvidenceConflict"], false);
                assert!(proof["Event19"].is_null());
                assert_eq!(base.restart(&proof, Some(ubr)), "VERIFIED");
                let history = patch_timeline(&json!({"IISUpdates":[proof],"BootUtc":boot}));
                let text = history[0]["ReasonZh"].as_str().unwrap();
                assert!(text.contains("此前安装失败，后续安装已成功"));
                assert!(text.contains("安装早于本次启动"));
                assert_eq!(
                    text.contains("组件维护确认安装成功"),
                    precision == "Servicing"
                );
            }
            for at in [failure().at - Duration::seconds(1), failure().at, boot, now] {
                let mut bad = reg;
                bad.add_cbs(true, Some(at));
                for row in [
                    evaluate(reg, &[failure(), installed(at)], true),
                    evaluate(bad, &attempts, true),
                    evaluate(bad, &setup, true),
                ] {
                    assert_eq!(row["BootRelation"], "CONFLICT");
                    assert_eq!(row["InstallOutcome"], "FAILED_REVIEW");
                }
            }
            let mut wrong = installed(completion);
            wrong
                .fields
                .insert("packageIdentifier".into(), format!("{kb}0"));
            let mut reversed = kernel();
            reversed.record = 5500;
            let mut other_day = reg;
            other_day.qfe_day = day.pred_opt();
            for blocked in [
                evaluate(reg, &[failure(), wrong], true),
                evaluate(other_day, &setup, true),
                evaluate(cbs, &[failure(), reversed], true),
                evaluate(cbs, &setup, false),
                evaluate(
                    Registration {
                        allow_supplement: false,
                        ..cbs
                    },
                    &setup,
                    true,
                ),
                evaluate(
                    Registration {
                        servicing_incomplete: true,
                        ..cbs
                    },
                    &attempts,
                    true,
                ),
                evaluate(
                    Registration {
                        qfe_day: None,
                        ..cbs
                    },
                    &setup,
                    true,
                ),
                evaluate(
                    Registration {
                        qfe: false,
                        qfe_day: None,
                        ..cbs
                    },
                    &setup,
                    true,
                ),
            ] {
                assert_eq!(blocked["InstallOutcome"], "FAILED_REVIEW");
                assert_eq!(base.restart(&blocked, Some(ubr)), "UNKNOWN");
            }
        }
    }

    #[test]
    fn update_failure_preserves_history_without_reusing_stale_success() {
        let boot = "2026-12-21T14:05:30.500Z".parse::<DateTime<Utc>>().unwrap();
        let now = boot + Duration::hours(1);
        let kb = "KB5137289";
        let mut reg = Registration {
            allow_supplement: true,
            ..Default::default()
        };
        let completion = boot - Duration::minutes(10);
        reg.add(
            false,
            true,
            Some(completion.with_timezone(&Local).date_naive()),
        );
        let event = |id, record, minutes, title: &str| Event {
            channel: if id < 10 { "Servicing" } else { "Update" }.into(),
            id,
            record,
            at: boot + Duration::minutes(minutes),
            fields: HashMap::from([
                ("updateTitle".into(), title.to_owned()),
                ("packageIdentifier".into(), kb.into()),
                (title.into(), "true".into()),
            ]),
        };
        let evaluate = |events: &[Event]| {
            let inv = HashMap::from([(kb.to_owned(), reg)]);
            update_row(kb, 17763, &inv, events, Some(boot), now, true)
        };
        let failed = || event(20, 100, -30, kb);
        let setup = || event(2, 4, -10, "installed");
        let success = || event(19, 120, -10, kb);
        let retry = || event(43, 115, -15, kb);
        let start_only = evaluate(&[failed(), retry()]);
        assert_eq!(start_only["BootRelation"], "START_ONLY");
        assert_eq!(start_only["FailureRecord"], 100);
        assert!(start_only["InstallOutcome"].is_null());
        let newer = evaluate(&[failed(), retry(), setup()]);
        assert_eq!(newer["InstallOutcome"], "RECOVERED");
        assert_eq!(newer["ServicingState"], "INSTALLED");
        let direct = evaluate(&[failed(), success()]);
        assert_eq!(direct["InstallOutcome"], "RECOVERED");
        assert_eq!(direct["Event19"], 120);
        assert_eq!(direct["FailureKB"], kb);
        for id in [2, 3] {
            let failed_setup = || event(id, 3, -20, "failed");
            let row = evaluate(&[failed_setup(), event(19, 99, -22, kb)]);
            assert_eq!(row["InstallOutcome"], "FAILED_REVIEW");
            assert_eq!(row["ServicingState"], "FAILED");
            assert_eq!(row["FailureId"], id);
            assert!(row["Event19"].is_null());
            assert!(row["InstalledUtc"].is_null());
            let row = evaluate(&[failed(), failed_setup(), setup()]);
            assert_eq!(row["InstallOutcome"], "RECOVERED");
            assert_eq!(row["FailureRecord"], 3);
            assert_eq!(row["ServicingEvent"], 4);
        }
        let rollback = evaluate(&[failed(), setup(), event(2, 5, -5, "removed")]);
        assert_eq!(rollback["InstallOutcome"], "ROLLED_BACK");
        assert_eq!(rollback["ServicingState"], "REMOVED");
        assert_eq!(rollback["BootRelation"], "CONFLICT");
        for events in [
            vec![failed(), setup(), event(3, 5, -5, "failed")],
            vec![failed(), setup(), event(1, 5, -5, "other")],
            vec![failed(), success(), event(1, 5, -5, "other")],
            vec![failed(), success(), event(20, 121, -3, kb)],
            vec![failed(), event(19, 111, -30, kb)],
            vec![failed(), event(19, 111, -5, "KB5139772")],
            vec![event(20, 100, -30, "KB5139772"), setup()],
            vec![event(20, 100, -30, "KB5137289 KB5137290"), setup()],
            vec![event(20, 0, -30, kb), setup()],
            vec![event(20, 100, -25_000, kb), setup()],
            vec![event(20, 100, 61, kb), setup()],
            vec![event(19, 99, -15, kb), failed(), setup()],
        ] {
            let blocked = evaluate(&events);
            assert_eq!(blocked["InstallOutcome"], "FAILED_REVIEW", "{blocked}");
            assert_eq!(blocked["BootRelation"], "CONFLICT");
            assert_eq!(blocked["EvidenceConflict"], true);
        }
    }

    #[test]
    fn pending_iis_rollup_preserves_only_the_verified_active_http_sys_fix() {
        let http = http_baseline(26300, 1).unwrap();
        let boot = dmtf_time("20261215100000.000000+000").unwrap();
        let now = boot + Duration::hours(1);
        let event = |id, record, minutes| Event {
            channel: "Update".into(),
            id,
            record,
            at: boot + Duration::minutes(minutes),
            fields: HashMap::from([
                ("updateTitle".into(), "Windows (KB5143579)".into()),
                (
                    "updateGuid".into(),
                    "{3ee9e980-890e-49ab-8106-57d95505224c}".into(),
                ),
                ("updateRevisionNumber".into(), "3".into()),
            ]),
        };
        let events = [event(43, 10, 1), event(19, 11, 2)];
        let day = boot.with_timezone(&Local).date_naive();
        let mut inv = HashMap::new();
        for (kb, date) in [("KB5135566", day.pred_opt()), ("KB5143579", Some(day))] {
            let mut reg = Registration::default();
            reg.add(false, true, date);
            inv.insert(kb.to_owned(), reg);
        }
        let check =
            |inventory: &HashMap<String, Registration>, ubr, complete, records: &[Event]| {
                http.evidence(ubr, inventory, |id| {
                    update_row(id, 26300, inventory, records, Some(boot), now, complete)
                })
                .1
            };
        let active = Some(10248);
        let row = check(&inv, active, true, &events);
        assert_eq!(row["EvidenceKB"], "KB5135566");
        assert_eq!(row["BootRelation"], "BEFORE_BOOT");
        let iis = http
            .rollup
            .evidence(26300, &inv, &events, Some(boot), now, true);
        assert_eq!(iis["EvidenceKB"], "KB5143579");
        assert_eq!(iis["BootRelation"], "AFTER_BOOT");
        for ubr in [None, Some(10247), Some(10251)] {
            assert_eq!(check(&inv, ubr, true, &events)["EvidenceKB"], "KB5143579");
        }
        assert_eq!(
            check(&inv, active, false, &events)["BootRelation"],
            "TIME_UNKNOWN"
        );
        assert_eq!(
            check(&inv, active, true, &events[1..])["BootRelation"],
            "UNPAIRED"
        );
        inv.get_mut("KB5135566").unwrap().conflict = true;
        assert_eq!(
            check(&inv, active, true, &events)["BootRelation"],
            "AFTER_BOOT"
        );
        inv.remove("KB5135566");
        assert_eq!(
            check(&inv, active, true, &events)["EvidenceKB"],
            "KB5143579"
        );
    }

    #[test]
    fn windows_update_baselines_follow_product_and_build() {
        for (build, product, kb, revision) in [
            (14393, 3, "KB5143581", 9784),
            (17763, 2, "KB5143582", 9625),
            (19044, 1, "KB5143583", 7943),
            (19045, 1, "KB5143583", 7943),
            (20348, 3, "KB5143584", 6019),
            (26100, 3, "KB5143580", 34034),
            (26100, 1, "KB5143579", 10251),
            (26200, 1, "KB5143579", 10251),
            (26300, 1, "KB5143579", 10251),
            (28000, 1, "KB5143578", 3782),
        ] {
            let rule = iis_baseline(build, product).unwrap().report(build);
            assert_eq!(rule["KBs"], json!([kb]));
            assert_eq!(rule["Minimum"], format!("10.0.{build}.{revision}"));
            assert_eq!(
                release_utc(kb),
                dmtf_time("20261210000000.000000+000").unwrap()
            );
        }
        for (build, product) in [
            (7601, 3),
            (9600, 3),
            (26100, 0),
            (20348, 1),
            (26300, 3),
            (28000, 2),
        ] {
            assert!(iis_baseline(build, product).is_none());
        }
    }

    #[test]
    fn windows_registration_cannot_borrow_a_net_reboot_or_a_hotpatch_exemption() {
        let boot = dmtf_time("20261215090000.000000+000").unwrap();
        let now = boot + Duration::hours(2);
        let dated = |kb: &str, raw: &str| {
            let mut reg = Registration::default();
            reg.add_qfe(kb, raw, now);
            (kb.to_owned(), reg)
        };
        let client = iis_baseline(26300, 1).unwrap();
        let mut inventory = HashMap::from([dated("KB5137299", "2026年12月12日")]);
        let check = |items: &HashMap<String, Registration>, complete: bool| {
            client.evidence(26300, items, &[], Some(boot), now, complete)
        };
        assert_eq!(
            client.restart(&check(&inventory, true), Some(10251)),
            "UNKNOWN"
        );
        let (kb, reg) = dated("KB5143587", "2026-12-13");
        inventory.insert(kb, reg);
        let hot = check(&inventory, true);
        assert_eq!(hot["KB"], "KB5143579");
        assert_eq!(hot["EvidenceKB"], "KB5143587");
        assert_eq!(client.restart(&hot, Some(10187)), "NOT_REQUIRED");
        assert_eq!(client.restart(&hot, Some(10188)), "UNKNOWN");
        assert_eq!(client.restart(&hot, None), "UNKNOWN");
        assert_eq!(
            client.restart(&check(&inventory, false), Some(10187)),
            "UNKNOWN"
        );
        assert_eq!(
            iis_baseline(26100, 3).unwrap().restart(&hot, Some(33922)),
            "UNKNOWN"
        );
        let (kb, reg) = dated("KB5143579", "2026-12-12");
        inventory.insert(kb, reg);
        let normal = check(&inventory, true);
        assert_eq!(normal["EvidenceKB"], "KB5143579");
        assert_eq!(client.restart(&normal, Some(10251)), "VERIFIED");
        let (kb, reg) = dated("KB5143899", "2026-12-08");
        inventory.insert(kb, reg);
        let conflict = check(&inventory, true);
        assert_eq!(conflict["EvidenceKB"], "KB5143899");
        assert_eq!(conflict["BootRelation"], "CONFLICT");
        assert_eq!(client.restart(&conflict, Some(10253)), "UNKNOWN");
        let net = update_row("KB5137299", 26300, &inventory, &[], Some(boot), now, true);
        assert_eq!(net["BootRelation"], "BEFORE_BOOT");
    }

    #[test]
    fn clr4_directory_is_not_the_framework_release() {
        assert_eq!(framework_line(Some(528049), true, "4.0.30319"), "4.8");
        assert_eq!(framework_line(None, true, "4.0.30319"), "4.0");
        assert_ne!(framework_line(None, false, "4.0.30319"), "4.0");
        assert!(baseline(17763, 3, "4.0", true).is_none());
        assert!(baseline(7601, 3, "4.8", true).is_none());
        let mixed = baseline(14393, 3, "4.8", true).unwrap();
        assert_eq!(mixed.kbs, &["KB5137295", "KB5134786"]);
        let base = json!({"CLR2": mixed.clr2, "CLR4": mixed.clr4});
        assert_eq!(disk_state("2.0.50727.8989", &base, "2", true), "OLD");
        assert_eq!(disk_state("2.0.50727.8989", &base, "2", false), "UNKNOWN");
        assert_eq!(disk_state("2.0.50727.8989", &base, "4", true), "UNKNOWN");
        assert_eq!(disk_state("4.8.4813.0", &base, "4", true), "FIXED");
        assert_eq!(version_state("2.0.50727.8990", &base), "FIXED");
        assert_eq!(version_state("4.8.4813.0", &base), "FIXED");
        assert_eq!(version_state("4.8.9366.0", &base), "UNKNOWN");
        assert_eq!(version_state("4.8.4813", &base), "UNKNOWN");
    }

    #[test]
    fn local_calendar_and_event_timestamps_keep_different_precision() {
        let boot = dmtf_time("20261210080530.123456+480").unwrap();
        assert_eq!(boot.to_rfc3339(), "2026-12-10T00:05:30.123456+00:00");
        assert_eq!(qfe_day("12/09/2026", None), QfeDate::Unknown);
        let day = boot.with_timezone(&Local).date_naive();
        let now = boot + Duration::days(2);
        let before = Some(boot - Duration::minutes(1));
        let after = Some(boot + Duration::minutes(2));
        let relation = |d, start, end| boot_relation(now, Some(boot), d, start, end);
        assert_eq!(relation(Some(day), None, None), "SAME_DAY");
        assert_eq!(relation(day.pred_opt(), None, None), "BEFORE_BOOT");
        assert_eq!(relation(day.succ_opt(), None, None), "DATE_AFTER_BOOT");
        assert_eq!(relation(None, None, before), "BEFORE_BOOT");
        assert_eq!(relation(None, None, Some(boot)), "TIME_UNKNOWN");
        assert_eq!(relation(None, None, after), "UNPAIRED");
        assert_eq!(relation(None, before, after), "ACROSS_BOOT");
        assert_eq!(relation(None, Some(boot), after), "TIME_UNKNOWN");
        assert_eq!(
            relation(None, Some(boot + Duration::minutes(1)), after),
            "AFTER_BOOT"
        );
        assert_eq!(relation(day.pred_opt(), None, after), "CONFLICT");
    }

    #[test]
    fn server_2025_mixed_framework_registration_uses_raw_wmi_date() {
        let base = baseline(26100, 3, "4.8.1", true).unwrap();
        assert_eq!(base.kbs, &["KB5137282"]);
        let boot = dmtf_time("20261211120000.000000+000").unwrap();
        for raw in ["12/09/2026", "9/12/2026", "2026-12-09"] {
            let mut entry = Registration::default();
            entry.add_qfe(base.kbs[0], raw, boot + Duration::hours(1));
            let items = HashMap::from([("KB5137282".to_owned(), entry)]);
            let row = update_row(
                base.kbs[0],
                26100,
                &items,
                &[],
                Some(boot),
                boot + Duration::hours(1),
                true,
            );
            assert_eq!(row["Found"], true);
            assert_eq!(row["BootRelation"], "BEFORE_BOOT");
        }
    }

    #[test]
    fn client_26300_resolves_only_one_possible_qfe_date() {
        let base = baseline(26300, 1, "4.8.1", false).unwrap();
        assert_eq!(base.kbs, &["KB5137299"]);
        assert_eq!(base.clr4, "4.8.10011.0");
        let kb = base.kbs[0];
        let boot = dmtf_time("20261211101700.000000+000").unwrap();
        let captured = boot + Duration::days(2);
        let window = Some((release_utc(kb), captured));
        let release_day = release_utc(kb).with_timezone(&Local).date_naive();
        let stamp = release_day.format("%m/%d/%Y").to_string();
        assert_eq!(qfe_day(&stamp, window), QfeDate::Day(release_day));
        for raw in ["12/9/2026", "09/12/2026", "2026年12月9日", "2026年12月09日"] {
            let mut entry = Registration::default();
            entry.add_qfe(kb, raw, captured);
            let items = HashMap::from([(kb.to_owned(), entry)]);
            let row = update_row(kb, 26300, &items, &[], Some(boot), captured, true);
            assert_eq!(row["QfeDate"], "2026-12-09");
            assert_eq!(row["BootRelation"], "BEFORE_BOOT");
        }
        for raw in ["11/10/2026", "01/02/2027", "2026年11月10日"] {
            let mut entry = Registration::default();
            entry.add_qfe(kb, raw, captured);
            let items = HashMap::from([(kb.to_owned(), entry)]);
            let row = update_row(kb, 26300, &items, &[], Some(boot), captured, true);
            assert_eq!(row["Found"], true);
            assert_eq!(row["CurrentState"], "INSTALLED");
            assert_eq!(row["EvidenceConflict"], true);
            assert_eq!(row["BootRelation"], "CONFLICT");
        }
        let jan = dmtf_time("20270115000000.000000+000").unwrap();
        let mar = dmtf_time("20270301000000.000000+000").unwrap();
        assert_eq!(
            qfe_day("01/02/2027", Some((release_utc(kb), jan))),
            QfeDate::Day(NaiveDate::from_ymd_opt(2027, 1, 2).unwrap())
        );
        for raw in ["", "0", "-", "01/02/2027", "2026年2月30日"] {
            assert_eq!(qfe_day(raw, Some((release_utc(kb), mar))), QfeDate::Unknown);
        }
    }

    #[test]
    fn undated_qfe_requires_the_latest_direct_pair_to_finish_before_boot() {
        let kb = "KB5137299";
        let boot = dmtf_time("20261215100000.000000+000").unwrap();
        let now = boot + Duration::hours(1);
        let event = |id, record, minutes, revision: &str| Event {
            channel: "Update".into(),
            id,
            record,
            at: boot + Duration::minutes(minutes),
            fields: HashMap::from([
                ("updateTitle".into(), format!(".NET ({kb})")),
                (
                    "updateGuid".into(),
                    "{3ee9e980-890e-49ab-8106-57d95505224c}".into(),
                ),
                ("updateRevisionNumber".into(), revision.into()),
            ]),
        };
        let start = || event(43, 10, -2001, "2");
        let success = || event(19, 11, -2000, "2");
        let mut reg = Registration::default();
        reg.add_qfe(kb, "", now);
        let inventory = HashMap::from([(kb.to_owned(), reg)]);
        let evaluate = |events: &[Event], complete| {
            update_row(kb, 26300, &inventory, events, Some(boot), now, complete)
        };
        let row = evaluate(&[success(), start()], true);
        assert_eq!(row["QfeDate"], Value::Null);
        assert_eq!(row["BootRelation"], "BEFORE_BOOT");
        let mut data = json!({
            "Baseline":{"KBs":[kb]}, "Updates":[row], "Elevated":true,
            "IISInstalled":false, "WebServiceInstalled":false, "WebRoleInstalled":false,
            "Workers":[], "Disk":[{"State":"FIXED"}], "Counts":{"Inventory":3},
            "GapGuide":[{"Area":"Sysmon7"},{"Area":"HTTPERR"},{"Area":"ProgramData"}]
        });
        data["Restart"] = json!(restart_state(data["Updates"].as_array().unwrap()));
        assert_eq!(data["Restart"], "VERIFIED");
        let decision = super::super::decision::decide(&data);
        assert_eq!(decision["PatchState"], "PATCHED");
        assert_eq!(decision["RiskEn"], "Pass");
        assert_eq!(decision["ExitCode"], 0);
        assert_eq!(decision["IncidentState"], "INCOMPLETE");
        assert_eq!(decision["CoverageState"], "LIMITED");

        let mut unrelated = start();
        unrelated
            .fields
            .insert("updateTitle".into(), "KB5137282".into());
        for events in [
            vec![success()],
            vec![unrelated, success()],
            vec![start(), event(19, 11, -2000, "3")],
            vec![
                start(),
                event(43, 11, -2000, "3"),
                event(19, 12, -1999, "2"),
            ],
            vec![start(), success(), event(20, 12, -1999, "2")],
            vec![start(), success(), event(43, 12, -1999, "2")],
            vec![start(), event(19, 11, 1, "2")],
            vec![event(43, 10, 1, "2"), event(19, 11, 2, "2")],
        ] {
            assert_eq!(restart_state(&[evaluate(&events, true)]), "UNKNOWN");
        }
        let events = [start(), success()];
        let without_registration =
            update_row(kb, 26300, &HashMap::new(), &events, Some(boot), now, true);
        assert_eq!(without_registration["Found"], false);
        assert_eq!(restart_state(&[without_registration]), "UNKNOWN");
        assert_eq!(restart_state(&[evaluate(&events, false)]), "UNKNOWN");
        let other = json!({"BootRelation":"REGISTRATION_UNDATED"});
        assert_eq!(restart_state(&[evaluate(&events, true), other]), "UNKNOWN");
    }

    #[test]
    fn current_inventory_precedes_history_and_cbs_requires_corroboration() {
        let boot = dmtf_time("20261211123700.000000+000").unwrap();
        let day = boot.with_timezone(&Local).date_naive();
        let kb = "KB5137289";
        let parent = Event {
            channel: "Update".into(),
            id: 19,
            record: 2,
            at: boot - Duration::minutes(1),
            fields: HashMap::from([("updateTitle".into(), ".NET (KB5139772)".into())]),
        };
        let row = |reg: Registration, events: &[Event], complete| {
            update_row(
                kb,
                17763,
                &HashMap::from([(kb.to_owned(), reg)]),
                events,
                Some(boot),
                boot + Duration::days(1),
                complete,
            )
        };
        let at = boot - Duration::minutes(2);
        let mut reg = Registration::default();
        let events = std::slice::from_ref(&parent);
        assert_eq!(row(reg, events, true)["Found"], false);
        let mut inventory = Registration::default();
        inventory.add(false, true, None);
        let direct = Event {
            channel: parent.channel.clone(),
            id: 19,
            record: 2,
            at: parent.at,
            fields: HashMap::from([("updateTitle".into(), ".NET (KB5137289)".into())]),
        };
        assert_eq!(
            row(inventory, std::slice::from_ref(&direct), true)["BootRelation"],
            "REGISTRATION_UNDATED"
        );
        inventory.add(false, true, Some(day));
        assert_eq!(row(inventory, events, true)["BootRelation"], "BUNDLE_ONLY");
        let early_boot = Event {
            channel: "Boot".into(),
            id: 12,
            record: 1,
            at: boot - Duration::minutes(2),
            fields: HashMap::new(),
        };
        assert_eq!(
            row(inventory, &[early_boot, direct], true)["BootRelation"],
            "CONFLICT"
        );
        reg.add_cbs(true, Some(at));
        assert_eq!(row(reg, &[], true)["BootRelation"], "SAME_DAY");
        reg.add(false, true, Some(day));
        assert_eq!(row(reg, &[], true)["BootRelation"], "BEFORE_BOOT");
        assert_eq!(row(reg, &[], true)["Precision"], "CBS");
        assert_eq!(row(reg, &[], false)["BootRelation"], "TIME_UNKNOWN");
        assert_eq!(row(reg, events, true)["EventKB"], "KB5139772");
        assert_eq!(row(reg, events, true)["BootRelation"], "BEFORE_BOOT");
        let mut staged = reg;
        staged.add_cbs(false, Some(at));
        assert_eq!(row(staged, events, true)["Found"], false);
        let mut disputed = reg;
        disputed.add(false, true, day.pred_opt());
        assert_eq!(row(disputed, events, true)["BootRelation"], "CONFLICT");
        let mut later = Registration::default();
        later.add(false, true, Some(day));
        later.add_cbs(true, Some(boot + Duration::minutes(1)));
        assert_eq!(row(later, &[], true)["BootRelation"], "SAME_DAY");
        assert_eq!(row(later, events, true)["BootRelation"], "CONFLICT");
        let replacement = HashMap::from([("KB5143581".to_owned(), reg)]);
        let os = |kb| update_row(kb, 14393, &replacement, &[], Some(boot), boot, true);
        assert_eq!(os("KB5134786")["EvidenceKB"], "KB5143581");
        assert_eq!(os("KB5137295")["Found"], false);
        let boot_event = Event {
            channel: "Boot".into(),
            id: 12,
            record: 1,
            at: boot,
            fields: HashMap::new(),
        };
        assert_eq!(
            row(reg, &[parent, boot_event], true)["BootRelation"],
            "CONFLICT"
        );
    }

    #[test]
    fn only_the_latest_matching_start_before_success_counts() {
        let at = dmtf_time("20261210120000.000000+000").unwrap();
        let record = |id, n, kb: &str, guid: &str, rev: &str| Event {
            channel: "Update".into(),
            id,
            record: n,
            at: at + Duration::minutes(n as i64),
            fields: HashMap::from([
                ("updateTitle".into(), format!("Update ({kb})")),
                ("updateGuid".into(), guid.into()),
                ("updateRevisionNumber".into(), rev.into()),
            ]),
        };
        let kb = "KB5137289";
        let a = "{8987c398-8469-4c62-95ce-064463543165}";
        let b = "{81a725a8-5b2d-43fb-8d16-a2588306a6fb}";
        for (guid, revision) in [
            ("-", "3"),
            ("00000000-0000-0000-0000-000000000000", "3"),
            (a, "-"),
        ] {
            let unpaired = [
                record(43, 1, kb, guid, revision),
                record(19, 2, kb, guid, revision),
            ];
            assert!(
                update_events(&unpaired, kb, None, None, None)
                    .start
                    .is_none()
            );
        }
        let mut events = vec![
            record(43, 9, kb, a, "3"),
            record(19, 8, kb, a, "3"),
            record(43, 5, kb, b, "3"),
            record(43, 4, kb, a, "2"),
            record(43, 3, "KB51372890", a, "3"),
        ];
        let timeline = |events: &[Event]| update_events(events, kb, None, None, None).conflict;
        let retry = update_events(&events, kb, None, None, None);
        assert!(!retry.conflict);
        assert!(retry.success.is_none());
        assert_eq!(retry.start.unwrap().record, 9);
        events[0].at = events[1].at;
        events[0].record = 7;
        assert!(timeline(&events));
        events[0].at -= Duration::seconds(1);
        events[0].record = 9;
        assert!(timeline(&events));
        events.remove(0);
        events.push(record(43, 2, kb, &a.to_ascii_uppercase(), "3"));
        events.push(record(43, 1, kb, &a.to_ascii_uppercase(), "3"));
        // A dated registration may search back for the matching identity.
        // With no date the newer start for another identity prevents reuse.
        let day = at.with_timezone(&Local).date_naive();
        assert!(update_events(&events, kb, None, None, None).start.is_none());
        let timeline = update_events(&events, kb, None, Some(day), None);
        assert_eq!(timeline.start.unwrap().record, 2);
        assert_eq!(timeline.success.unwrap().record, 8);
    }
    #[test]
    fn shared_three_cve_decisions_and_package_sets() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/nemes-dual.json")).unwrap();
        let boot = dmtf_time("20261214130000.000000+000").unwrap();
        let now = boot + Duration::hours(23);
        for case in cases {
            let build = case["build"].as_u64().unwrap() as u32;
            let product = case["product"].as_u64().unwrap() as u32;
            let web = case["noIis"] != true;
            let net35 = case["noFramework"] != true && case["noNet35"] != true;
            let line = case["net"].as_str().unwrap_or("未安装");
            let net4 = line != "未安装";
            let net = baseline(build, product, line, net35);
            let mut d = json!({
                "Elevated":true, "Build":build, "ProductType":product, "UBR":case["ubr"],
                "Net35":net35,"Net35Known":true,"Net4":line,"Net4Installed":net4,
                "FrameworkInstalled":net35 || net4,
                "AspNet":if web && (net35 || net4) { "有相关配置" } else { "未知" },
                "WebServiceInstalled":web,"WebRoleInstalled":web,"IISInstalled":web,"Workers":[],
                "Disk":[],"Updates":[],"IISUpdates":[],
                "Restart":if net35 || net4 { "UNKNOWN" } else { "NOT_APPLICABLE" },
                "IISRestart":if web { "UNKNOWN" } else { "NOT_APPLICABLE" },
                "Counts":{"Incident":u8::from(case["incident"]==true)}
            });
            let mut events = Vec::new();
            let date = if let Some(kb) = case["postBootKB"].as_str() {
                for id in [43u32, 19] {
                    events.push(Event {
                        channel: "Update".into(),
                        id,
                        record: u64::from(100 - id),
                        at: boot + Duration::seconds(3600 - i64::from(id)),
                        fields: HashMap::from([
                            ("updateTitle".into(), format!("Windows ({kb})")),
                            (
                                "updateGuid".into(),
                                "e3c4ad5d-9483-4047-bf60-7241ca82a751".into(),
                            ),
                            ("updateRevisionNumber".into(), "3".into()),
                        ]),
                    });
                }
                "2026-12-14"
            } else if case["undated"] == true {
                ""
            } else {
                "2026-12-12"
            };
            let complete = case["failCbs"] != true;
            let mut inventory = HashMap::new();
            for value in case["installed"].as_array().unwrap() {
                let kb = value.as_str().unwrap();
                let mut row = Registration::default();
                row.add_qfe(kb, date, now);
                inventory.insert(kb.to_owned(), row);
            }
            if let Some(net) = net {
                let updates = net
                    .kbs
                    .iter()
                    .map(|kb| update_row(kb, build, &inventory, &events, Some(boot), now, complete))
                    .collect::<Vec<_>>();
                d["Baseline"] = json!({"KBs":net.kbs,"CLR2":net.clr2,"CLR4":net.clr4});
                d["Restart"] = json!(restart_state(&updates));
                d["Updates"] = Value::Array(updates);
                for (clr, active, floor) in [("2", net35, net.clr2), ("4", net4, net.clr4)] {
                    if active {
                        let v = case[format!("old{clr}")].as_str().unwrap_or(floor);
                        let state = disk_state(v, &d["Baseline"], clr, net35);
                        d["Disk"]
                            .as_array_mut()
                            .unwrap()
                            .push(json!({"CLR":clr,"Version":v,"State":state}));
                    }
                }
            }
            if super::super::decision::iis_scope(&d) == "APPLICABLE" {
                let os = iis_baseline(build, product).unwrap();
                let row = os.evidence(build, &inventory, &events, Some(boot), now, complete);
                d["IISRestart"] = json!(os.restart(&row, case["ubr"].as_u64().map(|v| v as u32)));
                d["IISUpdates"] = json!([row]);
                d["IISBaseline"] = os.report(build);
            }
            if let Some(base) = http_baseline(build, product) {
                let ubr = case["ubr"].as_u64().map(|v| v as u32);
                let (selected, row) = base.evidence(ubr, &inventory, |id| {
                    update_row(id, build, &inventory, &events, Some(boot), now, complete)
                });
                d["HttpSysScope"] = json!("APPLICABLE");
                d["HttpSysRestart"] = json!(selected.restart(&row, ubr));
                d["HttpSysBaseline"] = base.report(build, selected);
                d["HttpSysUpdates"] = json!([row]);
            } else {
                assert_eq!(build, 14393);
                d["HttpSysScope"] = json!("NOT_APPLICABLE");
            }
            if let Some(area) = case["gap"].as_str() {
                d["GapGuide"] = json!([{"Area":area}]);
            }
            let result = super::super::decision::decide(&d);
            assert_eq!(
                result["Framework"]["PatchState"], case["netStatus"],
                "{}",
                case["name"]
            );
            assert_eq!(
                result["IIS"]["PatchState"], case["iisStatus"],
                "{}",
                case["name"]
            );
            assert_eq!(
                result["HttpSys"]["PatchState"], case["httpStatus"],
                "{}",
                case["name"]
            );
            assert_eq!(result["ExitCode"], case["exit"], "{}", case["name"]);
            assert_eq!(result["Plan"], case["plan"], "{}", case["name"]);
            let pair = &result["CombinedUpdate"];
            assert_eq!(pair["Includes"], case["combined"], "{}", case["name"]);
            if case["combined"].is_string() {
                assert_eq!(pair["KB"], case["rollup"]);
                assert_eq!(pair["KB"], result["IIS"]["ApplicableKBs"]);
                assert!(
                    case["plan"]["MissingKBs"]
                        .as_str()
                        .unwrap()
                        .split(", ")
                        .any(|kb| pair["KB"] == kb)
                );
                assert_eq!(pair["CVEs"].as_array().unwrap().len(), 2);
                for (field, lang) in [("Advice", "Zh"), ("AdviceEn", "En")] {
                    assert!(
                        result[field]
                            .as_str()
                            .unwrap()
                            .contains(pair[lang].as_str().unwrap())
                    );
                }
            }
            let http = &result["HttpSys"];
            if http["ApplicableKBs"] == "KB5135566"
                && matches!(
                    http["EvidenceKBs"].as_str(),
                    Some("KB5143579" | "KB5143899")
                )
            {
                let proof = format!("{} 已覆盖 KB5135566", http["EvidenceKBs"].as_str().unwrap());
                assert_eq!(
                    http["Advice"].as_str().unwrap().contains(&proof),
                    http["PatchState"] == "PATCHED"
                );
            }
            if let Some(state) = case["restart"].as_str() {
                assert_eq!(result["IIS"]["Restart"], state);
            }
            for cve in ["Framework", "IIS", "HttpSys"] {
                if result[cve]["PatchState"] == "NOT_APPLICABLE" {
                    assert_eq!(result[cve]["ApplicableKBs"], "");
                    assert_eq!(result[cve]["EvidenceKBs"], "");
                }
                assert!(result[cve]["AdviceEn"].as_str().unwrap().is_ascii());
                assert!(result[cve]["PatchStateEn"].as_str().unwrap().is_ascii());
                assert!(!result[cve]["Advice"].as_str().unwrap().is_ascii());
            }
        }
    }
}
