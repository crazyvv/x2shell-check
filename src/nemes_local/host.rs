//! Local Windows servicing evidence. The CLR directory names do not identify
//! the installed .NET servicing branch. Read the product registration instead.
use super::{Scan, events::Event, reg_dword, reg_exists, reg_string, safe_path};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, FixedOffset, Local, NaiveDate, NaiveDateTime, Utc};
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
    enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY},
};
use wmi::WMIConnection;

fn computer_name() -> Option<String> {
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: the input capacity is in UTF-16 units, the returned length excludes NUL.
    if unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    String::from_utf16(buf.get(..len as usize)?).ok()
}

fn is_admin() -> bool {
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
        "4.8" => "4.8.4813.0",
        "4.8.1" if build == 26300 => "4.8.10011.0",
        "4.8.1" => "4.8.9366.0",
        _ => "4.7.4152.0",
    };
    Some(Baseline { kbs, clr2, clr4 })
}

fn parse_version(input: &str) -> Option<[u16; 4]> {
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
    if clr == "2" && !net35 {
        s.gap("DLL", "检测到 CLR2 文件，.NET 3.5 安装状态待核实");
    } else if state == "UNKNOWN" {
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
    for (framework, bits) in [("Framework", "32"), ("Framework64", "64")] {
        for (version, clr) in [("v2.0.50727", "2"), ("v4.0.30319", "4")] {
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
                inspect_dll(s, &entry.path().join("System.Web.dll"), clr, bits);
            }
        }
    }
    for clr in ["4", "2"] {
        if clr == "2" && s.data["Net35"] != true {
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

fn filetime_day(ticks: u64) -> Option<NaiveDate> {
    let seconds = ticks.checked_sub(116_444_736_000_000_000)? / 10_000_000;
    let dt = DateTime::<Utc>::from_timestamp(seconds as i64, 0)?;
    Some(dt.with_timezone(&Local).date_naive())
}

fn qfe_day(input: &str) -> Option<NaiveDate> {
    let text = input.trim();
    if text.len() == 16 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return filetime_day(u64::from_str_radix(text, 16).ok()?);
    }
    for fmt in ["%Y-%m-%d", "%Y/%m/%d", "%Y%m%d"] {
        if let Ok(date) = NaiveDate::parse_from_str(text, fmt) {
            return Some(date);
        }
    }
    // An ambiguous localized date is insufficient to order two actions.
    let mdy = NaiveDate::parse_from_str(text, "%m/%d/%Y").ok();
    let dmy = NaiveDate::parse_from_str(text, "%d/%m/%Y").ok();
    if mdy.is_some() && dmy.is_some() && mdy != dmy {
        None
    } else {
        mdy.or(dmy)
    }
}

const CBS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing";

fn cbs_records(s: &Scan, kbs: &[&str]) -> Result<HashMap<String, Option<NaiveDate>>> {
    // Use only a package with an exact KB identity and CBS's installed state
    // (0x70). Superseded, staged and pending packages do not prove installation.
    let packages = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(format!(r"{CBS}\Packages"), KEY_READ | KEY_WOW64_64KEY)?;
    let mut installed = HashMap::new();
    for (index, key) in packages.enum_keys().enumerate() {
        ensure!(index < 100_000 && !s.expired(), "CBS inventory incomplete");
        let key = key?;
        let Some((identity, _)) = key.split_once('~') else {
            continue;
        };
        let Some(code) = identity.strip_prefix("Package_for_") else {
            continue;
        };
        let Some(&kb) = kbs.iter().find(|kb| kb.eq_ignore_ascii_case(code)) else {
            continue;
        };
        let package = packages.open_subkey_with_flags(&key, KEY_READ | KEY_WOW64_64KEY)?;
        if package.get_value::<u32, _>("CurrentState")? != 0x70 {
            continue;
        }
        let hi = package.get_value::<u32, _>("InstallTimeHigh").ok();
        let lo = package.get_value::<u32, _>("InstallTimeLow").ok();
        let date = hi
            .zip(lo)
            .and_then(|(high, low)| filetime_day((u64::from(high) << 32) | u64::from(low)));
        let previous = installed.entry(kb.to_owned()).or_insert(date);
        *previous = (*previous).max(date);
    }
    Ok(installed)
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
            Err(_) => s.gap_en(
                "Host",
                "系统重启标志不可读",
                "Could not read system restart indicators.",
            ),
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

fn framework(s: &mut Scan) -> Option<Baseline> {
    const V35: &str = r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5";
    const FULL: &str = r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full";
    let release = reg_dword(FULL, "Release");
    let net4 = framework_line(
        release,
        reg_dword(FULL, "Install") == Some(1),
        &reg_string(FULL, "Version").unwrap_or_default(),
    );
    let install35 = reg_dword(V35, "Install");
    if install35.is_none() && !matches!(reg_exists(V35), Ok(false)) {
        s.gap_en(
            "Host",
            ".NET Framework 3.5 安装记录不可读",
            "Cannot confirm .NET Framework 3.5 registration.",
        );
    }
    let net35 = install35 == Some(1);
    s.data["Net35"] = json!(net35);
    s.data["Net4"] = json!(net4);
    s.data["Release"] = json!(release.unwrap_or_default());
    let base = baseline(
        s.data["Build"].as_u64().unwrap_or_default() as u32,
        s.data["ProductType"].as_u64().unwrap_or_default() as u32,
        net4,
        net35,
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

fn update_events<'a>(events: &'a [Event], kb: &str) -> (Option<&'a Event>, Option<&'a Event>) {
    let relevant = |e: &&Event| {
        e.channel == "Update"
            && e.get("updateTitle")
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|item| item.eq_ignore_ascii_case(kb))
    };
    let Some(success) = events
        .iter()
        .filter(relevant)
        .filter(|e| e.id == 19)
        .max_by_key(|e| (e.at, e.record))
    else {
        return (None, None);
    };
    let guid = success.get("updateGuid").trim();
    let revision = success.get("updateRevisionNumber").trim();
    if guid.is_empty() || revision.is_empty() {
        return (None, Some(success));
    }
    let start = events
        .iter()
        .filter(relevant)
        .filter(|e| {
            e.id == 43
                && e.at < success.at
                && e.record < success.record
                && guid.eq_ignore_ascii_case(e.get("updateGuid").trim())
                && revision == e.get("updateRevisionNumber").trim()
        })
        .max_by_key(|e| (e.at, e.record));
    (start, Some(success))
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
            Some(_) => "AFTER_BOOT",
        };
    };
    if end > now || end == boot || start.is_some_and(|t| t > end) {
        return "TIME_UNKNOWN";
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

fn updates(
    s: &mut Scan,
    wmi: Option<&WMIConnection>,
    events: &[Event],
    kbs: &[&str],
    boot: Option<DateTime<Utc>>,
) {
    let fixes = wmi
        .and_then(|w| {
            w.raw_query::<HotFix>("SELECT HotFixID,InstalledOn FROM Win32_QuickFixEngineering")
                .ok()
        })
        .unwrap_or_else(|| {
            s.gap("Update", "无法读取本机 QFE 补丁清单");
            Vec::new()
        });
    let packages = cbs_records(s, kbs).unwrap_or_else(|_| {
        s.gap_en(
            "Update",
            "CBS 已安装包清单读取不完整",
            "The installed CBS package inventory is incomplete.",
        );
        HashMap::new()
    });
    let mut restart = "VERIFIED";
    for &kb in kbs {
        let mut qfe = false;
        let mut qfe_date = None;
        for fix in &fixes {
            if fix
                .kb
                .as_deref()
                .is_some_and(|id| id.eq_ignore_ascii_case(kb))
            {
                qfe = true;
                qfe_date = qfe_date.max(fix.installed.as_deref().and_then(qfe_day));
            }
        }
        let cbs_date = packages.get(kb).copied().flatten();
        let day = qfe_date.or(cbs_date);
        let (start, success) = update_events(events, kb);
        let started = start.map(|e| e.at);
        let ended = success.map(|e| e.at);
        let found = qfe || packages.contains_key(kb) || success.is_some();
        if !found {
            s.gap("Update", &format!("未检出 {kb}，核实替代更新或安装记录"));
        }
        let relation = if qfe_date.zip(cbs_date).is_some_and(|(a, b)| a != b) {
            "CONFLICT"
        } else {
            boot_relation(s.until, boot, day, started, ended)
        };
        match relation {
            "AFTER_BOOT" => restart = "PENDING",
            "BEFORE_BOOT" => {}
            _ if restart != "PENDING" => restart = "UNKNOWN",
            _ => {}
        }
        let precision = if ended.is_some() {
            "Event19"
        } else if day.is_some() {
            "Day"
        } else {
            "Unknown"
        };
        // Match the script's serialization. Evaluation always uses the local
        // calendar day above, never a synthetic midnight instant.
        let installed = ended.or_else(|| {
            Some(
                day?.and_hms_opt(0, 0, 0)?
                    .and_local_timezone(Local)
                    .single()?
                    .to_utc(),
            )
        });
        s.push("Updates",json!({
            "KB":kb, "Found":found, "QFE":qfe, "QfeDate":qfe_date,
            "CBS":packages.contains_key(kb), "CbsDate":cbs_date,
            "StartedUtc":started, "InstalledUtc":installed, "Precision":precision,
            "BootRelation":relation, "Event19":success.map(|e| e.record), "Event43":start.map(|e| e.record),
        }));
    }
    // System-wide CBS/WU reboot flags do not identify the affected KBs.
    if restart == "UNKNOWN" {
        s.gap("Update", "无法证明整机启动晚于所有适用补丁");
    }
    s.data["Restart"] = json!(restart);
}

pub(super) fn collect(s: &mut Scan, events: &[Event]) {
    // Both fixed WQL queries use the local ROOT\CIMV2 namespace.
    let wmi = WMIConnection::new().ok();
    let boot = machine(s, wmi.as_ref());
    if boot.is_none() {
        s.gap("Host", "系统版本或上次启动时间不可读");
        // WMI may be disabled. The registry can still identify the product,
        // but cannot establish the last full boot time.
        if s.data["Build"] == 0 {
            const NT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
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
    if let Some(base) = framework(s) {
        if s.expired() {
            s.gap("Update", "超时未采集");
        } else {
            updates(s, wmi.as_ref(), events, base.kbs, boot);
        }
    }
    if s.expired() {
        s.gap("DLL", "超时未采集");
    } else {
        disk_evidence(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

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
        assert_eq!(qfe_day("12/09/2026"), None);
        let day = boot.with_timezone(&Local).date_naive();
        let now = boot + Duration::days(2);
        let before = Some(boot - Duration::minutes(1));
        let after = Some(boot + Duration::minutes(2));
        let relation = |d, start, end| boot_relation(now, Some(boot), d, start, end);
        assert_eq!(relation(Some(day), None, None), "SAME_DAY");
        assert_eq!(relation(day.pred_opt(), None, None), "BEFORE_BOOT");
        assert_eq!(relation(day.succ_opt(), None, None), "AFTER_BOOT");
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
        let mut events = vec![
            record(43, 7, kb, "a", "3"),
            record(19, 6, kb, "a", "3"),
            record(43, 5, kb, "b", "3"),
            record(43, 4, kb, "a", "2"),
            record(43, 3, "KB51372890", "a", "3"),
        ];
        assert!(update_events(&events, kb).0.is_none());
        events[0].at = events[1].at;
        events[0].record = 5;
        assert!(update_events(&events, kb).0.is_none());
        events[0].at -= Duration::seconds(1);
        events[0].record = 8;
        assert!(update_events(&events, kb).0.is_none());
        events.push(record(43, 2, kb, "A", "3"));
        events.push(record(43, 1, kb, "A", "3"));
        let (start, end) = update_events(&events, kb);
        assert_eq!(start.unwrap().record, 2);
        assert_eq!(end.unwrap().record, 6);
    }
}
