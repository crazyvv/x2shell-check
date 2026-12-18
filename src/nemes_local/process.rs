//! Read-only IIS worker inventory and local process audit correlations.
use super::{
    Scan,
    events::Event,
    host::{dll_version, version_state},
};
use chrono::{DateTime, TimeDelta, Utc};
use regex::Regex;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    sync::LazyLock,
};
use windows_sys::Win32::{
    Foundation::{ERROR_BAD_LENGTH, ERROR_NO_MORE_FILES, FILETIME, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW,
            PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPMODULE,
            TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
        },
        Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        },
    },
};

fn basename(image: &str) -> &str {
    image.rsplit(['\\', '/']).next().unwrap_or_default()
}

fn web_dll(path: &str) -> bool {
    let name = basename(path);
    name.eq_ignore_ascii_case("System.Web.dll") || name.eq_ignore_ascii_case("System.Web.ni.dll")
}

fn wide(text: &[u16]) -> String {
    let n = text.iter().position(|&u| u == 0).unwrap_or(text.len());
    String::from_utf16_lossy(&text[..n])
}

// A DLL load concurrent with the snapshot can produce ERROR_BAD_LENGTH.
fn snapshot(flags: u32, pid: u32) -> io::Result<OwnedHandle> {
    let mut retries = 2;
    loop {
        // SAFETY: these Toolhelp flags request a read-only snapshot of the specified PID.
        let raw = unsafe { CreateToolhelp32Snapshot(flags, pid) };
        if raw != INVALID_HANDLE_VALUE {
            // SAFETY: the returned snapshot handle is uniquely owned and closed by OwnedHandle.
            return Ok(unsafe { OwnedHandle::from_raw_handle(raw) });
        }
        let err = io::Error::last_os_error();
        if retries == 0 || err.raw_os_error() != Some(ERROR_BAD_LENGTH as i32) {
            return Err(err);
        }
        retries -= 1;
    }
}

fn end_of_snapshot() -> io::Result<()> {
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
        Ok(())
    } else {
        Err(err)
    }
}

struct Process {
    pid: u32,
    parent: u32,
    image: String,
}

fn processes() -> io::Result<Vec<Process>> {
    let snap = snapshot(TH32CS_SNAPPROCESS, 0)?;
    let h = snap.as_raw_handle();
    let mut row = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut rows = Vec::new();
    // SAFETY: snap owns the handle for the whole enumeration. The initialized,
    // correctly sized row is reused only after the previous result was copied.
    unsafe {
        let mut found = Process32FirstW(h, &mut row);
        while found != 0 {
            rows.push(Process {
                pid: row.th32ProcessID,
                parent: row.th32ParentProcessID,
                image: wide(&row.szExeFile),
            });
            found = Process32NextW(h, &mut row);
        }
    }
    end_of_snapshot()?;
    Ok(rows)
}

fn web_modules(pid: u32) -> io::Result<Vec<String>> {
    let snap = snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)?;
    let h = snap.as_raw_handle();
    let mut row = MODULEENTRY32W {
        dwSize: size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };
    let mut paths = Vec::new();
    // SAFETY: snap remains live and row has the size required by Module32FirstW/NextW.
    unsafe {
        let mut found = Module32FirstW(h, &mut row);
        if found == 0 {
            // A running worker has at least its executable. An empty snapshot
            // cannot confirm that it has no loaded System.Web modules.
            return Err(io::Error::last_os_error());
        }
        while found != 0 {
            if web_dll(&wide(&row.szModule)) {
                let path = wide(&row.szExePath);
                if !web_dll(&path) {
                    return Err(io::Error::other("Incomplete module path"));
                }
                paths.push(path);
            }
            found = Module32NextW(h, &mut row);
        }
    }
    end_of_snapshot()?;
    Ok(paths)
}

// Verify a snapshot identity before using a PID. No process memory is read.
fn identity(
    row: &Process,
    captured: DateTime<Utc>,
) -> Option<(OwnedHandle, DateTime<Utc>, String)> {
    // SAFETY: request only limited query access, with no handle inheritance.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, row.pid) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: OpenProcess transferred ownership of the valid handle.
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    let [mut created, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
    let mut name = vec![0u16; 32768];
    let mut len = name.len() as u32;
    // SAFETY: the handle stays live. All out-pointers refer to distinct, writable
    // objects and len specifies the capacity of name in UTF-16 code units.
    unsafe {
        if GetProcessTimes(raw, &mut created, &mut exit, &mut kernel, &mut user) == 0
            || QueryFullProcessImageNameW(raw, 0, name.as_mut_ptr(), &mut len) == 0
        {
            return None;
        }
    }
    let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    let started = DateTime::from_timestamp(
        (ticks / 10_000_000) as i64 - 11_644_473_600,
        (ticks % 10_000_000) as u32 * 100,
    )?;
    let image = String::from_utf16_lossy(name.get(..len as usize)?);
    if started > captured || !basename(&image).eq_ignore_ascii_case(&row.image) {
        return None;
    }
    Some((handle, started, image))
}

struct Child {
    pid: Option<u32>,
    worker_pid: Option<u32>,
    worker_guid: Option<String>,
    name: String,
    at: DateTime<Utc>,
    reference: String,
    reason: &'static str,
    alert: bool,
}

// A payload alias is not sufficient on its own. For ProgramData require
// both a known campaign name and an unusual launch or exclusion context.
pub(super) fn staged_alias(path: &str) -> bool {
    static ALIAS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(?:[a-z]:[/\\]programdata|%programdata%)[/\\](?:[^/\\\r\n]+[/\\])*(?:iis|iisadmin(?:\.exe)?|dllhost|dll|sihosts)\.exe$").unwrap()
    });
    ALIAS.is_match(path)
}

pub(super) fn staged_program(path: &str) -> bool {
    static PROGRAM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)^(?:(?:[a-z]:)?(?:[/\\][^/\\"]*)*[/\\](?:temp|users[/\\]public|inetpub[/\\]wwwroot)|%(?:temp|tmp|public)%)[/\\][^"\r\n]{1,240}\.(?:exe|ps1|cmd|bat|vbs|hta|js|wsf|scr|com)$"#).unwrap()
    });
    PROGRAM.is_match(path) || staged_alias(path)
}

// Treat a single argument as a path. Do not join a temporary log directory
// with an unrelated file argument, or interpret text passed to dir/echo.
pub(super) fn suspicious_arguments(name: &str, command: &str, from_worker: bool) -> bool {
    // User-local programs are common in maintenance tasks. Require IIS worker
    // parentage to treat an AppData target alone as unusual.
    static USER_PROGRAM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)^(?:[a-z]:)?(?:[/\\][^/\\"]*)*[/\\]appdata[/\\][^"\r\n]{1,240}\.(?:exe|ps1|cmd|bat|vbs|hta|js|wsf|scr|com)$"#).unwrap()
    });
    let risky_target =
        |path: &str| staged_program(path) || (from_worker && USER_PROGRAM.is_match(path));
    static ARG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""[^"\r\n]*"|[^\s"]+"#).unwrap());
    let mut tokens = ARG
        .find_iter(command)
        .map(|m| m.as_str().trim_matches('"'))
        .peekable();
    let tool = |token: &str| {
        let base = basename(token).to_ascii_lowercase();
        base.strip_suffix(".exe").unwrap_or(&base).to_owned()
    };
    let mut launcher = name.strip_suffix(".exe").unwrap_or(name).to_owned();
    if tokens.peek().is_some_and(|t| tool(t) == launcher) {
        tokens.next();
    }
    if launcher == "cmd" {
        if !tokens.any(|t| t.eq_ignore_ascii_case("/c") || t.eq_ignore_ascii_case("/k")) {
            return false;
        }
        let mut target = tokens.next().unwrap_or_default();
        if target.eq_ignore_ascii_case("call") {
            target = tokens.next().unwrap_or_default();
        }
        if risky_target(target) {
            return true;
        }
        launcher = tool(target);
        if !matches!(launcher.as_str(), "powershell" | "pwsh" | "powershell_ise") {
            return false;
        }
    }
    if matches!(launcher.as_str(), "powershell" | "pwsh" | "powershell_ise") {
        // Only launcher options count. Script parameters and command text
        // after -File/-Command have a different meaning.
        while let Some(token) = tokens.next() {
            let lower = token.to_ascii_lowercase();
            let (flag, inline) = lower.split_once(':').unwrap_or((&lower, ""));
            match flag {
                "-enc" | "-encodedcommand" => {
                    return !inline.is_empty() || tokens.next().is_some_and(|arg| !arg.is_empty());
                }
                "-file" | "-f" | "-command" | "-c" => {
                    let target = if inline.is_empty() {
                        tokens.next().unwrap_or_default()
                    } else {
                        inline
                    };
                    return risky_target(target);
                }
                "-executionpolicy" | "-ep" | "-windowstyle" | "-w" | "-inputformat"
                | "-outputformat" | "-workingdirectory" | "-configurationname" => {
                    if inline.is_empty() {
                        tokens.next();
                    }
                }
                _ if token.starts_with('-') => (),
                _ => return risky_target(token),
            }
        }
        return false;
    }
    if matches!(launcher.as_str(), "wscript" | "cscript") {
        // Arguments following the actual script may be ordinary output files.
        return tokens
            .find(|t| !t.starts_with("//"))
            .is_some_and(risky_target);
    }
    let remote = matches!(
        launcher.as_str(),
        "mshta" | "regsvr32" | "rundll32" | "certutil" | "bitsadmin"
    );
    tokens.any(|arg| {
        risky_target(arg)
            || (remote && {
                let lower = arg.to_ascii_lowercase();
                lower.contains("http://") || lower.contains("https://")
            })
    })
}

fn child(
    image: &str,
    command: &str,
    pid: Option<u32>,
    at: DateTime<Utc>,
    reference: String,
) -> Option<Child> {
    static TOOL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^(?:cmd|powershell(?:_ise)?|pwsh|cscript|wscript|mshta|rundll32|regsvr32|certutil|",
            r"bitsadmin|whoami|net1?|nltest|schtasks|wmic|curl|msbuild|netstat|procdump(?:64)?)\.exe$"
        )).unwrap()
    });
    static UNUSUAL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)[\\/](?:temp|users[\\/]public|appdata)[\\/]").unwrap());
    let name = basename(image).to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    let (alert, reason) = if staged_alias(image) {
        (
            true,
            "子进程映像位于 ProgramData，文件名与已知活动相符，需核对签名与哈希",
        )
    } else if UNUSUAL.is_match(image) {
        (true, "子进程映像位于临时、公共或用户数据目录")
    } else if name == "vbc.exe" {
        (false, "VB 编译器，可由正常页面编译触发")
    } else if !TOOL.is_match(&name) {
        return None;
    } else if suspicious_arguments(&name, command, true) {
        (true, "工具调用同时出现编码命令、临时目录程序或异常远程参数")
    } else {
        (false, "仅观察到工具启动，未取得其他异常证据")
    };
    Some(Child {
        pid,
        worker_pid: None,
        worker_guid: None,
        name,
        at,
        reference,
        reason,
        alert,
    })
}

fn process_id(text: &str) -> Option<u32> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

fn deduplicate(mut entries: Vec<Child>) -> Vec<Child> {
    // The same creation can appear in Security 4688, Sysmon 1 and the live
    // snapshot. Preserve the observation with stronger evidence.
    entries.sort_by(|a, b| (a.pid, &a.name, a.at).cmp(&(b.pid, &b.name, b.at)));
    let mut unique = Vec::<Child>::new();
    for obs in entries {
        if let Some(prev) = unique.last_mut()
            && obs.pid.is_some()
            && obs.pid == prev.pid
            && obs.name == prev.name
            && obs.at - prev.at <= TimeDelta::seconds(2)
        {
            if obs.alert && !prev.alert {
                *prev = obs;
            }
            continue;
        }
        unique.push(obs);
    }
    unique
}

#[derive(Clone, Copy)]
enum Role {
    Compiler,
    Image,
    Child,
}

#[derive(Clone, Copy)]
struct Trace {
    at: DateTime<Utc>,
    record: u64,
    pid: Option<u32>,
    role: Role,
}

pub(super) fn worker_pool(text: &str) -> Option<&str> {
    // Restrict parsing to the first IIS launch option. Never retain the rest
    // of the command line or infer the worker from an arbitrary argument.
    static POOL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
        r#"(?i)^\s*(?:"(?:[^"\r\n]*[\\/])?w3wp\.exe"|(?:\S*[\\/])?w3wp\.exe)\s+-ap\s+(?:"([^"\r\n]{1,128})"|([^\s"]{1,128}))(?:\s|$)"#
    ).unwrap()
    });
    let found = POOL.captures(text)?;
    Some(found.get(1).or_else(|| found.get(2))?.as_str())
}

// A shared pool or a partial inventory cannot identify the originating site.
// Never join a historical record to a current PID, which Windows may reuse.
fn pool_sites(data: &Value) -> HashMap<String, u32> {
    let mut unique = HashMap::new();
    if !data["Gaps"]["IIS | 应用依赖检查达到数量或时间上限"].is_null()
        || !data["Gaps"]["IIS | 配置引用外部文件，未展开"].is_null()
    {
        return unique;
    }
    for app in data["Applications"].as_array().into_iter().flatten() {
        let Some(pool) = app["Pool"].as_str().filter(|p| !p.is_empty()) else {
            continue;
        };
        let site = app["SiteId"]
            .as_str()
            .and_then(|n| n.parse::<u32>().ok())
            .unwrap_or_default();
        let slot = unique.entry(pool.to_lowercase()).or_insert(site);
        if *slot != site {
            *slot = 0;
        }
    }
    unique
}

pub(super) fn worker_guid(text: &str) -> Option<String> {
    static GUID: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$").unwrap()
    });
    let raw = text.trim();
    let id = raw
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(raw);
    (GUID.is_match(id) && id != "00000000-0000-0000-0000-000000000000")
        .then(|| format!("{{{}}}", id.to_ascii_lowercase()))
}

#[derive(Default)]
struct History<'a> {
    loads: HashMap<u32, Vec<&'a Event>>,
    // Sysmon 1 and 7 share one channel and the same record ID namespace.
    seen: HashSet<(bool, u64)>,
    // A zero value marks a conflicting worker identity for this entire scan.
    worker_pids: HashMap<String, u32>,
    worker_pools: HashMap<String, String>,
    traces: BTreeMap<String, Vec<Trace>>,
    children: Vec<Child>,
}

impl<'a> History<'a> {
    // events.rs filters process starts by w3wp parent image and loads by worker image.
    fn observe(&mut self, s: &mut Scan, e: &'a Event) {
        static PAGE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?i)^App_Web_[^/\\:\r\n]{1,240}\.dll$").unwrap());
        let (image, id, mut guid) = match e.id {
            1 => (
                e.get("Image"),
                e.get("ProcessId"),
                worker_guid(e.get("ParentProcessGuid")),
            ),
            7 => (
                e.get("ImageLoaded"),
                e.get("ProcessId"),
                worker_guid(e.get("ProcessGuid")),
            ),
            4688 => (e.get("NewProcessName"), e.get("NewProcessId"), None),
            _ => return,
        };
        if e.record != 0 && !self.seen.insert((e.id == 4688, e.record)) {
            return;
        }
        // Keep independent process or module evidence even if the event cannot
        // reliably participate in a correlation. Never group missing identities.
        if e.id != 4688 && (guid.is_none() || e.record == 0) {
            s.gap(&e.channel, "工作进程审计记录缺少有效的进程标识或记录号");
            guid = None;
        }
        if let Some(key) = &guid {
            let worker_id = if e.id == 1 {
                e.get("ParentProcessId")
            } else {
                id
            };
            if let Some(pid) = process_id(worker_id).filter(|&p| p > 0) {
                let known = self.worker_pids.entry(key.clone()).or_insert(pid);
                if *known != 0 && *known != pid {
                    *known = 0;
                    self.traces.remove(key);
                    s.gap(&e.channel, "工作进程审计记录缺少有效的进程标识或记录号");
                }
            }
            if !e.get("WorkerPool").is_empty() {
                let pool = e.get("WorkerPool").to_lowercase();
                let slot = self
                    .worker_pools
                    .entry(key.clone())
                    .or_insert_with(|| pool.clone());
                if *slot != pool {
                    slot.clear();
                }
            }
            if self.worker_pids.get(key) == Some(&0) {
                guid = None;
            }
        }
        if matches!(basename(image).trim(), "" | "-" | "?") {
            s.gap(&e.channel, "工作进程审计记录缺少映像路径");
            return;
        }
        let pid = process_id(id).filter(|&p| p > 0);
        let role = if e.id == 7 {
            if web_dll(image)
                && let Some(pid) = pid
            {
                self.loads.entry(pid).or_default().push(e);
            }
            PAGE.is_match(basename(image)).then_some(Role::Image)
        } else {
            let reference = format!("{} #{}", e.channel, e.record);
            let Some(mut obs) = child(image, e.get("CommandLine"), pid, e.at, reference) else {
                return;
            };
            obs.worker_pid = process_id(e.get(if e.id == 1 {
                "ParentProcessId"
            } else {
                "ProcessId"
            }))
            .filter(|&p| p > 0);
            obs.worker_guid = guid.clone();
            // A compiler in a temporary folder can warrant review on its own,
            // but never supplies the independent child required for escalation.
            let role = if obs.name == "vbc.exe" {
                Some(Role::Compiler)
            } else {
                obs.alert.then_some(Role::Child)
            };
            self.children.push(obs);
            role
        };
        if let (Some(guid), Some(role)) = (guid, role) {
            self.traces.entry(guid).or_default().push(Trace {
                at: e.at,
                record: e.record,
                pid,
                role,
            });
        }
    }
}

// One Sysmon worker GUID per call. Freeze the last three distinct compiler
// launches at image load, so later compilations cannot complete an older chain.
fn correlated(events: &mut [Trace]) -> Option<(DateTime<Utc>, Value)> {
    events.sort_unstable_by_key(|e| (e.at, e.record));
    let mut starts = HashMap::new();
    let mut compilers = VecDeque::with_capacity(3);
    let mut loaded = None;
    let mut precursor = None;
    let mut lead = None;
    for &event in events.iter() {
        if !matches!(event.role, Role::Image)
            && let Some(pid) = event.pid
        {
            if let Some(&last) = starts.get(&pid)
                && event.at - last <= TimeDelta::seconds(2)
            {
                continue;
            }
            starts.insert(pid, event.at);
        }
        if matches!(event.role, Role::Compiler | Role::Image) {
            precursor = Some(event);
        }
        match event.role {
            Role::Compiler => {
                if compilers.len() == 3 {
                    compilers.pop_front();
                }
                compilers.push_back(event);
            }
            Role::Image if compilers.len() == 3 => {
                loaded = Some(([compilers[0], compilers[1], compilers[2]], event.record));
            }
            Role::Child => {
                if let Some((sources, image)) = loaded
                    && event.at - sources[0].at <= TimeDelta::seconds(60)
                {
                    return Some((
                        event.at,
                        json!({
                            "Signal": "CompileChain",
                            "CVE": "CVE-2026-142748",
                            "ChildPID": event.pid,
                            "WindowStartUtc": sources[0].at,
                            "ChainDurationMs": (event.at - sources[0].at).num_milliseconds(),
                            "CompilerRecords": sources.map(|e| format!("Sysmon1 #{}", e.record)).join(", "),
                            "ImageRecord": format!("Sysmon7 #{image}"),
                            "ChildRecord": format!("Sysmon1 #{}", event.record),
                        }),
                    ));
                }
                // Keep at most one weak lead per worker. A stronger sequence
                // later in this worker's history takes precedence.
                if lead.is_none()
                    && let Some(start) = precursor
                    && event.at - start.at <= TimeDelta::seconds(10)
                {
                    let mut details = json!({
                        "Signal": "CompileLead",
                        "CVE": "CVE-2026-142748",
                        "WindowStartUtc": start.at,
                        "ChildPID": event.pid,
                        "ChildRecord": format!("Sysmon1 #{}", event.record),
                    });
                    if matches!(start.role, Role::Compiler) {
                        details["CompilerRecords"] = json!(format!("Sysmon1 #{}", start.record));
                    } else {
                        details["ImageRecord"] = json!(format!("Sysmon7 #{}", start.record));
                    }
                    lead = Some((event.at, details));
                }
            }
            Role::Image => (),
        }
    }
    lead
}

// Sysmon records UtcTime at the load. System.TimeCreated may be written
// considerably later, after Windows has assigned this PID to another worker.
fn load_time(raw: &str) -> Option<DateTime<Utc>> {
    static STAMP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z?$")
            .unwrap()
    });
    let text = raw.trim();
    if !STAMP.is_match(text) {
        return None;
    }
    chrono::NaiveDateTime::parse_from_str(
        &text.trim_end_matches('Z').replace('T', " "),
        "%Y-%m-%d %H:%M:%S%.f",
    )
    .ok()
    .map(|dt| dt.and_utc())
}

// Framework, GAC and native-image paths identify the CLR generation only.
// They cannot supply a missing load version or a .NET 4.x servicing release.
fn worker_clr(path: &str, current: Option<&str>, net35: bool) -> Option<&'static str> {
    static CLR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)[\\/](?:NativeImages_v|Framework(?:64)?[\\/]v|System\.Web[\\/]v?)([24])\.0(?:[._\\/])").unwrap()
    });
    let major = match current?.split('.').next()? {
        "2" if net35 => "2",
        "4" => "4",
        _ => return None,
    };
    CLR.captures_iter(path)
        .all(|hit| &hit[1] == major)
        .then_some(major)
}

fn worker_row(
    pid: u32,
    started: DateTime<Utc>,
    path: &str,
    current: Option<&str>,
    loads: &[&Event],
    worker_pids: &HashMap<String, u32>,
    data: &Value,
) -> Value {
    static VERSION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*(\d+\.\d+\.\d+\.\d+)\b").unwrap());
    let base = &data["Baseline"];
    let since = data["BootUtc"]
        .as_str()
        .and_then(|t| t.parse::<DateTime<Utc>>().ok())
        .map_or(started, |boot| boot.max(started));
    let now = Utc::now();
    let mut versions = Vec::new();
    let mut records = Vec::new();
    let mut identity = None;
    let clr = worker_clr(path, current, data["Net35"] == true);
    let path_state = version_state(current.unwrap_or_default(), base);
    let mut unknown = started < since || clr.is_none() || path_state == "UNKNOWN";
    let (mut old, mut fixed) = (false, false);
    for e in loads {
        if e.at < since || e.at > now || process_id(e.get("ProcessId")) != Some(pid) {
            continue;
        }
        let matching = path.eq_ignore_ascii_case(e.get("ImageLoaded"));
        let Some(at) = load_time(e.get("UtcTime")) else {
            unknown |= matching;
            continue;
        };
        if at < since {
            continue;
        }
        let Some(guid) = worker_guid(e.get("ProcessGuid")).filter(|_| e.record != 0 && at <= e.at)
        else {
            unknown |= matching;
            continue;
        };
        // All loaded modules for the live PID must belong to one process instance.
        unknown |= worker_pids.get(&guid).is_some_and(|&known| known != pid)
            || identity.as_ref().is_some_and(|known| known != &guid);
        identity = Some(guid);
        if !matching {
            continue;
        }
        let v = VERSION
            .captures(e.get("FileVersion"))
            .and_then(|c| c.get(1))
            .map_or("", |m| m.as_str());
        unknown |= v.split('.').next() != clr;
        match version_state(v, base) {
            "OLD" => old = true,
            "FIXED" => fixed = true,
            _ => unknown = true,
        }
        versions.push(v);
        records.push(e.record.to_string());
    }
    // A path version is never proof of the version loaded into this process.
    let conflict = old && fixed;
    let state = if conflict || unknown {
        "UNKNOWN"
    } else if old {
        "OLD"
    } else if fixed && path_state == "FIXED" {
        "FIXED"
    } else {
        "UNKNOWN"
    };
    json!({
        "WorkerPID":pid, "StartedUtc":started, "Module":path, "PathVersion":current,
        "LoadVersion":versions.join(","), "State":state, "Sysmon7":records.join(","),
        "ConflictingVersions":conflict
    })
}

fn confirm_worker(s: &mut Scan) {
    s.push("IISEvidence", json!("w3wp.exe 进程"));
    if s.data["IISInstalled"] != true {
        s.data["IISInstalled"] = Value::Null;
        s.data["IIS"] = json!("检出 w3wp.exe，安装状态待核实");
        if s.data["W3CLogging"] == "不适用" {
            s.data["W3CLogging"] = json!("未知");
            s.data["W3CState"] = json!("UNKNOWN");
        }
    }
    if s.data["WebServiceInstalled"] == false {
        s.data["WebServiceInstalled"] = Value::Null;
        s.data["W3SVC"] = json!("未检出服务但存在工作进程");
        s.gap("IIS", "发现 w3wp.exe，需核对进程来源与服务状态");
    }
}

fn missing_module(s: &mut Scan, pid: u32, started: Option<DateTime<Utc>>) {
    s.gap(
        "Worker",
        "无法枚举 System.Web 模块，可能未加载、进程退出或权限/位数受限",
    );
    s.push(
        "Workers",
        json!({
            "WorkerPID":pid, "StartedUtc":started, "Module":"未核实", "PathVersion":null,
            "LoadVersion":null, "State":"UNKNOWN", "Sysmon7":null, "ConflictingVersions":false
        }),
    );
}

// A real System.Web module contradicts a negative registration. Leave the
// branch unresolved rather than deriving a servicing release from its path.
fn check_loaded_branch(s: &mut Scan, entry: &Value) {
    let observed = |prefix: &str| {
        ["PathVersion", "LoadVersion"].iter().any(|&field| {
            entry[field]
                .as_str()
                .is_some_and(|versions| versions.split(',').any(|v| v.starts_with(prefix)))
        })
    };
    let clr2 = observed("2.");
    let clr4 = observed("4.");
    let absent = s.data["FrameworkInstalled"] == false;
    let unknown_version = absent && !clr2 && !clr4;
    let conflict2 = clr2 && s.data["Net35Known"] == true && s.data["Net35"] == false;
    let conflict4 = clr4 && s.data["Net4Installed"] == false;
    if !absent && !conflict2 && !conflict4 {
        return;
    }
    if unknown_version || conflict2 {
        s.data["Net35Known"] = json!(false);
    }
    if unknown_version || conflict4 {
        s.data["Net4Installed"] = Value::Null;
        s.data["Net4"] = json!("未知");
        // The in-box CLR 2 package was selected assuming 4.x was absent.
        s.data["Baseline"] = Value::Null;
    }
    if absent {
        s.data["FrameworkInstalled"] = Value::Null;
        s.data["Restart"] = json!("UNKNOWN");
    }
    s.gap("Host", "已加载的 System.Web 模块与 .NET 安装记录不一致");
}

fn live(s: &mut Scan, history: &mut History<'_>) {
    let rows = match processes() {
        Ok(rows) if !rows.is_empty() => rows,
        Ok(_) => {
            s.gap("Worker", "进程清单为空");
            return;
        }
        Err(_) => {
            s.gap_en(
                "Worker",
                "无法读取本机进程清单",
                "Unable to read the local process inventory.",
            );
            return;
        }
    };
    let captured = Utc::now();
    let mut confirmed = false;
    for worker in rows
        .iter()
        .filter(|row| row.image.eq_ignore_ascii_case("w3wp.exe"))
    {
        if s.expired() {
            s.gap("Worker", "超时未采集");
            break;
        }
        let pid = worker.pid;
        let Some((_worker_handle, started, _)) = identity(worker, captured) else {
            missing_module(s, pid, None);
            continue;
        };
        if !confirmed {
            confirm_worker(s);
            confirmed = true;
        }
        for row in rows.iter().filter(|row| row.parent == pid) {
            if s.expired() {
                s.gap("Worker", "超时未采集");
                return;
            }
            let Some((_handle, at, image)) = identity(row, captured) else {
                s.gap_en(
                    "Worker",
                    "无法核对工作进程的子进程路径或启动时间",
                    "Could not verify the worker child's image path or start time.",
                );
                continue;
            };
            if at >= started
                && let Some(mut obs) = child(
                    &image,
                    "",
                    Some(row.pid),
                    at,
                    format!("PID {pid} -> {}", row.pid),
                )
            {
                obs.worker_pid = Some(pid);
                history.children.push(obs);
            }
        }
        let Ok(paths) = web_modules(pid) else {
            missing_module(s, pid, Some(started));
            continue;
        };
        if paths.is_empty() {
            if s.data["FrameworkInstalled"] == false {
                s.push(
                    "Workers",
                    json!({
                        "WorkerPID":pid, "StartedUtc":started, "Module":"未加载 System.Web 模块",
                        "PathVersion":null, "LoadVersion":null, "State":"NOT_APPLICABLE",
                        "Sysmon7":null, "ConflictingVersions":false
                    }),
                );
            } else {
                missing_module(s, pid, Some(started));
            }
            continue;
        }
        for path in paths {
            let current = dll_version(Path::new(&path));
            if current.is_none() {
                s.gap("Worker", "无法读取模块路径版本");
            }
            let loads = history
                .loads
                .get(&pid)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let entry = worker_row(
                pid,
                started,
                &path,
                current.as_deref(),
                loads,
                &history.worker_pids,
                &s.data,
            );
            check_loaded_branch(s, &entry);
            if entry["ConflictingVersions"] == true {
                s.gap("Worker", "同一工作进程和模块路径有相互矛盾的加载版本");
            } else if entry["State"] == "UNKNOWN" {
                s.gap("Worker", "缺少可核实的 Sysmon 7 加载版本或路径版本");
            }
            s.push("Workers", entry);
        }
    }
}

pub(super) fn collect(s: &mut Scan, events: &[Event]) {
    let mut history = History::default();
    for event in events {
        if s.expired() {
            break;
        }
        history.observe(s, event);
    }
    if !s.expired() {
        live(s, &mut history);
    } else {
        s.gap("Worker", "超时未采集");
    }
    report(s, history);
}

fn report(s: &mut Scan, history: History<'_>) {
    let sites = pool_sites(&s.data);
    let tag = |details: &mut Value, guid: &str| {
        if let Some(&site) = history
            .worker_pools
            .get(guid)
            .and_then(|pool| sites.get(pool))
            && site > 0
        {
            details["SiteId"] = json!(site);
        }
    };
    for (guid, mut traces) in history.traces {
        if let Some((at, mut details)) = correlated(&mut traces) {
            details["WorkerGuid"] = json!(guid);
            tag(&mut details, &guid);
            if let Some(pid) = history.worker_pids.get(&guid) {
                details["WorkerPID"] = json!(pid);
            }
            let (kind, rule) = if details["Signal"] == "CompileChain" {
                (
                    "Incident",
                    "同一 IIS 工作进程 60 秒内出现多次 VB 编译、动态页面程序集加载及可疑子进程",
                )
            } else {
                (
                    "Inventory",
                    "同一 IIS 工作进程编译或加载动态程序集后 10 秒内启动可疑子进程，仅供关联复核",
                )
            };
            s.finding(kind, rule, &format!("Sysmon {guid}"), Some(at), details);
        }
    }
    for obs in deduplicate(history.children) {
        let kind = if obs.alert { "Process" } else { "Inventory" };
        s.finding_en(
            kind,
            &format!("w3wp.exe 启动 {}，{}", obs.name, obs.reason),
            &format!("w3wp.exe launched {}. {}", obs.name, super::en(obs.reason)),
            &obs.reference,
            Some(obs.at),
            if obs.alert {
                let mut details = json!({"Signal":"Child"});
                if let Some(worker_pid) = obs.worker_pid {
                    details["WorkerPID"] = json!(worker_pid);
                }
                if let Some(guid) = obs
                    .worker_guid
                    .filter(|id| history.worker_pids.get(id) != Some(&0))
                {
                    details["WorkerGuid"] = json!(guid);
                    tag(&mut details, &guid);
                }
                if let Some(child_pid) = obs.pid {
                    details["ChildPID"] = json!(child_pid);
                }
                details
            } else {
                Value::Null
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_unique_application_pool_can_identify_a_site() {
        assert_eq!(
            worker_pool(r#""C:\Windows\System32\inetsrv\w3wp.exe" -ap "My Pool" -v private"#),
            Some("My Pool")
        );
        assert_eq!(worker_pool("w3wp.exe -ap Demo"), Some("Demo"));
        assert_eq!(worker_pool("other.exe -ap Demo"), None);
        let mut data =
            json!({"Applications":[{"Pool":"Demo","SiteId":"2"},{"Pool":"demo","SiteId":"2"}]});
        assert_eq!(pool_sites(&data)["demo"], 2);
        data["Applications"][1]["SiteId"] = json!("3");
        assert_eq!(pool_sites(&data)["demo"], 0);
        data["Gaps"] = json!({"IIS | 应用依赖检查达到数量或时间上限":1});
        assert!(pool_sites(&data).is_empty());
    }

    #[test]
    fn a_loaded_module_overrides_absence_but_does_not_supply_a_release() {
        let mut scan = Scan::new(Default::default(), r"C:\Windows".into());
        scan.data["Net35Known"] = json!(true);
        scan.data["Net4Installed"] = json!(false);
        scan.data["FrameworkInstalled"] = json!(false);
        scan.data["Restart"] = json!("NOT_APPLICABLE");
        check_loaded_branch(&mut scan, &json!({"PathVersion":"4.8.4813.0"}));
        assert!(scan.data["Net4Installed"].is_null());
        assert_eq!(scan.data["Net4"], "未知");
        assert_eq!(scan.data["Net35Known"], true);
        assert!(scan.data["FrameworkInstalled"].is_null());
        assert_eq!(scan.data["Restart"], "UNKNOWN");
        assert_eq!(scan.data["GapGuide"][0]["Area"], "Host");

        scan.data["Net4Installed"] = json!(true);
        scan.data["FrameworkInstalled"] = json!(true);
        check_loaded_branch(&mut scan, &json!({"LoadVersion":"2.0.50727.9192"}));
        assert_eq!(scan.data["Net35Known"], false);
        assert_eq!(scan.data["Net4Installed"], true);
        assert_eq!(scan.data["FrameworkInstalled"], true);
        assert_eq!(scan.data["GapGuide"][0]["Count"], 2);
    }

    #[test]
    fn ordinary_compilation_and_tool_names_do_not_raise_process_alerts() {
        let at = Utc::now();
        for image in [
            r"C:\Framework\vbc.exe",
            r"C:\Tools\MSBuild.exe",
            r"C:\Windows\System32\cmd.exe",
        ] {
            let obs = child(image, "normal-task marker", Some(52), at, String::new()).unwrap();
            assert!(!obs.alert);
            assert!(!obs.reason.contains("marker"));
        }
        assert!(child(r"C:\Tools\other.exe", "", None, at, String::new()).is_none());
    }

    #[test]
    fn merge_cross_channel_observations_preserving_stronger_evidence() {
        let start = Utc::now();
        let items = [
            ("cmd.exe", "0x32", 0),
            (r"C:\Windows\Temp\cmd.exe", "50", 1),
            ("CMD.EXE", "0X32", 2),
            ("cmd.exe", "50", 10),
        ]
        .map(|(image, pid, offset)| {
            child(
                image,
                "",
                process_id(pid),
                start + TimeDelta::seconds(offset),
                String::new(),
            )
            .unwrap()
        });
        let merged = deduplicate(items.into());
        assert_eq!(merged.len(), 2);
        assert!(merged[0].alert && !merged[1].alert);
    }

    #[test]
    fn process_correlation_matches_offline_powershell_fixtures() {
        let fixtures: Value =
            serde_json::from_str(include_str!("../../tests/nemes-process.json")).unwrap();
        let start = Utc::now() - TimeDelta::minutes(5);
        for case in fixtures["cases"].as_array().unwrap() {
            let events: Vec<_> = case["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|key| {
                    let row = &fixtures["events"][key.as_str().unwrap()];
                    let id = row["id"].as_u64().unwrap() as u32;
                    let guid = row["guid"]
                        .as_str()
                        .unwrap_or_else(|| fixtures["worker"].as_str().unwrap());
                    let image = row["image"].as_str().unwrap();
                    let pid = row["pid"].as_str().unwrap_or_default();
                    let worker_pid = row["workerPid"].as_str().unwrap_or("800");
                    let command = row["command"].as_str().unwrap_or("private-fixture-marker");
                    let worker = r"C:\Windows\System32\inetsrv\w3wp.exe";
                    let (channel, values) = match id {
                        1 => (
                            "Sysmon1",
                            vec![
                                ("ParentImage", worker),
                                ("ParentProcessGuid", guid),
                                ("ParentProcessId", worker_pid),
                                ("Image", image),
                                ("ProcessId", pid),
                            ],
                        ),
                        7 => (
                            "Sysmon7",
                            vec![
                                ("Image", worker),
                                ("ProcessGuid", guid),
                                ("ProcessId", worker_pid),
                                ("ImageLoaded", image),
                            ],
                        ),
                        4688 => (
                            "Security4688",
                            vec![
                                ("ParentProcessName", worker),
                                ("NewProcessName", image),
                                ("NewProcessId", pid),
                            ],
                        ),
                        _ => panic!("unexpected fixture ID: {id}"),
                    };
                    Event {
                        channel: channel.into(),
                        id,
                        at: start + TimeDelta::seconds(row["seconds"].as_i64().unwrap()),
                        record: row["record"].as_u64().unwrap(),
                        fields: values
                            .into_iter()
                            .chain([("CommandLine", command)])
                            .map(|(key, value)| (key.to_owned(), value.to_owned()))
                            .collect(),
                    }
                })
                .collect();
            let mut scan = Scan::new(Default::default(), r"C:\Windows".into());
            let mut history = History::default();
            for event in &events {
                history.observe(&mut scan, event);
            }
            report(&mut scan, history);
            let data = &scan.data;
            for key in ["Inventory", "Process", "Incident"] {
                assert_eq!(
                    data["Counts"][key],
                    case[key.to_ascii_lowercase()],
                    "{case}"
                );
            }
            let gaps: u64 = data["Gaps"]
                .as_object()
                .unwrap()
                .values()
                .map(|n| n.as_u64().unwrap())
                .sum();
            assert_eq!(gaps, case["gaps"].as_u64().unwrap(), "{case}");
            assert!(
                !data["Findings"]
                    .to_string()
                    .contains("private-fixture-marker")
            );
            let mut leads = data["Findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["Details"]["Signal"] == "CompileLead");
            if let Some(key) = case["lead"].as_str() {
                let lead = leads.next().unwrap();
                assert_eq!(lead["Kind"], "Inventory");
                assert_eq!(lead["Details"]["WorkerPID"], 800);
                assert_eq!(lead["Details"]["CVE"], "CVE-2026-142748");
                assert!(lead["Details"][key].is_string());
            }
            assert!(leads.next().is_none(), "{case}");
            for hit in data["Findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["Kind"] == "Process")
            {
                assert_eq!(hit["Details"]["Signal"], "Child");
                assert!(hit["Details"]["ChildPID"].is_number());
            }
            if case["incident"] == 1 {
                let hit = &data["Findings"][0];
                assert_eq!(hit["Kind"], "Incident");
                assert_eq!(hit["Details"]["Signal"], "CompileChain");
                assert_eq!(hit["Details"]["CVE"], "CVE-2026-142748");
                assert_eq!(hit["Details"]["WorkerGuid"], fixtures["worker"]);
                assert_eq!(hit["Details"]["WorkerPID"], 800);
                assert_eq!(hit["Details"]["ChildPID"], 119);
                assert_eq!(
                    hit["Details"]["CompilerRecords"],
                    "Sysmon1 #11, Sysmon1 #12, Sysmon1 #13"
                );
                assert_eq!(hit["Details"]["ImageRecord"], "Sysmon7 #16");
                assert_eq!(hit["Details"]["ChildRecord"], "Sysmon1 #19");
                assert_eq!(hit["Details"]["WindowStartUtc"], json!(start));
                assert_eq!(hit["Utc"], json!(start + TimeDelta::seconds(60)));
            }
        }
    }

    #[test]
    fn require_current_worker_start_path_and_consistent_load_records() {
        let start = Utc::now() - TimeDelta::minutes(5);
        let data = json!({"BootUtc":start-TimeDelta::seconds(30),"Baseline":{"CLR4":"4.8.4813.0","CLR2":"2.0.50727.9077"}});
        let module = r"C:\Runtime\System.Web.ni.dll";
        let load = |offset, image: &str, ver: &str| Event {
            id: 7,
            record: 2,
            channel: "Sysmon7".into(),
            at: start + TimeDelta::seconds(offset),
            fields: HashMap::from([
                ("ProcessId".into(), "42".into()),
                (
                    "ProcessGuid".into(),
                    "{92216abd-0e16-405f-a829-977e181d9934}".into(),
                ),
                (
                    "UtcTime".into(),
                    (start + TimeDelta::seconds(offset))
                        .format("%Y-%m-%d %H:%M:%S%.3f")
                        .to_string(),
                ),
                ("ImageLoaded".into(), image.into()),
                ("FileVersion".into(), ver.into()),
            ]),
        };
        let stale = load(-1, module, "4.8.4812.0");
        let other = load(2, r"D:\Other\System.Web.dll", "4.8.4812.0");
        let old = load(3, module, "4.8.4812.0");
        let fixed = load(4, &module.to_lowercase(), "4.8.4813.0 build");
        let row = |loads: &[&Event]| {
            worker_row(
                42,
                start,
                module,
                Some("4.8.4813.0"),
                loads,
                &HashMap::new(),
                &data,
            )
        };
        let ambiguous = HashMap::from([(fixed.get("ProcessGuid").to_owned(), 0)]);
        let disputed = worker_row(
            42,
            start,
            module,
            Some("4.8.4813.0"),
            &[&fixed],
            &ambiguous,
            &data,
        );
        assert_eq!(disputed["State"], "UNKNOWN");
        assert_eq!(row(&[&stale, &other])["State"], "UNKNOWN");
        assert_eq!(row(&[&stale, &other, &fixed])["State"], "FIXED");
        assert_eq!(row(&[&old])["State"], "OLD");
        let mixed = row(&[&fixed, &old]);
        assert_eq!(mixed["State"], "UNKNOWN");
        assert_eq!(mixed["ConflictingVersions"], true);
        let mut delayed = load(-2, module, "4.8.4812.0");
        delayed.at = start + TimeDelta::seconds(20);
        assert_eq!(row(&[&delayed])["State"], "UNKNOWN");
        assert_eq!(row(&[&delayed, &fixed])["State"], "FIXED");
        let mut inconsistent = load(2, module, "4.8.4813.0");
        inconsistent.record = 3;
        inconsistent.at = start + TimeDelta::seconds(1);
        assert_eq!(row(&[&inconsistent])["State"], "UNKNOWN");
        inconsistent.at = start + TimeDelta::seconds(5);
        inconsistent.fields.insert(
            "ProcessGuid".into(),
            "{92216abd-0e16-405f-a829-977e181d9935}".into(),
        );
        assert_eq!(row(&[&fixed, &inconsistent])["State"], "UNKNOWN");
        for (key, invalid) in [
            ("ProcessId", "73"),
            ("ProcessGuid", "-"),
            ("UtcTime", ""),
            ("UtcTime", "invalid"),
        ] {
            let mut bad = load(3, module, "4.8.4813.0");
            bad.fields.insert(key.to_owned(), invalid.to_owned());
            assert_eq!(row(&[&bad])["State"], "UNKNOWN", "{key}");
        }
        inconsistent.record = 0;
        assert_eq!(row(&[&inconsistent])["State"], "UNKNOWN");
        let clr2 = load(3, module, "2.0.50727.9077");
        assert_eq!(row(&[&clr2])["State"], "UNKNOWN");
        let test_clr2 = |path: &str, net35| {
            let mut host = data.clone();
            host["Net35"] = json!(net35);
            let record = load(3, path, "2.0.50727.9077");
            worker_row(
                42,
                start,
                path,
                Some("2.0.50727.9077"),
                &[&record],
                &HashMap::new(),
                &host,
            )
        };
        let native =
            r"C:\Windows\assembly\NativeImages_v2.0.50727_64\System.Web\hash\System.Web.ni.dll";
        assert_eq!(test_clr2(native, false)["State"], "UNKNOWN");
        assert_eq!(test_clr2(native, true)["State"], "FIXED");
        for path in [
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
            r"C:\Windows\Microsoft.NET\assembly\GAC_MSIL\System.Web\v4.0_4.0.0.0__abcd\System.Web.dll",
        ] {
            assert_eq!(test_clr2(path, true)["State"], "UNKNOWN");
        }
    }
}
