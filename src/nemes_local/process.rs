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
    collections::{BTreeMap, HashMap},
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
    name: String,
    at: DateTime<Utc>,
    reference: String,
    reason: &'static str,
    alert: bool,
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
    static PARAMETERS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)(?:^|\s)-(?:enc|encodedcommand)(?:\s|:)|",
            r#"[\\/](?:temp|users[\\/]public|appdata)[\\/][^"\r\n]{0,240}\.(?:exe|ps1|cmd|bat|vbs|hta|js)\b"#
        )).unwrap()
    });
    let name = basename(image).to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    let (alert, reason) = if UNUSUAL.is_match(image) {
        (true, "子进程映像位于临时、公共或用户数据目录")
    } else if name == "vbc.exe" {
        (false, "VB 编译器，可由正常页面编译触发")
    } else if !TOOL.is_match(&name) {
        return None;
    } else if PARAMETERS.is_match(command)
        || (matches!(
            name.as_str(),
            "mshta.exe" | "regsvr32.exe" | "rundll32.exe" | "certutil.exe" | "bitsadmin.exe"
        ) && {
            let lower = command.to_ascii_lowercase();
            lower.contains("http://") || lower.contains("https://")
        })
    {
        (true, "工具调用同时出现编码命令、临时目录程序或异常远程参数")
    } else {
        (false, "仅观察到工具启动，未取得其他异常证据")
    };
    Some(Child {
        pid,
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
enum Trace {
    Compiler,
    Image,
    Child,
}

#[derive(Default)]
struct History<'a> {
    loads: HashMap<u32, Vec<&'a Event>>,
    traces: BTreeMap<String, Vec<(DateTime<Utc>, Trace)>>,
    children: Vec<Child>,
}

impl<'a> History<'a> {
    fn trace(&mut self, guid: &str, at: DateTime<Utc>, kind: Trace) {
        if !guid.is_empty() && guid != "{00000000-0000-0000-0000-000000000000}" {
            self.traces
                .entry(guid.to_ascii_lowercase())
                .or_default()
                .push((at, kind));
        }
    }

    // events.rs filters process starts by w3wp parent image and loads by worker image.
    fn observe(&mut self, e: &'a Event) {
        static PAGE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?i)^App_Web_default\.aspx\..+\.dll$").unwrap());
        if e.id == 7 {
            let path = e.get("ImageLoaded");
            if PAGE.is_match(basename(path)) {
                self.trace(e.get("ProcessGuid"), e.at, Trace::Image);
            } else if web_dll(path)
                && let Some(pid) = process_id(e.get("ProcessId"))
            {
                self.loads.entry(pid).or_default().push(e);
            }
            return;
        }
        let (image, id) = match e.id {
            1 => (e.get("Image"), e.get("ProcessId")),
            4688 => (e.get("NewProcessName"), e.get("NewProcessId")),
            _ => return,
        };
        let reference = format!("{} #{}", e.channel, e.record);
        let Some(obs) = child(image, e.get("CommandLine"), process_id(id), e.at, reference) else {
            return;
        };
        if e.id == 1 {
            let guid = e.get("ParentProcessGuid");
            if obs.name == "vbc.exe" {
                self.trace(guid, e.at, Trace::Compiler);
            }
            // A routine tool launch stays informational even during page compilation.
            if obs.alert {
                self.trace(guid, e.at, Trace::Child);
            }
        }
        self.children.push(obs);
    }
}

// Events arrive newest first. Only events with one Sysmon process GUID can
// contribute to the same 60-second review window, even when a PID is reused.
fn correlated(events: &mut [(DateTime<Utc>, Trace)]) -> Option<DateTime<Utc>> {
    events.sort_unstable_by_key(|e| e.0);
    let mut counts = [0usize; 3];
    let mut left = 0;
    for &(at, kind) in events.iter() {
        while at - events[left].0 > TimeDelta::seconds(60) {
            counts[events[left].1 as usize] -= 1;
            left += 1;
        }
        counts[kind as usize] += 1;
        if counts[Trace::Compiler as usize] >= 3
            && counts[Trace::Image as usize] > 0
            && counts[Trace::Child as usize] > 0
        {
            return Some(at);
        }
    }
    None
}

fn worker_row(
    pid: u32,
    started: DateTime<Utc>,
    path: &str,
    current: Option<&str>,
    loads: &[&Event],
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
    let (mut old, mut fixed, mut unknown) = (false, false, false);
    for e in loads
        .iter()
        .filter(|e| e.at >= since && e.at <= now && path.eq_ignore_ascii_case(e.get("ImageLoaded")))
    {
        let v = VERSION
            .captures(e.get("FileVersion"))
            .and_then(|c| c.get(1))
            .map_or("", |m| m.as_str());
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
    let state = if conflict {
        "UNKNOWN"
    } else if old {
        "OLD"
    } else if fixed && !unknown && version_state(current.unwrap_or_default(), base) == "FIXED" {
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
                && let Some(obs) = child(
                    &image,
                    "",
                    Some(row.pid),
                    at,
                    format!("PID {pid} -> {}", row.pid),
                )
            {
                history.children.push(obs);
            }
        }
        let paths = web_modules(pid).unwrap_or_default();
        if paths.is_empty() {
            missing_module(s, pid, Some(started));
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
            let entry = worker_row(pid, started, &path, current.as_deref(), loads, &s.data);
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
        history.observe(event);
    }
    if !s.expired() {
        live(s, &mut history);
    } else {
        s.gap("Worker", "超时未采集");
    }
    for (guid, mut traces) in history.traces {
        if let Some(at) = correlated(&mut traces) {
            s.finding(
                "Incident",
                "同一 IIS 工作进程 60 秒内出现多次 VB 编译、动态页面程序集加载及可疑子进程",
                &format!("Sysmon {guid}"),
                Some(at),
                Value::Null,
            );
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
            Value::Null,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn routine_shells_during_compilation_are_inventory_only() {
        let start = Utc::now() - TimeDelta::minutes(2);
        let launch = |record: u64, image: &str| Event {
            channel: "Sysmon1".into(),
            id: 1,
            record,
            at: start + TimeDelta::seconds(record as i64),
            fields: HashMap::from([
                ("ParentProcessGuid".into(), "worker".into()),
                (
                    "ParentImage".into(),
                    r"C:\Windows\System32\inetsrv\w3wp.exe".into(),
                ),
                ("Image".into(), image.into()),
                ("ProcessId".into(), record.to_string()),
            ]),
        };
        let events = [
            launch(1, r"C:\Framework\vbc.exe"),
            launch(2, r"C:\Framework\vbc.exe"),
            launch(3, r"C:\Framework\vbc.exe"),
            Event {
                channel: "Sysmon7".into(),
                id: 7,
                record: 4,
                at: start + TimeDelta::seconds(4),
                fields: HashMap::from([
                    ("ProcessGuid".into(), "worker".into()),
                    (
                        "ImageLoaded".into(),
                        r"C:\App_Web_default.aspx.sample.dll".into(),
                    ),
                ]),
            },
            launch(5, r"C:\Windows\System32\cmd.exe"),
            launch(
                6,
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            ),
            launch(7, r"C:\Program Files\PowerShell\7\pwsh.exe"),
            launch(8, r"C:\Windows\System32\cscript.exe"),
            launch(9, r"C:\Windows\System32\wscript.exe"),
            launch(10, r"C:\Windows\System32\mshta.exe"),
        ];
        let suspicious = launch(11, r"C:\Windows\Temp\fixture.exe");
        let mut history = History::default();
        for event in &events {
            history.observe(event);
        }
        assert_eq!(history.children.len(), 9);
        assert!(history.children.iter().all(|obs| !obs.alert));
        let traces = history.traces.get_mut("worker").unwrap();
        assert_eq!(traces.len(), 4);
        assert_eq!(correlated(traces), None);

        history.observe(&suspicious);
        assert_eq!(
            correlated(history.traces.get_mut("worker").unwrap()),
            Some(suspicious.at)
        );
    }

    #[test]
    fn correlation_requires_the_same_worker_and_a_single_minute() {
        let mut history = History::default();
        let now = Utc::now();
        let at = |offset| now + TimeDelta::seconds(offset);
        history.trace("A", at(90), Trace::Child);
        history.trace("B", at(6), Trace::Child);
        history.trace("A", at(5), Trace::Image);
        for offset in 0..3 {
            history.trace("A", at(offset), Trace::Compiler);
        }
        assert!(history.traces.values_mut().all(|t| correlated(t).is_none()));
        history.trace("a", at(60), Trace::Child);
        assert_eq!(
            correlated(history.traces.get_mut("a").unwrap()),
            Some(at(60))
        );
    }

    #[test]
    fn require_current_worker_start_path_and_consistent_load_records() {
        let start = Utc::now() - TimeDelta::minutes(5);
        let data = json!({"BootUtc":start-TimeDelta::seconds(30),"Baseline":{"CLR4":"4.8.4813.0"}});
        let module = r"C:\Runtime\System.Web.ni.dll";
        let load = |offset, image: &str, ver: &str| Event {
            id: 7,
            record: 2,
            channel: "Sysmon7".into(),
            at: start + TimeDelta::seconds(offset),
            fields: HashMap::from([
                ("ImageLoaded".into(), image.into()),
                ("FileVersion".into(), ver.into()),
            ]),
        };
        let stale = load(-1, module, "4.8.4812.0");
        let other = load(2, r"D:\Other\System.Web.dll", "4.8.4812.0");
        let old = load(3, module, "4.8.4812.0");
        let fixed = load(4, &module.to_lowercase(), "4.8.4813.0 build");
        let row =
            |loads: &[&Event]| worker_row(42, start, module, Some("4.8.4813.0"), loads, &data);
        assert_eq!(row(&[&stale, &other])["State"], "UNKNOWN");
        assert_eq!(row(&[&stale, &other, &fixed])["State"], "FIXED");
        assert_eq!(row(&[&old])["State"], "OLD");
        let mixed = row(&[&fixed, &old]);
        assert_eq!(mixed["State"], "UNKNOWN");
        assert_eq!(mixed["ConflictingVersions"], true);
    }
}
