//! Local, read-only Windows Event Log queries. Raw XML and command lines never enter the report.
use super::Scan;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::json;
use std::{collections::HashMap, io};
use windows_sys::Win32::{
    Foundation::{
        ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
        ERROR_NO_MORE_ITEMS,
    },
    System::EventLog::{
        EVT_HANDLE, EVT_VARIANT, EvtChannelConfigEnabled, EvtClose, EvtGetChannelConfigProperty,
        EvtNext, EvtOpenChannelConfig, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
        EvtQueryReverseDirection, EvtRender, EvtRenderEventXml, EvtVarTypeBoolean,
    },
};

pub(super) struct Event {
    pub channel: String,
    pub id: u32,
    pub at: DateTime<Utc>,
    pub record: u64,
    pub fields: HashMap<String, String>,
}

impl Event {
    pub fn get(&self, key: &str) -> &str {
        self.fields.get(key).map(String::as_str).unwrap_or("")
    }

    fn parent(&self) -> &str {
        match self.id {
            1 => self.get("ParentImage"),
            4688 => self.get("ParentProcessName"),
            _ => "",
        }
    }

    fn relevant(&self) -> bool {
        let image = match self.id {
            12 => return self.channel == "Boot",
            19 | 20 | 43 => return self.get("updateTitle").to_ascii_uppercase().contains("KB"),
            1 | 4688 => self.parent(),
            7 => self.get("Image"),
            _ => return false,
        };
        image
            .rsplit(['\\', '/'])
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("w3wp.exe"))
    }
}

// ASP.NET health monitoring uses unnamed insertion strings in classic events.
// Only inspect the request slots, never exception text, stack traces or query data.
fn request_path(value: &str) -> Option<&str> {
    let stem = value.split(['?', '#']).next()?.trim_start();
    if stem.starts_with('/') {
        return Some(stem);
    }
    let (scheme, authority) = stem.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let slash = authority.find('/')?;
    (slash > 0).then_some(&authority[slash..])
}

fn aspnet_request(provider: &str, data: roxmltree::Node<'_, '_>) -> Option<&'static str> {
    let provider = provider.to_ascii_uppercase();
    if provider != "ASP.NET"
        && !matches!(provider.strip_prefix("ASP.NET "), Some(v) if v.starts_with(['2','4']) && v.bytes().all(|c| c.is_ascii_digit() || c == b'.'))
    {
        return None;
    }
    let mut expected = false;
    let mut found = false;
    for (i, field) in data
        .children()
        .filter(|n| n.has_tag_name("Data"))
        .enumerate()
    {
        let name = field.attribute("Name").unwrap_or_default().replace(' ', "");
        let value = field.text().unwrap_or_default();
        if i == 0 && name.is_empty() {
            expected = value.trim() == "3005";
        }
        let named =
            name.eq_ignore_ascii_case("RequestPath") || name.eq_ignore_ascii_case("RequestUrl");
        if !named && !(expected && name.is_empty() && matches!(i, 18 | 19)) {
            continue;
        }
        if let Some(path) = request_path(value) {
            found = true;
            if super::files::request_signal(path, "").is_some() {
                return Some("match");
            }
        }
    }
    (expected && !found).then_some("missing")
}

// New channels are supplemental. A missing provider or short archive limits
// historical coverage independently of patch verification and IIS presence.
fn scope(channel: &str) -> &str {
    match channel {
        "IISFault" | "WAS" => "CrashScope",
        "Sysmon3" | "Sysmon22" | "Security5156" => "NetworkScope",
        _ => channel,
    }
}

fn auxiliary_keys(channel: &str, id: u32, provider: &str) -> &'static [&'static str] {
    match (channel, id) {
        ("IISFault", 1000) if provider.eq_ignore_ascii_case("Application Error") => {
            &["AppName", "ProcessId"]
        }
        ("IISFault", 1001) if provider.eq_ignore_ascii_case("Windows Error Reporting") => {
            &["EventName", "P1"]
        }
        ("WAS", 5002 | 5009 | 5011)
            if provider.eq_ignore_ascii_case("Microsoft-Windows-WAS")
                || provider.eq_ignore_ascii_case("WAS") =>
        {
            &["AppPoolID", "ProcessId"]
        }
        ("Security5156", 5156)
            if provider.eq_ignore_ascii_case("Microsoft-Windows-Security-Auditing") =>
        {
            &["Direction", "Application", "DestAddress", "ProcessId"]
        }
        ("Sysmon3", 3) if provider.eq_ignore_ascii_case("Microsoft-Windows-Sysmon") => &[
            "Image",
            "ProcessId",
            "ProcessGuid",
            "Initiated",
            "DestinationIp",
            "DestinationHostname",
        ],
        ("Sysmon22", 22) if provider.eq_ignore_ascii_case("Microsoft-Windows-Sysmon") => {
            &["Image", "ProcessId", "QueryName"]
        }
        _ => &[],
    }
}

// Classic Application Error / WER records may have positional insertions.
// Never search free-form fault messages, exception text or file lists.
fn positional_key(id: u32, slot: usize) -> Option<&'static str> {
    match (id, slot) {
        (1000, 0) => Some("AppName"),
        (1000, 8) => Some("ProcessId"),
        (1001, 2) => Some("EventName"),
        (1001, 5) => Some("P1"),
        _ => None,
    }
}

// Retain the provider's spelling (including any leading zeroes) only for
// bounded unsigned numeric codes. Never forward localized error text.
fn failure_code(raw: &str) -> Option<&str> {
    let text = raw.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return ((1..=8).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then_some(text);
    }
    (text.len() <= 10 && text.bytes().all(|b| b.is_ascii_digit()) && text.parse::<u32>().is_ok())
        .then_some(text)
}

// Servicing's InstallStateMap uses 0x13f8 for Installed, unlike the CBS
// registry CurrentState. Event 2 also covers removals. Avoid localized text.
fn servicing_fields(id: u32, data: roxmltree::Node<'_, '_>) -> Option<HashMap<String, String>> {
    let mut identifier = None;
    let mut target = None;
    let mut error = None;
    for field in data.children().filter(|n| n.has_tag_name("Data")) {
        let key = field.attribute("Name").unwrap_or_default();
        let slot = if key.eq_ignore_ascii_case("identifier")
            || key.eq_ignore_ascii_case("packageIdentifier")
        {
            &mut identifier
        } else if key.eq_ignore_ascii_case("targetPackageState") {
            &mut target
        } else if key.eq_ignore_ascii_case("errorCode") {
            &mut error
        } else {
            continue;
        };
        if field.children().any(|n| n.is_element())
            || slot
                .replace(field.text().unwrap_or_default().trim())
                .is_some()
        {
            return None;
        }
    }
    let mut fields = HashMap::new();
    let kb = identifier?.to_ascii_uppercase();
    if !kb.starts_with("KB") || kb.len() != 9 || !kb[2..].bytes().all(|b| b.is_ascii_digit()) {
        return Some(fields);
    }
    fields.insert("packageIdentifier".to_owned(), kb);
    let number = |s: &str| {
        if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u32::from_str_radix(hex, 16).ok()
        } else if s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse::<u32>().ok()
        } else {
            None
        }
    };
    let error_code = error.and_then(failure_code);
    let error = match error {
        None | Some("") => Some(0),
        Some(text) => number(text),
    };
    let flag = match (id, target.and_then(number), error) {
        (2, Some(5112), Some(0)) => "installed",
        (2, Some(5000 | 5005), Some(0)) => "removed",
        (3, _, _) | (2, _, Some(1..)) => "failed",
        // Retain all other attempts to prevent reuse of an older success.
        _ => return Some(fields),
    };
    fields.insert(flag.to_owned(), "true".to_owned());
    if flag == "failed"
        && let Some(code) = error_code
    {
        fields.insert("errorCode".to_owned(), code.to_owned());
    }
    Some(fields)
}

fn parse_event(xml: &str, channel: &str) -> Option<Event> {
    // Use the non-localized schema and the parser's default DTD prohibition.
    let doc = roxmltree::Document::parse(xml).ok()?;
    let root = doc.root_element();
    let system = root.children().find(|n| n.has_tag_name("System"))?;
    let property = |name: &str| system.children().find(|n| n.has_tag_name(name));
    let id = property("EventID")?.text()?.parse().ok()?;
    let record = property("EventRecordID")?.text()?.parse().ok()?;
    let at = property("TimeCreated")?
        .attribute("SystemTime")?
        .parse()
        .ok()?;
    let provider = property("Provider")
        .and_then(|n| n.attribute("Name"))
        .unwrap_or_default();
    if channel == "Servicing" {
        if !provider.eq_ignore_ascii_case("Microsoft-Windows-Servicing")
            || property("Channel")?.text()? != "Setup"
            || !matches!(id, 1..=6)
            || record == 0
        {
            return None;
        }
        let data = root.children().find(|n| n.has_tag_name("EventData"))?;
        return Some(Event {
            channel: channel.to_owned(),
            id,
            at,
            record,
            fields: servicing_fields(id, data)?,
        });
    }
    let aux = auxiliary_keys(channel, id, provider);
    let keys: &[&str] = match id {
        19 | 43 => &["updateTitle", "updateGuid", "updateRevisionNumber"],
        20 => &[
            "updateTitle",
            "updateGuid",
            "updateRevisionNumber",
            "errorCode",
        ],
        1 => &[
            "ParentImage",
            "Image",
            "ProcessId",
            "CommandLine",
            "ParentProcessGuid",
            "ParentCommandLine",
            "ParentProcessId",
        ],
        4688 => &[
            "ParentProcessName",
            "NewProcessName",
            "NewProcessId",
            "ProcessId",
            "CommandLine",
        ],
        7 => &[
            "Image",
            "ImageLoaded",
            "ProcessId",
            "ProcessGuid",
            "FileVersion",
            "UtcTime",
        ],
        4728 | 4732 | 4756 => &["TargetSid"],
        4698 | 4702 => &["TaskContent", "TaskContentNew"],
        1116..=1119 => &["Threat Name"],
        5007 => &["New Value"],
        _ => aux,
    };
    let mut fields = HashMap::new();
    if !aux.is_empty() {
        fields.insert("ProviderVerified".to_owned(), "1".to_owned());
    }
    if let Some(data) = root.children().find(|n| n.has_tag_name("EventData")) {
        if id == 1309
            && channel == "ASPNET1309"
            && let Some(result) = aspnet_request(provider, data)
        {
            fields.insert("RequestSignal".to_owned(), result.to_owned());
        }
        for (slot, field) in data
            .children()
            .filter(|n| !keys.is_empty() && n.has_tag_name("Data"))
            .enumerate()
        {
            let Some(name) = field.attribute("Name").or_else(|| positional_key(id, slot)) else {
                continue;
            };
            let key = if name.eq_ignore_ascii_case("Title") {
                "updateTitle"
            } else if name.eq_ignore_ascii_case("ThreatName") {
                "Threat Name"
            } else if name.eq_ignore_ascii_case("NewValue") {
                "New Value"
            } else {
                name
            };
            if let Some(&canonical) = keys.iter().find(|k| k.eq_ignore_ascii_case(key))
                && let Some(text) = field.text()
            {
                if canonical == "errorCode" {
                    if let Some(code) = failure_code(text) {
                        fields.insert(canonical.to_owned(), code.to_owned());
                    }
                } else if canonical == "ParentCommandLine" {
                    // Discard the raw argument list as soon as the pool is isolated.
                    if let Some(pool) = super::process::worker_pool(text) {
                        fields.insert("WorkerPool".to_owned(), pool.to_owned());
                    }
                } else if matches!(id, 4698 | 4702) {
                    // Do not retain XML or any task arguments.
                    if super::persistence::suspicious_task_xml(text) {
                        fields.insert("SuspiciousTask".to_owned(), "1".to_owned());
                    }
                } else {
                    fields.insert(canonical.to_owned(), text.to_owned());
                }
            }
        }
    }
    Some(Event {
        channel: channel.to_owned(),
        id,
        at,
        record,
        fields,
    })
}

struct Handle(EVT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: each successful open or retrieval transfers one handle to this owner.
        unsafe { EvtClose(self.0) };
    }
}

fn wide(input: &str) -> Vec<u16> {
    input.encode_utf16().chain([0]).collect()
}

fn disabled(path: &str) -> bool {
    // A disabled channel may still contain useful historical events. Read them, but flag coverage.
    let path = wide(path);
    // SAFETY: session zero is local and the channel name is NUL terminated.
    let config = unsafe { EvtOpenChannelConfig(0, path.as_ptr(), 0) };
    if config == 0 {
        return false;
    }
    let config = Handle(config);
    let mut value = EVT_VARIANT::default();
    let mut used = 0;
    // SAFETY: the output is a writable EVT_VARIANT of the declared size. Inspect only BooleanVal
    // and only after the API has confirmed that exact type.
    unsafe {
        EvtGetChannelConfigProperty(
            config.0,
            EvtChannelConfigEnabled,
            0,
            size_of::<EVT_VARIANT>() as u32,
            &mut value,
            &mut used,
        ) != 0
            && value.Type == EvtVarTypeBoolean as u32
            && value.Anonymous.BooleanVal == 0
    }
}

struct Query {
    // Close all pending records before closing the result set on early returns.
    pending: Vec<Handle>,
    query: Handle,
    buffer: Vec<u16>,
}

impl Query {
    fn open(path: &str, filter: &str, direction: u32) -> io::Result<Self> {
        let path = wide(path);
        let filter = wide(filter);
        // SAFETY: local session, fixed channel, and valid NUL-terminated XPath for this call.
        let query = unsafe {
            EvtQuery(
                0,
                path.as_ptr(),
                filter.as_ptr(),
                EvtQueryChannelPath | direction,
            )
        };
        if query == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            pending: Vec::new(),
            query: Handle(query),
            buffer: vec![0; 4096],
        })
    }

    fn next(&mut self) -> io::Result<Option<Handle>> {
        if self.pending.is_empty() {
            let mut batch = [0; 32];
            let mut count = 0;
            // SAFETY: batch has space for the declared number of handles and count is writable.
            let ok = unsafe {
                EvtNext(
                    self.query.0,
                    batch.len() as u32,
                    batch.as_mut_ptr(),
                    5000,
                    0,
                    &mut count,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                return if err.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                    Ok(None)
                } else {
                    Err(err)
                };
            }
            self.pending
                .extend(batch.into_iter().take(count as usize).rev().map(Handle));
        }
        Ok(self.pending.pop())
    }

    fn render(&mut self, record: &Handle) -> Option<String> {
        loop {
            let mut used = 0;
            let mut properties = 0;
            let bytes = (self.buffer.len() * 2) as u32;
            // SAFETY: EvtRender takes a byte count even though the XML buffer is UTF-16.
            // The buffer remains valid and exclusively borrowed for the entire call.
            let ok = unsafe {
                EvtRender(
                    0,
                    record.0,
                    EvtRenderEventXml,
                    bytes,
                    self.buffer.as_mut_ptr().cast(),
                    &mut used,
                    &mut properties,
                )
            };
            if ok != 0 {
                let text = self.buffer.get(..used as usize / 2)?;
                return String::from_utf16(text.strip_suffix(&[0]).unwrap_or(text)).ok();
            }
            if io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
                || used <= bytes
                || used > 2 * 1024 * 1024
            {
                return None;
            }
            self.buffer.resize(used.div_ceil(2) as usize, 0);
        }
    }
}

fn oldest(path: &str) -> io::Result<Option<DateTime<Utc>>> {
    let mut query = Query::open(path, "*", EvtQueryForwardDirection)?;
    let Some(first) = query.next()? else {
        return Ok(None);
    };
    let event = query
        .render(&first)
        .and_then(|xml| parse_event(&xml, ""))
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(Some(event.at))
}

fn no_history(first: &io::Result<Option<DateTime<Utc>>>) -> bool {
    match first {
        Ok(event) => event.is_none(),
        Err(err) => matches!(
            err.raw_os_error().map(|n| n as u32),
            Some(ERROR_EVT_CHANNEL_NOT_FOUND | ERROR_FILE_NOT_FOUND)
        ),
    }
}

fn privileged(sid: &str) -> bool {
    if sid.eq_ignore_ascii_case("S-1-5-32-544") {
        return true;
    }
    let mut parts = sid.split('-');
    parts.next().is_some_and(|s| s.eq_ignore_ascii_case("S"))
        && parts.by_ref().take(3).eq(["1", "5", "21"])
        && (0..3).all(|_| parts.next().is_some_and(|s| s.parse::<u32>().is_ok()))
        && matches!(parts.next(), Some("512" | "518" | "519"))
        && parts.next().is_none()
}

fn exclusion_changed(value: &str) -> bool {
    // Defender 5007 also records ordinary definition updates and exclusion removals.
    // Consider only a specific exclusion present in the new value.
    let value = value.to_ascii_lowercase().replace('/', "\\");
    let Some((_, key)) = value.split_once("\\exclusions\\") else {
        return false;
    };
    let path = key
        .split('=')
        .next()
        .unwrap_or_default()
        .trim_end_matches([' ', '"', '\\']);
    if let Some(process) = path.strip_prefix("processes\\") {
        return process.rsplit('\\').next() == Some("w3wp.exe");
    }
    path.strip_prefix("paths\\")
        .is_some_and(|v| v.split('\\').any(|part| part == "temporary asp.net files"))
}

// Microsoft Security Blog, December 15, 2026 IOC update. Compare only
// structured DNS and destination fields. No DNS or other live requests.
const CAMPAIGN_IPS: [&str; 2] = ["103.169.206.73", "177.104.169.18"];
const CAMPAIGN_NAMES: [&str; 5] = [
    "i.jiancai008.com",
    "i.zhzy999.net",
    "x.trustx.cc",
    "i.vietnam852.com",
    "site.jiancai008.com",
];

fn network_name(name: &str) -> Option<&'static str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    CAMPAIGN_NAMES
        .iter()
        .copied()
        .find(|v| name.eq_ignore_ascii_case(v))
}

fn network_ip(ip: &str) -> Option<&'static str> {
    let ip = ip
        .strip_prefix("::ffff:")
        .or_else(|| ip.strip_prefix("::FFFF:"))
        .unwrap_or(ip);
    CAMPAIGN_IPS.iter().copied().find(|&v| v == ip)
}

fn worker_name(path: &str) -> bool {
    path.rsplit(['\\', '/'])
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case("w3wp.exe"))
}

fn worker_id(details: &mut serde_json::Value, raw: &str) {
    let number = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .map_or_else(|| raw.parse::<u32>(), |hex| u32::from_str_radix(hex, 16));
    if let Ok(pid) = number
        && pid != 0
    {
        details["WorkerPID"] = json!(pid);
    }
}

fn auxiliary_review(s: &mut Scan, event: &Event) {
    if event.get("ProviderVerified") != "1" {
        return;
    }
    let field = |k| event.get(k);
    let missing = |v: &str| matches!(v.trim(), "" | "-" | "?");
    let mut details = json!({"EventId":event.id});
    let mut kind = "Inventory";
    let rule = if scope(&event.channel) == "CrashScope" {
        let app = match event.id {
            1000 => field("AppName"),
            1001 => {
                if !matches!(
                    field("EventName").to_ascii_uppercase().as_str(),
                    "APPCRASH" | "BEX" | "BEX64" | "CLR20R3" | "MOAPPCRASH"
                ) {
                    if missing(field("EventName")) {
                        s.gap("CrashScope", "IIS 故障日志缺少必要字段，部分记录无法核实");
                    }
                    return;
                }
                field("P1")
            }
            _ => field("AppPoolID"),
        };
        if missing(app) {
            s.gap("CrashScope", "IIS 故障日志缺少必要字段，部分记录无法核实");
            return;
        }
        if event.id <= 1001 && !worker_name(app) {
            return;
        }
        details["Signal"] = json!("Crash");
        if event.id != 5002 {
            worker_id(&mut details, field("ProcessId"));
        }
        match event.id {
            1000 => "IIS 工作进程崩溃记录，需对照请求时序",
            1001 => "Windows 错误报告记录 IIS 工作进程故障，需对照请求时序",
            5002 => "应用程序池反复故障后停用，需核实运维记录",
            5009 => "IIS 工作进程异常退出，需对照请求时序",
            5011 => "IIS 工作进程与 WAS 通信异常，需对照请求时序",
            _ => return,
        }
    } else {
        let (image, indicator) = match event.id {
            3 => {
                if field("Initiated").eq_ignore_ascii_case("false") {
                    return;
                }
                if !field("Initiated").eq_ignore_ascii_case("true")
                    || (missing(field("DestinationIp")) && missing(field("DestinationHostname")))
                {
                    s.gap("NetworkScope", "网络事件缺少方向或目标，部分记录无法核实");
                    return;
                }
                (
                    field("Image"),
                    network_name(field("DestinationHostname"))
                        .or_else(|| network_ip(field("DestinationIp"))),
                )
            }
            22 => {
                if missing(field("QueryName")) {
                    s.gap("NetworkScope", "网络事件缺少方向或目标，部分记录无法核实");
                    return;
                }
                (field("Image"), network_name(field("QueryName")))
            }
            5156 => {
                if field("Direction") == "%%14592"
                    || field("Direction").eq_ignore_ascii_case("inbound")
                {
                    return;
                }
                if (field("Direction") != "%%14593"
                    && !field("Direction").eq_ignore_ascii_case("outbound"))
                    || missing(field("DestAddress"))
                {
                    s.gap("NetworkScope", "网络事件缺少方向或目标，部分记录无法核实");
                    return;
                }
                (field("Application"), network_ip(field("DestAddress")))
            }
            _ => return,
        };
        let Some(indicator) = indicator else {
            // WFP 5156 is prefiltered to the built-in set. Never interpolate
            // values from operator files in Windows event service queries.
            let source = match event.id {
                3 => s
                    .iocs
                    .network(field("DestinationHostname"), field("DestinationIp")),
                22 => s.iocs.network(field("QueryName"), ""),
                _ => None,
            };
            if let Some(source) = source {
                super::exposure::hit(s);
                details["Signal"] = json!("CustomIOC");
                details["IocSource"] = json!(source);
                s.finding_en("Process",
                    "域名查询或外联目标命中本地情报，请复核原始事件与进程用途",
                    "A DNS query or outbound destination matched a local indicator. Review the event and process.",
                    &format!("{} #{}", event.channel, event.record), Some(event.at), details);
            }
            return;
        };
        details["IocSource"] = json!("Microsoft");
        details["Indicator"] = json!(indicator);
        if worker_name(image) {
            kind = "Process";
            details["Signal"] = json!("NetworkIOC");
            worker_id(&mut details, field("ProcessId"));
            if event.id == 3
                && event.record > 0
                && let Some(guid) = super::process::worker_guid(field("ProcessGuid"))
            {
                details["WorkerGuid"] = json!(guid);
            }
            if event.id == 22 {
                "IIS 工作进程查询了微软通报的域名，不能证明已连接"
            } else {
                "IIS 工作进程外联目标命中微软公开指标，需复核"
            }
        } else {
            details["Signal"] = json!("NetworkOther");
            "其他或未知进程的目标命中微软公开指标，未关联 IIS"
        }
    };
    let reference = format!("{} #{}", event.channel, event.record);
    s.finding(kind, rule, &reference, Some(event.at), details);
}

// A family detection is a lead, including when the action was successful.
// Retain only allowlisted family labels, never the original threat/path field.
fn defender_details(id: u32, threat: &str) -> Option<serde_json::Value> {
    let name = threat.trim().to_ascii_lowercase();
    let short = name.rsplit('/').next()?;
    let family = short.split(['.', '!']).next()?;
    let (signal, label) = match family {
        "iisnemes" if name.starts_with("worm:") => ("DefenderPayload", "Worm.IISNemes"),
        "iisnemes" | "nemesiis" => ("DefenderFramework", "IISNemes"),
        "iismemleak" => ("DefenderIIS", "IISMemLeak"),
        "iisleak" => ("DefenderIIS", "IISLeak"),
        "iisauthbypass" => ("DefenderIIS", "IISAuthBypass"),
        "convagent"
            if matches!(
                short.split('!').next(),
                Some("convagent.da" | "convagent.db")
            ) =>
        {
            ("DefenderPayload", "Convagent")
        }
        "suspsharepointinstance" if short == "suspsharepointinstance.g" => {
            ("DefenderOther", "SuspSharePointInstance.G")
        }
        "sharepointloadshell" if short == "sharepointloadshell.g" => {
            ("DefenderOther", "SharePointLoadShell.G")
        }
        _ if name.contains("webshell") || name.starts_with("backdoor:asp") => {
            ("DefenderOther", "WebShell/ASP")
        }
        _ => return None,
    };
    let mut details = json!({"Signal":signal,"ThreatFamily":label,"EventId":id});
    match signal {
        "DefenderIIS" => details["CVE"] = json!("CVE-2026-105519"),
        "DefenderFramework" => details["CVE"] = json!("CVE-2026-142748"),
        _ => {}
    }
    Some(details)
}

fn review(s: &mut Scan, event: &Event) {
    if matches!(scope(&event.channel), "CrashScope" | "NetworkScope") {
        return auxiliary_review(s, event);
    }
    let mut details = serde_json::Value::Null;
    let id = event.id;
    let (kind, rule) = match id {
        4728 | 4732 | 4756 if privileged(event.get("TargetSid")) => {
            ("Account", format!("高权限组新增成员，事件 {id}"))
        }
        4698 | 4702 if event.get("SuspiciousTask") == "1" => {
            details = json!({"Signal":"Task","EventId":id});
            (
                "Persistence",
                "任务创建或更新记录包含可疑操作，需核实".to_owned(),
            )
        }
        4720 | 4728 | 4732 | 4756 | 4698 | 4702 => (
            "Inventory",
            format!("账户、组或计划任务变更，事件 {id}，供核对变更记录"),
        ),
        1102 => {
            s.gap("Security", "审计窗口内安全日志被清除");
            ("Persistence", "安全日志被清除，事件 1102".to_owned())
        }
        1116..=1119 => {
            let threat = event.get("Threat Name");
            if threat.trim().is_empty() {
                s.gap("Defender", "Defender 检测或处置事件缺少威胁名称");
                return;
            }
            let Some(match_details) = defender_details(id, threat) else {
                return;
            };
            details = match_details;
            let rule = match id {
                1116 => "相关 Defender 检测，事件 1116，需核对处置结果",
                1117 => "相关 Defender 处置记录，事件 1117，需核对动作与状态",
                1118 => "相关 Defender 处置失败，事件 1118",
                _ => "相关 Defender 处置严重失败，事件 1119",
            };
            ("Defender", rule.to_owned())
        }
        5007 if exclusion_changed(event.get("New Value")) => {
            details = json!({"Signal":"Exclusion","EventId":id});
            (
                "Defender",
                "Defender 排除项变更涉及 IIS 工作进程或 ASP.NET 临时编译目录，事件 5007".to_owned(),
            )
        }
        1309 => match event.get("RequestSignal") {
            "match" => {
                details = json!({"Signal":"RequestFramework","CVE":"CVE-2026-142748","EventId":id});
                (
                    "Request",
                    "ASP.NET 事件 1309 中的请求路径包含多项异常特征".to_owned(),
                )
            }
            "missing" => {
                s.gap("ASPNET1309", "部分 ASP.NET 请求事件缺少可用的请求路径");
                return;
            }
            _ => return,
        },
        _ => return,
    };
    let reference = format!("{} #{}", event.channel, event.record);
    s.finding(kind, &rule, &reference, Some(event.at), details);
}

fn filter(label: &str, ids: &[u32], since: DateTime<Utc>, until: DateTime<Utc>) -> String {
    // Only fixed IDs and internal timestamps enter the XPath. The update lookback is
    // independent of the shorter operator-selected audit window.
    if label == "Update" {
        return "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and (EventID=19 or EventID=20 or EventID=43) and TimeCreated[@SystemTime>='2026-12-08T00:00:00.000Z']]]".to_owned();
    }
    let ids = ids
        .iter()
        .map(|id| format!("EventID={id}"))
        .collect::<Vec<_>>()
        .join(" or ");
    let start = since.to_rfc3339_opts(SecondsFormat::Millis, true);
    let end = until.to_rfc3339_opts(SecondsFormat::Millis, true);
    let window =
        format!("System[({ids}) and TimeCreated[@SystemTime>='{start}' and @SystemTime<='{end}']]");
    if label == "Security5156" {
        // WFP can record millions of unrelated permits. Filter in the event
        // service before rendering XML, using only constant public indicators.
        let targets = CAMPAIGN_IPS
            .iter()
            .flat_map(|ip| {
                ["", "::ffff:", "::FFFF:"]
                    .map(|prefix| format!("Data[@Name='DestAddress']='{prefix}{ip}'"))
            })
            .collect::<Vec<_>>()
            .join(" or ");
        return format!("*[{window} and EventData[{targets}]]");
    }
    format!("*[{window}]")
}

#[derive(Default)]
struct ImageCoverage {
    with_parent: u32,
    missing_parent: bool,
    missing_module_process: bool,
}

impl ImageCoverage {
    // Inspect before the IIS filter. A placeholder cannot establish that a
    // process was unrelated to IIS, even if the channel was readable.
    fn observe(&mut self, event: &Event) {
        let valid = |text: &str| !matches!(text.trim(), "" | "-" | "?");
        let key = match event.id {
            1 => "ParentProcessId",
            4688 => "ProcessId",
            7 => {
                self.missing_module_process |= !valid(event.get("Image"));
                return;
            }
            _ => return,
        };
        if valid(event.parent()) {
            self.with_parent += 1;
            return;
        }
        // Startup processes with PID 0/4 parents often lack a parent image.
        let raw = event.get(key).trim();
        let pid = raw
            .strip_prefix("0x")
            .or_else(|| raw.strip_prefix("0X"))
            .map_or_else(|| raw.parse::<u32>(), |hex| u32::from_str_radix(hex, 16));
        self.missing_parent |= !matches!(pid, Ok(0 | 4));
    }
}

fn collect_channel(s: &mut Scan, out: &mut Vec<Event>, label: &str, path: &str, ids: &[u32]) {
    let area = scope(label);
    let updates = label == "Update";
    let max = if updates { 2000 } else { s.options.max_events };
    let failure = if updates {
        "无法完整读取 Windows 更新事件 19、20 和 43"
    } else {
        "历史事件读取或解析中断"
    };
    let mut count = 0;
    let mut images = ImageCoverage::default();
    let mut earliest = None;
    let mut state = "未完成";
    if s.expired() {
        s.gap(area, "超时未采集");
    } else {
        // The WinEvent archive may outlive the service. Only confirmed absence
        // or short retention is a scope limitation. Read errors stay actionable.
        let archive_only = label == "Defender"
            && matches!(
                s.data["DefenderService"].as_str(),
                Some("ABSENT" | "STOPPED")
            );
        let first = oldest(path);
        let skip = archive_only && no_history(&first);
        earliest = first.ok().flatten();
        if skip {
            s.gap("DefenderScope", "Defender 历史通道不存在或为空");
        } else if disabled(path) || earliest.is_none() {
            s.gap(area, "事件通道未启用、为空或不可读");
        } else if !updates && earliest.is_some_and(|at| at > s.since) {
            let area = if archive_only { "DefenderScope" } else { area };
            s.gap(area, "通道保留时间不足");
        }
        let query = (!skip).then(|| {
            let xpath = filter(label, ids, s.since, s.until);
            Query::open(path, &xpath, EvtQueryReverseDirection)
        });
        match query {
            None => (),
            Some(Err(_)) => s.gap(area, failure),
            Some(Ok(mut query)) => {
                let mut incomplete = false;
                // Large command lines must not make the retained event set unbounded.
                let mut budget = 32usize * 1024 * 1024;
                loop {
                    if s.expired() {
                        s.gap(area, "超时未采集");
                        break;
                    }
                    let next = match query.next() {
                        Ok(None) => {
                            if !incomplete {
                                state = "已读取";
                            }
                            break;
                        }
                        Ok(Some(record)) => record,
                        Err(_) => {
                            incomplete = true;
                            break;
                        }
                    };
                    if count >= max {
                        s.gap(area, "超过事件读取上限");
                        state = "截断";
                        break;
                    }
                    count += 1;
                    let Some(event) = query.render(&next).and_then(|xml| parse_event(&xml, label))
                    else {
                        incomplete = true;
                        continue;
                    };
                    images.observe(&event);
                    if event.relevant() {
                        let cost =
                            256 + event.fields.values().map(|v| v.len() + 128).sum::<usize>();
                        if cost > budget {
                            s.gap_en(
                                label,
                                "事件明细超出内存预算",
                                "The event detail memory limit was reached.",
                            );
                            state = "截断";
                            break;
                        }
                        budget -= cost;
                        out.push(event);
                    } else {
                        review(s, &event);
                    }
                }
                if incomplete {
                    s.gap(area, failure);
                }
                if count == 0 && !incomplete && state == "已读取" && area == "NetworkScope" {
                    // No matching 5156 destinations is normal. Only flag a gap
                    // if the unfiltered audit type is absent or unreadable.
                    if label == "Sysmon22" {
                        s.gap(area, "未见 DNS 查询审计事件，无法确认覆盖");
                    } else if label != "Security5156"
                        || !Query::open(
                            path,
                            &filter(area, ids, s.since, s.until),
                            EvtQueryReverseDirection,
                        )
                        .and_then(|mut q| q.next())
                        .is_ok_and(|item| item.is_some())
                    {
                        s.gap(area, "未见网络连接审计事件，无法确认覆盖");
                    }
                }
                if matches!(label, "Security4688" | "Sysmon1") && images.with_parent == 0 {
                    s.gap(area, "无可用的父进程审计记录");
                } else if images.missing_parent {
                    s.gap(area, "部分进程创建事件缺少父进程名称");
                }
                if label == "Sysmon7" && count == 0 {
                    s.gap(area, "未见模块加载事件");
                } else if images.missing_module_process {
                    s.gap(area, "部分模块加载事件缺少进程映像");
                }
            }
        }
    }
    s.push(
        "Channels",
        json!({
            "Name":label,"Count":count,"OldestUtc":earliest,"WithParent":images.with_parent,
            "State":state,"StateEn":super::en(state)
        }),
    );
}

// Kernel-General 12 is optional corroboration for WMI. A missing System record
// alone must not invalidate an otherwise verified boot.
fn boot_history(s: &mut Scan, out: &mut Vec<Event>) {
    let since =
        (s.until - chrono::Duration::days(365)).to_rfc3339_opts(SecondsFormat::Millis, true);
    let until = s.until.to_rfc3339_opts(SecondsFormat::Millis, true);
    let filter = format!(
        "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12 and TimeCreated[@SystemTime>='{since}' and @SystemTime<='{until}']]]"
    );
    let Ok(mut query) = Query::open("System", &filter, EvtQueryReverseDirection) else {
        return;
    };
    for _ in 0..100 {
        if s.expired() {
            break;
        }
        let Ok(Some(record)) = query.next() else {
            break;
        };
        if let Some(event) = query
            .render(&record)
            .and_then(|xml| parse_event(&xml, "Boot"))
            && event.id == 12
        {
            out.push(event);
        }
    }
}

// The query runs newest first. Record IDs share one Setup sequence, while
// the installation clock must be consistent within each individual KB.
fn servicing_ordered(history: &[Event]) -> bool {
    let mut times = HashMap::new();
    let mut previous = None;
    for event in history {
        if event.record == 0 || previous.is_some_and(|record| event.record >= record) {
            return false;
        }
        previous = Some(event.record);
        let kb = event.get("packageIdentifier");
        if !kb.is_empty()
            && times
                .insert(kb, event.at)
                .is_some_and(|later| event.at > later)
        {
            return false;
        }
    }
    true
}

// Optional independent Setup log. Never use a partial history, as a failed
// read or malformed record could hide a retry or rollback of an earlier KB.
pub(super) fn servicing_history(s: &mut Scan, out: &mut Vec<Event>) {
    const FILTER: &str = "*[System[Provider[@Name='Microsoft-Windows-Servicing'] and (EventID=1 or EventID=2 or EventID=3 or EventID=4 or EventID=5 or EventID=6) and TimeCreated[@SystemTime>='2026-12-08T00:00:00.000Z']]]";
    // A successful empty query permits independent CBS evidence after a
    // failure. An unreadable or truncated query cannot rule out a later retry.
    s.data["ServicingHistoryComplete"] = json!(false);
    if s.expired() {
        return;
    }
    let Ok(mut query) = Query::open("Setup", FILTER, EvtQueryReverseDirection) else {
        return;
    };
    let mut history = Vec::new();
    for count in 0..=2000 {
        if s.expired() {
            return;
        }
        let record = match query.next() {
            Ok(None) => {
                if servicing_ordered(&history) {
                    s.data["ServicingHistoryComplete"] = json!(true);
                    out.extend(
                        history
                            .into_iter()
                            .filter(|event| !event.get("packageIdentifier").is_empty()),
                    );
                }
                return;
            }
            Ok(Some(record)) if count < 2000 => record,
            _ => return,
        };
        let Some(event) = query
            .render(&record)
            .and_then(|xml| parse_event(&xml, "Servicing"))
        else {
            return;
        };
        history.push(event);
    }
}

pub(super) fn collect(s: &mut Scan) -> Vec<Event> {
    const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";
    let mut events = Vec::new();
    boot_history(s, &mut events);
    for (label, path, ids) in [
        ("Update", "System", &[19, 20, 43][..]),
        ("Sysmon1", SYSMON, &[1]),
        ("Sysmon7", SYSMON, &[7]),
        (
            "Account",
            "Security",
            &[4720, 4728, 4732, 4756, 4698, 4702, 1102],
        ),
        ("Security4688", "Security", &[4688]),
        (
            "Defender",
            "Microsoft-Windows-Windows Defender/Operational",
            &[1116, 1117, 1118, 1119, 5007],
        ),
        ("ASPNET1309", "Application", &[1309]),
        ("IISFault", "Application", &[1000, 1001]),
        ("WAS", "System", &[5002, 5009, 5011]),
        ("Sysmon3", SYSMON, &[3]),
        ("Sysmon22", SYSMON, &[22]),
        ("Security5156", "Security", &[5156]),
    ] {
        collect_channel(s, &mut events, label, path, ids);
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(channel: &str, id: u32, data: &str) -> Event {
        let xml = format!(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><EventID>{id}</EventID><EventRecordID>987</EventRecordID>
            <TimeCreated SystemTime="2026-12-10T03:30:00.0123456Z"/></System>
            <EventData>{data}</EventData></Event>"#
        );
        parse_event(&xml, channel).unwrap()
    }

    #[test]
    fn empty_or_missing_event_log_is_distinct_from_a_failed_read() {
        assert!(no_history(&Ok(None)));
        assert!(!no_history(&Ok(Some(Utc::now()))));
        for code in [ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_FILE_NOT_FOUND] {
            assert!(no_history(&Err(io::Error::from_raw_os_error(code as i32))));
        }
        for error in [
            io::Error::from_raw_os_error(
                windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED as i32,
            ),
            io::Error::from(io::ErrorKind::InvalidData),
            io::Error::from(io::ErrorKind::TimedOut),
        ] {
            assert!(!no_history(&Err(error)));
        }
    }

    #[test]
    fn windows_update_identity_is_available_without_raw_xml() {
        for id in [19, 20, 43] {
            let item = sample(
                "Update",
                id,
                r#"
                <Data Name="updateTitle">Microsoft .NET Framework (KB5137289)</Data>
                <Data Name="UpdateGUID">A</Data><Data Name="updateRevisionNumber">2</Data>
                <Data Name="Unrelated">private</Data>"#,
            );
            assert!(item.relevant());
            assert_eq!(item.record, 987);
            assert_eq!(item.get("updateGuid"), "A");
            assert_eq!(item.get("updateRevisionNumber"), "2");
            assert_eq!(item.at.timestamp_subsec_nanos(), 12_345_600);
            assert_eq!(item.fields.len(), 3);
        }
        assert!(
            !sample(
                "Update",
                19,
                r#"<Data Name="Title">Antivirus update</Data>"#
            )
            .relevant()
        );
    }

    #[test]
    fn update_failure_codes_are_bounded_and_structured() {
        for (raw, expected) in [
            (" 0x800F0922 ", "0x800F0922"),
            ("0Xff", "0Xff"),
            ("2147942402", "2147942402"),
            ("4294967296", ""),
            ("0x012345678", ""),
            ("0x", ""),
            ("-1", ""),
            ("+123", ""),
            ("123 private", ""),
            ("０１２", ""),
        ] {
            let data = format!(r#"<Data Name="ErrorCode">{raw}</Data>"#);
            let event = sample("Update", 20, &data);
            assert_eq!(event.get("errorCode"), expected);
            assert_eq!(sample("Update", 19, &data).get("errorCode"), "");
            let xml =
                format!(r#"<EventData><Data Name="identifier">KB5143584</Data>{data}</EventData>"#);
            let doc = roxmltree::Document::parse(&xml).unwrap();
            let fields = servicing_fields(3, doc.root_element()).unwrap();
            assert_eq!(fields["failed"], "true");
            assert_eq!(
                fields.get("errorCode").map(String::as_str).unwrap_or(""),
                expected
            );
        }
    }

    #[test]
    fn setup_history_requires_a_verified_package_and_install_state() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><Provider Name="Microsoft-Windows-Servicing"/><EventID>2</EventID>
            <EventRecordID>123</EventRecordID><Channel>Setup</Channel>
            <TimeCreated SystemTime="2026-12-21T03:30:00.1234567Z"/></System>
            <EventData><Data Name="identifier">kb5143582</Data>
            <Data Name="targetPackageState">5112</Data>
            <Data Name="targetPackageStateTextized">Installed</Data>
            <Data Name="errorCode">0x00000000</Data>
            <Data Name="client">private</Data></EventData></Event>"#;
        let read = |text: &str| parse_event(text, "Servicing");
        for valid in [
            xml.to_owned(),
            xml.replace("identifier", "packageIdentifier")
                .replace("5112", "0x13f8")
                .replace("Installed", "已安装")
                .replace("0x00000000", ""),
        ] {
            let event = read(&valid).unwrap();
            assert_eq!(event.record, 123);
            assert_eq!(event.get("packageIdentifier"), "KB5143582");
            assert_eq!(event.get("installed"), "true");
            assert_eq!(event.fields.len(), 2);
        }
        for bad in [
            xml.replace("Servicing", "Other"),
            xml.replace("Setup", "System"),
            xml.replace(">123<", ">0<"),
            xml.replace(
                "</EventData>",
                r#"<Data Name="packageIdentifier">KB5143582</Data></EventData>"#,
            ),
        ] {
            assert!(read(&bad).is_none());
        }
        for name in ["KB51435821", "KB5143582-extra", "Other KB5143582"] {
            assert!(
                read(&xml.replace("kb5143582", name))
                    .unwrap()
                    .fields
                    .is_empty()
            );
        }
        for (from, to, flag) in [
            ("5112", "5000", "removed"),
            ("5112", "5005", "removed"),
            ("0x00000000", "0x80070002", "failed"),
            (">2<", ">3<", "failed"),
            ("5112", "112", ""),
            ("5112", "Installed", ""),
            ("0x00000000", "unknown", ""),
            (">2<", ">1<", ""),
            (">2<", ">4<", ""),
            (">2<", ">5<", ""),
            (">2<", ">6<", ""),
        ] {
            let event = read(&xml.replace(from, to)).unwrap();
            assert_eq!(event.get("packageIdentifier"), "KB5143582");
            assert_eq!(event.get("installed"), "");
            if flag.is_empty() {
                assert_eq!(event.fields.len(), 1);
            } else {
                assert_eq!(event.get(flag), "true");
            }
        }
    }

    #[test]
    fn setup_history_rejects_record_and_per_package_time_reversals() {
        let event = |record, kb: &str, time| Event {
            channel: "Servicing".into(),
            id: 2,
            at: DateTime::from_timestamp(time, 0).unwrap(),
            record,
            fields: HashMap::from([("packageIdentifier".to_owned(), kb.to_owned())]),
        };
        let mut events = [
            event(400, "KB5143582", 30),
            event(300, "KB5143584", 55),
            event(200, "KB5143582", 10),
            event(100, "KB5143582", 10),
        ];
        assert!(servicing_ordered(&events));
        events[3] = event(100, "KB5143582", 20);
        assert!(!servicing_ordered(&events));
        for record in [0, 200, 201] {
            events[3] = event(record, "KB5143582", 5);
            assert!(!servicing_ordered(&events));
        }
    }

    #[test]
    fn module_load_time_is_distinct_from_event_write_time() {
        let item = sample(
            "Sysmon7",
            7,
            r#"<Data Name="UtcTime">2026-12-10 03:29:59.857</Data>"#,
        );
        assert_eq!(item.get("UtcTime"), "2026-12-10 03:29:59.857");
        assert_eq!(item.at.timestamp_subsec_nanos(), 12_345_600);
    }

    #[test]
    fn parent_command_line_is_reduced_to_the_worker_pool() {
        let item = sample(
            "Sysmon1",
            1,
            r#"<Data Name="ParentCommandLine">C:\Windows\System32\inetsrv\w3wp.exe -ap "Site Pool" -v private</Data>"#,
        );
        assert_eq!(item.get("WorkerPool"), "Site Pool");
        assert!(!item.fields.values().any(|v| v.contains("private")));
    }

    #[test]
    fn only_boot_identity_and_timestamp_are_retained() {
        let item = sample("Boot", 12, r#"<Data Name="BootMode">private</Data>"#);
        assert!(item.relevant());
        assert_eq!(item.record, 987);
        assert!(item.fields.is_empty());
        assert!(!sample("Other", 12, "").relevant());
    }

    #[test]
    fn related_detections_and_failed_actions_are_distinct_without_disclosing_fields() {
        let mut scan = Scan::new(Default::default(), r"C:\Windows".into());
        for id in 1116..=1119 {
            let event = sample(
                "Defender",
                id,
                r#"<Data Name="Threat Name">Exploit:Script/IISNemes.private</Data>
                <Data Name="Path">unrelated-private-path</Data>"#,
            );
            review(&mut scan, &event);
            let unrelated = sample("Defender", id, r#"<Data Name="ThreatName">Other</Data>"#);
            review(&mut scan, &unrelated);
        }
        assert_eq!(scan.data["Counts"]["Defender"], 4);
        assert_eq!(scan.data["Counts"]["Incident"], 0);
        assert!(!scan.data["Findings"].to_string().contains("private"));
        for (i, item) in scan.data["Findings"].as_array().unwrap().iter().enumerate() {
            assert!(
                item["Rule"]
                    .as_str()
                    .unwrap()
                    .contains(&(1116 + i).to_string())
            );
        }
        review(&mut scan, &sample("Defender", 1116, ""));
        assert_eq!(scan.data["Counts"]["Defender"], 4);
        assert_eq!(
            scan.data["Gaps"]["Defender | Defender 检测或处置事件缺少威胁名称"],
            1
        );
    }

    #[test]
    fn configuration_change_needs_a_relevant_new_exclusion() {
        assert!(exclusion_changed(
            r"HKLM\Exclusions\Processes\W3WP.EXE = 0x0"
        ));
        assert!(exclusion_changed(
            r"HKLM\Exclusions\Paths\C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\ = 0x0"
        ));
        assert!(!exclusion_changed(
            r"HKLM\Exclusions\Processes\not-w3wp.exe = 0x0"
        ));
        assert!(!exclusion_changed(
            r"HKLM\Exclusions\Paths\D:\Vendor\cache = 0x0"
        ));
        assert!(!exclusion_changed(r"HKLM\Definitions\Version = 1"));
        let removed = sample(
            "Defender",
            5007,
            r#"<Data Name="Old Value">HKLM\Exclusions\Processes\w3wp.exe = 0x0</Data>"#,
        );
        assert!(removed.fields.is_empty());
    }

    #[test]
    fn aspnet_event_does_not_scan_exceptions_or_export_request_data() {
        assert_eq!(
            request_path("https://example.invalid/ok?q=private"),
            Some("/ok")
        );
        assert_eq!(request_path("/ok#private"), Some("/ok"));
        assert!(request_path("private exception").is_none());
        let xml = format!(
            r#"<EventData><Data>3005</Data>{}<Data>https://example.invalid/ok?q=private</Data>
            <Data>/ok</Data></EventData>"#,
            "<Data>private</Data>".repeat(17)
        );
        let doc = roxmltree::Document::parse(&xml).unwrap();
        assert!(aspnet_request("ASP.NET 4.0.30319.0", doc.root_element()).is_none());
        let doc = roxmltree::Document::parse("<EventData><Data>3005</Data></EventData>").unwrap();
        assert_eq!(
            aspnet_request("ASP.NET 2.0.50727.0", doc.root_element()),
            Some("missing")
        );
        assert!(aspnet_request("Unrelated", doc.root_element()).is_none());
    }

    #[test]
    fn placeholder_images_cannot_establish_audit_coverage() {
        let mut coverage = ImageCoverage::default();
        coverage.observe(&sample(
            "Security4688",
            4688,
            r#"<Data Name="ProcessId">0x4</Data>"#,
        ));
        assert!(!coverage.missing_parent);
        for (id, label, field, pid) in [
            (1, "Sysmon1", "ParentImage", "ParentProcessId"),
            (4688, "Security4688", "ParentProcessName", "ProcessId"),
        ] {
            let mut coverage = ImageCoverage::default();
            let xml = format!(r#"<Data Name="{field}"> - </Data><Data Name="{pid}">812</Data>"#);
            coverage.observe(&sample(label, id, &xml));
            assert_eq!(coverage.with_parent, 0);
            assert!(coverage.missing_parent);
            coverage.observe(&sample(label, id, &xml.replace(" - ", "normal.exe")));
            assert_eq!(coverage.with_parent, 1);
            assert!(coverage.missing_parent);
        }
        coverage.observe(&sample("Sysmon7", 7, r#"<Data Name="Image">-</Data>"#));
        assert!(coverage.missing_module_process);
    }

    #[test]
    fn only_iis_children_and_loads_are_retained() {
        let child = sample(
            "Security4688",
            4688,
            r#"
            <Data Name="ParentProcessName">C:\Windows\System32\inetsrv\W3WP.EXE</Data>
            <Data Name="NewProcessName">C:\Windows\Microsoft.NET\Framework\v4.0.30319\vbc.exe</Data>
            <Data Name="NewProcessId">0x32</Data><Data Name="AccountName">private</Data>"#,
        );
        assert!(child.relevant());
        assert_eq!(child.get("NewProcessId"), "0x32");
        assert_eq!(child.get("AccountName"), "");
        let other = sample(
            "Sysmon1",
            1,
            r#"<Data Name="ParentImage">C:\otherw3wp.exe</Data>"#,
        );
        assert!(!other.relevant());
        let load = sample(
            "Sysmon7",
            7,
            r#"<Data Name="Image">C:\Windows\System32\inetsrv\w3wp.exe</Data>
            <Data Name="ProcessID">50</Data><Data Name="ImageLoaded">C:\site\System.Web.dll</Data>
            <Data Name="FileVersion">4.8.4813.0</Data>"#,
        );
        assert!(load.relevant());
        assert_eq!(load.get("ProcessId"), "50");
        assert_eq!(load.get("FileVersion"), "4.8.4813.0");
        assert!(parse_event("<Event/>", "Security4688").is_none());
    }

    #[test]
    fn only_privileged_group_membership_gets_an_account_alert() {
        for sid in [
            "S-1-5-32-544",
            "S-1-5-21-123-456-789-512",
            "S-1-5-21-123-456-789-519",
        ] {
            assert!(privileged(sid));
        }
        for sid in [
            "S-1-5-32-545",
            "S-1-5-21-123-456-789-513",
            "S-1-5-21-512",
            "",
        ] {
            assert!(!privileged(sid));
        }
    }

    fn auxiliary(channel: &str, id: u32, provider: &str, fields: &str) -> Event {
        let xml = format!(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System><Provider Name="{provider}"/><EventID>{id}</EventID>
          <EventRecordID>100</EventRecordID><TimeCreated SystemTime="2026-12-11T12:00:00Z"/></System>
          <EventData>{fields}</EventData></Event>"#
        );
        parse_event(&xml, channel).unwrap()
    }

    #[test]
    fn defender_exploits_and_payloads_do_not_assume_success() {
        for (threat, signal) in [
            ("Exploit:Script/IISNemes.A!gen", "DefenderFramework"),
            ("Exploit:Win32/IISMemLeak.BT", "DefenderIIS"),
            ("Exploit:Script/IISLeak.A", "DefenderIIS"),
            ("IISAuthBypass", "DefenderIIS"),
            ("Trojan:Win64/Convagent.DA!MTB", "DefenderPayload"),
            ("Trojan:Win64/Convagent.DB!MTB", "DefenderPayload"),
            ("Worm:Win32/IISNemes.A", "DefenderPayload"),
            ("Behavior:Win32/SuspSharePointInstance.G", "DefenderOther"),
            ("Behavior:Win32/SharePointLoadShell.G", "DefenderOther"),
        ] {
            let details = defender_details(1116, threat).unwrap();
            assert_eq!(details["Signal"], signal);
            assert_eq!(details["EventId"], 1116);
            assert_eq!(
                details["CVE"].is_string(),
                matches!(signal, "DefenderFramework" | "DefenderIIS")
            );
        }
        for threat in [
            "IISLeakage",
            "UnrelatedIISNemes",
            "Trojan:Win64/Convagent.X",
        ] {
            assert!(defender_details(1116, threat).is_none());
        }
    }

    #[test]
    fn crash_reports_require_provider_and_iis_identity() {
        let mut scan = Scan::new(Default::default(), r"C:\Windows".into());
        let err = r#"<Data Name="AppName">w3wp.exe</Data><Data Name="ProcessId">0x2a</Data>"#;
        let wer = r#"<Data Name="EventName">APPCRASH</Data><Data Name="P1">w3wp.exe</Data>"#;
        for (id, provider, fields) in [
            (1000, "Application Error", err),
            (
                1000,
                "Application Error",
                "<Data>W3WP.EXE</Data><Data>private</Data>",
            ),
            (1001, "Windows Error Reporting", wer),
            (
                1001,
                "Windows Error Reporting",
                "<Data/><Data>0</Data><Data>BEX64</Data><Data>private</Data><Data>0</Data><Data>w3wp.exe</Data>",
            ),
            (1000, "Other", err),
            (
                1000,
                "Application Error",
                r#"<Data Name="AppName">normal.exe</Data><Data Name="ModuleName">w3wp.exe</Data>"#,
            ),
            (
                1001,
                "Windows Error Reporting",
                &wer.replace("APPCRASH", "Other"),
            ),
        ] {
            review(&mut scan, &auxiliary("IISFault", id, provider, fields));
        }
        assert_eq!(scan.data["Counts"]["Inventory"], 4);
        assert_eq!(scan.data["Findings"][0]["Details"]["WorkerPID"], 42);
        for id in [5002, 5009, 5011] {
            let fields = r#"<Data Name="AppPoolID">private</Data><Data Name="ProcessID">45</Data>"#;
            for provider in ["Microsoft-Windows-WAS", "Other"] {
                review(&mut scan, &auxiliary("WAS", id, provider, fields));
            }
        }
        assert_eq!(scan.data["Counts"]["Inventory"], 7);
        assert!(scan.data["Findings"][4]["Details"]["WorkerPID"].is_null());
        assert_eq!(scan.data["Findings"][5]["Details"]["WorkerPID"], 45);
        assert!(
            scan.data["Findings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|f| f["Details"]["Signal"] == "Crash")
        );
        assert_eq!(scan.data["Counts"]["Incident"], 0);
        assert!(!scan.data["Findings"].to_string().contains("private"));
    }

    #[test]
    fn custom_network_hits_keep_provenance_without_leaking_list_or_assigning_a_cve() {
        let mut scan = Scan::new(Default::default(), r"C:\Windows".into());
        scan.iocs.read("ip", "192.0.2.3");
        scan.iocs.read("domain", "example.test");
        let net =
            r#"<Data Name="Initiated">true</Data><Data Name="DestinationIp">192.0.2.3</Data>"#;
        let dns = r#"<Data Name="QueryName">EXAMPLE.TEST.</Data>"#;
        for event in [
            auxiliary("Sysmon3", 3, "Microsoft-Windows-Sysmon", net),
            auxiliary(
                "Sysmon3",
                3,
                "Microsoft-Windows-Sysmon",
                &net.replace("true", "false"),
            ),
            auxiliary("Sysmon22", 22, "Microsoft-Windows-Sysmon", dns),
            auxiliary("Sysmon22", 22, "Other", dns),
        ] {
            review(&mut scan, &event);
        }
        assert_eq!(scan.data["IocSummary"]["Hits"], 2);
        let rows = &scan.data["Findings"];
        assert_eq!(rows[0]["Details"]["Signal"], "CustomIOC");
        assert_eq!(rows[0]["Details"]["IocSource"], "ioc-ip.txt");
        assert_eq!(rows[1]["Details"]["IocSource"], "ioc-domain.txt");
        assert!(rows[1]["Details"]["CVE"].is_null());
        assert!(!rows.to_string().to_lowercase().contains("example.test"));
        assert!(!rows.to_string().contains("192.0.2.3"));
    }

    #[test]
    fn network_indicators_are_exact_directional_and_local_only() {
        let mut scan = Scan::new(Default::default(), r"C:\Windows".into());
        let image = r#"<Data Name="Image">C:\private\w3wp.exe</Data><Data Name="ProcessId">31</Data><Data Name="ProcessGuid">{12345678-abcd-1234-abcd-123456789abc}</Data>"#;
        let net =
            r#"<Data Name="Initiated">true</Data><Data Name="DestinationIp">103.169.206.73</Data>"#;
        let dns = r#"<Data Name="QueryName">I.JIANCAI008.COM.</Data>"#;
        for (label, id, data) in [
            ("Sysmon3", 3, format!("{image}{net}")),
            (
                "Sysmon3",
                3,
                format!("{image}{}", net.replace("true", "false")),
            ),
            (
                "Sysmon3",
                3,
                format!("{image}{}", net.replace(".73", ".74")),
            ),
            ("Sysmon22", 22, format!("{image}{dns}")),
            (
                "Sysmon22",
                22,
                format!("{image}{}", dns.replace("COM.", "COM.private")),
            ),
            (
                "Sysmon22",
                22,
                format!("{}{dns}", image.replace("w3wp.exe", "other.exe")),
            ),
        ] {
            for provider in ["Microsoft-Windows-Sysmon", "Other"] {
                review(&mut scan, &auxiliary(label, id, provider, &data));
            }
        }
        assert_eq!(scan.data["Counts"]["Process"], 2);
        assert_eq!(scan.data["Counts"]["Inventory"], 1);
        assert_eq!(scan.data["Findings"][1]["Details"]["WorkerPID"], 31);
        assert_eq!(
            scan.data["Findings"][0]["Details"]["WorkerGuid"],
            "{12345678-abcd-1234-abcd-123456789abc}"
        );
        assert!(scan.data["Findings"][1]["Details"]["WorkerGuid"].is_null());
        assert_eq!(
            scan.data["Findings"][2]["Details"]["Signal"],
            "NetworkOther"
        );
        let permit = r#"<Data Name="Direction">%%14593</Data><Data Name="Application">\Device\private\w3wp.exe</Data><Data Name="DestAddress">::ffff:177.104.169.18</Data>"#;
        for data in [permit, &permit.replace("14593", "14592")] {
            review(
                &mut scan,
                &auxiliary(
                    "Security5156",
                    5156,
                    "Microsoft-Windows-Security-Auditing",
                    data,
                ),
            );
        }
        assert_eq!(scan.data["Counts"]["Process"], 3);
        assert_eq!(scan.data["Findings"][3]["Details"]["Signal"], "NetworkIOC");
        assert_eq!(scan.data["Counts"]["Incident"], 0);
        assert!(!scan.data["Findings"].to_string().contains("private"));
        let query = filter("Security5156", &[5156], scan.since, scan.until);
        assert!(query.contains("EventID=5156") && query.contains("DestAddress"));
        for ip in CAMPAIGN_IPS {
            assert!(query.contains(ip))
        }
        assert!(!filter("NetworkScope", &[5156], scan.since, scan.until).contains("DestAddress"));
    }

    #[test]
    fn only_task_action_classification_survives_event_parsing() {
        for (id, key) in [(4698, "TaskContent"), (4702, "TaskContentNew")] {
            let data = format!(
                r#"<Data Name="{key}"><![CDATA[<Task><Actions><Exec><Command>C:\Temp\private.exe</Command></Exec></Actions></Task>]]></Data>"#
            );
            let e = sample("Account", id, &data);
            assert_eq!(e.get("SuspiciousTask"), "1");
            assert_eq!(e.fields.len(), 1);
            let mut scan = Scan::new(Default::default(), r"C:\Windows".into());
            review(&mut scan, &e);
            assert_eq!(scan.data["Findings"][0]["Details"]["Signal"], "Task");
            assert!(!scan.data["Findings"].to_string().contains("private"));
        }
    }
}
