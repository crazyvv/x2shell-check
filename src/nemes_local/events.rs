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
    let keys: &[&str] = match id {
        19 | 20 | 43 => &["updateTitle", "updateGuid", "updateRevisionNumber"],
        1 => &[
            "ParentImage",
            "Image",
            "ProcessId",
            "CommandLine",
            "ParentProcessGuid",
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
        1116..=1119 => &["Threat Name"],
        5007 => &["New Value"],
        _ => &[],
    };
    let mut fields = HashMap::new();
    if let Some(data) = root.children().find(|n| n.has_tag_name("EventData")) {
        if id == 1309
            && channel == "ASPNET1309"
            && let Some(provider) = property("Provider").and_then(|n| n.attribute("Name"))
            && let Some(result) = aspnet_request(provider, data)
        {
            fields.insert("RequestSignal".to_owned(), result.to_owned());
        }
        for field in data
            .children()
            .filter(|n| !keys.is_empty() && n.has_tag_name("Data"))
        {
            let Some(name) = field.attribute("Name") else {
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
                fields.insert(canonical.to_owned(), text.to_owned());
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

fn review(s: &mut Scan, event: &Event) {
    let id = event.id;
    let (kind, rule) = match id {
        4728 | 4732 | 4756 if privileged(event.get("TargetSid")) => {
            ("Account", format!("高权限组新增成员，事件 {id}"))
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
            let threat = event.get("Threat Name").to_ascii_lowercase();
            if threat.trim().is_empty() {
                s.gap("Defender", "Defender 检测或处置事件缺少威胁名称");
                return;
            }
            if !["iisnemes", "nemesiis", "webshell", "backdoor:asp"]
                .iter()
                .any(|part| threat.contains(part))
            {
                return;
            }
            let rule = match id {
                1116 => "相关 Defender 检测，事件 1116，需核对处置结果",
                1117 => "相关 Defender 处置记录，事件 1117，需核对动作与状态",
                1118 => "相关 Defender 处置失败，事件 1118",
                _ => "相关 Defender 处置严重失败，事件 1119",
            };
            ("Defender", rule.to_owned())
        }
        5007 if exclusion_changed(event.get("New Value")) => (
            "Defender",
            "Defender 排除项变更涉及 IIS 工作进程或 ASP.NET 临时编译目录，事件 5007".to_owned(),
        ),
        1309 => match event.get("RequestSignal") {
            "match" => (
                "Request",
                "ASP.NET 事件 1309 中的请求路径包含多项异常特征".to_owned(),
            ),
            "missing" => {
                s.gap("ASPNET1309", "部分 ASP.NET 请求事件缺少可用的请求路径");
                return;
            }
            _ => return,
        },
        _ => return,
    };
    let reference = format!("{} #{}", event.channel, event.record);
    s.finding(kind, &rule, &reference, Some(event.at), json!(null));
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
    format!("*[System[({ids}) and TimeCreated[@SystemTime>='{start}' and @SystemTime<='{end}']]]")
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
        s.gap(label, "超时未采集");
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
            s.gap(label, "事件通道未启用、为空或不可读");
        } else if !updates && earliest.is_some_and(|at| at > s.since) {
            let area = if archive_only { "DefenderScope" } else { label };
            s.gap(area, "通道保留时间不足");
        }
        let query = (!skip).then(|| {
            let xpath = filter(label, ids, s.since, s.until);
            Query::open(path, &xpath, EvtQueryReverseDirection)
        });
        match query {
            None => (),
            Some(Err(_)) => s.gap(label, failure),
            Some(Ok(mut query)) => {
                let mut incomplete = false;
                // Large command lines must not make the retained event set unbounded.
                let mut budget = 32usize * 1024 * 1024;
                loop {
                    if s.expired() {
                        s.gap(label, "超时未采集");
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
                        s.gap(label, "超过事件读取上限");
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
                    s.gap(label, failure);
                }
                if matches!(label, "Security4688" | "Sysmon1") && images.with_parent == 0 {
                    s.gap(label, "无可用的父进程审计记录");
                } else if images.missing_parent {
                    s.gap(label, "部分进程创建事件缺少父进程名称");
                }
                if label == "Sysmon7" && count == 0 {
                    s.gap(label, "未见模块加载事件");
                } else if images.missing_module_process {
                    s.gap(label, "部分模块加载事件缺少进程映像");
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
}
