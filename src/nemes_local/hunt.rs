//! Bounded, offline review of access, reverse-proxy and firewall telemetry.
//! Only normalized facts survive parsing. Neither the alias key nor request
//! paths, addresses, header values, cookies or client identifiers are exported.
use super::{Scan, files, safe_path};
use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use flate2::read::MultiGzDecoder;
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet, hash_map::RandomState},
    fs,
    hash::BuildHasher,
    io::{self, BufRead, BufReader, Read},
    net::IpAddr,
    path::{Path, PathBuf},
};

const ROW_LIMIT: usize = 100_000;
const FILE_LIMIT: usize = 128;
const LINE_LIMIT: usize = 128 * 1024;
const WINDOW_MS: i64 = 300_000;
const SIDES: [&str; 4] = ["Framework", "IIS", "HttpSys", "Shared"];

#[derive(Default)]
pub(super) struct Hunt {
    key: RandomState,
    records: Vec<Event>,
    seen: HashSet<u64>,
    files: usize,
    duplicates: usize,
    skipped: usize,
    archives: Vec<PathBuf>,
}

// A missing host or source never joins two records. Address aliases come
// from the actual client field, never a potentially spoofed forwarded header.
#[derive(Default)]
struct Event {
    ms: i64,
    client: Option<u64>,
    site: Option<u64>,
    path: Option<u64>,
    canonical: Option<u64>,
    directory: Option<u64>,
    status: Option<u16>,
    get: bool,
    waf: [bool; 2],
    request: [bool; 2],
    local: bool,
    blocked: bool,
    dynamic: bool,
    short_name: bool,
    config: bool,
    partial: bool,
    observed_range: bool,
    invalid_range: bool,
    view_state: bool,
    custom: bool,
}

// Only known fields are selected. An attacker-controlled request header
// cannot set the status, firewall category, rule, source IP or action.
type Fields<'a> = HashMap<&'static str, Cow<'a, str>>;

fn column(key: &str) -> &'static str {
    match key.trim().to_ascii_lowercase().as_str() {
        "timegenerated" | "timestamp" | "datetime" | "utc" | "@timestamp" => "timestamp",
        "date" => "date",
        "time" => "time",
        "c-ip" | "clientip" | "client_ip" | "clientip_s" | "remote_addr" | "srcip" => "client",
        "cs-host" | "host" | "hostname" | "host_s" | "hostname_s" | "server_name" => "host",
        "s-sitename" | "site" | "siteid" => "site",
        "cs-uri-stem" | "cs-uri" | "requesturi" | "requesturi_s" | "uri" | "url"
        | "request_uri" | "path" => "uri",
        "query" | "cs-uri-query" | "querystring" => "query",
        "status" | "sc-status" | "httpstatus" | "httpstatuscode" | "statuscode" => "status",
        "method" | "cs-method" | "requestmethod" | "httpmethod" | "request_method" => "method",
        "category" => "category",
        "sc-substatus" => "substatus",
        "cs-username" => "user",
        "requestid" | "trackingreference" | "eventid" => "id",
        "ruleid" | "ruleid_s" => "rule",
        "rulename" | "rulename_s" => "name",
        "action" | "action_s" => "action",
        "cs-version" | "protocol" | "httpversion" | "server_protocol" => "protocol",
        "range" | "cs(range)" | "http_range" | "requestrange" => "range",
        "content-range" | "sc(content-range)" | "contentrange" | "sent_http_content_range" => {
            "content"
        }
        "viewstatelength" => "length",
        "viewstateerror" => "error",
        "__viewstate" => "view",
        _ => "",
    }
}

fn json_fields<'a>(value: &'a Value, fields: &mut Fields<'a>, context: &str) {
    let Some(object) = value.as_object() else {
        return;
    };
    for (key, value) in object {
        let lower = key.to_ascii_lowercase();
        if context.is_empty() && lower == "properties"
            || matches!(context, "" | "properties")
                && matches!(
                    lower.as_str(),
                    "requestheaders" | "responseheaders" | "headers"
                )
        {
            json_fields(value, fields, &lower);
            continue;
        }
        let name = column(&lower);
        if name.is_empty()
            || !match context {
                "requestheaders" => name == "range",
                "responseheaders" => name == "content",
                "headers" => matches!(name, "range" | "content"),
                _ => true,
            }
        {
            continue;
        }
        let item = match value {
            Value::String(s) => Cow::Borrowed(s.as_str()),
            Value::Number(_) | Value::Bool(_) => Cow::Owned(value.to_string()),
            _ => continue,
        };
        fields.entry(name).or_insert(item);
    }
}

fn field<'a>(fields: &'a Fields<'_>, name: &str) -> &'a str {
    fields.get(name).map_or("", |s| match s.trim() {
        "-" => "",
        v => v,
    })
}

fn date(fields: &Fields<'_>) -> Option<DateTime<Utc>> {
    let stamp = field(fields, "timestamp");
    let day = field(fields, "date");
    let time = field(fields, "time");
    if !day.is_empty() && !time.is_empty() {
        return NaiveDateTime::parse_from_str(&format!("{day} {time}"), "%F %T%.f")
            .ok()
            .map(|at| at.and_utc());
    }
    let stamp = if stamp.is_empty() { time } else { stamp };
    DateTime::parse_from_rfc3339(stamp)
        .ok()
        .map(|at| at.with_timezone(&Utc))
        .or_else(|| {
            NaiveDateTime::parse_from_str(stamp, "%FT%T%.f")
                .or_else(|_| NaiveDateTime::parse_from_str(stamp, "%F %T%.f"))
                .ok()
                .map(|at| at.and_utc())
        })
}

fn content_bounds(value: &str) -> Option<bool> {
    let value = value.to_ascii_lowercase().replace('+', " ");
    let (bounds, total) = value.strip_prefix("bytes ")?.trim().split_once('/')?;
    let (first, last) = bounds.split_once('-')?;
    if [first, last, total].iter().any(|s| s.len() > 19) {
        return None;
    }
    let first = first.parse::<u64>().ok()?;
    let last = last.parse::<u64>().ok()?;
    let past_end = total != "*" && last >= total.parse::<u64>().ok()?;
    Some(first > last || past_end)
}

fn waf_rules(fields: &Fields<'_>) -> [bool; 2] {
    if !field(fields, "category").eq_ignore_ascii_case("FrontDoorWebApplicationFirewallLog") {
        return [false; 2];
    }
    let mut id = field(fields, "rule");
    if id.is_empty() {
        id = field(fields, "name")
            .rsplit(['-', '_', '/'])
            .next()
            .unwrap_or_default();
    }
    [id == "99001022", id == "99001023"]
}

fn relative_uri(uri: &str) -> (&str, &str) {
    if let Some((scheme, rest)) = uri.split_once("://")
        && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
    {
        let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        return (&rest[..split], &rest[split..]);
    }
    ("", uri)
}

struct Input<'a> {
    fields: Fields<'a>,
    at: DateTime<Utc>,
    // Existing W3C was already classified. Sharing this result avoids a
    // second pass through the request rules on busy production servers.
    existing: Option<&'a str>,
    raw: &'a str,
}

impl Hunt {
    fn skip(&mut self) {
        self.skipped += 1;
    }

    fn parse(&self, input: &Input<'_>) -> Option<(Event, u64, String)> {
        let fields = &input.fields;
        let get = |name| field(fields, name);
        let mut event = Event {
            ms: input.at.timestamp_millis(),
            local: input.existing.is_some(),
            waf: waf_rules(fields),
            status: get("status")
                .parse::<u16>()
                .ok()
                .filter(|s| (100..=599).contains(s)),
            ..Event::default()
        };
        let (authority, uri) = relative_uri(get("uri"));
        if uri.is_empty() && !event.waf.contains(&true)
            || uri.len() > 65536
            || get("query").len() > 65536
        {
            return None;
        }
        let method = get("method").to_ascii_uppercase();
        event.get = method == "GET";
        let action = get("action").to_ascii_uppercase();
        event.blocked = matches!(action.as_str(), "BLOCK" | "BLOCKED" | "DENY" | "DENIED");
        let ip = get("client")
            .parse::<IpAddr>()
            .ok()
            .map(|ip| ip.to_canonical().to_string());
        event.client = ip.as_ref().map(|ip| self.key.hash_one(ip));
        let host = if get("host").is_empty() {
            authority
        } else {
            get("host")
        };
        let site = get("site");
        if (!host.is_empty() || !site.is_empty())
            && site.len() + host.len() < 512
            && !host.chars().chain(site.chars()).any(char::is_control)
        {
            event.site = Some(
                self.key
                    .hash_one((site.to_ascii_lowercase(), host.to_ascii_lowercase())),
            );
        }
        let query = get("query");
        let signal = input
            .existing
            .unwrap_or_else(|| files::hunt_signal(uri, query));
        event.request = [
            matches!(signal, "RequestFramework" | "RequestBoth"),
            matches!(signal, "RequestIIS" | "RequestBoth"),
        ];
        let stem = uri.split(['?', '#']).next().unwrap_or_default();
        let path = files::decoded(stem).to_ascii_lowercase();
        if path.starts_with('/') && !path.contains(['?', '#', '\\']) {
            event.path = Some(self.key.hash_one(&path));
            if (event.request[1] || event.waf[1])
                && !path.contains("//")
                && let Some((_, tail)) = path.rsplit_once("/../")
                && !tail.split('/').any(|s| matches!(s, "." | ".." | ""))
            {
                event.canonical = Some(self.key.hash_one(format!("/{tail}")));
            }
            let (directory, leaf) = path.rsplit_once('/').unwrap_or_default();
            event.short_name = leaf
                .strip_suffix(".con")
                .and_then(|name| name.rsplit_once('~'))
                .is_some_and(|(_, n)| {
                    !n.is_empty() && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit())
                });
            event.config = matches!(leaf, "web.config" | "machine.config");
            if event.short_name || event.config {
                event.directory = Some(self.key.hash_one(directory));
            }
            event.dynamic = [".aspx", ".ashx", ".asmx", ".asp"]
                .iter()
                .any(|ext| leaf.ends_with(ext));
            event.view_state = method == "POST"
                && leaf.ends_with(".aspx")
                && (matches!(get("error").to_ascii_lowercase().as_str(), "true" | "1")
                    || matches!(event.status, Some(400 | 500))
                        && (get("length").parse::<u64>().unwrap_or_default() >= 65_536
                            || get("view").len() >= 65_536));
        }
        let protocol = get("protocol").to_ascii_lowercase();
        let range = get("range");
        let content = get("content");
        event.partial = event.get
            && event.status == Some(206)
            && matches!(protocol.as_str(), "http/2" | "http/2.0" | "h2")
            && range.len() > 6
            && range
                .get(..6)
                .is_some_and(|s| s.eq_ignore_ascii_case("bytes="));
        if event.partial
            && let Some(invalid) = content_bounds(content)
        {
            event.observed_range = true;
            event.invalid_range = invalid;
        }
        // Missing scope, ID and time fields cannot be filled by a previous
        // line. Require identical full input for dedup when scope is unknown.
        let raw = if event.client.is_none() || event.site.is_none() {
            input.raw
        } else {
            ""
        };
        let key = self.key.hash_one((
            (
                input.at,
                event.site,
                event.client,
                if query.is_empty() {
                    Cow::Borrowed(uri)
                } else {
                    Cow::Owned(format!("{uri}?{query}"))
                },
                event.status,
                fields.get("user"),
                fields.get("substatus"),
                get("id"),
            ),
            (
                &method,
                protocol,
                range.to_ascii_lowercase(),
                content.to_ascii_lowercase(),
                event.waf,
                event.blocked,
                event.view_state,
                raw,
            ),
        ));
        Some((event, key, ip.unwrap_or_default()))
    }

    fn push(scan: &mut Scan, input: Input<'_>) -> bool {
        if input.at < scan.since || input.at > scan.until {
            return false;
        }
        let limit = if input.existing.is_some() && !scan.options.hunt_logs.is_empty() {
            ROW_LIMIT / 2
        } else {
            ROW_LIMIT
        };
        if scan.hunt.records.len() >= limit {
            scan.hunt.skip();
            return false;
        }
        let Some((mut event, key, ip)) = scan.hunt.parse(&input) else {
            scan.hunt.skip();
            return false;
        };
        if !scan.hunt.seen.insert(key) {
            scan.hunt.duplicates += 1;
            return true;
        }
        if !ip.is_empty() && scan.iocs.has_ip(&ip) {
            event.custom = true;
            super::exposure::hit(scan);
        }
        scan.hunt.records.push(event);
        false
    }
}

#[derive(Default)]
pub(super) struct Schema {
    columns: Vec<&'static str>,
    csv: bool,
}

impl Schema {
    pub(super) fn header(&mut self, names: &str) {
        self.csv = false;
        self.columns = names
            .split_ascii_whitespace()
            .map(column)
            .take(513)
            .collect();
    }

    fn fields<'a>(
        &self,
        values: impl Iterator<Item = &'a str>,
        site: Option<u32>,
    ) -> Option<Fields<'a>> {
        if self.columns.is_empty() || self.columns.len() > 512 {
            return None;
        }
        let mut fields = Fields::new();
        let mut count = 0;
        for (i, value) in values.enumerate() {
            let &name = self.columns.get(i)?;
            if !name.is_empty() {
                fields.entry(name).or_insert(Cow::Borrowed(value));
            }
            count += 1;
        }
        if let Some(id) = site
            && field(&fields, "host").is_empty()
            && field(&fields, "site").is_empty()
        {
            fields.insert("site", Cow::Owned(format!("w3svc{id}")));
        }
        (count == self.columns.len()).then_some(fields)
    }

    // True means that this *exact* record was already included. Unusable
    // supplemental fields must never suppress the original W3C detector.
    pub(super) fn duplicate(
        &self,
        scan: &mut Scan,
        raw: &str,
        at: DateTime<Utc>,
        site: Option<u32>,
        signal: &str,
    ) -> bool {
        let Some(fields) = self.fields(raw.split_ascii_whitespace(), site) else {
            scan.hunt.skip();
            return false;
        };
        Hunt::push(
            scan,
            Input {
                fields,
                at,
                existing: Some(signal),
                raw,
            },
        )
    }

    fn line(&mut self, scan: &mut Scan, raw: &str, site: Option<u32>) {
        let raw = raw.trim_start_matches('\u{feff}').trim();
        if raw.is_empty() {
            return;
        }
        if let Some(fields) = raw.strip_prefix('#') {
            if fields
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("Fields:"))
            {
                self.header(&fields[7..]);
            }
            return;
        }
        let submit = |scan: &mut Scan, fields: Fields<'_>| {
            if let Some(at) = date(&fields) {
                Hunt::push(
                    scan,
                    Input {
                        fields,
                        at,
                        existing: None,
                        raw,
                    },
                );
            } else {
                scan.hunt.skip();
            }
        };
        if raw.starts_with(['{', '[']) {
            let Ok(value) = serde_json::from_str::<Value>(raw) else {
                scan.hunt.skip();
                return;
            };
            let records = value
                .as_array()
                .or_else(|| value["records"].as_array())
                .map_or(std::slice::from_ref(&value), Vec::as_slice);
            for record in records {
                let mut fields = Fields::new();
                json_fields(record, &mut fields, "");
                submit(scan, fields);
            }
        } else if self.csv || self.columns.is_empty() && raw.contains(',') {
            // One bounded record per line. Never let a broken CSV quote
            // cause subsequent records to be read as one huge field.
            let mut reader = csv::ReaderBuilder::new()
                .has_headers(false)
                .from_reader(raw.as_bytes());
            let mut records = reader.records();
            let Some(Ok(parts)) = records.next().filter(|_| records.next().is_none()) else {
                scan.hunt.skip();
                return;
            };
            if self.columns.is_empty() {
                self.columns = parts.iter().map(column).take(513).collect();
                self.csv = true;
            } else if let Some(fields) = self.fields(parts.iter(), site) {
                submit(scan, fields);
            } else {
                scan.hunt.skip();
            }
        } else if let Some(fields) = self.fields(raw.split_ascii_whitespace(), site) {
            submit(scan, fields);
        } else {
            scan.hunt.skip();
        }
    }
}

impl Hunt {
    pub(super) fn local_file(&mut self) {
        self.files += 1;
    }

    pub(super) fn archive(&mut self, path: PathBuf) {
        if self.archives.len() < FILE_LIMIT {
            self.archives.push(path);
        } else {
            self.skip();
        }
    }
}

struct Budget {
    input: u64,
    output: u64,
    entries: u32,
    files: usize,
}

impl Budget {
    fn consume(&mut self, scan: &mut Scan, reader: impl Read, site: Option<u32>) -> io::Result<()> {
        // Limit before buffering to bound decompression, including multi-member
        // archives. Charge the budget even on malformed lines and decoder errors.
        let mut input = BufReader::new(reader.take(self.output + 1));
        let mut line = Vec::new();
        let mut schema = Schema::default();
        let mut discard = false;
        loop {
            if scan.expired() || scan.hunt.records.len() >= ROW_LIMIT {
                scan.hunt.skip();
                break;
            }
            line.clear();
            let count = (&mut input)
                .take((LINE_LIMIT + 2) as u64)
                .read_until(b'\n', &mut line);
            let n = line.len() as u64;
            if n > self.output {
                self.output = 0;
                scan.hunt.skip();
                break;
            }
            self.output -= n;
            if count? == 0 {
                break;
            }
            let complete = line.ends_with(b"\n");
            if discard {
                discard = !complete;
                continue;
            }
            if complete {
                line.pop();
            }
            if line.ends_with(b"\r") {
                line.pop();
            }
            if line.len() > LINE_LIMIT {
                discard = !complete;
                scan.hunt.skip();
            } else if let Ok(text) = std::str::from_utf8(&line) {
                schema.line(scan, text, site);
            } else {
                scan.hunt.skip();
            }
        }
        Ok(())
    }

    fn file(&mut self, scan: &mut Scan, path: &Path, gzip: bool) -> anyhow::Result<()> {
        let file = files::open_local(path)?;
        let before = file.metadata()?;
        anyhow::ensure!(before.len() <= self.input && before.len() > 0);
        self.input -= before.len();
        let site = path
            .parent()
            .and_then(Path::file_name)
            .and_then(|v| v.to_str())
            .and_then(|dir| {
                dir.to_ascii_lowercase()
                    .strip_prefix("w3svc")?
                    .parse::<u32>()
                    .ok()
            })
            .filter(|&n| n > 0);
        let stream = (&file).take(before.len());
        if gzip {
            self.consume(scan, MultiGzDecoder::new(stream), site)?;
        } else {
            self.consume(scan, stream, site)?;
        }
        let after = file.metadata()?;
        anyhow::ensure!(after.len() == before.len() && after.modified()? == before.modified()?);
        scan.hunt.files += 1;
        Ok(())
    }

    fn full(&self, scan: &Scan) -> bool {
        scan.expired()
            || self.entries == 0
            || self.files == FILE_LIMIT
            || self.input == 0
            || self.output == 0
            || scan.hunt.records.len() >= ROW_LIMIT
    }

    fn read(&mut self, scan: &mut Scan, path: &Path, depth: usize) {
        if self.full(scan) {
            scan.hunt.skip();
            return;
        }
        self.entries -= 1;
        let Ok(path) = safe_path(path, false) else {
            scan.hunt.skip();
            return;
        };
        if path.is_dir() {
            if depth >= 4 || path.parent().is_none() {
                scan.hunt.skip();
                return;
            }
            let Ok(entries) = fs::read_dir(path) else {
                scan.hunt.skip();
                return;
            };
            for entry in entries {
                if self.full(scan) {
                    scan.hunt.skip();
                    break;
                }
                match entry {
                    Ok(file) => self.read(scan, &file.path(), depth + 1),
                    Err(_) => {
                        self.entries -= 1;
                        scan.hunt.skip();
                    }
                }
            }
            return;
        }
        let ext = path
            .extension()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        if !matches!(
            ext.as_str(),
            "json" | "jsonl" | "ndjson" | "txt" | "csv" | "log" | "w3c" | "gz"
        ) {
            if depth == 0 {
                scan.hunt.skip();
            }
            return;
        }
        self.files += 1;
        if self.file(scan, &path, ext == "gz").is_err() {
            scan.hunt.skip();
        }
    }
}

fn installed(rows: &Value) -> Option<i64> {
    let mut latest = None;
    for row in rows.as_array()? {
        if row["Found"] != true
            || row["Incomplete"] != false
            || row["EvidenceConflict"] != false
            || !matches!(
                row["BootRelation"].as_str(),
                Some("BEFORE_BOOT" | "AFTER_BOOT")
            )
        {
            return None;
        }
        let ms = row["InstalledUtc"]
            .as_str()?
            .parse::<DateTime<Utc>>()
            .ok()?
            .timestamp_millis();
        latest = Some(latest.map_or(ms, |previous: i64| previous.max(ms)));
    }
    latest
}

// Require exact site, client, a strict time order and a short interval.
// Corroboration here remains a review lead. Success codes do not prove that
// response data was disclosed, or that a newly observed page was planted.
#[derive(Default)]
struct History {
    denied: HashMap<(u64, u64, u64), i64>,
    probes: HashMap<(u64, u64, u64), (i64, u64)>,
    framework: HashMap<(u64, u64), (i64, u64)>,
    pages: HashSet<(u64, u64)>,
}

impl History {
    fn signals(&mut self, row: &Event) -> [&'static str; 4] {
        let mut signals = [""; 4];
        for (i, signal) in signals.iter_mut().enumerate().take(2) {
            if row.waf[i] {
                *signal = "WAF";
            } else if row.request[i] {
                *signal = "Request";
            }
        }
        if row.invalid_range {
            signals[2] = "RangeAnomaly";
        }
        if row.view_state {
            signals[3] = "ViewState";
        } else if row.custom {
            signals[3] = "CustomIP";
        }
        let (Some(site), Some(path)) = (row.site, row.path) else {
            return signals;
        };
        let first_page = row.dynamic && self.pages.insert((site, path));
        let Some(client) = row.client.filter(|_| !row.blocked) else {
            return signals;
        };
        let recent = |at: i64| (1..=WINDOW_MS).contains(&(row.ms - at));
        if row.get && matches!(row.status, Some(200 | 206)) {
            if !signals[1].is_empty()
                && [Some(path), row.canonical].into_iter().flatten().any(|p| {
                    self.denied
                        .get(&(site, client, p))
                        .is_some_and(|&at| recent(at))
                })
            {
                signals[1] = "DeniedThenAllowed";
            }
            if first_page
                && signals[0].is_empty()
                && signals[1].is_empty()
                && self
                    .framework
                    .get(&(site, client))
                    .is_some_and(|&(at, previous)| recent(at) && path != previous)
            {
                signals[0] = "NewPage";
            }
        }
        if row.get && matches!(row.status, Some(401 | 403)) {
            self.denied.insert((site, client, path), row.ms);
        }
        if (row.request[0] || row.waf[0]) && matches!(row.status, Some(200..=299 | 500)) {
            self.framework.insert((site, client), (row.ms, path));
        }
        if let Some(dir) = row.directory {
            let key = (site, client, dir);
            if row.short_name && row.get && row.status == Some(404) {
                self.probes.insert(key, (row.ms, path));
            } else if row.partial
                && signals[2].is_empty()
                && self
                    .probes
                    .get(&key)
                    .is_some_and(|&(at, previous)| recent(at) && (row.config || path == previous))
            {
                signals[2] = "ProbeSequence";
            }
        }
        signals
    }
}

#[derive(Default)]
struct Counts {
    attempts: usize,
    blocked: usize,
    review: usize,
    before: usize,
    after: usize,
    existing: usize,
}

impl Counts {
    fn enter(
        &mut self,
        row: &Event,
        signal: &str,
        existing: bool,
        installed: Option<i64>,
    ) -> &'static str {
        self.attempts += 1;
        self.existing += usize::from(existing);
        if let Some(when) = installed {
            self.before += usize::from(row.ms < when);
            self.after += usize::from(row.ms > when);
        }
        if row.blocked && !matches!(signal, "ViewState" | "CustomIP") {
            self.blocked += 1;
            "BLOCKED"
        } else if matches!(signal, "Request" | "WAF" | "ProbeSequence") {
            "ATTEMPT"
        } else {
            self.review += 1;
            "REVIEW"
        }
    }

    fn value(&self) -> Value {
        json!({"Attempts":self.attempts, "Blocked":self.blocked, "Review":self.review,
            "Before":self.before,"After":self.after,"UnknownTime":self.attempts-self.before-self.after,
            "Existing":self.existing})
    }
}

fn alias(aliases: &mut HashMap<u64, usize>, key: Option<u64>) -> usize {
    let next = aliases.len() + 1;
    key.map_or(0, |id| *aliases.entry(id).or_insert(next))
}

fn label(prefix: &str, id: usize) -> String {
    if id == 0 {
        "Unknown".to_string()
    } else {
        format!("{prefix}-{id}")
    }
}

impl Hunt {
    fn finish(mut self, data: &Value) -> Value {
        self.records.sort_by_key(|row| row.ms);
        let patch = [
            installed(&data["Updates"]),
            installed(&data["IISUpdates"]),
            installed(&data["HttpSysUpdates"]),
            None,
        ];
        let mut counts: [Counts; 4] = Default::default();
        let mut history = History::default();
        let mut timeline = Vec::new();
        let mut sources = BTreeMap::new();
        let (mut clients, mut sites) = (HashMap::new(), HashMap::new());
        let (mut missing, mut view, mut shared) = (0usize, 0usize, 0usize);
        let (mut new_attempts, mut new_blocked) = (0usize, 0usize);
        let (mut range_seen, mut range_gap) = (false, false);
        let mut limited = self.skipped > 0;
        for row in &self.records {
            missing +=
                usize::from(row.client.is_none() || row.site.is_none() || row.status.is_none());
            view += usize::from(row.view_state);
            range_seen |= row.observed_range;
            range_gap |= row.status == Some(206) && !row.observed_range;
            let signals = history.signals(row);
            if signals.iter().all(|signal| signal.is_empty()) {
                continue;
            }
            if signals[..3].iter().all(|signal| signal.is_empty()) {
                shared += 1;
            } else if !row.local || !row.request.contains(&true) {
                new_attempts += 1;
                new_blocked += usize::from(row.blocked);
            }
            let client = alias(&mut clients, row.client);
            let site = alias(&mut sites, row.site);
            *sources.entry((client, site)).or_insert(0usize) += 1;
            for (i, signal) in signals
                .into_iter()
                .enumerate()
                .filter(|(_, s)| !s.is_empty())
            {
                let existing = row.local && row.request.get(i) == Some(&true);
                let outcome = counts[i].enter(row, signal, existing, patch[i]);
                if timeline.len() < 256 {
                    let utc = DateTime::<Utc>::from_timestamp_millis(row.ms)
                        .map(|at| at.to_rfc3339_opts(SecondsFormat::Millis, true));
                    timeline.push(json!({"Utc":utc,"Client":label("Client",client),
                        "Site":label("Site",site),"Signal":signal,"Outcome":outcome,
                        "Status":row.status,"Side":SIDES[i]}));
                } else {
                    limited = true;
                }
            }
        }
        limited |= sources.len() > 64;
        let mut sources: Vec<_> = sources.into_iter().collect();
        sources.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        let sources: Vec<_> = sources
            .into_iter()
            .take(64)
            .map(|((client, site), count)| {
                json!({"Client":label("Client",client),
                "Site":label("Site",site),"Count":count})
            })
            .collect();
        let mut result = json!({"Files":self.files, "Records":self.records.len(),
            "Duplicates":self.duplicates,"Skipped":self.skipped,"Limited":limited,
            "MissingContext":missing,"HttpSysCoverage":range_seen && !range_gap && !limited,
            "NewAttempts":new_attempts, "NewBlocked":new_blocked, "ViewState":view,
            "Timeline":timeline, "Sources":sources});
        for (name, count) in SIDES.iter().zip(counts) {
            result[*name] = count.value();
        }
        result["Shared"]["Standalone"] = json!(shared);
        result
    }
}

pub(super) fn collect(scan: &mut Scan) {
    let bytes = u64::from(scan.options.max_log_mb) << 20;
    let mut budget = Budget {
        input: bytes,
        output: bytes,
        entries: scan.options.max_files,
        files: 0,
    };
    scan.hunt.skipped += scan.options.hunt_logs.len().saturating_sub(16);
    let paths: Vec<_> = scan.options.hunt_logs.iter().take(16).cloned().collect();
    let archives = std::mem::take(&mut scan.hunt.archives);
    for path in paths.iter().chain(&archives) {
        let before = (scan.hunt.files, scan.hunt.skipped);
        budget.read(scan, path, 0);
        if before == (scan.hunt.files, scan.hunt.skipped) {
            scan.hunt.skip();
        }
    }
    let result = std::mem::take(&mut scan.hunt).finish(&scan.data);
    if result["Limited"] == true {
        scan.gap_en(
            "Hunt",
            "部分补充日志无法读取、解析或超出分析及显示上限",
            "Some log records were unreadable, malformed or beyond analysis or display limits.",
        );
    }
    scan.data["Hunt"] = result;
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    fn fixture() -> Scan {
        let mut scan = Scan::new(Default::default(), PathBuf::new());
        scan.since = "2026-12-16T08:00:00Z".parse().unwrap();
        scan.until = "2026-12-16T08:10:00Z".parse().unwrap();
        for key in ["Updates", "IISUpdates", "HttpSysUpdates"] {
            scan.data[key] = json!([{"InstalledUtc":"2026-12-16T08:00:30Z", "Found":true,
                "Incomplete":false, "EvidenceConflict":false, "BootRelation":"BEFORE_BOOT"}]);
        }
        scan
    }

    fn check(name: &str, got: &Value, expected: &Value) {
        if let Some(map) = expected.as_object() {
            for (key, sub) in map {
                check(&format!("{name}.{key}"), &got[key], sub);
            }
        } else {
            assert_eq!(got, expected, "{name}");
        }
    }

    #[test]
    fn shared_request_sequences() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/nemes-hunt.json")).unwrap();
        for case in cases {
            let mut scan = fixture();
            let mut schema = Schema::default();
            for row in case["Rows"].as_array().unwrap() {
                schema.line(&mut scan, &row.to_string(), None);
            }
            let res = scan.hunt.finish(&scan.data);
            let name = case["Name"].as_str().unwrap();
            check(name, &res, &case["Expected"]);
            let signals: Vec<_> = res["Timeline"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| &item["Signal"])
                .collect();
            assert_eq!(json!(signals), case["Signals"], "{name}");
            for secret in [
                "192.0.2.",
                "site-a",
                "requestUri",
                "bytes=",
                "/image",
                "/auth",
            ] {
                assert!(!res.to_string().contains(secret), "{name}");
            }
        }
    }

    fn zipped(bytes: &[u8]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(bytes).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn mixed_formats_no_double_counting_or_raw_data() -> anyhow::Result<()> {
        let mut scan = fixture();
        let dir = tempfile::tempdir()?;
        let csv = "timestamp,clientIp,host,method,requestUri,status,category,ruleId,action,requestId\n2026-12-16T08:00:05Z,192.0.2.1,example.test,GET,\"/login?token=private,abc\",403,FrontDoorWebApplicationFirewallLog,99001022,Block,trace1\n";
        fs::write(dir.path().join("one.csv"), csv)?;
        fs::write(dir.path().join("two.csv.gz"), zipped(csv.as_bytes()))?;
        fs::write(
            dir.path().join("events.json"),
            r#"{"records":[{"timestamp":"2026-12-16T08:00:08Z","clientIp":"192.0.2.1","host":"example.test","uri":"/home","method":"GET","status":200,"headers":{"category":"FrontDoorWebApplicationFirewallLog","ruleId":"99001022","Authorization":"private"}}]}"#,
        )?;
        let mut schema = Schema::default();
        let head = "date time c-ip cs-host cs-method cs-uri-stem sc-status cs-version cs(Range) sc(Content-Range)";
        let row = "2026-12-16 08:00:01 192.0.2.1 example.test GET /static/image 206 HTTP/2 bytes=0-9 bytes+0-9/8";
        schema.header(head);
        let at = "2026-12-16T08:00:01Z".parse()?;
        assert!(!schema.duplicate(&mut scan, row, at, Some(17), ""));
        fs::write(
            dir.path().join("copy.w3c"),
            format!("#Fields: {head}\n{row}\n"),
        )?;
        scan.options.hunt_logs.push(dir.path().to_owned());
        collect(&mut scan);
        let got = &scan.data["Hunt"];
        check(
            "mixed",
            got,
            &json!({"Files":4,"Records":3,"Duplicates":2,"Limited":false,
            "NewAttempts":2,"NewBlocked":1,"Framework":{"Attempts":1,"Blocked":1},
            "HttpSys":{"Attempts":1,"Review":1},"HttpSysCoverage":true}),
        );
        assert_eq!(got["Timeline"].as_array().unwrap().len(), 2);
        for text in [
            "private",
            "trace1",
            "example.test",
            "192.0.2.1",
            "/login",
            "one.csv",
        ] {
            assert!(!got.to_string().contains(text));
        }
        Ok(())
    }

    #[test]
    fn incomplete_and_ambiguous_inputs_do_not_assert_coverage() -> anyhow::Result<()> {
        let mut scan = fixture();
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join("bad.jsonl"), b"bad\n{}\n")?;
        fs::write(dir.path().join("bad.log.gz"), b"not-gzip")?;
        fs::write(
            dir.path().join("over.log.gz"),
            zipped(&vec![b'x'; LINE_LIMIT + 4]),
        )?;
        scan.options.hunt_logs.push(dir.path().to_owned());
        collect(&mut scan);
        check(
            "limits",
            &scan.data["Hunt"],
            &json!({"Skipped":4,"Limited":true,"HttpSysCoverage":false,"Records":0}),
        );
        let mut budget = Budget {
            input: 64,
            output: 64,
            entries: 1,
            files: 1,
        };
        budget.consume(
            &mut scan,
            MultiGzDecoder::new(&zipped(&vec![b'x'; LINE_LIMIT])[..]),
            None,
        )?;
        assert_eq!(budget.output, 0);
        assert_eq!(scan.hunt.skipped, 1);
        Ok(())
    }

    #[test]
    fn w3c_existing_approval_context_and_dual_signal() {
        let mut scan = fixture();
        let mut schema = Schema::default();
        schema.header("date time c-ip cs-host cs-uri-stem cs-username sc-status sc-substatus");
        let at = "2026-12-16T08:00:01Z".parse().unwrap();
        for (name, sub, duplicate) in [
            ("account", 0, false),
            ("-", 0, false),
            ("-", 1, false),
            ("-", 1, true),
        ] {
            let raw =
                format!("2026-12-16 08:00:01 192.0.2.1 sample.invalid /test {name} 200 {sub}");
            assert_eq!(
                schema.duplicate(&mut scan, &raw, at, Some(7), "RequestBoth"),
                duplicate
            );
        }
        let got = scan.hunt.finish(&scan.data);
        check(
            "w3c",
            &got,
            &json!({"Records":3,"Duplicates":1,"NewAttempts":0,
            "Framework":{"Attempts":3,"Existing":3},"IIS":{"Attempts":3,"Existing":3}}),
        );
        assert_eq!(got["Sources"][0]["Count"], 3);
        assert!(!got.to_string().contains("account"));
    }

    #[test]
    fn reports_truncation_without_losing_totals() {
        let mut scan = fixture();
        let mut schema = Schema::default();
        for id in 0..260 {
            schema.line(
                &mut scan,
                &json!({"timestamp":"2026-12-16T08:00:03Z",
                "clientIp":"192.0.2.1","site":format!("location-{id}"), "status":403,
                "action":"Block","category":"FrontDoorWebApplicationFirewallLog",
                "ruleId":"99001023"})
                .to_string(),
                None,
            );
        }
        let got = scan.hunt.finish(&scan.data);
        check(
            "caps",
            &got,
            &json!({"Records":260,"NewAttempts":260,"NewBlocked":260,
            "Limited":true,"IIS":{"Attempts":260,"Blocked":260}}),
        );
        assert_eq!(got["Sources"].as_array().unwrap().len(), 64);
        assert_eq!(got["Timeline"].as_array().unwrap().len(), 256);
    }

    #[test]
    fn conflicting_install_times_and_duplicate_ids() {
        let mut scan = fixture();
        scan.data["Updates"][0]["EvidenceConflict"] = json!(true);
        let mut schema = Schema::default();
        for id in ["a", "a", "b"] {
            schema.line(
                &mut scan,
                &json!({"time":"2026-12-16T08:00:01Z",
                "clientIp":"192.0.2.1","host":"site","status":200,"requestId":id,
                "category":"FrontDoorWebApplicationFirewallLog","ruleId":"99001022"})
                .to_string(),
                None,
            );
        }
        let got = scan.hunt.finish(&scan.data);
        check(
            "time",
            &got,
            &json!({"Records":2,"Duplicates":1,"Framework":{"Attempts":2,"Before":0,"After":0,"UnknownTime":2}}),
        );
    }
}
