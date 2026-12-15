//! Local request and file evidence. Only locations, timestamps and small
//! metadata records may leave this module, never log rows or script contents.
use super::{Scan, expand_env, iis::embedded_signer, reg_dword, reg_exists, reg_string, safe_path};
use chrono::{DateTime, Days, NaiveDate, NaiveDateTime, Utc};
use regex::Regex;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::HashSet,
    fs::{self, File, Metadata},
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::LazyLock,
};

use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
};

const MAX_LINE: usize = 65536;
const MIB: u64 = 1024 * 1024;

fn pattern(source: &str) -> Regex {
    regex::RegexBuilder::new(source)
        .case_insensitive(true)
        .build()
        .expect("valid built-in indicator pattern")
}

// Decode a maximum of two levels after separating fields. Query data must
// never turn into a path indicator even if it contains encoded separators.
fn decoded(part: &str) -> Cow<'_, str> {
    let mut text = Cow::Borrowed(part);
    for _ in 0..2 {
        if !text.contains('%') {
            break;
        }
        let mut bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        while let Some((&byte, rest)) = bytes.split_first() {
            if byte == b'%'
                && rest.len() >= 2
                && let (Some(hi), Some(lo)) = (
                    (rest[0] as char).to_digit(16),
                    (rest[1] as char).to_digit(16),
                )
            {
                out.push((hi * 16 + lo) as u8);
                bytes = &rest[2..];
            } else {
                out.push(byte);
                bytes = rest;
            }
        }
        if out.len() == text.len() {
            break;
        }
        text = Cow::Owned(String::from_utf8_lossy(&out).into_owned());
    }
    text
}

fn request_signal(uri: &str, query: &str) -> Option<&'static str> {
    static DOT: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?:^|[/\\])\.{2,}\s*[/\\]"));
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| pattern(r"/\([XS]\("));
    static WINSXS: LazyLock<Regex> = LazyLock::new(|| pattern(r"[/\\]winsxs[/\\]"));
    static QUOTE: LazyLock<Regex> = LazyLock::new(|| pattern(r#"[“”＂"]|%u(?:201c|201d|ff02)"#));
    static BREAK: LazyLock<Regex> =
        LazyLock::new(|| pattern(r"[\r\n\u0085\u2028\u2029]|%u(?:2028|2029)"));
    static VB: LazyLock<Regex> =
        LazyLock::new(|| pattern(r"\bshared\s+sub\s+new\b|#end\s+externalsource\b"));
    static BEGIN_SUB: LazyLock<Regex> = LazyLock::new(|| pattern(r"\bshared\s+sub\b"));
    static END_SUB: LazyLock<Regex> = LazyLock::new(|| pattern(r"\bend\s+sub\b"));
    let (stem, suffix) = uri.split_once('?').unwrap_or((uri, ""));
    // The overwhelming majority of requests need no decoding or regex work.
    if stem.is_ascii() && !stem.contains(['%', '"']) && !stem.contains("..") {
        return None;
    }
    let path = decoded(stem);
    let dot = DOT.is_match(&path);
    let quote = QUOTE.is_match(&path);
    let newline = BREAK.is_match(&path);
    if dot || quote || newline {
        let text = format!("{}?{}&{}", path, decoded(suffix), decoded(query)).replace('+', " ");
        if (quote && newline)
            || VB.is_match(&text)
            || (BEGIN_SUB.is_match(&text) && END_SUB.is_match(&text))
        {
            return Some("路径中存在多项运行时编译异常特征");
        }
        if (dot && TOKEN.is_match(&path)) || ((dot || quote) && WINSXS.is_match(&path)) {
            return Some("异常路径组合特征");
        }
    }
    None
}

// Two forward-only iterators bound the search even on very large pages.
// A namespace, ordinary data binding or decoding alone is not an alert.
fn nearby(text: &str, calls: &Regex, indicators: &Regex) -> bool {
    let mut signals = indicators.find_iter(text).peekable();
    for call in calls.find_iter(text) {
        while let Some(signal) = signals.peek() {
            let start = call.end().min(signal.end());
            let end = call.start().max(signal.start());
            if end <= start || (end - start <= 4 * 384 && text[start..end].chars().count() <= 384) {
                return true;
            }
            if signal.start() > call.end() {
                break;
            }
            signals.next();
        }
        if signals.peek().is_none() {
            break;
        }
    }
    false
}

fn script_signal(text: &str, extension: &str) -> Option<&'static str> {
    static PHP: LazyLock<Regex> =
        LazyLock::new(|| pattern(r"(?:^|[^\w.])(?:eval|system|shell_exec|passthru|exec)\s*\("));
    static JSP: LazyLock<Regex> = LazyLock::new(|| {
        pattern(r"\b(?:Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec|ProcessBuilder)\s*\(")
    });
    static ASP: LazyLock<Regex> = LazyLock::new(|| {
        pattern(r"(?:^|[^\w.])(?:Execute(?:Global)?\s+|Eval\s*\()|\bWScript\.Shell\b")
    });
    static NET: LazyLock<Regex> = LazyLock::new(|| {
        pattern(
            r"\b(?:Process\s*\.\s*Start|ProcessStartInfo|Assembly\s*\.\s*Load(?:File|From)?)\s*\(",
        )
    });
    static INPUT: LazyLock<Regex> = LazyLock::new(|| {
        pattern(
            r"\bRequest\s*(?:[\[(]|\.\s*(?:Form|QueryString|Params|Cookies|Files|InputStream|Item)\b)|\$_(?:POST|REQUEST|GET|COOKIE)\s*\[|\bgetParameter\s*\(",
        )
    });
    static DECODE: LazyLock<Regex> = LazyLock::new(|| {
        pattern(r"\b(?:FromBase64String|base64_decode|GZipStream|gzinflate|CreateDecryptor)\s*\(")
    });
    let calls = match extension {
        ext if ext.starts_with("php") => &PHP,
        "jsp" => &JSP,
        "asp" | "asa" | "cer" => &ASP,
        _ => &NET,
    };
    if nearby(text, calls, &INPUT) {
        Some("脚本执行或程序集加载调用附近出现请求输入，需核对数据流")
    } else if nearby(text, calls, &DECODE) {
        Some("脚本执行或程序集加载调用附近出现解码操作")
    } else {
        None
    }
}

fn open_local(path: &Path) -> anyhow::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(safe_path(path, false)?)?;
    let md = file.metadata()?;
    anyhow::ensure!(md.is_file() && md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0);
    Ok(file)
}

// Only built-in aliases to directories already in scope qualify. Compare the
// reparse data itself, without resolving or opening the target.
fn compatibility_link(roots: &[(PathBuf, String)], area: &str, path: &Path, target: &Path) -> bool {
    let root = |name: &str| roots.iter().find(|(_, n)| n == name).map(|(p, _)| p);
    let Some(base) = root(area) else {
        return false;
    };
    let Some(relative) = path.strip_prefix(base).ok().and_then(Path::to_str) else {
        return false;
    };
    let expected = match (area, relative.to_ascii_lowercase().as_str()) {
        ("ProgramData", "application data") => base.clone(),
        ("ProgramData", "start menu") => base.join(r"Microsoft\Windows\Start Menu"),
        ("ProgramData", "templates") => base.join(r"Microsoft\Windows\Templates"),
        ("ProgramData", "desktop" | "documents" | "favorites") => {
            let Some(public) = root("Public") else {
                return false;
            };
            public.join(relative)
        }
        ("Public", r"documents\my music") => base.join("Music"),
        ("Public", r"documents\my pictures") => base.join("Pictures"),
        ("Public", r"documents\my videos") => base.join("Videos"),
        _ => return false,
    };
    let Some(target) = target.to_str() else {
        return false;
    };
    let target = target.strip_prefix(r"\\?\").unwrap_or(target);
    expected.as_os_str().eq_ignore_ascii_case(target)
}

// Stream directory entries. The recursion limit is 24 for sites, 5 elsewhere,
// and 4 for logs. Count *all* entries towards the budget, even those skipped.
fn walk(
    s: &mut Scan,
    dir: &Path,
    area: &str,
    depth: u8,
    left: &mut u32,
    visit: &mut impl FnMut(&mut Scan, PathBuf, Metadata),
) {
    let Some(reader) = safe_path(dir, false)
        .ok()
        .filter(|p| p.parent().is_some())
        .and_then(|p| fs::read_dir(p).ok())
    else {
        s.gap(area, "读取目录时出错，部分文件未覆盖");
        return;
    };
    for item in reader {
        if s.expired() {
            return;
        }
        if *left == 0 {
            s.gap(area, "达到目录项数量上限");
            return;
        }
        *left -= 1;
        let Ok((entry, md)) = item.and_then(|e| e.metadata().map(|md| (e, md))) else {
            s.gap(area, "读取目录时出错，部分文件未覆盖");
            continue;
        };
        if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            let path = entry.path();
            if matches!(area, "ProgramData" | "Public")
                && md.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0
                && fs::read_link(&path)
                    .is_ok_and(|target| compatibility_link(&s.other_roots, area, &path, &target))
            {
                s.finding_en(
                    "Inventory",
                    "跳过 Windows 兼容性目录联接，目标已在辅助目录扫描范围内",
                    "Skipped a Windows compatibility junction whose target is already in scope.",
                    &path.to_string_lossy(),
                    None,
                    json!({"Area":area}),
                );
            } else {
                s.gap(area, "跳过重解析点");
            }
        } else if md.is_dir() {
            if depth == 0 {
                s.gap(area, "目录超出扫描深度")
            } else {
                walk(s, &entry.path(), area, depth - 1, left, visit)
            }
        } else if md.is_file() {
            visit(s, entry.path(), md)
        }
    }
}

fn inspect_file(
    s: &mut Scan,
    area: &str,
    path: &Path,
    md: &Metadata,
    left: &mut u64,
    seen: &mut HashSet<String>,
) -> anyhow::Result<()> {
    static PAGE: LazyLock<Regex> = LazyLock::new(|| {
        pattern(r"^(?:aspx?|ashx|asmx|asax|ascx|cshtml|vbhtml|php[0-9]*|jsp|cer|asa)$")
    });
    static BINARY: LazyLock<Regex> =
        LazyLock::new(|| pattern(r"^(?:exe|dll|scr|com|hta|ps1|bat|vbs|js|cmd|zip|7z|rar|dmp)$"));
    static DOUBLE: LazyLock<Regex> = LazyLock::new(|| {
        pattern(
            r"\.(?:jpg|jpeg|gif|png|pdf|docx?|xlsx?|txt)\.(?:exe|scr|com|hta|vbs|cmd|bat|ps1|aspx?|ashx|php[0-9]*|jsp)$",
        )
    });
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let ext = path
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let page = PAGE.is_match(&ext);
    if !page && !BINARY.is_match(&ext) && !name.eq_ignore_ascii_case("web.config") {
        return Ok(());
    }
    let written = DateTime::<Utc>::from(md.modified()?);
    let created = md.created().ok().map(DateTime::<Utc>::from);
    let recent = written >= s.since || created.is_some_and(|dt| dt >= s.since);
    if !recent && !(page && area == "Web") {
        return Ok(());
    }
    let path_text = path.to_string_lossy();
    if !seen.insert(path_text.to_lowercase()) {
        return Ok(());
    }
    let mut kind = "Inventory";
    let mut rule = "近期新增或修改的文件，核对发布记录";
    if recent && DOUBLE.is_match(&name) {
        kind = "File";
        rule = "近期文件使用文档或图片后缀加可执行后缀，需核对实际用途";
    }
    let mut digest = None;
    let mut signer = None;
    if page || kind == "File" {
        let n = md.len();
        if n > 8 * MIB || n > *left {
            s.gap(area, "单文件超过 8 MB 或内容预算不足，未读取内容或哈希");
        } else {
            let mut stream = open_local(path)?;
            *left -= n;
            let mut content = vec![0; n as usize];
            stream.read_exact(&mut content)?;
            let after = stream.metadata()?;
            anyhow::ensure!(after.len() == n && after.modified()? == md.modified()?);
            if page {
                let text = encoding_rs::UTF_8.decode(&content).0;
                if let Some(signal) = script_signal(&text, &ext) {
                    kind = "WebShell";
                    rule = signal;
                }
            }
            if kind != "Inventory" || recent {
                digest = Some(hex::encode_upper(Sha256::digest(&content)));
                signer = embedded_signer(path);
            }
        }
    }
    if kind != "Inventory" || recent {
        s.finding(
            kind,
            rule,
            &path_text,
            Some(written),
            json!({
                "Area":area,"Size":md.len(),"CreatedUtc":created,"WrittenUtc":written,
                "SHA256":digest,"EmbeddedSigner":signer
            }),
        );
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Columns {
    date: usize,
    time: usize,
    uri: usize,
    query: Option<usize>,
    status: Option<usize>,
}

impl Columns {
    fn header(line: &str) -> Option<Self> {
        let index = |name: &str| {
            line.split_ascii_whitespace()
                .position(|x| x.eq_ignore_ascii_case(name))
        };
        Some(Self {
            date: index("date")?,
            time: index("time")?,
            uri: index("cs-uri-stem").or_else(|| index("cs-uri"))?,
            query: index("cs-uri-query"),
            status: index("sc-status"),
        })
    }
    fn http_err(fields: &[&str]) -> Option<Self> {
        // HTTPERR versions differ in whether they include cs-version.
        let version = *fields.get(6)?;
        let uri = if version
            .get(..5)
            .is_some_and(|v| v.eq_ignore_ascii_case("http/"))
            || (version == "-" && fields.get(7)?.bytes().all(|b| b.is_ascii_alphabetic()))
        {
            8
        } else {
            7
        };
        Some(Self {
            date: 0,
            time: 1,
            uri,
            query: None,
            status: Some(uri + 1),
        })
    }
}

#[derive(Default)]
struct LogStats {
    lines: u64,
    malformed: u64,
    bytes: u64,
    files: u64,
    days: HashSet<NaiveDate>,
    first: Option<NaiveDateTime>,
    last: Option<NaiveDateTime>,
}

struct Record<'a> {
    utc: NaiveDateTime,
    uri: &'a str,
    query: &'a str,
    status: Option<&'a str>,
}

fn record(line: &str, columns: Option<Columns>, http_err: bool) -> Option<Record<'_>> {
    let fields: Vec<_> = line.split_ascii_whitespace().collect();
    let c = match columns {
        Some(idx) => idx,
        None if http_err => Columns::http_err(&fields)?,
        None => return None,
    };
    let date = NaiveDate::parse_from_str(fields.get(c.date)?, "%F").ok()?;
    let time = chrono::NaiveTime::parse_from_str(fields.get(c.time)?, "%T%.f").ok()?;
    let status = c
        .status
        .and_then(|i| fields.get(i))
        .copied()
        .filter(|st| st.len() == 3 && st.bytes().all(|b| b.is_ascii_digit()));
    Some(Record {
        utc: date.and_time(time),
        uri: fields.get(c.uri)?,
        query: match c.query {
            Some(i) => fields.get(i)?,
            None => "",
        },
        status,
    })
}

fn header_fields(line: &str) -> Option<&str> {
    let line = line.trim_start_matches('\u{feff}');
    line.get(..8)?
        .eq_ignore_ascii_case("#Fields:")
        .then(|| &line[8..])
}

// Read either the whole log or a bounded prefix for the W3C schema and the
// newest tail. Only complete lines are parsed. Never allocate a whole long line.
fn read_log(
    s: &mut Scan,
    area: &str,
    path: &Path,
    remaining: &mut u64,
    stats: &mut LogStats,
) -> anyhow::Result<()> {
    let mut file = open_local(path)?;
    let len = file.metadata()?.len();
    let tail = len > *remaining;
    let mut columns = None;
    let mut n = (*remaining).min(len);
    *remaining -= n;
    stats.bytes += n;
    stats.files += 1;
    if tail {
        s.gap(area, "日志字节预算不足，仅检查文件尾部");
        let prefix_len = 8192.min(n / 4);
        let mut prefix = vec![0; prefix_len as usize];
        file.read_exact(&mut prefix)?;
        for line in String::from_utf8_lossy(&prefix)
            .split_inclusive('\n')
            .filter(|line| line.ends_with('\n'))
        {
            if let Some(names) = header_fields(line) {
                columns = Columns::header(names)
            }
        }
        n -= prefix_len;
        file.seek(SeekFrom::Start(len - n))?;
    }
    let mut input = BufReader::with_capacity(MAX_LINE, file.take(n));
    let mut line = Vec::new();
    let mut skip = tail;
    let mut number = 0u64;
    let http = area == "HTTPERR";
    let (since, until) = (s.since.naive_utc(), s.until.naive_utc());
    while !s.expired() {
        line.clear();
        if (&mut input)
            .take((MAX_LINE + 2) as u64)
            .read_until(b'\n', &mut line)?
            == 0
        {
            break;
        }
        let complete = line.ends_with(b"\n");
        if skip {
            skip = !complete;
            continue;
        }
        number += 1;
        if complete {
            line.pop();
        }
        if line.ends_with(b"\r") {
            line.pop();
        }
        if line.len() > MAX_LINE {
            skip = !complete;
            stats.malformed += 1;
            continue;
        }
        let Ok(line) = std::str::from_utf8(&line) else {
            stats.malformed += 1;
            continue;
        };
        let line = line.trim_start_matches('\u{feff}');
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            if let Some(names) = header_fields(line) {
                columns = Columns::header(names);
                if columns.is_none() {
                    stats.malformed += 1
                }
            }
            continue;
        }
        let Some(row) = record(line, columns, http) else {
            stats.malformed += 1;
            continue;
        };
        if row.utc < since || row.utc > until {
            continue;
        }
        stats.lines += 1;
        stats.days.insert(row.utc.date());
        stats.first = Some(stats.first.map_or(row.utc, |v| v.min(row.utc)));
        stats.last = Some(stats.last.map_or(row.utc, |v| v.max(row.utc)));
        if let Some(rule) = request_signal(row.uri, row.query) {
            let location = if tail {
                "尾部片段".to_string()
            } else {
                format!("行 {number}")
            };
            s.finding(
                "Request",
                rule,
                &format!("{} ({location})", path.display()),
                Some(row.utc.and_utc()),
                json!({"Status":row.status,"Source":area}),
            );
        }
    }
    if input.get_ref().limit() != 0 && !s.expired() {
        s.gap(area, "日志读取中断");
    }
    Ok(())
}

fn log_coverage(s: &mut Scan, area: &str, dir: &Path, stats: &LogStats) {
    let stamp = |dt: NaiveDateTime| dt.format("%F %T").to_string();
    s.push(
        "Logs",
        json!({
            "Type":area,"Directory":dir.to_string_lossy(),"Files":stats.files,"Bytes":stats.bytes,
            "Lines":stats.lines,"Malformed":stats.malformed,"FirstUtc":stats.first.map(stamp),
            "LastUtc":stats.last.map(stamp),"DaysSeen":stats.days.len()
        }),
    );
    if stats.malformed > 0 {
        s.gap(area, "存在过长、缺少字段或不可解析的日志行")
    }
    // HTTP.sys records errors only. A readable error log can legitimately
    // have no entries for any part of the window, including the whole window.
    if area == "HTTPERR" {
        return;
    }
    match (stats.first, stats.last) {
        (Some(first), Some(last)) => {
            if first > (s.since + Days::new(1)).naive_utc()
                || last < (s.until - Days::new(1)).naive_utc()
            {
                s.gap(area, "窗口首日或末日缺少记录，核实留存范围");
            }
        }
        _ => s.gap(area, "回溯窗口内没有可解析记录，无法验证覆盖"),
    }
    let mut day = s.since.date_naive() + Days::new(1);
    while day < s.until.date_naive() {
        if !stats.days.contains(&day) {
            s.gap(area, "窗口内存在整日无记录，需核对日志留存及流量");
            break;
        }
        day = day + Days::new(1);
    }
}

fn logs(s: &mut Scan, area: &str, mut roots: Vec<PathBuf>) {
    let mut left = s.options.max_files;
    let mut remaining = u64::from(s.options.max_log_mb) * MIB;
    let mut seen = HashSet::new();
    roots.sort_by_key(|dir| std::cmp::Reverse(dir.as_os_str().len()));
    for dir in roots {
        if s.expired() {
            return;
        }
        let mut logs = Vec::new();
        walk(s, &dir, area, 4, &mut left, &mut |s, path, md| {
            let ext = path
                .extension()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            if !matches!(ext.as_str(), "log" | "txt" | "gz" | "zip" | "bz2") {
                return;
            }
            let Ok(modified) = md.modified() else {
                s.gap(area, "读取日志失败");
                return;
            };
            if DateTime::<Utc>::from(modified) < s.since
                || !seen.insert(path.to_string_lossy().to_lowercase())
            {
                return;
            }
            if matches!(ext.as_str(), "log" | "txt") {
                logs.push((modified, path))
            } else {
                s.gap(area, "压缩日志未展开")
            }
        });
        logs.sort_unstable_by_key(|entry| std::cmp::Reverse(entry.0));
        let mut stats = LogStats::default();
        for (_, path) in logs {
            if s.expired() {
                break;
            }
            if remaining == 0 {
                s.gap(area, "已达到日志字节上限");
                break;
            }
            if read_log(s, area, &path, &mut remaining, &mut stats).is_err() {
                s.gap(area, "读取日志失败")
            }
        }
        log_coverage(s, area, &dir, &stats);
    }
}

fn http_errors(s: &mut Scan) {
    const KEY: &str = r"SYSTEM\CurrentControlSet\Services\HTTP\Parameters";
    if reg_exists(KEY).is_err() {
        s.gap("HTTPERR", "无法读取自定义日志路径配置")
    }
    if reg_dword(KEY, "EnableErrorLogging") == Some(0) {
        s.gap("HTTPERR", "HTTP 错误日志已关闭");
    }
    let root = match reg_string(KEY, "ErrorLoggingDir") {
        Some(custom) => expand_env(&custom),
        None => Some(s.windows.join(r"System32\LogFiles")),
    };
    if let Some(path) = root
        .and_then(|base| safe_path(&base.join("HTTPERR"), false).ok())
        .filter(|path| path.is_dir())
    {
        logs(s, "HTTPERR", vec![path]);
    } else {
        s.gap("HTTPERR", "没有可读的 HTTPERR 目录")
    }
}

pub(super) fn collect(s: &mut Scan) {
    if s.log_roots.is_empty() && s.data["IISInstalled"] != false {
        s.gap("IISLog", "没有可读的站点日志目录");
    }
    logs(s, "IISLog", s.log_roots.clone());
    if !s.expired() {
        http_errors(s)
    }
    if s.web_roots.is_empty() && s.data["IISInstalled"] != false {
        s.gap("Web", "未定位网站目录");
    }
    let mut entries = s.options.max_files;
    let mut remaining = 128 * MIB;
    let mut seen = HashSet::new();
    let roots = s
        .web_roots
        .iter()
        .cloned()
        .map(|d| (d, "Web".to_owned()))
        .chain(s.other_roots.iter().cloned())
        .collect::<Vec<_>>();
    for (dir, area) in roots {
        if s.expired() {
            break;
        }
        let depth = if area == "Web" { 24 } else { 5 };
        walk(s, &dir, &area, depth, &mut entries, &mut |s, path, md| {
            if inspect_file(s, &area, &path, &md, &mut remaining, &mut seen).is_err() {
                s.gap(&area, "文件无法读取或在采集期间发生变化");
            }
        })
    }
    s.data["ScannedFiles"] = json!(seen.len());
    if s.expired() {
        s.gap("Limit", "达到时间上限，后续采集不完整")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_expected_auxiliary_links_are_inventory() {
        let roots = [
            (PathBuf::from(r"C:\ProgramData"), "ProgramData".into()),
            (PathBuf::from(r"C:\Users\Public"), "Public".into()),
        ];
        let desktop = Path::new(r"C:\ProgramData\Desktop");
        let target = Path::new(r"\\?\C:\Users\Public\DESKTOP");
        assert!(compatibility_link(&roots, "ProgramData", desktop, target));
        assert!(compatibility_link(
            &roots,
            "Public",
            Path::new(r"C:\Users\Public\Documents\My Music"),
            Path::new(r"C:\Users\Public\Music")
        ));
        assert!(!compatibility_link(&roots, "Web", desktop, target));
        assert!(!compatibility_link(
            &roots[..1],
            "ProgramData",
            desktop,
            target
        ));
        assert!(!compatibility_link(
            &roots,
            "ProgramData",
            Path::new(r"C:\ProgramData\Vendor\Desktop"),
            target
        ));
        for other in [r"C:\Elsewhere", r"\\server\share\Desktop", r"..\Desktop"] {
            assert!(!compatibility_link(
                &roots,
                "ProgramData",
                desktop,
                Path::new(other)
            ));
        }
    }

    #[test]
    fn sparse_httperr_is_normal_but_unreadable_or_malformed_logs_are_gaps() {
        use clap::Parser;
        let cmd = crate::Cli::try_parse_from(["x2shell-check", "nemes-local"]).unwrap();
        let crate::Command::NemesLocal(options) = cmd.command else {
            unreachable!()
        };
        let mut scan = Scan::new(options, PathBuf::from(r"C:\Windows"));
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let mut stats = LogStats::default();
        log_coverage(&mut scan, "HTTPERR", dir, &stats);
        let day = (scan.since + Days::new(3)).naive_utc();
        stats.files = 1;
        stats.lines = 1;
        stats.first = Some(day);
        stats.last = Some(day);
        stats.days.insert(day.date());
        log_coverage(&mut scan, "HTTPERR", dir, &stats);
        assert_eq!(scan.data["Gaps"], json!({}));
        assert_eq!(scan.data["Logs"][1]["DaysSeen"], 1);
        log_coverage(&mut scan, "IISLog", dir, &stats);
        assert_eq!(scan.data["GapGuide"][0]["Area"], "IISLog");
        stats.malformed = 1;
        log_coverage(&mut scan, "HTTPERR", dir, &stats);
        assert_eq!(
            scan.data["Gaps"]["HTTPERR | 存在过长、缺少字段或不可解析的日志行"],
            1
        );
        logs(&mut scan, "HTTPERR", vec![dir.join("missing")]);
        assert_eq!(
            scan.data["Gaps"]["HTTPERR | 读取目录时出错，部分文件未覆盖"],
            1
        );
    }

    #[test]
    fn ordinary_queries_and_session_tokens_are_not_path_signals() {
        for uri in [
            "/images/site.png",
            "/(S(example))/page.aspx",
            "/search?q=%22Sample%22%0Atext",
            "/docs?term=shared+sub+new",
            "/search?q=/winsxs/../example",
            "/page%20one.aspx",
        ] {
            assert_eq!(request_signal(uri, ""), None);
        }
        assert_eq!(request_signal("/lookup", "q=%22Sample%22%0Atext"), None);
        assert!(request_signal("/note%22%0Atext", "-").is_some());
        assert_eq!(decoded("a%2520b"), "a b");
        assert_eq!(decoded("bad%ZZ"), "bad%ZZ");
    }

    #[test]
    fn ordered_fields_and_headerless_httperr() {
        let header =
            header_fields("\u{feff}#Fields: time date sc-status cs-uri-stem cs-uri-query").unwrap();
        let columns = Columns::header(header);
        let row = record(
            "13:00:00.007 2026-12-14 400 /test%22 private=sample",
            columns,
            false,
        )
        .unwrap();
        assert_eq!(row.status, Some("400"));
        assert_eq!(row.uri, "/test%22");
        assert_eq!(row.query, "private=sample");
        assert!(record("13:00:00 2026-02-30 400 /test -", columns, false).is_none());
        assert!(record("malformed", columns, false).is_none());
        for version in ["HTTP/1.1 ", "", "- "] {
            let line = format!(
                "2026-12-12 01:02:03 192.0.2.1 1000 192.0.2.2 443 {version}GET /health 200 1 test -"
            );
            let row = record(&line, None, true).unwrap();
            assert_eq!(row.uri, "/health");
            assert_eq!(row.status, Some("200"));
            assert!(record(&line, None, false).is_none());
        }
    }

    #[test]
    fn ordinary_pages_and_isolated_markers_are_not_web_shells() {
        for text in [
            "normal page with Request.Form",
            "System.Web.UI.Page Request.QueryString",
            "Request.Form Eval(\"Title\") Server.Execute(\"other.aspx\")",
            "System.Text.Encoding.UTF8 Convert.FromBase64String(\"text\")",
            "Request.Form and Process.Start documentation",
        ] {
            assert_eq!(script_signal(text, "aspx"), None);
        }
        assert_eq!(
            script_signal("Request.Form Server.Execute(\"file.asp\")", "asp"),
            None
        );
        assert_eq!(script_signal("$_GET['test']", "php"), None);
        assert_eq!(script_signal("getParameter(\"name\")", "jsp"), None);
        let distant = format!("Request.Form{}Process.Start(", " ".repeat(500));
        assert_eq!(script_signal(&distant, "aspx"), None);
        assert!(
            script_signal(
                "Fixture labels only - Request.Form and Process.Start(",
                "aspx"
            )
            .is_some()
        );
    }
}
