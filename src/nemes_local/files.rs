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
pub(super) fn decoded(part: &str) -> Cow<'_, str> {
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

pub(super) fn request_signal(uri: &str, query: &str) -> Option<&'static str> {
    inspect_request(uri, query, false)
}

const FRAMEWORK: &str = "CVE-2026-142748";
const IIS: &str = "CVE-2026-105519";
const REQUEST_FRAMEWORK: &str = "路径中存在多项运行时编译异常特征";
const REQUEST_IIS: &str = "CVE-2026-105519 可疑请求组合，需对照 IIS 错误与授权日志复核";
const REQUEST_BOTH: &str = "同一请求包含两项漏洞相关特征，仅计一次，请复核";
const REQUEST_PATH: &str = "异常路径组合特征";

#[derive(Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    #[default]
    Other,
    Protected,
    Configuration,
}

// These route names are hints, not an ACL. No application configuration or
// response contents are opened, and no requested path is stored.
fn target(path: &str) -> Target {
    static CONFIG: LazyLock<Regex> =
        LazyLock::new(|| pattern(r"(?:^|[/\\])(?:web|machine)\.config$"));
    static PRIVATE: LazyLock<Regex> = LazyLock::new(|| {
        pattern(r"(?:^|[/\\])(?:admin|private|protected|secure|app_data)(?:[/\\]|$)")
    });
    static LOGIN: LazyLock<Regex> = LazyLock::new(|| {
        pattern(r"(?:^|[/\\])(?:login|logon|sign-?in|logout|sign-?out|auth)(?:[/\\.]|$)")
    });
    static PAGE: LazyLock<Regex> = LazyLock::new(|| pattern(r"\.(?:aspx?|ashx|asmx|svc)$"));
    static DIAGNOSTIC: LazyLock<Regex> =
        LazyLock::new(|| pattern(r"(?:^|[/\\])(?:trace|elmah)\.axd$"));
    if CONFIG.is_match(path) {
        return Target::Configuration;
    }
    let leaf = path.rsplit(['/', '\\']).next().unwrap_or_default();
    if DIAGNOSTIC.is_match(path)
        || (PRIVATE.is_match(path)
            && !LOGIN.is_match(path)
            && (!leaf.contains('.') || PAGE.is_match(leaf)))
    {
        return Target::Protected;
    }
    Target::Other
}

#[derive(Default)]
struct RequestMatch {
    rule: Option<&'static str>,
    signal: &'static str,
    target: Target,
}

// Microsoft's broad Sentinel hunt is narrowed to combinations within one
// request. Aggregate weak markers, never alert on a resource handler alone.
static RESOURCE: LazyLock<Regex> = LazyLock::new(|| pattern(r"[/\\]webresource\.axd(?:[/\\?]|$)"));

fn classify_request(uri: &str, query: &str, log_record: bool) -> RequestMatch {
    static DOT: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?:^|[/\\])\.{2,}\s*[/\\]"));
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| pattern(r"/\([XS]\("));
    static COOKIELESS: LazyLock<Regex> = LazyLock::new(|| pattern(r"[/\\]\(x\("));
    static PARENT: LazyLock<Regex> = LazyLock::new(|| pattern(r"[/\\]\.\.(?:[/\\?]|$)"));
    static WINSXS: LazyLock<Regex> = LazyLock::new(|| pattern(r"[/\\]winsxs[/\\]"));
    static QUOTE: LazyLock<Regex> = LazyLock::new(|| pattern(r#"[“”＂"]|%u(?:201c|201d|ff02)"#));
    static BREAK: LazyLock<Regex> =
        LazyLock::new(|| pattern(r"[\r\n\u0085\u2028\u2029]|%u(?:2028|2029)"));
    static VB: LazyLock<Regex> =
        LazyLock::new(|| pattern(r"\bshared\s+sub\s+new\b|#end\s+externalsource\b"));
    static BEGIN_SUB: LazyLock<Regex> = LazyLock::new(|| pattern(r"\bshared\s+sub\b"));
    static END_SUB: LazyLock<Regex> = LazyLock::new(|| pattern(r"\bend\s+sub\b"));
    let mut hit = RequestMatch::default();
    if uri.len() > MAX_LINE || query.len() > MAX_LINE {
        return hit;
    }
    let uri = uri.split_once('#').map_or(uri, |(path, _)| path);
    let (stem, suffix) = uri.split_once('?').unwrap_or((uri, ""));
    if stem.is_ascii()
        && !stem.contains(['%', '"'])
        && !stem.contains("..")
        && !(log_record && (stem.contains('(') || RESOURCE.is_match(stem)))
    {
        return hit;
    }
    let path = decoded(stem);
    let dot = DOT.is_match(&path);
    let quote = QUOTE.is_match(&path);
    let newline = BREAK.is_match(&path);
    let compilation = (quote && newline)
        || (dot && (quote || newline))
        || ((dot || quote || newline) && {
            let text = format!("{}?{}&{}", path, decoded(suffix), decoded(query)).replace('+', " ");
            VB.is_match(&text) || (BEGIN_SUB.is_match(&text) && END_SUB.is_match(&text))
        });
    let mut iis = false;
    if log_record {
        let marker = COOKIELESS.is_match(&path);
        let parent = PARENT.is_match(&path);
        iis = marker && parent;
        if marker || parent {
            hit.signal = "WeakIIS";
        } else if quote || newline {
            hit.signal = "WeakFramework";
        }
        // Only a field carrying request indicators itself may identify a
        // protected target. An unrelated query parameter is never evidence.
        if RESOURCE.is_match(&path) {
            for raw in [suffix, query] {
                for field in decoded(raw).split('&') {
                    let value = field.split_once('=').map_or(field, |(_, v)| v);
                    let has_marker = COOKIELESS.is_match(value);
                    let has_parent = PARENT.is_match(value);
                    if !has_marker && !has_parent {
                        continue;
                    }
                    hit.signal = "WeakIIS";
                    if (marker || has_marker) && (parent || has_parent) {
                        iis = true;
                        hit.target = hit.target.max(target(value));
                    }
                }
            }
        }
    }
    let (signal, rule) = if compilation && iis {
        ("RequestBoth", REQUEST_BOTH)
    } else if iis {
        ("RequestIIS", REQUEST_IIS)
    } else if compilation {
        ("RequestFramework", REQUEST_FRAMEWORK)
    } else if (dot && TOKEN.is_match(&path)) || ((dot || quote) && WINSXS.is_match(&path)) {
        ("RequestFramework", REQUEST_PATH)
    } else {
        return hit;
    };
    hit.rule = Some(rule);
    hit.signal = signal;
    if log_record {
        hit.target = hit.target.max(target(&path));
    }
    hit
}

pub(super) fn hunt_signal(uri: &str, query: &str) -> &'static str {
    classify_request(uri, query, true).signal
}

fn inspect_request(uri: &str, query: &str, log_record: bool) -> Option<&'static str> {
    classify_request(uri, query, log_record).rule
}

// Two forward-only iterators bound the search even on very large pages.
// A namespace, ordinary data binding or decoding alone is not an alert.
fn nearby(text: &str, calls: &Regex, indicators: &Regex) -> Option<usize> {
    let mut signals = indicators.find_iter(text).peekable();
    for call in calls.find_iter(text) {
        while let Some(signal) = signals.peek() {
            let start = call.end().min(signal.end());
            let end = call.start().max(signal.start());
            if end <= start || (end - start <= 4 * 384 && text[start..end].chars().count() <= 384) {
                let offset = call.start() + call.as_str().len() - call.as_str().trim_start().len();
                return Some(offset);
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
    None
}

// Mask non-code without shifting byte offsets. Keep server blocks separate:
// a call in one block and input printed elsewhere are not a single signal.
fn mask_code(code: &str, vb: bool, php: bool) -> String {
    static CS: LazyLock<Regex> = LazyLock::new(|| {
        pattern(concat!(
            r#"(?s)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\\r\n])*'|//[^\r\n]*|/\*.*?(?:\*/|\z)|"#,
            r"@\*.*?(?:\*@|\z)|<!--.*?(?:-->|\z)|<%--.*?(?:--%>|\z))"
        ))
    });
    static VB: LazyLock<Regex> = LazyLock::new(|| {
        pattern(
            r#"(?ms)"(?:[^"\r\n]|"")*"|'[^\r\n]*|^[ \t]*rem\b[^\r\n]*|@\*.*?(?:\*@|\z)|<!--.*?(?:-->|\z)|<%--.*?(?:--%>|\z)"#,
        )
    });
    static HASH: LazyLock<Regex> = LazyLock::new(|| pattern(r"#[^\r\n]*"));
    let mut out = code.as_bytes().to_owned();
    for m in (if vb { &VB } else { &CS }).find_iter(code) {
        out[m.range()].fill(b' ');
    }
    let clean = String::from_utf8(out).expect("whole UTF-8 matches were masked");
    if php {
        HASH.replace_all(&clean, |m: &regex::Captures<'_>| " ".repeat(m[0].len()))
            .into_owned()
    } else {
        clean
    }
}

fn script_signal(text: &str, extension: &str) -> Option<(&'static str, usize)> {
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
    if !calls.is_match(text) || !(INPUT.is_match(text) || DECODE.is_match(text)) {
        return None;
    }
    static VB_LANG: LazyLock<Regex> =
        LazyLock::new(|| pattern(r#"\blanguage\s*=\s*["']?vb(?:script)?\b"#));
    let vb = matches!(extension, "asp" | "asa" | "cer" | "vbhtml") || VB_LANG.is_match(text);
    let php = extension.starts_with("php");
    let inspect = |start: usize, end: usize| {
        let clean = mask_code(&text[start..end], vb, php);
        let (rule, at) = if let Some(at) = nearby(&clean, calls, &INPUT) {
            ("脚本执行或程序集加载调用附近出现请求输入，需核对数据流", at)
        } else {
            (
                "脚本执行或程序集加载调用附近出现解码操作",
                nearby(&clean, calls, &DECODE)?,
            )
        };
        Some((
            rule,
            1 + text[..start + at].bytes().filter(|&c| c == b'\n').count(),
        ))
    };
    // Handler and service files may contain inline source after the directive.
    if matches!(extension, "ashx" | "asmx") {
        static DIRECTIVE: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?s)\A\s*<%@.*?%>"));
        return inspect(DIRECTIVE.find(text).map_or(0, |m| m.end()), text.len());
    }
    static BLOCK: LazyLock<Regex> = LazyLock::new(|| {
        pattern(concat!(
            r"(?s)<%--.*?(?:--%>|\z)|<%@.*?(?:%>|\z)|<%(.*?)(?:%>|\z)|",
            r#"<script\b[^>]*\brunat\s*=\s*["']?server\b[^>]*>(.*?)(?:</script\s*>|\z)"#
        ))
    });
    static PHP_BLOCK: LazyLock<Regex> =
        LazyLock::new(|| pattern(r"(?s)<\?(?:php\b|=)(.*?)(?:\?>|\z)"));
    for region in (if php { &PHP_BLOCK } else { &BLOCK }).captures_iter(text) {
        if let Some(part) = region.get(1).or_else(|| region.get(2))
            && let Some(signal) = inspect(part.start(), part.end())
        {
            return Some(signal);
        }
    }
    // Razor can be entirely server-side. Require a Razor marker even on
    // pages with no HTML tags, as ordinary .aspx text is still just text.
    if matches!(extension, "cshtml" | "vbhtml") {
        static RAZOR: LazyLock<Regex> = LazyLock::new(|| {
            pattern(
                r"(?s)@\*.*?(?:\*@|\z)|(@\{.*?(?:\}|\z)|@code\b.*?(?:\bend\s+code\b|\z)|@[\w(][^<\r\n]*)",
            )
        });
        return RAZOR
            .captures_iter(text)
            .filter_map(|r| r.get(1))
            .find_map(|part| inspect(part.start(), part.end()));
    }
    None
}

pub(super) fn open_local(path: &Path) -> anyhow::Result<File> {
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

#[derive(Default)]
struct WalkBudget {
    entries: u32,
    covered_roots: HashSet<String>,
    overlapped: bool,
}

// Stream directory entries. The recursion limit is 24 for sites, 5 elsewhere,
// and 4 for logs. Count *all* entries towards the budget, even those skipped.
fn walk(
    s: &mut Scan,
    dir: &Path,
    area: &str,
    depth: u8,
    budget: &mut WalkBudget,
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
        if budget.entries == 0 {
            s.gap(area, "达到目录项数量上限");
            return;
        }
        budget.entries -= 1;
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
            if !budget.covered_roots.is_empty()
                && budget
                    .covered_roots
                    .contains(&entry.path().to_string_lossy().to_lowercase())
            {
                budget.overlapped = true;
            } else if depth == 0 {
                s.gap(area, "目录超出扫描深度")
            } else {
                walk(s, &entry.path(), area, depth - 1, budget, visit)
            }
        } else if md.is_file() {
            visit(s, entry.path(), md)
        }
    }
}

// Microsoft Security Blog, 2026-12-11, Indicators of compromise (two loaders,
// two propagation components). Exact content hashes only, never file names.
fn malicious_hash(digest: &str) -> bool {
    const SHA256: [&str; 4] = [
        "3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647",
        "9a58148e4e1c76300bfb963558d0c8a66bee0a7f8a724ec91b6b3b05c0081b83",
        "02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41",
        "31ded54b265bfca16fcf092de87066e39c57c492a80ad967b5d4cc21998c7ac3",
    ];
    SHA256.iter().any(|hash| digest.eq_ignore_ascii_case(hash))
}

fn compiled_signal(xml: &str) -> anyhow::Result<bool> {
    let doc = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 65_536,
            ..Default::default()
        },
    )?;
    let root = doc.root_element();
    if !root.has_tag_name("preserve") {
        return Ok(false);
    }
    let path = root.attribute("virtualPath").unwrap_or_default();
    anyhow::ensure!(path.len() <= MAX_LINE);
    Ok(request_signal(path, "").is_some())
}

fn count_coverage(s: &mut Scan, name: &str, amount: u64) {
    let counter = &mut s.data["FileCoverage"][name];
    *counter = json!(counter.as_u64().unwrap_or_default() + amount);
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
    static INVENTORY: LazyLock<Regex> =
        LazyLock::new(|| pattern(r"^(?:hta|ps1|bat|vbs|js|cmd|zip|7z|rar|dmp)$"));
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
    let compiled = ext == "compiled" && matches!(area, "Web" | "Temp");
    let program = matches!(ext.as_str(), "exe" | "dll" | "com" | "scr" | "bin" | "tmp");
    if !page
        && !program
        && !compiled
        && !INVENTORY.is_match(&ext)
        && !name.eq_ignore_ascii_case("web.config")
    {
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
    let mut signal_line = None;
    if page || compiled || program || kind == "File" {
        let n = md.len();
        if n > 8 * MIB && program && kind == "Inventory" {
            count_coverage(s, "ExcludedBySize", 1);
            rule = "近期程序超过 8 MB，未计算 SHA-256";
        } else if n > 8 * MIB || n > *left {
            let counter = if n > 8 * MIB {
                "OversizedContent"
            } else {
                "SkippedByBudget"
            };
            count_coverage(s, counter, 1);
            s.gap(area, "单文件超过 8 MB 或内容预算不足，未读取内容或哈希");
        } else {
            let mut stream = open_local(path)?;
            anyhow::ensure!(stream.metadata()?.len() == n);
            *left -= n;
            let mut content = vec![0; n as usize];
            stream.read_exact(&mut content)?;
            let after = stream.metadata()?;
            anyhow::ensure!(after.len() == n && after.modified()? == md.modified()?);
            let hash = hex::encode_upper(Sha256::digest(&content));
            count_coverage(s, "Hashed", 1);
            if malicious_hash(&hash) {
                kind = "MaliciousFile";
                rule = "文件 SHA-256 与微软公布的 NemesIIS 相关恶意文件完全匹配";
            } else if compiled {
                let (xml, _, bad) = encoding_rs::UTF_8.decode(&content);
                anyhow::ensure!(!bad);
                if compiled_signal(&xml)? {
                    kind = "File";
                    rule = "ASP.NET 编译元数据中的虚拟路径出现多项异常特征";
                } else {
                    rule = "近期 ASP.NET 编译元数据，供核对部署记录";
                }
            } else if page {
                let text = encoding_rs::UTF_8.decode(&content).0;
                if let Some((signal, line)) = script_signal(&text, &ext) {
                    kind = "WebShell";
                    rule = signal;
                    signal_line = Some(line);
                }
            }
            if kind != "MaliciousFile" && s.iocs.has_hash(&hash) {
                super::exposure::hit(s);
                if kind == "Inventory" {
                    let details = json!({"Signal":"CustomIOC","IocSource":"ioc-sha256.txt",
                        "Area":area,"Size":md.len(),"WrittenUtc":written,"CreatedUtc":created,"SHA256":hash});
                    s.finding_en(
                        "File",
                        "文件 SHA-256 命中本地情报，请复核文件来源",
                        "The file SHA-256 matched a local indicator. Review its origin.",
                        &path_text,
                        Some(written),
                        details,
                    );
                    return Ok(());
                }
            }
            if kind != "Inventory" || recent {
                digest = Some(hash);
                if program && content.starts_with(b"MZ") && kind != "Inventory" {
                    signer = safe_path(path, false)
                        .ok()
                        .and_then(|p| embedded_signer(&p));
                }
            }
        }
    }
    if kind != "Inventory" || recent {
        let mut details = json!({
            "Area":area,"Size":md.len(),"CreatedUtc":created,"WrittenUtc":written,
            "SHA256":digest,"EmbeddedSigner":signer
        });
        if kind == "MaliciousFile" {
            details["IocSource"] = json!("Microsoft");
        } else if digest.as_deref().is_some_and(|hash| s.iocs.has_hash(hash)) {
            details["IocSource"] = json!("ioc-sha256.txt");
        }
        if kind == "File" && compiled {
            details["Signal"] = json!("Compiled");
            details["CVE"] = json!(FRAMEWORK);
        }
        if let Some(line) = signal_line {
            details["SignalLine"] = json!(line);
        }
        s.finding(kind, rule, &path_text, Some(written), details);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Columns {
    width: Option<usize>,
    date: usize,
    time: usize,
    uri: usize,
    query: Option<usize>,
    status: Option<usize>,
    substatus: Option<usize>,
    method: Option<usize>,
    user: Option<usize>,
    missing_query: bool,
}

impl Columns {
    fn header(line: &str) -> Option<Self> {
        let mut names = std::collections::HashMap::new();
        for (i, name) in line.split_ascii_whitespace().enumerate() {
            if names.insert(name.to_ascii_lowercase(), i).is_some() {
                return None;
            }
        }
        let index = |name: &str| names.get(name).copied();
        let stem = index("cs-uri-stem");
        let query = index("cs-uri-query");
        let full_uri = index("cs-uri");
        Some(Self {
            width: Some(names.len()),
            date: index("date")?,
            time: index("time")?,
            uri: if query.is_some() {
                stem.or(full_uri)?
            } else {
                full_uri.or(stem)?
            },
            query,
            status: index("sc-status"),
            substatus: index("sc-substatus"),
            method: index("cs-method"),
            user: index("cs-username"),
            missing_query: full_uri.is_none() && query.is_none(),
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
            width: None,
            date: 0,
            time: 1,
            uri,
            query: None,
            status: Some(uri + 1),
            substatus: None,
            method: None,
            user: None,
            missing_query: false,
        })
    }
}

#[derive(Default)]
struct LogStats {
    lines: u64,
    missing_query: u64,
    missing_auth: u64,
    weak_framework: u64,
    weak_iis: u64,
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
    substatus: Option<&'a str>,
    get: Option<bool>,
    anonymous: Option<bool>,
}

fn record(line: &str, columns: Option<Columns>, http_err: bool) -> Option<Record<'_>> {
    let fields: Vec<_> = line.split_ascii_whitespace().collect();
    let c = match columns {
        Some(idx) => idx,
        None if http_err => Columns::http_err(&fields)?,
        None => return None,
    };
    if c.width.is_some_and(|width| width != fields.len()) {
        return None;
    }
    let uri = *fields.get(c.uri)?;
    // HTTP.sys can record a connection timeout without a request URI.
    if !http_err && uri == "-" {
        return None;
    }
    let date = NaiveDate::parse_from_str(fields.get(c.date)?, "%F").ok()?;
    let time = chrono::NaiveTime::parse_from_str(fields.get(c.time)?, "%T%.f").ok()?;
    let status = match c.status {
        Some(i) => match *fields.get(i)? {
            "-" if http_err => None,
            value if value.len() == 3 && value.bytes().all(|b| b.is_ascii_digit()) => Some(value),
            _ => return None,
        },
        None => None,
    };
    let substatus = match c.substatus {
        Some(i) => match *fields.get(i)? {
            "-" => None,
            value if value.len() <= 5 && value.bytes().all(|b| b.is_ascii_digit()) => Some(value),
            _ => return None,
        },
        None => None,
    };
    Some(Record {
        utc: date.and_time(time),
        uri,
        query: match c.query {
            Some(i) => fields.get(i)?,
            None => "",
        },
        status,
        substatus,
        get: c
            .method
            .and_then(|i| fields.get(i))
            .filter(|&&m| m != "-")
            .map(|m| m.eq_ignore_ascii_case("GET")),
        anonymous: c.user.and_then(|i| fields.get(i)).map(|&name| name == "-"),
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
    let mut schema = super::hunt::Schema::default();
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
                schema.header(names);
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
        .filter(|&n| !http && n > 0);
    if !http {
        s.hunt.local_file();
    }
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
                schema.header(names);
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
        if !http && columns.is_some_and(|c| c.missing_query) {
            stats.missing_query += 1;
        }
        stats.days.insert(row.utc.date());
        stats.first = Some(stats.first.map_or(row.utc, |v| v.min(row.utc)));
        stats.last = Some(stats.last.map_or(row.utc, |v| v.max(row.utc)));
        let hit = classify_request(row.uri, row.query, true);
        // Weak marker counts describe physical lines in this log. Only deduplicate
        // actual request findings and the cross-source timeline.
        let duplicate = !http && schema.duplicate(s, line, row.utc.and_utc(), site, hit.signal);
        if let Some(rule) = hit.rule {
            if duplicate {
                continue;
            }
            let mut details = json!({"Status":row.status,"SubStatus":row.substatus,"Source":area,"Signal":hit.signal});
            if let Some(site_id) = site {
                details["SiteId"] = json!(site_id);
            }
            match hit.signal {
                "RequestIIS" => details["CVE"] = json!(IIS),
                "RequestFramework" => details["CVE"] = json!(FRAMEWORK),
                _ => {}
            }
            // HTTPERR records are generated by HTTP.sys and do not establish
            // application access. A 2xx response alone never proves disclosure.
            if !http && (hit.signal != "RequestFramework" || hit.target != Target::Other) {
                if row.anonymous.is_none() || row.get.is_none() || row.status.is_none() {
                    stats.missing_auth += 1;
                    details["AuthUnavailable"] = json!(true);
                }
                if row.get == Some(true)
                    && matches!(row.status, Some("200" | "206"))
                    && matches!(row.substatus, None | Some("0"))
                    && hit.target != Target::Other
                {
                    if row.anonymous == Some(true) {
                        details["AuthAnomaly"] = json!(true);
                    }
                    if hit.target == Target::Configuration {
                        details["KeyExposure"] = json!(true);
                    }
                }
            }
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
                details,
            );
        } else if hit.signal == "WeakFramework" {
            stats.weak_framework += 1;
        } else if hit.signal == "WeakIIS" {
            stats.weak_iis += 1;
        }
    }
    if input.get_ref().limit() != 0 && !s.expired() {
        s.gap(area, "日志读取中断");
    }
    Ok(())
}

fn log_coverage(s: &mut Scan, area: &str, dir: &Path, stats: &LogStats) {
    let stamp = |dt: NaiveDateTime| dt.format("%F %T").to_string();
    count_coverage(s, "MissingQueryField", stats.missing_query);
    s.push(
        "Logs",
        json!({
            "Type":area,"Directory":dir.to_string_lossy(),"Files":stats.files,"Bytes":stats.bytes,
            "Lines":stats.lines,"Malformed":stats.malformed,"FirstUtc":stats.first.map(stamp),
            "LastUtc":stats.last.map(stamp),"DaysSeen":stats.days.len(),
            "MissingQueryField":stats.missing_query, "MissingAuthField":stats.missing_auth,
            "WeakFramework":stats.weak_framework, "WeakIIS":stats.weak_iis
        }),
    );
    if stats.missing_auth > 0 {
        s.gap(
            "AuthScope",
            "可疑请求缺少 W3C 用户、方法或状态字段，无法核实授权情况",
        );
    }
    for (signal, occurrences, rule) in [
        (
            "WeakFramework",
            stats.weak_framework,
            "请求路径包含孤立引号或分隔符，仅汇总，不判为攻击",
        ),
        (
            "WeakIIS",
            stats.weak_iis,
            "请求包含单一会话或路径特征，仅汇总，不判为攻击",
        ),
    ] {
        if occurrences > 0 {
            s.finding(
                "Inventory",
                rule,
                &dir.to_string_lossy(),
                None,
                json!({"Signal":signal,"Occurrences":occurrences,"Source":area}),
            );
        }
    }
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
    static SITE_DIR: LazyLock<Regex> = LazyLock::new(|| pattern(r"^W3SVC[0-9]+$"));
    let mut budget = WalkBudget {
        entries: s.options.max_files,
        ..Default::default()
    };
    let mut remaining = u64::from(s.options.max_log_mb) * MIB;
    roots.sort_by_key(|dir| std::cmp::Reverse(dir.as_os_str().len()));
    for dir in roots {
        if s.expired() {
            return;
        }
        let key = dir.to_string_lossy().to_lowercase();
        if budget.covered_roots.contains(&key) {
            continue;
        }
        let mut logs = Vec::new();
        budget.overlapped = false;
        let mut own_logs = false;
        walk(s, &dir, area, 4, &mut budget, &mut |s, path, md| {
            let ext = path
                .extension()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            if !matches!(ext.as_str(), "log" | "txt" | "gz" | "zip" | "bz2") {
                return;
            }
            own_logs = true;
            let Ok(modified) = md.modified() else {
                s.gap(area, "读取日志失败");
                return;
            };
            if DateTime::<Utc>::from(modified) < s.since {
                return;
            }
            if matches!(ext.as_str(), "log" | "txt") {
                logs.push((modified, path))
            } else if area == "IISLog" && ext == "gz" {
                // Read as supplemental evidence. Never count compressed files
                // as part of the primary W3C retention/continuity check.
                s.hunt.archive(path);
                s.gap_en(
                    area,
                    "GZ 仅用于补充分析，不计入 W3C 连续覆盖",
                    "GZ logs are supplemental and do not establish continuous W3C coverage.",
                );
            } else {
                s.gap(area, "压缩日志未展开")
            }
        });
        budget.covered_roots.insert(key);
        // A containing directory adds no coverage requirement when all
        // its logs were scanned by child roots. IIS sites remain independent.
        if budget.overlapped
            && !own_logs
            && !SITE_DIR.is_match(&dir.file_name().unwrap_or_default().to_string_lossy())
        {
            continue;
        }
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
    let mut entries = WalkBudget {
        entries: s.options.max_files,
        ..Default::default()
    };
    let mut remaining = 128 * MIB;
    let mut seen = HashSet::new();
    let mut roots = s
        .web_roots
        .iter()
        .cloned()
        .map(|d| (d, "Web".to_owned()))
        .collect::<Vec<_>>();
    if s.data["IISInstalled"] == true && !s.expired() {
        for tree in ["Framework", "Framework64"] {
            for version in ["v2.0.50727", "v4.0.30319"] {
                let cache = s
                    .windows
                    .join("Microsoft.NET")
                    .join(tree)
                    .join(version)
                    .join("Temporary ASP.NET Files");
                match safe_path(&cache, true) {
                    Ok(path) if matches!(path.try_exists(), Ok(false)) => (),
                    Ok(path) if path.is_dir() => roots.push((path, "Temp".to_owned())),
                    _ => s.gap(
                        "Temp",
                        "目录不可访问、为盘根、非本地固定盘或含重解析点，已跳过",
                    ),
                }
            }
        }
    }
    roots.extend(s.other_roots.iter().cloned());
    s.data["OtherRoots"] = json!(
        roots
            .iter()
            .filter(|(_, area)| area != "Web")
            .map(|(dir, _)| dir.to_string_lossy())
            .collect::<Vec<_>>()
    );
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
        let mut scan = Scan::new(Default::default(), PathBuf::from(r"C:\Windows"));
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
    fn log_parent_is_not_an_extra_site_but_empty_siblings_are() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().to_owned();
        let site = root.join("W3SVC1");
        let empty = root.join("W3SVC2");
        fs::create_dir(&site).unwrap();
        fs::create_dir(&empty).unwrap();
        let stamp = (Utc::now() - chrono::Duration::minutes(1)).format("%F %T");
        fs::write(
            site.join("requests.log"),
            format!("#Fields: date time cs-uri-stem cs-uri-query sc-status sc-substatus\n{stamp} /note%22%0Atext private=redact-me 400 3\n#Fields: date time cs-uri-stem\n{stamp} /health\n"),
        ).unwrap();
        for (has_empty_site, expected_rows) in [(false, 1), (true, 2)] {
            let mut scan = Scan::new(Default::default(), PathBuf::from(r"C:\Windows"));
            scan.since = scan.until - Days::new(1);
            let mut roots = vec![root.clone(), site.clone()];
            if has_empty_site {
                roots.push(empty.clone());
            }
            logs(&mut scan, "IISLog", roots);
            assert_eq!(scan.data["Gaps"] != json!({}), has_empty_site);
            assert_eq!(scan.data["Logs"].as_array().unwrap().len(), expected_rows);
            assert_eq!(scan.data["Counts"]["Request"], 1);
            assert_eq!(scan.data["Findings"][0]["Details"]["SiteId"], 1);
            assert_eq!(scan.data["FileCoverage"]["MissingQueryField"], 1);
            assert_eq!(scan.data["Findings"][0]["Details"]["SubStatus"], "3");
            assert!(!scan.data["Findings"].to_string().contains("redact-me"));
        }
    }

    #[test]
    fn custom_hash_is_an_unattributed_review_item_only() {
        let mut scan = Scan::new(Default::default(), PathBuf::from(r"C:\Windows"));
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("safe.bin");
        let content = b"Known benign data for test";
        fs::write(&path, content).unwrap();
        scan.iocs
            .read("sha256", &hex::encode(Sha256::digest(content)));
        let mut left = MIB;
        inspect_file(
            &mut scan,
            "Temp",
            &path,
            &fs::metadata(&path).unwrap(),
            &mut left,
            &mut HashSet::new(),
        )
        .unwrap();
        let details = &scan.data["Findings"][0]["Details"];
        assert_eq!(details["Signal"], "CustomIOC");
        assert_eq!(details["IocSource"], "ioc-sha256.txt");
        assert!(details["CVE"].is_null());
        assert_eq!(scan.data["IocSummary"]["Hits"], 1);
        assert_eq!(scan.data["Counts"]["File"], 1);
        assert_eq!(scan.data["Counts"]["MaliciousFile"], 0);
    }

    #[test]
    fn distinguish_program_exclusions_from_lost_content_coverage() {
        let temp = tempfile::tempdir().unwrap();
        let mut scan = Scan::new(Default::default(), PathBuf::from(r"C:\Windows"));
        let mut left = 10;
        let mut seen = HashSet::new();
        for (name, size) in [
            ("large.dll", 8 * MIB + 1),
            ("large.aspx", 8 * MIB + 1),
            ("small.dll", 5),
            ("more.dll", 8),
        ] {
            let path = temp.path().join(name);
            File::create(&path).unwrap().set_len(size).unwrap();
            inspect_file(
                &mut scan,
                "Web",
                &path,
                &fs::metadata(&path).unwrap(),
                &mut left,
                &mut seen,
            )
            .unwrap();
            if name == "large.dll" {
                assert_eq!(scan.data["Gaps"], json!({}));
            }
        }
        assert_eq!(left, 5);
        assert_eq!(scan.data["FileCoverage"]["Hashed"], 1);
        assert_eq!(scan.data["FileCoverage"]["ExcludedBySize"], 1);
        assert_eq!(scan.data["FileCoverage"]["OversizedContent"], 1);
        assert_eq!(scan.data["FileCoverage"]["SkippedByBudget"], 1);
        assert_eq!(
            scan.data["Gaps"]["Web | 单文件超过 8 MB 或内容预算不足，未读取内容或哈希"],
            2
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
            "/help#note%22%0Atext",
            "/manual/%22quoted",
            "/readme/%0A",
            "/search?q=%2522note%250Atext",
        ] {
            assert_eq!(request_signal(uri, ""), None);
        }
        assert_eq!(request_signal("/lookup", "q=%22Sample%22%0Atext"), None);
        assert_eq!(request_signal("/lookup", "q=/winsxs/../notes"), None);
        assert!(request_signal("/note%2522%250Atext", "-").is_some());
        assert_eq!(request_signal(&"x".repeat(MAX_LINE + 1), ""), None);
        assert!(request_signal("/note%22%0Atext", "-").is_some());
        assert_eq!(decoded("a%2520b"), "a b");
        assert_eq!(decoded("bad%ZZ"), "bad%ZZ");
    }

    #[test]
    fn iis_log_correlations_require_more_than_a_handler_or_a_session() {
        let handler = "/assets/WebResource.axd";
        for (stem, query) in [
            (handler, "d=data&t=987"),
            (handler, "test=/(X(label"),
            (handler, "folder=/../"),
            (handler, "test=/(X(label&folder=/../"),
            ("/(X(ordinary))/WebResource.axd", "d=data&t=987"),
            ("/lookup", "text=/WebResource.axd/(X(label/../"),
            ("/assets/otherWebResource.axd", "test=/(X(label/../"),
            ("/normal.aspx", "text=%22Sample%22%0Atext"),
        ] {
            assert_eq!(inspect_request(stem, query, true), None);
        }
        // Inert, incomplete markers in synthetic log fields only.
        let text = "test=/(x(label/%252E%252E/";
        let rule = inspect_request(handler, text, true).unwrap();
        assert!(rule.contains("CVE-2026-105519"));
        let full = format!("{handler}?{text}");
        assert_eq!(inspect_request(&full, "", true), Some(rule));
        assert_eq!(request_signal(&full, ""), None);
        assert_eq!(inspect_request("/(X(label/..", "fixture", true), Some(rule));
    }

    #[test]
    fn log_classification_scopes_overlap_and_sensitive_parameters() {
        // Inert labels in local fixtures, never sent to a server.
        let mixed = classify_request("/(X(label/../note%22%0Atext", "", true);
        assert_eq!(mixed.signal, "RequestBoth");
        assert_eq!(mixed.rule, Some(REQUEST_BOTH));
        assert_eq!(
            classify_request("/note%22%0Atext", "", true).signal,
            "RequestFramework"
        );
        let handler = "/assets/WebResource.axd";
        let ordinary = classify_request(handler, "d=data&t=1", true);
        assert!(ordinary.signal.is_empty());
        for (params, target) in [
            ("text=/(X(label/../data&term=/web.config", Target::Other),
            ("text=/(X(label/../admin/signin.aspx", Target::Other),
            ("text=/(X(label/../admin/images/logo.png", Target::Other),
            ("text=/(X(label/../private/month.aspx", Target::Protected),
            ("text=/(X(label/../web.config.bak", Target::Other),
            ("text=/(X(label/../web.config", Target::Configuration),
        ] {
            let row = classify_request(handler, params, true);
            assert_eq!(row.signal, "RequestIIS");
            assert!(row.target == target);
        }
        assert_eq!(
            classify_request("/note%22", "", true).signal,
            "WeakFramework"
        );
        assert_eq!(
            classify_request("/manual/../site", "", true).signal,
            "WeakIIS"
        );
    }

    #[test]
    fn auth_review_requires_a_suspicious_request_and_anonymous_access() {
        let temp = tempfile::tempdir().unwrap();
        let mut scan = Scan::new(Default::default(), PathBuf::from(r"C:\Windows"));
        scan.since = scan.until - Days::new(1);
        let stamp = (scan.until - chrono::Duration::minutes(1)).format("%F %T");
        let mut body = String::from(
            "#Fields: date time cs-method cs-username cs-uri-stem cs-uri-query sc-status sc-substatus\n",
        );
        for row in [
            "GET - /admin/signin.aspx - 200 0",
            "GET - /admin/home.aspx - 200 0",
            "GET - /assets/WebResource.axd d=normal 200 0",
            "GET - /machine.config - 200 0",
            "GET - /note%22 - 200 0",
            "GET - /note%22 - 200 0",
            "GET - /manual/../site - 200 0",
            "GET - /admin/note%22%0Atext - 200 0",
            "GET - /admin/note%22%0Atext - 200 0",
            "GET redact-user /admin/note%22%0Atext - 200 0",
            "GET - /note%22%0Atext/web.config - 403 0",
            "HEAD - /note%22%0Atext/web.config - 200 0",
            "GET - /note%22%0Atext/web.config - 200 1",
            "GET - /WebResource.axd test=/(X(redact-param/../machine.config 206 0",
            "GET - /(X(label/../note%22%0Atext - 200 0",
        ] {
            body.push_str(&format!("{stamp} {row}\n"));
        }
        body.push_str(&format!("#Fields: date time cs-method cs-uri-stem sc-status\n{stamp} GET /admin/note%22%0Atext 200\n"));
        fs::write(temp.path().join("review.log"), body).unwrap();
        logs(&mut scan, "IISLog", vec![temp.path().to_owned()]);
        let rows = scan.data["Findings"].as_array().unwrap();
        assert_eq!(scan.data["Counts"]["Request"], 8);
        assert_eq!(scan.data["Counts"]["Inventory"], 2);
        assert_eq!(scan.data["Counts"]["Incident"], 0);
        assert_eq!(rows[0]["Details"]["AuthAnomaly"], true);
        for row in &rows[1..=4] {
            assert!(row["Details"]["AuthAnomaly"].is_null());
            assert!(row["Details"]["KeyExposure"].is_null());
        }
        let config = &rows[5]["Details"];
        assert_eq!(config["CVE"], IIS);
        assert_eq!(config["AuthAnomaly"], true);
        assert_eq!(config["KeyExposure"], true);
        assert_eq!(rows[6]["Details"]["Signal"], "RequestBoth");
        assert_eq!(rows[7]["Details"]["AuthUnavailable"], true);
        assert!(rows[7]["Details"]["AuthAnomaly"].is_null());
        assert_eq!(scan.data["Logs"][0]["WeakFramework"], 2);
        assert_eq!(rows[8]["Details"]["Occurrences"], 2);
        assert_eq!(rows[9]["Details"]["Occurrences"], 1);
        assert_eq!(scan.data["Logs"][0]["MissingAuthField"], 1);
        assert_eq!(scan.data["GapGuide"][0]["Area"], "AuthScope");
        assert!(!scan.data["Findings"].to_string().contains("redact-"));
    }

    #[test]
    fn iis_log_preserves_only_request_location_and_status() {
        let temp = tempfile::tempdir().unwrap();
        let mut scan = Scan::new(Default::default(), PathBuf::from(r"C:\Windows"));
        let stamp = (scan.until - chrono::Duration::minutes(1)).format("%F %T");
        fs::write(
            temp.path().join("sample.log"),
            format!("#Fields: date time cs-uri-stem cs-uri-query sc-status\n{stamp} /WebResource.axd d=ordinary 200\n{stamp} /WebResource.axd test=/(X(redact-me/../ 200\n"),
        ).unwrap();
        logs(&mut scan, "IISLog", vec![temp.path().to_owned()]);
        assert_eq!(scan.data["Counts"]["Request"], 1);
        assert_eq!(scan.data["Counts"]["Incident"], 0);
        assert_eq!(scan.data["Findings"][0]["Details"]["Status"], "200");
        assert!(
            scan.data["Findings"][0]["Rule"]
                .as_str()
                .unwrap()
                .contains("CVE-2026-105519")
        );
        let translation = scan.data["Findings"][0]["RuleEn"].as_str().unwrap();
        assert!(translation.is_ascii() && translation.contains("CVE-2026-105519"));
        assert!(!scan.data.to_string().contains("redact-me"));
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
    fn validate_declared_fields_and_preserve_status_without_raw_values() {
        let columns = Columns::header("date time cs-uri-stem cs-uri-query sc-status sc-substatus");
        assert!(!columns.unwrap().missing_query);
        for suffix in [
            "/normal - 200",
            "/normal - 200 0 extra",
            "- - 200 0",
            "/normal - bad 0",
            "/normal - 200 bad",
        ] {
            assert!(record(&format!("2026-12-12 13:00:00 {suffix}"), columns, false).is_none());
        }
        let parsed = record("2026-12-12 13:00:00 /normal - 200 0", columns, false).unwrap();
        assert_eq!(parsed.status, Some("200"));
        assert_eq!(parsed.substatus, Some("0"));
        assert!(Columns::header("date time cs-uri-stem DATE").is_none());
        assert!(
            Columns::header("date time cs-uri-stem")
                .unwrap()
                .missing_query
        );
        assert!(!Columns::header("date time cs-uri").unwrap().missing_query);
        let idle = "2026-12-12 13:00:00 192.0.2.2 1000 192.0.2.1 80 HTTP/1.1 - - - - Timer_ConnectionIdle -";
        assert!(record(idle, None, true).is_some());
    }

    #[test]
    fn exact_hash_and_xml_only_no_path_export() {
        let hash = "3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647";
        assert!(malicious_hash(&hash.to_ascii_uppercase()));
        assert!(!malicious_hash(&hash[1..]));
        assert!(!malicious_hash(&format!("{hash}0")));
        assert!(!malicious_hash("iis.exe"));
        assert!(compiled_signal(r#"<preserve virtualPath="/note%22%0Atext" />"#).unwrap());
        assert!(!compiled_signal(r#"<preserve virtualPath="/health.aspx" />"#).unwrap());
        assert!(
            !compiled_signal(r#"<preserve><filedep name="/note%22%0Atext" /></preserve>"#).unwrap()
        );
        assert!(compiled_signal(r#"<!DOCTYPE preserve [<!ENTITY x "text">]><preserve/>"#).is_err());
    }

    #[test]
    fn require_signals_in_the_same_server_block() {
        for text in [
            "Manual: Request.Form and Process.Start( are two FAQ terms.",
            "<pre>Request.Form and Process.Start(</pre>",
            "<!-- Request.Form and Process.Start( -->",
            "<%-- Request.Form and Process.Start( --%>",
            "<% // Request.Form and Process.Start( %>",
            "<% /* Request.Form and Process.Start( */ %>",
            r#"<% "Request.Form and Process.Start(" %>"#,
            "<% Request.Form %> <%= Process.Start( %>",
            "<script>Request.Form and Process.Start(</script>",
            "<% Request.Form %> <pre>Process.Start(</pre>",
            "<%@ Page Language='VB' %>\n<% ' Request.Form and Process.Start( %>",
        ] {
            assert_eq!(script_signal(text, "aspx"), None, "{text}");
        }
        assert_eq!(
            script_signal("<!-- Request.Form and Process.Start( -->", "cshtml"),
            None
        );
        assert_eq!(
            script_signal("@* Request.Form and Process.Start( *@", "cshtml"),
            None
        );
        let fixture =
            "<p>Example</p>\n<script runat='server'>\nRequest.Form and Process.Start(\n</script>";
        assert_eq!(script_signal(fixture, "aspx").unwrap().1, 3);
        assert_eq!(
            script_signal("<%@ WebHandler %>\nRequest.Form and Process.Start(", "ashx")
                .unwrap()
                .1,
            2
        );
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
        let distant = format!("<% Request.Form{}Process.Start( %>", " ".repeat(500));
        assert_eq!(script_signal(&distant, "aspx"), None);
        let fixture = "Fixture labels only - Request.Form and Process.Start(";
        assert_eq!(script_signal(fixture, "aspx"), None);
        assert_eq!(script_signal(fixture, "cshtml"), None);
        assert!(script_signal(&format!("<% {fixture} %>"), "aspx").is_some());
        assert!(script_signal(&format!("@{{ {fixture} }}"), "cshtml").is_some());
    }
}
