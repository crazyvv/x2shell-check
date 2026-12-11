//! NemesIIS（CVE-2026-142748）完整能力：指纹 → 影响分层 → 注入验证。
//!
//! 与参考实现一致的三段式：
//!
//! 1. 指纹：只读一次普通 GET 的响应头 / Cookie 名称 / 正文片段 / 最终 URL；
//! 2. 影响：把远程指纹与服务器侧版本折算成 CONFIRMED / LIKELY / NOT_AFFECTED /
//!    UNKNOWN / UNREACHABLE，并保留分支、修复线与理由；
//! 3. 注入验证（`poc`）：用原始 socket 逐字节上送请求行，注入 `Shared Sub New`
//!    并在正文回显主机名、在响应头回写随机 canary。只有该阶段确认才升级为
//!    CONFIRMED，未复现一律不下调等级。
//!
//! 注入验证默认关闭，需要管理员在策略里允许（`nemes_poc`），并逐次带授权确认
//! （`nemes_poc_ack` / `--nemes-poc-ack`）。`lab` 子模块提供本地靶场，供演示与
//! 自测，不产生任何外部流量。
mod lab;
mod poc;
mod raw;

pub use lab::{self_check as lab_self_check, serve_lab};
pub(crate) use poc::{
    EXEC_CONFIRMED, ExecResult, PoCResult, PocOptions, Technique, run_exec, run_poc,
};
pub use poc::{template_dump, template_summary};
pub(crate) use raw::Target;

/// 默认 WinSxS 候选目录，与仓库根目录的 `nemes-winsxs.txt` 同步。
pub fn default_winsxs() -> Vec<String> {
    poc::WIN_SXS_DIRS.clone()
}

use regex::Regex;
use serde::Serialize;
use std::sync::LazyLock;
use url::Url;

pub(crate) const CVE: &str = "CVE-2026-142748";
pub(crate) const RULE_DATE: &str = "2026-12-10";
const SOURCES: [&str; 2] = [
    "https://www.slcyber.io/research/nemesiis-writeup",
    "https://www.vulncheck.com/blog/cve-2026-142748-nemesiis",
];
/// 与扫描器一致的有界正文预算。
const LIMIT: usize = 128 * 1024;
/// 三点遍历探测的请求行目标长度，需同时满足 maxUrlLength 与 pathTooLong 回退分支。
const PAD_TOTAL: usize = 255;

pub(crate) const LEVEL_CONFIRMED: &str = "CONFIRMED";
pub(crate) const LEVEL_LIKELY: &str = "LIKELY";
pub(crate) const LEVEL_NOT_AFFECTED: &str = "NOT_AFFECTED";
pub(crate) const LEVEL_UNKNOWN: &str = "UNKNOWN";
pub(crate) const LEVEL_UNREACHABLE: &str = "UNREACHABLE";

const KEY_COOKIES: [&str; 7] = [
    "ASP.NET_SessionId",
    ".ASPXAUTH",
    ".ASPXANONYMOUS",
    ".AspNet.Cookies",
    ".AspNetCore.Session",
    "FedAuth",
    "CsrfToken",
];
static COMPILED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(temporary asp\.net files|compilation error|compilermessage|system\.web\.httpcompileexception|bc30[0-9]{3}|\bvbc\.exe\b)",
    )
    .unwrap()
});
static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+(\.\d+){1,3}$").unwrap());

/// 本工具"给出的指纹"，字段名与参考实现一致。
#[derive(Debug, Default, Clone, Serialize)]
pub(crate) struct Fingerprint {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iis: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aspnet_clr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aspnet_mvc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub httpapi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub powered_by: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub products: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cookies: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub viewstate: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub compiled: bool,
    /// URL 或正文出现 `.aspx`：弱证据，只用于把指纹降为“疑似”。
    #[serde(skip_serializing_if = "is_false")]
    pub aspx_hint: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Fingerprint {
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(iis) = &self.iis {
            parts.push(format!("IIS {iis}"));
        }
        if let Some(clr) = &self.aspnet_clr {
            parts.push(format!("ASP.NET {clr}"));
        }
        if let Some(mvc) = &self.aspnet_mvc {
            parts.push(format!("MVC {mvc}"));
        }
        if let (Some(api), None) = (&self.httpapi, &self.iis) {
            parts.push(format!("HTTPAPI {api}"));
        }
        if !self.products.is_empty() {
            parts.push(self.products.join("/"));
        }
        if parts.is_empty() {
            "-".into()
        } else {
            parts.join(" · ")
        }
    }
}

/// 可达性 + 产品判定，与影响分层分开。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING-KEBAB-CASE")]
pub(crate) enum Verdict {
    AspnetConfirmed,
    AspnetSuspect,
    DotnetCore,
    NotAspnet,
    Unreachable,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::AspnetConfirmed => "经典 ASP.NET（.NET Framework）",
            Verdict::AspnetSuspect => "疑似 IIS/ASP.NET",
            Verdict::DotnetCore => "ASP.NET Core / Kestrel（不受影响）",
            Verdict::NotAspnet => "非 ASP.NET",
            Verdict::Unreachable => "不可达",
        }
    }
    /// 只有这两类才值得做注入验证。
    pub fn poc_eligible(self) -> bool {
        matches!(self, Verdict::AspnetConfirmed | Verdict::AspnetSuspect)
    }
}

/// CVE 影响结论。
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Impact {
    pub level: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    pub source: &'static str,
    pub reasons: Vec<String>,
}

impl Impact {
    fn new(level: &'static str, source: &'static str) -> Self {
        Impact {
            level,
            branch: None,
            version: None,
            fixed: None,
            source,
            reasons: Vec::new(),
        }
    }
    pub fn label(&self) -> &'static str {
        match self.level {
            LEVEL_CONFIRMED => "确实受影响",
            LEVEL_LIKELY => "疑似受影响",
            LEVEL_NOT_AFFECTED => "不受影响",
            LEVEL_UNREACHABLE => "不可达",
            _ => "未知",
        }
    }
}

/// 仅凭远程指纹给出的初步结论。
pub(crate) fn assess_remote(verdict: Verdict, fp: &Fingerprint) -> Impact {
    match verdict {
        Verdict::Unreachable => {
            let mut out = Impact::new(LEVEL_UNREACHABLE, "remote");
            out.reasons
                .push("目标不可达，未能取得任何 ASP.NET 指纹".into());
            return out;
        }
        Verdict::DotnetCore => {
            let mut out = Impact::new(LEVEL_NOT_AFFECTED, "remote");
            out.reasons
                .push("ASP.NET Core / Kestrel：公开分析明确指出该缺陷不影响 ASP.NET Core".into());
            return out;
        }
        Verdict::NotAspnet => {
            let mut out = Impact::new(LEVEL_NOT_AFFECTED, "remote");
            out.reasons
                .push("未发现 IIS + 经典 ASP.NET 特征，不在影响面内".into());
            return out;
        }
        _ => {}
    }
    let clr = fp.aspnet_clr.clone().unwrap_or_default();
    let mut imp = Impact::new(LEVEL_LIKELY, "remote");
    // 3.5 分支：X-AspNet-Version 就是 2.0.50727.<补丁号>，可远程直接判定
    if clr.starts_with("2.0.50727.")
        && let Some(build) = parse_version(&clr)
    {
        imp.branch = Some("3.5".into());
        imp.version = Some(clr.clone());
        imp.fixed = Some("2.0.50727.9192".into());
        if build[3] < 9192 {
            imp.level = LEVEL_CONFIRMED;
            imp.reasons.push(format!(
                "X-AspNet-Version={clr}（build {}）< 2.0.50727.9192，3.5 分支明确未修复",
                build[3]
            ));
        } else {
            imp.level = LEVEL_NOT_AFFECTED;
            imp.reasons.push(format!(
                "X-AspNet-Version={clr}（build {}）≥ 2.0.50727.9192，3.5 分支已修复",
                build[3]
            ));
        }
        return imp;
    }
    // 4.x：CLR 版本固定为 4.0.30319，无法远程判定补丁级别
    if clr.starts_with("4.0.30319") {
        imp.branch = Some("4.x（CLR 4.0.30319）".into());
        imp.reasons = vec![
            "IIS + 经典 ASP.NET 已确认，落在影响面内".into(),
            "X-AspNet-Version=4.0.30319 是 CLR 版本，4.6.2/4.7/4.7.1/4.7.2/4.8/4.8.1 都一样，无法远程判定补丁级别".into(),
            "需服务器侧核对 mscorlib.dll 的 ProductVersion，或用版本核对文件导入后重新判定".into(),
        ];
        return imp;
    }
    if !clr.is_empty() {
        imp.branch = Some(clr.clone());
        imp.reasons.push(format!(
            "X-AspNet-Version={clr}，不在已知修复分支表内，需人工确认"
        ));
        return imp;
    }
    imp.branch = Some("4.x（未取到版本头）".into());
    imp.reasons
        .push("存在 IIS / .aspx 特征，但未返回 X-AspNet-Version，需进一步确认".into());
    imp
}

/// 服务器侧版本核对优先，但站点本身已确认不是经典 ASP.NET 时不改判。
pub(crate) fn merge_server_impact(remote: Impact, server: Option<&Impact>) -> Impact {
    let Some(server) = server else {
        return remote;
    };
    if remote.level == LEVEL_NOT_AFFECTED && remote.source == "remote" {
        let mut out = remote;
        let branch = server.branch.clone().unwrap_or_default();
        let version = server.version.clone().unwrap_or_default();
        out.reasons.push(format!(
            "服务器侧 .NET Framework 版本：{}（修复线 {}）",
            format!("{branch} {version}").trim(),
            server.fixed.clone().unwrap_or_default()
        ));
        out.reasons.push(
            "注意：本目标站点本身不是经典 ASP.NET，故站点结论仍为不受影响；同机其他 ASP.NET 应用需单独核对"
                .into(),
        );
        return out;
    }
    let mut merged = server.clone();
    merged.source = "server";
    if remote.level == LEVEL_UNREACHABLE {
        merged
            .reasons
            .push("该目标当前远程不可达，结论仅依据服务器侧版本".into());
    }
    merged
}

/// 解析 "4.8.4813.0" / "2.0.50727.9192"，缺省位补 0。
pub(crate) fn parse_version(raw: &str) -> Option<[u32; 4]> {
    let s = raw.trim().trim_start_matches('v');
    if !VERSION.is_match(s) {
        return None;
    }
    let mut out = [0u32; 4];
    for (slot, part) in out.iter_mut().zip(s.split('.')) {
        *slot = part.parse().ok()?;
    }
    Some(out)
}

/// 分支与修复线；4.8 与 4.8.1 以 build 段 9000 为分界。
fn branch_of(v: [u32; 4]) -> (Option<&'static str>, Option<&'static str>) {
    match (v[0], v[1], v[2]) {
        (2, 0, 50727) => (Some("3.5"), Some("2.0.50727.9192")),
        // 4.6.2 起才在本次修复表内；4.6.0/4.6.1 单独判定为未知。
        (4, 6, m) if m >= 2 => (Some("4.6.2~4.7.2"), Some("4.7.4152.0")),
        (4, 7, _) => (Some("4.6.2~4.7.2"), Some("4.7.4152.0")),
        (4, 8, m) if m >= 9000 => (Some("4.8.1"), Some("4.8.9366.0")),
        (4, 8, _) => (Some("4.8"), Some("4.8.4813.0")),
        (4, 5, _) => (Some("4.5.x（不在 4.x 修复列表内）"), None),
        _ => (None, None),
    }
}

const RELEASE_BRANCHES: [(u32, &str); 19] = [
    (533325, "4.8.1"),
    (533320, "4.8.1"),
    (528372, "4.8"),
    (528209, "4.8"),
    (528049, "4.8"),
    (528040, "4.8"),
    (461814, "4.7.2"),
    (461808, "4.7.2"),
    (461310, "4.7.1"),
    (461308, "4.7.1"),
    (460805, "4.7"),
    (460798, "4.7"),
    (394806, "4.6.2"),
    (394802, "4.6.2"),
    (394271, "4.6.1"),
    (394254, "4.6.1"),
    (393297, "4.6"),
    (393295, "4.6"),
    (378389, "4.5"),
];

fn branch_from_release(n: u32) -> Option<&'static str> {
    RELEASE_BRANCHES
        .iter()
        .find(|(release, _)| *release == n)
        .map(|(_, branch)| *branch)
}

/// 用确切版本给出结论；`os_hint` 支持 `win11-26h2`（4.8.1 的 4.8.10011.0 阈值）。
pub(crate) fn assess_version(raw: &str, os_hint: Option<&str>) -> Result<Impact, String> {
    let Some(v) = parse_version(raw) else {
        return Err(format!(
            "无法解析版本号 {raw:?}（示例：4.8.4813.0 / 2.0.50727.9192）"
        ));
    };
    let (branch, fixed) = branch_of(v);
    let mut imp = Impact::new(LEVEL_UNKNOWN, "server");
    imp.branch = branch.map(str::to_owned);
    imp.version = Some(raw.trim().to_owned());
    imp.fixed = fixed.map(str::to_owned);
    let (Some(branch), Some(fixed)) = (branch, fixed) else {
        imp.reasons.push(match branch {
            Some(b) => format!("{b}：该分支不在公告的修复版本表中，需人工确认"),
            None => "版本号不在已知修复分支内，请人工核对 MSRC 公告".into(),
        });
        return Ok(imp);
    };
    if !matches!(branch, "3.5" | "4.6.2~4.7.2" | "4.8" | "4.8.1") {
        imp.reasons.push(format!(
            "{branch}：该分支不在公告的修复版本表中，需人工确认"
        ));
        return Ok(imp);
    }
    let target = parse_version(fixed).unwrap_or([0; 4]);
    if v < target {
        imp.level = LEVEL_CONFIRMED;
        imp.reasons
            .push(format!("{branch} 分支：{} < 修复版本 {fixed}", raw.trim()));
        return Ok(imp);
    }
    if branch == "4.8.1" {
        let hard = parse_version("4.8.10011.0").unwrap_or([0; 4]);
        if v < hard {
            if os_hint.is_some_and(|h| h.eq_ignore_ascii_case("win11-26h2")) {
                imp.level = LEVEL_CONFIRMED;
                imp.reasons.push(format!(
                    "Windows 11 26H2 的 4.8.1 修复线为 4.8.10011.0，当前 {} < 该版本",
                    raw.trim()
                ));
                return Ok(imp);
            }
            imp.level = LEVEL_NOT_AFFECTED;
            imp.reasons = vec![
                format!("4.8.1 分支：{} ≥ 4.8.9366.0", raw.trim()),
                "若目标为 Windows 11 26H2，修复线为 4.8.10011.0，需按该阈值复核".into(),
            ];
            return Ok(imp);
        }
    }
    imp.level = LEVEL_NOT_AFFECTED;
    imp.reasons
        .push(format!("{branch} 分支：{} ≥ 修复版本 {fixed}", raw.trim()));
    Ok(imp)
}

/// 解析一行服务器侧核对材料：`4.8.4813.0`、`528372`、`release=528372`、`win11-26h2 4.8.10011.0`。
pub(crate) fn assess_input(payload: &str) -> Result<Impact, String> {
    let mut os_hint = None;
    let mut raw = String::new();
    for field in payload.split_whitespace() {
        let lower = field.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("release=") {
            raw = rest.to_owned();
            continue;
        }
        if lower == "win11-26h2" || lower == "win11" {
            os_hint = Some("win11-26h2");
            continue;
        }
        raw = field.to_owned();
    }
    if raw.is_empty() {
        return Err("未找到版本或 Release 值".into());
    }
    if let Ok(n) = raw.parse::<u32>() {
        let branch = branch_from_release(n).ok_or_else(|| format!("未知的 Release 键 {n}"))?;
        let mut imp = Impact::new(LEVEL_UNKNOWN, "server");
        imp.branch = Some(branch.into());
        imp.reasons = vec![
            format!("Release 键 {n} → {branch} 分支"),
            "Release 键只能定位分支，补丁级别请用 ProductVersion（mscorlib.dll 文件版本）".into(),
        ];
        return Ok(imp);
    }
    assess_version(&raw, os_hint)
}

/// 服务器侧核对表：每行 `host <TAB> 版本` 或 `host <TAB> release=528372`。
///
/// 远程只能看到 CLR 版本（4.0.30319 对 4.6.2–4.8.1 都一样），补丁级别必须由
/// 主机侧提供 mscorlib.dll 的 ProductVersion 或 Release 键；本表就是这条通路。
pub(crate) struct Versions {
    entries: Vec<(String, Impact)>,
}

impl Versions {
    /// 解析文本；无法识别的行会被拒绝而不是静默跳过，避免"以为核对了"。
    ///
    /// 只有空行和注释的模板文件返回空表，用于仓库内默认的版本核对模板；
    /// 一旦出现非注释内容却解析不出条目，仍按格式错误处理。
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut entries = Vec::new();
        for (host, payload) in poc::parse_version_lines(text) {
            match assess_input(&payload) {
                Ok(impact) => entries.push((host, impact)),
                Err(error) => return Err(format!("{host} {payload}: {error}")),
            }
        }
        if entries.is_empty()
            && text
                .lines()
                .map(str::trim)
                .any(|line| !line.is_empty() && !line.starts_with('#'))
        {
            return Err("没有可用的 host + 版本/Release 行".into());
        }
        Ok(Versions { entries })
    }
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("读取版本核对文件 {} 失败: {e}", path.display()))?;
        Self::parse(&text)
            .map_err(|e| anyhow::anyhow!("版本核对文件 {} 格式错误: {e}", path.display()))
    }
    /// 按主机名（含端口优先）匹配；条目不带端口时匹配同主机任意端口。
    pub fn lookup(&self, url: &Url) -> Option<Impact> {
        let host = url.host_str()?.to_ascii_lowercase();
        let full = match url.port_or_known_default() {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        };
        self.entries
            .iter()
            .find(|(entry, _)| poc::host_matches(&full, entry))
            .map(|(_, impact)| impact.clone())
    }
}

fn advertised(value: &str, prefix: &str) -> Option<String> {
    let start = value
        .to_ascii_lowercase()
        .find(&prefix.to_ascii_lowercase())?
        + prefix.len();
    let rest = value.get(start..)?;
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '('))
        .unwrap_or(rest.len());
    let token = rest.get(..end)?.trim();
    (!token.is_empty()
        && token.len() <= 24
        && token.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && token.contains('.'))
    .then(|| token.to_owned())
}

pub(crate) struct Observation<'a> {
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
    pub url: Option<&'a Url>,
    pub protocol: Option<&'a str>,
    pub blocked: bool,
}

/// 构建指纹：Cookie 只留名称，响应正文只做特征匹配。
pub(crate) fn build_fingerprint(obs: &Observation<'_>) -> Fingerprint {
    let header = |name: &str| {
        obs.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().chars().take(120).collect::<String>())
            .filter(|v| !v.is_empty())
    };
    let server = obs
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("server"))
        .map(|(_, v)| v.trim().chars().take(200).collect::<String>())
        .collect::<Vec<_>>()
        .join(" ");
    let text = String::from_utf8_lossy(&obs.body[..obs.body.len().min(LIMIT)]);
    let lower = text.to_ascii_lowercase();
    let path = obs.url.map(|u| u.path().to_owned()).unwrap_or_default();
    let lower_path = path.to_ascii_lowercase();

    let mut fp = Fingerprint {
        iis: advertised(&server, "Microsoft-IIS/"),
        httpapi: advertised(&server, "Microsoft-HTTPAPI/"),
        aspnet_clr: header("x-aspnet-version").filter(|v| v.len() <= 40),
        aspnet_mvc: header("x-aspnetmvc-version").filter(|v| v.len() <= 40),
        powered_by: header("x-powered-by"),
        aspx_hint: lower_path.contains(".aspx") || lower.contains(".aspx"),
        ..Fingerprint::default()
    };
    for (name, value) in obs.headers {
        if !name.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let Some((cookie, _)) = value.split_once('=') else {
            continue;
        };
        let cookie = cookie.trim();
        if KEY_COOKIES.iter().any(|k| k.eq_ignore_ascii_case(cookie))
            && !fp.cookies.iter().any(|c| c.eq_ignore_ascii_case(cookie))
            && fp.cookies.len() < 8
        {
            fp.cookies.push(cookie.chars().take(40).collect());
        }
    }
    if server.to_ascii_lowercase().contains("kestrel") {
        fp.signals.push("Server: Kestrel".into());
    }
    if let Some(iis) = &fp.iis {
        fp.signals.push(format!("Server: Microsoft-IIS/{iis}"));
    }
    for (label, value) in [
        ("X-AspNet-Version", fp.aspnet_clr.clone()),
        ("X-AspNetMvc-Version", fp.aspnet_mvc.clone()),
        ("X-Powered-By", fp.powered_by.clone()),
    ] {
        if let Some(value) = value {
            fp.signals.push(format!("{label}: {value}"));
        }
    }
    for cookie in &fp.cookies {
        fp.signals.push(format!("Cookie: {cookie}"));
    }
    fp.viewstate = lower.contains("__viewstate")
        || lower.contains("__eventvalidation")
        || lower.contains("__viewstategenerator");
    if fp.viewstate {
        fp.signals
            .push("正文含 __VIEWSTATE（ASP.NET Web Forms）".into());
    }
    if lower.contains("webresource.axd") || lower.contains("scriptresource.axd") {
        fp.signals
            .push("正文含 WebResource.axd / ScriptResource.axd".into());
    }
    fp.compiled = COMPILED.is_match(&lower);
    if fp.compiled {
        fp.signals.push("响应含 ASP.NET 动态编译特征".into());
    }

    let mut hits = Vec::new();
    let mut add = |name: &'static str, hit: bool| {
        if hit && !hits.contains(&name) {
            hits.push(name);
        }
    };
    add(
        "Exchange OWA",
        header("x-owa-version").is_some() || lower_path.contains("/owa/"),
    );
    add("Exchange ECP", lower_path.contains("/ecp/"));
    add(
        "SharePoint",
        header("microsoftsharepointteamservices").is_some()
            || header("x-sharepointhealthscore").is_some()
            || lower.contains("_layouts/15")
            || lower.contains("microsoftsharepointteamservices"),
    );
    add(
        "WSUS",
        lower_path.contains("/selfupdate")
            || lower.contains("clientwebservice")
            || lower.contains("wsus"),
    );
    add(
        "AD FS",
        lower_path.contains("/adfs/") || lower.contains("adfs") || lower_path.contains("/adfs/ls"),
    );
    add("RD Web Access", lower_path.contains("/rdweb"));
    add(
        "Citrix StoreFront",
        lower_path.contains("/citrix/storeweb") || lower.contains("citrix"),
    );
    fp.products = hits;
    fp
}

/// 可达性 + 产品判定：强证据 → 确认；Kestrel / Core → 不受影响；弱证据 → 疑似。
pub(crate) fn classify(fp: &Fingerprint, reachable: bool) -> Verdict {
    if !reachable {
        return Verdict::Unreachable;
    }
    let lower_power = fp
        .powered_by
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let core = lower_power.contains("asp.net core")
        || lower_power.contains("kestrel")
        || fp
            .signals
            .iter()
            .any(|s| s.to_ascii_lowercase().contains("kestrel"));
    let resource_hint = fp
        .signals
        .iter()
        .any(|s| s.contains("WebResource.axd") || s.contains("ScriptResource.axd"));
    let strong = fp.aspnet_clr.is_some()
        || fp.aspnet_mvc.is_some()
        || (fp.powered_by.is_some() && lower_power.contains("asp.net") && !core)
        || resource_hint
        || fp.cookies.iter().any(|c| {
            matches!(
                c.as_str(),
                "ASP.NET_SessionId" | ".ASPXAUTH" | ".ASPXANONYMOUS"
            )
        })
        || fp.viewstate;
    if strong {
        return Verdict::AspnetConfirmed;
    }
    if core {
        return Verdict::DotnetCore;
    }
    if fp.iis.is_some() || fp.httpapi.is_some() || !fp.products.is_empty() || fp.aspx_hint {
        Verdict::AspnetSuspect
    } else {
        Verdict::NotAspnet
    }
}

/// 三条探测路径：基线、无 Cookie 会话 token、三点遍历。
pub(crate) struct Plans {
    pub baseline: String,
    pub cookieless: String,
    pub legacy: String,
}

/// 与参考实现一致：优先选已存在、可编译的 .aspx / .ashx 页面。
pub(crate) fn pick_page(candidates: &[Option<&str>]) -> String {
    let mut first = None;
    for value in candidates.iter().flatten() {
        let Ok(url) = Url::parse(value) else {
            continue;
        };
        let path = url.path().to_owned();
        if path.is_empty() {
            continue;
        }
        let lower = path.to_ascii_lowercase();
        if lower.contains(".aspx") || lower.contains(".ashx") {
            return path;
        }
        first.get_or_insert(path);
    }
    first.unwrap_or_else(|| "/".into())
}

pub(crate) fn sanitized_page(page: &str) -> String {
    let path = page.split(['?', '#']).next().unwrap_or("/");
    let path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let path: String = path.chars().take(200).collect();
    if path.is_empty() { "/".into() } else { path }
}

/// 拆成"应用路径前缀 + 文件名"，让 token 与填充插到子应用路径之后。
pub(crate) fn split_app_file(page: &str) -> (String, String) {
    let page = sanitized_page(page);
    let trimmed = page.trim_start_matches('/');
    match trimmed.rfind('/') {
        Some(i) => (
            format!("/{}", &trimmed[..i + 1]),
            trimmed[i + 1..].to_owned(),
        ),
        None => ("/".into(), trimmed.to_owned()),
    }
}

fn legacy_pad_len(app_path: &str, file: &str) -> usize {
    PAD_TOTAL.saturating_sub(app_path.len() + 5 + file.len())
}

pub(crate) fn plans(page: &str) -> Plans {
    let (app_path, file) = split_app_file(page);
    Plans {
        baseline: format!("{app_path}{file}"),
        cookieless: format!("{app_path}(X(A))/{file}"),
        legacy: format!(
            "{app_path}{}/.../{file}",
            "B".repeat(legacy_pad_len(&app_path, &file))
        ),
    }
}

/// 前置条件状态词，与参考实现的中文取值保持一致。
pub(crate) mod legacy {
    pub const ACCEPTED: &str = "接受";
    pub const REJECTED: &str = "拒绝";
    pub const IN_EFFECT: &str = "生效";
    pub const NOT_IN_EFFECT: &str = "未生效";
    pub const BLOCKED: &str = "被拦截";
    pub const UNKNOWN: &str = "未知";
}

/// 依据三条响应的状态码判定前置条件；基线不可用时把正面结论降级为未知。
pub(crate) fn classify_precheck(
    baseline: u16,
    cookieless: u16,
    legacy_status: u16,
) -> (&'static str, &'static str) {
    let mut cookieless_state = legacy::UNKNOWN;
    let mut legacy_state = legacy::UNKNOWN;
    if baseline != 0 && cookieless != 0 {
        cookieless_state = if matches!(cookieless, 403 | 406 | 429) {
            legacy::BLOCKED
        } else if baseline < 400 && cookieless == baseline {
            legacy::IN_EFFECT
        } else if matches!(cookieless, 400 | 404) {
            legacy::NOT_IN_EFFECT
        } else {
            legacy::UNKNOWN
        };
    }
    if baseline != 0 && legacy_status != 0 {
        legacy_state = if matches!(legacy_status, 403 | 406 | 429) {
            legacy::BLOCKED
        } else if baseline < 400 && legacy_status == baseline {
            legacy::ACCEPTED
        } else if matches!(legacy_status, 400 | 404 | 405 | 500) {
            legacy::REJECTED
        } else {
            legacy::UNKNOWN
        };
    }
    if baseline >= 400 {
        if matches!(cookieless_state, legacy::IN_EFFECT | legacy::UNKNOWN) {
            cookieless_state = legacy::UNKNOWN;
        }
        if matches!(legacy_state, legacy::ACCEPTED | legacy::UNKNOWN) {
            legacy_state = legacy::UNKNOWN;
        }
    }
    (cookieless_state, legacy_state)
}

/// 一次完整评估：指纹 + 可达性 + 影响分层，可按需并入服务器侧版本与注入结果。
pub(crate) struct Assessment {
    pub fingerprint: Fingerprint,
    pub verdict: Verdict,
    pub impact: Impact,
    /// 服务器侧核对命中时记录来源主机，便于说明结论依据。
    pub server_note: Option<String>,
}

impl Assessment {
    pub fn apply_server(&mut self, server: Impact) {
        self.impact = merge_server_impact(self.impact.clone(), Some(&server));
        if self.impact.source == "server" {
            self.server_note = Some("服务器侧版本核对".into());
        }
    }
}

/// 被动观察入口：指纹 + 可达性 + 影响分层，不含任何注入。
pub(crate) fn assess(obs: &Observation<'_>) -> Assessment {
    let fp = build_fingerprint(obs);
    let reachable = !obs.blocked;
    let verdict = classify(&fp, reachable);
    let impact = assess_remote(verdict, &fp);
    Assessment {
        fingerprint: fp,
        verdict,
        impact,
        server_note: None,
    }
}

impl Assessment {
    pub fn to_json(&self, obs: &Observation<'_>, poc: Option<&PoCResult>) -> serde_json::Value {
        let priority = if self.impact.level == LEVEL_CONFIRMED {
            "high"
        } else if matches!(self.impact.level, LEVEL_NOT_AFFECTED | LEVEL_UNREACHABLE) {
            "none"
        } else if self.verdict.poc_eligible() {
            "review"
        } else {
            "none"
        };
        let ran = poc.is_some_and(|p| {
            !matches!(p.status.as_str(), poc::STATUS_SKIPPED | poc::STATUS_NOT_RUN)
        });
        let confirmed = poc.is_some_and(|p| p.exploitation_confirmed);
        let patched = poc.is_some_and(|p| p.status == poc::STATUS_PATCHED)
            || (self.impact.source == "server" && self.impact.level == LEVEL_NOT_AFFECTED);
        serde_json::json!({
            "cve":CVE,
            "verdict_kind":self.verdict,
            "verdict_label":self.verdict.label(),
            "impact":self.impact,
            "impact_level":self.impact.level,
            "impact_label":self.impact.label(),
            "review_priority":priority,
            "fingerprint":self.fingerprint,
            "fingerprint_summary":self.fingerprint.summary(),
            "detail":self.impact.reasons.first().cloned().unwrap_or_default(),
            "impact_source":self.impact.source,
            "server_note":self.server_note,
            "version_reference":{
                "branch_3_5":"2.0.50727.9192",
                "branch_4_6_2_to_4_7_2":"4.7.4152.0",
                "branch_4_8":"4.8.4813.0",
                "branch_4_8_1":"4.8.9366.0",
                "branch_4_8_1_win11_26h2":"4.8.10011.0",
            },
            "response_protocol":obs.protocol,
            "poc":poc,
            "preconditions_verified":ran,
            "patch_verified":patched,
            "exploitability_confirmed":confirmed,
            "sources":SOURCES,
            "rule_date":RULE_DATE,
            "limitations":[
                "只依据本次响应；代理、缓存、虚拟主机与路径差异都可能改变结果",
                "版本声明可被隐藏或伪造，不能确认实际 CLR、targetFramework 或补丁级别",
                "注入验证只在管理员显式允许并授权后执行；未复现不等于已修复",
            ],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }
    fn url(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }
    fn observe<'a>(
        h: &'a [(String, String)],
        body: &'a [u8],
        target: Option<&'a Url>,
    ) -> Observation<'a> {
        Observation {
            headers: h,
            body,
            url: target,
            protocol: Some("http/1.1"),
            blocked: false,
        }
    }

    #[test]
    fn classic_aspnet_4x_is_only_a_clr_version() {
        let h = headers(&[
            ("Server", "Microsoft-IIS/10.0"),
            ("X-AspNet-Version", "4.0.30319"),
            ("X-Powered-By", "ASP.NET"),
            ("Set-Cookie", "ASP.NET_SessionId=SECRET; path=/"),
        ]);
        let target = url("https://example.com/x.aspx");
        let obs = observe(
            &h,
            br#"<input type="hidden" name="__VIEWSTATE" value="x">"#,
            Some(&target),
        );
        let fp = build_fingerprint(&obs);
        assert_eq!(fp.iis.as_deref(), Some("10.0"));
        assert_eq!(fp.cookies, vec!["ASP.NET_SessionId".to_owned()]);
        assert!(fp.viewstate);
        assert_eq!(classify(&fp, true), Verdict::AspnetConfirmed);
        let impact = assess_remote(Verdict::AspnetConfirmed, &fp);
        assert_eq!(impact.level, LEVEL_LIKELY);
        assert_eq!(impact.branch.as_deref(), Some("4.x（CLR 4.0.30319）"));
    }

    #[test]
    fn weak_aspx_hint_and_webresource_markers_align_with_the_reference() {
        let h = headers(&[]);
        let target = url("https://example.com/login.aspx");
        let fp = build_fingerprint(&observe(&h, b"<html>login</html>", Some(&target)));
        assert!(fp.aspx_hint);
        assert_eq!(classify(&fp, true), Verdict::AspnetSuspect);

        let target = url("https://example.com/");
        let fp = build_fingerprint(&observe(
            &h,
            br#"<script src="WebResource.axd?d=1"></script>"#,
            Some(&target),
        ));
        assert_eq!(classify(&fp, true), Verdict::AspnetConfirmed);
    }

    #[test]
    fn branch_3_5_build_boundary_is_remote_decidable() {
        let old = headers(&[
            ("Server", "Microsoft-IIS/8.5"),
            ("X-AspNet-Version", "2.0.50727.9191"),
        ]);
        let new = headers(&[
            ("Server", "Microsoft-IIS/8.5"),
            ("X-AspNet-Version", "2.0.50727.9192"),
        ]);
        let target = url("https://mail.example.com/owa/auth/logon.aspx");
        let below = assess_remote(
            Verdict::AspnetConfirmed,
            &build_fingerprint(&observe(&old, b"", Some(&target))),
        );
        assert_eq!(below.level, LEVEL_CONFIRMED);
        assert_eq!(below.fixed.as_deref(), Some("2.0.50727.9192"));
        let fixed = assess_remote(
            Verdict::AspnetConfirmed,
            &build_fingerprint(&observe(&new, b"", Some(&target))),
        );
        assert_eq!(fixed.level, LEVEL_NOT_AFFECTED);
        assert_eq!(
            build_fingerprint(&observe(&new, b"", Some(&target))).products,
            vec!["Exchange OWA"]
        );
    }

    #[test]
    fn core_stack_and_absent_features_stay_out_of_scope() {
        let kestrel = headers(&[("Server", "Kestrel")]);
        assert_eq!(
            classify(&build_fingerprint(&observe(&kestrel, b"", None)), true),
            Verdict::DotnetCore
        );
        let nginx = headers(&[("Server", "nginx/1.31.8")]);
        let fp = build_fingerprint(&observe(&nginx, b"<html>ok</html>", None));
        assert_eq!(classify(&fp, true), Verdict::NotAspnet);
        assert_eq!(
            assess_remote(Verdict::NotAspnet, &fp).level,
            LEVEL_NOT_AFFECTED
        );
        assert_eq!(classify(&fp, false), Verdict::Unreachable);
    }

    #[test]
    fn server_versions_decide_branch_and_keep_site_conclusion() {
        assert_eq!(assess_input("4.8.4812.0").unwrap().level, LEVEL_CONFIRMED);
        assert_eq!(
            assess_input("4.8.4813.0").unwrap().level,
            LEVEL_NOT_AFFECTED
        );
        assert_eq!(
            assess_input("win11-26h2 4.8.9500.0").unwrap().level,
            LEVEL_CONFIRMED
        );
        assert_eq!(
            assess_input("4.8.9500.0").unwrap().level,
            LEVEL_NOT_AFFECTED
        );
        assert_eq!(assess_input("528372").unwrap().level, LEVEL_UNKNOWN);
        assert_eq!(
            assess_input("528372").unwrap().branch.as_deref(),
            Some("4.8")
        );
        assert_eq!(assess_input("4.6.1.1").unwrap().level, LEVEL_UNKNOWN);
        assert!(assess_input("not-a-version").is_err());
    }

    #[test]
    fn server_version_never_upgrades_a_non_aspnet_site() {
        let remote = Impact::new(LEVEL_NOT_AFFECTED, "remote");
        let server = assess_input("4.7.1.0").unwrap();
        let merged = merge_server_impact(remote, Some(&server));
        assert_eq!(merged.level, LEVEL_NOT_AFFECTED);
        assert_eq!(merged.source, "remote");
        assert_eq!(merged.reasons.len(), 2);
    }

    #[test]
    fn plans_keep_paths_plain_and_short() {
        let p = plans("/owa/auth/logon.aspx");
        assert_eq!(p.baseline, "/owa/auth/logon.aspx");
        assert_eq!(p.cookieless, "/owa/auth/(X(A))/logon.aspx");
        assert!(p.legacy.starts_with("/owa/auth/BBBB"));
        assert!(p.legacy.contains("/.../logon.aspx"));
        assert!(p.legacy.len() <= PAD_TOTAL + 8);
        let root = plans("/");
        assert_eq!(root.baseline, "/");
        assert_eq!(root.cookieless, "/(X(A))/");
        assert_eq!(
            split_app_file("/a/b/c.aspx"),
            ("/a/b/".into(), "c.aspx".into())
        );
    }

    #[test]
    fn precheck_distinguishes_states_and_downgrades_on_bad_baseline() {
        assert_eq!(
            classify_precheck(200, 200, 200),
            (legacy::IN_EFFECT, legacy::ACCEPTED)
        );
        assert_eq!(
            classify_precheck(200, 404, 404),
            (legacy::NOT_IN_EFFECT, legacy::REJECTED)
        );
        assert_eq!(
            classify_precheck(200, 403, 403),
            (legacy::BLOCKED, legacy::BLOCKED)
        );
        assert_eq!(
            classify_precheck(401, 401, 401),
            (legacy::UNKNOWN, legacy::UNKNOWN)
        );
        assert_eq!(
            classify_precheck(200, 500, 500),
            (legacy::UNKNOWN, legacy::REJECTED)
        );
    }

    #[test]
    fn page_picking_prefers_aspx_over_plain_page() {
        assert_eq!(
            pick_page(&[Some("https://h/index.html"), Some("https://h/a/b.aspx")]),
            "/a/b.aspx"
        );
        assert_eq!(pick_page(&[Some("https://h/index.html")]), "/index.html");
        assert_eq!(pick_page(&[None]), "/");
    }

    #[test]
    fn advertised_only_accepts_numeric_versions() {
        assert_eq!(
            advertised("Microsoft-IIS/10.0", "Microsoft-IIS/"),
            Some("10.0".into())
        );
        assert_eq!(advertised("Microsoft-IIS/10.0", "Microsoft-HTTPAPI/"), None);
        assert_eq!(advertised("Microsoft-IIS/abc", "Microsoft-IIS/"), None);
        assert_eq!(
            advertised("microsoft-iis/6.3", "Microsoft-IIS/"),
            Some("6.3".into())
        );
    }

    #[test]
    fn comment_only_version_template_is_empty_not_an_error() {
        let table = Versions::parse("# 模板\n# 10.0.0.1\t4.8.4813.0\n").unwrap();
        assert!(
            table
                .lookup(&Url::parse("https://10.0.0.1/").unwrap())
                .is_none()
        );
        assert!(Versions::parse("garbage\n").is_err());
    }
}
