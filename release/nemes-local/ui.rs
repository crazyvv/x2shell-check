//! The window presents the same assessment as the exported report. No risk rules live here.
#[path = "install_actions.rs"]
pub(super) mod install_actions;
use crate::{
    DownloadUpdate, EXIT, Update,
    desk::{self, Lang},
    nemes_local::transfer,
    nemes_local::{Assessment, Options, WsusOptions, download_lines, package_lines},
    open_report, stage_name, start_check,
};
use gpui::{
    ClipboardItem, Context, Div, FocusHandle, FontWeight, KeyDownEvent, Role, ScrollHandle,
    Stateful, Window, div, prelude::*, px, rgb,
};
use install_actions::{Actions, CopyKind};
use serde_json::Value;
use std::{
    sync::{atomic::Ordering, mpsc::TryRecvError},
    time::{Duration, Instant},
};

const IMPORT_HELP: &str = "选择本地 CAB、MSU、EXE 或文件夹，检查文件摘要及微软签名。请先扫描本机，再核对适用性。\n\
    Select a local CAB, MSU, EXE or folder to verify digests and Microsoft signatures. Scan this device first to check applicability.";
pub(super) fn scan_help(lang: Lang) -> &'static str {
    tr(
        lang,
        "深度扫描核对 IIS、.NET、HTTP.sys 和补丁，并排查请求、进程和文件。需要管理员权限，全程离线，按需导出。\n\
        A deep scan checks IIS, .NET, HTTP.sys, updates, requests, processes and files. Administrator access is required. Scans stay offline. Export on demand.",
    )
}
const STAGING_HELP: &str = "无需扫描即可备包。通过「下载配置」设置 OSS、WSUS 或选择本地文件。\n\
    Stage packages without a scan. Use Downloads for OSS, WSUS or local files.";
const ATTRIBUTION_NOTE: &str = "不同漏洞可能共享证据。可疑请求本身无法确认利用成功。\n\
    Evidence may overlap. A suspicious request alone cannot establish exploitation.";
const FINDING_LIMIT: &str = "优先展示紧急线索，最多 20 条。 / Up to 20 findings, urgent items first. See the full report for details.";
const UNKNOWN_SCOPE: &str = "适用范围尚未核实。请先检查环境证据。\n\
    Applicability is incomplete. Review environment evidence first.";
const APP_LIMIT: &str = "仅显示前 100 项。请导出报告核对其余记录。\n\
    Showing the first 100 applications. Export a report for the remaining entries.";
const NO_APPLICATION_DATA: &str = "没有可展示的应用记录，请核对 IIS 安装状态和采集范围。\n\
    No application records to show. Check IIS installation and coverage.";
const POOL_NOTE: &str = "停用的应用池或暂时没有工作进程均不能排除业务依赖。调整 .NET 3.5 前还要核实服务和计划任务。\n\
    A stopped pool or absent worker cannot rule out dependencies. Check services and tasks before changing .NET 3.5.";
const COMPARISON_NOTE: &str = "按主机名匹配。请核实基线、时段和覆盖范围。线索减少不能证明入侵已清除。\n\
    Matched by host name. Verify baseline, dates and scope. Fewer findings do not prove eradication.";
const COMPARE_HELP: &str = "选择同一台主机之前导出的 result.json。对比不会改变当前检测结论。\n\
    Select a prior result.json for this host. The comparison does not change the current verdict.";
const SCAN_FIRST: &str = "请点击“开始扫描”检查本机，完成后可在此查看结果。\n\
    Select Start scan to check this device. Review results here when the scan finishes.";
const CHECK_ACCESS: &str = "请检查管理员权限和系统访问权限。\n\
    Check administrator access and system permissions.";

const LOOKBACKS: [u32; 4] = [7, 14, 30, 90];

pub(super) fn next_lookback(days: u32) -> u32 {
    LOOKBACKS
        .iter()
        .copied()
        .find(|d| *d > days)
        .unwrap_or(LOOKBACKS[0])
}
const NAVY: u32 = 0x142d43;
const INK: u32 = 0x193047;
const MUTED: u32 = 0x526b7f;
const LINE: u32 = 0xdbe4ea;
const PAPER: u32 = 0xffffff;
const TEAL: u32 = 0x006f6d;
const ICE: u32 = 0xe1f4f1;
const RED: u32 = 0xa52c36;
const OCHRE: u32 = 0x955500;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Tab {
    #[default]
    Overview,
    Host,
    Findings,
    Updates,
    Downloads,
    Reports,
    Hunt,
}

pub(super) const TABS: [(Tab, &str, &str); 7] = [
    (Tab::Overview, "综合概览", "Overview"),
    (Tab::Host, "环境检测", "Environment"),
    (Tab::Findings, "入侵排查", "Investigation"),
    (Tab::Updates, "修复方案", "Remediation"),
    (Tab::Downloads, "下载配置", "Downloads"),
    (Tab::Reports, "复验报告", "Verification"),
    (Tab::Hunt, "日志分析", "Log analysis"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Job {
    Download,
    Missing,
    Remediation(usize),
    ImportFile,
    ImportFolder,
}

impl Job {
    fn local(self) -> bool {
        matches!(self, Self::ImportFile | Self::ImportFolder)
    }
}

#[derive(Clone, Copy)]
enum Action {
    View(Tab),
    Language,
    Days,
    Lookback(u32),
    Wsus,
    Packages(Job),
    PatchStatus(usize),
    OpenPatch(usize),
    CopyPatch(usize),
    Pause,
    Cancel,
    Manual,
    CopyPackage(CopyKind),
    OpenPackages,
    Scan,
    LogPicker(bool),
    ClearLogs,
    Compare,
    Open(bool),
    SaveAs,
    Copy,
}

enum Phase {
    Idle,
    Running(u8),
    Complete(Assessment),
    Failed(String),
}

impl Phase {
    fn title(&self) -> String {
        match self {
            Self::Idle => "NemesIIS Local | Ready".into(),
            Self::Running(_) => "NemesIIS Local | Scanning".into(),
            Self::Complete(check) => format!("NemesIIS Local | Result {}", check.code),
            Self::Failed(_) => "NemesIIS Local | Error".into(),
        }
    }

    fn download_input(&self) -> Option<Value> {
        match self {
            Self::Complete(check) => Some(check.download_input()),
            _ => None,
        }
    }
}

// The transfer can finish normally while one package fails. Lead with a
// concrete cause, ahead of dependent packages, warnings and verified files.
// A scan preview is never passed here, even if its plan is incomplete.
fn download_problem(lang: Lang, value: &Value, details: &mut String) -> Option<String> {
    let state = value["State"].as_str().unwrap_or("UNKNOWN");
    if value["Source"] == "Local" {
        return (state != "READY" && state != "NOT_NEEDED").then(|| {
            lang.pair(
                "离线文件或前置补丁未就绪。请查看逐项校验结果。",
                "Offline files or prerequisites are not ready. Review individual checks.",
            )
        });
    }
    let diagnostic = &value["Diagnostic"];
    let item = value["Items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let code = row["State"].as_str()?;
            let priority = match code {
                "INSTALLED" | "CACHED" | "VERIFIED" => return None,
                // A failed MSU lookup can be specific to one KB. Never
                // attribute the query error to a different file transfer.
                "WSUS_ERROR" if row["Diagnostic"].is_object() => 0,
                "WSUS_ERROR" if diagnostic.is_object() => 1,
                "BLOCKED" | "PLANNED" => 6,
                "PENDING" | "REVIEW" => 5,
                _ if row["TransferDiagnostic"].is_object() => 2,
                _ if row["ServerMessage"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty()) =>
                {
                    3
                }
                _ => 4,
            };
            Some((priority, row, code))
        })
        .min_by_key(|(priority, _, _)| *priority);
    if item.is_none() && diagnostic.is_null() && matches!(state, "NOT_NEEDED" | "READY") {
        return None;
    }
    let oss = value["Source"] == "OSS";
    let diagnostic = if oss {
        item.and_then(|(_, r, _)| r.get("Diagnostic"))
            .unwrap_or(diagnostic)
    } else {
        diagnostic
    };
    let mut lines = Vec::new();
    if let Some((_, row, code)) = item {
        let kb = row["KB"].as_str().filter(|s| !s.is_empty());
        let requested = row["ForKB"].as_str().filter(|s| !s.is_empty());
        let name = match (requested, kb) {
            (Some(a), Some(b)) if a != b => format!("{a} → {b}"),
            _ => kb.or(requested).unwrap_or("—").to_owned(),
        };
        let kind = row["PackageType"]
            .as_str()
            .map(|s| format!(" {s}"))
            .unwrap_or_default();
        lines.push(format!("{name}{kind}   ·   {code}"));
    } else {
        lines.push(state.to_owned());
    }
    if let Some(reason) = diagnostic["Summary"].as_str().filter(|s| !s.is_empty()) {
        lines.push(reason.to_owned());
    }
    let transfer =
        item.and_then(|(_, row, _)| crate::nemes_local::transfer_lines(&row["TransferDiagnostic"]));
    if let Some([heading, _, _]) = &transfer {
        *details = details.replacen(&format!("\n{heading}"), "", 1);
        lines.push(heading.clone());
    }
    let response = if !oss && (!diagnostic.is_null() || state == "WSUS_ERROR") {
        crate::nemes_local::server_response(diagnostic, true)
    } else {
        item.and_then(|(_, row, _)| crate::nemes_local::server_response(row, false))
    };
    if let Some(response) = response {
        // The focused panel carries this excerpt. Leave subsequent KBs and
        // the complete on-disk report untouched.
        *details = details.replacen(&format!("\n{response}"), "", 1);
        lines.push(
            if let Some(message) = response.strip_prefix("服务端原文 / Server response    ") {
                format!("{}    {message}", tr(lang, "服务端原文 / Server response"))
            } else if response == "未收到服务端错误原文 / No server error text received" {
                tr(lang, "未收到服务端错误原文 / No server error text received").to_owned()
            } else {
                response
            },
        );
        lines.push(tr(lang, "客户端提示 / Client guidance").to_owned());
    }
    if let Some([_, zh, en]) = transfer {
        for message in [&zh, &en].into_iter().filter(|s| !s.is_empty()) {
            *details = details.replacen(&format!("\n{message}"), "", 1);
        }
        lines.push(translated_lines(lang, &zh, &en));
    } else if let Some(message) = diagnostic["Message"].as_str().filter(|s| !s.is_empty()) {
        lines.push(translated_lines(
            lang,
            message,
            diagnostic["MessageEn"].as_str().unwrap_or_default(),
        ));
    } else if let Some((_, _, code)) = item {
        if let Some((zh, en)) = crate::nemes_local::oss_item_message(value, code) {
            lines.push(translated_lines(lang, zh, en));
        } else {
            lines.push(
                tr(
                    lang,
                    &crate::nemes_local::download_label("DownloadItem", code),
                )
                .to_owned(),
            );
        }
    } else {
        lines.push(tr(lang, &crate::nemes_local::download_label("Download", state)).to_owned());
    }
    // A matched location is supporting evidence, not a successful transfer.
    // Keep the concrete failure above even a long metadata explanation.
    if let Some((_, row, _)) = item {
        for key in ["Metadata", "MetadataEn"] {
            if (lang == Lang::Both || (key == "MetadataEn") == (lang == Lang::En))
                && let Some(detail) = row[key].as_str()
            {
                *details = details.replacen(&format!("\n{detail}"), "", 1);
                lines.push(detail.to_owned());
            }
        }
    }
    if let Some(server) = value["Server"].as_str().filter(|s| !s.is_empty()) {
        lines.push(format!(
            "{}    {server}",
            if oss { "OSS · CSV" } else { "WSUS" }
        ));
    }
    Some(lines.join("\n"))
}

fn translated_lines(lang: Lang, zh: &str, en: &str) -> String {
    if lang == Lang::Both && !en.is_empty() && !zh.is_empty() && en != zh {
        format!("{zh}\n{en}")
    } else {
        lang.pair(zh, en)
    }
}

// The existing bilingual formatter retains raw HTTP/SOAP excerpts and original
// API error codes. For a single language, use the corresponding summary fields
// instead of trying to strip translations from filenames or remote responses.
fn download_summary(data: &Value, lang: Lang) -> String {
    let en = &data["SummaryEn"];
    let packages = match lang {
        Lang::Both => return download_lines(data),
        Lang::Zh => &data["Summary"]["补丁包结果"],
        Lang::En => &en["PackageResults"],
    };
    let status = en["DownloadState"].as_str().unwrap_or("OFFLINE");
    let mut lines = vec![format!("{}    {}", tr(lang, "补丁包 / Packages"), status)];
    for (key, title) in [
        ("PrerequisiteKBs", "前置包 / Prerequisites"),
        ("PackageDirectory", "补丁包目录 / Package folder"),
    ] {
        if let Some(value) = en[key].as_str().filter(|v| !v.is_empty()) {
            lines.push(format!("{}    {value}", tr(lang, title)));
        }
    }
    if let Some(s) = packages.as_str() {
        lines.push(s.to_owned())
    }
    lines.join("\n")
}

pub(super) struct DownloadResult {
    pub problem: Option<String>,
    pub details: String,
    pub actions: Actions,
    localized: Option<[(Option<String>, String); 2]>,
}

impl DownloadResult {
    pub fn display(&self, lang: Lang) -> (Option<&str>, &str) {
        if let Some(variants) = &self.localized
            && lang != Lang::Both
        {
            let (problem, details) = &variants[usize::from(lang == Lang::En)];
            (problem.as_deref(), details.as_str())
        } else {
            (self.problem.as_deref(), self.details.as_str())
        }
    }

    pub fn finish(result: anyhow::Result<Value>, check: Option<&mut Assessment>) -> Self {
        match result {
            Err(err) => Self {
                problem: Some(format!("{err:#}")),
                details: String::new(),
                actions: Actions::default(),
                localized: None,
            },
            Ok(value) => {
                let mut preview;
                let (data, mut details) = if let Some(check) = check {
                    check.apply_downloads(value);
                    (&check.data, download_lines(&check.data))
                } else {
                    let details = crate::standalone_status(&value);
                    preview = serde_json::json!({});
                    preview["Downloads"] = value;
                    crate::nemes_local::summarize_downloads(&mut preview);
                    (&preview, details)
                };
                let outcome = &data["Downloads"];
                let problem = download_problem(Lang::Both, outcome, &mut details);
                let localized = Some([Lang::Zh, Lang::En].map(|lang| {
                    let mut text = download_summary(data, lang);
                    let problem = download_problem(lang, outcome, &mut text);
                    (problem, text)
                }));
                Self {
                    problem,
                    details,
                    actions: Actions::new(outcome),
                    localized,
                }
            }
        }
    }
}

pub(super) const DOWNLOAD_PROBLEM: &str = "下载未完成 / Download incomplete";

pub(super) struct Dashboard {
    phase: Phase,
    tab: Tab,
    lang: Lang,
    elevated: bool,
    job: Job,
    days: u32,
    logs: desk::LogSelection,
    wsus_url: String,
    wsus_options: WsusOptions,
    in_dialog: bool,
    downloading: bool,
    download_result: Option<DownloadResult>,
    started: Instant,
    seconds: u64,
    notice: String,
    focus: FocusHandle,
    scroll: ScrollHandle,
}

fn row() -> Div {
    div().flex().items_center()
}
fn col() -> Div {
    div().flex().flex_col()
}
fn panel() -> Div {
    col()
        .bg(rgb(PAPER))
        .rounded_lg()
        .border_1()
        .border_color(rgb(LINE))
        .flex_shrink_0()
}
fn label(value: impl Into<String>, size: f32, color: u32) -> Div {
    div()
        .text_size(px(size))
        .line_height(px(size + 6.))
        .text_color(rgb(color))
        .child(value.into())
}
fn bold(value: impl Into<String>, size: f32, color: u32) -> Div {
    label(value, size, color).font_weight(FontWeight::SEMIBOLD)
}
fn text(value: &Value) -> String {
    match value {
        Value::String(s) if !s.is_empty() => s.to_owned(),
        Value::Number(n) => n.to_string(),
        _ => "—".into(),
    }
}
// Only use on author-supplied labels. Evidence, filenames and server messages
// are opaque and must never be split on the UI translations' separator.
fn tr(lang: Lang, literal: &str) -> &str {
    match literal
        .split_once(" / ")
        .or_else(|| literal.split_once('\n'))
    {
        Some((zh, en)) => match lang {
            Lang::Zh => zh,
            Lang::En => en,
            Lang::Both => literal,
        },
        None => literal,
    }
}

fn pair(lang: Lang, a: &Value, b: &Value) -> String {
    if a == b || b.is_null() {
        text(a)
    } else if a.is_null() {
        text(b)
    } else {
        lang.pair(&text(a), &text(b))
    }
}

fn summary(lang: Lang, data: &Value, zh: &str, en: &str) -> String {
    pair(lang, &data["Summary"][zh], &data["SummaryEn"][en])
}

pub(super) fn host_timeline(data: &Value) -> Option<String> {
    timeline(Lang::Both, data)
}

pub(super) fn timeline(lang: Lang, data: &Value) -> Option<String> {
    let zh = data["Summary"]["主机关联"].as_str().unwrap_or_default();
    let en = data["SummaryEn"]["HostLinks"].as_str().unwrap_or_default();
    if zh.is_empty() && en.is_empty() {
        return None;
    }
    let lines = match (lang, zh, en) {
        (_, "", _) | (Lang::En, _, _) if !en.is_empty() => en.to_owned(),
        (_, _, "") | (Lang::Zh, _, _) => zh.to_owned(),
        _ if zh == en => zh.to_owned(),
        _ => format!("{zh}\n{en}"),
    };
    Some(format!(
        "{}\n{}",
        lines.replace(" | ", "\n"),
        tr(
            lang,
            "时间相近不能单独归因。 / Timing alone cannot establish attribution."
        )
    ))
}

fn finding_count(data: &Value) -> u64 {
    data["Counts"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(kind, _)| *kind != "Inventory")
        .filter_map(|(_, count)| count.as_u64())
        .sum()
}
fn item(name: impl Into<String>, value: impl Into<String>) -> Div {
    row()
        .items_start()
        .border_t_1()
        .border_color(rgb(LINE))
        .px_4()
        .py_2()
        .gap_4()
        .child(label(name, 13., MUTED).w(px(198.)).flex_shrink_0())
        .child(label(value, 14., INK).flex_1().min_w_0().overflow_hidden())
}
fn decision_text(lang: Lang, data: &Value, field: &str) -> String {
    let d = &data["Decision"];
    pair(lang, &d[format!("{field}Zh")], &d[format!("{field}En")])
}

// The native window and GPUI must use the same per-CVE evidence. In particular,
// top-level Restart and Updates belong to the Framework check only.
pub(super) struct CveView<'a> {
    lang: Lang,
    pub title: &'static str,
    assessment: &'a Value,
    updates: &'a Value,
}

pub(super) fn cve_views(data: &Value) -> [CveView<'_>; 3] {
    [
        CveView {
            lang: Lang::Both,
            title: "CVE-2026-142748   ·   .NET Framework",
            assessment: &data["Decision"]["Framework"],
            updates: &data["Updates"],
        },
        CveView {
            lang: Lang::Both,
            title: "CVE-2026-105519   ·   Windows IIS",
            assessment: &data["Decision"]["IIS"],
            updates: &data["IISUpdates"],
        },
        CveView {
            lang: Lang::Both,
            title: "CVE-2026-145705   ·   HTTP.sys",
            assessment: &data["Decision"]["HttpSys"],
            updates: &data["HttpSysUpdates"],
        },
    ]
}

impl CveView<'_> {
    fn localized(mut self, lang: Lang) -> Self {
        self.lang = lang;
        self
    }

    pub fn patch(&self) -> String {
        pair(
            self.lang,
            &self.assessment["PatchStateZh"],
            &self.assessment["PatchStateEn"],
        )
    }

    pub fn reboot(&self) -> String {
        pair(
            self.lang,
            &self.assessment["RestartZh"],
            &self.assessment["RestartEn"],
        )
    }

    pub fn applicable(&self) -> String {
        let mut baseline = format!(
            "{}    {}",
            tr(self.lang, "基线 KB / Baseline"),
            text(&self.assessment["ApplicableKBs"])
        );
        if self.assessment["PatchState"] == "VULNERABLE_UNPATCHED"
            && let Some(kb) = self.assessment["TargetKB"].as_str()
            && !kb.is_empty()
            && self.assessment["ApplicableKBs"] != kb
        {
            baseline.push_str(&format!(
                "   ·   {}    {kb}",
                tr(self.lang, "包含该修复的累积包 / Rollup with this fix")
            ));
        }
        baseline
    }

    pub fn evidence(&self) -> String {
        format!(
            "{}    {}",
            tr(self.lang, "安装记录 / Recorded KB"),
            text(&self.assessment["EvidenceKBs"])
        )
    }

    // Explain only a replacement verified by the assessment.
    // In particular, the recommended download target is not installation evidence.
    pub fn coverage_note(&self, lang: Lang) -> Option<String> {
        let check = self.assessment;
        if !matches!(
            check["CVE"].as_str(),
            Some("CVE-2026-142748" | "CVE-2026-105519" | "CVE-2026-145705")
        ) || check["PatchState"] != "PATCHED"
            || !matches!(check["Restart"].as_str(), Some("VERIFIED" | "NOT_REQUIRED"))
        {
            return None;
        }
        let baseline = check["ApplicableKBs"].as_str()?.trim();
        let installed = check["EvidenceKBs"].as_str()?.trim();
        if baseline == installed
            || [baseline, installed]
                .iter()
                .any(|id| id.is_empty() || id.contains(','))
        {
            return None;
        }
        Some(lang.pair(
            &format!("{installed} 已覆盖 {baseline}，无需重复安装。"),
            &format!("{installed} covers {baseline}. No separate install needed."),
        ))
    }

    pub fn overview_kbs(&self, separator: &str) -> String {
        self.coverage_note(self.lang)
            .unwrap_or_else(|| format!("{}{separator}{}", self.applicable(), self.evidence()))
    }

    pub fn versions(&self) -> String {
        format!(
            "{}    {}     ·     {}    {}",
            tr(self.lang, "本机 / Current"),
            text(&self.assessment["Version"]),
            tr(self.lang, "基线 / Minimum"),
            text(&self.assessment["Minimum"])
        )
    }

    pub fn advice(&self) -> String {
        pair(
            self.lang,
            &self.assessment["Advice"],
            &self.assessment["AdviceEn"],
        )
    }

    pub fn incident(&self) -> String {
        pair(
            self.lang,
            &self.assessment["IncidentStateZh"],
            &self.assessment["IncidentStateEn"],
        )
    }

    pub fn coverage(&self) -> String {
        pair(
            self.lang,
            &self.assessment["CoverageStateZh"],
            &self.assessment["CoverageStateEn"],
        )
    }

    pub fn requests(&self) -> String {
        format!(
            "{}  {}    {}  {}\n{}  {}    {}  {}",
            tr(self.lang, "可疑请求 / Requests"),
            text(&self.assessment["RequestCount"]),
            tr(self.lang, "关联 / Correlations"),
            text(&self.assessment["CorrelationCount"]),
            tr(self.lang, "已拦截 / Blocked"),
            text(&self.assessment["Blocked"]),
            tr(self.lang, "需复核 / Review"),
            text(&self.assessment["Review"])
        )
    }

    pub fn indicators(&self) -> String {
        let field = |title: &str, key: &str| {
            format!("{}  {}", tr(self.lang, title), text(&self.assessment[key]))
        };
        format!(
            "{}    {}    {}\n{}    {}    {}\n{}    {}",
            field("异常进程 / Processes", "ProcessCount"),
            field("IIS 异常退出 / IIS failures", "CrashCount"),
            field("Defender", "DefenderCount"),
            field("外联 / Network", "NetworkCount"),
            field("授权异常 / Authorization anomalies", "AuthCount"),
            field("密钥风险 / Key exposure", "KeyExposureCount"),
            field("后续行为 / Follow-on activity", "FollowOnCount"),
            field("低置信度线索 / Low-confidence signals", "WeakCount"),
        )
    }

    pub fn refs(&self) -> String {
        text(&self.assessment["EvidenceRefs"])
    }

    pub fn investigation(&self) -> String {
        desk::investigation(self.assessment, self.lang)
    }

    fn column(&self) -> Div {
        let [patch, intrusion] = desk::verdicts(self.assessment);
        col()
            .flex_1()
            .min_w_0()
            .p_3()
            .gap_1()
            .border_l_1()
            .border_color(rgb(LINE))
            .child(bold(self.title, 13., INK))
            .child(label(tr(self.lang, "补丁状态 / Patch status"), 12., MUTED))
            .child(bold(self.patch(), 15., patch.tone.colors().0))
            .child(label(
                format!("{}    {}", tr(self.lang, "重启 / Reboot"), self.reboot()),
                13.,
                status_tone(&self.assessment["Restart"]),
            ))
            .child(label(self.overview_kbs("\n"), 13., INK))
            .child(
                label(
                    tr(self.lang, "利用线索 / Exploitation indicators"),
                    12.,
                    MUTED,
                )
                .border_t_1()
                .border_color(rgb(LINE))
                .pt_1(),
            )
            .child(bold(self.incident(), 14., intrusion.tone.colors().0))
            .child(label(self.requests(), 13., INK))
            .child(label(
                format!("{}    {}", tr(self.lang, "审计 / Audit"), self.coverage()),
                13.,
                status_tone(&self.assessment["CoverageState"]),
            ))
    }
}

pub(super) const WSUS_BUTTON: &str = "下载配置 / Download settings";
pub(super) const DOWNLOAD_BUTTON: &str = "下载补丁 / Download patches";
pub(super) const PACKAGES_BUTTON: &str = "打开补丁目录 / Open packages";
pub(super) const WSUS_NOTE: &str = "只下载，不安装或重启 / Download only. No reboot.";

pub(super) fn source_status(url: &str, oss: bool) -> String {
    if url.is_empty() {
        "离线 / Offline".to_owned()
    } else if oss {
        format!(
            "OSS   {}",
            std::path::Path::new(url)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("CSV")
        )
    } else {
        url.to_owned()
    }
}

pub(super) fn wsus_warning(url: &str, settings: WsusOptions) -> Option<&'static str> {
    if url.is_empty() {
        return None;
    }
    if settings.oss {
        return Some("请核对 CSV 下载来源，HTTP 为明文 / Verify CSV sources. HTTP is unencrypted.");
    }
    if settings.allow_registration {
        return Some(if url.starts_with("http://") {
            "明文 HTTP，允许登记 / Plain HTTP. Registration allowed."
        } else {
            match (settings.skip_certificate_check, settings.allow_http_content) {
                (true, true) => {
                    "跳过证书校验，HTTP 8530，允许登记 / Cert checks off. HTTP 8530 and registration allowed."
                }
                (true, false) => "跳过证书校验，允许登记 / Cert checks off. Registration allowed.",
                (false, true) => "允许 HTTP 8530 和登记 / HTTP 8530 and registration allowed.",
                (false, false) => "允许按需登记本机 / WSUS registration allowed if required",
            }
        });
    }
    if url.starts_with("http://") {
        return Some("明文 HTTP 连接 / Unencrypted HTTP connection");
    }
    match (settings.skip_certificate_check, settings.allow_http_content) {
        (true, true) => {
            Some("已跳过证书校验，允许 HTTP 8530 / Certificate checks off. HTTP 8530 allowed.")
        }
        (true, false) => Some("已跳过证书校验 / Certificate checks off"),
        (false, true) => Some("允许明文 HTTP 8530 下载 / HTTP downloads allowed on port 8530"),
        (false, false) => None,
    }
}

pub(super) const REPORT_BUTTON: &str = "生成并查看报告 / Generate and view report";
pub(super) const SAVE_AS_BUTTON: &str = "报告另存为 / Save report as";
pub(super) const GUIDE_ZH: &str =
    "按 F8 导出并查看报告。用“报告另存为”在指定的本机目录中保存 HTML、JSON 和 CSV。";
pub(super) const GUIDE_EN: &str = "Press F8 to export and view the report. Save report as writes HTML, JSON and CSV to a local folder you choose.";

fn status_tone(code: &Value) -> u32 {
    match code.as_str() {
        Some(
            "MALICIOUS_FILE"
            | "CORRELATED"
            | "OLD"
            | "VULNERABLE_UNPATCHED"
            | "PATCHED_PENDING_RESTART"
            | "PATCHED_STALE_WORKER",
        ) => RED,
        Some(
            "FIXED" | "VERIFIED" | "NO_INDICATORS" | "COMPLETE" | "PATCHED" | "NOT_APPLICABLE"
            | "NOT_REQUIRED",
        ) => desk::Tone::Pass.colors().0,
        Some("NO_WORKER") | None => INK,
        _ => OCHRE,
    }
}

fn metric(title: &str, value: String, tone: u32) -> Div {
    col()
        .flex_1()
        .min_w_0()
        .px_4()
        .py_2()
        .gap_1()
        .child(label(title, 12., MUTED))
        .child(bold(value, 14., tone))
}

fn metric_row() -> Div {
    row()
        .items_start()
        .border_t_1()
        .border_color(rgb(LINE))
        .bg(rgb(0xf8fafc))
}

fn update_heading(lang: Lang, update: &Value) -> String {
    match update["EvidenceKB"].as_str().filter(|s| !s.is_empty()) {
        Some(kb) => kb.to_owned(),
        None => format!(
            "{}   {}",
            tr(lang, "基线 KB / Baseline"),
            text(&update["KB"])
        ),
    }
}

fn update_text(lang: Lang, data: &Value, update: &Value) -> String {
    let label = |group: &str| {
        let key = update[group].as_str().unwrap_or("UNKNOWN");
        pair(
            lang,
            &data["LabelsZh"][group][key],
            &data["LabelsEn"][group][key],
        )
    };
    let mut lines = Vec::new();
    if update["InstallOutcome"].is_string() {
        lines.push(label("InstallOutcome"));
    }
    lines.extend([label("CurrentState"), label("BootRelation")]);
    if update["ServicingState"].is_string() {
        lines.push(label("ServicingState"));
    }
    for (key, title) in [
        ("FailureKB", "安装失败的补丁 / Failed update"),
        ("FailureUtc", "安装失败时间 / Failure UTC"),
        ("FailureCode", "安装错误码 / Installation error code"),
        ("EventKB", "更新事件 / Update event"),
        ("StartedUtc", "开始 / Start UTC"),
        ("InstalledUtc", "安装时间 / Installed UTC"),
        ("ServicingUtc", "组件维护时间 / Servicing UTC"),
        ("CbsInstalledUtc", "CBS 时间 / CBS time UTC"),
        ("QfeDate", "QFE 日期 / Date"),
        ("CbsDate", "CBS 日期 / Date"),
    ] {
        let title = match (key, update["Precision"].as_str()) {
            ("InstalledUtc", Some("Servicing")) => {
                "组件维护事件 2 安装时间 / Servicing event 2 installation UTC"
            }
            ("InstalledUtc", Some("Event19")) => title,
            ("InstalledUtc", _) => continue,
            _ => title,
        };
        if let Some(value) = update[key].as_str() {
            lines.push(format!("{}    {value}", tr(lang, title)));
        }
    }
    lines.join("\n")
}

fn localized_packages(lang: Lang, value: String) -> String {
    // Keep the leading count or KB list in every language.
    if lang != Lang::Both {
        let (prefix, suffix) = value
            .rsplit_once(" · ")
            .map_or(("", value.as_str()), |(a, b)| {
                (&value[..a.len() + " · ".len()], b)
            });
        if matches!(
            suffix,
            "无 / None"
                | "数量待核实 / Count unverified"
                | "未确认 / Unconfirmed"
                | "范围待核实 / Scope unverified"
        ) {
            return format!("{prefix}{}", tr(lang, suffix));
        }
    }
    value
}

// The engine distinguishes an unresolved failure from a failed attempt
// followed by a successful installation. Only unresolved items need an alert.
pub(super) fn installation_alert(update: &Value, lang: Lang) -> Option<(desk::Tone, &'static str)> {
    let (tone, message) = match update["InstallOutcome"].as_str()? {
        "FAILED" => (
            desk::Tone::Fail,
            "安装失败。请查看“修复方案”，排除故障后重新安装仍缺少的适用补丁。 / Installation failed. Check Remediation, resolve the cause and reinstall if still missing and applicable.",
        ),
        "FAILED_REVIEW" => (
            desk::Tone::Review,
            "有安装失败记录。请在“修复方案”中核实，仅在确认缺失后重新安装。 / Installation failure recorded. Check Remediation and reinstall only if the update is missing.",
        ),
        "ROLLED_BACK" => (
            desk::Tone::Review,
            "补丁已卸载或回滚。请在“修复方案”中核实是否仍需安装。 / Update removed or rolled back. Check Remediation to see if it is still needed.",
        ),
        _ => return None,
    };
    Some((tone, tr(lang, message)))
}

fn overview_verdicts(data: &Value, lang: Lang) -> Div {
    let [fix, intrusion] = desk::verdicts(&data["Decision"]);
    let banner = |v: desk::Verdict<'_>, title_size: f32| {
        let (ink, paper) = v.tone.colors();
        row()
            .flex_wrap()
            .gap_x_3()
            .px_4()
            .py_2()
            .w_full()
            .rounded_md()
            .bg(rgb(paper))
            .border_l_4()
            .border_color(rgb(ink))
            .when(lang != Lang::En, |line| {
                line.child(bold(v.zh, title_size, ink))
            })
            .when(lang != Lang::Zh, |line| {
                line.child(bold(
                    v.en,
                    if lang == Lang::Both { 15. } else { title_size },
                    ink,
                ))
            })
    };
    col()
        .gap_1()
        .flex_shrink_0()
        .child(banner(fix, 23.))
        .child(banner(intrusion, 17.))
        .children(list(&data["Remediation"]).filter_map(|update| {
            let (tone, message) = installation_alert(update, lang)?;
            let (ink, paper) = tone.colors();
            let kb = update["FailureKB"]
                .as_str()
                .filter(|kb| !kb.is_empty())
                .unwrap_or_else(|| update["KB"].as_str().unwrap_or("—"));
            Some(
                bold(format!("{kb}    {message}"), 15., ink)
                    .px_4()
                    .py_2()
                    .rounded_md()
                    .bg(rgb(paper))
                    .border_l_4()
                    .border_color(rgb(ink)),
            )
        }))
}

impl Dashboard {
    fn busy(&self) -> bool {
        self.in_dialog || self.downloading || matches!(self.phase, Phase::Running(_))
    }

    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        let entity = cx.weak_entity();
        window.on_window_should_close(cx, move |_, cx| {
            entity.upgrade().is_none_or(|view| {
                let view = view.read(cx);
                !view.busy()
            })
        });
        // Opening the window must not collect evidence or create a report.
        window.focus(&focus, cx);
        window.set_window_title(&Phase::Idle.title());
        let (wsus_url, wsus_options, notice) = crate::address::initial_downloads();
        let mut view = Self {
            phase: Phase::Idle,
            tab: Tab::Overview,
            lang: Lang::Both,
            elevated: desk::elevated(),
            job: Job::Download,
            days: Options::default().days,
            logs: desk::LogSelection::default(),
            wsus_url,
            wsus_options,
            in_dialog: false,
            downloading: false,
            download_result: None,
            started: Instant::now(),
            seconds: 0,
            notice,
            focus,
            scroll: ScrollHandle::new(),
        };
        if let Some((mode, days)) = desk::requested_launch() {
            view.days = days;
            if mode == desk::Launch::Scan {
                view.begin(window, cx);
            } else {
                view.tab = Tab::Hunt;
                view.act(
                    Action::LogPicker(mode == desk::Launch::LogFolder),
                    window,
                    cx,
                );
            }
        }
        view
    }

    fn begin(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus, cx);
        self.scroll.set_offset(Default::default());
        self.started = Instant::now();
        self.seconds = 0;
        self.phase = Phase::Running(0);
        self.download_result = None;
        self.tab = Tab::Overview;
        self.notice.clear();
        EXIT.store(3, Ordering::Relaxed);
        window.set_window_title(&self.phase.title());
        let updates = start_check(self.days, self.logs.scan_inputs());
        cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(120))
                    .await;
                let active = this.update_in(cx, |this, window, cx| {
                    let elapsed = this.started.elapsed().as_secs();
                    if elapsed != this.seconds {
                        this.seconds = elapsed;
                        cx.notify();
                    }
                    let update = match updates.try_recv() {
                        Ok(event) => event,
                        Err(TryRecvError::Empty) => return true,
                        Err(TryRecvError::Disconnected) => Update::Finished(Err(anyhow::anyhow!(
                            "检查线程意外退出 / Check worker stopped unexpectedly"
                        ))),
                    };
                    if matches!(update, Update::Finished(_)) {
                        this.notice.clear();
                    }
                    match update {
                        Update::Progress(stage) => this.phase = Phase::Running(stage),
                        Update::Packages(plan) => this.notice = plan,
                        Update::Finished(Ok(check)) => {
                            EXIT.store(check.code, Ordering::Relaxed);
                            this.phase = Phase::Complete(check);
                            window.set_window_title(&this.phase.title());
                        }
                        Update::Finished(Err(err)) => {
                            this.phase = Phase::Failed(format!("{err:#}"));
                            window.set_window_title(&this.phase.title());
                        }
                    }
                    cx.notify();
                    matches!(this.phase, Phase::Running(_))
                });
                if !matches!(active, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    fn finish_download(
        &mut self,
        result: anyhow::Result<Value>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.downloading = false;
        self.tab = Tab::Downloads;
        self.notice.clear();
        window.set_window_title(&self.phase.title());
        let check = match &mut self.phase {
            Phase::Complete(check) => Some(check),
            _ => None,
        };
        let outcome = DownloadResult::finish(result, check);
        if outcome.problem.is_some() || outcome.actions.available() {
            // This panel is the first scrollable child in every phase. Keep
            // long diagnostics in the scroll area, away from the action bar.
            self.scroll.set_offset(Default::default());
            window.focus(&self.focus, cx);
        } else if matches!(self.phase, Phase::Complete(_)) {
            self.notice = outcome
                .display(self.lang)
                .1
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
        } else {
            self.scroll.set_offset(Default::default());
        }
        self.download_result = Some(outcome);
    }

    fn start_download(&mut self, job: Job, window: &mut Window, cx: &mut Context<Self>) {
        let input = self.phase.download_input();
        let mut url = self.wsus_url.clone();
        let mut settings = self.wsus_options;
        self.in_dialog = true;
        window.focus(&self.focus, cx);
        // Native dialogs pump window messages. Release GPUI borrows before opening
        // the address prompt or package picker, including for a pre-scan download.
        cx.spawn_in(window, async move |this, cx| {
            let choice = match job {
                Job::Download => crate::choose_download(input, &mut url, &mut settings),
                Job::Missing => crate::choose_missing(input, &mut url, &mut settings),
                Job::Remediation(index) => crate::choose_remediation(input, index, &mut url, &mut settings),
                Job::ImportFile | Job::ImportFolder => crate::choose_offline(input, job == Job::ImportFolder),
            };
            let Ok(Some(updates)) = this.update_in(cx, |this, window, cx| {
                this.in_dialog = false;
                // Applying an address takes effect even if the package picker is cancelled.
                this.wsus_url = url;
                this.wsus_options = settings;
                cx.notify();
                match choice {
                    Ok(Some(updates)) => {
                        this.scroll.set_offset(Default::default());
                        this.tab = Tab::Downloads;
                        this.job = job;
                        this.downloading = true;
                        this.download_result = None;
                        this.notice = tr(this.lang, if job.local() {
                            "正在离线验包 / Verifying local packages"
                        } else {
                            "正在准备补丁包 / Preparing packages"
                        }).into();
                        window.set_window_title("NemesIIS Local | Downloading");
                        Some(updates)
                    }
                    Ok(None) => None,
                    Err(err) => {
                        this.job = job;
                        this.finish_download(Err(err), window, cx);
                        None
                    }
                }
            }) else {
                return;
            };
            loop {
                cx.background_executor().timer(Duration::from_millis(120)).await;
                // A local directory may produce hundreds of progress messages
                // between frames. Render only the latest pending event.
                let update = match updates.try_recv() {
                    Ok(update) => updates.try_iter().last().unwrap_or(update),
                    Err(TryRecvError::Empty) => {
                        // A transfer only sends channel updates on phase/KB changes.
                        // Redraw the byte counter from the job atomics while reading.
                        if !job.local() && this.update_in(cx, |_,_,cx| cx.notify()).is_err() {
                            break;
                        }
                        continue;
                    },
                    Err(TryRecvError::Disconnected) => DownloadUpdate::Finished(Err(anyhow::anyhow!(
                        "下载线程意外退出，请重试 / Download worker stopped unexpectedly. Retry."
                    ))),
                };
                let active = this.update_in(cx, |this, window, cx| {
                    match update {
                        DownloadUpdate::Progress(message) => this.notice = message,
                        DownloadUpdate::Finished(result) => {
                            this.finish_download(result, window, cx);
                        }
                    }
                    cx.notify();
                    this.downloading
                });
                if !matches!(active, Ok(true)) {
                    break;
                }
            }
        }).detach();
    }

    fn downloaded_patch(
        &mut self,
        index: usize,
        copy: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Phase::Complete(check) = &self.phase else {
            return;
        };
        if self.tab != Tab::Updates
            || desk::patch_action(&check.data["Remediation"][index])
                != desk::PatchAction::Downloaded
        {
            return;
        }
        let lang = self.lang;
        self.in_dialog = true;
        window.focus(&self.focus, cx);
        let pending = copy.then(|| {
            let kb = text(&check.data["Remediation"][index]["KB"]);
            let progress = lang.pair(
                "正在校验补丁，完成后复制安装命令…",
                "Verifying the package before copying the install command…",
            );
            self.notice = format!("{kb}    {progress}");
            desk::start_patch_copy(check, index)
        });
        cx.spawn(async move |this, cx| {
            let verified = match pending {
                None => None,
                Some(Err(err)) => Some(Err(err)),
                Some(Ok(receiver)) => Some(loop {
                    match receiver.try_recv() {
                        Ok(result) => break result,
                        Err(TryRecvError::Disconnected) => {
                            break Err(anyhow::anyhow!(
                                "补丁校验线程意外退出 / Package verification stopped unexpectedly"
                            ));
                        }
                        Err(TryRecvError::Empty) => {
                            cx.background_executor()
                                .timer(Duration::from_millis(100))
                                .await;
                        }
                    }
                }),
            };
            // Shell and clipboard handlers can pump Win32 messages. Borrow the
            // view only for the handoff, with no await before restoring it.
            let Ok(mut phase) = this.update(cx, |view, _| {
                std::mem::replace(&mut view.phase, Phase::Idle)
            }) else {
                return;
            };
            let notice = match &mut phase {
                Phase::Complete(check) => match verified {
                    Some(result) => desk::finish_patch_copy(check, index, result, lang),
                    None => desk::open_downloaded(check, index, lang),
                },
                _ => String::new(),
            };
            let _ = this.update(cx, |view, cx| {
                // The last transfer can contain a command for a file that just failed revalidation.
                if let Phase::Complete(check) = &phase
                    && desk::patch_action(&check.data["Remediation"][index])
                        != desk::PatchAction::Downloaded
                {
                    view.download_result = None;
                }
                view.phase = phase;
                view.notice = notice;
                view.in_dialog = false;
                cx.notify();
            });
        })
        .detach();
    }

    fn act(&mut self, action: Action, window: &mut Window, cx: &mut Context<Self>) {
        // Only these two actions may affect an active transfer. They are not
        // available during a local verification or while a modal loop is open.
        if self.downloading && !self.in_dialog && !self.job.local() {
            match action {
                Action::Pause => transfer::pause_download(!transfer::download_progress().paused),
                Action::Cancel => transfer::cancel_download(),
                _ => return,
            }
            cx.notify();
            return;
        }
        if self.busy() {
            return;
        }
        self.notice.clear();
        match action {
            Action::Pause | Action::Cancel | Action::PatchStatus(_) => return,
            Action::Language => {
                self.lang = self.lang.next();
                window.focus(&self.focus, cx);
            }
            Action::View(tab) => {
                self.tab = tab;
                self.scroll.set_offset(Default::default());
                window.focus(&self.focus, cx);
            }
            Action::Lookback(days) => {
                self.days = days;
                window.focus(&self.focus, cx);
            }
            Action::Days => {
                self.days = next_lookback(self.days);
                self.notice = self.lang.pair(
                    &format!("下次检查回溯 {} 天", self.days),
                    &format!("Next scan covers {} days", self.days),
                );
            }
            Action::Wsus => {
                self.in_dialog = true;
                let current = self.wsus_url.clone();
                let mut settings = self.wsus_options;
                window.focus(&self.focus, cx);
                // The native modal loop can dispatch GPUI messages. Never hold the view
                // or window borrow while it is open.
                cx.spawn(async move |this, cx| {
                    let choice = crate::choose_wsus(&current, &mut settings);
                    let _ = this.update(cx, |view, cx| {
                        view.in_dialog = false;
                        match choice {
                            Ok(Some(url)) => {
                                view.wsus_url = url;
                                view.wsus_options = settings;
                            }
                            Ok(None) => {}
                            Err(err) => view.notice = format!("{err:#}"),
                        }
                        cx.notify();
                    });
                })
                .detach();
            }
            Action::Scan if self.elevated => self.begin(window, cx),
            Action::ClearLogs => {
                self.logs.clear();
                self.scroll.set_offset(Default::default());
            }
            Action::LogPicker(folder) if self.elevated => {
                self.in_dialog = true;
                window.focus(&self.focus, cx);
                cx.spawn(async move |this, cx| {
                    let choice = desk::select_log(folder);
                    let _ = this.update(cx, |view, cx| {
                        view.in_dialog = false;
                        match choice {
                            Ok(None) => {}
                            Ok(Some(path)) => {
                                if let Err(err) = view.logs.add(path) {
                                    view.notice = format!("{err:#}");
                                }
                                view.scroll.set_offset(Default::default());
                            }
                            Err(err) => view.notice = format!("{err:#}"),
                        }
                        cx.notify();
                    });
                })
                .detach();
            }
            Action::Scan | Action::LogPicker(_) => {
                self.in_dialog = true;
                let days = self.days;
                let mode = match action {
                    Action::LogPicker(true) => desk::Launch::LogFolder,
                    Action::LogPicker(false) => desk::Launch::LogFile,
                    _ => desk::Launch::Scan,
                };
                cx.spawn(async move |this, cx| {
                    let result = desk::elevate(mode, days);
                    let _ = this.update(cx, |view, cx| {
                        view.in_dialog = false;
                        match result {
                            Ok(()) => cx.quit(),
                            Err(e) => {
                                view.notice = format!("{e:#}");
                                cx.notify();
                            }
                        }
                    });
                })
                .detach();
            }
            Action::Packages(job) => self.start_download(job, window, cx),
            Action::OpenPatch(index) => self.downloaded_patch(index, false, window, cx),
            Action::CopyPatch(index) => self.downloaded_patch(index, true, window, cx),
            Action::Compare => {
                if let Phase::Complete(check) = &self.phase {
                    self.in_dialog = true;
                    let data = check.data.clone();
                    cx.spawn(async move |this, cx| {
                        let comparison = desk::compare(&data);
                        let _ = this.update(cx, |view, cx| {
                            view.in_dialog = false;
                            match comparison {
                                Ok(Some(diff)) => {
                                    if let Phase::Complete(check) = &mut view.phase {
                                        check.data["Comparison"] = diff;
                                        // Never silently re-open a pre-comparison snapshot.
                                        check.folder = None;
                                        view.scroll.set_offset(Default::default());
                                    }
                                }
                                Ok(None) => {}
                                Err(err) => view.notice = format!("{err:#}"),
                            }
                            cx.notify();
                        });
                    })
                    .detach();
                }
            }
            Action::Manual => {
                self.in_dialog = true;
                window.focus(&self.focus, cx);
                cx.spawn(async move |this, cx| {
                    let result = install_actions::show_manual();
                    let _ = this.update(cx, |view, cx| {
                        view.in_dialog = false;
                        if let Err(err) = result {
                            view.notice = format!("{err:#}");
                        }
                        cx.notify();
                    });
                })
                .detach();
            }
            Action::CopyPackage(kind) => {
                if let Some(result) = &self.download_result {
                    let value = result.actions.text(kind).to_owned();
                    // EmptyClipboard can dispatch messages to the prior owner.
                    self.in_dialog = true;
                    cx.spawn(async move |this, cx| {
                        let notice = install_actions::copy(kind, &value);
                        let _ = this.update(cx, |view, cx| {
                            view.in_dialog = false;
                            view.notice = tr(view.lang, notice).into();
                            cx.notify();
                        });
                    })
                    .detach();
                }
            }
            Action::OpenPackages => {
                // Shell handlers may dispatch window messages while Explorer opens.
                cx.spawn(async move |this, cx| {
                    if let Err(err) = crate::open_packages() {
                        let _ = this.update(cx, |view, cx| {
                            if !view.busy() {
                                view.notice = format!("{err:#}");
                                cx.notify();
                            }
                        });
                    }
                })
                .detach();
            }
            Action::SaveAs => {
                if matches!(self.phase, Phase::Complete(_)) {
                    self.in_dialog = true;
                    // The modal shell picker can dispatch messages. Release the
                    // view borrow before showing it, just as for Compare.
                    cx.spawn(async move |this, cx| {
                        let choice = desk::browse(true, true);
                        let _ = this.update(cx, |view, cx| {
                            view.in_dialog = false;
                            if let Phase::Complete(check) = &mut view.phase {
                                let saved = choice.and_then(|parent| {
                                    parent.map(|p| check.save_report_as(&p)).transpose()
                                });
                                view.notice = match saved {
                                    Ok(Some(path)) => format!(
                                        "{}    {}",
                                        view.lang.pair("报告已保存", "Report saved"),
                                        path.display()
                                    ),
                                    Ok(None) => view.lang.pair(
                                        "已取消另存，扫描结果已保留。",
                                        "Save canceled. Scan results retained.",
                                    ),
                                    Err(err) => format!("{err:#}"),
                                };
                            }
                            cx.notify();
                        });
                    })
                    .detach();
                }
            }
            Action::Open(folder) => {
                if let Phase::Complete(check) = &mut self.phase {
                    // Shell handlers may pump Windows messages. Release the view borrow first.
                    let path = match check.report_path(folder) {
                        Ok(path) => path,
                        Err(err) => {
                            self.notice = format!("{err:#}");
                            cx.notify();
                            return;
                        }
                    };
                    cx.spawn(async move |this, cx| {
                        if let Err(err) = open_report(&path, folder) {
                            let _ = this.update(cx, |view, cx| {
                                if !view.busy() && matches!(&view.phase, Phase::Complete(check)
                                    if check.folder.as_deref() == Some(path.as_path()) || check.folder.as_deref() == path.parent()) {
                                    view.notice = format!("{err:#}");
                                }
                                cx.notify();
                            });
                        }
                    })
                    .detach();
                }
            }
            Action::Copy => {
                if let Phase::Complete(check) = &self.phase
                    && let Some(folder) = &check.folder
                {
                    cx.write_to_clipboard(ClipboardItem::new_string(folder.display().to_string()));
                    self.notice = tr(self.lang, "已复制报告目录 / Report path copied").into();
                }
            }
        }
        cx.notify();
    }

    fn button(
        &self,
        name: impl Into<String>,
        action: Action,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let name = name.into();
        let start = matches!(action, Action::Scan) && matches!(self.phase, Phase::Idle);
        let primary = matches!(
            action,
            Action::Scan
                | Action::Open(false)
                | Action::Packages(Job::Missing | Job::Remediation(_))
        );
        let selected = matches!(action, Action::View(tab) if self.tab == tab)
            || matches!(action, Action::Lookback(days) if self.days == days);
        let enabled = match action {
            Action::PatchStatus(_) => false,
            Action::Pause | Action::Cancel => {
                self.downloading
                    && !self.in_dialog
                    && !self.job.local()
                    && !transfer::download_progress().cancelled
            }
            Action::CopyPackage(kind) => {
                !self.busy()
                    && self
                        .download_result
                        .as_ref()
                        .is_some_and(|r| !r.actions.text(kind).is_empty())
            }
            _ => !self.busy(),
        };
        let (fg, bg, edge, hover) = if !enabled {
            (MUTED, 0xeff3f6, LINE, 0xeff3f6)
        } else if primary {
            (PAPER, TEAL, TEAL, 0x005b59)
        } else if selected
            || matches!(
                action,
                Action::Packages(Job::Download) | Action::OpenPatch(_)
            )
        {
            (TEAL, ICE, 0xa9dcd6, 0xd6eeec)
        } else {
            (INK, PAPER, LINE, 0xeff5f8)
        };
        let id: gpui::ElementId = match action {
            Action::Lookback(days) => ("lookback", days).into(),
            Action::View(tab) => ("nav", tab as u32).into(),
            Action::Language => "language".into(),
            Action::Scan => "scan".into(),
            Action::LogPicker(false) => "log-file".into(),
            Action::LogPicker(true) => "log-folder".into(),
            Action::ClearLogs => "clear-logs".into(),
            Action::Compare => "compare".into(),
            Action::Pause => "pause".into(),
            Action::Cancel => "cancel".into(),
            Action::Packages(Job::Download) => "package-download".into(),
            Action::Packages(Job::Missing) => "package-missing".into(),
            Action::Packages(Job::ImportFile) => "import-file".into(),
            Action::Packages(Job::ImportFolder) => "import-folder".into(),
            Action::Packages(Job::Remediation(index)) | Action::PatchStatus(index) => {
                ("remediation", index).into()
            }
            Action::OpenPatch(index) => ("patch-open", index).into(),
            Action::CopyPatch(index) => ("patch-copy", index).into(),
            Action::Days => "days".into(),
            Action::Wsus => "wsus".into(),
            Action::Manual => "manual-install".into(),
            Action::CopyPackage(CopyKind::Commands) => "copy-commands".into(),
            Action::CopyPackage(CopyKind::Links) => "copy-msu".into(),
            Action::OpenPackages => "packages".into(),
            Action::Open(false) => "report".into(),
            Action::Open(true) => "folder".into(),
            Action::SaveAs => "report-save-as".into(),
            Action::Copy => "copy".into(),
        };
        row()
            .id(id)
            .when(enabled, |v| v.focusable().tab_stop(true).cursor_pointer())
            .role(if matches!(action, Action::View(_)) {
                Role::Tab
            } else {
                Role::Button
            })
            .when(matches!(action, Action::View(_)), |v| {
                v.aria_selected(selected)
            })
            .aria_label(name.clone())
            .justify_center()
            .min_h(px(
                if matches!(action, Action::View(_)) && self.lang == Lang::Both {
                    48.
                } else {
                    36.
                },
            ))
            .px_2()
            .when(
                matches!(action, Action::Lookback(_) | Action::View(_)),
                |v| v.flex_1().min_w_0(),
            )
            .rounded_md()
            .bg(rgb(bg))
            .border_1()
            .border_color(rgb(edge))
            .hover(move |style| style.bg(rgb(hover)))
            .focus_visible(|style| style.border_color(rgb(0x2375ea)).border_2())
            .when(enabled, |v| {
                v.on_click(cx.listener(move |this, _, window, cx| this.act(action, window, cx)))
                    .on_key_down(cx.listener(move |this, event: &KeyDownEvent, window, cx| {
                        if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                            if !event.is_held {
                                this.act(action, window, cx);
                            }
                            cx.stop_propagation();
                        }
                    }))
            })
            .child(
                bold(
                    name,
                    if matches!(action, Action::View(_)) {
                        12.
                    } else if start {
                        14.
                    } else {
                        13.
                    },
                    fg,
                )
                .text_center(),
            )
    }

    fn navigation(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let mut nav = row()
            .id("dashboard-tabs")
            .role(Role::TabList)
            .w_full()
            .gap_1()
            .bg(rgb(PAPER))
            .px_3()
            .py_2()
            .flex_shrink_0()
            .border_b_1()
            .border_color(rgb(LINE));
        for (tab, zh, en) in TABS {
            let label = if self.lang == Lang::Both {
                format!("{zh}\n{en}")
            } else {
                self.lang.pair(zh, en)
            };
            nav = nav.child(self.button(label, Action::View(tab), cx));
        }
        nav
    }

    fn scan_button(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let label = match self.phase {
            Phase::Idle => "开始扫描 / Start scan",
            Phase::Running(_) => "扫描中 / Scanning",
            Phase::Complete(_) => "重新扫描 / Rescan",
            Phase::Failed(_) => "重试 / Retry",
        };
        self.button(tr(self.lang, label), Action::Scan, cx).px_4()
    }

    fn package_buttons(&self, cx: &mut Context<Self>) -> Div {
        let mut buttons = row().gap_2().flex_wrap();
        if matches!(&self.phase,Phase::Complete(check) if check.download_input()["MissingPlanAvailable"]==true)
        {
            buttons = buttons.child(self.button(
                tr(self.lang, "下载全部缺项 / Download missing"),
                Action::Packages(Job::Missing),
                cx,
            ));
        }
        buttons = buttons
            .child(self.button(
                tr(self.lang, DOWNLOAD_BUTTON),
                Action::Packages(Job::Download),
                cx,
            ))
            .child(self.button(tr(self.lang, PACKAGES_BUTTON), Action::OpenPackages, cx))
            .child(self.button(tr(self.lang, install_actions::MANUAL), Action::Manual, cx));
        if self.tab == Tab::Updates {
            buttons = buttons.child(self.button(
                tr(self.lang, "导入本地包 / Import package"),
                Action::Packages(Job::ImportFile),
                cx,
            ));
        }
        if self.tab == Tab::Downloads || self.wsus_url.is_empty() {
            return buttons;
        }
        col()
            .gap_1()
            .child(buttons)
            .child(
                label(
                    source_status(&self.wsus_url, self.wsus_options.oss),
                    13.,
                    MUTED,
                )
                .truncate(),
            )
            .when_some(wsus_warning(&self.wsus_url, self.wsus_options), |v, msg| {
                v.child(bold(tr(self.lang, msg), 13., RED))
            })
    }

    fn sources(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang;
        let address = if self.wsus_url.is_empty() {
            tr(lang, "尚未配置 / Not configured").to_owned()
        } else {
            source_status(&self.wsus_url, self.wsus_options.oss)
        };
        panel()
            .overflow_hidden()
            .child(
                col()
                    .p_4()
                    .gap_2()
                    .child(bold(tr(lang, "下载来源 / Download source"), 17., INK))
                    .child(
                        row()
                            .gap_2()
                            .child(self.button(
                                tr(lang, "配置 OSS 或 WSUS / Configure OSS or WSUS"),
                                Action::Wsus,
                                cx,
                            ))
                            .child(label(address, 14., INK).flex_1().min_w_0().truncate()),
                    )
                    .when_some(
                        wsus_warning(&self.wsus_url, self.wsus_options),
                        |v, message| v.child(bold(tr(lang, message), 13., RED)),
                    )
                    .child(self.package_buttons(cx))
                    .child(label(tr(lang, WSUS_NOTE), 13., MUTED)),
            )
            .child(
                col()
                    .bg(rgb(0xf8fafc))
                    .border_t_1()
                    .border_color(rgb(LINE))
                    .p_4()
                    .gap_2()
                    .child(bold(tr(lang, "离线验包 / Verify local packages"), 17., INK))
                    .child(label(tr(lang, IMPORT_HELP), 14., MUTED))
                    .child(
                        row()
                            .flex_wrap()
                            .gap_2()
                            .child(self.button(
                                tr(lang, "选择补丁文件 / Choose file"),
                                Action::Packages(Job::ImportFile),
                                cx,
                            ))
                            .child(self.button(
                                tr(lang, "选择补丁目录 / Choose folder"),
                                Action::Packages(Job::ImportFolder),
                                cx,
                            )),
                    ),
            )
    }

    fn welcome(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang;
        let mut choices = row().gap_2();
        for days in LOOKBACKS {
            let selected = if self.days == days { "✓  " } else { "" };
            choices = choices.child(self.button(
                format!(
                    "{selected}{}",
                    lang.pair(&format!("{days} 天"), &format!("{days} days"))
                ),
                Action::Lookback(days),
                cx,
            ));
        }
        let intro = col()
            .px_5()
            .py_4()
            .gap_2()
            .child(
                row()
                    .justify_between()
                    .child(bold(
                        tr(lang, "本机安全自查 / Local security check"),
                        21.,
                        INK,
                    ))
                    .child(
                        row()
                            .rounded_full()
                            .px_3()
                            .py_1()
                            .gap_2()
                            .bg(rgb(ICE))
                            .child(div().size(px(7.)).bg(rgb(TEAL)).rounded_full())
                            .child(bold(tr(lang, "就绪 / Ready"), 13., TEAL)),
                    ),
            )
            .child(label(scan_help(lang), 14., INK))
            .child(bold(
                tr(lang, "日志与文件回溯范围 / Log and file lookback"),
                13.,
                MUTED,
            ))
            .child(choices)
            .child(self.scan_button(cx))
            .child(label(
                tr(
                    lang,
                    if self.elevated {
                        "按 Enter 开始深度检查。 / Press Enter for an administrator scan."
                    } else {
                        "按 Enter 开始扫描，Windows 将请求管理员授权。 / Press Enter to start. Windows will request administrator approval."
                    },
                ),
                13.,
                MUTED,
            ));
        col().items_center().child(
            panel()
                .w_full()
                .max_w(px(780.))
                .overflow_hidden()
                .child(intro)
                .child(
                    col()
                        .bg(rgb(0xf8fafc))
                        .border_t_1()
                        .border_color(rgb(LINE))
                        .px_5()
                        .py_3()
                        .gap_2()
                        .child(label(tr(lang, STAGING_HELP), 13., MUTED))
                        .child(self.package_buttons(cx)),
                ),
        )
    }

    fn transfer_card(&self, cx: &mut Context<Self>) -> Div {
        let lang = self.lang;
        let mut card = panel()
            .p_4()
            .gap_3()
            .child(bold(
                tr(
                    lang,
                    if self.job.local() {
                        "离线校验 / Offline verification"
                    } else {
                        "下载与校验 / Download and verification"
                    },
                ),
                18.,
                INK,
            ))
            .child(label(&self.notice, 14., MUTED));
        if self.job.local() {
            return card;
        }
        card = card
            .child(
                label(
                    source_status(&self.wsus_url, self.wsus_options.oss),
                    13.,
                    INK,
                )
                .truncate(),
            )
            .when_some(
                wsus_warning(&self.wsus_url, self.wsus_options),
                |v, message| v.child(bold(tr(lang, message), 13., RED)),
            );
        let p = transfer::download_progress();
        if p.total > 0 {
            let fraction = (p.received.min(p.total) as f64 / p.total as f64) as f32;
            let mib = 1048576.0;
            let remaining = if p.eta == 0 {
                "—".into()
            } else {
                format!("{} s", p.eta)
            };
            card = card
                .child(
                    row()
                        .gap_2()
                        .child(bold(format!("{:.1}%", 100. * fraction), 19., TEAL))
                        .child(label(
                            format!(
                                "{:.1} / {:.1} MiB",
                                p.received as f64 / mib,
                                p.total as f64 / mib
                            ),
                            14.,
                            INK,
                        )),
                )
                .child(
                    div()
                        .id("transfer-progress")
                        .role(Role::ProgressIndicator)
                        .aria_label(p.label())
                        .w_full()
                        .h(px(8.))
                        .bg(rgb(LINE))
                        .rounded_full()
                        .overflow_hidden()
                        .child(div().h_full().w(gpui::relative(fraction)).bg(rgb(TEAL))),
                )
                .child(label(
                    format!(
                        "{:.1} MiB/s     ·     {}  {remaining}     ·     {}  {}",
                        p.speed as f64 / mib,
                        tr(lang, "预计剩余 / ETA"),
                        tr(lang, "重试 / Retries"),
                        p.retries
                    ),
                    14.,
                    INK,
                ));
        }
        let status = if p.cancelled {
            "正在取消，等待当前操作结束。 / Cancelling after the current operation."
        } else if p.paused {
            "已请求暂停。再次点击继续接收。 / Pause requested. Select Resume to continue."
        } else {
            "暂停或取消将在当前读写结束后生效。 / Pause or cancel takes effect after the current I/O operation."
        };
        card.child(
            row()
                .gap_2()
                .flex_wrap()
                .child(self.button(
                    tr(
                        lang,
                        if p.paused {
                            "继续 / Resume"
                        } else {
                            "暂停 / Pause"
                        },
                    ),
                    Action::Pause,
                    cx,
                ))
                .child(self.button(tr(lang, "取消下载 / Cancel download"), Action::Cancel, cx)),
        )
        .child(label(tr(lang, status), 13., MUTED))
    }

    fn progress(&self, current: u8) -> Div {
        let mut list = panel().p_6().gap_4().w_full().max_w(px(680.));
        list = list.child(
            row()
                .justify_between()
                .child(bold(
                    tr(self.lang, "正在检查本机 / Checking this device"),
                    21.,
                    INK,
                ))
                .child(bold(
                    format!("{:02}:{:02}", self.seconds / 60, self.seconds % 60),
                    17.,
                    TEAL,
                )),
        );
        for stage in 1..=4 {
            let active = stage == current;
            let done = stage < current;
            list = list.child(
                row()
                    .px_4()
                    .py_3()
                    .gap_3()
                    .rounded_md()
                    .bg(rgb(if active { ICE } else { PAPER }))
                    .child(
                        row()
                            .size(px(30.))
                            .rounded_full()
                            .justify_center()
                            .bg(rgb(if active || done { TEAL } else { LINE }))
                            .child(bold(
                                if done {
                                    "✓".into()
                                } else {
                                    stage.to_string()
                                },
                                14.,
                                if active || done { PAPER } else { MUTED },
                            )),
                    )
                    .child(label(
                        tr(self.lang, stage_name(stage)),
                        15.,
                        if active { TEAL } else { INK },
                    )),
            );
        }
        let source = tr(self.lang, "扫描全程离线 / Scans stay offline");
        col()
            .items_center()
            .pt_4()
            .child(list.child(label(source, 13., MUTED).truncate()))
    }

    fn overview(&self, check: &Assessment) -> Div {
        let data = &check.data;
        let lang = self.lang;
        let metric = |title: &str, value: String, tone| metric(tr(lang, title), value, tone);
        let decision = &data["Decision"];
        let [(missing, required), _, _, (review, uncertain)] = package_lines(&data["SummaryEn"]);
        let missing_color = match decision["Plan"]["MissingCount"].as_u64() {
            Some(0) => INK,
            Some(_) => RED,
            None => OCHRE,
        };
        panel()
            .overflow_hidden()
            .child(
                row()
                    .items_stretch()
                    .children(cve_views(data).map(|view| view.localized(lang).column())),
            )
            .child(
                metric_row()
                    .child(metric(
                        missing,
                        localized_packages(lang, required),
                        missing_color,
                    ))
                    .child(metric(review, localized_packages(lang, uncertain), INK)),
            )
            .child(
                col()
                    .px_4()
                    .py_3()
                    .border_t_1()
                    .border_color(rgb(LINE))
                    .gap_1()
                    .child(bold(tr(lang, "处置建议 / Next steps"), 13., MUTED))
                    .when(lang != Lang::En, |v| {
                        v.child(label(text(&decision["Advice"]), 15., INK))
                    })
                    .when(lang != Lang::Zh, |v| {
                        v.child(label(text(&decision["AdviceEn"]), 14., MUTED))
                    }),
            )
            .child(
                metric_row()
                    .child(metric(
                        "IIS Web 服务 / Web service",
                        format!(
                            "{} · W3C  {}",
                            summary(lang, data, "Web服务安装", "WebServiceInstalled"),
                            summary(lang, data, "W3C日志配置", "W3CLogging")
                        ),
                        if data["WebServiceInstalled"].is_boolean() {
                            INK
                        } else {
                            OCHRE
                        },
                    ))
                    .child(metric(
                        "入侵线索 / Incident assessment",
                        decision_text(lang, data, "IncidentState"),
                        status_tone(&decision["IncidentState"]),
                    ))
                    .child(metric(
                        "采集覆盖 / Coverage",
                        decision_text(lang, data, "CoverageState"),
                        status_tone(&decision["CoverageState"]),
                    )),
            )
    }

    fn evidence(&self, data: &Value) -> Div {
        let lang = self.lang;
        let metric = |title: &str, value: String, tone| metric(tr(lang, title), value, tone);
        let mut cards = panel().overflow_hidden();
        if self.tab == Tab::Findings {
            cards = cards.child(item(
                tr(lang, "需复核线索 / Findings"),
                finding_count(data).to_string(),
            ));
        }
        if self.tab == Tab::Updates {
            let [_, (applicable, kbs), (covered, installed), _] = package_lines(&data["SummaryEn"]);
            cards = cards.child(
                metric_row()
                    .child(metric(applicable, localized_packages(lang, kbs), INK))
                    .child(metric(covered, localized_packages(lang, installed), INK)),
            );
        }
        let fields: &[(&str, &str, &str)] = match self.tab {
            Tab::Host => &[
                ("IIS 组件 / Components", "IIS组件", "IISComponents"),
                ("W3SVC", "W3SVC说明", "ServiceDescription"),
                ("W3C 日志 / W3C logging", "W3C日志配置", "W3CLogging"),
                ("工作进程 / Workers", "加载版本", "LoadedVersion"),
                ("日志覆盖 / Log coverage", "日志覆盖", "LogCoverage"),
                ("采集时间 / UTC", "采集UTC", "CollectedUTC"),
            ],
            Tab::Updates => &[
                (".NET 3.5", "Net35说明", "Net35Description"),
                (".NET 4.x", "Net4", "Net4"),
                ("整机启动 / Boot UTC", "整机启动UTC", "BootUTC"),
                (
                    "系统标志 / System flags",
                    "待重启标志说明",
                    "PendingDescription",
                ),
                ("工作进程 / Workers", "加载版本", "LoadedVersion"),
            ],
            Tab::Findings => &[
                ("可疑请求 / Requests", "可疑请求", "Requests"),
                ("异常进程 / Processes", "异常进程", "Processes"),
                ("可疑文件 / Files", "可疑文件", "Files"),
                ("WebShell", "可疑WebShell", "WebShell"),
                (
                    "持久化等 / Persistence",
                    "持久化等线索",
                    "PersistenceAndOther",
                ),
                (
                    "关联线索 / Correlated",
                    "入侵关联线索",
                    "CorrelatedIndicators",
                ),
                ("普通清单 / Inventory", "普通清单条数", "Inventory"),
            ],
            _ => &[],
        };
        for (title, zh, en) in fields {
            cards = cards.child(item(tr(lang, title), summary(lang, data, zh, en)));
        }
        if self.tab == Tab::Host {
            let defender = |key: &str| {
                let code = data[key].as_str().unwrap_or_default();
                let zh = &data["LabelsZh"][key][code];
                let en = &data["LabelsEn"][key][code];
                if zh.is_string() && en.is_string() {
                    pair(lang, zh, en)
                } else {
                    tr(lang, "未采集 / Not collected").to_owned()
                }
            };
            cards = cards.child(
                metric_row()
                    .child(metric(
                        "Defender 服务 / Defender service",
                        defender("DefenderService"),
                        INK,
                    ))
                    .child(metric(
                        "Defender 配置 / Defender settings",
                        defender("DefenderLive"),
                        INK,
                    ))
                    .child(metric(
                        "Defender 历史日志 / Defender event history",
                        tr(lang, "单独检查 / Checked separately").to_owned(),
                        INK,
                    )),
            );
        }
        if self.tab == Tab::Updates {
            for view in cve_views(data).map(|v| v.localized(lang)) {
                cards = cards
                    .child(metric_row().child(metric(
                        view.title,
                        view.patch(),
                        status_tone(&view.assessment["PatchState"]),
                    )))
                    .child(item(tr(lang, "版本 / Versions"), view.versions()))
                    .child(item(
                        tr(lang, "补丁 / Updates"),
                        format!("{}\n{}", view.applicable(), view.evidence()),
                    ))
                    .child(item(tr(lang, "整机重启 / Reboot"), view.reboot()))
                    .child(item(tr(lang, "处置建议 / Next steps"), view.advice()));
                for update in view.updates.as_array().into_iter().flatten() {
                    cards = cards.child(item(
                        update_heading(lang, update),
                        update_text(lang, data, update),
                    ));
                }
            }
            cards = cards.child(
                metric_row()
                    .child(metric(
                        ".NET 磁盘组件 / On-disk components",
                        decision_text(lang, data, "ComponentState"),
                        status_tone(&data["Decision"]["ComponentState"]),
                    ))
                    .child(metric(
                        ".NET 加载版本 / Loaded version",
                        decision_text(lang, data, "RuntimeState"),
                        status_tone(&data["Decision"]["RuntimeState"]),
                    )),
            );
            for dll in data["Disk"].as_array().into_iter().flatten() {
                let key = dll["State"].as_str().unwrap_or("UNKNOWN");
                cards = cards.child(item(
                    format!(
                        "CLR {} · {}-bit\nSystem.Web.dll",
                        text(&dll["CLR"]),
                        text(&dll["Bits"])
                    ),
                    format!(
                        "{}    ·    {} {}    ·    {}\n{}",
                        text(&dll["Version"]),
                        tr(lang, "最低 / Minimum"),
                        text(&dll["Minimum"]),
                        pair(
                            lang,
                            &data["LabelsZh"]["State"][key],
                            &data["LabelsEn"]["State"][key]
                        ),
                        text(&dll["Path"])
                    ),
                ));
            }
        }
        if self.tab == Tab::Findings {
            for view in cve_views(data).map(|v| v.localized(lang)) {
                cards = cards
                    .child(
                        metric_row()
                            .child(metric(
                                view.title,
                                view.incident(),
                                status_tone(&view.assessment["IncidentState"]),
                            ))
                            .child(metric(
                                "审计覆盖 / Audit coverage",
                                view.coverage(),
                                status_tone(&view.assessment["CoverageState"]),
                            )),
                    )
                    .child(item(
                        tr(lang, "线索 / Indicators"),
                        format!("{}\n{}", view.requests(), view.indicators()),
                    ))
                    .child(item(
                        tr(lang, "归因 / Attribution"),
                        pair(
                            lang,
                            &view.assessment["AttributionZh"],
                            &view.assessment["AttributionEn"],
                        ),
                    ))
                    .child(item(tr(lang, "证据索引 / References"), view.refs()))
                    .child(item(
                        tr(lang, "排查建议 / Investigation"),
                        view.investigation(),
                    ));
            }
            cards = cards.child(label(tr(lang, ATTRIBUTION_NOTE), 13., MUTED).p_3());
            if let Some(links) = timeline(lang, data) {
                cards = cards.child(item(
                    tr(lang, "主机行为时间线 / Host activity timeline"),
                    links,
                ));
            }
            cards = cards.child(item(
                tr(lang, "恶意哈希 / Hash matches"),
                text(&data["Counts"]["MaliciousFile"]),
            ));
            let mut findings: Vec<_> = data["Findings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|entry| entry["Kind"] != "Inventory")
                .collect();
            // A flood of low-confidence request matches must not obscure urgent findings.
            findings.sort_by_key(|entry| match entry["Kind"].as_str() {
                Some("Incident" | "MaliciousFile") => 0,
                Some("Request") => 2,
                _ => 1,
            });
            for entry in findings.into_iter().take(20) {
                cards = cards.child(item(
                    pair(lang, &entry["KindZh"], &entry["KindEn"]),
                    format!(
                        "{}\n{}",
                        pair(lang, &entry["Rule"], &entry["RuleEn"]),
                        pair(lang, &entry["Evidence"], &entry["EvidenceEn"])
                    ),
                ));
            }
            cards = cards.child(label(tr(lang, FINDING_LIMIT), 12., MUTED).p_3());
        }
        if self.tab == Tab::Findings {
            cards = cards.child(metric_row().child(metric(
                "采集缺口 / Coverage gaps",
                text(&data["SummaryEn"]["GapTypes"]),
                OCHRE,
            )));
            let coverage = |key: &str, title: &str| {
                let count = data["FileCoverage"][key].as_u64().map_or_else(
                    || tr(lang, "未采集 / Not collected").to_owned(),
                    |n| n.to_string(),
                );
                metric(title, count, INK)
            };
            cards = cards
                .child(
                    metric_row()
                        .child(coverage("Hashed", "已计算 SHA-256 的文件\nFiles hashed with SHA-256"))
                        .child(coverage(
                            "ExcludedBySize",
                            "超 8 MiB 未计算哈希的普通程序\nUnhashed program files over 8 MiB",
                        ))
                        .child(coverage(
                            "SkippedByBudget",
                            "因读取预算不足跳过的文件\nFiles skipped due to the read limit",
                        )),
                )
                .child(
                    metric_row()
                        .child(coverage(
                            "OversizedContent",
                            "超出大小限制的页面或可疑文件\nPages or suspicious files over the size limit",
                        ))
                        .child(coverage(
                            "MissingQueryField",
                            "未启用 cs-uri-query 的 W3C 日志行\nW3C rows without the cs-uri-query field",
                        ))
                        .child(metric(
                            "日志覆盖\nLog coverage",
                            summary(lang,data, "日志覆盖", "LogCoverage"),
                            INK,
                        )),
                );
            cards = self.gaps(cards, data);
        }
        cards
    }

    fn gaps(&self, mut cards: Div, data: &Value) -> Div {
        let lang = self.lang;
        for gap in list(&data["GapGuide"]) {
            cards = cards.child(item(
                field(lang, gap, "Area"),
                format!(
                    "{}\n{}",
                    pair(lang, &gap["Reason"], &gap["ReasonEn"]),
                    field(lang, gap, "NextStep")
                ),
            ));
        }
        cards
    }
}

// Compact, read-only views of the same structured evidence used by the report.
// No UI-side inference of package applicability, exposure or reboot order.
fn field(lang: Lang, data: &Value, key: &str) -> String {
    pair(lang, &data[format!("{key}Zh")], &data[format!("{key}En")])
}

fn list(data: &Value) -> impl Iterator<Item = &Value> {
    data.as_array().into_iter().flatten()
}

fn section_title(lang: Lang, title: &str) -> Div {
    bold(tr(lang, title), 17., INK).px_4().py_3()
}

fn patch_readiness(data: &Value, update: &Value, lang: Lang) -> Option<String> {
    if update["Prerequisite"] == true {
        return None;
    }
    Some(match desk::readiness_for(data, &update["KB"])? {
        "SSU_RECOMMENDED" => lang.pair("建议更新服务堆栈", "SSU recommended"),
        "NEEDS_LCU" => lang.pair("先补累积更新", "LCU needed first"),
        "NEEDS_SSU" => lang.pair("先更新服务堆栈", "SSU needed first"),
        "PREREQS_MET" => lang.pair(
            "前置版本达标，核对适用性",
            "Version checks passed. Check applicability",
        ),
        _ => lang.pair("核对前置条件", "Check prerequisites"),
    })
}

fn patch_status(update: &Value, lang: Lang) -> String {
    match (update["StatusZh"].as_str(), update["StatusEn"].as_str()) {
        (Some(zh), Some(en)) => translated_lines(lang, zh, en),
        _ => field(lang, update, "Status"),
    }
}

fn installed_tone(update: &Value) -> u32 {
    match update["Activation"].as_str() {
        Some("VERIFIED") => desk::Tone::Pass.colors().0,
        Some("PENDING") => RED,
        _ => OCHRE,
    }
}

fn table<const N: usize>(cells: [String; N], tone: u32, header: bool) -> Div {
    let mut line = row()
        .items_start()
        .w_full()
        .px_4()
        .py_2()
        .gap_3()
        .border_t_1()
        .border_color(rgb(LINE));
    if header {
        line = line.bg(rgb(0xf1f5f8));
    }
    for (index, value) in cells.into_iter().enumerate() {
        let color = if header {
            MUTED
        } else if index + 1 == N {
            tone
        } else {
            INK
        };
        let cell = if header || index == 0 || index + 1 == N {
            bold(value, 13., color)
        } else {
            label(value, 13., color)
        };
        line = line.child(cell.flex_1().min_w_0().overflow_hidden());
    }
    line
}

impl Dashboard {
    fn timeline_card(&self, data: &Value) -> Div {
        let lang = self.lang;
        let mut timeline = panel()
            .child(section_title(
                lang,
                "补丁生效时间线 / Update and boot timeline",
            ))
            .child(item(
                tr(lang, "整机启动 UTC / Last boot UTC"),
                text(&data["BootUtc"]),
            ));
        for update in list(&data["PatchTimeline"]) {
            timeline = timeline.child(item(text(&update["CVE"]), field(lang, update, "Reason")));
        }
        timeline
    }

    fn installation_card(order: desk::InstallationOrder) -> Div {
        // Keep long bilingual instructions in the page's scroll area. The
        // package table below has separate, independently indexed controls.
        let mut card = panel().child(bold(order.title, 17., INK).px_4().py_3());
        for step in order.steps {
            card = card.child(
                col()
                    .flex_shrink_0()
                    .border_t_1()
                    .border_color(rgb(LINE))
                    .px_4()
                    .py_2()
                    .gap_1()
                    .child(bold(step.title, 14., TEAL))
                    .child(label(step.action, 14., INK))
                    .child(label(step.reboot, 13., MUTED)),
            );
        }
        card.child(label(order.guide, 13., INK).bg(rgb(ICE)).px_4().py_3())
    }

    fn plan_table(&self, data: &Value, cx: &mut Context<Self>) -> Div {
        let lang = self.lang;
        let mut plan = panel().child(section_title(
            lang,
            "本机修复方案 / Remediation for this device",
        ));
        let count = &data["Decision"]["Plan"]["Count"];
        if count.is_null() {
            plan = plan.child(label(tr(lang, UNKNOWN_SCOPE), 14., OCHRE).px_4().pb_3());
        } else if count == 0 && list(&data["Remediation"]).next().is_none() {
            plan = plan.child(
                label(tr(lang, "无适用补丁 / No applicable updates"), 14., INK)
                    .px_4()
                    .pb_3(),
            );
        }
        let prerequisites = desk::windows_prerequisites(data, lang);
        if let Some(note) = &prerequisites {
            plan = plan.child(label(note.clone(), 14., OCHRE).px_4().pb_3());
        }
        if list(&data["Remediation"]).next().is_some() {
            let width = px(match lang {
                Lang::Both => 248.,
                Lang::En => 166.,
                Lang::Zh => 132.,
            });
            if list(&data["Remediation"])
                .any(|row| desk::patch_action(row) == desk::PatchAction::Downloaded)
            {
                let help = lang.pair(
                    "点击“已下载”打开补丁目录。复制安装命令前会重新校验补丁。",
                    "Select Downloaded to open the package folder. Copying a command verifies the package again.",
                );
                plan = plan.child(label(help, 13., MUTED).px_4().pb_3());
            }
            plan = plan.child(
                table(
                    [format!(
                        "{}    ·    {}",
                        tr(lang, "补丁与组件 / Update and components"),
                        tr(lang, "安装状态 / Installation status"),
                    )],
                    MUTED,
                    true,
                )
                .child(
                    bold(tr(lang, "操作 / Action"), 13., MUTED)
                        .w(width)
                        .flex_shrink_0()
                        .text_center(),
                ),
            );
            for (index, update) in list(&data["Remediation"]).enumerate() {
                let mut id = format!("{}    {}", text(&update["KB"]), text(&update["Components"]));
                if let Some(kb) = update["Includes"].as_str().filter(|s| !s.is_empty()) {
                    id.push_str(&format!("\n{} {kb}", tr(lang, "包含 / Includes")));
                }
                if let Some(kb) = update["EvidenceKB"].as_str().filter(|s| !s.is_empty()) {
                    id.push_str(&format!("\n{} {kb}", tr(lang, "安装记录 / Detected KB")));
                }
                if let Some(note) = patch_readiness(data, update, lang) {
                    id.push_str(&format!("\n{note}"));
                }
                let status = desk::patch_action(update);
                if status == desk::PatchAction::Downloaded
                    && let Some(actual) = update["CachedPackage"]["KB"]
                        .as_str()
                        .filter(|actual| update["KB"] != *actual)
                {
                    id.push_str(&format!(
                        "\n{} {actual}",
                        tr(lang, "本地包 / Local package")
                    ));
                }
                let (tone, action) = match status {
                    desk::PatchAction::Download => (RED, Action::Packages(Job::Remediation(index))),
                    desk::PatchAction::Downloaded => (RED, Action::OpenPatch(index)),
                    desk::PatchAction::Installed => {
                        (installed_tone(update), Action::PatchStatus(index))
                    }
                    desk::PatchAction::Satisfied => {
                        (desk::Tone::Pass.colors().0, Action::PatchStatus(index))
                    }
                    desk::PatchAction::Pending | desk::PatchAction::Review => {
                        (OCHRE, Action::PatchStatus(index))
                    }
                };
                let caption = status.caption(lang);
                let mut button = |caption: String, action| {
                    let accessible = format!("{caption} {}", text(&update["KB"]));
                    self.button(caption, action, cx)
                        .aria_label(accessible)
                        .w_full()
                };
                let mut buttons = col()
                    .w(width)
                    .flex_shrink_0()
                    .gap_1()
                    .child(button(caption, action));
                if status == desk::PatchAction::Downloaded {
                    buttons = buttons.child(button(
                        desk::copy_patch_caption(lang),
                        Action::CopyPatch(index),
                    ));
                }
                // Let both translations wrap across the entire row, even on a
                // narrow RDP desktop with both package buttons visible.
                let (ink, paper) = installation_alert(update, lang)
                    .map_or((tone, PAPER), |(alert, _)| alert.colors());
                plan = plan.child(
                    col()
                        .flex_shrink_0()
                        .bg(rgb(paper))
                        .child(table([id], INK, false).child(buttons))
                        .child(
                            bold(patch_status(update, lang), 14., ink)
                                .flex_shrink_0()
                                .px_4()
                                .pb_2(),
                        ),
                );
            }
        }
        if let Some(guide) = desk::installation_guide(data, lang) {
            plan = plan.child(label(guide, 13., MUTED).p_4());
        }
        plan
    }

    fn system_card(&self, data: &Value) -> Div {
        let lang = self.lang;
        let profile = &data["HostProfile"];
        let mut card = panel()
            .child(section_title(lang, "系统识别依据 / System identification"))
            .child(item(
                tr(lang, "操作系统 / Operating system"),
                format!("{}   ·   x64", text(&data["OS"])),
            ))
            .child(item(
                tr(lang, "版本 / Version"),
                format!(
                    "{}   ·   Build {}.{}   ·   ProductType {}",
                    text(&profile["DisplayVersion"]),
                    text(&data["Build"]),
                    text(&data["UBR"]),
                    text(&data["ProductType"])
                ),
            ))
            .child(item(
                tr(lang, "识别依据 / Evidence"),
                field(lang, profile, "Reason"),
            ))
            .child(item(".NET Framework", field(lang, profile, "Framework")))
            .child(section_title(
                lang,
                "站点与应用程序池 / Sites and application pools",
            ));
        let mut rows = list(&data["Applications"]).peekable();
        if rows.peek().is_some() {
            card = card.child(table(
                [
                    "应用 / App",
                    "应用程序池 / Pool",
                    "运行时 / Runtime",
                    "映射 / Mapping",
                ]
                .map(|k| tr(lang, k).to_owned()),
                MUTED,
                true,
            ));
            for app in rows.take(100) {
                card = card.child(table(
                    [
                        format!(
                            "#{}   {}{}",
                            text(&app["SiteId"]),
                            text(&app["Site"]),
                            text(&app["Path"])
                        ),
                        format!("{}\n{}", text(&app["Pool"]), field(lang, app, "State")),
                        format!("CLR {}\n{} bit", text(&app["CLR"]), text(&app["Bits"])),
                        field(lang, app, "Mapping"),
                    ],
                    INK,
                    false,
                ));
                if let Some(note) = app["AdviceZh"].as_str().filter(|s| !s.is_empty()) {
                    card = card.child(
                        label(
                            lang.pair(note, app["AdviceEn"].as_str().unwrap_or_default()),
                            13.,
                            MUTED,
                        )
                        .px_4()
                        .pb_2(),
                    );
                }
            }
            if list(&data["Applications"]).count() > 100 {
                card = card.child(label(tr(lang, APP_LIMIT), 13., OCHRE).p_3());
            }
        } else {
            card = card.child(label(tr(lang, NO_APPLICATION_DATA), 14., MUTED).px_4());
        }
        card.child(label(tr(lang, POOL_NOTE), 13., MUTED).p_4())
    }

    fn diff_table(&self, diff: &Value) -> Div {
        let lang = self.lang;
        let mut panel = col()
            .child(item(
                tr(lang, "上次检查 UTC / Previous scan UTC"),
                text(&diff["PreviousUtc"]),
            ))
            .child(label(tr(lang, COMPARISON_NOTE), 13., MUTED).py_3())
            .child(table(
                ["指标 / Metric", "整改前 / Previous", "本次 / Current"]
                    .map(|t| tr(lang, t).to_owned()),
                MUTED,
                true,
            ));
        let mut rows: Vec<_> = list(&diff["Rows"]).collect();
        rows.sort_by_key(|r| r["Changed"] != true);
        for entry in rows {
            let changed = entry["Changed"] == true;
            let marker = if changed { "Δ  " } else { "" };
            panel = panel.child(table(
                [
                    format!("{marker}{}", field(lang, entry, "Metric")),
                    text(&entry["Before"]),
                    text(&entry["After"]),
                ],
                if changed { OCHRE } else { INK },
                false,
            ));
        }
        panel
    }
}

impl Dashboard {
    fn task_results(&self, cx: &mut Context<Self>) -> Div {
        let mut group = col().gap_3();
        let lang = self.lang;
        if self.downloading {
            return group.child(self.transfer_card(cx));
        }
        if let Some(result) = &self.download_result {
            let (issue, details) = result.display(lang);
            if let Some(problem) = issue {
                let title = if self.job.local() {
                    "离线校验未完成 / Offline verification incomplete"
                } else {
                    DOWNLOAD_PROBLEM
                };
                group = group.child(
                    panel()
                        .p_3()
                        .gap_1()
                        .border_color(rgb(0xe7a9a4))
                        .bg(rgb(0xfff6f5))
                        .child(bold(tr(lang, title), 16., RED))
                        .child(label(problem, 14., INK)),
                );
            }
            let actions = &result.actions;
            if actions.available() {
                group = group.child(
                    panel()
                        .p_3()
                        .gap_2()
                        .when(!actions.verified.is_empty(), |v| {
                            v.child(bold(
                                format!(
                                    "{}    {}",
                                    tr(lang, "已校验 / Verified"),
                                    actions.verified
                                ),
                                14.,
                                TEAL,
                            ))
                        })
                        .child(
                            row()
                                .flex_wrap()
                                .gap_2()
                                .child(self.button(
                                    tr(lang, install_actions::COMMANDS),
                                    Action::CopyPackage(CopyKind::Commands),
                                    cx,
                                ))
                                .child(self.button(
                                    tr(lang, install_actions::LINKS),
                                    Action::CopyPackage(CopyKind::Links),
                                    cx,
                                )),
                        )
                        .child(label(tr(lang, actions.hint()), 13., MUTED)),
                );
            }
            if !details.is_empty() {
                // Keep retry controls above a potentially long package inventory.
                // The prioritized error is always the first scrollable child.
                return group.child(self.sources(cx)).child(
                    panel()
                        .child(section_title(lang, "任务明细 / Task details"))
                        .child(label(details, 14., INK).px_4().pb_3()),
                );
            }
        }
        group.child(self.sources(cx))
    }

    fn reports(&self, check: &Assessment, cx: &mut Context<Self>) -> Div {
        let lang = self.lang;
        let mut body = panel()
            .p_4()
            .gap_3()
            .child(bold(
                tr(lang, "整改前后对比 / Compare before and after"),
                18.,
                INK,
            ))
            .child(label(tr(lang, COMPARE_HELP), 14., MUTED))
            .child(row().child(self.button(
                tr(lang, "选择历史报告 / Select prior report"),
                Action::Compare,
                cx,
            )));
        if check.data["Comparison"].is_object() {
            body = body.child(self.diff_table(&check.data["Comparison"]));
        }
        let mut save = panel()
            .p_4()
            .gap_2()
            .child(bold(tr(lang, "报告文件 / Report files"), 17., INK))
            .child(label(lang.pair(GUIDE_ZH, GUIDE_EN), 14., MUTED));
        if let Some(folder) = &check.folder {
            save = save
                .child(label(folder.display().to_string(), 14., INK))
                .child(
                    row()
                        .flex_wrap()
                        .gap_2()
                        .child(self.button(tr(lang, "复制路径 / Copy path"), Action::Copy, cx))
                        .child(self.button(
                            tr(lang, "打开报告目录 / Open report folder"),
                            Action::Open(true),
                            cx,
                        )),
                );
        } else {
            save = save.child(bold(
                tr(lang, "当前结果尚未导出 / This result has not been saved"),
                14.,
                OCHRE,
            ));
        }
        col().gap_3().child(body).child(save)
    }

    fn page(&self, check: &Assessment, cx: &mut Context<Self>) -> Div {
        let data = &check.data;
        let lang = self.lang;
        let body = col().gap_3();
        let section = |title: &str, description: String| {
            panel()
                .p_4()
                .gap_2()
                .child(bold(tr(lang, title), 17., INK))
                .child(label(description, 14., INK))
        };
        match self.tab {
            Tab::Overview => {
                let header = row()
                    .gap_3()
                    .child(bold(tr(lang, "深度检查 / Deep scan"), 14., TEAL))
                    .child(
                        bold(text(&data["Host"]), 16., INK)
                            .truncate()
                            .flex_1()
                            .min_w_0(),
                    )
                    .child(label(
                        format!(
                            "{} {}     ·     {} s     ·     {}   {}",
                            data["Days"],
                            tr(lang, "天 / days"),
                            self.seconds,
                            tr(lang, "结果码 / Code"),
                            check.code
                        ),
                        13.,
                        MUTED,
                    ));
                body.child(overview_verdicts(data, lang))
                    .child(header)
                    .child(self.overview(check))
                    .child(self.package_buttons(cx))
                    .child(self.timeline_card(data))
            }
            Tab::Host => body
                .child(self.system_card(data))
                .child(self.evidence(data)),
            Tab::Findings => body.child(self.evidence(data)),
            Tab::Updates => {
                let mut page = body
                    .when_some(desk::quick_steps(data, lang), |page, (title, lines)| {
                        page.child(
                            panel()
                                .bg(rgb(ICE))
                                .px_4()
                                .py_3()
                                .gap_1()
                                .child(bold(title, 17., TEAL))
                                .children(lines.into_iter().map(|line| label(line, 15., INK))),
                        )
                    })
                    .when_some(desk::installation_order(data, lang), |page, order| {
                        page.child(Self::installation_card(order))
                    })
                    .child(self.plan_table(data, cx))
                    .child(self.package_buttons(cx))
                    .child(self.timeline_card(data));
                // The latest action can describe different packages. Never show
                // a stale success in place of a failed download or local import.
                if self.download_result.is_none()
                    && !matches!(
                        data["Downloads"]["State"].as_str(),
                        None | Some("OFFLINE" | "DISABLED")
                    )
                {
                    page = page.child(section(
                        "补丁与前置包 / Packages and prerequisites",
                        download_summary(data, lang),
                    ));
                }
                page.child(self.evidence(data))
            }
            Tab::Reports => self.reports(check, cx),
            Tab::Hunt => unreachable!("log selection is available before scanning"),
            Tab::Downloads => unreachable!("downloads are available before scanning"),
        }
    }
}

impl Render for Dashboard {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let lang = self.lang;
        let compact = window.viewport_size().width < px(850.);
        let header = row()
            .w_full()
            .bg(rgb(NAVY))
            .px_4()
            .py_2()
            .gap_3()
            .flex_shrink_0()
            .child(
                row()
                    .justify_center()
                    .size(px(32.))
                    .rounded_md()
                    .bg(rgb(0x32d3be))
                    .child(bold("N", 22., NAVY)),
            )
            .child(bold("NemesIIS Local", 18., PAPER))
            .when(!compact, |v| {
                v.child(label(
                    "CVE-2026-142748   ·   CVE-2026-105519   ·   CVE-2026-145705",
                    13.,
                    0xb6cbd9,
                ))
            })
            .child(div().flex_1())
            .child(label(
                tr(
                    lang,
                    if self.elevated {
                        "管理员 / Administrator"
                    } else {
                        "普通权限 / Standard user"
                    },
                ),
                13.,
                0xb8ede9,
            ))
            .child(label(
                format!("v{}", env!("CARGO_PKG_VERSION")),
                12.,
                0xb6cbd9,
            ))
            .child(self.button(format!("{}  ↻", lang.label()), Action::Language, cx));
        let nav = self.navigation(cx);
        let welcome = self.tab == Tab::Overview && matches!(self.phase, Phase::Idle);
        let mut footer = row()
            .flex_wrap()
            .gap_2()
            .px_4()
            .py_2()
            .flex_shrink_0()
            .bg(rgb(PAPER))
            .border_t_1()
            .border_color(rgb(LINE));
        if !self.busy() && !welcome {
            footer = footer
                .child(self.button(
                    format!("{}   {}  ↻", tr(lang, "回溯 / Days"), self.days),
                    Action::Days,
                    cx,
                ))
                .child(self.scan_button(cx))
                .child(div().flex_1());
            if matches!(self.phase, Phase::Complete(_)) {
                footer = footer
                    .child(self.button(tr(lang, SAVE_AS_BUTTON), Action::SaveAs, cx))
                    .child(self.button(
                        tr(
                            lang,
                            if compact {
                                "导出报告 / Export (F8)"
                            } else {
                                REPORT_BUTTON
                            },
                        ),
                        Action::Open(false),
                        cx,
                    ));
            }
        }
        let mut content = col().gap_3().p_4();
        if let Phase::Running(stage) = &self.phase {
            content = content.child(self.progress(*stage));
        } else if self.tab == Tab::Downloads {
            content = content.child(self.task_results(cx));
        } else if self.tab == Tab::Hunt {
            content = content.child(
                panel()
                    .p_4()
                    .gap_3()
                    .child(bold(
                        lang.pair("多来源日志分析", "Multi-source log analysis"),
                        17.,
                        INK,
                    ))
                    .child(
                        row()
                            .flex_wrap()
                            .gap_2()
                            .child(self.button(
                                lang.pair("添加日志文件", "Add log file"),
                                Action::LogPicker(false),
                                cx,
                            ))
                            .child(self.button(
                                lang.pair("添加日志目录", "Add log folder"),
                                Action::LogPicker(true),
                                cx,
                            ))
                            .child(self.button(
                                lang.pair("清空选择", "Clear selection"),
                                Action::ClearLogs,
                                cx,
                            )),
                    )
                    .child(label(self.logs.inputs(lang, self.elevated), 14., INK)),
            );
            if let Phase::Complete(check) = &self.phase {
                let mut rows = self.logs.results(lang, &check.data).into_iter();
                content = content.child(
                    panel()
                        .p_4()
                        .gap_2()
                        .child(bold(rows.next().unwrap_or_default(), 17., INK))
                        .children(rows.map(|line| {
                            label(line, 14., INK)
                                .border_t_1()
                                .border_color(rgb(LINE))
                                .pt_2()
                        })),
                );
            }
        } else if let Phase::Complete(check) = &self.phase {
            content = content.child(self.page(check, cx));
        } else if let Phase::Failed(error) = &self.phase {
            content = content.child(
                panel()
                    .p_5()
                    .gap_3()
                    .child(bold(tr(lang, "自查失败 / Check failed"), 22., RED))
                    .child(label(error, 15., INK))
                    .child(label(tr(lang, CHECK_ACCESS), 14., MUTED)),
            );
        } else if welcome {
            let top = ((window.viewport_size().height - px(520.)) * 0.25).max(px(12.));
            content = content.pt(top).child(self.welcome(cx));
        } else {
            let (_, zh, en) = TABS[self.tab as usize];
            content = content.child(
                panel()
                    .p_5()
                    .gap_3()
                    .child(bold(lang.pair(zh, en), 19., INK))
                    .child(label(tr(lang, SCAN_FIRST), 14., MUTED)),
            );
        }
        col()
            .id("dashboard")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                let mut offset = this.scroll.offset();
                let page = this.scroll.bounds().size.height * 0.88;
                match event.keystroke.key.as_str() {
                    "enter" | "f5"
                        if (event.keystroke.key == "f5"
                            || (this.tab == Tab::Overview
                                && matches!(this.phase, Phase::Idle)))
                            && !event.is_held
                            && event.keystroke.modifiers == Default::default() =>
                    {
                        this.act(Action::Scan, window, cx);
                        cx.stop_propagation();
                        return;
                    }
                    "f8" if matches!(this.phase, Phase::Complete(_))
                        && !event.is_held
                        && event.keystroke.modifiers == Default::default() =>
                    {
                        this.act(Action::Open(false), window, cx);
                        cx.stop_propagation();
                        return;
                    }
                    "tab" if event.keystroke.modifiers.shift => return window.focus_prev(cx),
                    "tab" => return window.focus_next(cx),
                    "pageup" => offset.y += page,
                    "pagedown" => offset.y -= page,
                    "home" => offset.y = px(0.),
                    "end" => offset.y = -this.scroll.max_offset().y,
                    _ => return,
                }
                this.scroll.set_offset(offset);
                cx.notify();
            }))
            .size_full()
            .font_family("Segoe UI")
            .bg(rgb(0xf1f5f8))
            .child(header)
            .child(nav)
            .child(
                div()
                    .id("content")
                    .track_scroll(&self.scroll)
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(content),
            )
            .when(!self.notice.is_empty() && !self.downloading, |view| {
                view.child(
                    label(&self.notice, 13., INK)
                        .bg(rgb(ICE))
                        .px_4()
                        .py_2()
                        .when(self.tab == Tab::Updates, |bar| {
                            bar.flex_shrink_0()
                                .font_weight(FontWeight::SEMIBOLD)
                                .border_t_1()
                                .border_color(rgb(TEAL))
                        }),
                )
            })
            .when(!self.busy() && !welcome, |v| v.child(footer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn installed_action_is_independent_of_activation_tone() {
        for (activation, tone) in [
            ("REVIEW", OCHRE),
            ("PENDING", RED),
            ("VERIFIED", desk::Tone::Pass.colors().0),
        ] {
            let row = json!({"KB":"KB5143582","EvidenceKB":"KB5143582",
                "State":"REGISTERED","Activation":activation});
            assert_eq!(desk::patch_action(&row).caption(Lang::Zh), "已安装");
            assert_eq!(installed_tone(&row), tone);
        }
    }

    #[test]
    fn prerequisite_rows_keep_their_own_role_and_status() {
        let data = json!({"Build":17763, "Decision":{"IIS":{"InstallReadiness":"NEEDS_SSU"}}});
        let prerequisite = json!({"KB":"KB5005112","Prerequisite":true,
            "StatusZh":"必需前置 需补装","StatusEn":"Required prerequisite Missing"});
        assert_eq!(
            patch_status(&prerequisite, Lang::Both),
            "必需前置 需补装\nRequired prerequisite Missing"
        );
        assert_eq!(patch_readiness(&data, &prerequisite, Lang::Both), None);
        let target = json!({"KB":"KB5143582","Prerequisite":false,"StatusEn":"Missing"});
        assert_eq!(patch_status(&target, Lang::En), "Missing");
        assert_eq!(
            patch_readiness(&data, &target, Lang::En).as_deref(),
            Some("SSU needed first")
        );
    }

    #[test]
    fn failed_installations_keep_guidance_and_download_actions() {
        let data = json!({"Build":17763, "Decision":{"IIS":{"InstallReadiness":"NEEDS_SSU"}}});
        let zh = "安装失败。核实前置条件后重新安装。";
        let en = "Installation failed. Check prerequisites and reinstall.";
        let mut row = json!({"KB":"KB5143582","State":"MISSING","InstallOutcome":"FAILED",
            "StatusZh":zh,"StatusEn":en});
        assert!(patch_readiness(&data, &row, Lang::Both).is_some());
        assert_eq!(patch_status(&row, Lang::En), en);
        assert_eq!(patch_status(&row, Lang::Zh), zh);
        assert_eq!(desk::patch_action(&row), desk::PatchAction::Download);
        row["CachedPackage"] = json!({"State":"VERIFIED"});
        assert_eq!(desk::patch_action(&row), desk::PatchAction::Downloaded);
        assert_eq!(patch_status(&row, Lang::Both), format!("{zh}\n{en}"));
        let (tone, warning) = installation_alert(&row, Lang::Both).unwrap();
        assert_eq!(tone, desk::Tone::Fail);
        assert!(warning.contains("安装失败") && warning.contains("reinstall"));
    }

    #[test]
    fn installation_history_preserves_activation_and_review_states() {
        let mut row = json!({"KB":"KB5143584","EvidenceKB":"KB5143584","State":"REVIEW",
            "InstallOutcome":"FAILED_REVIEW","CachedPackage":{"State":"VERIFIED"}});
        let (tone, warning) = installation_alert(&row, Lang::En).unwrap();
        assert_eq!(tone, desk::Tone::Review);
        assert!(warning.contains("only if") && !warning.contains("安装"));
        assert_eq!(desk::patch_action(&row), desk::PatchAction::Review);
        row["InstallOutcome"] = json!("ROLLED_BACK");
        let (tone, warning) = installation_alert(&row, Lang::Zh).unwrap();
        assert_eq!(tone, desk::Tone::Review);
        assert!(warning.contains("已卸载") && !warning.contains("Update"));
        row["State"] = json!("REGISTERED");
        row["InstallOutcome"] = json!("RECOVERED");
        assert!(installation_alert(&row, Lang::Both).is_none());
        assert_eq!(desk::patch_action(&row), desk::PatchAction::Installed);
        row["Activation"] = json!("REVIEW");
        assert_eq!(installed_tone(&row), OCHRE);
        row["Activation"] = json!("VERIFIED");
        assert_eq!(installed_tone(&row), desk::Tone::Pass.colors().0);
        assert!(installation_alert(&json!({}), Lang::Both).is_none());
    }

    #[test]
    fn shared_idle_instructions_explain_the_full_scan_and_elevation() {
        let zh = scan_help(Lang::Zh);
        let en = scan_help(Lang::En);
        assert!(zh.contains("管理员权限") && zh.contains("请求、进程和文件"));
        assert!(
            en.contains("Administrator access") && en.contains("requests, processes and files")
        );
        assert_eq!(scan_help(Lang::Both), format!("{zh}\n{en}"));
    }

    #[test]
    fn desktop_tabs_preserve_navigation_order_in_both_renderers() {
        assert_eq!(
            TABS.map(|(tab, _, _)| tab),
            [
                Tab::Overview,
                Tab::Host,
                Tab::Findings,
                Tab::Updates,
                Tab::Downloads,
                Tab::Reports,
                Tab::Hunt,
            ]
        );
        for (i, (tab, zh, en)) in TABS.iter().enumerate() {
            assert_eq!(*tab as usize, i);
            assert!(!zh.is_empty() && !en.is_empty());
        }
    }

    #[test]
    fn localized_evidence_keeps_raw_identifiers() {
        let data = json!({"Decision":{"Framework":{"RequestCount":2,"CorrelationCount":3,"PatchStateZh":"已修复","PatchStateEn":"Patched","EvidenceRefs":"x / y"}}});
        let zh = cve_views(&data)
            .into_iter()
            .next()
            .unwrap()
            .localized(Lang::Zh);
        let en = cve_views(&data)
            .into_iter()
            .next()
            .unwrap()
            .localized(Lang::En);
        assert_eq!(zh.patch(), "已修复");
        assert_eq!(en.patch(), "Patched");
        assert!(!en.requests().contains('请'));
        assert!(zh.requests().contains("关联  3"));
        assert_eq!(en.refs(), "x / y");
        assert_eq!(
            localized_packages(Lang::En, "0 · 无 / None".into()),
            "0 · None"
        );
        assert_eq!(
            localized_packages(Lang::Zh, "KB1 · 数量待核实 / Count unverified".into()),
            "KB1 · 数量待核实"
        );
        let mut detail = String::new();
        let failure = download_problem(
            Lang::Both,
            &json!({"Source":"Local","State":"INCOMPLETE"}),
            &mut detail,
        )
        .unwrap();
        assert!(failure.contains("Offline files") && !failure.contains("WSUS"));
        assert!(
            download_problem(
                Lang::Both,
                &json!({"Source":"Local","State":"READY"}),
                &mut detail
            )
            .is_none()
        );
    }
    #[test]
    fn transfer_translation_preserves_untrusted_quoting_and_server_text() {
        let outcome = json!({"State":"INCOMPLETE","Source":"OSS","Items":[{"KB":"KB1","State":"ACCESS_DENIED","ServerMessage":"HTTP 403 / static / body"}]});
        let result = DownloadResult::finish(Ok(outcome), None);
        let (zh, _) = result.display(Lang::Zh);
        let (en, _) = result.display(Lang::En);
        assert!(zh.unwrap().contains("OSS 拒绝访问"));
        assert!(en.unwrap().contains("OSS denied access"));
        assert!(!en.unwrap().contains("OSS 拒绝访问"));
        assert!(en.unwrap().contains("HTTP 403 / static / body"));
        assert!(!en.unwrap().contains("服务端原文"));
    }
    #[test]
    fn per_cve_evidence_never_uses_the_global_incident_or_fills_missing_counts() {
        let data = json!({"Decision":{
            "IncidentStateZh":"整机","IncidentStateEn":"Overall",
            "Framework":{"IncidentStateZh":"疑似入侵","IncidentStateEn":"Likely compromise","RequestCount":7,"FollowOnCount":1,
                "CorrelationCount":2,"CoverageStateZh":"完整","CoverageStateEn":"Complete","EvidenceRefs":"Sysmon #7"},
            "IIS":{"IncidentStateZh":"仅见请求","IncidentStateEn":"Requests only","RequestCount":0,
                "CorrelationCount":0,"AuthCount":1,"IncidentAdvice":"核对访问","IncidentAdviceEn":"Review access"},
            "HttpSys":{"IncidentStateZh":"已拦截","IncidentStateEn":"Blocked","RequestCount":3,"Blocked":3,
                "PatchState":"VULNERABLE_UNPATCHED","ApplicableKBs":"KB5134640","TargetKB":"KB5143582",
                "Review":0,"ResponseZh":"核对日志","ResponseEn":"Check logs","EvidenceRefs":"WAF #9"}
        }});
        let [framework, iis, http] = cve_views(&data);
        assert_eq!(http.incident(), "已拦截 / Blocked");
        assert!(http.requests().contains("Blocked  3"));
        assert!(http.requests().contains("Review  0"));
        assert!(http.applicable().contains("KB5134640") && http.applicable().contains("KB5143582"));
        assert!(http.investigation().contains("Check logs"));
        assert_eq!(http.refs(), "WAF #9");
        assert_eq!(framework.incident(), "疑似入侵 / Likely compromise");
        assert_eq!(framework.refs(), "Sysmon #7");
        assert_eq!(framework.coverage(), "完整 / Complete");
        assert!(framework.requests().contains("Correlations  2"));
        assert!(framework.indicators().contains("Follow-on activity  1"));
        assert_eq!(iis.incident(), "仅见请求 / Requests only");
        assert!(iis.requests().contains("Requests  0"));
        assert!(iis.indicators().contains("Authorization anomalies  1"));
        assert!(iis.indicators().contains("IIS failures  —"));
        assert_eq!(iis.investigation(), "核对访问 / Review access");
        assert_eq!(iis.coverage(), "—");
        assert!(host_timeline(&data).is_none());
        let host = json!({"Summary":{"主机关联":"子进程 → 任务"},"SummaryEn":{"HostLinks":"Child → Task"}});
        let timeline = host_timeline(&host).unwrap();
        assert!(timeline.contains("子进程 → 任务") && timeline.contains("Child → Task"));
        assert!(timeline.contains("Timing alone cannot establish attribution"));
    }

    #[test]
    fn wsus_status_distinguishes_offline_from_an_explicit_server() {
        assert_eq!(source_status("", false), "离线 / Offline");
        let origin = "https://wsus.example.test:8531";
        assert_eq!(source_status(origin, false), origin);
    }

    #[test]
    fn wsus_warnings_show_every_active_exception() {
        let url = "https://wsus.example.test:8531";
        let mut settings = WsusOptions::default();
        assert!(wsus_warning(url, settings).is_none());
        assert!(
            wsus_warning("http://wsus.example.test:8530", settings)
                .unwrap()
                .contains("明文 HTTP")
        );
        settings.skip_certificate_check = true;
        let skipped = wsus_warning(url, settings).unwrap();
        assert!(skipped.contains("跳过证书校验") && !skipped.contains("8530"));
        settings.allow_http_content = true;
        let combined = wsus_warning(url, settings).unwrap();
        assert!(combined.contains("跳过证书校验") && combined.contains("HTTP 8530"));
        settings.skip_certificate_check = false;
        let mixed = wsus_warning(url, settings).unwrap();
        assert!(!mixed.contains("跳过证书校验") && mixed.contains("HTTP 8530"));
        settings.allow_registration = true;
        let mixed = wsus_warning(url, settings).unwrap();
        assert!(mixed.contains("登记") && mixed.contains("HTTP 8530"));
        let plain = wsus_warning("http://wsus.example.test:8530", settings).unwrap();
        assert!(plain.contains("明文 HTTP") && plain.contains("Registration allowed"));
        assert!(wsus_warning("", settings).is_none());
    }

    fn problem_text(value: &Value) -> Option<String> {
        DownloadResult::finish(Ok(value.clone()), None).problem
    }

    #[test]
    fn primary_transfer_error_precedes_warnings_and_dependent_items() {
        let mut value = json!({"State":"INCOMPLETE","Server":"http://wsus.example.test:8530",
            "Items":[{"KB":"KB1","State":"VERIFIED"},{"KB":"KB2","State":"BLOCKED"},
            {"ForKB":"KB3","KB":"KB4","State":"NO_LOCATION"}]});
        let problem = problem_text(&value).unwrap();
        assert!(problem.starts_with("KB3 → KB4   ·   NO_LOCATION"));
        assert!(problem.contains("WSUS") && problem.contains("MSU") && !problem.contains("KB1"));
        value["Items"][2]["State"] = json!("WSUS_ERROR");
        value["Diagnostic"] = json!({"Summary":"GetConfig · TLS_SECURITY_CHANNEL_ERROR · 12175",
            "Message":"核实端口", "MessageEn":"Check the binding"});
        let issue = problem_text(&value).unwrap();
        assert!(
            issue.contains("KB4")
                && issue.contains("12175")
                && issue.contains("核实端口")
                && issue.contains("Check the binding")
        );
        assert!(
            problem_text(&json!({"State":"CONFIG_ERROR"}))
                .unwrap()
                .contains("WSUS")
        );
        for state in ["READY", "NOT_NEEDED"] {
            assert!(
                problem_text(&json!({"State":state,"Items":[{"State":"INSTALLED"}]})).is_none()
            );
        }
    }

    #[test]
    fn focused_transfer_explains_timeout_before_metadata_and_keeps_other_packages() {
        let value = json!({"State":"INCOMPLETE","Items":[
            {"KB":"KB1","State":"BLOCKED"},
            {"KB":"KB2","State":"FAILED","PackageType":"CAB",
             "Metadata":"文件地址已定位","MetadataEn":"File URL located",
             "TransferDiagnostic":{"Stage":"Receive","Code":"TIMEOUT","NativeCode":12002,
                "ReceivedBytes":256,"ExpectedBytes":8192,
                "Message":"读取超时。","MessageEn":"Read timed out."}},
            {"KB":"KB3","State":"FAILED","ServerMessage":"503 Unavailable"}
        ]});
        let view = DownloadResult::finish(Ok(value), None);
        let first = view.problem.unwrap();
        assert!(first.starts_with("KB2 CAB   ·   FAILED"));
        assert!(first.contains("Receive / TIMEOUT (12002)"));
        assert!(first.contains("256 B") && first.contains("8192 B"));
        assert!(first.contains("读取超时。"));
        assert!(first.find("Read timed out.").unwrap() < first.find("File URL located").unwrap());
        assert!(!first.contains("Server response") && !first.contains("No server error text"));
        assert!(view.details.contains("503 Unavailable"));
        assert!(!view.details.contains("12002") && !view.details.contains("Read timed out."));
    }

    #[test]
    fn file_server_response_and_client_explanation_are_separate() {
        let value = json!({"State":"INCOMPLETE","Items":[{
            "KB":"KB1","State":"ACCESS_DENIED","ServerMessage":"HTTP 403 Forbidden",
            "TransferDiagnostic":{"Stage":"Response","Code":"HTTP_403",
                "Message":"检查权限。","MessageEn":"Check permissions."}
        }]});
        let view = DownloadResult::finish(Ok(value), None);
        let first = view.problem.unwrap();
        assert!(first.contains("Response / HTTP_403"));
        assert!(
            first.find("Server response    HTTP 403 Forbidden").unwrap()
                < first.find("Client guidance").unwrap()
        );
        assert!(first.contains("Check permissions."));
        assert!(!view.details.contains("HTTP 403") && !view.details.contains("HTTP_403"));
    }

    #[test]
    fn server_response_appears_once_in_the_focused_error_before_client_guidance() {
        let value = json!({"State":"INCOMPLETE","Items":[
            {"KB":"KB1","State":"SIGNATURE_ERROR"},
            {"KB":"KB2","State":"FAILED","ServerMessage":"403 Forbidden"},
            {"KB":"KB3","State":"FAILED","ServerMessage":"503 Unavailable"}]});
        let view = DownloadResult::finish(Ok(value), None);
        let problem = view.problem.unwrap();
        assert!(problem.starts_with("KB2"));
        assert!(problem.contains("服务端原文 / Server response    403 Forbidden"));
        assert!(
            !view.details.contains("403 Forbidden") && view.details.contains("503 Unavailable")
        );
        let local =
            problem_text(&json!({"State":"INCOMPLETE","Items":[{"State":"SIGNATURE_ERROR"}]}))
                .unwrap();
        assert!(!local.contains("Server response") && !local.contains("No server error text"));
        let field = problem_text(&json!({"State":"WSUS_ERROR","Diagnostic":{
            "Code":"REGISTRATION_INFO","Summary":"RegisterComputer · REGISTRATION_INFO · BiosReleaseDate",
            "Message":"未发送登记请求","MessageEn":"No registration request was sent."}})).unwrap();
        assert!(field.contains("BiosReleaseDate") && field.contains("未发送登记请求"));
        assert!(!field.contains("Server response") && !field.contains("No server error text"));
        let mut query = json!({"State":"WSUS_ERROR","Diagnostic":{"Summary":"GetConfig · TIMEOUT",
            "Message":"请核对端口","MessageEn":"Check the port"}});
        let missing = problem_text(&query).unwrap();
        assert!(
            missing.contains("No server error text received")
                && !missing.contains("Server response")
        );
        query["Diagnostic"]["ServerMessage"] = json!("Server busy");
        let message = problem_text(&query).unwrap();
        assert!(
            message.find("Server response    Server busy").unwrap()
                < message.find("Check the port").unwrap()
        );
    }

    #[test]
    fn manual_download_uses_scan_context_only_when_available() {
        for phase in [Phase::Idle, Phase::Failed("error".into())] {
            assert!(phase.download_input().is_none());
        }
        for state in ["PLANNED", "NOT_NEEDED", "READY", "REVIEW"] {
            let phase = Phase::Complete(Assessment {
                data: json!({"Downloads":{"State":state},"Build":20348}),
                folder: None,
                code: 0,
            });
            assert_eq!(phase.download_input().unwrap()["Build"], 20348);
            assert_eq!(phase.title(), "NemesIIS Local | Result 0");
        }
    }

    #[test]
    fn windows_replacements_require_verified_activation_and_actual_evidence() {
        let mut data = json!({"Decision":{"HttpSys":{"CVE":"CVE-2026-145705",
            "PatchState":"PATCHED","Restart":"VERIFIED","ApplicableKBs":"KB5135566",
            "EvidenceKBs":"KB5143579","TargetKB":"KB5143579"}}});
        let message = |data: &Value| cve_views(data)[2].overview_kbs(" ");
        assert!(message(&data).contains("KB5143579 已覆盖 KB5135566，无需重复安装"));
        assert_eq!(
            update_heading(
                Lang::Both,
                &json!({"KB":"KB5135566","EvidenceKB":"KB5143579"})
            ),
            "KB5143579"
        );
        for (state, restart, observed) in [
            ("PATCHED", "NOT_REQUIRED", "KB5143587"),
            ("UNKNOWN", "UNKNOWN", "KB5143579"),
            ("PATCHED_PENDING_RESTART", "PENDING", "KB5143579"),
            ("PATCHED", "UNKNOWN", "KB5143579"),
            ("PATCHED", "VERIFIED", "KB5135566"),
            ("PATCHED", "VERIFIED", ""),
        ] {
            let check = &mut data["Decision"]["HttpSys"];
            check["PatchState"] = json!(state);
            check["Restart"] = json!(restart);
            check["EvidenceKBs"] = json!(observed);
            if restart == "NOT_REQUIRED" {
                assert!(message(&data).contains("KB5143587 covers KB5135566"));
                assert!(!message(&data).contains("KB5143579"));
            } else {
                assert!(!message(&data).contains("无需重复安装"));
            }
        }
    }

    #[test]
    fn update_cards_distinguish_dates_from_event_times() {
        let data = json!({"LabelsZh":{"BootRelation":{"SAME_DAY":"同一天"}},"LabelsEn":{"BootRelation":{"SAME_DAY":"Same day"}}});
        let view = update_text(
            Lang::Both,
            &data,
            &json!({"BootRelation":"SAME_DAY","QfeDate":"2026-12-16","InstalledUtc":null}),
        );
        assert!(view.contains("同一天 / Same day") && view.contains("2026-12-16"));
        assert!(!view.contains("Success UTC"));
        let servicing = update_text(
            Lang::Both,
            &data,
            &json!({"Precision":"Servicing","InstalledUtc":"2026-12-21T03:00:00Z"}),
        );
        assert!(
            servicing.contains("Servicing event 2") && servicing.contains("2026-12-21T03:00:00Z")
        );
        assert_eq!(status_tone(&json!("MALICIOUS_FILE")), RED);
        assert_eq!(status_tone(&json!("PATCHED_PENDING_RESTART")), RED);
        assert_eq!(status_tone(&json!("BLOCKED")), OCHRE);
        assert_ne!(status_tone(&json!("UNKNOWN")), TEAL);
    }
    #[test]
    fn update_cards_label_the_outcome_and_preserve_failure_details() {
        let data = json!({
            "LabelsZh":{"InstallOutcome":{"RECOVERED":"此前安装失败，后续安装已成功"}},
            "LabelsEn":{"InstallOutcome":{"RECOVERED":"Installation succeeded after an earlier failure."}}
        });
        let update = json!({"InstallOutcome":"RECOVERED","FailureKB":"KB5143584",
            "FailureUtc":"2026-12-20T00:00:00Z","FailureCode":"0x80070005"});
        let view = update_text(Lang::Both, &data, &update);
        assert!(view.starts_with("此前安装失败，后续安装已成功 / Installation succeeded"));
        assert!(view.contains("KB5143584") && view.contains("0x80070005"));
        assert!(view.contains("2026-12-20T00:00:00Z"));
        assert!(!view.contains("Installed UTC"));
    }

    #[test]
    fn inventory_is_separate_and_badges_use_the_report() {
        let data = json!({"Counts":{"Inventory":25,"Process":1,"Request":2},
            "Summary":{"Web服务安装":"未安装"}, "SummaryEn":{"WebServiceInstalled":"Absent"}});
        assert_eq!(finding_count(&data), 3);
        assert_eq!(
            summary(Lang::Both, &data, "Web服务安装", "WebServiceInstalled"),
            "未安装 / Absent"
        );
        assert_eq!(status_tone(&json!("PATCHED")), desk::Tone::Pass.colors().0);
        assert_ne!(
            status_tone(&json!("UNKNOWN")),
            status_tone(&json!("PATCHED"))
        );
    }
}
