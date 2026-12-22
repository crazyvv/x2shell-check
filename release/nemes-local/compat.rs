//! Standard Win32 controls for desktops without a usable hardware renderer.
use crate::ui::install_actions::{self, Actions, CopyKind};
use crate::{
    DownloadUpdate, Update,
    nemes_local::{Assessment, Options, download_lines, package_lines},
    open_report, stage_name, start_check,
    ui::{
        DOWNLOAD_BUTTON, GUIDE_EN, GUIDE_ZH, REPORT_BUTTON, SAVE_AS_BUTTON, TABS, Tab, WSUS_BUTTON,
        cve_views, installation_alert, source_status,
    },
};
use crate::{
    desk::{self, Lang},
    nemes_local::transfer,
};
use anyhow::{Result, anyhow};
use std::{
    io,
    path::PathBuf,
    ptr::{null, null_mut},
    sync::mpsc::{Receiver, TryRecvError},
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
        Graphics::Gdi::*,
        System::{
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_CENTER, SS_CENTERIMAGE, SS_NOPREFIX},
        },
        UI::{
            Controls::{EM_SCROLLCARET, EM_SETSEL},
            Input::KeyboardAndMouse::*,
            WindowsAndMessaging::*,
        },
    },
    w,
};

fn summary(check: &Assessment, include_downloads: bool) -> String {
    let zh = &check.data["Summary"];
    let en = &check.data["SummaryEn"];
    let pair = |a: &str, b: &str| {
        format!(
            "{} / {}",
            zh[a].as_str().unwrap_or("—"),
            en[b].as_str().unwrap_or("—")
        )
    };
    let state = |field: &str| {
        let d = &check.data["Decision"];
        format!(
            "{} / {}",
            d[format!("{field}Zh")].as_str().unwrap_or("—"),
            d[format!("{field}En")].as_str().unwrap_or("—")
        )
    };
    let defender = |key: &str| {
        let code = check.data[key].as_str().unwrap_or_default();
        check.data["LabelsZh"][key][code]
            .as_str()
            .zip(check.data["LabelsEn"][key][code].as_str())
            .map_or_else(
                || "未采集 / Not collected".to_owned(),
                |(zh, en)| format!("{zh} / {en}"),
            )
    };
    let n = |key: &str| check.data["Counts"][key].as_u64().unwrap_or(0);
    let [framework, iis, http] = cve_views(&check.data);
    let downloads = if include_downloads {
        download_lines(&check.data).replace('\n', "\r\n")
    } else {
        String::new()
    };
    // After a download, show its outcome immediately after the security verdict.
    let (outcome, details) = if include_downloads
        && check.data["Downloads"]["Server"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    {
        let (status, rest) = downloads.split_once("\r\n").unwrap_or((&downloads, ""));
        (format!("{status}\r\n"), rest)
    } else {
        (String::new(), downloads.as_str())
    };
    let packages = package_lines(en)
        .map(|(title, value)| format!("{title}    {value}"))
        .join("\r\n");
    let brief = |view: &crate::ui::CveView<'_>| {
        format!(
            "{}\r\n补丁 / Patch    {}\r\n{}\r\n重启 / Reboot    {}\r\n利用线索 / Exploitation indicators    {}\r\n{}    审计 / Audit    {}",
            view.title,
            view.patch(),
            view.overview_kbs("     "),
            view.reboot(),
            view.incident(),
            windows_lines(&view.requests()),
            view.coverage(),
        )
    };
    let host = crate::ui::host_timeline(&check.data).map_or_else(String::new, |lines| {
        format!(
            "主机行为时间线 / Host activity timeline\r\n{}\r\n\r\n",
            lines.replace('\n', "\r\n")
        )
    });
    let investigation = |view: &crate::ui::CveView<'_>| {
        format!(
            "{}\r\n证据索引 / References    {}\r\n排查建议 / Investigation    {}",
            view.indicators().replace('\n', "\r\n"),
            view.refs(),
            view.investigation()
        )
    };
    let advice = |view: &crate::ui::CveView<'_>| {
        if view.coverage_note(Lang::Both).is_some() {
            String::new()
        } else {
            format!("{}\r\n", view.advice())
        }
    };
    format!(
        "{outcome}主机 / Host    {}      IIS Web 服务 / Web service    {}      退出码 / Exit code    {}\r\n\r\n\
         {}\r\n\r\n{}\r\n\r\n{}\r\n\r\n\
         {packages}\r\n{details}\r\n\r\n\
         建议 / Advice\r\n{}\r\n{}\r\n\r\n\
         {GUIDE_ZH}\r\n{GUIDE_EN}\r\n\r\n\
         入侵线索 / Incident assessment    {}\r\n\
         采集覆盖 / Coverage    {}\r\n\r\n\
         {}\r\n{}\r\n{}{}\r\n\
         .NET 磁盘组件 / On-disk components    {}\r\n\
         .NET 加载版本 / Loaded version    {}\r\n\r\n\
         {}\r\n{}\r\n{}{}\r\n\r\n\
         {}\r\n{}\r\n{}{}\r\n\r\n\
         不同漏洞可能共享证据。可疑请求本身无法确认利用成功。\r\n\
         Evidence may overlap. A suspicious request alone cannot establish exploitation.\r\n\r\n\
         {host}回溯天数 / Days    {}      W3C 日志 / W3C logging    {}\r\n\
         线索 / Indicators    请求 / Requests {}    进程 / Processes {}    WebShell {}    文件 / Files {}\r\n\
         持久化等 / Persistence and other {}    关联线索 / Correlated {}    采集缺口类型 / Gap types {}\r\n\
         普通清单 / Inventory {}    日志覆盖 / Log coverage    {}\r\n\r\n\
         Defender 服务 / Defender service    {}\r\n\
         Defender 配置 / Defender settings    {}\r\n\
         Defender 历史日志单独检查。 / Defender event history is checked separately.\r\n\r\n\
         报告目录 / Report folder\r\n{}",
        en["Host"].as_str().unwrap_or("—"),
        pair("Web服务安装", "WebServiceInstalled"),
        check.code,
        brief(&framework),
        brief(&iis),
        brief(&http),
        zh["建议"].as_str().unwrap_or("—"),
        en["Advice"].as_str().unwrap_or("—"),
        state("IncidentState"),
        state("CoverageState"),
        framework.title,
        framework.versions(),
        advice(&framework),
        investigation(&framework),
        state("ComponentState"),
        state("RuntimeState"),
        iis.title,
        iis.versions(),
        advice(&iis),
        investigation(&iis),
        http.title,
        http.versions(),
        advice(&http),
        investigation(&http),
        en["LookbackDays"],
        pair("W3C日志配置", "W3CLogging"),
        n("Request"),
        n("Process"),
        n("WebShell"),
        n("File") + n("MaliciousFile"),
        n("Persistence") + n("Account") + n("Defender"),
        pair("入侵关联线索", "CorrelatedIndicators"),
        en["GapTypes"],
        n("Inventory"),
        pair("日志覆盖", "LogCoverage"),
        defender("DefenderService"),
        defender("DefenderLive"),
        check
            .folder
            .as_ref()
            .map(|folder| folder.display().to_string())
            .unwrap_or_else(|| "尚未保存 / Not saved".to_owned())
    )
}

enum Worker {
    Scanning(Receiver<Update>),
    Downloading(Receiver<DownloadUpdate>),
    Copying {
        index: usize,
        result: Receiver<Result<String>>,
    },
}

#[derive(Debug, PartialEq, Eq)]
enum PatchClick {
    Download(usize),
    Open(usize),
    Copy(usize),
}

fn patch_click(index: usize, action: desk::PatchAction, copy: bool) -> Option<PatchClick> {
    match (action, copy) {
        (desk::PatchAction::Download, false) => Some(PatchClick::Download(index)),
        (desk::PatchAction::Downloaded, false) => Some(PatchClick::Open(index)),
        (desk::PatchAction::Downloaded, true) => Some(PatchClick::Copy(index)),
        _ => None,
    }
}

// A catalog download can run before a scan, or after any scan outcome.
// Keep its progress independent of the assessment and the report controls.
#[derive(Default)]
struct State {
    lang: Lang,
    page: Tab,
    patch_page: usize,
    logs: desk::LogSelection,
    latest: String,
    settings: crate::nemes_local::WsusOptions,
    scan: Option<Result<Assessment>>,
    worker: Option<Worker>,
    actions: Actions,
}

const FIRST_TAB_ID: usize = 33;
const LAST_TAB_ID: usize = FIRST_TAB_ID + TABS.len() - 1;
// Page the actions independently of the scrollable installation instructions.
const PATCH_PAGE_SIZE: usize = 3;
const PATCH_BUTTON: usize = 50;
const PATCH_LABEL: usize = 60;
const LAST_PATCH_LABEL: usize = PATCH_LABEL + PATCH_PAGE_SIZE - 1;
const PATCH_COPY: usize = 70;
const PATCH_PREV: usize = 80;
const PATCH_RANGE: usize = 81;
const PATCH_NEXT: usize = 82;
const PATCH_HEIGHT: i32 = 36;
const BODY_TOP: i32 = 55;
const BODY_HEIGHT: i32 = 298;
const REMEDIATION_BANNER: usize = 44;
const INTRUSION_BANNER: usize = 45;
const REMEDIATION_HEIGHT: i32 = 37;
const INTRUSION_HEIGHT: i32 = 31;
const VERDICT_INSET: i32 = REMEDIATION_HEIGHT + INTRUSION_HEIGHT + 8;
const PATCH_PAGER_Y: i32 = BODY_TOP + BODY_HEIGHT - (PATCH_PAGE_SIZE as i32 + 1) * PATCH_HEIGHT + 3;

// Keep the controls at the same coordinates even on a partially filled page.
fn patch_layout(rows: usize) -> (i32, i32) {
    let height = BODY_HEIGHT - rows.min(PATCH_PAGE_SIZE) as i32 * PATCH_HEIGHT;
    let pager = if rows > PATCH_PAGE_SIZE {
        PATCH_HEIGHT
    } else {
        0
    };
    (height - pager, BODY_TOP + height + 3)
}

// Keep the role visible beside the action even when the full plan is scrolled.
fn patch_components(row: &serde_json::Value, lang: Lang) -> String {
    let components = row["Components"].as_str().unwrap_or_default();
    if row["Prerequisite"] != true {
        return components.into();
    }
    let role = if row["Recommended"] == true {
        lang.pair("建议", "Recommended")
    } else {
        lang.pair("必需", "Required")
    };
    format!("{components}   {role}")
}

fn windows_lines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\n', "\r\n")
}

// Keep unresolved installations visible above the long, scrollable plan.
// The fixed action labels stay short enough for the downloaded-file controls.
fn installation_notices(data: &serde_json::Value, lang: Lang) -> String {
    let mut notices = String::new();
    for row in data["Remediation"].as_array().into_iter().flatten() {
        if let Some((_, message)) = installation_alert(row, lang) {
            let kb = row["FailureKB"]
                .as_str()
                .filter(|kb| !kb.is_empty())
                .or_else(|| row["KB"].as_str())
                .unwrap_or("—");
            notices.push_str(&format!("{kb}    {message}\n"));
        }
    }
    if !notices.is_empty() {
        notices.push('\n');
    }
    notices
}

// The directory picker is modal. On cancel preserve the current report,
// scroll position and notice. Saving a copy never invokes a browser.
fn save_as_notice(
    check: &mut Assessment,
    lang: Lang,
    selection: Result<Option<PathBuf>>,
) -> Option<String> {
    let saved = match selection {
        Ok(None) => return None,
        Ok(Some(parent)) => check.save_report_as(&parent),
        Err(error) => Err(error),
    };
    Some(match saved {
        Ok(path) => format!(
            "{}\n{}\n\n",
            lang.pair("报告已保存", "Report saved"),
            path.display()
        ),
        Err(error) => format!("{error:#}\n\n"),
    })
}

impl State {
    fn overview_verdicts(&self) -> Option<[desk::Verdict<'_>; 2]> {
        if self.page != Tab::Overview || self.worker.is_some() {
            return None;
        }
        Some(desk::verdicts(&self.assessment()?.data["Decision"]))
    }

    fn page_text(&self, days: u32, url: &str) -> String {
        let l = self.lang;
        if self.page == Tab::Hunt {
            let mut body = self.logs.inputs(l, desk::elevated());
            if let Some(check) = self.assessment() {
                body.push_str("\n\n");
                body.push_str(&self.logs.results(l, &check.data).join("\n"));
            }
            return body;
        }
        if self.page == Tab::Downloads {
            let help=l.pair("在下方选择下载配置，或校验本地文件或目录。补丁仅供手动安装。","Choose Download settings below, or verify a local file or folder. Installation is manual.");
            return format!(
                "{}\n{}\n{}",
                self.latest,
                source_status(url, self.settings.oss),
                help
            );
        }
        let Some(check) = self.assessment() else {
            return format!(
                "IIS-check   v{}   ·   CVE-2026-142748   ·   CVE-2026-105519   ·   CVE-2026-145705\n\n{}   {days}\n\n{}\n\n{}",
                env!("CARGO_PKG_VERSION"),
                l.pair("回溯天数", "Lookback days"),
                crate::ui::scan_help(l),
                l.pair(
                    "按 Enter 开始检查。按 F8 生成并查看报告，或点击“报告另存为”选择目录。",
                    "Press Enter to start. Press F8 to export and view, or select Save report as to choose a folder."
                )
            );
        };
        let d = &check.data;
        match self.page {
            Tab::Host => desk::environment(d, l),
            Tab::Findings => {
                let mut body = desk::attribution(d, l);
                if let Some(v) = crate::ui::host_timeline(d) {
                    body.push_str(&format!("\n{v}"))
                }
                for f in d["Findings"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|r| r["Kind"] != "Inventory")
                {
                    body.push_str(&format!(
                        "\n{}    {}\n{}",
                        f["Utc"].as_str().unwrap_or(""),
                        l.pair(
                            f["Rule"].as_str().unwrap_or(""),
                            f["RuleEn"].as_str().unwrap_or("")
                        ),
                        l.pair(
                            f["Evidence"].as_str().unwrap_or(""),
                            f["EvidenceEn"].as_str().unwrap_or("")
                        )
                    ));
                }
                for gap in d["GapGuide"].as_array().into_iter().flatten() {
                    body.push_str(&format!(
                        "\n{}   {}",
                        gap["Area"].as_str().unwrap_or(""),
                        l.pair(
                            gap["Reason"].as_str().unwrap_or(""),
                            gap["ReasonEn"].as_str().unwrap_or("")
                        )
                    ));
                }
                body
            }
            Tab::Updates => {
                let mut plan = String::new();
                if let Some((title, lines)) = desk::quick_steps(d, l) {
                    plan.push_str(&format!("{title}\n{}\n\n", lines.join("\n")));
                }
                plan.push_str(&installation_notices(d, l));
                plan.push_str(&desk::remediation(d, l));
                if self
                    .patch_rows()
                    .iter()
                    .any(|row| desk::patch_action(row) == desk::PatchAction::Downloaded)
                {
                    let help = l.pair(
                        "点击“已下载”打开补丁目录。复制安装命令前会重新校验补丁。",
                        "Select Downloaded to open the package folder. Copying a command verifies the package again.",
                    );
                    format!("{plan}\n\n{help}")
                } else {
                    plan
                }
            }
            Tab::Reports => desk::comparison(&d["Comparison"], l),
            Tab::Overview => {
                let mut body = desk::overview(d, l);
                for note in cve_views(d).iter().filter_map(|view| view.coverage_note(l)) {
                    body.push_str(&format!("\n{note}"));
                }
                body
            }
            Tab::Hunt => unreachable!("log selection is available before scanning"),
            Tab::Downloads => unreachable!("downloads are available before scanning"),
        }
    }

    fn assessment(&self) -> Option<&Assessment> {
        self.scan.as_ref()?.as_ref().ok()
    }

    fn patch_rows(&self) -> &[serde_json::Value] {
        if self.page != Tab::Updates || self.worker.is_some() {
            return &[];
        }
        self.assessment()
            .and_then(|check| check.data["Remediation"].as_array())
            .map_or(&[], Vec::as_slice)
    }

    fn patch_range(&self) -> std::ops::Range<usize> {
        let total = self.patch_rows().len();
        let page = self
            .patch_page
            .min(total.saturating_sub(1) / PATCH_PAGE_SIZE);
        let start = page * PATCH_PAGE_SIZE;
        start..total.min(start + PATCH_PAGE_SIZE)
    }

    fn change_patch_page(&mut self, forward: bool) {
        let range = self.patch_range();
        if forward && range.end < self.patch_rows().len() {
            self.patch_page = range.end / PATCH_PAGE_SIZE;
        } else if !forward && range.start > 0 {
            self.patch_page = range.start / PATCH_PAGE_SIZE - 1;
        }
    }

    fn patch_command(&self, slot: usize, copy: bool) -> Option<PatchClick> {
        let index = self.patch_range().nth(slot)?;
        patch_click(index, desk::patch_action(&self.patch_rows()[index]), copy)
    }

    // Only the UI thread can update the plan and access the clipboard.
    fn patch_notice(&mut self, index: usize, verified: Option<Result<String>>) -> String {
        let Some(Ok(check)) = &mut self.scan else {
            return format!(
                "{}\n\n",
                self.lang.pair("缺少扫描结果。", "Scan unavailable.")
            );
        };
        let notice = match verified {
            Some(result) => desk::finish_patch_copy(check, index, result, self.lang),
            None => desk::open_downloaded(check, index, self.lang),
        };
        if desk::patch_action(&check.data["Remediation"][index]) != desk::PatchAction::Downloaded {
            // The batch command may reference the same invalidated file.
            self.actions.commands.clear();
            self.actions.verified.clear();
            if !self.latest.is_empty() && check.data["Downloads"]["State"] == "INCOMPLETE" {
                self.latest = download_lines(&check.data);
            }
        }
        format!("{notice}\n\n")
    }

    fn download_status(&self, url: &str) -> (bool, &'static str) {
        let hint = match self.worker {
            Some(Worker::Scanning(_)) => "正在离线扫描 / Offline scan in progress…",
            Some(Worker::Downloading(_)) => {
                "正在下载并校验补丁 / Downloading and verifying updates…"
            }
            Some(Worker::Copying { .. }) => {
                "正在复核补丁包 / Verifying the package before copying…"
            }
            None => crate::ui::wsus_warning(url, self.settings).unwrap_or(if url.is_empty() {
                "请在“下载配置”中选择 OSS 或 WSUS / Open Download settings to select OSS or WSUS."
            } else {
                "下载后请查阅“手动安装”。 / See Manual install for steps after download."
            }),
        };
        (self.worker.is_none(), hint)
    }

    fn result_text(&self, mut body: String) -> String {
        if self.actions.available() {
            if !self.actions.verified.is_empty() {
                body.push_str(&format!(
                    "\r\n\r\n已校验 / Verified    {}",
                    self.actions.verified
                ));
            }
            body.push_str(&format!(
                "\r\n\r\n{}",
                self.actions.hint().replace('\n', "\r\n")
            ));
        }
        body
    }

    fn finish_download(&mut self, result: Result<serde_json::Value>) -> String {
        let check = self.scan.as_mut().and_then(|r| r.as_mut().ok());
        let has_scan = check.is_some();
        let view = crate::ui::DownloadResult::finish(result, check);
        let (problem, details) = view.display(self.lang);
        let text = if let Some(problem) = problem {
            let heading = if self.lang == Lang::Both {
                crate::ui::DOWNLOAD_PROBLEM.into()
            } else {
                self.lang.pair("下载未完成", "Download incomplete")
            };
            windows_lines(&format!("{heading}\n{problem}\n\n{details}\n\n"))
        } else if has_scan {
            String::new()
        } else {
            format!("{}\r\n\r\n", windows_lines(details))
        };
        self.actions = view.actions;
        text
    }
}

const ACTION: u32 = WM_APP + 1;
const ENTER: u32 = WM_APP + 2;

fn color_ref(rgb: u32) -> u32 {
    // COLORREF stores red in the low byte, the shared palette stores blue there.
    rgb.swap_bytes() >> 8
}

// Queue actions instead of borrowing mutable Rust state across reentrant Win32 calls.
unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_CTLCOLORSTATIC
                if matches!(
                    GetDlgCtrlID(lp as HWND) as usize,
                    REMEDIATION_BANNER | INTRUSION_BANNER | PATCH_LABEL..=LAST_PATCH_LABEL
                ) =>
            {
                // These STATICs store a small palette index, never a Rust
                // pointer. The system owns the DC brush for this paint call.
                let tone = match GetWindowLongPtrW(lp as HWND, GWLP_USERDATA) {
                    n if n == desk::Tone::Pass as isize => desk::Tone::Pass,
                    n if n == desk::Tone::Fail as isize => desk::Tone::Fail,
                    n if n == desk::Tone::Review as isize => desk::Tone::Review,
                    _ => return DefWindowProcW(hwnd, msg, wp, lp),
                };
                let (fg, bg) = tone.colors();
                let dc = wp as HDC;
                SetTextColor(dc, color_ref(fg));
                SetBkColor(dc, color_ref(bg));
                SetDCBrushColor(dc, color_ref(bg));
                return GetStockObject(DC_BRUSH) as LRESULT;
            }
            WM_CLOSE => {
                PostMessageW(hwnd, ACTION, 0, 0);
            }
            // A directly sent Enter bypasses the message loop and dialog navigation.
            WM_KEYDOWN if wp == VK_RETURN as usize && lp & (1 << 30) == 0 => {
                PostMessageW(hwnd, ENTER, 0, 0);
            }
            WM_COMMAND
                if wp >> 16 == BN_CLICKED as usize && (lp != 0 || wp == IDCANCEL as usize) =>
            {
                PostMessageW(hwnd, ACTION, 0, lp);
            }
            WM_DESTROY => PostQuitMessage(0),
            _ => return DefWindowProcW(hwnd, msg, wp, lp),
        }
    }
    0
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn set_text(hwnd: HWND, text: &str) {
    // SetWindowTextW copies the UTF-16 string synchronously.
    unsafe {
        SetWindowTextW(hwnd, wide(text).as_ptr());
    }
}

fn show_from_start(body: HWND, message: &str) {
    set_text(body, message);
    // Focus the read-only edit so Page Down works immediately on long failures.
    unsafe {
        if message.starts_with(crate::ui::DOWNLOAD_PROBLEM) {
            SetFocus(body);
        }
        SendMessageW(body, EM_SETSEL, 0, 0);
        SendMessageW(body, EM_SCROLLCARET, 0, 0);
    }
}

struct Window(HWND, [HFONT; 4]);
impl Drop for Window {
    fn drop(&mut self) {
        // Child controls must stop using the font before it is freed.
        unsafe {
            DestroyWindow(self.0);
            for font in self.1 {
                if !font.is_null() {
                    DeleteObject(font);
                }
            }
        }
    }
}

pub(super) fn launch() -> Result<i32> {
    // All handles are local to this UI thread. No Win32 callback retains Rust pointers.
    unsafe {
        let instance = GetModuleHandleW(null());
        let class = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: (COLOR_BTNFACE + 1) as HBRUSH,
            lpszClassName: w!("NemesIISLocalCompat"),
            ..Default::default()
        };
        if RegisterClassW(&class) == 0 {
            return Err(io::Error::last_os_error().into());
        }

        let dc = GetDC(null_mut());
        let dpi = GetDeviceCaps(dc, LOGPIXELSY as i32).max(96);
        ReleaseDC(null_mut(), dc);
        let width = GetSystemMetrics(SM_CXSCREEN);
        let height = GetSystemMetrics(SM_CYSCREEN);
        let scale = (dpi as f64 / 96.)
            .min(width as f64 / 860.)
            .min(height as f64 / 660.)
            .max(0.75);
        let px = |x: i32| (x as f64 * scale).round() as i32;
        // Reserve the full client area even with a tall caption on a high-DPI RDP desktop.
        let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut rect = RECT {
            right: px(824),
            bottom: px(558),
            ..Default::default()
        };
        if AdjustWindowRect(&mut rect, style, 0) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let (w, h) = (rect.right - rect.left, rect.bottom - rect.top);
        let hwnd = CreateWindowExW(
            0,
            class.lpszClassName,
            w!("NemesIIS Local | Ready"),
            style,
            (width - w) / 2,
            (height - h) / 2,
            w,
            h,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if hwnd.is_null() {
            return Err(io::Error::last_os_error().into());
        }
        let make_font = |size, weight| {
            CreateFontW(
                -px(size),
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                DEFAULT_CHARSET as u32,
                0,
                0,
                0,
                0,
                w!("Segoe UI"),
            )
        };
        let font = make_font(17, FW_NORMAL as i32);
        let button_font = make_font(15, FW_NORMAL as i32);
        let fix_font = make_font(19, FW_BOLD as i32);
        let intrusion_font = make_font(16, FW_SEMIBOLD as i32);
        let _window = Window(hwnd, [font, button_font, fix_font, intrusion_font]);
        let control = |id: usize, label: &str, x: i32, width: i32| -> Result<HWND> {
            let (kind, extra, style, y, height) = match id {
                10 => (
                    w!("EDIT"),
                    WS_EX_CLIENTEDGE,
                    WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
                    BODY_TOP,
                    BODY_HEIGHT,
                ),
                FIRST_TAB_ID..=LAST_TAB_ID => {
                    (w!("BUTTON"), 0, WS_TABSTOP | BS_MULTILINE as u32, 6, 44)
                }
                32 => (w!("BUTTON"), 0, WS_TABSTOP, 6, 44),
                41..=43 => (w!("BUTTON"), 0, WS_TABSTOP | WS_DISABLED, BODY_TOP, 32),
                REMEDIATION_BANNER => (
                    w!("STATIC"),
                    0,
                    SS_CENTER | SS_CENTERIMAGE | SS_NOPREFIX,
                    BODY_TOP,
                    REMEDIATION_HEIGHT,
                ),
                INTRUSION_BANNER => (
                    w!("STATIC"),
                    0,
                    SS_CENTER | SS_CENTERIMAGE | SS_NOPREFIX,
                    BODY_TOP + REMEDIATION_HEIGHT + 3,
                    INTRUSION_HEIGHT,
                ),
                PATCH_PREV | PATCH_NEXT => {
                    (w!("BUTTON"), 0, WS_TABSTOP | WS_DISABLED, PATCH_PAGER_Y, 32)
                }
                PATCH_RANGE => (w!("STATIC"), 0, SS_CENTER, PATCH_PAGER_Y + 6, 24),
                id if (PATCH_BUTTON..PATCH_BUTTON + PATCH_PAGE_SIZE).contains(&id) => (
                    w!("BUTTON"),
                    0,
                    WS_TABSTOP | WS_DISABLED,
                    55 + (id - PATCH_BUTTON) as i32 * PATCH_HEIGHT,
                    32,
                ),
                id if (PATCH_LABEL..PATCH_LABEL + PATCH_PAGE_SIZE).contains(&id) => (
                    w!("STATIC"),
                    0,
                    0,
                    61 + (id - PATCH_LABEL) as i32 * PATCH_HEIGHT,
                    24,
                ),
                id if (PATCH_COPY..PATCH_COPY + PATCH_PAGE_SIZE).contains(&id) => (
                    w!("BUTTON"),
                    0,
                    WS_TABSTOP | WS_DISABLED,
                    55 + (id - PATCH_COPY) as i32 * PATCH_HEIGHT,
                    32,
                ),
                26..=29 => (w!("BUTTON"), 0, WS_TABSTOP | BS_MULTILINE as u32, 356, 41),
                30..=31 => (w!("BUTTON"), 0, WS_TABSTOP | BS_MULTILINE as u32, 399, 39),
                16 | 19 | 20 => (w!("BUTTON"), 0, WS_TABSTOP, 440, 34),
                21..=23 | 40 => (
                    w!("BUTTON"),
                    0,
                    WS_TABSTOP | WS_DISABLED | BS_MULTILINE as u32,
                    399,
                    39,
                ),
                // The address is selectable even when it is wider than the window.
                17 => (
                    w!("EDIT"),
                    WS_EX_CLIENTEDGE,
                    (ES_READONLY | ES_AUTOHSCROLL) as u32,
                    445,
                    24,
                ),
                18 => (w!("STATIC"), 0, 0, 478, 23),
                _ => {
                    let style = if id == 13 {
                        BS_DEFPUSHBUTTON
                    } else {
                        BS_PUSHBUTTON
                    };
                    (w!("BUTTON"), 0, WS_TABSTOP | style as u32, 504, 38)
                }
            };
            let child = CreateWindowExW(
                extra,
                kind,
                wide(label).as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                px(x),
                px(y),
                px(width),
                px(height),
                hwnd,
                id as HMENU,
                instance,
                null(),
            );
            if child.is_null() {
                return Err(io::Error::last_os_error().into());
            }
            let font = match id {
                REMEDIATION_BANNER if !fix_font.is_null() => fix_font,
                INTRUSION_BANNER if !intrusion_font.is_null() => intrusion_font,
                10 => font,
                _ if button_font.is_null() => font,
                _ => button_font,
            };
            if !font.is_null() {
                SendMessageW(child, WM_SETFONT, font as usize, 0);
            }
            Ok(child)
        };
        let body = control(10, "", 16, 792)?;
        let banners = [
            control(REMEDIATION_BANNER, "", 16, 792)?,
            control(INTRUSION_BANNER, "", 16, 792)?,
        ];
        let previous = control(PATCH_PREV, "", 16, 194)?;
        let page_range = control(PATCH_RANGE, "", 214, 396)?;
        let next = control(PATCH_NEXT, "", 614, 194)?;
        let mut patches = Vec::with_capacity(PATCH_PAGE_SIZE);
        for i in 0..PATCH_PAGE_SIZE {
            patches.push((
                control(PATCH_LABEL + i, "", 20, 546)?,
                control(PATCH_BUTTON + i, "", 572, 236)?,
                control(PATCH_COPY + i, "", 506, 302)?,
            ));
        }
        let mut days = Options::default().days;
        let days_label = |n: u32| format!("回溯 / Days {n}");
        let scan = control(13, "开始扫描 / Start scan", 16, 169)?;
        let lookback = control(15, &days_label(days), 190, 118)?;
        let report = control(11, REPORT_BUTTON, 313, 312)?;
        let folder = control(12, "目录 / Folder", 630, 99)?;
        let exit = control(14, "退出 / Exit", 734, 74)?;
        let (mut wsus_url, settings, notice) = crate::address::initial_downloads();
        let wsus = control(16, WSUS_BUTTON, 16, 215)?;
        let source_label = control(17, &source_status(&wsus_url, settings.oss), 236, 127)?;
        let download = control(19, DOWNLOAD_BUTTON, 368, 204)?;
        let packages = control(20, crate::ui::PACKAGES_BUTTON, 577, 231)?;
        let source_note = control(18, "", 16, 792)?;
        let manual = control(21, install_actions::MANUAL, 16, 179)?;
        let commands = control(22, install_actions::COMMANDS, 200, 200)?;
        let links = control(23, install_actions::LINKS, 405, 199)?;
        let save_as = control(40, SAVE_AS_BUTTON, 609, 199)?;
        let log_file = control(41, "", 16, 258)?;
        let log_dir = control(42, "", 280, 258)?;
        let log_clear = control(43, "", 544, 264)?;
        let lang_x = 725;
        let lang_button = control(32, "", lang_x, 83)?;
        let tab_pitch = (lang_x - 16) / TABS.len() as i32;
        let mut tabs = vec![];
        for i in 0..TABS.len() {
            tabs.push(control(
                FIRST_TAB_ID + i,
                "",
                16 + tab_pitch * i as i32,
                tab_pitch - 4,
            )?);
        }
        let local_file = control(26, "", 16, 183)?;
        let local_dir = control(27, "", 204, 183)?;
        let compare = control(28, "", 392, 183)?;
        let missing = control(29, "", 580, 228)?;
        let pause = control(30, "暂停 / Pause", 200, 200)?;
        let cancel = control(31, "取消下载 / Cancel transfer", 405, 199)?;
        let refresh_download = |state: &State, url: &str| {
            let rows = state.patch_rows();
            let (height, first_row) = patch_layout(rows.len());
            let show_logs = state.page == Tab::Hunt && state.worker.is_none();
            let verdicts = state.overview_verdicts();
            let inset = if verdicts.is_some() {
                VERDICT_INSET
            } else if show_logs {
                36
            } else {
                0
            };
            MoveWindow(
                body,
                px(16),
                px(BODY_TOP + inset),
                px(792),
                px(height - inset),
                1,
            );
            let l = state.lang;
            if let Some(verdicts) = verdicts {
                for (bar, verdict) in banners.into_iter().zip(verdicts) {
                    SetWindowLongPtrW(bar, GWLP_USERDATA, verdict.tone as isize);
                    set_text(bar, &l.pair(verdict.zh, verdict.en));
                    ShowWindow(bar, SW_SHOWNA);
                    InvalidateRect(bar, null(), 1);
                }
            } else {
                for bar in banners {
                    ShowWindow(bar, SW_HIDE);
                }
            }
            for (button, zh, en) in [
                (log_file, "添加日志文件", "Add log file"),
                (log_dir, "添加日志目录", "Add log folder"),
                (log_clear, "清空选择", "Clear selection"),
            ] {
                set_text(button, &l.pair(zh, en));
                EnableWindow(button, show_logs as i32);
                ShowWindow(button, if show_logs { SW_SHOWNA } else { SW_HIDE });
            }
            let range = state.patch_range();
            let paged = rows.len() > PATCH_PAGE_SIZE;
            if paged {
                set_text(previous, &l.pair("上一页", "Previous"));
                set_text(next, &l.pair("下一页", "Next"));
                set_text(
                    page_range,
                    &format!(
                        "{}   {}–{} / {}",
                        l.pair("补丁", "Updates"),
                        range.start + 1,
                        range.end,
                        rows.len(),
                    ),
                );
            }
            EnableWindow(previous, (range.start > 0) as i32);
            EnableWindow(next, (range.end < rows.len()) as i32);
            for control in [previous, page_range, next] {
                ShowWindow(control, if paged { SW_SHOWNA } else { SW_HIDE });
            }
            for (i, &(label, button, copy)) in patches.iter().enumerate() {
                let Some(index) = range.clone().nth(i) else {
                    EnableWindow(button, 0);
                    EnableWindow(copy, 0);
                    ShowWindow(button, SW_HIDE);
                    ShowWindow(copy, SW_HIDE);
                    ShowWindow(label, SW_HIDE);
                    continue;
                };
                let row = &rows[index];
                let kb = row["KB"].as_str().unwrap_or("—");
                let components = patch_components(row, l);
                let mut title = format!("{kb}    {components}");
                if let Some(actual) = row["EvidenceKB"]
                    .as_str()
                    .filter(|k| !k.is_empty() && *k != kb)
                {
                    title.push_str(&format!(
                        "    {} {actual}",
                        l.pair("安装记录", "Detected KB")
                    ));
                }
                let action = desk::patch_action(row);
                let downloaded = action == desk::PatchAction::Downloaded;
                if downloaded
                    && let Some(actual) = row["CachedPackage"]["KB"]
                        .as_str()
                        .filter(|actual| *actual != kb)
                {
                    title = format!("{kb}  ←  {actual}   {components}");
                }
                // Reserve the full evidence column unless this row has an install command.
                let y = first_row + i as i32 * PATCH_HEIGHT;
                let (x, width) = if downloaded { (350, 175) } else { (572, 236) };
                MoveWindow(label, px(20), px(y + 6), px(x - 26), px(24), 1);
                MoveWindow(button, px(x), px(y), px(width), px(32), 1);
                MoveWindow(copy, px(531), px(y), px(277), px(32), 1);
                // A paged slot may now hold an ordinary or recovered update.
                let tone = installation_alert(row, l).map_or(-1, |(tone, _)| tone as isize);
                SetWindowLongPtrW(label, GWLP_USERDATA, tone);
                set_text(label, &title);
                InvalidateRect(label, null(), 1);
                set_text(button, &action.caption(l));
                set_text(copy, &desk::copy_patch_caption(l));
                EnableWindow(button, patch_click(index, action, false).is_some() as i32);
                EnableWindow(copy, downloaded as i32);
                ShowWindow(copy, if downloaded { SW_SHOWNA } else { SW_HIDE });
                ShowWindow(label, SW_SHOWNA);
                ShowWindow(button, SW_SHOWNA);
            }
            let transferring = matches!(state.worker, Some(Worker::Downloading(_)));
            for b in [pause, cancel] {
                ShowWindow(b, if transferring { SW_SHOWNA } else { SW_HIDE });
                EnableWindow(b, transferring as i32);
            }
            set_text(pause, "暂停 / Pause");
            let (enabled, hint) = state.download_status(url);
            EnableWindow(download, enabled as i32);
            let visible = state.actions.available();
            EnableWindow(manual, enabled as i32);
            for (button, available) in [
                (commands, !state.actions.commands.is_empty()),
                (links, !state.actions.links.is_empty()),
            ] {
                EnableWindow(button, (enabled && available) as i32);
                ShowWindow(button, if visible { SW_SHOWNA } else { SW_HIDE });
            }
            set_text(source_note, hint);
        };
        let refresh_url = |url: &str, oss: bool| {
            set_text(source_label, &source_status(url, oss));
            SendMessageW(source_label, EM_SETSEL, 0, 0);
            SendMessageW(source_label, EM_SCROLLCARET, 0, 0);
        };
        let lock_controls = || {
            SetFocus(body);
            for &(_, button, copy) in &patches {
                EnableWindow(button, 0);
                EnableWindow(copy, 0);
            }
            for &tab in &tabs {
                EnableWindow(tab, 0);
            }
            for button in [
                lang_button,
                log_file,
                log_dir,
                log_clear,
                previous,
                next,
                local_dir,
                local_file,
                compare,
                missing,
                report,
                save_as,
                folder,
                scan,
                lookback,
                wsus,
                download,
                packages,
                manual,
                commands,
                links,
                exit,
            ] {
                EnableWindow(button, 0);
            }
        };
        let unlock_controls = |state: &State, url: &str| {
            let check = state.assessment();
            EnableWindow(report, check.is_some() as i32);
            EnableWindow(save_as, check.is_some() as i32);
            EnableWindow(folder, check.is_some_and(|c| c.folder.is_some()) as i32);
            EnableWindow(compare, check.is_some() as i32);
            EnableWindow(
                missing,
                check.is_some_and(|c| c.download_input()["MissingPlanAvailable"] == true) as i32,
            );
            for (i, &tab) in tabs.iter().enumerate() {
                EnableWindow(tab, (state.page != TABS[i].0) as i32);
            }
            for button in [
                scan,
                lookback,
                wsus,
                packages,
                exit,
                local_file,
                local_dir,
                lang_button,
            ] {
                EnableWindow(button, 1);
            }
            refresh_download(state, url);
        };
        let show_result = |state: &State, url: &str, days: u32, mut notice: String| {
            let l = state.lang;
            set_text(lang_button, l.label());
            for (i, &button) in tabs.iter().enumerate() {
                let (_, zh, en) = TABS[i];
                set_text(button, &l.pair(zh, en).replace(" / ", "\r\n"));
            }
            for (b, zh, en) in [
                (local_file, "本地验包", "Verify file"),
                (local_dir, "验包目录", "Verify folder"),
                (compare, "对比旧报告", "Compare"),
                (missing, "下载全部缺项", "Download missing"),
            ] {
                set_text(b, &l.pair(zh, en).replace(" / ", "\r\n"))
            }
            for (b, txt) in [
                (wsus, WSUS_BUTTON),
                (download, DOWNLOAD_BUTTON),
                (packages, crate::ui::PACKAGES_BUTTON),
                (report, REPORT_BUTTON),
                (save_as, SAVE_AS_BUTTON),
                (folder, "目录 / Folder"),
                (exit, "退出 / Exit"),
                (manual, install_actions::MANUAL),
                (commands, install_actions::COMMANDS),
                (links, install_actions::LINKS),
            ] {
                if let Some((zh, en)) = txt.split_once(" / ") {
                    set_text(b, &l.pair(zh, en))
                }
            }
            set_text(lookback, &format!("{} {days}", l.pair("回溯", "Days")));
            let title = match &state.scan {
                Some(Ok(check)) => {
                    set_text(scan, &l.pair("重新扫描", "Rescan"));
                    format!("NemesIIS Local | Result {}", check.code)
                }
                Some(Err(err)) => {
                    notice.push_str(&format!(
                        "{}\n{err:#}\n\n",
                        l.pair("自查失败", "Check failed")
                    ));
                    set_text(scan, &l.pair("重试", "Retry"));
                    "NemesIIS Local | Error".into()
                }
                None => {
                    set_text(scan, &l.pair("开始扫描", "Start scan"));
                    "NemesIIS Local | Ready".into()
                }
            };
            let include_downloads = notice.is_empty();
            if state.page == Tab::Overview
                && let Some(check) = state.assessment()
            {
                notice.push_str(&installation_notices(&check.data, l));
            }
            if state.page == Tab::Overview
                && let Some(check) = state.assessment()
                && l == Lang::Both
            {
                notice.push_str(&summary(check, include_downloads));
                notice.push_str(&format!("\n{}", desk::remediation(&check.data, l)));
            } else {
                notice.push_str(&state.page_text(days, url));
            }
            show_from_start(body, &windows_lines(&state.result_text(notice)));
            unlock_controls(state, url);
            set_text(hwnd, &title);
        };
        let progress = |stage: &str, days: u32| {
            set_text(
                body,
                &format!(
                    "NemesIIS   本机自查 / Local check    ·    回溯 / Lookback    {days} 天 / days\r\n\r\n\
                     {stage}\r\n\r\n请等待检查完成后关闭窗口。\r\nPlease wait for the check to finish before closing this window."
                ),
            )
        };
        let mut state = State {
            settings,
            ..Default::default()
        };
        let deep_request = desk::requested_launch();
        if let Some((mode, n)) = deep_request {
            days = n;
            if mode != desk::Launch::Scan {
                state.page = Tab::Hunt;
            }
        }
        let message = if notice.is_empty() {
            notice
        } else {
            format!("{notice}\n\n")
        };
        show_result(&state, &wsus_url, days, message);
        ShowWindow(hwnd, SW_SHOW);
        SetFocus(scan);
        if let Some((mode, _)) = deep_request {
            let target = match mode {
                desk::Launch::Scan => scan,
                desk::Launch::LogFile => log_file,
                desk::Launch::LogFolder => log_dir,
            };
            PostMessageW(hwnd, ACTION, 0, target as LPARAM);
        }
        let mut msg = MSG::default();
        loop {
            match GetMessageW(&mut msg, hwnd, 0, 0) {
                -1 => return Err(io::Error::last_os_error().into()),
                0 => return Ok(3),
                _ => {}
            }
            if msg.hwnd == hwnd && msg.message == WM_TIMER && msg.wParam == 1 {
                let notice = match &state.worker {
                    Some(Worker::Scanning(updates)) => {
                        state.scan = Some(match updates.try_recv() {
                            Ok(Update::Progress(stage)) => {
                                progress(stage_name(stage), days);
                                continue;
                            }
                            Ok(Update::Packages(plan)) => {
                                progress(&plan.replace('\n', "\r\n"), days);
                                continue;
                            }
                            Ok(Update::Finished(result)) => result,
                            Err(TryRecvError::Empty) => continue,
                            Err(TryRecvError::Disconnected) => Err(anyhow!(
                                "检查线程意外退出 / Check worker stopped unexpectedly"
                            )),
                        });
                        String::new()
                    }
                    Some(Worker::Downloading(updates)) => {
                        let value = transfer::download_progress().label();
                        if !value.is_empty() {
                            set_text(source_note, &value)
                        }
                        let completed = match updates.try_recv() {
                            Ok(DownloadUpdate::Progress(line)) => {
                                set_text(body, &line.replace('\n', "\r\n"));
                                continue;
                            }
                            Err(TryRecvError::Empty) => continue,
                            Ok(DownloadUpdate::Finished(value)) => value,
                            Err(TryRecvError::Disconnected) => Err(anyhow!(
                                "下载线程意外退出 / Download worker stopped unexpectedly"
                            )),
                        };
                        let note = state.finish_download(completed);
                        state.latest = if note.is_empty() {
                            state
                                .assessment()
                                .map(|c| download_lines(&c.data))
                                .unwrap_or_default()
                        } else {
                            note
                        };
                        state.page = Tab::Downloads;
                        String::new()
                    }
                    Some(Worker::Copying { index, result }) => {
                        let completed = match result.try_recv() {
                            Ok(result) => result,
                            Err(TryRecvError::Empty) => continue,
                            Err(TryRecvError::Disconnected) => Err(anyhow!(
                                "补丁校验线程意外退出 / Package verification stopped unexpectedly"
                            )),
                        };
                        state.patch_notice(*index, Some(completed))
                    }
                    None => continue,
                };
                KillTimer(hwnd, 1);
                state.worker = None;
                show_result(&state, &wsus_url, days, notice);
            } else if msg.hwnd == hwnd && matches!(msg.message, ACTION | ENTER) {
                if state.worker.is_some() {
                    if matches!(state.worker, Some(Worker::Downloading(_))) && msg.message == ACTION
                    {
                        let pressed = msg.lParam as HWND;
                        if pressed == pause {
                            let paused = !transfer::download_progress().paused;
                            transfer::pause_download(paused);
                            set_text(
                                pause,
                                if paused {
                                    "继续 / Resume"
                                } else {
                                    "暂停 / Pause"
                                },
                            );
                        } else if pressed == cancel {
                            transfer::cancel_download();
                            EnableWindow(pause, 0);
                            EnableWindow(cancel, 0);
                        }
                    }
                    continue;
                }
                let source = if msg.message == ENTER {
                    // Enter on the top-level window starts only the initial scan.
                    if state.scan.is_some() {
                        continue;
                    }
                    scan
                } else {
                    msg.lParam as HWND
                };
                if source.is_null() || source == exit {
                    // Without an assessment there is no security verdict, even after a successful download.
                    return Ok(state.assessment().map_or(3, |check| check.code));
                }
                // A queued click can outlive a tab switch or rescan. Validate against
                // the currently displayed plan before asking for a package source.
                let patch = patches
                    .iter()
                    .enumerate()
                    .find_map(|(i, &(_, button, copy))| {
                        if button != source && copy != source {
                            return None;
                        }
                        state.patch_command(i, source == copy)
                    });
                if let Some(PatchClick::Open(index)) = patch {
                    let notice = state.patch_notice(index, None);
                    show_result(&state, &wsus_url, days, notice);
                } else if let Some(PatchClick::Copy(index)) = patch {
                    if let Some(check) = state.assessment() {
                        lock_controls();
                        let started = if SetTimer(hwnd, 1, 120, None) == 0 {
                            Err(io::Error::last_os_error().into())
                        } else {
                            desk::start_patch_copy(check, index)
                        };
                        match started {
                            Ok(result) => {
                                let kb = check.data["Remediation"][index]["KB"]
                                    .as_str()
                                    .unwrap_or_default();
                                let progress = state.lang.pair(
                                    "正在校验补丁，完成后复制安装命令…",
                                    "Verifying the package before copying the install command…",
                                );
                                let notice = format!("{kb}    {progress}");
                                state.worker = Some(Worker::Copying { index, result });
                                show_from_start(body, &notice);
                                set_text(source_note, &notice);
                            }
                            Err(err) => {
                                KillTimer(hwnd, 1);
                                let notice = state.patch_notice(index, Some(Err(err)));
                                show_result(&state, &wsus_url, days, notice);
                            }
                        }
                    }
                } else if source == previous || source == next {
                    state.change_patch_page(source == next);
                    refresh_download(&state, &wsus_url);
                    if IsWindowEnabled(source) == 0 {
                        SetFocus(if source == previous { next } else { previous });
                    }
                } else if let Some(i) = tabs.iter().position(|&b| b == source) {
                    state.page = TABS[i].0;
                    state.patch_page = 0;
                    show_result(&state, &wsus_url, days, String::new());
                    SetFocus(body);
                } else if source == lang_button {
                    state.lang = state.lang.next();
                    show_result(&state, &wsus_url, days, String::new());
                } else if source == compare {
                    if let Some(Ok(check)) = &mut state.scan {
                        match desk::compare(&check.data) {
                            Ok(Some(diff)) => {
                                check.data["Comparison"] = diff;
                                check.folder = None;
                                state.page = Tab::Reports;
                                show_result(&state, &wsus_url, days, String::new());
                            }
                            Ok(None) => {}
                            Err(e) => set_text(source_note, &format!("{e:#}")),
                        }
                    }
                } else if source == lookback {
                    days = crate::ui::next_lookback(days);
                    show_result(&state, &wsus_url, days, String::new());
                    SetFocus(scan);
                } else if source == packages {
                    if let Err(err) = crate::open_packages() {
                        set_text(source_note, &format!("{err:#}"));
                    }
                    SetFocus(packages);
                } else if source == wsus {
                    refresh_download(&state, &wsus_url);
                    match crate::choose_wsus(&wsus_url, &mut state.settings) {
                        Ok(Some(url)) => {
                            wsus_url = url;
                            refresh_url(&wsus_url, state.settings.oss);
                            refresh_download(&state, &wsus_url);
                            SetFocus(download);
                        }
                        Ok(None) => {
                            SetFocus(wsus);
                        }
                        Err(err) => {
                            set_text(source_note, &format!("{err}"));
                            SetFocus(wsus);
                        }
                    }
                } else if source == commands || source == links {
                    let kind = if source == commands {
                        CopyKind::Commands
                    } else {
                        CopyKind::Links
                    };
                    let text = state.actions.text(kind);
                    if !text.is_empty() {
                        set_text(source_note, install_actions::copy(kind, text));
                        SetFocus(source);
                    }
                } else if source == manual {
                    if let Err(err) = install_actions::show_manual() {
                        set_text(source_note, &format!("{err:#}"));
                    }
                    SetFocus(manual);
                } else if matches!(patch, Some(PatchClick::Download(_)))
                    || [download, local_file, local_dir, missing].contains(&source)
                {
                    lock_controls();
                    let started = if SetTimer(hwnd, 1, 120, None) == 0 {
                        Err(io::Error::last_os_error().into())
                    } else {
                        let input = state.assessment().map(Assessment::download_input);
                        if let Some(PatchClick::Download(index)) = patch {
                            crate::choose_remediation(
                                input,
                                index,
                                &mut wsus_url,
                                &mut state.settings,
                            )
                        } else if source == download {
                            crate::choose_download(input, &mut wsus_url, &mut state.settings)
                        } else if source == missing {
                            crate::choose_missing(input, &mut wsus_url, &mut state.settings)
                        } else {
                            crate::choose_offline(input, source == local_dir)
                        }
                    };
                    refresh_url(&wsus_url, state.settings.oss);
                    match started {
                        Ok(Some(updates)) => {
                            state.actions = Actions::default();
                            state.worker = Some(Worker::Downloading(updates));
                            refresh_download(&state, &wsus_url);
                            set_text(hwnd, "NemesIIS Local | Downloading");
                            set_text(body, "正在核对补丁包 / Checking update packages…");
                        }
                        Ok(None) => {
                            // Keep the previous results and scroll position on Cancel.
                            KillTimer(hwnd, 1);
                            unlock_controls(&state, &wsus_url);
                            SetFocus(source);
                        }
                        Err(err) => {
                            KillTimer(hwnd, 1);
                            let notice = state.finish_download(Err(err));
                            show_result(&state, &wsus_url, days, notice);
                        }
                    }
                } else if state.page == Tab::Hunt && source == log_clear {
                    state.logs.clear();
                    show_result(&state, &wsus_url, days, String::new());
                } else if state.page == Tab::Hunt && [log_file, log_dir].contains(&source) {
                    let folder = source == log_dir;
                    let result = if desk::elevated() {
                        desk::select_log(folder).and_then(|selection| {
                            if let Some(path) = selection {
                                state.logs.add(path)?;
                            }
                            Ok(())
                        })
                    } else {
                        let mode = if folder {
                            desk::Launch::LogFolder
                        } else {
                            desk::Launch::LogFile
                        };
                        match desk::elevate(mode, days) {
                            Ok(()) => return Ok(crate::exit_code()),
                            Err(err) => Err(err),
                        }
                    };
                    let notice = result
                        .err()
                        .map(|e| format!("{e:#}\n\n"))
                        .unwrap_or_default();
                    show_result(&state, &wsus_url, days, notice);
                } else if source == scan && !desk::elevated() {
                    match desk::elevate(desk::Launch::Scan, days) {
                        // Drop the original window only after Windows starts the elevated scan.
                        Ok(()) => return Ok(crate::exit_code()),
                        Err(e) => set_text(source_note, &format!("{e:#}")),
                    }
                } else if source == scan {
                    state.page = Tab::Overview;
                    state.latest.clear();
                    set_text(hwnd, "NemesIIS Local | Scanning");
                    lock_controls();
                    set_text(scan, "扫描中 / Scanning");
                    progress(stage_name(0), days);
                    if SetTimer(hwnd, 1, 120, None) == 0 {
                        return Err(io::Error::last_os_error().into());
                    }
                    state.scan = None;
                    state.actions = Actions::default();
                    state.worker = Some(Worker::Scanning(start_check(
                        days,
                        state.logs.scan_inputs(),
                    )));
                    refresh_download(&state, &wsus_url);
                } else if source == save_as
                    && let Some(Ok(check)) = &mut state.scan
                {
                    match save_as_notice(check, state.lang, desk::browse(true, true)) {
                        Some(text) => show_result(&state, &wsus_url, days, text),
                        None => {
                            SetFocus(save_as);
                        }
                    }
                } else if (source == folder || source == report)
                    && let Some(Ok(check)) = &mut state.scan
                {
                    let folder_only = source == folder;
                    let text = check
                        .report_path(folder_only)
                        .and_then(|path| open_report(&path, folder_only))
                        .err()
                        .map(|e| format!("{e:#}\n\n"))
                        .unwrap_or_default();
                    show_result(&state, &wsus_url, days, text);
                }
            } else if msg.message == WM_KEYDOWN && msg.wParam == VK_F8 as usize {
                if msg.lParam & (1 << 30) == 0 && IsWindowEnabled(report) != 0 {
                    SendMessageW(report, BM_CLICK, 0, 0);
                }
            } else if msg.message == WM_KEYDOWN
                && msg.wParam == VK_RETURN as usize
                && (msg.hwnd == hwnd || msg.hwnd == scan)
            {
                // Route posted Enter to the same action as a sent key or button click.
                if msg.hwnd == hwnd {
                    DispatchMessageW(&msg);
                } else if msg.lParam & (1 << 30) == 0 && IsWindowEnabled(scan) != 0 {
                    SendMessageW(scan, BM_CLICK, 0, 0);
                }
            } else if msg.hwnd == body
                && msg.message == WM_KEYDOWN
                && msg.wParam == b'A' as usize
                && GetKeyState(VK_CONTROL as i32) < 0
            {
                SendMessageW(body, EM_SETSEL, 0, -1);
            } else if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn save_as_reports_the_full_path_and_keeps_the_last_copy_on_cancel_or_error() -> Result<()> {
        let root = tempfile::tempdir()?;
        let data = json!({"Host":"example","Decision":{"Risk":"警告","RiskEn":"Warning"}});
        let mut check = Assessment {
            code: 6,
            data: data.clone(),
            folder: None,
        };
        let selected = Ok(Some(root.path().to_path_buf()));
        let notice = save_as_notice(&mut check, Lang::Both, selected).unwrap();
        let folder = check.report_path(true)?;
        let path = folder.join("report.html");
        assert!(path.is_file() && notice.contains(&path.display().to_string()));
        assert!(notice.starts_with("报告已保存 / Report saved"));
        assert!(save_as_notice(&mut check, Lang::Both, Ok(None)).is_none());
        let error = save_as_notice(&mut check, Lang::Both, Ok(Some(path))).unwrap();
        assert!(error.contains("Save report as"));
        assert_eq!(check.report_path(true)?, folder);
        assert_eq!(check.data, data);
        assert_eq!(check.code, 6);
        assert_eq!(std::fs::read_dir(root.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn patch_clicks_do_not_offer_commands_for_unverified_packages() {
        use desk::PatchAction::*;
        assert_eq!(
            patch_click(1, Download, false),
            Some(PatchClick::Download(1))
        );
        assert_eq!(patch_click(2, Downloaded, false), Some(PatchClick::Open(2)));
        assert_eq!(patch_click(2, Downloaded, true), Some(PatchClick::Copy(2)));
        assert_eq!(patch_click(0, Download, true), None);
        for action in [Installed, Satisfied, Pending, Review] {
            assert_eq!(patch_click(0, action, false), None);
            assert_eq!(patch_click(0, action, true), None);
        }
    }

    #[test]
    fn installation_notices_match_the_dashboard_and_keep_package_actions() {
        let data = json!({"Remediation":[
            {"KB":"KB5133464","FailureKB":"KB5143584","State":"MISSING",
             "InstallOutcome":"FAILED","CachedPackage":{"State":"VERIFIED"}},
            {"KB":"KB5143582","State":"REVIEW","InstallOutcome":"FAILED_REVIEW"},
            {"KB":"KB5143581","State":"REVIEW","InstallOutcome":"ROLLED_BACK"},
            {"KB":"KB5137295","State":"REGISTERED","InstallOutcome":"RECOVERED"},
            {"KB":"KB5005112","Prerequisite":true,"State":"REGISTERED"}
        ]});
        let rows = &data["Remediation"];
        for lang in [Lang::Zh, Lang::En, Lang::Both] {
            let notices = installation_notices(&data, lang);
            let mut lines = notices.trim().lines();
            for (index, kb) in ["KB5143584", "KB5143582", "KB5143581"].iter().enumerate() {
                let (_, message) = installation_alert(&rows[index], lang).unwrap();
                assert_eq!(lines.next().unwrap(), format!("{kb}    {message}"));
            }
            assert_eq!(lines.next(), None);
        }
        assert_eq!(
            patch_click(0, desk::patch_action(&rows[0]), true),
            Some(PatchClick::Copy(0))
        );
        assert_eq!(patch_click(1, desk::patch_action(&rows[1]), false), None);
        assert!(installation_notices(&json!({}), Lang::Both).is_empty());
    }

    #[test]
    fn failed_recheck_stays_on_the_plan_and_disables_stale_commands() {
        let mut state = State {
            page: Tab::Updates,
            scan: Some(Ok(Assessment {
                code: 2,
                folder: None,
                data: json!({"Remediation":[
                    {"KB":"KB5137299","State":"MISSING","CachedPackage":{"State":"CACHED"}}
                ]}),
            })),
            ..Default::default()
        };
        state.actions.commands = "old batch command".into();
        state.actions.verified = "KB5137299".into();
        assert_eq!(
            desk::patch_action(&state.patch_rows()[0]),
            desk::PatchAction::Downloaded
        );
        let notice = state.patch_notice(0, Some(Err(anyhow!("verification failed"))));
        assert!(!notice.trim().is_empty());
        assert_eq!(state.page, Tab::Updates);
        assert_eq!(
            desk::patch_action(&state.patch_rows()[0]),
            desk::PatchAction::Download
        );
        assert!(state.actions.commands.is_empty());
        assert!(state.actions.verified.is_empty());
    }

    #[test]
    fn quick_steps_precede_failure_notices_and_detailed_order() {
        let state = State {
            page: Tab::Updates,
            lang: Lang::Zh,
            scan: Some(Ok(Assessment {
                code: 1,
                folder: None,
                data: json!({
                    "InstallationPlan":{
                        "QuickSteps":[{"Order":1,"TextZh":"重新安装 KB5143584"}],
                        "Steps":[{"Order":1,"KB":"KB5143584","Role":"TARGET","ActionZh":"核实前置条件"}]
                    },
                    "Remediation":[{"KB":"KB5143584","State":"MISSING","InstallOutcome":"FAILED"}]
                }),
            })),
            ..Default::default()
        };
        let page = state.page_text(30, "");
        assert!(page.starts_with("简明操作步骤\n1、重新安装 KB5143584\n\nKB5143584    安装失败"));
        assert!(page.contains("本机安装顺序\n1. KB5143584"));
        assert!(page.contains("核实前置条件"));
        assert_eq!(state.patch_rows().len(), 1);
    }

    #[test]
    fn installation_plan_scrolls_above_fixed_package_actions() {
        let steps: Vec<_> = (1..=10)
            .map(|order| {
                json!({
                    "Order":order,"Role":"REBOOT","KB":"",
                    "ActionZh":format!("复查 {order}"),"ActionEn":format!("Rescan {order}"),
                    "RebootZh":"按提示重启","RebootEn":"Restart if prompted"
                })
            })
            .collect();
        let state = State {
            page: Tab::Updates,
            scan: Some(Ok(Assessment {
                code: 2,
                folder: None,
                data: json!({"InstallationPlan":{"Steps":steps},"Remediation":[
                    {"KB":"KB5143582","State":"MISSING","CachedPackage":{"State":"CACHED"}},
                    {"KB":"KB5137290","State":"MISSING"}
                ]}),
            })),
            ..Default::default()
        };
        let page = state.page_text(30, "");
        assert!(page.starts_with("本机安装顺序 / Installation order"));
        assert!(page.contains("10. 整机重启 / Restart Windows"));
        assert!(page.contains("复查 10 / Rescan 10"));
        assert!(page.contains("Select Downloaded"));
        assert_eq!(state.patch_rows().len(), 2);
        assert_eq!(state.patch_rows()[1]["KB"], "KB5137290");
        for rows in 0..=PATCH_PAGE_SIZE * 3 {
            let (height, first_row) = patch_layout(rows);
            if rows > PATCH_PAGE_SIZE {
                assert!(height >= 150);
                assert!(BODY_TOP + height < PATCH_PAGER_Y);
                assert!(PATCH_PAGER_Y + 32 < first_row);
            } else {
                assert!(height >= 190);
            }
            assert!(BODY_TOP + height < first_row);
            if rows > 0 {
                // Download/import controls start at y = 356.
                let last_slot = rows.min(PATCH_PAGE_SIZE) - 1;
                assert!(first_row + last_slot as i32 * PATCH_HEIGHT + 32 < 356);
            }
        }
    }

    #[test]
    fn paged_actions_keep_real_indices_for_prerequisites_and_targets() {
        let mut state = State {
            page: Tab::Updates,
            scan: Some(Ok(Assessment {
                code: 2,
                folder: None,
                data: json!({"Remediation":[
                    {"KB":"A","Components":"SSU","Prerequisite":true,"State":"REGISTERED"},
                    {"KB":"B","Components":"LCU","Prerequisite":true,"State":"PENDING"},
                    {"KB":"C","Components":"LCU","Prerequisite":true,"State":"REVIEW"},
                    {"KB":"D","Components":"SSU","Prerequisite":true,"Recommended":true,
                     "State":"MISSING","CachedPackage":{"State":"CACHED"}},
                    {"KB":"E","State":"MISSING"},
                    {"KB":"F","State":"MISSING","CachedPackage":{"State":"VERIFIED"}},
                    {"KB":"G","State":"MISSING"}
                ]}),
            })),
            ..Default::default()
        };
        state.change_patch_page(false);
        assert_eq!(state.patch_range(), 0..3);
        assert_eq!(
            patch_components(&state.patch_rows()[0], Lang::Both),
            "SSU   必需 / Required"
        );
        for slot in 0..3 {
            assert_eq!(state.patch_command(slot, false), None);
            assert_eq!(state.patch_command(slot, true), None);
        }
        state.change_patch_page(true);
        assert_eq!(state.patch_range(), 3..6);
        assert_eq!(
            patch_components(&state.patch_rows()[3], Lang::Zh),
            "SSU   建议"
        );
        assert_eq!(
            patch_components(&state.patch_rows()[3], Lang::En),
            "SSU   Recommended"
        );
        assert_eq!(state.patch_command(0, false), Some(PatchClick::Open(3)));
        assert_eq!(state.patch_command(0, true), Some(PatchClick::Copy(3)));
        assert_eq!(state.patch_command(1, false), Some(PatchClick::Download(4)));
        assert_eq!(state.patch_command(2, true), Some(PatchClick::Copy(5)));
        assert_eq!(state.patch_command(3, false), None);
        state.change_patch_page(true);
        state.change_patch_page(true);
        assert_eq!(state.patch_range(), 6..7);
        assert_eq!(state.patch_command(0, false), Some(PatchClick::Download(6)));
        assert_eq!(state.patch_command(1, false), None);
        state.change_patch_page(false);
        assert_eq!(state.patch_range(), 3..6);
        state.page = Tab::Overview;
        assert_eq!(state.patch_range(), 0..0);
        assert_eq!(state.patch_command(0, true), None);
    }

    #[test]
    fn only_an_idle_remediation_page_offers_per_kb_actions() {
        let mut state = State {
            page: Tab::Updates,
            ..Default::default()
        };
        assert!(state.patch_rows().is_empty());
        state.scan = Some(Ok(Assessment {
            code: 2,
            folder: None,
            data: json!({"Remediation":[
                {"KB":"KB5137297","State":"MISSING"},
                {"KB":"KB5138063","State":"REGISTERED","EvidenceKB":"KB5138063"},
                {"KB":"KB5143578","State":"REVIEW"}
            ]}),
        }));
        assert_eq!(state.patch_rows().len(), PATCH_PAGE_SIZE);
        assert_eq!(state.patch_rows()[1]["KB"], "KB5138063");
        state.page = Tab::Overview;
        assert!(state.patch_rows().is_empty());
        state.page = Tab::Updates;
        state.worker = Some(Worker::Downloading(std::sync::mpsc::channel().1));
        assert!(state.patch_rows().is_empty());
        state.worker = Some(Worker::Scanning(std::sync::mpsc::channel().1));
        assert!(state.patch_rows().is_empty());
        state.worker = Some(Worker::Copying {
            index: 1,
            result: std::sync::mpsc::channel().1,
        });
        assert!(state.patch_rows().is_empty());
        assert!(!state.download_status("").0);
    }

    #[test]
    fn catalog_is_available_without_an_address_or_a_missing_update() {
        let mut state = State::default();
        let url = "https://wsus.example.test:8531";
        for address in ["", url] {
            state.scan = None;
            assert!(state.download_status(address).0);
            state.scan = Some(Err(anyhow!("scan failed")));
            assert!(state.download_status(address).0);
            for status in ["PLANNED", "NOT_NEEDED", "READY", "INCOMPLETE", "REVIEW"] {
                state.scan = Some(Ok(Assessment {
                    code: 0,
                    folder: None,
                    data: json!({"Downloads":{"State":status}}),
                }));
                assert!(state.download_status(address).0);
            }
        }
        state.worker = Some(Worker::Scanning(std::sync::mpsc::channel().1));
        assert!(!state.download_status(url).0);
        state.worker = Some(Worker::Downloading(std::sync::mpsc::channel().1));
        assert!(!state.download_status(url).0);
    }

    #[test]
    fn standalone_download_cannot_create_or_replace_a_scan_verdict() {
        let mut state = State::default();
        let ready = || Ok(json!({"State":"READY","Items":[]}));
        assert!(!state.finish_download(ready()).is_empty());
        assert!(state.scan.is_none());
        state.scan = Some(Err(anyhow!("scan failed")));
        assert!(!state.finish_download(ready()).is_empty());
        assert!(matches!(state.scan, Some(Err(_))));
        state.scan = Some(Ok(Assessment {
            code: 0,
            folder: None,
            data: json!({"Host":"example","Decision":{"Risk":"通过","RiskEn":"Pass"}}),
        }));
        assert!(state.finish_download(ready()).is_empty());
        let check = state.assessment().unwrap();
        assert_eq!(check.code, 0);
        assert_eq!(check.data["Decision"]["RiskEn"], "Pass");
        assert_eq!(check.data["Downloads"]["State"], "READY");
    }

    #[test]
    fn manual_commands_are_reset_after_a_failed_retry() {
        let mut state = State::default();
        let dir = if cfg!(windows) {
            r"C:\Packages"
        } else {
            "/Packages"
        };
        let hash = "A".repeat(64);
        state.finish_download(Ok(json!({"State":"READY","Mode":"MANUAL","Directory":dir,"Items":[
            {"State":"CACHED","KB":"KB1234567","PackageType":"CAB","SHA256":hash,"File":format!("{hash}.cab")}
        ]})));
        assert!(state.actions.commands.contains("# $KB1234567_CAB="));
        state.finish_download(Err(anyhow!("unavailable")));
        assert!(!state.actions.available());
    }

    #[cfg(windows)]
    #[test]
    fn download_failure_brings_a_scrolled_native_control_back_to_the_first_line() {
        use windows_sys::Win32::UI::Controls::{EM_GETFIRSTVISIBLELINE, EM_LINESCROLL};
        // Hidden multiline edit on this test thread. No WSUS or visible desktop required.
        unsafe {
            let body = CreateWindowExW(
                0,
                w!("EDIT"),
                w!(""),
                WS_POPUP | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
                0,
                0,
                480,
                120,
                null_mut(),
                null_mut(),
                GetModuleHandleW(null()),
                null(),
            );
            assert!(!body.is_null(), "{}", io::Error::last_os_error());
            let _guard = Window(body, [null_mut(); 4]);
            let long = "Previous line\r\n".repeat(100);
            set_text(body, &long);
            SendMessageW(body, EM_LINESCROLL, 0, 70);
            assert!(SendMessageW(body, EM_GETFIRSTVISIBLELINE, 0, 0) > 0);
            let msg = State::default().finish_download(Ok(json!({
                "State":"INCOMPLETE","Items":[{"KB":"KB5137299","State":"NO_LOCATION"}]
            })));
            show_from_start(body, &format!("{msg}{long}"));
            assert_eq!(SendMessageW(body, EM_GETFIRSTVISIBLELINE, 0, 0), 0);
        }
    }

    #[test]
    fn native_failure_shows_local_file_error_above_the_location_and_preserves_verdict() {
        let mut state = State {
            scan: Some(Ok(Assessment {
                code: 0,
                folder: None,
                data: json!({"Decision":{"RiskEn":"Pass"}}),
            })),
            ..State::default()
        };
        let message = state.finish_download(Ok(json!({"State":"INCOMPLETE","Items":[{
            "KB":"KB5137299","PackageType":"CAB","State":"FAILED",
            "Metadata":"已定位 CAB","MetadataEn":"CAB location found",
            "TransferDiagnostic":{"Stage":"Create","Code":"ACCESS_DENIED","NativeCode":5,
                "Message":"无法创建临时文件。","MessageEn":"Cannot create temporary file."}
        }]})));
        assert!(message.starts_with(crate::ui::DOWNLOAD_PROBLEM));
        assert!(
            message
                .lines()
                .nth(2)
                .unwrap()
                .contains("Local file    Create / ACCESS_DENIED (5)")
        );
        assert!(
            message.find("Cannot create temporary file.").unwrap()
                < message.find("CAB location found").unwrap()
        );
        assert_eq!(message.matches("无法创建临时文件。").count(), 1);
        assert!(!message.contains("No server error text") && !message.contains("Server response"));
        let check = state.assessment().unwrap();
        assert_eq!(check.data["Decision"]["RiskEn"], "Pass");
        assert!(download_lines(&check.data).contains("Create / ACCESS_DENIED (5)"));
    }

    #[test]
    fn errors_come_before_the_scan_and_are_replaced_on_retry() {
        let mut state = State::default();
        let issue = || {
            Ok(
                json!({"State":"INCOMPLETE","Items":[{"KB":"KB5137299","State":"NO_LOCATION","ServerMessage":"404 Not Found"}]}),
            )
        };
        for scan in [
            None,
            Some(Err(anyhow!("scan failed"))),
            Some(Ok(Assessment {
                code: 0,
                folder: None,
                data: json!({"Decision":{"RiskEn":"Pass"}}),
            })),
        ] {
            state.scan = scan;
            let message = state.finish_download(issue());
            assert!(message.starts_with(crate::ui::DOWNLOAD_PROBLEM));
            assert!(message.lines().nth(1).unwrap().contains("KB5137299"));
            assert!(
                message
                    .lines()
                    .nth(2)
                    .unwrap()
                    .contains("Server response    404 Not Found")
            );
            assert_eq!(message.matches("404 Not Found").count(), 1);
            let first = state.finish_download(Err(anyhow!("WSUS address required")));
            assert!(first.contains("address required") && !first.contains("KB5137299"));
            let next = state.finish_download(Ok(json!({"State":"READY"})));
            assert!(!next.contains("address required") && !next.contains("NO_LOCATION"));
        }
        assert_eq!(
            state.assessment().unwrap().data["Decision"]["RiskEn"],
            "Pass"
        );
    }

    #[test]
    fn verified_patches_and_pending_investigation_share_the_first_screen() {
        let report = Assessment {
            code: 2,
            folder: None,
            data: json!({
                "Summary":{"等级":"混合等级"},
                "SummaryEn":{"Risk":"Mixed risk"},
                "Decision":{
                    "RemediationVerdict":{"State":"PASS","Zh":"漏洞修复完成","En":"Vulnerability remediation complete"},
                    "IntrusionVerdict":{"State":"REVIEW","Zh":"入侵线索待确认","En":"Intrusion indicators need review"}
                }
            }),
        };
        let display = summary(&report, false);
        assert!(display.contains("退出码 / Exit code    2"));
        assert!(!display.contains("Mixed risk") && !display.contains("混合等级"));
        let mut state = State {
            scan: Some(Ok(report)),
            ..Default::default()
        };
        let [fix, intrusion] = state.overview_verdicts().unwrap();
        assert_eq!((fix.tone, fix.zh), (desk::Tone::Pass, "漏洞修复完成"));
        assert_eq!(
            (intrusion.tone, intrusion.zh),
            (desk::Tone::Review, "入侵线索待确认")
        );
        assert_eq!(color_ref(0x971d2a), 0x2a1d97);
        state.page = Tab::Hunt;
        assert!(state.overview_verdicts().is_none());
        state.page = Tab::Overview;
        state.worker = Some(Worker::Scanning(std::sync::mpsc::channel().1));
        assert!(state.overview_verdicts().is_none());
    }

    #[test]
    fn three_verdicts_precede_advice_and_keep_separate_evidence() {
        let report = Assessment {
            code: 4,
            folder: None,
            data: json!({
                "Summary":{"等级":"较高"},
                "SummaryEn":{"Risk":"Elevated","StandardKBCount":2,"StandardKBs":"KB5137299, KB5143579","MissingCount":0,"CoveredKBs":"KB5137299, KB5143899"},
                "Decision":{
                    "Plan":{"Count":2,"KBs":"KB5137299, KB5143579"},
                    "Framework":{
                        "PatchStateZh":"已修复","PatchStateEn":"Patched",
                        "RestartZh":"已验证","RestartEn":"Verified",
                        "IncidentStateZh":"高度疑似入侵","IncidentStateEn":"Likely compromise","RequestCount":7,
                        "CorrelationCount":2,"EvidenceRefs":"Sysmon #112",
                        "ApplicableKBs":"KB5137299","EvidenceKBs":"KB5137299"
                    },
                    "IIS":{
                        "PatchStateZh":"待重启","PatchStateEn":"Pending reboot",
                        "RestartZh":"尚未重启","RestartEn":"Reboot required",
                        "IncidentStateZh":"仅见可疑请求","IncidentStateEn":"Requests only","RequestCount":4,
                        "CoverageStateZh":"有缺口","CoverageStateEn":"Partial coverage","CorrelationCount":0,
                        "ApplicableKBs":"KB5143579","EvidenceKBs":"KB5143899"
                    },
                    "HttpSys":{
                        "CVE":"CVE-2026-145705","PatchState":"PATCHED","Restart":"VERIFIED",
                        "Advice":"KB5143899 已覆盖 KB5135566，无需重复安装。",
                        "AdviceEn":"KB5143899 covers KB5135566. No separate installation is needed.",
                        "PatchStateZh":"已核实","PatchStateEn":"Verified fix",
                        "IncidentStateZh":"已拦截","IncidentStateEn":"Blocked","RequestCount":9,
                        "ApplicableKBs":"KB5135566","EvidenceKBs":"KB5143899"
                    }
                }
            }),
        };
        let display = summary(&report, true);
        assert!(display.contains("本机适用 / Applicable KBs    2 · KB5137299, KB5143579"));
        assert!(display.contains("需补装 / Missing KBs    0 · 无 / None"));
        assert!(display.contains("已安装 / Installed KBs    KB5137299, KB5143899"));
        let overview = display.split_once("需补装 / Missing KBs").unwrap().0;
        assert!(overview.starts_with("主机 / Host") && !overview.contains("较高 / Elevated"));
        let (framework, iis) = overview.split_once("CVE-2026-105519").unwrap();
        let (iis, http) = iis.split_once("CVE-2026-145705").unwrap();
        assert!(http.contains("已拦截 / Blocked") && http.contains("Requests  9"));
        assert!(http.contains("KB5135566") && http.contains("KB5143899"));
        assert_eq!(display.matches("KB5143899 已覆盖 KB5135566").count(), 1);
        assert!(!iis.contains("KB5135566") && !http.contains("Pending reboot"));
        assert!(framework.contains("CVE-2026-142748") && framework.contains("已修复 / Patched"));
        assert!(framework.contains("KB5137299") && framework.contains("已验证 / Verified"));
        assert!(
            framework.contains("高度疑似入侵 / Likely compromise")
                && framework.contains("Requests  7")
        );
        assert!(iis.contains("仅见可疑请求 / Requests only") && iis.contains("Requests  4"));
        assert!(iis.contains("有缺口 / Partial coverage") && !iis.contains("Likely compromise"));
        assert!(display.contains("Sysmon #112"));
        assert!(!framework.contains("KB5143579") && !iis.contains("KB5137299"));
        assert!(iis.contains("KB5143579") && iis.contains("KB5143899"));
        assert!(
            iis.contains("待重启 / Pending reboot") && iis.contains("尚未重启 / Reboot required")
        );
    }
}
