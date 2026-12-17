//! Standard Win32 controls for desktops without a usable hardware renderer.
use crate::ui::install_actions::{self, Actions, CopyKind};
use crate::{
    DownloadUpdate, Update,
    nemes_local::{Assessment, Options, download_lines, package_lines},
    open_report, stage_name, start_check,
    ui::{DOWNLOAD_BUTTON, GUIDE_EN, GUIDE_ZH, REPORT_BUTTON, WSUS_BUTTON, cve_views, wsus_status},
};
use anyhow::{Result, anyhow};
use std::{
    io,
    ptr::{null, null_mut},
    sync::mpsc::{Receiver, TryRecvError},
};
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
        Graphics::Gdi::*,
        System::LibraryLoader::GetModuleHandleW,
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
    let [framework, iis] = cve_views(&check.data);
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
            "{}\r\n利用线索 / Exploitation indicators    {}\r\n{}    审计 / Audit    {}\r\n补丁 / Patch    {}\r\n{}     {}\r\n重启 / Reboot    {}",
            view.title,
            view.incident(),
            view.requests(),
            view.coverage(),
            view.patch(),
            view.applicable(),
            view.evidence(),
            view.reboot()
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
    format!(
        "综合结论 / Overall    {}      退出码 / Exit code    {}\r\n\
         {outcome}主机 / Host    {}      IIS Web 服务 / Web service    {}\r\n\r\n\
         {}\r\n\r\n{}\r\n\r\n\
         {packages}\r\n{details}\r\n\r\n\
         建议 / Advice\r\n{}\r\n{}\r\n\r\n\
         {GUIDE_ZH}\r\n{GUIDE_EN}\r\n\r\n\
         入侵线索 / Incident assessment    {}\r\n\
         采集覆盖 / Coverage    {}\r\n\r\n\
         {}\r\n{}\r\n{}\r\n{}\r\n\
         .NET 磁盘组件 / On-disk components    {}\r\n\
         .NET 加载版本 / Loaded version    {}\r\n\r\n\
         {}\r\n{}\r\n{}\r\n{}\r\n\r\n\
         两项可能共享证据。可疑请求本身无法确认利用成功。\r\n\
         Evidence may overlap. A suspicious request alone cannot establish exploitation.\r\n\r\n\
         {host}回溯天数 / Days    {}      W3C 日志 / W3C logging    {}\r\n\
         线索 / Indicators    请求 / Requests {}    进程 / Processes {}    WebShell {}    文件 / Files {}\r\n\
         持久化等 / Persistence and other {}    关联线索 / Correlated {}    采集缺口类型 / Gap types {}\r\n\
         普通清单 / Inventory {}    日志覆盖 / Log coverage    {}\r\n\r\n\
         Defender 服务 / Defender service    {}\r\n\
         Defender 配置 / Defender settings    {}\r\n\
         Defender 历史日志单独检查。 / Defender event history is checked separately.\r\n\r\n\
         报告目录 / Report folder\r\n{}",
        pair("等级", "Risk"),
        check.code,
        en["Host"].as_str().unwrap_or("—"),
        pair("Web服务安装", "WebServiceInstalled"),
        brief(&framework),
        brief(&iis),
        zh["建议"].as_str().unwrap_or("—"),
        en["Advice"].as_str().unwrap_or("—"),
        state("IncidentState"),
        state("CoverageState"),
        framework.title,
        framework.versions(),
        framework.advice(),
        investigation(&framework),
        state("ComponentState"),
        state("RuntimeState"),
        iis.title,
        iis.versions(),
        iis.advice(),
        investigation(&iis),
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
    Installing(Receiver<DownloadUpdate>),
}

// A catalog download can run before a scan, or after any scan outcome.
// Keep its progress independent of the assessment and the report controls.
#[derive(Default)]
struct State {
    settings: crate::nemes_local::WsusOptions,
    scan: Option<Result<Assessment>>,
    worker: Option<Worker>,
    actions: Actions,
}

impl State {
    fn assessment(&self) -> Option<&Assessment> {
        self.scan.as_ref()?.as_ref().ok()
    }

    fn download_status(&self, url: &str) -> (bool, &'static str) {
        let hint = match self.worker {
            Some(Worker::Scanning(_)) => "正在离线扫描 / Offline scan in progress…",
            Some(Worker::Downloading(_)) => {
                "正在下载并校验补丁 / Downloading and verifying updates…"
            }
            Some(Worker::Installing(_)) => install_actions::INSTALLING,
            None => crate::ui::wsus_warning(url,self.settings).unwrap_or(if url.is_empty() {
                "点击“下载补丁”填写地址并选包 / Select Download patches to set WSUS and choose packages."
            } else {
                "可单独下载。安装 CAB 需确认。 / Download any time. CAB installation requires confirmation."
            }),
        };
        (self.worker.is_none(), hint)
    }

    fn result_text(&self, mut body: String) -> String {
        if let Some(status) = &self.actions.status {
            body.insert_str(0, &format!("{}\r\n\r\n", status.replace('\n', "\r\n")));
        }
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
        let result = if matches!(self.worker, Some(Worker::Installing(_))) && result.is_err() {
            self.actions
                .plan
                .take()
                .map_or(result, |plan| Ok(plan.interrupted()))
        } else {
            result
        };
        let check = self.scan.as_mut().and_then(|r| r.as_mut().ok());
        let has_scan = check.is_some();
        let view = crate::ui::DownloadResult::finish(result, check);
        self.actions = view.actions;
        if let Some(problem) = view.problem {
            format!(
                "{}\n{problem}\n\n{}\n\n",
                crate::ui::DOWNLOAD_PROBLEM,
                view.details
            )
            .replace('\n', "\r\n")
        } else if has_scan {
            String::new()
        } else {
            format!("{}\r\n\r\n", view.details.replace('\n', "\r\n"))
        }
    }
}

const ACTION: u32 = WM_APP + 1;
const ENTER: u32 = WM_APP + 2;

// Queue actions instead of borrowing mutable Rust state across reentrant Win32 calls.
unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        match msg {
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

struct Window(HWND, HFONT, HFONT);
impl Drop for Window {
    fn drop(&mut self) {
        // Child controls must stop using the font before it is freed.
        unsafe {
            DestroyWindow(self.0);
            if !self.1.is_null() {
                DeleteObject(self.1);
            }
            if !self.2.is_null() {
                DeleteObject(self.2);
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
        let font = CreateFontW(
            -px(17),
            0,
            0,
            0,
            FW_NORMAL as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            0,
            0,
            0,
            0,
            w!("Segoe UI"),
        );
        let button_font = CreateFontW(
            -px(15),
            0,
            0,
            0,
            FW_NORMAL as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            0,
            0,
            0,
            0,
            w!("Segoe UI"),
        );
        let _window = Window(hwnd, font, button_font);
        let control = |id: usize, label: &str, x: i32, width: i32| -> Result<HWND> {
            let (kind, extra, style, y, height) = match id {
                10 => (
                    w!("EDIT"),
                    WS_EX_CLIENTEDGE,
                    WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
                    16,
                    416,
                ),
                16 | 19 | 20 => (w!("BUTTON"), 0, WS_TABSTOP, 440, 34),
                21..=23 => (w!("BUTTON"), 0, WS_TABSTOP | WS_DISABLED, 400, 34),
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
            let font = if id == 10 || button_font.is_null() {
                font
            } else {
                button_font
            };
            if !font.is_null() {
                SendMessageW(child, WM_SETFONT, font as usize, 0);
            }
            Ok(child)
        };
        let body = control(10, "", 16, 792)?;
        let mut days = Options::default().days;
        let days_label = |n: u32| format!("回溯 / Days {n}");
        let scan = control(13, "开始扫描 / Start scan", 16, 169)?;
        let lookback = control(15, &days_label(days), 190, 118)?;
        let report = control(11, REPORT_BUTTON, 313, 312)?;
        let folder = control(12, "目录 / Folder", 630, 99)?;
        let exit = control(14, "退出 / Exit", 734, 74)?;
        let mut wsus_url = String::new();
        let wsus = control(16, WSUS_BUTTON, 16, 137)?;
        let source_label = control(17, wsus_status(&wsus_url), 158, 205)?;
        let download = control(19, DOWNLOAD_BUTTON, 368, 204)?;
        let packages = control(20, crate::ui::PACKAGES_BUTTON, 577, 231)?;
        let source_note = control(18, "", 16, 792)?;
        let install = control(21, install_actions::INSTALL, 16, 240)?;
        let commands = control(22, install_actions::COMMANDS, 261, 245)?;
        let links = control(23, install_actions::LINKS, 511, 297)?;
        let refresh_download = |state: &State, url: &str| {
            let (enabled, hint) = state.download_status(url);
            EnableWindow(download, enabled as i32);
            let visible = state.actions.available();
            // Make room only when the latest result has follow-up actions.
            // The full scan area remains available on small remote desktops.
            SetWindowPos(
                body,
                null_mut(),
                0,
                0,
                px(792),
                px(if visible { 376 } else { 416 }),
                SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOZORDER,
            );
            for (button, available) in [
                (install, state.actions.plan.is_some()),
                (commands, !state.actions.commands.is_empty()),
                (links, !state.actions.links.is_empty()),
            ] {
                EnableWindow(button, (enabled && available) as i32);
                ShowWindow(button, if visible { SW_SHOWNA } else { SW_HIDE });
            }
            set_text(source_note, hint);
        };
        let refresh_url = |url: &str| {
            set_text(source_label, wsus_status(url));
            SendMessageW(source_label, EM_SETSEL, 0, 0);
            SendMessageW(source_label, EM_SCROLLCARET, 0, 0);
        };
        let lock_controls = || {
            SetFocus(body);
            for button in [
                report, folder, scan, lookback, wsus, download, packages, install, commands, links,
                exit,
            ] {
                EnableWindow(button, 0);
            }
        };
        let unlock_controls = |state: &State, url: &str| {
            let check = state.assessment();
            EnableWindow(report, check.is_some() as i32);
            EnableWindow(folder, check.is_some_and(|c| c.folder.is_some()) as i32);
            for button in [scan, lookback, wsus, packages, exit] {
                EnableWindow(button, 1);
            }
            refresh_download(state, url);
        };
        let ready = |days: u32| {
            format!(
                "NemesIIS   本机自查 / Local check    ·    尚未扫描 / Not scanned\r\n\r\n\
                 Windows 原生窗口 / Native Windows UI\r\n\
                 点击“回溯”切换 7、14、30、90 天，点击“开始扫描”或按 Enter。\r\n\
                 Select Days to cycle through 7, 14, 30 or 90 days. Click Start scan or press Enter.\r\n\r\n\
                 检查范围 / Scope\r\n\
                 CVE-2026-142748   ·   .NET Framework\r\n\
                 CVE-2026-105519   ·   Windows IIS\r\n\
                 分别核对补丁和整机重启记录，排查近 {days} 天的入侵线索。\r\n\
                 Verify each update and reboot. Review the past {days} days for signs of intrusion.\r\n\r\n\
                 扫描不会连接 WSUS。也可直接点击“下载补丁”，选择要保存的补丁包。\r\n\
                 Scans are offline. Select Download patches any time to choose packages to save.\r\n\r\n\
                 本机报告 / Local reports\r\n\
                 扫描结果仅保留在内存。点击“生成并查看报告”或按 F8 后才会保存 HTML、JSON 和 CSV。\r\n\
                 Results stay in memory until you choose to export them.\r\n\
                 Click Generate and view report or press F8 to save HTML, JSON and CSV."
            )
        };
        let show_result = |state: &State, url: &str, days: u32, mut notice: String| {
            let title = match &state.scan {
                Some(Ok(check)) => {
                    notice.push_str(&summary(check, notice.is_empty()));
                    set_text(scan, "重新扫描 / Rescan");
                    format!("NemesIIS Local | Result {}", check.code)
                }
                Some(Err(err)) => {
                    notice.push_str(&format!("自查失败 / Check failed\r\n\r\n{err:#}"));
                    set_text(scan, "重试 / Retry");
                    "NemesIIS Local | Error".to_owned()
                }
                None => {
                    notice.push_str(&ready(days));
                    "NemesIIS Local | Ready".to_owned()
                }
            };
            show_from_start(body, &state.result_text(notice));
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
        let mut state = State::default();
        show_result(&state, &wsus_url, days, String::new());
        ShowWindow(hwnd, SW_SHOW);
        SetFocus(scan);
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
                    Some(Worker::Downloading(updates) | Worker::Installing(updates)) => {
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
                        state.finish_download(completed)
                    }
                    None => continue,
                };
                KillTimer(hwnd, 1);
                state.worker = None;
                show_result(&state, &wsus_url, days, notice);
            } else if msg.hwnd == hwnd && matches!(msg.message, ACTION | ENTER) {
                if state.worker.is_some() {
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
                if source == lookback {
                    days = crate::ui::next_lookback(days);
                    set_text(lookback, &days_label(days));
                    if state.scan.is_none()
                        && !state.actions.available()
                        && state.actions.status.is_none()
                    {
                        set_text(body, &ready(days));
                    }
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
                            refresh_url(&wsus_url);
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
                } else if source == download || source == install {
                    // The owner remains locked through confirmation and until
                    // the worker finishes. A stale button message cannot start
                    // an installation without a current plan and fresh consent.
                    let installing = source == install;
                    if installing && state.actions.plan.is_none() {
                        continue;
                    }
                    lock_controls();
                    let started = if SetTimer(hwnd, 1, 120, None) == 0 {
                        Err(io::Error::last_os_error().into())
                    } else if installing {
                        state
                            .actions
                            .plan
                            .clone()
                            .map_or(Ok(None), |plan| plan.start())
                    } else {
                        let input = state.assessment().map(Assessment::download_input);
                        crate::choose_download(input, &mut wsus_url, &mut state.settings)
                    };
                    refresh_url(&wsus_url);
                    match started {
                        Ok(Some(updates)) if installing => {
                            state.worker = Some(Worker::Installing(updates));
                            refresh_download(&state, &wsus_url);
                            set_text(hwnd, "NemesIIS Local | Installing");
                            show_from_start(body, install_actions::INSTALLING);
                        }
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
                        Err(err) if installing => {
                            KillTimer(hwnd, 1);
                            unlock_controls(&state, &wsus_url);
                            set_text(source_note, &format!("{err:#}"));
                            SetFocus(install);
                        }
                        Err(err) => {
                            KillTimer(hwnd, 1);
                            let notice = state.finish_download(Err(err));
                            show_result(&state, &wsus_url, days, notice);
                        }
                    }
                } else if source == scan {
                    set_text(hwnd, "NemesIIS Local | Scanning");
                    lock_controls();
                    set_text(scan, "扫描中 / Scanning");
                    progress(stage_name(0), days);
                    if SetTimer(hwnd, 1, 120, None) == 0 {
                        return Err(io::Error::last_os_error().into());
                    }
                    state.scan = None;
                    state.actions = Actions::default();
                    state.worker = Some(Worker::Scanning(start_check(days)));
                    refresh_download(&state, &wsus_url);
                } else if (source == folder || source == report)
                    && let Some(Ok(check)) = &mut state.scan
                {
                    let folder_only = source == folder;
                    let result = check
                        .report_path(folder_only)
                        .and_then(|path| open_report(&path, folder_only));
                    EnableWindow(folder, check.folder.is_some() as i32);
                    let mut text = summary(check, true);
                    if let Err(err) = result {
                        text = format!("{err:#}\r\n\r\n{text}");
                    }
                    show_from_start(body, &state.result_text(text));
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
    fn installation_keeps_the_existing_verdict_and_refreshes_the_next_export() {
        let mut state = State::default();
        let value = json!({"State":"READY","Mode":"MANUAL","Items":[
            {"State":"CACHED","KB":"KB1234567","PackageType":"CAB","InstallCommand":"example"}
        ],"CabInstall":{"State":"REBOOT_REQUIRED","Requested":true,
            "Items":[{"KB":"KB1234567","State":"REBOOT_REQUIRED","ExitCode":3010}]}});
        state.worker = Some(Worker::Installing(std::sync::mpsc::channel().1));
        assert!(!state.download_status("").0);
        let before = state.finish_download(Ok(value.clone()));
        assert!(state.scan.is_none());
        assert!(state.result_text(before).contains("Start a scan"));
        state.scan = Some(Ok(Assessment {
            code: 1,
            folder: Some("earlier-export".into()),
            data: json!({"Decision":{"RiskEn":"High risk"}}),
        }));
        let after = state.finish_download(Ok(value));
        let message = state.result_text(after);
        assert!(message.starts_with("CAB 安装需要重启") && message.contains("3010"));
        assert!(message.contains("Earlier results"));
        assert!(state.actions.plan.is_none());
        assert!(state.actions.commands.contains("# example"));
        let check = state.assessment().unwrap();
        assert_eq!(check.data["Decision"]["RiskEn"], "High risk");
        assert_eq!(check.code, 1);
        assert_eq!(
            check.data["Downloads"]["CabInstall"]["State"],
            "REBOOT_REQUIRED"
        );
        assert!(check.folder.is_none());
        state.finish_download(Err(anyhow!("unavailable")));
        assert!(!state.actions.available() && state.actions.status.is_none());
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
            let _guard = Window(body, null_mut(), null_mut());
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
    fn both_verdicts_precede_advice_and_keep_separate_evidence() {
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
                    }
                }
            }),
        };
        let display = summary(&report, true);
        assert!(display.contains("本机适用 / Applicable KBs    2 · KB5137299, KB5143579"));
        assert!(display.contains("需补装 / Missing KBs    0 · 无 / None"));
        assert!(display.contains("已安装 / Installed KBs    KB5137299, KB5143899"));
        let overview = display.split_once("需补装 / Missing KBs").unwrap().0;
        assert!(overview.starts_with("综合结论 / Overall    较高 / Elevated"));
        let (framework, iis) = overview.split_once("CVE-2026-105519").unwrap();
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
