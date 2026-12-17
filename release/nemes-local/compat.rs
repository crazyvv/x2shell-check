//! Standard Win32 controls for desktops without a usable hardware renderer.
use crate::{
    Update,
    nemes_local::{Assessment, Options, download_lines, package_lines},
    open_report, stage_name, start_check,
    ui::{GUIDE_EN, GUIDE_ZH, REPORT_BUTTON, WSUS_BUTTON, WSUS_NOTE, cve_views, wsus_status},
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

fn summary(check: &Assessment) -> String {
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
    let downloads = download_lines(&check.data).replace('\n', "\r\n");
    let packages = package_lines(en)
        .map(|(title, value)| format!("{title}    {value}"))
        .join("\r\n");
    let brief = |view: &crate::ui::CveView<'_>| {
        format!(
            "{}\r\n{}\r\n{}     {}\r\n重启 / Reboot    {}",
            view.title,
            view.patch(),
            view.applicable(),
            view.evidence(),
            view.reboot()
        )
    };
    format!(
        "综合结论 / Overall    {}      退出码 / Exit code    {}\r\n\
         主机 / Host    {}      IIS Web 服务 / Web service    {}\r\n\r\n\
         {}\r\n\r\n{}\r\n\r\n\
         {packages}\r\n{downloads}\r\n\r\n\
         建议 / Advice\r\n{}\r\n{}\r\n\r\n\
         {GUIDE_ZH}\r\n{GUIDE_EN}\r\n\r\n\
         入侵线索 / Incident assessment    {}\r\n\
         采集覆盖 / Coverage    {}\r\n\r\n\
         {}\r\n{}\r\n{}\r\n\
         .NET 磁盘组件 / On-disk components    {}\r\n\
         .NET 加载版本 / Loaded version    {}\r\n\r\n\
         {}\r\n{}\r\n{}\r\n\r\n\
         回溯天数 / Days    {}      W3C 日志 / W3C logging    {}\r\n\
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
        state("ComponentState"),
        state("RuntimeState"),
        iis.title,
        iis.versions(),
        iis.advice(),
        en["LookbackDays"],
        pair("W3C日志配置", "W3CLogging"),
        n("Request"),
        n("Process"),
        n("WebShell"),
        n("File") + n("MaliciousFile"),
        n("Persistence") + n("Account") + n("Defender"),
        n("Incident"),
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

enum State {
    Ready,
    Scanning(Receiver<Update>),
    Finished(Result<Assessment>),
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
                    420,
                ),
                16 => (w!("BUTTON"), 0, WS_TABSTOP, 450, 38),
                // The address is selectable even when it is wider than the window.
                17 => (
                    w!("EDIT"),
                    WS_EX_CLIENTEDGE,
                    (ES_READONLY | ES_AUTOHSCROLL) as u32,
                    445,
                    24,
                ),
                18 => (w!("STATIC"), 0, 0, 471, 24),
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
        let wsus = control(16, WSUS_BUTTON, 16, 169)?;
        let source_label = control(17, wsus_status(&wsus_url), 190, 618)?;
        let next_scan = format!("下次扫描 / Next scan    ·    {WSUS_NOTE}");
        let source_note = control(18, &next_scan, 190, 618)?;
        EnableWindow(report, 0);
        EnableWindow(folder, 0);
        let ready = |days: u32| {
            set_text(
                body,
                &format!(
                    "NemesIIS   本机自查 / Local check    ·    尚未扫描 / Not scanned\r\n\r\n\
                 Windows 原生窗口 / Native Windows UI\r\n\
                 点击“回溯”切换 7、14、30、90 天，点击“开始扫描”或按 Enter。\r\n\
                 Select Days to cycle through 7, 14, 30 or 90 days. Click Start scan or press Enter.\r\n\r\n\
                 检查范围 / Scope\r\n\
                 CVE-2026-142748   ·   .NET Framework\r\n\
                 CVE-2026-105519   ·   Windows IIS\r\n\
                 分别核对补丁和整机重启记录，排查近 {days} 天的入侵线索。\r\n\
                 Verify each update and reboot. Review the past {days} days for signs of intrusion.\r\n\r\n\
                 如需下载缺失的补丁，请先填写可信的 WSUS 地址。清空地址可恢复离线扫描。\r\n\
                 Enter a trusted WSUS address to download missing updates. Clear it to scan offline.\r\n\r\n\
                 本机报告 / Local reports\r\n\
                 扫描结果仅保留在内存。点击“生成并查看报告”或按 F8 后才会保存 HTML、JSON 和 CSV。\r\n\
                 Results stay in memory until you choose to export them.\r\n\
                 Click Generate and view report or press F8 to save HTML, JSON and CSV."
                ),
            );
        };
        ready(days);
        let progress = |stage: &str, days: u32| {
            set_text(
                body,
                &format!(
                    "NemesIIS   本机自查 / Local check    ·    回溯 / Lookback    {days} 天 / days\r\n\r\n\
                     {stage}\r\n\r\n请等待检查完成后关闭窗口。\r\nPlease wait for the check to finish before closing this window."
                ),
            )
        };
        let mut state = State::Ready;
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
                let State::Scanning(updates) = &state else {
                    continue;
                };
                let result = match updates.try_recv() {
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
                };
                KillTimer(hwnd, 1);
                let title = match &result {
                    Ok(check) => {
                        set_text(body, &summary(check));
                        set_text(scan, "重新扫描 / Rescan");
                        format!("NemesIIS Local | Result {}", check.code)
                    }
                    Err(err) => {
                        set_text(body, &format!("自查失败 / Check failed\r\n\r\n{err:#}"));
                        set_text(scan, "重试 / Retry");
                        "NemesIIS Local | Error".to_owned()
                    }
                };
                // The first visible line is always the verdict, even after a rescan.
                SendMessageW(body, EM_SETSEL, 0, 0);
                SendMessageW(body, EM_SCROLLCARET, 0, 0);
                EnableWindow(report, result.is_ok() as i32);
                EnableWindow(folder, 0);
                EnableWindow(scan, 1);
                EnableWindow(lookback, 1);
                EnableWindow(wsus, 1);
                set_text(source_note, &next_scan);
                EnableWindow(exit, 1);
                state = State::Finished(result);
                set_text(hwnd, &title);
            } else if msg.hwnd == hwnd && matches!(msg.message, ACTION | ENTER) {
                if matches!(state, State::Scanning(_)) {
                    continue;
                }
                let source = if msg.message == ENTER {
                    // Enter on the top-level window starts only the initial scan.
                    if !matches!(state, State::Ready) {
                        continue;
                    }
                    scan
                } else {
                    msg.lParam as HWND
                };
                if source.is_null() || source == exit {
                    return Ok(match &state {
                        State::Finished(Ok(check)) => check.code,
                        _ => 3, // Closed before starting, or no assessment was produced.
                    });
                }
                if source == lookback {
                    days = crate::ui::next_lookback(days);
                    set_text(lookback, &days_label(days));
                    if matches!(state, State::Ready) {
                        ready(days);
                    }
                    SetFocus(scan);
                } else if source == wsus {
                    set_text(source_note, &next_scan);
                    match crate::choose_wsus(&wsus_url) {
                        Ok(Some(url)) => {
                            wsus_url = url;
                            set_text(source_label, wsus_status(&wsus_url));
                            SendMessageW(source_label, EM_SETSEL, 0, 0);
                            SendMessageW(source_label, EM_SCROLLCARET, 0, 0);
                            SetFocus(scan);
                        }
                        Ok(None) => {
                            SetFocus(wsus);
                        }
                        Err(err) => {
                            set_text(source_note, &format!("{err}"));
                            SetFocus(wsus);
                        }
                    }
                } else if source == scan {
                    set_text(hwnd, "NemesIIS Local | Scanning");
                    set_text(source_note, WSUS_NOTE);
                    SetFocus(body);
                    for button in [report, folder, scan, lookback, wsus, exit] {
                        EnableWindow(button, 0);
                    }
                    set_text(scan, "扫描中 / Scanning");
                    progress(stage_name(0), days);
                    if SetTimer(hwnd, 1, 120, None) == 0 {
                        return Err(io::Error::last_os_error().into());
                    }
                    state = State::Scanning(start_check(days, wsus_url.clone()));
                } else if (source == folder || source == report)
                    && let State::Finished(Ok(check)) = &mut state
                {
                    let folder_only = source == folder;
                    let result = check
                        .report_path(folder_only)
                        .and_then(|path| open_report(&path, folder_only));
                    EnableWindow(folder, check.folder.is_some() as i32);
                    let mut text = summary(check);
                    if let Err(err) = result {
                        text = format!("{err:#}\r\n\r\n{text}");
                    }
                    set_text(body, &text);
                    SendMessageW(body, EM_SETSEL, 0, 0);
                    SendMessageW(body, EM_SCROLLCARET, 0, 0);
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
                        "ApplicableKBs":"KB5137299","EvidenceKBs":"KB5137299"
                    },
                    "IIS":{
                        "PatchStateZh":"待重启","PatchStateEn":"Pending reboot",
                        "RestartZh":"尚未重启","RestartEn":"Reboot required",
                        "ApplicableKBs":"KB5143579","EvidenceKBs":"KB5143899"
                    }
                }
            }),
        };
        let display = summary(&report);
        assert!(display.contains("本机适用 / Applicable KBs    2 · KB5137299, KB5143579"));
        assert!(display.contains("需补装 / Missing KBs    0 · 无 / None"));
        assert!(display.contains("已安装 / Installed KBs    KB5137299, KB5143899"));
        let overview = display.split_once("需补装 / Missing KBs").unwrap().0;
        assert!(overview.starts_with("综合结论 / Overall    较高 / Elevated"));
        let (framework, iis) = overview.split_once("CVE-2026-105519").unwrap();
        assert!(framework.contains("CVE-2026-142748") && framework.contains("已修复 / Patched"));
        assert!(framework.contains("KB5137299") && framework.contains("已验证 / Verified"));
        assert!(!framework.contains("KB5143579") && !iis.contains("KB5137299"));
        assert!(iis.contains("KB5143579") && iis.contains("KB5143899"));
        assert!(
            iis.contains("待重启 / Pending reboot") && iis.contains("尚未重启 / Reboot required")
        );
    }
}
