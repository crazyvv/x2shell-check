//! Native controls for sessions where the GPU renderer cannot initialize.
use crate::{
    Update,
    nemes_local::{Assessment, Options},
    open_report, stage_name, start_check,
};
use anyhow::{Result, anyhow};
use std::{
    io,
    ptr::{null, null_mut},
    sync::mpsc::TryRecvError,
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
    let n = |key: &str| check.data["Counts"][key].as_u64().unwrap_or(0);
    format!(
        "结果 / Result    {}      退出码 / Exit code    {}\r\n\
         主机 / Host    {}      IIS Web 服务 / Web service    {}\r\n\
         W3C 日志 / W3C logging    {}\r\n\r\n\
         补丁 / Patch    {}\r\n\
         磁盘组件 / On-disk components    {}\r\n\
         重启 / Restart    {}\r\n\
         加载版本 / Loaded version    {}\r\n\
         入侵线索 / Incident assessment    {}\r\n\
         采集覆盖 / Coverage    {}\r\n\r\n\
         建议 / Advice\r\n{}\r\n{}\r\n\r\n\
         线索 / Indicators    请求 / Requests {}    进程 / Processes {}    WebShell {}    文件 / Files {}\r\n\
         持久化等 / Persistence and other {}    关联线索 / Correlated {}    采集缺口类型 / Gap types {}\r\n\
         普通清单 / Inventory {}    日志覆盖 / Log coverage    {}\r\n\r\n\
         报告目录 / Report folder\r\n{}",
        pair("等级", "Risk"),
        check.code,
        en["Host"].as_str().unwrap_or("—"),
        pair("Web服务安装", "WebServiceInstalled"),
        pair("W3C日志配置", "W3CLogging"),
        pair("补丁状态说明", "PatchDescription"),
        state("ComponentState"),
        pair("重启验证说明", "RestartDescription"),
        state("RuntimeState"),
        state("IncidentState"),
        state("CoverageState"),
        zh["建议"].as_str().unwrap_or("—"),
        en["Advice"].as_str().unwrap_or("—"),
        n("Request"),
        n("Process"),
        n("WebShell"),
        n("File") + n("MaliciousFile"),
        n("Persistence") + n("Account") + n("Defender"),
        n("Incident"),
        en["GapTypes"],
        n("Inventory"),
        pair("日志覆盖", "LogCoverage"),
        check.folder.display()
    )
}

const ACTION: u32 = WM_APP + 1;

// Queue actions instead of borrowing mutable Rust state across reentrant Win32 calls.
unsafe extern "system" fn window_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_CLOSE => {
                PostMessageW(hwnd, ACTION, 0, 0);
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

struct Window(HWND, HFONT);
impl Drop for Window {
    fn drop(&mut self) {
        // Child controls must stop using the font before it is freed.
        unsafe {
            DestroyWindow(self.0);
            if !self.1.is_null() {
                DeleteObject(self.1);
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
            w!("NemesIIS Local | Scanning"),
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
        let _window = Window(hwnd, font);
        let control = |id: usize, label: &str, x: i32, width: i32| -> Result<HWND> {
            let (kind, extra, style, y, height) = if id == 10 {
                (
                    w!("EDIT"),
                    WS_EX_CLIENTEDGE,
                    WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
                    16,
                    474,
                )
            } else {
                (w!("BUTTON"), 0, BS_PUSHBUTTON as u32, 504, 38)
            };
            let child = CreateWindowExW(
                extra,
                kind,
                wide(label).as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | style,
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
            if !font.is_null() {
                SendMessageW(child, WM_SETFONT, font as usize, 0);
            }
            Ok(child)
        };
        let body = control(10, "", 16, 792)?;
        let report = control(11, "打开报告 / Open report", 16, 204)?;
        let folder = control(12, "报告目录 / Open folder", 232, 204)?;
        let rescan = control(13, "重新检查 / Rescan", 486, 174)?;
        let exit = control(14, "退出 / Exit", 672, 136)?;

        'scan: loop {
            set_text(hwnd, "NemesIIS Local | Scanning");
            for button in [report, folder, rescan, exit] {
                EnableWindow(button, 0);
            }
            let days = Options::default().days;
            let progress = |stage: &str| {
                set_text(
                    body,
                    &format!(
                        "NemesIIS   本机自查 / Local check    ·    回溯 / Lookback    {days} 天 / days\r\n\r\n\
                 {stage}\r\n\r\n请等待检查完成后关闭窗口。\r\nPlease wait for the check to finish before closing this window."
                    ),
                )
            };
            progress(stage_name(0));
            ShowWindow(hwnd, SW_SHOW);
            SetFocus(body);
            if SetTimer(hwnd, 1, 120, None) == 0 {
                return Err(io::Error::last_os_error().into());
            }
            let updates = start_check(days);
            let mut finished = None;
            let mut msg = MSG::default();
            loop {
                match GetMessageW(&mut msg, hwnd, 0, 0) {
                    -1 => return Err(io::Error::last_os_error().into()),
                    0 => return Ok(3),
                    _ => {}
                }
                if msg.hwnd == hwnd
                    && msg.message == WM_TIMER
                    && msg.wParam == 1
                    && finished.is_none()
                {
                    let result = match updates.try_recv() {
                        Ok(Update::Progress(stage)) => {
                            progress(stage_name(stage));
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
                            format!("NemesIIS Local | Result {}", check.code)
                        }
                        Err(err) => {
                            set_text(body, &format!("自查失败 / Check failed\r\n\r\n{err:#}"));
                            "NemesIIS Local | Error".to_owned()
                        }
                    };
                    // The first visible line is always the verdict, even after a rescan.
                    SendMessageW(body, EM_SETSEL, 0, 0);
                    SendMessageW(body, EM_SCROLLCARET, 0, 0);
                    EnableWindow(report, result.is_ok() as i32);
                    EnableWindow(folder, result.is_ok() as i32);
                    EnableWindow(rescan, 1);
                    EnableWindow(exit, 1);
                    finished = Some(result);
                    set_text(hwnd, &title);
                } else if msg.hwnd == hwnd && msg.message == ACTION {
                    let Some(result) = &finished else {
                        continue;
                    };
                    let source = msg.lParam as HWND;
                    if source.is_null() || source == exit {
                        return Ok(result.as_ref().map_or(3, |a| a.code));
                    }
                    if source == rescan {
                        continue 'scan;
                    }
                    if (source == folder || source == report)
                        && let Ok(check) = result
                        && let Err(err) = open_report(&check.folder, source == folder)
                    {
                        MessageBoxW(
                            hwnd,
                            wide(&format!("{err:#}")).as_ptr(),
                            w!("无法打开 / Could not open"),
                            MB_ICONERROR,
                        );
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
}
