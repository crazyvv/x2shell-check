//! Native modal WSUS prompt shared by the hardware and software renderers.
use crate::nemes_local::WsusOptions;
use anyhow::{Context, Result, ensure};
use std::{
    cell::{Cell, RefCell},
    net::Ipv4Addr,
    ptr::null,
    sync::mpsc::{self, Receiver, TryRecvError},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, RECT, WPARAM},
    Graphics::Gdi::{GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{
            BST_CHECKED, BST_UNCHECKED, CheckDlgButton, EM_SCROLLCARET, EM_SETLIMITTEXT, EM_SETSEL,
            IsDlgButtonChecked,
        },
        Input::KeyboardAndMouse::{EnableWindow, GetActiveWindow, SetFocus},
        WindowsAndMessaging::*,
    },
};

const CLEAR: i32 = 102;
const HOST: i32 = 104;
const PORT: i32 = 105;
const HINT: i32 = 106;
const TEST: i32 = 107;
const RESULT: i32 = 108;
const SKIP: i32 = 109;
const CONTENT: i32 = 110;
const USE_HTTPS: i32 = 111;
const USE_HTTP: i32 = 112;
const SMALLER_DIALOG: isize = 113;
const REGISTER: i32 = 114;
const REGISTRATION_NOTICE: i32 = 115;
const PROBE_NOTICE: i32 = 116;
const MIN_FONT: u16 = 6;
const POLL: usize = 1;
const TEST_LABEL: &str = "测试连接 / Test connection";
const TEST_FAILED: &str = "连接测试中断，请重试。 / Connection test interrupted. Try again.";
const LIMIT: usize = 320;
const BUFFER: usize = LIMIT + 2; // NUL plus one extra unit to detect truncated pastes.
const INVALID: &str = "请输入内网 IPv4 或完整域名，不含协议、端口、路径或凭据。\r\nEnter a private IPv4 address or full DNS name only. Omit scheme, port, path and credentials.";
const PORT_HINT: &str = "端口应为 1 至 65535 的整数。 / Enter a port from 1 to 65535.";
const HTTPS_HINT: &str = "HTTPS 通常使用 8531。请按服务器配置填写端口，使用证书上的完整域名。\r\nHTTPS usually uses port 8531. Check the server binding and use the DNS name on the certificate.";
const IP_HINT: &str = "HTTPS 通常使用 8531。证书的 IP SAN 需匹配该地址。仅本次运行有效。\r\nHTTPS usually uses port 8531. The IP must match an IP SAN on the certificate. This session only.";
const HTTP_HINT: &str = "HTTP 默认端口 8530。请核对服务器配置，明文查询和下载可能被窃听或篡改。\r\nHTTP defaults to 8530. Verify the server port. Unencrypted traffic can be intercepted or altered.";
const HTTPS_ON_8530: &str = "8530 通常用于 HTTP。若端口未启用 TLS，跳过证书校验也无效。请核对绑定后再测试。\r\n8530 usually serves HTTP. Skipping certificate checks cannot enable TLS. Check the binding before testing.";
const HTTP_ON_8531: &str = "8531 通常用于 HTTPS。HTTP 会明文传输数据。请核对绑定后再测试。\r\n8531 usually serves HTTPS. HTTP sends plaintext. Check the binding before testing.";

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
enum Protocol {
    #[default]
    Http,
    Https,
}

impl Protocol {
    fn name(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    fn default_port(self) -> &'static str {
        match self {
            Self::Http => "8530",
            Self::Https => "8531",
        }
    }

    fn button(self) -> i32 {
        match self {
            Self::Http => USE_HTTP,
            Self::Https => USE_HTTPS,
        }
    }

    // A second click on the active radio must not overwrite a custom port.
    fn switch(self, button: i32) -> Option<Self> {
        match button {
            USE_HTTPS if self != Self::Https => Some(Self::Https),
            USE_HTTP if self != Self::Http => Some(Self::Http),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct Endpoint {
    protocol: Protocol,
    host: String,
    port: u16,
}

impl Endpoint {
    // A complete URL is only used to re-open a previously applied address.
    // The host editor cannot override the protocol or port controls.
    fn restore(value: &str) -> Result<Self, &'static str> {
        let (scheme, authority) = value.split_once("://").ok_or(INVALID)?;
        let protocol = match scheme {
            "https" => Protocol::Https,
            "http" => Protocol::Http,
            _ => return Err(INVALID),
        };
        // The transport normalizes explicit HTTPS port 443 away. Restore
        // its actual value instead of applying the UI's new-address preset.
        let implied = match protocol {
            Protocol::Http => "8530",
            Protocol::Https => "443",
        };
        let (host, port) = authority.split_once(':').unwrap_or((authority, implied));
        Self::from_fields(protocol, host, port)
    }

    fn from_fields(protocol: Protocol, input: &str, port: &str) -> Result<Self, &'static str> {
        if input.encode_utf16().count() > LIMIT || input.chars().any(char::is_control) {
            return Err(INVALID);
        }
        let host = input.trim().to_ascii_lowercase();
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(INVALID);
        }
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|_| !port.starts_with('0') && port.bytes().all(|b| b.is_ascii_digit()))
            .ok_or(PORT_HINT)?;
        Ok(Self {
            protocol,
            host,
            port,
        })
    }

    fn origin(&self) -> Result<String, &'static str> {
        let url = format!("{}://{}:{}", self.protocol.name(), self.host, self.port);
        // Use the transport's exact source policy. Keep any explicit port
        // in the editor, even if the transport elides a protocol default.
        crate::nemes_local::wsus_origin(&url).map_err(|_| {
            if self.host.parse::<Ipv4Addr>().is_ok_and(|ip| !ip.is_private()) {
                "仅支持 RFC 1918 私网 IPv4 地址。 / Only RFC 1918 private IPv4 addresses are supported."
            } else {
                INVALID
            }
        })?;
        Ok(url)
    }

    fn hint(&self, options: WsusOptions) -> &'static str {
        // A WSUS admin can customize either binding. Warn about the common
        // mismatch without changing the user's choice or trying a fallback.
        match (self.protocol, self.port) {
            (Protocol::Https, 8530) => HTTPS_ON_8530,
            (Protocol::Http, 8531) => HTTP_ON_8531,
            (Protocol::Http, _) => HTTP_HINT,
            _ if options.allow_http_content => {
                "仅本次运行允许同一主机通过 HTTP 8530 明文下载。仍校验补丁签名。\r\nThis session allows unencrypted HTTP downloads from the same host on port 8530. Signatures are still checked."
            }
            _ if options.skip_certificate_check => {
                "已跳过证书校验，无法确认服务器身份。仍校验补丁签名。\r\nCertificate checks are off. Server identity is unverified. Package signatures remain required."
            }
            _ if self.host.parse::<Ipv4Addr>().is_ok() => IP_HINT,
            _ => HTTPS_HINT,
        }
    }
}

// Only the URL and transport settings cross the thread boundary. Editing either while
// the worker is running invalidates its result, even if the user changes back.
struct Probe {
    receiver: Receiver<String>,
    binding: Option<(String, WsusOptions)>,
}

impl Probe {
    fn start(
        origin: String,
        settings: WsusOptions,
        check: fn(&str, WsusOptions) -> String,
    ) -> std::io::Result<Self> {
        let (sender, receiver) = mpsc::channel();
        let address = origin.clone();
        // Keep the UI binding for stale-result checks. The GetConfig worker
        // must never inherit permission to register or stage packages.
        let probe_settings = WsusOptions {
            allow_registration: false,
            allow_cab: false,
            ..settings
        };
        std::thread::Builder::new()
            .name("wsus-test".into())
            .spawn(move || {
                let _ = sender.send(check(&address, probe_settings));
            })?;
        Ok(Self {
            receiver,
            binding: Some((origin, settings)),
        })
    }

    fn poll(&self) -> Option<String> {
        match self.receiver.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(TEST_FAILED.into()),
        }
    }

    fn still_current(&self, current: Option<&(String, WsusOptions)>) -> bool {
        self.binding.is_some() && self.binding.as_ref() == current
    }
}

thread_local! {
    // Only present while this thread owns the modal loop. No Rust pointer in a window message.
    // Auto-radio selection is updated by USER32 before BN_CLICKED. Keep the
    // preceding selection here so only a genuine switch resets the port.
    static PROTOCOL: Cell<Protocol> = const { Cell::new(Protocol::Http) };
    static INPUT: Cell<Option<([u16; BUFFER], WsusOptions)>> = const { Cell::new(None) };
    static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
}

fn text(words: &mut Vec<u16>, s: &str) {
    words.extend(s.encode_utf16().chain([0]));
}

// Standard DLGTEMPLATE followed by DWORD-aligned DLGITEMTEMPLATE records.
// Coordinates are dialog units, so the dialog manager scales them with the font.
fn template(font_size: u16) -> Vec<u32> {
    const BUTTON: u16 = 0x80;
    const EDIT: u16 = 0x81;
    const LABEL: u16 = 0x82;
    let style =
        WS_POPUP | WS_CAPTION | WS_SYSMENU | (DS_MODALFRAME | DS_SETFONT | DS_CENTER) as u32;
    let mut words = vec![
        style as u16,
        (style >> 16) as u16,
        0,
        0,
        0,
        0,
        0,
        390,
        299,
        0,
        0,
    ];
    text(&mut words, "WSUS 地址 / WSUS address");
    words.push(font_size);
    text(&mut words, "Segoe UI");

    let mut item = |kind: u16, id: i32, rect: [u16; 4], flags: u32, caption: &str| {
        words[4] += 1;
        if words.len() % 2 != 0 {
            words.push(0);
        }
        let style = WS_CHILD | WS_VISIBLE | flags;
        words.extend([style as u16, (style >> 16) as u16, 0, 0]);
        words.extend(rect);
        words.extend([id as u16, 0xffff, kind]);
        text(&mut words, caption);
        words.push(0); // No creation data.
    };
    item(LABEL, -1, [12, 10, 83, 12], 0, "协议 / Protocol");
    item(
        BUTTON,
        USE_HTTP,
        [96, 7, 58, 16],
        WS_GROUP | WS_TABSTOP | BS_AUTORADIOBUTTON as u32,
        "HTTP",
    );
    item(
        BUTTON,
        USE_HTTPS,
        [157, 7, 62, 16],
        BS_AUTORADIOBUTTON as u32,
        "HTTPS",
    );
    item(
        LABEL,
        -1,
        [225, 5, 153, 20],
        0,
        "切换协议会重置端口。\r\nSwitching resets the port.",
    );
    item(
        LABEL,
        -1,
        [12, 26, 83, 20],
        0,
        "地址 / Host\r\nIP 或域名 / IP or domain",
    );
    item(
        EDIT,
        HOST,
        [96, 28, 282, 16],
        WS_GROUP | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
        "",
    );
    item(LABEL, -1, [12, 52, 83, 12], 0, "端口 / Port");
    item(
        EDIT,
        PORT,
        [96, 49, 58, 16],
        WS_TABSTOP | WS_BORDER | (ES_AUTOHSCROLL | ES_NUMBER) as u32,
        "",
    );
    item(
        LABEL,
        -1,
        [162, 52, 216, 12],
        0,
        "可自定义 1–65535 / Custom port 1–65535",
    );
    item(LABEL, HINT, [12, 70, 366, 27], 0, "");
    item(
        BUTTON,
        SKIP,
        [12, 99, 164, 15],
        WS_TABSTOP | WS_DISABLED | BS_AUTOCHECKBOX as u32,
        "跳过证书校验 / Skip certificate checks",
    );
    item(
        LABEL,
        -1,
        [180, 97, 198, 19],
        0,
        "服务器可能被冒充。仍校验补丁签名。\r\nSpoofing risk. Signatures still checked.",
    );
    item(
        BUTTON,
        CONTENT,
        [12, 116, 366, 14],
        WS_TABSTOP | WS_DISABLED | BS_AUTOCHECKBOX as u32,
        "允许同机 HTTP 8530 下载 / Allow HTTP content on port 8530",
    );
    item(
        BUTTON,
        REGISTER,
        [12, 132, 366, 15],
        WS_TABSTOP | WS_DISABLED | BS_AUTOCHECKBOX as u32,
        "允许 WSUS 按需登记本机 / Allow WSUS registration if required",
    );
    item(
        LABEL,
        REGISTRATION_NOTICE,
        [12, 149, 366, 39],
        0,
        "登记会向当前 WSUS 发送本机系统和硬件信息，服务器可能保留记录。\r\n\
         HTTP 明文传输。登记不会更改系统更新源。\r\n\
         Registration sends OS and hardware details to this WSUS, which may retain them.\r\n\
         HTTP sends plaintext. The Windows Update source stays unchanged.",
    );
    item(
        BUTTON,
        TEST,
        [12, 193, 116, 19],
        WS_TABSTOP | WS_DISABLED,
        TEST_LABEL,
    );
    item(
        LABEL,
        PROBE_NOTICE,
        [136, 191, 242, 27],
        0,
        "仅测 GetConfig，不登记、不发主机名或客户端 ID、不下载。\r\n\
         GetConfig only. No registration, host name, client ID or downloads.",
    );
    item(
        EDIT,
        RESULT,
        [12, 220, 366, 43],
        WS_TABSTOP | WS_BORDER | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
        "",
    );
    item(BUTTON, CLEAR, [12, 269, 74, 18], WS_TABSTOP, "清空 / Clear");
    item(
        BUTTON,
        IDOK,
        [224, 269, 74, 18],
        WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        "应用 / Apply",
    );
    item(
        BUTTON,
        IDCANCEL,
        [304, 269, 74, 18],
        WS_TABSTOP,
        "取消 / Cancel",
    );

    // Vec<u16> alone does not guarantee the DWORD alignment required by USER32.
    if words.len() % 2 != 0 {
        words.push(0);
    }
    words
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[lo, hi]| *lo as u32 | ((*hi as u32) << 16))
        .collect()
}

fn encode(value: &str) -> [u16; BUFFER] {
    let mut buffer = [0; BUFFER];
    for (unit, ch) in buffer.iter_mut().zip(value.encode_utf16()) {
        *unit = ch;
    }
    buffer
}

fn settings_for(origin: &str, settings: WsusOptions) -> WsusOptions {
    if origin.starts_with("https://") {
        WsusOptions {
            allow_cab: false,
            ..settings
        }
    } else if origin.starts_with("http://") {
        WsusOptions {
            allow_registration: settings.allow_registration,
            ..WsusOptions::default()
        }
    } else {
        WsusOptions::default()
    }
}

// SAFETY: Called only by the dialog procedure with a live dialog handle.
unsafe fn set(hwnd: HWND, id: i32, value: &str) {
    let wide: Vec<u16> = value.encode_utf16().chain([0]).collect();
    unsafe { SetDlgItemTextW(hwnd, id, wide.as_ptr()) };
}

unsafe fn field(hwnd: HWND, id: i32) -> String {
    let mut buffer = [0; BUFFER];
    let len = unsafe { GetDlgItemTextW(hwnd, id, buffer.as_mut_ptr(), BUFFER as i32) };
    String::from_utf16(&buffer[..len as usize]).unwrap_or_default()
}

unsafe fn refresh(hwnd: HWND) -> Option<(String, WsusOptions)> {
    let protocol = PROTOCOL.get();
    // SAFETY: Synchronous calls to this dialog's live controls. No borrow
    // of the active test is held while Win32 dispatches nested messages.
    unsafe {
        let host = field(hwnd, HOST);
        let port = field(hwnd, PORT);
        let candidate = Endpoint::from_fields(protocol, &host, &port)
            .and_then(|endpoint| endpoint.origin().map(|url| (endpoint, url)));
        let https = candidate.is_ok() && protocol == Protocol::Https;
        EnableWindow(GetDlgItem(hwnd, SKIP), https as i32);
        EnableWindow(GetDlgItem(hwnd, CONTENT), https as i32);
        EnableWindow(GetDlgItem(hwnd, REGISTER), candidate.is_ok() as i32);
        let options = WsusOptions {
            skip_certificate_check: https && IsDlgButtonChecked(hwnd, SKIP) == BST_CHECKED,
            allow_cab: false,
            allow_http_content: https && IsDlgButtonChecked(hwnd, CONTENT) == BST_CHECKED,
            allow_registration: candidate.is_ok()
                && IsDlgButtonChecked(hwnd, REGISTER) == BST_CHECKED,
        };
        let hint = match &candidate {
            Ok((endpoint, _)) => endpoint.hint(options),
            Err(_) if host.is_empty() && port == protocol.default_port() => match protocol {
                Protocol::Http => HTTP_HINT,
                Protocol::Https => HTTPS_HINT,
            },
            Err(reason) => reason,
        };
        set(hwnd, HINT, hint);
        EnableWindow(GetDlgItem(hwnd, IDOK), candidate.is_ok() as i32);
        let can_test = candidate.is_ok() && PROBE.with_borrow(Option::is_none);
        EnableWindow(GetDlgItem(hwnd, TEST), can_test as i32);
        candidate.ok().map(|(_, url)| (url, options))
    }
}

unsafe fn start_test(hwnd: HWND) {
    if PROBE.with_borrow(Option::is_some) {
        return;
    }
    // Reserve a timer before starting the worker, so a timer failure cannot
    // leave a running test with no way to display the result.
    unsafe {
        let Some((origin, options)) = refresh(hwnd) else {
            return;
        };
        if SetTimer(hwnd, POLL, 120, None) == 0 {
            set(hwnd, RESULT, TEST_FAILED);
            return;
        }
        match Probe::start(origin, options, crate::test_wsus_connection) {
            Ok(probe) => {
                PROBE.replace(Some(probe));
                EnableWindow(GetDlgItem(hwnd, TEST), 0);
                set(hwnd, TEST, "测试中 / Testing…");
                set(
                    hwnd,
                    RESULT,
                    "正在测试 WSUS 连接… / Testing the WSUS connection…",
                );
            }
            Err(_) => {
                KillTimer(hwnd, POLL);
                set(hwnd, RESULT, TEST_FAILED);
            }
        }
    }
}

unsafe fn poll_test(hwnd: HWND) {
    let finished = PROBE.with_borrow_mut(|pending| {
        let value = pending.as_ref()?.poll()?;
        Some((pending.take()?, value))
    });
    if let Some((probe, value)) = finished {
        unsafe {
            KillTimer(hwnd, POLL);
            set(hwnd, TEST, TEST_LABEL);
            let current = refresh(hwnd);
            if probe.still_current(current.as_ref()) {
                let value = value.replace("\r\n", "\n").replace('\n', "\r\n");
                set(hwnd, RESULT, &value);
                SendDlgItemMessageW(hwnd, RESULT, EM_SETSEL, 0, 0);
                SendDlgItemMessageW(hwnd, RESULT, EM_SCROLLCARET, 0, 0);
            }
        }
    }
}

// Check the actual dialog size including the caption, after USER32 scales the
// template. A high-DPI remote desktop may have very little usable height.
pub(crate) unsafe fn oversized(hwnd: HWND) -> bool {
    let mut monitor = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    let mut window = RECT::default();
    // SAFETY: the dialog exists and both output structures are writable.
    unsafe {
        let display = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if GetMonitorInfoW(display, &mut monitor) == 0 || GetWindowRect(hwnd, &mut window) == 0 {
            return false;
        }
    }
    let area = monitor.rcWork;
    window.bottom - window.top > area.bottom - area.top
        || window.right - window.left > area.right - area.left
}

unsafe extern "system" fn dialog(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    // SAFETY: USER32 invokes this procedure synchronously on the dialog thread.
    unsafe {
        let action = match msg {
            WM_INITDIALOG => {
                if lp > MIN_FONT as isize && oversized(hwnd) {
                    EndDialog(hwnd, SMALLER_DIALOG);
                    return 1;
                }
                // Reserve one extra code unit to reject overlong pastes, rather
                // than accepting a truncated host or a different port.
                SendDlgItemMessageW(hwnd, HOST, EM_SETLIMITTEXT, LIMIT + 1, 0);
                SendDlgItemMessageW(hwnd, PORT, EM_SETLIMITTEXT, 6, 0);
                let Some((buffer, options)) = INPUT.get() else {
                    EndDialog(hwnd, -1);
                    return 1;
                };
                let len = buffer.iter().position(|&c| c == 0).unwrap_or(BUFFER);
                let current = String::from_utf16_lossy(&buffer[..len]);
                let (protocol, host, port) = if current.is_empty() {
                    let protocol = Protocol::default();
                    (protocol, String::new(), protocol.default_port().to_owned())
                } else if let Ok(endpoint) = Endpoint::restore(&current) {
                    (endpoint.protocol, endpoint.host, endpoint.port.to_string())
                } else {
                    EndDialog(hwnd, -1);
                    return 1;
                };
                PROTOCOL.set(protocol);
                if CheckDlgButton(hwnd, protocol.button(), BST_CHECKED) == 0
                    || SetDlgItemTextW(hwnd, HOST, encode(&host).as_ptr()) == 0
                    || SetDlgItemTextW(hwnd, PORT, encode(&port).as_ptr()) == 0
                {
                    EndDialog(hwnd, -1);
                    return 1;
                }
                // Text edits revoke endpoint permissions. Restore saved options
                // after the host and port have finished sending EN_CHANGE.
                for (id, checked) in [
                    (SKIP, options.skip_certificate_check),
                    (CONTENT, options.allow_http_content),
                    (REGISTER, options.allow_registration),
                ] {
                    if checked && CheckDlgButton(hwnd, id, BST_CHECKED) == 0 {
                        EndDialog(hwnd, -1);
                        return 1;
                    }
                }
                refresh(hwnd);
                SendDlgItemMessageW(hwnd, HOST, EM_SETSEL, 0, -1);
                SetFocus(GetDlgItem(hwnd, HOST));
                return 0;
            }
            WM_TIMER if wp == POLL => {
                poll_test(hwnd);
                return 1;
            }
            WM_CLOSE => IDCANCEL,
            WM_COMMAND
                if wp >> 16 == EN_CHANGE as usize && matches!(wp as u16 as i32, HOST | PORT) =>
            {
                wp as u16 as i32
            }
            WM_COMMAND if wp >> 16 == BN_CLICKED as usize => wp as u16 as i32,
            _ => return 0,
        };
        match action {
            USE_HTTPS | USE_HTTP | HOST | PORT | SKIP | CONTENT | REGISTER => {
                if matches!(action, USE_HTTPS | USE_HTTP) {
                    let Some(protocol) = PROTOCOL.get().switch(action) else {
                        return 1;
                    };
                    PROTOCOL.set(protocol);
                    // A changed port sends EN_CHANGE. Always reset the options
                    // below too, even if the new default matches the old port.
                    if SetDlgItemTextW(hwnd, PORT, encode(protocol.default_port()).as_ptr()) == 0 {
                        EndDialog(hwnd, -1);
                        return 1;
                    }
                }
                if !matches!(action, SKIP | CONTENT | REGISTER)
                    && (CheckDlgButton(hwnd, SKIP, BST_UNCHECKED) == 0
                        || CheckDlgButton(hwnd, CONTENT, BST_UNCHECKED) == 0
                        || CheckDlgButton(hwnd, REGISTER, BST_UNCHECKED) == 0)
                {
                    EndDialog(hwnd, -1);
                    return 1;
                }
                PROBE.with_borrow_mut(|slot| {
                    if let Some(probe) = slot {
                        probe.binding = None;
                    }
                });
                set(hwnd, RESULT, "");
                refresh(hwnd);
                return 1;
            }
            TEST => {
                start_test(hwnd);
                return 1;
            }
            IDOK => {
                let Some((origin, options)) = refresh(hwnd) else {
                    return 1;
                };
                INPUT.set(Some((encode(&origin), options)));
            }
            IDCANCEL | CLEAR => {}
            _ => return 0,
        }
        KillTimer(hwnd, POLL);
        EndDialog(hwnd, action as isize);
        1
    }
}

/// Clear resets the origin and all permissions. Cancel leaves the caller's state intact.
pub(crate) fn prompt(current: &str, settings: &mut WsusOptions) -> Result<Option<String>> {
    let invalid = "WSUS 地址无效或超过 320 个字符 / Invalid WSUS address or over 320 characters";
    ensure!(
        !current.contains('\0') && current.encode_utf16().count() <= LIMIT,
        invalid
    );
    // DialogBox pumps native messages. Do not open another prompt during a nested callback.
    if INPUT.get().is_some() {
        return Ok(None);
    }
    INPUT.set(Some((encode(current), settings_for(current, *settings))));
    let mut font_size = 9;
    let action = loop {
        let bytes = template(font_size);
        // SAFETY: the aligned template is retained for the entire modal loop. The active
        // window belongs to this thread and USER32 restores it when the dialog closes.
        let action = unsafe {
            DialogBoxIndirectParamW(
                GetModuleHandleW(null()),
                bytes.as_ptr().cast(),
                GetActiveWindow(),
                Some(dialog),
                font_size as isize,
            )
        };
        if action != SMALLER_DIALOG || font_size == MIN_FONT {
            break action;
        }
        // WM_INITDIALOG ends the oversized dialog before it becomes visible.
        font_size -= 1;
    };
    // Drop the receiver without waiting on network I/O. A late completion
    // cannot touch a destroyed or newly opened dialog.
    PROBE.take();
    let (buffer, applied) = INPUT
        .take()
        .unwrap_or(([0; BUFFER], WsusOptions::default()));
    match action as i32 {
        IDCANCEL => Ok(None),
        CLEAR => {
            *settings = WsusOptions::default();
            Ok(Some(String::new()))
        }
        IDOK => {
            let len = buffer.iter().position(|&c| c == 0).unwrap_or(BUFFER);
            ensure!(len <= LIMIT, invalid);
            let url = String::from_utf16(&buffer[..len]).context(invalid)?;
            *settings = settings_for(&url, applied);
            Ok(Some(url))
        }
        _ => Err(std::io::Error::last_os_error())
            .context("无法打开 WSUS 地址窗口 / Cannot open the WSUS address dialog"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_is_initial_and_only_protocol_changes_reset_custom_ports() {
        let protocol = Protocol::default();
        assert_eq!(protocol, Protocol::Http);
        assert_eq!(protocol.default_port(), "8530");
        assert_eq!(protocol.switch(USE_HTTP), None);
        let https = protocol.switch(USE_HTTPS).unwrap();
        assert_eq!(https.default_port(), "8531");
        assert_eq!(https.switch(USE_HTTPS), None);
        assert_eq!(https.switch(USE_HTTP), Some(protocol));
        assert_eq!(https.switch(TEST), None);
    }

    #[test]
    fn custom_ports_and_hosts_round_trip_without_confusing_the_protocol() {
        for (protocol, host, port, expected) in [
            (
                Protocol::Http,
                "192.168.1.1",
                "8530",
                "http://192.168.1.1:8530",
            ),
            (
                Protocol::Http,
                " WSUS.Example.Test ",
                "80",
                "http://wsus.example.test:80",
            ),
            (
                Protocol::Https,
                "WSUS.Example.Test",
                "8443",
                "https://wsus.example.test:8443",
            ),
            (Protocol::Https, "10.0.0.7", "443", "https://10.0.0.7:443"),
            (Protocol::Http, "10.0.0.7", "1", "http://10.0.0.7:1"),
            (
                Protocol::Https,
                "172.31.0.2",
                "65535",
                "https://172.31.0.2:65535",
            ),
        ] {
            let endpoint = Endpoint::from_fields(protocol, host, port).unwrap();
            let origin = endpoint.origin().unwrap();
            assert_eq!(origin, expected);
            assert_eq!(
                Endpoint::restore(&origin).unwrap().origin().unwrap(),
                origin
            );
        }
    }

    #[test]
    fn reopening_a_normalized_https_address_restores_443() {
        let origin = crate::nemes_local::wsus_origin("https://wsus.example.test:443").unwrap();
        assert_eq!(origin, "https://wsus.example.test");
        let endpoint = Endpoint::restore(&origin).unwrap();
        assert_eq!(endpoint.port, 443);
        assert_eq!(endpoint.origin().unwrap(), "https://wsus.example.test:443");
    }

    #[test]
    fn mismatched_bindings_warn_but_keep_the_chosen_protocol_and_manual_port() {
        let exceptions = WsusOptions {
            skip_certificate_check: true,
            allow_cab: false,
            allow_http_content: true,
            allow_registration: false,
        };
        for (input, hint) in [
            ("https://10.20.30.40:8530", HTTPS_ON_8530),
            ("http://wsus.example.test:8531", HTTP_ON_8531),
        ] {
            let endpoint = Endpoint::restore(input).unwrap();
            assert_eq!(endpoint.hint(WsusOptions::default()), hint);
            assert_eq!(endpoint.hint(exceptions), hint);
            assert_eq!(endpoint.origin().unwrap(), input);
        }
        let custom = Endpoint::restore("https://wsus.example.test:8443").unwrap();
        assert_eq!(custom.hint(WsusOptions::default()), HTTPS_HINT);
        assert!(settings_for(&custom.origin().unwrap(), exceptions) == exceptions);
        for value in ["", "http://wsus.example.test:80", "http://10.1.2.3:8531"] {
            assert!(settings_for(value, exceptions) == WsusOptions::default());
        }
    }

    #[test]
    fn registration_is_independent_of_tls_and_cab_permissions() {
        let default = WsusOptions::default();
        assert!(!default.allow_registration);
        let options = WsusOptions {
            skip_certificate_check: true,
            allow_http_content: true,
            allow_registration: true,
            allow_cab: true,
        };
        assert_eq!(settings_for("", options), default);
        assert_eq!(
            settings_for("http://wsus.example.test:8530", options),
            WsusOptions {
                allow_registration: true,
                ..default
            }
        );
        assert_eq!(
            settings_for("https://wsus.example.test:8531", options),
            WsusOptions {
                allow_cab: false,
                ..options
            }
        );
    }

    #[test]
    fn connection_worker_keeps_transport_but_never_registration_or_cab_permission() -> Result<()> {
        let options = WsusOptions {
            skip_certificate_check: true,
            allow_cab: true,
            allow_http_content: false,
            allow_registration: true,
        };
        let origin = "https://wsus.example.test:8531";
        let test = Probe::start(origin.into(), options, |origin, settings| {
            format!(
                "{origin} {} {} {}",
                settings.skip_certificate_check, settings.allow_registration, settings.allow_cab
            )
        })?;
        assert!(test.still_current(Some(&(origin.into(), options))));
        assert_eq!(
            test.receiver
                .recv_timeout(std::time::Duration::from_secs(5))?,
            "https://wsus.example.test:8531 true false false"
        );
        Ok(())
    }

    #[test]
    fn late_or_abandoned_connection_test_cannot_replace_a_new_result() {
        let binding = (
            "https://wsus.example.test:8531".into(),
            WsusOptions::default(),
        );
        let (sender, receiver) = mpsc::channel();
        let mut probe = Probe {
            receiver,
            binding: Some(binding.clone()),
        };
        assert!(probe.poll().is_none());
        assert!(probe.still_current(Some(&binding)));
        assert!(!probe.still_current(None));
        assert!(!probe.still_current(Some(&(
            "https://other.example.test:8531".into(),
            WsusOptions::default()
        ))));
        let mut changed = binding.clone();
        changed.1.allow_registration = true;
        assert!(!probe.still_current(Some(&changed)));
        changed.1.allow_registration = false;
        changed.1.skip_certificate_check = true;
        assert!(!probe.still_current(Some(&changed)));
        probe.binding = None;
        sender.send("old message".into()).unwrap();
        assert_eq!(probe.poll().as_deref(), Some("old message"));
        assert!(!probe.still_current(Some(&binding)));
        drop(sender);
        assert_eq!(probe.poll().as_deref(), Some(TEST_FAILED));
    }

    #[test]
    fn host_field_never_overrides_protocol_port_or_source_policy() {
        for host in [
            "",
            "https://",
            "http://10.0.0.1",
            "https://10.0.0.1:8531",
            "10.0.0.1/",
            "user@wsus.example.test",
            "wsus.example.test/path",
            "10.0.0.1?query",
            "10.0.0.1#part",
            "10.0.0.1:8530",
            "10.0.0.1:",
            "10.0.0.1\n",
            "10.0.0.1\0",
            "127.0.0.1",
            "169.254.169.254",
            "010.0.0.1",
            "wsus..test",
            "[::1]",
            "192.1.1.1",
        ] {
            for protocol in [Protocol::Http, Protocol::Https] {
                assert!(
                    Endpoint::from_fields(protocol, host, protocol.default_port())
                        .and_then(|e| e.origin())
                        .is_err(),
                    "{host}"
                );
            }
        }
        let overlong = format!("{}10.0.0.1", " ".repeat(LIMIT));
        assert!(Endpoint::from_fields(Protocol::Http, &overlong, "8530").is_err());
    }

    #[test]
    fn reject_empty_ambiguous_or_truncated_port_numbers() {
        for port in [
            "", "0", "00", "01", "+443", " 443", "-1", "65536", "123456", "443:8531", "8530/",
            "8531\n",
        ] {
            assert_eq!(
                Endpoint::from_fields(Protocol::Http, "10.0.0.1", port).unwrap_err(),
                PORT_HINT
            );
        }
    }
}
