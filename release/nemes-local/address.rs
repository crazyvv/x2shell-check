//! Download settings shared by the hardware and software renderers.
#[path = "oss_form.rs"]
mod oss_form;
pub(super) use oss_form::initial_downloads;
#[path = "registration_form.rs"]
mod registration_form;

use crate::nemes_local::{RegistrationDraft, WsusOptions};
use anyhow::{Context, Result, ensure};
use std::{
    cell::{Cell, RefCell},
    net::Ipv4Addr,
    ptr::null,
    sync::mpsc::{self, Receiver, TryRecvError},
    thread::JoinHandle,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, RECT, WPARAM},
    Graphics::Gdi::{GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{
            BST_CHECKED, BST_UNCHECKED, CheckDlgButton, CheckRadioButton, EM_SCROLLCARET,
            EM_SETLIMITTEXT, EM_SETSEL, IsDlgButtonChecked,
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
const VIEW_FIELDS: i32 = 117;
const FIELD_STATUS: i32 = 118;
const WSUS_TAB: i32 = 119;
const OSS_TAB: i32 = 120;
const SKIP_NOTICE: i32 = 127;
const PROTOCOL_LABEL: i32 = 128;
const PROTOCOL_HINT: i32 = 129;
const HOST_LABEL: i32 = 130;
const PORT_LABEL: i32 = 131;
const PORT_LABEL_HINT: i32 = 132;
const IDC_SITE: i32 = 133;
const SITE_LABEL: i32 = 135;
const WSUS_CONTROLS: &[i32] = &[
    SITE_LABEL,
    IDC_SITE,
    PROTOCOL_LABEL,
    USE_HTTP,
    USE_HTTPS,
    PROTOCOL_HINT,
    HOST_LABEL,
    HOST,
    PORT_LABEL,
    PORT,
    PORT_LABEL_HINT,
    HINT,
    SKIP,
    SKIP_NOTICE,
    CONTENT,
    REGISTER,
    REGISTRATION_NOTICE,
    VIEW_FIELDS,
    FIELD_STATUS,
    TEST,
    PROBE_NOTICE,
    RESULT,
];
const BUTTON: u16 = 0x80;
const EDIT: u16 = 0x81;
const LABEL: u16 = 0x82;
const COMBO: u16 = 0x85;
const MIN_FONT: u16 = 6;
const POLL: usize = 1;
const POLL_FIELDS: usize = 2;
const READ_LIMIT: Duration = Duration::from_secs(15);
const READING: &str = "正在读取本机登记信息…\r\nReading local registration details…";
const OFF: &str = "已关闭 WSUS 登记\r\nWSUS registration is off";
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Oss,
    Wsus,
}

impl Source {
    fn initial(current: &str, options: &WsusOptions) -> Self {
        if current.is_empty() || options.oss {
            Self::Oss
        } else {
            Self::Wsus
        }
    }

    fn tab(self) -> i32 {
        match self {
            Self::Wsus => WSUS_TAB,
            Self::Oss => OSS_TAB,
        }
    }
}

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
        let settings = WsusOptions {
            supplement: Default::default(),
            ..settings
        };
        // Keep the UI binding for stale-result checks. The GetConfig worker
        // must never receive registration details or permission to register.
        let probe_settings = WsusOptions {
            allow_registration: false,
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

// A local WMI read can outlive the dialog. Never join on the UI thread, reuse
// a previous dialog's result or start a second reader while one is stuck.
struct LocalRead {
    deadline: Instant,
    receiver: Option<Receiver<RegistrationDraft>>,
}

impl LocalRead {
    fn poll(&mut self) -> Option<RegistrationDraft> {
        if let Some(receiver) = &self.receiver {
            match receiver.try_recv() {
                Ok(draft) => return Some(draft),
                Err(TryRecvError::Disconnected) => return Some(RegistrationDraft::default()),
                Err(TryRecvError::Empty) => {}
            }
        }
        if Instant::now() >= self.deadline {
            return Some(RegistrationDraft::default());
        }
        if self.receiver.is_none()
            && READER.with_borrow(|worker| worker.as_ref().is_none_or(JoinHandle::is_finished))
        {
            let (send, receive) = mpsc::channel();
            let Ok(handle) = std::thread::Builder::new()
                .name("wsus-local-details".into())
                .spawn(move || {
                    let _ = send.send(RegistrationDraft::collect());
                })
            else {
                return Some(RegistrationDraft::default());
            };
            READER.replace(Some(handle));
            self.receiver = Some(receive);
        }
        None
    }
}

thread_local! {
    // Only the reader handle can outlive the modal loop. No pointer in a window message.
    // Auto-radio selection is updated by USER32 before BN_CLICKED. Keep the
    // preceding selection here so only a genuine switch resets the port.
    static PROTOCOL: Cell<Protocol> = const { Cell::new(Protocol::Http) };
    // Ignore editor notifications during initialization.
    static SITES: RefCell<Vec<(String, String)>> = const { RefCell::new(Vec::new()) };
    static SOURCE: Cell<Option<Source>> = const { Cell::new(None) };
    static INPUT: RefCell<Option<(String, WsusOptions)>> = const { RefCell::new(None) };
    static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
    static READER: RefCell<Option<JoinHandle<()>>> = const { RefCell::new(None) };
    static PENDING: RefCell<Option<LocalRead>> = const { RefCell::new(None) };
    static DRAFT: RefCell<Option<RegistrationDraft>> = const { RefCell::new(None) };
}

fn text(words: &mut Vec<u16>, s: &str) {
    words.extend(s.encode_utf16().chain([0]));
}

// Standard DLGTEMPLATE followed by DWORD-aligned DLGITEMTEMPLATE records.
// Coordinates are dialog units, so the dialog manager scales them with the font.
fn template(font_size: u16) -> Vec<u32> {
    const TABS_HEIGHT: u16 = 25;
    const SITE_HEIGHT: u16 = 24;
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
        327 + TABS_HEIGHT + SITE_HEIGHT,
        0,
        0,
    ];
    text(&mut words, "下载配置 / Download settings");
    words.push(font_size);
    text(&mut words, "Segoe UI");

    let mut item = |kind: u16, id: i32, mut rect: [u16; 4], flags: u32, caption: &str| {
        words[4] += 1;
        if words.len() % 2 != 0 {
            words.push(0);
        }
        let style = WS_CHILD | WS_VISIBLE | flags;
        words.extend([style as u16, (style >> 16) as u16, 0, 0]);
        if !matches!(id, WSUS_TAB | OSS_TAB) {
            rect[1] += TABS_HEIGHT;
            if !matches!(id, SITE_LABEL | IDC_SITE) && !oss_form::CONTROLS.contains(&id) {
                rect[1] += SITE_HEIGHT;
            }
        }
        words.extend(rect);
        words.extend([id as u16, 0xffff, kind]);
        text(&mut words, caption);
        words.push(0); // No creation data.
    };
    // A native radio group gives the two pages arrow-key navigation and
    // Alt+O / Alt+W access without requiring a common-controls DLL.
    let tab = (BS_PUSHLIKE | BS_AUTORADIOBUTTON) as u32;
    item(
        BUTTON,
        OSS_TAB,
        [12, 6, 182, 19],
        WS_GROUP | WS_TABSTOP | tab,
        "&OSS · 对象存储 / Object storage",
    );
    item(
        BUTTON,
        WSUS_TAB,
        [196, 6, 182, 19],
        tab,
        "&WSUS · 更新服务 / Update server",
    );
    item(
        LABEL,
        SITE_LABEL,
        [12, 5, 83, 22],
        WS_GROUP,
        "机房 / IDC\r\nwsus-list.csv",
    );
    item(
        COMBO,
        IDC_SITE,
        [96, 6, 282, 118],
        WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
        "",
    );
    item(
        LABEL,
        PROTOCOL_LABEL,
        [12, 10, 83, 12],
        WS_GROUP,
        "协议 / Protocol",
    );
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
        PROTOCOL_HINT,
        [225, 5, 153, 20],
        0,
        "切换协议会重置端口。\r\nSwitching resets the port.",
    );
    item(
        LABEL,
        HOST_LABEL,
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
    item(LABEL, PORT_LABEL, [12, 52, 83, 12], 0, "端口 / Port");
    item(
        EDIT,
        PORT,
        [96, 49, 58, 16],
        WS_TABSTOP | WS_BORDER | (ES_AUTOHSCROLL | ES_NUMBER) as u32,
        "",
    );
    item(
        LABEL,
        PORT_LABEL_HINT,
        [162, 52, 216, 12],
        0,
        "仅本次运行有效 / This session only",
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
        SKIP_NOTICE,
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
        "新地址默认勾选，可取消。WSUS 可能保留本机系统和硬件信息。\r\n\
         HTTP 明文传输。登记不会更改系统更新源。\r\n\
         Checked by default for new entries. WSUS may retain OS and hardware details.\r\n\
         HTTP sends plaintext. The Windows Update source stays unchanged.",
    );
    item(
        BUTTON,
        VIEW_FIELDS,
        [12, 191, 130, 19],
        WS_TABSTOP | WS_DISABLED,
        "查看 / 补录 · View / Fill in",
    );
    item(LABEL, FIELD_STATUS, [150, 191, 228, 24], 0, READING);
    item(
        BUTTON,
        TEST,
        [12, 221, 116, 19],
        WS_TABSTOP | WS_DISABLED,
        TEST_LABEL,
    );
    item(
        LABEL,
        PROBE_NOTICE,
        [136, 219, 242, 27],
        0,
        "仅测 GetConfig，不登记、不发主机名或客户端 ID、不下载。\r\n\
         GetConfig only. No registration, host name, client ID or downloads.",
    );
    oss_form::items(&mut item);
    item(
        EDIT,
        RESULT,
        [12, 248, 366, 43],
        WS_TABSTOP | WS_BORDER | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
        "",
    );
    item(BUTTON, CLEAR, [12, 297, 74, 18], WS_TABSTOP, "清空 / Clear");
    item(
        BUTTON,
        IDOK,
        [224, 297, 74, 18],
        WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        "应用 / Apply",
    );
    item(
        BUTTON,
        IDCANCEL,
        [304, 297, 74, 18],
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
    if settings.oss && !origin.is_empty() {
        // OSS never receives WSUS registration data or TLS exceptions.
        return WsusOptions {
            oss: true,
            oss_hash: settings.oss_hash,
            ..Default::default()
        };
    }
    let supplement = if settings.allow_registration {
        settings.supplement
    } else {
        Default::default()
    };
    if origin.is_empty() {
        // Only the new-address form starts checked. Apply still needs a valid origin.
        WsusOptions {
            allow_registration: true,
            ..WsusOptions::default()
        }
    } else if origin.starts_with("https://") {
        WsusOptions {
            supplement,
            ..settings
        }
    } else if origin.starts_with("http://") {
        WsusOptions {
            allow_registration: settings.allow_registration,
            supplement,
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

fn field_status(allowed: bool, draft: Option<&RegistrationDraft>) -> String {
    if !allowed {
        return OFF.into();
    }
    let Some(draft) = draft else {
        return READING.into();
    };
    let manual = draft.manual_count();
    let missing = draft.missing();
    if missing > 0 {
        format!(
            "登记信息 {missing} 项待补录 · 手填 {manual} 项\r\nRegistration details · {missing} missing · {manual} manual"
        )
    } else if manual > 0 {
        format!(
            "登记信息齐全 · 手填 {manual} 项\r\nRegistration details complete · {manual} manual"
        )
    } else {
        "登记信息齐全\r\nRegistration details complete".into()
    }
}

unsafe fn show_fields(hwnd: HWND) {
    // The checkbox starts checked even before the first valid endpoint.
    // Let the operator inspect and complete local data in either order.
    unsafe {
        let allowed = IsDlgButtonChecked(hwnd, REGISTER) == BST_CHECKED;
        let (ready, status) =
            DRAFT.with_borrow(|draft| (draft.is_some(), field_status(allowed, draft.as_ref())));
        set(hwnd, FIELD_STATUS, &status);
        EnableWindow(GetDlgItem(hwnd, VIEW_FIELDS), (allowed && ready) as i32);
    }
}

unsafe fn finish_fields(hwnd: HWND, mut draft: RegistrationDraft) {
    PENDING.take();
    unsafe { KillTimer(hwnd, POLL_FIELDS) };
    // Merge only after collection. A host edit or opt-out during the read
    // may already have revoked the old endpoint's manual values.
    if let Some(settings) = INPUT.with_borrow(|item| item.as_ref().map(|(_, s)| *s)) {
        draft.merge(&settings.supplement);
    }
    DRAFT.replace(Some(draft));
    unsafe { show_fields(hwnd) };
}

unsafe fn poll_fields(hwnd: HWND) {
    if let Some(draft) = PENDING.with_borrow_mut(|read| read.as_mut()?.poll()) {
        unsafe { finish_fields(hwnd, draft) };
    }
}

unsafe fn start_fields(hwnd: HWND) {
    // A timer failure still leaves the offline form available for manual entry.
    if unsafe { SetTimer(hwnd, POLL_FIELDS, 120, None) } == 0 {
        unsafe { finish_fields(hwnd, RegistrationDraft::default()) };
        return;
    }
    PENDING.replace(Some(LocalRead {
        deadline: Instant::now() + READ_LIMIT,
        receiver: None,
    }));
    unsafe {
        show_fields(hwnd);
        poll_fields(hwnd);
    }
}

fn clear_manual() {
    INPUT.with_borrow_mut(|item| {
        if let Some((_, settings)) = item {
            settings.supplement = Default::default();
        }
    });
    DRAFT.with_borrow_mut(|slot| {
        if let Some(draft) = slot {
            draft.clear_manual();
        }
    });
}

fn applied_settings(mut options: WsusOptions) -> WsusOptions {
    // Never block Apply on a pending read. Keep the original supplement
    // only for an unchanged, still-authorized origin.
    options.supplement = if options.allow_registration {
        DRAFT
            .with_borrow(|slot| slot.as_ref().map(RegistrationDraft::supplement))
            .or_else(|| INPUT.with_borrow(|i| i.as_ref().map(|(_, saved)| saved.supplement)))
            .unwrap_or_default()
    } else {
        Default::default()
    };
    options
}

unsafe fn edit_fields(hwnd: HWND) -> bool {
    if unsafe { IsDlgButtonChecked(hwnd, REGISTER) } != BST_CHECKED {
        return false;
    }
    // The child dialog pumps messages. No RefCell borrow may span its loop.
    let Some(mut draft) = DRAFT.take() else {
        return false;
    };
    let opened = registration_form::prompt(hwnd, &mut draft).is_ok();
    let complete = opened && draft.missing() == 0;
    DRAFT.replace(Some(draft));
    unsafe {
        show_fields(hwnd);
        if !opened {
            set(
                hwnd,
                FIELD_STATUS,
                "无法打开登记信息，请重试。\r\nCannot open registration details. Try again.",
            );
        }
    }
    complete
}

// Selection only fills the host editor. Test and Apply always use the
// visible fields. A missing or malformed list leaves manual entry available.
unsafe fn load_sites(hwnd: HWND, host: &str) {
    let sites = crate::nemes_local::wsus_sites().unwrap_or_else(|error| {
        let note = format!("wsus-list.csv · {error}\r\n请手动输入地址 / Enter the host manually.");
        unsafe {
            set(hwnd, RESULT, &note);
        }
        Vec::new()
    });
    // SAFETY: the unsorted combo copies each name synchronously. Reserve
    // index zero for manual input, and discard a partially populated list.
    unsafe {
        let manual = encode("手动输入 / Manual");
        SendDlgItemMessageW(hwnd, IDC_SITE, CB_ADDSTRING, 0, manual.as_ptr() as isize);
        let mut chosen = 0;
        for (index, (name, ip)) in sites.iter().enumerate() {
            let wide = encode(name);
            let slot = SendDlgItemMessageW(hwnd, IDC_SITE, CB_ADDSTRING, 0, wide.as_ptr() as isize);
            if slot != (index + 1) as isize {
                SendDlgItemMessageW(hwnd, IDC_SITE, CB_RESETCONTENT, 0, 0);
                set(
                    hwnd,
                    RESULT,
                    "无法加载 IDC 列表，请手动输入地址 / Cannot load IDC list. Enter the host manually.",
                );
                return;
            }
            if chosen == 0 && ip == host {
                chosen = index + 1;
            }
        }
        SITES.replace(sites);
        SendDlgItemMessageW(hwnd, IDC_SITE, CB_SETCURSEL, chosen, 0);
    }
}

unsafe fn selected_ip(hwnd: HWND) -> Option<String> {
    let index = unsafe { SendDlgItemMessageW(hwnd, IDC_SITE, CB_GETCURSEL, 0, 0) };
    let site = usize::try_from(index).ok()?.checked_sub(1)?;
    SITES.with_borrow(|rows| rows.get(site).map(|(_, ip)| ip.clone()))
}

// Keep the two editors independent, including unsaved field values.
unsafe fn select_source(hwnd: HWND, source: Source) -> bool {
    if SOURCE.get() == Some(source) {
        return true;
    }
    unsafe {
        // CheckRadioButton takes the numeric ID range, independent of visual order.
        if CheckRadioButton(hwnd, WSUS_TAB, OSS_TAB, source.tab()) == 0 {
            return false;
        }
        SOURCE.set(Some(source));
        for (page, ids) in [
            (Source::Wsus, WSUS_CONTROLS),
            (Source::Oss, oss_form::CONTROLS),
        ] {
            for &id in ids {
                ShowWindow(
                    GetDlgItem(hwnd, id),
                    if source == page {
                        SW_SHOWNOACTIVATE
                    } else {
                        SW_HIDE
                    },
                );
            }
        }
        match source {
            Source::Oss => {
                EnableWindow(
                    GetDlgItem(hwnd, IDOK),
                    oss_form::selection().is_some() as i32,
                );
            }
            Source::Wsus => {
                refresh(hwnd);
                if DRAFT.with_borrow(Option::is_none) && PENDING.with_borrow(Option::is_none) {
                    start_fields(hwnd);
                }
            }
        }
        true
    }
}

unsafe fn refresh(hwnd: HWND) -> Option<(String, WsusOptions)> {
    if SOURCE.get() != Some(Source::Wsus) {
        return None;
    }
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
            oss: false,
            oss_hash: [0; 32],
            skip_certificate_check: https && IsDlgButtonChecked(hwnd, SKIP) == BST_CHECKED,
            allow_http_content: https && IsDlgButtonChecked(hwnd, CONTENT) == BST_CHECKED,
            allow_registration: candidate.is_ok()
                && IsDlgButtonChecked(hwnd, REGISTER) == BST_CHECKED,
            supplement: Default::default(),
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
            if SOURCE.get() == Some(Source::Oss) {
                // Do not leave a stale "Testing" message on the inactive page.
                // Reopening WSUS will refresh that page's controls.
                set(hwnd, RESULT, "");
                return;
            }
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
                let Some((current, options)) = INPUT.with_borrow(Clone::clone) else {
                    EndDialog(hwnd, -1);
                    return 1;
                };
                let source = Source::initial(&current, &options);
                oss_form::init(hwnd, if source == Source::Oss { &current } else { "" });
                let (protocol, host, port) = if source == Source::Oss {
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
                load_sites(hwnd, &host);
                // When editing an OSS endpoint, its unused WSUS tab is a new entry.
                for (id, checked) in [
                    (SKIP, options.skip_certificate_check),
                    (CONTENT, options.allow_http_content),
                    (REGISTER, options.oss || options.allow_registration),
                ] {
                    if checked && CheckDlgButton(hwnd, id, BST_CHECKED) == 0 {
                        EndDialog(hwnd, -1);
                        return 1;
                    }
                }
                if !select_source(hwnd, source) {
                    EndDialog(hwnd, -1);
                    return 1;
                }
                if source == Source::Oss {
                    SetFocus(GetDlgItem(hwnd, oss_form::BROWSE));
                } else {
                    SendDlgItemMessageW(hwnd, HOST, EM_SETSEL, 0, -1);
                    SetFocus(GetDlgItem(hwnd, HOST));
                }
                return 0;
            }
            WM_TIMER if wp == POLL => {
                poll_test(hwnd);
                return 1;
            }
            WM_TIMER if wp == POLL_FIELDS => {
                poll_fields(hwnd);
                return 1;
            }
            WM_CLOSE => IDCANCEL,
            WM_COMMAND
                if wp >> 16 == EN_CHANGE as usize
                    && matches!(wp as u16 as i32, HOST | PORT | oss_form::PATH) =>
            {
                wp as u16 as i32
            }
            WM_COMMAND if wp as u16 as i32 == IDC_SITE && wp >> 16 == CBN_SELCHANGE as usize => {
                IDC_SITE
            }
            WM_COMMAND if wp >> 16 == BN_CLICKED as usize => wp as u16 as i32,
            _ => return 0,
        };
        let Some(source) = SOURCE.get() else {
            // Editor setup sends synchronous EN_CHANGE notifications.
            return 1;
        };
        match action {
            WSUS_TAB | OSS_TAB => {
                let next = if action == OSS_TAB {
                    Source::Oss
                } else {
                    Source::Wsus
                };
                if !select_source(hwnd, next) {
                    EndDialog(hwnd, -1);
                }
                return 1;
            }
            oss_form::BROWSE if source == Source::Oss => {
                oss_form::browse(hwnd);
                return 1;
            }
            oss_form::PATH if source == Source::Oss => {
                oss_form::edited(hwnd);
                return 1;
            }
            oss_form::LOAD if source == Source::Oss => {
                oss_form::load(hwnd);
                return 1;
            }
            id if source == Source::Oss && WSUS_CONTROLS.contains(&id) => return 1,
            IDC_SITE => {
                if let Some(ip) = selected_ip(hwnd) {
                    // EN_CHANGE invalidates old probe results and resets sensitive options.
                    set(hwnd, HOST, &ip);
                }
                return 1;
            }
            USE_HTTPS | USE_HTTP | HOST | PORT | SKIP | CONTENT | REGISTER => {
                if action == HOST
                    && selected_ip(hwnd).is_some_and(|ip| ip != field(hwnd, HOST).trim())
                {
                    SendDlgItemMessageW(hwnd, IDC_SITE, CB_SETCURSEL, 0, 0);
                }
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
                // While filling in a new address, keep the operator's choice
                // through intermediate edits. Never carry a saved grant to a
                // different endpoint. INPUT holds the original URL until Apply.
                let editing_saved = INPUT.with_borrow(|input| {
                    input
                        .as_ref()
                        .is_some_and(|(url, saved)| !url.is_empty() && !saved.oss)
                });
                if !matches!(action, SKIP | CONTENT | REGISTER)
                    && (CheckDlgButton(hwnd, SKIP, BST_UNCHECKED) == 0
                        || CheckDlgButton(hwnd, CONTENT, BST_UNCHECKED) == 0
                        || (editing_saved && CheckDlgButton(hwnd, REGISTER, BST_UNCHECKED) == 0))
                {
                    EndDialog(hwnd, -1);
                    return 1;
                }
                if (editing_saved && matches!(action, USE_HTTPS | USE_HTTP | HOST | PORT))
                    || (action == REGISTER && IsDlgButtonChecked(hwnd, REGISTER) != BST_CHECKED)
                {
                    clear_manual();
                }
                PROBE.with_borrow_mut(|slot| {
                    if let Some(probe) = slot {
                        probe.binding = None;
                    }
                });
                set(hwnd, RESULT, "");
                refresh(hwnd);
                show_fields(hwnd);
                return 1;
            }
            VIEW_FIELDS => {
                edit_fields(hwnd);
                return 1;
            }
            TEST => {
                start_test(hwnd);
                return 1;
            }
            IDOK if source == Source::Oss => {
                let Some(selection) = oss_form::selection() else {
                    return 1;
                };
                INPUT.replace(Some(selection));
            }
            IDOK => {
                let Some((origin, options)) = refresh(hwnd) else {
                    return 1;
                };
                if options.allow_registration {
                    let missing = DRAFT
                        .with_borrow(|slot| slot.as_ref().is_some_and(|draft| draft.missing() > 0));
                    if missing && !edit_fields(hwnd) {
                        return 1;
                    }
                }
                INPUT.replace(Some((origin, applied_settings(options))));
            }
            IDCANCEL | CLEAR => {}
            _ => return 0,
        }
        KillTimer(hwnd, POLL);
        KillTimer(hwnd, POLL_FIELDS);
        EndDialog(hwnd, action as isize);
        1
    }
}

/// Clear resets the origin and all permissions. Cancel leaves the caller's state intact.
pub(crate) fn prompt(current: &str, settings: &mut WsusOptions) -> Result<Option<String>> {
    let invalid = "下载配置无效 / Invalid download settings";
    ensure!(
        !current.contains('\0')
            && current.encode_utf16().count() <= if settings.oss { 32767 } else { LIMIT },
        invalid
    );
    // DialogBox pumps native messages. Do not open another prompt during a nested callback.
    if INPUT.with_borrow(Option::is_some) {
        return Ok(None);
    }
    INPUT.replace(Some((current.to_owned(), settings_for(current, *settings))));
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
    PENDING.take();
    DRAFT.take();
    SOURCE.take();
    SITES.take();
    oss_form::clear();
    let selected = INPUT.take();
    match action as i32 {
        IDCANCEL => Ok(None),
        CLEAR => {
            *settings = WsusOptions::default();
            Ok(Some(String::new()))
        }
        IDOK => {
            let (url, applied) = selected.context(invalid)?;
            *settings = settings_for(&url, applied);
            Ok(Some(url))
        }
        _ => Err(std::io::Error::last_os_error())
            .context("无法打开下载配置窗口 / Cannot open the download settings dialog"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_settings_open_oss_and_saved_settings_reopen_the_selected_source() {
        let selected = |path, options| Source::initial(path, &settings_for(path, options));
        assert_eq!(selected("", WsusOptions::default()), Source::Oss);
        let csv = WsusOptions {
            oss: true,
            oss_hash: [42; 32],
            ..Default::default()
        };
        assert_eq!(selected(r"C:\updates.csv", csv), Source::Oss);
        for url in ["http://wsus.example.test:8530", "https://10.0.0.1:8531"] {
            let saved = settings_for("", WsusOptions::default());
            assert_eq!(selected(url, saved), Source::Wsus);
            assert_eq!(selected("", saved), Source::Oss);
        }
    }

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
            oss: false,
            oss_hash: [0; 32],
            skip_certificate_check: true,
            allow_http_content: true,
            allow_registration: false,
            supplement: Default::default(),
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
        for value in ["http://wsus.example.test:80", "http://10.1.2.3:8531"] {
            assert!(settings_for(value, exceptions) == WsusOptions::default());
        }
    }

    #[test]
    fn only_new_entries_preselect_registration_and_apply_preserves_opt_out() {
        let off = WsusOptions::default();
        let new = settings_for("", off);
        assert_eq!(
            new,
            WsusOptions {
                allow_registration: true,
                ..off
            }
        );
        for origin in [
            "http://wsus.example.test:8530",
            "https://wsus.example.test:8531",
        ] {
            assert_eq!(settings_for(origin, new), new);
            assert_eq!(settings_for(origin, off), off);
        }
    }

    #[test]
    fn registration_is_independent_of_transport_settings() {
        let default = WsusOptions::default();
        assert!(!default.allow_registration);
        let options = WsusOptions {
            oss: false,
            oss_hash: [0; 32],
            skip_certificate_check: true,
            allow_http_content: true,
            allow_registration: true,
            supplement: Default::default(),
        };
        assert_eq!(
            settings_for("", options),
            WsusOptions {
                allow_registration: true,
                ..default
            }
        );
        assert_eq!(
            settings_for("http://wsus.example.test:8530", options),
            WsusOptions {
                allow_registration: true,
                ..default
            }
        );
        assert_eq!(
            settings_for("https://wsus.example.test:8531", options),
            options
        );
    }

    fn manual_draft() -> RegistrationDraft {
        let mut draft = RegistrationDraft::default();
        draft
            .set(
                crate::nemes_local::RegistrationField::UpdateAgentVersion,
                "1512.2611.3032.0",
            )
            .unwrap();
        draft
    }

    #[test]
    fn manual_details_survive_reopening_only_for_the_same_permitted_source() {
        let draft = manual_draft();
        let saved = WsusOptions {
            allow_registration: true,
            supplement: draft.supplement(),
            ..Default::default()
        };
        assert_ne!(saved.supplement, Default::default());
        let new = settings_for("", saved);
        assert_eq!(new.supplement, Default::default());
        for origin in [
            "http://wsus.example.test:8530",
            "https://wsus.example.test:8531",
        ] {
            assert_eq!(settings_for(origin, saved), saved);
            let off = WsusOptions {
                allow_registration: false,
                ..saved
            };
            assert_eq!(settings_for(origin, off), WsusOptions::default());
            INPUT.replace(Some((origin.to_owned(), saved)));
            // Pending local read, then ready. Neither path can restore
            // the previous user's entries after an edit or an opt-out.
            assert_eq!(applied_settings(new), saved);
            clear_manual();
            assert_eq!(applied_settings(new), new);
            DRAFT.replace(Some(draft.clone()));
            assert_eq!(applied_settings(new), saved);
            assert_eq!(applied_settings(off), WsusOptions::default());
            clear_manual();
            assert_eq!(applied_settings(new), new);
            DRAFT.take();
            INPUT.take();
        }
    }

    #[test]
    fn local_read_timeout_and_reopen_cannot_import_a_late_result() {
        let (late, receiver) = mpsc::channel();
        let mut pending = LocalRead {
            deadline: Instant::now() + READ_LIMIT,
            receiver: Some(receiver),
        };
        assert!(pending.poll().is_none());
        pending.deadline = Instant::now();
        assert_eq!(pending.poll().unwrap().missing(), 9);
        drop(pending);
        let (fresh, receiver) = mpsc::channel();
        let mut reopened = LocalRead {
            deadline: Instant::now() + READ_LIMIT,
            receiver: Some(receiver),
        };
        assert!(late.send(manual_draft()).is_err());
        assert!(reopened.poll().is_none());
        assert!(fresh.send(manual_draft()).is_ok());
        let ready = reopened.poll().unwrap();
        assert_eq!(field_status(true, None), READING);
        assert_eq!(field_status(false, Some(&ready)), OFF);
        let text = field_status(true, Some(&ready));
        assert!(text.contains("8 项待补录") && text.contains("1 manual"));
        assert!(!text.contains("1512.2611.3032.0"));
    }

    #[test]
    fn connection_worker_keeps_transport_but_never_registration_permission() -> Result<()> {
        let draft = manual_draft();
        let options = WsusOptions {
            oss: false,
            oss_hash: [0; 32],
            skip_certificate_check: true,
            allow_http_content: false,
            allow_registration: true,
            supplement: draft.supplement(),
        };
        let origin = "https://wsus.example.test:8531";
        let test = Probe::start(origin.into(), options, |origin, settings| {
            assert_eq!(settings.supplement, Default::default());
            format!(
                "{origin} {} {}",
                settings.skip_certificate_check, settings.allow_registration
            )
        })?;
        assert!(test.still_current(Some(&(
            origin.into(),
            WsusOptions {
                supplement: Default::default(),
                ..options
            }
        ))));
        assert_eq!(
            test.receiver
                .recv_timeout(std::time::Duration::from_secs(5))?,
            "https://wsus.example.test:8531 true false"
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
