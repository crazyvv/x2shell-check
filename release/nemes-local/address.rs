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
    Foundation::{HWND, LPARAM, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{
            BST_CHECKED, BST_UNCHECKED, CheckDlgButton, EM_SCROLLCARET, EM_SETLIMITTEXT, EM_SETSEL,
            IsDlgButtonChecked,
        },
        Input::KeyboardAndMouse::{EnableWindow, GetActiveWindow},
        WindowsAndMessaging::*,
    },
};

const ADDRESS: i32 = 101;
const CLEAR: i32 = 102;
const PROTOCOL: i32 = 103;
const HOST: i32 = 104;
const PORT: i32 = 105;
const HINT: i32 = 106;
const TEST: i32 = 107;
const RESULT: i32 = 108;
const SKIP: i32 = 109;
const CONTENT: i32 = 110;
const POLL: usize = 1;
const TEST_LABEL: &str = "测试连接 / Test connection";
const TEST_FAILED: &str = "连接测试中断，请重试。 / Connection test interrupted. Try again.";
const LIMIT: usize = 320;
const BUFFER: usize = LIMIT + 2; // NUL plus one extra unit to detect truncated pastes.
const DEFAULT_PORT: &str = "8531";
const HTTP_PORT: &str = "8530";
const INVALID: &str = "请输入内网 IPv4 或完整域名，可选端口。请勿添加路径或凭据。\r\nEnter a private IPv4 address or full domain name with an optional port. Omit paths and credentials.";
const DEFAULTS: &str = "默认 HTTPS 和端口 8531。建议使用证书上的完整域名。仅本次运行有效。\r\nDefaults to HTTPS on port 8531. Use the full DNS name on the certificate. This session only.";
const IP_HINT: &str = "默认 HTTPS 和端口 8531。IP 要与证书的 IP SAN 匹配。仅本次运行有效。\r\nDefaults to HTTPS on port 8531. The IP must match an IP SAN on the certificate. This session only.";
const HTTP_HINT: &str = "HTTP 默认端口 8530，查询和下载均为明文，可能被篡改。仅本次运行有效。\r\nHTTP defaults to port 8530. Queries and downloads are unencrypted and may be altered. This session only.";

// Display the parts independently of eligibility, so a public IP can be
// identified in the preview without accepting it as an update source.
#[derive(Debug)]
struct Endpoint {
    protocol: &'static str,
    host: String,
    port: u16,
}

impl Endpoint {
    fn parse(input: &str) -> Result<Self, &'static str> {
        if input.encode_utf16().count() > LIMIT || input.chars().any(char::is_control) {
            return Err(INVALID);
        }
        let value = input.trim().to_ascii_lowercase();
        let (protocol, authority, default_port) = match value.split_once("://") {
            Some(("https", authority)) => ("https", authority, DEFAULT_PORT),
            Some(("http", authority)) => ("http", authority, HTTP_PORT),
            Some(_) => return Err("仅支持 HTTPS 或 HTTP。 / Only HTTPS or HTTP is supported."),
            None => ("https", value.as_str(), DEFAULT_PORT),
        };
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        let (host, port) = authority
            .split_once(':')
            .unwrap_or((authority, default_port));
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
            .ok_or("端口应为 1 至 65535 的整数。 / Enter a port from 1 to 65535.")?;
        Ok(Self {
            protocol,
            host: host.into(),
            port,
        })
    }

    fn origin(&self) -> Result<String, &'static str> {
        let url = format!("{}://{}:{}", self.protocol, self.host, self.port);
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
        std::thread::Builder::new()
            .name("wsus-test".into())
            .spawn(move || {
                let _ = sender.send(check(&address, settings));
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
    static INPUT: Cell<Option<([u16; BUFFER], WsusOptions)>> = const { Cell::new(None) };
    static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
}

fn text(words: &mut Vec<u16>, s: &str) {
    words.extend(s.encode_utf16().chain([0]));
}

// Standard DLGTEMPLATE followed by DWORD-aligned DLGITEMTEMPLATE records.
// Coordinates are dialog units, so the dialog manager scales them with the font.
fn template() -> Vec<u32> {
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
        262,
        0,
        0,
    ];
    text(&mut words, "WSUS 地址 / WSUS address");
    words.push(9);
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
    item(
        LABEL,
        -1,
        [12, 6, 366, 11],
        0,
        "可信的 WSUS 地址 / Trusted WSUS address     https://wsus.example.com:8531",
    );
    item(
        EDIT,
        ADDRESS,
        [12, 18, 366, 16],
        WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
        "",
    );
    for (id, x, width, caption) in [
        (PROTOCOL, 12, 80, "协议 / Protocol"),
        (HOST, 100, 204, "地址 / Host"),
        (PORT, 312, 66, "端口 / Port"),
    ] {
        item(LABEL, -1, [x, 38, width, 11], 0, caption);
        item(
            EDIT,
            id,
            [x, 50, width, 16],
            WS_BORDER | (ES_READONLY | ES_AUTOHSCROLL) as u32,
            "",
        );
    }
    item(LABEL, HINT, [12, 69, 366, 28], 0, "");
    item(
        BUTTON,
        SKIP,
        [12, 97, 164, 15],
        WS_TABSTOP | WS_DISABLED | BS_AUTOCHECKBOX as u32,
        "跳过证书校验 / Skip certificate checks",
    );
    item(
        LABEL,
        -1,
        [180, 96, 198, 24],
        0,
        "服务器可能被冒充。仍校验补丁签名。\r\nSpoofing risk. Signatures still checked.",
    );
    item(
        BUTTON,
        CONTENT,
        [12, 119, 366, 15],
        WS_TABSTOP | WS_DISABLED | BS_AUTOCHECKBOX as u32,
        "允许同机 HTTP 8530 下载 / Allow HTTP content on port 8530",
    );
    item(
        BUTTON,
        TEST,
        [12, 145, 116, 19],
        WS_TABSTOP | WS_DISABLED,
        TEST_LABEL,
    );
    item(
        LABEL,
        -1,
        [136, 137, 242, 37],
        0,
        "仅测试 TLS（HTTPS）和 GetConfig。\r\n\
         不发送计算机名或客户端 ID，不下载补丁。\r\n\
         Checks TLS (HTTPS) and GetConfig only.\r\n\
         No computer name, client ID or downloads.",
    );
    item(
        EDIT,
        RESULT,
        [12, 176, 366, 54],
        WS_TABSTOP | WS_BORDER | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
        "",
    );
    item(BUTTON, CLEAR, [12, 236, 74, 18], WS_TABSTOP, "清空 / Clear");
    item(
        BUTTON,
        IDOK,
        [224, 236, 74, 18],
        WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        "应用 / Apply",
    );
    item(
        BUTTON,
        IDCANCEL,
        [304, 236, 74, 18],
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
        settings
    } else {
        WsusOptions::default()
    }
}

// SAFETY: Called only by the dialog procedure with a live dialog handle.
unsafe fn set(hwnd: HWND, id: i32, value: &str) {
    let wide: Vec<u16> = value.encode_utf16().chain([0]).collect();
    unsafe { SetDlgItemTextW(hwnd, id, wide.as_ptr()) };
}

unsafe fn refresh(hwnd: HWND) -> Option<(String, WsusOptions)> {
    let mut buffer = [0; BUFFER];
    let len = unsafe { GetDlgItemTextW(hwnd, ADDRESS, buffer.as_mut_ptr(), BUFFER as i32) };
    let input = String::from_utf16(&buffer[..len as usize]).unwrap_or_default();
    let mut hint = DEFAULTS;
    let mut options = WsusOptions::default();
    // SAFETY: Synchronous calls to this dialog's live controls. No borrow
    // of the active test is held while Win32 dispatches nested messages.
    unsafe {
        let origin = match Endpoint::parse(&input) {
            Ok(endpoint) => {
                set(hwnd, PROTOCOL, endpoint.protocol);
                set(hwnd, HOST, &endpoint.host);
                set(hwnd, PORT, &endpoint.port.to_string());
                if endpoint.protocol == "http" {
                    hint = HTTP_HINT;
                } else if endpoint.host.parse::<Ipv4Addr>().is_ok() {
                    hint = IP_HINT;
                }
                endpoint.origin()
            }
            Err(message) => {
                let empty = input.trim().is_empty();
                set(hwnd, PROTOCOL, if empty { "https" } else { "" });
                set(hwnd, HOST, "");
                set(hwnd, PORT, if empty { DEFAULT_PORT } else { "" });
                Err(if empty { DEFAULTS } else { message })
            }
        };
        let https = origin.as_ref().is_ok_and(|url| url.starts_with("https://"));
        EnableWindow(GetDlgItem(hwnd, SKIP), https as i32);
        EnableWindow(GetDlgItem(hwnd, CONTENT), https as i32);
        if let Ok(url) = &origin {
            options = settings_for(
                url,
                WsusOptions {
                    skip_certificate_check: IsDlgButtonChecked(hwnd, SKIP) == BST_CHECKED,
                    allow_http_content: IsDlgButtonChecked(hwnd, CONTENT) == BST_CHECKED,
                },
            );
            if options.allow_http_content {
                hint = "仅本次运行允许同一主机通过 HTTP 8530 明文下载。仍校验补丁签名。\r\nThis session allows unencrypted HTTP downloads from the same host on port 8530. Signatures are still checked.";
            }
        }
        set(hwnd, HINT, origin.as_ref().err().copied().unwrap_or(hint));
        EnableWindow(GetDlgItem(hwnd, IDOK), origin.is_ok() as i32);
        let can_test = origin.is_ok() && PROBE.with_borrow(Option::is_none);
        EnableWindow(GetDlgItem(hwnd, TEST), can_test as i32);
        origin.ok().map(|url| (url, options))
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

unsafe extern "system" fn dialog(hwnd: HWND, msg: u32, wp: WPARAM, _: LPARAM) -> isize {
    // SAFETY: USER32 invokes this procedure synchronously on the dialog thread.
    unsafe {
        let action = match msg {
            WM_INITDIALOG => {
                SendDlgItemMessageW(hwnd, ADDRESS, EM_SETLIMITTEXT, LIMIT + 1, 0);
                if let Some((current, options)) = INPUT.get() {
                    // WM_SETTEXT may send EN_CHANGE. Restore previously applied
                    // options only after it returns, never after subsequent edits.
                    if SetDlgItemTextW(hwnd, ADDRESS, current.as_ptr()) == 0 {
                        EndDialog(hwnd, -1);
                        return 1;
                    }
                    for (id, checked) in [
                        (SKIP, options.skip_certificate_check),
                        (CONTENT, options.allow_http_content),
                    ] {
                        if checked && CheckDlgButton(hwnd, id, BST_CHECKED) == 0 {
                            EndDialog(hwnd, -1);
                            return 1;
                        }
                    }
                }
                refresh(hwnd);
                SendDlgItemMessageW(hwnd, ADDRESS, EM_SETSEL, 0, -1);
                return 1;
            }
            WM_TIMER if wp == POLL => {
                poll_test(hwnd);
                return 1;
            }
            WM_CLOSE => IDCANCEL,
            WM_COMMAND if wp as u16 == ADDRESS as u16 && wp >> 16 == EN_CHANGE as usize => {
                if CheckDlgButton(hwnd, SKIP, BST_UNCHECKED) == 0
                    || CheckDlgButton(hwnd, CONTENT, BST_UNCHECKED) == 0
                {
                    EndDialog(hwnd, -1);
                    return 1;
                }
                ADDRESS
            }
            WM_COMMAND if wp >> 16 == BN_CLICKED as usize => wp as u16 as i32,
            _ => return 0,
        };
        match action {
            ADDRESS | SKIP | CONTENT => {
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

/// Clear resets the origin and both exceptions. Cancel leaves the caller's state intact.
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
    let bytes = template();
    INPUT.set(Some((encode(current), settings_for(current, *settings))));
    // SAFETY: the aligned template is retained for the entire modal loop. The active
    // window belongs to this thread and USER32 restores it when the dialog closes.
    let action = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            bytes.as_ptr().cast(),
            GetActiveWindow(),
            Some(dialog),
            0,
        )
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
    fn wsus_address_completes_only_missing_parts() {
        for (input, host, port) in [
            ("192.168.1.1", "192.168.1.1", 8531),
            (" WSUS.Example.Test ", "wsus.example.test", 8531),
            ("https://10.0.0.7/", "10.0.0.7", 8531),
            ("wsus.example.test:8443", "wsus.example.test", 8443),
            ("HTTPS://WSUS.Example.Test:443/", "wsus.example.test", 443),
            ("https://172.31.0.2:65535", "172.31.0.2", 65535),
        ] {
            let endpoint = Endpoint::parse(input).unwrap();
            assert_eq!((endpoint.host.as_str(), endpoint.port), (host, port));
            let origin = endpoint.origin().unwrap();
            assert_eq!(origin, format!("https://{host}:{port}"));
            assert_eq!(Endpoint::parse(&origin).unwrap().origin().unwrap(), origin);
        }
    }

    #[test]
    fn wsus_http_requires_explicit_scheme_and_discards_https_exceptions() {
        let options = WsusOptions {
            skip_certificate_check: true,
            allow_http_content: true,
        };
        for (input, expected) in [
            ("HTTP://10.1.2.3/", "http://10.1.2.3:8530"),
            ("http://WSUS.example.test", "http://wsus.example.test:8530"),
            ("http://wsus.example.test:80", "http://wsus.example.test:80"),
        ] {
            let origin = Endpoint::parse(input).unwrap().origin().unwrap();
            assert_eq!(origin, expected);
            assert!(settings_for(&origin, options) == WsusOptions::default());
        }
        let https = Endpoint::parse("wsus.example.test:8530")
            .unwrap()
            .origin()
            .unwrap();
        assert_eq!(https, "https://wsus.example.test:8530");
        assert!(settings_for(&https, options) == options);
        assert!(settings_for("", options) == WsusOptions::default());
        assert!(
            Endpoint::parse("http://192.1.1.1")
                .unwrap()
                .origin()
                .is_err()
        );
    }

    #[test]
    fn connection_worker_keeps_the_requested_origin_and_mode() -> Result<()> {
        let options = WsusOptions {
            skip_certificate_check: true,
            allow_http_content: false,
        };
        let test = Probe::start(
            "https://wsus.example.test:8531".into(),
            options,
            |origin, settings| format!("{origin} {}", settings.skip_certificate_check),
        )?;
        assert_eq!(
            test.receiver
                .recv_timeout(std::time::Duration::from_secs(5))?,
            "https://wsus.example.test:8531 true"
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
    fn public_address_has_a_preview_but_cannot_be_applied() {
        let endpoint = Endpoint::parse("https://192.1.1.1:8531").unwrap();
        assert_eq!(endpoint.host, "192.1.1.1");
        assert_eq!(endpoint.port, 8531);
        assert!(endpoint.origin().unwrap_err().contains("RFC 1918"));
    }

    #[test]
    fn wsus_address_rejects_ambiguous_input() {
        for input in [
            "",
            "https://",
            "ftp://10.0.0.1:8531",
            "https://10.0.0.1//",
            "user@wsus.example.test",
            "wsus.example.test/path",
            "10.0.0.1?query",
            "10.0.0.1#part",
            "10.0.0.1:0",
            "10.0.0.1:",
            "10.0.0.1:65536",
            "10.0.0.1:443:8531",
            "10.0.0.1:+443",
            "10.0.0.1:08531",
            "10.0.0.1\n",
            "10.0.0.1\0",
            "127.0.0.1",
            "169.254.169.254",
            "010.0.0.1",
            "wsus..test",
            "[::1]",
            "https://10.0.0.1/../",
        ] {
            assert!(
                Endpoint::parse(input).and_then(|e| e.origin()).is_err(),
                "{input}"
            );
        }
        let overlong = format!("{}10.0.0.1", " ".repeat(LIMIT));
        assert!(Endpoint::parse(&overlong).is_err());
    }
}
