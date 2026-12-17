//! Native modal WSUS prompt shared by the hardware and software renderers.
use anyhow::{Context, Result, ensure};
use std::{cell::Cell, net::Ipv4Addr, ptr::null};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{EM_SETLIMITTEXT, EM_SETSEL},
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
const LIMIT: usize = 320;
const BUFFER: usize = LIMIT + 2; // NUL plus one extra unit to detect truncated pastes.
const DEFAULT_PORT: &str = "8531";
const INVALID: &str = "请输入内网 IPv4 或完整域名，可选端口。请勿添加路径或凭据。\r\nEnter a private IPv4 address or full domain name with an optional port. Omit paths and credentials.";
const DEFAULTS: &str = "默认使用 HTTPS 和端口 8531。仅本次运行有效。\r\nDefaults to HTTPS on port 8531. This session only.";

// Display the parts independently of eligibility, so a public IP can be
// identified in the preview without accepting it as an update source.
#[derive(Debug)]
struct Endpoint {
    host: String,
    port: u16,
}

impl Endpoint {
    fn parse(input: &str) -> Result<Self, &'static str> {
        if input.encode_utf16().count() > LIMIT || input.chars().any(char::is_control) {
            return Err(INVALID);
        }
        let value = input.trim().to_ascii_lowercase();
        let authority = match value.split_once("://") {
            Some(("https", authority)) => authority,
            Some(_) => return Err("仅支持 HTTPS。 / Only HTTPS is supported."),
            None => value.as_str(),
        };
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        let (host, port) = authority
            .split_once(':')
            .unwrap_or((authority, DEFAULT_PORT));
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
            host: host.into(),
            port,
        })
    }

    fn origin(&self) -> Result<String, &'static str> {
        let url = format!("https://{}:{}", self.host, self.port);
        // Use the transport's exact source policy. Keep an explicit :443 in
        // the editor, even though the transport elides the HTTPS default.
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

thread_local! {
    // Only present while this thread owns the modal loop. No Rust pointer in a window message.
    static INPUT: Cell<Option<[u16; BUFFER]>> = const { Cell::new(None) };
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
        372,
        221,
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
        [12, 10, 348, 12],
        0,
        "WSUS 地址 / WSUS address     https://wsus.example.com:8531",
    );
    item(
        EDIT,
        ADDRESS,
        [12, 25, 348, 16],
        WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
        "",
    );
    for (id, x, width, caption) in [
        (PROTOCOL, 12, 80, "协议 / Protocol"),
        (HOST, 100, 186, "地址 / Host"),
        (PORT, 294, 66, "端口 / Port"),
    ] {
        item(LABEL, -1, [x, 50, width, 12], 0, caption);
        item(
            EDIT,
            id,
            [x, 64, width, 16],
            WS_BORDER | (ES_READONLY | ES_AUTOHSCROLL) as u32,
            "",
        );
    }
    item(LABEL, HINT, [12, 87, 348, 34], 0, "");
    item(
        LABEL,
        -1,
        [12, 125, 348, 58],
        0,
        "仅使用可信的 WSUS。扫描时不联网。下载时会发送计算机名和客户端 ID。不会自动安装。\r\n\r\n\
         Use a trusted WSUS server. Scans stay offline. Downloads send the computer name and client ID. No updates are installed.",
    );
    item(BUTTON, CLEAR, [12, 191, 74, 18], WS_TABSTOP, "清空 / Clear");
    item(
        BUTTON,
        IDOK,
        [206, 191, 74, 18],
        WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        "应用 / Apply",
    );
    item(
        BUTTON,
        IDCANCEL,
        [286, 191, 74, 18],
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

// SAFETY: Called only by the dialog procedure with a live dialog handle.
unsafe fn refresh(hwnd: HWND) -> Option<String> {
    let mut buffer = [0; BUFFER];
    let len = unsafe { GetDlgItemTextW(hwnd, ADDRESS, buffer.as_mut_ptr(), BUFFER as i32) };
    let input = String::from_utf16(&buffer[..len as usize]).unwrap_or_default();
    let set = |id, value: &str| {
        let wide: Vec<u16> = value.encode_utf16().chain([0]).collect();
        unsafe { SetDlgItemTextW(hwnd, id, wide.as_ptr()) };
    };
    let origin = match Endpoint::parse(&input) {
        Ok(endpoint) => {
            set(PROTOCOL, "https");
            set(HOST, &endpoint.host);
            set(PORT, &endpoint.port.to_string());
            endpoint.origin()
        }
        Err(message) => {
            let empty = input.trim().is_empty();
            set(PROTOCOL, if empty { "https" } else { "" });
            set(HOST, "");
            set(PORT, if empty { DEFAULT_PORT } else { "" });
            Err(if empty { DEFAULTS } else { message })
        }
    };
    set(HINT, origin.as_ref().err().copied().unwrap_or(DEFAULTS));
    unsafe { EnableWindow(GetDlgItem(hwnd, IDOK), origin.is_ok() as i32) };
    origin.ok()
}

unsafe extern "system" fn dialog(hwnd: HWND, msg: u32, wp: WPARAM, _: LPARAM) -> isize {
    // SAFETY: USER32 invokes this procedure synchronously on the dialog thread.
    unsafe {
        let action = match msg {
            WM_INITDIALOG => {
                SendDlgItemMessageW(hwnd, ADDRESS, EM_SETLIMITTEXT, LIMIT + 1, 0);
                if let Some(current) = INPUT.get() {
                    SetDlgItemTextW(hwnd, ADDRESS, current.as_ptr());
                }
                refresh(hwnd);
                SendDlgItemMessageW(hwnd, ADDRESS, EM_SETSEL, 0, -1);
                return 1; // First tab stop is the edit control.
            }
            WM_CLOSE => IDCANCEL,
            WM_COMMAND if (wp & 0xffff) as i32 == ADDRESS && wp >> 16 == EN_CHANGE as usize => {
                refresh(hwnd);
                return 1;
            }
            WM_COMMAND if wp >> 16 == BN_CLICKED as usize => (wp & 0xffff) as i32,
            _ => return 0,
        };
        match action {
            IDOK => {
                let Some(origin) = refresh(hwnd) else {
                    return 1;
                };
                INPUT.set(Some(encode(&origin)));
            }
            IDCANCEL | CLEAR => {}
            _ => return 0,
        }
        EndDialog(hwnd, action as isize);
        1
    }
}

/// Cancel preserves the caller's setting. Clear explicitly returns the empty address.
pub(crate) fn prompt(current: &str) -> Result<Option<String>> {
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
    INPUT.set(Some(encode(current)));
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
    let buffer = INPUT.take().unwrap_or([0; BUFFER]);
    match action as i32 {
        IDCANCEL => Ok(None),
        CLEAR => Ok(Some(String::new())),
        IDOK => {
            let len = buffer.iter().position(|&c| c == 0).unwrap_or(BUFFER);
            ensure!(len <= LIMIT, invalid);
            Ok(Some(String::from_utf16(&buffer[..len]).context(invalid)?))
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
            "http://10.0.0.1:8531",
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
