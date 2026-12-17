//! Native modal WSUS prompt shared by the hardware and software renderers.
use anyhow::{Context, Result, ensure};
use std::{cell::Cell, ptr::null};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{EM_SETLIMITTEXT, EM_SETSEL},
        Input::KeyboardAndMouse::GetActiveWindow,
        WindowsAndMessaging::*,
    },
};

const ADDRESS: i32 = 101;
const CLEAR: i32 = 102;
const LIMIT: usize = 320;
const BUFFER: usize = LIMIT + 2; // NUL plus one extra unit to detect overlong WM_SETTEXT.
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
        334,
        173,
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
        [12, 10, 310, 12],
        0,
        "仅本次运行有效 / This session only",
    );
    item(
        EDIT,
        ADDRESS,
        [12, 25, 310, 16],
        WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
        "",
    );
    item(
        LABEL,
        -1,
        [12, 45, 310, 12],
        0,
        "示例 / Example    https://wsus.example.com:8531",
    );
    item(
        LABEL,
        -1,
        [12, 65, 310, 69],
        0,
        "仅填写可信的 WSUS 地址。扫描时会向该地址发送计算机名和客户端 ID。程序只下载更新，不安装。\r\n\r\n\
         Use a trusted WSUS server. Scanning sends the computer name and client ID to this address. Updates are downloaded only and never installed.",
    );
    item(BUTTON, CLEAR, [12, 143, 74, 18], WS_TABSTOP, "清空 / Clear");
    item(
        BUTTON,
        IDOK,
        [168, 143, 74, 18],
        WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        "应用 / Apply",
    );
    item(
        BUTTON,
        IDCANCEL,
        [248, 143, 74, 18],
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

unsafe extern "system" fn dialog(hwnd: HWND, msg: u32, wp: WPARAM, _: LPARAM) -> isize {
    // SAFETY: USER32 invokes this procedure synchronously on the dialog thread.
    unsafe {
        let action = match msg {
            WM_INITDIALOG => {
                SendDlgItemMessageW(hwnd, ADDRESS, EM_SETLIMITTEXT, LIMIT, 0);
                if let Some(current) = INPUT.get() {
                    SetDlgItemTextW(hwnd, ADDRESS, current.as_ptr());
                }
                SendDlgItemMessageW(hwnd, ADDRESS, EM_SETSEL, 0, -1);
                return 1; // First tab stop is the edit control.
            }
            WM_CLOSE => IDCANCEL,
            WM_COMMAND if wp >> 16 == BN_CLICKED as usize => (wp & 0xffff) as i32,
            _ => return 0,
        };
        match action {
            IDOK => {
                let mut buffer = [0; BUFFER];
                GetDlgItemTextW(hwnd, ADDRESS, buffer.as_mut_ptr(), BUFFER as i32);
                INPUT.set(Some(buffer));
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
    let mut initial = [0; BUFFER];
    for (unit, ch) in initial.iter_mut().zip(current.encode_utf16()) {
        *unit = ch;
    }
    INPUT.set(Some(initial));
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
            Ok(Some(
                String::from_utf16(&buffer[..len])
                    .context(invalid)?
                    .trim()
                    .to_owned(),
            ))
        }
        _ => Err(std::io::Error::last_os_error())
            .context("无法打开 WSUS 地址窗口 / Cannot open the WSUS address dialog"),
    }
}
