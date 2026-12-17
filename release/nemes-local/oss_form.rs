//! Local CSV preview for the OSS tab. Only a validated file path and hash
//! cross into the download worker. Signed links never enter the controls.
use super::{BUTTON, EDIT, LABEL, set};
use crate::nemes_local::{WsusOptions, oss_config_summary};
use std::cell::RefCell;
use windows_sys::{
    Win32::{
        Foundation::HWND,
        UI::{
            Controls::{
                Dialogs::{
                    CommDlgExtendedError, GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER,
                    OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_NODEREFERENCELINKS,
                    OFN_NONETWORKBUTTON, OFN_NOTESTFILECREATE, OFN_PATHMUSTEXIST, OPENFILENAMEW,
                },
                EM_SCROLLCARET, EM_SETLIMITTEXT, EM_SETSEL,
            },
            Input::KeyboardAndMouse::EnableWindow,
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

pub(super) const LOAD: i32 = 121;
const GUIDE: i32 = 122;
pub(super) const PATH: i32 = 123;
pub(super) const BROWSE: i32 = 124;
const PREVIEW: i32 = 125;
const NOTICE: i32 = 126;
pub(super) const CONTROLS: &[i32] = &[LOAD, GUIDE, PATH, BROWSE, PREVIEW, NOTICE];
const LIMIT: usize = 32767;
const INITIAL: &str = "选择本机 CSV，或粘贴文件路径后点击“载入”。\r\nChoose a local CSV file or paste its path and select Load.";
const BAD_PATH: &str = "请选择本机磁盘上的 CSV 文件。\r\nChoose a CSV file on a local drive.";

thread_local! {
    // Any path edit invalidates this association, even if the old value is restored.
    static LOADED: RefCell<Option<(String, [u8; 32])>> = const { RefCell::new(None) };
}

pub(super) fn items(mut item: impl FnMut(u16, i32, [u16; 4], u32, &str)) {
    item(
        LABEL,
        GUIDE,
        [12, 9, 366, 43],
        0,
        "补丁清单 / Package list      UTF-8 CSV\r\n\
         每行填写 KB 和完整下载地址。表头为 KB,URL。\r\n\
         Use the header KB,URL and one KB and full download URL per row.",
    );
    item(
        EDIT,
        PATH,
        [12, 49, 366, 17],
        WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
        "",
    );
    item(
        BUTTON,
        BROWSE,
        [12, 72, 151, 20],
        WS_TABSTOP,
        "选择 CSV… / Choose CSV…",
    );
    item(BUTTON, LOAD, [168, 72, 95, 20], WS_TABSTOP, "载入 / Load");
    item(
        EDIT,
        PREVIEW,
        [12, 100, 366, 121],
        WS_TABSTOP | WS_BORDER | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
        INITIAL,
    );
    item(
        LABEL,
        NOTICE,
        [12, 228, 366, 65],
        0,
        "应用前请核对下载主机。HTTP 明文传输，程序仍核验摘要和微软签名。\r\n\
         扫描后选择“下载缺项”，按本机系统匹配 KB 和前置包。\r\n\
         载入清单不联网，OSS 不发送 WSUS 登记信息。\r\n\
         Check the hosts before applying. HTTP is unencrypted. Digests and Microsoft\r\n\
         signatures are still checked. After scanning, select Download missing to match\r\n\
         local KBs and prerequisites. Loading is offline. OSS sends no WSUS registration.",
    );
}

pub(super) fn clear() {
    LOADED.take();
}

pub(super) fn selection() -> Option<(String, WsusOptions)> {
    LOADED.with_borrow(|entry| {
        let (path, hash) = entry.as_ref()?;
        Some((
            path.clone(),
            WsusOptions {
                oss: true,
                oss_hash: *hash,
                ..Default::default()
            },
        ))
    })
}

fn local_csv(path: &str) -> bool {
    matches!(path.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic())
        && path.encode_utf16().count() <= LIMIT
        && !path.chars().any(char::is_control)
        && path.to_ascii_lowercase().ends_with(".csv")
}

pub(super) unsafe fn edited(hwnd: HWND) {
    clear();
    unsafe {
        EnableWindow(GetDlgItem(hwnd, IDOK), 0);
        set(hwnd, PREVIEW, INITIAL);
    }
}

pub(super) unsafe fn load(hwnd: HWND) {
    clear();
    let mut buffer = vec![0; LIMIT + 2];
    let n = unsafe { GetDlgItemTextW(hwnd, PATH, buffer.as_mut_ptr(), buffer.len() as i32) };
    let path = String::from_utf16(&buffer[..n as usize]).unwrap_or_default();
    // The transfer module separately checks drive type, file size and path safety.
    let text = if !local_csv(&path) {
        BAD_PATH.to_owned()
    } else {
        match oss_config_summary(&path) {
            Ok((summary, digest)) => {
                LOADED.replace(Some((path, digest)));
                summary
            }
            Err(error) => error.to_string(),
        }
    };
    unsafe {
        set(
            hwnd,
            PREVIEW,
            &text.replace("\r\n", "\n").replace('\n', "\r\n"),
        );
        SendDlgItemMessageW(hwnd, PREVIEW, EM_SETSEL, 0, 0);
        SendDlgItemMessageW(hwnd, PREVIEW, EM_SCROLLCARET, 0, 0);
        EnableWindow(
            GetDlgItem(hwnd, IDOK),
            LOADED.with_borrow(Option::is_some) as i32,
        );
    }
}

pub(super) unsafe fn init(hwnd: HWND, path: &str) {
    unsafe {
        SendDlgItemMessageW(hwnd, PATH, EM_SETLIMITTEXT, LIMIT + 1, 0);
        if !path.is_empty() {
            set(hwnd, PATH, path);
            load(hwnd);
        }
    }
}

pub(super) unsafe fn browse(hwnd: HWND) {
    let mut buffer = vec![0u16; LIMIT + 1];
    let filter: Vec<u16> = "CSV 文件 / CSV files (*.csv)\0*.csv\0\0"
        .encode_utf16()
        .collect();
    let mut dialog = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: hwnd,
        lpstrFilter: filter.as_ptr(),
        nFilterIndex: 1,
        lpstrTitle: w!("选择补丁清单 / Choose package list"),
        lpstrFile: buffer.as_mut_ptr(),
        nMaxFile: buffer.len() as u32,
        Flags: OFN_EXPLORER
            | OFN_NOCHANGEDIR
            | OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_DONTADDTORECENT
            | OFN_NONETWORKBUTTON
            | OFN_HIDEREADONLY
            | OFN_NODEREFERENCELINKS
            | OFN_NOTESTFILECREATE,
        ..Default::default()
    };
    // SAFETY: The dialog is modal. The filter, path buffer and owner all outlive the call.
    unsafe {
        if GetOpenFileNameW(&mut dialog) != 0 {
            if SetDlgItemTextW(hwnd, PATH, buffer.as_ptr()) != 0 {
                load(hwnd);
                return;
            }
        } else if CommDlgExtendedError() == 0 {
            return; // Cancel keeps the previous preview.
        }
        edited(hwnd);
        set(
            hwnd,
            PREVIEW,
            "无法打开清单，请粘贴文件路径。\r\nCannot open the file picker. Paste the file path.",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_local_csv_paths_can_reach_the_loader() {
        assert!(local_csv(r"C:\本机 自查\清单.CSV"));
        for path in [
            r"\\server\share\file.csv",
            r"\\?\C:\file.csv",
            r"C:file.csv",
            "https://example.test/file.csv",
            "mapping.csv",
            r"C:\file.csv.exe",
        ] {
            assert!(!local_csv(path));
        }
    }

    #[test]
    fn applying_oss_cannot_inherit_wsus_grants_and_edits_revoke_the_preview() {
        let path = r"C:\patches.csv";
        LOADED.replace(Some((path.into(), [42; 32])));
        let (saved, settings) = selection().unwrap();
        assert_eq!(saved, path);
        assert_eq!(
            settings,
            WsusOptions {
                oss: true,
                oss_hash: [42; 32],
                ..Default::default()
            }
        );
        clear();
        assert!(selection().is_none());
    }
}
