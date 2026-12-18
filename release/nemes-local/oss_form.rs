//! Local CSV preview for the OSS tab. Only a validated file path and hash
//! cross into the download worker. Signed links never enter the controls.
use super::{BUTTON, EDIT, LABEL, set};
use crate::nemes_local::{WsusOptions, oss_config_summary};
use anyhow::{Context, Result};
use std::{cell::RefCell, fs, io, path::Path};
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
const INITIAL: &str = "所有系统可共用一份 CSV。Arch 也可写作 Architecture，旧表头仍有效。\r\n\
    Use one CSV for all systems. Arch or Architecture is optional. Older headers still work.\r\n\
    启动时自动读取程序旁的 oss-packages.csv，也可在此选择其他文件。\r\n\
    Place oss-packages.csv beside the EXE for automatic loading, or choose a file.\r\n\
    示例 / Template     oss-packages.example.csv\r\n\
    请将示例中的主备地址替换为实际 HTTP 或 HTTPS 地址。\r\n\
    Replace the sample URLs with your own HTTP or HTTPS links.\r\n\
    如需区分系统，请同时填写 Build 和 Product（Server 或 Client）。\r\n\
    To target a system, fill in both Build and Product (Server or Client).\r\n\
    OSS 不发送 WSUS 登记信息。 / OSS sends no WSUS registration data.";
const BAD_PATH: &str = "请选择本机磁盘上的 CSV 文件。\r\nChoose a CSV file on a local drive.";

const CONFIG: &str = "oss-packages.csv";
const CHOOSE_FILE: &str = "请在下载配置中选择 CSV。 / Choose a CSV in Download settings.";

fn oss_settings(hash: [u8; 32]) -> WsusOptions {
    WsusOptions {
        oss: true,
        oss_hash: hash,
        ..Default::default()
    }
}

fn read_startup_csv(exe: &Path) -> Result<Option<(String, WsusOptions)>> {
    let exe = crate::nemes_local::safe_path(exe, false)?;
    let dir = exe.parent().context(BAD_PATH)?;
    let path = dir.join(CONFIG);
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    // Same validation and SHA-256 pin as an explicit selection. No requests,
    // persisted settings or transfer of file paths from the launching process.
    let path = path.to_str().context(BAD_PATH)?;
    let (_, hash) = oss_config_summary(path)?;
    Ok(Some((path.to_owned(), oss_settings(hash))))
}

pub(crate) fn initial_downloads() -> (String, WsusOptions, String) {
    match std::env::current_exe()
        .context(BAD_PATH)
        .and_then(|exe| read_startup_csv(&exe))
    {
        Ok(Some((path, settings))) => (path, settings, String::new()),
        Ok(None) => Default::default(),
        Err(error) => (
            String::new(),
            WsusOptions::default(),
            format!("CSV 未自动载入 / CSV not loaded. {error} {CHOOSE_FILE}"),
        ),
    }
}

thread_local! {
    // Any path edit invalidates this association, even if the old value is restored.
    static LOADED: RefCell<Option<(String, [u8; 32])>> = const { RefCell::new(None) };
}

pub(super) fn items(mut item: impl FnMut(u16, i32, [u16; 4], u32, &str)) {
    item(
        LABEL,
        GUIDE,
        [12, 7, 366, 61],
        0,
        "UTF-8 CSV    KB,Arch,URL,URL2    或 / or    KB,Arch,URL,URL2,Build,Product\r\n\
         A  KB      B  架构 / Arch      C  主地址 / URL (URL1)      D  备用地址 / URL2\r\n\
         同一 KB 分架构填写，仅匹配 x64 或空值。主备填同一文件的完整网址，URL2 可留空。\r\n\
         Split a KB by Arch (x64, x86, ARM64). Only x64 or unspecified entries match.\r\n\
         CAB / MSU / EXE    Use full URLs for the same file. URL2 is optional.",
    );
    item(
        EDIT,
        PATH,
        [12, 71, 366, 17],
        WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
        "",
    );
    item(
        BUTTON,
        BROWSE,
        [12, 94, 151, 20],
        WS_TABSTOP,
        "选择 CSV… / Choose CSV…",
    );
    item(BUTTON, LOAD, [168, 94, 95, 20], WS_TABSTOP, "载入 / Load");
    item(
        EDIT,
        PREVIEW,
        [12, 122, 366, 94],
        WS_TABSTOP | WS_BORDER | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
        INITIAL,
    );
    item(
        LABEL,
        NOTICE,
        [12, 221, 366, 72],
        0,
        "请核对主备主机。HTTP 明文传输，仍核验摘要和微软签名。\r\n\
         网络故障时可切换到备用地址。校验失败时停止下载。\r\n\
         离线载入。扫描后点“下载缺项”，按本机缺失的 KB 和前置包匹配网址。\r\n\
         Check both hosts. HTTP is unencrypted. Digests and signatures are checked.\r\n\
         Network errors may trigger URL2. Failed verification stops the download.\r\n\
         Load offline. Download missing matches URLs for missing KBs and prerequisites.",
    );
}

pub(super) fn clear() {
    LOADED.take();
}

pub(super) fn selection() -> Option<(String, WsusOptions)> {
    LOADED.with_borrow(|entry| {
        let (path, hash) = entry.as_ref()?;
        Some((path.clone(), oss_settings(*hash)))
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

    const CSV: &str = "KB,URL,URL2\r\nkb5134638,https://patches.example.test/KB5134638.msu,\r\n";

    #[test]
    fn startup_only_loads_the_fixed_name_beside_the_executable() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let exe = dir.path().join("IIS-check.exe");
        fs::write(&exe, b"fixture")?;
        assert!(read_startup_csv(&exe)?.is_none());
        for name in ["fleet.CSV", "oss-packages.example.csv", "summary.csv"] {
            fs::write(dir.path().join(name), CSV)?;
            assert!(read_startup_csv(&exe)?.is_none());
        }
        let config = dir.path().join(CONFIG);
        fs::write(&config, CSV)?;
        let (path, settings) = read_startup_csv(&exe)?.unwrap();
        assert_eq!(Path::new(&path), config);
        assert!(settings.oss);
        assert_eq!(settings.oss_hash, oss_config_summary(&path)?.1);
        fs::write(&config, CSV.replace("patches.", "backup."))?;
        let (_, updated) = read_startup_csv(&exe)?.unwrap();
        assert_ne!(updated.oss_hash, settings.oss_hash);
        Ok(())
    }

    #[test]
    fn invalid_startup_config_never_falls_back_to_another_csv() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let exe = dir.path().join("IIS-check.exe");
        fs::write(&exe, b"fixture")?;
        fs::write(dir.path().join("custom.csv"), CSV)?;
        fs::write(dir.path().join(CONFIG), "bad header")?;
        assert!(read_startup_csv(&exe).is_err());
        Ok(())
    }

    #[test]
    fn csv_guide_matches_the_template_and_the_preview_remains_scrollable() {
        assert!(INITIAL.contains("共用一份 CSV") && INITIAL.contains("one CSV for all systems"));
        let header = include_str!("oss-packages.example.csv")
            .lines()
            .next()
            .unwrap();
        assert_eq!(header, "KB,Arch,URL,URL2");
        assert!(INITIAL.contains("Architecture"));
        let mut controls = Vec::new();
        items(|_, id, [_, top, _, height], style, caption| {
            controls.push(id);
            assert!(top + height <= 297); // The shared footer starts here.
            match id {
                GUIDE => {
                    assert!(caption.split_whitespace().any(|part| part == header));
                    assert!(
                        caption.contains("KB,Arch,URL,URL2,Build,Product")
                            && caption.contains("URL1")
                    );
                    assert!(caption.contains("可留空") && caption.contains("optional"));
                    assert!(caption.contains("同一 KB") && caption.contains("x64, x86, ARM64"));
                    assert!(caption.lines().count() * 12 <= usize::from(height));
                }
                NOTICE => {
                    assert!(caption.contains("下载缺项") && caption.contains("Download missing"));
                }
                PREVIEW => {
                    for flag in [
                        WS_TABSTOP,
                        WS_VSCROLL,
                        ES_MULTILINE as u32,
                        ES_READONLY as u32,
                    ] {
                        assert_ne!(style & flag, 0);
                    }
                }
                _ => {}
            }
        });
        controls.sort_unstable();
        assert_eq!(controls, CONTROLS);
    }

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
