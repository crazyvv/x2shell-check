//! Review locally detected WSUS fields and fill gaps for this session.
use super::{MIN_FONT, SMALLER_DIALOG, oversized, set, text};
use crate::nemes_local::{RegistrationDraft, RegistrationField};
use anyhow::{Context, Result, ensure};
use std::{cell::RefCell, ptr::null};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{Controls::EM_SETSEL, Input::KeyboardAndMouse::SetFocus, WindowsAndMessaging::*},
};

const FIRST: i32 = 301;
const STATUS: i32 = 341;
const REQUIRED: &str = "请填写本机的实际值。 / Enter this computer’s actual value.";
const TOO_LONG: &str = "内容过长，请核对完整值。 / Entry too long. Check the full value.";
const INVALID_TEXT: &str = "文字无法读取，请重新输入。 / Unreadable text. Enter the value again.";
const LIMIT: usize = 512;

thread_local! {
    // Only the owning UI thread can access the draft. Never expose a Rust
    // pointer in a window message or hold a borrow across a USER32 call.
    static ACTIVE: RefCell<Option<RegistrationDraft>> = const { RefCell::new(None) };
}

fn template(draft: &RegistrationDraft, font_size: u16) -> Vec<u32> {
    const BUTTON: u16 = 0x80;
    const EDIT: u16 = 0x81;
    const LABEL: u16 = 0x82;
    const SS_ETCHEDHORZ: u32 = 0x10;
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
        514,
        307,
        0,
        0,
    ];
    text(&mut words, "本机登记信息 / Local registration details");
    words.push(font_size);
    text(&mut words, "Segoe UI");

    let mut item = |class: u16, id: i32, rect: [u16; 4], flags: u32, caption: &str| {
        words[4] += 1;
        if words.len() % 2 != 0 {
            words.push(0);
        }
        let style = WS_CHILD | WS_VISIBLE | flags;
        words.extend([style as u16, (style >> 16) as u16, 0, 0]);
        words.extend(rect);
        words.extend([id as u16, 0xffff, class]);
        text(&mut words, caption);
        words.push(0);
    };
    item(
        LABEL,
        340,
        [12, 7, 490, 21],
        0,
        "请按本机实际情况补齐缺失项。下载目标与登记无关。自动检测值只读。\r\n\
         Use this computer’s details regardless of the download target. Detected values are read-only.",
    );
    item(LABEL, -1, [12, 30, 490, 1], SS_ETCHEDHORZ, "");
    let mut manual = false;
    for (index, field) in RegistrationField::ALL.into_iter().enumerate() {
        let top = 37 + 25 * index as u16;
        let id = FIRST + index as i32;
        let editable = draft.editable(field);
        manual |= editable;
        item(LABEL, id + 10, [12, top, 112, 23], 0, field.label());
        item(
            EDIT,
            id,
            [131, top + 1, 127, 16],
            WS_TABSTOP
                | WS_BORDER
                | ES_AUTOHSCROLL as u32
                | if editable { 0 } else { ES_READONLY as u32 },
            "",
        );
        item(
            LABEL,
            id + 30,
            [266, top, 37, 23],
            0,
            if editable {
                "补录\r\nManual"
            } else {
                "自动\r\nAuto"
            },
        );
        item(LABEL, id + 20, [310, top, 192, 23], 0, field.hint());
    }
    item(LABEL, -1, [12, 262, 490, 1], SS_ETCHEDHORZ, "");
    item(
        LABEL,
        STATUS,
        [12, 269, 325, 34],
        0,
        if manual {
            "补录仅在本次运行有效。保存时不会联系 WSUS。\r\n\
             Edits last for this session. Saving does not contact WSUS."
        } else {
            "已自动检测全部字段。此窗口不会联系 WSUS。\r\n\
             All fields detected. This window does not contact WSUS."
        },
    );
    item(
        BUTTON,
        IDOK,
        [346, 273, 74, 20],
        WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        if manual {
            "保存 / Save"
        } else {
            "关闭 / Close"
        },
    );
    item(
        BUTTON,
        IDCANCEL,
        [428, 273, 74, 20],
        WS_TABSTOP,
        "取消 / Cancel",
    );

    // Both the DLGTEMPLATE and every DLGITEMTEMPLATE require DWORD alignment.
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

fn decode(units: &[u16]) -> Result<String, &'static str> {
    if units.len() > LIMIT {
        return Err(TOO_LONG);
    }
    String::from_utf16(units).map_err(|_| INVALID_TEXT)
}

unsafe fn read(hwnd: HWND, id: i32) -> Result<String, &'static str> {
    // Read one extra unit plus NUL. A long paste or WM_SETTEXT must fail
    // validation even if its prefix by itself would be a valid value.
    let mut buffer = [0; LIMIT + 2];
    let len = unsafe { GetDlgItemTextW(hwnd, id, buffer.as_mut_ptr(), buffer.len() as i32) };
    decode(&buffer[..len as usize])
}

// Work on a private copy. Neither a failed validation nor Cancel can expose
// a partially updated draft to the WSUS address dialog.
fn validate(
    mut candidate: RegistrationDraft,
    mut input: impl FnMut(i32) -> Result<String, &'static str>,
) -> Result<RegistrationDraft, (usize, &'static str)> {
    for (index, field) in RegistrationField::ALL.into_iter().enumerate() {
        if candidate.editable(field) {
            let value = input(FIRST + index as i32).map_err(|e| (index, e))?;
            if value.trim().is_empty() {
                return Err((index, REQUIRED));
            }
            candidate.set(field, &value).map_err(|e| (index, e))?;
        }
    }
    Ok(candidate)
}

unsafe fn focus(hwnd: HWND, id: i32) {
    unsafe {
        SetFocus(GetDlgItem(hwnd, id));
        if id != IDOK {
            SendDlgItemMessageW(hwnd, id, EM_SETSEL, 0, -1);
        }
    }
}

unsafe extern "system" fn dialog(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    // SAFETY: USER32 invokes this procedure with a live dialog on its owner thread.
    unsafe {
        match msg {
            WM_INITDIALOG => {
                if lp > MIN_FONT as isize && oversized(hwnd) {
                    EndDialog(hwnd, SMALLER_DIALOG);
                    return 1;
                }
                let Some(draft) = ACTIVE.with_borrow(Clone::clone) else {
                    EndDialog(hwnd, -1);
                    return 1;
                };
                let mut first = None;
                for (index, field) in RegistrationField::ALL.into_iter().enumerate() {
                    let id = FIRST + index as i32;
                    let value = draft.value(field);
                    set(hwnd, id, value);
                    if read(hwnd, id).as_deref() != Ok(value) {
                        EndDialog(hwnd, -1);
                        return 1;
                    }
                    if draft.editable(field) && value.is_empty() {
                        first.get_or_insert(id);
                    }
                }
                focus(hwnd, first.unwrap_or(IDOK));
                return 0;
            }
            WM_COMMAND if wp == IDOK as usize => {
                let Some(draft) = ACTIVE.with_borrow(Clone::clone) else {
                    EndDialog(hwnd, -1);
                    return 1;
                };
                match validate(draft, |id| read(hwnd, id)) {
                    Ok(saved) => {
                        ACTIVE.set(Some(saved));
                        EndDialog(hwnd, IDOK as isize);
                    }
                    Err((index, reason)) => {
                        let field = RegistrationField::ALL[index].label().replace("\r\n", " / ");
                        set(
                            hwnd,
                            STATUS,
                            &format!("请检查 / Check    {field}\r\n{reason}"),
                        );
                        focus(hwnd, FIRST + index as i32);
                    }
                }
            }
            WM_CLOSE => {
                EndDialog(hwnd, IDCANCEL as isize);
            }
            WM_COMMAND if wp == IDCANCEL as usize => {
                EndDialog(hwnd, IDCANCEL as isize);
            }
            _ => return 0,
        }
        1
    }
}

pub(super) fn prompt(parent: HWND, draft: &mut RegistrationDraft) -> Result<()> {
    ensure!(
        ACTIVE.with_borrow(Option::is_none),
        "登记窗口已打开 / Registration dialog already open"
    );
    ACTIVE.set(Some(draft.clone()));
    let mut font = 9;
    let result = loop {
        let bytes = template(draft, font);
        // SAFETY: The aligned buffer outlives the modal loop. Its owner is
        // the still-active WSUS address dialog on this thread.
        let result = unsafe {
            DialogBoxIndirectParamW(
                GetModuleHandleW(null()),
                bytes.as_ptr().cast(),
                parent,
                Some(dialog),
                font as isize,
            )
        };
        if result != SMALLER_DIALOG || font == MIN_FONT {
            break result;
        }
        font -= 1;
    };
    let saved = ACTIVE.take();
    match result as i32 {
        IDOK => {
            *draft = saved.context("未保存登记信息 / Registration details unavailable")?;
            Ok(())
        }
        IDCANCEL => Ok(()),
        _ => Err(std::io::Error::last_os_error())
            .context("无法打开登记信息窗口 / Cannot open local registration details"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: [&str; 9] = [
        "host.example.test",
        "10.0.20348",
        "0.0",
        "272",
        "3",
        "7",
        "AMD64",
        "2022-03-04",
        "1512.2611.3032.0",
    ];

    #[test]
    fn manual_fields_are_required_and_validated_in_display_order() {
        let draft = RegistrationDraft::default();
        let enter = |values: [&str; 9]| {
            validate(draft.clone(), |id| Ok(values[(id - FIRST) as usize].into()))
        };
        for index in 0..LOCAL.len() {
            let mut values = LOCAL;
            values[index] = " ";
            assert_eq!(enter(values).err(), Some((index, REQUIRED)));
            values[index] = "!";
            assert_eq!(enter(values).err().map(|e| e.0), Some(index));
        }
        let saved = enter(LOCAL).unwrap();
        for (index, field) in RegistrationField::ALL.into_iter().enumerate() {
            assert_eq!(saved.value(field), LOCAL[index]);
            assert!(draft.value(field).is_empty());
        }
    }

    #[test]
    fn never_validate_a_truncated_or_malformed_paste() {
        let mut prefix = vec![b' ' as u16; LIMIT];
        prefix[0] = b'3' as u16;
        assert_eq!(decode(&prefix).unwrap().trim(), "3");
        prefix.push(b'!' as u16);
        assert_eq!(decode(&prefix), Err(TOO_LONG));
        assert_eq!(decode(&[0xd800]), Err(INVALID_TEXT));
    }
}
