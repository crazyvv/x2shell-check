//! Shared native package picker. Only a confirmed choice leaves the modal loop.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    ptr::null,
    rc::Rc,
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{BST_CHECKED, BST_UNCHECKED, CheckDlgButton, IsDlgButtonChecked},
        Input::KeyboardAndMouse::{EnableWindow, GetActiveWindow},
        WindowsAndMessaging::*,
    },
};

#[derive(Clone)]
pub(crate) struct Group {
    pub label: String,
    pub items: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Choice {
    Plan,
    Manual(usize, Vec<usize>),
}

const SYSTEM: i32 = 201;
const MISSING: i32 = 202;
const FIRST: i32 = 210;
const ROWS: usize = 5;

/// Identify a catalog group before a scan. The two local registry reads use
/// the same 64-bit HKLM view as the scanner. Never infer product from a build
/// number alone: for example, both Server 2025 and Windows 11 use build 26100.
pub(crate) fn local_target() -> Option<Value> {
    let build = crate::nemes_local::reg_string(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    )?;
    let product = crate::nemes_local::reg_string(
        r"SYSTEM\CurrentControlSet\Control\ProductOptions",
        "ProductType",
    )?;
    parse_target(&build, &product)
}

fn parse_target(build: &str, product: &str) -> Option<Value> {
    let build = build.parse::<u32>().ok().filter(|&n| n != 0)?;
    let product_type = match product.to_ascii_lowercase().as_str() {
        "winnt" => 1,
        "lanmannt" => 2,
        "servernt" => 3,
        _ => return None,
    };
    Some(json!({"Build":build, "ProductType":product_type}))
}

struct Picker {
    groups: Vec<Group>,
    displayed: Cell<usize>,
    choice: Cell<Option<Choice>>,
}

thread_local! {
    // Native calls can dispatch nested messages. No RefCell borrow spans a call to USER32.
    static ACTIVE: RefCell<Option<Rc<Picker>>> = const { RefCell::new(None) };
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

// Standard DLGTEMPLATE in dialog units. Put the system selector first in tab
// order, even when there is also a local plan above it.
fn template(plan: Option<&str>) -> Vec<u32> {
    const BUTTON: u16 = 0x80;
    const LABEL: u16 = 0x82;
    const COMBO: u16 = 0x85;
    let top = if plan.is_some() { 48 } else { 0 };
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
        392,
        top + 218,
        0,
        0,
    ];
    words.extend(wide("下载补丁 / Download patches"));
    words.push(9);
    words.extend(wide("Segoe UI"));

    let mut item = |kind: u16, id: i32, rect: [u16; 4], flags: u32, caption: &str| {
        words[4] += 1;
        if words.len() % 2 != 0 {
            words.push(0);
        }
        let style = WS_CHILD | WS_VISIBLE | flags;
        words.extend([style as u16, (style >> 16) as u16, 0, 0]);
        words.extend(rect);
        words.extend([id as u16, 0xffff, kind]);
        words.extend(wide(caption));
        words.push(0);
    };

    item(
        LABEL,
        -1,
        [12, top + 10, 368, 12],
        0,
        "手动选包 · 目标系统 / Select packages by target system    (x64)",
    );
    item(
        COMBO,
        SYSTEM,
        [12, top + 25, 368, 125],
        WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
        "",
    );
    for row in 0..ROWS {
        item(
            BUTTON,
            FIRST + row as i32,
            [12, top + 48 + 16 * row as u16, 368, 14],
            WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            "",
        );
    }
    item(
        LABEL,
        -1,
        [12, top + 132, 368, 49],
        0,
        "本机推荐只匹配系统版本，可切换到其他系统。请单独勾选需要的 KB 和前置包。\r\n\
         选包不会安装补丁或重启。\r\n\
         The recommendation matches your OS only. You can switch targets.\r\n\
         Choose KBs and prerequisites individually. No installation or reboot.",
    );
    item(
        BUTTON,
        IDOK,
        [154, top + 186, 138, 20],
        WS_TABSTOP | WS_DISABLED,
        "下载所选 / Download selected",
    );
    if let Some(kbs) = plan {
        item(
            BUTTON,
            -1,
            [10, 5, 372, 42],
            BS_GROUPBOX as u32,
            "本机缺项和必要前置包 / Missing updates and required prerequisites",
        );
        item(LABEL, -1, [18, 21, 214, 22], 0, kbs);
        item(
            BUTTON,
            MISSING,
            [235, 19, 138, 20],
            WS_TABSTOP,
            "下载缺项 / Download missing",
        );
    }
    item(
        BUTTON,
        IDCANCEL,
        [300, top + 186, 80, 20],
        WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        "取消 / Cancel",
    );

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

impl Picker {
    fn new(mut groups: Vec<Group>, preferred: Option<usize>) -> Self {
        let initial = if let Some(index) = preferred.filter(|&i| i < groups.len()) {
            groups[index]
                .label
                .push_str("   ·   本机推荐 / Recommended");
            index
        } else {
            // Append an empty row to preserve every original catalog index.
            // Its empty item list disables confirmation until a real choice.
            let index = groups.len();
            groups.push(Group {
                label: "请选择系统 / Select a system".into(),
                items: Vec::new(),
            });
            index
        };
        Self {
            groups,
            displayed: Cell::new(initial),
            choice: Cell::new(None),
        }
    }

    // Always bind the returned indices to the group actually displayed. Never
    // carry a check mark across systems or accept a hidden checkbox.
    fn selection(&self, index: usize, mut checked: impl FnMut(usize) -> bool) -> Option<Choice> {
        if index != self.displayed.get() {
            return None;
        }
        let count = self.groups.get(index)?.items.len();
        let rows: Vec<_> = (0..count).filter(|&row| checked(row)).collect();
        (!rows.is_empty()).then_some(Choice::Manual(index, rows))
    }

    unsafe fn populate(&self, hwnd: HWND, index: usize) -> bool {
        let Some(group) = self.groups.get(index) else {
            return false;
        };
        // SAFETY: All controls belong to this live dialog and receive synchronous messages.
        unsafe {
            self.displayed.set(usize::MAX);
            EnableWindow(GetDlgItem(hwnd, IDOK), 0);
            for row in 0..ROWS {
                let id = FIRST + row as i32;
                if CheckDlgButton(hwnd, id, BST_UNCHECKED) == 0 {
                    return false;
                }
                if let Some(label) = group.items.get(row) {
                    if SetDlgItemTextW(hwnd, id, wide(label).as_ptr()) == 0 {
                        return false;
                    }
                    ShowWindow(GetDlgItem(hwnd, id), SW_SHOW);
                } else {
                    ShowWindow(GetDlgItem(hwnd, id), SW_HIDE);
                }
            }
        }
        self.displayed.set(index);
        true
    }
}

unsafe extern "system" fn dialog(hwnd: HWND, msg: u32, wp: WPARAM, _: LPARAM) -> isize {
    let Some(picker) = ACTIVE.with_borrow(Clone::clone) else {
        return 0;
    };
    // SAFETY: USER32 passes the live dialog and runs the procedure on the owning thread.
    unsafe {
        let group = || SendDlgItemMessageW(hwnd, SYSTEM, CB_GETCURSEL, 0, 0) as usize;
        let id = match msg {
            WM_INITDIALOG => {
                let initial = picker.displayed.get();
                let populated = picker.groups.iter().enumerate().all(|(index, entry)| {
                    SendDlgItemMessageW(
                        hwnd,
                        SYSTEM,
                        CB_ADDSTRING,
                        0,
                        wide(&entry.label).as_ptr() as LPARAM,
                    ) == index as isize
                });
                if !populated
                    || SendDlgItemMessageW(hwnd, SYSTEM, CB_SETCURSEL, initial, 0)
                        != initial as isize
                    || !picker.populate(hwnd, initial)
                {
                    EndDialog(hwnd, -1);
                }
                return 1;
            }
            WM_CLOSE => IDCANCEL,
            WM_COMMAND if wp as u16 == SYSTEM as u16 && wp >> 16 == CBN_SELCHANGE as usize => {
                if !picker.populate(hwnd, group()) {
                    EndDialog(hwnd, -1);
                }
                return 1;
            }
            WM_COMMAND if wp >> 16 == BN_CLICKED as usize => (wp & 0xffff) as i32,
            _ => return 0,
        };
        let selected = || {
            picker.selection(group(), |row| {
                IsDlgButtonChecked(hwnd, FIRST + row as i32) == BST_CHECKED
            })
        };
        let choice = match id {
            IDCANCEL => None,
            MISSING if !GetDlgItem(hwnd, MISSING).is_null() => Some(Choice::Plan),
            IDOK => {
                let Some(choice) = selected() else { return 1 };
                Some(choice)
            }
            n if (FIRST..FIRST + ROWS as i32).contains(&n) => {
                EnableWindow(GetDlgItem(hwnd, IDOK), selected().is_some() as i32);
                return 1;
            }
            _ => return 0,
        };
        picker.choice.set(choice);
        EndDialog(hwnd, id as isize);
        1
    }
}

pub(crate) fn prompt(
    groups: &[Group],
    preferred: Option<usize>,
    plan: Option<&str>,
) -> Result<Option<Choice>> {
    ensure!(
        !groups.is_empty() && groups.iter().all(|g| (1..=ROWS).contains(&g.items.len())),
        "补丁目录不可用 / Package catalog unavailable"
    );
    if ACTIVE.with_borrow(Option::is_some) {
        return Ok(None);
    }
    let picker = Rc::new(Picker::new(groups.to_vec(), preferred));
    let bytes = template(plan.filter(|s| !s.trim().is_empty()));
    ACTIVE.set(Some(picker.clone()));
    // SAFETY: The DWORD-aligned template and thread-local catalog live through
    // the complete modal call. No Rust pointer crosses the message boundary.
    let action = unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            bytes.as_ptr().cast(),
            GetActiveWindow(),
            Some(dialog),
            0,
        )
    };
    ACTIVE.take();
    match action as i32 {
        IDCANCEL => Ok(None),
        IDOK | MISSING => Ok(picker.choice.take()),
        _ => Err(std::io::Error::last_os_error())
            .context("无法打开选包窗口 / Cannot open the package picker"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_target_requires_a_known_product_and_build() {
        for (name, kind) in [
            ("WinNT", 1),
            ("LanmanNT", 2),
            ("ServerNT", 3),
            ("SERVERNT", 3),
        ] {
            assert_eq!(
                parse_target("26100", name),
                Some(json!({"Build":26100, "ProductType":kind}))
            );
        }
        for (build, product) in [
            ("", "WinNT"),
            ("0", "ServerNT"),
            ("bogus", "ServerNT"),
            ("26100", ""),
            ("26100", "unrecognized"),
        ] {
            assert!(parse_target(build, product).is_none());
        }
    }

    #[test]
    fn recommended_group_is_marked_without_selecting_any_packages() {
        let groups = vec![
            Group {
                label: "Windows 11".into(),
                items: vec!["Client".into()],
            },
            Group {
                label: "Windows Server 2025".into(),
                items: vec!["Server".into()],
            },
        ];
        let picker = Picker::new(groups.clone(), Some(1));
        assert_eq!(picker.displayed.get(), 1);
        assert_eq!(picker.groups[0].label, groups[0].label);
        assert!(picker.groups[1].label.contains("本机推荐 / Recommended"));
        assert_eq!(picker.selection(1, |_| false), None);
        for preferred in [None, Some(2)] {
            let picker = Picker::new(groups.clone(), preferred);
            let index = picker.displayed.get();
            assert_eq!(picker.groups[index].label, "请选择系统 / Select a system");
            assert!(picker.groups[index].items.is_empty());
            assert!(picker.selection(index, |_| true).is_none());
            picker.displayed.set(0);
            assert_eq!(
                picker.selection(0, |_| true),
                Some(Choice::Manual(0, vec![0]))
            );
        }
    }

    #[test]
    fn selection_is_explicit_and_scoped_to_the_displayed_group() {
        let picker = Picker {
            groups: vec![Group {
                label: "server".into(),
                items: vec![String::new(); 3],
            }],
            displayed: Cell::new(0),
            choice: Cell::new(None),
        };
        assert_eq!(picker.selection(0, |_| false), None);
        assert_eq!(picker.selection(0, |row| row > 2), None);
        assert_eq!(picker.selection(1, |_| true), None);
        assert_eq!(
            picker.selection(0, |row| row != 1),
            Some(Choice::Manual(0, vec![0, 2]))
        );
        picker.displayed.set(usize::MAX);
        assert_eq!(picker.selection(0, |_| true), None);
    }

    #[test]
    fn manual_controls_are_present_with_or_without_a_local_plan() {
        let without = template(None);
        let with = template(Some("KB5143584"));
        assert_eq!(without[2] & 0xffff, ROWS as u32 + 5);
        assert_eq!(with[2] & 0xffff, (without[2] & 0xffff) + 3);
    }
}
