//! Shared native package picker. Only a confirmed choice leaves the modal loop.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    ptr::null,
    rc::Rc,
    sync::{
        Arc, Weak,
        mpsc::{self, Receiver, Sender, TryRecvError},
    },
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{
            BST_CHECKED, BST_UNCHECKED, CheckDlgButton, EM_SCROLLCARET, EM_SETSEL,
            IsDlgButtonChecked,
        },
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

// This opt-in belongs to exactly one confirmed request, never a saved endpoint.
pub(crate) struct Confirmed {
    pub choice: Choice,
    pub allow_cab: bool,
}

const SYSTEM: i32 = 201;
const MISSING: i32 = 202;
const QUERY: i32 = 203;
const RESULT: i32 = 204;
const BASELINE: i32 = 205;
const ALLOW_CAB: i32 = 207;
const POLL: usize = 1;
const SMALLER_DIALOG: isize = 206;
const MIN_FONT: u16 = 6;
const QUERY_TEXT: &str = "实时查询 WSUS / Query WSUS";
const NOT_QUERIED: &str = "尚未查询。点击“实时查询 WSUS”查看所选系统各 KB 的可用性。\r\nNot queried. Select Query WSUS to check every KB for this target.";
const QUERY_FAILED: &str = "查询线程不可用，请重试。 / Query unavailable. Please retry.";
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

type Lookup = Arc<dyn Fn(usize) -> String + Send + Sync>;

struct Job {
    index: usize,
    valid: Weak<()>,
    reply: Sender<String>,
}

struct Pending {
    index: usize,
    _lifetime: Arc<()>,
    receiver: Receiver<String>,
}

// At most one live lookup per dialog. An explicit target change drops
// the old reply channel, even for A → B → A. Skip superseded queued jobs.
// The worker never receives a window handle or any download capability.
#[derive(Default)]
struct Queries {
    worker: Option<Sender<Job>>,
    pending: Option<Pending>,
}

impl Queries {
    fn start(&mut self, index: usize, lookup: Lookup) -> Result<()> {
        ensure!(self.pending.is_none(), "已在查询 / Query in progress");
        if self.worker.is_none() {
            let (sender, jobs) = mpsc::channel::<Job>();
            std::thread::Builder::new()
                .name("wsus-catalog".into())
                .spawn(move || {
                    while let Ok(job) = jobs.recv() {
                        if job.valid.upgrade().is_some() {
                            let _ = job.reply.send(lookup(job.index));
                        }
                    }
                })?;
            self.worker = Some(sender);
        }
        let (reply, receiver) = mpsc::channel();
        let token = Arc::new(());
        let job = Job {
            index,
            valid: Arc::downgrade(&token),
            reply,
        };
        if self.worker.as_ref().is_none_or(|tx| tx.send(job).is_err()) {
            self.worker = None;
            anyhow::bail!(QUERY_FAILED);
        }
        self.pending = Some(Pending {
            index,
            _lifetime: token,
            receiver,
        });
        Ok(())
    }

    fn poll(&mut self) -> Option<(usize, String)> {
        let response = match self.pending.as_ref()?.receiver.try_recv() {
            Ok(text) => text,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => {
                self.worker = None;
                QUERY_FAILED.to_owned()
            }
        };
        Some((self.pending.take()?.index, response))
    }
}

struct Picker {
    groups: Vec<Group>,
    displayed: Cell<usize>,
    choice: Cell<Option<Confirmed>>,
    lookup: Lookup,
    queries: RefCell<Queries>,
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
fn template(plan: Option<&str>, font_size: u16) -> Vec<u32> {
    const EDIT: u16 = 0x81;
    const BUTTON: u16 = 0x80;
    const LABEL: u16 = 0x82;
    const COMBO: u16 = 0x85;
    let top = if plan.is_some() { 42 } else { 0 };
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
        404,
        top + 264,
        0,
        0,
    ];
    words.extend(wide("下载补丁 / Download patches"));
    words.push(font_size);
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
        [10, top + 6, 384, 12],
        0,
        "目标系统 / Target system    (x64)       本机推荐仅匹配系统 / OS match only",
    );
    item(
        COMBO,
        SYSTEM,
        [10, top + 20, 384, 125],
        WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
        "",
    );
    item(
        LABEL,
        BASELINE,
        [10, top + 39, 384, 12],
        0,
        "内置离线基线 / Built-in offline baseline   ·   MSU 大小 / MSU size",
    );
    for row in 0..ROWS {
        item(
            BUTTON,
            FIRST + row as i32,
            [10, top + 52 + 14 * row as u16, 384, 13],
            WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            "",
        );
    }
    item(
        BUTTON,
        QUERY,
        [10, top + 125, 137, 20],
        WS_TABSTOP,
        QUERY_TEXT,
    );
    item(
        LABEL,
        -1,
        [153, top + 124, 241, 23],
        0,
        "查询不下载。下载时重新查询，不安装或重启。\r\nCheck only. Download rechecks WSUS. No install or reboot.",
    );
    item(
        EDIT,
        RESULT,
        [10, top + 149, 384, 63],
        WS_TABSTOP | WS_BORDER | WS_VSCROLL | (ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY) as u32,
        NOT_QUERIED,
    );
    item(
        BUTTON,
        ALLOW_CAB,
        [10, top + 216, 384, 14],
        WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        "无 MSU 时允许 CAB 备包 / Allow CAB staging if no MSU   ·   仅本次 / This request only",
    );
    item(
        LABEL,
        -1,
        [10, top + 234, 155, 24],
        0,
        "请单独勾选前置包。\r\nSelect prerequisites separately.",
    );
    item(
        BUTTON,
        IDOK,
        [169, top + 234, 139, 21],
        WS_TABSTOP | WS_DISABLED,
        "下载所选 / Download selected",
    );
    if let Some(kbs) = plan {
        item(
            BUTTON,
            -1,
            [10, 3, 384, 38],
            BS_GROUPBOX as u32,
            "本机缺项和必要前置包 / Missing updates and required prerequisites",
        );
        item(LABEL, -1, [18, 16, 222, 22], 0, kbs);
        item(
            BUTTON,
            MISSING,
            [247, 15, 138, 20],
            WS_TABSTOP,
            "下载缺项 / Download missing",
        );
    }
    item(
        BUTTON,
        IDCANCEL,
        [314, top + 234, 80, 21],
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
    fn new(mut groups: Vec<Group>, preferred: Option<usize>, lookup: Lookup) -> Self {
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
            lookup,
            queries: RefCell::default(),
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

    fn can_query(&self, index: usize) -> bool {
        self.displayed.get() == index
            && self
                .groups
                .get(index)
                .is_some_and(|group| !group.items.is_empty())
            && self.queries.borrow().pending.is_none()
    }

    unsafe fn query(&self, hwnd: HWND, index: usize) {
        if !self.can_query(index) {
            return;
        }
        // Reserve a timer first. No RefCell borrow crosses a USER32 call.
        unsafe {
            if SetTimer(hwnd, POLL, 120, None) == 0 {
                show_result(hwnd, QUERY_FAILED);
                return;
            }
            let started = self.queries.borrow_mut().start(index, self.lookup.clone());
            if started.is_err() {
                KillTimer(hwnd, POLL);
                show_result(hwnd, QUERY_FAILED);
                return;
            }
            EnableWindow(GetDlgItem(hwnd, QUERY), 0);
            show_result(
                hwnd,
                "正在查询所选系统的 KB… / Checking this target on WSUS…",
            );
        }
    }

    unsafe fn populate(&self, hwnd: HWND, index: usize) -> bool {
        let Some(group) = self.groups.get(index) else {
            return false;
        };
        // SAFETY: All controls belong to this live dialog and receive synchronous messages.
        unsafe {
            self.displayed.set(usize::MAX);
            self.queries.borrow_mut().pending = None;
            KillTimer(hwnd, POLL);
            EnableWindow(GetDlgItem(hwnd, QUERY), (!group.items.is_empty()) as i32);
            show_result(
                hwnd,
                if group.items.is_empty() {
                    "请先选择目标系统。 / Select a target system first."
                } else {
                    NOT_QUERIED
                },
            );
            EnableWindow(GetDlgItem(hwnd, IDOK), 0);
            // Fresh dialog or target switch: downloads default to MSU only.
            if CheckDlgButton(hwnd, ALLOW_CAB, BST_UNCHECKED) == 0 {
                return false;
            }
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

unsafe fn confirmed(hwnd: HWND, choice: Choice) -> Confirmed {
    Confirmed {
        choice,
        // Both manual and missing-package buttons follow the same opt-in.
        allow_cab: unsafe { IsDlgButtonChecked(hwnd, ALLOW_CAB) == BST_CHECKED },
    }
}

unsafe fn show_result(hwnd: HWND, value: &str) {
    let text = value.replace("\r\n", "\n").replace('\n', "\r\n");
    unsafe {
        SetDlgItemTextW(hwnd, RESULT, wide(&text).as_ptr());
        SendDlgItemMessageW(hwnd, RESULT, EM_SETSEL, 0, 0);
        SendDlgItemMessageW(hwnd, RESULT, EM_SCROLLCARET, 0, 0);
    }
}

unsafe extern "system" fn dialog(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    let Some(picker) = ACTIVE.with_borrow(Clone::clone) else {
        return 0;
    };
    // SAFETY: USER32 passes the live dialog and runs the procedure on the owning thread.
    unsafe {
        let group = || SendDlgItemMessageW(hwnd, SYSTEM, CB_GETCURSEL, 0, 0) as usize;
        let id = match msg {
            WM_INITDIALOG => {
                if lp > MIN_FONT as isize && crate::address::oversized(hwnd) {
                    EndDialog(hwnd, SMALLER_DIALOG);
                    return 1;
                }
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
            WM_TIMER if wp == POLL => {
                let reply = picker.queries.borrow_mut().poll();
                if let Some((target, message)) = reply {
                    KillTimer(hwnd, POLL);
                    if group() == target && picker.can_query(target) {
                        show_result(hwnd, &message);
                        EnableWindow(GetDlgItem(hwnd, QUERY), 1);
                    }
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
            QUERY => {
                picker.query(hwnd, group());
                return 1;
            }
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
        KillTimer(hwnd, POLL);
        picker.queries.borrow_mut().pending = None;
        picker
            .choice
            .set(choice.map(|choice| confirmed(hwnd, choice)));
        EndDialog(hwnd, id as isize);
        1
    }
}

pub(crate) fn prompt(
    groups: &[Group],
    preferred: Option<usize>,
    plan: Option<&str>,
    lookup: impl Fn(usize) -> String + Send + Sync + 'static,
) -> Result<Option<Confirmed>> {
    ensure!(
        !groups.is_empty() && groups.iter().all(|g| (1..=ROWS).contains(&g.items.len())),
        "补丁目录不可用 / Package catalog unavailable"
    );
    if ACTIVE.with_borrow(Option::is_some) {
        return Ok(None);
    }
    let picker = Rc::new(Picker::new(groups.to_vec(), preferred, Arc::new(lookup)));
    ACTIVE.set(Some(picker.clone()));
    let mut font_size = 9;
    let action = loop {
        let bytes = template(plan.filter(|s| !s.trim().is_empty()), font_size);
        // SAFETY: the aligned template and thread-local catalog outlive this
        // modal call. No Rust pointer crosses the window message boundary.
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
        font_size -= 1;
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
        let picker = Picker::new(groups.clone(), Some(1), Arc::new(|_| unreachable!()));
        assert_eq!(picker.displayed.get(), 1);
        assert!(picker.can_query(1));
        assert!(!picker.can_query(0));
        assert!(picker.queries.borrow().worker.is_none());
        assert_eq!(picker.groups[0].label, groups[0].label);
        assert!(picker.groups[1].label.contains("本机推荐 / Recommended"));
        assert_eq!(picker.selection(1, |_| false), None);
        for preferred in [None, Some(2)] {
            let picker = Picker::new(groups.clone(), preferred, Arc::new(|_| unreachable!()));
            let index = picker.displayed.get();
            assert_eq!(picker.groups[index].label, "请选择系统 / Select a system");
            assert!(picker.groups[index].items.is_empty());
            assert!(!picker.can_query(index));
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
            lookup: Arc::new(|_| unreachable!()),
            queries: RefCell::default(),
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
    fn switching_targets_drops_old_replies_and_skips_stale_queued_work() -> Result<()> {
        use std::{sync::Mutex, time::Duration};
        let (events, started) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let gate = Mutex::new(gate);
        let timeout = Duration::from_secs(3);
        let lookup: Lookup = Arc::new(move |index| {
            events.send(index).unwrap();
            gate.lock().unwrap().recv_timeout(timeout).unwrap()
        });
        let mut queue = Queries::default();
        queue.start(0, lookup.clone())?;
        assert_eq!(started.recv_timeout(timeout)?, 0);
        assert!(queue.poll().is_none());
        assert!(queue.start(0, lookup.clone()).is_err());
        // The first request is already in flight when A → B → A occurs.
        queue.pending = None;
        queue.start(1, lookup.clone())?;
        queue.pending = None;
        queue.start(0, lookup)?;
        release.send("stale A".into())?;
        assert_eq!(started.recv_timeout(timeout)?, 0);
        assert!(queue.poll().is_none());
        release.send("current A".into())?;
        let until = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < until {
            if let Some(reply) = queue.poll() {
                assert_eq!(reply, (0, "current A".into()));
                assert!(queue.pending.is_none());
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        anyhow::bail!("No reply for the current target")
    }

    #[cfg(windows)]
    #[test]
    fn hidden_picker_queries_only_on_click_and_preserves_selection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;

        struct Hidden(HWND);
        impl Drop for Hidden {
            fn drop(&mut self) {
                unsafe {
                    DestroyWindow(self.0);
                }
                ACTIVE.take();
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let groups = ["KB1", "KB2"].map(|kb| Group {
            label: kb.into(),
            items: vec![kb.into()],
        });
        let picker = Rc::new(Picker::new(
            groups.to_vec(),
            Some(0),
            Arc::new(move |index| {
                count.fetch_add(1, Ordering::SeqCst);
                format!("KB{}\nAvailable", index + 1)
            }),
        ));
        ACTIVE.set(Some(picker.clone()));
        let bytes = template(None, 9);
        // All controls and the substitute lookup use local test data. Drive
        // the real Win32 procedure without opening a network connection.
        unsafe {
            let hwnd = CreateDialogIndirectParamW(
                GetModuleHandleW(null()),
                bytes.as_ptr().cast(),
                std::ptr::null_mut(),
                Some(dialog),
                0,
            );
            let _window = Hidden(hwnd);
            assert!(!hwnd.is_null());
            let contents = || {
                let mut buf = [0; 256];
                let len = GetDlgItemTextW(hwnd, RESULT, buf.as_mut_ptr(), buf.len() as i32);
                String::from_utf16_lossy(&buf[..len as usize])
            };
            assert_eq!(contents(), NOT_QUERIED);
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert!(!confirmed(hwnd, Choice::Plan).allow_cab);
            assert!(!confirmed(hwnd, Choice::Manual(0, vec![0])).allow_cab);
            // BM_CLICK relies on activation. Simulate the same checked state
            // and BN_CLICKED notifications without activating a hidden dialog.
            let notify = |id| {
                SendMessageW(
                    hwnd,
                    WM_COMMAND,
                    id as usize,
                    GetDlgItem(hwnd, id) as LPARAM,
                )
            };
            assert_ne!(CheckDlgButton(hwnd, FIRST, BST_CHECKED), 0);
            notify(FIRST);
            notify(QUERY);
            assert_eq!(IsWindowEnabled(GetDlgItem(hwnd, QUERY)), 0);
            assert_ne!(IsWindowEnabled(GetDlgItem(hwnd, IDOK)), 0);
            for _ in 0..200 {
                SendMessageW(hwnd, WM_TIMER, POLL, 0);
                if picker.can_query(0) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert_eq!(contents(), "KB1\r\nAvailable");
            assert_eq!(IsDlgButtonChecked(hwnd, FIRST), BST_CHECKED);
            assert!(picker.choice.take().is_none());
            assert_eq!(IsDlgButtonChecked(hwnd, ALLOW_CAB), BST_UNCHECKED);
            assert_ne!(CheckDlgButton(hwnd, ALLOW_CAB, BST_CHECKED), 0);
            notify(ALLOW_CAB);
            assert!(picker.choice.take().is_none());
            assert!(confirmed(hwnd, Choice::Plan).allow_cab);
            assert!(confirmed(hwnd, Choice::Manual(0, vec![0])).allow_cab);
            SendDlgItemMessageW(hwnd, SYSTEM, CB_SETCURSEL, 1, 0);
            SendMessageW(
                hwnd,
                WM_COMMAND,
                SYSTEM as usize | ((CBN_SELCHANGE as usize) << 16),
                GetDlgItem(hwnd, SYSTEM) as LPARAM,
            );
            assert_eq!(contents(), NOT_QUERIED);
            assert_eq!(IsDlgButtonChecked(hwnd, FIRST), BST_UNCHECKED);
            assert_eq!(IsDlgButtonChecked(hwnd, ALLOW_CAB), BST_UNCHECKED);
            assert_eq!(IsWindowEnabled(GetDlgItem(hwnd, IDOK)), 0);
            assert_ne!(IsWindowEnabled(GetDlgItem(hwnd, QUERY)), 0);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn manual_controls_are_present_with_or_without_a_local_plan() {
        let without = template(None, 9);
        let with = template(Some("KB5143584"), MIN_FONT);
        assert_eq!(without[2] & 0xffff, ROWS as u32 + 10);
        assert_eq!(with[2] & 0xffff, (without[2] & 0xffff) + 3);
    }
}
