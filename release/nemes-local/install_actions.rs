//! Shared offline instructions and clipboard actions. The GUI never executes commands.
use anyhow::{Result, bail};
use serde_json::Value;
use windows_sys::Win32::{
    Foundation::{GlobalFree, HWND, LPARAM, WPARAM},
    System::{
        DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
        LibraryLoader::GetModuleHandleW,
        Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock},
    },
    UI::{
        Controls::EM_SETSEL,
        Input::KeyboardAndMouse::{GetActiveWindow, SetFocus},
        WindowsAndMessaging::*,
    },
};

pub(crate) const MANUAL: &str = "手动安装 / Manual install";
pub(crate) const COMMANDS: &str = "复制命令 / Copy commands";
pub(crate) const LINKS: &str = "复制 MSU 地址 / Copy MSU link";
const CATALOG: &str = "https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=";

#[derive(Clone, Copy)]
pub(crate) enum CopyKind {
    Commands,
    Links,
}

#[derive(Default)]
pub(crate) struct Actions {
    pub(crate) commands: String,
    pub(crate) links: String,
    pub(crate) verified: String,
}

fn catalog_url(url: &str) -> bool {
    url.strip_prefix(CATALOG).is_some_and(|id| {
        id.len() == 36
            && id.bytes().enumerate().all(|(n, b)| {
                if matches!(n, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
    })
}

impl Actions {
    pub(crate) fn new(downloads: &Value) -> Self {
        let mut packages = Vec::new();
        let mut commands = Vec::new();
        let mut links = Vec::new();
        for row in downloads["Items"].as_array().into_iter().flatten() {
            if let Some(url) = row["MsuCatalogUrl"].as_str().filter(|s| catalog_url(s))
                && !links.contains(&url)
            {
                links.push(url);
            }
            if !matches!(row["State"].as_str(), Some("CACHED" | "VERIFIED")) {
                continue;
            }
            let Some(kb) = row["KB"].as_str().filter(|s| {
                s.len() == 9 && s.starts_with("KB") && s[2..].bytes().all(|b| b.is_ascii_digit())
            }) else {
                continue;
            };
            let kind = match row["PackageType"].as_str() {
                Some("CAB") => "CAB",
                Some("MSU") => "MSU",
                _ => continue,
            };
            let package = format!("{kb} {kind}");
            if !packages.contains(&package) {
                packages.push(package.clone());
            }
            // Keep every copied line inert, including commands after a
            // prerequisite. Never turn WSUS metadata into executable text.
            for (key, label) in [
                ("PrecheckCommand", "预检 / Precheck"),
                ("InstallCommand", "安装 / Install"),
            ] {
                let Some(line) = row[key].as_str().filter(|s| {
                    !s.trim().is_empty()
                        && !s
                            .chars()
                            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
                }) else {
                    continue;
                };
                commands.push(format!("# {package}    {label}\r\n# {line}"));
            }
        }
        Self {
            verified: packages.join("   ·   "),
            commands: commands.join("\r\n"),
            links: links.join("\r\n"),
        }
    }

    pub(crate) fn available(&self) -> bool {
        !self.commands.is_empty() || !self.links.is_empty()
    }

    pub(crate) fn hint(&self) -> &'static str {
        if self.commands.is_empty() {
            "仅复制 Microsoft 更新目录地址，不会联网。 / Copies Microsoft Update Catalog links without opening them."
        } else {
            "复制的 PowerShell 命令均以 # 开头。请先预检，逐条核实后移除 #。\nPowerShell commands are copied as comments. Run prechecks first. Review and uncomment one command at a time."
        }
    }

    pub(crate) fn text(&self, kind: CopyKind) -> &str {
        match kind {
            CopyKind::Commands => &self.commands,
            CopyKind::Links => &self.links,
        }
    }
}

pub(crate) fn copy(kind: CopyKind, text: &str) -> &'static str {
    if text.is_empty() || text.contains('\0') || !write_clipboard(text) {
        return "无法复制，请重试 / Cannot copy to the clipboard. Try again.";
    }
    match kind {
        CopyKind::Commands => {
            "已复制带注释的 PowerShell 命令 / Commented PowerShell commands copied."
        }
        CopyKind::Links => {
            "已复制 MSU 目录地址，未打开网页 / MSU catalog links copied. No page opened."
        }
    }
}

fn write_clipboard(text: &str) -> bool {
    const CF_UNICODETEXT: u32 = 13;
    let utf16: Vec<_> = text.encode_utf16().chain([0]).collect();
    // SAFETY: Win32 takes ownership of the moveable buffer on success only.
    // Never empty the clipboard until all bytes have been prepared.
    unsafe {
        let owner = GetActiveWindow();
        if owner.is_null() {
            return false;
        }
        let memory = GlobalAlloc(GMEM_MOVEABLE, size_of_val(utf16.as_slice()));
        if memory.is_null() {
            return false;
        }
        let target = GlobalLock(memory).cast::<u16>();
        if target.is_null() {
            GlobalFree(memory);
            return false;
        }
        target.copy_from_nonoverlapping(utf16.as_ptr(), utf16.len());
        GlobalUnlock(memory);
        if OpenClipboard(owner) != 0 {
            let copied =
                EmptyClipboard() != 0 && !SetClipboardData(CF_UNICODETEXT, memory).is_null();
            CloseClipboard();
            if copied {
                return true;
            }
        }
        GlobalFree(memory);
        false
    }
}

const GUIDE: &str = r#"1   获取完整补丁 / Get the full package

下载成功后，点击“打开补丁目录”。下载失败时，请联系安全团队获取完整安装包，或在获准联网的电脑上按 KB 搜索 Microsoft Update Catalog，选择适用的 MSU。可用“复制 MSU 地址”复制目录链接。
After downloading, select Open packages. If the download fails, ask your security team for a complete package or use an approved online computer to search Microsoft Update Catalog by KB for a matching MSU. Use Copy MSU link if available.

2   核对目标 / Check the target

核对 Windows 版本、内部版本号、架构、.NET 分支、前置包、微软签名和可信 SHA-256。请先安装必要前置包。不要安装残缺、差分或未验证的文件。
Verify Windows version, build, architecture, .NET branch, prerequisites, Microsoft signature and trusted SHA-256. Install prerequisites first. Never use partial, delta or unverified files.

3   在目标机以管理员身份打开 PowerShell / Open elevated PowerShell on the target

已校验的补丁可在主窗口点击“复制命令”。下方仅为模板。请将 <CAB> 或 <MSU> 替换为文件的完整路径（含扩展名），保留引号。文件移动后也要更新路径。仅执行对应格式的命令，逐条核对并移除行首 #。
Use Copy commands in the main window for verified packages. The examples below are templates. Replace <CAB> or <MSU> with the full file path including its extension. Keep the quotes. Update the path if the file has moved. Choose the matching format and uncomment one line at a time after review.

CAB    先运行预检。仅当 Applicable 为 Yes、尚未安装且没有待重启时才执行安装。
Run the precheck first. Install only when Applicable is Yes, the update is missing and no restart is pending.
# & "$env:SystemRoot\System32\dism.exe" /Online /English /Get-PackageInfo '/PackagePath:<CAB>'
# & "$env:SystemRoot\System32\dism.exe" /Online /Add-Package '/PackagePath:<CAB>' /Quiet /NoRestart

MSU    比对可信哈希后可双击安装，或使用下方命令。不要为同一更新重复安装 CAB 和 MSU。
Compare the hash with a trusted source. Double-click the verified MSU or use the command below. Choose only one format per update.
# Get-FileHash -LiteralPath '<MSU>' -Algorithm SHA256
# & "$env:SystemRoot\System32\wusa.exe" '<MSU>' /quiet /norestart

4   安装后复查 / Verify after installation

核对安装结果，安排整机重启后重新扫描。下载成功仅表示补丁文件已备好。
Check the installation result, schedule a full restart, then scan again. A successful download only means the file is ready."#;

const GUIDE_ID: i32 = 501;
const SMALLER: isize = 113;

fn guide_template(font: u16) -> Vec<u32> {
    fn text(out: &mut Vec<u16>, value: &str) {
        out.extend(value.encode_utf16().chain([0]));
    }
    let style =
        WS_POPUP | WS_CAPTION | WS_SYSMENU | (DS_MODALFRAME | DS_SETFONT | DS_CENTER) as u32;
    let mut words = vec![
        style as u16,
        (style >> 16) as u16,
        0,
        0,
        2,
        0,
        0,
        428,
        258,
        0,
        0,
    ];
    text(&mut words, MANUAL);
    words.push(font);
    text(&mut words, "Segoe UI");
    for (id, class, rect, extra, title) in [
        (
            GUIDE_ID,
            0x81,
            [9, 9, 410, 214],
            WS_BORDER | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
            "",
        ),
        (
            IDOK,
            0x80,
            [338, 229, 81, 20],
            BS_DEFPUSHBUTTON as u32,
            "关闭 / Close",
        ),
    ] {
        if words.len() % 2 != 0 {
            words.push(0);
        }
        let style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | extra;
        words.extend([style as u16, (style >> 16) as u16, 0, 0]);
        words.extend(rect);
        words.extend([id as u16, 0xffff, class]);
        text(&mut words, title);
        words.push(0);
    }
    // Both DLGTEMPLATE and its controls require DWORD alignment.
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

unsafe extern "system" fn guide_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> isize {
    // SAFETY: USER32 supplies a live dialog on its owner thread.
    unsafe {
        match msg {
            WM_INITDIALOG => {
                if lp > 6 && crate::address::oversized(hwnd) {
                    EndDialog(hwnd, SMALLER);
                    return 1;
                }
                let body = GetDlgItem(hwnd, GUIDE_ID);
                let guide: Vec<_> = GUIDE
                    .replace('\n', "\r\n")
                    .encode_utf16()
                    .chain([0])
                    .collect();
                if SetWindowTextW(body, guide.as_ptr()) == 0 {
                    EndDialog(hwnd, -1);
                    return 1;
                }
                SetFocus(body);
                SendMessageW(body, EM_SETSEL, 0, 0);
                return 0;
            }
            WM_COMMAND if wp == IDOK as usize || wp == IDCANCEL as usize => {
                EndDialog(hwnd, 1);
            }
            WM_CLOSE => {
                EndDialog(hwnd, 1);
            }
            _ => return 0,
        }
    }
    1
}

pub(crate) fn show_manual() -> Result<()> {
    for size in (6..=10).rev() {
        let template = guide_template(size);
        // SAFETY: the DWORD-aligned template remains alive throughout this modal call.
        match unsafe {
            DialogBoxIndirectParamW(
                GetModuleHandleW(std::ptr::null()),
                template.as_ptr().cast(),
                GetActiveWindow(),
                Some(guide_proc),
                size as isize,
            )
        } {
            1 => return Ok(()),
            SMALLER => continue,
            _ => break,
        }
    }
    bail!("无法显示手动安装步骤 / Cannot display manual installation steps.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn copy_uses_only_validated_rows_and_inert_command_lines() {
        let link = format!("{CATALOG}abcdef01-1111-2222-3333-444444444444");
        let data = json!({"Items":[
            {"State":"CACHED", "KB":"KB1234567", "PackageType":"MSU", "InstallCommand":"first"},
            {"State":"VERIFIED", "KB":"KB1234568", "PackageType":"CAB",
             "PrecheckCommand":"inspect", "InstallCommand":"second","MsuCatalogUrl":link},
            {"State":"NO_LOCATION","MsuCatalogUrl":link,"InstallCommand":"ignore"},
            {"State":"FAILED","MsuCatalogUrl":format!("{link}&other=1")},
            {"State":"CACHED","MsuCatalogUrl":"https://example.com/","InstallCommand":"bad\r\nline"},
            {"State":"VERIFIED","InstallCommand":"bad\u{2028}line"},
            {"State":"SIGNATURE_ERROR","InstallCommand":"unverified"}
        ]});
        let actions = Actions::new(&data);
        assert_eq!(actions.links, link);
        assert_eq!(actions.verified, "KB1234567 MSU   ·   KB1234568 CAB");
        assert!(actions.commands.lines().all(|line| line.starts_with("# ")));
        let copied = actions
            .commands
            .lines()
            .skip(1)
            .step_by(2)
            .collect::<Vec<_>>();
        assert_eq!(copied, ["# first", "# inspect", "# second"]);
        assert!(!Actions::new(&json!({"State":"NOT_NEEDED"})).available());
    }

    #[test]
    fn guide_is_offline_and_unverified_packages_supply_no_commands() {
        for word in [
            "Microsoft Update Catalog",
            "PowerShell",
            "CAB",
            "MSU",
            "/Get-PackageInfo",
            "/Add-Package",
            "wusa.exe",
            "替换",
            "Replace",
        ] {
            assert!(GUIDE.contains(word));
        }
        for state in ["NO_LOCATION", "FAILED", "HASH_ERROR", "SIGNATURE_ERROR"] {
            let result = Actions::new(
                &json!({"Items":[{"KB":"KB5137299","PackageType":"CAB","State":state,
                "PrecheckCommand":"ignore","InstallCommand":"ignore"}]}),
            );
            assert!(result.commands.is_empty() && result.verified.is_empty());
        }
    }
}
