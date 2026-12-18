//! Shared offline instructions and clipboard actions. The GUI never executes commands.
use crate::nemes_local::manual_package_path;
use anyhow::{Result, bail};
use serde_json::Value;
use std::path::Path;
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
        let directory = downloads["Directory"].as_str().map(Path::new);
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
                Some("EXE") => "EXE",
                _ => continue,
            };
            let package = format!("{kb} {kind}");
            if packages.contains(&package) {
                continue;
            }
            packages.push(package);
            let Some(path) = directory.and_then(|dir| manual_package_path(row, dir)) else {
                continue;
            };
            // One local path per KB and format. Never reuse an earlier
            // prerequisite's variable or copy a command from server metadata.
            if let Some(notes) = crate::nemes_local::package_precheck(kb) {
                for note in notes {
                    commands.push(format!("# {note}"));
                }
            }
            let var = format!("${kb}_{kind}");
            commands.push(format!("# {var}='{path}'"));
            if kind == "CAB" {
                let dism = r#"# & "$env:SystemRoot\System32\dism.exe" /Online"#;
                commands.push(format!(
                    r#"{dism} /English /Get-PackageInfo "/PackagePath:{var}""#
                ));
                commands.push(format!(
                    r#"{dism} /Add-Package "/PackagePath:{var}" /Quiet /NoRestart"#
                ));
            } else {
                commands.push(format!(
                    "# Get-FileHash -LiteralPath {var} -Algorithm SHA256"
                ));
                commands.push(if kind == "EXE" {
                    format!("# & {var}")
                } else {
                    format!(r#"# & "$env:SystemRoot\System32\wusa.exe" {var} /quiet /norestart"#)
                });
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
            "每个补丁 3 行。逐行移除 #，先设置路径、预检，确认后再安装。\nUncomment one line at a time. Set the path, check, then install if applicable."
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

pub(crate) fn write_clipboard(text: &str) -> bool {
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

下载成功后，点击“打开补丁目录”。下载失败时，请联系安全团队获取完整安装包，或在获准联网的电脑上按 KB 搜索 Microsoft Update Catalog，选择适用的完整包。可用“复制 MSU 地址”复制目录链接。
After downloading, select Open packages. If the download fails, ask your security team for a complete package or use an approved online computer to search Microsoft Update Catalog by KB for a matching package. Use Copy MSU link if available.

2   核对目标 / Check the target

手动选包只决定下载哪些文件。请在目标机扫描后，查看“修复方案”中的本机安装顺序和每一步的重启要求。先处理待重启项，核实证据不足的项目。
Manual selection only chooses files for download. Scan the target device and check Remediation for the installation order and restart requirements at each step. Resolve pending restarts and verify uncertain items first.

核对 Windows 版本、内部版本号、架构、.NET 分支、前置包、微软签名和可信 SHA-256。请先安装必要前置包。不要安装残缺、差分或未验证的文件。
Verify Windows version, build, architecture, .NET branch, prerequisites, Microsoft signature and trusted SHA-256. Install prerequisites first. Never use partial, delta or unverified files.

3   在目标机以管理员身份打开 PowerShell / Open elevated PowerShell on the target

“复制命令”为每个已核验的补丁提供 3 行。在新开的管理员 PowerShell 窗口中逐行移除 # 并执行。第一行设置该 KB 的路径，第二行预检，确认可安装后再执行第三行。请在同一窗口内处理完一个补丁，再处理下一个。
Copy commands gives you three lines per verified package. In a fresh elevated PowerShell window, uncomment and run one line at a time. Set the path for this KB, run the precheck, then install only if applicable. Finish each package in the same window before starting the next.

下方是独立模板。请将 <CAB>、<MSU> 或 <EXE> 替换为完整文件路径，保留引号。文件移动后请更新路径。
The examples below are standalone templates. Replace <CAB>, <MSU> or <EXE> with the full path in quotes. Update the path if the file has moved.

CAB    先运行预检。仅当 Applicable 为 Yes、尚未安装且没有待重启时才执行安装。
Run the precheck first. Install only when Applicable is Yes, the update is missing and no restart is pending.
# & "$env:SystemRoot\System32\dism.exe" /Online /English /Get-PackageInfo '/PackagePath:<CAB>'
# & "$env:SystemRoot\System32\dism.exe" /Online /Add-Package '/PackagePath:<CAB>' /Quiet /NoRestart

MSU    比对可信哈希后可双击安装，或使用下方命令。不要为同一更新重复安装 CAB 和 MSU。
Compare the hash with a trusted source. Double-click the verified MSU or use the command below. Choose only one format per update.
# Get-FileHash -LiteralPath '<MSU>' -Algorithm SHA256
# & "$env:SystemRoot\System32\wusa.exe" '<MSU>' /quiet /norestart

EXE    KB5138063 适用于 Windows 11 26H1 x64 已安装的 .NET 3.5。核对哈希和微软签名后手动启动安装向导。
For KB5138063, confirm Windows 11 26H1 x64 and .NET 3.5. Verify the hash and Microsoft signature before opening the installer.
# Get-FileHash -LiteralPath '<EXE>' -Algorithm SHA256
# & '<EXE>'

4   安装后复查 / Verify after installation

核对安装结果，按要求重启并重新扫描。下载成功仅表示补丁文件已备好。
Check the installation result, restart as required, then scan again. A successful download only means the file is ready."#;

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
    fn verified_exe_gets_interactive_instructions_for_the_pinned_package_only() {
        let hash = "5DDD304A7D1CEB5F0D5DF3BA0D954EA1A356A546A50D3C3EC7E120D99014765A";
        let dir = if cfg!(windows) {
            r"C:\Packages"
        } else {
            "/Packages"
        };
        let mut data = json!({"Directory":dir, "Items":[
            {"State":"CACHED","KB":"KB5138063","PackageType":"EXE","SHA256":hash,"File":format!("{hash}.exe")}
        ]});
        let actions = Actions::new(&data);
        assert!(actions.commands.contains("# & $KB5138063_EXE"));
        assert!(actions.commands.contains("Get-FileHash"));
        assert!(!actions.commands.contains("wusa") && !actions.commands.contains("/quiet"));
        data["Items"][0]["KB"] = json!("KB5137299");
        assert!(Actions::new(&data).commands.is_empty());
    }

    #[test]
    fn copy_uses_only_validated_rows_and_inert_command_lines() {
        let link = format!("{CATALOG}abcdef01-1111-2222-3333-444444444444");
        let dir = if cfg!(windows) {
            r"C:\Owner's files\$x\Packages"
        } else {
            "/Owner's files/$x/Packages"
        };
        let cab = "A".repeat(64);
        let msu = "B".repeat(64);
        let data = json!({"Directory":dir,"Items":[
            {"State":"CACHED", "KB":"KB1234567", "PackageType":"MSU", "InstallCommand":"ignore",
             "SHA256":msu,"File":format!("{msu}.msu")},
            {"State":"VERIFIED", "KB":"KB1234568", "PackageType":"CAB",
             "SHA256":cab,"File":format!("{cab}.cab"),"MsuCatalogUrl":link},
            {"State":"VERIFIED", "KB":"KB1234568", "PackageType":"CAB",
             "SHA256":cab,"File":format!("{cab}.cab")},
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
        assert_eq!(actions.commands.matches(&cab).count(), 1);
        assert_eq!(actions.commands.matches(&msu).count(), 1);
        let lines = actions.commands.split("\r\n").collect::<Vec<_>>();
        assert_eq!(lines.len(), 6);
        assert!(lines[0].starts_with("# $KB1234567_MSU='"));
        assert!(lines[0].contains("Owner''s files"));
        assert!(lines[0].ends_with(".msu'"));
        assert!(lines[1].contains("Get-FileHash -LiteralPath $KB1234567_MSU"));
        assert!(lines[2].contains(r#"System32\wusa.exe" $KB1234567_MSU /quiet /norestart"#));
        assert!(lines[3].starts_with("# $KB1234568_CAB='"));
        assert!(lines[3].ends_with(".cab'"));
        assert!(lines[4].contains(r#"/Get-PackageInfo "/PackagePath:$KB1234568_CAB""#));
        assert!(
            lines[5].contains(r#"/Add-Package "/PackagePath:$KB1234568_CAB" /Quiet /NoRestart"#)
        );
        assert!(!actions.commands.contains("ignore"));
        assert!(!Actions::new(&json!({"State":"NOT_NEEDED"})).available());
    }

    #[test]
    fn copied_paths_and_variable_names_must_be_safe() {
        let dir = if cfg!(windows) {
            r"C:\Packages"
        } else {
            "/Packages"
        };
        let hash = "A".repeat(64);
        let file = format!("{hash}.cab");
        for (directory, kb, name) in [
            (dir, "KB12;4567", file.as_str()),
            (dir, "KB1234567", "unverified.cab"),
            ("relative", "KB1234567", &file),
            (&format!("{dir}\nignored"), "KB1234567", &file),
            (&format!("{dir}\u{2019}"), "KB1234567", &file),
        ] {
            let data = json!({"Directory":directory,"Items":[
                {"State":"VERIFIED","KB":kb,"PackageType":"CAB","SHA256":hash,"File":name,
                 "InstallCommand":"ignore"}
            ]});
            assert!(Actions::new(&data).commands.is_empty());
        }
    }

    #[test]
    fn guide_is_offline_and_unverified_packages_supply_no_commands() {
        for word in [
            "Microsoft Update Catalog",
            "PowerShell",
            "本机安装顺序",
            "restart requirements at each step",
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
