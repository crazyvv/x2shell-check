//! Both renderers expose only actions for the latest in-memory download.
//! Neither copying nor starting a fresh scan can trigger an installation.
use crate::DownloadUpdate;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::sync::mpsc::{self, Receiver};
use windows_sys::Win32::{
    Foundation::{GlobalFree, HWND},
    System::{
        DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
        Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock},
    },
    UI::{
        Input::KeyboardAndMouse::GetActiveWindow,
        WindowsAndMessaging::{IDNO, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO, MessageBoxW},
    },
};

pub(crate) const INSTALL: &str = "自动安装 CAB / Install CAB";
pub(crate) const COMMANDS: &str = "复制命令 / Copy commands";
pub(crate) const LINKS: &str = "复制 MSU 地址 / Copy MSU link";
pub(crate) const INSTALLING: &str =
    "正在安装 CAB，请勿关闭窗口 / Installing CAB. Keep this window open.";
pub(crate) const INTERRUPTED: &str =
    "CAB 安装结果未知，请重新扫描 / CAB installation status unknown. Scan again.";
const CATALOG: &str = "https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=";

#[derive(Clone, Copy)]
pub(crate) enum CopyKind {
    Commands,
    Links,
}

#[derive(Clone)]
pub(crate) struct Plan {
    data: Value,
    confirmation: String,
}

#[derive(Default)]
pub(crate) struct Actions {
    pub(crate) plan: Option<Plan>,
    pub(crate) commands: String,
    pub(crate) links: String,
    pub(crate) status: Option<String>,
    pub(crate) verified: String,
    blocked: bool,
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

fn installation_status(install: &Value, scanned: bool) -> Option<String> {
    let title = match install["State"].as_str()? {
        "COMPLETED" => "CAB 处理完成 / CAB processing completed",
        "REBOOT_REQUIRED" => "CAB 安装需要重启 / CAB installation requires a reboot",
        "BLOCKED" => "CAB 安装已阻止 / CAB installation blocked",
        "FAILED" => "CAB 安装失败 / CAB installation failed",
        _ => INTERRUPTED,
    };
    let mut lines = vec![title.to_owned()];
    // Put the stopping KB and exact reason ahead of the longer package report.
    if let Some(step) = install["Items"].as_array().and_then(|items| items.last())
        && matches!(
            step["State"].as_str(),
            Some("BLOCKED" | "FAILED" | "REBOOT_REQUIRED")
        )
    {
        let kb = step["KB"].as_str().unwrap_or_default();
        let code = step["ExitCode"].as_u64().map_or(String::new(), |n| {
            format!("   ·   退出码 / Exit code    {n}")
        });
        lines[0].push_str(&format!("    {kb}{code}"));
        for key in ["Message", "MessageEn"] {
            if let Some(message) = step[key].as_str() {
                lines.push(message.to_owned());
            }
        }
    } else if install["State"] != "COMPLETED" {
        for key in ["Message", "MessageEn"] {
            if let Some(message) = install[key].as_str() {
                lines.push(message.to_owned());
            }
        }
    }
    lines.push(if scanned {
        "已有结论反映安装前状态。请重新扫描核实。 / Earlier results predate installation. Run a new scan to verify."
    } else {
        "请开始扫描以核实当前补丁状态。 / Start a scan to verify the current patch status."
    }.to_owned());
    Some(lines.join("\n"))
}

impl Actions {
    pub(crate) fn new(downloads: &Value, scanned: bool) -> Self {
        let status = installation_status(&downloads["CabInstall"], scanned);
        let mut packages = Vec::new();
        let mut commands = Vec::new();
        let mut links = Vec::new();
        let mut has_cab = false;
        for row in downloads["Items"].as_array().into_iter().flatten() {
            if let Some(url) = row["MsuCatalogUrl"].as_str().filter(|s| catalog_url(s))
                && !links.contains(&url)
            {
                links.push(url);
            }
            if !matches!(row["State"].as_str(), Some("CACHED" | "VERIFIED")) {
                continue;
            }
            has_cab |= row["PackageType"] == "CAB";
            let kb = row["KB"]
                .as_str()
                .filter(|s| {
                    s.len() == 9
                        && s.starts_with("KB")
                        && s[2..].bytes().all(|b| b.is_ascii_digit())
                })
                .unwrap_or_default();
            let kind = match row["PackageType"].as_str() {
                Some("CAB") => "CAB",
                Some("MSU") => "MSU",
                _ => "",
            };
            let package = format!("{kb} {kind}");
            if !kb.is_empty() && !packages.contains(&package) {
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
        let plan = if has_cab && status.is_none() && downloads["CabInstall"]["Requested"] != true {
            crate::nemes_local::cab_install_prompt(downloads)
                .filter(|s| !s.trim().is_empty() && !s.contains('\0'))
                .map(|confirmation| Plan {
                    data: downloads.clone(),
                    confirmation,
                })
        } else {
            None
        };
        Self {
            blocked: has_cab && plan.is_none() && status.is_none(),
            plan,
            verified: packages.join("   ·   "),
            commands: commands.join("\r\n"),
            links: links.join("\r\n"),
            status,
        }
    }

    pub(crate) fn available(&self) -> bool {
        self.plan.is_some() || !self.commands.is_empty() || !self.links.is_empty()
    }

    pub(crate) fn hint(&self) -> String {
        let mut lines = Vec::new();
        if self.blocked {
            lines.push("本机无法自动安装。请核对管理员权限、目标系统和下载完整性。\nCAB installation unavailable. Check admin rights, target OS and package completeness.");
        }
        if !self.commands.is_empty() {
            lines.push(
            "复制的 PowerShell 命令均以 # 开头。请先预检，逐条核实后移除 #。\nPowerShell commands are copied as comments. Run prechecks first. Review and uncomment one command at a time.");
        } else if !self.links.is_empty() {
            lines.push("仅复制 Microsoft 更新目录地址，不会联网。 / Copies Microsoft Update Catalog links without opening them.");
        }
        lines.join("\n")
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

fn confirm(message: &str) -> Result<bool> {
    let wide: Vec<_> = message.encode_utf16().chain([0]).collect();
    // SAFETY: both strings outlive the modal call on the UI thread.
    let answer = unsafe {
        let parent: HWND = GetActiveWindow();
        if parent.is_null() {
            return Ok(false);
        }
        MessageBoxW(
            parent,
            wide.as_ptr(),
            windows_sys::w!("确认安装 CAB / Confirm CAB installation"),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING,
        )
    };
    match answer {
        IDYES => Ok(true),
        IDNO => Ok(false),
        _ => bail!("无法确认，未开始安装 / Confirmation unavailable. Installation did not start."),
    }
}

impl Plan {
    pub(crate) fn interrupted(mut self) -> Value {
        self.data["CabInstall"] = json!({
            "Requested":true,"State":"FAILED","Items":[],
            "Message":"安装线程中断，请核对系统更新记录。",
            "MessageEn":"The installer stopped unexpectedly. Check the system update history."
        });
        self.data
    }

    pub(crate) fn start(self) -> Result<Option<Receiver<DownloadUpdate>>> {
        self.start_with(confirm, |data, progress| {
            crate::nemes_local::install_cabs(data, progress)
        })
    }

    fn start_with(
        self,
        ask: fn(&str) -> Result<bool>,
        run: fn(Value, &mut dyn FnMut(String)) -> Value,
    ) -> Result<Option<Receiver<DownloadUpdate>>> {
        if !ask(&self.confirmation)? {
            return Ok(None);
        }
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("cab-install".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(|| {
                    run(self.data.clone(), &mut |line| {
                        let _ = tx.send(DownloadUpdate::Progress(line));
                    })
                })
                .unwrap_or_else(|_| self.interrupted());
                let _ = tx.send(DownloadUpdate::Finished(Ok(result)));
            })
            .context("无法启动 CAB 安装 / Cannot start CAB installation")?;
        Ok(Some(rx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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
        ],"CabInstall":{"Requested":true,"State":"COMPLETED"}});
        let actions = Actions::new(&data, false);
        assert!(actions.plan.is_none());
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
        assert!(!Actions::new(&json!({"State":"NOT_NEEDED"}), false).available());
    }

    #[test]
    fn installation_requires_consent_and_runs_off_the_ui_thread() {
        let plan = Plan {
            data: json!({"Mode":"MANUAL"}),
            confirmation: "CAB?".to_owned(),
        };
        assert!(
            plan.clone()
                .start_with(|_| Ok(false), |_, _| unreachable!())
                .unwrap()
                .is_none()
        );
        assert!(
            plan.clone()
                .start_with(|_| bail!("no dialog"), |_, _| unreachable!())
                .is_err()
        );
        let rx = plan.start_with(
            |message| Ok(message == "CAB?"),
            |mut data, progress| {
                assert_eq!(std::thread::current().name(), Some("cab-install"));
                progress("sample progress".to_owned());
                data["CabInstall"] = json!({"Requested":true,"State":"BLOCKED","Items":[
                    {"KB":"KB1234567","State":"BLOCKED","ExitCode":123,"MessageEn":"Preflight stopped."}
                ]});
                data
            },
        ).unwrap().unwrap();
        let receive = || rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(receive(), DownloadUpdate::Progress(line) if line == "sample progress"));
        let DownloadUpdate::Finished(Ok(value)) = receive() else {
            panic!("expected installation result")
        };
        assert_eq!(value["Mode"], "MANUAL");
        let actions = Actions::new(&value, false);
        let message = actions.status.unwrap();
        for fragment in ["KB1234567", "123", "Preflight stopped.", "Start a scan"] {
            assert!(message.contains(fragment));
        }
        assert!(actions.plan.is_none());
    }
}
