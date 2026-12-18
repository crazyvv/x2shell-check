//! Shared, read-only desktop projections. Both renderers use the same engine decisions.
use crate::nemes_local;
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    ffi::OsString,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
};
use windows_sys::{
    Win32::{
        System::Com::CoTaskMemFree,
        UI::{
            Controls::Dialogs::*, Input::KeyboardAndMouse::GetActiveWindow, Shell::*,
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    },
    w,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lang {
    #[default]
    Both,
    Zh,
    En,
}
impl Lang {
    pub fn next(self) -> Self {
        match self {
            Self::Both => Self::Zh,
            Self::Zh => Self::En,
            Self::En => Self::Both,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Both => "双语 / Both",
            Self::Zh => "简体中文",
            Self::En => "English",
        }
    }
    pub fn pair(self, zh: &str, en: &str) -> String {
        match self {
            Self::Both if !zh.is_empty() && !en.is_empty() && zh != en => format!("{zh} / {en}"),
            Self::En if !en.is_empty() => en.into(),
            _ if !zh.is_empty() => zh.into(),
            _ => en.into(),
        }
    }
    fn field(self, v: &Value, k: &str) -> String {
        self.pair(
            v[format!("{k}Zh")].as_str().unwrap_or(""),
            v[format!("{k}En")].as_str().unwrap_or(""),
        )
    }
}
fn val(v: &Value) -> String {
    match v {
        Value::String(s) if !s.is_empty() => s.to_owned(),
        Value::Number(n) => n.to_string(),
        _ => "—".into(),
    }
}
fn list(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
pub fn elevated() -> bool {
    nemes_local::is_admin()
}

pub fn deep_scan(days: u32) -> Result<()> {
    ensure!(matches!(days, 7 | 14 | 30 | 90), "Invalid lookback");
    let exe = nemes_local::safe_path(&std::env::current_exe()?, false)?;
    let path = exe.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    // Only a fixed numeric lookback is carried across the privilege boundary.
    let args = format!("--desktop-deep={days}")
        .encode_utf16()
        .chain([0])
        .collect::<Vec<_>>();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        lpVerb: w!("runas"),
        lpFile: path.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: strings are NUL terminated and owned until ShellExecuteEx returns.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(std::io::Error::last_os_error())
            .context("未启动管理员检查 / Administrator scan did not start");
    }
    Ok(())
}
pub fn requested_deep_days() -> Option<u32> {
    let mut args = std::env::args_os().skip(1);
    let n = args
        .next()?
        .to_str()?
        .strip_prefix("--desktop-deep=")?
        .parse()
        .ok()?;
    (matches!(n, 7 | 14 | 30 | 90) && args.next().is_none() && elevated()).then_some(n)
}

pub fn browse(report: bool, folder: bool) -> Result<Option<PathBuf>> {
    let mut buf = vec![0u16; 32768];
    // SAFETY: picker output buffers and static titles/filters outlive the modal dialogs.
    unsafe {
        let owner = GetActiveWindow();
        if folder {
            let mut name = [0u16; 260];
            let options = BROWSEINFOW {
                hwndOwner: owner,
                pszDisplayName: name.as_mut_ptr(),
                lpszTitle: w!("选择本地补丁目录 / Choose local package folder"),
                ulFlags: BIF_RETURNONLYFSDIRS | BIF_NONEWFOLDERBUTTON,
                ..Default::default()
            };
            let selected = SHBrowseForFolderW(&options);
            if selected.is_null() {
                return Ok(None);
            }
            let ok = SHGetPathFromIDListW(selected, buf.as_mut_ptr());
            CoTaskMemFree(selected.cast());
            ensure!(ok != 0, "请选择本地目录 / Select a local folder");
        } else {
            let mut dlg = OPENFILENAMEW {
                lStructSize: size_of::<OPENFILENAMEW>() as u32,
                hwndOwner: owner,
                lpstrFilter: if report {
                    w!("JSON\0*.json\0")
                } else {
                    w!("CAB / MSU\0*.cab;*.msu\0")
                },
                nFilterIndex: 1,
                lpstrTitle: if report {
                    w!("选择本机的旧报告 / Select an earlier report from this host")
                } else {
                    w!("校验本地包 / Verify local package")
                },
                lpstrFile: buf.as_mut_ptr(),
                nMaxFile: buf.len() as u32,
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
            if GetOpenFileNameW(&mut dlg) == 0 {
                let code = CommDlgExtendedError();
                ensure!(code == 0, "无法选择文件 / File dialog error {code}");
                return Ok(None);
            }
        }
    }
    let n = buf.iter().position(|&c| c == 0).context("Invalid path")?;
    let p = PathBuf::from(OsString::from_wide(&buf[..n]));
    Ok(Some(nemes_local::safe_path(&p, false)?))
}
pub fn compare(data: &Value) -> Result<Option<Value>> {
    browse(true, false)?
        .map(|p| nemes_local::compare_report(data, &p))
        .transpose()
}
pub fn comparison(diff: &Value, l: Lang) -> String {
    if !diff.is_object() {
        return l.pair(
            "选择同一主机之前导出的 result.json。",
            "Select an earlier result.json from this host.",
        );
    }
    let mut s=vec![format!("{}   {}",l.pair("上次扫描 UTC","Previous scan UTC"),val(&diff["PreviousUtc"])),l.pair("按主机名匹配，仅供对照。请核对基线、时段和覆盖范围。线索减少不能证明已清除入侵。","Matched by host name for comparison only. Check the baseline, period and coverage. Fewer findings do not prove eradication.")];
    for row in list(&diff["Rows"]) {
        s.push(format!(
            "{}   {}    {} → {}",
            if row["Changed"] == true { "Δ" } else { "·" },
            l.field(row, "Metric"),
            val(&row["Before"]),
            val(&row["After"])
        ))
    }
    s.join("\n")
}
pub fn overview(data: &Value, l: Lang) -> String {
    let d = &data["Decision"];
    let mut s = vec![format!(
        "{}    {}   ·   {}",
        l.pair("综合结论", "Overall"),
        l.pair(&val(&d["Risk"]), &val(&d["RiskEn"])),
        val(&data["Host"])
    )];
    if data["CheckMode"] == "QUICK" {
        s.push(l.pair("快速检查仅核实环境和补丁。请运行管理员深度检查以排查入侵。","Quick mode checks components and patches only. Run a deep scan for intrusion evidence."))
    }
    for k in ["Framework", "IIS"] {
        let c = &d[k];
        s.push(format!(
            "{}   {}   ·   {}   ·   {}",
            val(&c["CVE"]),
            l.field(c, "PatchState"),
            l.field(c, "Restart"),
            l.field(c, "IncidentState")
        ))
    }
    s.push(l.pair(&val(&d["Advice"]), &val(&d["AdviceEn"])));
    for (key, zh, en) in [
        ("KBs", "本机适用", "Applicable KBs"),
        ("CoveredKBs", "已安装", "Installed KBs"),
        ("MissingKBs", "需补装", "Missing KBs"),
        ("UnverifiedKBs", "待核实", "Unverified KBs"),
    ] {
        s.push(format!("{}    {}", l.pair(zh, en), val(&d["Plan"][key])));
    }
    s.push(format!(
        "W3C   {}",
        l.pair(
            &val(&data["W3CLogging"]),
            &val(&data["SummaryEn"]["W3CLogging"])
        )
    ));
    s.push(l.field(d, "CoverageState"));
    s.extend(list(&data["PatchTimeline"]).map(|row| l.field(row, "Reason")));
    s.join("\n")
}
pub fn environment(data: &Value, l: Lang) -> String {
    let p = &data["HostProfile"];
    let mut s = vec![
        format!(
            "{}   ·   Build {}.{}   ·   {}   ·   x64",
            val(&data["OS"]),
            val(&data["Build"]),
            val(&data["UBR"]),
            val(&p["DisplayVersion"])
        ),
        l.field(p, "Reason"),
        l.field(p, "Framework"),
    ];
    s.push(format!(
        "IIS   {}    W3SVC   {}    W3C   {}",
        l.pair(&val(&data["IIS"]), &val(&data["SummaryEn"]["IISVersion"])),
        l.pair(&val(&data["W3SVC"]), &val(&data["SummaryEn"]["W3SVC"])),
        l.pair(
            &val(&data["W3CLogging"]),
            &val(&data["SummaryEn"]["W3CLogging"])
        )
    ));
    s.push(l.pair("站点与应用程序池", "Sites and application pools"));
    for app in list(&data["Applications"]) {
        s.push(format!(
            "#{}   {}{}  →  {}    CLR {}   {} bit\n{}   ·   {}\n{}",
            val(&app["SiteId"]),
            val(&app["Site"]),
            val(&app["Path"]),
            val(&app["Pool"]),
            val(&app["CLR"]),
            val(&app["Bits"]),
            l.field(app, "State"),
            l.field(app, "Mapping"),
            l.field(app, "Advice")
        ));
    }
    s.push(l.pair("应用池停止或未见工作进程，均不能排除业务依赖。调整 .NET 3.5 前还要核实服务和计划任务。","A stopped pool or absent worker does not rule out dependencies. Check services and tasks before changing .NET 3.5."));
    s.join("\n")
}
pub fn remediation(data: &Value, l: Lang) -> String {
    let mut s = vec![l.pair(
        "本机补丁计划 · 每个 KB 只列一次",
        "Local plan · each KB is listed once",
    )];
    let plan = &data["Decision"]["Plan"];
    if plan["Count"].is_null() {
        s.push(l.pair(
            "适用范围不完整，请先核实环境证据。",
            "Applicability is incomplete. Review environment evidence first.",
        ))
    }
    if plan["Count"] == 0 {
        s.push(l.pair("无适用补丁", "No applicable updates"))
    }
    for r in list(&data["Remediation"]) {
        let includes = if r["Includes"] == "" {
            String::new()
        } else {
            format!("  ({} {})", l.pair("包含", "includes"), val(&r["Includes"]))
        };
        s.push(format!(
            "{}{}    {}    {}   {}",
            val(&r["KB"]),
            includes,
            val(&r["Components"]),
            l.field(r, "Status"),
            val(&r["EvidenceKB"])
        ));
    }
    s.push(l.pair("本机版本 → 修复基线", "Current → minimum"));
    for r in list(&data["Disk"]) {
        s.push(format!(
            "CLR {}    {} bit    {} → {}    {}\n{}",
            val(&r["CLR"]),
            val(&r["Bits"]),
            val(&r["Version"]),
            val(&r["Minimum"]),
            val(&r["State"]),
            val(&r["Path"])
        ));
    }
    let iis = &data["Decision"]["IIS"];
    s.push(format!(
        "Windows IIS     {} → {}    {}",
        val(&iis["Version"]),
        val(&iis["Minimum"]),
        l.field(iis, "PatchState")
    ));
    s.push(l.pair(&val(&iis["Advice"]), &val(&iis["AdviceEn"])));
    s.push(format!(
        "{}   {}",
        l.pair("最近启动 UTC", "Last boot UTC"),
        val(&data["BootUtc"])
    ));
    s.extend(list(&data["PatchTimeline"]).map(|row| l.field(row, "Reason")));
    s.push(l.pair("先核实前置包和适用性。手动安装缺失更新，按要求重启并复扫。不要仅因时间证据缺失而再次重启。","Check prerequisites and applicability. Manually install missing updates, reboot as required and rescan. Missing timestamps alone do not justify another reboot."));
    s.join("\n")
}
pub fn attribution(data: &Value, l: Lang) -> String {
    let mut s = vec![];
    for k in ["Framework", "IIS"] {
        let c = &data["Decision"][k];
        s.push(format!(
            "{}   {}\n{}\n{}",
            val(&c["CVE"]),
            l.field(c, "IncidentState"),
            l.field(c, "Attribution"),
            l.pair(&val(&c["IncidentAdvice"]), &val(&c["IncidentAdviceEn"]))
        ));
    }
    s.join("\n")
}
pub fn about(l: Lang) -> String {
    format!("IIS-check    v{}    Windows x64    ·    {} 2026-12-16\n{}\n\nhttps://github.com/crazyvv/x2shell-check\nhttps://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748\nhttps://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519\nhttps://www.catalog.update.microsoft.com/\n\n{}",env!("CARGO_PKG_VERSION"),l.pair("基线","Baseline"),l.pair("离线自查。只在用户操作后下载或导出，不安装、不重启、不更改更新源。","Offline checks. Downloads and exports require user action. No installation, restart or update source changes."),l.pair("临时缓解前备份配置并测试兼容性。逐站点验证请求处理与业务健康，异常时还原配置。临时缓解不能代替安全更新。","Back up configuration and test compatibility before mitigation. Validate request handling and application health per site. Restore the backup on failure. Mitigation cannot replace security updates."))
}
