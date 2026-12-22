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

// Both renderers consume the two verdicts directly. Neither an exit code
// nor the state of one check can set the color of the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(isize)]
pub enum Tone {
    Review = 0,
    Pass = 1,
    Fail = 2,
}

impl Tone {
    pub fn colors(self) -> (u32, u32) {
        match self {
            Self::Pass => (0x10572e, 0xddf7e7),
            Self::Review => (0x714200, 0xffefae),
            Self::Fail => (0x971d2a, 0xffe5e7),
        }
    }
}

pub struct Verdict<'a> {
    pub tone: Tone,
    pub zh: &'a str,
    pub en: &'a str,
}

pub fn verdicts(decision: &Value) -> [Verdict<'_>; 2] {
    [
        (
            "RemediationVerdict",
            "漏洞修复待确认",
            "Remediation needs review",
        ),
        (
            "IntrusionVerdict",
            "入侵线索待确认",
            "Intrusion indicators need review",
        ),
    ]
    .map(|(key, fallback_zh, fallback_en)| {
        let value = &decision[key];
        let text = value["Zh"]
            .as_str()
            .filter(|s| !s.is_empty())
            .zip(value["En"].as_str().filter(|s| !s.is_empty()));
        match (value["State"].as_str(), text) {
            (Some(state @ ("PASS" | "REVIEW" | "FAIL")), Some((zh, en))) => Verdict {
                tone: match state {
                    "PASS" => Tone::Pass,
                    "FAIL" => Tone::Fail,
                    _ => Tone::Review,
                },
                zh,
                en,
            },
            _ => Verdict {
                tone: Tone::Review,
                zh: fallback_zh,
                en: fallback_en,
            },
        }
    })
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

// The picker runs after elevation. No path from a lower-integrity process is
// accepted as a privileged log source, or exposed in the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Launch {
    Scan,
    LogFile,
    LogFolder,
}
impl Launch {
    fn arg(self) -> &'static str {
        match self {
            Self::Scan => "--desktop-deep",
            Self::LogFile => "--desktop-log-file",
            Self::LogFolder => "--desktop-log-folder",
        }
    }

    fn parse(arg: &str) -> Option<(Self, u32)> {
        let (mode, days) = arg.split_once('=')?;
        let request = [Self::Scan, Self::LogFile, Self::LogFolder]
            .into_iter()
            .find(|candidate| mode == candidate.arg())?;
        let days = days.parse().ok()?;
        matches!(days, 7 | 14 | 30 | 90).then_some((request, days))
    }
}

pub fn elevate(request: Launch, days: u32) -> Result<()> {
    ensure!(matches!(days, 7 | 14 | 30 | 90), "Invalid lookback");
    let image = nemes_local::elevation::current_image().context(
        "请将程序移至本地非同步的普通目录后重试。 / Move the app to a regular, unsynced local folder and retry.",
    )?;
    let path = image
        .path
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
    let args = format!("{}={days}", request.arg())
        .encode_utf16()
        .chain([0])
        .collect::<Vec<_>>();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        // Finish the Shell handoff before the unelevated UI exits.
        fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        // SAFETY: GetActiveWindow returns this UI thread's active window or null.
        hwnd: unsafe { GetActiveWindow() },
        lpVerb: w!("runas"),
        lpFile: path.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: strings are NUL terminated and owned until ShellExecuteEx returns.
    let launched = unsafe { ShellExecuteExW(&mut info) } != 0;
    elevation_result(launched, std::io::Error::last_os_error)
}

fn elevation_result(launched: bool, error: impl FnOnce() -> std::io::Error) -> Result<()> {
    if launched {
        return Ok(());
    }
    let e = error();
    if e.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_CANCELLED as i32) {
        anyhow::bail!("已取消管理员授权，未启动扫描。 / Elevation canceled. No scan started.");
    }
    Err(e).context("未启动管理员检查 / Administrator scan did not start")
}
pub fn requested_launch() -> Option<(Launch, u32)> {
    let mut args = std::env::args_os().skip(1);
    let request = Launch::parse(args.next()?.to_str()?)?;
    (args.next().is_none() && elevated()).then_some(request)
}

pub fn browse(report: bool, folder: bool) -> Result<Option<PathBuf>> {
    pick(
        if report {
            Picker::Report
        } else {
            Picker::Package
        },
        folder,
    )
}

enum Picker {
    Report,
    Package,
    Logs,
}

fn pick(purpose: Picker, folder: bool) -> Result<Option<PathBuf>> {
    let mut buf = vec![0u16; 32768];
    // SAFETY: picker output buffers and static titles/filters outlive the modal dialogs.
    unsafe {
        let owner = GetActiveWindow();
        if folder {
            let mut name = [0u16; 260];
            let options = BROWSEINFOW {
                hwndOwner: owner,
                pszDisplayName: name.as_mut_ptr(),
                lpszTitle: match purpose {
                    Picker::Report => w!(
                        "报告另存为，请选择可写的本机目录 / Save report as. Select a writable local folder."
                    ),
                    Picker::Package => w!("选择本地补丁目录 / Choose local package folder"),
                    Picker::Logs => w!("选择本机相关的日志目录 / Choose local logs for this host"),
                },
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
                lpstrFilter: match purpose {
                    Picker::Report => w!("JSON\0*.json\0"),
                    Picker::Package => w!("CAB / MSU / EXE\0*.cab;*.msu;*.exe\0"),
                    Picker::Logs => {
                        w!("日志 / Logs\0*.log;*.txt;*.w3c;*.csv;*.json;*.jsonl;*.ndjson;*.gz\0")
                    }
                },
                nFilterIndex: 1,
                lpstrTitle: match purpose {
                    Picker::Report => {
                        w!("选择本机的旧报告 / Select an earlier report from this host")
                    }
                    Picker::Package => w!("校验本地包 / Verify local package"),
                    Picker::Logs => w!("选择本机相关的日志文件 / Choose a local log for this host"),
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

pub fn select_log(folder: bool) -> Result<Option<PathBuf>> {
    ensure!(elevated(), "需要管理员权限 / Administrator access required");
    let Some(path) = pick(Picker::Logs, folder)? else {
        return Ok(None);
    };
    ensure!(
        path.file_name().is_some(),
        "请选择具体目录 / Select a folder below the drive root"
    );
    ensure!(
        if folder {
            path.is_dir()
        } else {
            path.is_file()
        },
        "无效日志路径 / Invalid log path"
    );
    Ok(Some(path))
}

#[derive(Default)]
pub struct LogSelection {
    paths: Vec<PathBuf>,
    pending: bool,
}

impl LogSelection {
    pub fn add(&mut self, path: PathBuf) -> Result<()> {
        if !self.paths.contains(&path) {
            ensure!(
                self.paths.len() < 16,
                "最多选择 16 项 / Select up to 16 sources"
            );
            self.paths.push(path);
            self.pending = true;
        }
        Ok(())
    }

    pub fn clear(&mut self) {
        if !self.paths.is_empty() {
            self.paths.clear();
            self.pending = true;
        }
    }

    pub fn scan_inputs(&mut self) -> Vec<PathBuf> {
        self.pending = false;
        self.paths.clone()
    }

    pub fn inputs(&self, l: Lang, admin: bool) -> String {
        let mut lines = vec![
            l.pair("可选。仅添加与本机相关的 WAF、代理或 W3C 日志。点击扫描后离线分析，选择仅在本次运行有效。",
                "Optional. Add only WAF, proxy or W3C logs for this host. Start a scan to analyze them offline. Selections last for this session."),
            l.pair("支持 LOG、TXT、W3C、CSV、JSON、JSONL、NDJSON 和 GZ。清空选择不会删除文件。",
                "Supports LOG, TXT, W3C, CSV, JSON, JSONL, NDJSON and GZ. Clearing selections keeps files intact."),
        ];
        if !admin {
            lines.push(l.pair(
                "添加日志时将先请求管理员权限，再打开选择窗口。",
                "Adding logs prompts for administrator access before opening the picker.",
            ));
        }
        lines.push(format!(
            "{}   {} / 16",
            l.pair("下次扫描附加日志源", "Additional sources for next scan"),
            self.paths.len()
        ));
        lines.extend(self.paths.iter().map(|p| format!("• {}", p.display())));
        lines.join("\n")
    }

    pub fn results(&self, l: Lang, data: &Value) -> Vec<String> {
        let mut lines = vec![l.pair("上次扫描结果", "Last scan results")];
        if self.pending {
            lines.push(l.pair(
                "选择已变更。下方结果和导出报告仍为上次扫描，请重新扫描。",
                "Selections changed. Rescan to refresh the previous results and reports.",
            ));
        }
        lines.extend(
            nemes_local::hunt_lines(data)
                .into_iter()
                .map(|(zh, en)| l.pair(&zh, &en)),
        );
        lines
    }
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
        "{}    {}",
        l.pair("主机", "Host"),
        val(&data["Host"])
    )];
    for k in ["Framework", "IIS", "HttpSys"] {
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PatchAction {
    Download,
    Downloaded,
    Installed,
    Satisfied,
    Pending,
    Review,
}

impl PatchAction {
    pub fn caption(self, lang: Lang) -> String {
        match self {
            Self::Download => lang.pair("下载补丁", "Download patch"),
            Self::Downloaded => lang.pair("已下载", "Downloaded"),
            Self::Installed => lang.pair("已安装", "Installed"),
            Self::Satisfied => lang.pair("已满足", "Satisfied"),
            Self::Pending => lang.pair("待重启", "Pending restart"),
            Self::Review => lang.pair("待核实", "Needs review"),
        }
    }
}

// A staged file is not an installed update. The engine already accounts for
// supersedence, conflicts and reboot evidence when constructing these rows.
pub fn patch_action(row: &Value) -> PatchAction {
    let evidence = row["EvidenceKB"]
        .as_str()
        .is_some_and(|kb| !kb.trim().is_empty());
    match row["State"].as_str() {
        Some("MISSING") if !evidence => {
            if matches!(
                row["CachedPackage"]["State"].as_str(),
                Some("VERIFIED" | "CACHED")
            ) {
                PatchAction::Downloaded
            } else {
                PatchAction::Download
            }
        }
        // A newer servicing stack or build can meet a prerequisite without
        // registering the exact KB. Only the engine can establish that.
        Some("REGISTERED") if row["Prerequisite"] == true => PatchAction::Satisfied,
        Some("REGISTERED") if evidence => PatchAction::Installed,
        Some("PENDING") => PatchAction::Pending,
        _ => PatchAction::Review,
    }
}

pub fn copy_patch_caption(lang: Lang) -> String {
    lang.pair("复制安装命令", "Copy install command")
}

fn unavailable(check: &mut nemes_local::Assessment, index: usize, lang: Lang) -> String {
    check.forget_cached(index);
    lang.pair(
        "无法核验本地补丁。请检查文件并重新扫描。",
        "Could not verify the local package. Check the file and rescan.",
    )
}

fn cached_patch(check: &nemes_local::Assessment, index: usize) -> Result<nemes_local::CachedPatch> {
    ensure!(
        patch_action(&check.data["Remediation"][index]) == PatchAction::Downloaded,
        "没有可用的已下载补丁 / No downloaded package available"
    );
    nemes_local::CachedPatch::for_row(&check.data, index)
}

pub fn open_downloaded(check: &mut nemes_local::Assessment, index: usize, lang: Lang) -> String {
    // Opening a folder needs no second multi-GB hash pass. Never create an
    // empty directory when the user has removed the cache.
    let Ok(dir) = nemes_local::existing_packages().and_then(|dir| {
        cached_patch(check, index)?.check_path(&dir)?;
        Ok(dir)
    }) else {
        return unavailable(check, index, lang);
    };
    match crate::open_report(&dir, true) {
        Ok(()) => lang.pair("已打开补丁目录", "Opened the packages folder"),
        Err(_) => lang.pair("无法打开补丁目录", "Could not open the packages folder"),
    }
}

pub fn start_patch_copy(
    check: &nemes_local::Assessment,
    index: usize,
) -> Result<std::sync::mpsc::Receiver<Result<String>>> {
    let patch = cached_patch(check, index)?;
    let (sender, receiver) = std::sync::mpsc::channel();
    // Only the current built-in catalog entry crosses the worker boundary.
    std::thread::Builder::new()
        .name("verify-package".into())
        .spawn(move || {
            let command =
                nemes_local::existing_packages().and_then(|dir| patch.install_command(&dir));
            let _ = sender.send(command);
        })?;
    Ok(receiver)
}

pub fn finish_patch_copy(
    check: &mut nemes_local::Assessment,
    index: usize,
    result: Result<String>,
    lang: Lang,
) -> String {
    if cached_patch(check, index)
        .and_then(|p| p.check_path(&nemes_local::existing_packages()?))
        .is_err()
    {
        return unavailable(check, index, lang);
    }
    let command = match result {
        Ok(command) => command,
        Err(e) if nemes_local::CachedPatch::invalid_content(&e) => {
            return unavailable(check, index, lang);
        }
        Err(e) => return format!("{}  {e}", lang.pair("未复制命令。", "Command not copied.")),
    };
    if command.is_empty() || command.contains(['\r', '\n', '\0']) {
        return unavailable(check, index, lang);
    }
    if !crate::ui::install_actions::write_clipboard(&command) {
        return lang.pair(
            "剪贴板不可用，请重试。",
            "Clipboard unavailable. Try again.",
        );
    }
    if readiness_for(&check.data, &check.data["Remediation"][index]["KB"]).is_some()
        && let Some(details) = windows_prerequisites(&check.data, lang)
    {
        return format!(
            "{}\n{details}",
            lang.pair("命令已复制，尚未执行。", "Command copied, not executed.")
        );
    }
    lang.pair(
        "已复制 PowerShell 安装命令，尚未执行。请先确认适用性和前置包。",
        "PowerShell install command copied, not run. Check applicability and prerequisites first.",
    )
}

fn windows_targets(data: &Value) -> [(&str, &Value); 3] {
    let win = match data["Build"].as_u64() {
        Some(14393) => "KB5143581",
        Some(20348) => "KB5143584",
        _ => "KB5143582",
    };
    [
        (win, &data["Decision"]["IIS"]),
        (
            data["HttpSysBaseline"]["TargetKB"].as_str().unwrap_or(win),
            &data["Decision"]["HttpSys"],
        ),
        ("KB5134786", &data["Decision"]["Framework"]),
    ]
}

pub fn readiness_for<'a>(data: &'a Value, kb: &Value) -> Option<&'a str> {
    windows_targets(data)
        .into_iter()
        .find(|(target, v)| kb == *target && v["InstallReadiness"].is_string())?
        .1["InstallReadiness"]
        .as_str()
}

pub fn windows_prerequisites(data: &Value, l: Lang) -> Option<String> {
    let targets = windows_targets(data);
    let (kb, guidance) = targets
        .into_iter()
        .find(|(_, v)| v["InstallReadiness"].is_string())?;
    let build = data["Build"].as_u64().unwrap_or(17763);
    let stack = data["ServicingStackRevision"]
        .as_u64()
        .map(|rev| format!("{build}.{rev}"))
        .unwrap_or_else(|| l.pair("未核实", "Unverified"));
    let version = data["UBR"].as_u64().map_or_else(
        || {
            data["Decision"]["IIS"]["Version"].as_str().map_or_else(
                || val(&data["Decision"]["HttpSys"]["Version"]),
                str::to_owned,
            )
        },
        |ubr| format!("10.0.{build}.{ubr}"),
    );
    let minimum = guidance["MinimumUBR"]
        .as_u64()
        .zip(guidance["MinimumSSU"].as_u64())
        .map(|(ubr, ssu)| {
            format!(
                "\n{}    Windows {build}.{ubr}    SSU {build}.{ssu}",
                l.pair("最低版本", "Minimum versions")
            )
        })
        .unwrap_or_default();
    Some(format!(
        "{kb}    Windows {version}    SSU {stack}{minimum}\n{}",
        l.pair(&val(&guidance["Advice"]), &val(&guidance["AdviceEn"]))
    ))
}

// The engine decides which updates and reboots are needed. Keep this short
// list independent of the detailed steps and the download button indices.
pub fn quick_steps(data: &Value, l: Lang) -> Option<(String, Vec<String>)> {
    let separator = if l == Lang::En { ". " } else { "、" };
    let lines: Vec<_> = list(&data["InstallationPlan"]["QuickSteps"])
        .map(|row| l.field(row, "Text"))
        .filter(|text| !text.trim().is_empty())
        .enumerate()
        .map(|(i, text)| format!("{}{separator}{text}", i + 1))
        .collect();
    (!lines.is_empty()).then(|| (l.pair("简明操作步骤", "Quick steps"), lines))
}

// Installation steps include checks and restarts that have no download button.
// Sort a separate projection so button indices still refer to Remediation.
pub struct InstallationStep {
    pub title: String,
    pub action: String,
    pub reboot: String,
}

pub struct InstallationOrder {
    pub title: String,
    pub steps: Vec<InstallationStep>,
    pub guide: String,
}

pub fn installation_order(data: &Value, l: Lang) -> Option<InstallationOrder> {
    let mut rows: Vec<_> = list(&data["InstallationPlan"]["Steps"]).collect();
    if rows.is_empty() {
        return None;
    }
    rows.sort_by_key(|r| r["Order"].as_u64().unwrap_or(u64::MAX));
    let steps = rows
        .into_iter()
        .map(|r| {
            let role = match r["Role"].as_str() {
                Some("REQUIRED") => l.pair("必要前置包", "Required prerequisite"),
                Some("RECOMMENDED") => l.pair("推荐更新", "Recommended update"),
                Some("TARGET") => l.pair("目标补丁", "Target update"),
                Some("REBOOT") => l.pair("整机重启", "Restart Windows"),
                _ => l.pair("核实条件", "Review"),
            };
            let kb = r["KB"].as_str().unwrap_or_default().trim();
            let title = if kb.is_empty() {
                format!("{}. {role}", val(&r["Order"]))
            } else {
                format!("{}. {kb}   ·   {role}", val(&r["Order"]))
            };
            InstallationStep {
                title,
                action: l.field(r, "Action"),
                reboot: format!(
                    "{}    {}",
                    l.pair("重启要求", "Restart requirements"),
                    l.field(r, "Reboot")
                ),
            }
        })
        .collect();
    Some(InstallationOrder {
        title: l.pair("本机安装顺序", "Installation order for this device"),
        steps,
        guide: l.pair(
            "“下载全部缺项”包含已确认缺少的必要前置包，跳过已满足项。请先处理待重启项，核实证据不足的项目。手动选包仅用于备包，安装时请按本机顺序操作。",
            "Download missing includes confirmed missing prerequisites and skips those already met. Resolve pending restarts and verify uncertain items first. Manual selection only stages files. Follow this device’s installation order.",
        ),
    })
}

pub fn installation_guide(data: &Value, l: Lang) -> Option<String> {
    list(&data["Remediation"])
        .any(|r| matches!(patch_action(r), PatchAction::Download | PatchAction::Downloaded))
        .then(|| l.pair(
            "先核实前置包和适用性。手动安装缺失更新，按要求重启并复扫。不要仅因时间证据缺失而再次重启。",
            "Check prerequisites and applicability. Manually install missing updates, reboot as required and rescan. Missing timestamps alone do not justify another reboot.",
        ))
}

pub fn remediation(data: &Value, l: Lang) -> String {
    let mut s = Vec::new();
    if let Some(order) = installation_order(data, l) {
        s.push(order.title);
        for step in order.steps {
            s.push(format!("{}\n{}\n{}", step.title, step.action, step.reboot));
        }
        s.push(order.guide);
        s.push(String::new());
    }
    s.push(l.pair("本机补丁状态", "Update status for this device"));
    let plan = &data["Decision"]["Plan"];
    if plan["Count"].is_null() {
        s.push(l.pair(
            "适用范围不完整，请先核实环境证据。",
            "Applicability is incomplete. Review environment evidence first.",
        ))
    }
    if plan["Count"] == 0 && list(&data["Remediation"]).next().is_none() {
        s.push(l.pair("无适用补丁", "No applicable updates"))
    }
    for r in list(&data["Remediation"]) {
        let includes = r["Includes"]
            .as_str()
            .filter(|kb| !kb.is_empty())
            .map(|kb| format!("  ({} {kb})", l.pair("包含", "includes")))
            .unwrap_or_default();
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
    s.push(
        windows_prerequisites(data, l)
            .unwrap_or_else(|| l.pair(&val(&iis["Advice"]), &val(&iis["AdviceEn"]))),
    );
    let http = &data["Decision"]["HttpSys"];
    s.push(format!(
        "HTTP.sys     {} → {}    {}\n{}",
        val(&http["Version"]),
        val(&http["Minimum"]),
        l.field(http, "PatchState"),
        l.pair(&val(&http["Advice"]), &val(&http["AdviceEn"]))
    ));
    s.push(format!(
        "{}   {}",
        l.pair("最近启动 UTC", "Last boot UTC"),
        val(&data["BootUtc"])
    ));
    s.extend(list(&data["PatchTimeline"]).map(|row| l.field(row, "Reason")));
    s.extend(installation_guide(data, l));
    s.join("\n")
}
// A tailored response may repeat or extend the original investigation advice.
// Merge by language so the same guidance appears only once in bilingual mode.
pub fn investigation(c: &Value, l: Lang) -> String {
    let combine = |advice: &str, response: &str| {
        let first = c[advice].as_str().unwrap_or_default();
        let second = c[response].as_str().unwrap_or_default();
        if second.is_empty() || first.starts_with(second) {
            first.to_owned()
        } else if second.starts_with(first) {
            second.to_owned()
        } else {
            format!("{first}\n{second}")
        }
    };
    l.pair(
        &combine("IncidentAdvice", "ResponseZh"),
        &combine("IncidentAdviceEn", "ResponseEn"),
    )
}

pub fn attribution(data: &Value, l: Lang) -> String {
    let mut s = vec![];
    for k in ["Framework", "IIS", "HttpSys"] {
        let c = &data["Decision"][k];
        s.push(format!(
            "{}   {}\n{}\n{}",
            val(&c["CVE"]),
            l.field(c, "IncidentState"),
            l.field(c, "Attribution"),
            investigation(c, l)
        ));
    }
    s.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remediation_and_intrusion_colors_are_independent_and_readable() {
        let mut data = serde_json::json!({"Decision":{"Risk":"警告","ExitCode":6}});
        for (fix, left) in [
            ("PASS", Tone::Pass),
            ("FAIL", Tone::Fail),
            ("REVIEW", Tone::Review),
        ] {
            for (incident, right) in [
                ("PASS", Tone::Pass),
                ("FAIL", Tone::Fail),
                ("REVIEW", Tone::Review),
            ] {
                data["Decision"]["RemediationVerdict"] =
                    serde_json::json!({"State":fix,"Zh":"修复","En":"Fix"});
                data["Decision"]["IntrusionVerdict"] =
                    serde_json::json!({"State":incident,"Zh":"线索","En":"Indicators"});
                let [remediation, intrusion] = verdicts(&data["Decision"]);
                assert_eq!((remediation.tone, intrusion.tone), (left, right));
                assert_eq!((remediation.zh, intrusion.en), ("修复", "Indicators"));
            }
        }
        assert!(!overview(&data, Lang::Zh).contains("警告"));
        let unknown = serde_json::json!({"RemediationVerdict":{"State":"PASS"}});
        for v in verdicts(&unknown) {
            assert_eq!(v.tone, Tone::Review);
            assert!(v.zh.contains("待确认"));
        }
        let luminance = |color: u32| {
            let channel = |shift: u32| {
                let v = f64::from((color >> shift) & 255) / 255.;
                if v < 0.04045 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * channel(16) + 0.7152 * channel(8) + 0.0722 * channel(0)
        };
        for tone in [Tone::Pass, Tone::Review, Tone::Fail] {
            let (fg, bg) = tone.colors();
            assert!((luminance(bg) + 0.05) / (luminance(fg) + 0.05) >= 4.5);
        }
    }
    #[test]
    fn launch_accepts_only_the_fixed_action_and_lookback() {
        for mode in [Launch::Scan, Launch::LogFile, Launch::LogFolder] {
            let arg = format!("{}=30", mode.arg());
            assert_eq!(Launch::parse(&arg), Some((mode, 30)));
            assert_eq!(Launch::parse(&format!("{arg} C:\\Logs")), None);
        }
        assert_eq!(Launch::parse("--desktop-log-folder=1"), None);
        assert_eq!(Launch::parse("--desktop-log=C:\\Logs"), None);
    }

    #[test]
    fn log_selection_is_session_only_and_never_rewrites_previous_inputs() {
        let mut selected = LogSelection::default();
        for i in 0..16 {
            selected.add(format!("C:\\Logs\\{i}.csv").into()).unwrap();
        }
        selected.add(r"C:\Logs\0.csv".into()).unwrap();
        assert!(selected.add(r"C:\Logs\extra.csv".into()).is_err());
        assert!(selected.pending);
        let first = selected.scan_inputs();
        assert!(!selected.pending);
        assert_eq!(first, selected.scan_inputs());
        selected.clear();
        assert!(selected.pending);
        let old = serde_json::json!({"Hunt":{"Records":2, "Limited":false}});
        let result = selected.results(Lang::En, &old).join("\n");
        assert!(result.contains("Selections changed") && result.contains("CVE-2026-145705"));
        assert!(selected.scan_inputs().is_empty());
        assert_eq!(first.len(), 16);
        assert!(LogSelection::default().paths.is_empty());
    }

    #[test]
    fn tailored_response_extends_advice_without_repeating_it() {
        let case = serde_json::json!({"IncidentAdvice":"复核。","IncidentAdviceEn":"Review.",
            "ResponseZh":"复核。轮换密钥。","ResponseEn":"Review. Rotate keys."});
        assert_eq!(
            investigation(&case, Lang::Both),
            "复核。轮换密钥。 / Review. Rotate keys."
        );
    }

    #[test]
    fn http_sys_prerequisites_apply_even_on_a_non_iis_host() {
        let data = serde_json::json!({"Build":20348, "UBR":3932,
            "HttpSysBaseline":{"TargetKB":"KB5143584"},
            "Decision":{"IIS":{"PatchState":"NOT_APPLICABLE"}, "HttpSys":{"InstallReadiness":"NEEDS_SSU"}}});
        assert_eq!(
            readiness_for(&data, &Value::from("KB5143584")),
            Some("NEEDS_SSU")
        );
        assert!(
            windows_prerequisites(&data, Lang::Both)
                .unwrap()
                .contains("KB5143584")
        );
    }

    #[test]
    fn quick_steps_share_numbering_and_keep_the_engine_reboot_decision() {
        let data = serde_json::json!({"InstallationPlan":{"QuickSteps":[
            {"Order":1,"TextZh":"安装 KB5143584","TextEn":"Install KB5143584"},
            {"Order":2,"TextZh":"重启并复扫","TextEn":"Restart and rescan"}
        ]}});
        let (title, zh) = quick_steps(&data, Lang::Zh).unwrap();
        assert_eq!(title, "简明操作步骤");
        assert_eq!(zh, ["1、安装 KB5143584", "2、重启并复扫"]);
        let (title, en) = quick_steps(&data, Lang::En).unwrap();
        assert_eq!(title, "Quick steps");
        assert_eq!(en, ["1. Install KB5143584", "2. Restart and rescan"]);
        let (_, both) = quick_steps(&data, Lang::Both).unwrap();
        assert_eq!(both[0], "1、安装 KB5143584 / Install KB5143584");
        assert_eq!(both[1], "2、重启并复扫 / Restart and rescan");
        let no_reboot = serde_json::json!({"InstallationPlan":{"QuickSteps":[
            {"Order":1,"TextZh":"无需操作","TextEn":"No action required"}
        ]}});
        assert_eq!(
            quick_steps(&no_reboot, Lang::Zh).unwrap().1,
            ["1、无需操作"]
        );
        assert!(quick_steps(&Value::Null, Lang::Both).is_none());
        let empty = serde_json::json!({"InstallationPlan":{"QuickSteps":[]}});
        assert!(quick_steps(&empty, Lang::Zh).is_none());
    }

    #[test]
    fn installation_steps_follow_engine_order_and_language_without_reordering_packages() {
        let data = serde_json::json!({
            "InstallationPlan":{"Steps":[
                {"Order":3,"Role":"TARGET","KB":"KB5143582","ActionZh":"安装目标更新","ActionEn":"Install the update","RebootZh":"安装后重启","RebootEn":"Restart after installation"},
                {"Order":1,"Role":"REQUIRED","KB":"KB5005112","ActionZh":"安装堆栈更新","ActionEn":"Install the SSU","RebootZh":"无需重启","RebootEn":"No restart required"},
                {"Order":2,"Role":"REVIEW","KB":"","ActionZh":"复核系统版本","ActionEn":"Verify the build","RebootZh":"先核实","RebootEn":"Check first"}
            ]},
            "Remediation":[{"KB":"KB5143582","State":"MISSING","StatusZh":"缺失","StatusEn":"Missing"}]
        });
        let en = installation_order(&data, Lang::En).unwrap();
        assert_eq!(en.steps.len(), 3);
        assert!(en.steps[0].title.starts_with("1. KB5005112"));
        assert_eq!(en.steps[0].action, "Install the SSU");
        assert!(en.steps[0].reboot.ends_with("No restart required"));
        assert_eq!(en.steps[1].title, "2. Review");
        assert!(en.steps[2].title.starts_with("3. KB5143582"));
        assert!(en.steps[2].reboot.ends_with("Restart after installation"));
        assert!(en.guide.contains("Download missing"));
        let zh = remediation(&data, Lang::Zh);
        assert!(zh.starts_with("本机安装顺序\n1. KB5005112"));
        assert!(zh.contains("下载全部缺项") && zh.contains("安装后重启"));
        assert!(!zh.contains("Install the SSU"));
        let both = remediation(&data, Lang::Both);
        assert!(both.contains("安装堆栈更新 / Install the SSU"));
        assert!(both.contains("先核实 / Check first") && both.contains("缺失 / Missing"));
        assert_eq!(data["InstallationPlan"]["Steps"][0]["Order"], 3);
        assert_eq!(patch_action(&data["Remediation"][0]), PatchAction::Download);
    }

    #[test]
    fn absent_or_empty_steps_do_not_create_a_guide() {
        for data in [
            Value::Null,
            serde_json::json!({"InstallationPlan":{"Steps":[]}}),
        ] {
            assert!(installation_order(&data, Lang::Both).is_none());
            assert!(!remediation(&data, Lang::En).contains("Download missing"));
        }
    }

    #[test]
    fn pending_prerequisites_show_local_versions_without_inventing_an_ssu() {
        let mut data = serde_json::json!({"Decision":{"IIS":{"Version":"10.0.17763.107",
            "Advice":"先核对 KB5005112","AdviceEn":"Check KB5005112 first"}}});
        assert!(windows_prerequisites(&data, Lang::Both).is_none());
        data["Decision"]["IIS"]["InstallReadiness"] = "NEEDS_LCU".into();
        let note = windows_prerequisites(&data, Lang::Both).unwrap();
        for expected in [
            "KB5143582",
            "17763.107",
            "未核实",
            "Unverified",
            "先核对",
            "Check KB5005112 first",
        ] {
            assert!(note.contains(expected));
        }
        data["ServicingStackRevision"] = 7557.into();
        let note = windows_prerequisites(&data, Lang::En).unwrap();
        assert!(note.is_ascii() && note.contains("SSU 17763.7557"));
    }

    #[test]
    fn server_2022_readiness_matches_only_its_windows_rollup() {
        let data = serde_json::json!({"Build":20348,"UBR":3932,"ServicingStackRevision":3919,
            "Decision":{"IIS":{"InstallReadiness":"NEEDS_SSU","MinimumUBR":3932,"MinimumSSU":3920}}});
        let details = windows_prerequisites(&data, Lang::Both).unwrap();
        assert!(
            details.contains("KB5143584")
                && details.contains("20348.3919")
                && details.contains("20348.3920")
        );
        assert_eq!(
            readiness_for(&data, &serde_json::json!("KB5143584")),
            Some("NEEDS_SSU")
        );
        for other in ["KB5143582", "KB5137284", "KB5137287"] {
            assert_eq!(readiness_for(&data, &serde_json::json!(other)), None);
        }
    }

    #[test]
    fn server_2016_uses_windows_versions_for_the_standalone_framework_rollup() {
        let data = serde_json::json!({"Build":14393,"UBR":8246,"ServicingStackRevision":7691,
            "Decision":{"Framework":{"Version":"2.0.50727.9192","InstallReadiness":"NEEDS_SSU",
                "Advice":"先安装 KB5134638","AdviceEn":"Install KB5134638 first"}}});
        let note = windows_prerequisites(&data, Lang::Both).unwrap();
        assert!(
            note.contains("KB5134786")
                && note.contains("14393.8246")
                && note.contains("SSU 14393.7691")
        );
        assert!(!note.contains("17763") && !note.contains("2.0.50727"));
        assert_eq!(
            readiness_for(&data, &Value::from("KB5134786")),
            Some("NEEDS_SSU")
        );
        assert_eq!(readiness_for(&data, &Value::from("KB5137295")), None);
    }

    #[test]
    fn prerequisite_actions_use_engine_state_even_with_cached_files() {
        use PatchAction::*;
        use serde_json::json;
        let mut row = json!({"KB":"KB5005112","Components":"SSU","Prerequisite":true,
            "State":"MISSING","EvidenceKB":null});
        assert_eq!(patch_action(&row), Download);
        row["CachedPackage"] = json!({"State":"CACHED"});
        for (state, expected) in [
            ("MISSING", Downloaded),
            ("REGISTERED", Satisfied),
            ("PENDING", Pending),
            ("REVIEW", Review),
        ] {
            row["State"] = json!(state);
            assert_eq!(patch_action(&row), expected);
        }
        assert_eq!(Satisfied.caption(Lang::Both), "已满足 / Satisfied");
        assert_eq!(Pending.caption(Lang::En), "Pending restart");
        assert_eq!(Pending.caption(Lang::Zh), "待重启");
    }

    #[test]
    fn patch_actions_distinguish_installed_superseded_missing_and_unknown() {
        use PatchAction::*;
        use serde_json::json;
        for (state, evidence, expected) in [
            ("MISSING", "", Download),
            ("REGISTERED", "KB5143582", Installed),
            ("REGISTERED", "KB5143899", Installed),
            ("REGISTERED", "", Review),
            ("MISSING", "KB5143899", Review),
            ("REVIEW", "KB5143899", Review),
            ("VERIFIED", "", Review),
        ] {
            let row = json!({"KB":"KB5143582","State":state,"EvidenceKB":evidence});
            assert_eq!(patch_action(&row), expected);
            let data = json!({"Remediation":[row]});
            assert_eq!(
                installation_guide(&data, Lang::Both).is_some(),
                expected == Download
            );
        }
        assert_eq!(Installed.caption(Lang::Both), "已安装 / Installed");
        let mut row = json!({"State":"MISSING","CachedPackage":{"State":"CACHED"}});
        assert_eq!(patch_action(&row), Downloaded);
        assert_eq!(Downloaded.caption(Lang::Both), "已下载 / Downloaded");
        row["State"] = json!("REGISTERED");
        row["EvidenceKB"] = json!("KB5143899");
        assert_eq!(patch_action(&row), Installed);
        row["State"] = json!("REVIEW");
        assert_eq!(patch_action(&row), Review);
    }

    #[test]
    fn only_successful_elevation_releases_the_original_window() {
        assert!(elevation_result(true, || panic!("stale error")).is_ok());
        let cancel =
            elevation_result(false, || std::io::Error::from_raw_os_error(1223)).unwrap_err();
        assert!(cancel.to_string().contains("已取消管理员授权"));
        assert!(cancel.to_string().contains("No scan started"));
        let denied = elevation_result(false, || std::io::Error::from_raw_os_error(5)).unwrap_err();
        assert_eq!(
            denied
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(5)
        );
    }
}
