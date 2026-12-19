//! Windows desktop application with an explicit local OSS acceptance check.
#![cfg_attr(not(test), windows_subsystem = "windows")]

#[cfg(not(all(
    windows,
    target_arch = "x86_64",
    target_env = "msvc",
    feature = "desktop"
)))]
compile_error!(
    "Build the standalone desktop package for x86_64-pc-windows-msvc with default features."
);

#[path = "../release/nemes-local/address.rs"]
mod address;
#[path = "../release/nemes-local/compat.rs"]
mod compat;
#[path = "../release/nemes-local/desk.rs"]
mod desk;
mod nemes_local;
#[path = "../release/nemes-local/picker.rs"]
mod picker;
#[path = "../release/nemes-local/platform.rs"]
mod platform;
#[path = "../release/nemes-local/ui.rs"]
mod ui;

use anyhow::{Context, Result, anyhow, ensure};
use nemes_local::{Assessment, Options, WsusOptions, test_wsus_connection};
use std::{
    os::windows::ffi::OsStrExt,
    path::Path,
    sync::{
        atomic::{AtomicI32, Ordering},
        mpsc::{self, Receiver},
    },
};
use windows_sys::Win32::UI::{
    Shell::{SEE_MASK_FLAG_NO_UI, SHELLEXECUTEINFOW, ShellExecuteExW},
    WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW, SW_SHOWNORMAL},
};

static EXIT: AtomicI32 = AtomicI32::new(3);
fn exit_code() -> i32 {
    EXIT.load(Ordering::Relaxed)
}

enum Update {
    Progress(u8),
    Packages(String),
    Finished(Result<Assessment>),
}

fn stage_name(stage: u8) -> &'static str {
    match stage {
        1 => "系统、事件与 .NET / Host, events and .NET",
        2 => "IIS、工作进程与适用更新 / IIS, workers and applicable updates",
        3 => "访问日志与文件 / Request logs and files",
        4 => "本机补丁与前置包清单 / Local update and prerequisite plan",
        _ => "准备检查 / Preparing",
    }
}

fn choose_wsus(current: &str, settings: &mut WsusOptions) -> Result<Option<String>> {
    address::prompt(current, settings)
}

enum DownloadRequest {
    Missing(serde_json::Value),
    Manual(nemes_local::Selection),
}

// No scan, verdict or report is needed for an explicit catalog download.
fn choose_download(
    input: Option<serde_json::Value>,
    wsus_url: &mut String,
    settings: &mut WsusOptions,
) -> Result<Option<Receiver<DownloadUpdate>>> {
    if wsus_url.is_empty() {
        let Some(url) = choose_wsus("", settings)? else {
            return Ok(None);
        };
        if url.is_empty() {
            return Ok(None);
        }
        *wsus_url = url;
    }
    let catalog = nemes_local::catalog_groups();
    let preferred = input
        .as_ref()
        .and_then(|data| catalog.iter().position(|g| g.matches(data)))
        .or_else(|| {
            picker::local_target().and_then(|host| catalog.iter().position(|g| g.matches(&host)))
        });
    let mapped = settings
        .oss
        .then(|| nemes_local::oss_labels(wsus_url, settings.oss_hash, &catalog))
        .transpose()?;
    let groups: Vec<_> = catalog
        .iter()
        .enumerate()
        .map(|(i, g)| picker::Group {
            label: g.label.clone(),
            items: mapped.as_ref().map_or_else(
                || g.labels().into_iter().map(|s| (s, true)).collect(),
                |rows| rows[i].clone(),
            ),
        })
        .collect();
    let missing = input
        .as_ref()
        .filter(|data| data["MissingPlanAvailable"] == true)
        .and_then(|data| data["Decision"]["Plan"]["MissingKBs"].as_str());
    // Merely opening or switching the picker is offline. The query button
    // checks only this snapshot of the endpoint and the selected OS group.
    // Its observations never replace the fresh query performed by download.
    let origin = wsus_url.clone();
    let options = *settings;
    let lookup = move |index: usize| {
        nemes_local::catalog_groups().get(index).map_or_else(
            || "请选择系统版本 / Select a Windows version".into(),
            |group| group.query(&origin, options),
        )
    };
    let Some(choice) = picker::prompt(&groups, preferred, missing, options.oss, lookup)? else {
        return Ok(None);
    };
    let request = match choice {
        picker::Choice::Plan => {
            DownloadRequest::Missing(input.context("没有扫描结果 / Scan unavailable")?)
        }
        picker::Choice::Manual(group, indices) => {
            let group = catalog
                .get(group)
                .context("请选择系统版本 / Select a Windows version")?;
            DownloadRequest::Manual(group.select(&indices)?)
        }
    };
    start_download(request, wsus_url, options).map(Some)
}

fn choose_remediation(
    input: Option<serde_json::Value>,
    index: usize,
    url: &mut String,
    settings: &mut WsusOptions,
) -> Result<Option<Receiver<DownloadUpdate>>> {
    let input = input.context("没有扫描结果 / Scan unavailable")?;
    let target = nemes_local::remediation_input(input, index)?;
    choose_missing(Some(target), url, settings)
}

fn choose_missing(
    input: Option<serde_json::Value>,
    url: &mut String,
    settings: &mut WsusOptions,
) -> Result<Option<Receiver<DownloadUpdate>>> {
    let input = input.filter(|i| i["MissingPlanAvailable"] == true)
        .context("没有已确认的补丁缺项，仍可使用“下载补丁”手动选包。 / No confirmed missing packages. Use Download patches for manual selection.")?;
    if url.is_empty() {
        let Some(source) = choose_wsus("", settings)?.filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        *url = source;
    }
    start_download(DownloadRequest::Missing(input), url, *settings).map(Some)
}

fn choose_offline(
    input: Option<serde_json::Value>,
    folder: bool,
) -> Result<Option<Receiver<DownloadUpdate>>> {
    let Some(path) = desk::browse(false, folder)? else {
        return Ok(None);
    };
    nemes_local::transfer::reset_download();
    start_offline(input, path).map(Some)
}

fn standalone_status(value: &serde_json::Value) -> String {
    let mut data = serde_json::json!({"Downloads": value});
    nemes_local::summarize_downloads(&mut data);
    nemes_local::download_lines(&data)
}

enum DownloadUpdate {
    Progress(String),
    Finished(Result<serde_json::Value>),
}

// Only explicit download actions reach this worker. Never give a scan a server URL.
fn start_download(
    request: DownloadRequest,
    wsus_url: &str,
    settings: WsusOptions,
) -> Result<Receiver<DownloadUpdate>> {
    if let DownloadRequest::Missing(input) = &request {
        ensure!(
            input["MissingPlanAvailable"] == true,
            "没有可下载的缺项 / No missing packages available"
        );
    }
    let origin = if settings.oss {
        wsus_url.to_owned()
    } else {
        nemes_local::wsus_origin(wsus_url)?
    };
    ensure!(
        !origin.is_empty(),
        "请先选择下载来源 / Select a download source first"
    );
    nemes_local::transfer::reset_download();
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .name("package-download".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(|| {
                let progress = |message| {
                    let _ = sender.send(DownloadUpdate::Progress(message));
                };
                match request {
                    DownloadRequest::Missing(input) => {
                        let mut result =
                            nemes_local::download_packages(&input, &origin, settings, progress);
                        if let Some(kb) = input.get("RequestedKB") {
                            result["RequestedKB"] = kb.clone();
                        }
                        result
                    }
                    DownloadRequest::Manual(selection) => {
                        selection.download(&origin, settings, progress)
                    }
                }
            })
            .map_err(|_| anyhow!("下载意外中止 / Download interrupted unexpectedly"));
            let _ = sender.send(DownloadUpdate::Finished(result));
        })
        .context("无法启动下载 / Cannot start download")?;
    Ok(receiver)
}

// Local verification never enters the WSUS or OSS transport.
fn start_offline(
    input: Option<serde_json::Value>,
    path: std::path::PathBuf,
) -> Result<Receiver<DownloadUpdate>> {
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .name("package-import".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(|| {
                nemes_local::verify_offline(input.as_ref(), &path, |message| {
                    let _ = sender.send(DownloadUpdate::Progress(message));
                })
            })
            .unwrap_or_else(|_| {
                Err(anyhow!(
                    "离线校验意外中止 / Offline verification interrupted"
                ))
            });
            let _ = sender.send(DownloadUpdate::Finished(result));
        })
        .context("无法启动离线校验 / Cannot start offline verification")?;
    Ok(receiver)
}

fn start_check(days: u32, hunt_logs: Vec<std::path::PathBuf>) -> Receiver<Update> {
    let (sender, receiver) = mpsc::channel();
    let worker = sender.clone();
    let started = std::thread::Builder::new()
        .name("local-check".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(|| {
                nemes_local::assess(
                    Options {
                        days,
                        hunt_logs,
                        ..Options::default()
                    },
                    |step| {
                        let _ = worker.send(Update::Progress(step));
                    },
                    |plan| {
                        let _ = worker.send(Update::Packages(plan));
                    },
                )
            })
            .unwrap_or_else(|_| Err(anyhow!("检查意外中止 / Check interrupted unexpectedly")));
            let _ = worker.send(Update::Finished(result));
        });
    if let Err(error) = started {
        let _ = sender.send(Update::Finished(
            Err(error).context("无法启动检查 / Cannot start check"),
        ));
    }
    receiver
}

// Invoked only by explicit user action. No shell commands, report data or URL arguments.
fn open_report(target_path: &Path, is_folder: bool) -> Result<()> {
    let path = nemes_local::safe_path(target_path, false)?;
    ensure!(
        if is_folder {
            path.is_dir()
        } else {
            path.is_file()
        },
        "报告已移动或删除 / Report moved or deleted"
    );
    let target: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_FLAG_NO_UI,
        lpVerb: windows_sys::w!("open"),
        lpFile: target.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: verb and path are valid NUL-terminated strings throughout the call.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let message = if is_folder {
            "无法打开目录 / Cannot open the folder"
        } else {
            "HTML 已保存，请在报告目录中手动打开 report.html。 / HTML saved. Open report.html in the report folder."
        };
        let err = std::io::Error::last_os_error();
        return Err(err).with_context(|| format!("{message}\n{}", path.display()));
    }
    Ok(())
}

fn open_packages() -> Result<()> {
    let path = nemes_local::packages_directory()
        .context("无法创建或访问补丁目录 / Cannot create or access the package folder")?;
    open_report(&path, true).context("无法打开补丁目录 / Cannot open the package folder")
}

// The field test is an explicit operator action. Do not start the GUI, request
// elevation, install an update or write a scan report.
fn test_oss(kb: Option<&str>) -> i32 {
    use serde_json::{Value, json};
    use std::io::Write;
    let host = picker::local_target().unwrap_or(Value::Null);
    let mut data = match kb {
        Some(kb) => nemes_local::test_oss_download(&host, &kb.to_ascii_uppercase()),
        None => json!({"Result":"KB_REQUIRED"}),
    };
    data["ToolVersion"] = json!(env!("CARGO_PKG_VERSION"));
    data["Build"] = host["Build"].clone();
    data["UBR"] = json!(nemes_local::reg_dword(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "UBR"
    ));
    let code = if data["Result"] == "PRIMARY_VERIFIED" {
        0
    } else {
        2
    };
    let output = format!("{data}\n");
    if std::io::stdout()
        .lock()
        .write_all(output.as_bytes())
        .is_err()
    {
        return 3;
    }
    code
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|arg| arg == "--test-oss") {
        let kb = args.next();
        let id = if args.next().is_none() {
            kb.as_deref().and_then(|s| s.to_str())
        } else {
            None
        };
        std::process::exit(test_oss(id));
    }
    let result = if platform::hardware_graphics_available() {
        platform::launch().or_else(|gpu| {
            compat::launch()
                .with_context(|| format!("图形界面初始化失败 / UI initialization failed\n{gpu:#}"))
        })
    } else {
        compat::launch()
    };
    let code = result.unwrap_or_else(|error| {
        let message: Vec<_> = format!("{error:#}").encode_utf16().chain([0]).collect();
        // SAFETY: valid strings are live through the modal dialog.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                message.as_ptr(),
                windows_sys::w!("NemesIIS Local"),
                MB_OK | MB_ICONERROR,
            );
        }
        3
    });
    std::process::exit(code);
}
