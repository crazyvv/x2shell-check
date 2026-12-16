//! The standalone package has one entry point: a Windows desktop window.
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

#[path = "../release/nemes-local/compat.rs"]
mod compat;
mod nemes_local;
#[path = "../release/nemes-local/platform.rs"]
mod platform;
#[path = "../release/nemes-local/ui.rs"]
mod ui;

use anyhow::{Context, Result, anyhow, ensure};
use nemes_local::{Assessment, Options};
use std::{
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr::null,
    sync::{
        atomic::{AtomicI32, Ordering},
        mpsc::{self, Receiver},
    },
};
use windows_sys::Win32::UI::{
    Shell::ShellExecuteW,
    WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW, SW_SHOWNORMAL},
};

static EXIT: AtomicI32 = AtomicI32::new(3);
fn exit_code() -> i32 {
    EXIT.load(Ordering::Relaxed)
}

enum Update {
    Progress(u8),
    Finished(Result<Assessment>),
}

fn stage_name(stage: u8) -> &'static str {
    match stage {
        1 => "系统、事件与更新 / Host, events and updates",
        2 => "IIS、工作进程与持久化 / IIS, workers and persistence",
        3 => "访问日志与文件 / Request logs and files",
        4 => "生成本机报告 / Writing local reports",
        _ => "准备检查 / Preparing",
    }
}

// WMI, Windows event handles and the inventory all live on the same worker.
// Send the actual assessment to the UI only after all three files have been written.
fn start_check(days: u32) -> Receiver<Update> {
    let (sender, receiver) = mpsc::channel();
    let worker = sender.clone();
    let started = std::thread::Builder::new()
        .name("local-check".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(|| {
                nemes_local::assess(
                    Options {
                        days,
                        ..Options::default()
                    },
                    |step| {
                        let _ = worker.send(Update::Progress(step));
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
fn open_report(folder: &Path, is_folder: bool) -> Result<()> {
    let path = if is_folder {
        folder.to_owned()
    } else {
        folder.join("report.html")
    };
    let path = nemes_local::safe_path(&path, false)?;
    ensure!(
        if is_folder {
            path.is_dir()
        } else {
            path.is_file()
        },
        "报告已移动或删除 / Report moved or deleted"
    );
    let target: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: verb and path are valid NUL-terminated strings throughout the call.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            windows_sys::w!("open"),
            target.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    ensure!(
        result as isize > 32,
        "无法打开报告或目录 / Cannot open the report or folder"
    );
    Ok(())
}

fn main() {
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
