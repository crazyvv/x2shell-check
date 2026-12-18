//! Recheck selected KBs, including prerequisites absent from the CVE baseline.
//! A second inventory does not modify the security verdict of the original scan.
use super::{host::visit_cbs, registry, safe_path};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::{collections::HashMap, path::PathBuf};
use windows_sys::Win32::System::SystemInformation::{
    GetNativeSystemInfo, PROCESSOR_ARCHITECTURE_AMD64, SYSTEM_INFO,
};
use wmi::WMIConnection;

pub(super) fn folder() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    safe_path(
        &exe.parent().context("EXE directory")?.join("Packages"),
        true,
    )
}

pub(super) fn ssu(build: u64) -> Option<u64> {
    let version =
        registry(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Version")
            .ok()?;
    let prefix = format!("10.0.{build}.");
    let mut latest = None;
    for entry in version.enum_values() {
        let (name, _) = entry.ok()?;
        if let Some(revision) = name.strip_prefix(&prefix) {
            latest = latest.max(revision.parse().ok());
        }
    }
    latest
}

pub(super) fn x64() -> bool {
    let mut info = SYSTEM_INFO::default();
    // SAFETY: GetNativeSystemInfo fills a SYSTEM_INFO including its processor union.
    unsafe {
        GetNativeSystemInfo(&mut info);
        info.Anonymous.Anonymous.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64
    }
}

#[derive(Deserialize)]
struct Fix {
    #[serde(rename = "HotFixID")]
    id: Option<String>,
}

fn combine(previous: &str, state: u32) -> &'static str {
    match (previous, state) {
        // Install pending or uninstall pending. Neither is safe to service again.
        ("PENDING", _) | (_, 0x60 | 0x05) => "PENDING",
        ("REVIEW", _) => "REVIEW",
        (_, 0x70 | 0x80) => "INSTALLED",
        // Superseded, staged, transitional or contradictory evidence needs review.
        _ => "REVIEW",
    }
}

pub(super) fn states(kbs: &[String]) -> Result<HashMap<String, &'static str>> {
    let mut inventory: HashMap<_, _> = kbs.iter().cloned().map(|k| (k, "ABSENT")).collect();
    let wmi = WMIConnection::new()?;
    for fix in wmi.raw_query::<Fix>("SELECT HotFixID FROM Win32_QuickFixEngineering")? {
        if let Some(kb) = fix.id
            && let Some(entry) = inventory.get_mut(&kb.to_ascii_uppercase())
        {
            *entry = "INSTALLED";
        }
    }
    visit_cbs(
        &mut inventory,
        None,
        || false,
        |entry, state, _| {
            *entry = combine(entry, state);
        },
    )?;
    Ok(inventory)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_or_unknown_cbs_outranks_qfe() {
        assert_eq!(combine("ABSENT", 0x70), "INSTALLED");
        assert_eq!(combine("INSTALLED", 0x60), "PENDING");
        assert_eq!(combine("PENDING", 0x70), "PENDING");
        assert_eq!(combine("INSTALLED", 0x50), "REVIEW");
        assert_eq!(combine("REVIEW", 0x80), "REVIEW");
    }
}
