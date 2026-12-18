//! Recheck selected KBs, including prerequisites absent from the CVE baseline.
//! A second inventory does not modify the security verdict of the original scan.
use super::{host::visit_cbs, registry, safe_path};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::{collections::HashMap, path::PathBuf};
use windows_sys::Win32::System::SystemInformation::{
    GetNativeSystemInfo, PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_INTEL, SYSTEM_INFO,
};
use winreg::{enums::REG_SZ, types::FromRegValue};
use wmi::WMIConnection;

pub(super) fn folder() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    safe_path(
        &exe.parent().context("EXE directory")?.join("Packages"),
        true,
    )
}

// WSUS detectoid 8b031147-1af6-460c-b9c5-fc3fd195d738 checks the active
// servicing stack on 14393. A KB registration, staged CBS Version entry or
// the OS UBR alone cannot establish which stack is active.
fn stack_key_14393(arch: u16) -> Option<&'static str> {
    match arch {
        PROCESSOR_ARCHITECTURE_AMD64 => Some(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\Winners\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_none_4a207b402ad93a1c\10.0",
        ),
        PROCESSOR_ARCHITECTURE_INTEL => Some(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\Winners\x86_microsoft-windows-servicingstack_31bf3856ad364e35_none_ee01dfbc727bc8e6\10.0",
        ),
        _ => None,
    }
}

fn stack_revision_14393(winner: &str) -> Option<u64> {
    let value = winner.strip_prefix("10.0.14393.")?;
    if !(1..=5).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u16>().ok().filter(|n| *n > 0).map(u64::from)
}

pub(super) fn ssu(build: u64) -> Option<u64> {
    if build == 14393 {
        let key = stack_key_14393(native_architecture())?;
        let winner = registry(key).ok()?.get_raw_value("").ok()?;
        if winner.vtype != REG_SZ || !winner.bytes.len().is_multiple_of(2) {
            return None;
        }
        return stack_revision_14393(&String::from_reg_value(&winner).ok()?);
    }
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

fn native_architecture() -> u16 {
    let mut info = SYSTEM_INFO::default();
    // SAFETY: GetNativeSystemInfo fills a SYSTEM_INFO including its processor union.
    unsafe {
        GetNativeSystemInfo(&mut info);
        info.Anonymous.Anonymous.wProcessorArchitecture
    }
}

pub(super) fn x64() -> bool {
    native_architecture() == PROCESSOR_ARCHITECTURE_AMD64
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
    fn only_native_14393_servicing_stack_winners_are_usable() {
        let x64 = stack_key_14393(PROCESSOR_ARCHITECTURE_AMD64).unwrap();
        let x86 = stack_key_14393(PROCESSOR_ARCHITECTURE_INTEL).unwrap();
        assert!(x64.contains(r"\Winners\amd64_") && x64.ends_with(r"_4a207b402ad93a1c\10.0"));
        assert!(x86.contains(r"\Winners\x86_") && x86.ends_with(r"_ee01dfbc727bc8e6\10.0"));
        assert!(stack_key_14393(u16::MAX).is_none());
        assert_eq!(stack_revision_14393("10.0.14393.7692"), Some(7692));
        for invalid in [
            "",
            "10.0.17763.7692",
            "14393.7692",
            "10.0.14393.+7692",
            "10.0.14393.7692.0",
            "10.0.14393.65536",
            "10.0.14393.009773",
            "10.0.14393.0",
        ] {
            assert_eq!(stack_revision_14393(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn pending_or_unknown_cbs_outranks_qfe() {
        assert_eq!(combine("ABSENT", 0x70), "INSTALLED");
        assert_eq!(combine("INSTALLED", 0x60), "PENDING");
        assert_eq!(combine("PENDING", 0x70), "PENDING");
        assert_eq!(combine("INSTALLED", 0x50), "REVIEW");
        assert_eq!(combine("REVIEW", 0x80), "REVIEW");
    }
}
