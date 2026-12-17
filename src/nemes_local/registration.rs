//! MS-WUSP 2.2.2.2.3. Registration is about the machine running the client.
//! No package target, scan results, user identity or machine serials belong here.
use chrono::NaiveDate;
use serde::Deserialize;
use std::fmt::Write;

#[path = "registration_fields.rs"]
mod fields;
#[cfg(any(feature = "desktop", test))]
pub(crate) use fields::RegistrationDraft;
pub(crate) use fields::Supplement;

// Only stable field identifiers may escape the local collection boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegistrationField {
    ComputerName,
    WindowsVersion,
    ProductType,
    ServicePack,
    SuiteMask,
    OperatingSystemSKU,
    Architecture,
    BiosReleaseDate,
    UpdateAgentVersion,
}

impl std::fmt::Display for RegistrationField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ComputerName => "DnsName",
            Self::WindowsVersion => "OSVersion",
            Self::ProductType => "OldProductType",
            Self::ServicePack => "OSServicePack",
            Self::SuiteMask => "SuiteMask",
            Self::OperatingSystemSKU => "NewProductType",
            Self::Architecture => "ProcessorArchitecture",
            Self::BiosReleaseDate => "BiosReleaseDate",
            Self::UpdateAgentVersion => "ClientVersion",
        })
    }
}

impl std::error::Error for RegistrationField {}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct OperatingSystem {
    version: String,
    build_number: String,
    service_pack_major_version: u16,
    service_pack_minor_version: u16,
    suite_mask: Option<u32>,
    product_type: u32,
    #[serde(rename = "OperatingSystemSKU")]
    sku: u32,
    caption: Option<String>,
    #[serde(rename = "OSLanguage")]
    language: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Hardware {
    manufacturer: Option<String>,
    model: Option<String>,
}

#[derive(Default, Deserialize)]
struct Bios {
    #[serde(rename = "ReleaseDate")]
    date: Option<String>,
    #[serde(rename = "SMBIOSBIOSVersion")]
    version: Option<String>,
    #[serde(rename = "Name")]
    name: Option<String>,
}

// The name is shared with GetAuthorizationCookie. Never use a display name from
// a report, the environment or a manually selected target to register a client.
#[cfg(windows)]
pub(super) fn client_name(allow_registration: bool) -> String {
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNamePhysicalDnsFullyQualified, GetComputerNameExW,
    };
    if allow_registration {
        let mut buffer = [0u16; 256];
        let mut size = buffer.len() as u32;
        // SAFETY: size describes the writable buffer in UTF-16 units.
        if unsafe {
            GetComputerNameExW(
                ComputerNamePhysicalDnsFullyQualified,
                buffer.as_mut_ptr(),
                &mut size,
            )
        } != 0
            && let Some(name) = buffer
                .get(..size as usize)
                .and_then(|s| String::from_utf16(s).ok())
            && fields::valid_name(&name)
        {
            return name;
        }
    }
    super::host::computer_name().unwrap_or_default()
}

#[cfg(windows)]
fn locale(language: u32) -> Option<String> {
    use windows_sys::Win32::Globalization::LCIDToLocaleName;
    let mut buffer = [0u16; 85];
    // SAFETY: the buffer holds the advertised number of UTF-16 units, including NUL.
    let len = unsafe { LCIDToLocaleName(language, buffer.as_mut_ptr(), buffer.len() as i32, 0) };
    (len > 1).then(|| String::from_utf16(&buffer[..len as usize - 1]).ok())?
}

#[cfg(windows)]
fn native_os() -> Result<OperatingSystem, RegistrationField> {
    use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
    use windows_sys::Win32::Globalization::GetSystemDefaultUILanguage;
    use windows_sys::Win32::System::SystemInformation::{GetProductInfo, OSVERSIONINFOEXW};
    let mut v = OSVERSIONINFOEXW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOEXW>() as u32,
        ..Default::default()
    };
    // SAFETY: RtlGetVersion accepts the extended structure when its size is supplied.
    if unsafe { RtlGetVersion((&raw mut v).cast()) } != 0 {
        return Err(RegistrationField::WindowsVersion);
    }
    let mut sku = 0;
    // SAFETY: the four version values came from this host and sku is writable.
    let has_sku = unsafe {
        GetProductInfo(
            v.dwMajorVersion,
            v.dwMinorVersion,
            v.wServicePackMajor.into(),
            v.wServicePackMinor.into(),
            &mut sku,
        )
    } != 0;
    Ok(OperatingSystem {
        version: format!(
            "{}.{}.{}",
            v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber
        ),
        build_number: v.dwBuildNumber.to_string(),
        service_pack_major_version: v.wServicePackMajor,
        service_pack_minor_version: v.wServicePackMinor,
        suite_mask: Some(v.wSuiteMask.into()),
        product_type: v.wProductType.into(),
        // Retain every other native field if the edition lookup fails.
        sku: if has_sku { sku } else { u32::MAX },
        caption: None,
        // SAFETY: reads only the system's default UI language.
        language: Some(unsafe { GetSystemDefaultUILanguage() }.into()),
    })
}

#[cfg(windows)]
pub(super) fn client_name_with(allowed: bool, supplement: &Supplement) -> String {
    let name = client_name(allowed);
    if allowed
        && !fields::valid_name(&name)
        && let Some(manual) = supplement.hostname()
    {
        return manual.to_owned();
    }
    name
}

#[cfg(windows)]
struct LocalInfo {
    fields: Supplement,
    os: Option<OperatingSystem>,
    hardware: Hardware,
    bios: Bios,
}

#[cfg(windows)]
pub(super) fn computer_info_with(
    hostname: &str,
    supplement: &Supplement,
) -> Result<String, RegistrationField> {
    // Re-read on actual demand. Only unavailable fields may use the form.
    let local = collect_local(hostname, true);
    let language = local
        .os
        .as_ref()
        .and_then(|os| os.language)
        .and_then(locale);
    local
        .fields
        .complete(supplement)
        .registration(local.os, local.hardware, local.bios, language)?
        .xml(hostname)
}

#[cfg(windows)]
fn collect_local(hostname: &str, include_optional_hardware: bool) -> LocalInfo {
    use super::{host, windows_directory};
    use windows_sys::Win32::System::SystemInformation::{
        GetNativeSystemInfo, PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM64,
        PROCESSOR_ARCHITECTURE_INTEL, SYSTEM_INFO,
    };
    let mut native = SYSTEM_INFO::default();
    // SAFETY: GetNativeSystemInfo initializes SYSTEM_INFO including its architecture union.
    let arch = match unsafe {
        GetNativeSystemInfo(&mut native);
        native.Anonymous.Anonymous.wProcessorArchitecture
    } {
        PROCESSOR_ARCHITECTURE_AMD64 => Some("AMD64"),
        PROCESSOR_ARCHITECTURE_ARM64 => Some("ARM64"),
        PROCESSOR_ARCHITECTURE_INTEL => Some("x86"),
        _ => None,
    };
    let (wmi, hardware, bios) = bounded_wmi(include_optional_hardware);
    let os = OperatingSystem::resolve(wmi, native_os).ok();
    let date = bios.date_with_fallback(super::reg_string).ok();
    // Read the version resource as data. Do not load WUA or change the update service.
    let wua = windows_directory()
        .ok()
        .and_then(|dir| host::dll_version(&dir.join(r"System32\wuaueng.dll")))
        .and_then(|v| host::parse_version(&v));
    LocalInfo {
        fields: Supplement::detected(hostname, os.as_ref(), arch, date, wua),
        os,
        hardware,
        bios,
    }
}

// A stuck CIM provider must not hang either the address dialog or a retry
// after manual entry. A detached late response can never update a newer form.
#[cfg(windows)]
fn bounded_wmi(include_optional_hardware: bool) -> (Option<OperatingSystem>, Hardware, Bios) {
    use std::sync::{Mutex, mpsc};
    use std::thread::{Builder, JoinHandle};
    use std::time::Duration;
    static READER: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);
    let Ok(mut slot) = READER.lock() else {
        return Default::default();
    };
    if slot.as_ref().is_some_and(|thread| !thread.is_finished()) {
        return Default::default();
    }
    let (tx, rx) = mpsc::channel();
    *slot = Builder::new()
        .name("wsus-local-wmi".into())
        .spawn(move || {
            let _ = tx.send(query_wmi(include_optional_hardware));
        })
        .ok();
    drop(slot);
    rx.recv_timeout(Duration::from_secs(8)).unwrap_or_default()
}

#[cfg(windows)]
fn query_wmi(include_optional_hardware: bool) -> (Option<OperatingSystem>, Hardware, Bios) {
    // WMI can be unavailable or return a partial projection. Recover required
    // fields from the running OS, never from the selected download target.
    let db = wmi::WMIConnection::new().ok();
    let os = db.as_ref().and_then(|db| {
        db.raw_query::<OperatingSystem>("SELECT Version, BuildNumber, ServicePackMajorVersion, ServicePackMinorVersion, SuiteMask, ProductType, OperatingSystemSKU, Caption, OSLanguage FROM Win32_OperatingSystem")
            .ok()?.into_iter().next()
    });
    let hardware = db
        .as_ref()
        .filter(|_| include_optional_hardware)
        .and_then(|db| {
            db.raw_query::<Hardware>("SELECT Manufacturer, Model FROM Win32_ComputerSystem")
                .ok()?
                .into_iter()
                .next()
        })
        .unwrap_or_default();
    let bios = db
        .as_ref()
        .and_then(|db| {
            db.raw_query::<Bios>("SELECT ReleaseDate, SMBIOSBIOSVersion, Name FROM Win32_BIOS")
                .ok()?
                .into_iter()
                .next()
        })
        .unwrap_or_default();
    (os, hardware, bios)
}

impl Bios {
    fn release_date(&self) -> Option<NaiveDate> {
        // The DMTF date is a calendar date. Do not shift it by the local offset.
        let raw = self.date.as_deref()?.trim();
        let day = if raw.len() == 25
            && raw.as_bytes()[14] == b'.'
            && matches!(raw.as_bytes()[21], b'+' | b'-')
            && raw.as_bytes()[..14].iter().all(u8::is_ascii_digit)
            && raw.as_bytes()[15..21]
                .iter()
                .chain(&raw.as_bytes()[22..])
                .all(|&c| c.is_ascii_digit() || c == b'*')
        {
            &raw[..8]
        } else {
            raw
        };
        Self::registry_date(day)
    }

    fn registry_date(raw: &str) -> Option<NaiveDate> {
        let s = raw.trim();
        let fmt = match s.find(['-', '/']) {
            None if s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()) => "%Y%m%d",
            Some(4) if s.as_bytes()[4] == b'-' => "%Y-%m-%d",
            Some(4) => "%Y/%m/%d",
            Some(1 | 2) if s.rsplit('/').next()?.len() == 4 => "%m/%d/%Y",
            _ => return None,
        };
        NaiveDate::parse_from_str(s, fmt)
            .ok()
            .filter(|date| valid_year(*date))
    }

    fn date_with_fallback(
        &self,
        mut read: impl FnMut(&str, &str) -> Option<String>,
    ) -> Result<NaiveDate, RegistrationField> {
        self.release_date()
            .or_else(|| {
                [
                    (r"HARDWARE\DESCRIPTION\System\BIOS", "BIOSReleaseDate"),
                    (r"HARDWARE\DESCRIPTION\System", "SystemBiosDate"),
                ]
                .into_iter()
                .find_map(|(key, name)| Self::registry_date(&read(key, name)?))
            })
            .ok_or(RegistrationField::BiosReleaseDate)
    }
}

fn valid_year(date: NaiveDate) -> bool {
    (1753..=9999).contains(&chrono::Datelike::year(&date))
}

impl OperatingSystem {
    fn resolve(
        wmi: Option<Self>,
        native: impl FnOnce() -> Result<Self, RegistrationField>,
    ) -> Result<Self, RegistrationField> {
        match wmi {
            Some(os) if os.checked_values().is_ok() => Ok(os),
            partial => {
                let mut os = match native() {
                    Ok(os) => os,
                    Err(issue) => return partial.ok_or(issue),
                };
                if let Some(wmi) = partial {
                    os.caption = wmi.caption;
                    os.language = wmi.language.or(os.language);
                }
                Ok(os)
            }
        }
    }

    fn numbers(&self) -> Result<[u32; 3], RegistrationField> {
        use RegistrationField::*;
        let mut parts = self.version.split('.');
        let mut number = || {
            parts
                .next()
                .and_then(|n| n.parse::<u32>().ok())
                .ok_or(WindowsVersion)
        };
        let (major, minor, build) = (number()?, number()?, number()?);
        // Some providers include the update revision. The wire format
        // carries only major, minor and build, so verify and omit a fourth part.
        if parts.next().is_some_and(|revision| {
            revision.parse::<i32>().is_err() || !revision.bytes().all(|b| b.is_ascii_digit())
        }) || parts.next().is_some()
            || !(6..=i32::MAX as u32).contains(&major)
            || minor > i32::MAX as u32
            || !(1..=i32::MAX as u32).contains(&build)
            || self.build_number.parse::<u32>() != Ok(build)
        {
            return Err(WindowsVersion);
        }
        Ok([major, minor, build])
    }

    fn service_pack(&self) -> Result<[u16; 2], RegistrationField> {
        let values = [
            self.service_pack_major_version,
            self.service_pack_minor_version,
        ];
        if values.iter().any(|n| *n > i16::MAX as u16) {
            return Err(RegistrationField::ServicePack);
        }
        Ok(values)
    }

    fn checked_values(&self) -> Result<(u32, u32, u32, i16), RegistrationField> {
        use RegistrationField::*;
        let [major, minor, build] = self.numbers()?;
        self.service_pack()?;
        if !(1..=3).contains(&self.product_type) {
            return Err(ProductType);
        }
        if self.sku > i32::MAX as u32 {
            return Err(OperatingSystemSKU);
        }
        // WMI uses DWORD. MS-WUSP has only the low WORD (OSVERSIONINFOEXW.wSuiteMask),
        // represented as xsd:short. Preserve bit 15 even on multi-session editions.
        let suite = self.suite_mask.ok_or(SuiteMask)? as i16;
        Ok((major, minor, build, suite))
    }
}

struct Registration {
    os: OperatingSystem,
    hardware: Hardware,
    bios: Bios,
    date: NaiveDate,
    language: Option<String>,
    arch: &'static str,
    wua: [u16; 4],
}

fn field(xml: &mut String, tag: &str, value: Option<&str>) {
    let Some(s) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    // Optional OEM strings are untrusted. Omit invalid or oversized values.
    if s.encode_utf16().count() > 255
        || s.chars()
            .any(|c| c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}'))
    {
        return;
    }
    let escaped = s
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    write!(xml, "<{tag}>{escaped}</{tag}>").unwrap();
}

impl Registration {
    fn xml(&self, hostname: &str) -> Result<String, RegistrationField> {
        let os = &self.os;
        if !fields::valid_name(hostname) {
            return Err(RegistrationField::ComputerName);
        }
        let (major, minor, build, suite) = os.checked_values()?;
        if !fields::valid_agent(&self.wua) {
            return Err(RegistrationField::UpdateAgentVersion);
        }
        if !valid_year(self.date) {
            return Err(RegistrationField::BiosReleaseDate);
        }
        let mut xml = format!(
            "<computerInfo><DnsName>{hostname}</DnsName>\
            <OSMajorVersion>{major}</OSMajorVersion><OSMinorVersion>{minor}</OSMinorVersion>\
            <OSBuildNumber>{build}</OSBuildNumber>\
            <OSServicePackMajorNumber>{}</OSServicePackMajorNumber>\
            <OSServicePackMinorNumber>{}</OSServicePackMinorNumber>",
            os.service_pack_major_version, os.service_pack_minor_version
        );
        field(&mut xml, "OSLocale", self.language.as_deref());
        field(
            &mut xml,
            "ComputerManufacturer",
            self.hardware.manufacturer.as_deref(),
        );
        field(&mut xml, "ComputerModel", self.hardware.model.as_deref());
        field(&mut xml, "BiosVersion", self.bios.version.as_deref());
        field(&mut xml, "BiosName", self.bios.name.as_deref());
        let [a, b, c, d] = self.wua;
        write!(
            xml,
            "<BiosReleaseDate>{}T00:00:00Z</BiosReleaseDate>\
            <ProcessorArchitecture>{}</ProcessorArchitecture><SuiteMask>{}</SuiteMask>\
            <OldProductType>{}</OldProductType><NewProductType>{}</NewProductType>\
            <SystemMetrics>0</SystemMetrics>\
            <ClientVersionMajorNumber>{a}</ClientVersionMajorNumber>\
            <ClientVersionMinorNumber>{b}</ClientVersionMinorNumber>\
            <ClientVersionBuildNumber>{c}</ClientVersionBuildNumber>\
            <ClientVersionQfeNumber>{d}</ClientVersionQfeNumber>",
            self.date, self.arch, suite, os.product_type, os.sku
        )
        .unwrap();
        if major >= 10 {
            field(&mut xml, "OSDescription", os.caption.as_deref());
        }
        xml.push_str("</computerInfo>");
        Ok(xml)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Registration {
        let bios = Bios {
            date: Some("20240229000000.000000+480".into()),
            version: Some("rev. 5".into()),
            name: Some("Test firmware".into()),
        };
        Registration {
            os: OperatingSystem {
                version: "10.0.26300".into(),
                build_number: "26300".into(),
                service_pack_major_version: 0,
                service_pack_minor_version: 0,
                suite_mask: Some(272),
                product_type: 1,
                sku: 48,
                language: Some(2052),
                caption: Some("Windows 11 专业版".into()),
            },
            hardware: Hardware {
                manufacturer: Some("A&B <Example>".into()),
                model: Some("model</ComputerModel><SerialNumber>injected".into()),
            },
            date: bios.release_date().unwrap(),
            bios,
            language: Some("zh-CN".into()),
            arch: "AMD64",
            wua: [10, 0, 26100, 1234],
        }
    }

    #[test]
    fn truthful_version_and_ordered_bounded_wusp_fields() {
        let data = sample();
        let xml = data.xml("host.test").unwrap();
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let root = doc.root_element();
        assert_eq!(root.tag_name().name(), "computerInfo");
        let names: Vec<_> = root
            .children()
            .filter(|n| n.is_element())
            .map(|n| n.tag_name().name())
            .collect();
        assert_eq!(
            names,
            [
                "DnsName",
                "OSMajorVersion",
                "OSMinorVersion",
                "OSBuildNumber",
                "OSServicePackMajorNumber",
                "OSServicePackMinorNumber",
                "OSLocale",
                "ComputerManufacturer",
                "ComputerModel",
                "BiosVersion",
                "BiosName",
                "BiosReleaseDate",
                "ProcessorArchitecture",
                "SuiteMask",
                "OldProductType",
                "NewProductType",
                "SystemMetrics",
                "ClientVersionMajorNumber",
                "ClientVersionMinorNumber",
                "ClientVersionBuildNumber",
                "ClientVersionQfeNumber",
                "OSDescription"
            ]
        );
        let text = |tag: &str| {
            root.children()
                .find(|n| n.has_tag_name(tag))
                .unwrap()
                .text()
                .unwrap()
        };
        assert_eq!(text("DnsName"), "host.test");
        assert_eq!(text("OSBuildNumber"), "26300");
        assert_eq!(text("OSMinorVersion"), "0");
        assert_eq!(text("ClientVersionBuildNumber"), "26100");
        assert_eq!(text("BiosReleaseDate"), "2024-02-29T00:00:00Z");
        assert_eq!(text("ComputerManufacturer"), "A&B <Example>");
        assert_eq!(text("ComputerModel"), data.hardware.model.unwrap());
        assert_eq!(text("OSDescription"), "Windows 11 专业版");
        let mut data = sample();
        data.hardware.model = Some("x".repeat(256));
        data.hardware.manufacturer = Some("bad\u{1}data".into());
        let xml = data.xml("host.test").unwrap();
        assert!(!xml.contains("ComputerManufacturer") && !xml.contains("ComputerModel"));
    }

    #[test]
    fn invalid_or_missing_firmware_date_tries_machine_registry_in_order() {
        let mut bios = sample().bios;
        assert_eq!(
            bios.date_with_fallback(|_, _| panic!("unexpected registry read"))
                .unwrap(),
            sample().date
        );
        for bad in [
            "00010101000000.000000+000",
            "20230229",
            "20240229-invalid",
            "2/29/24",
            "",
        ] {
            bios.date = Some(bad.into());
            assert_eq!(
                bios.date_with_fallback(|_, _| None),
                Err(RegistrationField::BiosReleaseDate)
            );
            let mut keys = vec![];
            let day = bios
                .date_with_fallback(|_, key| {
                    keys.push(key.to_owned());
                    Some(
                        if key == "BIOSReleaseDate" {
                            "00010101"
                        } else {
                            "2/29/2024"
                        }
                        .into(),
                    )
                })
                .unwrap();
            assert_eq!(day, sample().date);
            assert_eq!(keys, ["BIOSReleaseDate", "SystemBiosDate"]);
        }
        for raw in ["2024-02-29", "2024/2/29", "20240229", " 02/29/2024 "] {
            assert_eq!(Bios::registry_date(raw), Some(sample().date));
        }
    }

    #[test]
    fn windows_version_and_client_version_use_independent_fields() {
        let mut data = sample();
        data.os.version = "10.0.26300.10251".into();
        for (mask, wire) in [(0x20110, "272"), (0x28010, "-32752")] {
            data.os.suite_mask = Some(mask);
            for wua in [[1512, 2611, 3032, 0], [1300, 2000, 0, 12]] {
                data.wua = wua;
                let xml = data.xml("host").unwrap();
                assert!(xml.contains(&format!("<SuiteMask>{wire}</SuiteMask>")));
                assert!(xml.contains("<OSBuildNumber>26300</OSBuildNumber>"));
                assert!(xml.contains(&format!(
                    "<ClientVersionBuildNumber>{}</ClientVersionBuildNumber>",
                    wua[2]
                )));
            }
        }
    }

    #[test]
    fn missing_or_partial_wmi_uses_native_os_only_when_needed() {
        let mut partial = sample().os;
        partial.suite_mask = None;
        assert_eq!(partial.checked_values(), Err(RegistrationField::SuiteMask));
        let direct =
            OperatingSystem::resolve(Some(sample().os), || panic!("unexpected fallback")).unwrap();
        for wmi in [None, Some(partial)] {
            let os = OperatingSystem::resolve(wmi, || Ok(sample().os)).unwrap();
            assert_eq!(os.checked_values(), direct.checked_values());
        }
        assert!(matches!(
            OperatingSystem::resolve(None, || Err(RegistrationField::OperatingSystemSKU)),
            Err(RegistrationField::OperatingSystemSKU)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn native_os_fallback_matches_this_windows_installation() {
        let os = OperatingSystem::resolve(None, native_os).unwrap();
        let (major, _, build, _) = os.checked_values().unwrap();
        assert!(major >= 6);
        assert_eq!(
            Some(build.to_string()),
            super::super::reg_string(
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "CurrentBuildNumber"
            )
        );
    }

    #[test]
    fn never_register_missing_or_inconsistent_identity_and_version() {
        let mut data = sample();
        for name in ["", "localhost", "LOCALHOST.test", "invalid<&>"] {
            assert_eq!(data.xml(name), Err(RegistrationField::ComputerName));
        }
        for version in [
            "0.0.26300",
            "10.0",
            "10.0.0",
            "10.0.26100",
            "10.0.26300.1.5",
            "10.0.26300.x",
            "10.0.26300.-1",
        ] {
            data.os.version = version.into();
            assert_eq!(data.xml("host"), Err(RegistrationField::WindowsVersion));
        }
        let mut data = sample();
        data.wua[3] = 32768;
        assert_eq!(data.xml("host"), Err(RegistrationField::UpdateAgentVersion));
        data.wua = [0, 0, 0, 0];
        assert_eq!(data.xml("host"), Err(RegistrationField::UpdateAgentVersion));
        data.bios.date = Some("20230229000000.000000+000".into());
        assert!(data.bios.release_date().is_none());
    }
}
