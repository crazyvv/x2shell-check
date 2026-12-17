//! MS-WUSP 2.2.2.2.3. Registration is about the machine running the client.
//! No package target, scan results, user identity or machine serials belong here.
use chrono::NaiveDate;
use serde::Deserialize;
use std::fmt::Write;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct OperatingSystem {
    version: String,
    build_number: String,
    service_pack_major_version: u16,
    service_pack_minor_version: u16,
    suite_mask: u32,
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
            && !name.is_empty()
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
pub(super) fn computer_info(hostname: &str) -> Result<String, ()> {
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
        PROCESSOR_ARCHITECTURE_AMD64 => "AMD64",
        PROCESSOR_ARCHITECTURE_ARM64 => "ARM64",
        PROCESSOR_ARCHITECTURE_INTEL => "x86",
        _ => return Err(()),
    };
    let db = wmi::WMIConnection::new().map_err(|_| ())?;
    let os = db.raw_query::<OperatingSystem>("SELECT Version, BuildNumber, ServicePackMajorVersion, ServicePackMinorVersion, SuiteMask, ProductType, OperatingSystemSKU, Caption, OSLanguage FROM Win32_OperatingSystem")
        .map_err(|_| ())?.into_iter().next().ok_or(())?;
    let hardware = db
        .raw_query::<Hardware>("SELECT Manufacturer, Model FROM Win32_ComputerSystem")
        .ok()
        .and_then(|rows| rows.into_iter().next())
        .unwrap_or_default();
    let bios = db
        .raw_query::<Bios>("SELECT ReleaseDate, SMBIOSBIOSVersion, Name FROM Win32_BIOS")
        .ok()
        .and_then(|rows| rows.into_iter().next())
        .unwrap_or_default();
    let date = bios
        .release_date()
        .or_else(|| {
            let raw = super::reg_string(r"HARDWARE\DESCRIPTION\System\BIOS", "BIOSReleaseDate")?;
            NaiveDate::parse_from_str(raw.trim(), "%m/%d/%Y").ok()
        })
        .ok_or(())?;
    // Read the version resource as data. Do not load WUA or change the update service.
    let dll = windows_directory()
        .map_err(|_| ())?
        .join(r"System32\wuaueng.dll");
    let wua = host::dll_version(&dll)
        .and_then(|v| host::parse_version(&v))
        .ok_or(())?;
    let language = os.language.and_then(locale);
    Registration {
        os,
        hardware,
        bios,
        date,
        language,
        arch,
        wua,
    }
    .xml(hostname)
}

impl Bios {
    fn release_date(&self) -> Option<NaiveDate> {
        // SMBIOS supplies a date. Never shift the calendar day by the local offset.
        let day = self.date.as_deref()?.get(..8)?;
        NaiveDate::parse_from_str(day, "%Y%m%d").ok()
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
    fn xml(&self, hostname: &str) -> Result<String, ()> {
        let os = &self.os;
        let mut parts = os.version.split('.');
        let mut number = || parts.next().and_then(|n| n.parse::<u32>().ok()).ok_or(());
        let (major, minor, build) = (number()?, number()?, number()?);
        if hostname.is_empty()
            || hostname.len() > 253
            || !hostname
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.'))
            || hostname
                .split('.')
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("localhost"))
            || parts.next().is_some()
            || !(6..=i32::MAX as u32).contains(&major)
            || minor > i32::MAX as u32
            || !(1..=i32::MAX as u32).contains(&build)
            || os.build_number.parse::<u32>() != Ok(build)
            || !(1..=3).contains(&os.product_type)
            || os.sku > i32::MAX as u32
            || os.suite_mask > u16::MAX as u32
            || os.service_pack_major_version > i16::MAX as u16
            || os.service_pack_minor_version > i16::MAX as u16
            || self.wua[0] == 0
            || self.wua[2] == 0
            || self.wua.iter().any(|&n| n > i16::MAX as u16)
            || self.date < NaiveDate::from_ymd_opt(1753, 1, 1).unwrap()
        {
            return Err(());
        }
        // Field order and signed widths follow the WSDL sequence. Bit 15 of
        // the native suite mask must survive conversion to xsd:short.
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
            self.date, self.arch, os.suite_mask as i16, os.product_type, os.sku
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
                suite_mask: 272,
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
    fn never_register_missing_or_inconsistent_identity_and_version() {
        let mut data = sample();
        for name in ["", "localhost", "LOCALHOST.test", "invalid<&>"] {
            assert!(data.xml(name).is_err());
        }
        for version in ["0.0.26300", "10.0", "10.0.0", "10.0.26100", "10.0.26300.1"] {
            data.os.version = version.into();
            assert!(data.xml("host").is_err());
        }
        let mut data = sample();
        data.wua[3] = 32768;
        assert!(data.xml("host").is_err());
        data.bios.date = Some("20230229000000.000000+000".into());
        assert!(data.bios.release_date().is_none());
    }
}
