//! Local-only, session-scoped registration fields. Never deserialize an OS
//! profile from a report or let a package selection override the local host.
use super::{Bios, OperatingSystem, RegistrationField, valid_year};
use chrono::NaiveDate;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Supplement {
    name: Option<[u8; 253]>,
    version: Option<[u32; 3]>,
    service: Option<[u16; 2]>,
    mask: Option<u32>,
    role: Option<u32>,
    sku: Option<u32>,
    arch: Option<&'static str>,
    date: Option<NaiveDate>,
    agent: Option<[u16; 4]>,
}

impl std::fmt::Debug for Supplement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Supplement { .. }")
    }
}

pub(super) fn valid_name(value: &str) -> bool {
    super::super::wsus::dns_name(value)
        && !value
            .split('.')
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("localhost"))
        && value.parse::<std::net::IpAddr>().is_err()
}

fn dns_bytes(value: &str) -> Option<[u8; 253]> {
    if !valid_name(value) {
        return None;
    }
    let mut result = [0; 253];
    result[..value.len()].copy_from_slice(value.as_bytes());
    Some(result)
}

pub(super) fn valid_agent(v: &[u16; 4]) -> bool {
    v[0] != 0 && v.iter().all(|&n| n <= i16::MAX as u16)
}

impl Supplement {
    pub(super) fn hostname(&self) -> Option<&str> {
        std::str::from_utf8(self.name.as_ref()?)
            .ok()
            .map(|s| s.trim_end_matches('\0'))
    }

    pub(super) fn detected(
        name: &str,
        os: Option<&OperatingSystem>,
        arch: Option<&'static str>,
        date: Option<NaiveDate>,
        agent: Option<[u16; 4]>,
    ) -> Self {
        let mut fields = Self {
            name: dns_bytes(name),
            arch,
            date: date.filter(|d| valid_year(*d)),
            agent: agent.filter(valid_agent),
            ..Default::default()
        };
        if let Some(os) = os {
            fields.version = os.numbers().ok();
            fields.mask = os.suite_mask;
            fields.role = (1..=3)
                .contains(&os.product_type)
                .then_some(os.product_type);
            fields.sku = (os.sku <= i32::MAX as u32).then_some(os.sku);
            fields.service = os.service_pack().ok();
        }
        fields
    }

    // Only absent values can be filled in. In particular, if a later native
    // read succeeds, it wins over the earlier manual entry.
    pub(super) fn complete(&self, other: &Self) -> Self {
        Self {
            name: self.name.or(other.name),
            version: self.version.or(other.version),
            service: self.service.or(other.service),
            mask: self.mask.or(other.mask),
            role: self.role.or(other.role),
            sku: self.sku.or(other.sku),
            arch: self.arch.or(other.arch),
            date: self.date.or(other.date),
            agent: self.agent.or(other.agent),
        }
    }

    pub(super) fn registration(
        &self,
        os: Option<OperatingSystem>,
        hardware: super::Hardware,
        bios: Bios,
        language: Option<String>,
    ) -> Result<super::Registration, RegistrationField> {
        use RegistrationField::*;
        let [major, minor, build] = self.version.ok_or(WindowsVersion)?;
        let [sp_major, sp_minor] = self.service.ok_or(ServicePack)?;
        Ok(super::Registration {
            os: OperatingSystem {
                version: format!("{major}.{minor}.{build}"),
                build_number: build.to_string(),
                service_pack_major_version: sp_major,
                service_pack_minor_version: sp_minor,
                suite_mask: Some(self.mask.ok_or(SuiteMask)?),
                product_type: self.role.ok_or(ProductType)?,
                sku: self.sku.ok_or(OperatingSystemSKU)?,
                caption: os.and_then(|os| os.caption),
                language: None,
            },
            arch: self.arch.ok_or(Architecture)?,
            date: self.date.ok_or(BiosReleaseDate)?,
            wua: self.agent.ok_or(UpdateAgentVersion)?,
            hardware,
            bios,
            language,
        })
    }
}

#[cfg(any(feature = "desktop", test))]
mod editor {
    use super::*;

    impl RegistrationField {
        pub(crate) const ALL: [Self; 9] = [
            Self::ComputerName,
            Self::WindowsVersion,
            Self::ServicePack,
            Self::SuiteMask,
            Self::ProductType,
            Self::OperatingSystemSKU,
            Self::Architecture,
            Self::BiosReleaseDate,
            Self::UpdateAgentVersion,
        ];
        pub(crate) fn label(self) -> &'static str {
            match self {
                Self::ComputerName => "本机 DNS 名\r\nLocal DNS name",
                Self::WindowsVersion => "Windows 版本\r\nWindows version",
                Self::ServicePack => "服务包版本\r\nService pack",
                Self::SuiteMask => "系统套件标志\r\nSuite mask",
                Self::ProductType => "产品类型\r\nProduct type",
                Self::OperatingSystemSKU => "系统版本 SKU\r\nOS edition SKU",
                Self::Architecture => "处理器架构\r\nArchitecture",
                Self::BiosReleaseDate => "BIOS 发布日期\r\nBIOS release date",
                Self::UpdateAgentVersion => "更新代理版本\r\nUpdate Agent version",
            }
        }
        pub(crate) fn hint(self) -> &'static str {
            match self {
                Self::ComputerName => "本机名或完整 DNS 名\r\nHost name or FQDN",
                Self::WindowsVersion => "主版本.次版本.内部版本号\r\nMajor.minor.build",
                Self::ServicePack => "主版本.次版本，无服务包填 0.0\r\nMajor.minor, or 0.0 if none",
                Self::SuiteMask => "SuiteMask 十进制值\r\nDecimal SuiteMask",
                Self::ProductType => "1 工作站，2 域控，3 服务器\r\n1 Workstation, 2 DC, 3 Server",
                Self::OperatingSystemSKU => {
                    "OperatingSystemSKU 十进制值\r\nDecimal OperatingSystemSKU"
                }
                Self::Architecture => "本机系统架构\r\nAMD64, ARM64 or x86",
                Self::BiosReleaseDate => "年-月-日\r\nYYYY-MM-DD",
                Self::UpdateAgentVersion => {
                    "wuaueng.dll 四段文件版本\r\nFour-part wuaueng.dll file version"
                }
            }
        }
    }

    fn number<T: std::str::FromStr>(text: &str) -> Option<T> {
        text.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| text.parse().ok())?
    }

    fn parts<T: Copy + Default + std::str::FromStr, const N: usize>(text: &str) -> Option<[T; N]> {
        let mut it = text.split('.');
        let mut values = [T::default(); N];
        for item in &mut values {
            *item = number(it.next()?)?;
        }
        it.next().is_none().then_some(values)
    }

    impl Supplement {
        fn display(&self, field: RegistrationField) -> String {
            use RegistrationField::*;
            match field {
                ComputerName => self.hostname().map(str::to_owned),
                WindowsVersion => self.version.map(|[a, b, c]| format!("{a}.{b}.{c}")),
                ServicePack => self.service.map(|[a, b]| format!("{a}.{b}")),
                SuiteMask => self.mask.map(|n| n.to_string()),
                ProductType => self.role.map(|n| n.to_string()),
                OperatingSystemSKU => self.sku.map(|n| n.to_string()),
                Architecture => self.arch.map(str::to_owned),
                BiosReleaseDate => self.date.map(|day| day.to_string()),
                UpdateAgentVersion => self.agent.map(|[a, b, c, d]| format!("{a}.{b}.{c}.{d}")),
            }
            .unwrap_or_default()
        }

        fn assign(&mut self, field: RegistrationField, raw: &str) -> Result<(), &'static str> {
            use RegistrationField::*;
            let value = raw.trim();
            let empty = value.is_empty();
            let parse = |s: &str| number::<u32>(s).filter(|n| *n <= i32::MAX as u32);
            let mut updated = *self;
            match field {
                ComputerName => updated.name = dns_bytes(value),
                WindowsVersion => {
                    updated.version = parts::<u32, 3>(value).filter(|v| {
                        v[0] >= 6 && v[2] != 0 && v.iter().all(|n| *n <= i32::MAX as u32)
                    })
                }
                ServicePack => {
                    updated.service =
                        parts::<u16, 2>(value).filter(|v| v.iter().all(|n| *n <= i16::MAX as u16))
                }
                SuiteMask => updated.mask = number(value),
                ProductType => updated.role = parse(value).filter(|n| (1..=3).contains(n)),
                OperatingSystemSKU => updated.sku = parse(value),
                Architecture => {
                    updated.arch = match value.to_ascii_lowercase().as_str() {
                        "x64" | "amd64" => Some("AMD64"),
                        "arm64" => Some("ARM64"),
                        "x86" => Some("x86"),
                        _ => None,
                    }
                }
                BiosReleaseDate => {
                    updated.date =
                        Bios::registry_date(value).filter(|date| date.to_string() == value)
                }
                UpdateAgentVersion => updated.agent = parts(value).filter(valid_agent),
            }
            if !empty && updated.display(field).is_empty() {
                return Err(field.hint());
            }
            *self = updated;
            Ok(())
        }
    }

    // Separate the display snapshot from the typed data passed to the WSUS worker.
    // This draft is dropped when the address window closes.
    #[derive(Clone, Default)]
    pub(crate) struct RegistrationDraft {
        auto: Supplement,
        manual: Supplement,
        values: [String; RegistrationField::ALL.len()],
    }

    impl RegistrationDraft {
        #[cfg(all(windows, feature = "desktop"))]
        pub(crate) fn collect() -> Self {
            Self::from_local(
                super::super::collect_local(&super::super::client_name(true), false).fields,
            )
        }

        pub(in super::super) fn from_local(auto: Supplement) -> Self {
            let mut result = Self {
                auto,
                ..Default::default()
            };
            result.clear_manual();
            result
        }

        pub(crate) fn merge(&mut self, manual: &Supplement) {
            self.clear_manual();
            for field in RegistrationField::ALL {
                if self.editable(field) {
                    // Only typed and previously validated values can be restored.
                    let _ = self.set(field, &manual.display(field));
                }
            }
        }

        pub(crate) fn clear_manual(&mut self) {
            self.manual = Supplement::default();
            for field in RegistrationField::ALL {
                self.values[field as usize] = self.auto.display(field);
            }
        }

        pub(crate) fn value(&self, field: RegistrationField) -> &str {
            &self.values[field as usize]
        }

        pub(crate) fn editable(&self, field: RegistrationField) -> bool {
            self.auto.display(field).is_empty()
        }

        pub(crate) fn set(
            &mut self,
            field: RegistrationField,
            text: &str,
        ) -> Result<(), &'static str> {
            if !self.editable(field) {
                return Err("自动读取项不可修改 / Detected fields are read-only");
            }
            self.manual.assign(field, text)?;
            self.values[field as usize] = self.manual.display(field);
            Ok(())
        }

        pub(crate) fn missing(&self) -> usize {
            self.values.iter().filter(|v| v.is_empty()).count()
        }

        pub(crate) fn manual_count(&self) -> usize {
            RegistrationField::ALL
                .into_iter()
                .filter(|&f| self.editable(f) && !self.value(f).is_empty())
                .count()
        }

        pub(crate) fn supplement(&self) -> Supplement {
            self.manual
        }
    }
}

#[cfg(any(feature = "desktop", test))]
pub(crate) use editor::RegistrationDraft;

#[cfg(test)]
mod tests {
    use super::*;
    use RegistrationField::*;

    fn partial() -> Supplement {
        let os = OperatingSystem {
            version: "10.0.26300.10251".into(),
            build_number: "26300".into(),
            service_pack_major_version: 0,
            service_pack_minor_version: 0,
            suite_mask: Some(0x20110),
            product_type: 1,
            sku: 48,
            caption: None,
            language: None,
        };
        Supplement::detected("workstation.local", Some(&os), Some("AMD64"), None, None)
    }

    #[test]
    fn only_missing_fields_can_be_entered_and_new_native_readings_win() {
        let mut draft = RegistrationDraft::from_local(partial());
        assert_eq!(draft.missing(), 2);
        assert_eq!(draft.value(WindowsVersion), "10.0.26300");
        assert!(draft.set(WindowsVersion, "10.0.20348").is_err());
        assert!(draft.set(ComputerName, "another.local").is_err());
        assert_eq!(draft.supplement(), Supplement::default());
        draft.set(BiosReleaseDate, "2024-02-29").unwrap();
        draft.set(UpdateAgentVersion, "1512.2611.3032.0").unwrap();
        assert!(
            draft
                .set(UpdateAgentVersion, "1512.2611.3032.65536")
                .is_err()
        );
        assert_eq!(draft.missing(), 0);
        assert_eq!(draft.manual_count(), 2);
        let manual = draft.supplement();
        assert!(manual.hostname().is_none() && manual.version.is_none());
        assert!(!format!("{manual:?}").contains("1512"));
        let export = |values: Supplement| {
            values
                .registration(None, Default::default(), Default::default(), None)
                .and_then(|reg| reg.xml(values.hostname().unwrap()))
        };
        assert_eq!(export(partial()), Err(BiosReleaseDate));
        let xml = export(partial().complete(&manual)).unwrap();
        assert!(xml.contains("<BiosReleaseDate>2024-02-29T00:00:00Z"));
        assert!(xml.contains("<ClientVersionBuildNumber>3032<"));
        assert!(xml.contains("<OSBuildNumber>26300<") && xml.contains("<SuiteMask>272<"));
        let mut fresh = partial();
        fresh.agent = Some([10, 0, 26100, 1234]);
        let xml = export(fresh.complete(&manual)).unwrap();
        assert!(xml.contains("<ClientVersionBuildNumber>26100<") && !xml.contains("3032"));
        let mut reopened = RegistrationDraft::from_local(fresh);
        reopened.merge(&manual);
        assert_eq!(reopened.manual_count(), 1);
        assert_eq!(reopened.value(UpdateAgentVersion), "10.0.26100.1234");
        reopened.clear_manual();
        assert_eq!(reopened.missing(), 1);
        assert_eq!(reopened.manual_count(), 0);
    }

    #[test]
    fn validate_every_missing_field_before_using_or_saving() {
        let mut draft = RegistrationDraft::default();
        for (field, bad, good) in [
            (ComputerName, "not-a-name</DnsName>", "client.test"),
            (WindowsVersion, "10.0.0", "10.0.20348"),
            (ServicePack, "1.32768", "0.0"),
            (SuiteMask, "-1", "272"),
            (ProductType, "4", "3"),
            (OperatingSystemSKU, "4294967295", "7"),
            (Architecture, "example", "x64"),
            (BiosReleaseDate, "2023-02-29", "2024-02-29"),
            (UpdateAgentVersion, "10.0.26100", "10.0.26100.10"),
        ] {
            assert!(!field.label().is_empty() && field.hint().contains("\r\n"));
            assert!(draft.set(field, bad).is_err());
            assert!(draft.value(field).is_empty());
            draft.set(field, good).unwrap();
        }
        assert_eq!(draft.missing(), 0);
        assert_eq!(draft.supplement().hostname(), Some("client.test"));
        assert_eq!(draft.value(Architecture), "AMD64");
        for bad in [
            "localhost",
            "localhost.test",
            "10.0.0.1",
            "a..b",
            "-bad",
            "a&b",
        ] {
            assert!(draft.set(ComputerName, bad).is_err());
        }
        draft.set(ComputerName, "").unwrap();
        assert_eq!(draft.missing(), 1);
        assert!(draft.supplement().hostname().is_none());
    }
}
