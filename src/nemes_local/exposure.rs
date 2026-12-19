//! Explicit local declarations and exact, operator-supplied indicators.
//! Neither configuration hints nor custom hits prove compromise. In particular,
//! no config values, keys, key fingerprints or indicator lists enter the report.
use super::{Scan, files::open_local, iis, safe_path};
use roxmltree::Node;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, io::Read, net::IpAddr, path::Path};

const MIB: u64 = 1024 * 1024;
const MAX_ROWS: usize = 8192;
const MAX_ROOTS: usize = 256;

#[derive(Default)]
pub(super) struct Iocs {
    ips: HashSet<IpAddr>,
    domains: HashSet<String>,
    hashes: HashSet<String>,
}

fn domain(name: &str) -> Option<&str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    (name.len() <= 253
        && name.contains('.')
        && name.bytes().any(|b| b.is_ascii_alphabetic())
        && name.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        }))
    .then_some(name)
}

impl Iocs {
    pub(super) fn read(&mut self, kind: &str, text: &str) -> usize {
        let mut rejected = 0;
        for (i, line) in text
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .enumerate()
        {
            if i >= MAX_ROWS * 2 {
                rejected += 1;
                break;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let valid = match kind {
                "ip" => line.parse::<IpAddr>().ok().is_some_and(|address| {
                    let ip = address.to_canonical();
                    self.ips.contains(&ip) || (self.ips.len() < MAX_ROWS && self.ips.insert(ip))
                }),
                "domain" => domain(line).is_some_and(|s| {
                    let name = s.to_ascii_lowercase();
                    self.domains.contains(&name)
                        || (self.domains.len() < MAX_ROWS && self.domains.insert(name))
                }),
                "sha256" if line.len() == 64 && line.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    let hash = line.to_ascii_uppercase();
                    self.hashes.contains(&hash)
                        || (self.hashes.len() < MAX_ROWS && self.hashes.insert(hash))
                }
                _ => false,
            };
            if !valid {
                rejected += 1;
            }
        }
        rejected
    }

    pub(super) fn has_ip(&self, value: &str) -> bool {
        !self.ips.is_empty()
            && value
                .parse::<IpAddr>()
                .is_ok_and(|v| self.ips.contains(&v.to_canonical()))
    }

    fn has_domain(&self, value: &str) -> bool {
        !self.domains.is_empty()
            && domain(value).is_some_and(|s| self.domains.contains(&s.to_ascii_lowercase()))
    }

    pub(super) fn has_hash(&self, uppercase: &str) -> bool {
        self.hashes.contains(uppercase)
    }

    pub(super) fn network(&self, name: &str, address: &str) -> Option<&'static str> {
        if self.has_domain(name) {
            Some("ioc-domain.txt")
        } else if self.has_ip(address) {
            Some("ioc-ip.txt")
        } else {
            None
        }
    }
}

// Refuse non-local or redirected paths even when the program was elevated.
// Recheck length after reading and bound the allocation even if the file grows.
fn optional_bytes(path: &Path, limit: u64) -> anyhow::Result<Option<Vec<u8>>> {
    let path = safe_path(path, true)?;
    if !path.try_exists()? {
        return Ok(None);
    }
    let file = open_local(&path)?;
    let before = file.metadata()?;
    anyhow::ensure!(before.len() <= limit);
    let mut buf = Vec::new();
    (&file).take(limit + 1).read_to_end(&mut buf)?;
    let after = file.metadata()?;
    anyhow::ensure!(
        buf.len() as u64 == before.len()
            && after.len() == before.len()
            && before.modified()? == after.modified()?
    );
    Ok(Some(buf))
}

pub(super) fn load_iocs(s: &mut Scan) {
    let exe = std::env::current_exe().ok();
    let mut rejected = 0usize;
    if let Some(dir) = exe.as_deref().and_then(Path::parent) {
        for kind in ["ip", "domain", "sha256"] {
            let path = dir.join(format!("ioc-{kind}.txt"));
            match optional_bytes(&path, MIB) {
                Ok(Some(bytes)) => match std::str::from_utf8(&bytes) {
                    Ok(text) => rejected += s.iocs.read(kind, text),
                    Err(_) => rejected += 1,
                },
                Ok(None) => (),
                Err(_) => rejected += 1,
            }
        }
    } else {
        rejected += 1;
    }
    s.data["IocSummary"] = json!({"IPs":s.iocs.ips.len(),"Domains":s.iocs.domains.len(),
        "Hashes":s.iocs.hashes.len(),"Hits":0,"Rejected":rejected});
    if rejected > 0 {
        s.gap_en("File", "部分本地情报文件或条目不可读、无效或超限，已跳过",
            "Some local indicator files or entries were unreadable, invalid or over the limit and were skipped.");
    }
}

pub(super) fn hit(s: &mut Scan) {
    let n = s.data["IocSummary"]["Hits"].as_u64().unwrap_or_default();
    s.data["IocSummary"]["Hits"] = json!(n + 1);
}

#[derive(Default)]
struct Configs {
    forms: Option<bool>,
    authorization: Option<bool>,
    auto: bool,
    shared: bool,
    keys: HashSet<[u8; 32]>,
    count: usize,
    gaps: usize,
}

fn toggle(value: Option<bool>, gaps: usize) -> &'static str {
    match value {
        Some(true) => "ENABLED",
        Some(false) if gaps == 0 => "DISABLED",
        _ => "UNKNOWN",
    }
}

fn section<'a, 'i>(node: Node<'a, 'i>, parent: &str) -> bool {
    node.parent().is_some_and(|p| {
        p.has_tag_name(parent)
            && p.parent().is_some_and(|n| {
                n.has_tag_name("configuration")
                    || (n.has_tag_name("location")
                        && n.parent().is_some_and(|r| r.has_tag_name("configuration")))
            })
    })
}

// Do not evaluate inherited configuration or load encrypted/external sections.
// Only an explicit unrestricted rule can justify DISABLED for the observed files.
fn authorization(node: Node<'_, '_>, native: bool) -> Option<bool> {
    let mut state = None;
    for rule in node.children().filter(Node::is_element) {
        let action = if native {
            match rule.tag_name().name() {
                "add" => rule.attribute("accessType")?,
                "clear" => {
                    state = None;
                    continue;
                }
                _ => return None,
            }
        } else {
            rule.tag_name().name()
        };
        let users = rule.attribute("users").unwrap_or("").trim();
        let roles = rule.attribute("roles").unwrap_or("").trim();
        if users.is_empty() && roles.is_empty() {
            return None;
        }
        let restricted = if action.eq_ignore_ascii_case("allow") {
            users != "*"
                || !roles.is_empty()
                || rule.attribute("verbs").is_some_and(|s| !s.is_empty())
        } else if action.eq_ignore_ascii_case("deny") {
            true
        } else {
            return None;
        };
        state = Some(state == Some(true) || restricted);
    }
    state
}

impl Configs {
    fn inspect(&mut self, text: &str) -> anyhow::Result<()> {
        let doc = iis::parse_xml(text)?;
        let root = doc.root_element();
        anyhow::ensure!(root.has_tag_name("configuration"));
        self.count += 1;
        let mut keys = HashSet::new();
        let mut incomplete = false;
        for node in root.descendants().filter(Node::is_element) {
            let tag = node.tag_name().name();
            let managed = section(node, "system.web");
            let native = tag == "authorization"
                && node
                    .parent()
                    .is_some_and(|p| p.has_tag_name("security") && section(p, "system.webServer"));
            if !((managed && matches!(tag, "authentication" | "authorization" | "machineKey"))
                || native)
            {
                continue;
            }
            if node.has_attribute("configSource")
                || node.has_attribute("configProtectionProvider")
                || node
                    .children()
                    .any(|n| n.tag_name().name() == "EncryptedData")
            {
                incomplete = true;
                continue;
            }
            match tag {
                "authentication" => match node
                    .attribute("mode")
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "forms" => self.forms = Some(true),
                    "windows" | "none" | "passport" => {
                        self.forms.get_or_insert(false);
                    }
                    _ => incomplete = true,
                },
                "authorization" => match authorization(node, native) {
                    Some(restricted) => {
                        self.authorization = Some(self.authorization == Some(true) || restricted)
                    }
                    None => incomplete = true,
                },
                "machineKey" => {
                    for field in ["validationKey", "decryptionKey"] {
                        let Some(value) = node.attribute(field) else {
                            continue;
                        };
                        let value = value.trim();
                        if value
                            .split(',')
                            .next()
                            .is_some_and(|s| s.eq_ignore_ascii_case("AutoGenerate"))
                        {
                            self.auto = true;
                        } else if ((field == "validationKey" && (40..=128).contains(&value.len()))
                            || (field == "decryptionKey"
                                && matches!(value.len(), 16 | 32 | 48 | 64)))
                            && value.len().is_multiple_of(2)
                            && value.bytes().all(|b| b.is_ascii_hexdigit())
                        {
                            // Transient equality only. Never attach the key or hash to Scan.
                            keys.insert(<[u8; 32]>::from(Sha256::digest(
                                value.to_ascii_uppercase(),
                            )));
                        } else {
                            incomplete = true;
                        }
                    }
                }
                _ => (),
            }
        }
        self.shared |= !self.keys.is_disjoint(&keys);
        self.keys.extend(keys);
        self.gaps += usize::from(incomplete);
        Ok(())
    }

    fn summary(&self) -> Value {
        let mode = if self.shared {
            "SHARED"
        } else if !self.keys.is_empty() {
            "EXPLICIT"
        } else if self.auto && self.gaps == 0 {
            "AUTO"
        } else {
            "UNKNOWN"
        };
        json!({"FormsAuth":toggle(self.forms,self.gaps),
            "UrlAuthorization":toggle(self.authorization,self.gaps),
            "MachineKey":mode,"Configs":self.count,"Gaps":self.gaps})
    }
}

pub(super) fn collect(s: &mut Scan) {
    let mut config = Configs::default();
    let app_host = s.data["IISEvidence"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|row| row == "applicationHost.config"));
    if app_host && !s.expired() {
        let path = s
            .windows
            .join(r"System32\inetsrv\config\applicationHost.config");
        if iis::read_config(&path)
            .and_then(|xml| config.inspect(xml.as_deref().unwrap_or("")))
            .is_err()
        {
            config.gaps += 1;
        }
    } else if s.data["IISInstalled"] == true {
        config.gaps += 1;
    }
    let mut left = 16 * MIB;
    for (i, root) in s.web_roots.iter().enumerate() {
        if i == MAX_ROOTS || left == 0 || s.expired() {
            config.gaps += s.web_roots.len() - i;
            break;
        }
        let result = optional_bytes(&root.join("web.config"), left.min(2 * MIB)).and_then(|data| {
            if let Some(bytes) = data {
                left -= bytes.len() as u64;
                config.inspect(&iis::decode_xml(&bytes)?)?;
            }
            Ok(())
        });
        if result.is_err() {
            config.gaps += 1;
        }
    }
    if config.gaps > 0 {
        s.gap_en("IIS", "部分认证、授权或 MachineKey 配置不可读、引用外部配置或超限",
            "Some authentication, authorization or MachineKey sections were unreadable, external or over the limit.");
    }
    s.data["Exposure"] = config.summary();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_lists_are_exact_normalized_and_bounded() {
        let mut set = Iocs::default();
        assert_eq!(
            set.read(
                "ip",
                "\u{feff}# test\n192.0.2.3\n::ffff:192.0.2.3\n2001:db8::1\n127.1\n198.51.100.2/24\n"
            ),
            2
        );
        assert_eq!(set.ips.len(), 2);
        assert!(set.has_ip("2001:DB8::1"));
        assert_eq!(
            set.read(
                "domain",
                "EXAMPLE.test.\nexample.test\n*.test\nhttp://other.test\n"
            ),
            2
        );
        assert_eq!(set.domains.len(), 1);
        assert_eq!(set.network("EXAMPLE.test.", ""), Some("ioc-domain.txt"));
        assert_eq!(
            set.network("not.example.test", "::FFFF:192.0.2.3"),
            Some("ioc-ip.txt")
        );
        assert_eq!(set.network("example.test.other", "192.0.2.30"), None);
        let hash = "af".repeat(32);
        assert_eq!(
            set.read("sha256", &format!("{hash}\n{hash}1\n{hash} # invalid")),
            2
        );
        assert!(set.has_hash(&hash.to_ascii_uppercase()));
        assert_eq!(set.read("ip", &"\n".repeat(16385)), 1);
    }

    #[test]
    fn configuration_exposure_is_local_and_does_not_export_secrets() {
        let mut config = Configs::default();
        let key = "af".repeat(32);
        let doc = format!(
            r#"<configuration><location path="DO_NOT_EXPORT">
            <system.web><authentication mode="Forms"/><machineKey validationKey="{key}"/></system.web>
            <system.webServer><security><authorization><add accessType="Deny" users="?" /></authorization></security></system.webServer>
            </location></configuration>"#
        );
        config.inspect(&doc).unwrap();
        assert_eq!(
            config.summary(),
            json!({"FormsAuth":"ENABLED","UrlAuthorization":"ENABLED","MachineKey":"EXPLICIT","Configs":1,"Gaps":0})
        );
        config
            .inspect(&doc.replace(&key, &key.to_ascii_uppercase()))
            .unwrap();
        assert_eq!(
            config.summary(),
            json!({"FormsAuth":"ENABLED","UrlAuthorization":"ENABLED","MachineKey":"SHARED","Configs":2,"Gaps":0})
        );
    }

    #[test]
    fn missing_or_external_config_is_not_a_negative_result() {
        let mut config = Configs::default();
        config.inspect("<configuration/>").unwrap();
        assert_eq!(config.summary()["FormsAuth"], "UNKNOWN");
        config
            .inspect(
                r#"<configuration><system.web><authentication mode="Windows"/>
            <authorization><allow users="*"/></authorization>
            <machineKey validationKey="AutoGenerate,IsolateApps"/></system.web></configuration>"#,
            )
            .unwrap();
        assert_eq!(
            config.summary(),
            json!({"FormsAuth":"DISABLED","UrlAuthorization":"DISABLED","MachineKey":"AUTO","Configs":2,"Gaps":0})
        );
        config.inspect(r#"<configuration><system.web>
           <authentication configSource="elsewhere"/><machineKey configProtectionProvider="protected"/>
           </system.web></configuration>"#).unwrap();
        assert_eq!(
            config.summary(),
            json!({"FormsAuth":"UNKNOWN","UrlAuthorization":"UNKNOWN","MachineKey":"UNKNOWN","Configs":3,"Gaps":1})
        );
        assert!(
            config
                .inspect("<!DOCTYPE configuration><configuration/>")
                .is_err()
        );
        config.inspect(r#"<configuration><system.web><authorization><deny users="?"/></authorization></system.web></configuration>"#).unwrap();
        assert_eq!(config.summary()["UrlAuthorization"], "ENABLED");
    }
}
