//! A catalog row describes a remediation target. WSUS deployments and locations
//! are session data and are never reused to change the local scan verdict.
use super::super::registration::Supplement;
use super::super::wsus::{self, LiveFile, LiveUpdate, MetadataIssue};
use super::{Package, WsusOptions, content_url_for};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};

#[derive(Default)]
pub(super) struct Offers {
    pub(super) registered: bool,
    live: Vec<LiveUpdate>,
    sync_targets: BTreeSet<String>,
    issues: Vec<(&'static str, MetadataIssue)>,
    global: BTreeSet<String>,
    direct_count: usize,
    extended: HashMap<String, String>,
    locations: HashMap<String, String>,
    trusted_metadata: bool,
}

impl MetadataIssue {
    fn description(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::LocationChanged => (
                "LOCATION_CHANGED",
                "服务器文件地址已变更，已按摘要重新查询",
                "File locations changed. Queried by digest",
            ),
            Self::Unsupported => (
                "UNSUPPORTED",
                "服务器不支持此方法",
                "Method unavailable on this server",
            ),
            Self::SizeLimit => (
                "SIZE_LIMIT",
                "响应超过大小上限",
                "Response size limit exceeded",
            ),
            Self::PageLimit => (
                "PAGE_LIMIT",
                "达到 32 页同步上限",
                "Reached the 32-page sync limit",
            ),
            Self::CacheLimit => (
                "CACHE_LIMIT",
                "达到 6400 条修订缓存上限",
                "Reached the 6,400-revision cache limit",
            ),
            Self::TargetLimit => (
                "TARGET_LIMIT",
                "达到 64 条相关修订上限",
                "Reached the 64-related-revision limit",
            ),
            Self::NoProgress => (
                "NO_PROGRESS",
                "服务器重复返回修订或截断页无新增，已停止同步",
                "Repeated revisions or empty truncated page. Sync stopped",
            ),
        }
    }
}

impl Package {
    fn identities(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.update_id.as_str()).chain(
            self.wsus_payload
                .iter()
                .flat_map(|p| [p.update_id.as_str(), p.parent_id.as_str()]),
        )
    }

    // Pin the alternate Windows servicing payload independently of the
    // Catalog wrapper. A CAB, CompDB or delta named in a response is never
    // eligible just because its file name contains the requested KB.
    fn payload(&self) -> Option<Self> {
        let payload = self.wsus_payload.as_ref()?;
        if payload.digest == self.digest {
            return None;
        }
        Some(Self {
            name: payload.name.clone(),
            update_id: payload.update_id.clone(),
            digest: payload.digest.clone(),
            sha256: payload.sha256.clone(),
            size: payload.size,
            wsus_payload: None,
            ..self.clone()
        })
    }

    pub(super) fn is_cab(&self) -> bool {
        self.name.to_ascii_lowercase().ends_with(".cab")
    }

    fn matches(&self, file: &LiveFile) -> bool {
        file.digest == self.digest
            && file.size == self.size
            && (file.sha256.is_empty() || file.sha256.eq_ignore_ascii_case(&self.sha256))
            && file
                .name
                .to_ascii_lowercase()
                .ends_with(if self.is_cab() { ".cab" } else { ".msu" })
    }

    fn revision(&self, update: &LiveUpdate) -> Option<Self> {
        let [file] = update.files.as_slice() else {
            return None;
        };
        if self.update_id != update.id
            || update.kb.as_deref() != Some(&self.kb)
            || update.revision == 0
            || !(1..=8 << 30).contains(&file.size)
            || file.sha256.len() != 64
            || !file.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || file.digest == self.digest
            || STANDARD.decode(&file.digest).ok()?.len() != 20
        {
            return None;
        }
        // Use the precise OS/KB/architecture/.NET flavor from the baseline.
        let (stem, _) = self.name.rsplit_once('_')?;
        let sha1 = hex::encode(STANDARD.decode(&file.digest).ok()?);
        if !file.name.eq_ignore_ascii_case(&format!("{stem}.msu"))
            && !file
                .name
                .eq_ignore_ascii_case(&format!("{stem}_{sha1}.msu"))
        {
            return None;
        }
        Some(Self {
            name: file.name.clone(),
            digest: file.digest.clone(),
            sha256: file.sha256.to_ascii_uppercase(),
            size: file.size,
            wsus_payload: None,
            ..self.clone()
        })
    }
}

impl Offers {
    #[cfg(test)]
    pub(super) fn mock(locations: HashMap<String, String>) -> Self {
        Self {
            locations,
            ..Default::default()
        }
    }

    fn exact<'a>(&'a self, p: &'a Package) -> impl Iterator<Item = &'a LiveUpdate> {
        self.live
            .iter()
            .filter(move |u| p.identities().any(|id| id == u.id))
    }

    fn variants(&self, p: &Package) -> Vec<Package> {
        let mut files = vec![p.clone()];
        if self.trusted_metadata
            // A pinned global lookup must not introduce new unpinned bytes.
            // Only a complete authenticated sync may identify a new revision.
            && let Some(update) = self
                .live
                .iter()
                .skip(self.direct_count)
                .filter(|u| u.id == p.update_id)
                .max_by_key(|u| u.revision)
            && let Some(revised) = p.revision(update)
        {
            files.insert(0, revised);
        }
        files.extend(p.payload());
        files
    }

    pub(super) fn lookup(&self, p: &Package) -> Option<(&str, &'static str)> {
        if let Some(url) = self.extended.get(&p.digest) {
            return Some((
                url,
                if self.global.contains(&p.digest) {
                    "GET_EXTENDED_UPDATE_INFO2"
                } else {
                    "GET_EXTENDED_UPDATE_INFO"
                },
            ));
        }
        self.locations
            .get(&p.digest)
            .map(|url| (url.as_str(), "GET_FILE_LOCATIONS"))
    }

    pub(super) fn annotate(&self, row: &mut Value, p: &Package, chosen: Option<&Package>) {
        let candidates = self.variants(p);
        let current = self
            .exact(p)
            .filter(|u| chosen.is_none_or(|file| u.files.iter().any(|f| file.matches(f))))
            .max_by_key(|u| (!u.files.is_empty(), u.revision));
        if let Some(record) = row.as_object_mut() {
            // A retry must not inherit the previous MSU's revision evidence.
            record.remove("UpdateID");
            record.remove("RevisionNumber");
        }
        let mut suffix = String::new();
        let mut suffix_en = String::new();
        let synced = self.sync_targets.contains(&p.digest);
        let mut sync_state = if synced { "COMPLETE" } else { "NOT_NEEDED" };
        let mut fallback = Vec::new();
        let mut limited = false;
        for &(method, issue) in &self.issues {
            let (code, zh, en) = issue.description();
            match method {
                "SyncUpdates" | "GetExtendedUpdateInfo" if !synced => continue,
                "SyncUpdates" | "GetExtendedUpdateInfo" if sync_state == "COMPLETE" => {
                    sync_state = code
                }
                "GetExtendedUpdateInfo2" if p.wsus_payload.is_none() => continue,
                _ => (),
            }
            fallback.push(format!("{method}:{code}"));
            limited |= !matches!(
                issue,
                MetadataIssue::Unsupported | MetadataIssue::LocationChanged
            );
            suffix.push_str(&format!(" · {method} {zh}"));
            suffix_en.push_str(&format!(" · {method} {en}"));
        }
        row["SyncState"] = json!(sync_state);
        row["MetadataFallback"] = json!(fallback);
        let (state, zh, en) = if let Some(u) = current {
            row["UpdateID"] = json!(u.id);
            row["RevisionNumber"] = json!(u.revision);
            suffix.push_str(&format!(
                " · 修订 {} · {} 个文件",
                u.revision,
                u.files.len()
            ));
            suffix_en.push_str(&format!(
                " · revision {} · {} files",
                u.revision,
                u.files.len()
            ));
            let advertised = u
                .files
                .iter()
                .find_map(|f| candidates.iter().find(|v| v.matches(f)));
            if advertised
                .is_some_and(|f| f.digest != p.digest && f.update_id == p.update_id && !f.is_cab())
            {
                (
                    "REVISED",
                    "已验证 HTTPS 源返回同一更新的新 MSU",
                    "Verified HTTPS source offered a revised MSU for the same update",
                )
            } else if advertised.is_some() {
                (
                    "MATCHED",
                    "部署元数据与已知文件匹配",
                    "Deployment metadata matches a known file",
                )
            } else if u.files.is_empty() {
                (
                    "NO_FILES",
                    "本次部署元数据未列出文件",
                    "No files in the returned update metadata",
                )
            } else if !u
                .files
                .iter()
                .any(|f| f.name.to_ascii_lowercase().ends_with(".msu"))
            {
                (
                    "NON_MSU",
                    "仅见其他组件，未识别出可信的完整包",
                    "Only other components were listed. No trusted full package identified",
                )
            } else {
                (
                    "UNVERIFIED",
                    "有其他 MSU，身份或摘要未核实",
                    "Other MSU listed with unverified identity or digest",
                )
            }
        } else if chosen.is_some() {
            (
                "PINNED",
                "按内置摘要定位到文件地址，部署状态未核实",
                "Located a file by pinned digest. Deployment unverified",
            )
        } else if limited {
            (
                "LIMITED",
                "元数据不完整，未定位到匹配文件",
                "Incomplete metadata. No matching file located",
            )
        } else if fallback.iter().any(|note| note.ends_with(":UNSUPPORTED")) {
            (
                "UNSUPPORTED",
                "部分查询方法不可用，未定位到匹配文件",
                "Some queries were unavailable. No matching file located",
            )
        } else {
            (
                "NOT_OFFERED",
                "本次查询未见目标更新或匹配的文件地址",
                "No target update or matching location seen in this query",
            )
        };
        let hints: BTreeSet<&str> = self
            .live
            .iter()
            .filter(|u| {
                u.supersedes
                    .iter()
                    .any(|s| p.identities().any(|id| s == id))
            })
            .filter_map(|u| u.kb.as_deref())
            .filter(|k| {
                *k != p.kb
                    && k.len() == 9
                    && k.starts_with("KB")
                    && k[2..].bytes().all(|b| b.is_ascii_digit())
            })
            .collect();
        if !hints.is_empty() {
            let kbs = hints.iter().copied().collect::<Vec<_>>().join(", ");
            suffix.push_str(&format!(" · 替代线索（待核实） {kbs}"));
            suffix_en.push_str(&format!(" · Possible replacements to review {kbs}"));
        }
        row["SupersedingKBs"] = json!(hints);
        row["MetadataState"] = json!(state);
        if let Some(file) = chosen {
            let kind = if file.is_cab() { "CAB" } else { "MSU" };
            row["PackageType"] = json!(kind);
            row["PackageSize"] = json!(file.size);
            let size = file.size.div_ceil(1024 * 1024);
            suffix.push_str(&format!(" · {kind} {size} MiB"));
            suffix_en.push_str(&format!(" · {kind} {size} MiB"));
            if file.is_cab() {
                suffix.push_str("（目录指定的完整 CAB，安装前需单独确认适用性）");
                suffix_en.push_str(" (pinned full CAB. Confirm applicability before installation)");
            }
        }
        // Never link to a server-provided update ID or contact the public catalog here.
        row["MsuCatalogUrl"] = json!(format!(
            "https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid={}",
            p.update_id
        ));
        if row["MsuOffered"] == true
            && row["CabOffered"] == true
            && !chosen.is_some_and(Package::is_cab)
        {
            suffix.push_str(" · 同时提供 CAB，优先 MSU");
            suffix_en.push_str(" · CAB also offered. MSU preferred");
        }
        row["Metadata"] = json!(format!("WSUS · {zh}{suffix}"));
        row["MetadataEn"] = json!(format!("WSUS · {en}{suffix_en}"));
    }

    // Decide once per KB. Never fall through an explicit source rejection,
    // invalid signature or hash failure to another payload.
    pub(super) fn select(
        &self,
        row: &mut Value,
        packages: &[&Package],
        origin: &str,
        settings: WsusOptions,
    ) -> Result<(String, Package), &'static str> {
        self.select_variant(row, packages, origin, settings, false)
    }

    // The transfer layer may request this only after the selected MSU is
    // confirmed missing, never after a source, identity or verification error.
    pub(super) fn select_cab(
        &self,
        row: &mut Value,
        packages: &[&Package],
        origin: &str,
        settings: WsusOptions,
    ) -> Result<(String, Package), &'static str> {
        self.select_variant(row, packages, origin, settings, true)
    }

    fn select_variant(
        &self,
        row: &mut Value,
        packages: &[&Package],
        origin: &str,
        settings: WsusOptions,
        cab_only: bool,
    ) -> Result<(String, Package), &'static str> {
        let variants = packages
            .iter()
            .flat_map(|p| self.variants(p).into_iter().map(move |v| (*p, v)))
            .filter(|(_, v)| self.lookup(v).is_some())
            .collect::<Vec<_>>();
        row["MsuOffered"] = json!(variants.iter().any(|(_, v)| !v.is_cab()));
        row["CabOffered"] = json!(variants.iter().any(|(_, v)| v.is_cab()));
        if let Some((p, variant)) = variants
            .into_iter()
            .filter(|(p, v)| {
                !cab_only
                    || (v.is_cab()
                        && p.wsus_payload
                            .as_ref()
                            .is_some_and(|child| child.digest == v.digest))
            })
            .min_by_key(|(_, v)| v.is_cab())
        {
            let (raw, source) = self.lookup(&variant).ok_or("NO_LOCATION")?;
            row["KB"] = json!(p.kb);
            row["LocationSource"] = json!(source);
            self.annotate(row, p, Some(&variant));
            let url = content_url_for(origin, raw, settings.allow_http_content, variant.is_cab())?;
            row["ContentProtocol"] = json!(if url.starts_with("https://") {
                "https"
            } else {
                "http"
            });
            let digest = STANDARD
                .decode(&variant.digest)
                .map_err(|_| "UNSUPPORTED")?;
            if digest.len() != 20 || variant.sha256.len() != 64 {
                return Err("UNSUPPORTED");
            }
            row["ContentSHA1"] = json!(hex::encode_upper(digest));
            if variant.is_cab() && !settings.allow_cab {
                return Err("CAB_ONLY");
            }
            return Ok((url, variant));
        }
        if !cab_only {
            let p = packages.last().ok_or("UNSUPPORTED")?;
            self.annotate(row, p, None);
        }
        Err("NO_LOCATION")
    }

    // Resolve each digest at most once per session. The second pass can add
    // an authenticated revised MSU or a deployment URL for a known file.
    fn resolve_files<F>(
        &mut self,
        session: &mut wsus::Session<'_, F>,
        packages: &[&Package],
        queried: &mut BTreeSet<String>,
    ) -> Result<()>
    where
        F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
    {
        let mut unresolved = Vec::new();
        for p in packages {
            for variant in self.variants(p) {
                let mut url = self.lookup(&variant).map(|(url, _)| url.to_owned());
                for f in self
                    .exact(p)
                    .flat_map(|u| &u.files)
                    .filter(|f| f.digest == variant.digest)
                {
                    ensure!(variant.matches(f), "Conflicting WSUS file metadata");
                    if let Some(next) = &f.url {
                        ensure!(
                            url.as_ref().is_none_or(|old| old == next),
                            "Ambiguous WSUS locations"
                        );
                        url = Some(next.clone());
                    }
                }
                if let Some(url) = url {
                    if !self.locations.contains_key(&variant.digest) {
                        self.extended.insert(variant.digest, url);
                    }
                } else if queried.insert(variant.digest.clone()) {
                    unresolved.push(variant.digest);
                }
            }
        }
        if !unresolved.is_empty()
            && !self
                .issues
                .iter()
                .any(|(method, _)| *method == "GetFileLocations")
        {
            match session.locations(&unresolved) {
                Ok(urls) => self.locations.extend(urls),
                Err(err) => self.record_issue(err)?,
            }
        }
        Ok(())
    }

    fn record_issue(&mut self, err: anyhow::Error) -> Result<()> {
        let Some(issue) = wsus::metadata_fallback(&err) else {
            return Err(err);
        };
        if issue.1 == MetadataIssue::SizeLimit {
            self.trusted_metadata = false;
        }
        self.issues.push(issue);
        Ok(())
    }
}

pub(super) fn probe(
    computer: &str,
    packages: &[&Package],
    trusted_metadata: bool,
    registration: Option<&Supplement>,
    allow_cab: bool,
    mut post: impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
) -> Result<Offers> {
    let Some(target) = packages.first() else {
        return Ok(Offers::default());
    };
    ensure!(
        packages
            .iter()
            .all(|p| p.build == target.build && p.product == target.product),
        "Mixed WSUS targets"
    );
    // A Windows cumulative update and its checkpoint MSU can share a
    // single global identity. Keep both pins under the exact revision.
    let mut pinned = HashMap::<_, Vec<String>>::new();
    for p in packages {
        let Some(child) = p.wsus_payload.as_ref() else {
            continue;
        };
        // The WSUS parent may be a different product bundle. Its revision is
        // never a substitute for an unknown Catalog revision of another GUID.
        if child.parent_id == p.update_id {
            pinned
                .entry((p.update_id.clone(), child.parent_revision))
                .or_default()
                .push(p.digest.clone());
        }
        pinned
            .entry((child.update_id.clone(), child.revision_number))
            .or_default()
            .push(child.digest.clone());
    }
    let keys = pinned.keys().cloned().collect::<Vec<_>>();
    wsus::with_session(computer, registration, &mut post, |session| {
        let mut offers = Offers {
            trusted_metadata,
            ..Default::default()
        };
        // Global identities and file digests do not depend on a complete
        // client cache. Most queries need no SyncUpdates calls at all.
        match session.extended_by_id(&keys, &pinned) {
            Ok(fetched) => {
                offers.global.extend(fetched.direct.keys().cloned());
                offers.extended = fetched.direct;
                offers.global.extend(
                    fetched
                        .updates
                        .iter()
                        .flat_map(|u| &u.files)
                        .filter(|f| f.url.is_some())
                        .map(|f| f.digest.clone()),
                );
                if !fetched.issues.is_empty() {
                    offers.trusted_metadata = false;
                    offers.issues.extend(fetched.issues);
                }
                offers.direct_count = fetched.updates.len();
                offers.live = fetched.updates;
            }
            Err(err) => offers.record_issue(err)?,
        }
        let mut queried = BTreeSet::new();
        offers.resolve_files(session, packages, &mut queried)?;

        let mut ids = BTreeSet::new();
        for p in packages {
            if !offers
                .variants(p)
                .iter()
                .any(|v| (allow_cab || !v.is_cab()) && offers.lookup(v).is_some())
            {
                offers.sync_targets.insert(p.digest.clone());
                ids.extend(p.identities().map(str::to_owned));
            }
        }
        if !ids.is_empty() {
            let discovery = session.discover(
                &ids.into_iter().collect::<Vec<_>>(),
                target.build,
                target.product == "Server",
            )?;
            if !discovery.issues.is_empty() {
                // Incomplete sync can locate a pinned file but cannot safely
                // establish which new revision supersedes a previous payload.
                offers.trusted_metadata = false;
                offers.issues.extend(discovery.issues);
            }
            offers.live.extend(discovery.updates);
            offers.resolve_files(session, packages, &mut queried)?;
        }
        offers.registered = session.registered();
        Ok(offers)
    })
}

#[cfg(test)]
mod tests {
    use super::super::{CATALOG, Order, catalog_groups, stage};
    use super::*;
    use std::path::Path;
    const WSUS: &str = "http://wsus.example.test:8530";
    const CHILD: &str = "a8ad28d2-eff2-4c3a-96ec-4a83636ca8c3";
    const CAB: &str = "NxOxrdjkIvVIqK1H51hitJdgwGo=";
    const MSU: &str = "OQdsgm95z1+RTHdlJU8X7iRN4pQ=";
    const COOKIE: &str =
        "<Expiration>2030-01-01T00:00:00Z</Expiration><EncryptedData>eHl6</EncryptedData>";

    fn fixture() -> &'static Package {
        CATALOG
            .iter()
            .find(|p| p.build == 26300 && p.kb == "KB5137299")
            .unwrap()
    }

    fn mock_probe(
        packages: &[&Package],
        mut reply: impl FnMut(&str, &str) -> Result<String>,
    ) -> Result<Offers> {
        probe("node", packages, true, None, true, |_, action, body| {
            let (ns, method) = action.rsplit_once('/').unwrap();
            let payload = match method {
                "GetConfig" => "<LastChange>2026-12-01T00:00:00Z</LastChange><AuthInfo><AuthPlugInInfo><PlugInID>SimpleTargeting</PlugInID><ServiceUrl>SimpleAuthWebService/SimpleAuth.asmx</ServiceUrl></AuthPlugInInfo></AuthInfo>".into(),
                "GetAuthorizationCookie" => "<PlugInId>SimpleTargeting</PlugInId><CookieData>YWJj</CookieData>".into(),
                "GetCookie" => COOKIE.into(),
                _ => reply(method, std::str::from_utf8(body)?)?,
            };
            Ok(format!(r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><{method}Response xmlns="{ns}"><{method}Result>{payload}</{method}Result></{method}Response></s:Body></s:Envelope>"#).into_bytes())
        })
    }

    fn locations(digest: &str, file: &str) -> String {
        format!(
            "<FileLocations><FileLocation><FileDigest>{digest}</FileDigest><Url>{WSUS}/{file}</Url></FileLocation></FileLocations>"
        )
    }

    #[test]
    fn exact_parent_revision_is_used_only_for_its_catalog_identity() -> Result<()> {
        for kb in ["KB5143584", "KB5137299", "KB5143899"] {
            let p = CATALOG.iter().find(|p| p.kb == kb).unwrap();
            let mut calls = Vec::new();
            let offers = mock_probe(&[p], |method, body| {
                calls.push(method.to_owned());
                match method {
                    "GetExtendedUpdateInfo2" => {
                        let child = p.wsus_payload.as_ref().unwrap();
                        let matched = p.update_id == child.parent_id;
                        assert_eq!(
                            body.matches("<UpdateIdentity>").count(),
                            if matched { 2 } else { 1 }
                        );
                        assert!(body.contains(&child.update_id));
                        if matched {
                            assert!(body.contains(&format!(
                                "<UpdateID>{}</UpdateID><RevisionNumber>{}</RevisionNumber>",
                                p.update_id, child.parent_revision
                            )));
                            Ok(locations(&p.digest, "Content/known.msu"))
                        } else {
                            assert!(
                                !body.contains(&child.parent_id) && !body.contains(&p.update_id)
                            );
                            Err(wsus::TransportError("SOAP_FileLocationChanged", 500).into())
                        }
                    }
                    "GetFileLocations" => {
                        if kb == "KB5143584" {
                            assert!(!body.contains(&p.digest));
                            Ok("<FileLocations/>".into())
                        } else {
                            assert!(body.contains(&p.digest));
                            Ok(locations(&p.digest, "Content/known.msu"))
                        }
                    }
                    _ => panic!("unexpected method {method}"),
                }
            })?;
            assert_eq!(calls.len(), if kb == "KB5143899" { 1 } else { 2 });
            let mut row = json!({});
            assert!(
                offers
                    .select(&mut row, &[p], WSUS, WsusOptions::default())
                    .is_ok()
            );
            assert_eq!(row["SyncState"], "NOT_NEEDED");
            if kb == "KB5137299" {
                assert_eq!(
                    row["MetadataFallback"],
                    json!(["GetExtendedUpdateInfo2:LOCATION_CHANGED"])
                );
            }
        }
        Ok(())
    }

    #[test]
    fn digest_hit_avoids_sync_and_preserves_method_diagnostics() -> Result<()> {
        let p = fixture();
        let mut calls = Vec::new();
        let offers = mock_probe(&[p], |method, body| {
            calls.push(method.to_owned());
            match method {
                "GetExtendedUpdateInfo2" => Err(wsus::TransportError("HTTP", 405).into()),
                "GetFileLocations" => {
                    assert!(body.contains(MSU) && body.contains(CAB));
                    Ok(locations(CAB, "Content/full.cab"))
                }
                _ => panic!("unexpected sync after an exact hit"),
            }
        })?;
        assert_eq!(calls, ["GetExtendedUpdateInfo2", "GetFileLocations"]);
        let mut row = json!({});
        let (_, file) = offers
            .select(&mut row, &[p], WSUS, WsusOptions::default())
            .unwrap();
        assert_eq!(file.digest, CAB);
        assert_eq!(
            row["MetadataFallback"],
            json!(["GetExtendedUpdateInfo2:UNSUPPORTED"])
        );
        assert_eq!(row["SyncState"], "NOT_NEEDED");
        assert_eq!(row["LocationSource"], "GET_FILE_LOCATIONS");
        assert_eq!(row["MetadataState"], "PINNED");
        Ok(())
    }

    #[test]
    fn empty_truncated_page_only_affects_unresolved_targets() -> Result<()> {
        let p = fixture();
        let other = CATALOG
            .iter()
            .find(|q| q.build == 26300 && q.kb == "KB5143579")
            .unwrap();
        let mut calls = Vec::new();
        let offers = mock_probe(&[p, other], |method, _| {
            calls.push(method.to_owned());
            Ok(match method {
                "GetExtendedUpdateInfo2" => locations(CAB, "Content/full.cab"),
                "GetFileLocations" => "<FileLocations/>".into(),
                "SyncUpdates" => "<Truncated>true</Truncated>".into(),
                _ => panic!("unexpected retry"),
            })
        })?;
        assert_eq!(
            calls,
            ["GetExtendedUpdateInfo2", "GetFileLocations", "SyncUpdates"]
        );
        let mut row = json!({});
        assert!(
            offers
                .select(&mut row, &[p], WSUS, WsusOptions::default())
                .is_ok()
        );
        assert_eq!(row["MetadataFallback"], json!([]));
        assert_eq!(row["SyncState"], "NOT_NEEDED");
        row = json!({});
        assert_eq!(
            offers
                .select(&mut row, &[other], WSUS, WsusOptions::default())
                .err(),
            Some("NO_LOCATION")
        );
        assert_eq!(row["MetadataState"], "LIMITED");
        assert_eq!(row["MetadataFallback"], json!(["SyncUpdates:NO_PROGRESS"]));
        assert_eq!(row["SyncState"], "NO_PROGRESS");
        assert!(
            row["MsuCatalogUrl"]
                .as_str()
                .unwrap()
                .ends_with(&other.update_id)
        );
        Ok(())
    }

    #[test]
    fn repeated_page_retains_pins_and_direct_hints_but_conflicting_rows_abort() -> Result<()> {
        let p = fixture();
        for conflict in [false, true] {
            let mut pages = 0;
            let offers = mock_probe(&[p], |method, body| {
                Ok(match method {
                    "GetExtendedUpdateInfo2" => "<Updates/>".into(),
                    "GetFileLocations" => "<FileLocations/>".into(),
                    "SyncUpdates" => {
                        pages += 1;
                        assert!(pages <= 2);
                        let rev = if pages == 2 && conflict { 101 } else { 100 };
                        format!(
                            r#"<NewUpdates>
                        <UpdateInfo><ID>14</ID><IsLeaf>true</IsLeaf><Xml><![CDATA[<UpdateIdentity UpdateID="{CHILD}" RevisionNumber="{rev}"/>]]></Xml></UpdateInfo>
                        <UpdateInfo><ID>15</ID><IsLeaf>true</IsLeaf><Xml><![CDATA[<UpdateIdentity UpdateID="cccccccc-3333-3333-3333-333333333333" RevisionNumber="2"/><Relationships><SupersededUpdates><UpdateIdentity UpdateID="{CHILD}"/></SupersededUpdates></Relationships>]]></Xml></UpdateInfo>
                        </NewUpdates><Truncated>true</Truncated>"#
                        )
                    }
                    "GetExtendedUpdateInfo" => {
                        assert!(body.contains("<int>14</int><int>15</int>"));
                        format!(
                            r#"<Updates><Update><ID>14</ID><Xml><![CDATA[<Files><File Digest="{CAB}" FileName="Windows11.0-KB5137299-x64-NDP481.cab" Size="106487352" PatchingType="SelfContained"/></Files>]]></Xml></Update><Update><ID>15</ID><Xml><![CDATA[<ExtendedProperties><KBArticleID>5999999</KBArticleID></ExtendedProperties>]]></Xml></Update></Updates>{}"#,
                            locations(CAB, "Content/test.cab")
                        )
                    }
                    _ => panic!("unexpected method"),
                })
            });
            assert_eq!(pages, 2);
            if conflict {
                let err = offers.err().unwrap();
                assert_eq!(wsus::diagnostic(&err)["Stage"], "SyncUpdates");
                assert!(wsus::metadata_fallback(&err).is_none());
            } else {
                let offers = offers?;
                assert!(!offers.trusted_metadata);
                let mut row = json!({});
                let (_, file) = offers
                    .select(&mut row, &[p], WSUS, WsusOptions::default())
                    .unwrap();
                assert_eq!(file.digest, CAB);
                assert_eq!(row["LocationSource"], "GET_EXTENDED_UPDATE_INFO");
                assert_eq!(row["SupersedingKBs"], json!(["KB5999999"]));
                assert_eq!(row["SyncState"], "NO_PROGRESS");
            }
        }
        Ok(())
    }

    #[test]
    fn precise_metadata_rejects_conflicting_pins_and_unapproved_cabs() -> Result<()> {
        let p = fixture();
        for (kind, digest, size) in [
            ("Express", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=", 2000),
            ("SelfContained", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=", 106487352),
            ("SelfContained", CAB, 1234),
            ("Express", CAB, 106487352),
        ] {
            let offers = mock_probe(&[p], |method, _| {
                Ok(match method {
                    "GetExtendedUpdateInfo2" => format!(
                        r#"<Updates><Update><ID>7</ID><Xml><![CDATA[<UpdateIdentity UpdateID="{CHILD}" RevisionNumber="100"/><Files><File Digest="{digest}" FileName="Windows11.0-KB5137299-x64-NDP481.cab" Size="{size}" PatchingType="{kind}"/></Files>]]></Xml></Update></Updates>{}"#,
                        locations(digest, "Content/lookalike.cab")
                    ),
                    "GetFileLocations" => "<FileLocations/>".into(),
                    "SyncUpdates" => "<Truncated>false</Truncated>".into(),
                    _ => panic!("unexpected method"),
                })
            });
            if digest == CAB {
                assert!(offers.is_err());
            } else {
                let offers = offers?;
                let mut row = json!({});
                assert_eq!(
                    offers
                        .select(&mut row, &[p], WSUS, WsusOptions::default())
                        .err(),
                    Some("NO_LOCATION")
                );
                assert_eq!(row["CabOffered"], false);
            }
        }
        Ok(())
    }

    // Reproduce the Windows 11 26H2 case. The WSUS digest is for the signed
    // CBS payload inside the Catalog MSU. The returned URL need not use WSUS's
    // conventional /Content/ layout. A stale query result cannot pick a URL.
    #[test]
    fn query_then_download_with_cab_policy_and_fresh_msu_priority() -> Result<()> {
        let group = catalog_groups()
            .into_iter()
            .find(|g| g.label.contains("Windows 11 26H2"))
            .unwrap();
        let index = group
            .packages
            .iter()
            .position(|p| p.kb == "KB5137299")
            .unwrap();
        let selected = group.select(&[index])?;
        for (cab, msu, expected) in [
            (false, false, "CAB_ONLY"),
            (true, false, "VERIFIED"),
            (true, true, "VERIFIED"),
            (false, true, "VERIFIED"),
        ] {
            let settings = WsusOptions {
                allow_cab: cab,
                ..Default::default()
            };
            assert_eq!(settings.origin(WSUS)?, WSUS);
            let mut sessions = 0;
            let mut requests = 0;
            let mut lookup = |packages: &[&Package]| {
                probe(
                    "computer",
                    packages,
                    false,
                    settings.registration(),
                    settings.allow_cab,
                    |_, action, raw| {
                        let (ns, method) = action.rsplit_once('/').unwrap();
                        let body = std::str::from_utf8(raw)?;
                        let payload = match method {
                            "GetConfig" => {
                                sessions += 1;
                                "<LastChange>2026-12-01T00:00:00Z</LastChange><AuthInfo><AuthPlugInInfo><PlugInID>SimpleTargeting</PlugInID><ServiceUrl>SimpleAuthWebService/SimpleAuth.asmx</ServiceUrl></AuthPlugInInfo></AuthInfo>".into()
                            }
                            "GetAuthorizationCookie" => {
                                "<PlugInId>SimpleTargeting</PlugInId><CookieData>YWJj</CookieData>"
                                    .into()
                            }
                            "GetCookie" => COOKIE.into(),
                            "SyncUpdates" => {
                                assert!(!cab && (!msu || sessions == 1));
                                "<Truncated>false</Truncated>".into()
                            }
                            "GetExtendedUpdateInfo2" => {
                                assert!(
                                    body.contains(CHILD)
                                        && body.contains("<RevisionNumber>100</RevisionNumber>")
                                );
                                format!(
                                    r#"<Updates><Update><ID>1034</ID><Xml><![CDATA[<UpdateIdentity UpdateID="{CHILD}" RevisionNumber="100"/><Files><File Digest="{CAB}" FileName="Windows11.0-KB5137299-x64-NDP481.cab" PatchingType="SelfContained" Size="106487352"><AdditionalDigest Algorithm="SHA256">jSTrQ1iDRpwL8gP9mSyfeqp4bk2ziDQU2UshQ0Ep/wg=</AdditionalDigest></File></Files>]]></Xml></Update></Updates><FileLocations><FileLocation><FileDigest>{CAB}</FileDigest><Url>{WSUS}/Packages/{sessions}.cab</Url></FileLocation></FileLocations>"#
                                )
                            }
                            "GetFileLocations" => {
                                assert!(body.contains(MSU) && !body.contains(CAB));
                                if msu && sessions > 1 {
                                    format!(
                                        "<FileLocations><FileLocation><FileDigest>{MSU}</FileDigest><Url>{WSUS}/Packages/2.msu</Url></FileLocation></FileLocations>"
                                    )
                                } else {
                                    "<FileLocations/>".into()
                                }
                            }
                            _ => panic!("{method}"),
                        };
                        Ok(format!(r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><{method}Response xmlns="{ns}"><{method}Result>{payload}</{method}Result></{method}Response></s:Body></s:Envelope>"#).into_bytes())
                    },
                )
            };
            let preview = lookup(&selected.packages)?;
            let text = group.query_summary(&preview, WSUS, WsusOptions::default());
            assert!(text.contains("CAB") && text.contains("556e7fdd-6b2b-432a-a4ae-380165dabd0e"));
            let output = stage(
                WSUS,
                Path::new("Packages"),
                Order::Manual(&selected),
                settings,
                |_| {},
                lookup,
                |url, p| {
                    requests += 1;
                    let extension = if msu { "msu" } else { "cab" };
                    assert_eq!(url, format!("{WSUS}/Packages/2.{extension}"));
                    assert_eq!(p.is_cab(), !msu);
                    assert_eq!(p.digest, if msu { MSU } else { CAB });
                    if !msu {
                        assert_eq!(p.size, 106487352);
                        assert_eq!(
                            p.sha256,
                            "8D24EB435883469C0BF203FD992C9F7AAA786E4DB3883414D94B21434129FF08"
                        );
                    }
                    (
                        "VERIFIED",
                        format!("{}.{extension}", p.sha256),
                        p.sha256.clone(),
                        None,
                    )
                },
            );
            let row = &output["Items"][0];
            assert_eq!(row["State"], expected);
            assert_eq!(row["MetadataState"], if msu { "PINNED" } else { "MATCHED" });
            assert_eq!(
                row["SyncState"],
                if cab || msu { "NOT_NEEDED" } else { "COMPLETE" }
            );
            assert_eq!(row["CabOffered"], true);
            assert_eq!(row["MsuOffered"], msu);
            if msu {
                assert!(row["RevisionNumber"].is_null());
            } else {
                assert_eq!(row["RevisionNumber"], 100);
            }
            assert_eq!(requests, usize::from(msu || cab));
            assert_eq!(sessions, 2);
        }
        Ok(())
    }

    #[test]
    fn unbound_locations_can_only_match_pins_in_the_requested_batch() -> Result<()> {
        let packages: Vec<_> = CATALOG
            .iter()
            .filter(|p| p.build == 26300 && matches!(p.kb.as_str(), "KB5043080" | "KB5143579"))
            .collect();
        assert_eq!(packages.len(), 2);
        let mut calls = Vec::new();
        let offers = probe(
            "computer",
            &packages,
            false,
            None,
            true,
            |_, action, body| {
                let (ns, method) = action.rsplit_once('/').unwrap();
                calls.push(method.to_owned());
                let payload=match method {
                "GetConfig"=>"<LastChange>2026-12-01T00:00:00Z</LastChange><AuthInfo><AuthPlugInInfo><PlugInID>SimpleTargeting</PlugInID><ServiceUrl>SimpleAuthWebService/SimpleAuth.asmx</ServiceUrl></AuthPlugInInfo></AuthInfo>".into(),
                "GetAuthorizationCookie"=>"<PlugInId>SimpleTargeting</PlugInId><CookieData>YWJj</CookieData>".into(),
                "GetCookie"=>COOKIE.into(),
                "SyncUpdates"=>"<Truncated>false</Truncated>".into(),
                "GetExtendedUpdateInfo2"=>{
                    let body=std::str::from_utf8(body)?;
                    assert_eq!(body.matches("<UpdateIdentity>").count(),1);
                    assert!(body.contains("825e4cf6-75c6-467d-94e7-795552ad6250"));
                    let entries=packages.iter().map(|p|p.digest.as_str()).chain([CAB]).enumerate()
                        .map(|(i,d)|format!("<FileLocation><FileDigest>{d}</FileDigest><Url>{WSUS}/content/{i}.msu</Url></FileLocation>")).collect::<String>();
                    format!("<Updates><Update><ID>8</ID><Xml/></Update></Updates><FileLocations>{entries}</FileLocations>")
                }
                _=>panic!("{method}"),
            };
                Ok(format!(r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><{method}Response xmlns="{ns}"><{method}Result>{payload}</{method}Result></{method}Response></s:Body></s:Envelope>"#).into_bytes())
            },
        )?;
        assert_eq!(calls.len(), 4);
        assert!(!calls.iter().any(|method| method == "SyncUpdates"));
        assert_eq!(offers.extended.len(), 2);
        assert!(offers.live.is_empty() && !offers.extended.contains_key(CAB));
        for (i, p) in packages.iter().enumerate() {
            let mut row = json!({});
            let (url, _) = offers
                .select(&mut row, &[p], WSUS, WsusOptions::default())
                .unwrap();
            assert_eq!(url, format!("{WSUS}/content/{i}.msu"));
            assert_eq!(row["LocationSource"], "GET_EXTENDED_UPDATE_INFO2");
            assert_eq!(row["MetadataState"], "PINNED");
            assert!(row["RevisionNumber"].is_null());
        }
        Ok(())
    }

    #[test]
    fn only_exact_same_kb_and_authenticated_metadata_can_revise_an_msu() {
        let p = CATALOG.iter().find(|p| p.kb == "KB5137299").unwrap();
        let file = LiveFile {
            name: "Windows11.0-KB5137299-x64-NDP481.msu".into(),
            size: 1234,
            digest: STANDARD.encode([9; 20]),
            sha256: "AB".repeat(32),
            url: Some("https://wsus.example.test/new.msu".into()),
        };
        let revised = LiveUpdate {
            id: p.update_id.clone(),
            kb: Some(p.kb.clone()),
            revision: 101,
            files: vec![file.clone()],
            ..Default::default()
        };
        let hint = LiveUpdate {
            id: "e186c565-ea5e-41de-8521-28c9ef1328b0".into(),
            kb: Some("KB5999999".into()),
            revision: 102,
            files: vec![file.clone()],
            supersedes: vec![p.update_id.clone()],
        };
        let mut offers = Offers {
            live: vec![hint, revised],
            ..Default::default()
        };
        let accepted = |o: &Offers| o.variants(p).iter().any(|v| v.digest == file.digest);
        assert!(!accepted(&offers));
        offers.trusted_metadata = true;
        assert!(accepted(&offers));
        let mut row = json!({});
        offers.annotate(&mut row, p, None);
        assert_eq!(row["SupersedingKBs"], json!(["KB5999999"]));
        assert_eq!(row["MetadataState"], "REVISED");
        offers.live[1].files[0].name = "Windows11.0-KB5137299-arm64-NDP481.msu".into();
        assert!(!accepted(&offers));
        offers.live[1].files[0] = file.clone();
        offers.live[1].kb = None;
        assert!(!accepted(&offers));
        offers.live[1].kb = Some(p.kb.clone());
        offers.live[1].files.push(file.clone());
        assert!(!accepted(&offers));
        offers.live.pop();
        assert!(!accepted(&offers));
    }

    #[test]
    fn baseline_payloads_preserve_architecture_and_type() {
        let mut count = 0;
        for p in CATALOG.iter() {
            if let Some(child) = &p.wsus_payload {
                count += 1;
                assert_eq!(child.update_id.len(), 36);
                assert_eq!(child.parent_id.len(), 36);
                assert!(child.revision_number > 0);
                assert_eq!(
                    child.name.to_lowercase().rsplit_once('.').unwrap().0,
                    p.name.to_lowercase().rsplit_once('_').unwrap().0
                );
                assert_eq!(STANDARD.decode(&child.digest).unwrap().len(), 20);
                assert_eq!(hex::decode(&child.sha256).unwrap().len(), 32);
                if let Some(variant) = p.payload() {
                    assert!(variant.is_cab());
                } else {
                    assert_eq!(child.size, p.size);
                    assert_eq!(child.sha256, p.sha256);
                }
            }
        }
        assert_eq!(count, 45);
    }
}
