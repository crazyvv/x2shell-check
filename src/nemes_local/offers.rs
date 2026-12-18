//! A catalog row describes a remediation target. WSUS deployments and locations
//! are session data and are never reused to change the local scan verdict.
use super::super::registration::Supplement;
use super::super::wsus::{self, LiveFile, LiveUpdate, MetadataIssue};
use super::{Package, WsusOptions, content_url_for};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};

#[derive(Clone, Default)]
pub(super) struct Offers {
    pub(super) registered: bool,
    live: Vec<LiveUpdate>,
    sync_targets: BTreeSet<String>,
    standalone_targets: BTreeSet<String>,
    first_phase_issues: usize,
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
    pub(super) fn payload(&self) -> Option<Self> {
        let payload = self.wsus_payload.as_ref()?;
        if self.kind() != "MSU"
            || payload.digest == self.digest
            || super::package_kind(&payload.name) != Some("CAB")
        {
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
            && super::package_kind(&file.name) == Some(self.kind())
    }

    fn revision(&self, update: &LiveUpdate) -> Option<Self> {
        let [file] = update.files.as_slice() else {
            return None;
        };
        if self.kind() != "MSU"
            || self.update_id != update.id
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
            // A retry must not inherit the previous CAB's revision evidence.
            record.remove("UpdateID");
            record.remove("RevisionNumber");
            record.remove("MsuCatalogUrl");
        }
        let mut suffix = String::new();
        let mut suffix_en = String::new();
        let synced = self.sync_targets.contains(&p.digest);
        let mut sync_state = if synced { "COMPLETE" } else { "NOT_NEEDED" };
        let mut fallback = Vec::new();
        let mut limited = false;
        let standalone_queried = self.standalone_targets.contains(&p.digest)
            || row["MsuOffered"] == true
            || row["ExeOffered"] == true;
        row["MsuQueried"] = json!(standalone_queried && p.kind() == "MSU");
        row["ExeQueried"] = json!(standalone_queried && p.kind() == "EXE");
        let issues = if standalone_queried {
            &self.issues[..]
        } else {
            &self.issues[..self.first_phase_issues]
        };
        for &(method, issue) in issues {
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
            if advertised.is_some_and(|f| {
                f.digest != p.digest && f.update_id == p.update_id && f.kind() == "MSU"
            }) {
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
            } else if p.kind() == "EXE" {
                (
                    "UNVERIFIED",
                    "未找到与内置摘要匹配的 EXE",
                    "No EXE matched the pinned digest",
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
            let kind = file.kind();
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
        if p.kind() == "MSU" {
            row["MsuCatalogUrl"] = json!(format!(
                "https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid={}",
                p.update_id
            ));
        }
        if row["MsuOffered"] == true
            && row["CabOffered"] == true
            && chosen.is_some_and(Package::is_cab)
        {
            suffix.push_str(" · 同时提供 MSU，优先完整 CAB");
            suffix_en.push_str(" · MSU also offered. Full CAB preferred");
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

    // The transfer layer may request this only after the selected CAB is
    // confirmed missing, never after a source, identity or verification error.
    pub(super) fn select_msu(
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
        msu_only: bool,
    ) -> Result<(String, Package), &'static str> {
        let variants = packages
            .iter()
            .flat_map(|p| self.variants(p).into_iter().map(move |v| (*p, v)))
            .filter(|(_, v)| self.lookup(v).is_some())
            .collect::<Vec<_>>();
        row["MsuOffered"] = json!(variants.iter().any(|(_, v)| v.kind() == "MSU"));
        row["ExeOffered"] = json!(variants.iter().any(|(_, v)| v.kind() == "EXE"));
        row["CabOffered"] = json!(variants.iter().any(|(_, v)| v.is_cab()));
        if let Some((p, variant)) = variants
            .into_iter()
            .filter(|(_, v)| !msu_only || v.kind() == "MSU")
            .min_by_key(|(_, v)| !v.is_cab())
        {
            let (raw, source) = self.lookup(&variant).ok_or("NO_LOCATION")?;
            row["KB"] = json!(p.kb);
            row["LocationSource"] = json!(source);
            self.annotate(row, p, Some(&variant));
            let url = content_url_for(origin, raw, settings.allow_http_content, variant.kind())?;
            row["ContentProtocol"] = json!(if url.starts_with("https://") {
                "https"
            } else {
                "http"
            });
            let digest = STANDARD
                .decode(&variant.digest)
                .map_err(|_| "UNSUPPORTED")?;
            if digest.len() != 20
                || variant.sha256.len() != 64
                || !variant.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                || !(1..=8 << 30).contains(&variant.size)
            {
                return Err("UNSUPPORTED");
            }
            row["ContentSHA1"] = json!(hex::encode_upper(digest));
            return Ok((url, variant));
        }
        let p = packages.last().ok_or("UNSUPPORTED")?;
        self.annotate(row, p, None);
        Err("NO_LOCATION")
    }

    // Resolve each digest at most once per session. The second pass can add
    // an authenticated revised MSU or a deployment URL for a known file.
    fn resolve_files<F>(
        &mut self,
        session: &mut wsus::Session<'_, F>,
        targets: &[(&Package, Package)],
        queried: &mut BTreeSet<String>,
    ) -> Result<()>
    where
        F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
    {
        let mut unresolved = Vec::new();
        for (p, variant) in targets {
            let mut url = self.lookup(variant).map(|(url, _)| url.to_owned());
            for (update, f) in self
                .exact(p)
                .flat_map(|u| u.files.iter().map(move |f| (u, f)))
                .filter(|(_, f)| f.digest == variant.digest)
            {
                ensure!(variant.matches(f), "Conflicting WSUS file metadata");
                if variant.kind() == "EXE" {
                    ensure!(
                        update.kb.as_ref().is_none_or(|kb| kb == &p.kb),
                        "Conflicting WSUS executable KB"
                    );
                }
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
                    self.extended.insert(variant.digest.clone(), url);
                }
            } else if queried.insert(variant.digest.clone()) {
                unresolved.push(variant.digest.clone());
            }
        }
        if !unresolved.is_empty() && !self.unavailable("GetFileLocations") {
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

    // Query one format at a time. Only the identities and file digests for
    // this phase can be sent, even if the response lists other artifacts.
    fn exact_locations<F>(
        &mut self,
        session: &mut wsus::Session<'_, F>,
        targets: &[(&Package, Package)],
        queried: &mut BTreeSet<String>,
    ) -> Result<()>
    where
        F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
    {
        let mut pinned = HashMap::<_, Vec<String>>::new();
        for (p, file) in targets {
            let Some(child) = p.wsus_payload.as_ref() else {
                continue;
            };
            let identity = if file.digest == child.digest {
                (child.update_id.clone(), child.revision_number)
            } else if file.kind() == "MSU" && child.parent_id == p.update_id {
                // Never borrow a parent revision for another Catalog GUID.
                (p.update_id.clone(), child.parent_revision)
            } else {
                continue;
            };
            pinned
                .entry(identity)
                .or_default()
                .push(file.digest.clone());
        }
        if !pinned.is_empty() && !self.unavailable("GetExtendedUpdateInfo2") {
            let keys = pinned.keys().cloned().collect::<Vec<_>>();
            match session.extended_by_id(&keys, &pinned) {
                Ok(fetched) => {
                    self.global.extend(fetched.direct.keys().cloned());
                    self.extended.extend(fetched.direct);
                    self.global.extend(
                        fetched
                            .updates
                            .iter()
                            .flat_map(|u| &u.files)
                            .filter(|f| f.url.is_some())
                            .map(|f| f.digest.clone()),
                    );
                    if !fetched.issues.is_empty() {
                        self.trusted_metadata = false;
                        self.issues.extend(fetched.issues);
                    }
                    self.live.extend(fetched.updates);
                    self.direct_count = self.live.len();
                }
                Err(err) => self.record_issue(err)?,
            }
        }
        self.resolve_files(session, targets, queried)
    }

    fn unavailable(&self, method: &str) -> bool {
        self.issues
            .iter()
            .any(|&(op, issue)| op == method && issue == MetadataIssue::Unsupported)
    }
}

fn collect<F>(
    session: &mut wsus::Session<'_, F>,
    packages: &[&Package],
    trusted_metadata: bool,
    msu_only: bool,
) -> Result<Offers>
where
    F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
{
    let Some(target) = packages.first() else {
        return Ok(Offers::default());
    };
    ensure!(
        packages
            .iter()
            .all(|p| p.build == target.build && p.product == target.product),
        "Mixed WSUS targets"
    );
    let mut offers = Offers {
        trusted_metadata,
        ..Default::default()
    };
    let mut queried = BTreeSet::new();
    if !msu_only {
        let cabs = packages
            .iter()
            .filter_map(|&p| p.payload().map(|file| (p, file)))
            .collect::<Vec<_>>();
        offers.exact_locations(session, &cabs, &mut queried)?;
    }
    // EXE packages use the same pinned bytes in the Catalog and WSUS.
    // Query them once, separately from CAB and MSU-only retries.
    let standalone = packages
        .iter()
        .copied()
        .filter(|p| {
            if msu_only {
                p.kind() == "MSU"
            } else {
                !p.payload().is_some_and(|cab| offers.lookup(&cab).is_some())
            }
        })
        .map(|p| (p, p.clone()))
        .collect::<Vec<_>>();
    offers.first_phase_issues = offers.issues.len();
    offers
        .standalone_targets
        .extend(standalone.iter().map(|(p, _)| p.digest.clone()));
    offers.exact_locations(session, &standalone, &mut queried)?;

    let mut ids = BTreeSet::new();
    let mut unresolved = Vec::new();
    for (p, file) in standalone {
        if offers.lookup(&file).is_none() {
            offers.sync_targets.insert(p.digest.clone());
            if msu_only && p.payload().is_some() {
                ids.insert(p.update_id.clone());
            } else {
                ids.extend(p.identities().map(str::to_owned));
            }
            unresolved.push(p);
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
        let targets = unresolved
            .iter()
            .flat_map(|&p| {
                offers
                    .variants(p)
                    .into_iter()
                    .filter(|v| !msu_only || v.kind() == "MSU")
                    .map(move |v| (p, v))
            })
            .collect::<Vec<_>>();
        offers.resolve_files(session, &targets, &mut queried)?;
    }
    offers.registered = session.registered();
    Ok(offers)
}

pub(super) type MsuLookup<'a> = dyn FnMut(&[&Package]) -> Result<Offers> + 'a;

// Keep all lookups for the transfer on the same short-lived session. The
// outer session may renew a stale cookie only before the caller starts I/O.
pub(super) fn with_probe<T>(
    computer: &str,
    packages: &[&Package],
    trusted_metadata: bool,
    registration: Option<&Supplement>,
    mut post: impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
    inspect: impl FnOnce(&Offers, &mut MsuLookup<'_>) -> Result<T>,
) -> Result<T> {
    let mut inspect = Some(inspect);
    wsus::with_session(computer, registration, &mut post, |session| {
        let offers = collect(session, packages, trusted_metadata, false)?;
        let mut attempted = BTreeSet::new();
        let mut retry = |requested: &[&Package]| {
            // Retry only targets with a pinned CAB URL in this batch. The
            // caller supplies the subset whose CAB returned HTTP 404/410.
            ensure!(!requested.is_empty(), "Empty WSUS retry");
            let mut targets = Vec::new();
            for item in requested {
                let p = packages
                    .iter()
                    .copied()
                    .find(|p| p.update_id == item.update_id && p.digest == item.digest)
                    .ok_or_else(|| anyhow::anyhow!("Unexpected WSUS retry target"))?;
                if p.payload().is_some_and(|cab| offers.lookup(&cab).is_some()) {
                    ensure!(attempted.insert(p.update_id.clone()), "Repeated WSUS retry");
                    targets.push(p);
                }
            }
            ensure!(!targets.is_empty(), "No matching CAB for WSUS retry");
            // A bounded sync may already have returned both formats. Keep
            // the validated URL and revision evidence from that same pass.
            if targets.iter().all(|p| {
                offers
                    .variants(p)
                    .iter()
                    .any(|file| file.kind() == "MSU" && offers.lookup(file).is_some())
            }) {
                return Ok(offers.clone());
            }
            let second = collect(session, &targets, trusted_metadata, true);
            session.with_registration_status(second)
        };
        let callback = inspect
            .take()
            .ok_or_else(|| anyhow::anyhow!("Repeated WSUS transfer callback"))?;
        // Deliberately nest errors after entering the callback. A stale
        // cookie during a fallback must never replay a completed download.
        Ok(callback(&offers, &mut retry))
    })?
}

#[cfg(test)]
pub(super) fn probe(
    computer: &str,
    packages: &[&Package],
    trusted_metadata: bool,
    registration: Option<&Supplement>,
    post: impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
) -> Result<Offers> {
    with_probe(
        computer,
        packages,
        trusted_metadata,
        registration,
        post,
        |offers, _| Ok(offers.clone()),
    )
}

#[cfg(test)]
mod tests {
    use super::super::CATALOG;
    use super::*;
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
        probe("node", packages, true, None, |_, action, body| {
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

    fn exe_fixture() -> &'static Package {
        CATALOG
            .iter()
            .find(|p| p.build == 28000 && p.product == "Client" && p.kb == "KB5138063")
            .unwrap()
    }

    #[test]
    fn exe_uses_one_pinned_child_lookup_and_distinguishes_deployment_evidence() -> Result<()> {
        let p = exe_fixture();
        let child = p.wsus_payload.as_ref().unwrap();
        assert_eq!(p.kind(), "EXE");
        assert_eq!(child.digest, p.digest);
        assert_eq!(child.update_id, "43a05f18-1fc6-4324-9a84-4a967d8527a5");
        assert_eq!(child.revision_number, 100);
        assert!(p.payload().is_none());
        let sha256 = STANDARD.encode(hex::decode(&p.sha256)?);
        let info = format!(
            r#"<Updates><Update><ID>7</ID><Xml><![CDATA[<UpdateIdentity UpdateID="{}" RevisionNumber="100"/><ExtendedProperties><KBArticleID>5138063</KBArticleID></ExtendedProperties><Files><File Digest="{}" FileName="{}" Size="105534808" PatchingType="SelfContained"><AdditionalDigest Algorithm="SHA256">{sha256}</AdditionalDigest></File></Files>]]></Xml></Update></Updates>"#,
            child.update_id, p.digest, child.name,
        );
        let url = locations(&p.digest, "Content/0B/setup.EXE");
        for direct in [true, false] {
            let mut methods = Vec::new();
            let offers = mock_probe(&[p], |method, body| {
                methods.push(method.to_owned());
                match method {
                    "GetExtendedUpdateInfo2" => {
                        assert_eq!(body.matches("<UpdateIdentity>").count(), 1);
                        assert!(body.contains(&child.update_id));
                        assert!(body.contains("<RevisionNumber>100</RevisionNumber>"));
                        if direct {
                            Ok(format!("{info}{url}"))
                        } else {
                            Err(wsus::TransportError("HTTP", 405).into())
                        }
                    }
                    "GetFileLocations" if !direct => {
                        assert_eq!(body.matches("<base64Binary>").count(), 1);
                        assert!(body.contains(&p.digest));
                        Ok(url.clone())
                    }
                    _ => panic!("unexpected {method}"),
                }
            })?;
            assert_eq!(methods.len(), if direct { 1 } else { 2 });
            let mut row = json!({});
            let (source, file) = offers
                .select(&mut row, &[p], WSUS, WsusOptions::default())
                .unwrap();
            assert_eq!(source, format!("{WSUS}/Content/0B/setup.EXE"));
            assert_eq!(file.sha256, p.sha256);
            assert_eq!(
                row["ContentSHA1"],
                "898F7F3A4AF771EAE8EBD8B24FDBAA28D6EBB20B"
            );
            assert_eq!(row["PackageType"], "EXE");
            assert_eq!(row["PackageSize"], 105_534_808);
            assert_eq!(row["ExeQueried"], true);
            assert_eq!(row["ExeOffered"], true);
            assert_eq!(row["MsuQueried"], false);
            assert_eq!(row["MsuOffered"], false);
            assert_eq!(row["CabOffered"], false);
            assert!(row["MsuCatalogUrl"].is_null());
            assert!(!row["MetadataEn"].as_str().unwrap().contains("MSU"));
            assert_eq!(row["SyncState"], "NOT_NEEDED");
            if direct {
                assert_eq!(row["MetadataState"], "MATCHED");
                assert_eq!(row["LocationSource"], "GET_EXTENDED_UPDATE_INFO2");
                assert_eq!(row["UpdateID"], child.update_id);
                assert_eq!(row["RevisionNumber"], 100);
            } else {
                assert_eq!(row["MetadataState"], "PINNED");
                assert_eq!(row["LocationSource"], "GET_FILE_LOCATIONS");
                assert_eq!(
                    row["MetadataFallback"],
                    json!(["GetExtendedUpdateInfo2:UNSUPPORTED"])
                );
                assert!(row["RevisionNumber"].is_null() && row["UpdateID"].is_null());
            }
            assert_eq!(
                offers
                    .select_msu(&mut json!({}), &[p], WSUS, WsusOptions::default())
                    .err(),
                Some("NO_LOCATION")
            );
        }

        for conflicting in [
            info.replace("105534808", "1000"),
            info.replace(&child.name, "setup.msu"),
            info.replace(&sha256, &STANDARD.encode([42u8; 32])),
            info.replace("SelfContained", "Express"),
            info.replace("5138063", "5137299"),
        ] {
            assert!(
                mock_probe(&[p], |method, _| {
                    assert_eq!(method, "GetExtendedUpdateInfo2");
                    Ok(format!("{conflicting}{url}"))
                })
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn exe_requires_matching_url_type_and_cannot_be_revised_by_sync() {
        let p = exe_fixture();
        for (target, name) in [
            (p, "setup.cab"),
            (p, "setup.msu"),
            (p, "setup.exe.cmd"),
            (p, "setup.msu?file=setup.exe"),
            (fixture(), "setup.exe"),
        ] {
            let offers = Offers::mock(HashMap::from([(
                target.digest.clone(),
                format!("{WSUS}/Content/{name}"),
            )]));
            let mut row = json!({});
            assert_eq!(
                offers
                    .select(&mut row, &[target], WSUS, WsusOptions::default())
                    .err(),
                Some("SOURCE_REJECTED")
            );
            assert!(row["ContentSHA1"].is_null());
        }
        for name in ["DotNet35Setup.exe", "dotnet35setup.msu"] {
            let other = STANDARD.encode([42u8; 20]);
            let location = format!("{WSUS}/Content/{name}");
            let offers = Offers {
                trusted_metadata: true,
                live: vec![LiveUpdate {
                    id: p.update_id.clone(),
                    kb: Some(p.kb.clone()),
                    revision: 101,
                    files: vec![LiveFile {
                        name: name.to_owned(),
                        size: p.size,
                        digest: other.clone(),
                        sha256: "AB".repeat(32),
                        url: Some(location.clone()),
                    }],
                    ..Default::default()
                }],
                locations: HashMap::from([(other, location)]),
                ..Default::default()
            };
            let mut row = json!({});
            assert_eq!(
                offers
                    .select(&mut row, &[p], WSUS, WsusOptions::default())
                    .err(),
                Some("NO_LOCATION")
            );
            assert_eq!(row["ExeOffered"], false);
            assert_eq!(row["MetadataState"], "UNVERIFIED");
            assert!(row["MetadataEn"].as_str().unwrap().contains("EXE"));
            assert!(!row["MetadataEn"].as_str().unwrap().contains("MSU"));
        }
    }

    #[test]
    fn missing_cab_checks_only_the_corresponding_msu_identity_and_digest() -> Result<()> {
        for kb in ["KB5143584", "KB5137299", "KB5143899"] {
            let p = CATALOG.iter().find(|p| p.kb == kb).unwrap();
            let mut calls = Vec::new();
            let offers = mock_probe(&[p], |method, body| {
                calls.push(method.to_owned());
                match method {
                    "GetExtendedUpdateInfo2" => {
                        let child = p.wsus_payload.as_ref().unwrap();
                        assert_eq!(body.matches("<UpdateIdentity>").count(), 1);
                        if calls.len() == 1 {
                            assert!(body.contains(&child.update_id));
                            assert!(
                                !body.contains(&child.parent_id) && !body.contains(&p.update_id)
                            );
                            if kb == "KB5137299" {
                                return Err(
                                    wsus::TransportError("SOAP_FileLocationChanged", 500).into()
                                );
                            }
                            Ok("<Updates/>".into())
                        } else {
                            assert_eq!(kb, "KB5143584");
                            assert!(body.contains(&format!(
                                "<UpdateID>{}</UpdateID><RevisionNumber>{}</RevisionNumber>",
                                p.update_id, child.parent_revision
                            )));
                            Ok(locations(&p.digest, "Content/known.msu"))
                        }
                    }
                    "GetFileLocations" => {
                        assert_eq!(body.matches("<base64Binary>").count(), 1);
                        if body.contains(&p.digest) {
                            assert_ne!(kb, "KB5143584");
                            Ok(locations(&p.digest, "Content/known.msu"))
                        } else {
                            assert!(body.contains(&p.payload().unwrap().digest));
                            Ok("<FileLocations/>".into())
                        }
                    }
                    _ => panic!("unexpected method {method}"),
                }
            })?;
            assert_eq!(calls.len(), if kb == "KB5143899" { 1 } else { 3 });
            let mut row = json!({});
            let (_, file) = offers
                .select(&mut row, &[p], WSUS, WsusOptions::default())
                .unwrap();
            assert_eq!(file.digest, p.digest);
            assert!(!file.is_cab());
            assert_eq!(row["SyncState"], "NOT_NEEDED");
            assert_eq!(row["MsuQueried"], true);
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
                    assert!(!body.contains(MSU) && body.contains(CAB));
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
                "GetExtendedUpdateInfo2" if calls.len() == 1 => locations(CAB, "Content/full.cab"),
                "GetExtendedUpdateInfo2" => "<Updates/>".into(),
                "GetFileLocations" => "<FileLocations/>".into(),
                "SyncUpdates" => "<Truncated>true</Truncated>".into(),
                _ => panic!("unexpected retry"),
            })
        })?;
        assert_eq!(
            calls,
            [
                "GetExtendedUpdateInfo2",
                "GetExtendedUpdateInfo2",
                "GetFileLocations",
                "SyncUpdates"
            ]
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

    #[test]
    fn prefer_pinned_cab_over_an_advertised_msu() {
        let p = fixture();
        let offers = Offers::mock(HashMap::from([
            (p.digest.clone(), format!("{WSUS}/Content/full.msu")),
            (CAB.to_owned(), format!("{WSUS}/Content/full.cab")),
        ]));
        let mut row = json!({});
        let (_, file) = offers
            .select(&mut row, &[p], WSUS, WsusOptions::default())
            .unwrap();
        assert_eq!(file.digest, CAB);
        assert_eq!(file.size, 106487352);
        assert_eq!(
            file.sha256,
            "8D24EB435883469C0BF203FD992C9F7AAA786E4DB3883414D94B21434129FF08"
        );
        assert_eq!(row["PackageType"], "CAB");
        assert_eq!(row["CabOffered"], true);
        assert_eq!(row["MsuOffered"], true);
        let (_, msu) = offers
            .select_msu(&mut row, &[p], WSUS, WsusOptions::default())
            .unwrap();
        assert_eq!(msu.digest, MSU);
    }

    #[test]
    fn cab_hit_defers_msu_lookup_and_never_replays_a_transfer_on_cookie_failure() {
        let p = fixture();
        for (missing, stale) in [(false, false), (true, false), (true, true)] {
            let mut methods = Vec::new();
            let mut transfers = 0;
            let result = with_probe(
                "node",
                &[p],
                true,
                None,
                |_, action, body| {
                    let (ns, method) = action.rsplit_once('/').unwrap();
                    methods.push(method.to_owned());
                    let body = std::str::from_utf8(body)?;
                    let payload=match method {
                        "GetConfig"=>"<LastChange>2026-12-01T00:00:00Z</LastChange><AuthInfo><AuthPlugInInfo><PlugInID>SimpleTargeting</PlugInID><ServiceUrl>SimpleAuthWebService/SimpleAuth.asmx</ServiceUrl></AuthPlugInInfo></AuthInfo>".into(),
                        "GetAuthorizationCookie"=>"<PlugInId>SimpleTargeting</PlugInId><CookieData>YWJj</CookieData>".into(),
                        "GetCookie"=>COOKIE.into(),
                        "GetExtendedUpdateInfo2"=>{
                            assert!(body.contains(CHILD) && body.contains("<RevisionNumber>100</RevisionNumber>"));
                            assert!(!body.contains(&p.update_id) && !body.contains(MSU));
                            assert!(body.contains("<EncryptedData>eHl6</EncryptedData>"));
                            format!(r#"<Updates><Update><ID>1034</ID><Xml><![CDATA[<UpdateIdentity UpdateID="{CHILD}" RevisionNumber="100"/><Files><File Digest="{CAB}" FileName="Windows11.0-KB5137299-x64-NDP481.cab" PatchingType="SelfContained" Size="106487352"><AdditionalDigest Algorithm="SHA256">jSTrQ1iDRpwL8gP9mSyfeqp4bk2ziDQU2UshQ0Ep/wg=</AdditionalDigest></File></Files>]]></Xml></Update></Updates>{}"#,locations(CAB,"Packages/one.cab"))
                        }
                        "GetFileLocations"=>{
                            assert!(missing && body.contains(MSU) && !body.contains(CAB));
                            assert!(body.contains("<EncryptedData>eHl6</EncryptedData>"));
                            if stale {return Err(wsus::TransportError("SOAP_CookieExpired",500).into());}
                            locations(MSU,"Packages/two.msu")
                        }
                        _=>panic!("unexpected method {method}"),
                    };
                    Ok(format!(r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><{method}Response xmlns="{ns}"><{method}Result>{payload}</{method}Result></{method}Response></s:Body></s:Envelope>"#).into_bytes())
                },
                |offers, msu| {
                    transfers += 1;
                    let mut row = json!({});
                    let (url, file) = offers
                        .select(&mut row, &[p], WSUS, WsusOptions::default())
                        .unwrap();
                    assert_eq!(url, format!("{WSUS}/Packages/one.cab"));
                    assert_eq!(file.digest, CAB);
                    assert_eq!(row["MsuQueried"], false);
                    assert_eq!(row["MetadataState"], "MATCHED");
                    assert_eq!(row["RevisionNumber"], 100);
                    if missing {
                        let second = msu(&[p])?;
                        assert!(msu(&[p]).is_err());
                        let (url, file) = second
                            .select_msu(&mut row, &[p], WSUS, WsusOptions::default())
                            .unwrap();
                        assert_eq!(url, format!("{WSUS}/Packages/two.msu"));
                        assert_eq!(file.digest, MSU);
                        assert_eq!(row["MsuQueried"], true);
                        assert_eq!(row["MetadataState"], "PINNED");
                        assert!(row["RevisionNumber"].is_null());
                    }
                    Ok(())
                },
            );
            assert_eq!(result.is_err(), stale);
            assert_eq!(transfers, 1);
            assert_eq!(methods.len(), if missing { 5 } else { 4 });
            assert_eq!(
                methods
                    .iter()
                    .filter(|method| *method == "GetCookie")
                    .count(),
                1
            );
        }
    }

    #[test]
    fn unbound_locations_can_only_match_pins_in_the_requested_batch() -> Result<()> {
        let packages: Vec<_> = CATALOG
            .iter()
            .filter(|p| p.build == 26300 && matches!(p.kb.as_str(), "KB5043080" | "KB5143579"))
            .collect();
        assert_eq!(packages.len(), 2);
        let mut calls = Vec::new();
        let offers = probe("computer", &packages, false, None, |_, action, body| {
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
        })?;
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
                if p.kind() == "EXE" {
                    let sha1 = hex::encode_upper(STANDARD.decode(&child.digest).unwrap());
                    assert_eq!(child.name, format!("{sha1}_DotNet35Setup.exe"));
                    assert_eq!(p.name, format!("dotnet35setup_{sha1}.exe").to_lowercase());
                    assert_eq!(child.digest, p.digest);
                } else {
                    assert_eq!(
                        child.name.to_lowercase().rsplit_once('.').unwrap().0,
                        p.name.to_lowercase().rsplit_once('_').unwrap().0
                    );
                }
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
        assert_eq!(count, 48);
    }
}
