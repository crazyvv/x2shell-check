//! A catalog row describes a remediation target. WSUS deployments and locations
//! are session data and are never reused to change the local scan verdict.
use super::super::registration::Supplement;
use super::super::wsus::{self, LiveFile, LiveUpdate};
use super::{Package, WsusOptions, content_url_for};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};

#[derive(Default)]
pub(super) struct Offers {
    pub(super) registered: bool,
    live: Vec<LiveUpdate>,
    unavailable: bool,
    limited: bool,
    global: BTreeSet<String>,
    extended: HashMap<String, String>,
    locations: HashMap<String, String>,
    trusted_metadata: bool,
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
            && let Some(update) = self
                .exact(p)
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
        let current = self.exact(p).max_by_key(|u| {
            let exact = u.files.iter().any(|f| chosen.is_some_and(|x| x.matches(f)));
            (exact, !u.files.is_empty(), u.revision)
        });
        let mut suffix = String::new();
        let mut suffix_en = String::new();
        let (state, zh, en) = if let Some(u) = current {
            row["UpdateID"] = json!(u.id);
            row["RevisionNumber"] = json!(u.revision);
            suffix = format!(" · 修订 {} · {} 个文件", u.revision, u.files.len());
            suffix_en = format!(" · revision {} · {} files", u.revision, u.files.len());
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
        } else if self.limited {
            (
                "LIMITED",
                "同步达到上限，已按已知摘要查询",
                "Sync limit reached. Queried known digests",
            )
        } else if self.unavailable {
            (
                "UNSUPPORTED",
                "服务器不支持所请求的元数据方法，已按摘要查询",
                "Metadata method unavailable. Queried known digests",
            )
        } else {
            (
                "NOT_OFFERED",
                "本次同步未见目标更新，已按摘要查询",
                "Target not seen in this sync. Queried known digests",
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
                suffix.push_str("（仅供备包，不可当作独立 MSU）");
                suffix_en.push_str(" (staging only, not a standalone MSU)");
            }
        }
        if row["MsuOffered"] == false && row["CabOffered"] == true {
            row["MsuCatalogUrl"] = json!(format!(
                "https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid={}",
                p.update_id
            ));
        } else if row["MsuOffered"] == true && row["CabOffered"] == true {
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
        let variants = packages
            .iter()
            .flat_map(|p| self.variants(p).into_iter().map(move |v| (*p, v)))
            .filter(|(_, v)| self.lookup(v).is_some())
            .collect::<Vec<_>>();
        row["MsuOffered"] = json!(variants.iter().any(|(_, v)| !v.is_cab()));
        row["CabOffered"] = json!(variants.iter().any(|(_, v)| v.is_cab()));
        if let Some((p, variant)) = variants.into_iter().min_by_key(|(_, v)| v.is_cab()) {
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
        let p = packages.last().ok_or("UNSUPPORTED")?;
        self.annotate(row, p, None);
        Err("NO_LOCATION")
    }
}

pub(super) fn probe(
    computer: &str,
    packages: &[&Package],
    trusted_metadata: bool,
    registration: Option<&Supplement>,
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
    let ids: BTreeSet<_> = packages
        .iter()
        .flat_map(|p| p.identities())
        .map(str::to_owned)
        .collect();
    let ids = ids.into_iter().collect::<Vec<_>>();
    wsus::with_session(computer, registration, &mut post, |session| {
        let mut offers = Offers {
            trusted_metadata,
            ..Default::default()
        };
        match session.discover(&ids, target.build, target.product == "Server") {
            Ok(updates) => offers.live = updates,
            Err(err) if wsus::metadata_limited(&err) => {
                offers.limited = true;
                offers.trusted_metadata = false;
            }
            Err(err) if wsus::metadata_unsupported(&err) => offers.unavailable = true,
            Err(err) => return Err(err),
        }
        // A Windows cumulative update and its checkpoint MSU can share
        // a single global identity. Keep both digests under the exact revision.
        let mut missing = HashMap::<_, Vec<String>>::new();
        for child in packages.iter().filter_map(|p| p.wsus_payload.as_ref()) {
            if !offers.live.iter().any(|u| {
                u.id == child.update_id && u.files.iter().any(|f| f.digest == child.digest)
            }) {
                missing
                    .entry((child.update_id.clone(), child.revision_number))
                    .or_default()
                    .push(child.digest.clone());
            }
        }
        if !missing.is_empty() {
            match session.extended_by_id(&missing.keys().cloned().collect::<Vec<_>>(), &missing) {
                Ok((updates, direct)) => {
                    offers.global.extend(direct.keys().cloned());
                    offers.extended.extend(direct);
                    offers.global.extend(
                        updates
                            .iter()
                            .flat_map(|u| u.files.iter())
                            .filter(|f| f.url.is_some())
                            .map(|f| f.digest.clone()),
                    );
                    offers.live.extend(updates);
                }
                Err(err) if wsus::metadata_limited(&err) => {
                    offers.limited = true;
                    offers.trusted_metadata = false;
                }
                Err(err) if wsus::metadata_unsupported(&err) => offers.unavailable = true,
                Err(err) => return Err(err),
            }
        }

        let mut unresolved = BTreeSet::new();
        for p in packages {
            for variant in offers.variants(p) {
                ensure!(
                    !offers
                        .exact(p)
                        .flat_map(|u| &u.files)
                        .any(|f| f.digest == variant.digest && !variant.matches(f)),
                    "Conflicting WSUS file metadata"
                );
                let urls: BTreeSet<_> = offers
                    .exact(p)
                    .flat_map(|u| &u.files)
                    .filter(|f| variant.matches(f))
                    .filter_map(|f| f.url.clone())
                    .chain(offers.extended.get(&variant.digest).cloned())
                    .collect();
                if !urls.is_empty() {
                    ensure!(urls.len() == 1, "Ambiguous WSUS locations");
                    offers
                        .extended
                        .insert(variant.digest, urls.into_iter().next().unwrap());
                } else {
                    unresolved.insert(variant.digest);
                }
            }
        }
        if !unresolved.is_empty() {
            offers.locations = session.locations(&unresolved.into_iter().collect::<Vec<_>>())?;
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

    // Reproduce the Windows 11 26H2 case. The WSUS digest is for the signed
    // CBS payload inside the Catalog MSU. The returned URL need not use WSUS's
    // conventional /Content/ layout. A stale query result cannot pick a URL.
    #[test]
    fn query_then_download_with_cab_consent_and_fresh_msu_priority() -> Result<()> {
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
            let mut sync = 0;
            let mut requests = 0;
            let mut lookup = |packages: &[&Package]| {
                probe(
                    "computer",
                    packages,
                    false,
                    settings.registration(),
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
                                sync += 1;
                                let content = if sync % 2 == 1 {
                                    format!(
                                        r#"<UpdateInfo><ID>1034</ID><IsLeaf>true</IsLeaf><Xml>&lt;UpdateIdentity UpdateID="{CHILD}" RevisionNumber="100"/&gt;</Xml></UpdateInfo>"#
                                    )
                                } else {
                                    assert!(body.contains("<int>1034</int>"));
                                    String::new()
                                };
                                format!(
                                    "<NewUpdates>{content}</NewUpdates><Truncated>false</Truncated><NewCookie>{COOKIE}</NewCookie>"
                                )
                            }
                            "GetExtendedUpdateInfo" => {
                                assert!(
                                    body.contains("<revisionIDs><int>1034</int></revisionIDs>")
                                );
                                format!(
                                    r#"<Updates><Update><ID>1034</ID><Xml><![CDATA[<Files><File Digest="{CAB}" FileName="Windows11.0-KB5137299-x64-NDP481.cab" PatchingType="SelfContained" Size="106487352"><AdditionalDigest Algorithm="SHA256">jSTrQ1iDRpwL8gP9mSyfeqp4bk2ziDQU2UshQ0Ep/wg=</AdditionalDigest></File></Files>]]></Xml></Update></Updates><FileLocations><FileLocation><FileDigest>{CAB}</FileDigest><Url>{WSUS}/Packages/{sync}.cab</Url></FileLocation></FileLocations>"#
                                )
                            }
                            "GetFileLocations" => {
                                assert!(body.contains(MSU) && !body.contains(CAB));
                                if msu && sync > 2 {
                                    format!(
                                        "<FileLocations><FileLocation><FileDigest>{MSU}</FileDigest><Url>{WSUS}/Packages/4.msu</Url></FileLocation></FileLocations>"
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
            assert!(
                text.contains("CAB only") && text.contains("556e7fdd-6b2b-432a-a4ae-380165dabd0e")
            );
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
                    assert_eq!(url, format!("{WSUS}/Packages/4.{extension}"));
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
            assert_eq!(row["MetadataState"], "MATCHED");
            assert_eq!(row["CabOffered"], true);
            assert_eq!(row["MsuOffered"], msu);
            assert_eq!(row["RevisionNumber"], 100);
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
        assert_eq!(calls.len(), 5);
        assert_eq!(offers.extended.len(), 2);
        assert!(offers.live.is_empty() && !offers.extended.contains_key(CAB));
        for (i, p) in packages.iter().enumerate() {
            let mut row = json!({});
            let (url, _) = offers
                .select(&mut row, &[p], WSUS, WsusOptions::default())
                .unwrap();
            assert_eq!(url, format!("{WSUS}/content/{i}.msu"));
            assert_eq!(row["LocationSource"], "GET_EXTENDED_UPDATE_INFO2");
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
