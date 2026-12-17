//! MS-WUSP §§2.2.2.2.10, 3.1.1, 3.1.5.7 and 3.1.5.9.
//! GUID + RevisionNumber is a global identity. ID is server-local and valid only
//! within the current sync. A FileLocation is linked by digest, never by order.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

#[derive(Clone, Debug, Default)]
pub(crate) struct LiveFile {
    pub name: String,
    pub digest: String,
    pub sha256: String,
    pub size: u64,
    pub url: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct LiveUpdate {
    pub id: String,
    pub revision: u32,
    pub kb: Option<String>,
    pub supersedes: Vec<String>,
    pub files: Vec<LiveFile>,
}

type Identity = (String, u32);
const MAX_REQUESTED: usize = 64;
const MAX_PAGES: usize = 32;
const MAX_CACHE: usize = MAX_PAGES * 200;
fn guid(value: &str) -> Result<String> {
    ensure!(
        value.len() == 36
            && value != "00000000-0000-0000-0000-000000000000"
            && value.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_hexdigit(),
            }),
        "Invalid WSUS update identity"
    );
    Ok(value.to_ascii_lowercase())
}

fn positive(value: &str) -> Result<u32> {
    value
        .parse::<u32>()
        .ok()
        .filter(|v| (1..=i32::MAX as u32).contains(v))
        .context("Invalid WSUS revision")
}

fn identity(node: Node<'_, '_>) -> Result<Identity> {
    Ok((
        guid(node.attribute("UpdateID").context("Missing UpdateID")?)?,
        positive(
            node.attribute("RevisionNumber")
                .context("Missing RevisionNumber")?,
        )?,
    ))
}

// WUSP strips namespaces and concatenates sibling fragments in the Xml string.
// Never run handlers or inspect embedded CBS, WMI, MSI or registry instructions.
fn fragment<T>(xml: &str, parse: impl FnOnce(Node<'_, '_>) -> Result<T>) -> Result<T> {
    let wrapped = format!(
        r#"<Fragments xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">{xml}</Fragments>"#
    );
    let doc = Document::parse_with_options(
        &wrapped,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
            entity_resolver: None,
        },
    )
    .map_err(|_| anyhow::anyhow!("Invalid WSUS metadata XML"))?;
    let root = doc.root_element();
    let root = match root.first_element_child() {
        Some(update) if update.has_tag_name("Update") => {
            ensure!(
                update.next_sibling_element().is_none()
                    && matches!(
                        update.tag_name().namespace(),
                        None | Some("http://schemas.microsoft.com/msus/2002/12/Update")
                    ),
                "Unexpected WSUS metadata root"
            );
            update
        }
        _ => root,
    };
    parse(root)
}

#[derive(Default, PartialEq, Eq)]
struct Relations {
    supersedes: Vec<String>,
    child: Option<Identity>,
}

fn relations(root: Node<'_, '_>) -> Result<Relations> {
    let mut result = Relations::default();
    let Some(links) = optional(root, "Relationships")? else {
        return Ok(result);
    };
    if let Some(group) = optional(links, "SupersededUpdates")? {
        for node in group.children().filter(Node::is_element) {
            if node.has_tag_name("UpdateIdentity")
                && node.tag_name().namespace() == group.tag_name().namespace()
            {
                ensure!(
                    result.supersedes.len() < 1024,
                    "Too many WSUS supersedences"
                );
                result.supersedes.push(guid(
                    node.attribute("UpdateID").context("Missing UpdateID")?,
                )?);
            }
        }
        result.supersedes.sort();
        result.supersedes.dedup();
    }
    // Only a single exact child is unambiguous. Never flatten alternatives,
    // walk prerequisites or infer a replacement from a title or KB number.
    if let Some(bundle) = optional(links, "BundledUpdates")?
        && let Some(only) = bundle.first_element_child()
        && only.next_sibling_element().is_none()
        && only.tag_name().namespace() == bundle.tag_name().namespace()
    {
        let group = if only.has_tag_name("AtLeastOne") {
            only
        } else {
            bundle
        };
        if let Some(node) = group.first_element_child()
            && node.next_sibling_element().is_none()
            && node.has_tag_name("UpdateIdentity")
            && node.tag_name().namespace() == group.tag_name().namespace()
        {
            result.child = identity(node).ok();
        }
    }
    Ok(result)
}

#[derive(Clone, Copy)]
struct Target {
    build: u64,
    server: bool,
}

impl Target {
    fn windows_version(self, n: Node<'_, '_>) -> Option<bool> {
        if n.attributes().any(|a| {
            !matches!(
                a.name(),
                "Comparison" | "MajorVersion" | "MinorVersion" | "BuildNumber" | "ProductType"
            )
        }) {
            return None;
        }
        if let Some(product) = n.attribute("ProductType") {
            let matches = match product {
                "1" => !self.server,
                "3" => self.server,
                "2" if !self.server => false,
                _ => return None, // Domain controller status is unknown.
            };
            if !matches {
                return Some(false);
            }
            if n.attributes()
                .all(|a| matches!(a.name(), "Comparison" | "ProductType"))
            {
                return (n.attribute("Comparison").unwrap_or("EqualTo") == "EqualTo")
                    .then_some(true);
            }
        }
        let (major, minor) = match self.build {
            7600 | 7601 => (6, 1),
            9200 => (6, 2),
            9600 => (6, 3),
            10240.. => (10, 0),
            _ => return None,
        };
        let mut expected = [0; 3];
        let mut actual = [major, minor, self.build];
        let mut known = false;
        for (idx, field) in ["MajorVersion", "MinorVersion", "BuildNumber"]
            .into_iter()
            .enumerate()
        {
            if let Some(v) = n.attribute(field) {
                expected[idx] = v.parse().ok()?;
                known = true;
            } else {
                actual[idx] = 0;
            }
        }
        if !known {
            return None;
        }
        Some(match n.attribute("Comparison").unwrap_or("EqualTo") {
            "EqualTo" => actual == expected,
            "GreaterThanOrEqualTo" => actual >= expected,
            "LessThanOrEqualTo" => actual <= expected,
            "LessThan" => actual < expected,
            "GreaterThan" => actual > expected,
            _ => return None,
        })
    }

    // Three-valued evaluation: in particular, Not(unknown) stays unknown.
    fn rule(self, n: Node<'_, '_>, depth: u8) -> Option<bool> {
        if depth > 16
            || n.tag_name().namespace().is_some()
            || n.children()
                .any(|c| c.is_text() && !c.text().unwrap_or_default().trim().is_empty())
            || n.attributes().any(|a| a.namespace().is_some())
        {
            return None;
        }
        let mut children = n.children().filter(Node::is_element).peekable();
        let leaf = children.peek().is_none();
        let plain = n.attributes().len() == 0;
        match n.tag_name().name() {
            "True" if plain && leaf => Some(true),
            "False" if plain && leaf => Some(false),
            "Not" if plain => {
                let child = children.next()?;
                if children.next().is_some() {
                    return None;
                }
                Some(!self.rule(child, depth + 1)?)
            }
            name @ ("And" | "Or") if plain && !leaf => {
                let decisive = name == "Or";
                let mut result = Some(!decisive);
                for child in children {
                    match self.rule(child, depth + 1) {
                        Some(value) if value == decisive => return Some(value),
                        None => result = None,
                        _ => {}
                    }
                }
                result
            }
            "b.WindowsVersion" if leaf => self.windows_version(n),
            "b.Processor" if leaf && n.attributes().len() == 1 => {
                match n.attribute("Architecture")? {
                    "9" | "AMD64" | "amd64" => Some(true),
                    "0" | "6" | "12" => Some(false),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn installed(self, root: Node<'_, '_>) -> Result<bool> {
        if let Some(rules) = optional(root, "ApplicabilityRules")?
            && let Some(installed) = optional(rules, "IsInstalled")?
            && let Some(rule) = installed.first_element_child()
            && rule.next_sibling_element().is_none()
        {
            return Ok(self.rule(rule, 0) == Some(true));
        }
        Ok(false)
    }
}

#[derive(PartialEq, Eq)]
struct Cached {
    key: Identity,
    links: Relations,
    leaf: bool,
    installed: bool,
    deployed: bool,
    selected: bool,
}

fn boolean(root: Node<'_, '_>, name: &str) -> Result<bool> {
    match text(root, name)? {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        _ => bail!("Invalid WSUS boolean"),
    }
}

fn out_of_scope(reply: Node<'_, '_>) -> Result<HashSet<u32>> {
    let mut ids = HashSet::new();
    if let Some(rows) = optional(reply, "OutOfScopeRevisionIDs")? {
        for node in rows.children().filter(Node::is_element) {
            ensure!(
                node.has_tag_name((CLIENT, "int")) && node.children().count() == 1,
                "Invalid WSUS revision"
            );
            ids.insert(positive(node.text().unwrap_or_default())?);
        }
    }
    Ok(ids)
}

enum Page {
    More,
    Complete,
    Stopped(MetadataIssue),
}

#[derive(Default, Debug)]
pub(in super::super) struct Discovery {
    pub(in super::super) updates: Vec<LiveUpdate>,
    pub(in super::super) direct: HashMap<String, String>,
    pub(in super::super) issues: Vec<(&'static str, MetadataIssue)>,
}

fn page(
    reply: Node<'_, '_>,
    cache: &mut BTreeMap<u32, Cached>,
    target: Target,
    requested: &HashSet<String>,
) -> Result<Page> {
    let revoked = out_of_scope(reply)?;
    for id in &revoked {
        cache.remove(id);
    }
    let mut seen = HashSet::new();
    let mut added = 0;
    let mut returned = false;
    let truncated = boolean(reply, "Truncated")?;
    for field in ["ChangedUpdates", "NewUpdates"] {
        let Some(rows) = optional(reply, field)? else {
            continue;
        };
        for row in rows.children().filter(Node::is_element) {
            ensure!(
                row.has_tag_name((CLIENT, "UpdateInfo")),
                "Unexpected WSUS revision row"
            );
            let id = positive(text(row, "ID")?)?;
            ensure!(
                !revoked.contains(&id) && seen.insert(id),
                "Conflicting WSUS revision in page"
            );
            let leaf = boolean(row, "IsLeaf")?;
            let deployed = match optional(row, "Deployment")? {
                Some(d) => matches!(text(d, "Action")?, "Install" | "OptionalInstall" | "Bundle"),
                None => true,
            };
            if field == "ChangedUpdates" {
                let entry = cache
                    .get_mut(&id)
                    .context("Unknown changed WSUS revision")?;
                entry.leaf = leaf;
                entry.deployed = deployed;
                continue;
            }
            returned = true;
            if cache.len() >= MAX_CACHE && !cache.contains_key(&id) {
                return Ok(Page::Stopped(MetadataIssue::CacheLimit));
            }
            let entry = fragment(text(row, "Xml")?, |root| {
                let key = identity(required(root, "UpdateIdentity")?)?;
                let links = relations(root)?;
                let selected = requested.contains(&key.0)
                    || links.supersedes.iter().any(|s| requested.contains(s));
                Ok(Cached {
                    key,
                    links: if selected {
                        links
                    } else {
                        Relations::default()
                    },
                    leaf,
                    installed: target.installed(root)?,
                    deployed,
                    selected,
                })
            })?;
            if let Some(previous) = cache.get(&id) {
                ensure!(previous == &entry, "Conflicting repeated WSUS revision");
            } else {
                cache.insert(id, entry);
                added += 1;
            }
        }
    }
    // §3.1.5.7: a non-truncated page with *new* revisions still needs
    // another round of non-leaf evaluation. Stop at the first replay instead
    // of exhausting the budget when WSUS ignores the supplied cache.
    Ok(if added > 0 {
        Page::More
    } else if truncated || returned {
        Page::Stopped(MetadataIssue::NoProgress)
    } else {
        Page::Complete
    })
}

fn synchronize(
    session: &mut Session<'_, impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>>,
    target: Target,
    requested: &HashSet<String>,
    cache: &mut BTreeMap<u32, Cached>,
) -> Result<Option<MetadataIssue>> {
    for _ in 0..MAX_PAGES {
        let (mut installed, mut other) = (String::new(), String::new());
        for (id, entry) in cache.iter() {
            let list = if entry.installed && !entry.leaf {
                &mut installed
            } else {
                &mut other
            };
            write!(list, "<int>{id}</int>")?;
        }
        let request = format!(
            "<parameters><ExpressQuery>false</ExpressQuery>\
            <InstalledNonLeafUpdateIDs>{installed}</InstalledNonLeafUpdateIDs>\
            <OtherCachedUpdateIDs>{other}</OtherCachedUpdateIDs>\
            <SkipSoftwareSync>false</SkipSoftwareSync></parameters>"
        );
        match session.request("SyncUpdates", &request, |reply| {
            page(reply, cache, target, requested)
        })? {
            Page::More => (),
            Page::Complete => return Ok(None),
            Page::Stopped(reason) => return Ok(Some(reason)),
        }
    }
    Ok(Some(MetadataIssue::PageLimit))
}

fn article(root: Node<'_, '_>) -> Result<Option<String>> {
    let mut kb = None;
    for prop in root.children().filter(|n| {
        n.is_element() && matches!(n.tag_name().name(), "Properties" | "ExtendedProperties")
    }) {
        ensure!(
            prop.tag_name().namespace() == root.tag_name().namespace(),
            "Invalid WSUS property namespace"
        );
        if optional(prop, "KBArticleID")?.is_some() {
            let value = text(prop, "KBArticleID")?.trim();
            let digits = value.strip_prefix("KB").unwrap_or(value);
            ensure!(
                (5..=9).contains(&digits.len()) && digits.bytes().all(|c| c.is_ascii_digit()),
                "Invalid WSUS KB"
            );
            let number = format!("KB{digits}");
            ensure!(
                kb.as_ref().is_none_or(|k| k == &number),
                "Ambiguous WSUS KB"
            );
            kb = Some(number);
        }
    }
    Ok(kb)
}

fn self_contained(node: Node<'_, '_>) -> bool {
    node.attribute("PatchingType")
        .is_none_or(|p| p == "SelfContained")
        && node
            .attribute("DigestAlgorithm")
            .is_none_or(|a| a == "SHA1")
}

fn files(root: Node<'_, '_>, locations: &HashMap<String, String>) -> Result<Vec<LiveFile>> {
    let mut result = Vec::new();
    let Some(list) = optional(root, "Files")? else {
        return Ok(result);
    };
    for node in list.children().filter(Node::is_element) {
        ensure!(
            node.has_tag_name("File") && node.tag_name().namespace() == root.tag_name().namespace(),
            "Unexpected WSUS file row"
        );
        // Differential content and unsupported digest algorithms are not
        // stand-alone packages. Never promote them based on the extension.
        if !self_contained(node) {
            continue;
        }
        let name = node
            .attribute("FileName")
            .context("Missing WSUS file name")?;
        let digest = node.attribute("Digest").context("Missing WSUS digest")?;
        let size = node
            .attribute("Size")
            .context("Missing WSUS file size")?
            .parse::<u64>()?;
        ensure!(
            result.len() < 512
                && size > 0
                && !name.is_empty()
                && name.len() <= 512
                && !name
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
                && digest.len() == 28
                && STANDARD.decode(digest)?.len() == 20,
            "Invalid WSUS file"
        );
        let mut sha256 = String::new();
        for hash in node.children().filter(|n| {
            n.has_tag_name("AdditionalDigest") && n.attribute("Algorithm") == Some("SHA256")
        }) {
            ensure!(
                hash.tag_name().namespace() == node.tag_name().namespace()
                    && sha256.is_empty()
                    && hash.children().count() == 1,
                "Ambiguous WSUS hash"
            );
            let bytes = STANDARD.decode(hash.text().unwrap_or_default().trim())?;
            ensure!(bytes.len() == 32, "Invalid WSUS SHA256");
            sha256 = hex::encode_upper(bytes);
        }
        result.push(LiveFile {
            name: name.to_owned(),
            digest: digest.to_owned(),
            size,
            sha256,
            url: locations.get(digest).cloned(),
        });
    }
    Ok(result)
}

enum Query<'a> {
    Global(&'a Identity),
    Local(u32, &'a Cached),
}
impl Query<'_> {
    fn key(&self) -> &Identity {
        match self {
            Self::Global(key) => key,
            Self::Local(_, entry) => &entry.key,
        }
    }
}

#[derive(Default)]
struct Records {
    rows: BTreeMap<Identity, LiveUpdate>,
    bundles: BTreeMap<Identity, Identity>,
}

impl Records {
    fn receive(
        &mut self,
        reply: Node<'_, '_>,
        requests: &[Query<'_>],
        pins: &HashSet<&str>,
    ) -> Result<()> {
        let locations = file_locations(reply)?;
        let excluded = out_of_scope(reply)?;
        let Some(rows) = optional(reply, "Updates")? else {
            return Ok(());
        };
        // Implementations can split Core and Extended into separate UpdateData
        // rows for the same ID. Join strictly within this response and ID.
        let mut fragments = BTreeMap::<u32, String>::new();
        for row in rows.children().filter(Node::is_element) {
            ensure!(
                row.has_tag_name((CLIENT, "Update")),
                "Unexpected WSUS metadata row"
            );
            let id = positive(text(row, "ID")?)?;
            if excluded.contains(&id) {
                continue;
            }
            if matches!(requests[0], Query::Global(_))
                && optional(row, "Xml")?.is_none_or(|xml| !xml.has_children())
            {
                // The server may provide only digest-bound locations.
                continue;
            }
            fragments.entry(id).or_default().push_str(text(row, "Xml")?);
            ensure!(
                fragments.len() <= requests.len(),
                "Unexpected WSUS metadata count"
            );
        }
        for (id, xml) in fragments {
            fragment(&xml, |root| {
                // A digest-only location cannot override explicit evidence
                // that the corresponding bytes are a differential payload.
                if !pins.is_empty()
                    && let Some(list) = optional(root, "Files")?
                {
                    for file in list.children().filter(Node::is_element) {
                        if file.attribute("Digest").is_some_and(|d| pins.contains(d)) {
                            ensure!(self_contained(file), "Conflicting WSUS payload type");
                        }
                    }
                }
                let identity = optional(root, "UpdateIdentity")?
                    .map(identity)
                    .transpose()?;
                let mut links = relations(root)?;
                let key = match requests[0] {
                    Query::Global(_) => {
                        // UpdateData.ID is local to this server. It can never
                        // stand in for a missing global UpdateIdentity.
                        let Some(key) = identity else { return Ok(()) };
                        ensure!(
                            requests.iter().any(|q| q.key() == &key),
                            "Unexpected WSUS identity"
                        );
                        key
                    }
                    Query::Local(..) => {
                        let cached = requests
                            .iter()
                            .find_map(|q| match q {
                                Query::Local(local, entry) if *local == id => Some(*entry),
                                _ => None,
                            })
                            .context("Unrequested WSUS revision")?;
                        ensure!(
                            identity.as_ref().is_none_or(|k| k == &cached.key),
                            "Mismatched WSUS revision"
                        );
                        // Relationships are taken from the synchronized core.
                        links.supersedes = cached.links.supersedes.clone();
                        links.child = cached.links.child.clone();
                        cached.key.clone()
                    }
                };
                let update = LiveUpdate {
                    id: key.0.clone(),
                    revision: key.1,
                    kb: article(root)?,
                    supersedes: links.supersedes,
                    files: files(root, &locations)?,
                };
                if let Some(child) = links.child {
                    self.bundles.insert(key.clone(), child);
                }
                ensure!(
                    self.rows.insert(key, update).is_none(),
                    "Duplicate WSUS metadata"
                );
                Ok(())
            })?;
        }
        Ok(())
    }

    fn finish(mut self) -> Vec<LiveUpdate> {
        for (parent, child) in &self.bundles {
            if self.bundles.contains_key(child) {
                continue;
            }
            let Some(row) = self.rows.get(parent) else {
                continue;
            };
            let Some(kb) = row.kb.as_ref() else { continue };
            let Some(package) = self.rows.get(child) else {
                continue;
            };
            if !row.files.is_empty()
                || !package.supersedes.is_empty()
                || package.kb.as_ref().is_some_and(|k| k != kb)
            {
                continue;
            }
            // Microsoft's .NET CAB can carry the KB only in its name. The
            // exact bundle identity is mandatory even if the name matches.
            let matching = package
                .files
                .iter()
                .filter(|f| {
                    package.kb.is_some()
                        || f.name
                            .split(|c: char| !c.is_ascii_alphanumeric())
                            .any(|word| word.eq_ignore_ascii_case(kb))
                })
                .cloned()
                .collect();
            if let Some(row) = self.rows.get_mut(parent) {
                row.files = matching;
            }
        }
        self.rows.into_values().collect()
    }
}

fn fetch(
    session: &mut Session<'_, impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>>,
    queries: &[Query<'_>],
    pinned: &HashMap<Identity, Vec<String>>,
) -> Result<Discovery> {
    let mut result = Discovery::default();
    ensure!(
        queries.len() <= MAX_REQUESTED,
        "Too many WSUS metadata queries"
    );
    let mut records = Records::default();
    let max = session.connect()?;
    for chunk in queries.chunks(max) {
        let (method, tag) = match chunk[0] {
            Query::Global(_) => ("GetExtendedUpdateInfo2", "updateIDs"),
            Query::Local(..) => ("GetExtendedUpdateInfo", "revisionIDs"),
        };
        let mut params = format!("<{tag}>");
        for query in chunk {
            match query {
                Query::Global((id, revision)) => write!(
                    params,
                    "<UpdateIdentity><UpdateID>{id}</UpdateID><RevisionNumber>{revision}</RevisionNumber></UpdateIdentity>"
                )?,
                Query::Local(id, _) => write!(params, "<int>{id}</int>")?,
            }
        }
        write!(params, "</{tag}><infoTypes>")?;
        // Core can contain very large CBS manifests. Direct requests only need
        // Extended/FileUrl. An unbound response leaves the pinned digest path.
        let types = match chunk[0] {
            Query::Global(_) => ["Extended", "FileUrl"],
            Query::Local(..) => ["Core", "Extended"],
        };
        for ty in types {
            write!(
                params,
                "<XmlUpdateFragmentType>{ty}</XmlUpdateFragmentType>"
            )?;
        }
        params.push_str("</infoTypes>");
        let pins = chunk
            .iter()
            .filter_map(|q| pinned.get(q.key()))
            .flatten()
            .map(String::as_str)
            .collect::<HashSet<_>>();
        let response = session.request(method, &params, |reply| {
            records.receive(reply, chunk, &pins)?;
            // FileLocations may be returned without Core/UpdateIdentity. A
            // pinned digest in this batch identifies bytes, never a deployment.
            if !pins.is_empty() && out_of_scope(reply)?.is_empty() {
                let urls = file_locations(reply)?;
                for &digest in &pins {
                    if let Some(url) = urls.get(digest) {
                        ensure!(
                            result
                                .direct
                                .insert(digest.to_owned(), url.clone())
                                .is_none_or(|old| old == *url),
                            "Conflicting WSUS locations"
                        );
                    }
                }
            }
            Ok(())
        });
        if let Err(err) = response {
            // A later unsupported/oversized batch must not discard previously
            // bound files. All other failures still abort the entire session.
            if (!result.direct.is_empty() || !records.rows.is_empty())
                && let Some(issue) = metadata_fallback(&err)
            {
                result.issues.push(issue);
                break;
            }
            return Err(err);
        }
    }
    result.updates = records.finish();
    Ok(result)
}

impl<F> Session<'_, F>
where
    F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
{
    pub(in super::super) fn extended_by_id(
        &mut self,
        identities: &[(String, u32)],
        pinned: &HashMap<Identity, Vec<String>>,
    ) -> Result<Discovery> {
        if identities.is_empty() {
            return Ok(Default::default());
        }
        ensure!(
            identities.len() <= MAX_REQUESTED,
            "Too many WSUS identities"
        );
        let keys = identities
            .iter()
            .map(|(id, rev)| {
                ensure!((1..=i32::MAX as u32).contains(rev), "Invalid WSUS revision");
                Ok((guid(id)?, *rev))
            })
            .collect::<Result<BTreeSet<_>>>()?;
        let queries = keys.iter().map(Query::Global).collect::<Vec<_>>();
        fetch(self, &queries, pinned)
    }

    pub(in super::super) fn discover(
        &mut self,
        update_ids: &[String],
        build: u64,
        server: bool,
    ) -> Result<Discovery> {
        let mut result = Discovery::default();
        if update_ids.is_empty() {
            return Ok(result);
        }
        ensure!(
            update_ids.len() <= MAX_REQUESTED && build > 0,
            "Invalid WSUS discovery request"
        );
        let requested = update_ids
            .iter()
            .map(|id| guid(id))
            .collect::<Result<HashSet<_>>>()?;
        let mut cache = BTreeMap::new();
        match synchronize(self, Target { build, server }, &requested, &mut cache) {
            Ok(Some(reason)) => result.issues.push(("SyncUpdates", reason)),
            Ok(None) => (),
            Err(err) => match metadata_fallback(&err) {
                Some(issue) => result.issues.push(issue),
                None => return Err(err),
            },
        }
        let mut targets = HashSet::new();
        let mut children = HashSet::<&Identity>::new();
        for entry in cache
            .values()
            .filter(|entry| entry.deployed && entry.selected)
        {
            ensure!(targets.insert(&entry.key), "Ambiguous WSUS revision");
            children.extend(entry.links.child.iter());
        }
        let mut queries = cache
            .iter()
            .filter(|(_, e)| e.deployed && (e.selected || children.contains(&e.key)))
            .map(|(id, e)| Query::Local(*id, e))
            .collect::<Vec<_>>();
        // On an incomplete scan, retain already observed deployments and
        // direct replacement hints. Prefer requested identities to hints.
        if queries.len() > MAX_REQUESTED {
            queries.sort_by_key(|q| !requested.contains(&q.key().0));
            queries.truncate(MAX_REQUESTED);
            result
                .issues
                .push(("GetExtendedUpdateInfo", MetadataIssue::TargetLimit));
        }
        match fetch(self, &queries, &HashMap::new()) {
            Ok(mut fetched) => {
                fetched
                    .updates
                    .retain(|u| targets.contains(&(u.id.clone(), u.revision)));
                result.updates = fetched.updates;
                result.issues.extend(fetched.issues);
            }
            Err(err) => match metadata_fallback(&err) {
                Some(issue) => result.issues.push(issue),
                None => return Err(err),
            },
        }
        Ok(result)
    }
}
