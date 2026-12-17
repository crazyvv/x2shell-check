//! MS-WUSP §§3.1.5.2–4 and 3.1.5.10. One short-lived SOAP 1.1 exchange
//! resolves catalog file identifiers. No computer registration, synchronization,
//! event reporting, persisted cookies, or changes to the Windows Update Agent.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, NaiveDateTime, SecondsFormat, Utc};
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::{HashMap, HashSet};

const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const CLIENT: &str = "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService";
const SIMPLE: &str = "http://www.microsoft.com/SoftwareDistribution/Server/SimpleAuthWebService";
const CLIENT_PATH: &str = "/ClientWebService/Client.asmx";
const SIMPLE_PATH: &str = "/SimpleAuthWebService/SimpleAuth.asmx";
const VERSION: &str = "<protocolVersion>1.8</protocolVersion>";

fn client_id() -> String {
    #[cfg(windows)]
    if let Some(id) = super::reg_string(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate",
        "SusClientId",
    ) && id.len() == 36
        && id != "00000000-0000-0000-0000-000000000000"
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
    {
        return id.to_ascii_lowercase();
    }
    let mut bytes: [u8; 16] = rand::random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let id = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    )
}

fn dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// WSDL uses qualified elements. Inspect direct children only, rejecting duplicate
// fields and namespace substitutions instead of searching the whole response.
fn optional<'a, 's>(parent: Node<'a, 's>, name: &str) -> Result<Option<Node<'a, 's>>> {
    let mut fields = parent
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == name);
    let field = fields.next();
    ensure!(
        fields.next().is_none()
            && field
                .is_none_or(|node| node.tag_name().namespace() == parent.tag_name().namespace()),
        "Invalid WSUS field"
    );
    Ok(field)
}

fn required<'a, 's>(parent: Node<'a, 's>, name: &str) -> Result<Node<'a, 's>> {
    optional(parent, name)?.context("Missing WSUS field")
}

fn text<'a, 's>(parent: Node<'a, 's>, name: &str) -> Result<&'a str> {
    let node = required(parent, name)?;
    ensure!(
        node.children().count() == 1 && node.first_child().is_some_and(|n| n.is_text()),
        "Invalid WSUS value"
    );
    node.text().context("Empty WSUS value")
}

fn timestamp(parent: Node<'_, '_>, name: &str) -> Result<String> {
    let value = text(parent, name)?;
    // Preserve the server's original precision and time zone, including
    // XML dateTime values without an explicit time zone.
    ensure!(
        value.len() <= 40
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || b"T:-+.Z".contains(&b))
            && (DateTime::parse_from_rfc3339(value).is_ok()
                || NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").is_ok()),
        "Invalid WSUS time"
    );
    Ok(value.to_owned())
}

fn binary(parent: Node<'_, '_>, name: &str, limit: usize) -> Result<String> {
    let value: String = text(parent, name)?
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    ensure!(
        !value.is_empty() && value.len() <= limit && STANDARD.decode(&value).is_ok(),
        "Invalid WSUS binary"
    );
    Ok(value)
}

fn call<T>(
    post: &mut impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
    method: &str,
    parameters: &str,
    parse: impl FnOnce(Node<'_, '_>) -> Result<T>,
) -> Result<T> {
    let (namespace, path) = match method {
        "GetConfig" | "GetCookie" | "GetFileLocations" => (CLIENT, CLIENT_PATH),
        "GetAuthorizationCookie" => (SIMPLE, SIMPLE_PATH),
        _ => bail!("Unsupported WSUS method"),
    };
    // Only validated DNS labels, UUIDs, timestamps and Base64 are interpolated.
    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="{SOAP}"><s:Body><{method} xmlns="{namespace}">{parameters}</{method}></s:Body></s:Envelope>"#
    );
    let raw = post(path, &format!("{namespace}/{method}"), xml.as_bytes())?;
    ensure!(raw.len() <= 1024 * 1024, "WSUS response too large");
    let response = std::str::from_utf8(&raw)?;
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: 20_000,
        entity_resolver: None,
    };
    let doc = Document::parse_with_options(response, options)
        .map_err(|_| anyhow::anyhow!("Invalid WSUS XML"))?;
    let envelope = doc.root_element();
    ensure!(
        envelope.has_tag_name((SOAP, "Envelope"))
            && envelope
                .descendants()
                .filter(Node::is_element)
                .all(|n| n.ancestors().nth(33).is_none()),
        "Invalid WSUS envelope"
    );
    let body = required(envelope, "Body")?;
    let mut elements = body.children().filter(Node::is_element);
    let reply = elements.next().context("Empty SOAP body")?;
    ensure!(
        elements.next().is_none()
            && reply.has_tag_name((namespace, format!("{method}Response").as_str())),
        "WSUS SOAP fault or unexpected response"
    );
    let result = required(reply, &format!("{method}Result"))?;
    parse(result)
}

/// Resolve only known, canonical SHA-1 identifiers from the local catalog.
/// A location is untrusted until the caller validates its origin and contents.
pub(super) fn locations(
    hostname: &str,
    digests: &[String],
    mut post: impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>>,
) -> Result<HashMap<String, String>> {
    if digests.is_empty() {
        return Ok(HashMap::new());
    }
    ensure!(
        digests.len() <= 256 && dns_name(hostname),
        "Invalid WSUS request"
    );
    let mut requested = HashSet::new();
    let mut files = String::new();
    for digest in digests {
        ensure!(
            digest.len() == 28 && STANDARD.decode(digest).is_ok_and(|bytes| bytes.len() == 20),
            "Invalid WSUS digest"
        );
        if requested.insert(digest.as_str()) {
            files.push_str(&format!("<base64Binary>{digest}</base64Binary>"));
        }
    }

    let last_change = call(&mut post, "GetConfig", VERSION, |config| {
        let auth = required(config, "AuthInfo")?;
        let plugin = required(auth, "AuthPlugInInfo")?;
        let service = text(plugin, "ServiceUrl")?;
        // The server may only confirm the fixed in-origin SimpleAuth endpoint.
        // Never resolve a new destination supplied by a SOAP response.
        ensure!(
            auth.children().filter(Node::is_element).count() == 1
                && text(plugin, "PlugInID")? == "SimpleTargeting"
                && (service.eq_ignore_ascii_case(SIMPLE_PATH)
                    || service.eq_ignore_ascii_case(&SIMPLE_PATH[1..])),
            "Unsupported WSUS authorization"
        );
        timestamp(config, "LastChange")
    })?;

    let id = client_id();
    let auth = format!("<clientId>{id}</clientId><targetGroupName/><dnsName>{hostname}</dnsName>");
    let cookie = call(&mut post, "GetAuthorizationCookie", &auth, |reply| {
        ensure!(
            text(reply, "PlugInId")? == "SimpleTargeting",
            "Unexpected WSUS authorization"
        );
        binary(reply, "CookieData", 65536)
    })?;

    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    let params = format!(
        "<authCookies><AuthorizationCookie><PlugInId>SimpleTargeting</PlugInId><CookieData>{cookie}</CookieData></AuthorizationCookie></authCookies><lastChange>{last_change}</lastChange><currentTime>{now}</currentTime>{VERSION}"
    );
    let (expiration, encrypted) = call(&mut post, "GetCookie", &params, |reply| {
        Ok((
            timestamp(reply, "Expiration")?,
            binary(reply, "EncryptedData", 65536)?,
        ))
    })?;

    let params = format!(
        "<cookie><Expiration>{expiration}</Expiration><EncryptedData>{encrypted}</EncryptedData></cookie><fileDigests>{files}</fileDigests>"
    );
    call(&mut post, "GetFileLocations", &params, |reply| {
        let mut map = HashMap::new();
        let Some(rows) = optional(reply, "FileLocations")? else {
            return Ok(map);
        };
        for row in rows.children().filter(Node::is_element) {
            ensure!(
                row.has_tag_name((CLIENT, "FileLocation")),
                "Unexpected WSUS row"
            );
            let digest = binary(row, "FileDigest", 28)?;
            let url = text(row, "Url")?;
            ensure!(
                requested.remove(digest.as_str()) && !url.is_empty() && url.len() <= 2048,
                "Unexpected WSUS location"
            );
            map.insert(digest, url.to_owned());
        }
        Ok(map)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const SECOND: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const CONFIG: &str = "<LastChange>2025-01-31T04:16:35.24Z</LastChange>\
        <IsRegistrationRequired>true</IsRegistrationRequired>\
        <AuthInfo><AuthPlugInInfo><PlugInID>SimpleTargeting</PlugInID>\
        <ServiceUrl>SimpleAuthWebService/SimpleAuth.asmx</ServiceUrl></AuthPlugInInfo></AuthInfo>";
    const AUTH: &str = "<PlugInId>SimpleTargeting</PlugInId><CookieData>YW\nJj</CookieData>";
    const SESSION: &str =
        "<Expiration>2099-05-26T16:58:01.8749472</Expiration><EncryptedData>eHl6</EncryptedData>";

    fn envelope(ns: &str, method: &str, data: &str) -> Vec<u8> {
        format!(r#"<soap:Envelope xmlns:soap="{SOAP}"><soap:Body><{method}Response xmlns="{ns}"><{method}Result>{data}</{method}Result></{method}Response></soap:Body></soap:Envelope>"#).into_bytes()
    }

    fn exchange(fields: [&str; 4]) -> Result<HashMap<String, String>> {
        let digests = [FIRST.to_owned(), SECOND.to_owned(), FIRST.to_owned()];
        let mut calls = [
            "GetConfig",
            "GetAuthorizationCookie",
            "GetCookie",
            "GetFileLocations",
        ]
        .into_iter()
        .zip(fields);
        let result = locations("NODE-1.test", &digests, |path, action, request| {
            let (method, data) = calls.next().expect("unexpected WSUS operation");
            let ns = if method == "GetAuthorizationCookie" {
                SIMPLE
            } else {
                CLIENT
            };
            assert_eq!(action, format!("{ns}/{method}"));
            assert_eq!(
                path,
                if ns == SIMPLE {
                    SIMPLE_PATH
                } else {
                    CLIENT_PATH
                }
            );
            let doc = Document::parse(std::str::from_utf8(request)?)?;
            let body = required(doc.root_element(), "Body")?;
            let root = body.first_element_child().unwrap();
            assert!(root.has_tag_name((ns, method)));
            match method {
                "GetConfig" => assert_eq!(text(root, "protocolVersion")?, "1.8"),
                "GetAuthorizationCookie" => {
                    assert_eq!(text(root, "dnsName")?, "NODE-1.test");
                    assert_eq!(text(root, "clientId")?.len(), 36);
                    assert!(required(root, "targetGroupName")?.text().is_none());
                }
                "GetCookie" => {
                    let auth = required(required(root, "authCookies")?, "AuthorizationCookie")?;
                    assert_eq!(text(auth, "CookieData")?, "YWJj");
                    assert_eq!(text(root, "lastChange")?, "2025-01-31T04:16:35.24Z");
                    assert_eq!(text(root, "protocolVersion")?, "1.8");
                    timestamp(root, "currentTime")?;
                    assert!(optional(root, "oldCookie")?.is_none());
                }
                "GetFileLocations" => {
                    let session = required(root, "cookie")?;
                    assert_eq!(text(session, "EncryptedData")?, "eHl6");
                    assert_eq!(text(session, "Expiration")?, "2099-05-26T16:58:01.8749472");
                    let ids: Vec<_> = required(root, "fileDigests")?
                        .children()
                        .filter(Node::is_element)
                        .map(|n| {
                            assert!(n.has_tag_name((CLIENT, "base64Binary")));
                            n.text().unwrap()
                        })
                        .collect();
                    assert_eq!(ids, [FIRST, SECOND]);
                }
                _ => unreachable!(),
            }
            Ok(envelope(ns, method, data))
        })?;
        assert!(calls.next().is_none());
        Ok(result)
    }

    #[test]
    fn resolves_only_available_requested_files_with_one_exchange() -> Result<()> {
        let rows = format!(
            "<FileLocations><FileLocation><FileDigest>{SECOND}</FileDigest>\
            <Url>https://wsus.test:8531/Content/01/file.msu</Url></FileLocation></FileLocations>"
        );
        let result = exchange([CONFIG, AUTH, SESSION, &rows])?;
        assert_eq!(result.len(), 1);
        assert_eq!(result[SECOND], "https://wsus.test:8531/Content/01/file.msu");
        assert!(exchange([CONFIG, AUTH, SESSION, "<FileLocations/>"])?.is_empty());
        assert!(exchange([CONFIG, AUTH, SESSION, ""])?.is_empty());
        Ok(())
    }

    #[test]
    fn rejects_mismatched_and_ambiguous_locations() {
        let row = format!(
            "<FileLocation><FileDigest>{FIRST}</FileDigest><Url>https://wsus.test/a.msu</Url></FileLocation>"
        );
        for rows in [
            row.repeat(2),
            row.replace(FIRST, &STANDARD.encode([2; 20])),
            row.replace(FIRST, "bad"),
            row.replace("</Url>", "</Url><Url>other</Url>"),
            row.replace("<Url>", r#"<Url xmlns="urn:other">"#),
        ] {
            let data = format!("<FileLocations>{rows}</FileLocations>");
            assert!(exchange([CONFIG, AUTH, SESSION, &data]).is_err());
        }
    }

    #[test]
    fn rejects_unsupported_authentication_and_invalid_cookies() {
        for bad in [
            CONFIG.replace("SimpleTargeting", "Other"),
            CONFIG.replace("SimpleAuthWebService/", "https://other.test/"),
            CONFIG.replace("2025-01-31", "&lt;invalid&gt;"),
            CONFIG.replace("</AuthInfo>", "<AuthPlugInInfo/></AuthInfo>"),
        ] {
            assert!(exchange([&bad, AUTH, SESSION, ""]).is_err());
        }
        assert!(exchange([CONFIG, &AUTH.replace("YW", "!*"), SESSION, ""]).is_err());
        assert!(
            exchange([
                CONFIG,
                AUTH,
                &SESSION.replace("eHl6", &"A".repeat(65540)),
                ""
            ])
            .is_err()
        );
    }

    #[test]
    fn rejects_soap_faults_dtd_and_excessive_responses_without_retry() {
        let valid = String::from_utf8(envelope(CLIENT, "GetConfig", CONFIG)).unwrap();
        for data in [
            format!(r#"<s:Envelope xmlns:s="{SOAP}"><s:Body><s:Fault/></s:Body></s:Envelope>"#),
            format!("<!DOCTYPE Envelope>{valid}"),
            valid.replace("</soap:Body>", "</soap:Body><soap:Body/>"),
            valid.replace(CLIENT, "urn:invalid"),
            format!("{valid}{}", " ".repeat(1024 * 1024)),
            valid.replace(
                CONFIG,
                &format!("{}{}{}", "<x>".repeat(34), "</x>".repeat(34), CONFIG),
            ),
        ] {
            let mut calls = 0;
            let result = locations("node", &[FIRST.into()], |_, _, _| {
                calls += 1;
                Ok(data.as_bytes().to_vec())
            });
            assert!(result.is_err());
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn never_posts_empty_or_invalid_local_input() {
        assert!(
            locations("node", &[], |_, _, _| unreachable!())
                .unwrap()
                .is_empty()
        );
        for (host, digest) in [
            ("host<", FIRST),
            ("a..b", FIRST),
            ("node", "AQ=="),
            ("node", "</fileDigests>"),
        ] {
            assert!(locations(host, &[digest.to_owned()], |_, _, _| unreachable!()).is_err());
        }
    }
}
