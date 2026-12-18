//! HTTP/1.1 over a pinned socket for systems without WinHTTP DNS pinning.
//! Single request per connection, no redirects, proxy, credentials or cookies.
//! Keep status, range, framing, byte limits and verification in the shared path.
use super::{
    HttpResult, PACKAGE_TIMEOUT_MS, SOAP_TIMEOUT_MS, TransportError, TransportSecurity,
    pinned_stream,
};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::Ipv4Addr,
    time::{Duration, Instant},
};
use windows_sys::Win32::Networking::WinHttp::*;

const HEADER_LIMIT: usize = 32 * 1024;
const INVALID: TransportError = TransportError("InvalidHeader", 0);
const FRAMING: TransportError = TransportError("ResponseLength", 0);

pub(super) struct Request {
    ip: Ipv4Addr,
    host: String,
    port: u16,
    path: String,
    soap: bool,
    security: TransportSecurity,
    fields: Vec<(u32, String)>,
    reader: Option<BufReader<pinned_stream::Stream>>,
    chunks: Option<Chunks>,
}

fn io_error(stage: &'static str, e: io::Error) -> TransportError {
    let code = match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ERROR_WINHTTP_TIMEOUT,
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => ERROR_WINHTTP_CONNECTION_ERROR,
        _ => e.raw_os_error().unwrap_or_default() as u32,
    };
    TransportError(stage, code)
}

impl Request {
    pub(super) fn new(
        host: &str,
        port: u16,
        path: &str,
        ip: Ipv4Addr,
        soap: bool,
        security: TransportSecurity,
    ) -> Self {
        Self {
            ip,
            host: host.into(),
            port,
            path: path.into(),
            soap,
            security,
            fields: Vec::new(),
            reader: None,
            chunks: None,
        }
    }

    pub(super) fn send(&mut self, headers: &[u16], body: &[u8]) -> HttpResult<()> {
        // Only receive validated object names and allowlisted SOAP operations.
        if self.reader.is_some()
            || self.soap == body.is_empty()
            || !self.path.starts_with('/')
            || !self.path.bytes().all(|b| b.is_ascii_graphic())
            || !self
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(TransportError("RequestPolicy", 0));
        }
        let method = if self.soap { "POST" } else { "GET" };
        let mut authority = self.host.clone();
        if self.port != if self.security.https { 443 } else { 80 } {
            authority.push_str(&format!(":{}", self.port));
        }
        let fields = String::from_utf16(headers).map_err(|_| INVALID)?;
        let mut head = format!(
            "{method} {} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: NemesIIS\r\nConnection: close\r\n{fields}",
            self.path
        );
        if self.soap {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");
        let mut stream =
            pinned_stream::connect(self.ip, self.port, &self.host, self.security, self.soap)?;
        stream
            .write_all(head.as_bytes())
            .and_then(|_| stream.write_all(body))
            .and_then(|_| stream.flush())
            .map_err(|e| io_error("PinnedSend", e))?;
        let mut reader = BufReader::new(stream);
        let timeout = if self.soap {
            SOAP_TIMEOUT_MS
        } else {
            PACKAGE_TIMEOUT_MS
        };
        self.fields = read_headers(
            &mut reader,
            Instant::now() + Duration::from_millis(timeout as u64),
        )?;
        // The caller checks that this is exactly one "chunked" field and that
        // Content-Length is absent before any body is consumed.
        if self
            .fields
            .iter()
            .any(|(k, _)| *k == WINHTTP_QUERY_TRANSFER_ENCODING)
        {
            self.chunks = Some(Chunks::default());
        }
        self.reader = Some(reader);
        Ok(())
    }

    pub(super) fn header(&self, query: u32, index: &mut u32) -> HttpResult<Option<String>> {
        let value = self
            .fields
            .iter()
            .filter(|(k, _)| *k == query)
            .nth(*index as usize);
        if let Some((_, v)) = value {
            *index += 1;
            Ok(Some(v.clone()))
        } else {
            Ok(None)
        }
    }

    pub(super) fn set_read_timeout(&self, ms: u32) -> HttpResult<()> {
        self.reader
            .as_ref()
            .ok_or(INVALID)?
            .get_ref()
            .set_read_timeout(Duration::from_millis(ms.into()))
            .map_err(|e| io_error("PinnedTimeout", e))
    }

    pub(super) fn read(
        &mut self,
        buf: &mut [u8],
        remaining: u64,
        deadline: Instant,
    ) -> HttpResult<usize> {
        let reader = self.reader.as_mut().ok_or(INVALID)?;
        if let Some(chunks) = &mut self.chunks {
            chunks.read(reader, buf, remaining, deadline)
        } else {
            let limit = remaining.min(buf.len() as u64) as usize;
            if limit == 0 {
                return Ok(0);
            }
            reader
                .read(&mut buf[..limit])
                .map_err(|e| io_error("PinnedRead", e))
        }
    }
}

// Append one CRLF-terminated line, bounding the allocation and total time
// even when a peer never sends a terminator.
fn line(
    reader: &mut impl BufRead,
    buf: &mut Vec<u8>,
    limit: usize,
    deadline: Instant,
) -> HttpResult<usize> {
    let start = buf.len();
    loop {
        if Instant::now() >= deadline {
            return Err(TransportError("Deadline", ERROR_WINHTTP_TIMEOUT));
        }
        let part = reader.fill_buf().map_err(|e| io_error("PinnedRead", e))?;
        if part.is_empty() {
            return Err(TransportError("PinnedRead", ERROR_WINHTTP_CONNECTION_ERROR));
        }
        let end = part.iter().position(|b| *b == b'\n');
        let count = end.map_or(part.len(), |i| i + 1);
        if buf.len() + count > limit {
            return Err(INVALID);
        }
        buf.extend_from_slice(&part[..count]);
        reader.consume(count);
        if end.is_some() {
            if !buf[start..].ends_with(b"\r\n") {
                return Err(INVALID);
            }
            return Ok(buf.len() - start);
        }
    }
}

fn read_headers(reader: &mut impl BufRead, deadline: Instant) -> HttpResult<Vec<(u32, String)>> {
    let mut buf = Vec::new();
    while line(reader, &mut buf, HEADER_LIMIT, deadline)? != 2 {}
    let mut fields = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut fields);
    if response.parse(&buf).map_err(|_| INVALID)? != httparse::Status::Complete(buf.len()) {
        return Err(INVALID);
    }
    let mut out = vec![
        (
            WINHTTP_QUERY_VERSION,
            format!("HTTP/1.{}", response.version.ok_or(INVALID)?),
        ),
        (
            WINHTTP_QUERY_STATUS_CODE,
            response.code.ok_or(INVALID)?.to_string(),
        ),
        (
            WINHTTP_QUERY_STATUS_TEXT,
            response
                .reason
                .unwrap_or_default()
                .chars()
                .take(511)
                .collect(),
        ),
    ];
    for field in response.headers.iter() {
        let key = match field.name.to_ascii_lowercase().as_str() {
            "content-length" => WINHTTP_QUERY_CONTENT_LENGTH,
            "transfer-encoding" => WINHTTP_QUERY_TRANSFER_ENCODING,
            "content-type" => WINHTTP_QUERY_CONTENT_TYPE,
            "content-range" => WINHTTP_QUERY_CONTENT_RANGE,
            "content-encoding" => WINHTTP_QUERY_CONTENT_ENCODING,
            _ => continue,
        };
        if field.value.len() > 511 {
            return Err(INVALID);
        }
        out.push((
            key,
            std::str::from_utf8(field.value)
                .map_err(|_| INVALID)?
                .to_owned(),
        ));
    }
    Ok(out)
}

#[derive(Default)]
struct Chunks {
    left: u64,
    needs_crlf: bool,
    line: Vec<u8>,
}

impl Chunks {
    fn read(
        &mut self,
        reader: &mut impl BufRead,
        buf: &mut [u8],
        remaining: u64,
        deadline: Instant,
    ) -> HttpResult<usize> {
        if self.left == 0 {
            self.line.clear();
            if self.needs_crlf && line(reader, &mut self.line, 2, deadline)? != 2 {
                return Err(FRAMING);
            }
            self.line.clear();
            line(reader, &mut self.line, 1024, deadline)?;
            let httparse::Status::Complete((n, size)) =
                httparse::parse_chunk_size(&self.line).map_err(|_| FRAMING)?
            else {
                return Err(FRAMING);
            };
            if n != self.line.len() || size > remaining {
                return Err(FRAMING);
            }
            if size == 0 {
                // No trailer fields are requested or used for these downloads.
                self.line.clear();
                if line(reader, &mut self.line, 2, deadline)? != 2 {
                    return Err(FRAMING);
                }
                return Ok(0);
            }
            self.left = size;
            self.needs_crlf = true;
        }
        let limit = self.left.min(buf.len() as u64) as usize;
        let n = reader
            .read(&mut buf[..limit])
            .map_err(|e| io_error("PinnedRead", e))?;
        if n == 0 {
            return Err(TransportError("EarlyEof", 0));
        }
        self.left -= n as u64;
        Ok(n)
    }
}
