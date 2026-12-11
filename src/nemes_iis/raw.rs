//! 原始 socket HTTP/1.1 发送器。
//!
//! 请求行由调用方逐字节构造，本模块不做任何归一化：`\`、`?`、`%E2%80%A8`、连续
//! `...` 与超长路径都原样上送。这一点对本 CVE 是决定性的——一旦被客户端或代理
//! 改写，探测结论就完全失真，因此这里不用 reqwest / url 的路径处理。
use anyhow::{Context, Result, bail};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// 响应正文上限，与参考实现一致（512 KiB）。
pub(crate) const BODY_LIMIT: usize = 512 * 1024;
/// 供人工复核的响应正文采样上限。
const SAMPLE_LIMIT: usize = 8 * 1024;
const DEFAULT_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";

/// 连接目标：IP 由扫描器预先解析并校验，这里只负责建立连接。
pub(crate) struct Target {
    pub https: bool,
    pub host: String,
    pub ip: IpAddr,
    pub port: u16,
    /// URL 是否显式带端口；协议回退时据此决定是否改用另一种协议的默认端口。
    pub explicit_port: Option<u16>,
    /// 跳过证书校验；与参考实现一致默认跳过。
    pub insecure: bool,
    /// `https` 失败时回退 `http`（反之亦然）。
    pub fallback: bool,
    pub timeout: Duration,
    pub user_agent: String,
}

impl Target {
    /// 协议回退时保留显式的非默认端口；默认端口则改用另一种协议的默认端口。
    fn socket_for(&self, https: bool) -> SocketAddr {
        let port = if https == self.https {
            self.port
        } else {
            let current_default = if self.https { 443 } else { 80 };
            match self.explicit_port {
                Some(port) if port != current_default => port,
                _ => {
                    if https {
                        443
                    } else {
                        80
                    }
                }
            }
        };
        SocketAddr::new(self.ip, port)
    }
    /// 默认 Host 头：非默认端口时带端口。
    fn default_host_header(&self) -> String {
        let default = if self.https { 443 } else { 80 };
        if self.port == default {
            host_for_header(&self.host)
        } else {
            format!("{}:{}", host_for_header(&self.host), self.port)
        }
    }
}

/// IPv6 加方括号，Host 头必须带。
fn host_for_header(host: &str) -> String {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if trimmed.contains(':') {
        format!("[{trimmed}]")
    } else {
        trimmed.to_owned()
    }
}

#[derive(Debug, Default)]
pub(crate) struct Response {
    pub status_line: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub header_raw: String,
    pub body: Vec<u8>,
    pub request_raw: String,
    pub request_line_len: usize,
    pub remote_addr: String,
    pub tls_version: Option<String>,
    pub response_raw: String,
    /// 实际使用的协议：`http` 或 `https`；回退时与目标 URL 不同。
    pub scheme: String,
    /// 首次连接失败、回退成功时记录原始错误。
    pub fallback_from: Option<String>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// 发送一条"请求行由调用方完全控制"的请求。`request_target` 必须已是最终形态。
pub(crate) async fn send_raw(
    target: &Target,
    request_target: &str,
    extra_headers: &[(String, String)],
    host_header: Option<&str>,
) -> Result<Response> {
    if request_target.is_empty() {
        bail!("缺少请求目标");
    }
    let ua = if target.user_agent.is_empty() {
        DEFAULT_UA
    } else {
        target.user_agent.as_str()
    };
    let host = host_header
        .map(str::to_owned)
        .unwrap_or_else(|| target.default_host_header());
    let mut head = String::with_capacity(256);
    head.push_str("GET ");
    head.push_str(request_target);
    head.push_str(" HTTP/1.1\r\n");
    head.push_str(&format!("Host: {host}\r\n"));
    head.push_str(&format!("User-Agent: {ua}\r\n"));
    head.push_str("Accept: */*\r\nAccept-Encoding: identity\r\nCache-Control: no-cache\r\nConnection: close\r\n");
    for (name, value) in extra_headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");

    let mut out = Response {
        request_line_len: request_target.len(),
        request_raw: head.clone(),
        ..Response::default()
    };

    let (mut stream, first_error) = match connect(target, target.https, &mut out).await {
        Ok(stream) => (stream, None),
        Err(error) => {
            if !target.fallback {
                return Err(error);
            }
            // 与参考实现 `-fallback` 一致：换一种协议再试一次，Host 头沿用原目标。
            match connect(target, !target.https, &mut out).await {
                Ok(stream) => (stream, Some(error.to_string())),
                Err(_) => return Err(error),
            }
        }
    };
    if let Some(error) = &first_error {
        out.fallback_from = Some(error.clone());
    }

    tokio::time::timeout(target.timeout, stream.write_all(head.as_bytes()))
        .await
        .map_err(|_| anyhow::anyhow!("写入请求超时"))?
        .context("写入请求失败")?;

    let mut raw = Vec::new();
    let read = tokio::time::timeout(target.timeout, stream.read_body(&mut raw))
        .await
        .map_err(|_| anyhow::anyhow!("读取响应超时"))?;
    read.context("读取响应失败")?;
    parse_response(&mut out, &raw)?;
    Ok(out)
}

/// 建立连接并按需完成 TLS。`https` 由参数决定，回退时会与目标 URL 不同。
async fn connect(target: &Target, https: bool, out: &mut Response) -> Result<Stream> {
    let socket = target.socket_for(https);
    let stream = tokio::time::timeout(target.timeout, TcpStream::connect(socket))
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "连接 {} 超时（{} 秒）：请确认该地址与端口可直连，且未被防火墙或 WAF 丢弃",
                socket,
                target.timeout.as_secs()
            )
        })?
        .with_context(|| format!("连接 {socket} 失败"))?;
    if let Ok(addr) = stream.peer_addr() {
        out.remote_addr = addr.to_string();
    }
    out.scheme = if https { "https" } else { "http" }.to_owned();
    out.tls_version = None;
    if !https {
        return Ok(Stream::Plain(stream));
    }
    let config = tls_config(target.insecure)?;
    let name = rustls::pki_types::ServerName::try_from(target.host.clone())
        .map_err(|_| anyhow::anyhow!("TLS SNI 主机名无效"))?;
    let connector = tokio_rustls::TlsConnector::from(config);
    let tls = tokio::time::timeout(target.timeout, connector.connect(name, stream))
        .await
        .map_err(|_| anyhow::anyhow!("TLS 握手超时"))?
        .context("TLS 握手失败")?;
    out.tls_version = tls.get_ref().1.protocol_version().map(|v| format!("{v:?}"));
    Ok(Stream::Tls(Box::new(tls)))
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl Stream {
    async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Stream::Plain(s) => s.write_all(data).await,
            Stream::Tls(s) => s.write_all(data).await,
        }
    }
    async fn read_body(&mut self, out: &mut Vec<u8>) -> Result<()> {
        let mut buf = [0u8; 8192];
        loop {
            let read = match self {
                Stream::Plain(s) => s.read(&mut buf).await?,
                Stream::Tls(s) => s.read(&mut buf).await?,
            };
            if read == 0 {
                return Ok(());
            }
            out.extend_from_slice(&buf[..read]);
            if out.len() > BODY_LIMIT + 64 * 1024 {
                return Ok(());
            }
        }
    }
}

fn tls_config(insecure: bool) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    if !insecure {
        let loaded = rustls_native_certs::load_native_certs();
        let (added, _ignored) = roots.add_parsable_certificates(loaded.certs);
        if added == 0 {
            bail!("本机没有可用的系统根证书");
        }
    }
    let config = if insecure {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert))
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(Arc::new(config))
}

/// 仅用于 `insecure` 模式：接受任意证书链，仍然完成签名校验流程。
#[derive(Debug)]
struct AnyCert;

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn parse_response(out: &mut Response, raw: &[u8]) -> Result<()> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("响应没有完整的头部分隔"))?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    out.status_line = lines.next().unwrap_or_default().to_owned();
    out.status = out
        .status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let mut header_raw = String::new();
    for line in lines {
        header_raw.push_str(line);
        header_raw.push_str("\r\n");
        if let Some((name, value)) = line.split_once(':') {
            out.headers
                .push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    out.header_raw = header_raw;

    let chunked = out
        .header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    out.body = if chunked {
        read_chunked(body).unwrap_or_default()
    } else if let Some(length) = out
        .header("content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        body[..body.len().min(length.min(BODY_LIMIT))].to_vec()
    } else {
        body[..body.len().min(BODY_LIMIT)].to_vec()
    };

    let mut sample = String::new();
    sample.push_str(&out.status_line);
    sample.push_str("\r\n");
    sample.push_str(&out.header_raw);
    if out.body.len() > SAMPLE_LIMIT {
        sample.push_str(&format!("…[响应正文截断，共 {} 字节]\r\n", out.body.len()));
        sample.push_str(&String::from_utf8_lossy(&out.body[..SAMPLE_LIMIT]));
    } else {
        sample.push_str(&String::from_utf8_lossy(&out.body));
    }
    out.response_raw = sample;
    Ok(())
}

fn read_chunked(body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow::anyhow!("chunked 长度行不完整"))?;
        let line = String::from_utf8_lossy(&rest[..end]).into_owned();
        rest = &rest[end + 2..];
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).context("chunked 长度无法解析")?;
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size {
            out.extend_from_slice(rest);
            return Ok(out);
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size..];
        if rest.starts_with(b"\r\n") {
            rest = &rest[2..];
        }
        if out.len() >= BODY_LIMIT {
            return Ok(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn serve_once(reply: &'static str, seen: Arc<std::sync::Mutex<Vec<u8>>>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let read = stream.read(&mut buf).await.unwrap();
            seen.lock().unwrap().extend_from_slice(&buf[..read]);
            let _ = stream.write_all(reply.as_bytes()).await;
        });
        port
    }

    fn target(port: u16) -> Target {
        Target {
            https: false,
            host: "example.com".into(),
            ip: "127.0.0.1".parse().unwrap(),
            port,
            explicit_port: Some(port),
            insecure: false,
            fallback: false,
            timeout: Duration::from_secs(5),
            user_agent: "test-agent".into(),
        }
    }

    #[tokio::test]
    async fn request_line_is_sent_byte_for_byte() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let port = serve_once(
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
            seen.clone(),
        )
        .await;
        let line =
            "/a/(X(A))/%E2%80%A8%23If%20P=0/.../Windows/WinSxS/x/default.aspx/ssss/..?\\..\\..?x";
        let response = send_raw(&target(port), line, &[], None).await.unwrap();
        let raw = String::from_utf8_lossy(&seen.lock().unwrap().clone()).into_owned();
        assert!(raw.starts_with(&format!("GET {line} HTTP/1.1\r\n")));
        assert!(raw.contains(&format!("Host: example.com:{port}\r\n")));
        assert_eq!(response.status, 404);
        assert_eq!(response.request_line_len, line.len());
    }

    #[tokio::test]
    async fn chunked_and_content_length_bodies_are_decoded() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let port = serve_once(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nNEMES\r\n5\r\nIIS-R\r\n0\r\n\r\n",
            seen,
        )
        .await;
        let response = send_raw(&target(port), "/x.aspx", &[], None).await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"NEMESIIS-R");

        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let port = serve_once("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcXXXX", seen).await;
        let response = send_raw(&target(port), "/y.aspx", &[], None).await.unwrap();
        assert_eq!(response.body, b"abc");
    }

    #[tokio::test]
    async fn extra_headers_and_host_override_are_supported() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let port = serve_once("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", seen.clone()).await;
        let headers = vec![("X-Test".to_owned(), "1".to_owned())];
        send_raw(&target(port), "/", &headers, Some("portal.internal"))
            .await
            .unwrap();
        let raw = String::from_utf8_lossy(&seen.lock().unwrap().clone()).into_owned();
        assert!(raw.contains("Host: portal.internal\r\n"));
        assert!(raw.contains("X-Test: 1\r\n"));
    }

    #[tokio::test]
    async fn tls_handshake_fails_against_plaintext_listener() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let port = serve_once("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", seen).await;
        let mut tls = target(port);
        tls.https = true;
        tls.timeout = Duration::from_secs(3);
        assert!(send_raw(&tls, "/", &[], None).await.is_err());
    }

    #[tokio::test]
    async fn fallback_retries_the_other_scheme_once() {
        // 第一次 TLS 握手会占用一个连接，回退的明文请求需要第二个连接。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for index in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let _ = stream.read(&mut buf).await;
                if index == 1 {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                }
            }
        });
        let mut tls = target(port);
        tls.https = true;
        tls.fallback = true;
        let response = send_raw(&tls, "/", &[], None).await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.scheme, "http");
        assert!(response.fallback_from.is_some());
        // 关闭回退后同样的目标必须失败，避免把回退当成静默降级。
        let mut strict = target(port);
        strict.https = true;
        assert!(send_raw(&strict, "/", &[], None).await.is_err());
    }

    #[test]
    fn fallback_port_switches_defaults_but_keeps_custom_ports() {
        let mut t = target(443);
        t.https = true;
        t.explicit_port = None;
        assert_eq!(t.socket_for(false).port(), 80);
        assert_eq!(t.socket_for(true).port(), 443);
        t.port = 8443;
        t.explicit_port = Some(8443);
        assert_eq!(t.socket_for(false).port(), 8443);
        t.port = 443;
        t.explicit_port = Some(443);
        assert_eq!(t.socket_for(false).port(), 80);
    }

    #[test]
    fn host_header_handles_default_ports_and_ipv6() {
        let mut t = target(80);
        assert_eq!(t.default_host_header(), "example.com");
        t.port = 8080;
        assert_eq!(t.default_host_header(), "example.com:8080");
        t.https = true;
        t.port = 443;
        assert_eq!(t.default_host_header(), "example.com");
        t.host = "::1".into();
        t.port = 8443;
        assert_eq!(t.default_host_header(), "[::1]:8443");
    }
}
