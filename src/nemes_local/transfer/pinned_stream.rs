//! For Windows without WINHTTP_OPTION_RESOLUTION_HOSTNAME. The caller applies
//! address policy once. Only the selected IPv4 address reaches the socket.
use super::{
    HttpResult, PACKAGE_TIMEOUT_MS, SOAP_TIMEOUT_MS, TIMEOUT_MS, TransportError, TransportSecurity,
};
use schannel::{
    RawPointer,
    schannel_cred::{Direction, Protocol, SchannelCred},
    tls_stream::{Builder, CertValidationResult, HandshakeError, TlsStream},
};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        CERT_E_CHAINING, CERT_E_CN_NO_MATCH, CERT_E_EXPIRED, CERT_E_UNTRUSTEDROOT,
        CERT_E_WRONG_USAGE, ERROR_INVALID_DATA,
    },
    Security::Cryptography::*,
};

const CONNECT_TIMEOUT: Duration = Duration::from_millis(TIMEOUT_MS as u64);
const SOCKET_TIMEOUT: u32 = 10060; // WSAETIMEDOUT

fn failure(stage: &'static str, err: io::Error) -> TransportError {
    let native = match err.raw_os_error() {
        Some(code) => code as u32,
        None if matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) =>
        {
            SOCKET_TIMEOUT
        }
        None => ERROR_INVALID_DATA,
    };
    TransportError(stage, native)
}

// Only the four categories allowed by the existing WSUS opt-in. An SSL
// policy error reports one failure even if a chain also has a revoked or
// invalid signature. Examine the remaining trust flags before accepting it.
fn permitted_issue(status: i32) -> bool {
    matches!(
        status,
        CERT_E_UNTRUSTEDROOT
            | CERT_E_CHAINING
            | CERT_E_CN_NO_MATCH
            | CERT_E_EXPIRED
            | CERT_E_WRONG_USAGE
    )
}

fn permitted_chain(errors: u32) -> bool {
    // Match schannel's cache-only revocation policy for unavailable status.
    // Revocation, weak signatures and explicit distrust remain fatal.
    let allowed = CERT_TRUST_IS_UNTRUSTED_ROOT
        | CERT_TRUST_IS_PARTIAL_CHAIN
        | CERT_TRUST_IS_NOT_TIME_VALID
        | CERT_TRUST_IS_NOT_VALID_FOR_USAGE
        | CERT_TRUST_REVOCATION_STATUS_UNKNOWN
        | CERT_TRUST_IS_OFFLINE_REVOCATION;
    errors & !allowed == 0
}

fn wsus_certificate(result: CertValidationResult) -> io::Result<()> {
    let Err(error) = result.result() else {
        return Ok(());
    };
    if !error.raw_os_error().is_some_and(permitted_issue) {
        return Err(error);
    }
    let Some(leaf) = result.chain().and_then(|chain| chain.get(0)) else {
        return Err(error);
    };
    let params = CERT_CHAIN_PARA {
        cbSize: size_of::<CERT_CHAIN_PARA>() as u32,
        ..Default::default()
    };
    let flags = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
        | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE
        | CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY
        | CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
    let mut chain = null_mut();
    // SAFETY: leaf owns a duplicated CERT_CONTEXT for the duration of this
    // synchronous call. Release the returned chain exactly once after reading.
    let errors = unsafe {
        let cert = leaf.as_ptr().cast::<CERT_CONTEXT>();
        if CertGetCertificateChain(
            null_mut(),
            cert,
            null(),
            (*cert).hCertStore,
            &params,
            flags,
            null(),
            &mut chain,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let errors = (*chain).TrustStatus.dwErrorStatus;
        CertFreeCertificateChain(chain);
        errors
    };
    if permitted_chain(errors) {
        Ok(())
    } else {
        Err(error)
    }
}

// Limit the whole TLS handshake, including its multiple reads and writes.
struct Socket {
    tcp: TcpStream,
    handshake: Option<Instant>,
}

impl Socket {
    fn remaining(end: Instant) -> io::Result<Duration> {
        end.checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(end) = self.handshake {
            self.tcp.set_read_timeout(Some(Self::remaining(end)?))?;
        }
        self.tcp.read(buf)
    }
}

impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(end) = self.handshake {
            self.tcp.set_write_timeout(Some(Self::remaining(end)?))?;
        }
        self.tcp.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

enum Channel {
    Plain(TcpStream),
    Tls(Box<TlsStream<Socket>>),
}

pub(super) struct Stream(Channel);

impl Stream {
    fn tcp(&self) -> &TcpStream {
        match &self.0 {
            Channel::Plain(socket) => socket,
            Channel::Tls(stream) => &stream.get_ref().tcp,
        }
    }

    pub(super) fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.tcp().set_read_timeout(Some(timeout))
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match &mut self.0 {
            Channel::Plain(stream) => stream.read(buf),
            Channel::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.0 {
            Channel::Plain(stream) => stream.write(buf),
            Channel::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.0 {
            Channel::Plain(stream) => stream.flush(),
            Channel::Tls(stream) => stream.flush(),
        }
    }
}

pub(super) fn connect(
    ip: Ipv4Addr,
    port: u16,
    host: &str,
    security: TransportSecurity,
    soap: bool,
) -> HttpResult<Stream> {
    if host.is_empty() || host.contains('\0') || port == 0 {
        return Err(TransportError("AddressPolicy", 0));
    }
    let address = SocketAddr::from((ip, port));
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let tcp = TcpStream::connect_timeout(&address, CONNECT_TIMEOUT)
        .map_err(|e| failure("PinnedConnect", e))?;
    let stream = if security.https {
        // No client certificate is supplied. Schannel uses NO_DEFAULT_CREDS.
        // The original DNS name drives both SNI and SSL certificate policy.
        let cred = SchannelCred::builder()
            .enabled_protocols(&[Protocol::Tls12, Protocol::Tls13])
            .acquire(Direction::Outbound)
            // Server 2016/2019 may reject the TLS 1.3 bit. Retry local
            // credential setup only. Never replay a failed TLS handshake.
            .or_else(|_| {
                SchannelCred::builder()
                    .enabled_protocols(&[Protocol::Tls12])
                    .acquire(Direction::Outbound)
            })
            .map_err(|e| failure("PinnedTls", e))?;
        let mut builder = Builder::new();
        builder.domain(host);
        if security.skip_certificate_check {
            builder.verify_callback(wsus_certificate);
        }
        let socket = Socket {
            tcp,
            handshake: Some(deadline),
        };
        let mut tls = builder.connect(cred, socket).map_err(|e| match e {
            HandshakeError::Failure(e) => failure("PinnedTls", e),
            HandshakeError::Interrupted(_) => TransportError("PinnedTls", SOCKET_TIMEOUT),
        })?;
        Socket::remaining(deadline).map_err(|e| failure("PinnedTls", e))?;
        tls.get_mut().handshake = None;
        Stream(Channel::Tls(Box::new(tls)))
    } else {
        Stream(Channel::Plain(tcp))
    };
    let receive_ms = if soap {
        SOAP_TIMEOUT_MS
    } else {
        PACKAGE_TIMEOUT_MS
    };
    stream
        .tcp()
        .set_write_timeout(Some(CONNECT_TIMEOUT))
        .and_then(|_| stream.set_read_timeout(Duration::from_millis(receive_ms as u64)))
        .map_err(|e| failure("PinnedTimeout", e))?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};
    use windows_sys::Win32::Foundation::{CERT_E_REVOKED, TRUST_E_EXPLICIT_DISTRUST};

    const HOST: &str = "updates.example.test";

    fn https(skip_certificate_check: bool) -> TransportSecurity {
        TransportSecurity {
            https: true,
            skip_certificate_check,
        }
    }

    #[test]
    fn wsus_exceptions_are_limited_even_for_multiple_certificate_errors() {
        for error in [CERT_E_REVOKED, TRUST_E_EXPLICIT_DISTRUST, -1] {
            assert!(!permitted_issue(error));
        }
        assert!(permitted_issue(CERT_E_UNTRUSTEDROOT));
        let allowed = CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_NOT_TIME_VALID;
        assert!(permitted_chain(allowed));
        for disallowed in [
            CERT_TRUST_IS_REVOKED,
            CERT_TRUST_IS_EXPLICIT_DISTRUST,
            CERT_TRUST_HAS_WEAK_SIGNATURE,
            CERT_TRUST_IS_NOT_SIGNATURE_VALID,
        ] {
            assert!(!permitted_chain(allowed | disallowed));
        }
    }

    #[test]
    fn plaintext_listener_receives_tls_client_hello_and_never_http() {
        for skip in [false, true] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut record = [0; 5];
                socket.read_exact(&mut record).unwrap();
                assert_eq!(record[0], 22); // TLS handshake
                let mut hello = vec![0; u16::from_be_bytes([record[3], record[4]]) as usize];
                socket.read_exact(&mut hello).unwrap();
                assert_eq!(hello[0], 1); // ClientHello
                assert!(hello.windows(HOST.len()).any(|v| v == HOST.as_bytes()));
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
            });
            let result = connect(Ipv4Addr::LOCALHOST, port, HOST, https(skip), false);
            server.join().unwrap();
            assert!(matches!(result, Err(TransportError("PinnedTls", code)) if code != 0));
        }
    }

    #[test]
    #[ignore = "requires a loopback TLS server with a disposable, untrusted self-signed certificate"]
    fn pinned_tls_loopback() {
        let port = std::env::var("NEMES_PINNED_TLS_TEST_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let request = |skip| connect(Ipv4Addr::LOCALHOST, port, HOST, https(skip), true);
        assert!(matches!(request(false), Err(TransportError("PinnedTls", code)) if code != 0));
        let mut wsus = request(true).unwrap();
        wsus.write_all(b"ping").unwrap();
        wsus.flush().unwrap();
        let mut reply = [0; 4];
        wsus.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"pong");
    }
}
