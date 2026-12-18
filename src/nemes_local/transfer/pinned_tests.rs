//! Exercise the older Windows path even when the runner supports the WinHTTP
//! option. Only these fixtures bypass address policy to pin the loopback IP.
use super::*;
use std::{net::TcpListener, thread};

const HOST: &str = "mirror.invalid";
const GET: &str = "/Package.cab?Signature=Fake%2BVal%2Fe+Q%3D";
const SOAP: &str = "/ClientWebService/Client.asmx";
const ACTION: &str =
    "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/GetConfig";

fn fixture(
    target: &'static str,
    range: Option<&'static str>,
    response: &'static str,
) -> (Prepared, thread::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let security = TransportSecurity {
        https: false,
        skip_certificate_check: false,
    };
    let soap = target == SOAP;
    let request = fallback_on_unsupported_pin(TransportError(PIN_OPERATION, 12009), || {
        fallback_request(HOST, port, target, "127.0.0.1", soap, security)
    })
    .unwrap();
    let server = thread::spawn(move || {
        let limit = Duration::from_secs(10);
        let deadline = Instant::now() + limit;
        listener.set_nonblocking(true).unwrap();
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("missing pinned request: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(limit)).unwrap();
        stream.set_write_timeout(Some(limit)).unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            assert!(headers.len() < 16384 && Instant::now() < deadline);
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            headers.push(byte[0]);
        }
        let request = String::from_utf8(headers).unwrap();
        let method = if soap { "POST" } else { "GET" };
        assert!(request.starts_with(&format!("{method} {target} HTTP/1.1\r\n")));
        let fields = request.to_ascii_lowercase();
        let values = |key: &str| {
            fields
                .lines()
                .filter_map(|line| line.strip_prefix(key).map(str::trim))
                .collect::<Vec<_>>()
        };
        assert_eq!(values("host:"), [format!("{HOST}:{port}")]);
        assert_eq!(values("accept-encoding:"), ["identity"]);
        assert_eq!(values("range:"), range.into_iter().collect::<Vec<_>>());
        assert!(!fields.contains("authorization:") && !fields.contains("cookie:"));
        if soap {
            assert_eq!(values("content-length:"), ["4"]);
            assert!(request.contains(&format!("\"{ACTION}\"")));
            let mut xml = [0; 4];
            stream.read_exact(&mut xml).unwrap();
            assert_eq!(&xml, b"<x/>");
        }
        stream.write_all(response.as_bytes()).unwrap();
    });
    (request, server)
}

#[test]
fn pinned_get_resumes_at_the_received_offset_with_original_host_and_escapes() {
    let mut file = tempfile::tempfile().unwrap();
    let mut servers = Vec::new();
    let mut progress = Recovery::default();
    receive_checked(&mut file, None, 8, &mut None, &mut progress, || {
        let (request, server) = match servers.len() {
            0 => fixture(
                GET,
                None,
                "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nhead",
            ),
            1 => fixture(
                GET,
                Some("bytes=4-7"),
                concat!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-7/8\r\n",
                    "Transfer-Encoding: chunked\r\n\r\n2\r\nta\r\n2\r\nil\r\n0\r\n\r\n"
                ),
            ),
            _ => panic!("unexpected GET"),
        };
        servers.push(server);
        Ok(request)
    })
    .unwrap();
    for task in servers {
        task.join().unwrap();
    }
    assert_eq!((progress.attempts, progress.ranges), (2, 1));
    file.rewind().unwrap();
    let mut body = Vec::new();
    file.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"headtail");
}

#[test]
fn pinned_get_keeps_first_large_range_and_never_follows_or_reports_redirect_urls() {
    let (request, server) = fixture(
        GET,
        Some("bytes=0-8388607"),
        concat!(
            "HTTP/1.1 302 FakeSignature\r\nLocation: /other?Signature=Fake\r\n",
            "Content-Length: 0\r\n\r\n"
        ),
    );
    let mut file = tempfile::tempfile().unwrap();
    let mut message = None;
    let mut once = Some(request);
    let error = receive_checked(
        &mut file,
        None,
        910_801_781,
        &mut message,
        &mut Recovery::default(),
        || Ok(once.take().expect("unexpected retry")),
    )
    .unwrap_err();
    server.join().unwrap();
    assert_eq!(error.detail(910_801_781)["NativeCode"], 302);
    assert!(matches!(
        message.as_deref(),
        Some("HTTP/1.1 302" | "HTTP 302")
    ));
    assert_eq!(saved_length(&mut file).unwrap(), 0);
}

#[test]
fn pinned_get_rejects_ambiguous_framing_before_writing() {
    for response in [
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\ncontent-length: 4\r\n\r\noops",
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n4\r\noops\r\n0\r\n\r\n",
    ] {
        let (request, server) = fixture(GET, None, response);
        let mut file = tempfile::tempfile().unwrap();
        let mut once = Some(request);
        let result = receive_checked(
            &mut file,
            None,
            4,
            &mut None,
            &mut Recovery::default(),
            || Ok(once.take().expect("unexpected retry")),
        );
        server.join().unwrap();
        assert!(result.is_err());
        assert_eq!(saved_length(&mut file).unwrap(), 0);
    }
}

#[test]
fn pinned_soap_carries_get_config_action_and_reads_chunked_xml() {
    let (mut prepared, server) = fixture(
        SOAP,
        None,
        concat!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "2\r\n<y\r\n2\r\n/>\r\n0\r\n\r\n"
        ),
    );
    let started = Instant::now();
    send(&mut prepared, &soap_headers(SOAP, ACTION).unwrap(), b"<x/>").unwrap();
    response_status(&mut prepared, true, None, started).unwrap();
    let mut body = Vec::new();
    receive_body(&mut prepared.request, Response::Soap, &mut body, started).unwrap();
    server.join().unwrap();
    assert_eq!(body, b"<y/>");
}
