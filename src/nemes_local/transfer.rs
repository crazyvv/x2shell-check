//! HTTPS transport for the configured intranet WSUS server.
//! No proxy discovery, executable invocation, certificate downloads by WinTrust
//! or updates to servicing policy. Do not include transport errors in reports.

use super::{downloads::parse_url, safe_path};
use sha2::{Digest, Sha256};
use std::{
    ffi::c_void,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, Write},
    net::Ipv4Addr,
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Foundation::{GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE},
        Networking::WinHttp::*,
        Security::{Cryptography::*, WinTrust::*},
        Storage::FileSystem::*,
    },
    core::w,
};

type Outcome<T> = Result<T, &'static str>;
const FAILED: &str = "FAILED";
const HASH_ERROR: &str = "HASH_ERROR";
const MAX_SIZE: u64 = 8 << 30;
const TIMEOUT_MS: i32 = 30_000;
const DEADLINE: Duration = Duration::from_secs(20 * 60);

const MAX_SOAP: u64 = 4 << 20;

fn valid_address(host: &str, pinned_ip: &str) -> bool {
    // Never override a literal address. A name is for Host and TLS only.
    match host.parse::<Ipv4Addr>() {
        Ok(ip) => pinned_ip.is_empty() && ip.is_private(),
        Err(_) => {
            !host.is_empty()
                && host.len() <= 253
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
                && pinned_ip
                    .parse::<Ipv4Addr>()
                    .is_ok_and(|ip| ip.is_private())
        }
    }
}

#[derive(Clone, Copy)]
struct Expected<'a> {
    sha1: &'a str,
    sha256: &'a str,
    size: u64,
}

impl Expected<'_> {
    fn filename(self) -> Option<String> {
        if self.size > MAX_SIZE || (self.sha1.is_empty() && self.sha256.is_empty()) {
            return None;
        }
        for (digest, len) in [(self.sha1, 40), (self.sha256, 64)] {
            if !digest.is_empty()
                && (digest.len() != len || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return None;
            }
        }
        let digest = if self.sha256.is_empty() {
            self.sha1
        } else {
            self.sha256
        };
        Some(format!("{}.msu", digest.to_ascii_uppercase()))
    }
}

pub(super) fn fetch(
    dir: &Path,
    url: &str,
    sha1: &str,
    sha256: &str,
    size: u64,
    pinned_ip: &str,
) -> (&'static str, String, String) {
    let failed = (FAILED, String::new(), String::new());
    let expected = Expected { sha1, sha256, size };
    // Reuse the planner's parser. Never pass the entire URL to a second parser.
    let (Some((host, port, path)), Some(name)) = (parse_url(url), expected.filename()) else {
        return failed;
    };
    if !valid_address(host, pinned_ip) || port == 0 {
        return failed;
    }
    match acquire(dir, &name, expected, |file| {
        let started = Instant::now();
        let prepared = prepare(host, port, path, pinned_ip, false)?;
        send(&prepared.request, None)?;
        receive(&prepared.request, Response::Package(size), file, started)
    }) {
        Ok((state, measured)) => (state, name, measured),
        Err(state) => (state, String::new(), String::new()),
    }
}

fn acquire(
    dir: &Path,
    name: &str,
    expected: Expected<'_>,
    receive: impl FnOnce(&mut File) -> Outcome<()>,
) -> Outcome<(&'static str, String)> {
    // Create only the leaf under the administrator-provisioned directory.
    let dir = safe_path(dir, true).map_err(|_| FAILED)?;
    match fs::create_dir(&dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(FAILED),
        _ => {}
    }
    let dir = safe_path(&dir, false).map_err(|_| FAILED)?;
    // Deny deletion/rename of the directory while its children are in use.
    let guard = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&dir)
        .map_err(|_| FAILED)?;
    check_handle(&guard, true)?;

    let target = safe_path(&dir.join(name), true).map_err(|_| FAILED)?;
    match OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&target)
    {
        Ok(mut file) => {
            let measured = verify(&mut file, &target, expected)?;
            return Ok(("CACHED", measured));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(FAILED),
    }

    let path = dir.join(format!(".{:032x}.partial.msu", rand::random::<u128>()));
    let mut temp = Staged::create(&path)?;
    receive(&mut temp.file)?;
    temp.file.sync_all().map_err(|_| FAILED)?;
    // Validate the bytes on disk, through the original open handle.
    let measured = verify(&mut temp.file, &path, expected)?;
    temp.publish(&target)?;
    Ok(("VERIFIED", measured))
}

fn check_handle(file: &File, directory: bool) -> Outcome<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file is open and info is a writable native structure.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        || (!directory && info.nNumberOfLinks != 1)
    {
        return Err(FAILED);
    }
    Ok(())
}

// SHA-1 is a legacy WSUS file identifier, never a substitute for the
// Microsoft signature. Measure SHA-256 even if WSUS only supplies SHA-1.
struct WsusSha1 {
    alg: BCRYPT_ALG_HANDLE,
    hash: BCRYPT_HASH_HANDLE,
}

impl WsusSha1 {
    fn new() -> Outcome<Self> {
        let mut state = Self {
            alg: null_mut(),
            hash: null_mut(),
        };
        // SAFETY: Windows allocates the hash object. The provider remains open
        // until after the hash handle is destroyed, including on the error path.
        unsafe {
            if BCryptOpenAlgorithmProvider(&mut state.alg, BCRYPT_SHA1_ALGORITHM, null(), 0) < 0
                || BCryptCreateHash(state.alg, &mut state.hash, null_mut(), 0, null(), 0, 0) < 0
            {
                return Err(FAILED);
            }
        }
        Ok(state)
    }
    fn update(&mut self, bytes: &[u8]) -> Outcome<()> {
        // SAFETY: bytes is one bounded, live chunk, consumed synchronously.
        if unsafe { BCryptHashData(self.hash, bytes.as_ptr(), bytes.len() as u32, 0) } < 0 {
            return Err(FAILED);
        }
        Ok(())
    }
    fn finish(self) -> Outcome<String> {
        let mut value = [0u8; 20];
        // SAFETY: SHA-1 has an exact 20-byte result.
        if unsafe { BCryptFinishHash(self.hash, value.as_mut_ptr(), value.len() as u32, 0) } < 0 {
            return Err(FAILED);
        }
        Ok(hex::encode_upper(value))
    }
}
impl Drop for WsusSha1 {
    fn drop(&mut self) {
        // SAFETY: only initialized handles owned by this instance are closed.
        unsafe {
            if !self.hash.is_null() {
                BCryptDestroyHash(self.hash);
            }
            if !self.alg.is_null() {
                BCryptCloseAlgorithmProvider(self.alg, 0);
            }
        }
    }
}

fn check_digests(source: &mut impl Read, expected: Expected<'_>) -> Outcome<String> {
    let mut sha1 = (!expected.sha1.is_empty())
        .then(WsusSha1::new)
        .transpose()?;
    let mut sha256 = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut length = 0;
    loop {
        let n = source.read(&mut buf).map_err(|_| FAILED)?;
        if n == 0 {
            break;
        }
        length += n as u64;
        if length > MAX_SIZE {
            return Err(HASH_ERROR);
        }
        sha256.update(&buf[..n]);
        if let Some(hash) = sha1.as_mut() {
            hash.update(&buf[..n])?;
        }
    }
    let measured = hex::encode_upper(sha256.finalize());
    if length == 0
        || (expected.size != 0 && length != expected.size)
        || (!expected.sha256.is_empty() && !measured.eq_ignore_ascii_case(expected.sha256))
        || (expected.sha1.is_empty() && expected.sha256.is_empty())
    {
        return Err(HASH_ERROR);
    }
    if let Some(hash) = sha1
        && !hash.finish()?.eq_ignore_ascii_case(expected.sha1)
    {
        return Err(HASH_ERROR);
    }
    Ok(measured)
}

fn verify(file: &mut File, path: &Path, expected: Expected<'_>) -> Outcome<String> {
    check_handle(file, false)?;
    let length = file.metadata().map_err(|_| FAILED)?.len();
    if !(1..=MAX_SIZE).contains(&length) || (expected.size != 0 && length != expected.size) {
        return Err(HASH_ERROR);
    }
    file.rewind().map_err(|_| FAILED)?;
    let measured = check_digests(file, expected)?;
    file.rewind().map_err(|_| FAILED)?;
    if !microsoft_signed(file, path) {
        return Err("SIGNATURE_ERROR");
    }
    // Reject signed executables renamed to .msu. Legacy packages use a
    // cabinet, whereas recent cumulative updates can use a WIM container.
    file.rewind().map_err(|_| FAILED)?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic).map_err(|_| FAILED)?;
    if !package_header(&magic) {
        return Err(FAILED);
    }
    Ok(measured)
}

fn package_header(magic: &[u8; 8]) -> bool {
    magic.starts_with(b"MSCF") || magic == b"MSWIM\0\0\0"
}

// Both publication and cleanup act on the handle that was opened with
// CREATE_NEW. No pathname-based replacement, deletion or copying is used.
struct Staged {
    file: File,
    published: bool,
}

impl Staged {
    fn create(path: &Path) -> Outcome<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ)
            .open(path)
            .map_err(|_| FAILED)?;
        Ok(Self {
            file,
            published: false,
        })
    }

    fn publish(mut self, target: &Path) -> Outcome<()> {
        let name: Vec<u16> = target.as_os_str().encode_wide().collect();
        // FILE_RENAME_INFO has a flexible UTF-16 tail. Allocate aligned storage.
        let bytes = name.len() * size_of::<u16>();
        let length = size_of::<FILE_RENAME_INFO>() + bytes;
        let mut buf = vec![0usize; length.div_ceil(size_of::<usize>())];
        let rename = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: the aligned, zeroed allocation covers the header, file name
        // and a NUL. ReplaceIfExists remains false. Windows copies it synchronously.
        let ok = unsafe {
            (*rename).FileNameLength = bytes as u32;
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                (&raw mut (*rename).FileName).cast::<u16>(),
                name.len(),
            );
            SetFileInformationByHandle(
                self.file.as_raw_handle(),
                FileRenameInfo,
                rename.cast(),
                length as u32,
            )
        };
        if ok == 0 {
            return Err(FAILED);
        }
        self.published = true;
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.published {
            let info = FILE_DISPOSITION_INFO { DeleteFile: true };
            // SAFETY: DELETE access was requested at creation. Only the
            // still-open staging file is marked for removal when closed.
            unsafe {
                SetFileInformationByHandle(
                    self.file.as_raw_handle(),
                    FileDispositionInfo,
                    (&raw const info).cast(),
                    size_of::<FILE_DISPOSITION_INFO>() as u32,
                );
            }
        }
    }
}

fn microsoft_signed(file: &File, path: &Path) -> bool {
    let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut source = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        // WINTRUST_FILE_INFO requires at least read access. Pass the open
        // GENERIC_READ handle directly, including for a newly written file.
        hFile: file.as_raw_handle(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut source },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: the path, handle and all WinTrust inputs live until CLOSE. The
    // signer and chain are borrowed from this exact verification, never from
    // an independent query that could return another embedded certificate.
    unsafe {
        let valid = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut data).cast()) == 0
            && !data.hWVTStateData.is_null()
            && microsoft_publisher(&data);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut data).cast());
        valid
    }
}

// SAFETY: data must hold a successful WinTrust state that has not yet been closed.
unsafe fn microsoft_publisher(data: &WINTRUST_DATA) -> bool {
    // SAFETY: state is valid for this call. Check every optional provider pointer.
    unsafe {
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        if provider.is_null() {
            return false;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if signer.is_null()
            || (*signer).cbStruct < size_of::<CRYPT_PROVIDER_SGNR>() as u32
            || (*signer).dwError != 0
            || (*signer).pChainContext.is_null()
        {
            return false;
        }
        let policy = CERT_CHAIN_POLICY_PARA {
            cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
            dwFlags: MICROSOFT_ROOT_CERT_CHAIN_POLICY_DISABLE_FLIGHT_ROOT_FLAG,
            ..Default::default()
        };
        let mut status = CERT_CHAIN_POLICY_STATUS {
            cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
            ..Default::default()
        };
        if CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_MICROSOFT_ROOT,
            (*signer).pChainContext,
            &policy,
            &mut status,
        ) == 0
            || status.dwError != 0
        {
            return false;
        }
        // Microsoft also provides signing services for other publishers.
        let cert = WTHelperGetProvCertFromChain(signer, 0);
        if cert.is_null() || (*cert).pCert.is_null() {
            return false;
        }
        let mut name = [0u16; 128];
        let count = CertGetNameStringW(
            (*cert).pCert,
            CERT_NAME_ATTR_TYPE,
            0,
            szOID_ORGANIZATION_NAME.cast(),
            name.as_mut_ptr(),
            name.len() as u32,
        ) as usize;
        (2..=name.len()).contains(&count)
            && String::from_utf16_lossy(&name[..count - 1])
                .eq_ignore_ascii_case("Microsoft Corporation")
    }
}

struct Http(*mut c_void);

impl Http {
    fn new(handle: *mut c_void) -> Outcome<Self> {
        if handle.is_null() {
            Err(FAILED)
        } else {
            Ok(Self(handle))
        }
    }

    fn option(&self, key: u32, value: u32) -> Outcome<()> {
        // SAFETY: all options used below take a single DWORD, copied synchronously.
        if unsafe {
            WinHttpSetOption(
                self.0,
                key,
                (&raw const value).cast(),
                size_of::<u32>() as u32,
            )
        } == 0
        {
            return Err(FAILED);
        }
        Ok(())
    }
}

impl Drop for Http {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns one successful synchronous WinHTTP handle.
        unsafe {
            WinHttpCloseHandle(self.0);
        }
    }
}

// Fields drop in order, child request before the connection and session.
struct Prepared {
    request: Http,
    _connection: Http,
    _session: Http,
}

fn prepare(host: &str, port: u16, path: &str, pinned_ip: &str, soap: bool) -> Outcome<Prepared> {
    if !valid_address(host, pinned_ip) || port == 0 {
        return Err(FAILED);
    }
    let host: Vec<_> = host.encode_utf16().chain([0]).collect();
    let path: Vec<_> = path.encode_utf16().chain([0]).collect();
    // SAFETY: all strings are NUL terminated, no asynchronous callbacks are
    // enabled and parent handles outlive their child requests.
    unsafe {
        let session = Http::new(WinHttpOpen(
            w!("NemesIIS"),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            null(),
            null(),
            0,
        ))?;
        if WinHttpSetTimeouts(session.0, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS) == 0 {
            return Err(FAILED);
        }
        session.option(WINHTTP_OPTION_CONNECT_RETRIES, 1)?;
        session.option(WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, 32 * 1024)?;
        session.option(WINHTTP_OPTION_MAX_CONNS_PER_SERVER, 1)?;
        // Older servers may not support the TLS 1.3 protocol flag.
        session
            .option(
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
            )
            .or_else(|_| {
                session.option(
                    WINHTTP_OPTION_SECURE_PROTOCOLS,
                    WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2,
                )
            })?;
        let connection = Http::new(WinHttpConnect(session.0, host.as_ptr(), port, 0))?;
        let request = Http::new(WinHttpOpenRequest(
            connection.0,
            if soap { w!("POST") } else { w!("GET") },
            path.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        ))?;
        request.option(
            WINHTTP_OPTION_DISABLE_FEATURE,
            WINHTTP_DISABLE_COOKIES
                | WINHTTP_DISABLE_REDIRECTS
                | WINHTTP_DISABLE_AUTHENTICATION
                | WINHTTP_DISABLE_KEEP_ALIVE,
        )?;
        request.option(
            WINHTTP_OPTION_AUTOLOGON_POLICY,
            WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
        )?;
        if !pinned_ip.is_empty() {
            // Preserve the original TLS/Host name. On older WinHTTP versions
            // this option fails and we close WITHOUT sending or trying DNS.
            let ip: Vec<_> = pinned_ip.encode_utf16().chain([0]).collect();
            if WinHttpSetOption(
                request.0,
                WINHTTP_OPTION_RESOLUTION_HOSTNAME,
                ip.as_ptr().cast(),
                size_of_val(ip.as_slice()) as u32,
            ) == 0
            {
                return Err(FAILED);
            }
        }
        Ok(Prepared {
            request,
            _connection: connection,
            _session: session,
        })
    }
}

fn header(request: &Http, query: u32, index: &mut u32) -> Outcome<Option<String>> {
    // Only status, decimal length and a short encoding token are accepted.
    let mut value = [0u16; 32];
    let mut length = size_of_val(&value) as u32;
    // SAFETY: the request is live, the UTF-16 buffer size is in bytes, and
    // WinHTTP writes the size excluding the terminating NUL on success.
    unsafe {
        if WinHttpQueryHeaders(
            request.0,
            query,
            null(),
            value.as_mut_ptr().cast(),
            &mut length,
            index,
        ) == 0
        {
            return if GetLastError() == ERROR_WINHTTP_HEADER_NOT_FOUND {
                Ok(None)
            } else {
                Err(FAILED)
            };
        }
    }
    String::from_utf16(&value[..length as usize / 2])
        .map(Some)
        .map_err(|_| FAILED)
}

fn check_status(status: &str) -> Outcome<()> {
    match status {
        "200" => Ok(()),
        "404" | "410" => Err("MISSING"),
        _ => Err(FAILED),
    }
}

fn soap_headers(path: &str, action: &str) -> Outcome<Vec<u16>> {
    // Keep the transport restricted to the four read-only MS-WUSP operations.
    let operation = action
        .strip_prefix("http://www.microsoft.com/SoftwareDistribution/Server/")
        .ok_or(FAILED)?;
    if !matches!(
        (path, operation),
        (
            "/ClientWebService/Client.asmx",
            "ClientWebService/GetConfig"
                | "ClientWebService/GetCookie"
                | "ClientWebService/GetFileLocations"
        ) | (
            "/SimpleAuthWebService/SimpleAuth.asmx",
            "SimpleAuthWebService/GetAuthorizationCookie"
        )
    ) {
        return Err(FAILED);
    }
    Ok(format!("Content-Type: text/xml; charset=utf-8\r\nSOAPAction: \"{action}\"\r\nAccept-Encoding: identity\r\n").encode_utf16().collect())
}

pub(super) fn post(
    host: &str,
    port: u16,
    pinned_ip: &str,
    path: &str,
    soap_action: &str,
    xml: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let run = || -> Outcome<Vec<u8>> {
        if xml.is_empty() || xml.len() as u64 > MAX_SOAP {
            return Err(FAILED);
        }
        let headers = soap_headers(path, soap_action)?;
        let started = Instant::now();
        let prepared = prepare(host, port, path, pinned_ip, true)?;
        send(&prepared.request, Some((&headers, xml)))?;
        let mut output = Vec::new();
        receive(&prepared.request, Response::Soap, &mut output, started)?;
        Ok(output)
    };
    run().map_err(|_| anyhow::anyhow!("WSUS metadata request failed"))
}

fn send(request: &Http, soap: Option<(&[u16], &[u8])>) -> Outcome<()> {
    let (headers, length, body, size) = match soap {
        Some((headers, body)) => (
            headers.as_ptr(),
            headers.len() as u32,
            body.as_ptr().cast(),
            body.len() as u32,
        ),
        None => (null(), 0, null(), 0),
    };
    // SAFETY: the request, headers (code units) and body (bytes) remain live
    // until WinHttpReceiveResponse completes. All operations are synchronous.
    unsafe {
        if WinHttpSendRequest(request.0, headers, length, body, size, size, 0) == 0
            || WinHttpReceiveResponse(request.0, null_mut()) == 0
        {
            return Err(FAILED);
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Response {
    Soap,
    Package(u64), // Zero when WSUS does not specify the size.
}

impl Response {
    fn length(self, cl: Option<&str>, transfer: Option<&str>) -> Outcome<Option<u64>> {
        if let Some(encoding) = transfer {
            // WinHTTP removes chunk framing. Only SOAP may be chunked.
            return if matches!(self, Self::Soap)
                && cl.is_none()
                && encoding.eq_ignore_ascii_case("chunked")
            {
                Ok(None)
            } else {
                Err(FAILED)
            };
        }
        let value = cl.ok_or(FAILED)?;
        if !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(FAILED);
        }
        let n = value.parse::<u64>().map_err(|_| FAILED)?;
        match self {
            Self::Soap if (1..=MAX_SOAP).contains(&n) => Ok(Some(n)),
            Self::Package(size) if (1..=MAX_SIZE).contains(&n) => {
                if size != 0 && n != size {
                    Err(HASH_ERROR)
                } else {
                    Ok(Some(n))
                }
            }
            _ => Err(FAILED),
        }
    }

    fn mismatch(self) -> &'static str {
        match self {
            Self::Soap => FAILED,
            Self::Package(_) => HASH_ERROR,
        }
    }
}

fn single_header(request: &Http, query: u32) -> Outcome<Option<String>> {
    let mut index = 0;
    let value = header(request, query, &mut index)?;
    if value.is_some() && header(request, query, &mut index)?.is_some() {
        return Err(FAILED);
    }
    Ok(value)
}

fn receive(
    request: &Http,
    kind: Response,
    output: &mut impl Write,
    started: Instant,
) -> Outcome<()> {
    let status = header(request, WINHTTP_QUERY_STATUS_CODE, &mut 0)?.ok_or(FAILED)?;
    check_status(&status)?;
    if header(request, WINHTTP_QUERY_CONTENT_ENCODING, &mut 0)?.is_some()
        || header(request, WINHTTP_QUERY_CONTENT_RANGE, &mut 0)?.is_some()
    {
        return Err(FAILED);
    }
    let length = kind.length(
        single_header(request, WINHTTP_QUERY_CONTENT_LENGTH)?.as_deref(),
        single_header(request, WINHTTP_QUERY_TRANSFER_ENCODING)?.as_deref(),
    )?;
    let deadline = match kind {
        Response::Soap => Duration::from_secs(30),
        Response::Package(_) => DEADLINE,
    };
    let mut remaining = length.unwrap_or(MAX_SOAP);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let mut count = 0;
        // SAFETY: each read is synchronous and bounded by the live buffer.
        if started.elapsed() >= deadline
            || unsafe {
                WinHttpReadData(
                    request.0,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut count,
                )
            } == 0
            || started.elapsed() >= deadline
        {
            return Err(FAILED);
        }
        if count == 0 {
            return match length {
                Some(_) if remaining != 0 => Err(kind.mismatch()),
                None if remaining == MAX_SOAP => Err(FAILED),
                _ => Ok(()),
            };
        }
        remaining = remaining
            .checked_sub(u64::from(count))
            .ok_or(kind.mismatch())?;
        output
            .write_all(&buf[..count as usize])
            .map_err(|_| FAILED)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // All fixtures stay local. A transfer on a cache hit would be a test failure.
    const URL: &str =
        "https://10.1.2.3:8531/Content/AB/01020304050607080910111213141516171819AB.msu";

    #[test]
    fn reject_bad_request_before_creating_packages() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Packages");
        let hash = "AB".repeat(32);
        for (url, digest, size) in [
            ("https://127.0.0.1/update.msu", hash.as_str(), 1),
            ("https://192.0.2.1/update.msu", hash.as_str(), 1),
            (URL, "../invalid", 1),
            (URL, "", 0),
            (URL, &hash, MAX_SIZE + 1),
        ] {
            assert_eq!(
                fetch(&dir, url, "", digest, size, ""),
                (FAILED, String::new(), String::new())
            );
        }
        for (url, pin) in [
            ("https://updates.example.test/patch.msu", ""),
            ("https://updates.example.test/patch.msu", "127.0.0.1"),
            ("https://updates.example.test/patch.msu", "192.0.2.1"),
            ("https://updates.example.test/patch.msu", "10.0.0.01"),
            (URL, "10.1.2.4"),
        ] {
            assert_eq!(
                fetch(&dir, url, "", &hash, 1, pin),
                (FAILED, String::new(), String::new())
            );
        }
        assert!(!dir.exists());
    }

    #[test]
    fn cabinet_and_large_wim_packages_use_distinct_headers() {
        assert!(package_header(b"MSCF\0\0\0\0"));
        assert!(package_header(b"MSWIM\0\0\0"));
        assert!(!package_header(b"MSWIM123"));
        assert!(!package_header(b"MZ\0\0\0\0\0\0"));
        for size in [4_294_967_295u64, 4_294_967_296, 4_806_205_167, MAX_SIZE] {
            assert_eq!(
                Response::Package(size).length(Some(&size.to_string()), None),
                Ok(Some(size))
            );
        }
    }

    #[test]
    fn wsus_catalog_sha1_is_checked_alongside_sha256() {
        let sha1 = "a9993e364706816aba3e25717850c26c9cd0d89d";
        let sha256 = hex::encode_upper(Sha256::digest(b"abc"));
        let both = Expected {
            sha1,
            sha256: &sha256,
            size: 3,
        };
        let legacy = Expected {
            sha256: "",
            size: 0,
            ..both
        };
        assert_eq!(both.filename(), Some(format!("{sha256}.msu")));
        assert_eq!(
            legacy.filename(),
            Some(format!("{}.msu", sha1.to_ascii_uppercase()))
        );
        for expected in [both, legacy, Expected { sha1: "", ..both }] {
            assert_eq!(
                check_digests(&mut &b"abc"[..], expected),
                Ok(sha256.clone())
            );
        }
        let bad = "0".repeat(64);
        assert_eq!(
            check_digests(
                &mut &b"abc"[..],
                Expected {
                    sha1: &bad[..40],
                    ..both
                }
            ),
            Err(HASH_ERROR)
        );
        assert_eq!(
            check_digests(
                &mut &b"abc"[..],
                Expected {
                    sha256: &bad,
                    ..both
                }
            ),
            Err(HASH_ERROR)
        );
        assert!(Expected { sha1: "", ..legacy }.filename().is_none());
        assert!(
            Expected {
                sha1: "123",
                ..both
            }
            .filename()
            .is_none()
        );
    }

    #[test]
    fn soap_and_package_framing_have_separate_bounds() {
        let soap = Response::Soap;
        let package = Response::Package(0);
        assert_eq!(soap.length(None, Some("chunked")), Ok(None));
        assert_eq!(soap.length(Some("4194304"), None), Ok(Some(MAX_SOAP)));
        assert_eq!(package.length(Some("8589934592"), None), Ok(Some(MAX_SIZE)));
        assert_eq!(
            Response::Package(10).length(Some("11"), None),
            Err(HASH_ERROR)
        );
        assert!(soap.length(Some("4194305"), None).is_err());
        assert!(package.length(Some("8589934593"), None).is_err());
        assert!(package.length(None, Some("chunked")).is_err());
        for mode in [soap, package] {
            for bad in [
                None,
                Some("0"),
                Some("-1"),
                Some("1,2"),
                Some(""),
                Some("1.2"),
            ] {
                assert!(mode.length(bad, None).is_err());
            }
            assert!(mode.length(Some("12"), Some("chunked")).is_err());
            assert!(mode.length(None, Some("gzip")).is_err());
        }
    }

    #[test]
    fn allow_only_matching_read_only_wsus_actions() {
        let client = "/ClientWebService/Client.asmx";
        let auth = "/SimpleAuthWebService/SimpleAuth.asmx";
        let base = "http://www.microsoft.com/SoftwareDistribution/Server/";
        for (path, op) in [
            (client, "ClientWebService/GetConfig"),
            (client, "ClientWebService/GetCookie"),
            (client, "ClientWebService/GetFileLocations"),
            (auth, "SimpleAuthWebService/GetAuthorizationCookie"),
        ] {
            let action = format!("{base}{op}");
            let headers = String::from_utf16(&soap_headers(path, &action).unwrap()).unwrap();
            assert!(headers.contains(&format!("SOAPAction: \"{action}\"\r\n")));
            assert!(headers.contains("Content-Type: text/xml; charset=utf-8"));
            assert!(soap_headers(if path == client { auth } else { client }, &action).is_err());
            assert!(soap_headers(path, &format!("{action}\r\nSomething: invalid")).is_err());
            assert!(post("wsus.example.test", 8531, "", path, &action, b"<x/>").is_err());
        }
        assert!(soap_headers(client, &format!("{base}ClientWebService/Other")).is_err());
    }

    #[test]
    fn only_absent_or_withdrawn_packages_are_missing() {
        assert_eq!(check_status("200"), Ok(()));
        for status in ["404", "410"] {
            assert_eq!(check_status(status), Err("MISSING"));
        }
        for status in ["206", "302", "401", "403", "407", "429", "500", "503", ""] {
            assert_eq!(check_status(status), Err(FAILED));
        }
    }

    #[test]
    fn configure_direct_https_request_before_any_network_io() {
        // WinHttpConnect prepares a handle. Only WinHttpSendRequest performs I/O.
        assert!(
            prepare(
                "10.1.2.3",
                8531,
                "/Content/AB/01020304050607080910111213141516171819AB.msu",
                "",
                false
            )
            .is_ok()
        );
        if super::super::reg_string(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "CurrentBuildNumber",
        )
        .and_then(|s| s.parse::<u32>().ok())
        .is_some_and(|build| build >= 19043)
        {
            assert!(
                prepare(
                    "updates.example.test",
                    8531,
                    "/Content/AB/01020304050607080910111213141516171819AB.msu",
                    "10.1.2.3",
                    false
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn never_publish_bad_bytes_or_reuse_unsigned_cache() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Packages");
        let data = b"not an authenticated update";
        let size = data.len() as u64;
        let digest = hex::encode_upper(Sha256::digest(data));
        let expected = Expected {
            sha1: "",
            sha256: &digest,
            size,
        };
        let name = expected.filename().unwrap();
        let target = dir.join(&name);
        let bad = "0".repeat(64);
        for (expected, state) in [
            (
                Expected {
                    sha256: &bad,
                    ..expected
                },
                HASH_ERROR,
            ),
            (
                Expected {
                    size: size + 1,
                    ..expected
                },
                HASH_ERROR,
            ),
            (
                Expected {
                    size: 0,
                    ..expected
                },
                "SIGNATURE_ERROR",
            ),
            (expected, "SIGNATURE_ERROR"),
        ] {
            assert_eq!(
                acquire(&dir, &name, expected, |file| {
                    file.write_all(data).map_err(|_| FAILED)
                }),
                Err(state)
            );
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
            fs::write(&target, data).unwrap();
            assert_eq!(
                acquire(&dir, &name, expected, |_| panic!("unexpected transfer")),
                Err(state)
            );
            assert_eq!(fs::read(&target).unwrap(), data);
            fs::remove_file(&target).unwrap();
        }
        fs::write(&target, data).unwrap();
        fs::hard_link(&target, root.path().join("alias")).unwrap();
        assert_eq!(
            acquire(&dir, &name, expected, |_| panic!("unexpected transfer")),
            Err(FAILED)
        );
    }

    #[test]
    fn handle_rename_never_replaces_a_racing_destination() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("partial.msu");
        let target = root.path().join("final.msu");
        let staged = Staged::create(&path).unwrap();
        fs::write(&target, b"already present").unwrap();
        assert_eq!(staged.publish(&target), Err(FAILED));
        assert!(!path.exists());
        assert_eq!(fs::read(&target).unwrap(), b"already present");
        let mut staged = Staged::create(&path).unwrap();
        staged.file.write_all(b"other").unwrap();
        let other = root.path().join("other.msu");
        staged.publish(&other).unwrap();
        assert!(!path.exists());
        assert_eq!(fs::read(other).unwrap(), b"other");
    }

    #[test]
    fn signed_microsoft_pe_is_not_an_msu_even_when_renamed() {
        // Some OS files have only catalog signatures. Use an embedded Microsoft
        // signature for this native trust test, without requiring a real update.
        let system = super::super::windows_directory().unwrap().join("System32");
        let signed = ["ntdll.dll", "kernel32.dll", "ntoskrnl.exe", "winload.efi"]
            .into_iter()
            .map(|name| system.join(name))
            .find(|path| File::open(path).is_ok_and(|file| microsoft_signed(&file, path)))
            .expect("Windows system file with an embedded trusted Microsoft signature");
        let data = fs::read(signed).unwrap();
        assert!(data.starts_with(b"MZ"));
        let size = data.len() as u64;
        let digest = hex::encode_upper(Sha256::digest(&data));
        let expected = Expected {
            sha1: "",
            sha256: &digest,
            size,
        };
        let name = expected.filename().unwrap();
        let root = tempfile::tempdir().unwrap();
        // Verify with exactly the same sharing mode and access rights as a
        // download. This catches providers that require a second file open.
        let staging_path = root.path().join("signed.partial.msu");
        let mut staged = Staged::create(&staging_path).unwrap();
        staged.file.write_all(&data).unwrap();
        staged.file.sync_all().unwrap();
        staged.file.rewind().unwrap();
        assert!(microsoft_signed(&staged.file, &staging_path));
        assert_eq!(
            verify(&mut staged.file, &staging_path, expected),
            Err(FAILED)
        );
        drop(staged);
        assert!(!staging_path.exists());

        let dir = root.path().join("Packages");
        assert_eq!(
            acquire(&dir, &name, expected, |file| {
                file.write_all(&data).map_err(|_| FAILED)
            }),
            Err(FAILED)
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::write(dir.join(&name), &data).unwrap();
        assert_eq!(
            fetch(&dir, URL, "", &digest, size, ""),
            (FAILED, String::new(), String::new())
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::write(dir.join(&name), vec![0; data.len()]).unwrap();
        assert_eq!(
            fetch(&dir, URL, "", &digest, size, ""),
            (HASH_ERROR, String::new(), String::new())
        );
    }
}
