//! Direct HTTP(S) transport for the selected WSUS server or OSS origin.
//! No proxy discovery, executable invocation, certificate downloads by WinTrust
//! or updates to servicing policy. Diagnostic excerpts never affect decisions.

mod checkpoint;
mod diagnostic;
mod pinned;
mod pinned_stream;
#[cfg(test)]
mod pinned_tests;
mod progress;
pub(crate) use progress::cancelled;
#[cfg(feature = "desktop")]
pub(crate) use progress::{cancel_download, download_progress, pause_download, reset_download};
mod recovery;
use super::{
    downloads::{FetchResult, package_kind, parse_oss_url, parse_url, valid_oss_address},
    safe_path,
    wsus::{TransportError, TransportSecurity},
};
use diagnostic::{Issue, Transfer};
use recovery::{Recovery, Segment};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::c_void,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, Write},
    net::Ipv4Addr,
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
    ptr::{null, null_mut},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use windows_sys::{
    Win32::{
        Foundation::{
            CERT_E_UNTRUSTEDROOT, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
        },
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
// An idle WSUS application pool may need to start before the first reply.
const SOAP_TIMEOUT_MS: i32 = 60_000;
const PACKAGE_TIMEOUT_MS: i32 = 90_000;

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
    fn filename(self, kind: &str) -> Option<String> {
        if !(1..=MAX_SIZE).contains(&self.size) || self.sha256.is_empty() {
            return None;
        }
        for (digest, len) in [(self.sha1, 40), (self.sha256, 64)] {
            if !digest.is_empty()
                && (digest.len() != len || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return None;
            }
        }
        let ext = match kind {
            "CAB" => "cab",
            "MSU" => "msu",
            "EXE" if !self.sha1.is_empty() => "exe",
            _ => return None,
        };
        Some(format!("{}.{ext}", self.sha256.to_ascii_uppercase()))
    }
}

enum Source {
    Wsus { skip_certificate_check: bool },
    Oss,
}

pub(super) fn accepting_requests() -> bool {
    progress::ready().is_some()
}

pub(super) fn fetch(
    dir: &Path,
    url: &str,
    sha1: &str,
    sha256: &str,
    size: u64,
    pinned_ip: &str,
    skip_certificate_check: bool,
) -> FetchResult {
    fetch_file(
        dir,
        url,
        Expected { sha1, sha256, size },
        pinned_ip,
        Source::Wsus {
            skip_certificate_check,
        },
    )
}

pub(super) fn fetch_oss(
    dir: &Path,
    url: &str,
    sha1: &str,
    sha256: &str,
    size: u64,
    pinned_ip: &str,
) -> FetchResult {
    fetch_file(
        dir,
        url,
        Expected { sha1, sha256, size },
        pinned_ip,
        Source::Oss,
    )
}

fn fetch_file(
    dir: &Path,
    url: &str,
    expected: Expected<'_>,
    pinned_ip: &str,
    source: Source,
) -> FetchResult {
    let size = expected.size;
    let failure = |issue: Issue, server| {
        (
            issue.state,
            String::new(),
            String::new(),
            server,
            Some(issue.detail(size)),
        )
    };
    let location = match source {
        Source::Wsus { .. } => parse_url(url),
        Source::Oss => parse_oss_url(url),
    };
    let Some((host, port, path)) = location else {
        return failure(Issue::new("Request", "URL_POLICY"), None);
    };
    let object = path.split_once('?').map_or(path, |(key, _)| key);
    let Some(name) = package_kind(object).and_then(|kind| expected.filename(kind)) else {
        return failure(Issue::new("Request", "PACKAGE_METADATA"), None);
    };
    let https = url.starts_with("https://");
    // OSS can never inherit WSUS certificate exceptions or receive a SOAP
    // request. Conversely, WSUS keeps the private-address-only restriction.
    let (allowed, skip_certificate_check) = match source {
        Source::Wsus {
            skip_certificate_check,
        } => (valid_address(host, pinned_ip), skip_certificate_check),
        Source::Oss => (valid_oss_address(host, pinned_ip), false),
    };
    if !allowed || port == 0 || (!https && !url.starts_with("http://")) {
        return failure(Issue::new("Request", "AddressPolicy"), None);
    }
    let security = TransportSecurity {
        https,
        skip_certificate_check,
    };
    let mut message = None;
    let mut progress = Recovery::default();
    if !accepting_requests() {
        return failure(Issue::cancelled(), None);
    }
    let key = checkpoint::key(
        url,
        &name,
        size,
        matches!(source, Source::Oss),
        skip_certificate_check,
    );
    let result = acquire_inner(dir, &name, expected, Some(&key), |file, log| {
        receive_checked(file, log, size, &mut message, &mut progress, || {
            open_request(host, port, path, pinned_ip, false, security)
        })
    });
    match result {
        Ok((state, measured)) => (state, name, measured, None, None),
        Err(issue) => failure(issue.attempts(&progress), message),
    }
}

// Direct test calls have no journal and must always use a new file.
#[cfg(test)]
fn receive_package(
    file: &mut File,
    size: u64,
    message: &mut Option<String>,
    progress: &mut Recovery,
    open: impl FnMut() -> HttpResult<Prepared>,
) -> Transfer<()> {
    receive_checked(file, None, size, message, progress, open)
}

struct Sink<'a> {
    file: &'a mut File,
    log: Option<&'a mut File>,
    journal: checkpoint::Journal,
}
impl Write for Sink<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let written = self.file.write(data)?;
        if let Some(log) = self.log.as_mut() {
            self.journal.append(log, &data[..written])?;
        }
        progress::advanced(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

// The prefix is bound to a pinned catalog identity and selected endpoint.
// Keep the same validated location, IP pin and security mode on each GET.
fn receive_checked(
    file: &mut File,
    log: Option<&mut File>,
    size: u64,
    message: &mut Option<String>,
    progress: &mut Recovery,
    mut open: impl FnMut() -> HttpResult<Prepared>,
) -> Transfer<()> {
    let started = Instant::now();
    if !(1..=MAX_SIZE).contains(&size) {
        return Err(Issue::new("Request", "PACKAGE_METADATA"));
    }
    let mut deadline = started + recovery::timeout(size);
    let mut offset = saved_length(file)?;
    if offset > size || (offset > 0 && log.is_none()) {
        return Err(Issue::new("Write", "NONEMPTY_STAGE"));
    }
    progress::begin(size, offset);
    let journal = checkpoint::Journal::default();
    let mut sink = Sink { file, log, journal };
    while offset < size {
        deadline += progress::ready().ok_or_else(|| Issue::cancelled().bytes(offset))?;
        if Instant::now() >= deadline {
            return Err(
                Issue::http(TransportError("Deadline", ERROR_WINHTTP_TIMEOUT)).bytes(offset),
            );
        }
        let requested = progress.request(offset, size);
        let mut target = requested.map_or(size, |part| offset + part.length());
        let mut restarted = false;
        let result = (|| {
            let mut prepared = open().map_err(Issue::http)?;
            send(&mut prepared, &recovery::headers(requested), &[]).map_err(Issue::http)?;
            let segment =
                response_status(&mut prepared, false, requested, started).map_err(|err| {
                    *message = super::wsus::server_message(&err).map(str::to_owned);
                    let mut issue = err
                        .downcast_ref::<TransportError>()
                        .copied()
                        .map_or_else(|| Issue::new("Response", "READ_FAILED"), Issue::http);
                    // Only a missing initial GET may trigger a CAB fallback.
                    // Large files already have Range set on that first request.
                    if offset > 0 && issue.state == "MISSING" {
                        issue.state = FAILED;
                    }
                    issue
                })?;
            let request = &mut prepared.request;
            let kind = Response::Package(segment.map_or(size, Segment::length));
            let length = response_length(request, kind, segment).map_err(Issue::http)?;
            if segment.is_none() {
                // An initial 200 at offset zero is an ordinary whole-file
                // response. It may itself be resumed after an interruption.
                target = size;
            }
            if offset > 0 && segment.is_none() {
                // Range ignored. Only a valid full 200 can replace the prefix.
                // A failure during this restart is final, even after progress.
                restarted = true;
                sink.file
                    .rewind()
                    .and_then(|_| sink.file.set_len(0))
                    .map_err(|e| Issue::io("Write", "RESET_FILE", e))?;
                if let Some(log) = sink.log.as_mut() {
                    sink.journal
                        .restart(log)
                        .map_err(|e| Issue::io("Write", "RESET_FILE", e))?;
                }
                progress::begin(size, 0);
            }
            read_data(request, kind, length, &mut sink, &mut deadline).map_err(Issue::http)
        })();
        let saved = saved_length(sink.file)?;
        if cancelled() {
            return Err(Issue::cancelled().bytes(saved));
        }
        match result {
            Ok(()) if saved == target => progress.completed(),
            Ok(()) => return Err(Issue::new("Write", "FILE_LENGTH").bytes(saved)),
            Err(issue)
                if !restarted
                    && (offset..target).contains(&saved)
                    && issue.recoverable_get(saved > 0 || target < size)
                    && Instant::now() < deadline
                    && progress.retry(offset, saved) =>
            {
                progress::retry()
            }
            Err(issue) => return Err(issue.bytes(saved)),
        }
        offset = saved;
    }
    Ok(())
}

fn saved_length(file: &mut File) -> Transfer<u64> {
    let length = file
        .metadata()
        .map_err(|e| Issue::io("Write", "FILE_INFO", e))?
        .len();
    if file
        .stream_position()
        .map_err(|e| Issue::io("Write", "FILE_OFFSET", e))?
        != length
    {
        return Err(Issue::new("Write", "FILE_OFFSET").bytes(length));
    }
    Ok(length)
}

fn acquire(
    dir: &Path,
    name: &str,
    expected: Expected<'_>,
    receive: impl FnOnce(&mut File) -> Transfer<()>,
) -> Transfer<(&'static str, String)> {
    acquire_inner(dir, name, expected, None, |file, _| receive(file))
}

fn acquire_inner(
    dir: &Path,
    name: &str,
    expected: Expected<'_>,
    key: Option<&str>,
    receive: impl FnOnce(&mut File, Option<&mut File>) -> Transfer<()>,
) -> Transfer<(&'static str, String)> {
    // Create only the leaf under the administrator-provisioned directory.
    let dir = safe_path(dir, true).map_err(|e| Issue::path("Directory", e))?;
    match fs::create_dir(&dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            return Err(Issue::io("Directory", "CREATE_DIRECTORY", e));
        }
        _ => {}
    }
    let dir = safe_path(&dir, false).map_err(|e| Issue::path("Directory", e))?;
    // Deny deletion/rename of the directory while its children are in use.
    let guard = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&dir)
        .map_err(|e| Issue::io("Directory", "OPEN_DIRECTORY", e))?;
    check_handle(&guard, true).map_err(|_| Issue::new("Directory", "UNSAFE_FILE"))?;

    let kind = package_kind(name).ok_or_else(|| Issue::new("Cache", "PACKAGE_METADATA"))?;
    let target = safe_path(&dir.join(name), true).map_err(|e| Issue::path("Cache", e))?;
    match OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&target)
    {
        Ok(mut file) => {
            let measured = verify(&mut file, &target, expected, kind)?;
            return Ok(("CACHED", measured));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(Issue::io("Cache", "OPEN_CACHE", e)),
    }

    // An EXE gets its executable extension only on publication, after the
    // on-disk digests, Authenticode chain, publisher and PE have all passed.
    let ext = match kind {
        "CAB" => "cab",
        "MSU" => "msu",
        _ => "tmp",
    };
    let path = dir.join(format!(".{:032x}.partial.{ext}", rand::random::<u128>()));
    let open = |suffix: &str| -> Transfer<Staged> {
        let key = key.expect("network-only checkpoint");
        let leaf = safe_path(&dir.join(format!(".{key}.{suffix}")), true)
            .map_err(|e| Issue::path("Cache", e))?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&leaf)
            .map_err(|e| Issue::io("Create", "TEMP_CREATE", e))?;
        check_handle(&file, false).map_err(|_| Issue::new("Cache", "UNSAFE_FILE"))?;
        Ok(Staged {
            file,
            published: false,
        })
    };
    let mut temp = if key.is_some() && expected.size > checkpoint::BLOCK {
        let mut data = open("part")?;
        let mut log = open("checksums")?;
        checkpoint::restore(&mut data.file, &mut log.file, expected.size)
            .map_err(|e| Issue::io("Cache", "OPEN_CACHE", e))?;
        if let Err(issue) = receive(&mut data.file, Some(&mut log.file)) {
            if issue.retain_prefix() && log.file.metadata().is_ok_and(|m| m.len() >= 32) {
                data.published = true;
                log.published = true;
            }
            return Err(issue);
        }
        // WinTrust may inspect the file extension. Use a random, non-final
        // file name for that check, still holding the original, locked file.
        data.rename(&path)
            .map_err(|e| Issue::io("Publish", "RENAME_FILE", e))?;
        data
    } else {
        let mut temp = Staged::create(&path).map_err(|e| Issue::io("Create", "TEMP_CREATE", e))?;
        receive(&mut temp.file, None)?;
        temp
    };
    temp.file
        .sync_all()
        .map_err(|e| Issue::io("Write", "FLUSH_FILE", e))?;
    // Validate the bytes on disk, through the original open handle.
    let measured = verify(&mut temp.file, &path, expected, kind)?;
    if key.is_some() && cancelled() {
        return Err(Issue::cancelled().bytes(expected.size));
    }
    temp.publish(&target)
        .map_err(|e| Issue::io("Publish", "RENAME_FILE", e).bytes(expected.size))?;
    Ok(("VERIFIED", measured))
}

// Keep the original handle locked during validation and copying. Always verify
// the staged bytes or the existing pinned cache separately before use.
pub(super) fn local_package(
    source: &Path,
    destination: Option<&Path>,
    sha1: &str,
    sha256: &str,
    size: u64,
    kind: &str,
) -> FetchResult {
    let run = || -> Transfer<(&str, String, String)> {
        let path = safe_path(source, false).map_err(|e| Issue::path("Verify", e))?;
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case(kind))
        {
            return Err(Issue::new("Verify", "PACKAGE_FORMAT"));
        }
        let mut input = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .map_err(|e| Issue::io("Verify", "READ_FILE", e))?;
        let expected = Expected { sha1, sha256, size };
        let name = expected
            .filename(kind)
            .ok_or_else(|| Issue::new("Verify", "PACKAGE_METADATA"))?;
        let hash = verify(&mut input, &path, expected, kind)?;
        let Some(dir) = destination else {
            return Ok(("VERIFIED", String::new(), hash));
        };
        let (state, measured) = acquire(dir, &name, expected, |target| {
            input
                .rewind()
                .map_err(|e| Issue::io("Verify", "READ_FILE", e))?;
            io::copy(&mut input, target).map_err(|e| Issue::io("Write", "WRITE_FILE", e))?;
            Ok(())
        })?;
        Ok((state, name, measured))
    };
    match run() {
        Ok((state, name, hash)) => (state, name, hash, None, None),
        Err(issue) => (
            issue.state,
            String::new(),
            String::new(),
            None,
            Some(issue.detail(size)),
        ),
    }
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
    if length == 0 || length != expected.size || !measured.eq_ignore_ascii_case(expected.sha256) {
        return Err(HASH_ERROR);
    }
    if let Some(hash) = sha1
        && !hash.finish()?.eq_ignore_ascii_case(expected.sha1)
    {
        return Err(HASH_ERROR);
    }
    Ok(measured)
}

fn verify(file: &mut File, path: &Path, expected: Expected<'_>, kind: &str) -> Transfer<String> {
    check_handle(file, false).map_err(|_| Issue::new("Verify", "UNSAFE_FILE"))?;
    let length = file
        .metadata()
        .map_err(|e| Issue::io("Verify", "FILE_INFO", e))?
        .len();
    if !(1..=MAX_SIZE).contains(&length) || length != expected.size {
        return Err(Issue::verification(HASH_ERROR, "SIZE_MISMATCH").bytes(length));
    }
    let read_error = |err| Issue::io("Verify", "READ_FILE", err).bytes(length);
    file.rewind().map_err(read_error)?;
    let measured = check_digests(file, expected).map_err(|state| {
        Issue::verification(
            state,
            if state == HASH_ERROR {
                "HASH_MISMATCH"
            } else {
                "HASH_READ"
            },
        )
        .bytes(length)
    })?;
    file.rewind().map_err(read_error)?;
    microsoft_signature(file, path).map_err(|err| err.bytes(length))?;
    // Check the catalog format even when the file is signed by Microsoft.
    // The temporary filename deliberately carries no EXE extension.
    file.rewind().map_err(read_error)?;
    let valid = match kind {
        "EXE" => executable_header(file, length).map_err(read_error)?,
        "CAB" | "MSU" => {
            let mut magic = [0u8; 8];
            file.read_exact(&mut magic).map_err(read_error)?;
            if kind == "CAB" {
                magic.starts_with(b"MSCF")
            } else {
                package_header(&magic)
            }
        }
        _ => false,
    };
    if !valid {
        return Err(Issue::new("Verify", "PACKAGE_FORMAT").bytes(length));
    }
    Ok(measured)
}

fn package_header(magic: &[u8; 8]) -> bool {
    magic.starts_with(b"MSCF") || magic == b"MSWIM\0\0\0"
}

// Read just the DOS stub and COFF header through the locked handle. The
// bootstrapper may be PE32 even for a package targeting an x64 system.
fn executable_header(file: &mut (impl Read + Seek), length: u64) -> io::Result<bool> {
    if length < 64 {
        return Ok(false);
    }
    let mut dos = [0u8; 64];
    file.read_exact(&mut dos)?;
    let offset = u64::from(u32::from_le_bytes(dos[60..64].try_into().unwrap()));
    if !dos.starts_with(b"MZ") || offset < 64 || offset + 26 > length {
        return Ok(false);
    }
    file.seek(io::SeekFrom::Start(offset))?;
    let mut pe = [0u8; 26];
    file.read_exact(&mut pe)?;
    let sections = u64::from(u16::from_le_bytes([pe[6], pe[7]]));
    let optional = u64::from(u16::from_le_bytes([pe[20], pe[21]]));
    let flags = u16::from_le_bytes([pe[22], pe[23]]);
    let magic = u16::from_le_bytes([pe[24], pe[25]]);
    Ok(pe.starts_with(b"PE\0\0")
        && flags & 0x0002 != 0 // IMAGE_FILE_EXECUTABLE_IMAGE
        && flags & 0x2000 == 0 // exclude IMAGE_FILE_DLL
        && (1..=96).contains(&sections)
        && matches!((magic, optional), (0x10b, 96..) | (0x20b, 112..))
        && offset + 24 + optional + sections * 40 <= length)
}

// Publication, renaming and cleanup act only on the original handles.
// A checkpoint is never opened with truncation, or written through a link.
struct Staged {
    file: File,
    published: bool,
}

impl Staged {
    fn create(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ)
            .open(path)?;
        Ok(Self {
            file,
            published: false,
        })
    }

    fn publish(mut self, target: &Path) -> io::Result<()> {
        self.rename(target)?;
        self.published = true;
        Ok(())
    }

    fn rename(&self, target: &Path) -> io::Result<()> {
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
            return Err(io::Error::last_os_error());
        }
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

#[cfg(test)]
fn microsoft_signed(file: &File, path: &Path) -> bool {
    microsoft_signature(file, path).is_ok()
}

fn trust_failure(code: &'static str) -> Issue {
    Issue::verification("SIGNATURE_ERROR", code)
}

fn microsoft_signature(file: &File, path: &Path) -> Transfer<()> {
    // Keep Windows trust-provider state transitions serialized, including
    // when callers validate a signed file and a rejected cache concurrently.
    static TRUST_CHECK: Mutex<()> = Mutex::new(());
    let _guard = TRUST_CHECK
        .lock()
        .map_err(|_| trust_failure("TRUST_PROVIDER"))?;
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
        let status = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut data).cast());
        let result = if status != 0 {
            Err(trust_failure("WINTRUST").native(status as u32))
        } else if data.hWVTStateData.is_null() {
            Err(trust_failure("TRUST_STATE"))
        } else {
            microsoft_publisher(&data)
        };
        if !data.hWVTStateData.is_null() {
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut data).cast());
        }
        result
    }
}

// Authenticode must already have succeeded. The additional Microsoft key
// check uses separate policies for system and application signing roots.
// https://learn.microsoft.com/windows/win32/api/wincrypt/nf-wincrypt-certverifycertificatechainpolicy
fn microsoft_root(mut check: impl FnMut(CERT_CHAIN_POLICY_FLAGS) -> Transfer<u32>) -> Transfer<()> {
    const SYSTEM: u32 = MICROSOFT_ROOT_CERT_CHAIN_POLICY_DISABLE_FLIGHT_ROOT_FLAG;
    const APPLICATION: u32 = SYSTEM | MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG;
    let mut status = check(SYSTEM)?;
    if status == CERT_E_UNTRUSTEDROOT as u32 {
        // Microsoft Code Signing PCA 2024 chains to the application root
        // "Microsoft Root Certificate Authority 2011". Never enable test roots.
        status = check(APPLICATION)?;
    }
    if status != 0 {
        return Err(trust_failure("MICROSOFT_ROOT").native(status));
    }
    Ok(())
}

// SAFETY: data must hold a successful WinTrust state that has not yet been closed.
unsafe fn microsoft_publisher(data: &WINTRUST_DATA) -> Transfer<()> {
    // SAFETY: state is valid for this call. Check every optional provider pointer.
    unsafe {
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        if provider.is_null()
            || (*provider).cbStruct
                < (std::mem::offset_of!(CRYPT_PROVIDER_DATA, pasSigners)
                    + size_of::<*mut CRYPT_PROVIDER_SGNR>()) as u32
            || (*provider).csSigners == 0
            || (*provider).pasSigners.is_null()
        {
            return Err(trust_failure("TRUST_PROVIDER"));
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if signer.is_null() || (*signer).cbStruct < size_of::<CRYPT_PROVIDER_SGNR>() as u32 {
            return Err(trust_failure("TRUST_SIGNER"));
        }
        if (*signer).dwError != 0 {
            return Err(trust_failure("SIGNER_ERROR").native((*signer).dwError));
        }
        if (*signer).pChainContext.is_null()
            || (*signer).csCertChain == 0
            || (*signer).pasCertChain.is_null()
        {
            return Err(trust_failure("SIGNER_CHAIN"));
        }
        microsoft_root(|flags| {
            let policy = CERT_CHAIN_POLICY_PARA {
                cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
                dwFlags: flags,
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
            {
                return Err(trust_failure("ROOT_POLICY_API").native(GetLastError()));
            }
            Ok(status.dwError)
        })?;
        // Microsoft also provides signing services for other publishers.
        let cert = (*signer).pasCertChain;
        if (*cert).cbStruct
            < (std::mem::offset_of!(CRYPT_PROVIDER_CERT, pCert) + size_of::<*const CERT_CONTEXT>())
                as u32
            || (*cert).pCert.is_null()
        {
            return Err(trust_failure("SIGNER_CERTIFICATE"));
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
        if !(2..=name.len()).contains(&count) {
            return Err(trust_failure("ORGANIZATION_READ"));
        }
        if !String::from_utf16_lossy(&name[..count - 1])
            .eq_ignore_ascii_case("Microsoft Corporation")
        {
            return Err(trust_failure("MICROSOFT_ORGANIZATION"));
        }
        Ok(())
    }
}

type HttpResult<T> = Result<T, TransportError>;

// Preserve stable item states alongside the transfer stage and native error.
fn package_failure(err: TransportError) -> &'static str {
    match err {
        TransportError("HTTP", 404 | 410) => "MISSING",
        TransportError("HTTP", 401 | 403) => "ACCESS_DENIED",
        TransportError("SizeMismatch", _) => HASH_ERROR,
        _ => FAILED,
    }
}

fn last_error(stage: &'static str) -> TransportError {
    // SAFETY: read the failing thread's code before cleanup closes any handle.
    TransportError(stage, unsafe { GetLastError() })
}

// WinHTTP may deliver a callback on a different thread or after a handle
// closes. Pass an opaque number, never a stack pointer, as the request context.
// Observations are scoped to one live SOAP request; late callbacks are ignored.
static TLS_FLAGS: Mutex<BTreeMap<usize, u32>> = Mutex::new(BTreeMap::new());
static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

struct TlsWatch(usize);

impl TlsWatch {
    fn new() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut active) = TLS_FLAGS.lock() {
            active.insert(id, 0);
        }
        Self(id)
    }

    fn error(&self, err: TransportError) -> TransportError {
        if err.1 != ERROR_WINHTTP_SECURE_FAILURE {
            return err;
        }
        let bits = TLS_FLAGS
            .lock()
            .ok()
            .and_then(|map| map.get(&self.0).copied())
            .unwrap_or(0);
        // A certificate can have several problems. Prioritize a known revocation,
        // then the more specific identity and trust failures over generic flags.
        for (mask, step) in [
            (
                WINHTTP_CALLBACK_STATUS_FLAG_CERT_REVOKED,
                "TLS_CERT_REVOKED",
            ),
            (
                WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID,
                "TLS_CERT_CN_INVALID",
            ),
            (
                WINHTTP_CALLBACK_STATUS_FLAG_CERT_DATE_INVALID,
                "TLS_CERT_DATE_INVALID",
            ),
            (WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA, "TLS_INVALID_CA"),
            (
                WINHTTP_CALLBACK_STATUS_FLAG_CERT_WRONG_USAGE,
                "TLS_CERT_WRONG_USAGE",
            ),
            (
                WINHTTP_CALLBACK_STATUS_FLAG_CERT_REV_FAILED,
                "TLS_CERT_REV_FAILED",
            ),
            (
                WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CERT,
                "TLS_INVALID_CERT",
            ),
            (
                WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR,
                "TLS_SECURITY_CHANNEL_ERROR",
            ),
        ] {
            if bits & mask != 0 {
                return TransportError(step, err.1);
            }
        }
        err
    }
}

impl Drop for TlsWatch {
    fn drop(&mut self) {
        if let Ok(mut active) = TLS_FLAGS.lock() {
            active.remove(&self.0);
        }
    }
}

unsafe extern "system" fn tls_callback(
    _: *mut c_void,
    context: usize,
    notification: u32,
    info: *mut c_void,
    len: u32,
) {
    if notification == WINHTTP_CALLBACK_STATUS_SECURE_FAILURE
        && !info.is_null()
        && len == size_of::<u32>() as u32
        && let Ok(mut active) = TLS_FLAGS.lock()
        && let Some(bits) = active.get_mut(&context)
    {
        // SAFETY: SECURE_FAILURE supplies a DWORD for this callback only.
        *bits |= unsafe { info.cast::<u32>().read_unaligned() };
    }
}

struct Http(*mut c_void);

impl Http {
    fn new(handle: *mut c_void, step: &'static str) -> HttpResult<Self> {
        if handle.is_null() {
            Err(last_error(step))
        } else {
            Ok(Self(handle))
        }
    }

    fn option(&self, key: u32, value: u32) -> HttpResult<()> {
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
            return Err(last_error(match key {
                WINHTTP_OPTION_CONNECT_RETRIES => "WinHttpSetOption(CONNECT_RETRIES)",
                WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE => {
                    "WinHttpSetOption(MAX_RESPONSE_HEADER_SIZE)"
                }
                WINHTTP_OPTION_MAX_CONNS_PER_SERVER => "WinHttpSetOption(MAX_CONNS_PER_SERVER)",
                WINHTTP_OPTION_SECURE_PROTOCOLS => "WinHttpSetOption(SECURE_PROTOCOLS)",
                WINHTTP_OPTION_DISABLE_FEATURE => "WinHttpSetOption(DISABLE_FEATURE)",
                WINHTTP_OPTION_AUTOLOGON_POLICY => "WinHttpSetOption(AUTOLOGON_POLICY)",
                WINHTTP_OPTION_SECURITY_FLAGS => "WinHttpSetOption(SECURITY_FLAGS)",
                _ => "WinHttpSetOption",
            }));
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
    request: Request,
    sensitive_query: bool,
}

enum Request {
    Native(NativeRequest),
    Pinned(Box<pinned::Request>),
}

struct NativeRequest {
    request: Http,
    _connection: Http,
    _session: Http,
    tls_watch: Option<TlsWatch>,
}

impl Request {
    fn set_read_timeout(&self, ms: u32) -> HttpResult<()> {
        match self {
            Self::Native(native) => native.request.option(WINHTTP_OPTION_RECEIVE_TIMEOUT, ms),
            Self::Pinned(socket) => socket.set_read_timeout(ms),
        }
    }
}

// Explicitly scoped to a single WinHTTP request. In particular this does
// not opt out of revocation errors, weak-signature checks or MSU verification.
fn certificate_exceptions(security: &TransportSecurity) -> Option<u32> {
    (security.https && security.skip_certificate_check).then_some(
        SECURITY_FLAG_IGNORE_UNKNOWN_CA
            | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
            | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID
            | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE,
    )
}

fn prepare(
    host: &str,
    port: u16,
    path: &str,
    pinned_ip: &str,
    soap: bool,
    security: TransportSecurity,
) -> HttpResult<Prepared> {
    if !valid_address(host, pinned_ip) || port == 0 {
        return Err(TransportError("AddressPolicy", 0));
    }
    open_request(host, port, path, pinned_ip, soap, security)
}

// Both prepare (SOAP) and fetch_file (GET) validate the pinned host first.
fn open_request(
    host: &str,
    port: u16,
    path: &str,
    pinned_ip: &str,
    soap: bool,
    security: TransportSecurity,
) -> HttpResult<Prepared> {
    winhttp_request(host, port, path, pinned_ip, soap, security).or_else(|error| {
        fallback_on_unsupported_pin(error, || {
            fallback_request(host, port, path, pinned_ip, soap, security)
        })
    })
}

const PIN_OPERATION: &str = "WinHttpSetOption(RESOLUTION_HOSTNAME)";

// The transfer runs synchronously on its caller's thread. Keep a count
// only, so diagnostics can take a per-job delta without retaining endpoints.
#[cfg(any(feature = "desktop", test))]
thread_local! {
    static PINNED_FALLBACKS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(any(feature = "desktop", test))]
pub(crate) fn pinned_fallbacks() -> u32 {
    PINNED_FALLBACKS.get()
}

fn fallback_on_unsupported_pin(
    error: TransportError,
    fallback: impl FnOnce() -> HttpResult<Prepared>,
) -> HttpResult<Prepared> {
    // Only this pre-send failure denotes an unavailable API. Never replay
    // requests, retry TLS failures or discard a policy error.
    match error {
        TransportError(PIN_OPERATION, ERROR_WINHTTP_INVALID_OPTION) => {
            #[cfg(any(feature = "desktop", test))]
            PINNED_FALLBACKS.set(pinned_fallbacks().saturating_add(1));
            fallback()
        }
        other => Err(other),
    }
}

fn fallback_request(
    host: &str,
    port: u16,
    path: &str,
    pinned_ip: &str,
    soap: bool,
    security: TransportSecurity,
) -> HttpResult<Prepared> {
    let ip = pinned_ip
        .parse()
        .map_err(|_| TransportError("AddressPolicy", 0))?;
    Ok(Prepared {
        request: Request::Pinned(Box::new(pinned::Request::new(
            host, port, path, ip, soap, security,
        ))),
        sensitive_query: !soap && path.contains('?'),
    })
}

fn winhttp_request(
    host: &str,
    port: u16,
    path: &str,
    pinned_ip: &str,
    soap: bool,
    security: TransportSecurity,
) -> HttpResult<Prepared> {
    // Only a validated OSS object URL can have a query. Preserve the exact
    // ASCII signature, including its escapes, across every range request.
    let sensitive_query = !soap && path.contains('?');
    let mut flags = if security.https {
        WINHTTP_FLAG_SECURE
    } else {
        0
    };
    if sensitive_query {
        flags |= WINHTTP_FLAG_ESCAPE_DISABLE_QUERY;
    }
    let host: Vec<_> = host.encode_utf16().chain([0]).collect();
    let path: Vec<_> = path.encode_utf16().chain([0]).collect();
    // SAFETY: strings are NUL terminated and parent handles outlive children.
    // The optional callback uses opaque numbers and never borrows these handles.
    unsafe {
        let session = Http::new(
            WinHttpOpen(
                w!("NemesIIS"),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                null(),
                null(),
                0,
            ),
            "WinHttpOpen",
        )?;
        let receive_ms = if soap {
            SOAP_TIMEOUT_MS
        } else {
            PACKAGE_TIMEOUT_MS
        };
        if WinHttpSetTimeouts(session.0, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS, receive_ms) == 0 {
            return Err(last_error("WinHttpSetTimeouts"));
        }
        session.option(WINHTTP_OPTION_CONNECT_RETRIES, 1)?;
        session.option(WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, 32 * 1024)?;
        session.option(WINHTTP_OPTION_MAX_CONNS_PER_SERVER, 1)?;
        if security.https {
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
        }
        let connection = Http::new(
            WinHttpConnect(session.0, host.as_ptr(), port, 0),
            "WinHttpConnect",
        )?;
        let request = Http::new(
            WinHttpOpenRequest(
                connection.0,
                if soap { w!("POST") } else { w!("GET") },
                path.as_ptr(),
                null(),
                null(),
                null(),
                flags,
            ),
            "WinHttpOpenRequest",
        )?;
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
        if let Some(flags) = certificate_exceptions(&security) {
            request.option(WINHTTP_OPTION_SECURITY_FLAGS, flags)?;
        }
        if !pinned_ip.is_empty() {
            // This handle must never be sent if the IP pin fails.
            #[cfg(test)]
            if pinned_tests::FORCE_UNSUPPORTED_PIN.get() {
                return Err(TransportError(PIN_OPERATION, ERROR_WINHTTP_INVALID_OPTION));
            }
            let ip: Vec<_> = pinned_ip.encode_utf16().chain([0]).collect();
            if WinHttpSetOption(
                request.0,
                WINHTTP_OPTION_RESOLUTION_HOSTNAME,
                ip.as_ptr().cast(),
                size_of_val(ip.as_slice()) as u32,
            ) == 0
            {
                return Err(last_error(PIN_OPERATION));
            }
        }
        // Diagnostics are optional and do not change transport policy.
        let tls_watch = security.https.then(|| {
            let watch = TlsWatch::new();
            WinHttpSetStatusCallback(
                request.0,
                Some(tls_callback),
                WINHTTP_CALLBACK_FLAG_SECURE_FAILURE,
                0,
            );
            watch
        });
        Ok(Prepared {
            request: Request::Native(NativeRequest {
                request,
                _connection: connection,
                _session: session,
                tls_watch,
            }),
            sensitive_query,
        })
    }
}

fn header(request: &Request, query: u32, index: &mut u32) -> HttpResult<Option<String>> {
    let request = match request {
        Request::Pinned(socket) => return socket.header(query, index),
        Request::Native(native) => &native.request,
    };
    // No raw header block or cookies are ever queried. Status text and
    // Content-Type may be longer than the numeric and framing fields.
    let mut value = [0u16; 512];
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
            let code = GetLastError();
            return if code == ERROR_WINHTTP_HEADER_NOT_FOUND {
                Ok(None)
            } else {
                Err(TransportError("WinHttpQueryHeaders", code))
            };
        }
    }
    String::from_utf16(&value[..length as usize / 2])
        .map(Some)
        .map_err(|_| TransportError("InvalidHeader", 0))
}

fn check_status(status: &str) -> HttpResult<()> {
    if status == "200" {
        return Ok(());
    }
    let code = status
        .parse::<u32>()
        .ok()
        .filter(|n| (100..=599).contains(n) && status.len() == 3)
        .unwrap_or(0);
    Err(TransportError("HTTP", code))
}

fn soap_headers(path: &str, action: &str) -> Outcome<Vec<u16>> {
    // Permit only the query methods and the session's opt-in RegisterComputer.
    let operation = action
        .strip_prefix("http://www.microsoft.com/SoftwareDistribution/Server/")
        .ok_or(FAILED)?;
    if !matches!(
        (path, operation),
        (
            "/ClientWebService/Client.asmx",
            "ClientWebService/GetConfig"
                | "ClientWebService/GetCookie"
                | "ClientWebService/RegisterComputer"
                | "ClientWebService/GetFileLocations"
                | "ClientWebService/SyncUpdates"
                | "ClientWebService/GetExtendedUpdateInfo"
                | "ClientWebService/GetExtendedUpdateInfo2"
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
    security: TransportSecurity,
) -> anyhow::Result<Vec<u8>> {
    if xml.is_empty() || xml.len() as u64 > MAX_SOAP {
        return Err(TransportError("RequestSize", 0).into());
    }
    let headers =
        soap_headers(path, soap_action).map_err(|_| TransportError("RequestPolicy", 0))?;
    let started = Instant::now();
    let mut prepared = prepare(host, port, path, pinned_ip, true, security)?;
    send(&mut prepared, &headers, xml)?;
    response_status(&mut prepared, true, None, started)?;
    let mut output = Vec::new();
    receive_body(&mut prepared.request, Response::Soap, &mut output, started)?;
    Ok(output)
}

fn send(prepared: &mut Prepared, headers: &[u16], body: &[u8]) -> HttpResult<()> {
    let native = match &mut prepared.request {
        Request::Pinned(socket) => return socket.send(headers, body),
        Request::Native(native) => native,
    };
    let length = headers.len() as u32;
    let size = body.len() as u32;
    let body = if body.is_empty() {
        null()
    } else {
        body.as_ptr().cast()
    };
    let request = &native.request;
    let watch = native.tls_watch.as_ref();
    let context = watch.map_or(0, |watch| watch.0);
    // SAFETY: the request, headers (code units) and body (bytes) remain live
    // until WinHttpReceiveResponse completes. All operations are synchronous.
    let error = unsafe {
        if WinHttpSendRequest(
            request.0,
            headers.as_ptr(),
            length,
            body,
            size,
            size,
            context,
        ) == 0
        {
            last_error("WinHttpSendRequest")
        } else if WinHttpReceiveResponse(request.0, null_mut()) == 0 {
            last_error("WinHttpReceiveResponse")
        } else {
            return Ok(());
        }
    };
    Err(match watch {
        Some(watch) => watch.error(error),
        None => error,
    })
}

#[derive(Clone, Copy)]
enum Response {
    Soap,
    ErrorText,
    Package(u64), // Exact body length of one full GET or a single range.
}

impl Response {
    fn length(self, cl: Option<&str>, transfer: Option<&str>) -> Outcome<Option<u64>> {
        if let Some(encoding) = transfer {
            // Both transports return decoded bytes. Keep the catalog length as an
            // exact hard limit even for chunked transfers. Never accept a
            // second length field, another encoding or an unbounded body.
            if cl.is_some() || !encoding.eq_ignore_ascii_case("chunked") {
                return Err(FAILED);
            }
            return match self {
                Self::Soap => Ok(None),
                Self::Package(size) if (1..=MAX_SIZE).contains(&size) => Ok(Some(size)),
                _ => Err(FAILED),
            };
        }
        let value = cl.ok_or(FAILED)?;
        if !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(FAILED);
        }
        let n = value.parse::<u64>().map_err(|_| FAILED)?;
        match self {
            Self::Soap if n > MAX_SOAP => Err("SOAP_SIZE_LIMIT"),
            Self::Soap if (1..=MAX_SOAP).contains(&n) => Ok(Some(n)),
            Self::ErrorText if (1..=32768).contains(&n) => Ok(Some(n)),
            Self::Package(size) if (1..=MAX_SIZE).contains(&n) => {
                if n != size {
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
            Self::Soap | Self::ErrorText => FAILED,
            Self::Package(_) => HASH_ERROR,
        }
    }
}

fn single_header(request: &Request, query: u32) -> HttpResult<Option<String>> {
    let mut index = 0;
    let value = header(request, query, &mut index)?;
    if value.is_some() && header(request, query, &mut index)?.is_some() {
        return Err(TransportError("DuplicateHeader", 0));
    }
    Ok(value)
}

// A 206 is a success only for an explicit single-range GET. The matching
// Content-Range is checked before any body bytes are accepted.
fn response_status(
    prepared: &mut Prepared,
    soap: bool,
    requested: Option<Segment>,
    started: Instant,
) -> anyhow::Result<Option<Segment>> {
    let request = &mut prepared.request;
    let status = header(request, WINHTTP_QUERY_STATUS_CODE, &mut 0)?
        .ok_or(TransportError("MissingStatus", 0))?;
    if status == "206" && requested.is_some() {
        return Ok(requested);
    }
    if let Err(err @ TransportError(_, code)) = check_status(&status) {
        if code == 0 {
            return Err(err.into());
        }
        let field = |key| {
            header(request, key, &mut 0)
                .ok()
                .flatten()
                .unwrap_or_default()
        };
        let version = field(WINHTTP_QUERY_VERSION);
        // A server can echo a signed URL in either the reason phrase or the
        // body. Keep only an allowlisted HTTP version and numeric status.
        if prepared.sensitive_query {
            return Err(super::wsus::http_error(code, &version, "", "", &[], false));
        }
        let reason = field(WINHTTP_QUERY_STATUS_TEXT);
        let mime = single_header(request, WINHTTP_QUERY_CONTENT_TYPE)
            .ok()
            .flatten()
            .unwrap_or_default();
        // Never write an error response to a package. Preserve the existing
        // SOAP fault limit, and only inspect short, framed text errors otherwise.
        let mut body = Vec::new();
        let short_text = (400..600).contains(&code)
            && matches!(
                mime.split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase()
                    .as_str(),
                "text/plain" | "text/html"
            )
            && field(WINHTTP_QUERY_CONTENT_LENGTH)
                .parse::<u64>()
                .is_ok_and(|n| (1..=32768).contains(&n));
        let read = if soap && code == 500 {
            Some(receive_body(request, Response::Soap, &mut body, started))
        } else if short_text && request.set_read_timeout(1500).is_ok() {
            // Optional context must never delay a known HTTP error for the
            // full download timeout. The connection will not be reused.
            Some(receive_body(
                request,
                Response::ErrorText,
                &mut body,
                Instant::now(),
            ))
        } else {
            None
        };
        if matches!(read, Some(Err(_))) {
            body.clear();
        }
        return Err(super::wsus::http_error(
            code, &version, &reason, &mime, &body, soap,
        ));
    }
    Ok(None)
}

fn receive_body(
    request: &mut Request,
    kind: Response,
    output: &mut impl Write,
    started: Instant,
) -> HttpResult<()> {
    let length = response_length(request, kind, None)?;
    let timeout = match kind {
        Response::Soap => Duration::from_millis(SOAP_TIMEOUT_MS as u64),
        Response::Package(size) => recovery::timeout(size),
        Response::ErrorText => Duration::from_millis(1500),
    };
    read_data(request, kind, length, output, &mut (started + timeout))
}

fn response_length(
    request: &mut Request,
    kind: Response,
    segment: Option<Segment>,
) -> HttpResult<Option<u64>> {
    if single_header(request, WINHTTP_QUERY_CONTENT_ENCODING)?.is_some_and(|encoding| {
        !matches!(kind, Response::Package(_)) || !encoding.eq_ignore_ascii_case("identity")
    }) {
        return Err(TransportError("ResponseEncoding", 0));
    }
    match (
        segment,
        single_header(request, WINHTTP_QUERY_CONTENT_RANGE)?,
    ) {
        (None, None) => {}
        (Some(expected), Some(range)) if expected.matches(&range) => {
            if single_header(request, WINHTTP_QUERY_CONTENT_TYPE)?
                .is_some_and(|mime| mime.trim().to_ascii_lowercase().starts_with("multipart/"))
            {
                return Err(TransportError("ContentRange", 0));
            }
        }
        _ => return Err(TransportError("ContentRange", 0)),
    }
    kind.length(
        single_header(request, WINHTTP_QUERY_CONTENT_LENGTH)?.as_deref(),
        single_header(request, WINHTTP_QUERY_TRANSFER_ENCODING)?.as_deref(),
    )
    .map_err(framing_error)
}

fn framing_error(state: &'static str) -> TransportError {
    TransportError(
        match state {
            HASH_ERROR => "SizeMismatch",
            "SOAP_SIZE_LIMIT" => "SOAP_SIZE_LIMIT",
            _ => "ResponseLength",
        },
        0,
    )
}

fn read_data(
    request: &mut Request,
    kind: Response,
    length: Option<u64>,
    output: &mut impl Write,
    deadline: &mut Instant,
) -> HttpResult<()> {
    let mut remaining = length.unwrap_or(MAX_SOAP);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if matches!(kind, Response::Package(_)) {
            *deadline += progress::ready().ok_or(TransportError("Cancelled", 0))?;
        }
        if Instant::now() >= *deadline {
            return Err(TransportError("Deadline", ERROR_WINHTTP_TIMEOUT));
        }
        let count = match request {
            Request::Pinned(socket) => socket.read(&mut buf, remaining, *deadline)?,
            Request::Native(native) => {
                let mut count = 0;
                // SAFETY: each read is synchronous and bounded by the live buffer.
                if unsafe {
                    WinHttpReadData(
                        native.request.0,
                        buf.as_mut_ptr().cast(),
                        buf.len() as u32,
                        &mut count,
                    )
                } == 0
                {
                    return Err(last_error("WinHttpReadData"));
                }
                count as usize
            }
        };
        if Instant::now() >= *deadline {
            return Err(TransportError("Deadline", ERROR_WINHTTP_TIMEOUT));
        }
        if count == 0 {
            return match length {
                Some(_) if remaining != 0 && matches!(kind, Response::Package(_)) => {
                    Err(TransportError("EarlyEof", 0))
                }
                Some(_) if remaining != 0 => Err(framing_error(kind.mismatch())),
                None if remaining == MAX_SOAP => Err(TransportError("ResponseLength", 0)),
                _ => Ok(()),
            };
        }
        remaining = remaining.checked_sub(count as u64).ok_or_else(|| {
            framing_error(if length.is_none() {
                "SOAP_SIZE_LIMIT"
            } else {
                kind.mismatch()
            })
        })?;
        output.write_all(&buf[..count]).map_err(|e| {
            TransportError("WriteBody", e.raw_os_error().unwrap_or_default() as u32)
        })?;
    }
}

#[cfg(test)]
pub(super) use tests::oss_fixture;

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(https: bool, skip_certificate_check: bool) -> TransportSecurity {
        TransportSecurity {
            https,
            skip_certificate_check,
        }
    }

    // All fixtures stay local. A transfer on a cache hit would be a test failure.
    const URL: &str =
        "https://10.1.2.3:8531/Content/AB/01020304050607080910111213141516171819AB.msu";

    fn serve_get(
        range: Option<(u64, u64)>,
        serve: impl FnOnce(std::net::TcpStream) + Send + 'static,
    ) -> (u16, std::thread::JoinHandle<()>) {
        serve_object("/Content/test.cab", range, serve)
    }

    fn serve_object(
        target: &'static str,
        range: Option<(u64, u64)>,
        serve: impl FnOnce(std::net::TcpStream) + Send + 'static,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(45)))
                .unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                assert!(headers.len() < 16384);
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                headers.push(byte[0]);
            }
            let request = String::from_utf8(headers).unwrap();
            assert!(request.starts_with(&format!("GET {target} ")));
            let request = request.to_ascii_lowercase();
            assert!(request.contains("accept-encoding: identity"));
            assert!(!request.contains("authorization:"));
            let fields: Vec<_> = request
                .lines()
                .filter(|v| v.starts_with("range:"))
                .collect();
            if let Some((start, end)) = range {
                assert_eq!(fields, vec![format!("range: bytes={start}-{end}")]);
            } else {
                assert!(fields.is_empty(), "unexpected range {fields:?}");
            }
            serve(stream);
        });
        (port, worker)
    }

    // Exercise the real HTTP and file-verification paths without allowing
    // production OSS URLs to resolve to loopback or using an external service.
    pub(crate) fn oss_fixture(target: &'static str, status: u16) -> FetchResult {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Packages");
        let (port, server) = serve_object(target, None, move |mut stream| {
            write!(
                stream,
                "HTTP/1.1 {status} Echo-FIRST\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbad!"
            )
            .unwrap();
        });
        let expected = Expected {
            sha1: "",
            sha256: &"0".repeat(64),
            size: 4,
        };
        let name = expected.filename("CAB").unwrap();
        let mut message = None;
        let err = acquire(&dir, &name, expected, |file| {
            receive_package(
                file,
                expected.size,
                &mut message,
                &mut Recovery::default(),
                || open_request("127.0.0.1", port, target, "", false, mode(false, false)),
            )
        })
        .unwrap_err();
        server.join().unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        (
            err.state,
            String::new(),
            String::new(),
            message,
            Some(err.detail(expected.size)),
        )
    }

    fn loopback(port: u16) -> HttpResult<Prepared> {
        open_request(
            "127.0.0.1",
            port,
            "/Content/test.cab",
            "",
            false,
            mode(false, false),
        )
    }

    fn chunked(mut stream: std::net::TcpStream, mut data: impl Read) {
        stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: identity\r\nConnection: close\r\n\r\n").unwrap();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let count = data.read(&mut buf).unwrap();
            if count == 0 {
                break;
            }
            write!(stream, "{count:x}\r\n").unwrap();
            stream.write_all(&buf[..count]).unwrap();
            stream.write_all(b"\r\n").unwrap();
        }
        stream.write_all(b"0\r\n\r\n").unwrap();
    }

    #[test]
    fn retry_zero_progress_once_and_never_reuse_a_preexisting_prefix() {
        let timeout = TransportError("WinHttpReceiveResponse", ERROR_WINHTTP_TIMEOUT);
        for (op, code) in [
            ("HTTP", 503),
            ("WinHttpSendRequest", 12175),
            ("Deadline", 12002),
            ("WriteBody", 12030),
        ] {
            assert!(!Issue::http(TransportError(op, code)).recoverable_get(false));
        }
        let mut file = tempfile::tempfile().unwrap();
        let mut calls = 0;
        let err = receive_package(&mut file, 4, &mut None, &mut Recovery::default(), || {
            calls += 1;
            Err(timeout)
        })
        .unwrap_err();
        assert_eq!(calls, 2);
        assert_eq!(err.detail(4)["ReceivedBytes"], 0);
        let (port, server) = serve_get(None, |stream| chunked(stream, &b"body"[..]));
        calls = 0;
        receive_package(&mut file, 4, &mut None, &mut Recovery::default(), || {
            calls += 1;
            if calls == 1 {
                Err(TransportError("WinHttpReadData", 12030))
            } else {
                loopback(port)
            }
        })
        .unwrap();
        server.join().unwrap();
        assert_eq!(calls, 2);
        file.rewind().unwrap();
        let mut body = Vec::new();
        file.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"body");
        calls = 0;
        let err = receive_package(&mut file, 8, &mut None, &mut Recovery::default(), || {
            calls += 1;
            Err(timeout)
        })
        .unwrap_err();
        assert_eq!(calls, 0);
        assert_eq!(err.detail(8)["Code"], "NONEMPTY_STAGE");
    }

    #[test]
    fn status_error_keeps_server_text_without_retrying_or_writing() {
        let (port, server) = serve_get(None, |mut stream| {
            stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nbusy").unwrap();
        });
        let mut file = tempfile::tempfile().unwrap();
        let mut message = None;
        let mut calls = 0;
        let err = receive_package(&mut file, 4, &mut message, &mut Recovery::default(), || {
            calls += 1;
            assert_eq!(calls, 1);
            loopback(port)
        })
        .unwrap_err();
        server.join().unwrap();
        assert!(message.unwrap().contains("503"));
        assert_eq!(err.detail(4)["NativeCode"], 503);
        assert_eq!(err.detail(4)["ReceivedBytes"], 0);
    }

    #[test]
    fn signed_query_keeps_original_escapes_and_server_echoes_are_never_reported() {
        const TARGET: &str = "/Patches/Update.cab?Expires=1234&Signature=Fake%2BVal%2Fe+Q%3D";
        let (port, server) = serve_object(TARGET, None, |mut stream| {
            stream.write_all(b"HTTP/1.1 403 FakeSignature\r\nContent-Length: 13\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nFakeSignature").unwrap();
        });
        let mut file = tempfile::tempfile().unwrap();
        let mut message = None;
        let mut progress = Recovery::default();
        let err = receive_package(&mut file, 4, &mut message, &mut progress, || {
            open_request("127.0.0.1", port, TARGET, "", false, mode(false, false))
        })
        .unwrap_err();
        server.join().unwrap();
        assert_eq!(progress.attempts, 1);
        assert!(matches!(
            message.as_deref(),
            Some("HTTP/1.1 403" | "HTTP 403")
        ));
        assert_eq!(err.detail(4)["NativeCode"], 403);
        assert!(!err.detail(4).to_string().contains("Fake"));
        assert_eq!(saved_length(&mut file).unwrap(), 0);
    }

    // Announce the full length, then close without sending the suffix. The
    // reader can observe either an early EOF or a WinHTTP connection error.
    fn interrupted(mut stream: std::net::TcpStream, mut data: impl Read, total: u64, cut: u64) {
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        assert_eq!(
            io::copy(&mut data.by_ref().take(cut), &mut stream).unwrap(),
            cut
        );
        stream.shutdown(std::net::Shutdown::Write).unwrap();
    }

    #[test]
    fn large_package_starts_with_ranges_and_finishes_a_short_last_segment() {
        const STEP: u64 = 8 << 20;
        const SIZE: u64 = (128 << 20) + 17;
        let mut file = tempfile::tempfile().unwrap();
        let mut tasks = Vec::new();
        let mut progress = Recovery::default();
        receive_package(&mut file, SIZE, &mut None, &mut progress, || {
            let start = tasks.len() as u64 * STEP;
            assert!(start < SIZE);
            let end = (start + STEP).min(SIZE) - 1;
            let len = end + 1 - start;
            let (port, task) = serve_get(Some((start, end)), move |mut stream| {
                write!(stream, "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{SIZE}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n").unwrap();
                let mut body = io::repeat((start / STEP) as u8).take(len);
                assert_eq!(io::copy(&mut body, &mut stream).unwrap(), len);
            });
            tasks.push(task);
            loopback(port)
        })
        .unwrap();
        for task in tasks {
            task.join().unwrap();
        }
        assert_eq!((progress.attempts, progress.ranges), (17, 17));
        assert_eq!(saved_length(&mut file).unwrap(), SIZE);
        for i in 0..17 {
            let last = ((i + 1) * STEP).min(SIZE) - 1;
            file.seek(io::SeekFrom::Start(last)).unwrap();
            let mut byte = [0];
            file.read_exact(&mut byte).unwrap();
            assert_eq!(byte, [i as u8]);
        }
    }

    #[test]
    fn initial_range_can_be_missing_or_ignored_without_losing_recovery() {
        const SIZE: u64 = 128 << 20;
        const CUT: u64 = 9 << 20;
        const STEP: u64 = 8 << 20;
        for (ignored, expected) in [(false, "MISSING"), (true, FAILED)] {
            let mut file = tempfile::tempfile().unwrap();
            let mut tasks = Vec::new();
            let mut progress = Recovery::default();
            let err = receive_package(&mut file, SIZE, &mut None, &mut progress, || {
                let start = match tasks.len() {
                    0 => 0,
                    1 if ignored => CUT,
                    _ => panic!("unexpected GET"),
                };
                let (port, task) = serve_get(Some((start, start + STEP - 1)), move |mut stream| {
                    if start == 0 && ignored {
                        // A 200 can provide more than the requested first
                        // range. Resume from all bytes saved before EOF.
                        interrupted(stream, io::repeat(42), SIZE, CUT);
                    } else {
                        stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                    }
                });
                tasks.push(task);
                loopback(port)
            })
            .unwrap_err();
            for task in tasks {
                task.join().unwrap();
            }
            assert_eq!(err.state, expected);
            assert_eq!(progress.attempts, if ignored { 2 } else { 1 });
            assert_eq!(
                saved_length(&mut file).unwrap(),
                if ignored { CUT } else { 0 }
            );
        }
    }

    fn after_interruption(response: &'static str) -> (Transfer<()>, Vec<u8>, Option<String>) {
        let mut file = tempfile::tempfile().unwrap();
        let mut servers = Vec::new();
        let mut message = None;
        let mut progress = Recovery::default();
        let result = receive_package(&mut file, 65_540, &mut message, &mut progress, || {
            let (port, task) = match servers.len() {
                0 => serve_get(None, |s| interrupted(s, io::repeat(42), 65_540, 65_536)),
                1 => serve_get(Some((65_536, 65_539)), move |mut stream| {
                    stream.write_all(response.as_bytes()).unwrap();
                }),
                _ => panic!("unexpected GET"),
            };
            servers.push(task);
            loopback(port)
        });
        for task in servers {
            task.join().unwrap();
        }
        assert_eq!((progress.attempts, progress.ranges), (2, 1));
        file.rewind().unwrap();
        let mut body = Vec::new();
        file.read_to_end(&mut body).unwrap();
        (result.map_err(|err| err.attempts(&progress)), body, message)
    }

    #[test]
    fn only_a_matching_partial_response_can_extend_the_saved_prefix() {
        for response in [
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 65536-65539/65540\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntail",
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 65536-65539/65540\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\ntail\r\n0\r\n\r\n",
        ] {
            let (result, body, _) = after_interruption(response);
            result.unwrap();
            assert_eq!(body.len(), 65540);
            assert!(body[..65536].iter().all(|b| *b == 42));
            assert_eq!(&body[65536..], b"tail");
        }
        for response in [
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 65535-65538/65540\r\nContent-Length: 4\r\nConnection: close\r\n\r\noops",
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 65536-65539/65541\r\nContent-Length: 4\r\nConnection: close\r\n\r\noops",
            "HTTP/1.1 206 Partial Content\r\nContent-Length: 4\r\nConnection: close\r\n\r\noops",
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 65536-65539/65540\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\noops",
        ] {
            let (result, body, _) = after_interruption(response);
            assert!(result.is_err());
            assert_eq!(body, vec![42; 65536]);
        }
    }

    #[test]
    fn range_failure_is_not_a_missing_cab_or_a_reason_to_repeat_a_get() {
        for status in [
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ] {
            let (result, body, message) = after_interruption(status);
            let err = result.unwrap_err();
            assert_eq!(err.state, FAILED);
            assert_eq!(body.len(), 65_536);
            let detail = err.detail(65_540);
            assert_eq!(detail["GetAttempts"], 2);
            assert_eq!(detail["RangeRequests"], 1);
            assert!(message.unwrap().contains(&status[9..12]));
        }
        let (result, _, _) = after_interruption(
            "HTTP/1.1 200 OK\r\nContent-Length: 65540\r\nConnection: close\r\n\r\nagain",
        );
        assert!(result.is_err());
    }

    #[test]
    fn range_ignored_replaces_the_prefix_instead_of_appending() {
        let mut file = tempfile::tempfile().unwrap();
        let mut tasks = Vec::new();
        let mut progress = Recovery::default();
        receive_package(&mut file, 65_540, &mut None, &mut progress, || {
            let (port, task) = match tasks.len() {
                0 => serve_get(None, |s| interrupted(s, io::repeat(42), 65_540, 65_536)),
                1 => serve_get(Some((65_536, 65_539)), |s| {
                    chunked(s, io::repeat(77).take(65_540))
                }),
                _ => panic!("unexpected retry"),
            };
            tasks.push(task);
            loopback(port)
        })
        .unwrap();
        for task in tasks {
            task.join().unwrap();
        }
        assert_eq!(file.metadata().unwrap().len(), 65_540);
        file.rewind().unwrap();
        let mut body = Vec::new();
        file.read_to_end(&mut body).unwrap();
        assert_eq!(body, vec![77; 65_540]);
    }

    #[test]
    #[ignore = "requires the pinned Microsoft EXE from the optional Windows verification workflow"]
    fn kb5138063_real_exe_transfer() {
        const TARGET: &str = "/Patches/DotNet35Setup.EXE?Signature=Mock%2BValue";
        let expected = Expected {
            sha1: "898F7F3A4AF771EAE8EBD8B24FDBAA28D6EBB20B",
            sha256: "5DDD304A7D1CEB5F0D5DF3BA0D954EA1A356A546A50D3C3EC7E120D99014765A",
            size: 105_534_808,
        };
        let mut exe = File::open(std::env::var_os("NEMES_TEST_EXE").unwrap()).unwrap();
        check_digests(&mut exe, expected).unwrap();
        exe.rewind().unwrap();
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Packages");
        let name = expected.filename("EXE").unwrap();
        let (port, server) = serve_object(TARGET, None, move |stream| chunked(stream, exe));
        let result = acquire(&dir, &name, expected, |file| {
            receive_package(
                file,
                expected.size,
                &mut None,
                &mut Recovery::default(),
                || {
                    fallback_request(
                        "mirror.invalid",
                        port,
                        TARGET,
                        "127.0.0.1",
                        false,
                        mode(false, false),
                    )
                },
            )?;
            assert!(fs::read_dir(&dir).unwrap().all(|entry| {
                entry
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|v| v == "tmp")
            }));
            Ok(())
        });
        server.join().unwrap();
        assert_eq!(result.unwrap(), ("VERIFIED", expected.sha256.to_owned()));
        let cached = acquire(&dir, &name, expected, |_| panic!("unexpected GET")).unwrap();
        assert_eq!(cached, ("CACHED", expected.sha256.to_owned()));
        let original = dir.join(&name);
        let verify_local = |kind| {
            local_package(
                &original,
                None,
                expected.sha1,
                expected.sha256,
                expected.size,
                kind,
            )
        };
        assert_eq!(verify_local("EXE").0, "VERIFIED");
        assert_eq!(verify_local("MSU").0, FAILED);
        // A mismatch on either pin invalidates the cache, without a GET.
        let mismatch = Expected {
            sha1: "0000000000000000000000000000000000000000",
            ..expected
        };
        let err = acquire(&dir, &name, mismatch, |_| panic!("unexpected GET")).unwrap_err();
        assert_eq!(err.state, HASH_ERROR);
        println!("Rust EXE VERIFIED and CACHED, rejected a mismatched digest. No execution.");
    }

    #[test]
    #[ignore = "requires a pinned Microsoft CAB from the optional Windows verification workflow"]
    fn kb5137299_real_cab_transfer() {
        let expected = Expected {
            sha1: "3713B1ADD8E422F548A8AD47E75862B49760C06A",
            sha256: "8D24EB435883469C0BF203FD992C9F7AAA786E4DB3883414D94B21434129FF08",
            size: 106487352,
        };
        let mut cab = File::open(std::env::var_os("NEMES_TEST_CAB").unwrap()).unwrap();
        check_digests(&mut cab, expected).unwrap();
        cab.rewind().unwrap();
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Packages");
        let name = expected.filename("CAB").unwrap();
        let (port, server) = serve_get(None, move |stream| {
            // Simulate a cold WSUS content service beyond the old 30-second timeout.
            std::thread::sleep(Duration::from_secs(35));
            chunked(stream, cab);
        });
        let mut calls = 0;
        let result = acquire(&dir, &name, expected, |file| {
            receive_package(
                file,
                expected.size,
                &mut None,
                &mut Recovery::default(),
                || {
                    calls += 1;
                    assert_eq!(calls, 1, "cold response must succeed on the first GET");
                    loopback(port)
                },
            )
        })
        .unwrap();
        server.join().unwrap();
        assert_eq!(result, ("VERIFIED", expected.sha256.to_string()));
        let cached = acquire(&dir, &name, expected, |_| panic!("unexpected GET")).unwrap();
        assert_eq!(cached, ("CACHED", expected.sha256.to_string()));
        println!("Rust CAB VERIFIED and CACHED after 35s to first byte, one chunked GET");

        // Replay the observed interruption on a fresh staging file. These
        // numbers are independent of the production range planner.
        const CUT: u64 = 31_911_097;
        let dir = root.path().join("Resumed");
        let mut progress = Recovery::default();
        let mut tasks = Vec::new();
        let result = acquire(&dir, &name, expected, |file| {
            receive_package(file, expected.size, &mut None, &mut progress, || {
                let n = tasks.len();
                let mut cab = File::open(std::env::var_os("NEMES_TEST_CAB").unwrap()).unwrap();
                let (port, task) = if n == 0 {
                    serve_get(None, move |s| interrupted(s, cab, expected.size, CUT))
                } else {
                    assert!(n <= 9);
                    let start = CUT + (n as u64 - 1) * 8_388_608;
                    let end = (start + 8_388_608).min(expected.size) - 1;
                    let count = end - start + 1;
                    serve_get(Some((start, end)), move |mut stream| {
                        write!(stream,"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/106487352\r\nContent-Length: {count}\r\nConnection: close\r\n\r\n").unwrap();
                        cab.seek(io::SeekFrom::Start(start)).unwrap();
                        assert_eq!(io::copy(&mut cab.take(count), &mut stream).unwrap(), count);
                    })
                };
                tasks.push(task);
                loopback(port)
            })
        });
        for task in tasks {
            task.join().unwrap();
        }
        assert_eq!(result.unwrap(), ("VERIFIED", expected.sha256.to_string()));
        assert_eq!((progress.attempts, progress.ranges), (10, 9));
        let cached = acquire(&dir, &name, expected, |_| panic!("unexpected transfer")).unwrap();
        assert_eq!(cached, ("CACHED", expected.sha256.to_string()));
        println!(
            "Rust CAB recovery VERIFIED and CACHED after 31911097 bytes, 10 GETs including 9 ranges"
        );
    }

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
            let problem = fetch(&dir, url, "", digest, size, "", false);
            assert_eq!(problem.0, FAILED);
            assert_eq!(problem.4.unwrap()["Stage"], "Request");
        }
        for (url, pin) in [
            ("https://updates.example.test/patch.msu", ""),
            ("https://updates.example.test/patch.msu", "127.0.0.1"),
            ("https://updates.example.test/patch.msu", "192.0.2.1"),
            ("https://updates.example.test/patch.msu", "10.0.0.01"),
            (URL, "10.1.2.4"),
        ] {
            let problem = fetch(&dir, url, "", &hash, 1, pin, true);
            assert_eq!(problem.0, FAILED);
            assert_eq!(problem.4.unwrap()["Code"], "AddressPolicy");
        }
        for (url, pin) in [
            ("https://updates.example.test/patch.msu", ""),
            ("https://updates.example.test/patch.msu", "127.0.0.1"),
            ("https://updates.example.test/patch.msu", "169.254.169.254"),
            ("http://127.0.0.1/patch.cab", ""),
            ("http://10.1.2.3/patch.cab", "10.1.2.4"),
            ("file:///patch.cab", ""),
        ] {
            let problem = fetch_oss(&dir, url, "", &hash, 1, pin);
            assert_eq!(problem.0, FAILED);
            assert_eq!(problem.4.unwrap()["Stage"], "Request");
        }
        assert!(!dir.exists());
    }

    #[test]
    fn optional_http_error_context_needs_a_small_framed_body() {
        assert_eq!(
            Response::ErrorText.length(Some("32768"), None),
            Ok(Some(32768))
        );
        for bad in [None, Some("0"), Some("32769"), Some("invalid")] {
            assert!(Response::ErrorText.length(bad, None).is_err());
        }
        assert!(Response::ErrorText.length(None, Some("chunked")).is_err());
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
    fn exe_header_requires_an_executable_pe_and_bounded_section_table() {
        let mut header = [0u8; 512];
        let valid =
            |data: &[u8]| executable_header(&mut io::Cursor::new(data), data.len() as u64).unwrap();
        assert!(!valid(b"MSCF"));
        assert!(!valid(b"MSWIM\0\0\0"));
        header[..2].copy_from_slice(b"MZ");
        header[60] = 64;
        assert!(!valid(&header));
        header[64..68].copy_from_slice(b"PE\0\0");
        header[70] = 1;
        header[84] = 224;
        header[86] = 2;
        for magic in [0x10bu16, 0x20b] {
            header[88..90].copy_from_slice(&magic.to_le_bytes());
            assert!(valid(&header));
            assert!(!valid(&header[..90]));
        }
        header[87] = 0x20; // DLL
        assert!(!valid(&header));
        header[87] = 0;
        header[63] = 0xff; // out-of-bounds e_lfanew
        assert!(!valid(&header));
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
        let sha1_only = Expected { sha256: "", ..both };
        assert_eq!(both.filename("CAB"), Some(format!("{sha256}.cab")));
        assert_eq!(both.filename("MSU"), Some(format!("{sha256}.msu")));
        assert_eq!(both.filename("EXE"), Some(format!("{sha256}.exe")));
        assert!(both.filename("DLL").is_none());
        assert!(Expected { sha1: "", ..both }.filename("EXE").is_none());
        assert!(sha1_only.filename("EXE").is_none());
        assert!(sha1_only.filename("MSU").is_none());
        assert!(Expected { size: 0, ..both }.filename("MSU").is_none());
        assert_eq!(check_digests(&mut &b"abc"[..], sha1_only), Err(HASH_ERROR));
        for expected in [both, Expected { sha1: "", ..both }] {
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
        assert!(
            Expected {
                sha1: "123",
                ..both
            }
            .filename("MSU")
            .is_none()
        );
    }

    #[test]
    fn soap_and_package_framing_have_separate_bounds() {
        let soap = Response::Soap;
        let package = Response::Package(MAX_SIZE);
        assert_eq!(soap.length(None, Some("chunked")), Ok(None));
        assert_eq!(soap.length(Some("4194304"), None), Ok(Some(MAX_SOAP)));
        assert_eq!(package.length(Some("8589934592"), None), Ok(Some(MAX_SIZE)));
        assert_eq!(
            Response::Package(10).length(Some("11"), None),
            Err(HASH_ERROR)
        );
        assert_eq!(soap.length(Some("4194305"), None), Err("SOAP_SIZE_LIMIT"));
        assert!(package.length(Some("8589934593"), None).is_err());
        assert_eq!(package.length(None, Some("chunked")), Ok(Some(MAX_SIZE)));
        assert_eq!(
            Response::Package(106487352).length(None, Some("Chunked")),
            Ok(Some(106487352))
        );
        for size in [0, MAX_SIZE + 1] {
            assert!(
                Response::Package(size)
                    .length(None, Some("chunked"))
                    .is_err()
            );
        }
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
    fn allow_only_matching_wsus_queries_and_registration() {
        let client = "/ClientWebService/Client.asmx";
        let auth = "/SimpleAuthWebService/SimpleAuth.asmx";
        let base = "http://www.microsoft.com/SoftwareDistribution/Server/";
        for (path, op) in [
            (client, "ClientWebService/GetConfig"),
            (client, "ClientWebService/GetCookie"),
            (client, "ClientWebService/RegisterComputer"),
            (client, "ClientWebService/GetFileLocations"),
            (client, "ClientWebService/SyncUpdates"),
            (client, "ClientWebService/GetExtendedUpdateInfo"),
            (client, "ClientWebService/GetExtendedUpdateInfo2"),
            (auth, "SimpleAuthWebService/GetAuthorizationCookie"),
        ] {
            let action = format!("{base}{op}");
            let headers = String::from_utf16(&soap_headers(path, &action).unwrap()).unwrap();
            assert!(headers.contains(&format!("SOAPAction: \"{action}\"\r\n")));
            assert!(headers.contains("Content-Type: text/xml; charset=utf-8"));
            assert!(soap_headers(if path == client { auth } else { client }, &action).is_err());
            assert!(soap_headers(path, &format!("{action}\r\nSomething: invalid")).is_err());
            for security in [mode(true, false), mode(true, true), mode(false, false)] {
                let err = post(
                    "wsus.example.test",
                    8531,
                    "",
                    path,
                    &action,
                    b"<x/>",
                    security,
                )
                .unwrap_err();
                assert!(matches!(
                    err.downcast_ref::<TransportError>(),
                    Some(TransportError("AddressPolicy", 0))
                ));
            }
        }
        for blocked in [
            "Other",
            "ReportEventBatch",
            "ReportInventory",
            "RegisterComputer2",
        ] {
            assert!(soap_headers(client, &format!("{base}ClientWebService/{blocked}")).is_err());
        }
    }

    #[test]
    fn only_absent_or_withdrawn_packages_are_missing() {
        assert!(check_status("200").is_ok());
        for status in ["404", "410"] {
            assert_eq!(
                check_status(status).map_err(package_failure),
                Err("MISSING")
            );
        }
        for status in ["401", "403"] {
            assert_eq!(
                check_status(status).map_err(package_failure),
                Err("ACCESS_DENIED")
            );
        }
        for status in ["206", "302", "407", "429", "500", "503", ""] {
            assert_eq!(check_status(status).map_err(package_failure), Err(FAILED));
        }
    }

    #[test]
    fn transport_diagnostics_keep_numeric_status_without_response_text() {
        for status in [301, 401, 403, 404, 407, 500, 503] {
            let err = check_status(&status.to_string()).unwrap_err();
            assert_eq!((err.0, err.1), ("HTTP", status));
        }
        let err = check_status("HTTP/1.1 403 private response").unwrap_err();
        assert_eq!((err.0, err.1), ("HTTP", 0));
        assert_eq!(
            package_failure(TransportError("SizeMismatch", 0)),
            HASH_ERROR
        );
    }

    #[test]
    fn tls_diagnostics_are_per_request_and_ignore_late_callbacks() {
        fn notify(id: usize, mut flags: u32) {
            // SAFETY: synchronous invocation with a DWORD as in WinHTTP.
            unsafe {
                tls_callback(
                    null_mut(),
                    id,
                    WINHTTP_CALLBACK_STATUS_SECURE_FAILURE,
                    (&raw mut flags).cast(),
                    size_of::<u32>() as u32,
                );
            }
        }
        let failure = || TransportError("WinHttpSendRequest", ERROR_WINHTTP_SECURE_FAILURE);
        let other = TlsWatch::new();
        for (flags, expected) in [
            (
                WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID,
                "TLS_CERT_CN_INVALID",
            ),
            (WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA, "TLS_INVALID_CA"),
            (
                WINHTTP_CALLBACK_STATUS_FLAG_CERT_DATE_INVALID,
                "TLS_CERT_DATE_INVALID",
            ),
            (
                WINHTTP_CALLBACK_STATUS_FLAG_CERT_WRONG_USAGE,
                "TLS_CERT_WRONG_USAGE",
            ),
            (
                WINHTTP_CALLBACK_STATUS_FLAG_CERT_REVOKED
                    | WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CERT,
                "TLS_CERT_REVOKED",
            ),
            (
                WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR,
                "TLS_SECURITY_CHANNEL_ERROR",
            ),
        ] {
            let watch = TlsWatch::new();
            let id = watch.0;
            notify(id, flags);
            let error = watch.error(failure());
            assert_eq!((error.0, error.1), (expected, 12175));
            let timeout = watch.error(TransportError(
                "WinHttpReceiveResponse",
                ERROR_WINHTTP_TIMEOUT,
            ));
            assert_eq!((timeout.0, timeout.1), ("WinHttpReceiveResponse", 12002));
            drop(watch);
            notify(id, flags);
            assert!(!TLS_FLAGS.lock().unwrap().contains_key(&id));
        }
        assert_eq!(other.error(failure()).0, "WinHttpSendRequest");
    }

    #[test]
    fn configure_direct_requests_before_any_network_io() {
        // WinHttpConnect prepares a handle. Only WinHttpSendRequest performs I/O.
        assert_eq!(certificate_exceptions(&mode(true, false)), None);
        assert_eq!(certificate_exceptions(&mode(true, true)), Some(0x3300));
        assert_eq!(certificate_exceptions(&mode(false, true)), None);
        assert_eq!(certificate_exceptions(&mode(false, false)), None);
        for error in [
            TransportError("WinHttpSendRequest", 12009),
            TransportError(PIN_OPERATION, 12175),
            TransportError(PIN_OPERATION, 5),
        ] {
            let result = fallback_on_unsupported_pin(error, || panic!("unexpected fallback"));
            assert!(
                matches!(result, Err(TransportError(op, code)) if (op,code)==(error.0,error.1))
            );
        }
        for (soap, path) in [
            (
                false,
                "/Content/AB/01020304050607080910111213141516171819AB.msu",
            ),
            (true, "/ClientWebService/Client.asmx"),
        ] {
            for (https, skip) in [(true, false), (true, true), (false, false), (true, false)] {
                let port = if https { 8531 } else { 8530 };
                let prepared =
                    prepare("10.1.2.3", port, path, "", soap, mode(https, skip)).unwrap();
                let Request::Native(native) = prepared.request else {
                    panic!("IP literal must use WinHTTP")
                };
                assert_eq!(native.tls_watch.is_some(), https);
                assert!(prepare("127.0.0.1", port, path, "", soap, mode(https, skip)).is_err());
                prepare(
                    "updates.example.test",
                    port,
                    path,
                    "10.1.2.3",
                    soap,
                    mode(https, skip),
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn cancelled_stage_resumes_at_checked_boundary_and_rejects_bad_final_digest() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Packages");
        let size = checkpoint::BLOCK + 4;
        let digest = "0".repeat(64);
        let expected = Expected {
            sha1: "",
            sha256: &digest,
            size,
        };
        let name = expected.filename("CAB").unwrap();
        let key = checkpoint::key(URL, &name, size, false, false);
        let interrupted = acquire_inner(&dir, &name, expected, Some(&key), |file, log| {
            let mut sink = Sink {
                file,
                log,
                journal: checkpoint::Journal::default(),
            };
            sink.write_all(&vec![0x41; checkpoint::BLOCK as usize + 1])
                .unwrap();
            Err(Issue::cancelled())
        });
        assert_eq!(interrupted.unwrap_err().state, "CANCELLED");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        assert!(!dir.join(&name).exists());

        let resumed = acquire_inner(&dir, &name, expected, Some(&key), |file, log| {
            assert_eq!(saved_length(file)?, checkpoint::BLOCK);
            let (port, worker) = serve_get(Some((checkpoint::BLOCK, size - 1)), |mut stream| {
                stream.write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 1048576-1048579/1048580\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntail").unwrap();
            });
            receive_checked(file, log, size, &mut None, &mut Recovery::default(), || {
                loopback(port)
            })?;
            worker.join().unwrap();
            Ok(())
        });
        assert_eq!(resumed.unwrap_err().state, HASH_ERROR);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    }

    #[test]
    fn hard_linked_recovery_data_is_never_changed() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Packages");
        fs::create_dir(&dir).unwrap();
        let size = checkpoint::BLOCK + 1;
        let digest = "0".repeat(64);
        let expected = Expected {
            sha1: "",
            sha256: &digest,
            size,
        };
        let name = expected.filename("CAB").unwrap();
        let key = checkpoint::key(URL, &name, size, false, false);
        let other = root.path().join("user-file");
        fs::write(&other, b"unchanged").unwrap();
        let partial = dir.join(format!(".{key}.part"));
        fs::hard_link(&other, &partial).unwrap();
        assert!(
            acquire_inner(&dir, &name, expected, Some(&key), |_, _| panic!(
                "must not receive"
            ))
            .is_err()
        );
        assert_eq!(fs::read(&other).unwrap(), b"unchanged");
        assert_eq!(fs::read(&partial).unwrap(), b"unchanged");
    }

    #[test]
    fn never_publish_bad_bytes_or_reuse_unsigned_cache() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("Packages");
        // A valid, unsigned, uncompressed cabinet containing a one-byte a.txt.
        // Test the trust decision independently of malformed input handling.
        let cabinet = hex::decode(concat!(
            "4d534346000000004b000000000000002c000000000000000301010001000000",
            "00000000420000000100000001000000000000000000215c00002000612e7478",
            "7400000000000100010061"
        ))
        .unwrap();
        let data = cabinet.as_slice();
        let size = data.len() as u64;
        let digest = hex::encode_upper(Sha256::digest(data));
        let expected = Expected {
            sha1: "",
            sha256: &digest,
            size,
        };
        let name = expected.filename("MSU").unwrap();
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
                HASH_ERROR,
            ),
            (expected, "SIGNATURE_ERROR"),
        ] {
            assert_eq!(
                acquire(&dir, &name, expected, |file| {
                    file.write_all(data)
                        .map_err(|e| Issue::io("Write", "WriteBody", e))
                })
                .map_err(|issue| issue.state),
                Err(state)
            );
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
            fs::write(&target, data).unwrap();
            assert_eq!(
                acquire(&dir, &name, expected, |_| panic!("unexpected transfer"))
                    .map_err(|issue| issue.state),
                Err(state)
            );
            assert_eq!(fs::read(&target).unwrap(), data);
            fs::remove_file(&target).unwrap();
        }
        fs::write(&target, data).unwrap();
        fs::hard_link(&target, root.path().join("alias")).unwrap();
        assert_eq!(
            acquire(&dir, &name, expected, |_| panic!("unexpected transfer"))
                .map_err(|issue| issue.state),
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
        assert!(staged.publish(&target).is_err());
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
    fn application_root_is_only_considered_after_a_microsoft_system_root_miss() {
        for (initial, next, count, accepted) in [
            (0, 1, 1, true),
            (CERT_E_UNTRUSTEDROOT as u32, 0, 2, true),
            (
                CERT_E_UNTRUSTEDROOT as u32,
                CERT_E_UNTRUSTEDROOT as u32,
                2,
                false,
            ),
            (0x800B0101, 0, 1, false),
        ] {
            let mut calls = 0;
            let checked = microsoft_root(|flags| {
                calls += 1;
                assert_eq!(flags, if calls == 1 { 0x40000 } else { 0x60000 });
                Ok(if calls == 1 { initial } else { next })
            });
            assert_eq!(calls, count);
            assert_eq!(checked.is_ok(), accepted);
        }
        let mut calls = 0;
        assert!(
            microsoft_root(|_| {
                calls += 1;
                Err(trust_failure("ROOT_POLICY_API"))
            })
            .is_err()
        );
        assert_eq!(calls, 1);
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
        let name = expected.filename("MSU").unwrap();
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
            verify(&mut staged.file, &staging_path, expected, "MSU").map_err(|issue| issue.state),
            Err(FAILED)
        );
        drop(staged);
        assert!(!staging_path.exists());

        let dir = root.path().join("Packages");
        assert_eq!(
            acquire(&dir, &name, expected, |file| {
                file.write_all(&data)
                    .map_err(|e| Issue::io("Write", "WriteBody", e))
            })
            .map_err(|issue| issue.state),
            Err(FAILED)
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        fs::write(dir.join(&name), &data).unwrap();
        let err = fetch(&dir, URL, "", &digest, size, "", true);
        assert_eq!(err.0, FAILED);
        assert_eq!(err.4.unwrap()["Code"], "PACKAGE_FORMAT");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::write(dir.join(&name), vec![0; data.len()]).unwrap();
        let err = fetch(&dir, URL, "", &digest, size, "", true);
        assert_eq!(err.0, HASH_ERROR);
        assert_eq!(err.4.unwrap()["Code"], "HASH_MISMATCH");
    }
}
