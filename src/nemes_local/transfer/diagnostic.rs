//! Transfer errors are local evidence. Keep raw server text separate. Never
//! serialize URLs, headers, process environment, paths or arbitrary OS strings.
use super::{FAILED, HASH_ERROR, Recovery, TransportError, package_failure};
use serde_json::{Value, json};
use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Issue {
    pub state: &'static str,
    stage: &'static str,
    code: &'static str,
    native: u32,
    bytes: Option<u64>,
    attempts: u32,
    ranges: u32,
}
pub(super) type Transfer<T> = Result<T, Issue>;

impl Issue {
    pub(super) fn new(stage: &'static str, code: &'static str) -> Self {
        Self {
            state: FAILED,
            stage,
            code,
            native: 0,
            bytes: None,
            attempts: 0,
            ranges: 0,
        }
    }

    pub(super) fn cancelled() -> Self {
        Self {
            state: "CANCELLED",
            ..Self::new("Receive", "CANCELLED")
        }
    }

    pub(super) fn retain_prefix(self) -> bool {
        self.state == "CANCELLED"
            || self.recoverable_get(true)
            || matches!(self.native, 10060 | 10061 | 12002 | 12029 | 12030 | 12031)
            || matches!(
                (self.code, self.native),
                ("HTTP_ERROR", 408 | 429 | 500..=599)
            )
    }

    pub(super) fn io(stage: &'static str, code: &'static str, err: io::Error) -> Self {
        Self::new(stage, code).native(err.raw_os_error().unwrap_or_default() as u32)
    }

    pub(super) fn path(stage: &'static str, err: anyhow::Error) -> Self {
        match err.downcast::<io::Error>() {
            Ok(cause) => Self::io(stage, "PATH_READ", cause),
            Err(_) => Self::new(stage, "PATH_REJECTED"),
        }
    }

    pub(super) fn http(err: TransportError) -> Self {
        let TransportError(op, number) = err;
        let (stage, code) = match op {
            "HTTP" => ("Response", "HTTP_ERROR"),
            "WinHttpQueryHeaders"
            | "MissingStatus"
            | "InvalidHeader"
            | "DuplicateHeader"
            | "ResponseEncoding"
            | "ResponseLength"
            | "ContentRange" => ("Response", op),
            "SizeMismatch" | "EarlyEof" | "WinHttpReadData" | "PinnedRead" | "Deadline" => {
                ("Receive", op)
            }
            "WriteBody" => ("Write", op),
            _ => ("Request", op),
        };
        Self {
            state: package_failure(err),
            native: number,
            ..Self::new(stage, code)
        }
    }

    pub(super) fn native(mut self, value: u32) -> Self {
        self.native = value;
        self
    }
    pub(super) fn bytes(mut self, value: u64) -> Self {
        self.bytes = Some(value);
        self
    }
    pub(super) fn verification(state: &'static str, code: &'static str) -> Self {
        Self {
            state,
            ..Self::new("Verify", code)
        }
    }

    pub(super) fn attempts(mut self, progress: &Recovery) -> Self {
        self.attempts = progress.attempts;
        self.ranges = progress.ranges;
        self
    }

    pub(super) fn recoverable_get(self, has_prefix_or_range: bool) -> bool {
        if self.code == "EarlyEof" {
            return has_prefix_or_range;
        }
        matches!(
            self.code,
            "WinHttpSendRequest"
                | "WinHttpReceiveResponse"
                | "WinHttpReadData"
                | "PinnedSend"
                | "PinnedRead"
        ) && matches!(self.native, 12002 | 12030 | 12031)
    }

    fn guidance(self) -> (&'static str, &'static str) {
        match (self.stage, self.code, self.native) {
            (_, "CANCELLED", _) => (
                "已取消下载。再次下载时会复核已保存的分段。",
                "Download cancelled. Saved blocks will be rechecked on the next download.",
            ),
            ("Request" | "Receive", _, 10060 | 12002) => (
                "等待文件超时，请检查下载服务和网络。",
                "The file request timed out. Check the download server and network.",
            ),
            ("Request", "PinnedConnect", _) | ("Request", _, 12029..=12031) => (
                "无法连接到下载服务或连接已中断，请核对端口和防火墙。",
                "The file connection failed or was interrupted. Check the port and firewall.",
            ),
            ("Request", "PinnedTls", _) | ("Request", _, 12175) => (
                "内容服务 TLS 协商或证书校验失败，请核对协议、端口和证书。",
                "Content TLS negotiation or certificate verification failed. Check protocol, port and certificate.",
            ),
            ("Request", "AddressPolicy" | "URL_POLICY", _) => (
                "文件地址不符合所选下载来源的限制。",
                "The package URL does not meet the selected source's restrictions.",
            ),
            ("Request", "PACKAGE_METADATA", _) => (
                "包大小或摘要无效，已停止下载。",
                "The expected size or digest is invalid. Download stopped.",
            ),
            ("Request", _, _) => (
                "未能完成文件请求，请核对下载服务和网络。",
                "The file request failed. Check the download server and network.",
            ),
            ("Response", "ContentRange", _) | ("Response", "HTTP_ERROR", 416) => (
                "文件范围不匹配或服务器拒绝分段请求。请检查源文件大小及网关对 Range 的支持。",
                "Unexpected or rejected byte range. Check the source file size and gateway support for Range requests.",
            ),
            ("Response", "HTTP_ERROR", 401 | 403) => (
                "文件访问被拒，请核对下载权限及 HTTPS 设置。",
                "Access denied. Check download permissions and HTTPS settings.",
            ),
            ("Response", "HTTP_ERROR", 404 | 410) => (
                "下载服务找不到指定文件，请检查文件路径和缓存。",
                "The server could not find the file. Check the file path and cache.",
            ),
            ("Response", "HTTP_ERROR", _) => (
                "下载服务返回异常 HTTP 状态，请核对服务端日志。",
                "Unexpected HTTP status. Check the server logs.",
            ),
            ("Response", _, _) => (
                "文件响应头缺失或不受支持。请检查代理、分块传输和内容编码。",
                "Missing or unsupported response headers. Check proxies, transfer framing and content encoding.",
            ),
            ("Receive", "SizeMismatch", _) | ("Verify", "SIZE_MISMATCH", _) => (
                "文件长度与已知大小不符，请核对内容缓存和中断的传输。",
                "File length differs from the expected size. Check the cache and interrupted transfers.",
            ),
            ("Receive", "WinHttpReadData" | "PinnedRead", 12030 | 12031)
            | ("Receive", "EarlyEof", _) => (
                "文件传输连接中断。请核对服务端日志、网关超时和 Range 请求记录。未发布残缺补丁。",
                "The file connection was interrupted. Check server logs, gateway timeouts and Range requests. No incomplete package was published.",
            ),
            ("Receive", _, _) => (
                "文件接收中断，请核对网络及下载服务。",
                "File reception was interrupted. Check the network and download server.",
            ),
            ("Verify", _, _) if self.state == HASH_ERROR => (
                "文件摘要不符，请核对本机缓存和源文件。请勿安装。",
                "Digest mismatch. Check the local cache and source file. Do not install.",
            ),
            ("Verify", "ROOT_POLICY_API" | "MICROSOFT_ROOT", _) => (
                "微软根证书策略核验失败，请核对离线根证书和本机信任策略。",
                "Microsoft root policy verification failed. Check offline roots and local trust policy.",
            ),
            ("Verify", "ORGANIZATION_READ" | "MICROSOFT_ORGANIZATION", _) => (
                "无法确认签名组织为微软，请核对更新包来源。",
                "Cannot confirm Microsoft as the signing organization. Check the package source.",
            ),
            ("Verify", _, _) if self.state == "SIGNATURE_ERROR" => (
                "未能核验微软签名，请核对离线信任链和文件完整性。请勿安装。",
                "Microsoft signature verification failed. Check the offline trust chain and file integrity. Do not install.",
            ),
            ("Verify", "PACKAGE_FORMAT", _) => (
                "文件格式与所选补丁不匹配，请核对源文件。",
                "The file format does not match the selected package. Check the source file.",
            ),
            (_, "PATH_REJECTED" | "UNSAFE_FILE", _) => (
                "请核对程序及 Packages 目录是否位于本机固定磁盘，路径不得包含重解析点或多重硬链接。",
                "Check that the app and Packages are on a local fixed drive without reparse points or multiple hard links.",
            ),
            (_, _, 5) => (
                "访问被拒。请检查程序同级 Packages 的读写权限及安全策略。",
                "Access denied. Check permissions for Packages beside the app and review security policy.",
            ),
            (_, _, 32 | 33) => (
                "文件被占用，请检查是否有其他下载或校验正在使用该文件。",
                "The file is locked. Check for another transfer or verification in progress.",
            ),
            (_, _, 39 | 112) => (
                "本地磁盘空间不足，请检查程序所在磁盘的可用空间。",
                "Insufficient disk space. Check free space on the app drive.",
            ),
            (_, _, 206) => (
                "本机路径过长，请使用较短的程序目录。",
                "The local path is too long. Use a shorter application folder.",
            ),
            ("Directory", _, _) => (
                "无法创建或打开程序同级的 Packages 目录，请核对目录权限。",
                "Cannot create or open Packages beside the app. Check folder permissions.",
            ),
            ("Create", _, _) => (
                "无法创建临时文件，请检查 Packages 目录的写入权限。",
                "Cannot create a temporary file. Check write access to Packages.",
            ),
            ("Cache", _, _) => (
                "无法读取已有缓存文件，请核对文件属性和权限。",
                "Cannot read the cached file. Check its attributes and permissions.",
            ),
            ("Verify", _, _) => (
                "读取或校验文件失败，请检查磁盘和文件权限。",
                "Cannot read or verify the file. Check disk and file access.",
            ),
            ("Publish", _, _) => (
                "文件已核验但未能保存到最终路径。请核对同名文件及目录权限。",
                "Verification succeeded but the file could not be published. Check for an existing file and folder permissions.",
            ),
            _ => (
                "写入补丁文件失败，请核对磁盘空间和写入权限。",
                "Cannot write the package. Check free space and write permissions.",
            ),
        }
    }

    pub(super) fn detail(self, expected: u64) -> Value {
        let (zh, en) = self.guidance();
        let mut detail = json!({"Stage":self.stage,"Code":self.code,"Message":zh,"MessageEn":en,"ExpectedBytes":expected});
        if self.native != 0 {
            detail["NativeCode"] = json!(self.native);
        }
        if self.attempts > 0 {
            detail["GetAttempts"] = json!(self.attempts);
            detail["RangeRequests"] = json!(self.ranges);
        }
        if let Some(bytes) = self.bytes {
            detail["ReceivedBytes"] = json!(bytes);
        }
        detail
    }
}
