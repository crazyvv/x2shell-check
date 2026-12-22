//! Offline, bilingual reports for the Windows local check.
use super::installation;
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{BufWriter, Write},
    path::Path,
};

// Preserve the summary column order independently of JSON map ordering.
const FIELDS: &[(&str, &str)] = &[
    ("主机", "Host"),
    ("采集UTC", "CollectedUTC"),
    ("CVE", "CVE"),
    ("等级", "Risk"),
    ("补丁状态", "PatchState"),
    ("操作系统", "OperatingSystem"),
    ("IIS", "IISVersion"),
    ("W3SVC", "W3SVC"),
    ("ASPNET", "ASPNet"),
    ("Net35", "Net35"),
    ("Net4", "Net4"),
    ("适用KB", "ApplicableKBs"),
    ("检出KB", "DetectedKBs"),
    ("未检出KB", "UndetectedKBs"),
    ("DLL版本", "DiskVersion"),
    ("整机启动UTC", "BootUTC"),
    ("重启验证", "Restart"),
    ("待重启标志", "PendingFlags"),
    ("加载版本", "LoadedVersion"),
    ("回溯天数", "LookbackDays"),
    ("可疑请求", "Requests"),
    ("入侵关联线索", "CorrelatedIndicators"),
    ("异常进程", "Processes"),
    ("可疑WebShell", "WebShell"),
    ("可疑文件", "Files"),
    ("持久化等线索", "PersistenceAndOther"),
    ("日志覆盖", "LogCoverage"),
    ("缺口种类", "GapTypes"),
    ("建议", "Advice"),
    ("退出码", "ExitCode"),
    ("工具版本", "ToolVersion"),
    ("补丁状态说明", "PatchDescription"),
    ("重启验证说明", "RestartDescription"),
    ("W3SVC说明", "ServiceDescription"),
    ("Net35说明", "Net35Description"),
    ("待重启标志说明", "PendingDescription"),
    ("IIS组件", "IISComponents"),
    ("Web服务安装", "WebServiceInstalled"),
    ("IIS识别依据", "IISEvidence"),
    ("W3C日志配置", "W3CLogging"),
    ("普通清单条数", "Inventory"),
    ("清单省略条数", "OmittedInventory"),
];

// Keep both original language blocks in place before appending new columns.
const EVIDENCE_FIELDS: &[(&str, &str)] = &[
    ("组件状态", "ComponentState"),
    ("组件状态说明", "ComponentDescription"),
    ("运行时状态", "RuntimeState"),
    ("运行时状态说明", "RuntimeDescription"),
    ("入侵线索状态", "IncidentState"),
    ("入侵线索状态说明", "IncidentDescription"),
    ("采集覆盖状态", "CoverageState"),
    ("采集覆盖状态说明", "CoverageDescription"),
    ("需复核线索数", "FindingCount"),
    ("已知恶意文件数", "MaliciousFileCount"),
];

// Keep legacy fields scoped to Framework. Append explicitly scoped sets
// so CSV consumers never have to infer which reboot or KB a rating describes.
const CHECKS: &[(&str, &str, &str)] = &[
    ("框架", "Framework", "CVE-2026-142748"),
    ("IIS", "IIS", "CVE-2026-105519"),
    ("HTTP.sys", "HttpSys", "CVE-2026-145705"),
];

// Preserve both pre-2.9 language blocks, appending the third check and the
// cross-source analysis only after the legacy installation-order fields.
const LEGACY_CHECK_COUNT: usize = 2;
const RESPONSE_FIELDS: &[(&str, &str, &str)] = &[
    ("拦截数", "Blocked", "已拦截 / Blocked"),
    ("复核数", "Review", "需复核 / Needs review"),
    ("应急建议", "Response", "应急建议 / Incident response"),
];
const HUNT_SIDE_FIELDS: &[(&str, &str, &str)] = &[
    ("分析可疑数", "Attempts", "可疑总数 / Suspicious"),
    ("分析拦截数", "Blocked", "已拦截 / Blocked"),
    ("分析复核数", "Review", "需复核 / Review"),
    ("安装前", "Before", "补丁安装前 / Before update"),
    ("安装后", "After", "补丁安装后 / After update"),
    ("时序未知", "UnknownTime", "时序未知 / Timing unknown"),
];
const HUNT_FIELDS: &[(&str, &str, &str, &str)] = &[
    ("分析文件数", "HuntFiles", "Hunt", "Files"),
    ("分析记录数", "HuntRecords", "Hunt", "Records"),
    ("重复记录数", "HuntDuplicates", "Hunt", "Duplicates"),
    ("跳过记录数", "HuntSkipped", "Hunt", "Skipped"),
    ("分析受限", "HuntLimited", "Hunt", "Limited"),
    (
        "HTTP.sys响应覆盖",
        "HuntHttpSysCoverage",
        "Hunt",
        "HttpSysCoverage",
    ),
    ("ViewState异常数", "HuntViewState", "Hunt", "ViewState"),
    ("通用线索数", "SharedHuntAttempts", "Shared", "Attempts"),
    (
        "仅通用线索数",
        "SharedHuntStandalone",
        "Shared",
        "Standalone",
    ),
    (
        "上下文缺失数",
        "HuntMissingContext",
        "Hunt",
        "MissingContext",
    ),
    ("表单身份验证", "FormsAuth", "Exposure", "FormsAuth"),
    (
        "URL授权",
        "UrlAuthorization",
        "Exposure",
        "UrlAuthorization",
    ),
    (
        "MachineKey配置",
        "MachineKeyState",
        "Exposure",
        "MachineKey",
    ),
    ("配置数", "ExposureConfigs", "Exposure", "Configs"),
    ("配置缺口数", "ExposureGaps", "Exposure", "Gaps"),
    ("情报IP数", "IocIPs", "IocSummary", "IPs"),
    ("情报域名数", "IocDomains", "IocSummary", "Domains"),
    ("情报哈希数", "IocHashes", "IocSummary", "Hashes"),
    ("情报命中数", "IocHits", "IocSummary", "Hits"),
    ("拒绝情报数", "IocRejected", "IocSummary", "Rejected"),
];

// New verdict columns are appended in both languages. The first pair covers
// the host, followed by independently assessed CVEs in display order.
const VERDICTS: &[(&str, &str)] = &[
    ("修复结论", "RemediationVerdict"),
    ("入侵结论", "IntrusionVerdict"),
];

fn verdict_scopes() -> impl Iterator<Item = (&'static str, &'static str)> {
    std::iter::once(("", "")).chain(CHECKS.iter().map(|&(zh, key, _)| (zh, key)))
}

// Reports may also be rendered from incomplete snapshots. A missing or
// invalid verdict must never be inferred from the legacy mixed exit code.
fn verdict<'a>(decision: &'a Value, field: &str) -> (&'a str, &'a str, &'a str) {
    let entry = &decision[field];
    match (
        entry["State"].as_str(),
        entry["Zh"].as_str(),
        entry["En"].as_str(),
    ) {
        (Some(code @ ("PASS" | "FAIL" | "REVIEW")), Some(zh), Some(en))
            if !zh.is_empty() && !en.is_empty() =>
        {
            (code, zh, en)
        }
        _ if field == "RemediationVerdict" => {
            ("REVIEW", "漏洞修复待确认", "Remediation needs review")
        }
        _ => (
            "REVIEW",
            "入侵线索待确认",
            "Intrusion indicators need review",
        ),
    }
}

// Chinese and English summary suffixes followed by the two decision keys.
const CHECK_FIELDS: &[(&str, &str, &str, &str)] = &[
    ("漏洞编号", "CVE", "CVE", "CVE"),
    ("补丁状态", "PatchState", "PatchState", "PatchState"),
    (
        "补丁状态说明",
        "PatchDescription",
        "PatchStateZh",
        "PatchStateEn",
    ),
    ("重启验证", "Restart", "Restart", "Restart"),
    (
        "重启验证说明",
        "RestartDescription",
        "RestartZh",
        "RestartEn",
    ),
    ("适用KB", "ApplicableKBs", "ApplicableKBs", "ApplicableKBs"),
    ("实装KB", "EvidenceKBs", "EvidenceKBs", "EvidenceKBs"),
    ("修复基线", "Minimum", "Minimum", "Minimum"),
    ("实际版本", "ObservedVersion", "Version", "Version"),
    ("建议", "Advice", "Advice", "AdviceEn"),
];

// The final column labels the evidence comparison. Omit machine-readable
// codes from that table while retaining them in result.json and CSV.
const INCIDENT_FIELDS: &[(&str, &str, &str)] = &[
    ("入侵线索状态", "IncidentState", ""),
    (
        "入侵线索状态说明",
        "IncidentDescription",
        "利用线索 / Exploitation indicators",
    ),
    ("采集覆盖状态", "CoverageState", ""),
    (
        "采集覆盖状态说明",
        "CoverageDescription",
        "审计覆盖 / Audit coverage",
    ),
    (
        "可疑请求数",
        "RequestCount",
        "可疑请求 / Suspicious requests",
    ),
    ("关联证据数", "CorrelationCount", "关联证据 / Correlations"),
    (
        "防病毒告警数",
        "DefenderCount",
        "Defender 记录 / Defender events",
    ),
    ("异常进程数", "ProcessCount", "异常进程 / Unusual processes"),
    ("异常崩溃数", "CrashCount", "IIS 异常退出 / IIS failures"),
    (
        "外联线索数",
        "NetworkCount",
        "异常外联 / Network indicators",
    ),
    (
        "授权异常数",
        "AuthCount",
        "授权异常 / Authorization anomalies",
    ),
    (
        "密钥风险数",
        "KeyExposureCount",
        "MachineKey 风险线索 / Key exposure indicators",
    ),
    (
        "后续行为数",
        "FollowOnCount",
        "后续行为 / Follow-on activity",
    ),
    (
        "弱线索数",
        "WeakCount",
        "低置信度线索 / Low-confidence signals",
    ),
    ("证据索引", "EvidenceRefs", "证据索引 / Evidence references"),
    (
        "排查建议",
        "IncidentAdvice",
        "排查建议 / Investigation steps",
    ),
    ("入口关联", "Attribution", ""),
    (
        "入口关联说明",
        "AttributionDescription",
        "入口关联 / Entry point attribution",
    ),
];

fn incident_properties(field: &str) -> (&str, &str) {
    match field {
        "IncidentDescription" => ("IncidentStateZh", "IncidentStateEn"),
        "CoverageDescription" => ("CoverageStateZh", "CoverageStateEn"),
        "AttributionDescription" => ("AttributionZh", "AttributionEn"),
        "IncidentAdvice" => ("IncidentAdvice", "IncidentAdviceEn"),
        "Response" => ("ResponseZh", "ResponseEn"),
        _ => (field, field),
    }
}

const PLAN_FIELDS: &[(&str, &str, &str)] = &[
    ("常规补丁组合", "StandardKBs", "KBs"),
    ("常规补丁数量", "StandardKBCount", "Count"),
];
// Keep the original CSV positions, including the two standard-plan columns.
// Append coverage and remediation fields after both language blocks.
const ACTION_FIELDS: &[(&str, &str, &str)] = &[
    ("已安装KB", "CoveredKBs", "CoveredKBs"),
    ("需补装KB", "MissingKBs", "MissingKBs"),
    ("需补装数量", "MissingCount", "MissingCount"),
    ("待核实KB", "UnverifiedKBs", "UnverifiedKBs"),
];

const DOWNLOAD_FIELDS: &[(&str, &str)] = &[
    ("下载状态", "DownloadState"),
    ("前置包", "PrerequisiteKBs"),
    ("补丁包结果", "PackageResults"),
    ("补丁包目录", "PackageDirectory"),
];

// Shared by the explicit WSUS query, scan summaries and package results.
// These are instructions, never commands for an unverified file.
pub(super) const MANUAL_STEPS: &[(&str, &str)] = &[
    (
        "手动安装步骤（仅适用于目标机缺少的更新）",
        "Manual installation steps for missing, applicable updates only",
    ),
    (
        "1. 核对目标系统、架构、.NET 版本和前置包。如未取得已核验文件，请从 Microsoft 更新目录或可信内网源手动获取完整包，核对 SHA-256 和微软签名。不要安装校验失败的文件。",
        "1. Check the target OS, architecture, .NET version and prerequisites. If no verified file is available, obtain a full package from Microsoft Update Catalog or a trusted internal source. Verify SHA-256 and the Microsoft signature. Never install a file that failed verification.",
    ),
    (
        "2. 对于 CAB，请在目标机以管理员身份打开 PowerShell，用 DISM /Online /Get-PackageInfo 预检，用 /PackagePath 指定实际文件。仅在预检成功、Applicable 为 Yes、前置条件满足、尚未安装且无待重启时，才对同一文件执行 DISM /Online /Add-Package /NoRestart。",
        "2. For a CAB, open elevated PowerShell on the target. Use DISM /Online /Get-PackageInfo with /PackagePath pointing to the actual CAB. Run DISM /Online /Add-Package /NoRestart on that file only if preflight succeeds, Applicable is Yes, prerequisites are met, the package is not installed and no reboot is pending.",
    ),
    (
        "3. MSU 和 KB5138063 的 EXE 可在目标机双击已核验的文件，按安装向导操作。无需为同一更新重复安装 CAB 和 MSU。",
        "3. For an MSU or the KB5138063 EXE, double-click the verified file on the target and follow the installer. Do not install both formats for the same update.",
    ),
    (
        "4. 按更新要求整机重启，然后重新扫描，核实补丁是否生效。",
        "4. Reboot the computer as required by the update, then scan again to verify the fix.",
    ),
];

// The transport supplies a bounded, redacted excerpt. Keep it one literal
// line so server text cannot add UI entries, terminal controls or CSV rows.
fn one_line(raw: &str) -> String {
    raw.replace(
        |c: char| c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'),
        " ",
    )
    .trim()
    .to_owned()
}

// Never use a client diagnostic (Message/MessageEn) in place of server text.
pub(crate) fn server_response(value: &Value, missing: bool) -> Option<String> {
    // RegisterComputer was never sent when local field validation failed.
    if value["Code"] == "REGISTRATION_INFO" {
        return None;
    }
    if let Some(raw) = value["ServerMessage"].as_str() {
        let message = one_line(raw);
        if !message.is_empty() {
            return Some(format!("服务端原文 / Server response    {message}"));
        }
    }
    // A disk error or timeout may have no HTTP response at all. In that
    // case the transfer diagnostic already explains why the file failed.
    if value["TransferDiagnostic"].is_object() {
        return None;
    }
    (missing
        || matches!(
            value["State"].as_str(),
            Some("FAILED" | "ACCESS_DENIED" | "MISSING")
        ))
    .then(|| "未收到服务端错误原文 / No server error text received".to_owned())
}

// The two reports and both desktop renderers share one heading and one
// explanation per language. Do not infer the cause from the KB's metadata.
pub(crate) fn transfer_lines(detail: &Value) -> Option<[String; 3]> {
    let stage = detail["Stage"].as_str()?;
    let code = detail["Code"].as_str()?;
    let scope = match stage {
        "Request" if matches!(code, "URL_POLICY" | "AddressPolicy" | "PACKAGE_METADATA") => {
            "请求校验 / Request validation"
        }
        "Request" | "Response" | "Receive" => "网络传输 / Network transfer",
        "Directory" | "Cache" | "Create" | "Write" | "Publish" => "本地文件 / Local file",
        "Verify" => "文件校验 / File verification",
        _ => "补丁下载 / Package transfer",
    };
    let mut heading = format!("{scope}    {} / {}", one_line(stage), one_line(code));
    if let Some(n) = detail["NativeCode"].as_u64() {
        heading.push_str(&format!(" ({n})"));
    }
    let mut sizes = Vec::new();
    for (key, name) in [
        ("ReceivedBytes", "已接收 / Received"),
        ("ExpectedBytes", "预期 / Expected"),
    ] {
        if let Some(bytes) = detail[key].as_u64() {
            sizes.push(format!("{name}    {bytes} B"));
        }
    }
    if !sizes.is_empty() {
        heading.push('\n');
        heading.push_str(&sizes.join("    "));
    }
    // A Range request counts as a GET attempt even if no bytes were recovered.
    let attempts = detail["GetAttempts"].as_u64();
    if let Some(n) = attempts {
        heading.push_str(&format!("\nGET 尝试总数 / Total GET attempts    {n}"));
    }
    if let Some(n) = detail["RangeRequests"].as_u64() {
        let label = if attempts.is_some() {
            "    其中范围请求 / Including Range requests"
        } else {
            "\n范围请求 / Range requests"
        };
        heading.push_str(&format!("{label}    {n}"));
    }
    Some([
        heading,
        one_line(detail["Message"].as_str().unwrap_or_default()),
        one_line(detail["MessageEn"].as_str().unwrap_or_default()),
    ])
}

pub(crate) fn oss_item_message(
    download: &Value,
    code: &str,
) -> Option<(&'static str, &'static str)> {
    if download["Source"] == "Local" {
        return match code {
            "VERIFIED" => Some(("已校验并导入", "Verified and imported")),
            "MISSING" => Some(("未找到通过校验的本地包", "No verified local package found")),
            _ => None,
        };
    }
    if download["Source"] != "OSS" {
        return None;
    }
    Some(match code {
        "NO_LOCATION" => (
            "没有匹配该系统和 KB 的 CSV 条目。请核对 Arch（x64）及完整 URL。",
            "No CSV entry matches the KB and system. Check Arch (x64) and the full URL.",
        ),
        "MISSING" => (
            "OSS 文件不存在，请核对清单中的 URL。",
            "The OSS file was not found. Check the URL in the CSV.",
        ),
        "ACCESS_DENIED" => (
            "OSS 拒绝访问，请核对读取权限和链接有效期。",
            "OSS denied access. Check permissions and URL expiry.",
        ),
        "UNSUPPORTED" => (
            "所选系统和文件格式没有对应的内置摘要。",
            "No pinned digest matches the selected system and package format.",
        ),
        _ => return None,
    })
}

pub(crate) const KB5143582_PRECHECK: [&str; 2] = [
    "安装 KB5143582 前，确认 Windows 版本至少为 17763.7558，已安装的 SSU 至少为 17763.7557。系统版本不足时，先核对 SSU 至少为 17763.2111（KB5005112），再安装 KB5062557 或适用的后续累积更新，整机重启后复查。",
    "Before installing KB5143582, verify Windows build 17763.7558 or later and installed SSU 17763.7557 or later. If Windows is older, verify SSU 17763.2111 (KB5005112) or later before installing KB5062557 or an applicable later cumulative update. Reboot and rescan.",
];

pub(crate) fn package_precheck(kb: &str) -> Option<[&'static str; 2]> {
    match kb {
        "KB5143582" => Some(KB5143582_PRECHECK),
        "KB5143584" => Some([
            "安装 KB5143584 前，确认 Windows 版本至少为 20348.3932，已安装的 SSU 至少为 20348.3920。系统版本不足时，先安装 KB5062572（含 SSU KB5062793）或适用的后续累积更新，整机重启后复查。",
            "Before installing KB5143584, verify Windows build 20348.3932 or later and installed SSU 20348.3920 or later. If Windows is older, install KB5062572 (includes SSU KB5062793) or an applicable later cumulative update first. Reboot and rescan.",
        ]),
        "KB5062557" => Some([
            "安装 KB5062557 前，确认服务堆栈至少为 17763.2111。低于此版本时先安装 KB5005112 或适用的后续 SSU。",
            "Before installing KB5062557, verify servicing stack 17763.2111 or later. If it is older, install KB5005112 or an applicable later SSU first.",
        ]),
        "KB5062560" => Some([
            "安装 KB5062560 前，确认服务堆栈至少为 14393.8232（KB5062799）。推荐 KB5134638 或更新的 SSU。",
            "Before installing KB5062560, verify servicing stack 14393.8232 (KB5062799) or later. SSU KB5134638 or later is recommended.",
        ]),
        "KB5134786" | "KB5143581" => Some([
            "先核实 Windows 至少为 14393.8246。最低 SSU 版本为 Server 2016 的 14393.7692 或 Windows 10 1607 的 14393.9503。系统版本不足时，安装 KB5062560 前需 SSU 14393.8232（KB5062799）或更新版本，推荐 KB5134638 或更新的 SSU。",
            "Verify Windows 14393.8246 or later. The minimum SSU is 14393.7692 on Server 2016 or 14393.9503 on Windows 10 1607. On an older build, KB5062560 requires SSU 14393.8232 (KB5062799) or later. SSU KB5134638 or later is recommended.",
        ]),
        _ => None,
    }
}

fn package_values(data: &Value, english: bool) -> [String; 4] {
    let download = &data["Downloads"];
    let mut prerequisites = Vec::new();
    let mut results = Vec::new();
    let localized = |group: &str, key: &str| {
        let zh = text(&super::labels()[group][key]);
        if english { super::en(&zh) } else { zh }
    };
    if download["Source"] == "Local" {
        results.push(if english {
            "Offline verification. Only required packages with a verified identity are copied. No installation.".into()
        } else {
            "离线校验。仅将本机计划所需且核验通过的包复制到补丁目录，不执行安装。".into()
        });
        for check in rows(&download["LocalChecks"]) {
            let (zh, en) = match check["Scope"].as_str() {
                Some("IMPORTED") => ("已校验并导入", "Verified and imported"),
                Some("OTHER_SYSTEM") => ("适用于其他系统", "Other system"),
                Some("COVERED") => ("本机已覆盖，无需导入", "Already covered on this host"),
                Some("REVIEW") => (
                    "本机适用性待核实，仅校验",
                    "Verification only, host applicability unconfirmed",
                ),
                Some("BLOCKED") => ("前置包未就绪", "Missing prerequisite"),
                _ => (
                    "不在本机可执行计划内，仅校验",
                    "Verification only, outside the current plan",
                ),
            };
            let state = text(&check["State"]);
            let status = if matches!(state.as_str(), "CACHED" | "VERIFIED") {
                format!(
                    "{} {} · {}",
                    text(&check["KB"]),
                    text(&check["PackageType"]),
                    if english { en } else { zh }
                )
            } else {
                format!("{state} · {}", localized("DownloadItem", &state))
            };
            results.push(format!("• {}    {status}", text(&check["Name"])));
        }
    } else if download["Source"] == "OSS" {
        results.push(format!("OSS · CSV    {}", text(&download["Server"])));
        if rows(&download["Items"]).iter().any(|row| {
            row["ContentProtocol"] == "http"
                || rows(&row["OSSAttempts"]).iter().any(|attempt| {
                    attempt["Origin"]
                        .as_str()
                        .is_some_and(|url| url.starts_with("http://"))
                })
        }) {
            results.push(
                if english {
                    "HTTP is unencrypted. Verify the CSV source."
                } else {
                    "HTTP 为明文，请确认 CSV 来源可信。 "
                }
                .to_owned(),
            );
        }
    } else if download["Server"]
        .as_str()
        .is_some_and(|url| url.starts_with("http://"))
    {
        results.push(localized("DownloadWarning", "HTTP"));
    }
    for flag in ["SkipCertificateCheck", "AllowHttpContent"] {
        if download[flag] == true {
            results.push(localized("DownloadWarning", flag));
        }
    }
    if download["Registered"] == true {
        results.push(if english {
            "WSUS accepted registration. No update status was reported.".into()
        } else {
            "WSUS 已接受本机登记，未上报更新状态。".into()
        });
    } else if download["RegistrationAttempted"] == true {
        results.push(if english {
            "WSUS registration was attempted but could not be confirmed.".into()
        } else {
            "已尝试向 WSUS 登记本机，未确认成功。".into()
        });
    }
    // Keep the query failure once per request, ahead of the individual KBs.
    let detail = &download["Diagnostic"];
    if let (Some(stage), Some(code)) = (detail["Stage"].as_str(), detail["Code"].as_str()) {
        let number = detail["NativeCode"]
            .as_u64()
            .filter(|&n| n != 0 && detail["Operation"] != "HTTP")
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        let message = text(&detail[if english { "MessageEn" } else { "Message" }]);
        results.push(format!("{stage} / {code}{number}    {message}"));
    }
    if let Some(response) = server_response(detail, download["State"] == "WSUS_ERROR") {
        results.push(response);
    }
    if download["Mode"] == "MANUAL" && download["Source"] != "Local" {
        let title = if english {
            "Manual selection"
        } else {
            "手动选包"
        };
        results.push(format!("{title}    {}", text(&download["Target"])));
    }
    for item in rows(&download["Items"]) {
        let actual = text(&item["KB"]);
        let for_kb = text(&item["ForKB"]);
        if item["Prerequisite"] == true && !prerequisites.contains(&actual) {
            prerequisites.push(actual.clone());
        }
        let mut name = if for_kb.is_empty() || for_kb == actual {
            actual
        } else {
            format!("{for_kb} -> {actual}")
        };
        if item["Recommended"] == true {
            name.push_str(if english {
                " (recommended SSU)"
            } else {
                "（推荐 SSU）"
            });
        }
        let diagnostic = &item["TransferDiagnostic"];
        if let Some([heading, zh, en]) = transfer_lines(diagnostic) {
            let kind = item["PackageType"]
                .as_str()
                .map(|s| format!(" {s}"))
                .unwrap_or_default();
            results.push(format!("{name}{kind} · {}", text(&item["State"])));
            results.push(heading);
            if let Some(response) = server_response(item, false) {
                results.push(response);
            }
            results.push(if english { en } else { zh });
        } else {
            let code = text(&item["State"]);
            let label = if let Some((zh, en)) = oss_item_message(download, &code) {
                if english { en } else { zh }.to_owned()
            } else if item["Diagnostic"]["Stage"] == "OSS" {
                text(&item["Diagnostic"][if english { "MessageEn" } else { "Message" }])
            } else {
                localized("DownloadItem", &code)
            };
            let file = text(&item["File"]);
            results.push(format!("{name} {label} {file}").trim_end().to_owned());
            if let Some(response) = server_response(item, false) {
                results.push(response);
            }
        }
        if let Some(detail) = item[if english { "MetadataEn" } else { "Metadata" }].as_str() {
            results.push(detail.to_owned());
        }
        if download["Source"] == "OSS" && item["OSSUrlIndex"] == 2 {
            let first = &item["OSSAttempts"][0];
            let reason = first["Code"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| first["State"].as_str())
                .unwrap_or("UNKNOWN");
            results.push(if english {
                format!("URL1 failed ({reason}). Tried URL2 for the same package.")
            } else {
                format!("URL1 失败（{reason}），已尝试通过 URL2 获取同一补丁。")
            });
        }
        if item["CabTransferDiagnostic"] != *diagnostic
            && let Some([heading, zh, en]) = transfer_lines(&item["CabTransferDiagnostic"])
        {
            results.push(format!("此前 CAB 请求 / Earlier CAB attempt    {heading}"));
            results.push(if english { en } else { zh });
        }
        if let Some(raw) = item["CabServerMessage"].as_str()
            && item["ServerMessage"] != raw
            && let Some(message) = server_response(&json!({"ServerMessage":raw}), false)
        {
            results.push(format!("CAB · {message}"));
        }
        if matches!(item["State"].as_str(), Some("VERIFIED" | "CACHED"))
            && let Some(command) = item["InstallCommand"].as_str()
            && let Some(precheck) = item["PrecheckCommand"].as_str()
        {
            if let Some(note) = item["KB"].as_str().and_then(package_precheck) {
                results.push(note[usize::from(english)].to_owned());
            }
            let hint = match (item["PackageType"].as_str(), english) {
                (Some("EXE"), true) => {
                    "Compare the SHA-256 hash with the filename. Open the verified .NET 3.5 installer manually on Windows 11 26H1 x64."
                }
                (Some("EXE"), false) => {
                    "核对 SHA-256 与文件名一致后，在 Windows 11 26H1 x64 上手动打开已核验的 .NET 3.5 安装程序。"
                }
                (Some("MSU"), true) => {
                    "Compare the SHA-256 hash with the filename before installing the MSU."
                }
                (Some("MSU"), false) => "安装 MSU 前，请核对 SHA-256 是否与文件名一致。",
                (_, true) => {
                    "Run CAB preflight in elevated PowerShell. Install only if DISM succeeds, Applicable is Yes, prerequisites are met and the package is neither installed nor pending. If uncertain, obtain a full MSU."
                }
                (_, false) => {
                    "在管理员 PowerShell 中预检 CAB。仅在 DISM 成功、Applicable 为 Yes、前置条件满足、尚未安装且无挂起状态时安装。无法核实时请获取完整 MSU。"
                }
            };
            results.push(hint.to_owned());
            results.push(precheck.to_owned());
            results.push(
                if english {
                    "Manual installation in elevated PowerShell on the target computer"
                } else {
                    "手动安装命令，请在目标计算机的管理员 PowerShell 中执行"
                }
                .to_owned(),
            );
            results.push(command.to_owned());
        }
        if let Some(url) = item["MsuCatalogUrl"].as_str() {
            results.push(format!("MSU 目录参考 / Catalog reference    {url}"));
        }
    }
    if !rows(&download["Items"]).is_empty()
        || matches!(
            download["State"].as_str(),
            Some(
                "QUERY_ONLY"
                    | "WSUS_ERROR"
                    | "CONFIG_ERROR"
                    | "INCOMPLETE"
                    | "PLANNED"
                    | "REVIEW"
                    | "READY"
            )
        )
    {
        results.extend(
            MANUAL_STEPS
                .iter()
                .map(|&(zh, en)| if english { en } else { zh }.to_owned()),
        );
    }
    [
        download["State"].as_str().unwrap_or("OFFLINE").to_owned(),
        prerequisites.join(", "),
        results.join("\n"),
        text(&download["Directory"]),
    ]
}

pub(crate) fn summarize_downloads(data: &mut Value) {
    data["Summary"]["安装顺序与重启"] = json!(installation::summary(data, false));
    data["SummaryEn"]["InstallationOrder"] = json!(installation::summary(data, true));
    for ((zh, en), (a, b)) in DOWNLOAD_FIELDS.iter().zip(
        package_values(data, false)
            .into_iter()
            .zip(package_values(data, true)),
    ) {
        data["Summary"][*zh] = json!(a);
        data["SummaryEn"][*en] = json!(b);
    }
}

pub(crate) fn download_lines(data: &Value) -> String {
    let zh = &data["Summary"];
    let en = &data["SummaryEn"];
    let headline = data["Downloads"]["Diagnostic"]["Summary"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            let code = en["DownloadState"].as_str().unwrap_or("OFFLINE");
            let status = text(&super::labels()["Download"][code]);
            if data["Downloads"]["Source"] == "Local" {
                return if code == "READY" {
                    "离线校验完成 / Offline verification complete".to_owned()
                } else {
                    "离线校验或导入未完成 / Offline verification or import incomplete".to_owned()
                };
            }
            let title = if data["Downloads"]["Source"] == "OSS" {
                "OSS 补丁包 / OSS packages"
            } else {
                "内网补丁包 / Intranet packages"
            };
            format!("{title}    {status} / {}", super::en(&status))
        });
    let mut lines = vec![headline];
    if let Some(deps) = en["PrerequisiteKBs"].as_str().filter(|s| !s.is_empty()) {
        lines.push(format!("前置包 / Prerequisites    {deps}"));
    }
    for (a, b) in text(&zh["补丁包结果"])
        .lines()
        .zip(text(&en["PackageResults"]).lines())
    {
        // A bilingual server excerpt belongs to both CSV summaries, once in the UI.
        lines.push(a.to_owned());
        if a != b {
            lines.push(b.to_owned());
        }
    }
    if let Some(path) = en["PackageDirectory"].as_str().filter(|s| !s.is_empty()) {
        lines.push(format!("补丁包目录 / Package folder    {path}"));
    }
    lines.join("\n")
}

pub(crate) fn package_lines(summary: &Value) -> [(&'static str, String); 4] {
    let list = |key: &str| summary[key].as_str().filter(|s| !s.is_empty());
    let counted = |key, count: &str| match (summary[count].as_u64(), list(key)) {
        (Some(0), None) => "0 · 无 / None".to_owned(),
        (Some(n), Some(ids)) => format!("{n} · {ids}"),
        (_, Some(ids)) => format!("{ids} · 数量待核实 / Count unverified"),
        _ => "数量待核实 / Count unverified".to_owned(),
    };
    let partial = summary["StandardKBCount"].is_null() || summary["MissingCount"].is_null();
    let covered = list("CoveredKBs").unwrap_or(if partial {
        "未确认 / Unconfirmed"
    } else {
        "无 / None"
    });
    let unverified = list("UnverifiedKBs").unwrap_or(if partial {
        "范围待核实 / Scope unverified"
    } else {
        "无 / None"
    });
    [
        (
            "需补装 / Missing KBs",
            counted("MissingKBs", "MissingCount"),
        ),
        (
            "本机适用 / Applicable KBs",
            counted("StandardKBs", "StandardKBCount"),
        ),
        ("已安装 / Installed KBs", covered.to_owned()),
        ("待核实 / Unverified KBs", unverified.to_owned()),
    ]
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        _ => v.to_string(),
    }
}

fn rows(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn csv_cell(v: &Value) -> String {
    let mut s = text(v).replace(char::is_control, " ");
    // Quoting alone does not prevent spreadsheet formula evaluation.
    if s.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠'])
    {
        s.insert(0, '\'');
    }
    s
}

fn write_csv(data: &Value, mut file: impl Write) -> Result<()> {
    file.write_all(b"\xef\xbb\xbf")?;
    let mut csv = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .quote_style(csv::QuoteStyle::Always)
        .from_writer(file);
    let mut headers = Vec::new();
    let mut values = Vec::new();
    for fields in [FIELDS, EVIDENCE_FIELDS] {
        for &(zh, _) in fields {
            headers.push(zh.to_owned());
            values.push(csv_cell(&data["Summary"][zh]));
        }
        for &(_, en) in fields {
            headers.push(format!("EN_{en}"));
            values.push(csv_cell(&data["SummaryEn"][en]));
        }
    }
    for (language, prefix) in [("Summary", ""), ("SummaryEn", "EN_")] {
        for &(zh, key, _) in &CHECKS[..LEGACY_CHECK_COUNT] {
            for &(zh_suffix, en_suffix, _, _) in CHECK_FIELDS {
                let name = if prefix.is_empty() {
                    format!("{zh}{zh_suffix}")
                } else {
                    format!("{key}{en_suffix}")
                };
                headers.push(format!("{prefix}{name}"));
                values.push(csv_cell(&data[language][name]));
            }
        }
        for &(zh, en, _) in PLAN_FIELDS {
            let name = if prefix.is_empty() { zh } else { en };
            headers.push(format!("{prefix}{name}"));
            values.push(csv_cell(&data[language][name]));
        }
    }
    for (language, prefix) in [("Summary", ""), ("SummaryEn", "EN_")] {
        for &(zh, en, _) in ACTION_FIELDS {
            let name = if prefix.is_empty() { zh } else { en };
            headers.push(format!("{prefix}{name}"));
            values.push(csv_cell(&data[language][name]));
        }
    }
    for (language, prefix) in [("Summary", ""), ("SummaryEn", "EN_")] {
        for &(zh, en) in DOWNLOAD_FIELDS {
            let name = if prefix.is_empty() { zh } else { en };
            headers.push(format!("{prefix}{name}"));
            values.push(csv_cell(&data[language][name]));
        }
    }
    // Append per-CVE fields in release order so prior fleet column offsets stay stable.
    for (language, prefix) in [("Summary", ""), ("SummaryEn", "EN_")] {
        for &(zh, key, _) in &CHECKS[..LEGACY_CHECK_COUNT] {
            for &(zh_suffix, en_suffix, _) in INCIDENT_FIELDS {
                let name = if prefix.is_empty() {
                    format!("{zh}{zh_suffix}")
                } else {
                    format!("{key}{en_suffix}")
                };
                headers.push(format!("{prefix}{name}"));
                values.push(csv_cell(&data[language][name]));
            }
        }
        let name = if prefix.is_empty() {
            "主机关联"
        } else {
            "HostLinks"
        };
        headers.push(format!("{prefix}{name}"));
        values.push(csv_cell(&data[language][name]));
    }
    for (language, prefix) in [("Summary", ""), ("SummaryEn", "EN_")] {
        for &(zh, key, _) in &CHECKS[..LEGACY_CHECK_COUNT] {
            let name = if prefix.is_empty() {
                format!("{zh}前置条件")
            } else {
                format!("{key}Prerequisites")
            };
            headers.push(format!("{prefix}{name}"));
            values.push(csv_cell(&data[language][name]));
        }
    }
    headers.extend([
        "安装顺序与重启".to_owned(),
        "EN_InstallationOrder".to_owned(),
    ]);
    values.push(csv_cell(&data["Summary"]["安装顺序与重启"]));
    values.push(csv_cell(&data["SummaryEn"]["InstallationOrder"]));
    for (language, prefix) in [("Summary", ""), ("SummaryEn", "EN_")] {
        let mut append = |zh: String, en: String| {
            let name = if prefix.is_empty() { zh } else { en };
            headers.push(format!("{prefix}{name}"));
            values.push(csv_cell(&data[language][name]));
        };
        for &(zh, key, _) in &CHECKS[LEGACY_CHECK_COUNT..] {
            for &(a, b, _, _) in CHECK_FIELDS {
                append(format!("{zh}{a}"), format!("{key}{b}"));
            }
            for &(a, b, _) in INCIDENT_FIELDS {
                append(format!("{zh}{a}"), format!("{key}{b}"));
            }
            append(format!("{zh}前置条件"), format!("{key}Prerequisites"));
        }
        append("HTTP.sys推荐KB".into(), "HttpSysTargetKB".into());
        for &(zh, key, _) in CHECKS {
            for &(a, b, _) in RESPONSE_FIELDS {
                append(format!("{zh}{a}"), format!("{key}{b}"));
            }
            for &(a, b, _) in HUNT_SIDE_FIELDS {
                append(format!("{zh}{a}"), format!("{key}Hunt{b}"));
            }
        }
        for &(a, b, _, _) in HUNT_FIELDS {
            append(a.into(), b.into());
        }
    }
    for (language, prefix) in [("Summary", ""), ("SummaryEn", "EN_")] {
        for (zh, key) in verdict_scopes() {
            for &(label, field) in VERDICTS {
                for (z, e) in [("代码", "State"), ("", "")] {
                    let name = if prefix.is_empty() {
                        format!("{zh}{label}{z}")
                    } else {
                        format!("{key}{field}{e}")
                    };
                    headers.push(format!("{prefix}{name}"));
                    values.push(csv_cell(&data[language][name]));
                }
            }
        }
    }
    csv.write_record(headers)?;
    csv.write_record(values)?;
    csv.flush()?;
    Ok(())
}

fn escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn pair(zh: &str, en: &str) -> String {
    if zh.trim().is_empty() {
        return "—".into();
    }
    let mut out = escape(zh);
    if !en.is_empty() && en != zh {
        out.push_str("<span lang=\"en\">");
        out.push_str(&escape(en));
        out.push_str("</span>");
    }
    out
}

fn status(count: u64, gap: bool) -> String {
    match (count, gap) {
        (0, false) => "范围内未发现".into(),
        (0, true) => "采集不全".into(),
        _ => format!("需复核 ({count})"),
    }
}

fn presence(value: &Value, yes: &'static str, no: &'static str) -> &'static str {
    match value.as_bool() {
        Some(true) => yes,
        Some(false) => no,
        None => "待核实",
    }
}

fn version_state<'a>(
    items: &[Value],
    gap: bool,
    old: &'a str,
    empty: &'a str,
    fixed: &'a str,
) -> &'a str {
    if items.iter().any(|v| v["State"] == "OLD") {
        old
    } else if gap || items.iter().any(|v| v["State"] != "FIXED") {
        "未核实"
    } else if items.is_empty() {
        empty
    } else {
        fixed
    }
}

pub(super) fn add_summary(data: &mut Value) {
    let gaps = rows(&data["GapGuide"]);
    let gap = |areas: &[&str]| {
        gaps.iter()
            .any(|g| areas.contains(&g["Area"].as_str().unwrap_or_default()))
    };
    let limit = gap(&["Limit"]);
    let logs = limit
        || data["Hunt"]["Limited"] == true
        || gap(&[
            "IIS",
            "IISLog",
            "HTTPERR",
            "ASPNET1309",
            "QueryScope",
            "HttpSysScope",
            "Hunt",
        ]);
    let processes = limit || gap(&["Worker", "Security4688", "Sysmon1", "Sysmon7", "Security"]);
    let files = limit
        || gap(&[
            "Web",
            "IIS",
            "Temp",
            "ProgramData",
            "Public",
            "File",
            "HashScope",
        ]);
    let audit = logs
        || processes
        || gap(&[
            "Defender",
            "DefenderScope",
            "Account",
            "NetworkScope",
            "CrashScope",
            "AuthScope",
            "TraceScope",
        ]);
    let persistence = limit
        || gap(&[
            "Tasks",
            "IIS",
            "Modules",
            "Account",
            "Defender",
            "DefenderScope",
        ]);
    let count = |key: &str| data["Counts"][key].as_u64().unwrap_or_default();
    let kbs = |found| {
        rows(&data["Updates"])
            .iter()
            .filter(|u| u["Found"].as_bool().unwrap_or(false) == found)
            .map(|u| text(&u["KB"]))
            .collect::<Vec<_>>()
            .join(",")
    };
    let disk = if data["Decision"]["ComponentState"] == "NOT_APPLICABLE" {
        "不适用"
    } else {
        version_state(
            rows(&data["Disk"]),
            gap(&["DLL"]),
            "低于基线",
            "未核实",
            "达到基线",
        )
    };
    let loaded = if data["Decision"]["RuntimeState"] == "NOT_APPLICABLE" {
        "不适用"
    } else {
        version_state(
            rows(&data["Workers"]),
            gap(&["Worker"]),
            "发现旧版本",
            "未见运行中的 w3wp",
            "已见达标加载记录",
        )
    };
    let decision = &data["Decision"];
    let labels = &data["LabelsZh"];
    let service = data["W3SVC"].as_str().unwrap_or("未知");
    let restart = decision["Framework"]["Restart"]
        .as_str()
        .or_else(|| data["Restart"].as_str())
        .unwrap_or("UNKNOWN");
    let flags: Vec<_> = rows(&data["Pending"]).iter().map(text).collect();
    let flag_labels: Vec<_> = flags
        .iter()
        .map(|key| labels["Pending"][key].as_str().unwrap_or(key))
        .collect();
    let evidence: Vec<_> = rows(&data["IISEvidence"]).iter().map(text).collect();
    let mut summary = json!({});
    summary["主机"] = json!(data["Host"]);
    summary["采集UTC"] = json!(data["StartUtc"]);
    summary["CVE"] = json!(data["CVE"]);
    summary["等级"] = json!(decision["Risk"]);
    summary["补丁状态"] = json!(decision["PatchState"]);
    summary["操作系统"] = json!(data["OS"]);
    summary["IIS"] = json!(data["IIS"]);
    summary["W3SVC"] = json!(service);
    summary["ASPNET"] = json!(data["AspNet"]);
    summary["Net35"] = if data["Net35Known"] == false {
        Value::Null
    } else {
        data["Net35"].clone()
    };
    summary["Net4"] = json!(data["Net4"]);
    summary["适用KB"] = json!(
        rows(&data["Baseline"]["KBs"])
            .iter()
            .map(text)
            .collect::<Vec<_>>()
            .join(",")
    );
    summary["检出KB"] = json!(kbs(true));
    summary["未检出KB"] = json!(kbs(false));
    summary["DLL版本"] = json!(disk);
    summary["整机启动UTC"] = json!(data["BootUtc"]);
    summary["重启验证"] = json!(restart);
    summary["待重启标志"] = json!(flags.join(","));
    summary["加载版本"] = json!(loaded);
    summary["回溯天数"] = json!(data["Days"]);
    summary["可疑请求"] = json!(status(count("Request"), logs));
    summary["入侵关联线索"] = json!(status(count("Incident"), audit || files));
    summary["异常进程"] = json!(status(count("Process"), processes));
    summary["可疑WebShell"] = json!(status(count("WebShell"), files));
    summary["可疑文件"] = json!(status(count("File") + count("MaliciousFile"), files));
    summary["持久化等线索"] = json!(status(
        count("Persistence") + count("Account") + count("Defender"),
        persistence
    ));
    summary["日志覆盖"] = json!(if audit {
        "有缺口"
    } else {
        "未见明显缺口"
    });
    summary["缺口种类"] = json!(gaps.len());
    summary["建议"] = json!(decision["Advice"]);
    summary["退出码"] = json!(decision["ExitCode"]);
    summary["工具版本"] = json!(data["ToolVersion"]);
    summary["补丁状态说明"] = json!(decision["PatchStateZh"]);
    summary["重启验证说明"] = json!(
        decision["Framework"]["RestartZh"]
            .as_str()
            .or_else(|| labels["Restart"][restart].as_str())
            .unwrap_or("未核实")
    );
    summary["W3SVC说明"] = json!(labels["W3SVC"][service].as_str().unwrap_or(service));
    summary["Net35说明"] = json!(presence(
        &summary["Net35"],
        "检出安装记录",
        "未检出安装记录"
    ));
    summary["待重启标志说明"] = json!(flag_labels.join("、"));
    summary["IIS组件"] = json!(presence(&data["IISInstalled"], "已检出", "未检出"));
    summary["Web服务安装"] = json!(presence(&data["WebServiceInstalled"], "已安装", "未安装"));
    summary["IIS识别依据"] = json!(evidence.join("、"));
    summary["W3C日志配置"] = json!(data["W3CLogging"]);
    summary["普通清单条数"] = json!(count("Inventory"));
    summary["清单省略条数"] = json!(data["InventoryOmitted"]);
    let finding_count: u64 = data["Counts"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(kind, _)| kind.as_str() != "Inventory")
        .filter_map(|(_, count)| count.as_u64())
        .sum();
    summary["需复核线索数"] = json!(finding_count);
    summary["已知恶意文件数"] = json!(count("MaliciousFile"));
    let mut english = json!({});
    for &(zh, key) in FIELDS {
        let v = &summary[zh];
        english[key] = match (key, v.as_str()) {
            ("Risk", _) => decision["RiskEn"].clone(),
            ("Advice", _) => decision["AdviceEn"].clone(),
            ("PatchDescription", _) => decision["PatchStateEn"].clone(),
            ("RestartDescription", _) if decision["Framework"]["RestartEn"].is_string() => {
                decision["Framework"]["RestartEn"].clone()
            }
            ("Host" | "OperatingSystem", _) | (_, None) => v.clone(),
            ("PendingDescription" | "IISEvidence", Some(s)) => {
                json!(s.split('、').map(super::en).collect::<Vec<_>>().join(", "))
            }
            (_, Some(s)) => json!(super::en(s)),
        };
    }
    // Use the decision's exact wording. Earlier records may lack separate evidence states.
    for &(zh, key) in EVIDENCE_FIELDS {
        if let Some(name) = key.strip_suffix("Description") {
            summary[zh] = json!(
                decision[format!("{name}StateZh")]
                    .as_str()
                    .unwrap_or("未核实")
            );
            english[key] = json!(
                decision[format!("{name}StateEn")]
                    .as_str()
                    .unwrap_or("Unverified")
            );
        } else {
            if key.ends_with("State") {
                summary[zh] = json!(decision[key].as_str().unwrap_or("UNKNOWN"));
            }
            english[key] = summary[zh].clone();
        }
    }
    // Cross-channel correlation can exist without a standalone Incident finding.
    if count("Incident") == 0 && decision["IncidentState"] == "CORRELATED" {
        summary["入侵关联线索"] = summary["入侵线索状态说明"].clone();
        english["CorrelatedIndicators"] = english["IncidentDescription"].clone();
    }
    for &(zh, key, cve) in CHECKS {
        let check = &decision[key];
        let [current, current_en] = super::review::readiness_summary(data, check);
        summary[format!("{zh}前置条件")] = json!(current);
        english[format!("{key}Prerequisites")] = json!(current_en);
        for &(a, b, _) in HUNT_SIDE_FIELDS {
            summary[format!("{zh}{a}")] = data["Hunt"][key][b].clone();
            english[format!("{key}Hunt{b}")] = data["Hunt"][key][b].clone();
        }
        for &(zh_suffix, en_suffix, _) in INCIDENT_FIELDS.iter().chain(RESPONSE_FIELDS) {
            let (zh_field, en_field) = incident_properties(en_suffix);
            summary[format!("{zh}{zh_suffix}")] = check[zh_field].clone();
            english[format!("{key}{en_suffix}")] = check[en_field].clone();
        }
        for &(zh_suffix, en_suffix, zh_field, en_field) in CHECK_FIELDS {
            let value = |field: &str| {
                if field == "CVE" {
                    json!(cve)
                } else {
                    check[field].clone()
                }
            };
            summary[format!("{zh}{zh_suffix}")] = value(zh_field);
            english[format!("{key}{en_suffix}")] = value(en_field);
        }
    }
    for (zh, key) in verdict_scopes() {
        let scope = if key.is_empty() {
            decision
        } else {
            &decision[key]
        };
        for &(label, field) in VERDICTS {
            let (state, local, translated) = verdict(scope, field);
            summary[format!("{zh}{label}代码")] = json!(state);
            summary[format!("{zh}{label}")] = json!(local);
            english[format!("{key}{field}State")] = json!(state);
            english[format!("{key}{field}")] = json!(translated);
        }
    }
    // Preserve the servicing target in Decision, but only recommend missing updates.
    let http = &decision["HttpSys"];
    let target = http["TargetKB"].as_str().unwrap_or_default();
    let missing = decision["Plan"]["MissingKBs"].as_str().unwrap_or_default();
    summary["HTTP.sys推荐KB"] = json!(if http["PatchState"] == "VULNERABLE_UNPATCHED"
        && missing.split(',').any(|kb| kb.trim() == target)
    {
        target
    } else {
        ""
    });
    english["HttpSysTargetKB"] = summary["HTTP.sys推荐KB"].clone();
    for &(zh, en, section, field) in HUNT_FIELDS {
        let source = if section == "Shared" {
            &data["Hunt"]["Shared"]
        } else {
            &data[section]
        };
        summary[zh] = source[field].clone();
        english[en] = summary[zh].clone();
    }
    for &(zh, en, key) in PLAN_FIELDS.iter().chain(ACTION_FIELDS) {
        summary[zh] = decision["Plan"][key].clone();
        english[en] = summary[zh].clone();
    }
    // Keep host-wide temporal matches separate from CVE-specific evidence.
    for (labels, output, name) in [
        ("LabelsZh", &mut summary, "主机关联"),
        ("LabelsEn", &mut english, "HostLinks"),
    ] {
        let signal = |code: &Value| {
            let key = code.as_str().unwrap_or("—");
            data[labels]["Signal"][key]
                .as_str()
                .unwrap_or(key)
                .to_owned()
        };
        output[name] = json!(
            rows(&decision["HostLinks"])
                .iter()
                .map(|link| format!(
                    "{} @ {} → {} @ {}",
                    signal(&link["From"]),
                    text(&link["FromUtc"]),
                    signal(&link["To"]),
                    text(&link["ToUtc"])
                ))
                .collect::<Vec<_>>()
                .join(" | ")
        );
    }
    data["Summary"] = summary;
    data["SummaryEn"] = english;
    summarize_downloads(data);
    for (table, field, translated) in [
        ("Sites", "LogFormat", "LogFormatEn"),
        ("Channels", "State", "StateEn"),
    ] {
        if let Some(records) = data[table].as_array_mut() {
            for row in records {
                if row[translated].as_str().is_none_or(str::is_empty) {
                    row[translated] = json!(super::en(&text(&row[field])));
                }
            }
        }
    }
}

fn defender_status<'a>(data: &'a Value, field: &str) -> (&'a str, &'a str) {
    let code = data[field].as_str().unwrap_or_default();
    data["LabelsZh"][field][code]
        .as_str()
        .zip(data["LabelsEn"][field][code].as_str())
        .unwrap_or(("未采集", "Not collected"))
}

// Labels are drawn from the same dictionaries exported in result.json.
fn labeled(data: &Value, group: &str, code: &str) -> String {
    let Some(zh) = data["LabelsZh"][group][code].as_str() else {
        return pair(code, &super::en(code));
    };
    let en = data["LabelsEn"][group][code].as_str().unwrap_or_default();
    if group == "Boolean" {
        return pair(zh, en);
    }
    pair(&format!("{code}（{zh}）"), if en == code { "" } else { en })
}

fn signer(raw: &str) -> String {
    if raw == "无可读嵌入证书（含可能的目录签名）" {
        pair(raw, &super::en(raw))
    } else {
        pair(raw, "")
    }
}

fn details(data: &Value, value: &Value) -> String {
    let Some(fields) = value.as_object() else {
        return signer(&text(value));
    };
    let mut html = String::new();
    for (k, v) in fields {
        let label = labeled(data, "Details", k);
        let raw = text(v);
        let content = if raw.is_empty() {
            pair("未记录", "Not recorded")
        } else if matches!(k.as_str(), "Area" | "Source") {
            labeled(data, "Area", &raw)
        } else if k == "Signal" {
            labeled(data, "Signal", &raw)
        } else if k == "EmbeddedSigner" {
            signer(&raw)
        } else {
            pair(&raw, "")
        };
        html.push_str(&format!(
            "<div class='detail'><b>{label}</b><div>{content}</div></div>"
        ));
    }
    html
}

// Names in JSON are stable codes. In the investigation view, clarify that
// the first observed page may be a deployment and a review is inconclusive.
fn timeline_value(field: &str, raw: &str) -> (String, String) {
    let (zh, en) = match (field, raw) {
        ("Side", "Shared") => ("通用线索", "Shared indicator"),
        ("Side", name) => {
            if let Some(&(_, _, cve)) = CHECKS.iter().find(|&&(_, key, _)| key == name) {
                (cve, cve)
            } else {
                (raw, raw)
            }
        }
        ("Signal", "Request") => ("可疑请求", "Suspicious request"),
        ("Signal", "WAF") => ("WAF 规则命中", "WAF rule match"),
        ("Signal", "RangeAnomaly") => ("响应范围异常", "Inconsistent response range"),
        ("Signal", "ProbeSequence") => ("探测后出现范围响应", "Range response after a probe"),
        ("Signal", "DeniedThenAllowed") => ("拒绝后返回成功", "Success after denial"),
        ("Signal", "NewPage") => (
            "窗口内首次访问动态页面，需核对发布",
            "First page access in scope. Check deployments.",
        ),
        ("Signal", "ViewState") => ("ViewState 异常", "ViewState anomaly"),
        ("Signal", "CustomIP") => ("自定义 IP 命中", "Custom IP match"),
        ("Outcome", "ATTEMPT") => ("尝试", "Attempt"),
        ("Outcome", "BLOCKED") => ("已拦截", "Blocked"),
        ("Outcome", "REVIEW") => ("待复核", "Needs review"),
        (_, "Unknown") => ("未知", "Unknown"),
        _ => (raw, raw),
    };
    (zh.to_owned(), en.to_owned())
}

fn cell(data: &Value, table: &str, row: &Value, key: &str) -> String {
    let value = &row[key];
    if key == "Details" {
        return details(data, value);
    }
    let raw = text(value);
    if value.is_boolean() {
        return labeled(data, "Boolean", &raw);
    }
    match (table, key) {
        ("Timeline" | "Sources", _) => {
            let (zh, en) = timeline_value(key, &raw);
            pair(&zh, &en)
        }
        ("HostLinks", "From" | "To") => labeled(data, "Signal", &raw),
        (_, "EmbeddedSigner") => signer(&raw),
        (_, "InstalledUtc") if row["Precision"] != "Event19" => "—".into(),
        (_, "Area" | "Type") | ("Channels", "Name") => labeled(data, "Area", &raw),
        (_, "State") if table == "Disk" || table == "Workers" => labeled(data, "State", &raw),
        (
            _,
            "Kind" | "Precision" | "BootRelation" | "CurrentState" | "InstallOutcome"
            | "ServicingState",
        ) => labeled(data, key, &raw),
        (
            _,
            "MetricZh" | "ReasonZh" | "StatusZh" | "StateZh" | "MappingZh" | "AdviceZh"
            | "ActionZh" | "RebootZh",
        ) => pair(
            &raw,
            &text(&row[format!("{}En", key.trim_end_matches("Zh"))]),
        ),
        (_, "NextStepZh") => pair(&raw, &text(&row["NextStepEn"])),
        (_, "Reason" | "State" | "LogFormat" | "Rule" | "Evidence") => {
            pair(&raw, &text(&row[format!("{key}En")]))
        }
        (_, "Module") if raw == "未核实" => pair(&raw, &super::en(&raw)),
        // Site names, paths and certificate subjects are literal data, never template markup.
        _ => pair(&raw, ""),
    }
}

type Columns = &'static [(&'static str, &'static str, &'static str)];

fn table<'a>(
    data: &Value,
    key: &str,
    title: &str,
    entries: impl IntoIterator<Item = &'a Value>,
    columns: Columns,
) -> String {
    let mut html = format!("<h2>{}</h2>", escape(title));
    let mut items = entries.into_iter().peekable();
    if items.peek().is_none() {
        let message = if key == "GapGuide" {
            pair(
                "本次检查未记录采集缺口。",
                "No coverage gaps were recorded during this check.",
            )
        } else {
            pair(
                "无明细，请同时检查采集缺口。",
                "No entries. Check coverage gaps before drawing conclusions.",
            )
        };
        html.push_str(&format!("<p class='empty'>{message}</p>"));
        return html;
    }
    html.push_str("<div class='table'><table><thead><tr>");
    for &(_, zh, en) in columns {
        html.push_str(&format!("<th scope='col'>{}</th>", pair(zh, en)));
    }
    html.push_str("</tr></thead><tbody>");
    for row in items {
        html.push_str("<tr>");
        for &(field, _, _) in columns {
            html.push_str("<td>");
            html.push_str(&cell(data, key, row, field));
            html.push_str("</td>");
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table></div>");
    html
}

fn summary_pair(data: &Value, key: &str) -> String {
    let zh = FIELDS
        .iter()
        .chain(EVIDENCE_FIELDS)
        .find(|(_, en)| *en == key)
        .map(|(zh, _)| *zh)
        .unwrap_or_default();
    pair(&text(&data["Summary"][zh]), &text(&data["SummaryEn"][key]))
}

fn field_list(columns: Columns, render: impl Fn(&str) -> String) -> String {
    let mut html = String::new();
    for &(key, zh, en) in columns {
        let title = pair(zh, en);
        let content = render(key);
        html.push_str(&format!("<div><dt>{title}</dt><dd>{content}</dd></div>"));
    }
    html
}

const FILE_COVERAGE: Columns = &[
    (
        "Hashed",
        "已计算 SHA-256 的文件",
        "Files hashed with SHA-256",
    ),
    (
        "ExcludedBySize",
        "超 8 MiB 未计算哈希的普通程序",
        "Unhashed program files over 8 MiB",
    ),
    (
        "SkippedByBudget",
        "因读取预算不足跳过的文件",
        "Files skipped due to the read limit",
    ),
    (
        "OversizedContent",
        "超出大小限制的页面或可疑文件",
        "Pages or suspicious files over the size limit",
    ),
    (
        "MissingQueryField",
        "未启用 cs-uri-query 的 W3C 日志行",
        "W3C rows without the cs-uri-query field",
    ),
];

const SIGNALS: Columns = &[
    ("Requests", "可疑请求", "Suspicious requests"),
    (
        "CorrelatedIndicators",
        "入侵关联线索",
        "Correlated compromise indicators",
    ),
    ("Processes", "异常进程", "Unusual processes"),
    ("WebShell", "可疑WebShell", "Suspected web shells"),
    ("Files", "可疑文件", "Suspicious files"),
    (
        "PersistenceAndOther",
        "持久化等线索",
        "Persistence and other indicators",
    ),
    ("LogCoverage", "日志覆盖", "Log coverage"),
    ("Inventory", "普通清单条数", "Inventory entries"),
];

const HOST_INFO: Columns = &[
    ("Host", "主机", "Host"),
    ("OperatingSystem", "操作系统", "Operating system"),
    ("IISVersion", "IIS 版本", "IIS version"),
    ("IISComponents", "IIS 组件", "IIS components"),
    ("W3CLogging", "W3C 日志", "W3C logging"),
    (
        "WebServiceInstalled",
        "Web 服务安装",
        "Web service installation",
    ),
    ("IISEvidence", "IIS 识别依据", "IIS detection evidence"),
    ("ASPNet", "ASP.NET 配置", "ASP.NET configuration"),
    ("Net35Description", ".NET Framework 3.5", "Installation"),
    ("Net4", ".NET Framework 4.x", "Version"),
    ("BootUTC", "上次开机时间", "Last boot (UTC)"),
    ("PendingFlags", "系统重启标志", "System reboot flags"),
    ("PendingDescription", "标志说明", "Flag details"),
    ("DiskVersion", "磁盘版本", "On-disk version"),
    ("LoadedVersion", "加载版本", "Loaded version"),
    ("ApplicableKBs", ".NET 适用更新", ".NET applicable KBs"),
    (
        "DetectedKBs",
        ".NET 已覆盖的基线 KB",
        ".NET covered baseline KBs",
    ),
    (
        "UndetectedKBs",
        ".NET 未核实的基线 KB",
        ".NET unverified baseline KBs",
    ),
    ("ToolVersion", "工具版本", "Tool version"),
    (
        "OmittedInventory",
        "省略的清单条数",
        "Omitted inventory entries",
    ),
];

const FINDING: Columns = &[
    ("Kind", "分类", "Category"),
    ("Rule", "依据", "Reason"),
    ("Utc", "时间", "Time (UTC)"),
    ("Evidence", "证据位置", "Evidence"),
    ("Details", "补充信息", "Details"),
];

const GAP_GUIDE: Columns = &[
    ("Area", "检查项", "Check"),
    ("Reason", "缺口原因", "Reason"),
    ("Count", "次数", "Count"),
    ("NextStepZh", "建议如何补证", "How to verify"),
];

const UPDATES: Columns = &[
    ("KB", "基线 KB", "Baseline KB"),
    ("EvidenceKB", "检出 KB", "Observed KB"),
    ("CurrentState", "本机安装登记", "Registration"),
    ("InstallOutcome", "失败与后续结果", "Failure and follow-up"),
    ("Found", "有记录", "Found"),
    ("QFE", "本机补丁清单", "QFE inventory"),
    ("CBS", "组件维护包清单", "CBS inventory"),
    ("CbsInstalledUtc", "CBS 安装时间", "CBS install time (UTC)"),
    ("Precision", "来源或精度", "Source or precision"),
    ("BootRelation", "与本次启动的关系", "Reboot evidence"),
];

const UPDATE_EVENTS: Columns = &[
    ("KB", "基线 KB", "Baseline KB"),
    ("EventKB", "事件 KB", "Event KB"),
    (
        "Event43",
        "开始安装（事件 43）",
        "Installation started (43)",
    ),
    ("StartedUtc", "安装开始", "Start (UTC)"),
    (
        "Event19",
        "安装成功（事件 19）",
        "Installation succeeded (19)",
    ),
    ("InstalledUtc", "事件 19 时间", "Event 19 time (UTC)"),
    ("ServicingState", "组件维护结果", "Servicing result"),
    ("ServicingUtc", "组件维护时间", "Servicing time (UTC)"),
    ("FailureKB", "安装失败的 KB", "Failed KB"),
    ("FailureUtc", "失败时间", "Failure time (UTC)"),
    ("FailureCode", "错误码", "Error code"),
    ("QfeDate", "QFE 日期（本地）", "QFE date (local)"),
    ("CbsDate", "CBS 日期（本地）", "CBS date (local)"),
];

const DISK: Columns = &[
    ("Path", "文件", "File"),
    ("CLR", "运行时", "CLR"),
    ("Bits", "位数", "Architecture"),
    ("Version", "版本", "Version"),
    ("Minimum", "修复基线", "Minimum fixed version"),
    ("State", "核对结果", "Result"),
];

const WORKERS: Columns = &[
    ("WorkerPID", "进程号", "PID"),
    ("StartedUtc", "启动时间", "Start (UTC)"),
    ("Module", "模块", "Module"),
    ("PathVersion", "磁盘路径版本", "File version"),
    ("LoadVersion", "加载时版本", "Loaded version"),
    ("Sysmon7", "记录号", "Sysmon 7 record"),
    ("State", "核对结果", "Result"),
];

const LOGS: Columns = &[
    ("Type", "类型", "Source"),
    ("Directory", "目录", "Folder"),
    ("Files", "文件数", "Files"),
    ("Lines", "窗口内行数", "Rows in scope"),
    ("Malformed", "解析异常", "Malformed"),
    ("DaysSeen", "有记录天数", "Days seen"),
    ("FirstUtc", "最早记录", "First (UTC)"),
    ("LastUtc", "最晚记录", "Last (UTC)"),
];

const CHANNELS: Columns = &[
    ("Name", "检查项", "Channel"),
    ("OldestUtc", "通道最早记录", "Oldest record (UTC)"),
    ("Count", "检查事件", "Events checked"),
    ("State", "读取情况", "Read status"),
];

const SITES: Columns = &[
    ("Id", "编号", "ID"),
    ("Name", "名称", "Name"),
    ("Apps", "应用数", "Applications"),
    ("LogFormat", "日志配置", "Logging"),
];

const MODULES: Columns = &[
    ("Name", "名称", "Name"),
    ("Path", "路径", "Path"),
    (
        "EmbeddedSigner",
        "嵌入证书主体",
        "Embedded certificate subject",
    ),
];

// Keep both update timelines in their own tables, even for a shared package.
fn update_tables(data: &Value, key: &str, title: &str) -> String {
    let entries = rows(&data[key]);
    let scope = match key {
        "IISUpdates" => "IIS",
        "HttpSysUpdates" => "HttpSys",
        _ => "Framework",
    };
    if entries.is_empty()
        && (data["Decision"][scope].is_null()
            || data["Decision"][scope]["PatchState"] == "NOT_APPLICABLE")
    {
        return String::new();
    }
    let mut out = table(data, key, title, entries, UPDATES);
    if !entries.is_empty() {
        out.push_str(&table(
            data,
            key,
            "更新事件与本机日期 / Update events and local dates",
            entries,
            UPDATE_EVENTS,
        ));
    }
    out
}

fn incident_card(check: &Value) -> String {
    let count = |field: &str| {
        check[field]
            .as_u64()
            .map_or_else(|| "—".into(), |n| n.to_string())
    };
    let status = |field: &str| {
        pair(
            &text(&check[format!("{field}Zh")]),
            &text(&check[format!("{field}En")]),
        )
    };
    format!(
        r#"<div class="incident" data-state="{}" data-verdict="{}"><small>利用线索 / Exploitation indicators</small><strong>{}</strong>
        <span>可疑请求 / Requests <b>{}</b>　关联 / Correlations <b>{}</b></span>
        <span>已拦截 / Blocked <b>{}</b>　需复核 / Review <b>{}</b></span>
        <span class="audit" data-state="{}">审计 / Audit　{}</span></div>"#,
        escape(&text(&check["IncidentState"])),
        verdict(check, "IntrusionVerdict").0,
        status("IncidentState"),
        count("RequestCount"),
        count("CorrelationCount"),
        count("Blocked"),
        count("Review"),
        escape(&text(&check["CoverageState"])),
        status("CoverageState")
    )
}

fn measured(row: &Value, field: &str) -> String {
    row[field]
        .as_u64()
        .map_or_else(|| "—".to_owned(), |n| n.to_string())
}

// Only these normalized observations enter the summary. Configuration contents
// and original request fields are neither needed nor rendered.
fn exposure_state(value: &Value) -> (&'static str, &'static str) {
    match value.as_str() {
        Some("ENABLED") => ("已启用", "Enabled"),
        Some("DISABLED") => ("已关闭", "Disabled"),
        Some("SHARED") => ("跨配置复用", "Reused across configurations"),
        Some("EXPLICIT") => ("显式配置", "Explicit"),
        Some("AUTO") => ("自动生成", "Automatic"),
        _ => ("未核实", "Unverified"),
    }
}

fn hunt_summary(data: &Value) -> Vec<(String, String)> {
    let hunt = &data["Hunt"];
    let exposure = &data["Exposure"];
    let iocs = &data["IocSummary"];
    let mut lines = Vec::new();
    let [files, records, duplicates, skipped, missing] = [
        "Files",
        "Records",
        "Duplicates",
        "Skipped",
        "MissingContext",
    ]
    .map(|k| measured(hunt, k));
    let (zh, en) = match (hunt["Records"].as_u64(), hunt["Limited"].as_bool()) {
        (_, Some(true)) => ("分析受限", "Limited analysis"),
        (None | Some(0), _) => ("没有可分析的记录", "No usable records"),
        (Some(_), Some(false)) => ("范围内分析完成", "Analyzed in scope"),
        _ => ("覆盖待核实", "Coverage unverified"),
    };
    lines.push((format!("{zh} · 文件 {files} · 去重后记录 {records} · 重复 {duplicates} · 跳过文件或记录 {skipped} · 缺少来源、站点或状态 {missing}"),
        format!("{en} · Files {files} · Unique records {records} · Duplicates {duplicates} · Skipped files or records {skipped} · Missing client, site or status {missing}")));
    let view = measured(hunt, "ViewState");
    let shared = measured(&hunt["Shared"], "Attempts");
    let standalone = measured(&hunt["Shared"], "Standalone");
    let (range, range_en) = match hunt["HttpSysCoverage"].as_bool() {
        Some(true) => ("已见", "Observed"),
        Some(false) => ("不足", "Insufficient"),
        None => ("未核实", "Unverified"),
    };
    lines.push((format!("HTTP/2 范围响应字段 {range} · ViewState 异常 {view} · 通用线索 {shared}（其中仅通用线索 {standalone}）"),
        format!("HTTP/2 range response fields {range_en} · ViewState anomalies {view} · Shared indicators {shared} ({standalone} without a CVE signal)")));
    let [(auth, auth_en), (url, url_en), (key, key_en)] =
        ["FormsAuth", "UrlAuthorization", "MachineKey"].map(|k| exposure_state(&exposure[k]));
    let [configs, gaps] = ["Configs", "Gaps"].map(|k| measured(exposure, k));
    lines.push((format!("本机配置 {configs} · 缺口 {gaps} · 表单身份验证 {auth} · URL 授权 {url} · MachineKey {key}"),
        format!("Local configurations {configs} · Gaps {gaps} · Forms authentication {auth_en} · URL authorization {url_en} · MachineKey {key_en}")));
    lines.push(("仅反映本机 applicationHost.config 和根目录 web.config 的显式设置。请核对有效配置，密钥复用不能证明泄露。".into(),
        "Only explicit settings in local applicationHost.config and root web.config files are shown. Verify effective settings. Key reuse alone cannot establish disclosure.".into()));
    let [ips, domains, hashes, hits, rejected] =
        ["IPs", "Domains", "Hashes", "Hits", "Rejected"].map(|k| measured(iocs, k));
    lines.push((format!("自定义情报 · IP {ips} · 域名 {domains} · SHA-256 {hashes} · 命中 {hits} · 拒绝 {rejected}"),
        format!("Custom indicators · IP {ips} · Domains {domains} · SHA-256 {hashes} · Hits {hits} · Rejected {rejected}")));
    lines
}

const HUNT_NOTE: [&str; 2] = [
    "可疑总数包含已拦截和需复核的记录，各漏洞可能共享证据。按可核实的补丁安装时间比较，安装后出现请求不能证明绕过补丁。来源和站点代号仅在本次扫描中有效。",
    "Suspicious totals include blocks and records for review. Evidence can overlap across CVEs. Timing uses verified update installation times. Later activity alone does not establish bypass. Client and site aliases apply to this scan only.",
];

#[cfg(feature = "desktop")]
pub(crate) fn hunt_lines(data: &Value) -> Vec<(String, String)> {
    let mut lines = hunt_summary(data);
    let hunt = &data["Hunt"];
    lines.push((HUNT_NOTE[0].into(), HUNT_NOTE[1].into()));
    for &(_, side, cve) in CHECKS {
        let count = |k| measured(&hunt[side], k);
        let [total, blocked, review, before, after, unknown] = [
            "Attempts",
            "Blocked",
            "Review",
            "Before",
            "After",
            "UnknownTime",
        ]
        .map(count);
        lines.push((format!("{cve} · 可疑 {total} · 已拦截 {blocked} · 需复核 {review} · 安装前 {before} · 安装后 {after} · 时序未知 {unknown}"),
            format!("{cve} · Suspicious {total} · Blocked {blocked} · Review {review} · Before update {before} · After {after} · Unknown {unknown}")));
        let check = &data["Decision"][side];
        if check["ResponseZh"].is_string() {
            lines.push((text(&check["ResponseZh"]), text(&check["ResponseEn"])));
        }
    }
    for (group, zh, en, fields) in [
        (
            "Sources",
            "来源 · 站点 · 数量",
            "Client · Site · Count",
            &["Client", "Site", "Count"][..],
        ),
        (
            "Timeline",
            "时间 (UTC) · 来源 · 站点 · 分类 · 线索 · 结果 · 状态码",
            "UTC · Client · Site · Scope · Signal · Outcome · Status",
            &[
                "Utc", "Client", "Site", "Side", "Signal", "Outcome", "Status",
            ][..],
        ),
    ] {
        let entries = rows(&hunt[group]);
        if entries.is_empty() {
            continue;
        }
        lines.push((zh.into(), en.into()));
        for row in entries.iter().take(40) {
            let (zh, en): (Vec<_>, Vec<_>) = fields
                .iter()
                .map(|&field| {
                    let raw = text(&row[field]);
                    timeline_value(field, if raw.is_empty() { "—" } else { &raw })
                })
                .unzip();
            lines.push((zh.join(" · "), en.join(" · ")));
        }
        if entries.len() > 40 {
            lines.push((
                "仅显示前 40 条。请生成报告查看其余已保留的记录。".into(),
                "Showing 40 entries. Generate the report for the remaining retained records."
                    .into(),
            ));
        }
    }
    lines
}

fn hunt_html(data: &Value) -> String {
    let hunt = &data["Hunt"];
    let mut out =
        String::from("<h2>多来源日志分析 / Multi-source log analysis</h2><div class='note'>");
    for (zh, en) in hunt_summary(data) {
        out.push_str(&format!("<p>{}</p>", pair(&zh, &en)));
    }
    out.push_str(&format!(
        "<p>{}</p></div>",
        pair(HUNT_NOTE[0], HUNT_NOTE[1])
    ));
    out.push_str("<h2>各漏洞的请求记录 / Requests by CVE</h2><div class='table'><table><thead><tr><th scope='col'>CVE</th>");
    for &(_, _, title) in HUNT_SIDE_FIELDS {
        out.push_str(&format!("<th scope='col'>{title}</th>"));
    }
    out.push_str("</tr></thead><tbody>");
    for &(_, side, cve) in CHECKS {
        out.push_str(&format!("<tr><th scope='row'>{cve}</th>"));
        for &(_, field, _) in HUNT_SIDE_FIELDS {
            out.push_str(&format!("<td>{}</td>", measured(&hunt[side], field)));
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></div>");
    let sources = rows(&hunt["Sources"]);
    let timeline = rows(&hunt["Timeline"]);
    if !sources.is_empty() {
        out.push_str(&table(
            data,
            "Sources",
            "来源汇总 / Source summary",
            sources,
            &[
                ("Client", "来源", "Client"),
                ("Site", "站点", "Site"),
                ("Count", "数量", "Count"),
            ],
        ));
    }
    if !timeline.is_empty() {
        out.push_str(&table(
            data,
            "Timeline",
            "请求时间线 / Request timeline",
            timeline,
            &[
                ("Utc", "时间", "UTC"),
                ("Client", "来源", "Client"),
                ("Site", "站点", "Site"),
                ("Side", "分类", "Scope"),
                ("Signal", "线索", "Signal"),
                ("Outcome", "结果", "Outcome"),
                ("Status", "状态码", "Status"),
            ],
        ));
    }
    out
}

fn incident_comparison(data: &Value) -> String {
    let mut out = String::from(
        "<div class='table'><table class='incident-grid'><thead><tr><th scope='col'>利用线索 / Exploitation indicators</th>",
    );
    for &(_, _, cve) in CHECKS {
        out.push_str(&format!("<th scope='col'>{cve}</th>"));
    }
    out.push_str("</tr></thead><tbody>");
    for &(_, field, label) in INCIDENT_FIELDS.iter().chain(RESPONSE_FIELDS) {
        let (zh_field, en_field) = incident_properties(field);
        if label.is_empty() {
            continue;
        }
        out.push_str(&format!("<tr><th scope='row'>{label}</th>"));
        for &(_, key, _) in CHECKS {
            let check = &data["Decision"][key];
            let value = pair(&text(&check[zh_field]), &text(&check[en_field]));
            out.push_str(&format!("<td>{value}</td>"));
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></div>");
    let events = rows(&data["Decision"]["HostLinks"]);
    if !events.is_empty() {
        out.push_str(&table(
            data,
            "HostLinks",
            "主机行为时间线 / Host activity timeline",
            events,
            &[
                ("FromUtc", "起始时间", "Start (UTC)"),
                ("From", "起始行为", "Initial activity"),
                ("ToUtc", "后续时间", "End (UTC)"),
                ("To", "后续行为", "Follow-on activity"),
            ],
        ));
        out.push_str("<p class='note'>时间相近不能单独证明因果关系或归因到某个漏洞。<span lang='en'>Timing alone cannot establish causation or identify the vulnerability involved.</span></p>");
    }
    out
}

fn check_details(data: &Value) -> String {
    let mut out = String::new();
    for &(zh, key, cve) in CHECKS {
        let cell = |title: &str, a: &str, b: &str| {
            let value = pair(
                &text(&data["Summary"][format!("{zh}{a}")]),
                &text(&data["SummaryEn"][format!("{key}{b}")]),
            );
            format!("<div><dt>{title}</dt><dd>{value}</dd></div>")
        };
        let component = match key {
            "IIS" => "Windows IIS",
            "HttpSys" => "Windows HTTP.sys",
            _ => ".NET Framework",
        };
        out.push_str(&format!(
            "<h2>{cve} · {component}</h2><dl class='comparison'>"
        ));
        out.push_str(&cell("基线 KB / Baseline KBs", "适用KB", "ApplicableKBs"));
        out.push_str(&cell("实装 KB / Observed KBs", "实装KB", "EvidenceKBs"));
        out.push_str(&cell("修复基线 / Fixed version", "修复基线", "Minimum"));
        out.push_str(&cell(
            "实际版本 / Observed version",
            "实际版本",
            "ObservedVersion",
        ));
        if data["Decision"][key]["InstallReadiness"].is_string() {
            out.push_str(&cell(
                "安装前置条件 / Installation prerequisites",
                "前置条件",
                "Prerequisites",
            ));
        }
        if key == "HttpSys"
            && data["SummaryEn"]["HttpSysTargetKB"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        {
            out.push_str(&cell("推荐 KB / Target KB", "推荐KB", "TargetKB"));
        }
        out.push_str(&cell("处置建议 / Next steps", "建议", "Advice"));
        out.push_str("</dl>");
    }
    out
}

const QUICK_TITLE: &str = "简明操作步骤 / Quick steps";

fn review_html(data: &Value) -> String {
    let mut out = String::new();
    let quick = rows(&data["InstallationPlan"]["QuickSteps"]);
    if !quick.is_empty() {
        out.push_str(&format!("<h2>{QUICK_TITLE}</h2><div class='note'><ol>"));
        for step in quick {
            out.push_str("<li>");
            out.push_str(&pair(&text(&step["TextZh"]), &text(&step["TextEn"])));
            out.push_str("</li>");
        }
        out.push_str("</ol></div>");
    }
    let p = &data["HostProfile"];
    if p.is_object() {
        out.push_str(&format!(
            "<h2>版本识别依据 / System identification</h2><p>{}</p><p>{}</p>",
            pair(&text(&p["ReasonZh"]), &text(&p["ReasonEn"])),
            pair(&text(&p["FrameworkZh"]), &text(&p["FrameworkEn"]))
        ));
    }
    let steps = rows(&data["InstallationPlan"]["Steps"]);
    if !steps.is_empty() {
        out.push_str(&table(
            data,
            "InstallationPlan",
            &installation::TITLE.join(" / "),
            steps,
            &[
                ("Order", "步骤", "Step"),
                ("KB", "补丁", "Update"),
                ("ActionZh", "操作", "Action"),
                ("RebootZh", "重启要求", "Reboot requirements"),
            ],
        ));
        out.push_str(&format!(
            "<p>{}</p>",
            pair(installation::NOTE[0], installation::NOTE[1])
        ));
    }
    if !rows(&data["Remediation"]).is_empty() {
        out.push_str(&table(
            data,
            "Remediation",
            "本机修复方案 / Local remediation",
            rows(&data["Remediation"]),
            &[
                ("KB", "补丁", "Update"),
                ("Components", "组件", "Components"),
                ("Includes", "合并覆盖", "Includes"),
                ("EvidenceKB", "已登记", "Registered"),
                ("StatusZh", "操作", "Action"),
            ],
        ));
    }
    if !rows(&data["PatchTimeline"]).is_empty() {
        out.push_str(&table(
            data,
            "PatchTimeline",
            "补丁生效时间线 / Patch timeline",
            rows(&data["PatchTimeline"]),
            &[
                ("CVE", "漏洞", "CVE"),
                ("Source", "类型", "Source"),
                ("ReasonZh", "安装与启动顺序", "Installation and boot order"),
            ],
        ));
    }
    let diff = &data["Comparison"];
    if diff.is_object() {
        out.push_str(&format!("<p class='note'>{} · 按主机名匹配，请核对基线、时段及覆盖范围。线索减少不能证明入侵已清除。<span lang='en'>Matched by host name. Check baseline, period and coverage. Fewer findings do not prove eradication.</span></p>",escape(&text(&diff["PreviousUtc"]))));
        out.push_str(&table(
            data,
            "Comparison",
            "整改前后对比 / Before and after",
            rows(&diff["Rows"]),
            &[
                ("MetricZh", "项目", "Check"),
                ("Before", "上次", "Previous"),
                ("After", "本次", "Current"),
                ("Changed", "有变化", "Changed"),
            ],
        ));
    }
    out
}

fn html(data: &Value) -> String {
    let summary = &data["SummaryEn"];
    let decision = &data["Decision"];
    let (fix_code, fix_zh, fix_en) = verdict(decision, "RemediationVerdict");
    let (audit_code, audit_zh, audit_en) = verdict(decision, "IntrusionVerdict");
    let (mut findings, inventory): (Vec<_>, Vec<_>) = rows(&data["Findings"])
        .iter()
        .partition(|row| row["Kind"] != "Inventory");
    findings.sort_by_key(|v| {
        let urgent = matches!(v["Kind"].as_str(), Some("Incident" | "MaliciousFile"));
        (!urgent, v["Utc"].as_str())
    });
    let total = summary["Inventory"].as_u64().unwrap_or_default();
    let inventory = if total == 0 {
        String::new()
    } else {
        let shown = inventory.len();
        let entries = table(
            data,
            "Findings",
            "文件、进程与配置变更记录 / File, process and configuration records",
            inventory,
            FINDING,
        );
        format!(
            "<details><summary>普通清单 / Inventory　{shown} / {total} · 不计入风险 / Excluded from risk rating</summary>{entries}</details>"
        )
    };
    let time = summary["CollectedUTC"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(19)
        .collect::<String>()
        .replace('T', " ");
    let section =
        |key: &str, title: &str, columns| table(data, key, title, rows(&data[key]), columns);
    let defender = |key| {
        let (zh, en) = defender_status(data, key);
        pair(zh, en)
    };
    format!(
        include_str!("report.html"),
        css = include_str!("report.css"),
        fix_title = escape(fix_zh),
        fix_code = fix_code,
        fix = pair(fix_zh, fix_en),
        audit_code = audit_code,
        audit = pair(audit_zh, audit_en),
        framework_verdict = verdict(&decision["Framework"], "RemediationVerdict").0,
        iis_verdict = verdict(&decision["IIS"], "RemediationVerdict").0,
        http_verdict = verdict(&decision["HttpSys"], "RemediationVerdict").0,
        host = escape(&text(&summary["Host"])),
        iis_patch = pair(
            &text(&data["Summary"]["IIS补丁状态说明"]),
            &text(&summary["IISPatchDescription"])
        ),
        iis_patch_code = escape(&text(&summary["IISPatchState"])),
        iis_restart = pair(
            &text(&data["Summary"]["IIS重启验证说明"]),
            &text(&summary["IISRestartDescription"])
        ),
        iis_restart_code = escape(&text(&summary["IISRestart"])),
        http_patch = pair(
            &text(&data["Summary"]["HTTP.sys补丁状态说明"]),
            &text(&summary["HttpSysPatchDescription"])
        ),
        http_patch_code = escape(&text(&summary["HttpSysPatchState"])),
        http_restart = pair(
            &text(&data["Summary"]["HTTP.sys重启验证说明"]),
            &text(&summary["HttpSysRestartDescription"])
        ),
        http_restart_code = escape(&text(&summary["HttpSysRestart"])),
        http_indicators = incident_card(&data["Decision"]["HttpSys"]),
        hunt = hunt_html(data),
        http_updates = update_tables(
            data,
            "HttpSysUpdates",
            "Windows HTTP.sys · 更新与重启依据 / Update and reboot evidence"
        ),
        os_version = match (data["Build"].as_u64(), data["UBR"].as_u64()) {
            (Some(build), Some(ubr)) if build != 0 => format!("10.0.{build}.{ubr}"),
            _ => pair(&text(&summary["IISObservedVersion"]), ""),
        },
        time = escape(&time),
        days = escape(&text(&summary["LookbackDays"])),
        patch = summary_pair(data, "PatchDescription"),
        patch_code = escape(&text(&summary["PatchState"])),
        restart = summary_pair(data, "RestartDescription"),
        restart_code = escape(&text(&summary["Restart"])),
        service = labeled(data, "W3SVC", &text(&data["W3SVC"])),
        web = summary_pair(data, "WebServiceInstalled"),
        w3c = summary_pair(data, "W3CLogging"),
        component_code = escape(&text(&summary["ComponentState"])),
        component = summary_pair(data, "ComponentDescription"),
        runtime_code = escape(&text(&summary["RuntimeState"])),
        runtime = summary_pair(data, "RuntimeDescription"),
        framework_indicators = incident_card(&data["Decision"]["Framework"]),
        iis_indicators = incident_card(&data["Decision"]["IIS"]),
        incident_comparison = incident_comparison(data),
        incident_code = escape(&text(&summary["IncidentState"])),
        incident = summary_pair(data, "IncidentDescription"),
        coverage_code = escape(&text(&summary["CoverageState"])),
        coverage = summary_pair(data, "CoverageDescription"),
        count = summary["FindingCount"].as_u64().unwrap_or_default(),
        gaps = rows(&data["GapGuide"]).len(),
        plan = package_lines(summary)
            .into_iter()
            .map(|(label, list)| {
                format!(
                    "<div><small>{label}</small><strong>{}</strong></div>",
                    escape(&list)
                )
            })
            .collect::<String>(),
        packages = escape(&download_lines(data)).replace('\n', "<br>"),
        advice = summary_pair(data, "Advice"),
        signals = field_list(SIGNALS, |key| summary_pair(data, key)),
        findings = table(
            data,
            "Findings",
            "需复核的线索 / Findings",
            findings,
            FINDING
        ),
        inventory = inventory,
        host_info = field_list(HOST_INFO, |key| summary_pair(data, key)),
        defender_service = defender("DefenderService"),
        defender_live = defender("DefenderLive"),
        boot = summary_pair(data, "BootUTC"),
        file_coverage = field_list(FILE_COVERAGE, |key| {
            data["FileCoverage"][key]
                .as_u64()
                .map_or_else(|| pair("未采集", "Not collected"), |n| n.to_string())
        }),
        gap_guide = section("GapGuide", "采集缺口 / Coverage gaps", GAP_GUIDE),
        check_details = format_args!("{}{}", review_html(data), check_details(data)),
        updates = update_tables(
            data,
            "Updates",
            ".NET Framework · 更新与重启依据 / Update and reboot evidence",
        ),
        iis_updates = update_tables(
            data,
            "IISUpdates",
            "Windows IIS · 更新与重启依据 / Update and reboot evidence",
        ),
        disk = section("Disk", "磁盘文件 / System.Web.dll on disk", DISK),
        workers = section("Workers", "运行中的工作进程 / Active IIS workers", WORKERS),
        logs = section("Logs", "日志回溯 / Request logs", LOGS),
        channels = section("Channels", "审计通道 / Audit channels", CHANNELS),
        sites = section("Sites", "站点 / Sites", SITES),
        applications = if rows(&data["Applications"]).is_empty() {
            String::new()
        } else {
            section(
                "Applications",
                "站点依赖 / Application dependencies",
                &[
                    ("Site", "站点", "Site"),
                    ("Path", "路径", "Path"),
                    ("Pool", "应用程序池", "Pool"),
                    ("CLR", "运行时", "CLR"),
                    ("Bits", "位数", "Bitness"),
                    ("StateZh", "运行证据", "Activity"),
                    ("MappingZh", "映射", "Mapping"),
                    ("AdviceZh", "依赖核实", "Dependency check"),
                ],
            )
        },
        modules = section("Modules", "IIS 全局模块 / IIS global modules", MODULES),
    )
}

#[cfg(any(not(feature = "desktop"), test))]
fn terminal_color() -> bool {
    use std::io::IsTerminal;
    let out = std::io::stdout();
    if !out.is_terminal()
        || std::env::var_os("NO_COLOR").is_some()
        || std::env::var("TERM").is_ok_and(|s| s == "dumb")
    {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Console::{
            ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode,
        };
        let mut mode = 0;
        // SAFETY: stdout owns the borrowed handle, and mode is writable. Query
        // the current VT setting without changing a caller's console mode.
        let ok = unsafe { GetConsoleMode(out.as_raw_handle(), &mut mode) };
        ok != 0 && mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0
    }
    #[cfg(not(windows))]
    true
}

#[cfg(any(not(feature = "desktop"), test))]
fn verdict_line(scope: &Value, field: &str, line: String, color: bool) -> String {
    if !color {
        return line;
    }
    let code = match verdict(scope, field).0 {
        "PASS" => 92,
        "FAIL" => 91,
        _ => 93,
    };
    format!("\x1b[{code}m{line}\x1b[0m")
}

#[cfg(any(not(feature = "desktop"), test))]
pub(super) fn console(data: &Value) -> String {
    let color = terminal_color();
    let decision = &data["Decision"];
    let headline = |label: &str, field: &str| {
        let (_, zh, en) = verdict(decision, field);
        verdict_line(decision, field, format!("{label}  {zh} / {en}"), color)
    };
    let zh = &data["Summary"];
    let en = &data["SummaryEn"];
    let defender = |key| {
        let (zh, en) = defender_status(data, key);
        format!("{zh} / {en}")
    };
    let value = |a: &str, b: &str| {
        let (a, b) = (text(&zh[a]), text(&en[b]));
        if a == b || b.is_empty() {
            a
        } else {
            format!("{a} / {b}")
        }
    };
    let indicators = |scope: &str| {
        let check = &data["Decision"][scope];
        let number = |field: &str| {
            check[field]
                .as_u64()
                .map_or_else(|| "—".into(), |n| n.to_string())
        };
        let status = |field: &str| {
            let zh = text(&check[format!("{field}Zh")]);
            let en = text(&check[format!("{field}En")]);
            if zh.is_empty() {
                "—".into()
            } else if en.is_empty() {
                zh
            } else {
                format!("{zh} / {en}")
            }
        };
        format!(
            "  利用线索 / Exploitation indicators  {}\n  可疑请求 / Requests  {}    关联 / Correlations  {}    审计 / Audit  {}",
            status("IncidentState"),
            number("RequestCount"),
            number("CorrelationCount"),
            status("CoverageState")
        )
    };
    let mut plan = Vec::new();
    let quick = rows(&data["InstallationPlan"]["QuickSteps"]);
    if !quick.is_empty() {
        plan.push(QUICK_TITLE.to_owned());
        for step in quick {
            plan.push(format!(
                "{}、{} / {}",
                step["Order"],
                text(&step["TextZh"]),
                text(&step["TextEn"])
            ));
        }
    }
    plan.extend(package_lines(en).map(|(label, list)| format!("{label}  {list}")));
    let lines = [
        headline("漏洞修复 / Remediation", "RemediationVerdict"),
        headline("入侵线索 / Intrusion indicators", "IntrusionVerdict"),
        format!("主机 / Host  {}", text(&en["Host"])),
        verdict_line(
            &decision["Framework"],
            "RemediationVerdict",
            format!(
                "CVE-2026-142748 · .NET Framework  补丁状态 / Patch status  {}  {}",
                text(&en["PatchState"]),
                value("补丁状态说明", "PatchDescription")
            ),
            color,
        ),
        format!(
            "  整机重启 / Server reboot  {}  {}",
            text(&en["Restart"]),
            value("重启验证说明", "RestartDescription")
        ),
        verdict_line(
            &decision["Framework"],
            "IntrusionVerdict",
            indicators("Framework"),
            color,
        ),
        verdict_line(
            &decision["IIS"],
            "RemediationVerdict",
            format!(
                "CVE-2026-105519 · Windows IIS  补丁状态 / Patch status  {}  {}",
                text(&en["IISPatchState"]),
                value("IIS补丁状态说明", "IISPatchDescription")
            ),
            color,
        ),
        format!(
            "  整机重启 / Server reboot  {}  {}",
            text(&en["IISRestart"]),
            value("IIS重启验证说明", "IISRestartDescription")
        ),
        verdict_line(
            &decision["IIS"],
            "IntrusionVerdict",
            indicators("IIS"),
            color,
        ),
        verdict_line(
            &decision["HttpSys"],
            "RemediationVerdict",
            format!(
                "CVE-2026-145705 · Windows HTTP.sys  补丁状态 / Patch status  {}  {}",
                text(&en["HttpSysPatchState"]),
                value("HTTP.sys补丁状态说明", "HttpSysPatchDescription")
            ),
            color,
        ),
        format!(
            "  整机重启 / Server reboot  {}  {}",
            text(&en["HttpSysRestart"]),
            value("HTTP.sys重启验证说明", "HttpSysRestartDescription")
        ),
        verdict_line(
            &decision["HttpSys"],
            "IntrusionVerdict",
            indicators("HttpSys"),
            color,
        ),
        format!(
            "需复核线索 / Findings  {}    采集缺口 / Coverage gaps  {}",
            text(&en["FindingCount"]),
            text(&en["GapTypes"])
        ),
        plan.join("\n"),
        download_lines(data),
        format!("处置建议  {}", text(&zh["建议"])),
        format!("Next steps  {}", text(&en["Advice"])),
        format!(
            "IIS Web 服务 / IIS web service  {}    W3SVC  {}",
            value("Web服务安装", "WebServiceInstalled"),
            value("W3SVC说明", "ServiceDescription")
        ),
        format!(
            "磁盘组件 / On-disk component  {}",
            value("组件状态说明", "ComponentDescription")
        ),
        format!(
            "加载版本 / Loaded version  {}",
            value("运行时状态说明", "RuntimeDescription")
        ),
        format!(
            "入侵线索 / Indicators of compromise  {}",
            value("入侵线索状态说明", "IncidentDescription")
        ),
        format!(
            "采集覆盖 / Coverage  {}",
            value("采集覆盖状态说明", "CoverageDescription")
        ),
        format!(
            "IIS  {}    W3C  {}",
            value("IIS", "IISVersion"),
            value("W3C日志配置", "W3CLogging")
        ),
        format!(
            "Defender 服务 / Defender service  {}",
            defender("DefenderService")
        ),
        format!(
            "Defender 配置 / Defender settings  {}",
            defender("DefenderLive")
        ),
        "Defender 历史日志单独检查。 / Defender event history is checked separately.".to_owned(),
    ];
    let mut output = lines.join("\n");
    for &(_, side, cve) in CHECKS {
        let row = &data["Hunt"][side];
        let [total, blocked, review, before, after, unknown] = [
            "Attempts",
            "Blocked",
            "Review",
            "Before",
            "After",
            "UnknownTime",
        ]
        .map(|k| measured(row, k));
        output.push_str(&format!("\n{cve} · 可疑 / Suspicious {total} · 已拦截 / Blocked {blocked} · 需复核 / Review {review} · 安装前 / Before {before} · 安装后 / After {after} · 时序未知 / Unknown {unknown}"));
        let check = &data["Decision"][side];
        if check["ResponseZh"].is_string() {
            output.push_str(&format!(
                "\n{} / {}",
                text(&check["ResponseZh"]),
                text(&check["ResponseEn"])
            ));
        }
    }
    for (zh, en) in hunt_summary(data) {
        output.push_str(&format!("\n{zh} / {en}"));
    }
    let steps = rows(&data["InstallationPlan"]["Steps"]);
    if !steps.is_empty() {
        output.push_str(&format!(
            "\n{} / {}",
            installation::TITLE[0],
            installation::TITLE[1]
        ));
        for step in steps {
            output.push_str(&format!(
                "\n{}. {}  {} {}\n    {} {}",
                step["Order"],
                text(&step["KB"]),
                text(&step["ActionZh"]),
                text(&step["RebootZh"]),
                text(&step["ActionEn"]),
                text(&step["RebootEn"])
            ));
        }
        output.push_str(&format!(
            "\n{}\n{}",
            installation::NOTE[0],
            installation::NOTE[1]
        ));
    }
    for r in rows(&data["Remediation"]) {
        output.push_str(&format!(
            "\n{}   {}   {} / {}",
            text(&r["KB"]),
            text(&r["Components"]),
            text(&r["StatusZh"]),
            text(&r["StatusEn"])
        ));
    }
    for r in rows(&data["PatchTimeline"]) {
        output.push_str(&format!(
            "\n{}   {}",
            text(&r["ReasonZh"]),
            text(&r["ReasonEn"])
        ));
    }
    for r in rows(&data["Comparison"]["Rows"])
        .iter()
        .filter(|r| r["Changed"] == true)
    {
        output.push_str(&format!(
            "\n{} / {}   {} → {}",
            text(&r["MetricZh"]),
            text(&r["MetricEn"]),
            text(&r["Before"]),
            text(&r["After"])
        ));
    }
    if !rows(&data["Decision"]["HostLinks"]).is_empty() {
        output.push_str("\n主机行为时间线 / Host activity timeline\n");
        output.push_str(&value("主机关联", "HostLinks"));
        output.push_str("\n时间相近不能单独归因。 / Timing alone cannot establish attribution.");
    }
    output
}

fn write_item(path: &Path, save: impl FnOnce(File) -> Result<()>) -> Result<()> {
    // Opening a new report for writing does not require read access to it.
    let file = File::options()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| {
            format!(
                "无法创建报告文件 / Cannot create report file  {}",
                path.display()
            )
        })?;
    save(file).with_context(|| {
        format!(
            "无法写入报告文件 / Cannot write report file  {}",
            path.display()
        )
    })
}

/// The caller validates and creates a dedicated directory for this run.
pub(super) fn write(data: &Value, folder: &Path) -> Result<()> {
    write_item(&folder.join("result.json"), |file| {
        let mut output = BufWriter::new(file);
        serde_json::to_writer_pretty(&mut output, data)?;
        output.write_all(b"\n")?;
        output.flush()?;
        Ok(())
    })?;
    write_item(&folder.join("summary.csv"), |file| write_csv(data, file))?;
    write_item(&folder.join("report.html"), |mut file| {
        file.write_all(html(data).as_bytes())?;
        Ok(())
    })
}

#[cfg(all(windows, any(feature = "desktop", test)))]
fn move_report(source: &Path, target: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

    fn wide(path: &Path) -> std::io::Result<Vec<u16>> {
        let path = std::path::absolute(path)?;
        let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
        if name.contains(&0) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        // The caller has checked local paths. Keep long drive paths usable
        // on servers where Win32 long path support is disabled.
        if name.len() >= 260 && name.get(1) == Some(&(b':' as u16)) {
            name.splice(..0, r"\\?\".encode_utf16());
        }
        name.push(0);
        Ok(name)
    }
    let source = wide(source)?;
    let target = wide(target)?;
    // SAFETY: both strings are NUL-terminated and live until the call returns.
    // No REPLACE_EXISTING or COPY_ALLOWED, even if a concurrent export raced us.
    if unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), 0) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(feature = "desktop", test))]
fn publish_directory(
    target: &Path,
    mut rename: impl FnMut() -> std::io::Result<()>,
    mut wait: impl FnMut(std::time::Duration),
) -> Result<()> {
    // An indexer or scanner can briefly hold a file after its writer closes.
    // Retry only the same move, never regenerate the files or change the ACL.
    let mut delays = [50, 125, 250, 400].into_iter();
    loop {
        match target.symlink_metadata() {
            Ok(_) => anyhow::bail!(
                "报告目录已存在 / Report folder already exists  {}",
                target.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "无法检查报告目录 / Cannot check report folder  {}",
                        target.display()
                    )
                });
            }
        }
        match rename() {
            Err(e)
                if matches!(e.raw_os_error(), Some(5 | 32 | 33))
                    && let Some(ms) = delays.next() =>
            {
                wait(std::time::Duration::from_millis(ms));
            }
            outcome => return outcome.map_err(Into::into),
        }
    }
}

// All three files belong to one immutable assessment. Only expose the final
// directory once every file has been closed successfully.
#[cfg(any(feature = "desktop", test))]
pub(super) fn publish(data: &Value, destination: &Path) -> Result<()> {
    let parent = destination.parent().with_context(|| {
        format!(
            "无法确定报告父目录 / No report parent  {}",
            destination.display()
        )
    })?;
    let staging = tempfile::Builder::new()
        .prefix(".export-")
        .tempdir_in(parent)
        .with_context(|| {
            format!(
                "无法创建临时报告目录 / Cannot create temporary report folder in  {}",
                parent.display()
            )
        })?;
    write(data, staging.path())?;
    #[cfg(not(windows))]
    use std::fs::rename as move_report;
    publish_directory(
        destination,
        || move_report(staging.path(), destination),
        std::thread::sleep,
    )
    .with_context(|| {
        format!(
            "无法发布报告，目录重命名失败 / Cannot publish report by renaming folder  {} → {}",
            staging.path().display(),
            destination.display()
        )
    })?;
    // Relinquish the old path so the guard cannot remove a subsequently created folder.
    let _ = staging.keep();
    Ok(())
}

// Do not hand a replaced local HTML file to the default browser on repeat clicks.
#[cfg(any(feature = "desktop", test))]
pub(super) fn matches_html(data: &Value, path: &Path) -> Result<bool> {
    use std::io::Read;
    let meta = path.symlink_metadata()?;
    let page = html(data);
    if !meta.is_file() || meta.len() != page.len() as u64 {
        return Ok(false);
    }
    let mut contents = Vec::new();
    File::open(path)?
        .take(meta.len() + 1)
        .read_to_end(&mut contents)?;
    Ok(contents == page.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_query_headline_and_guidance_reach_gui_html_and_csv() -> Result<()> {
        let headline = "WSUS 查询失败 / Query failed    GetConfig · TLS_CERT_CN_INVALID · 12038";
        let mut data = json!({"Downloads":{
            "State":"WSUS_ERROR","Mode":"MANUAL","Target":"Windows Server 2022",
            "Diagnostic":{"Summary":headline,"Stage":"GetConfig","Code":"TLS_CERT_CN_INVALID",
                "Operation":"WinHttpSendRequest","NativeCode":12038,
                "Message":"请检查证书名称。","MessageEn":"Check the certificate name."},
            "Items":[{"KB":"KB5000101","State":"WSUS_ERROR"},
                     {"KB":"KB5000102","State":"WSUS_ERROR"}]
        }});
        add_summary(&mut data);
        let lines = download_lines(&data);
        assert_eq!(lines.lines().next(), Some(headline));
        assert!(!lines.contains("Check the internal address"));
        assert!(lines.contains("KB5000101 查询失败，未下载"));
        assert!(lines.contains("KB5000102 Query failed. No download."));
        assert!(lines.contains("Manual selection    Windows Server 2022"));
        let zh = "GetConfig / TLS_CERT_CN_INVALID (12038)    请检查证书名称。";
        let en = "GetConfig / TLS_CERT_CN_INVALID (12038)    Check the certificate name.";
        let mut csv = vec![];
        write_csv(&data, &mut csv)?;
        for output in [lines, html(&data), String::from_utf8(csv)?] {
            assert_eq!(output.matches(zh).count(), 1);
            assert_eq!(output.matches(en).count(), 1);
        }
        Ok(())
    }

    #[test]
    fn manual_guidance_survives_missing_files_and_only_verified_files_get_commands() -> Result<()> {
        for (state, item) in [
            ("PLANNED", "PLANNED"),
            ("QUERY_ONLY", "QUERY_ONLY"),
            ("WSUS_ERROR", "WSUS_ERROR"),
            ("INCOMPLETE", "FAILED"),
            ("READY", "VERIFIED"),
            ("READY", "CACHED"),
        ] {
            let mut data = json!({"Decision":{"PatchState":"VULNERABLE_UNPATCHED"},
            "Downloads":{"State":state,"Items":[
                {"KB":"KB5137299","State":item,"PackageType":"CAB",
                 "PrecheckCommand":"& dism /Get-PackageInfo /PackagePath:actual.cab",
                 "InstallCommand":"& dism /Add-Package /NoRestart /PackagePath:actual.cab"},
                {"KB":"KB5143580","State":"INSTALLED"}
            ]}});
            add_summary(&mut data);
            let mut csv = Vec::new();
            write_csv(&data, &mut csv)?;
            for s in [
                download_lines(&data),
                console(&data),
                html(&data),
                String::from_utf8(csv)?,
            ] {
                assert_eq!(s.matches("Manual installation steps").count(), 1);
                for hint in [
                    "手动安装步骤",
                    "Microsoft Update Catalog",
                    "/Get-PackageInfo",
                    "Applicable is Yes",
                    "no reboot is pending",
                    "/Add-Package /NoRestart",
                    "double-click",
                    "整机重启",
                    "scan again",
                ] {
                    assert!(s.contains(hint), "missing {hint} for {item}");
                }
                assert_eq!(
                    s.contains("/PackagePath:actual.cab"),
                    matches!(item, "VERIFIED" | "CACHED")
                );
            }
            assert_eq!(data["Decision"]["PatchState"], "VULNERABLE_UNPATCHED");
        }
        Ok(())
    }

    #[test]
    fn literal_server_responses_are_separate_from_local_diagnostics_and_safe_to_export()
    -> Result<()> {
        let mut data = json!({"Downloads":{
            "State":"WSUS_ERROR",
            "Diagnostic":{"Stage":"GetCookie","Code":"HTTP_403","Operation":"HTTP","NativeCode":403,
                "Message":"请核对权限","MessageEn":"Check permissions",
                "ServerMessage":"<denied> \"denied\" & read\r\n=1+2\u{1b}[2J"},
            "Items":[{"KB":"KB5000101","State":"WSUS_ERROR"},{"KB":"KB5000102","State":"WSUS_ERROR"}]
        }});
        add_summary(&mut data);
        let lines = download_lines(&data);
        assert_eq!(lines.matches("服务端原文 / Server response").count(), 1);
        assert!(lines.contains("Server response    <denied> \"denied\" & read"));
        assert!(!lines.contains('\u{1b}') && !lines.contains("\n=1+2"));
        assert!(!lines.contains("Server response    Check permissions"));
        assert!(console(&data).contains("Server response    <denied>"));
        let page = html(&data);
        assert!(page.contains("&lt;denied&gt;") && !page.contains("<denied>"));
        let mut raw = Vec::new();
        write_csv(&data, &mut raw)?;
        let rows = csv::Reader::from_reader(raw.as_slice())
            .deserialize()
            .collect::<std::result::Result<Vec<std::collections::HashMap<String, String>>, _>>()?;
        assert_eq!(rows.len(), 1);
        for field in ["补丁包结果", "EN_PackageResults"] {
            assert!(rows[0][field].contains("Server response    <denied>"));
            assert!(!rows[0][field].contains(['\n', '\r', '\u{1b}']));
        }
        data["Downloads"] = json!({"State":"INCOMPLETE","Items":[
            {"KB":"KB1","State":"FAILED","ServerMessage":"HTTP 503 Service Unavailable"},
            {"KB":"KB2","State":"SIGNATURE_ERROR"},
            {"KB":"KB3","State":"VERIFIED"},
            {"KB":"KB4","State":"FAILED","ServerMessage":"  "}
        ]});
        summarize_downloads(&mut data);
        let lines = download_lines(&data);
        assert_eq!(lines.matches("HTTP 503 Service Unavailable").count(), 1);
        assert!(lines.find("KB1").unwrap() < lines.find("HTTP 503").unwrap());
        assert!(lines.find("HTTP 503").unwrap() < lines.find("KB2").unwrap());
        assert_eq!(lines.matches("No server error text received").count(), 1);
        Ok(())
    }

    #[test]
    fn file_transfer_diagnostics_reach_the_gui_and_both_report_languages() -> Result<()> {
        let mut data = json!({"Downloads":{"State":"INCOMPLETE","Items":[
            {"KB":"KB5137299","PackageType":"CAB","State":"FAILED",
             "Metadata":"已定位 CAB","MetadataEn":"CAB location found",
             "TransferDiagnostic":{"Stage":"Write","Code":"DISK_FULL","NativeCode":112,
                "ReceivedBytes":0,"ExpectedBytes":5000000000_u64,
                "Message":"请检查剩余空间。","MessageEn":"Check free space."}},
            {"KB":"KB5143580","PackageType":"MSU","State":"ACCESS_DENIED",
             "ServerMessage":"HTTP 403 <forbidden>",
             "TransferDiagnostic":{"Stage":"Response","Code":"HTTP_403",
                 "Message":"请检查权限。","MessageEn":"Check permissions."}}
        ]}});
        add_summary(&mut data);
        let local = "本地文件 / Local file    Write / DISK_FULL (112)";
        let network = "网络传输 / Network transfer    Response / HTTP_403";
        let size = "已接收 / Received    0 B    预期 / Expected    5000000000 B";
        let lines = download_lines(&data);
        assert!(lines.find(local).unwrap() < lines.find("CAB location found").unwrap());
        assert!(
            lines.find("HTTP 403 <forbidden>").unwrap() < lines.find("Check permissions.").unwrap()
        );
        assert_eq!(lines.matches("服务端原文 / Server response").count(), 1);
        assert!(lines.contains("KB5137299 CAB · FAILED") && lines.contains("KB5143580 MSU"));
        let page = html(&data);
        assert!(page.contains("HTTP 403 &lt;forbidden&gt;") && !page.contains("<forbidden>"));
        let mut csv = vec![];
        write_csv(&data, &mut csv)?;
        for output in [lines, page, String::from_utf8(csv)?] {
            for expected in [
                local,
                network,
                size,
                "请检查剩余空间。",
                "Check free space.",
                "Check permissions.",
            ] {
                assert!(output.contains(expected), "missing {expected}");
            }
            assert!(!output.contains("No server error text received"));
            assert!(!output.contains("下载或本地文件操作失败"));
        }
        Ok(())
    }

    #[test]
    fn interrupted_get_counts_attempts_without_claiming_a_successful_resume() -> Result<()> {
        let detail = json!({"Stage":"Receive","Code":"WinHttpReadData","NativeCode":12030,
            "ReceivedBytes":31911097,"ExpectedBytes":106487352,
            "GetAttempts":3,"RangeRequests":2,
            "Message":"连接中断。","MessageEn":"Connection interrupted."});
        let mut data = json!({"Downloads":{"State":"INCOMPLETE","Items":[{
            "KB":"KB5137299","PackageType":"CAB","State":"FAILED","TransferDiagnostic":detail
        }]}});
        add_summary(&mut data);
        let counts = "GET 尝试总数 / Total GET attempts    3    其中范围请求 / Including Range requests    2";
        let [heading, _, _] = transfer_lines(&detail).unwrap();
        assert!(heading.ends_with(counts));
        let gui = download_lines(&data);
        assert_eq!(gui.matches(&heading).count(), 1);
        assert!(gui.contains("KB5137299 CAB · FAILED"));
        let mut csv = Vec::new();
        write_csv(&data, &mut csv)?;
        for output in [gui, console(&data), html(&data), String::from_utf8(csv)?] {
            assert!(output.contains("WinHttpReadData (12030)"));
            assert!(output.contains("31911097 B") && output.contains("106487352 B"));
            assert!(output.contains(counts));
        }
        Ok(())
    }

    #[test]
    fn get_counts_are_independently_optional_and_preserve_zero() {
        let mut detail = json!({"Stage":"Request","Code":"TIMEOUT"});
        let [original, _, _] = transfer_lines(&detail).unwrap();
        assert!(!original.contains("GET") && !original.contains("Range"));
        detail["GetAttempts"] = json!(1);
        assert!(transfer_lines(&detail).unwrap()[0].ends_with("Total GET attempts    1"));
        detail["RangeRequests"] = json!(0);
        assert!(transfer_lines(&detail).unwrap()[0].ends_with("Including Range requests    0"));
        detail["GetAttempts"] = Value::Null;
        assert!(transfer_lines(&detail).unwrap()[0].ends_with("\n范围请求 / Range requests    0"));
        detail["RangeRequests"] = json!(-1);
        detail["GetAttempts"] = json!("3");
        assert_eq!(transfer_lines(&detail).unwrap()[0], original);
    }

    #[test]
    fn missing_cab_diagnostics_identify_the_attempt_without_duplicating_the_final_error() {
        let detail = json!({"Stage":"Response","Code":"HTTP_404","Message":"文件缺失","MessageEn":"Missing file"});
        let mut data = json!({"Downloads":{"State":"INCOMPLETE","Items":[{
            "KB":"KB5137299","State":"MISSING","PackageType":"CAB",
            "ServerMessage":"404 Not Found","CabServerMessage":"404 Not Found",
            "TransferDiagnostic":detail,"CabTransferDiagnostic":detail
        }]}});
        summarize_downloads(&mut data);
        let lines = download_lines(&data);
        assert_eq!(lines.matches("HTTP_404").count(), 1);
        assert_eq!(lines.matches("404 Not Found").count(), 1);
        let item = &mut data["Downloads"]["Items"][0];
        item["PackageType"] = json!("MSU");
        item["ServerMessage"] = Value::Null;
        item["State"] = json!("SIGNATURE_ERROR");
        item["TransferDiagnostic"] = json!({"Stage":"Verify","Code":"SIGNATURE_ERROR",
            "Message":"签名无效","MessageEn":"Invalid signature."});
        summarize_downloads(&mut data);
        let lines = download_lines(&data);
        assert!(lines.contains("文件校验 / File verification    Verify / SIGNATURE_ERROR"));
        assert!(lines.contains("Earlier CAB attempt") && lines.contains("HTTP_404"));
        assert_eq!(lines.matches("404 Not Found").count(), 1);
    }

    #[test]
    fn transport_warnings_and_http_content_policy_are_distinct() {
        let mut data = json!({"Downloads":{
            "Server":"https://wsus.example.test:8531","State":"INCOMPLETE",
            "Items":[{"KB":"KB5000101","State":"HTTP_CONTENT_DISABLED"},
                     {"KB":"KB5000102","State":"SOURCE_REJECTED"}]
        }});
        summarize_downloads(&mut data);
        let lines = download_lines(&data);
        assert!(lines.starts_with("内网补丁包 / Intranet packages"));
        assert!(!lines.contains("Warning!"));
        assert!(lines.contains("KB5000101 WSUS 提供同主机 HTTP 8530 文件"));
        assert!(lines.contains("KB5000101 Same-host HTTP files on port 8530"));
        assert!(lines.contains("KB5000102 Download URL rejected."));

        data["Downloads"] = json!({"State":"READY","Server":"https://wsus.example.test:8531",
            "SkipCertificateCheck":true,"AllowHttpContent":true});
        summarize_downloads(&mut data);
        let lines = download_lines(&data);
        assert!(lines.contains("跳过 WSUS 证书验证"));
        assert!(lines.contains("Server identity is unverified."));
        assert!(lines.contains("允许同主机 HTTP 8530"));
        assert!(lines.contains("Queries still use HTTPS."));
        assert!(!lines.contains("Plain HTTP exposes"));

        data["Downloads"] = json!({"State":"WSUS_ERROR","Server":"http://wsus.example.test:8530",
            "Diagnostic":{"Stage":"GetCookie","Code":"HTTP_403","Operation":"HTTP","NativeCode":403,
                "Message":"服务拒绝请求。","MessageEn":"Access denied."}});
        summarize_downloads(&mut data);
        let lines = download_lines(&data);
        assert!(lines.contains("HTTP 明文传输"));
        assert!(lines.contains("Plain HTTP exposes"));
        assert!(lines.contains("GetCookie / HTTP_403    Access denied."));
        assert!(!lines.contains("wsus.example.test"));
        assert_eq!(lines.matches("Warning!").count(), 1);
    }

    #[test]
    fn registration_and_query_outcomes_are_independent() {
        let mut data = json!({"Downloads":{"State":"WSUS_ERROR","AllowWsusRegistration":true,
            "RegistrationAttempted":false,"Registered":false}});
        summarize_downloads(&mut data);
        assert!(!download_lines(&data).contains("已接受本机登记"));
        data["Downloads"]["RegistrationAttempted"] = json!(true);
        summarize_downloads(&mut data);
        let pending = download_lines(&data);
        assert!(pending.contains("未确认成功") && pending.contains("could not be confirmed"));
        data["Downloads"]["Registered"] = json!(true);
        summarize_downloads(&mut data);
        let success = download_lines(&data);
        assert!(
            success.contains("已接受本机登记") && success.contains("No update status was reported")
        );
        assert_eq!(data["SummaryEn"]["DownloadState"], "WSUS_ERROR");
    }

    #[test]
    fn downloaded_packages_are_separate_from_patch_status() -> Result<()> {
        let mut data = json!({"Decision":{"PatchState":"VULNERABLE_UNPATCHED"},"Downloads":{"State":"INCOMPLETE","Directory":"<dir>","Items":[
            {"KB":"KB5134638","ForKB":"KB5134638","Prerequisite":true,"Recommended":true,"State":"CACHED","File":"1.msu"},
            {"KB":"KB5000102","ForKB":"KB5000100","Prerequisite":false,"State":"SIGNATURE_ERROR","File":""}
        ]}});
        add_summary(&mut data);
        assert_eq!(data["Decision"]["PatchState"], "VULNERABLE_UNPATCHED");
        assert_eq!(data["SummaryEn"]["PrerequisiteKBs"], "KB5134638");
        let summary = download_lines(&data);
        assert!(summary.contains("KB5000100 -> KB5000102"));
        assert!(summary.contains("KB5134638 (recommended SSU)"));
        assert!(summary.contains("KB5134638（推荐 SSU）"));
        let page = html(&data);
        assert!(
            page.contains("Microsoft signature could not be verified")
                && page.contains("&lt;dir&gt;")
        );
        let mut csv = vec![];
        write_csv(&data, &mut csv)?;
        assert!(String::from_utf8(csv)?.contains("EN_PackageResults"));
        Ok(())
    }

    #[test]
    fn publish_retries_only_transient_windows_move_errors() -> Result<()> {
        use std::io::Error;
        use std::time::Duration;
        let root = tempfile::tempdir()?;
        let target = root.path().join("report");
        let mut errors = [5, 32, 33].into_iter();
        let mut waits = Vec::new();
        publish_directory(
            &target,
            || {
                errors
                    .next()
                    .map_or(Ok(()), |code| Err(Error::from_raw_os_error(code)))
            },
            |delay| waits.push(delay),
        )?;
        assert_eq!(waits.len(), 3);
        for code in [2, 3, 5, 32, 33, 80, 112, 183] {
            let mut attempts = 0;
            waits.clear();
            let err = publish_directory(
                &target,
                || {
                    attempts += 1;
                    Err(Error::from_raw_os_error(code))
                },
                |delay| waits.push(delay),
            )
            .unwrap_err();
            assert_eq!(
                err.downcast_ref::<Error>().unwrap().raw_os_error(),
                Some(code)
            );
            assert_eq!(attempts, if matches!(code, 5 | 32 | 33) { 5 } else { 1 });
            assert_eq!(waits.len() + 1, attempts);
            assert!(waits.iter().sum::<Duration>() <= Duration::from_secs(1));
        }
        Ok(())
    }

    #[test]
    fn competing_export_during_backoff_cannot_be_overwritten() -> Result<()> {
        let root = tempfile::tempdir()?;
        let target = root.path().join("report");
        let mut moves = 0;
        let error = publish_directory(
            &target,
            || {
                moves += 1;
                Err(std::io::Error::from_raw_os_error(32))
            },
            |_| std::fs::write(&target, "other export").unwrap(),
        )
        .unwrap_err();
        assert_eq!(moves, 1);
        assert!(error.to_string().contains("already exists"));
        assert_eq!(std::fs::read_to_string(&target)?, "other export");
        Ok(())
    }

    #[test]
    fn report_errors_name_the_failed_stage_and_path() -> Result<()> {
        let root = tempfile::tempdir()?;
        let missing = root.path().join("missing");
        let err = publish(&Value::Null, &missing.join("report")).unwrap_err();
        assert!(err.to_string().contains("temporary report folder"));
        assert!(err.to_string().contains(&missing.display().to_string()));
        for name in ["result.json", "summary.csv", "report.html"] {
            let path = root.path().join(name);
            let err = write_item(&path, |_| Err(std::io::Error::from_raw_os_error(5).into()))
                .unwrap_err();
            assert!(err.to_string().contains("Cannot write report file"));
            assert!(err.to_string().contains(name));
            assert_eq!(
                err.downcast_ref::<std::io::Error>().unwrap().raw_os_error(),
                Some(5)
            );
            let err = write_item(&path, |_| panic!("overwrote a file")).unwrap_err();
            assert!(err.to_string().contains("Cannot create report file"));
            assert!(err.to_string().contains(name));
        }
        Ok(())
    }

    #[test]
    fn prepare_in_memory_then_publish_together() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let target = folder.path().join("result");
        let path = target.join("report.html");
        let mut data = json!({"Host":"SCAN-ONE", "Decision":{"Risk":"通过","RiskEn":"Pass"}});
        add_summary(&mut data);
        assert_eq!(data["SummaryEn"]["Host"], "SCAN-ONE");
        assert_eq!(std::fs::read_dir(folder.path())?.count(), 0);
        publish(&data, &target)?;
        assert_eq!(std::fs::read_dir(folder.path())?.count(), 1);
        assert_eq!(std::fs::read_dir(&target)?.count(), 3);
        assert!(matches_html(&data, &path)?);
        let saved: Value = serde_json::from_reader(File::open(target.join("result.json"))?)?;
        assert_eq!(saved, data);
        assert!(std::fs::read_to_string(target.join("summary.csv"))?.contains("SCAN-ONE"));
        let page = std::fs::read_to_string(&path)?;
        std::fs::write(&path, page.replace("SCAN-ONE", "SCAN-TWO"))?;
        assert!(!matches_html(&data, &path)?);
        assert!(publish(&data, &target).is_err());
        assert_eq!(std::fs::read_dir(folder.path())?.count(), 1);
        assert!(std::fs::read_to_string(&path)?.contains("SCAN-TWO"));
        Ok(())
    }

    #[test]
    fn defender_settings_and_historical_events_are_separate() {
        let mut data = json!({});
        assert!(console(&data).contains("Defender settings  未采集 / Not collected"));
        data["DefenderService"] = json!("STOPPED");
        data["DefenderLive"] = json!("SKIPPED");
        data["LabelsZh"] = json!({
            "DefenderService":{"STOPPED":"服务未运行"},
            "DefenderLive":{"SKIPPED":"已跳过注册表读取"}
        });
        data["LabelsEn"] = json!({
            "DefenderService":{"STOPPED":"Service stopped"},
            "DefenderLive":{"SKIPPED":"Registry read skipped"}
        });
        for view in [html(&data), console(&data)] {
            assert!(view.contains("服务未运行") && view.contains("Service stopped"));
            assert!(view.contains("已跳过注册表读取") && view.contains("Registry read skipped"));
            assert!(view.contains("单独检查") && view.contains("separately"));
        }
    }

    #[test]
    fn file_coverage_distinguishes_zero_from_unavailable_counts() {
        fn coverage_panel(page: &str) -> &str {
            let (_, section) = page.split_once("id=\"gaps\"").unwrap();
            section.split_once("</dl>").unwrap().0
        }
        let mut data = json!({});
        let old = html(&data);
        assert_eq!(
            coverage_panel(&old).matches("Not collected").count(),
            FILE_COVERAGE.len()
        );
        data["FileCoverage"] = json!({
            "Hashed": 135, "ExcludedBySize": 0, "SkippedByBudget": 2,
            "OversizedContent": null, "MissingQueryField": 1204
        });
        let page = html(&data);
        let gaps = coverage_panel(&page);
        assert_eq!(gaps.matches("Not collected").count(), 1);
        for count in [135, 0, 2, 1204] {
            assert!(gaps.contains(&format!("<dd>{count}</dd>")));
        }
        for &(_, zh, en) in FILE_COVERAGE {
            assert!(gaps.contains(zh) && gaps.contains(en));
        }
    }

    #[test]
    fn evidence_and_reboot_sources_stay_distinct() {
        let mut data = json!({
            "Decision": {
                "ComponentState":"FIXED", "ComponentStateZh":"已达标", "ComponentStateEn":"Meets baseline",
                "RuntimeState":"NO_WORKER", "RuntimeStateZh":"无运行进程", "RuntimeStateEn":"No active worker",
                "IncidentState":"MALICIOUS_FILE", "IncidentStateZh":"恶意文件", "IncidentStateEn":"Malicious file",
                "CoverageState":"LIMITED", "CoverageStateZh":"有限", "CoverageStateEn":"Limited"
            },
            "Counts": {"Inventory":9, "MaliciousFile":1, "Process":2},
            "Updates": [
                {"Precision":"CBS", "CbsInstalledUtc":"2026-12-12T02:00:00Z", "InstalledUtc":"2026-12-12T02:00:00Z"},
                {"Precision":"Event19", "Event19":21, "InstalledUtc":"2026-12-13T02:00:00Z"},
                {"Precision":"Day", "QfeDate":"2026-12-14", "InstalledUtc":"2026-12-14T00:00:00Z"}
            ]
        });
        add_summary(&mut data);
        let page = html(&data);
        let first = page.split("</section>").next().unwrap();
        let terminal = console(&data);
        for field in ["Component", "Runtime", "Incident", "Coverage"] {
            let code = text(&data["Decision"][format!("{field}State")]);
            let en = text(&data["Decision"][format!("{field}StateEn")]);
            assert_eq!(data["SummaryEn"][format!("{field}Description")], en);
            assert!(terminal.contains(&en) && first.contains(&en));
            assert!(first.contains(&format!(r#"data-state="{code}""#)));
        }
        assert_eq!(data["SummaryEn"]["FindingCount"], 3);
        assert_eq!(data["SummaryEn"]["MaliciousFileCount"], 1);
        assert_eq!(data["Summary"]["可疑文件"], "需复核 (1)");
        assert_eq!(page.matches("2026-12-12T02:00:00Z").count(), 1);
        assert!(page.contains("2026-12-13T02:00:00Z"));
        assert!(page.contains("2026-12-14") && !page.contains("2026-12-14T00:00:00Z"));
    }

    #[test]
    fn cross_channel_evidence_is_visible_without_a_standalone_incident_record() {
        for area in ["NetworkScope", "CrashScope", "AuthScope", "TraceScope"] {
            let mut data = json!({
                "GapGuide":[{"Area":area}],
                "Counts":{"Incident":0},
                "Decision":{
                    "IncidentState":"CORRELATED","IncidentStateZh":"高度疑似入侵","IncidentStateEn":"Likely compromise",
                    "IIS":{"IncidentState":"CORRELATED","IncidentStateZh":"高度疑似入侵","IncidentStateEn":"Likely compromise"}
                }
            });
            add_summary(&mut data);
            assert_eq!(data["Summary"]["入侵关联线索"], "高度疑似入侵");
            assert_eq!(
                data["SummaryEn"]["CorrelatedIndicators"],
                "Likely compromise"
            );
            assert_eq!(data["Summary"]["日志覆盖"], "有缺口", "{area}");
            assert_eq!(data["Counts"]["Incident"], 0);
        }
    }

    #[test]
    fn separate_incident_evidence_and_missing_coverage_are_preserved() -> Result<()> {
        let mut data = json!({"LabelsZh":{"Signal":{"Child":"异常子进程"}},"LabelsEn":{"Signal":{"Child":"Unusual child"}},
        "Decision":{
            "HostLinks":[{"From":"Child","To":"<task>","FromUtc":"2026-12-10T08:00:10Z","ToUtc":"2026-12-10T08:00:25Z"}],
            "Framework":{"IncidentState":"CORRELATED","IncidentStateZh":"高度疑似入侵","IncidentStateEn":"Likely compromise",
             "RequestCount":9,"CorrelationCount":2,"FollowOnCount":1,"CoverageState":"COMPLETE","CoverageStateZh":"完整","CoverageStateEn":"Complete",
             "IncidentAdvice":"保全证据","IncidentAdviceEn":"Preserve evidence","EvidenceRefs":"@unsafe<ref>"},
            "IIS":{"IncidentState":"ATTEMPT","IncidentStateZh":"仅见可疑请求","IncidentStateEn":"Suspicious requests only",
             "RequestCount":3,"CorrelationCount":0,"CoverageState":"LIMITED","CoverageStateZh":"部分缺失","CoverageStateEn":"Partial coverage",
             "AuthCount":1,"KeyExposureCount":2}
        }});
        add_summary(&mut data);
        let page = html(&data);
        let overview = page.split_once("</section>").unwrap().0;
        let (framework, iis) = overview
            .split_once("CVE-2026-142748")
            .unwrap()
            .1
            .split_once("CVE-2026-105519")
            .unwrap();
        for (card, expected, excluded) in [
            (framework, "Likely compromise", "ATTEMPT"),
            (iis, "Suspicious requests only", "CORRELATED"),
        ] {
            assert!(card.contains(expected) && !card.contains(excluded));
        }
        assert!(
            framework.contains("可疑请求 / Requests <b>9</b>")
                && iis.contains("关联 / Correlations <b>0</b>")
        );
        assert!(iis.contains("Partial coverage") && iis.contains("仅见可疑请求"));
        assert!(
            page.contains("Preserve evidence")
                && page.contains("@unsafe&lt;ref&gt;")
                && !page.contains("<ref>")
        );
        let console = console(&data);
        assert!(
            console.contains("Likely compromise") && console.contains("Suspicious requests only")
        );
        let mut bytes = Vec::new();
        write_csv(&data, &mut bytes)?;
        let row: std::collections::HashMap<String, String> =
            csv::Reader::from_reader(bytes.as_slice())
                .deserialize()
                .next()
                .unwrap()?;
        assert!(
            page.contains("Unusual child")
                && page.contains("2026-12-10T08:00:10Z")
                && page.contains("&lt;task&gt;")
                && !page.contains("<task>")
        );
        assert!(console.contains("Timing alone cannot establish attribution"));
        assert!(
            row["主机关联"].contains("异常子进程") && row["EN_HostLinks"].contains("Unusual child")
        );
        assert_eq!(row["EN_FrameworkIncidentState"], "CORRELATED");
        assert_eq!(row["框架排查建议"], "保全证据");
        assert_eq!(row["EN_FrameworkFollowOnCount"], "1");
        assert_eq!(row["EN_FrameworkEvidenceRefs"], "'@unsafe<ref>");
        assert_eq!(row["EN_IISCorrelationCount"], "0");
        assert_eq!(row["IIS可疑请求数"], "3");
        assert_eq!(row["EN_IISKeyExposureCount"], "2");
        assert_eq!(row["EN_IISCoverageState"], "LIMITED");
        assert!(row["EN_IISCrashCount"].is_empty());
        assert!(incident_card(&Value::Null).contains("可疑请求 / Requests <b>—</b>"));
        Ok(())
    }

    #[test]
    fn installation_guidance_is_visible_without_a_download_source() -> Result<()> {
        let fixture: Value =
            serde_json::from_str(include_str!("../../tests/nemes-installation.json"))?;
        let mut data = fixture[0]["Data"].clone();
        data["Downloads"] = json!({"State":"OFFLINE","Items":[]});
        data["InstallationPlan"] = installation::build(&data, rows(&fixture[0]["Items"]));
        add_summary(&mut data);
        assert_eq!(data["SummaryEn"]["DownloadState"], "OFFLINE");
        let page = html(&data);
        let cli = console(&data);
        let mut bytes = Vec::new();
        write_csv(&data, &mut bytes)?;
        let mut reader = csv::Reader::from_reader(bytes.as_slice());
        let headers = reader.headers()?;
        let offset = headers
            .iter()
            .position(|h| h == "EN_IISPrerequisites")
            .unwrap();
        assert_eq!(headers.get(offset + 3), Some("HTTP.sys漏洞编号"));
        assert_eq!(headers.get(offset), Some("EN_IISPrerequisites"));
        assert_eq!(headers.get(offset + 1), Some("安装顺序与重启"));
        assert_eq!(headers.get(offset + 2), Some("EN_InstallationOrder"));
        let row: std::collections::HashMap<String, String> =
            reader.deserialize().next().unwrap()?;
        for (column, summary, key, action) in [
            ("安装顺序与重启", "Summary", "安装顺序与重启", "RebootZh"),
            (
                "EN_InstallationOrder",
                "SummaryEn",
                "InstallationOrder",
                "RebootEn",
            ),
        ] {
            assert_eq!(data[summary][key], row[column]);
            let mut pos = 0;
            for step in rows(&data["InstallationPlan"]["Steps"]) {
                let kb = text(&step["KB"]);
                let before = &row[column][pos..];
                pos += before.find(&kb).expect("expected KB in order") + kb.len();
                let reboot = text(&step[action]);
                assert!(
                    page.contains(&reboot)
                        && cli.contains(&reboot)
                        && row[column].contains(&reboot)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn prerequisites_appear_on_the_target_only_and_keep_original_advice() -> Result<()> {
        let mut data = json!({
            "Build":20348,"UBR":3931,"ServicingStackRevision":null,
            "Decision":{
                "Framework":{"ApplicableKBs":"KB5137287"},
                "IIS":{"ApplicableKBs":"KB5143584","InstallReadiness":"NEEDS_LCU",
                    "MinimumUBR":3932,"MinimumSSU":3920,
                    "Advice":"先安装 KB5062572。","AdviceEn":"Install KB5062572 first."},
                "Plan":{"KBs":"KB5137287, KB5143584","MissingKBs":"KB5137287, KB5143584"}
            }
        });
        super::super::review::add_remediation(&mut data);
        add_summary(&mut data);
        let zh =
            "本机 Windows 20348.3931，SSU 未核实。最低要求 Windows 20348.3932，SSU 20348.3920。";
        let en = "Current Windows 20348.3931, SSU unverified. Minimum Windows 20348.3932, SSU 20348.3920.";
        assert_eq!(data["Remediation"][0]["StatusEn"], "Missing");
        assert_eq!(
            data["Remediation"][1]["StatusZh"],
            format!("需补装。{zh}先安装 KB5062572。")
        );
        assert_eq!(
            data["Remediation"][1]["StatusEn"],
            format!("Missing. {en} Install KB5062572 first.")
        );
        let page = html(&data);
        assert!(page.contains(zh) && page.contains(en));
        let mut bytes = Vec::new();
        write_csv(&data, &mut bytes)?;
        let row: std::collections::HashMap<String, String> =
            csv::Reader::from_reader(bytes.as_slice())
                .deserialize()
                .next()
                .unwrap()?;
        assert_eq!(row["IIS前置条件"], zh);
        assert_eq!(row["EN_IISPrerequisites"], en);
        assert_eq!(row["EN_IISAdvice"], "Install KB5062572 first.");
        assert!(row["EN_FrameworkPrerequisites"].is_empty());
        data["UBR"] = json!(-1);
        data["ServicingStackRevision"] = json!(3919);
        add_summary(&mut data);
        assert!(
            text(&data["SummaryEn"]["IISPrerequisites"])
                .contains("Windows unverified, SSU 20348.3919")
        );
        Ok(())
    }

    #[test]
    fn manual_prerequisites_are_scoped_to_the_selected_package() {
        for (kb, versions) in [
            ("KB5143581", ["14393.8246", "14393.7692", "14393.9503"]),
            ("KB5134786", ["14393.8246", "14393.7692", "14393.9503"]),
            ("KB5062560", ["14393.8232", "KB5062799", "KB5134638"]),
            ("KB5143582", ["17763.7558", "17763.7557", "KB5062557"]),
            ("KB5143584", ["20348.3932", "20348.3920", "KB5062572"]),
        ] {
            let advice = package_precheck(kb).unwrap();
            for text in advice {
                assert!(versions.iter().all(|v| text.contains(v)), "{kb} {text}");
            }
            assert!(advice[1].is_ascii());
        }
        for kb in ["KB5137295", "KB5137287", "KB5137284", "KB5137290"] {
            assert!(package_precheck(kb).is_none());
        }
    }

    #[test]
    fn both_checks_keep_their_own_update_and_reboot_evidence() -> Result<()> {
        let mut data = json!({
            "Restart":"VERIFIED",
            "LabelsZh":{"Restart":{"VERIFIED":"已确认重启"}},
            "LabelsEn":{"Restart":{"VERIFIED":"Reboot verified"}},
            "Decision":{
                "Risk":"较高","RiskEn":"Elevated","ExitCode":4,
                "PatchState":"PATCHED","PatchStateZh":"已核实","PatchStateEn":"Verified",
                "Advice":"需重启","AdviceEn":"Reboot required",
                "Plan":{"KBs":"KB5137282, KB5143580","Count":2,"CoveredKBs":"KB5137282, KB5143580",
                    "MissingKBs":"","MissingCount":0,"UnverifiedKBs":""},
                "Framework":{
                    "PatchState":"PATCHED","PatchStateZh":"已核实","PatchStateEn":"Verified",
                    "Restart":"VERIFIED","RestartZh":"已确认重启","RestartEn":"Reboot verified",
                    "ApplicableKBs":"KB5137282","EvidenceKBs":"KB5137282",
                    "Minimum":"4.8.9366.0","Version":"4.8.9366.0",
                    "Advice":"保留报告","AdviceEn":"Keep this report"
                },
                "IIS":{
                    "PatchState":"PATCHED_PENDING_RESTART","PatchStateZh":"待整机重启","PatchStateEn":"Reboot needed",
                    "Restart":"PENDING","RestartZh":"更新晚于本次启动","RestartEn":"Installed after boot",
                    "ApplicableKBs":"KB5143580","EvidenceKBs":"KB5143580",
                    "Minimum":"10.0.26100.34034","Version":"10.0.26100.34034",
                    "Advice":"核对系统更新","AdviceEn":"Check Windows updates"
                }
            },
            "Updates":[{"KB":"KB5137282","BootRelation":"BEFORE_BOOT"}],
            "IISUpdates":[{"KB":"KB5143580","BootRelation":"AFTER_BOOT","EventKB":"<unsafe>"}]
        });
        add_summary(&mut data);
        let page = html(&data);
        let first = page.split("</section>").next().unwrap();
        let terminal = console(&data);
        for value in [
            "Remediation needs review",
            "Intrusion indicators need review",
            "CVE-2026-142748",
            "CVE-2026-105519",
            "VERIFIED",
            "PATCHED_PENDING_RESTART",
            "PENDING",
            "Reboot needed",
            "更新晚于本次启动",
            "本机适用 / Applicable KBs",
            "已安装 / Installed KBs",
            "需补装 / Missing KBs",
            "待核实 / Unverified KBs",
            "0 · 无 / None",
            "2 · KB5137282, KB5143580",
        ] {
            assert!(first.contains(value) && terminal.contains(value), "{value}");
        }
        for value in [
            "KB5137282",
            "KB5143580",
            "BEFORE_BOOT",
            "AFTER_BOOT",
            "&lt;unsafe&gt;",
            "Keep this report",
            "Check Windows updates",
            "云安全中心",
            "41000616",
            "httpRuntime",
            "WAF",
        ] {
            assert!(page.contains(value), "{value}");
        }
        assert!(!page.contains("<unsafe>"));
        let mut bytes = Vec::new();
        write_csv(&data, &mut bytes)?;
        let row: std::collections::HashMap<String, String> =
            csv::Reader::from_reader(bytes.as_slice())
                .deserialize()
                .next()
                .unwrap()?;
        assert_eq!(row["EN_Risk"], "Elevated");
        assert_eq!(row["EN_FrameworkRestart"], "VERIFIED");
        assert_eq!(row["EN_IISRestart"], "PENDING");
        assert_eq!(row["框架实装KB"], "KB5137282");
        assert_eq!(row["IIS实装KB"], "KB5143580");
        assert_eq!(row["EN_IISObservedVersion"], "10.0.26100.34034");
        assert_eq!(row["EN_FrameworkAdvice"], "Keep this report");
        assert_eq!(row["EN_IISAdvice"], "Check Windows updates");
        assert_eq!(row["EN_StandardKBs"], "KB5137282, KB5143580");
        assert_eq!(row["常规补丁数量"], "2");
        assert_eq!(row["EN_CoveredKBs"], "KB5137282, KB5143580");
        assert_eq!(row["EN_MissingCount"], "0");
        assert_eq!(row["需补装KB"], "");
        data["Decision"]["Plan"] = json!({"KBs":"KB5137282","Count":null,
            "MissingCount":null,"UnverifiedKBs":"KB5137282"});
        add_summary(&mut data);
        for output in [html(&data), console(&data)] {
            assert!(output.contains("数量待核实 / Count unverified"));
            assert!(!output.contains("0 · 无 / None"));
        }
        assert!(data["SummaryEn"]["MissingCount"].is_null());
        let lines = package_lines(&data["SummaryEn"]);
        assert_eq!(lines[3].1, "KB5137282");
        assert!(lines[1].1.contains("KB5137282"));
        Ok(())
    }

    #[test]
    fn quick_steps_precede_details_and_preserve_legacy_output() {
        let mut data = json!({"InstallationPlan":{"Steps":[
            {"Order":1,"KB":"KB5062572","ActionZh":"原有安装说明","ActionEn":"Detailed instructions"}
        ]}});
        add_summary(&mut data);
        let original = [html(&data), console(&data)];
        assert!(original.iter().all(|s| !s.contains(QUICK_TITLE)));
        data["InstallationPlan"]["QuickSteps"] = json!([
            {"Order":1,"TextZh":"安装 KB5062572","TextEn":"Install KB5062572"},
            {"Order":2,"TextZh":"重启并复扫","TextEn":"Reboot and rescan"},
            {"Order":3,"TextZh":"安装 <KB5143584>","TextEn":"Install <KB5143584>"}
        ]);
        let page = html(&data);
        let cli = console(&data);
        for output in [&page, &cli] {
            let (_, body) = output.split_once(QUICK_TITLE).unwrap();
            let (quick, detail) = body.split_once("安装顺序与重启").unwrap();
            assert!(quick.find("安装 KB5062572").unwrap() < quick.find("重启并复扫").unwrap());
            assert!(quick.find("Reboot and rescan").unwrap() < quick.find("KB5143584").unwrap());
            assert!(detail.contains("原有安装说明") && detail.contains("Detailed instructions"));
        }
        assert!(page.contains("<ol><li>安装 KB5062572") && page.contains("&lt;KB5143584&gt;"));
        assert!(!page.contains("<KB5143584>"));
        assert!(
            cli.contains(
                "1、安装 KB5062572 / Install KB5062572\n2、重启并复扫 / Reboot and rescan"
            )
        );
        data["InstallationPlan"]["QuickSteps"] = json!([]);
        assert_eq!([html(&data), console(&data)], original);
    }

    #[test]
    fn independent_verdicts_lead_outputs_and_keep_legacy_columns() -> Result<()> {
        let mut data = json!({"Decision":{
            "Risk":"旧版等级","RiskEn":"Legacy rating","ExitCode":5,
            "RemediationVerdict":{"State":"PASS","Zh":"漏洞修复完成","En":"Vulnerability remediation complete"},
            "IntrusionVerdict":{"State":"FAIL","Zh":"检测到入侵线索，需要联系安全人员","En":"Intrusion indicators detected. Contact security."},
            "Framework":{"IntrusionVerdict":{"State":"REVIEW","Zh":"入侵线索待确认","En":"Intrusion indicators need review"}}
        }});
        add_summary(&mut data);
        let page = html(&data);
        let cli = console(&data);
        let first = page
            .split_once("id=\"result\"")
            .unwrap()
            .1
            .split_once("class=\"results\"")
            .unwrap()
            .0;
        for output in [first, cli.as_str()] {
            assert!(!output.contains("Legacy rating") && !output.contains("Overall risk"));
            assert!(output.find("漏洞修复完成").unwrap() < output.find("检测到入侵线索").unwrap());
        }
        assert!(first.contains("data-verdict=\"PASS\"") && first.contains("data-verdict=\"FAIL\""));
        let d = &data["Decision"];
        for (scope, field, code) in [
            (d, "RemediationVerdict", 92),
            (d, "IntrusionVerdict", 91),
            (&d["Framework"], "IntrusionVerdict", 93),
        ] {
            assert_eq!(
                verdict_line(scope, field, "demo".into(), true),
                format!("\x1b[{code}mdemo\x1b[0m")
            );
            assert_eq!(verdict_line(scope, field, "demo".into(), false), "demo");
        }
        let mut bytes = Vec::new();
        write_csv(&data, &mut bytes)?;
        let row: std::collections::HashMap<String, String> =
            csv::Reader::from_reader(bytes.as_slice())
                .deserialize()
                .next()
                .unwrap()?;
        assert_eq!(row["EN_Risk"], "Legacy rating");
        assert_eq!(row["EN_ExitCode"], "5");
        assert_eq!(row["修复结论"], "漏洞修复完成");
        assert_eq!(row["EN_RemediationVerdictState"], "PASS");
        assert_eq!(row["EN_IntrusionVerdictState"], "FAIL");
        assert_eq!(row["EN_FrameworkIntrusionVerdictState"], "REVIEW");
        Ok(())
    }

    #[test]
    fn hunt_reports_keep_reboot_evidence_and_cross_source_signals_separate() -> Result<()> {
        let mut data = json!({
            "Decision":{
                "Framework":{"IncidentState":"BLOCKED","IncidentStateZh":"仅见拦截","IncidentStateEn":"Blocked only","Blocked":1,"Review":0},
                "HttpSys":{"PatchState":"PATCHED","PatchStateZh":"更新完毕","PatchStateEn":"Update verified",
                    "IncidentState":"REVIEW","IncidentStateZh":"待复核","IncidentStateEn":"Review response",
                    "Restart":"VERIFIED","RestartZh":"已重启","RestartEn":"Reboot verified",
                    "TargetKB":"KB5143582","ApplicableKBs":"KB5134640","EvidenceKBs":"KB5143582",
                    "ResponseZh":"复核源站记录","ResponseEn":"Check origin logs","Blocked":0,"Review":1}
            },
            "HttpSysUpdates":[{"KB":"KB5134640","BootRelation":"BEFORE_BOOT","EvidenceKB":"KB5143582"}],
            "Hunt":{"Records":4,"Duplicates":1,"Skipped":0,"Limited":false,"MissingContext":1,
                "HttpSysCoverage":true,"ViewState":1,
                "Framework":{"Attempts":1,"Blocked":1,"Review":0,"Before":1,"After":0,"UnknownTime":0},
                "HttpSys":{"Attempts":1,"Blocked":0,"Review":1,"Before":0,"After":1,"UnknownTime":0},
                "Shared":{"Attempts":1,"Standalone":1},
                "Timeline":[{"Utc":"2026-12-10T18:00:00Z","Client":"Client-1","Site":"Site-1","Signal":"RangeAnomaly","Side":"HttpSys","Outcome":"REVIEW","Status":206}],
                "Sources":[{"Client":"Client-1","Site":"<test-site>","Count":1}]},
            "Exposure":{"FormsAuth":"ENABLED","UrlAuthorization":"UNKNOWN","MachineKey":"SHARED","Configs":2,"Gaps":0},
            "IocSummary":{"IPs":2,"Domains":4,"Hashes":1,"Hits":1,"Rejected":0}
        });
        add_summary(&mut data);
        let page = html(&data);
        let first = page.split_once("</section>").unwrap().0;
        let card = first
            .split_once("CVE-2026-145705")
            .unwrap()
            .1
            .split_once("</a>")
            .unwrap()
            .0;
        assert!(
            card.contains("Review response")
                && card.contains("Reboot verified")
                && !card.contains("Blocked only")
        );
        for phrase in [
            "Reused across configurations",
            "Check origin logs",
            "CVE-2026-145705",
            "Windows HTTP.sys",
        ] {
            assert!(
                page.contains(phrase) && console(&data).contains(phrase),
                "{phrase}"
            );
        }
        assert!(page.contains("&lt;test-site&gt;") && !page.contains("<test-site>"));
        assert!(!page.contains("推荐 KB / Target KB"));
        let mut missing = data.clone();
        missing["Decision"]["Plan"]["MissingKBs"] = json!("KB5143582");
        missing["Decision"]["HttpSys"]["PatchState"] = json!("VULNERABLE_UNPATCHED");
        add_summary(&mut missing);
        assert_eq!(missing["SummaryEn"]["HttpSysTargetKB"], "KB5143582");
        assert!(html(&missing).contains("推荐 KB / Target KB"));
        assert!(
            page.contains("Inconsistent response range")
                && page.contains("Client-1")
                && page.contains("BEFORE_BOOT")
        );
        #[cfg(feature = "desktop")]
        assert!(
            hunt_lines(&data)
                .iter()
                .any(|(_, en)| en.contains("Inconsistent response range"))
        );
        let mut bytes = Vec::new();
        write_csv(&data, &mut bytes)?;
        let row: std::collections::HashMap<String, String> =
            csv::Reader::from_reader(bytes.as_slice())
                .deserialize()
                .next()
                .unwrap()?;
        for (field, value) in [
            ("EN_HttpSysCVE", "CVE-2026-145705"),
            ("EN_HttpSysTargetKB", ""),
            ("EN_HttpSysApplicableKBs", "KB5134640"),
            ("EN_HttpSysEvidenceKBs", "KB5143582"),
            ("EN_HttpSysHuntBefore", "0"),
            ("EN_HttpSysHuntAfter", "1"),
            ("EN_HttpSysResponse", "Check origin logs"),
            ("EN_FrameworkHuntBlocked", "1"),
            ("EN_HuntDuplicates", "1"),
            ("EN_HuntViewState", "1"),
            ("EN_SharedHuntStandalone", "1"),
            ("EN_MachineKeyState", "SHARED"),
            ("EN_IocRejected", "0"),
        ] {
            assert_eq!(row[field], value, "{field}");
        }
        Ok(())
    }

    #[test]
    fn package_plan_distinguishes_absence_and_incomplete_evidence() {
        let mut data = json!({
            "Build":20348, "UBR":6000, "Net35":false, "Net35Known":true,
            "Decision":{
                "ComponentState":"NOT_APPLICABLE",
                "Framework":{"PatchState":"NOT_APPLICABLE", "Restart":"NOT_APPLICABLE"},
                "IIS":{"PatchState":"NOT_APPLICABLE", "Restart":"NOT_APPLICABLE"},
                "Plan":{"Count":0,"KBs":"","CoveredKBs":"","MissingKBs":"","MissingCount":0,"UnverifiedKBs":""}
            }
        });
        add_summary(&mut data);
        let page = html(&data);
        let first = page.split("</section>").next().unwrap();
        assert_eq!(first.matches("0 · 无 / None").count(), 2);
        assert!(first.contains("10.0.20348.6000"));
        assert!(!page.contains("Update and reboot evidence"));
        assert!(!page.contains("KB5143581"));
        assert_eq!(data["SummaryEn"]["DiskVersion"], "Not applicable");
        assert_eq!(data["SummaryEn"]["Restart"], "NOT_APPLICABLE");

        data["Net35Known"] = json!(false);
        data["Decision"]["Plan"] = json!({"KBs":"KB5137287, KB5143584","Count":null,
            "MissingCount":null,"MissingKBs":"KB5137287","UnverifiedKBs":"KB5143584<unsafe>","CoveredKBs":""});
        add_summary(&mut data);
        assert!(data["SummaryEn"]["Net35"].is_null());
        assert_eq!(data["Summary"]["Net35说明"], "待核实");
        let page = html(&data);
        let first = page.split("</section>").next().unwrap();
        assert!(first.contains("KB5137287 · 数量待核实 / Count unverified"));
        assert!(first.contains("KB5143584&lt;unsafe&gt;"));
        assert!(!first.contains("<unsafe>"));
    }

    #[test]
    fn bilingual_outputs_agree_and_escape_untrusted_values() -> Result<()> {
        let folder = tempfile::tempdir()?;
        let mut data = json!({
            "Host": "\t=1+1", "OS": "服务器<test>", "IISInstalled": true,
            "W3SVC": "Running", "WebServiceInstalled": true, "W3CLogging": "已关闭",
            "Restart": "UNKNOWN", "Sites": [{"Name":"<script>", "LogFormat":"已关闭"}],
            "Counts": {"Inventory": 10, "Process": 0},
            "GapGuide": [{"Area": "IISLog", "Count": 1, "Reason": "缺口", "ReasonEn": "Gap"}],
            "Decision": {
                "Risk": "待核实", "RiskEn": "Needs review", "ExitCode": 2,
                "PatchState": "UNKNOWN", "PatchStateZh": "补丁状态待核实",
                "PatchStateEn": "Patch status unverified",
                "Advice": "核实", "AdviceEn": "Review \"A\", B & C"
            }
        });
        add_summary(&mut data);
        write(&data, folder.path())?;
        let read = |name| std::fs::read_to_string(folder.path().join(name));
        let report: Value = serde_json::from_str(&read("result.json")?)?;
        for &(zh, en) in FIELDS.iter().chain(EVIDENCE_FIELDS) {
            assert!(report["Summary"].get(zh).is_some());
            assert!(report["SummaryEn"].get(en).is_some());
        }
        assert_eq!(report["SummaryEn"]["ComponentState"], "UNKNOWN");
        assert!(console(&report).contains("未核实 / Unverified"));
        assert_eq!(report["SummaryEn"]["OperatingSystem"], "服务器<test>");
        assert_eq!(report["Summary"]["可疑请求"], "采集不全");
        assert_eq!(report["Summary"]["异常进程"], "范围内未发现");

        let html = read("report.html")?;
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        let first = html.split("</section>").next().unwrap();
        assert!(first.contains("id=\"result\""));
        assert!(!first.contains("<h2"));
        assert!(
            first.contains("漏洞修复待确认") && first.contains("Intrusion indicators need review")
        );
        assert!(first.contains("Review &quot;A&quot;, B &amp; C"));
        assert!(first.contains("Findings</small><strong class=\"metric\">0</strong>"));

        let csv = read("summary.csv")?;
        assert!(csv.starts_with('\u{feff}'));
        let mut reader = csv::Reader::from_reader(csv.as_bytes());
        let headers = reader.headers()?;
        assert_eq!(
            headers.get(2 * FIELDS.len() - 1),
            Some("EN_OmittedInventory")
        );
        assert_eq!(headers.get(2 * FIELDS.len()), Some("组件状态"));
        let row: std::collections::HashMap<String, String> =
            reader.deserialize().next().unwrap()?;
        assert_eq!(
            row.len(),
            2 * (FIELDS.len()
                + EVIDENCE_FIELDS.len()
                + CHECKS.len() * CHECK_FIELDS.len()
                + PLAN_FIELDS.len()
                + ACTION_FIELDS.len()
                + DOWNLOAD_FIELDS.len()
                + CHECKS.len() * INCIDENT_FIELDS.len()
                + 1
                + CHECKS.len()
                + 1
                + 1
                + HUNT_FIELDS.len()
                + verdict_scopes().count() * VERDICTS.len() * 2
                + CHECKS.len() * (RESPONSE_FIELDS.len() + HUNT_SIDE_FIELDS.len()))
        );
        assert_eq!(row["主机"], "' =1+1");
        assert_eq!(row["EN_Host"], row["主机"]);
        assert_eq!(row["EN_Advice"], report["Decision"]["AdviceEn"]);
        // Opening files exclusively prevents overwriting any previous collection.
        assert!(write(&data, folder.path()).is_err());
        Ok(())
    }
    #[test]
    fn oss_fallback_reports_the_first_transport_without_exposing_object_urls() {
        let mut data = json!({"Downloads":{"Source":"OSS","Server":"local.csv","State":"READY","Items":[
            {"State":"VERIFIED","KB":"KB5137299","ContentProtocol":"https","OSSUrlIndex":2,
            "OSSAttempts":[{"Origin":"http://primary.example","Code":"HTTP_403"},
                           {"Origin":"https://backup.example","State":"VERIFIED"}]}
        ]}});
        summarize_downloads(&mut data);
        let log = download_lines(&data);
        for note in ["HTTP is unencrypted", "URL1 失败", "Tried URL2", "HTTP_403"] {
            assert!(log.contains(note), "{note}");
        }
    }

    #[test]
    fn oss_status_never_reports_wsus_registration_or_file_location_advice() {
        let mut data = json!({"Downloads":{"Source":"OSS","Server":"chosen.csv","State":"INCOMPLETE","Items":[
            {"State":"NO_LOCATION","KB":"KB5137299"},
            {"State":"ACCESS_DENIED","KB":"KB5143584","ContentProtocol":"http"}
        ]}});
        summarize_downloads(&mut data);
        let text = download_lines(&data);
        assert!(text.contains("OSS · CSV") && text.contains("chosen.csv"));
        assert!(text.contains("URL") && text.contains("HTTP is unencrypted"));
        assert!(text.contains("KB5137299") && text.contains("KB5143584"));
        assert!(!text.contains("WSUS"));
    }
}
