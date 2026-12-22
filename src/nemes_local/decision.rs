//! Keep patch evidence, reboot evidence and incident triage separate.
#[path = "incident.rs"]
mod incident;
use super::{en, labels};
pub(super) use incident::Evidence;
use serde_json::{Value, json};

fn rows(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

// Each result describes remediation only. The shared incident assessment is
// evaluated separately, so historical gaps cannot turn one fix into another.
fn patch_result(
    cve: &str,
    state: &str,
    restart: &str,
    advice: &str,
    base: &Value,
    updates: &[Value],
) -> Value {
    let meaning = match (cve, state) {
        ("CVE-2026-145705", "PATCHED") => "HTTP.sys 更新和 Windows 版本已核实",
        ("CVE-2026-145705", "VULNERABLE_UNPATCHED") => "Windows 版本低于 HTTP.sys 修复基线",
        ("CVE-2026-145705", "UNKNOWN") => "HTTP.sys 补丁状态待核实",
        ("CVE-2026-105519", "PATCHED") => "IIS 更新和 Windows 版本已核实",
        ("CVE-2026-105519", "VULNERABLE_UNPATCHED") => "Windows 版本低于 IIS 修复基线",
        ("CVE-2026-105519", "UNKNOWN") => "IIS 补丁状态待核实",
        _ => labels()["PatchState"][state].as_str().unwrap_or("未核实"),
    };
    let boot = labels()["Restart"][restart].as_str().unwrap_or("未核实");
    let applicable = rows(&base["KBs"])
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    let evidence = updates
        .iter()
        .filter(|r| r["Found"] == true)
        .filter_map(|r| r["EvidenceKB"].as_str().or_else(|| r["KB"].as_str()))
        .collect::<Vec<_>>();
    let mut result = json!({"CVE":cve,"PatchState":state,"PatchStateZh":meaning,"PatchStateEn":en(meaning),
        "Restart":restart,"RestartZh":boot,"RestartEn":en(boot),"Advice":advice,"AdviceEn":en(advice),
        "ApplicableKBs":applicable.join(","),"EvidenceKBs":evidence.join(",")});
    if state == "PATCHED" && matches!(restart, "VERIFIED" | "NOT_REQUIRED") {
        for row in updates {
            if row["Found"] == true
                && let (Some(kb), Some(actual)) = (row["KB"].as_str(), row["EvidenceKB"].as_str())
                && !actual.is_empty()
                && actual != kb
            {
                result["Advice"] = json!(format!("{actual} 已覆盖 {kb}，无需重复安装。{advice}"));
                result["AdviceEn"] = json!(format!(
                    "{actual} covers {kb}. No separate installation is needed. {}",
                    en(advice)
                ));
                break;
            }
        }
    }
    result
}

pub(super) fn iis_scope(data: &Value) -> &'static str {
    // A stopped service or an installed Web Server subfeature still needs
    // patch assessment. A parent role alone may only be management tools.
    let web_role = data["IISInstalled"] == true
        && data["WebRoleInstalled"] == true
        && (data["WebServerFeatureInstalled"] == true || data["W3CEnabled"] == true);
    match data["WebServiceInstalled"].as_bool() {
        Some(true) => "APPLICABLE",
        _ if web_role => "APPLICABLE",
        // Removing Web Server can leave W3C enabled in applicationHost.config.
        // Do not treat retained settings as evidence against verified absence.
        Some(false)
            if data["WebRoleInstalled"] == false
                && data["IISInstalled"].is_boolean()
                && rows(&data["Workers"]).is_empty()
                && !rows(&data["GapGuide"])
                    .iter()
                    .any(|g| g["Area"] == "Worker")
                && data["Elevated"] == true =>
        {
            "NOT_APPLICABLE"
        }
        _ => "UNKNOWN",
    }
}

// An unmatched start can be a servicing operation still in progress. Never
// turn it into a missing package just because the inventory isn't updated yet.
fn confirmed_missing(row: &Value) -> bool {
    row["Found"] == false
        && row["Incomplete"] == false
        && row["BootRelation"] != "START_ONLY"
        && (row["EvidenceConflict"] == false
            || (row["InstallOutcome"] == "FAILED" && row["CurrentState"] == "UNKNOWN"))
}

fn framework_result(data: &Value, state: &str, restart: &str) -> Value {
    let advice = match state {
        "NOT_APPLICABLE" => "未安装 .NET Framework，本项无需安装补丁或重启。",
        "UNKNOWN" if rows(&data["Baseline"]["KBs"]).is_empty() => {
            "未能确认 .NET Framework 的安装状态或适用版本。请核对组件记录、支持范围和访问权限。"
        }
        "PATCHED" => "适用的 .NET 更新、磁盘组件和整机重启已核实。",
        "VULNERABLE_UNPATCHED" => {
            "发现低于修复基线的组件。核对适用 .NET 更新，完成整机重启后复查。"
        }
        "PATCHED_PENDING_RESTART" => {
            "适用更新安装在本次启动之后。请按下方更新编号核对时间，安排整机重启后复查。"
        }
        "PATCHED_STALE_WORKER" => {
            "请按进程号核对加载记录、模块路径和版本，确认旧模块来源并复查工作进程。"
        }
        _ => "核对 .NET 分支、各版本 System.Web.dll 和补丁后整机启动时间。",
    };
    let base = &data["Baseline"];
    let readiness = (state == "VULNERABLE_UNPATCHED"
        && data["Elevated"] == true
        && rows(&base["KBs"]).iter().any(|kb| kb == "KB5134786")
        && old_branch(data, "KB5134786")
        && rows(&data["Updates"])
            .iter()
            .any(|row| row["KB"] == "KB5134786" && confirmed_missing(row)))
    .then(|| prerequisites(data, "KB5134786"))
    .flatten();
    let advice = readiness.as_ref().map_or(advice, |ready| ready.advice);
    let mut result = patch_result(
        "CVE-2026-142748",
        state,
        restart,
        advice,
        base,
        rows(&data["Updates"]),
    );
    if let Some(ready) = readiness {
        ready.add_to(&mut result);
    }
    let mut versions = Vec::new();
    let mut minima = Vec::new();
    for d in rows(&data["Disk"]) {
        if let Some(version) = d["Version"].as_str()
            && !version.is_empty()
            && !versions.contains(&version)
        {
            versions.push(version);
        }
    }
    if data["Net35"] == true
        && let Some(v) = base["CLR2"].as_str()
    {
        minima.push(v);
    }
    if let Some(v) = base["CLR4"].as_str().filter(|s| !s.is_empty()) {
        minima.push(v);
    }
    result["Version"] = json!(versions.join(", "));
    result["Minimum"] = json!(minima.join(", "));
    result
}

// The December Windows rollups on 14393 use different WSUS stack detectoids
// on Server (8b031147) and Client (865e1f0e). The KB5062560 installation
// instructions separately require KB5062799 (8232) or later when stepping up
// to the July 2025 LCU. The December SSU revision 9773 is a recommendation.
pub(super) fn ssu_floor_14393(product: u64) -> Option<u64> {
    match product {
        1 => Some(9503),
        2 | 3 => Some(7692),
        _ => None,
    }
}

struct Readiness {
    code: &'static str,
    advice: &'static str,
    minimum_ubr: u64,
    minimum_ssu: u64,
}

impl Readiness {
    fn add_to(self, result: &mut Value) {
        result["InstallReadiness"] = json!(self.code);
        result["MinimumUBR"] = json!(self.minimum_ubr);
        result["MinimumSSU"] = json!(self.minimum_ssu);
    }
}

// UBR is a registry DWORD. The SSU revision is a nonzero component of
// the installed package version. Use identical bounds when displaying both.
pub(super) fn prerequisite_versions(data: &Value) -> (Option<u64>, Option<u64>) {
    let ubr = data["UBR"].as_u64().filter(|n| *n <= u32::MAX as u64);
    let stack = data["ServicingStackRevision"]
        .as_u64()
        .filter(|n| (1..=u16::MAX as u64).contains(n));
    (ubr, stack)
}

fn prerequisites(data: &Value, kb: &str) -> Option<Readiness> {
    let build = data["Build"].as_u64()?;
    let product = data["ProductType"].as_u64()?;
    let (minimum_ubr, minimum_ssu) = match (build, product, kb) {
        (14393, _, "KB5134786" | "KB5143581") => (8246, ssu_floor_14393(product)?),
        (17763, 1..=3, "KB5143582") => (7558, 7557),
        (20348, 2 | 3, "KB5143584") => (3932, 3920),
        _ => return None,
    };
    let (ubr, stack) = prerequisite_versions(data);
    let (code, advice) = if build == 14393 {
        guidance_14393(ubr, stack, product == 1, minimum_ubr, minimum_ssu)
    } else {
        // The July 2025 cumulative update and *installed* servicing stack
        // are both required. A newer SSU in a downloaded package cannot count.
        let code = match (ubr, stack) {
            (Some(u), _) if u < minimum_ubr => "NEEDS_LCU",
            (None, _) | (_, None) => "UNKNOWN",
            (_, Some(ssu)) if ssu < minimum_ssu => "NEEDS_SSU",
            _ => "PREREQS_MET",
        };
        (code, rollup_advice(build, code, stack))
    };
    Some(Readiness {
        code,
        advice,
        minimum_ubr,
        minimum_ssu,
    })
}

fn guidance_14393(
    ubr: Option<u64>,
    stack: Option<u64>,
    client: bool,
    minimum_ubr: u64,
    floor: u64,
) -> (&'static str, &'static str) {
    match (ubr, stack) {
        (Some(u), _) if u < minimum_ubr => (
            "NEEDS_LCU",
            "Windows 版本低于 14393.8246。安装 KB5062560 前请先确认服务堆栈至少为 14393.8232（KB5062799，推荐 KB5134638 或更新的 SSU），再安装 KB5062560 或适用的后续累积更新，整机重启并复查后再安装目标补丁。",
        ),
        (_, Some(ssu)) if ssu < floor => (
            "NEEDS_SSU",
            if client {
                "服务堆栈低于 14393.9503。请先安装适用的服务堆栈更新（推荐 KB5134638 或更新的 SSU），核对 Windows 版本至少为 14393.8246 后再安装目标补丁。"
            } else {
                "服务堆栈低于 14393.7692。请先安装适用的服务堆栈更新（推荐 KB5134638 或更新的 SSU），核对 Windows 版本至少为 14393.8246 后再安装目标补丁。"
            },
        ),
        (None, _) | (_, None) => (
            "UNKNOWN",
            if client {
                "前置条件待核实。请确认服务堆栈至少为 14393.9503（推荐 KB5134638 或更新的 SSU），Windows 版本至少为 14393.8246（KB5062560 或后续累积更新）。"
            } else {
                "前置条件待核实。请确认服务堆栈至少为 14393.7692（推荐 KB5134638 或更新的 SSU），Windows 版本至少为 14393.8246（KB5062560 或后续累积更新）。"
            },
        ),
        (_, Some(0..=9772)) => (
            "SSU_RECOMMENDED",
            if client {
                "已达到 14393.8246 和服务堆栈 14393.9503 的最低要求。微软建议先安装 KB5134638 或更新的服务堆栈更新（SSU）。"
            } else {
                "已达到 14393.8246 和服务堆栈 14393.7692 的最低要求。微软建议先安装 KB5134638 或更新的服务堆栈更新（SSU）。"
            },
        ),
        _ => (
            "PREREQS_MET",
            "已达到 14393.8246，服务堆栈已达到推荐版本。请核对适用性，安装目标补丁后整机重启并复查。",
        ),
    }
}

fn rollup_advice(build: u64, code: &str, stack: Option<u64>) -> &'static str {
    match (build, code, stack) {
        (17763, "NEEDS_LCU", Some(1..=2110)) => {
            "Windows 版本低于 17763.7558。暂勿直接安装 KB5143582。服务堆栈低于 17763.2111，请先安装 KB5005112 或适用的后续 SSU，再安装 KB5062557 或适用的后续累积更新，整机重启后复查。"
        }
        (17763, "NEEDS_LCU", Some(_)) => {
            "Windows 版本低于 17763.7558。暂勿直接安装 KB5143582。服务堆栈已达到 KB5005112 对应版本，请先安装 KB5062557 或适用的后续累积更新，整机重启后复查。"
        }
        (17763, "NEEDS_LCU", None) => {
            "Windows 版本低于 17763.7558。暂勿直接安装 KB5143582。必要时先安装 KB5005112，再安装 KB5062557 或更高累积更新，整机重启后复查。"
        }
        (17763, "NEEDS_SSU", _) => {
            "服务堆栈低于 17763.7557。暂勿直接安装 KB5143582。请核对 CBS 记录和包含所需 SSU 的适用后续累积更新，避免降级或重复安装。"
        }
        (17763, "PREREQS_MET", _) => {
            "KB5143582 的版本前置条件已满足。请核对 Windows 更新适用性和替代包，下载成功不代表可以安装。安装适用更新后整机重启并复查。"
        }
        (17763, _, _) => {
            "KB5143582 的前置条件待核实。请先核对 Windows 版本至少为 17763.7558，已安装的服务堆栈至少为 17763.7557。"
        }
        (20348, "NEEDS_LCU", _) => {
            "Windows 版本低于 20348.3932。暂勿直接安装 KB5143584。请先安装 KB5062572（含 SSU KB5062793）或适用的后续累积更新，整机重启后复查。"
        }
        (20348, "NEEDS_SSU", _) => {
            "服务堆栈低于 20348.3920。暂勿直接安装 KB5143584。请核对 CBS 记录和包含所需 SSU 的适用后续累积更新，避免降级或重复安装。"
        }
        (20348, "PREREQS_MET", _) => {
            "KB5143584 的版本前置条件已满足。请核对 Windows 更新适用性和替代包，下载成功不代表可以安装。安装适用更新后整机重启并复查。"
        }
        _ => {
            "KB5143584 的前置条件待核实。请核对 Windows 版本至少为 20348.3932，已安装的服务堆栈至少为 20348.3920。复核 CBS 记录和适用更新，避免降级或重复安装。"
        }
    }
}

fn iis_result(data: &Value) -> Value {
    let scope = iis_scope(data);
    if scope != "APPLICABLE" {
        let components_only = scope == "NOT_APPLICABLE" && data["IISInstalled"] == true;
        let reference = &data["IISMaintenance"];
        let reliable = reference["Incomplete"] == false && reference["EvidenceConflict"] == false;
        let recommend =
            components_only && confirmed_missing(reference) && reference["BelowBaseline"] == true;
        let advice = if recommend {
            "仅检出 IIS 组件，未安装 Web 角色和 W3SVC。不涉及此漏洞，建议升级适用的 Windows 安全补丁。"
        } else if components_only && reliable && reference["Found"] == true {
            "仅检出 IIS 组件，未安装 Web 角色和 W3SVC。不涉及此漏洞，已检出相关 Windows 更新记录。"
        } else if components_only {
            "仅检出 IIS 组件，未安装 Web 角色和 W3SVC。不涉及此漏洞。如尚未更新，建议升级适用的 Windows 安全补丁。"
        } else if scope == "NOT_APPLICABLE" {
            "未安装 IIS Web 角色和 W3SVC，本项无需安装补丁或重启。"
        } else {
            "无法确定 IIS 服务适用性，请核实 Web 角色、W3SVC、工作进程及权限。"
        };
        let mut result = patch_result("CVE-2026-105519", scope, scope, advice, &Value::Null, &[]);
        if components_only {
            let title = if recommend {
                "不涉及，建议升级补丁"
            } else {
                "不涉及"
            };
            result["PatchStateZh"] = json!(title);
            result["PatchStateEn"] = json!(en(title));
        }
        result["Minimum"] = json!("");
        result["Version"] = json!("");
        return result;
    }
    windows_result(data, false)
}

fn http_result(data: &Value, iis: &Value) -> Value {
    if data["HttpSysScope"] == "NOT_APPLICABLE" {
        let mut result = patch_result(
            "CVE-2026-145705",
            "NOT_APPLICABLE",
            "NOT_APPLICABLE",
            "微软受影响产品列表未列出 Windows 版本 14393，本项不涉及。",
            &Value::Null,
            &[],
        );
        result["Minimum"] = json!("");
        result["Version"] = json!("");
        result["TargetKB"] = json!("");
        return result;
    }
    let mut result = windows_result(data, true);
    // Use the pinned cumulative OOB for staging. An HTTP.sys-only host on
    // an earlier fix must not be shown as having installed the later OOB.
    let original = &result["ApplicableKBs"];
    let row = &data["HttpSysUpdates"][0];
    let target = if iis["ApplicableKBs"] == ""
        && (row["EvidenceKB"] == *original || row["Hotpatch"] == true)
    {
        original
    } else {
        &data["HttpSysBaseline"]["TargetKB"]
    };
    result["TargetKB"] = json!(target.as_str().unwrap_or_default());
    result
}

fn windows_result(data: &Value, http: bool) -> Value {
    let (cve, base, updates, activation) = if http {
        (
            "CVE-2026-145705",
            &data["HttpSysBaseline"],
            rows(&data["HttpSysUpdates"]),
            &data["HttpSysRestart"],
        )
    } else {
        (
            "CVE-2026-105519",
            &data["IISBaseline"],
            rows(&data["IISUpdates"]),
            &data["IISRestart"],
        )
    };
    let row = updates.first().unwrap_or(&Value::Null);
    let kb = base["KBs"][0].as_str().unwrap_or_default();
    let installed = row["EvidenceKB"].as_str().filter(|s| !s.is_empty());
    let hot = installed.is_some() && installed == base["HotpatchKB"].as_str();
    let successor = installed.is_some() && installed == base["SupersedingKB"].as_str();
    let selected = if hot {
        "HotpatchMinimum"
    } else if successor {
        "SupersedingMinimum"
    } else {
        "Minimum"
    };
    let minimum = base[selected].as_str().unwrap_or_default();
    let build = data["Build"].as_u64().unwrap_or_default();
    let ubr = data["UBR"]
        .as_u64()
        .filter(|v| *v <= u32::MAX as u64 && build > 0);
    let version = ubr.map(|u| format!("10.0.{build}.{u}")).unwrap_or_default();
    let revision = |s: &str| {
        s.strip_prefix(&format!("10.0.{build}."))?
            .parse::<u64>()
            .ok()
    };
    let floor = revision(minimum);
    let hot_floor = base["HotpatchMinimum"].as_str().and_then(revision);
    let valid = updates.len() == 1
        && row["KB"] == kb
        && !kb.is_empty()
        && row["Found"] == true
        && row["CurrentState"] == "INSTALLED"
        && (installed == Some(kb) || hot || successor)
        && (row["Hotpatch"] == true) == hot
        && row["EvidenceConflict"] == false
        && row["Incomplete"] == false;
    let restart = if !valid || data["Elevated"] != true || row["BootRelation"] == "START_ONLY" {
        "UNKNOWN"
    } else {
        match (hot, activation.as_str(), row["BootRelation"].as_str()) {
            (true, Some("NOT_REQUIRED"), _) if ubr.is_some() && ubr == floor => "NOT_REQUIRED",
            (false, Some("VERIFIED"), Some("BEFORE_BOOT")) => "VERIFIED",
            (false, Some("PENDING"), Some("AFTER_BOOT")) => "PENDING",
            _ => "UNKNOWN",
        }
    };
    let missing = confirmed_missing(row);
    let (state, advice) = if data["Elevated"] != true {
        (
            "UNKNOWN",
            "无法确定 IIS 服务适用性，请核实 Web 角色、W3SVC、工作进程及权限。",
        )
    } else if kb.is_empty() || floor.is_none() {
        (
            "UNKNOWN",
            "当前系统没有匹配的 IIS 补丁基线，请核对微软公告及支持范围。",
        )
    } else if restart == "PENDING" {
        (
            "PATCHED_PENDING_RESTART",
            "IIS 更新安装晚于本次启动。请在完成所有适用更新后整机重启并复查。",
        )
    } else if restart == "NOT_REQUIRED" {
        ("PATCHED", "已核实 IIS 热补丁和对应系统版本，本项无需重启。")
    } else if restart == "VERIFIED" && ubr.zip(floor).is_some_and(|(u, f)| u >= f) {
        ("PATCHED", "Windows 更新、系统版本及更新后整机重启已核实。")
    } else if ubr
        .zip(floor)
        .is_some_and(|(u, f)| u < f && hot_floor != Some(u))
        && missing
    {
        (
            "VULNERABLE_UNPATCHED",
            "Windows 版本低于 IIS 修复基线。请安装适用的 Windows 安全更新并整机重启。",
        )
    } else {
        (
            "UNKNOWN",
            "核对 IIS 对应的 Windows 更新或替代包、系统构建号和 UBR。常规更新还须核实补丁后整机重启。",
        )
    };
    let advice = if http {
        match (state, restart) {
            ("PATCHED", "NOT_REQUIRED") => "已核实 HTTP.sys 热补丁和对应系统版本，本项无需重启。",
            ("PATCHED", _) => advice,
            ("PATCHED_PENDING_RESTART", _) => {
                "HTTP.sys 更新安装晚于本次启动，请安排整机重启并复查。"
            }
            ("VULNERABLE_UNPATCHED", _) => {
                "Windows 版本低于 HTTP.sys 修复基线。即使未安装 IIS，也请安装适用的 Windows 累积更新并整机重启。"
            }
            _ => "核对 HTTP.sys 所在 Windows 版本、适用更新和重启记录。未安装 IIS 也需独立核实。",
        }
    } else {
        advice
    };
    let readiness = if data["Elevated"] == true
        && missing
        && row["KB"] == kb
        && (state == "VULNERABLE_UNPATCHED" || ubr.is_none())
    {
        prerequisites(data, base["TargetKB"].as_str().unwrap_or(kb))
    } else {
        None
    };
    let advice = readiness.as_ref().map_or(advice, |ready| ready.advice);
    let mut result = patch_result(cve, state, restart, advice, base, updates);
    if state == "UNKNOWN" && restart == "UNKNOWN" && valid && !hot && data["Elevated"] == true {
        let title = "已安装，生效待确认";
        result["PatchStateZh"] = json!(title);
        result["PatchStateEn"] = json!(en(title));
        if row["BootRelation"] == "START_ONLY" {
            let note = "仅见安装开始事件 43，未核实本轮安装完成时间。请核对组件维护记录，无需仅因此重装或再次重启。";
            result["Advice"] = json!(note);
            result["AdviceEn"] = json!(en(note));
        }
    }
    if let Some(ready) = readiness {
        ready.add_to(&mut result);
    }
    result["Minimum"] = json!(minimum);
    result["Version"] = json!(version);
    result
}

// A registration alone cannot identify a missing package. Confirm a vulnerable
// version on the branch serviced by that exact KB before recommending installation.
fn old_branch(data: &Value, kb: &str) -> bool {
    let split = rows(&data["Baseline"]["KBs"]).len() > 1;
    rows(&data["Disk"]).iter().any(|d| {
        d["State"] == "OLD"
            && (!split
                || match kb {
                    "KB5134786" | "KB5138063" => d["CLR"] == "2",
                    "KB5137295" | "KB5137297" => d["CLR"] == "4",
                    _ => false,
                })
    })
}

fn package_plan(data: &Value, patch: &str, iis: &Value, http: &Value) -> Value {
    let net = rows(&data["Baseline"]["KBs"]);
    let iis_kb = iis["ApplicableKBs"].as_str().unwrap_or_default();
    let http_kb = http["TargetKB"].as_str().unwrap_or_default();
    let http_only = iis_kb.is_empty() && !http_kb.is_empty();
    let (os, check, source, original) = if http_only {
        (
            http_kb,
            http,
            "HttpSysUpdates",
            http["ApplicableKBs"].as_str().unwrap_or_default(),
        )
    } else {
        (iis_kb, iis, "IISUpdates", iis_kb)
    };
    let scope_known = (patch == "NOT_APPLICABLE"
        || (!net.is_empty()
            && data["Net35Known"] != false
            && (data["Net35Known"] != true || data["Net4Installed"].is_boolean())))
        && (iis["PatchState"] == "NOT_APPLICABLE" || !iis_kb.is_empty())
        && (data["HttpSysScope"].is_null()
            || http["PatchState"] == "NOT_APPLICABLE"
            || !http_kb.is_empty());
    let mut packages = Vec::new();
    let mut covered = Vec::new();
    let mut missing = Vec::new();
    let mut unverified = Vec::new();
    let os_kb = (!os.is_empty()).then_some(os);
    for kb in net.iter().filter_map(Value::as_str).chain(os_kb) {
        let windows = os_kb == Some(kb);
        // Only when IIS applies does the 14393 Windows update also belong to
        // the plan. On a Framework-only host KB5134786 itself is sufficient.
        let merged = data["Build"] == 14393 && kb == "KB5134786" && os == "KB5143581";
        if !merged && !packages.contains(&kb) {
            packages.push(kb);
        }
        let (key, wanted) = if windows {
            (source, original)
        } else {
            ("Updates", kb)
        };
        let row = rows(&data[key])
            .iter()
            .find(|u| u["KB"] == wanted)
            .unwrap_or(&Value::Null);
        let reliable = data["Elevated"] == true
            && row["Incomplete"] == false
            && row["EvidenceConflict"] == false;
        if reliable
            && row["Found"] == true
            && row["CurrentState"] == "INSTALLED"
            && let Some(actual) = row["EvidenceKB"].as_str().filter(|s| !s.is_empty())
            && (row["Hotpatch"] != true || check["Restart"] == "NOT_REQUIRED")
        {
            if !covered.contains(&actual) {
                covered.push(actual);
            }
        } else if !merged {
            let outdated = if windows {
                check["PatchState"] == "VULNERABLE_UNPATCHED"
            } else {
                old_branch(data, kb)
            };
            if data["Elevated"] == true && confirmed_missing(row) && outdated {
                missing.push(kb);
            } else {
                unverified.push(kb);
            }
        }
    }
    let mut plan = json!({
        "KBs":packages.join(", "), "Count":scope_known.then_some(packages.len()),
        "CoveredKBs":covered.join(", "), "MissingKBs":missing.join(", "),
        "MissingCount":(scope_known && unverified.is_empty()).then_some(missing.len()),
        "UnverifiedKBs":unverified.join(", ")
    });
    if http_only && missing.contains(&os) {
        plan["HttpSysOnly"] = json!({"Target":os,"Original":original,"HotpatchKBs":data["HttpSysBaseline"]["HotpatchKBs"]});
    }
    plan
}

// Keep the advice tied to the exact Windows target used by the download plan.
// A single cumulative update can cover two fixes and still need prerequisites.
fn combined_update(data: &Value, decision: &Value) -> Option<Value> {
    let iis = &decision["IIS"];
    let http = &decision["HttpSys"];
    let kb = iis["ApplicableKBs"].as_str().filter(|s| !s.is_empty())?;
    if iis["PatchState"] != "VULNERABLE_UNPATCHED"
        || !decision["Plan"]["MissingKBs"]
            .as_str()?
            .split(',')
            .any(|id| id.trim() == kb)
    {
        return None;
    }
    let (other, original, zh, en) = if http["PatchState"] == "VULNERABLE_UNPATCHED"
        && http["TargetKB"] == kb
        && http["ApplicableKBs"] != kb
    {
        let original = http["ApplicableKBs"].as_str().filter(|s| !s.is_empty())?;
        (
            "CVE-2026-145705",
            original,
            format!(
                "推荐 {kb}，可同时修复 IIS（CVE-2026-105519）和 HTTP.sys（CVE-2026-145705），无需另装 {original}。"
            ),
            format!(
                "Use {kb} for both IIS (CVE-2026-105519) and HTTP.sys (CVE-2026-145705). No separate {original} is needed."
            ),
        )
    } else if data["Build"] == 14393
        && kb == "KB5143581"
        && decision["Framework"]["PatchState"] == "VULNERABLE_UNPATCHED"
        && rows(&data["Baseline"]["KBs"])
            .iter()
            .any(|k| k == "KB5134786")
        && old_branch(data, "KB5134786")
    {
        (
            "CVE-2026-142748",
            "KB5134786",
            "推荐 KB5143581，同时修复 IIS（CVE-2026-105519）和系统内置 .NET（CVE-2026-142748），无需另装 KB5134786。若使用 .NET 4.8，仍需单独核对 KB5137295。".to_owned(),
            "Use KB5143581 for IIS (CVE-2026-105519) and in-box .NET (CVE-2026-142748). No separate KB5134786 is needed. For .NET 4.8, check KB5137295 separately.".to_owned(),
        )
    } else {
        return None;
    };
    Some(json!({"KB":kb,"Includes":original,"CVEs":["CVE-2026-105519",other],"Zh":zh,"En":en}))
}

// Keep reinstallation instructions tied to the final plan. A failed attempt
// by itself does not establish that an applicable update is missing.
fn describe_installation(data: &Value, result: &mut Value) {
    let missing = result["Plan"]["MissingKBs"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let mut seen = Vec::new();
    for (side, source) in [
        ("Framework", "Updates"),
        ("IIS", "IISUpdates"),
        ("HttpSys", "HttpSysUpdates"),
    ] {
        if matches!(
            result[side]["PatchState"].as_str(),
            Some("NOT_APPLICABLE" | "PATCHED")
        ) {
            continue;
        }
        for row in rows(&data[source]) {
            let Some(kb) = row["FailureKB"]
                .as_str()
                .or_else(|| row["EvidenceKB"].as_str())
                .or_else(|| row["KB"].as_str())
            else {
                continue;
            };
            let target = result[side]["TargetKB"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or(kb);
            let (title, note) = match row["InstallOutcome"].as_str() {
                Some("FAILED") if missing.split(',').any(|k| k.trim() == target) => (
                    "安装失败，需重新安装",
                    "安装失败。请先解决失败原因，按修复方案核对前置条件并重新安装适用补丁。",
                ),
                Some("FAILED" | "FAILED_REVIEW") => (
                    "安装失败，后续安装结果待确认",
                    "安装失败。请核实后续是否安装成功，若仍未成功，请排除故障后重新安装适用补丁。",
                ),
                Some("ROLLED_BACK") => (
                    "补丁已卸载或回滚",
                    "已卸载或回滚。请核对替代更新，若仍缺少修复，请重新安装适用补丁。",
                ),
                _ => continue,
            };
            let check = &mut result[side];
            if check["PatchState"] == "UNKNOWN" || check["PatchState"] == "VULNERABLE_UNPATCHED" {
                check["PatchStateZh"] = json!(title);
                check["PatchStateEn"] = json!(en(title));
            }
            if !check["InstallReadiness"].is_null() && check["PrerequisiteAdvice"].is_null() {
                check["PrerequisiteAdvice"] = check["Advice"].clone();
                check["PrerequisiteAdviceEn"] = check["AdviceEn"].clone();
            }
            let zh = format!("{kb} {note}");
            let english = format!("{kb} {}", en(note));
            for (key, text) in [("Advice", &zh), ("AdviceEn", &english)] {
                check[key] = json!(format!(
                    "{text} {}",
                    check[key].as_str().unwrap_or_default()
                ));
            }
            if !seen.contains(&kb) {
                seen.push(kb);
                for (key, text) in [("Advice", zh), ("AdviceEn", english)] {
                    result[key] = json!(format!(
                        "{} {text}",
                        result[key].as_str().unwrap_or_default()
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
pub(super) fn decide(data: &Value) -> Value {
    evaluate(data, &Evidence::default())
}

pub(super) fn evaluate(data: &Value, traces: &Evidence) -> Value {
    let disk = rows(&data["Disk"]);
    let workers = rows(&data["Workers"]);
    let updates = rows(&data["Updates"]);
    let kbs = rows(&data["Baseline"]["KBs"]);
    let all_updates = !kbs.is_empty()
        && kbs
            .iter()
            .all(|kb| updates.iter().any(|u| u["KB"] == *kb && u["Found"] == true));
    let old = disk.iter().any(|d| d["State"] == "OLD");
    let fixed = !disk.is_empty() && disk.iter().all(|d| d["State"] == "FIXED");
    let stale = workers.iter().any(|w| w["State"] == "OLD");
    let gaps = rows(&data["GapGuide"]);
    let has_gap = |area: &str| gaps.iter().any(|g| g["Area"] == area);
    // Current on-disk files and observed image loads have separate evidence.
    let no_framework = data["FrameworkInstalled"] == false
        && data["Net35Known"] == true
        && data["Net35"] == false
        && data["Net4Installed"] == false
        && data["Elevated"] == true
        && kbs.is_empty()
        && disk.is_empty()
        && !has_gap("DLL")
        && workers.iter().all(|w| w["State"] == "NOT_APPLICABLE");
    let component = if no_framework {
        "NOT_APPLICABLE"
    } else if old {
        "OLD"
    } else if fixed && !has_gap("DLL") {
        "FIXED"
    } else {
        "UNKNOWN"
    };
    let runtime = if stale {
        "OLD"
    } else if no_framework && !workers.is_empty() && !has_gap("Worker") {
        "NOT_APPLICABLE"
    } else if has_gap("Worker") || workers.iter().any(|w| w["State"] != "FIXED") {
        "UNKNOWN"
    } else if workers.is_empty() {
        "NO_WORKER"
    } else {
        "FIXED"
    };
    let patch_gap = gaps
        .iter()
        .any(|g| matches!(g["Area"].as_str(), Some("Host" | "Update" | "DLL" | "Boot")));
    let reboot = if no_framework {
        "NOT_APPLICABLE"
    } else {
        data["Restart"].as_str().unwrap_or("UNKNOWN")
    };
    let patch = if no_framework {
        "NOT_APPLICABLE"
    } else if old || (stale && (!fixed || !all_updates)) {
        "VULNERABLE_UNPATCHED"
    } else if all_updates && fixed && reboot == "PENDING" {
        "PATCHED_PENDING_RESTART"
    } else if stale {
        "PATCHED_STALE_WORKER"
    } else if data["Elevated"] == true && all_updates && fixed && !patch_gap && reboot == "VERIFIED"
    {
        "PATCHED"
    } else {
        "UNKNOWN"
    };
    let counts = &data["Counts"];
    let signals: u64 = counts
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(name, _)| *name != "Inventory")
        .filter_map(|(_, n)| n.as_u64())
        .sum();
    let web = data["WebServiceInstalled"].as_bool();
    let count = |kind: &str| counts[kind].as_u64().unwrap_or_default();
    let hunt = &data["Hunt"];
    let framework_trace = incident::with_logs(data, "Framework", traces.assess(true, gaps));
    let iis_trace = incident::with_logs(data, "IIS", traces.assess(false, gaps));
    let http_trace = incident::with_logs(data, "HttpSys", Value::Null);
    let involves = |state: &str| {
        framework_trace["IncidentState"] == state
            || iis_trace["IncidentState"] == state
            || http_trace["IncidentState"] == state
    };
    let incident = if count("Incident") > 0
        || involves("CORRELATED")
        || iis_trace["Attribution"] == "HOST_ONLY"
    {
        "CORRELATED"
    } else if count("MaliciousFile") > 0 {
        "MALICIOUS_FILE"
    } else if signals > count("Request")
        || involves("REVIEW")
        || hunt["Shared"]["Attempts"].as_u64().unwrap_or_default() > 0
    {
        "REVIEW"
    } else if involves("BLOCKED")
        && !involves("ATTEMPT")
        && signals == hunt["NewBlocked"].as_u64().unwrap_or_default()
    {
        "BLOCKED"
    } else if signals > 0 {
        "ATTEMPT"
    } else if gaps
        .iter()
        .any(|g| !matches!(g["Area"].as_str(), Some("DLL" | "Update" | "Boot")))
    {
        "INCOMPLETE"
    } else {
        "NO_INDICATORS"
    };
    let coverage = if gaps.is_empty() {
        "COMPLETE"
    } else {
        "LIMITED"
    };
    let iis = iis_result(data);
    let http = http_result(data, &iis);
    let os = iis["PatchState"].as_str().unwrap_or("UNKNOWN");
    let os_advice = iis["Advice"].as_str().unwrap();
    let audit_gap = gaps.iter().any(|g| {
        !matches!(
            g["Area"].as_str(),
            Some(
                "HashScope"
                    | "QueryScope"
                    | "DefenderScope"
                    | "NetworkScope"
                    | "CrashScope"
                    | "AuthScope"
                    | "TraceScope"
            )
        )
    });
    let (rank, code, advice) = if incident == "CORRELATED" {
        (
            "紧急",
            5,
            "存在关联入侵线索。立即保全证据并启动应急复核，评估隔离和 MachineKey 轮换。",
        )
    } else if incident == "MALICIOUS_FILE" {
        (
            "紧急",
            5,
            "文件哈希命中已知恶意样本。请立即保全证据，核对文件来源、隔离状态及执行记录。",
        )
    } else if web == Some(false) && patch == "VULNERABLE_UNPATCHED" {
        (
            "警告",
            6,
            "未安装 IIS 万维网发布服务（W3SVC），发现低于修复基线的 .NET 组件。仍需更新组件，并核对其他使用 ASP.NET 运行时编译的应用。",
        )
    } else if web != Some(true) && data["Elevated"] != true {
        (
            "待核实",
            2,
            "本次未取得管理员权限，无法核实 IIS 与补丁状态。请以管理员身份重新运行自查。",
        )
    } else if web.is_none() {
        (
            "待核实",
            2,
            "无法确认 IIS Web 服务安装状态。请核对服务、角色和访问权限，再评估组件风险。",
        )
    } else if no_framework && signals > 0 {
        ("待核实", 2, "请保全日志和主机证据，复核下方线索。")
    } else if patch == "PATCHED" && signals > 0 {
        (
            "待核实",
            2,
            "补丁与整机重启已核实。请保全日志和主机证据，按下方线索逐项复核。",
        )
    } else if web == Some(false) {
        // Historical audit gaps remain visible. For a host without an IIS
        // web server they do not invalidate verified local remediation.
        if iis_scope(data) == "APPLICABLE" {
            (
                "待核实",
                2,
                "IIS Web 角色与 W3SVC 证据不一致。请核对角色和服务状态，仍须检查适用的 Windows 安全更新。",
            )
        } else if os != "NOT_APPLICABLE" {
            (
                "待核实",
                2,
                "未安装 W3SVC，但 IIS Web 角色或工作进程状态仍需核实。请核对 Windows 功能、IIS 组件和进程清单。",
            )
        } else if data["IISInstalled"] == true && (no_framework || patch == "PATCHED") {
            ("通过", 0, iis["Advice"].as_str().expect("IIS guidance"))
        } else if no_framework {
            (
                "通过",
                0,
                "未安装 .NET Framework 和 IIS Web 服务，两项均不适用，无需安装对应补丁。历史审计覆盖单独列示。",
            )
        } else if kbs.is_empty() {
            (
                "待核实",
                2,
                "未能确认 .NET Framework 的安装状态或适用版本。请核对组件记录、支持范围和访问权限。",
            )
        } else if patch == "PATCHED" {
            (
                "通过",
                0,
                "本机整改通过。未安装 IIS Web 服务器和 W3SVC，适用的 .NET 更新、组件版本和补丁后整机重启均已核实。历史审计覆盖单独列示。",
            )
        } else {
            let reason = if !all_updates {
                "未安装 W3SVC。尚未确认全部适用更新，请查看未核实的基线 KB 和安装记录。"
            } else if component != "FIXED" {
                "未安装 W3SVC，适用更新已登记。请按磁盘组件缺口核对 System.Web.dll 的版本和读取权限。"
            } else if reboot == "PENDING" {
                "未安装 W3SVC。适用更新在本次启动后安装，请安排整机重启后复查。"
            } else if reboot != "VERIFIED" {
                "未安装 W3SVC，适用更新已登记，磁盘组件达标。仅重启顺序未确认，请查看各 KB 的安装与启动时间。"
            } else {
                "未安装 W3SVC，磁盘组件和重启顺序已核实。请查看系统与补丁采集缺口。"
            };
            ("待核实", 2, reason)
        }
    } else {
        match patch {
            "NOT_APPLICABLE" if audit_gap => ("待核实", 2, "IIS 更新已核实，请复核审计缺口。"),
            "NOT_APPLICABLE" => (
                "已修复",
                0,
                "未安装 .NET Framework。IIS 更新和 Windows 版本已核实。",
            ),
            "VULNERABLE_UNPATCHED" => (
                "高危",
                1,
                "发现低于修复基线的组件。核对适用 .NET 更新，完成整机重启后复查。",
            ),
            "PATCHED_PENDING_RESTART" => (
                "较高",
                4,
                "适用更新安装在本次启动之后。请按下方更新编号核对时间，安排整机重启后复查。",
            ),
            "PATCHED_STALE_WORKER" => (
                "较高",
                4,
                "请按进程号核对加载记录、模块路径和版本，确认旧模块来源并复查工作进程。",
            ),
            "PATCHED" if runtime == "UNKNOWN" => (
                "待核实",
                2,
                "重启顺序已核实，工作进程加载版本仍待确认。请按进程号核对模块加载记录。",
            ),
            // Size limits and optional query fields or Defender history affect coverage
            // but do not create an incident or invalidate the patch evidence.
            "PATCHED" if data["AspNet"] != "有相关配置" || audit_gap => (
                "待核实",
                2,
                "补丁与整机重启已核实。请按下方采集缺口和应用范围补证。",
            ),
            "PATCHED" if !gaps.is_empty() => (
                "已修复",
                0,
                "补丁与整机重启已核实。部分内容超出检查范围，请查看缺口并用终端或集中日志补证。",
            ),
            "PATCHED" => (
                "已修复",
                0,
                "补丁与重启证据符合基线，本次范围内未发现入侵线索。保留报告并复核外部审计记录。",
            ),
            _ if all_updates && fixed && reboot == "UNKNOWN" => (
                "待核实",
                2,
                "无法确认更新和开机的先后顺序。请按更新编号核对安装记录和上次整机启动时间。",
            ),
            _ => (
                "待核实",
                2,
                "核对适用范围、补丁证据和采集缺口，结合 HIDS、EDR、WAF 与变更记录复核线索。",
            ),
        }
    };
    // An incident always wins. On an IIS host the more urgent outstanding
    // repair wins, even if the other CVE has complete evidence.
    let (rank, code, advice) = match (web, code, os) {
        (_, 5, _) => (rank, code, advice),
        (Some(true), 1, "VULNERABLE_UNPATCHED") => (
            "高危",
            1,
            ".NET 和 IIS 均低于修复基线。按各自适用的 KB 完成更新后，整机重启并复查。",
        ),
        (Some(true), _, "VULNERABLE_UNPATCHED") => ("高危", 1, os_advice),
        (Some(true), 1, _) => (rank, code, advice),
        (Some(true), _, "PATCHED_PENDING_RESTART") => ("较高", 4, os_advice),
        (Some(true), 4, _) => (rank, code, advice),
        (Some(true), _, "UNKNOWN") if no_framework => ("待核实", 2, os_advice),
        (Some(true), _, "UNKNOWN") if patch == "PATCHED" => (
            "待核实",
            2,
            ".NET 更新已生效，IIS 更新仍需核实。请核对 Windows 补丁、系统版本和重启证据。",
        ),
        (Some(true), _, "UNKNOWN") => (
            "待核实",
            2,
            ".NET 和 IIS 均需核实。请按两项结果分别核对组件、更新和整机重启证据。",
        ),
        (Some(true), 0, _) if data["WebServerFeatureInstalled"] == false => (
            "待核实",
            2,
            "IIS Web 角色与 W3SVC 证据不一致。请核对角色和服务状态，仍须检查适用的 Windows 安全更新。",
        ),
        (Some(true), 0, "PATCHED") if !no_framework => (
            "已修复",
            0,
            ".NET 和 IIS 两项修复均已核实。保留报告，另行核对历史审计覆盖。",
        ),
        _ => (rank, code, advice),
    };
    // HTTP.sys is independent of W3SVC. Keep previous two-CVE snapshots
    // comparable when replayed, but never pass a live, unknown OS profile.
    let http_state = if data["HttpSysScope"].is_null() && data["HttpSysBaseline"].is_null() {
        "NOT_APPLICABLE"
    } else {
        http["PatchState"].as_str().unwrap_or("UNKNOWN")
    };
    let http_advice = http["Advice"].as_str().unwrap_or_default();
    let (rank, code, advice) = match (code, http_state) {
        (5 | 1, _) => (rank, code, advice),
        (_, "VULNERABLE_UNPATCHED") => ("高危", 1, http_advice),
        (6 | 4, _) => (rank, code, advice),
        (_, "PATCHED_PENDING_RESTART") => ("较高", 4, http_advice),
        (0, "PATCHED") => (
            rank,
            code,
            "全部适用更新和重启要求均已核实。请保留报告并复核历史审计覆盖。",
        ),
        (_, "UNKNOWN") => ("待核实", 2, http_advice),
        _ => (rank, code, advice),
    };
    let patched = matches!(http_state, "PATCHED" | "NOT_APPLICABLE")
        && match web {
            Some(true) => {
                os == "PATCHED"
                    && (no_framework || patch == "PATCHED")
                    && data["WebServerFeatureInstalled"] != false
            }
            Some(false) => {
                (patch == "PATCHED" || (no_framework && http_state == "PATCHED"))
                    && os == "NOT_APPLICABLE"
            }
            None => false,
        };
    let incident_review = matches!(incident, "REVIEW" | "ATTEMPT" | "BLOCKED")
        || (incident == "INCOMPLETE" && gaps.iter().any(|g| g["Area"] != "Worker"));
    let (rank, advice) = if (code == 2 || (code == 0 && data["HttpSysScope"] == "APPLICABLE"))
        && patched
        && incident_review
    {
        let follow_up = if runtime == "UNKNOWN" {
            "适用补丁和重启要求均已核实。工作进程加载版本仍待确认，请核对模块加载记录，保全日志并复核入侵线索。"
        } else if incident == "INCOMPLETE" {
            "适用补丁和重启要求均已核实。入侵排查存在采集缺口，请用集中日志或终端记录补证。"
        } else if reboot == "VERIFIED" || iis["Restart"] == "VERIFIED" {
            "补丁与整机重启已核实。请保全日志和主机证据，按下方线索逐项复核。"
        } else {
            "适用补丁和重启要求均已核实。请保全日志和主机证据，逐项复核可疑线索。"
        };
        let title = match incident {
            "BLOCKED" => "补丁修复完成，仅见被拦截的请求",
            "ATTEMPT" if hunt["NewAttempts"].as_u64().unwrap_or_default() > 0 => {
                "补丁修复完成，存在攻击尝试，入侵线索待核实"
            }
            _ => "补丁修复完成，入侵线索待核实",
        };
        (title, follow_up)
    } else {
        (rank, advice)
    };
    let action = if signals > 0
        && code != 5
        && ((!no_framework && patch != "PATCHED")
            || !matches!(http_state, "PATCHED" | "NOT_APPLICABLE")
            || web.is_none()
            || (web == Some(true) && os != "PATCHED"))
    {
        format!("{advice} 另有 {signals} 条线索需复核，请先保全日志和主机证据。")
    } else {
        advice.to_owned()
    };
    let mut result = json!({"Risk":rank,"RiskEn":en(rank),"ExitCode":code,"Advice":action,"AdviceEn":en(&action)});
    result["Plan"] = package_plan(data, patch, &iis, &http);
    result["HttpSys"] = http;
    result["Framework"] = framework_result(data, patch, reboot);
    result["IIS"] = iis;
    if let Some(combined) = combined_update(data, &result) {
        for (key, lang) in [("Advice", "Zh"), ("AdviceEn", "En")] {
            let existing = result[key].as_str().unwrap_or_default();
            let note = combined[lang].as_str().unwrap_or_default();
            result[key] = json!(format!("{existing} {note}"));
        }
        result["CombinedUpdate"] = combined;
    }
    for (component, trace) in [
        ("Framework", framework_trace),
        ("IIS", iis_trace),
        ("HttpSys", http_trace),
    ] {
        if let Value::Object(fields) = trace {
            result[component].as_object_mut().unwrap().extend(fields);
        }
    }
    result["HostLinks"] = json!(traces.host_links());
    for (key, value) in [
        ("PatchState", patch),
        ("ComponentState", component),
        ("RuntimeState", runtime),
        ("IncidentState", incident),
        ("CoverageState", coverage),
    ] {
        let meaning = labels()[key][value].as_str().unwrap_or("未核实");
        result[key] = json!(value);
        result[format!("{key}Zh")] = json!(meaning);
        result[format!("{key}En")] = json!(en(meaning));
    }
    describe_installation(data, &mut result);
    add_verdicts(&mut result);
    result
}

// Derive the two public verdicts from independent evidence. Risk and ExitCode
// remain compatible with earlier exports and are never inputs to these labels.
fn verdict(state: &str, zh: &str, english: &str) -> Value {
    json!({"State":state,"Zh":zh,"En":english})
}

fn remediation(checks: &[&Value]) -> Value {
    let has = |state: &str| checks.iter().any(|c| c["PatchState"] == state);
    if has("VULNERABLE_UNPATCHED") || has("PATCHED_STALE_WORKER") {
        return verdict("FAIL", "漏洞修复未完成", "Remediation incomplete");
    }
    if has("PATCHED_PENDING_RESTART") {
        return verdict(
            "FAIL",
            "漏洞修复未完成，需整机重启",
            "Remediation incomplete. Full reboot required.",
        );
    }
    let mut applies = false;
    for check in checks {
        if check["PatchState"] == "NOT_APPLICABLE" {
            continue;
        }
        if check["PatchState"] != "PATCHED"
            || !matches!(check["Restart"].as_str(), Some("VERIFIED" | "NOT_REQUIRED"))
        {
            return verdict("REVIEW", "漏洞修复待确认", "Remediation needs review");
        }
        applies = true;
    }
    if applies {
        verdict("PASS", "漏洞修复完成", "Vulnerability remediation complete")
    } else if checks.len() == 1 {
        verdict("PASS", "不涉及", "Not applicable")
    } else {
        verdict("PASS", "无适用漏洞", "No applicable vulnerabilities")
    }
}

fn intrusion(state: &Value) -> Value {
    match state.as_str() {
        Some("CORRELATED" | "MALICIOUS_FILE") => verdict(
            "FAIL",
            "检测到入侵线索，需要联系安全人员",
            "Intrusion indicators detected. Contact security.",
        ),
        Some("NO_INDICATORS") => verdict("PASS", "入侵线索检查完成", "Intrusion check complete"),
        _ => verdict(
            "REVIEW",
            "入侵线索待确认",
            "Intrusion indicators need review",
        ),
    }
}

fn add_verdicts(result: &mut Value) {
    let parts = ["Framework", "IIS", "HttpSys"];
    result["RemediationVerdict"] = remediation(&parts.map(|side| &result[side]));
    result["IntrusionVerdict"] = intrusion(&result["IncidentState"]);
    for side in parts {
        let check = &mut result[side];
        check["RemediationVerdict"] = remediation(&[check]);
        check["IntrusionVerdict"] = intrusion(&check["IncidentState"]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_verdicts_match_powershell() {
        let matrix: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/nemes-verdicts.json")).unwrap();
        for row in matrix {
            let mut d = json!({"IncidentState":row["audit"]});
            for (side, key) in [("Framework", "net"), ("IIS", "iis"), ("HttpSys", "http")] {
                let input = &row[key];
                d[side] = json!({"PatchState":input[0].as_str().unwrap_or("PATCHED"),
                    "Restart":input[1].as_str().unwrap_or("VERIFIED"),"IncidentState":"NO_INDICATORS"});
            }
            add_verdicts(&mut d);
            let case = &row["case"];
            assert_eq!(d["RemediationVerdict"]["State"], row["fix"], "{case}");
            assert_eq!(d["IntrusionVerdict"]["State"], row["review"], "{case}");
            let audit = match row["review"].as_str().unwrap() {
                "PASS" => "入侵线索检查完成",
                "FAIL" => "检测到入侵线索，需要联系安全人员",
                _ => "入侵线索待确认",
            };
            assert_eq!(d["IntrusionVerdict"]["Zh"], audit, "{case}");
            if row["fix"] == "PASS" {
                let fix = if case == "outside scope" {
                    "无适用漏洞"
                } else {
                    "漏洞修复完成"
                };
                assert_eq!(d["RemediationVerdict"]["Zh"], fix, "{case}");
            }
            assert_eq!(d["IIS"]["IntrusionVerdict"]["State"], "PASS", "{case}");
        }
    }

    fn verified() -> Value {
        json!({"Disk":[{"State":"FIXED","CLR":"4"},{"State":"FIXED","CLR":"2"}],"Baseline":{"KBs":["one","two"]},
            "Updates":[{"KB":"one","Found":true},{"KB":"two","Found":true}],"Elevated":true,"WebServiceInstalled":true,"Workers":[],
            "Build":17763,"ProductType":3,"UBR":9625,"IISRestart":"VERIFIED",
            "IISBaseline":{"KBs":["KB5143582"],"Minimum":"10.0.17763.9625"},
            "IISUpdates":[{"KB":"KB5143582","EvidenceKB":"KB5143582","CurrentState":"INSTALLED","Found":true,
                "Incomplete":false,"EvidenceConflict":false,"BootRelation":"BEFORE_BOOT","Hotpatch":false}],
            "Pending":["CBS","WU"],"Restart":"VERIFIED","Counts":{"Inventory":23},"AspNet":"有相关配置","GapGuide":[]})
    }

    #[test]
    fn shares_decision_cases_with_powershell() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/nemes-decisions.json")).unwrap();
        for case in cases {
            let mut d = verified();
            if case["noIis"] == true {
                for k in ["WebServiceInstalled", "WebRoleInstalled", "IISInstalled"] {
                    d[k] = json!(false);
                }
                d["AspNet"] = json!("未检出 IIS 配置");
            }
            if case["noFramework"] == true {
                d["FrameworkInstalled"] = json!(false);
                d["Net35Known"] = json!(true);
                d["Net35"] = json!(false);
                d["Net4Installed"] = json!(false);
                d["Baseline"] = Value::Null;
                d["Disk"] = json!([]);
                d["Updates"] = json!([]);
                d["Restart"] = json!("NOT_APPLICABLE");
            }
            if case["iisRebootUnknown"] == true {
                d["IISRestart"] = json!("UNKNOWN");
            }
            if case["featureConflict"] == true {
                d["WebServerFeatureInstalled"] = json!(false);
            }
            if let Some(area) = case["gap"].as_str() {
                d["GapGuide"] = json!([{"Area": area}]);
            }
            if let Some(worker) = case["worker"].as_str() {
                d["Workers"] = json!([{"State":worker}]);
            }
            if let Some(state) = case["clr2"].as_str() {
                d["Disk"][1]["State"] = json!(state);
            }
            if let Some(state) = case["restart"].as_str() {
                d["Restart"] = json!(state);
            }
            if let Some(finding) = case["finding"].as_str() {
                d["Counts"][finding] = json!(1);
            }
            d["Counts"]["Request"] = json!(case["requests"].as_u64().unwrap_or_default());
            let result = decide(&d);
            for (field, wanted) in case["want"].as_object().unwrap() {
                assert_eq!(result[field], *wanted, "{} {field}", case["name"]);
            }
            if case["want"]["RiskEn"].is_string() {
                assert!(result["AdviceEn"].as_str().unwrap().is_ascii());
                assert!(!result["Advice"].as_str().unwrap().contains("安排整机重启"));
            }
            for field in [
                "PatchState",
                "RuntimeState",
                "ComponentState",
                "IncidentState",
                "CoverageState",
            ] {
                assert!(!result[format!("{field}Zh")].as_str().unwrap().is_ascii());
                assert!(result[format!("{field}En")].as_str().unwrap().is_ascii());
            }
        }
    }

    #[test]
    fn checks_both_clr_versions_and_the_web_service() {
        let mut d = verified();
        assert_eq!(decide(&d)["ExitCode"], 0);
        d["Disk"][1]["State"] = json!("OLD");
        assert_eq!(decide(&d)["ExitCode"], 1);
        d["WebServiceInstalled"] = json!(false);
        assert_eq!(decide(&d)["ExitCode"], 6);
        d["Counts"]["Incident"] = json!(1);
        assert_eq!(decide(&d)["ExitCode"], 5);
    }

    #[test]
    fn unfinished_retry_neither_proves_activation_nor_queues_a_reinstall() {
        let mut d = verified();
        d["IISUpdates"][0]["BootRelation"] = json!("START_ONLY");
        d["IISRestart"] = json!("UNKNOWN");
        let result = decide(&d);
        assert_eq!(result["IIS"]["PatchState"], "UNKNOWN");
        assert_eq!(result["IIS"]["PatchStateZh"], "已安装，生效待确认");
        assert_eq!(
            result["IIS"]["PatchStateEn"],
            "Installed. Activation needs review."
        );
        assert!(
            result["IIS"]["AdviceEn"]
                .as_str()
                .unwrap()
                .contains("event 43")
        );
        assert_eq!(result["Plan"]["CoveredKBs"], "KB5143582");
        assert_eq!(result["Plan"]["MissingKBs"], "");
        assert_eq!(result["RemediationVerdict"]["State"], "REVIEW");
        d["UBR"] = json!(107);
        d["IISUpdates"][0]["Found"] = json!(false);
        d["IISUpdates"][0]["EvidenceKB"] = Value::Null;
        let unknown = decide(&d);
        assert_eq!(unknown["IIS"]["PatchState"], "UNKNOWN");
        assert!(unknown["IIS"]["InstallReadiness"].is_null());
        assert_eq!(unknown["Plan"]["CoveredKBs"], "");
        assert_eq!(unknown["Plan"]["MissingKBs"], "");
        assert!(
            unknown["Plan"]["UnverifiedKBs"]
                .as_str()
                .unwrap()
                .contains("KB5143582")
        );
    }

    #[test]
    fn server_2019_version_prerequisites_do_not_decide_patch_status() {
        let mut d = verified();
        assert!(decide(&d)["IIS"]["InstallReadiness"].is_null());
        d["IISUpdates"][0] =
            json!({"KB":"KB5143582","Found":false,"EvidenceConflict":false,"Incomplete":false});
        for (ubr, ssu, code) in [
            (107, None, "NEEDS_LCU"),
            (107, Some(2110), "NEEDS_LCU"),
            (107, Some(2111), "NEEDS_LCU"),
            (7557, Some(7557), "NEEDS_LCU"),
            (7558, None, "UNKNOWN"),
            (7558, Some(7556), "NEEDS_SSU"),
            (7558, Some(7557), "PREREQS_MET"),
            (9624, Some(9611), "PREREQS_MET"),
        ] {
            d["UBR"] = json!(ubr);
            d["ServicingStackRevision"] = json!(ssu);
            let result = decide(&d);
            assert_eq!(result["IIS"]["InstallReadiness"], code);
            assert_eq!(result["Plan"]["MissingKBs"], "KB5143582");
            assert_eq!(result["IIS"]["PatchState"], "VULNERABLE_UNPATCHED");
            assert_eq!(result["ExitCode"], 1);
            let en = result["IIS"]["AdviceEn"].as_str().unwrap();
            assert!(en.is_ascii() && en.contains("KB5143582"));
            if ubr == 107 {
                assert!(en.find("KB5005112").unwrap() < en.find("KB5062557").unwrap());
                assert_eq!(en.contains("below 17763.2111"), ssu == Some(2110));
                assert_eq!(en.contains("already meets"), ssu == Some(2111));
                assert!(result["Advice"].as_str().unwrap().contains("暂勿直接安装"));
            }
        }
        d["UBR"] = Value::Null;
        assert_eq!(decide(&d)["IIS"]["InstallReadiness"], "UNKNOWN");
        d["UBR"] = json!(9625);
        assert!(decide(&d)["IIS"]["InstallReadiness"].is_null());
        d["UBR"] = json!(107);
        d["IISUpdates"][0]["EvidenceConflict"] = json!(true);
        assert!(decide(&d)["IIS"]["InstallReadiness"].is_null());
        d["IISUpdates"][0]["EvidenceConflict"] = json!(false);
        d["WebServiceInstalled"] = json!(false);
        assert!(decide(&d)["IIS"]["InstallReadiness"].is_null());
    }

    #[test]
    fn server_2022_checks_the_combined_update_only_for_missing_iis_targets() {
        let mut d = verified();
        d["Build"] = json!(20348);
        d["IISBaseline"] = json!({"KBs":["KB5143584"], "Minimum":"10.0.20348.6019"});
        d["IISUpdates"][0] =
            json!({"KB":"KB5143584","Found":false,"EvidenceConflict":false,"Incomplete":false});
        for product in [2, 3] {
            d["ProductType"] = json!(product);
            for (ubr, stack, code) in [
                (3931, None, "NEEDS_LCU"),
                (3931, Some(3920), "NEEDS_LCU"),
                (3932, None, "UNKNOWN"),
                (3932, Some(3919), "NEEDS_SSU"),
                (3932, Some(3920), "PREREQS_MET"),
                (6018, Some(6000), "PREREQS_MET"),
            ] {
                d["UBR"] = json!(ubr);
                d["ServicingStackRevision"] = json!(stack);
                let decision = decide(&d);
                let iis = &decision["IIS"];
                assert_eq!(iis["InstallReadiness"], code);
                assert_eq!(iis["MinimumUBR"], 3932);
                assert_eq!(iis["MinimumSSU"], 3920);
                assert_eq!(iis["PatchState"], "VULNERABLE_UNPATCHED");
                assert_eq!(decision["Plan"]["MissingKBs"], "KB5143584");
                assert_eq!(decision["ExitCode"], 1);
                assert!(decision["Framework"]["InstallReadiness"].is_null());
                let advice = iis["AdviceEn"].as_str().unwrap();
                assert!(advice.is_ascii() && advice.contains("KB5143584"));
                assert_eq!(advice.contains("KB5062572"), ubr < 3932);
                assert_eq!(advice.contains("KB5062793"), ubr < 3932);
                if matches!(code, "NEEDS_SSU" | "UNKNOWN") {
                    assert!(advice.contains("Avoid downgrading"));
                }
            }
        }
        for (key, val) in [
            ("UBR", json!(6019)),
            ("Elevated", json!(false)),
            ("WebServiceInstalled", json!(false)),
            ("ProductType", json!(1)),
        ] {
            let mut excluded = d.clone();
            excluded[key] = val;
            assert!(decide(&excluded)["IIS"]["InstallReadiness"].is_null());
        }
        for flag in ["Found", "EvidenceConflict", "Incomplete"] {
            let mut excluded = d.clone();
            excluded["IISUpdates"][0][flag] = json!(true);
            assert!(decide(&excluded)["IIS"]["InstallReadiness"].is_null());
        }
    }

    #[test]
    fn failed_attempt_guidance_tracks_the_current_package_and_version() {
        let mut d = verified();
        d["Pending"] = json!([]);
        for update in d["Updates"].as_array_mut().unwrap() {
            update["EvidenceKB"] = update["KB"].clone();
            update["EvidenceConflict"] = json!(false);
            update["Incomplete"] = json!(false);
            update["CurrentState"] = json!("INSTALLED");
        }
        d["UBR"] = json!(9624);
        d["IISRestart"] = json!("UNKNOWN");
        d["IISUpdates"] = json!([{"KB":"KB5143582","FailureKB":"KB5143582","Found":false,
            "EvidenceConflict":true,"CurrentState":"UNKNOWN","BootRelation":"CONFLICT",
            "InstallOutcome":"FAILED","Incomplete":false}]);
        let missing = decide(&d);
        assert_eq!(missing["Plan"]["MissingKBs"], "KB5143582");
        assert_eq!(missing["IIS"]["PatchStateZh"], "安装失败，需重新安装");
        assert!(
            missing["IIS"]["AdviceEn"]
                .as_str()
                .unwrap()
                .contains("reinstall")
        );
        assert!(
            !missing["IIS"]["PrerequisiteAdvice"]
                .as_str()
                .unwrap()
                .contains("安装失败")
        );
        d["UBR"] = json!(9625);
        let current = decide(&d);
        assert_eq!(current["Plan"]["MissingKBs"], "");
        assert_eq!(current["Plan"]["UnverifiedKBs"], "KB5143582");
        assert_eq!(
            current["IIS"]["PatchStateZh"],
            "安装失败，后续安装结果待确认"
        );
        let mut d = verified();
        d["IISUpdates"][0]["InstallOutcome"] = json!("RECOVERED");
        d["IISUpdates"][0]["FailureKB"] = json!("KB5143582");
        let ok = decide(&d);
        assert_eq!(ok["IIS"]["PatchState"], "PATCHED");
        assert!(!ok["Advice"].as_str().unwrap().contains("重新安装"));
    }

    #[test]
    fn rollups_reject_invalid_revision_evidence_and_cross_product_targets() {
        for (build, kb, minimum_ubr, minimum_ssu) in [
            (17763, "KB5143582", 7558, 7557),
            (20348, "KB5143584", 3932, 3920),
        ] {
            let mut d = json!({"Build":build,"ProductType":3,"UBR":minimum_ubr,
                "ServicingStackRevision":minimum_ssu});
            let ready = prerequisites(&d, kb).unwrap();
            assert_eq!(ready.code, "PREREQS_MET");
            assert_eq!(ready.minimum_ubr, minimum_ubr);
            assert_eq!(ready.minimum_ssu, minimum_ssu);
            for unrelated in ["KB5137287", "KB5137289", "KB5137290", "KB5143581"] {
                assert!(prerequisites(&d, unrelated).is_none());
            }
            for invalid in [
                Value::Null,
                json!(-1),
                json!(0),
                json!(65536),
                json!("6000"),
            ] {
                d["ServicingStackRevision"] = invalid;
                assert_eq!(prerequisites(&d, kb).unwrap().code, "UNKNOWN");
            }
            d["ServicingStackRevision"] = json!(1);
            for invalid in [
                Value::Null,
                json!(-1),
                json!(u32::MAX as u64 + 1),
                json!("5"),
            ] {
                d["UBR"] = invalid;
                assert_eq!(prerequisites(&d, kb).unwrap().code, "UNKNOWN");
            }
        }
    }

    #[test]
    fn windows_updates_follow_the_web_server_not_request_logs() {
        let mut d = verified();
        d["IISInstalled"] = json!(true);
        d["W3SVC"] = json!("Stopped");
        d["Logs"] = json!([]);
        d["UBR"] = json!(9000);
        d["IISUpdates"][0]["Found"] = json!(false);
        for enabled in [json!(true), json!(false), Value::Null] {
            d["W3CEnabled"] = enabled;
            let decision = decide(&d);
            assert_eq!(decision["IIS"]["PatchState"], "VULNERABLE_UNPATCHED");
            assert_eq!(decision["Plan"]["MissingKBs"], "KB5143582");
            assert_eq!(decision["ExitCode"], 1);
        }
        d["WebServiceInstalled"] = json!(false);
        d["WebRoleInstalled"] = json!(true);
        assert_eq!(iis_scope(&d), "UNKNOWN");
        d["W3CEnabled"] = json!(true);
        assert_eq!(decide(&d)["Plan"]["MissingKBs"], "KB5143582");
        assert_eq!(decide(&d)["ExitCode"], 2);
        d["WebRoleInstalled"] = json!(false);
        assert_eq!(iis_scope(&d), "NOT_APPLICABLE");
        assert_eq!(decide(&d)["IIS"]["Restart"], "NOT_APPLICABLE");
        d["IISInstalled"] = Value::Null;
        assert_eq!(iis_scope(&d), "UNKNOWN");
        let mut d = verified();
        d["WebServerFeatureInstalled"] = json!(false);
        assert_eq!(decide(&d)["ExitCode"], 2);
        d["IISInstalled"] = json!(true);
        d["WebServiceInstalled"] = json!(false);
        d["WebRoleInstalled"] = json!(true);
        d["WebServerFeatureInstalled"] = json!(true);
        d["W3CEnabled"] = json!(false);
        assert_eq!(decide(&d)["IIS"]["PatchState"], "PATCHED");
        assert_eq!(decide(&d)["ExitCode"], 2);
    }

    #[test]
    fn iis_components_only_have_advisory_updates_outside_the_required_plan() {
        let mut d = verified();
        d["IISInstalled"] = json!(true);
        d["WebRoleInstalled"] = json!(false);
        d["WebServiceInstalled"] = json!(false);
        d["IISBaseline"] = Value::Null;
        d["IISUpdates"] = json!([]);
        d["IISMaintenance"] = json!({"KB":"KB5143582","Found":false,"Incomplete":false,"EvidenceConflict":false,"BelowBaseline":true});
        let r = decide(&d);
        assert_eq!(r["ExitCode"], 0);
        assert_eq!(r["IIS"]["PatchState"], "NOT_APPLICABLE");
        assert_eq!(r["IIS"]["PatchStateZh"], "不涉及，建议升级补丁");
        assert_eq!(r["IIS"]["Restart"], "NOT_APPLICABLE");
        assert_eq!(r["IIS"]["ApplicableKBs"], "");
        assert_eq!(r["Plan"]["KBs"], "one, two");
        assert_eq!(r["Plan"]["MissingKBs"], "");
        assert_eq!(r["Advice"], r["IIS"]["Advice"]);
        assert!(r["AdviceEn"].as_str().unwrap().contains("recommended"));
        for (field, val) in [
            ("Found", true),
            ("Incomplete", true),
            ("EvidenceConflict", true),
            ("BelowBaseline", false),
        ] {
            let mut other = d.clone();
            other["IISMaintenance"][field] = json!(val);
            assert_eq!(decide(&other)["IIS"]["PatchStateZh"], "不涉及");
        }
        d["WebRoleInstalled"] = json!(true);
        assert_eq!(decide(&d)["IIS"]["PatchState"], "UNKNOWN");
        assert_ne!(decide(&d)["ExitCode"], 0);
    }

    #[test]
    fn patched_without_web_server_passes_with_audit_gaps_but_not_missing_proof() {
        let mut d = verified();
        d["IISInstalled"] = json!(false);
        d["WebServiceInstalled"] = json!(false);
        d["WebRoleInstalled"] = json!(false);
        d["AspNet"] = json!("未检出 IIS 配置");
        d["GapGuide"] = json!([{"Area":"Sysmon7"},{"Area":"IISLog"},{"Area":"Security4688"}]);
        let decision = decide(&d);
        assert_eq!(decision["PatchState"], "PATCHED");
        assert_eq!(decision["ExitCode"], 0);
        assert_eq!(decision["Risk"], "通过");
        assert_eq!(decision["RiskEn"], "Pass");
        assert!(decision["AdviceEn"].as_str().unwrap().contains("W3SVC"));
        d["IISInstalled"] = json!(true); // management tools only
        assert_eq!(decide(&d)["ExitCode"], 0);
        for (key, value) in [
            ("IISInstalled", Value::Null),
            ("WebServiceInstalled", Value::Null),
            ("WebServiceInstalled", json!(true)),
            ("WebRoleInstalled", Value::Null),
            ("WebRoleInstalled", json!(true)),
            ("Workers", json!([{"State":"FIXED"}])),
            ("Elevated", json!(false)),
            ("Updates", json!([{"KB":"one","Found":true}])),
            ("Disk", json!([{"State":"UNKNOWN"}])),
            ("Restart", json!("UNKNOWN")),
            ("Restart", json!("PENDING")),
            ("GapGuide", json!([{"Area":"Worker"}])),
            ("GapGuide", json!([{"Area":"DLL"}])),
            ("Counts", json!({"WebShell":1})),
        ] {
            let mut uncertain = d.clone();
            uncertain[key] = value;
            assert_eq!(decide(&uncertain)["ExitCode"], 2, "{key}");
        }
        d["Counts"]["Incident"] = json!(1);
        assert_eq!(decide(&d)["ExitCode"], 5);
    }

    #[test]
    fn separates_reboot_from_worker_and_finding_status() {
        let mut d = verified();
        d["Restart"] = json!("PENDING");
        assert_eq!(decide(&d)["PatchState"], "PATCHED_PENDING_RESTART");
        d["Restart"] = json!("VERIFIED");
        d["Workers"] = json!([{"State":"OLD"}]);
        assert_eq!(decide(&d)["PatchState"], "PATCHED_STALE_WORKER");
        assert!(!decide(&d)["Advice"].as_str().unwrap().contains("重启"));
        d["Workers"] = json!([]);
        d["Counts"]["Request"] = json!(1);
        assert_eq!(decide(&d)["PatchState"], "PATCHED");
        assert_eq!(decide(&d)["ExitCode"], 2);
        d["Updates"][1]["Found"] = json!(false);
        assert_eq!(decide(&d)["PatchState"], "UNKNOWN");
        assert!(decide(&d)["AdviceEn"].as_str().unwrap().is_ascii());
    }

    #[test]
    fn confirmed_absence_removes_a_component_but_not_a_finding() {
        let mut d = verified();
        d["FrameworkInstalled"] = json!(false);
        d["Net35Known"] = json!(true);
        d["Net35"] = json!(false);
        d["Net4Installed"] = json!(false);
        d["Baseline"] = Value::Null;
        d["Disk"] = json!([]);
        d["Updates"] = json!([]);
        d["AspNet"] = json!("未检出 IIS 配置");
        d["Workers"] = json!([{"State":"NOT_APPLICABLE"}]);
        let only_iis = decide(&d);
        assert_eq!(only_iis["Framework"]["Restart"], "NOT_APPLICABLE");
        assert_eq!(only_iis["RuntimeState"], "NOT_APPLICABLE");
        assert_eq!(only_iis["Plan"]["KBs"], "KB5143582");
        assert_eq!(only_iis["Plan"]["CoveredKBs"], "KB5143582");
        assert_eq!(only_iis["Plan"]["MissingCount"], 0);
        assert_eq!(only_iis["ExitCode"], 0);
        d["Workers"] = json!([]);
        for key in ["WebServiceInstalled", "WebRoleInstalled", "IISInstalled"] {
            d[key] = json!(false);
        }
        let absent = decide(&d);
        assert_eq!(absent["ComponentState"], "NOT_APPLICABLE");
        for cve in ["Framework", "IIS"] {
            assert_eq!(absent[cve]["PatchState"], "NOT_APPLICABLE");
            assert_eq!(absent[cve]["ApplicableKBs"], "");
            assert_eq!(absent[cve]["EvidenceKBs"], "");
            assert_eq!(absent[cve]["Minimum"], "");
        }
        assert_eq!(absent["Plan"]["Count"], 0);
        assert_eq!(absent["Plan"]["MissingCount"], 0);
        assert_eq!(absent["Plan"]["CoveredKBs"], "");
        assert_eq!(absent["ExitCode"], 0);
        d["Counts"]["Process"] = json!(1);
        assert_eq!(decide(&d)["ExitCode"], 2);
        d["Counts"]["Incident"] = json!(1);
        assert_eq!(decide(&d)["ExitCode"], 5);
        d["Counts"] = json!({});
        d["Net4Installed"] = Value::Null;
        let unknown = decide(&d);
        assert_eq!(unknown["Framework"]["PatchState"], "UNKNOWN");
        assert!(unknown["Plan"]["Count"].is_null());
        assert!(unknown["Plan"]["MissingCount"].is_null());
        assert_eq!(unknown["ExitCode"], 2);
    }

    #[test]
    fn windows_14393_rollups_require_both_the_lcu_and_the_product_stack() {
        let mut d = verified();
        d["Build"] = json!(14393);
        d["IISBaseline"] = json!({"KBs":["KB5143581"],"Minimum":"10.0.14393.9784"});
        d["IISUpdates"] =
            json!([{"KB":"KB5143581","Found":false,"Incomplete":false,"EvidenceConflict":false}]);
        d["Baseline"]["KBs"] = json!(["KB5134786"]);
        d["Updates"] =
            json!([{"KB":"KB5134786","Found":false,"Incomplete":false,"EvidenceConflict":false}]);
        d["Disk"][1]["State"] = json!("OLD");
        for (product, floor) in [(3, 7692), (2, 7692), (1, 9503)] {
            d["ProductType"] = json!(product);
            for (ubr, ssu, expected) in [
                (Some(8245), None, "NEEDS_LCU"),
                (Some(8245), Some(9773), "NEEDS_LCU"),
                (Some(8246), Some(floor - 1), "NEEDS_SSU"),
                (Some(8246), Some(floor), "SSU_RECOMMENDED"),
                (Some(8246), Some(9772), "SSU_RECOMMENDED"),
                (Some(8246), Some(9773), "PREREQS_MET"),
                (Some(9000), Some(9774), "PREREQS_MET"),
                (Some(9000), None, "UNKNOWN"),
                (None, Some(9773), "UNKNOWN"),
            ] {
                d["UBR"] = json!(ubr);
                d["ServicingStackRevision"] = json!(ssu);
                let decision = decide(&d);
                for area in ["IIS", "Framework"] {
                    let result = &decision[area];
                    assert_eq!(
                        result["InstallReadiness"], expected,
                        "{area} {product} {ubr:?} {ssu:?}"
                    );
                    assert_eq!(result["MinimumUBR"], 8246);
                    assert_eq!(result["MinimumSSU"], floor);
                    let text = result["AdviceEn"].as_str().unwrap();
                    assert!(text.is_ascii() && text.contains("14393.8246"));
                    assert_eq!(text.contains("14393.8232"), expected == "NEEDS_LCU");
                    assert_eq!(text.contains("KB5062799"), expected == "NEEDS_LCU");
                    if expected == "NEEDS_SSU" || expected == "SSU_RECOMMENDED" {
                        assert!(text.contains(&format!("14393.{floor}")));
                    }
                    if expected == "NEEDS_LCU" {
                        assert!(text.contains("KB5062560") && text.contains("KB5134638"));
                    }
                }
                if ubr.is_some() {
                    assert_eq!(decision["Plan"]["MissingKBs"], "KB5143581");
                    assert_eq!(decision["IIS"]["PatchState"], "VULNERABLE_UNPATCHED");
                }
            }
        }
        d["UBR"] = json!(9784);
        d["IISUpdates"] = json!([{"KB":"KB5143581","Found":true,"CurrentState":"INSTALLED",
            "EvidenceKB":"KB5143581","Incomplete":false,"EvidenceConflict":false,"BootRelation":"AFTER_BOOT"}]);
        d["IISRestart"] = json!("PENDING");
        d["Updates"][0]["Found"] = json!(true);
        d["Disk"][1]["State"] = json!("FIXED");
        d["Restart"] = json!("PENDING");
        let pending = decide(&d);
        for area in ["IIS", "Framework"] {
            assert!(pending[area]["InstallReadiness"].is_null());
            assert_eq!(pending[area]["PatchState"], "PATCHED_PENDING_RESTART");
        }
    }

    #[test]
    fn missing_packages_need_matching_old_versions_and_complete_installation_evidence() {
        let mut d = verified();
        d["Build"] = json!(14393);
        d["Baseline"]["KBs"] = json!(["KB5137295", "KB5134786"]);
        d["Updates"] = json!([
            {"KB":"KB5137295","Found":false,"Incomplete":false,"EvidenceConflict":false},
            {"KB":"KB5134786","Found":false,"Incomplete":false,"EvidenceConflict":false}
        ]);
        d["Disk"][1]["State"] = json!("OLD");
        for k in ["WebServiceInstalled", "WebRoleInstalled", "IISInstalled"] {
            d[k] = json!(false);
        }
        let only_net = decide(&d);
        assert_eq!(only_net["Framework"]["InstallReadiness"], "UNKNOWN");
        assert!(only_net["IIS"]["InstallReadiness"].is_null());
        assert_eq!(only_net["Plan"]["KBs"], "KB5137295, KB5134786");
        assert_eq!(only_net["Plan"]["MissingKBs"], "KB5134786");
        assert_eq!(only_net["Plan"]["UnverifiedKBs"], "KB5137295");
        assert!(only_net["Plan"]["MissingCount"].is_null());
        d["Updates"][1]["BootRelation"] = json!("START_ONLY");
        let waiting = decide(&d);
        assert!(waiting["Framework"]["InstallReadiness"].is_null());
        assert_eq!(waiting["Plan"]["MissingKBs"], "");
        d["Updates"][1]["BootRelation"] = Value::Null;
        d["Updates"][1]["Incomplete"] = json!(true);
        assert_eq!(decide(&d)["Plan"]["MissingKBs"], "");
        assert!(decide(&d)["Framework"]["InstallReadiness"].is_null());
        d["Updates"][1]["Incomplete"] = json!(false);
        d["Disk"][0]["State"] = json!("OLD");
        d["Disk"][1]["State"] = json!("FIXED");
        assert!(decide(&d)["Framework"]["InstallReadiness"].is_null());
        d["Disk"][1]["State"] = json!("OLD");
        d["WebServiceInstalled"] = json!(true);
        d["IISBaseline"] = json!({"KBs":["KB5143581"],"Minimum":"10.0.14393.9784"});
        d["IISUpdates"] =
            json!([{"KB":"KB5143581","Found":false,"Incomplete":false,"EvidenceConflict":false}]);
        let both = decide(&d);
        assert_eq!(both["Plan"]["KBs"], "KB5137295, KB5143581");
        assert_eq!(both["Plan"]["MissingKBs"], "KB5137295, KB5143581");
        assert_eq!(both["Plan"]["MissingCount"], 2);
        d["IISUpdates"][0]["EvidenceConflict"] = json!(true);
        let conflict = decide(&d);
        assert!(conflict["IIS"]["InstallReadiness"].is_null());
        assert_eq!(conflict["Plan"]["MissingKBs"], "KB5137295");
        assert_eq!(conflict["Plan"]["UnverifiedKBs"], "KB5143581");
        assert!(conflict["Plan"]["MissingCount"].is_null());
    }
}
