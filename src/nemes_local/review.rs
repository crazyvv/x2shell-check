//! Project evidence into an operator plan. Imported history never enters the decision engine.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{fs::File, io::Read, path::Path};

fn words(v: &Value) -> impl Iterator<Item = &str> {
    v.as_str()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
}

// Keep the installation gate distinct from the version that fixes the CVE.
// Unreadable values must not look like a known zero or a passing prerequisite.
pub(super) fn readiness_summary(data: &Value, check: &Value) -> [String; 2] {
    let (Some(build), Some(min_ubr), Some(min_ssu), Some(_)) = (
        data["Build"].as_u64(),
        check["MinimumUBR"].as_u64(),
        check["MinimumSSU"].as_u64(),
        check["InstallReadiness"].as_str(),
    ) else {
        return Default::default();
    };
    let (ubr, ssu) = super::decision::prerequisite_versions(data);
    let version = |revision: Option<u64>, missing: &str| {
        revision.map_or_else(|| missing.to_owned(), |v| format!("{build}.{v}"))
    };
    [
        format!(
            "本机 Windows {}，SSU {}。最低要求 Windows {build}.{min_ubr}，SSU {build}.{min_ssu}。",
            version(ubr, "未核实"),
            version(ssu, "未核实")
        ),
        format!(
            "Current Windows {}, SSU {}. Minimum Windows {build}.{min_ubr}, SSU {build}.{min_ssu}.",
            version(ubr, "unverified"),
            version(ssu, "unverified")
        ),
    ]
}

// An installed KB can cover more than one component. Keep its activation
// independent of unrelated patches and of the incident investigation.
fn activation(states: &[&Value]) -> Option<&'static str> {
    if states.iter().any(|s| **s == "PATCHED_PENDING_RESTART") {
        Some("PENDING")
    } else if states.iter().any(|s| **s == "UNKNOWN") {
        Some("REVIEW")
    } else if !states.is_empty() && states.iter().all(|s| **s == "PATCHED") {
        Some("VERIFIED")
    } else {
        None
    }
}

// Use the same package as Decision.Plan. On an HTTP.sys-only host the update
// is indexed by its original KB, even when a later cumulative package failed.
// A different, older fix included in an IIS rollup cannot fail that rollup.
pub(super) fn target_update<'a>(data: &'a Value, kb: &str) -> &'a Value {
    let d = &data["Decision"];
    let wanted = if d["HttpSys"]["TargetKB"] == kb && d["IIS"]["ApplicableKBs"] != kb {
        d["HttpSys"]["ApplicableKBs"].as_str().unwrap_or(kb)
    } else {
        kb
    };
    ["Updates", "IISUpdates", "HttpSysUpdates"]
        .iter()
        .flat_map(|k| data[*k].as_array().into_iter().flatten())
        .find(|u| u["KB"] == wanted)
        .unwrap_or(&Value::Null)
}

pub(super) fn unresolved(update: &Value) -> bool {
    matches!(
        update["InstallOutcome"].as_str(),
        Some("FAILED" | "FAILED_REVIEW" | "ROLLED_BACK")
    )
}

// Only confirmed missing targets can receive a direct reinstall instruction.
// An old registration or an adequate build needs verification first.
pub(super) fn install_issue(
    update: &Value,
    kb: &str,
    missing: bool,
    pending: bool,
) -> Option<[String; 2]> {
    if !unresolved(update) {
        if update["BootRelation"] == "START_ONLY" {
            if update["FailureId"].is_number() {
                return Some([
                    "此前安装失败，本轮重试尚未确认完成。请先核实结果，避免重复安装。".into(),
                    "An earlier installation failed. Verify that the retry finished before attempting another installation.".into(),
                ]);
            }
            if update["Found"] != true {
                return Some([
                    "安装已开始，尚未确认完成。请先核实本轮结果，避免重复安装。".into(),
                    "Installation started. Verify completion before retrying.".into(),
                ]);
            }
        }
        return None;
    }
    let actual = update["FailureKB"]
        .as_str()
        .filter(|s| !s.is_empty() && *s != kb);
    let label = actual.map_or_else(String::new, |s| format!("{s} "));
    let removed = update["InstallOutcome"] == "ROLLED_BACK";
    let (zh, en) = if removed {
        ("补丁已卸载。", "Update uninstalled.")
    } else if update["Found"] == true {
        (
            "安装失败，但已有安装登记。",
            "Installation failed despite an existing registration.",
        )
    } else if update["InstallOutcome"] == "FAILED" {
        (
            "安装失败，未查到安装登记。",
            "Installation failed. No current registration found.",
        )
    } else {
        ("安装失败。", "Installation failed.")
    };
    let (wait_zh, wait_en) = if pending {
        (
            "系统待重启，请先整机重启并复扫。",
            " A restart is pending. Reboot and rescan first.",
        )
    } else {
        ("", "")
    };
    let (action_zh, action_en) = if removed {
        (
            "请核实卸载原因。若仍缺少且适用，需重新安装。",
            "Verify why it was removed. Reinstall only if still missing and applicable.",
        )
    } else if missing && update["InstallOutcome"] == "FAILED" {
        (
            "排查失败原因并满足前置条件后，若仍缺少且适用，需重新安装。",
            "Resolve the failure and meet the prerequisites, then reinstall if still missing and applicable.",
        )
    } else {
        (
            "请先核实当前安装状态。若确认未安装成功且仍适用，需重新安装。",
            "Verify the current installation status. Only reinstall if the update is confirmed unsuccessful and still applicable.",
        )
    };
    Some([
        format!("{label}{zh}{wait_zh}{action_zh}"),
        format!("{label}{en}{wait_en} {action_en}"),
    ])
}

pub(super) fn add_remediation(data: &mut Value) {
    let d = &data["Decision"];
    let p = &d["Plan"];
    let mut lines = Vec::new();
    for kb in words(&p["KBs"]) {
        let merged = kb == "KB5143581"
            && data["Build"] == 14393
            && words(&d["Framework"]["ApplicableKBs"]).any(|k| k == "KB5134786");
        let mut parts = Vec::new();
        let mut states = Vec::new();
        if merged || words(&d["Framework"]["ApplicableKBs"]).any(|k| k == kb) {
            states.push(&d["Framework"]["PatchState"]);
            let split = words(&d["Framework"]["ApplicableKBs"]).count() > 1;
            if data["Net35"] == true
                && (!split || matches!(kb, "KB5143581" | "KB5134786" | "KB5138063"))
            {
                parts.push(".NET 3.5");
            }
            if data["Net4Installed"] == true && (!split || matches!(kb, "KB5137295" | "KB5137297"))
            {
                parts.push(".NET 4.x");
            }
        }
        if words(&d["IIS"]["ApplicableKBs"]).any(|k| k == kb) {
            parts.push("Windows IIS");
            states.push(&d["IIS"]["PatchState"]);
        }
        let http = d["HttpSys"]["TargetKB"] == kb;
        if http {
            parts.push("Windows HTTP.sys");
            states.push(&d["HttpSys"]["PatchState"]);
        }
        let includes = if merged {
            "KB5134786"
        } else if http && d["HttpSys"]["ApplicableKBs"] != kb {
            d["HttpSys"]["ApplicableKBs"].as_str().unwrap_or_default()
        } else {
            ""
        };
        let update = target_update(data, kb);
        let evidence = update["EvidenceKB"]
            .as_str()
            .filter(|v| update["Found"] == true && !v.is_empty());
        let active = evidence.and_then(|_| activation(&states));
        let (state, zh, en) = if words(&p["MissingKBs"]).any(|k| k == kb) {
            if update["Found"] == false {
                (
                    "MISSING",
                    "未安装，需补装",
                    "Not installed. Installation required",
                )
            } else {
                ("MISSING", "需补装", "Missing")
            }
        } else if words(&p["UnverifiedKBs"]).any(|k| k == kb) {
            let (zh, en) = if evidence.is_some() {
                (
                    "已有安装登记，安装结果待核实。",
                    "Registered. Verify the installation result.",
                )
            } else if update["Incomplete"] == true || update["EvidenceConflict"] == true {
                (
                    "证据不足或有冲突，安装状态待核实。",
                    "Incomplete or conflicting evidence. Verify installation status.",
                )
            } else if update["Found"] == false {
                (
                    "未查到安装登记，请核实安装状态和适用性。",
                    "No registration found. Verify installation status and applicability.",
                )
            } else {
                ("待核实", "Review")
            };
            ("REVIEW", zh, en)
        } else if active == Some("PENDING") {
            (
                "REGISTERED",
                "已安装，待重启",
                "Installed. Restart required.",
            )
        } else if active == Some("REVIEW")
            && update["Precision"] == "Day"
            && matches!(
                update["BootRelation"].as_str(),
                Some("SAME_DAY" | "DATE_AFTER_BOOT" | "TIME_UNKNOWN")
            )
        {
            (
                "REGISTERED",
                "已安装，仅有登记日期，生效待确认",
                "Installed. Only the registration date is known. Verify activation.",
            )
        } else if active == Some("REVIEW") {
            (
                "REGISTERED",
                "已安装，生效待确认",
                "Installed. Activation needs review.",
            )
        } else if http && active == Some("VERIFIED") {
            (
                "REGISTERED",
                d["HttpSys"]["Advice"].as_str().unwrap_or("已核实"),
                d["HttpSys"]["AdviceEn"].as_str().unwrap_or("Verified"),
            )
        } else if active == Some("VERIFIED") {
            ("REGISTERED", "已安装，已核实生效", "Installed and verified")
        } else {
            (
                "REGISTERED",
                "已登记，另核对生效状态",
                "Registered. Check activation separately",
            )
        };
        let pending = super::installation::reboot_pending(data) || active == Some("PENDING");
        let [mut zh, mut en] = install_issue(update, kb, state == "MISSING", pending)
            .unwrap_or_else(|| [zh.to_owned(), en.to_owned()]);
        if update["InstallOutcome"] == "RECOVERED" {
            zh = format!("此前安装失败，后续已恢复。{zh}");
            en = format!("Installation recovered after an earlier failure. {en}");
        }
        let combined = &d["CombinedUpdate"];
        if state == "MISSING" && combined["KB"] == kb {
            zh = format!(
                "{}。{}",
                zh.trim_end_matches('。'),
                combined["Zh"].as_str().unwrap_or_default()
            );
            en = format!(
                "{}. {}",
                en.trim_end_matches('.'),
                combined["En"].as_str().unwrap_or_default()
            );
        }
        // The legacy Framework fix can be standalone or folded into the IIS
        // rollup. Do not apply its Windows prerequisites to the separate 4.8 KB.
        let guidance = match kb {
            _ if http && !d["IIS"]["InstallReadiness"].is_string() => &d["HttpSys"],
            "KB5143581" | "KB5143582" | "KB5143584" => &d["IIS"],
            "KB5134786" => &d["Framework"],
            _ => &Value::Null,
        };
        if guidance["InstallReadiness"].is_string() {
            let [versions_zh, versions_en] = readiness_summary(data, guidance);
            // Per-CVE advice may also describe failures for other .NET targets.
            let advice = guidance["PrerequisiteAdvice"]
                .as_str()
                .or_else(|| guidance["Advice"].as_str())
                .unwrap_or_default();
            let advice_en = guidance["PrerequisiteAdviceEn"]
                .as_str()
                .or_else(|| guidance["AdviceEn"].as_str())
                .unwrap_or_default();
            let space = if versions_en.is_empty() { "" } else { " " };
            zh = format!("{}。{versions_zh}{advice}", zh.trim_end_matches('。'));
            en = format!(
                "{}. {versions_en}{space}{advice_en}",
                en.trim_end_matches('.')
            );
        }
        let active = active.filter(|_| state == "REGISTERED");
        let mut row = json!({"KB":kb,"Prerequisite":false,"Recommended":false,"Components":parts.join(" + "),
            "State":state,"StatusZh":zh,"StatusEn":en,"EvidenceKB":evidence,"Includes":includes,"Activation":active});
        if update["InstallOutcome"].is_string() {
            row["InstallOutcome"] = update["InstallOutcome"].clone();
            if update["FailureKB"].is_string() {
                row["FailureKB"] = update["FailureKB"].clone();
            }
        }
        lines.push(row);
    }
    data["Remediation"] = json!(lines);
}

fn prerequisite(item: &Value, kb: &str) -> Value {
    let component = match kb {
        "KB5005112" | "KB5134638" => "SSU",
        "KB5043080" => "Checkpoint",
        _ => "LCU",
    };
    let recommended = item["Recommended"] == true;
    let (role, english) = if recommended {
        ("建议前置", "Recommended prerequisite")
    } else {
        ("必需前置", "Required prerequisite")
    };
    let (state, zh, en) = match item["State"].as_str() {
        Some("INSTALLED") => ("REGISTERED", "已满足", "Satisfied"),
        Some("PENDING") => ("PENDING", "待重启", "Pending restart"),
        Some("BLOCKED") => (
            "MISSING",
            "需补装，先处理上游前置条件",
            "Missing. Resolve earlier prerequisites first",
        ),
        s if super::installation::staging(s) => {
            if recommended {
                ("MISSING", "未安装，可选", "Not installed (optional)")
            } else {
                ("MISSING", "需补装", "Missing")
            }
        }
        _ => ("REVIEW", "待核实", "Review"),
    };
    // A newer active version may satisfy an SSU/LCU without an exact KB registration.
    json!({"KB":kb, "Components":component, "Prerequisite":true, "Recommended":recommended,
        "State":state, "EvidenceKB":null, "Includes":"",
        "StatusZh":format!("{role} {zh}"), "StatusEn":format!("{english} {en}")})
}

// Keep prerequisite actions separate from the CVE target count. A focused
// download only refreshes its own chain, including already satisfied rows.
pub(super) fn update_prerequisites(data: &mut Value, items: &[Value], single: bool) {
    let Some(rows) = data["Remediation"].as_array_mut() else {
        return;
    };
    let mut previous = rows
        .extract_if(.., |r| r["Prerequisite"] == true)
        .collect::<Vec<_>>();
    let mut updated = Vec::new();
    for item in items.iter().filter(|i| i["Prerequisite"] == true) {
        let Some(kb) = item["ForKB"].as_str().filter(|kb| !kb.is_empty()) else {
            continue;
        };
        if updated.iter().any(|r: &Value| r["KB"] == kb) {
            continue;
        }
        let mut row = prerequisite(item, kb);
        if let Some(pos) = previous.iter().position(|r| r["KB"] == kb) {
            let old = previous.remove(pos);
            if single {
                updated.extend(previous.drain(..pos));
            }
            if row["State"] == "MISSING" && old["CachedPackage"].is_object() {
                row["CachedPackage"] = old["CachedPackage"].clone();
            }
        }
        updated.push(row);
    }
    if single {
        updated.extend(previous);
    }
    rows.splice(..0, updated);
}

pub(crate) fn compare_report(data: &Value, path: &Path) -> Result<Value> {
    let path = super::safe_path(path, false)?;
    ensure!(
        path.is_file()
            && path
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("json")),
        "请选择本机 JSON 文件 / Choose a local JSON file"
    );
    const MAX: u64 = 16 * 1024 * 1024;
    let mut bytes = Vec::new();
    File::open(path)?.take(MAX + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX,
        "报告超过 16 MiB / Report exceeds 16 MiB"
    );
    let prior: Value =
        serde_json::from_slice(bytes.strip_prefix(&[239, 187, 191]).unwrap_or(&bytes))
            .map_err(|_| anyhow::anyhow!("报告不是有效的 JSON / Invalid report JSON"))?;
    diff(data, &prior)
}

fn diff(data: &Value, prior: &Value) -> Result<Value> {
    let host = data["Host"].as_str().unwrap_or_default();
    ensure!(
        !host.trim().is_empty()
            && !host.eq_ignore_ascii_case("localhost")
            && prior["Host"]
                .as_str()
                .is_some_and(|p| p.eq_ignore_ascii_case(host)),
        "主机名不同或不可核实 / Host names differ or cannot be verified"
    );
    let stamp = |r: &Value| -> Result<_> {
        chrono::DateTime::parse_from_rfc3339(r["StartUtc"].as_str().unwrap_or_default())
            .ok()
            .context("报告时间无效 / Invalid report timestamp")
    };
    let time = stamp(prior)?;
    ensure!(
        time < stamp(data)?,
        "请选择较早的报告 / Select an earlier report"
    );
    for key in ["IIS", "Framework", "HttpSys"] {
        let d = &prior["Decision"][key];
        if key == "HttpSys" && d.is_null() {
            continue; // v2.8.x has no HTTP.sys verdict. Show UNKNOWN for it.
        }
        ensure!(
            d["CVE"] == data["Decision"][key]["CVE"]
                && d["CVE"].is_string()
                && d["PatchState"].is_string(),
            "请选择兼容的自查报告 / Select a compatible assessment"
        );
    }
    // Allow-list scalar data. Never copy server URLs, paths, advice or command text.
    let mut out = vec![];
    for (zh, en, path) in [
        ("工具版本", "Tool version", "/ToolVersion"),
        ("基线日期", "Baseline", "/BaselineDate"),
        ("扫描模式", "Scan mode", "/CheckMode"),
        ("回溯天数", "Days", "/Days"),
        ("系统内部版本", "Build", "/Build"),
        ("系统修订号", "UBR", "/UBR"),
        ("综合退出码", "Overall exit code", "/Decision/ExitCode"),
        (
            "142748 补丁",
            "142748 patch",
            "/Decision/Framework/PatchState",
        ),
        (
            "142748 重启",
            "142748 reboot",
            "/Decision/Framework/Restart",
        ),
        (
            "142748 线索",
            "142748 indicators",
            "/Decision/Framework/IncidentState",
        ),
        ("105519 补丁", "105519 patch", "/Decision/IIS/PatchState"),
        ("105519 重启", "105519 reboot", "/Decision/IIS/Restart"),
        (
            "105519 线索",
            "105519 indicators",
            "/Decision/IIS/IncidentState",
        ),
        (
            "145705 补丁",
            "145705 patch",
            "/Decision/HttpSys/PatchState",
        ),
        ("145705 重启", "145705 reboot", "/Decision/HttpSys/Restart"),
        (
            "145705 线索",
            "145705 indicators",
            "/Decision/HttpSys/IncidentState",
        ),
        (
            "缺失补丁数",
            "Missing packages",
            "/Decision/Plan/MissingCount",
        ),
        ("缺失补丁", "Missing KBs", "/Decision/Plan/MissingKBs"),
        (
            "待核实补丁",
            "Unverified KBs",
            "/Decision/Plan/UnverifiedKBs",
        ),
        ("可疑请求", "Requests", "/Counts/Request"),
        ("可疑脚本", "Web shells", "/Counts/WebShell"),
        ("异常进程", "Processes", "/Counts/Process"),
        ("审计覆盖", "Coverage", "/Decision/CoverageState"),
    ] {
        let val = |r: &Value| -> String {
            match r.pointer(path) {
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::String(s))
                    if s.len() <= 192
                        && s.chars()
                            .all(|c| c.is_ascii_alphanumeric() || " _.,-".contains(c)) =>
                {
                    if s.is_empty() {
                        "—".into()
                    } else {
                        s.clone()
                    }
                }
                _ => "UNKNOWN".into(),
            }
        };
        let before = val(prior);
        let after = val(data);
        out.push(json!({"MetricZh":zh,"MetricEn":en,"Before":before,"After":after,"Changed":before!=after}));
    }
    Ok(json!({"PreviousUtc":time.to_utc().to_rfc3339(),"Rows":out}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn example() -> Value {
        json!({"Host":"SERV","StartUtc":"2026-12-14T00:00:00Z","Build":14393,"Net35":true,"Net4Installed":true,
            "Decision":{"Framework":{"CVE":"CVE-2026-142748","PatchState":"UNKNOWN","ApplicableKBs":"KB5134786,KB5137295"},
            "IIS":{"CVE":"CVE-2026-105519","PatchState":"UNKNOWN","ApplicableKBs":"KB5143581"},
            "Plan":{"KBs":"KB5137295, KB5143581","UnverifiedKBs":"KB5143581","MissingKBs":"KB5137295"}}})
    }
    #[test]
    fn merge_leaves_48_separate() {
        let mut d = example();
        d["Decision"]["IIS"]["InstallReadiness"] = json!("NEEDS_LCU");
        d["Decision"]["IIS"]["Advice"] = json!("先安装 KB5062560");
        d["Decision"]["IIS"]["AdviceEn"] = json!("Install KB5062560 first");
        add_remediation(&mut d);
        assert_eq!(d["Remediation"][0]["Components"], ".NET 4.x");
        assert_eq!(d["Remediation"][0]["StatusEn"], "Missing");
        assert_eq!(d["Remediation"][1]["Components"], ".NET 3.5 + Windows IIS");
        assert_eq!(d["Remediation"][1]["State"], "REVIEW");
        assert_eq!(d["Remediation"][1]["StatusZh"], "待核实。先安装 KB5062560");
        d["Decision"]["Plan"]["KBs"] = json!("KB5137295, KB5134786");
        d["Decision"]["Plan"]["MissingKBs"] = json!("KB5137295, KB5134786");
        d["Decision"]["IIS"] = Value::Null;
        d["Decision"]["Framework"]["InstallReadiness"] = json!("NEEDS_SSU");
        d["Decision"]["Framework"]["AdviceEn"] = json!("Install SSU first");
        add_remediation(&mut d);
        assert_eq!(d["Remediation"][0]["StatusEn"], "Missing");
        assert_eq!(
            d["Remediation"][1]["StatusEn"],
            "Missing. Install SSU first"
        );
    }
    #[test]
    fn activation_is_local_to_the_installed_update() {
        let mut d = json!({
            "Updates":[{"KB":"KB5137290","Found":true,"EvidenceKB":"KB5137290"}],
            "HttpSysUpdates":[{"KB":"KB5134640","Found":true,"EvidenceKB":"KB5143582"}],
            "Decision":{
                "Framework":{"PatchState":"PATCHED","ApplicableKBs":"KB5137290"},
                "IIS":{"PatchState":"NOT_APPLICABLE","ApplicableKBs":""},
                "HttpSys":{"PatchState":"UNKNOWN","ApplicableKBs":"KB5134640","TargetKB":"KB5143582"},
                "Plan":{"KBs":"KB5137290, KB5143582","CoveredKBs":"KB5137290, KB5143582"}
            }
        });
        add_remediation(&mut d);
        assert_eq!(d["Remediation"][0]["StatusZh"], "已安装，已核实生效");
        assert_eq!(d["Remediation"][0]["Activation"], "VERIFIED");
        let row = &d["Remediation"][1];
        assert_eq!(row["State"], "REGISTERED");
        assert_eq!(row["EvidenceKB"], "KB5143582");
        assert_eq!(row["Includes"], "KB5134640");
        assert_eq!(row["StatusZh"], "已安装，生效待确认");
        assert_eq!(row["Activation"], "REVIEW");
        d["Decision"]["HttpSys"]["PatchState"] = json!("PATCHED_PENDING_RESTART");
        add_remediation(&mut d);
        assert_eq!(d["Remediation"][1]["Activation"], "PENDING");
        d["Decision"]["Plan"]["UnverifiedKBs"] = json!("KB5143582");
        add_remediation(&mut d);
        assert_eq!(d["Remediation"][1]["State"], "REVIEW");
        assert!(d["Remediation"][1]["Activation"].is_null());
    }

    #[test]
    fn failed_update_status_follows_the_actual_package() {
        let mut d = json!({
            "Build":20348,"Pending":["CBS"],"Net4Installed":true,
            "Updates":[{"KB":"KB5137284","Found":true,"EvidenceKB":"KB5137284"}],
            "IISUpdates":[{"KB":"KB5143584","Found":true,"EvidenceKB":"KB5143584",
                "InstallOutcome":"FAILED_REVIEW","FailureKB":"KB5143584"}],
            "HttpSysUpdates":[{"KB":"KB5133464","Found":true,"EvidenceKB":"KB5143584",
                "InstallOutcome":"FAILED_REVIEW","FailureKB":"KB5143584"}],
            "Decision":{
                "Framework":{"ApplicableKBs":"KB5137284","PatchState":"PATCHED"},
                "IIS":{"ApplicableKBs":"KB5143584","PatchState":"UNKNOWN"},
                "HttpSys":{"TargetKB":"KB5143584","ApplicableKBs":"KB5133464","PatchState":"UNKNOWN"},
                "Plan":{"KBs":"KB5137284, KB5143584","UnverifiedKBs":"KB5143584"}
            }
        });
        add_remediation(&mut d);
        assert_eq!(d["Remediation"].as_array().unwrap().len(), 2);
        assert!(d["Remediation"][0].get("InstallOutcome").is_none());
        assert_eq!(d["Remediation"][0]["Activation"], "VERIFIED");
        let row = &d["Remediation"][1];
        assert_eq!(row["State"], "REVIEW");
        assert_eq!(row["InstallOutcome"], "FAILED_REVIEW");
        assert_eq!(row["Components"], "Windows IIS + Windows HTTP.sys");
        assert_eq!(row["Includes"], "KB5133464");
        assert_eq!(row["EvidenceKB"], "KB5143584");
        for word in ["安装失败", "已有安装登记", "待重启", "核实", "需重新安装"]
        {
            assert!(row["StatusZh"].as_str().unwrap().contains(word));
        }
        assert!(
            row["StatusEn"]
                .as_str()
                .unwrap()
                .contains("Only reinstall if")
        );
        d["Decision"]["IIS"] = Value::Null;
        d["IISUpdates"] = json!([]);
        d["HttpSysUpdates"][0]["FailureKB"] = json!("KB5133464");
        add_remediation(&mut d);
        assert_eq!(d["Remediation"][1]["FailureKB"], "KB5133464");
        assert!(
            d["Remediation"][1]["StatusZh"]
                .as_str()
                .unwrap()
                .starts_with("KB5133464 安装失败")
        );
        d["HttpSysUpdates"][0]["InstallOutcome"] = json!("RECOVERED");
        d["Decision"]["Plan"]["UnverifiedKBs"] = json!("");
        d["Decision"]["HttpSys"]["PatchState"] = json!("PATCHED_PENDING_RESTART");
        add_remediation(&mut d);
        let row = &d["Remediation"][1];
        assert_eq!(row["Activation"], "PENDING");
        assert!(
            row["StatusZh"]
                .as_str()
                .unwrap()
                .contains("已恢复。已安装，待重启")
        );
        assert!(!row["StatusEn"].as_str().unwrap().contains("reinstall"));
    }

    #[test]
    fn incomplete_retry_and_date_only_records_do_not_claim_failure() {
        let mut d = example();
        d["IISUpdates"] = json!([{"KB":"KB5143581","Found":false,"BootRelation":"START_ONLY"}]);
        d["Updates"] = json!([{"KB":"KB5137295","Found":false,"InstallOutcome":"FAILED",
            "FailureKB":"KB5137295"}]);
        add_remediation(&mut d);
        assert!(
            d["Remediation"][0]["StatusZh"]
                .as_str()
                .unwrap()
                .contains("需重新安装")
        );
        let row = &d["Remediation"][1];
        assert_eq!(row["State"], "REVIEW");
        assert!(
            row["StatusEn"]
                .as_str()
                .unwrap()
                .contains("Installation started")
        );
        assert!(row.get("InstallOutcome").is_none());
        d["IISUpdates"] = json!([{"KB":"KB5143581","Found":true,"EvidenceKB":"KB5143581",
            "Precision":"Day","BootRelation":"SAME_DAY"}]);
        d["Decision"]["Plan"]["UnverifiedKBs"] = json!("");
        add_remediation(&mut d);
        assert!(
            d["Remediation"][1]["StatusZh"]
                .as_str()
                .unwrap()
                .contains("仅有登记日期")
        );
        assert_eq!(d["Remediation"][1]["Activation"], "REVIEW");
    }
    #[test]
    fn prerequisite_actions_follow_inventory_and_keep_independent_cached_rows() {
        let mut d = example();
        add_remediation(&mut d);
        let targets = d["Remediation"].clone();
        let plan = d["Decision"]["Plan"].clone();
        let ssu =
            json!({"ForKB":"KB5134638","Prerequisite":true,"Recommended":true,"State":"CACHED"});
        let mut lcu = json!({"ForKB":"KB5062560","Prerequisite":true,"State":"PLANNED"});
        update_prerequisites(&mut d, &[ssu.clone(), lcu.clone(), ssu], false);
        assert_eq!(
            d["Remediation"][0]["StatusEn"],
            "Recommended prerequisite Not installed (optional)"
        );
        assert_eq!(d["Remediation"][1]["StatusZh"], "必需前置 需补装");
        d["Remediation"][0]["CachedPackage"] = json!({"State":"CACHED"});
        for (item, state) in [
            ("FAILED", "MISSING"),
            ("PENDING", "PENDING"),
            ("REVIEW", "REVIEW"),
            ("UNSUPPORTED", "REVIEW"),
            ("INSTALLED", "REGISTERED"),
        ] {
            lcu["State"] = json!(item);
            update_prerequisites(&mut d, std::slice::from_ref(&lcu), true);
            assert_eq!(d["Remediation"][1]["State"], state);
            assert!(d["Remediation"][1]["EvidenceKB"].is_null());
            assert_eq!(d["Remediation"][0]["CachedPackage"]["State"], "CACHED");
            assert_eq!(
                &d["Remediation"].as_array().unwrap()[2..],
                targets.as_array().unwrap()
            );
        }
        update_prerequisites(&mut d, &[lcu], false);
        assert_eq!(d["Remediation"][0]["Components"], "LCU");
        assert_eq!(d["Remediation"].as_array().unwrap().len(), 3);
        assert_eq!(d["Decision"]["Plan"], plan);
    }

    #[test]
    fn previous_report_is_scoped_and_untrusted() {
        let d = example();
        let mut p = d.clone();
        assert!(diff(&d, &p).is_err());
        p["StartUtc"] = json!("2026-12-12T00:00:00Z");
        p["Decision"]["IIS"]["PatchState"] = json!("<bad>");
        let v = diff(&d, &p).unwrap();
        assert!(!v.to_string().contains("bad"));
        p["Host"] = json!("other");
        assert!(diff(&d, &p).is_err());
    }
}
