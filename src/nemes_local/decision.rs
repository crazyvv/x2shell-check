//! Keep patch evidence, reboot evidence and incident triage separate.
use super::{en, labels};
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
    json!({"CVE":cve,"PatchState":state,"PatchStateZh":meaning,"PatchStateEn":en(meaning),
        "Restart":restart,"RestartZh":boot,"RestartEn":en(boot),"Advice":advice,"AdviceEn":en(advice),
        "ApplicableKBs":applicable.join(","),"EvidenceKBs":evidence.join(",")})
}

fn framework_result(data: &Value, state: &str, restart: &str) -> Value {
    let advice = match state {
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
    let mut result = patch_result(
        "CVE-2026-142748",
        state,
        restart,
        advice,
        base,
        rows(&data["Updates"]),
    );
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
    if let Some(v) = base["CLR4"].as_str() {
        minima.push(v);
    }
    result["Version"] = json!(versions.join(", "));
    result["Minimum"] = json!(minima.join(", "));
    result
}

fn iis_result(data: &Value, runtime: &str) -> Value {
    let base = &data["IISBaseline"];
    let updates = rows(&data["IISUpdates"]);
    let row = &data["IISUpdates"][0];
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
    let web = data["WebServiceInstalled"].as_bool();
    let absent = web == Some(false)
        && data["WebRoleInstalled"] == false
        && data["IISInstalled"].is_boolean()
        && runtime == "NO_WORKER"
        && data["Elevated"] == true;
    // A Windows update can be present on a machine without IIS. Retain that
    // evidence while marking this specific server role out of scope.
    let restart = if absent {
        "NOT_APPLICABLE"
    } else if !valid || web != Some(true) || data["Elevated"] != true {
        "UNKNOWN"
    } else {
        match (
            hot,
            data["IISRestart"].as_str(),
            row["BootRelation"].as_str(),
        ) {
            (true, Some("NOT_REQUIRED"), _) if ubr.is_some() && ubr == floor => "NOT_REQUIRED",
            (false, Some("VERIFIED"), Some("BEFORE_BOOT")) => "VERIFIED",
            (false, Some("PENDING"), Some("AFTER_BOOT")) => "PENDING",
            _ => "UNKNOWN",
        }
    };
    let (state, advice) = if absent {
        (
            "NOT_APPLICABLE",
            "未安装 IIS Web 角色和 W3SVC，无工作进程。仍建议保持 Windows 更新。",
        )
    } else if web != Some(true) || data["Elevated"] != true {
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
        (
            "PATCHED",
            "已核实 IIS 热补丁和对应系统版本。此项无需重启，仍须单独核对 .NET 更新。",
        )
    } else if restart == "VERIFIED" && ubr.zip(floor).is_some_and(|(u, f)| u >= f) {
        ("PATCHED", "Windows 更新、系统版本及更新后整机重启已核实。")
    } else if ubr
        .zip(floor)
        .is_some_and(|(u, f)| u < f && hot_floor != Some(u))
        && row["Found"] == false
        && row["EvidenceConflict"] == false
        && row["Incomplete"] == false
    {
        (
            "VULNERABLE_UNPATCHED",
            "Windows 版本低于 IIS 修复基线。安装适用的 Windows 安全更新并整机重启，另行核对 .NET 修复。",
        )
    } else {
        (
            "UNKNOWN",
            "核对 IIS 对应的 Windows 更新或替代包、系统构建号和 UBR。常规更新还须核实补丁后整机重启。",
        )
    };
    let mut result = patch_result("CVE-2026-105519", state, restart, advice, base, updates);
    result["Minimum"] = json!(minimum);
    result["Version"] = json!(version);
    result
}

// Reference set for both CVEs, not a list of absent updates. Only build
// 14393 ships the applicable legacy Framework fix inside the Windows LCU.
fn standard_plan(data: &Value) -> Value {
    let net = rows(&data["Baseline"]["KBs"]);
    let os = data["IISBaseline"]["KBs"][0].as_str().unwrap_or_default();
    if net.is_empty() || os.is_empty() {
        return json!({"KBs":"","Count":null});
    }
    let mut packages = Vec::new();
    for kb in net.iter().filter_map(Value::as_str) {
        if data["Build"] == 14393 && kb == "KB5134786" && os == "KB5143581" {
            continue;
        }
        if kb != os && !packages.contains(&kb) {
            packages.push(kb);
        }
    }
    packages.push(os);
    json!({"KBs":packages.join(", "),"Count":packages.len()})
}

pub(super) fn decide(data: &Value) -> Value {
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
    let component = if old {
        "OLD"
    } else if fixed && !has_gap("DLL") {
        "FIXED"
    } else {
        "UNKNOWN"
    };
    let runtime = if stale {
        "OLD"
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
    let reboot = data["Restart"].as_str().unwrap_or("UNKNOWN");
    let patch = if old || (stale && (!fixed || !all_updates)) {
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
    let incident = if count("Incident") > 0 {
        "CORRELATED"
    } else if count("MaliciousFile") > 0 {
        "MALICIOUS_FILE"
    } else if signals > count("Request") {
        "REVIEW"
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
    } else if patch == "PATCHED" && signals > 0 {
        (
            "待核实",
            2,
            "补丁与整机重启已核实。请保全日志和主机证据，按下方线索逐项复核。",
        )
    } else if web == Some(false) {
        // Historical audit gaps remain visible. For a host without an IIS
        // web server they do not invalidate verified local remediation.
        if data["WebRoleInstalled"] != false
            || !data["IISInstalled"].is_boolean()
            || runtime != "NO_WORKER"
        {
            (
                "待核实",
                2,
                "未安装 W3SVC，但 IIS Web 角色或工作进程状态仍需核实。请核对 Windows 功能、IIS 组件和进程清单。",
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
            "PATCHED"
                if data["AspNet"] != "有相关配置"
                    || gaps.iter().any(|g| {
                        !matches!(
                            g["Area"].as_str(),
                            Some("HashScope" | "QueryScope" | "DefenderScope")
                        )
                    }) =>
            {
                (
                    "待核实",
                    2,
                    "补丁与整机重启已核实。请按下方采集缺口和应用范围补证。",
                )
            }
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
    let iis = iis_result(data, runtime);
    let os = iis["PatchState"].as_str().unwrap_or("UNKNOWN");
    let os_advice = iis["Advice"].as_str().unwrap();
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
        (Some(true), 0, "PATCHED") => (
            "已修复",
            0,
            ".NET 和 IIS 两项修复均已核实。保留报告，另行核对历史审计覆盖。",
        ),
        (Some(true), 2, "PATCHED")
            if patch == "PATCHED" && iis["Restart"] == "NOT_REQUIRED" && signals > 0 =>
        {
            (
                "待核实",
                2,
                ".NET 和 IIS 更新均已核实，仍有审计缺口或线索。请保全日志并逐项复核。",
            )
        }
        _ => (rank, code, advice),
    };
    let action = if signals > 0
        && code != 5
        && (patch != "PATCHED" || web.is_none() || (web == Some(true) && os != "PATCHED"))
    {
        format!("{advice} 另有 {signals} 条线索需复核，请先保全日志和主机证据。")
    } else {
        advice.to_owned()
    };
    let mut result = json!({"Risk":rank,"RiskEn":en(rank),"ExitCode":code,"Advice":action,"AdviceEn":en(&action)});
    result["Plan"] = standard_plan(data);
    result["Framework"] = framework_result(data, patch, reboot);
    result["IIS"] = iis;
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
    result
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
