//! Keep patch evidence, reboot evidence and incident triage separate.
use super::{en, labels};
use serde_json::{Value, json};

fn rows(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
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
    let runtime = workers.iter().all(|w| w["State"] == "FIXED");
    let gaps = rows(&data["GapGuide"]);
    let patch_gap = gaps.iter().any(|g| {
        matches!(
            g["Area"].as_str(),
            Some("Host" | "Update" | "DLL" | "Worker")
        )
    });
    let reboot = data["Restart"].as_str().unwrap_or("UNKNOWN");
    let patch = if old || (stale && (!fixed || !all_updates)) {
        "VULNERABLE_UNPATCHED"
    } else if all_updates && fixed && reboot == "PENDING" {
        "PATCHED_PENDING_RESTART"
    } else if stale {
        "PATCHED_STALE_WORKER"
    } else if data["Elevated"] == true
        && all_updates
        && fixed
        && runtime
        && !patch_gap
        && reboot == "VERIFIED"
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
    let (rank, code, advice) = if counts["Incident"].as_u64().unwrap_or(0) > 0 {
        (
            "紧急",
            5,
            "存在关联入侵线索。立即保全证据并启动应急复核，评估隔离和 MachineKey 轮换。",
        )
    } else if web == Some(false) && patch == "VULNERABLE_UNPATCHED" {
        (
            "警告",
            6,
            "未安装 IIS 万维网发布服务（W3SVC），发现低于修复基线的 .NET 组件。仍需更新组件，并核对其他使用 ASP.NET 运行时编译的应用。",
        )
    } else if web.is_none() {
        (
            "待核实",
            2,
            "无法确认 IIS Web 服务安装状态。请核对服务、角色和访问权限，再评估组件风险。",
        )
    } else if web == Some(false) {
        (
            "待核实",
            2,
            "未安装 IIS 万维网发布服务（W3SVC）。请单独核对 .NET 补丁及其他应用的适用性。",
        )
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
            "PATCHED" if signals > 0 => (
                "待核实",
                2,
                "补丁与整机重启已核实。请保全日志和主机证据，按下方线索逐项复核。",
            ),
            "PATCHED" if !gaps.is_empty() || data["AspNet"] != "有相关配置" => (
                "待核实",
                2,
                "补丁与整机重启已核实。请按下方采集缺口和应用范围补证。",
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
            _ if all_updates && fixed && !runtime && reboot == "VERIFIED" => (
                "待核实",
                2,
                "重启顺序已核实，工作进程加载版本仍待确认。请按进程号核对模块加载记录。",
            ),
            _ => (
                "待核实",
                2,
                "核对适用范围、补丁证据和采集缺口，结合 HIDS、EDR、WAF 与变更记录复核线索。",
            ),
        }
    };
    let action = if signals > 0 && code != 5 && (patch != "PATCHED" || web != Some(true)) {
        format!("{advice} 另有 {signals} 条线索需复核，请先保全日志和主机证据。")
    } else {
        advice.to_owned()
    };
    let meaning = labels()["PatchState"][patch].as_str().unwrap_or("未核实");
    json!({"Risk":rank,"RiskEn":en(rank),"PatchState":patch,"PatchStateZh":meaning,
        "PatchStateEn":en(meaning),"ExitCode":code,"Advice":action,"AdviceEn":en(&action)})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verified() -> Value {
        json!({"Disk":[{"State":"FIXED","CLR":"4"},{"State":"FIXED","CLR":"2"}],"Baseline":{"KBs":["one","two"]},
            "Updates":[{"KB":"one","Found":true},{"KB":"two","Found":true}],"Elevated":true,"WebServiceInstalled":true,"Workers":[],
            "Pending":["CBS","WU"],"Restart":"VERIFIED","Counts":{"Inventory":23},"AspNet":"有相关配置","GapGuide":[]})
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
