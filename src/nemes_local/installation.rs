//! Installation advice is a projection of local inventory, never a download request.
//! Candidate files can be staged before a reboot. They do not prove installation.
use serde_json::{Value, json};
use std::collections::HashSet;

type Text = [&'static str; 2];
const SSU: Text = [
    "先安装必需的服务堆栈更新（SSU）。",
    "Install the required servicing stack update (SSU) first.",
];
const RECOMMENDED: Text = [
    "推荐的 SSU，可跳过。",
    "Recommended SSU. This step is optional.",
];
const CHECKPOINT: Text = [
    "安装前置检查点更新。",
    "Install the prerequisite checkpoint update.",
];
const LCU: Text = [
    "安装前置累积更新（LCU）或适用的后续更新。",
    "Install the prerequisite cumulative update (LCU) or an applicable later update.",
];
const TARGET: Text = [
    "确认仍缺少且适用后，手动安装目标补丁。",
    "Manually install the target update only if still missing and applicable.",
];
const TARGET_DEP: Text = [
    "前置条件满足后复查，仍缺少且适用时手动安装目标补丁。",
    "Recheck after prerequisites are met. Install the target update manually only if still missing and applicable.",
];
const BLOCKED: Text = [
    "前置包尚未就绪，暂缓安装此项。",
    "Wait for the prerequisites before installing this update.",
];
const REVIEW: Text = [
    "安装状态或适用性待核实，暂缓安装。",
    "Verify installation status and applicability before proceeding.",
];
const REVIEW_DEP: Text = [
    "前置条件待核实，暂停依赖此项的安装。",
    "Verify this prerequisite before installing dependent updates.",
];
const REBOOT: Text = [
    "已有待重启项，先暂停安装。",
    "A reboot is pending. Pause installation.",
];
const NONE: Text = ["此项无需单独重启。", "No separate reboot needed."];
const IF_PROMPTED: Text = [
    "如提示重启，先整机重启并复查再继续。",
    "If prompted, reboot and rescan before continuing.",
];
const FINAL_RESCAN: Text = [
    "目标补丁装完后整机重启，再次扫描确认修复。",
    "After installing the target updates, reboot and rescan to verify remediation.",
];
const REBOOT_NOW: Text = [
    "先整机重启并重新扫描，再按新结果继续。",
    "Reboot and rescan first. Follow the refreshed plan.",
];
const VERIFY: Text = [
    "先核实，勿仅因证据不足而重启。",
    "Verify first. Missing evidence alone does not justify a reboot.",
];
const NOT_READY: Text = [
    "暂不执行。补齐前置后复扫，按新结果继续。",
    "Wait until prerequisites are ready, then rescan and follow the refreshed plan.",
];
const FILE_UNAVAILABLE: Text = [
    "尚未取得已核验的文件。",
    "No verified file is available yet.",
];
const FILE_READY: Text = [
    "文件已校验，尚未安装。",
    "File verified. Installation remains outstanding.",
];
pub(super) const TITLE: Text = ["安装顺序与重启", "Installation order and reboots"];
pub(super) const NOTE: Text = [
    "下载全部缺项会一并获取确认缺少的必要前置包，跳过已满足的项。下载不会安装补丁或重启。任一步提示重启时，请先整机重启并复扫。",
    "Download missing includes confirmed missing prerequisites and skips satisfied ones. Downloading does not install updates or reboot. If prompted at any step, reboot and rescan before continuing.",
];
const REQUIRED_RESCAN: Text = [
    "安装后整机重启并复扫，确认前置版本生效再继续。",
    "Reboot and rescan after installation. Confirm the prerequisite versions before continuing.",
];
const IF_PROMPTED_NET: Text = [
    "如文件被占用或系统提示重启，先整机重启并复查。",
    "If files are in use or a reboot is requested, reboot and rescan before continuing.",
];
const CHECKPOINT_REBOOT: Text = [
    "单独安装按提示重启，合并安装后统一重启复查。",
    "Follow reboot prompts if installed separately. For a combined install, reboot and rescan at the end.",
];
const LCU_DEP: Text = [
    "确认前面的必需步骤已完成，再安装前置累积更新（LCU）或适用的后续更新。",
    "Complete the required steps above before installing this prerequisite cumulative update (LCU) or an applicable later update.",
];
const WIN11: Text = [
    "安装前另核实 SSU 至少为 26100.9971，仅安装检查点更新不足以证明已满足条件。",
    "Verify SSU 26100.9971 or later before installation. Checkpoints alone cannot confirm this requirement.",
];
const WIN10: Text = [
    "如尚未安装 KB5003173 或后续累积更新，先核对 KB5005260 或更新的 SSU。",
    "If KB5003173 or a later cumulative update is absent, check for KB5005260 or a newer SSU first.",
];

fn ids(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_str()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|k| !k.is_empty())
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn step(item: &Value, role: &str, action: Text, reboot_after: &str, reboot: Text) -> Value {
    let kb = item["KB"].as_str().unwrap_or_default();
    let state = item["State"].as_str().unwrap_or("REVIEW");
    let mut result = json!({
        "KB":kb,"ForKB":item["ForKB"].as_str().unwrap_or(kb),"Role":role,
        "State":state,"DependsOn":list(&item["DependsOn"]),
        "ActionZh":action[0],"ActionEn":action[1],
        "RebootAfter":reboot_after,"RebootZh":reboot[0],"RebootEn":reboot[1]
    });
    if !matches!(role, "REVIEW" | "REBOOT") {
        let mut notes = Vec::new();
        match state {
            "CACHED" | "VERIFIED" => notes.push(FILE_READY),
            "PLANNED" | "BLOCKED" | "OFFERED" | "AVAILABLE" | "QUERY_ONLY" => {}
            _ => notes.push(FILE_UNAVAILABLE),
        }
        if state != "BLOCKED" {
            match kb {
                "KB5062554" => notes.push(WIN10),
                "KB5143579" | "KB5143899" => notes.push(WIN11),
                _ => {}
            }
        }
        if !notes.is_empty() {
            notes.push(action);
            for (i, key) in ["ActionZh", "ActionEn"].iter().enumerate() {
                result[*key] = json!(
                    notes
                        .iter()
                        .map(|note| note[i])
                        .collect::<Vec<_>>()
                        .join(if i == 0 { "" } else { " " })
                );
            }
        }
    }
    result
}

pub(super) fn staging(state: Option<&str>) -> bool {
    matches!(
        state,
        Some(
            "PLANNED"
                | "OFFERED"
                | "AVAILABLE"
                | "QUERY_ONLY"
                | "CACHED"
                | "VERIFIED"
                | "ACCESS_DENIED"
                | "NO_LOCATION"
                | "MISSING"
                | "CANCELLED"
                | "HASH_ERROR"
                | "SIGNATURE_ERROR"
                | "FAILED"
                | "WSUS_ERROR"
                | "HTTP_CONTENT_DISABLED"
                | "SOURCE_REJECTED",
        )
    )
}

// The planner appends prerequisites before each target. Preserve that order
// inside the prerequisite group, so unrelated .NET targets don't split a chain.
fn install_step(item: &Value) -> Value {
    let prerequisite = item["Prerequisite"] == true;
    let role = if item["Recommended"] == true {
        "RECOMMENDED"
    } else if prerequisite {
        "REQUIRED"
    } else {
        "TARGET"
    };
    match item["State"].as_str() {
        Some("BLOCKED") => return step(item, role, BLOCKED, "REVIEW", NOT_READY),
        state if staging(state) => {}
        _ => {
            return step(
                item,
                "REVIEW",
                if prerequisite { REVIEW_DEP } else { REVIEW },
                "REVIEW",
                VERIFY,
            );
        }
    }
    let kb = item["ForKB"].as_str().unwrap_or_default();
    let depends = !list(&item["DependsOn"]).is_empty();
    if !prerequisite {
        let prompt = if kb.starts_with("KB513") && kb != "KB5134786" {
            IF_PROMPTED_NET
        } else {
            IF_PROMPTED
        };
        return step(
            item,
            role,
            if depends { TARGET_DEP } else { TARGET },
            "IF_PROMPTED",
            prompt,
        );
    }
    // SSU rules differ. Checkpoint packages may share a reboot with their target.
    match kb {
        "KB5005112" => step(item, role, SSU, "NONE", NONE),
        "KB5134638" => step(
            item,
            role,
            if role == "RECOMMENDED" {
                RECOMMENDED
            } else {
                SSU
            },
            "IF_PROMPTED",
            IF_PROMPTED,
        ),
        "KB5043080" => step(item, role, CHECKPOINT, "IF_PROMPTED", CHECKPOINT_REBOOT),
        "KB5124010" => step(
            item,
            role,
            if depends { LCU_DEP } else { LCU },
            "IF_PROMPTED",
            IF_PROMPTED,
        ),
        "KB5062560" | "KB5062557" | "KB5062572" | "KB5062554" | "KB5060842" => step(
            item,
            role,
            if depends { LCU_DEP } else { LCU },
            "REQUIRED_RESCAN",
            REQUIRED_RESCAN,
        ),
        _ => step(item, "REVIEW", REVIEW_DEP, "REVIEW", VERIFY),
    }
}

pub(super) fn build(data: &Value, items: &[Value]) -> Value {
    let decision = &data["Decision"];
    let plan = &decision["Plan"];
    let missing = &plan["MissingKBs"];
    let unverified = &plan["UnverifiedKBs"];
    let pending = items.iter().any(|r| r["State"] == "PENDING")
        || ["Framework", "IIS", "HttpSys"]
            .iter()
            .any(|&key| decision[key]["Restart"] == "PENDING")
        || (ids(missing).next().is_some()
            && list(&data["Pending"])
                .iter()
                .any(|flag| flag == "CBS" || flag == "WU"));
    let mut steps = Vec::new();
    if pending {
        steps.push(step(
            &json!({"State":"PENDING"}),
            "REBOOT",
            REBOOT,
            "REBOOT_NOW",
            REBOOT_NOW,
        ));
    }
    let mut seen = HashSet::new();
    for row in items
        .iter()
        .filter(|row| matches!(row["State"].as_str(), Some("INSTALLED" | "PENDING")))
    {
        seen.extend(
            [row["ForKB"].as_str(), row["KB"].as_str()]
                .into_iter()
                .flatten(),
        );
    }
    for required in [true, false] {
        for item in items
            .iter()
            .filter(|row| (row["Prerequisite"] == true) == required)
        {
            let Some(kb) = item["ForKB"].as_str() else {
                continue;
            };
            let Some(actual) = item["KB"].as_str().filter(|s| !s.is_empty()) else {
                continue;
            };
            if seen.contains(kb) || seen.contains(actual) {
                continue;
            }
            seen.extend([kb, actual]);
            let mut row = item.clone();
            row["DependsOn"] = json!(
                list(&item["DependsOn"])
                    .iter()
                    .filter(|dep| !items
                        .iter()
                        .any(|parent| parent["ForKB"] == **dep && parent["State"] == "INSTALLED"))
                    .collect::<Vec<_>>()
            );
            steps.push(install_step(&row));
        }
    }
    // A failed local inventory or an unverified target is never an install order.
    for kb in ids(missing).chain(ids(unverified)) {
        if seen.insert(kb) {
            steps.push(step(
                &json!({"KB":kb,"State":"REVIEW"}),
                "REVIEW",
                REVIEW,
                "REVIEW",
                VERIFY,
            ));
        }
    }
    if let Some(last) = steps
        .iter_mut()
        .rev()
        .find(|r| r["Role"] == "TARGET" && r["RebootAfter"] != "REVIEW")
    {
        last["RebootAfter"] = json!("FINAL_RESCAN");
        last["RebootZh"] = json!(FINAL_RESCAN[0]);
        last["RebootEn"] = json!(FINAL_RESCAN[1]);
    }
    for (i, row) in steps.iter_mut().enumerate() {
        row["Order"] = json!(i + 1);
    }
    json!({"Steps":steps})
}

pub(super) fn summary(data: &Value, english: bool) -> String {
    let (action, reboot) = if english {
        ("ActionEn", "RebootEn")
    } else {
        ("ActionZh", "RebootZh")
    };
    list(&data["InstallationPlan"]["Steps"])
        .iter()
        .map(|step| {
            let parts = ["KB", action, reboot]
                .into_iter()
                .filter_map(|key| step[key].as_str())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>();
            format!("{}. {}", step["Order"], parts.join(" "))
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

// Only full local plans can replace the sequence. Staging for another OS
// supplies neither host evidence nor a dependency graph for this machine.
#[cfg(feature = "desktop")]
pub(super) fn refresh(data: &mut Value, outcome: &Value) {
    let incoming = list(&outcome["Items"]);
    if incoming.is_empty() || (outcome["Mode"] == "MANUAL" && outcome["Source"] != "Local") {
        return;
    }
    let single = outcome["RequestedKB"].is_string();
    super::review::update_prerequisites(data, incoming, single);
    if !single {
        data["InstallationPlan"] = build(data, incoming);
        return;
    }
    // With one row selected, retain the other local steps and their order.
    // A focused download must not remove a pending reboot or optional SSU.
    let mut remaining = incoming.to_vec();
    let mut items = Vec::new();
    for prior in list(&data["InstallationPlan"]["Steps"]) {
        if let Some(i) = remaining.iter().position(|r| r["ForKB"] == prior["ForKB"]) {
            items.extend(remaining.drain(..=i));
        } else {
            let mut item = prior.clone();
            item["Recommended"] = json!(prior["Role"] == "RECOMMENDED");
            item["Prerequisite"] = json!(
                matches!(prior["Role"].as_str(), Some("RECOMMENDED" | "REQUIRED"))
                    || prior["Role"] == "REVIEW"
                        && !["MissingKBs", "UnverifiedKBs"]
                            .iter()
                            .any(|&k| ids(&data["Decision"]["Plan"][k])
                                .any(|id| item["ForKB"] == id))
            );
            items.push(item);
        }
    }
    items.extend(remaining);
    data["InstallationPlan"] = build(data, &items);
}

#[cfg(feature = "desktop")]
pub(super) fn invalidate_file(data: &mut Value, index: usize) {
    let kb = data["Remediation"][index]["KB"].clone();
    if let Some(target) = data["InstallationPlan"]["Steps"]
        .as_array_mut()
        .and_then(|rows| {
            rows.iter_mut().find(|row| {
                row["ForKB"] == kb && matches!(row["State"].as_str(), Some("CACHED" | "VERIFIED"))
            })
        })
    {
        target["State"] = json!("PLANNED");
        for (key, prefix) in [("ActionZh", FILE_READY[0]), ("ActionEn", FILE_READY[1])] {
            if let Some(text) = target[key].as_str().and_then(|s| s.strip_prefix(prefix)) {
                target[key] = json!(text.trim_start());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_installation_order_and_reboot_boundaries() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/nemes-installation.json")).unwrap();
        for case in cases {
            let name = &case["Name"];
            let mut data = case["Data"].clone();
            data["InstallationPlan"] = build(&data, list(&case["Items"]));
            let steps = list(&data["InstallationPlan"]["Steps"]);
            let actual = steps
                .iter()
                .enumerate()
                .map(|(i, row)| {
                    assert_eq!(row["Order"], i + 1, "{name}");
                    for key in ["ActionEn", "ActionZh", "RebootEn", "RebootZh"] {
                        assert!(
                            row[key].as_str().is_some_and(|s| !s.is_empty()),
                            "{name}: {key}"
                        );
                    }
                    let kb = row["KB"].as_str().filter(|k| !k.is_empty()).unwrap_or("-");
                    format!(
                        "{kb} {} {}",
                        row["Role"].as_str().unwrap(),
                        row["RebootAfter"].as_str().unwrap()
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(json!(actual), case["Expected"], "{name}");
            if name == "2019-independent-net" {
                assert_eq!(steps[0]["DependsOn"], json!([]));
                assert_eq!(steps[2]["DependsOn"], json!(["KB5062557"]));
                assert!(summary(&data, true).contains(FILE_READY[1]));
            }
        }
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn a_single_row_or_manual_download_cannot_replace_the_local_sequence() {
        let mut data = json!({"Decision":{"Plan":{"MissingKBs":"KB5137289, KB5143582"}},
            "Remediation":[{"KB":"KB5137289"},{"KB":"KB5143582"}]});
        let items = json!([
            {"KB":"KB5137289","ForKB":"KB5137289","State":"PLANNED"},
            {"KB":"KB5062557","ForKB":"KB5062557","Prerequisite":true,"State":"PLANNED"},
            {"KB":"KB5143582","ForKB":"KB5143582","State":"PLANNED","DependsOn":["KB5062557"]}
        ]);
        refresh(&mut data, &json!({"Items":items}));
        let original = data["InstallationPlan"].clone();
        refresh(
            &mut data,
            &json!({"Mode":"MANUAL","Items":[{"KB":"KB5143584","ForKB":"KB5143584","State":"VERIFIED"}]}),
        );
        assert_eq!(data["InstallationPlan"], original);
        refresh(
            &mut data,
            &json!({"RequestedKB":"KB5143582","Items":[items[1],
            {"KB":"KB5143582","ForKB":"KB5143582","State":"VERIFIED","DependsOn":["KB5062557"]}]}),
        );
        let steps = &data["InstallationPlan"]["Steps"];
        assert_eq!(steps[0]["KB"], "KB5062557");
        assert_eq!(steps[1]["KB"], "KB5137289");
        assert_eq!(steps[2]["State"], "VERIFIED");
        assert!(summary(&data, false).contains(FILE_READY[0]));
        assert_eq!(data["Remediation"][0]["KB"], "KB5062557");
        assert_eq!(data["Remediation"][2]["KB"], "KB5143582");
        invalidate_file(&mut data, 2);
        assert!(!summary(&data, false).contains(FILE_READY[0]));
        assert_eq!(
            data["Decision"]["Plan"]["MissingKBs"],
            "KB5137289, KB5143582"
        );
    }
}
