//! Keep a bounded, independent timeline before the report's detail cap.
//! Only source codes, worker IDs and timestamps enter the index. A temporal
//! match is corroboration to review, never proof of a request's identity.
use super::{en, labels};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Default)]
pub(crate) struct Evidence {
    tracks: BTreeMap<String, Track>,
    pub(crate) limited: bool,
}
#[derive(Default)]
struct Track {
    count: u64,
    times: Vec<Mark>,
}
struct Mark {
    ms: i64,
    utc: String,
    worker: u64,
}

impl Evidence {
    pub(crate) fn observe(&mut self, kind: &str, details: &Value, at: Option<(i64, String)>) {
        let signal = match kind {
            "WebShell" | "File" | "MaliciousFile" if details["Signal"].is_null() => "Drop",
            _ => match details["Signal"].as_str() {
                Some(name) => name,
                None => return,
            },
        };
        let pid = details["WorkerPID"]
            .as_u64()
            .or_else(|| details["WorkerPID"].as_str()?.parse().ok())
            .unwrap_or_default();
        let mut record = |key: &str, n: u64| {
            let track = self.tracks.entry(key.to_owned()).or_default();
            track.count += n;
            if let Some((ms, utc)) = &at {
                if track.times.len() < 2048 {
                    track.times.push(Mark {
                        ms: *ms,
                        utc: utc.clone(),
                        worker: pid,
                    });
                } else {
                    self.limited = true;
                }
            }
        };
        if signal == "RequestBoth" {
            record("RequestFramework", 1);
            record("RequestIIS", 1);
        } else {
            record(signal, details["Occurrences"].as_u64().unwrap_or(1));
        }
        if signal.starts_with("Request") {
            for side in ["Framework", "IIS"] {
                if signal == "RequestBoth" || signal == format!("Request{side}") {
                    for prop in ["AuthAnomaly", "KeyExposure"] {
                        if details[prop] == true {
                            record(&format!("{prop}{side}"), 1);
                        }
                    }
                }
            }
        }
        if signal == "NetworkIOC"
            && matches!(details["EventId"].as_u64(), Some(3 | 5156))
            && pid > 0
        {
            record("Connection", 1);
        }
    }

    pub(crate) fn sort(&mut self) {
        for track in self.tracks.values_mut() {
            track.times.sort_by_key(|mark| mark.ms);
        }
    }

    fn n(&self, key: &str) -> u64 {
        self.tracks.get(key).map_or(0, |t| t.count)
    }
    fn times(&self, key: &str) -> &[Mark] {
        self.tracks.get(key).map_or(&[], |t| t.times.as_slice())
    }

    // Count each outcome at most once even if adjacent W3C records overlap.
    fn join(&self, start: &str, end: &str, seconds: i64, links: &mut Vec<Value>) -> u64 {
        let anchors = self.times(start);
        let mut count = 0;
        for event in self.times(end) {
            let i = anchors.partition_point(|a| a.ms <= event.ms);
            if i == 0 || event.ms - anchors[i - 1].ms > seconds * 1000 {
                continue;
            }
            if count == 0 {
                links.push(
                    json!({"From":start,"To":end,"FromUtc":anchors[i-1].utc,"ToUtc":event.utc}),
                );
            }
            count += 1;
        }
        count
    }

    pub(super) fn host_links(&self) -> Vec<Value> {
        let mut links = Vec::new();
        for source in ["Child", "NetworkIOC", "DefenderPayload"] {
            for dest in ["Drop", "Task", "Exclusion"] {
                self.join(source, dest, 300, &mut links);
            }
        }
        links
    }

    // IIS access to a sensitive resource, a family-specific alert and both
    // a suspicious child and a listed outbound destination on the same worker.
    // A DNS lookup, access status, PID alone or a crash can never qualify.
    fn iis_chain(&self) -> Option<Value> {
        let detects = self.times("DefenderIIS");
        let children = self.times("Child");
        let auth = self.times("AuthAnomalyIIS");
        if detects.is_empty() || children.is_empty() || auth.is_empty() {
            return None;
        }
        let mut by_pid: BTreeMap<u64, Vec<&Mark>> = BTreeMap::new();
        for child in children.iter().filter(|m| m.worker != 0) {
            by_pid.entry(child.worker).or_default().push(child);
        }
        for conn in self.times("Connection") {
            let Some(group) = by_pid.get(&conn.worker) else {
                continue;
            };
            let j = group.partition_point(|m| m.ms <= conn.ms);
            if j == 0 {
                continue;
            }
            let child = group[j - 1];
            let k = auth.partition_point(|m| m.ms <= child.ms);
            if k == 0 || conn.ms - auth[k - 1].ms > 120000 {
                continue;
            }
            let req = &auth[k - 1];
            let t = detects.partition_point(|m| m.ms < req.ms - 2000);
            if let Some(d) = detects.get(t).filter(|m| m.ms <= req.ms + 120000) {
                return Some(
                    json!({"From":"AuthAnomalyIIS","To":"Connection","WorkerPID":conn.worker,
                    "FromUtc":req.utc,"AlertUtc":d.utc,"ChildUtc":child.utc,"ToUtc":conn.utc}),
                );
            }
        }
        None
    }

    pub(super) fn assess(&self, framework: bool, gaps: &[Value]) -> Value {
        let side = if framework { "Framework" } else { "IIS" };
        let req = format!("Request{side}");
        let def = format!("Defender{side}");
        let auth = self.n(&format!("AuthAnomaly{side}"));
        let keys = self.n(&format!("KeyExposure{side}"));
        let requests = self.n(&req);
        let defender = self.n(&def);
        let weak = self.n(&format!("Weak{side}"));
        let limited = self.limited
            || gaps.iter().any(|g| match g["Area"].as_str() {
                Some("Update" | "Boot" | "DLL") => false,
                Some("CrashScope") => !framework,
                Some("ASPNET1309" | "Sysmon7") => framework,
                _ => true,
            });
        let mut links = Vec::new();
        let process = self.join(&req, "Child", 120, &mut links);
        let network = self.join(&req, "NetworkIOC", 120, &mut links);
        let alert_matches = self.join(&req, &def, 120, &mut links);
        let mut matched = process + network + alert_matches;
        let mut strong = false;
        let mut lead = 0;
        let mut crash = 0;
        let mut direct = vec![req.clone(), def];
        if framework {
            strong = self.n("CompileChain") > 0;
            lead = self.n("CompileLead") + self.n("Compiled");
            for signal in ["CompileChain", "CompileLead", "Compiled"] {
                direct.push(signal.into());
                matched += self.join(&req, signal, 120, &mut links);
            }
        } else {
            crash = self.n("Crash");
            matched += self.join(&req, "Crash", 120, &mut links);
            if let Some(chain) = self.iis_chain() {
                strong = true;
                links.push(chain);
            }
        }
        let mut follow = 0;
        for dest in ["Drop", "Task", "Exclusion", "DefenderPayload"] {
            follow += self.join(&req, dest, 300, &mut links);
        }
        let state = if strong {
            "CORRELATED"
        } else if auth + keys + defender + lead + matched + follow > 0 {
            "REVIEW"
        } else if requests > 0 {
            "ATTEMPT"
        } else if limited {
            "INCOMPLETE"
        } else {
            "NO_INDICATORS"
        };
        let advice = if strong {
            "多项主机证据相关。立即保全日志、进程与文件，核实入侵路径及密钥影响。"
        } else if keys > 0 {
            "异常请求涉及配置资源。核实响应内容、授权及密钥影响，不能据此确认密钥泄露。"
        } else if state == "REVIEW" && !framework {
            "核对受保护资源的授权和响应，对照 IIS 故障、工作进程及防护记录。时间相近不能证明绕过。"
        } else if state == "REVIEW" {
            "对照站点请求、正常发布、编译及子进程记录，核实防护动作和执行结果。"
        } else if requests > 0 {
            "仅发现可疑请求。请对照站点、WAF 和终端证据核实是否执行。"
        } else if limited {
            "部分历史证据不可用，请从集中日志或终端平台补证。"
        } else {
            "本次检查范围内未发现专项线索，不能排除历史利用。"
        };
        let mut references = direct
            .iter()
            .filter(|key| self.n(key) > 0)
            .cloned()
            .collect::<Vec<_>>();
        for link in &links {
            references.push(format!(
                "{} → {} @ {}",
                link["From"].as_str().unwrap(),
                link["To"].as_str().unwrap(),
                link["ToUtc"].as_str().unwrap()
            ));
        }
        let coverage = if limited { "LIMITED" } else { "COMPLETE" };
        let desc = labels()["IncidentState"][state].as_str().unwrap();
        let cover = labels()["CoverageState"][coverage].as_str().unwrap();
        json!({"IncidentState":state,"IncidentStateZh":desc,"IncidentStateEn":en(desc),
            "CoverageState":coverage,"CoverageStateZh":cover,"CoverageStateEn":en(cover),
            "RequestCount":requests,"DefenderCount":defender,"WeakCount":weak,"CrashCount":crash,
            "AuthCount":auth,"KeyExposureCount":keys,"NetworkCount":network,
            "ProcessCount":if framework {process.max(self.n("CompileChain")+self.n("CompileLead"))} else {process},"FollowOnCount":follow,"CorrelationCount":matched+follow+u64::from(strong),
            "IncidentAdvice":advice,"IncidentAdviceEn":en(advice),"EvidenceRefs":references.join(" · "),"Links":links})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_trace_decisions() {
        let fixtures: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/nemes-traces.json")).unwrap();
        for case in fixtures {
            let name = &case["name"];
            let mut evidence = Evidence::default();
            let gaps = case["gaps"]
                .as_array()
                .unwrap()
                .iter()
                .map(|area| json!({"Area":area}))
                .collect::<Vec<_>>();
            let mut data = json!({"Counts":{},"GapGuide":gaps});
            for step in case["steps"].as_array().unwrap() {
                let kind = step["Kind"].as_str().unwrap();
                let ms = step["t"].as_i64().unwrap() * 1000;
                evidence.observe(kind, step, Some((ms, ms.to_string())));
                data["Counts"][kind] = json!(data["Counts"][kind].as_u64().unwrap_or(0) + 1);
            }
            evidence.sort();
            let result = super::super::evaluate(&data, &evidence);
            assert_eq!(result["IncidentState"], case["host"], "{name}");
            assert_eq!(
                result["HostLinks"].as_array().unwrap().len() as u64,
                case["links"],
                "{name}"
            );
            if case["host"] == "CORRELATED" {
                assert_eq!(result["ExitCode"], 5, "{name}");
            }
            for side in ["Framework", "IIS"] {
                for (key, expected) in case[side].as_object().unwrap() {
                    assert_eq!(&result[side][key], expected, "{name} {side} {key}");
                }
                for key in ["IncidentStateEn", "IncidentAdviceEn", "CoverageStateEn"] {
                    let text = result[side][key].as_str().unwrap();
                    assert!(!text.is_empty() && text.is_ascii(), "{name} {side} {text}");
                }
            }
        }
    }

    #[test]
    fn bounded_index_keeps_counts_and_discloses_partial_timeline() {
        let mut evidence = Evidence::default();
        for ms in 0..2049 {
            evidence.observe(
                "Request",
                &json!({"Signal":"RequestIIS"}),
                Some((ms, ms.to_string())),
            );
        }
        assert!(evidence.limited);
        assert_eq!(evidence.times("RequestIIS").len(), 2048);
        let result = evidence.assess(false, &[]);
        assert_eq!(result["RequestCount"], 2049);
        assert_eq!(result["CoverageState"], "LIMITED");
    }
}
