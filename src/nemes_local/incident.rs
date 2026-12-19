//! Keep a bounded, independent timeline before the report's detail cap.
//! Keep site IDs and worker identities but no URLs or command lines. A temporal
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
    guid: Option<String>,
    site: u32,
    // Only a specific W3C request can strengthen CVE attribution. Shared,
    // rejected, status-less and HTTPERR records remain review evidence.
    specific: bool,
    chain_duration: i64,
}

fn number(value: &Value) -> u32 {
    value
        .as_str()
        .and_then(|s| s.parse().ok())
        .or_else(|| value.as_u64()?.try_into().ok())
        .unwrap_or_default()
}

impl Mark {
    fn compatible(&self, other: &Self) -> bool {
        (self.site == 0 || other.site == 0 || self.site == other.site)
            && (self.worker == 0 || other.worker == 0 || self.worker == other.worker)
            && (self.guid.is_none() || other.guid.is_none() || self.guid == other.guid)
    }
}

// Keep exact sites separate even in densely interleaved W3C logs.
fn site_requests(requests: &[Mark]) -> BTreeMap<u32, Vec<&Mark>> {
    let mut sites = BTreeMap::<u32, Vec<&Mark>>::new();
    for request in requests.iter().filter(|r| r.site != 0 && r.specific) {
        sites.entry(request.site).or_default().push(request);
    }
    sites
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
                        guid: details["WorkerGuid"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned),
                        site: number(&details["SiteId"]),
                        specific: match signal {
                            "RequestIIS" => {
                                details["AuthAnomaly"] == true
                                    && details["Source"] == "IISLog"
                                    && matches!(number(&details["Status"]), 200 | 206)
                            }
                            "RequestFramework" => {
                                details["Source"] == "IISLog"
                                    && matches!(number(&details["Status"]), 200..=299 | 500)
                            }
                            "NetworkIOC" => details["EventId"] == 3,
                            _ => false,
                        },
                        chain_duration: details["ChainDurationMs"].as_i64().unwrap_or_default(),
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
        // Sysmon 3 carries the worker GUID but no pool. Transfer the site only
        // for a consistent instance. PID reuse never identifies a worker.
        let mut workers = BTreeMap::new();
        for mark in self
            .times("Child")
            .iter()
            .chain(self.times("CompileChain"))
            .chain(self.times("Connection"))
        {
            if let Some(guid) = &mark.guid
                && mark.worker > 0
            {
                let pair = (mark.worker, mark.site);
                let entry = workers.entry(guid.clone()).or_insert(pair);
                if entry.0 != mark.worker || (entry.1 > 0 && mark.site > 0 && entry.1 != mark.site)
                {
                    *entry = (0, 0);
                } else if mark.site > 0 {
                    entry.1 = mark.site;
                }
            }
        }
        for track in self.tracks.values_mut() {
            for mark in &mut track.times {
                if let Some((worker, site)) = mark.guid.as_ref().and_then(|id| workers.get(id)) {
                    if *worker == 0 {
                        // Keep the finding but never correlate a conflicting identity.
                        mark.guid = None;
                        mark.worker = 0;
                    } else if mark.site == 0 && *worker == mark.worker {
                        mark.site = *site;
                    }
                }
            }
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
        let mut latest = BTreeMap::new();
        let mut i = 0;
        for event in self.times(end) {
            while i < anchors.len() && anchors[i].ms <= event.ms {
                latest.insert(anchors[i].site, &anchors[i]);
                i += 1;
            }
            let anchor = if event.site == 0 {
                i.checked_sub(1).map(|j| &anchors[j])
            } else {
                latest.get(&event.site).or_else(|| latest.get(&0)).copied()
            };
            let Some(anchor) =
                anchor.filter(|a| a.compatible(event) && event.ms - a.ms <= seconds * 1000)
            else {
                continue;
            };
            if count == 0 {
                links.push(
                    json!({"From":start,"To":end,"FromUtc":anchor.utc,"ToUtc":event.utc,
                        "SiteId":anchor.site,"SameSite":anchor.site > 0 && event.site == anchor.site}),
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

    fn framework_chain(&self) -> Option<Value> {
        let requests = site_requests(self.times("RequestFramework"));
        for chain in self.times("CompileChain") {
            let Some(site) = requests.get(&chain.site) else {
                continue;
            };
            let i = site.partition_point(|r| r.ms <= chain.ms - chain.chain_duration);
            if i > 0
                && chain.guid.is_some()
                && chain.ms - site[i - 1].ms <= 120000
                && site[i - 1].compatible(chain)
            {
                return Some(json!({"From":"RequestFramework","To":"CompileChain",
                    "SiteId":chain.site,"WorkerGuid":chain.guid,"FromUtc":site[i-1].utc,"ToUtc":chain.utc}));
            }
        }
        None
    }

    // An exact Sysmon identity, a pool unique to the W3C site, a sensitive
    // anonymous response, an unusual child and a listed outbound connection
    // can corroborate one another without an antivirus product. With only a
    // PID the family-specific alert can still trigger urgent host review.
    fn iis_chain(&self) -> Option<Value> {
        let detects = self.times("DefenderIIS");
        let auth = self.times("AuthAnomalyIIS");
        let sites = site_requests(auth);
        let mut fallback = None;
        let mut by_pid: BTreeMap<u64, Vec<&Mark>> = BTreeMap::new();
        for child in self.times("Child").iter().filter(|m| m.worker != 0) {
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
            if !child.compatible(conn) || conn.ms - child.ms > 120000 {
                continue;
            }
            let site = child.site.max(conn.site);
            let linked = sites.get(&site).and_then(|items| {
                let i = items.partition_point(|m| m.ms <= child.ms);
                i.checked_sub(1).map(|k| items[k])
            });
            let Some(req) = linked.or_else(|| {
                let i = auth.partition_point(|m| m.ms <= child.ms);
                i.checked_sub(1).map(|k| &auth[k])
            }) else {
                continue;
            };
            if conn.ms - req.ms > 120000 || !req.compatible(child) || !req.compatible(conn) {
                continue;
            }
            let t = detects.partition_point(|m| m.ms < req.ms - 2000);
            let alert = detects.get(t).filter(|m| {
                m.ms <= req.ms + 120000
                    && m.compatible(req)
                    && m.compatible(child)
                    && m.compatible(conn)
            });
            let strong = linked.is_some()
                && conn.specific
                && child.guid.is_some()
                && child.guid == conn.guid;
            if !strong && alert.is_none() {
                continue;
            }
            let chain = json!({"From":"AuthAnomalyIIS","To":"Connection","WorkerPID":conn.worker,
                "WorkerGuid":conn.guid, "SiteId":site, "SameSite":strong,
                "FromUtc":req.utc,"AlertUtc":alert.map(|a| &a.utc),"ChildUtc":child.utc,"ToUtc":conn.utc});
            if strong {
                return Some(chain);
            }
            fallback = Some(chain);
        }
        fallback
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
                Some("Update" | "Boot" | "DLL" | "HttpSysScope") => false,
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
        let mut host_only = false;
        let mut lead = 0;
        let mut crash = 0;
        let mut direct = vec![req.clone(), def];
        if framework {
            if let Some(chain) = self.framework_chain() {
                strong = true;
                links.push(chain);
            } else {
                host_only = self.n("CompileChain") > 0;
            }
            lead = self.n("CompileLead") + self.n("Compiled");
            for signal in ["CompileChain", "CompileLead", "Compiled"] {
                direct.push(signal.into());
                matched += self.join(&req, signal, 120, &mut links);
            }
        } else {
            crash = self.n("Crash");
            matched += self.join(&req, "Crash", 120, &mut links);
            if let Some(chain) = self.iis_chain() {
                strong = chain["SameSite"] == true;
                host_only = !strong;
                links.push(chain);
            }
        }
        let mut follow = 0;
        for dest in ["Drop", "Task", "Exclusion", "DefenderPayload"] {
            follow += self.join(&req, dest, 300, &mut links);
        }
        let state = if strong {
            "CORRELATED"
        } else if host_only || auth + keys + defender + lead + matched + follow > 0 {
            "REVIEW"
        } else if requests > 0 {
            "ATTEMPT"
        } else if limited {
            "INCOMPLETE"
        } else {
            "NO_INDICATORS"
        };
        let (attribution, explanation, english) = if strong {
            (
                "SITE_LINKED",
                "同一站点与工作进程的证据相关，仍需核实历史配置和实际入口。",
                "Site and worker evidence align. Verify the historical configuration and entry point.",
            )
        } else if host_only {
            (
                "HOST_ONLY",
                "主机行为高度可疑，未能将请求与同一站点和工作进程关联。",
                "High host suspicion. The request could not be tied to the same site and worker.",
            )
        } else if matches!(state, "ATTEMPT" | "REVIEW") {
            (
                "UNVERIFIED",
                "线索不足以确定利用入口。",
                "The available indicators cannot establish the entry point.",
            )
        } else {
            (
                "NONE",
                "未建立漏洞利用关联。",
                "No exploit correlation established.",
            )
        };
        let advice = if strong || host_only {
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
            "Attribution":attribution, "AttributionZh":explanation, "AttributionEn":english,
            "CoverageState":coverage,"CoverageStateZh":cover,"CoverageStateEn":en(cover),
            "RequestCount":requests,"DefenderCount":defender,"WeakCount":weak,"CrashCount":crash,
            "AuthCount":auth,"KeyExposureCount":keys,"NetworkCount":network,
            "ProcessCount":if framework {process.max(self.n("CompileChain")+self.n("CompileLead"))} else {process},"FollowOnCount":follow,"CorrelationCount":matched+follow+u64::from(strong),
            "IncidentAdvice":advice,"IncidentAdviceEn":en(advice),"EvidenceRefs":references.join(" · "),"Links":links})
    }
}

// Imported logs are observations, not proof that the request ran on this host.
// Only the site/worker chains above can return CORRELATED. Never transfer a
// generic IOC or a Defender IIS alert to the kernel HTTP service.
pub(super) fn with_logs(data: &Value, side: &str, mut trace: Value) -> Value {
    let hunt = &data["Hunt"];
    let row = &hunt[side];
    let http = side == "HttpSys";
    let limited = hunt["Limited"] == true
        || if http {
            hunt["HttpSysCoverage"] != true
        } else {
            trace["CoverageState"] == "LIMITED"
        };
    if http {
        trace = json!({"Attribution":"NONE","AttributionZh":"未建立漏洞利用关联。",
            "AttributionEn":"No exploit correlation established.","EvidenceRefs":"","Links":[],
            "RequestCount":0,"DefenderCount":0,"WeakCount":0,"CrashCount":0,"AuthCount":0,
            "KeyExposureCount":0,"NetworkCount":0,"ProcessCount":0,"FollowOnCount":0,"CorrelationCount":0});
    }
    let added = number(&row["Attempts"]).saturating_sub(number(&row["Existing"]));
    let total = trace["RequestCount"].as_u64().unwrap_or_default() + u64::from(added);
    let blocked = u64::from(number(&row["Blocked"])).min(total);
    let review = number(&row["Review"]);
    let state = match trace["IncidentState"].as_str() {
        Some("CORRELATED") => "CORRELATED",
        Some("REVIEW") => "REVIEW",
        _ if review > 0 => "REVIEW",
        _ if blocked > 0 && blocked == total => "BLOCKED",
        _ if total > 0 => "ATTEMPT",
        _ if limited => "INCOMPLETE",
        _ => "NO_INDICATORS",
    };
    let changed = http || trace["IncidentState"] != state;
    let response = match state {
        "CORRELATED" => "多项主机证据相关。立即保全日志、进程与文件，核实入侵路径及密钥影响。",
        "BLOCKED" => "仅见明确的拦截记录。核对同一时段的源站和其他入口，拦截一条请求不能排除其他尝试。",
        "REVIEW" if http => "疑似异常的 HTTP.sys 响应。保全代理和源站日志，核对请求范围、响应边界与返回内容，评估敏感数据是否外泄。",
        "REVIEW" if trace["KeyExposureCount"] != 0 || trace["Attribution"] == "HOST_ONLY" => trace["IncidentAdvice"].as_str().unwrap_or_default(),
        "REVIEW" | "ATTEMPT" if side == "IIS" => "核实同一资源的身份、授权策略与源站响应，排除正常登录和重定向。",
        "REVIEW" | "ATTEMPT" if side == "Framework" => "核对请求与源站响应，结合编译、页面变更和工作进程活动复查。",
        "INCOMPLETE" if http => "缺少可核对的 HTTP/2 范围请求和响应字段。请补充同一时段的代理或网关日志。",
        _ if http => "核对 HTTP.sys 使用情况和代理、源站响应记录。仅凭访问日志无法确认内存泄露。",
        _ => trace["IncidentAdvice"].as_str().unwrap_or_default(),
    }.to_owned();
    let mut advice = vec![response.as_str()];
    if side == "Framework" && data["Exposure"]["MachineKey"] == "SHARED" {
        advice.push(
            "复核共享 MachineKey 的应用边界和访问权限。如确认泄露，协调轮换密钥并使旧票据失效。",
        );
    }
    if side == "Framework" && number(&hunt["ViewState"]) > 0 {
        advice.push(
            "复核 ViewState 异常与发布记录、请求校验失败和会话活动。如确认密钥泄露，协调轮换。",
        );
    }
    if changed {
        trace["IncidentAdvice"] = json!(response);
        trace["IncidentAdviceEn"] = json!(en(&response));
    }
    if added > 0 {
        if trace["Attribution"] == "NONE" {
            trace["Attribution"] = json!("UNVERIFIED");
            let reason = "仅见日志线索，不能据此认定利用成功。";
            trace["AttributionZh"] = json!(reason);
            trace["AttributionEn"] = json!(en(reason));
        }
        let refs = trace["EvidenceRefs"].as_str().unwrap_or_default();
        trace["EvidenceRefs"] = json!(format!("Hunt.{side} ({added}) {refs}").trim());
    }
    trace["ResponseZh"] = json!(advice.join(" "));
    trace["ResponseEn"] = json!(advice.into_iter().map(en).collect::<Vec<_>>().join(" "));
    trace["RequestCount"] = json!(total);
    trace["Blocked"] = json!(blocked);
    trace["Review"] = json!(review);
    let coverage = if limited { "LIMITED" } else { "COMPLETE" };
    for (key, value) in [("IncidentState", state), ("CoverageState", coverage)] {
        let zh = labels()[key][value].as_str().unwrap();
        trace[key] = json!(value);
        trace[format!("{key}Zh")] = json!(zh);
        trace[format!("{key}En")] = json!(en(zh));
    }
    trace
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_incidents_across_three_cves() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../tests/nemes-response.json")).unwrap();
        for case in cases {
            let mut evidence = Evidence::default();
            let mut data = json!({"Counts":{"Request":case["requests"]},"GapGuide":[],"Hunt":case["hunt"],"Exposure":{"MachineKey":"SHARED"}});
            if case["local"] == true {
                evidence.observe("Request", &json!({"Signal":"RequestFramework"}), None);
            }
            if case["alert"] == true {
                evidence.observe("Defender", &json!({"Signal":"DefenderIIS"}), None);
                data["Counts"]["Defender"] = json!(1);
            }
            let d = super::super::evaluate(&data, &evidence);
            let states = json!([
                d["Framework"]["IncidentState"],
                d["IIS"]["IncidentState"],
                d["HttpSys"]["IncidentState"],
                d["IncidentState"]
            ]);
            assert_eq!(states, case["expected"], "{}", case["name"]);
            assert!(
                d["Framework"]["ResponseZh"]
                    .as_str()
                    .unwrap()
                    .contains("MachineKey")
            );
            if case["hunt"]["ViewState"] == 1 {
                assert!(
                    d["Framework"]["ResponseEn"]
                        .as_str()
                        .unwrap()
                        .contains("ViewState")
                );
            }
            if case["local"] == true {
                assert_eq!(d["Framework"]["RequestCount"], 1);
            }
        }
    }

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
                for key in [
                    "IncidentStateEn",
                    "IncidentAdviceEn",
                    "CoverageStateEn",
                    "AttributionEn",
                ] {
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
