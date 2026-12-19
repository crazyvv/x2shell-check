//! Bilingual text shipped only in the Windows executable.
use serde_json::Value;
use std::sync::LazyLock;

pub(super) fn labels() -> &'static Value {
    static LABELS: LazyLock<Value> = LazyLock::new(|| {
        serde_json::from_str(include_str!("labels.json")).expect("embedded NemesIIS labels")
    });
    &LABELS
}

pub(super) fn en(text: &str) -> String {
    static DICT: LazyLock<Value> = LazyLock::new(|| {
        serde_json::from_str(include_str!("english.json")).expect("embedded NemesIIS text")
    });
    if let Some(value) = DICT[text].as_str() {
        return value.into();
    }
    if text.is_ascii() {
        return text.into();
    }
    if let Some(n) = text
        .strip_prefix("需复核 (")
        .and_then(|s| s.strip_suffix(')'))
    {
        return format!("Review required ({n})");
    }
    if let Some(mode) = text.strip_prefix("集中模式 ") {
        return format!("Centralized logging ({mode})");
    }
    if let Some((n, m)) = text
        .strip_suffix(" 个站点配置 W3C")
        .and_then(|s| s.split_once(" / "))
    {
        return format!("W3C configured on {n} of {m} sites");
    }
    if let Some(kb) = text
        .strip_prefix("未检出 ")
        .and_then(|s| s.strip_suffix("，核实替代更新或安装记录"))
    {
        return format!("{kb} was not found. Check superseding updates and installation records.");
    }
    if let Some((v, bits)) = text
        .strip_prefix("缺少 CLR")
        .and_then(|s| s.strip_suffix(" 位 System.Web.dll 证据"))
        .and_then(|s| s.split_once(' '))
    {
        return format!("Missing evidence for the {bits}-bit CLR {v} copy of System.Web.dll.");
    }
    if let Some((name, reason)) = text
        .strip_prefix("w3wp.exe 启动 ")
        .and_then(|s| s.rsplit_once('，'))
        && let Some(reason) = DICT[reason].as_str()
    {
        return format!("w3wp.exe launched {name}. {reason}");
    }
    if let Some(id) = text.strip_prefix("高权限组新增成员，事件 ") {
        return format!("A member was added to a privileged group (event {id}).");
    }
    if let Some(id) = text
        .strip_prefix("账户、组或计划任务变更，事件 ")
        .and_then(|s| s.strip_suffix("，供核对变更记录"))
    {
        return format!(
            "Account, group or scheduled task change (event {id}). Compare with change records."
        );
    }
    if let Some(id) = text
        .strip_prefix("相关 Defender 检测或处置，事件 ")
        .and_then(|s| s.strip_suffix("（核对是否已拦截）"))
    {
        return format!(
            "Related Defender detection or action (event {id}). Confirm whether the activity was blocked."
        );
    }
    if let Some((base, n)) = text
        .strip_suffix(" 条线索需复核，请先保全日志和主机证据。")
        .and_then(|s| s.rsplit_once(" 另有 "))
    {
        return format!(
            "{} Preserve logs and host evidence first, then review the separate findings ({n}).",
            en(base)
        );
    }
    if let Some(path) = text.strip_suffix(" (尾部片段)") {
        return format!("{path} (file tail)");
    }
    if let Some((path, n)) = text.strip_suffix(')').and_then(|s| s.rsplit_once(" (行 ")) {
        return format!("{path} (line {n})");
    }
    if text.contains('、')
        && [
            "W3SVC ",
            "InetStp ",
            "Windows 功能 ",
            "applicationHost.config",
            "w3wp.exe 进程",
            "组件维护服务要求重启",
            "Windows 更新要求重启",
        ]
        .iter()
        .any(|p| text.starts_with(p))
    {
        return text.split('、').map(en).collect::<Vec<_>>().join(", ");
    }
    if let Some(feature) = text.strip_prefix("Windows 功能 ") {
        return format!("Windows feature {feature}");
    }
    text.into()
}

pub(super) fn next_step(area: &str) -> &'static str {
    match area {
        "TraceScope" => "缩短单次回溯时段，按时间窗口复查原始日志。",
        "AuthScope" => "对照 W3C 方法、状态、用户字段和应用授权日志，不依据成功状态码推断绕过。",
        "NetworkScope" => "对照 Sysmon 网络和 DNS 日志、安全事件 5156 及终端外联记录。",
        "CrashScope" => "核对 Application Error、WER 和 WAS 的事件留存及应用池维护时间。",
        "Host" => "核对管理员权限、Windows 版本和 .NET 分支。旧系统请查微软支持范围。",
        "Update" | "Boot" => {
            "对照更新管理记录、替代更新与上次开机时间。仅回收应用池无法证明已整机重启。"
        }
        "DLL" => "核对 32 位和 64 位 Framework 及全局程序集缓存（GAC）中的 System.Web.dll。",
        "Worker" | "Sysmon7" => {
            "核对工作进程启动后的 Sysmon 事件 7 或终端模块加载记录。磁盘版本无法证明加载时的版本。"
        }
        "IIS" => {
            "分别核对 Windows 的 IIS 角色、W3SVC 服务及站点配置。权限不足时请用管理员身份复查。"
        }
        "Modules" => "核对站点、应用、模块清单和共享配置。对照已批准的部署记录。",
        "ASPNET1309" => "核对应用程序日志的 ASP.NET 事件和留存时间，并与站点请求记录交叉验证。",
        "Hunt" | "HttpSysScope" => "请补充缺失时段的日志，检查字段和读取上限，再复核来源和时间线。",
        "QueryScope" | "IISLog" | "HTTPERR" => {
            "核对 W3C 日志目录、留存天数和归档，并对照防火墙记录复查缺失时段。"
        }
        "Security" | "Security4688" | "Sysmon1" | "Account" => {
            "核对安全审计设置和留存时间，向集中日志平台查询同一时间段的记录。"
        }
        "DefenderScope" => "如使用其他防护产品，请核对其历史告警或集中日志。无需启动 Defender。",
        "Tasks" | "Defender" => "对照集中防护策略、任务清单和变更记录，核实最近的调整。",
        "Limit" => "在业务低峰缩短回溯天数后重新检查，用集中审计记录补齐未覆盖的时段。",
        _ => "核对本机站点目录、访问权限和读取上限，单独复核跳过的文件。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_label_and_gap_has_an_english_equivalent() {
        for group in labels().as_object().unwrap().values() {
            for text in group.as_object().unwrap().values() {
                assert!(en(text.as_str().unwrap()).is_ascii(), "{text}");
            }
        }
        for area in labels()["Area"].as_object().unwrap().keys() {
            let help = next_step(area);
            let english = en(help);
            assert!(english.is_ascii(), "{area}");
            assert!(!help.contains("--") && !english.contains("--"), "{area}");
        }
    }
}
