//! Read local CIM providers directly. Never serialize preferences, task commands or arguments.
use super::Scan;
use serde_json::json;
use wmi::{IWbemClassWrapper, Variant, WMIConnection};

fn sensitive_exclusions(paths: &[String], processes: &[String], extensions: &[String]) -> bool {
    processes.iter().any(|p| {
        p.trim()
            .trim_matches('"')
            .rsplit(['\\', '/'])
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("w3wp.exe"))
    }) || extensions.iter().any(|ext| {
        matches!(
            ext.trim()
                .trim_start_matches('*')
                .trim_start_matches('.')
                .to_ascii_lowercase()
                .as_str(),
            "asp" | "aspx" | "ashx" | "asmx"
        )
    }) || paths.iter().any(|p| {
        let normalized = p.trim().replace('/', "\\").to_ascii_lowercase();
        let path = normalized.trim_end_matches('*').trim_end_matches('\\');
        (path.len() == 2
            && path.as_bytes()[0].is_ascii_alphabetic()
            && path.ends_with(':')
            && normalized.contains('\\'))
            || [r"\inetpub\wwwroot", r"\windows\temp", r"\users\public"]
                .iter()
                .any(|dir| path.ends_with(dir))
    })
}

fn defender(s: &mut Scan) -> Option<()> {
    let db = WMIConnection::with_namespace_path(r"ROOT\Microsoft\Windows\Defender").ok()?;
    let row = db
        .exec_query("SELECT * FROM MSFT_MpPreference")
        .ok()?
        .next()?
        .ok()?;
    if matches!(
        row.get_property("DisableLocalAdminMerge"),
        Ok(Variant::Bool(true))
    ) || super::reg_dword(
        r"SOFTWARE\Policies\Microsoft\Windows Defender",
        "HideExclusionsFromLocalAdmins",
    ) == Some(1)
    {
        s.gap("Defender", "需核对集中管理的排除策略");
    }
    let values = |key: &str| -> Option<Vec<String>> {
        let mut items = match row.get_property(key).ok()? {
            Variant::Null | Variant::Empty => Vec::new(),
            values => Vec::<String>::try_from(values).ok()?,
        };
        items.retain(|item| !item.trim().is_empty());
        Some(items)
    };
    let paths = values("ExclusionPath")?;
    let processes = values("ExclusionProcess")?;
    let extensions = values("ExclusionExtension")?;
    let counts =
        json!({"Paths":paths.len(),"Processes":processes.len(),"Extensions":extensions.len()});
    s.data["DefenderExclusions"] = counts.clone();
    if !paths.is_empty() || !processes.is_empty() || !extensions.is_empty() {
        let (category, rule) = if sensitive_exclusions(&paths, &processes, &extensions) {
            (
                "Defender",
                "Defender 排除范围涉及站点、工作进程、脚本类型或敏感目录",
            )
        } else {
            ("Inventory", "已配置 Defender 排除项，供核对策略")
        };
        s.finding(category, rule, "仅记录各类数量", None, counts);
    }
    Some(())
}

fn sensitive_action(command: &str, arguments: &str) -> bool {
    let command = command
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_ascii_lowercase();
    let sensitive = |text: &str| {
        [r"\temp\", r"\users\public\", r"\inetpub\wwwroot\"]
            .iter()
            .any(|path| text.contains(path))
    };
    if sensitive(&command) {
        return true;
    }
    let name = command.rsplit('\\').next().unwrap_or("");
    if !matches!(
        name.strip_suffix(".exe").unwrap_or(name),
        "powershell" | "pwsh" | "cmd" | "cscript" | "wscript" | "mshta"
    ) {
        return false;
    }
    let args = arguments.to_ascii_lowercase();
    sensitive(&args)
        || args.contains("http://")
        || args.contains("https://")
        || args
            .split_whitespace()
            .any(|token| matches!(token, "-enc" | "-encodedcommand"))
}

fn inspect_task(s: &mut Scan, row: &IWbemClassWrapper) -> Option<()> {
    let Variant::Array(actions) = row.get_property("Actions").ok()? else {
        return None;
    };
    for action in actions {
        let Variant::Object(action) = action else {
            return None;
        };
        // Other task types, such as COM handlers, do not have executable parameters.
        if !action
            .class()
            .ok()?
            .eq_ignore_ascii_case("MSFT_TaskExecAction")
        {
            continue;
        }
        let Variant::String(command) = action.get_property("Execute").ok()? else {
            return None;
        };
        let arguments = match action.get_property("Arguments").ok()? {
            Variant::String(value) => value,
            Variant::Null | Variant::Empty => String::new(),
            _ => return None,
        };
        if sensitive_action(&command, &arguments) {
            let Variant::String(folder) = row.get_property("TaskPath").ok()? else {
                return None;
            };
            let Variant::String(name) = row.get_property("TaskName").ok()? else {
                return None;
            };
            s.finding(
                "Persistence",
                "计划任务从敏感目录执行或通过解释器调用可疑参数",
                &format!("{folder}{name}"),
                None,
                json!(null),
            );
            break;
        }
    }
    Some(())
}

fn tasks(s: &mut Scan) -> Option<()> {
    let db = WMIConnection::with_namespace_path(r"ROOT\Microsoft\Windows\TaskScheduler").ok()?;
    let rows = db
        .exec_query("SELECT TaskName, TaskPath, Actions FROM MSFT_ScheduledTask")
        .ok()?;
    let mut complete = true;
    for (n, row) in rows.enumerate() {
        if s.expired() {
            s.gap("Tasks", "超时未采集");
            break;
        }
        if n >= s.options.max_files as usize {
            s.gap_en(
                "Tasks",
                "达到计划任务读取上限",
                "The scheduled task read limit was reached.",
            );
            break;
        }
        if row.ok().and_then(|row| inspect_task(s, &row)).is_none() {
            complete = false;
        }
    }
    complete.then_some(())
}

pub(super) fn collect(s: &mut Scan) {
    if s.expired() {
        s.gap("Defender", "超时未采集");
    } else if defender(s).is_none() {
        s.gap("Defender", "无法读取 Defender 排除项");
    }
    if s.expired() {
        s.gap("Tasks", "超时未采集");
    } else if tasks(s).is_none() {
        s.gap("Tasks", "无法完整读取计划任务");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_exclusions_do_not_trigger_defender_alerts() {
        assert!(!sensitive_exclusions(
            &[r"D:\Vendor\cache".into()],
            &["otherw3wp.exe".into()],
            &["log".into()]
        ));
        assert!(sensitive_exclusions(
            &[],
            &[r"C:\Windows\System32\inetsrv\W3WP.EXE".into()],
            &[]
        ));
        assert!(sensitive_exclusions(&[], &[], &["*.ASHX".into()]));
        assert!(sensitive_exclusions(
            &[r"D:\inetpub\wwwroot\*".into()],
            &[],
            &[]
        ));
    }

    #[test]
    fn separate_routine_updaters_from_sensitive_task_actions() {
        assert!(!sensitive_action(
            r"D:\Vendor\update.exe",
            "https://example.invalid/version"
        ));
        assert!(!sensitive_action(
            "cmd.exe",
            r"/c D:\Vendor\maintenance.cmd"
        ));
        assert!(sensitive_action(r"C:\Windows\Temp\fixture.exe", ""));
        assert!(sensitive_action(
            "wscript.exe",
            r"C:\Users\Public\fixture.vbs"
        ));
    }
}
