//! Read Defender via SCM/registry only. CIM is used for scheduled tasks, never for Defender.
use super::{
    Scan,
    process::{staged_alias, staged_program, suspicious_arguments},
};
use serde_json::json;
use std::{
    collections::HashSet,
    io,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SUCCESS, GetLastError},
    System::{
        Registry::RegEnumValueW,
        Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
            QueryServiceConfigW, QueryServiceStatus, SC_MANAGER_CONNECT, SERVICE_CONTINUE_PENDING,
            SERVICE_DISABLED, SERVICE_PAUSE_PENDING, SERVICE_PAUSED, SERVICE_QUERY_CONFIG,
            SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
            SERVICE_STOP_PENDING, SERVICE_STOPPED,
        },
    },
};
use winreg::{
    RegKey,
    enums::{KEY_QUERY_VALUE, KEY_WOW64_64KEY},
};
use wmi::{IWbemClassWrapper, Variant, WMIConnection};

fn service_state(status: u32, disabled: bool) -> &'static str {
    match status {
        SERVICE_RUNNING if !disabled => "RUNNING",
        SERVICE_RUNNING
        | SERVICE_STOPPED
        | SERVICE_PAUSED
        | SERVICE_PAUSE_PENDING
        | SERVICE_CONTINUE_PENDING
        | SERVICE_START_PENDING
        | SERVICE_STOP_PENDING => "STOPPED",
        _ => "UNKNOWN",
    }
}

pub(super) fn defender_service() -> &'static str {
    // SAFETY: local SCM, query rights only. Each successful open is closed on all paths.
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return "UNKNOWN";
        }
        let service = OpenServiceW(
            scm,
            windows_sys::w!("WinDefend"),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        );
        let absent = service.is_null() && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
        CloseServiceHandle(scm);
        if service.is_null() {
            return if absent { "ABSENT" } else { "UNKNOWN" };
        }
        let mut status = SERVICE_STATUS::default();
        let result = if QueryServiceStatus(service, &mut status) == 0 {
            "UNKNOWN"
        } else if status.dwCurrentState != SERVICE_RUNNING {
            service_state(status.dwCurrentState, false)
        } else {
            // The maximum configuration size is 8 KiB. Use pointer-aligned storage.
            let mut buf = [0usize; 8192 / size_of::<usize>()];
            let config = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            let mut used = 0;
            if QueryServiceConfigW(service, config, size_of_val(&buf) as u32, &mut used) == 0 {
                "UNKNOWN"
            } else {
                service_state(
                    status.dwCurrentState,
                    (*config).dwStartType == SERVICE_DISABLED,
                )
            }
        };
        CloseServiceHandle(service);
        result
    }
}

fn sensitive_exclusions(paths: &[String], processes: &[String], extensions: &[String]) -> bool {
    processes.iter().any(|p| {
        staged_alias(p.trim().trim_matches('"'))
            || p.trim()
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
        staged_alias(path)
            || path.split('\\').any(|dir| dir == "temporary asp.net files")
            || (path.len() == 2
                && path.as_bytes()[0].is_ascii_alphabetic()
                && path.ends_with(':')
                && normalized.contains('\\'))
            || [r"\inetpub\wwwroot", r"\windows\temp", r"\users\public"]
                .iter()
                .any(|dir| path.ends_with(dir))
    })
}

fn optional<T>(value: io::Result<T>) -> io::Result<Option<T>> {
    match value {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

// Only read value names. No exclusion data, policy contents or paths enter a report.
fn exclusion_names(base: &RegKey, category: &str, names: &mut HashSet<String>) -> io::Result<()> {
    let path = format!(r"Exclusions\{category}");
    let Some(key) = optional(base.open_subkey_with_flags(path, KEY_QUERY_VALUE | KEY_WOW64_64KEY))?
    else {
        return Ok(());
    };
    let mut buf = vec![0u16; 16384]; // The maximum registry value name and its terminator.
    for index in 0..=u32::MAX {
        let mut len = buf.len() as u32;
        // SAFETY: the live key is read-only. The writable name buffer holds len UTF-16
        // units, and all optional value-data outputs are null.
        let status = unsafe {
            RegEnumValueW(
                key.raw_handle(),
                index,
                buf.as_mut_ptr(),
                &mut len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        match status {
            ERROR_NO_MORE_ITEMS => return Ok(()),
            ERROR_SUCCESS => {
                let name = String::from_utf16(&buf[..len as usize]).map_err(io::Error::other)?;
                if !name.trim().is_empty() {
                    names.insert(name.trim().to_lowercase());
                }
            }
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    Err(io::Error::other("Incomplete registry enumeration"))
}

#[derive(Default)]
struct Exclusions {
    groups: [HashSet<String>; 3],
    policy_only: bool,
}

fn defender_registry() -> io::Result<Option<Exclusions>> {
    let policy = optional(super::registry(
        r"SOFTWARE\Policies\Microsoft\Windows Defender",
    ))?;
    let mut result = Exclusions::default();
    if let Some(key) = &policy {
        if optional(key.get_value::<u32, _>("HideExclusionsFromLocalAdmins"))? == Some(1) {
            return Ok(None);
        }
        result.policy_only =
            optional(key.get_value::<u32, _>("DisableLocalAdminMerge"))? == Some(1);
    }
    let local = if result.policy_only {
        None
    } else {
        Some(super::registry(r"SOFTWARE\Microsoft\Windows Defender")?)
    };
    for root in [local, policy].into_iter().flatten() {
        for (category, names) in ["Paths", "Processes", "Extensions"]
            .into_iter()
            .zip(&mut result.groups)
        {
            exclusion_names(&root, category, names)?;
        }
    }
    Ok(Some(result))
}

fn defender(
    s: &mut Scan,
    recheck: impl FnOnce() -> &'static str,
    read: impl FnOnce() -> io::Result<Option<Exclusions>>,
) {
    s.data["DefenderLive"] = json!("SKIPPED");
    s.data["DefenderExclusions"] = json!(null);
    // Never upgrade an initially inactive or unknown service during this scan.
    if s.data["DefenderService"] == "RUNNING" {
        s.data["DefenderService"] = json!(recheck());
    }
    match s.data["DefenderService"].as_str() {
        Some("RUNNING") => {}
        Some("ABSENT" | "STOPPED") => return,
        _ => {
            s.gap(
                "Defender",
                "无法核实 WinDefend 服务状态，已跳过实时配置检查",
            );
            return;
        }
    }
    s.data["DefenderLive"] = json!("UNAVAILABLE");
    let result = match read() {
        Ok(Some(result)) => result,
        Ok(None) => {
            s.gap("Defender", "需核对集中管理的排除策略");
            return;
        }
        Err(_) => {
            s.gap("Defender", "无法读取 Defender 排除项");
            return;
        }
    };
    if result.policy_only {
        s.gap("Defender", "需核对集中管理的排除策略");
    }
    let [paths, processes, extensions] = result
        .groups
        .map(|group| group.into_iter().collect::<Vec<_>>());
    let mut counts =
        json!({"Paths":paths.len(),"Processes":processes.len(),"Extensions":extensions.len()});
    s.data["DefenderLive"] = json!("READ");
    s.data["DefenderExclusions"] = counts.clone();
    if !paths.is_empty() || !processes.is_empty() || !extensions.is_empty() {
        let (category, rule) = if sensitive_exclusions(&paths, &processes, &extensions) {
            counts["Signal"] = json!("Exclusion");
            (
                "Defender",
                "Defender 排除范围涉及站点、工作进程、脚本类型或敏感目录",
            )
        } else {
            ("Inventory", "已配置 Defender 排除项，供核对策略")
        };
        s.finding(category, rule, "仅记录各类数量", None, counts);
    }
}

fn sensitive_action(command: &str, arguments: &str) -> bool {
    let command = command
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_ascii_lowercase();
    if staged_program(&command) {
        return true;
    }
    let name = command.rsplit('\\').next().unwrap_or("");
    let launcher = name.strip_suffix(".exe").unwrap_or(name);
    matches!(
        launcher,
        "powershell"
            | "pwsh"
            | "powershell_ise"
            | "cmd"
            | "cscript"
            | "wscript"
            | "mshta"
            | "rundll32"
            | "regsvr32"
            | "certutil"
            | "bitsadmin"
    ) && suspicious_arguments(name, arguments, false)
}

// Parse only direct Exec actions. Do not copy task XML, credentials or raw
// arguments into evidence. Registration metadata and comments are not actions.
pub(super) fn suspicious_task_xml(xml: &str) -> bool {
    if xml.is_empty() || xml.len() > 256 * 1024 {
        return false;
    }
    let Ok(doc) = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 16_384,
            ..Default::default()
        },
    ) else {
        return false;
    };
    let root = doc.root_element();
    let ns = root.tag_name().namespace();
    if root.tag_name().name() != "Task"
        || !matches!(
            ns,
            None | Some("http://schemas.microsoft.com/windows/2004/02/mit/task")
        )
    {
        return false;
    }
    root.children()
        .filter(|n| n.tag_name().namespace() == ns && n.tag_name().name() == "Actions")
        .flat_map(|a| a.children())
        .filter(|n| n.tag_name().namespace() == ns && n.tag_name().name() == "Exec")
        .any(|exec| {
            let field = |name| {
                exec.children()
                    .find(|n| n.tag_name().namespace() == ns && n.tag_name().name() == name)
                    .and_then(|n| n.text())
                    .unwrap_or_default()
            };
            sensitive_action(field("Command"), field("Arguments"))
        })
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
                json!({"Signal":"Task"}),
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
    } else {
        defender(s, defender_service, defender_registry);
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

    fn sample(state: &str) -> Scan {
        let mut s = Scan::new(Default::default(), r"C:\Windows".into());
        s.data["DefenderService"] = json!(state);
        s
    }

    #[test]
    fn defender_service_requires_an_unambiguous_running_state() {
        assert_eq!(service_state(SERVICE_RUNNING, false), "RUNNING");
        assert_eq!(service_state(SERVICE_RUNNING, true), "STOPPED");
        assert_eq!(service_state(0, false), "UNKNOWN");
        for state in [
            SERVICE_STOPPED,
            SERVICE_PAUSED,
            SERVICE_START_PENDING,
            SERVICE_STOP_PENDING,
            SERVICE_CONTINUE_PENDING,
            SERVICE_PAUSE_PENDING,
        ] {
            assert_eq!(service_state(state, false), "STOPPED");
        }
    }

    #[test]
    fn never_query_configuration_if_either_service_check_is_inactive() {
        for state in ["ABSENT", "STOPPED", "UNKNOWN"] {
            let mut scan = sample(state);
            defender(
                &mut scan,
                || panic!("must not recheck"),
                || panic!("must not read"),
            );
            assert_eq!(scan.data["DefenderService"], state);
            assert_eq!(scan.data["DefenderLive"], "SKIPPED");
            assert_eq!(scan.data["Counts"]["Defender"], 0);
            assert_eq!(
                scan.data["GapGuide"].as_array().unwrap().len(),
                usize::from(state == "UNKNOWN")
            );
            let mut changed = sample("RUNNING");
            defender(&mut changed, || state, || panic!("must not read"));
            assert_eq!(changed.data["DefenderService"], state);
            assert_eq!(changed.data["DefenderLive"], "SKIPPED");
            assert!(changed.data["DefenderExclusions"].is_null());
        }
    }

    #[test]
    fn unreadable_or_hidden_defender_settings_are_not_an_empty_configuration() {
        for result in [
            Ok(None),
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        ] {
            let mut scan = sample("RUNNING");
            defender(&mut scan, || "RUNNING", || result);
            assert_eq!(scan.data["DefenderLive"], "UNAVAILABLE");
            assert!(scan.data["DefenderExclusions"].is_null());
            assert_eq!(scan.data["Counts"]["Defender"], 0);
            assert_eq!(scan.data["GapGuide"][0]["Area"], "Defender");
        }
        let mut scan = sample("RUNNING");
        let mut items = Exclusions::default();
        items.groups[0].insert(r"D:\private\cache".into());
        defender(&mut scan, || "RUNNING", || Ok(Some(items)));
        assert_eq!(scan.data["DefenderLive"], "READ");
        assert_eq!(
            scan.data["DefenderExclusions"],
            json!({"Paths":1,"Processes":0,"Extensions":0})
        );
        assert_eq!(scan.data["Counts"]["Defender"], 0);
        assert!(!scan.data["Findings"].to_string().contains("private"));
    }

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
    fn separate_task_actions_from_descriptions_and_script_arguments() {
        let action = r"<Exec><Command>C:\ProgramData\fixture\dllhost.exe</Command></Exec>";
        let xml = format!("<Task><Actions>{action}</Actions></Task>");
        assert!(suspicious_task_xml(&xml));
        assert!(suspicious_task_xml(&xml.replace(
            "<Task>",
            r#"<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">"#
        )));
        assert!(suspicious_task_xml(
            r"<Task><Actions><Exec><Command>cmd.exe</Command><Arguments>/c %TEMP%\fixture.cmd</Arguments></Exec></Actions></Task>"
        ));
        assert!(!suspicious_task_xml(&format!("<!DOCTYPE Task>{xml}")));
        assert!(!suspicious_task_xml(&format!(
            "<Task><RegistrationInfo>{action}</RegistrationInfo></Task>"
        )));
        assert!(!suspicious_task_xml(
            &xml.replace("<Task>", r#"<Task xmlns="urn:other">"#)
        ));
        assert!(!sensitive_action(
            r"C:\Users\member\AppData\Local\Vendor\Update.exe",
            ""
        ));
        let maintenance = r"-File C:\Users\member\AppData\Vendor\rollup.ps1";
        assert!(!sensitive_action("powershell", maintenance));
        assert!(suspicious_arguments("powershell", maintenance, true));
        assert!(sensitive_action(
            "powershell",
            r"-File C:\Users\member\AppData\Local\Temp\fixture.ps1"
        ));
        assert!(!sensitive_action(r"C:\Windows\System32\dllhost.exe", ""));
        assert!(!sensitive_action(r"C:\ProgramData\Vendor\update.exe", ""));
        assert!(!sensitive_action(
            "cmd.exe",
            "/c echo https://example.invalid"
        ));
        assert!(!sensitive_action(
            "powershell",
            r"-File D:\Deploy\rollup.ps1 -Out C:\Temp\report.ps1"
        ));
        assert!(sensitive_exclusions(
            &[r"D:\Framework\Temporary ASP.NET Files\x".into()],
            &[],
            &[]
        ));
        assert!(sensitive_exclusions(
            &[],
            &[r"C:\ProgramData\fixture\dllhost.exe".into()],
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
