//! 本地靶场：只监听回环地址，用于演示与端到端自测，不产生外部流量。
//!
//! 四个模式对应四种判定结果：`vuln`（注入生效）、`patched`（拒绝特制路径）、
//! `core`（Kestrel 栈，不受影响）、`waf`（前置拦截）。靶场只按路径特征回包，
//! 不执行任何代码——它的作用是把"注入确认 / 未复现 / 不受影响 / 被拦截"四条
//! 分支的判定逻辑跑通。
use anyhow::{Result, bail};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub(crate) const MODES: [&str; 4] = ["vuln", "patched", "core", "waf"];
pub(crate) const LAB_MACHINE: &str = "LAB-HOST";

const INJECT_MARK: &str = "/Windows/WinSxS/";
const TOKEN_MARK: &str = "(X(A))/";

/// 起一个靶场；`bind` 必须是回环地址。
pub async fn serve_lab(mode: &str, bind: &str, port: u16) -> Result<()> {
    let mode = mode.to_ascii_lowercase();
    if !MODES.contains(&mode.as_str()) {
        bail!("未知靶场模式 {mode}，可选：{}", MODES.join(" / "));
    }
    if !(bind.starts_with("127.") || bind == "::1" || bind == "[::1]") {
        bail!("靶场只允许监听回环地址（当前 {bind}）");
    }
    let listener = TcpListener::bind((bind, port)).await?;
    let addr = listener.local_addr()?;
    println!("NemesIIS 靶场已启动：http://{addr}/  模式={mode}");
    println!("这只是一个本地回环演示目标，不接触任何外部主机。按 Ctrl+C 结束。");
    loop {
        let (stream, _) = listener.accept().await?;
        let mode = mode.clone();
        tokio::spawn(async move {
            let _ = handle(stream, &mode).await;
        });
    }
}

async fn handle(mut stream: TcpStream, mode: &str) -> Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut chunk)).await??;
        if read == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..read]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 64 * 1024 {
            break;
        }
    }
    let request = String::from_utf8_lossy(&buf).into_owned();
    let target = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_owned();
    let (status, headers, body) = reply(mode, &target, &request);
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    out.push_str("Connection: close\r\n\r\n");
    out.push_str(&body);
    stream.write_all(out.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

fn reply(
    mode: &str,
    target: &str,
    request: &str,
) -> (&'static str, Vec<(&'static str, String)>, String) {
    let injection = target.contains(INJECT_MARK);
    let special = injection || target.contains(TOKEN_MARK) || target.contains("/...");
    let read_output = target.contains("r.WriteFile");
    let spawn = request.to_ascii_lowercase().contains("\r\nx-c:");
    match mode {
        "core" => (
            "200 OK",
            vec![
                ("Server", "Kestrel".to_owned()),
                ("Content-Type", "text/html".to_owned()),
            ],
            "<!doctype html><title>ASP.NET Core</title>".into(),
        ),
        "waf" if special => (
            "403 Forbidden",
            vec![
                ("Server", "Microsoft-IIS/10.0".to_owned()),
                ("Content-Type", "text/html".to_owned()),
            ],
            "Request rejected by mod_security".into(),
        ),
        "patched" if injection => (
            "404 Not Found",
            vec![
                ("Server", "Microsoft-IIS/10.0".to_owned()),
                ("X-AspNet-Version", "4.0.30319".to_owned()),
            ],
            "<h1>404</h1>".into(),
        ),
        "patched" if target.contains("/...") => (
            "400 Bad Request",
            vec![
                ("Server", "Microsoft-IIS/10.0".to_owned()),
                ("X-AspNet-Version", "4.0.30319".to_owned()),
            ],
            "Bad Request".into(),
        ),
        "vuln" if read_output => (
            "200 OK",
            vec![
                ("Server", "Microsoft-IIS/10.0".to_owned()),
                ("X-Powered-By", "ASP.NET".to_owned()),
                ("X-AspNet-Version", "4.0.30319".to_owned()),
                ("Content-Type", "text/plain".to_owned()),
            ],
            format!("{LAB_MACHINE}\\tester\r\nNEMESIIS-END"),
        ),
        "vuln" if spawn => (
            "200 OK",
            vec![
                ("Server", "Microsoft-IIS/10.0".to_owned()),
                ("X-Powered-By", "ASP.NET".to_owned()),
                ("X-AspNet-Version", "4.0.30319".to_owned()),
                ("Content-Type", "text/html".to_owned()),
            ],
            String::new(),
        ),
        "vuln" if injection => {
            let nonce = nonce_in(target);
            (
                "200 OK",
                vec![
                    ("Server", "Microsoft-IIS/10.0".to_owned()),
                    ("X-Powered-By", "ASP.NET".to_owned()),
                    ("X-AspNet-Version", "4.0.30319".to_owned()),
                    ("X-NemesiIS", nonce.unwrap_or_default()),
                    ("Content-Type", "text/html".to_owned()),
                ],
                format!("NEMESIIS-RCE:{LAB_MACHINE}"),
            )
        }
        _ => (
            "200 OK",
            vec![
                ("Server", "Microsoft-IIS/10.0".to_owned()),
                ("X-Powered-By", "ASP.NET".to_owned()),
                ("X-AspNet-Version", "4.0.30319".to_owned()),
                ("Set-Cookie", "ASP.NET_SessionId=lab; path=/".to_owned()),
                ("Content-Type", "text/html; charset=utf-8".to_owned()),
            ],
            "<html><input type=\"hidden\" name=\"__VIEWSTATE\" value=\"lab\"></html>".into(),
        ),
    }
}

/// 从注入体中取回本次 nonce：`…%E2%80%9C<nonce>%E2%80%9D…`。
fn nonce_in(target: &str) -> Option<String> {
    let marker = "=%E2%80%9C";
    let start = target.find(marker)? + marker.len();
    let rest = target.get(start..)?;
    let value: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    (value.len() >= 8).then_some(value)
}

/// 在回环随机端口起一个靶场实例，返回端口；进程退出即释放。
pub async fn spawn_lab(mode: &str) -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let mode = mode.to_ascii_lowercase();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let mode = mode.clone();
            tokio::spawn(async move {
                let _ = handle(stream, &mode).await;
            });
        }
    });
    // 等监听可用
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(port)
}

/// 四种靶场模式各跑一次注入验证，用于 `nemes-selftest` 与文档演示。
pub async fn self_check() -> Result<serde_json::Value> {
    let expectations = [
        ("vuln", "INJECTION_CONFIRMED"),
        ("patched", "PATCHED"),
        ("core", "PATCHED"),
        ("waf", "BLOCKED"),
    ];
    let mut rows = Vec::new();
    let mut all_ok = true;
    for (mode, expected) in expectations {
        let port = spawn_lab(mode).await?;
        let target = crate::nemes_iis::Target {
            https: false,
            host: "127.0.0.1".into(),
            ip: "127.0.0.1".parse()?,
            port,
            explicit_port: Some(port),
            insecure: false,
            fallback: false,
            timeout: Duration::from_secs(5),
            user_agent: format!("x2shell-check/{}", env!("CARGO_PKG_VERSION")),
        };
        let options = crate::nemes_iis::PocOptions {
            ack: true,
            winsxs: vec![
                "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.30319.0_none_0000000000000000"
                    .into(),
            ],
            ..crate::nemes_iis::PocOptions::default()
        };
        let poc =
            crate::nemes_iis::run_poc(&target, "/default.aspx", true, "LIKELY", &options).await;
        let ok = poc.status == expected;
        all_ok &= ok;
        rows.push(serde_json::json!({
            "mode": mode,
            "expected": expected,
            "status": poc.status,
            "label": poc.label(),
            "message": poc.message,
            "requests": poc.requests.len(),
            "precheck": poc.precheck,
            "ok": ok,
        }));
    }
    Ok(serde_json::json!({"all_passed":all_ok,"modes":rows}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nemes_iis::poc::{
        DEFAULT_DOTS, EXEC_CONFIRMED, PocOptions, STATUS_BLOCKED, STATUS_CONFIRMED, STATUS_PATCHED,
        run_exec, run_poc,
    };
    use crate::nemes_iis::raw::Target;
    use std::net::IpAddr;

    async fn spawn(mode: &str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mode = mode.to_owned();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let mode = mode.clone();
                tokio::spawn(async move {
                    let _ = handle(stream, &mode).await;
                });
            }
        });
        port
    }

    fn target(port: u16) -> Target {
        Target {
            https: false,
            host: "127.0.0.1".into(),
            ip: "127.0.0.1".parse::<IpAddr>().unwrap(),
            port,
            explicit_port: Some(port),
            insecure: false,
            fallback: false,
            timeout: Duration::from_secs(5),
            user_agent: "x2shell-check-lab".into(),
        }
    }

    fn options() -> PocOptions {
        PocOptions {
            ack: true,
            dots: DEFAULT_DOTS,
            winsxs: vec![
                "x86_netfx4-aspnet_webadmin_test_4.0.30319.0_none_0000000000000000".into(),
            ],
            ..PocOptions::default()
        }
    }

    #[tokio::test]
    async fn vulnerable_lab_confirms_injection_end_to_end() {
        let port = spawn("vuln").await;
        let poc = run_poc(&target(port), "/default.aspx", true, "LIKELY", &options()).await;
        assert_eq!(poc.status, STATUS_CONFIRMED, "{}", poc.message);
        assert!(poc.exploitation_confirmed);
        assert!(poc.message.contains("canary"));
    }

    #[tokio::test]
    async fn patched_lab_does_not_confirm_and_waf_is_reported_as_blocked() {
        let port = spawn("patched").await;
        let poc = run_poc(&target(port), "/default.aspx", true, "LIKELY", &options()).await;
        assert_eq!(poc.status, STATUS_PATCHED, "{}", poc.message);
        assert!(!poc.exploitation_confirmed);

        let port = spawn("waf").await;
        let poc = run_poc(&target(port), "/default.aspx", true, "LIKELY", &options()).await;
        assert_eq!(poc.status, STATUS_BLOCKED, "{}", poc.message);
        assert!(poc.waf_hint.is_some());
    }

    #[tokio::test]
    async fn without_ack_or_on_ineligible_target_the_poc_is_skipped() {
        let port = spawn("vuln").await;
        let mut opts = options();
        opts.ack = false;
        let poc = run_poc(&target(port), "/default.aspx", true, "LIKELY", &opts).await;
        assert_eq!(poc.status, "SKIPPED");
        let poc = run_poc(&target(port), "/default.aspx", false, "LIKELY", &options()).await;
        assert_eq!(poc.status, "SKIPPED");
        let poc = run_poc(
            &target(port),
            "/default.aspx",
            true,
            "NOT_AFFECTED",
            &options(),
        )
        .await;
        assert_eq!(poc.status, "SKIPPED");
    }

    #[tokio::test]
    async fn core_lab_shows_precheck_states_without_injection_effect() {
        let port = spawn("core").await;
        let poc = run_poc(&target(port), "/", true, "LIKELY", &options()).await;
        assert_ne!(poc.status, STATUS_CONFIRMED);
        assert_eq!(poc.precheck.legacy_path, "接受");
    }

    #[tokio::test]
    async fn vulnerable_lab_confirms_command_execution_end_to_end() {
        let port = spawn("vuln").await;
        let mut opts = options();
        opts.read_delay_ms = 0;
        opts.read_retries = 2;
        let exec = run_exec(
            &target(port),
            "/default.aspx",
            true,
            "LIKELY",
            &opts,
            "whoami",
        )
        .await;
        assert_eq!(exec.status, EXEC_CONFIRMED, "{}", exec.message);
        assert!(exec.stdout.contains(LAB_MACHINE), "{}", exec.stdout);
        assert!(exec.requests.len() >= 2);
    }

    #[tokio::test]
    async fn patched_lab_does_not_confirm_command_execution() {
        let port = spawn("patched").await;
        let mut opts = options();
        opts.read_delay_ms = 0;
        opts.read_retries = 1;
        let exec = run_exec(
            &target(port),
            "/default.aspx",
            true,
            "LIKELY",
            &opts,
            "whoami",
        )
        .await;
        assert_ne!(exec.status, EXEC_CONFIRMED, "{}", exec.message);
        assert!(!exec.stdout.contains(LAB_MACHINE));
    }

    #[test]
    fn nonce_round_trips_through_the_injection_body() {
        let body = crate::nemes_iis::poc::injection_preview(
            "/",
            "x86_netfx4-aspnet_webadmin_test_4.0.30319.0_none_0000000000000000",
            DEFAULT_DOTS,
        );
        assert_eq!(nonce_in(&body).as_deref(), Some("0123456789abcdef"));
    }
}
