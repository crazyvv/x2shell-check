use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use std::{collections::BTreeMap, net::IpAddr, path::PathBuf};
use x2shell_check::{
    collector,
    config::{self, Config},
    evidence_lab, fingerprints, portal, scanner,
};

#[cfg(windows)]
mod nemes_local;

#[derive(Parser)]
#[command(
    name = "x2shell-check",
    version,
    about = "x2shell-check · 服务暴露面自查台"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Windows 本机自查、双语报告与可选 WSUS 下载 / Local NemesIIS check, bilingual reports and optional WSUS downloads
    #[cfg(windows)]
    NemesLocal(nemes_local::Options),
    /// 导出或校验可配置的网站特征库
    Fingerprints {
        #[command(subcommand)]
        action: FingerprintCommand,
    },
    /// 生成配置和随机个人账号密码，扫描范围默认为空
    Init {
        #[arg(long, default_value = "config.json")]
        config: PathBuf,
        #[arg(long, default_value = "admin")]
        user: String,
        /// 免密码访问，各浏览器会话独立隔离
        #[arg(long)]
        allow_anonymous: bool,
        /// 允许省略网段/端口白名单；非空列表仍生效
        #[arg(long)]
        allow_without_whitelist: bool,
    },
    /// 增加个人账号；配置修改后须重启服务
    AddUser {
        #[arg(long, default_value = "config.json")]
        config: PathBuf,
        #[arg(long)]
        user: String,
    },
    /// 新增独立管理员账号，可查看全站历史；密码随机生成
    AddAdmin {
        #[arg(long, default_value = "config.json")]
        config: PathBuf,
        #[arg(long, default_value = "admin")]
        user: String,
    },
    /// 启动 Web 自查台
    Serve {
        #[arg(long, default_value = "config.json")]
        config: PathBuf,
        #[arg(long, default_value = "127.0.0.1")]
        bind: IpAddr,
        #[arg(long, default_value_t = 8080)]
        port: u16,
        #[arg(long)]
        fingerprints: Option<PathBuf>,
    },
    /// 检测单个 URL，退出码 0=达到上游基线，1=疑似受影响，2=参数/配置错误，3=未知
    Check {
        target: String,
        #[arg(long, default_value = "config.json")]
        config: PathBuf,
        #[arg(long)]
        headers_only: bool,
        /// 探测 NemesIIS：被动指纹，只复用已有响应；注入验证另需 --nemes-poc
        #[arg(long)]
        probe_nemes_iis: bool,
        /// 允许 NemesIIS 注入验证；必须与 --nemes-poc-ack 同时给出才会真正发请求
        #[arg(long)]
        nemes_poc: bool,
        /// 本次运行的注入验证授权确认（每次都要显式提供）
        #[arg(long)]
        nemes_poc_ack: bool,
        /// 注入路径中 ... 的穿越段数，默认 8
        #[arg(long)]
        nemes_poc_dots: Option<usize>,
        /// 覆盖 WinSxS 目录名候选，可重复；也接受 Windows/WinSxS/<dir>/default.aspx 完整相对路径
        #[arg(long = "nemes-winsxs")]
        nemes_winsxs: Vec<String>,
        /// 服务器侧版本核对文件：每行 host<TAB>4.8.4813.0 或 host<TAB>release=528372
        #[arg(long)]
        nemes_versions: Option<PathBuf>,
        /// 注入验证时跳过 TLS 证书校验（默认跳过，与参考实现一致）
        #[arg(long)]
        nemes_poc_insecure_tls: bool,
        /// 注入验证时强制校验 TLS 证书
        #[arg(long)]
        nemes_poc_verify_tls: bool,
        /// 前置探测与注入使用的页面路径（参考实现 -aspx）
        #[arg(long)]
        nemes_poc_page: Option<String>,
        /// 覆盖注入请求的 Host 头（参考实现 -hosthdr）
        #[arg(long)]
        nemes_poc_host: Option<String>,
        /// 注入技术：universal / page-cookieless / page（参考实现 --technique）
        #[arg(long)]
        nemes_technique: Option<String>,
        /// http.sys UrlSegmentMaxLength（参考实现 --max-segment）
        #[arg(long)]
        nemes_max_segment: Option<usize>,
        /// 第一个候选落点失败后停止（参考实现 --stop-on-first）
        #[arg(long)]
        nemes_stop_on_first: bool,
        /// 固定 canary，便于复现（参考实现 --nonce）
        #[arg(long)]
        nemes_nonce: Option<String>,
        /// exec 读回输出重试次数（参考实现 --read-retries）
        #[arg(long)]
        read_retries: Option<usize>,
        /// exec 读回输出重试间隔毫秒（参考实现 --read-delay-ms）
        #[arg(long)]
        read_delay: Option<u64>,
        /// 原始注入请求超时秒数，1–120（参考实现 --timeout）
        #[arg(long)]
        nemes_timeout: Option<u64>,
        /// 允许 NemesIIS 命令执行验证；必须与 --nemes-exec-ack 同时给出才会真正发请求
        #[arg(long)]
        nemes_exec: bool,
        /// 本次运行的命令执行授权确认（每次都要显式提供）
        #[arg(long)]
        nemes_exec_ack: bool,
        /// 要执行的命令，默认 whoami（参考实现 exec）
        #[arg(long, default_value = "whoami")]
        nemes_exec_cmd: String,
        /// 关闭协议回退；默认 https 失败时回退 http（参考实现 -fallback）
        #[arg(long, alias = "nemes-poc-no-fallback")]
        no_fallback: bool,
        /// 只打印注入请求模板（Host 用占位符），不发包（参考实现 -raw-dump）
        #[arg(long)]
        nemes_poc_dump: bool,
        /// 追加目标清单文件，每行一个 URL（参考实现 -in）
        #[arg(long)]
        input: Option<PathBuf>,
        /// 裸 IP/CIDR 展开使用的端口，逗号分隔（参考实现 -ports）
        #[arg(long)]
        ports: Option<String>,
        /// 扫描请求经代理发送，例如 http://127.0.0.1:7890 或 host:port
        #[arg(long)]
        proxy: Option<String>,
        /// 使用 HTTPS_PROXY / HTTP_PROXY / ALL_PROXY 环境变量
        #[arg(long)]
        proxy_env: bool,
        /// 忽略配置与代理环境变量，直连目标（参考实现 -noproxy）
        #[arg(long)]
        noproxy: bool,
        /// 批量目标的并发数（参考实现 -c）
        #[arg(long, default_value_t = 1)]
        concurrency: usize,
        /// 覆盖 config.json 中的特征库文件（相对当前目录）
        #[arg(long)]
        fingerprints: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// 启动本地 NemesIIS 靶场（vuln/patched/core/waf），仅监听回环地址
    NemesLab {
        /// 靶场模式：vuln=注入生效，patched=拒绝特制路径，core=Kestrel，waf=前置拦截
        #[arg(default_value = "vuln")]
        mode: String,
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        #[arg(long, default_value_t = 18443)]
        port: u16,
    },
    /// 用本地靶场自测 NemesIIS 注入验证的四条判定分支（不产生外部流量）
    NemesSelfTest {
        #[arg(long)]
        json: bool,
    },
    /// 在授权目标上执行命令并读回 stdout/stderr，作为可利用性的直接证据
    ///
    /// 退出码：0=未确认，1=命令执行确认，2=参数/配置错误，3=验证失败或未知
    NemesExec {
        target: String,
        /// 要执行的命令，默认 whoami
        #[arg(long, default_value = "whoami")]
        cmd: String,
        #[arg(long, default_value = "config.json")]
        config: PathBuf,
        /// 本次运行的命令执行授权确认（每次都要显式提供）
        #[arg(long)]
        nemes_exec_ack: bool,
        #[arg(long)]
        nemes_poc_page: Option<String>,
        /// 注入路径中 ... 的穿越段数，默认 8
        #[arg(long)]
        nemes_poc_dots: Option<usize>,
        /// 覆盖 WinSxS 目录名候选，可重复；也接受 Windows/WinSxS/<dir>/default.aspx 完整相对路径
        #[arg(long = "nemes-winsxs")]
        nemes_winsxs: Vec<String>,
        /// 注入技术：universal / page-cookieless / page
        #[arg(long)]
        nemes_technique: Option<String>,
        /// http.sys UrlSegmentMaxLength
        #[arg(long)]
        nemes_max_segment: Option<usize>,
        /// 固定 canary，便于复现
        #[arg(long)]
        nemes_nonce: Option<String>,
        #[arg(long)]
        read_retries: Option<usize>,
        #[arg(long)]
        read_delay: Option<u64>,
        /// 原始注入请求超时秒数，1–120
        #[arg(long)]
        nemes_timeout: Option<u64>,
        /// 第一个候选落点失败后停止
        #[arg(long)]
        nemes_stop_on_first: bool,
        /// 执行时跳过 TLS 证书校验（默认跳过）
        #[arg(long)]
        nemes_poc_insecure_tls: bool,
        /// 执行时强制校验 TLS 证书
        #[arg(long)]
        nemes_poc_verify_tls: bool,
        /// 关闭协议回退；默认 https 失败时回退 http
        #[arg(long)]
        no_fallback: bool,
        /// 覆盖请求的 Host 头
        #[arg(long)]
        nemes_poc_host: Option<String>,
        /// 追加目标清单文件，每行一个 URL
        #[arg(long)]
        input: Option<PathBuf>,
        /// 裸 IP/CIDR 展开使用的端口，逗号分隔
        #[arg(long)]
        ports: Option<String>,
        /// 扫描请求经代理发送，例如 http://127.0.0.1:7890 或 host:port
        #[arg(long)]
        proxy: Option<String>,
        /// 使用 HTTPS_PROXY / HTTP_PROXY / ALL_PROXY 环境变量
        #[arg(long)]
        proxy_env: bool,
        /// 忽略配置与代理环境变量，直连目标
        #[arg(long)]
        noproxy: bool,
        #[arg(long, default_value_t = 1)]
        concurrency: usize,
        /// 覆盖 config.json 中的特征库文件（相对当前目录）
        #[arg(long)]
        fingerprints: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// 在当前 Linux 主机执行只读采集，JSON 输出至 stdout
    Collect(collector::CollectArgs),
    /// 使用内置合成数据离线验证六项证据规则；不连接目标、不执行 PHP
    OfflinePoc {
        /// 输出完整 JSON，而不是人类可读摘要
        #[arg(long)]
        json: bool,
    },
    /// 离线比较两份主机运行时报告，严格区分 Web 与 CLI
    CompareReports {
        /// 修复前的 php-selfcheck-host/v1 JSON
        #[arg(long)]
        before: PathBuf,
        /// 修复后的 php-selfcheck-host/v1 JSON
        #[arg(long)]
        after: PathBuf,
        /// 输出完整 JSON，而不是人类可读摘要
        #[arg(long)]
        json: bool,
    },
}
#[derive(Subcommand)]
enum FingerprintCommand {
    /// 将内置完整特征库导出为可编辑 JSON，不覆盖已有文件
    Export {
        #[arg(long, default_value = "fingerprints.json")]
        output: PathBuf,
    },
    /// 校验 JSON、规则 ID、正则和资源上限，输出有效库信息
    Validate {
        #[arg(long)]
        file: PathBuf,
    },
}
/// 批量目标：并发数来自 `nemes_poc.concurrency`（参考实现 `-c`），结果按输入顺序返回。
async fn check_many(
    targets: &[String],
    cfg: &Config,
    _quiet: bool,
) -> Vec<(String, serde_json::Value)> {
    let concurrency = cfg.nemes_poc.concurrency.clamp(1, 32);
    let mut out: Vec<(String, serde_json::Value)> = Vec::with_capacity(targets.len());
    if concurrency <= 1 || targets.len() <= 1 {
        for target in targets {
            let result = scanner::scan(target, cfg).await;
            out.push((target.clone(), result));
            if targets.len() > 1 {
                // 串行时保持固定间隔，避免对同一资产造成突发压力。
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        }
        return out;
    }
    for chunk in targets.chunks(concurrency) {
        let mut set = tokio::task::JoinSet::new();
        for (offset, target) in chunk.iter().enumerate() {
            let cfg = cfg.clone();
            let target = target.clone();
            set.spawn(async move { (offset, scanner::scan(&target, &cfg).await) });
        }
        let mut slot: Vec<Option<serde_json::Value>> = vec![None; chunk.len()];
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((offset, result)) => slot[offset] = Some(result),
                Err(error) => {
                    eprintln!("目标扫描任务异常: {error}");
                }
            }
        }
        for (offset, target) in chunk.iter().enumerate() {
            let result = slot[offset].take().unwrap_or_else(
                || serde_json::json!({"verdict": "无法完成检测", "reason": "扫描任务异常退出"}),
            );
            out.push((target.clone(), result));
        }
    }
    out
}

fn fingerprint_override(cfg: &mut Config, file: Option<PathBuf>) -> Result<()> {
    if let Some(file) = file {
        cfg.fingerprint_file = Some(std::fs::canonicalize(file)?.to_string_lossy().into_owned());
    }
    Ok(())
}
/// 代理优先级：命令行 `--proxy` > `--proxy-env` > 配置文件；`--noproxy` 最后生效。
fn apply_proxy(
    cfg: &mut Config,
    proxy: Option<String>,
    proxy_env: bool,
    noproxy: bool,
) -> Result<()> {
    if let Some(proxy) = proxy {
        config::validate_proxy(&proxy)?;
        cfg.proxy = Some(proxy);
    } else if proxy_env && cfg.proxy.is_none() {
        cfg.proxy = [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ]
        .iter()
        .find_map(|key| std::env::var(key).ok().filter(|value| !value.trim().is_empty()));
        if let Some(proxy) = &cfg.proxy {
            config::validate_proxy(proxy)?;
        }
    }
    if noproxy {
        cfg.proxy = None;
    }
    Ok(())
}

/// 展开目标清单：URL 原样、CIDR/范围/裸 IP 按端口展开，并统一规范化、去重。
fn build_targets(target: &str, input: Option<PathBuf>, ports: &str) -> Result<Vec<String>> {
    let mut lines = vec![target.to_owned()];
    if let Some(file) = input {
        let text = std::fs::read_to_string(&file)
            .with_context(|| format!("读取目标清单失败: {}", file.display()))?;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            lines.push(line.to_owned());
        }
    }
    let ports = scanner::parse_ports(ports);
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in lines {
        for candidate in
            scanner::expand_target_line(&line, &ports).map_err(anyhow::Error::msg)?
        {
            let text = scanner::normalize(&candidate)?.to_string();
            if seen.insert(text.clone()) {
                out.push(text);
            }
        }
    }
    anyhow::ensure!(
        out.len() <= scanner::MAX_EXPANDED_TARGETS,
        "目标展开为 {} 个，超过上限 {}；请缩小网段或减少端口",
        out.len(),
        scanner::MAX_EXPANDED_TARGETS
    );
    Ok(out)
}

const COLLECT_WORKER: &str = "--internal-collect-worker";
#[cfg(any(target_os = "linux", target_os = "macos"))]
const COLLECT_OUTPUT: &str = "--internal-collect-output";
#[cfg(any(target_os = "linux", target_os = "macos"))]
const MAX_COLLECT_OUTPUT: usize = 1024 * 1024;

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn supervise_collect(seconds: u64, format: collector::CollectFormat) -> Result<i32> {
    use std::{process::Stdio, time::Duration};
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        signal::unix::{SignalKind, signal},
        time::{Instant, sleep_until, timeout},
    };

    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    #[cfg(target_os = "linux")]
    let reap_helpers = unsafe {
        libc::prctl(
            libc::PR_SET_CHILD_SUBREAPER,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } == 0;
    let mut child = tokio::process::Command::new(std::env::current_exe()?)
        .arg(COLLECT_WORKER)
        .args(std::env::args_os().skip(1))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()?;
    // Keep the sole write end alive until the worker group has been stopped.
    let _liveness = child.stdin.take().expect("piped worker liveness");
    let pid = child.id().expect("new worker has a process ID") as libc::pid_t;
    let mut pipe = child.stdout.take().expect("piped worker output");
    let mut output = Vec::new();
    let result = async {
        // The collector's host report budget is 190 kB. Allow extra space for CSV formatting.
        (&mut pipe)
            .take(MAX_COLLECT_OUTPUT as u64 + 1)
            .read_to_end(&mut output)
            .await?;
        if output.len() > MAX_COLLECT_OUTPUT {
            return Err(std::io::Error::other("本机巡检报告超过输出上限"));
        }
        // Observe exit while retaining the group leader's PID reservation.
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let code = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
                )
            };
            if code == 0 {
                if unsafe { info.si_pid() } == pid {
                    return Ok(());
                }
            } else {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let (result, interruption) = tokio::select! {
        result = result => (Some(result), None),
        _ = sleep_until(deadline) => (None, None),
        _ = interrupt.recv() => (None, Some(130)),
        _ = terminate.recv() => (None, Some(143)),
        _ = hangup.recv() => (None, Some(129)),
    };
    // Signal before reaping the leader. Its numerical process group cannot be recycled here.
    if !matches!(&result, Some(Err(error)) if error.raw_os_error() == Some(libc::ECHILD)) {
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    let status = tokio::time::timeout(Duration::from_millis(100), child.wait()).await;
    #[cfg(target_os = "linux")]
    if reap_helpers && child.id().is_none() {
        let _ = tokio::time::timeout(Duration::from_millis(100), async {
            loop {
                // The worker is reaped. Any remaining children in this group are orphaned helpers.
                match unsafe { libc::waitpid(-pid, std::ptr::null_mut(), libc::WNOHANG) } {
                    ..=-1 => break,
                    0 => tokio::time::sleep(Duration::from_millis(5)).await,
                    _ => {}
                }
            }
        })
        .await;
    }
    if let Some(code) = interruption {
        return Ok(code);
    }
    let (exit_code, output_deadline) = if let Some(result) = result {
        if result.is_err() {
            return Ok(2);
        }
        let status = status??;
        (status.code().unwrap_or(3), deadline)
    } else {
        if !matches!(format, collector::CollectFormat::Json) {
            return Ok(3);
        }
        let report = serde_json::json!({
            "schema":"php-selfcheck-host/v1","source":"developer_supplied_unverified","status":"timeout",
            "coverage":{"scan_timed_out":true,"scan_timeout_seconds":seconds},
            "audit":{"evidence_incomplete":true,"reason":"scan_timeout"}
        });
        output = serde_json::to_vec_pretty(&report)?;
        output.push(b'\n');
        // The acquisition deadline has elapsed. Allow a short, bounded attempt to deliver
        // the timeout record to a reader that is still consuming output.
        (3, Instant::now() + Duration::from_millis(250))
    };
    if output.is_empty() || Instant::now() >= output_deadline {
        return Ok(if output.is_empty() { exit_code } else { 3 });
    }

    // A separate process owns blocking stdout writes. Making the inherited descriptor
    // nonblocking would also change the caller's open file description.
    let mut publisher = tokio::process::Command::new(std::env::current_exe()?)
        .arg(COLLECT_OUTPUT)
        .arg(seconds.to_string())
        .stdin(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()?;
    let mut input = publisher.stdin.take().expect("piped report input");
    let publish = async {
        input.write_all(&(output.len() as u32).to_be_bytes()).await?;
        input.write_all(&output).await?;
        publisher.wait().await
    };
    let code = tokio::select! {
        result = publish => return Ok(match result {
            Ok(status) if status.success() => exit_code,
            _ => 2,
        }),
        _ = sleep_until(output_deadline) => 3,
        _ = interrupt.recv() => 130,
        _ = terminate.recv() => 143,
        _ = hangup.recv() => 129,
    };
    let _ = publisher.start_kill();
    let _ = timeout(Duration::from_millis(100), publisher.wait()).await;
    Ok(code)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn watch_collect_supervisor(seconds: u64) -> Result<()> {
    // A manually invoked internal worker must never signal an inherited process group.
    ensure!(
        unsafe { libc::getpid() == libc::getpgrp() },
        "巡检工作进程未处于独立进程组"
    );
    std::thread::Builder::new()
        .name("collect-watchdog".into())
        .spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds + 1);
            let mut parent = libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            };
            loop {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                let timeout = remaining.as_millis() as libc::c_int;
                let ready = unsafe { libc::poll(&mut parent, 1, timeout) };
                if ready >= 0
                    || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
                {
                    // Only the supervisor holds a writer. EOF after SIGKILL is observable even
                    // when the worker is blocked in a synchronous filesystem operation.
                    unsafe { libc::kill(0, libc::SIGKILL) };
                    break;
                }
            }
        })?;
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os();
    let executable = args.next().expect("executable argument");
    let mut args = args.peekable();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if args.next_if(|arg| arg == COLLECT_OUTPUT).is_some() {
        use std::io::{Read as _, Write as _};
        let seconds = args
            .next()
            .and_then(|arg| arg.to_str()?.parse::<u64>().ok())
            .filter(|seconds| (1..=3600).contains(seconds))
            .ok_or_else(|| anyhow::anyhow!("无效的巡检报告写入期限"))?;
        let mut input = std::io::stdin().lock();
        let mut size = [0; 4];
        input.read_exact(&mut size)?;
        let size = u32::from_be_bytes(size) as usize;
        ensure!(size <= MAX_COLLECT_OUTPUT, "巡检报告超过输出上限");
        let mut report = vec![0; size];
        input.read_exact(&mut report)?;
        watch_collect_supervisor(seconds)?;
        let mut output = std::io::stdout().lock();
        let status = output.write_all(&report).and_then(|()| output.flush());
        std::process::exit(if status.is_ok() { 0 } else { 2 });
    }
    let collect_worker = args.next_if(|arg| arg == COLLECT_WORKER).is_some();
    let command = Cli::parse_from(std::iter::once(executable).chain(args)).command;
    let mut runtime = match &command {
        Command::Collect(_) => tokio::runtime::Builder::new_current_thread(),
        #[cfg(windows)]
        Command::NemesLocal(_) => tokio::runtime::Builder::new_current_thread(),
        _ => tokio::runtime::Builder::new_multi_thread(),
    };
    runtime
        .enable_all()
        .build()?
        .block_on(run(command, collect_worker))
}

async fn run(command: Command, collect_worker: bool) -> Result<()> {
    match command {
        #[cfg(windows)]
        Command::NemesLocal(options) => std::process::exit(nemes_local::run(options)),
        Command::Fingerprints { action } => match action {
            FingerprintCommand::Export { output } => {
                use std::io::Write;
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&output)?;
                file.write_all(fingerprints::BUILTIN.as_bytes())?;
                println!("内置特征库已导出：{}", output.display());
            }
            FingerprintCommand::Validate { file } => {
                let library = fingerprints::Library::load(&file)?;
                println!("{}", serde_json::to_string_pretty(library.metadata())?);
            }
        },
        Command::Init {
            config: path,
            user,
            allow_anonymous,
            allow_without_whitelist,
        } => {
            ensure!(
                config::valid_user(&user),
                "账号仅允许 1–64 位字母、数字、下划线、点和横线"
            );
            let password = config::token(20);
            let mut nemes_poc = config::NemesPoc::default();
            nemes_poc.versions_file = Some("nemes-versions.txt".into());
            nemes_poc.winsxs = x2shell_check::nemes_default_winsxs();
            let cfg = Config {
                collection_defaults: Default::default(),
                public_origin: "http://127.0.0.1:8080".into(),
                admins: BTreeMap::from([(user.clone(), config::password_hash(&password, None)?)]),
                allow_anonymous,
                probe_multipart: false,
                probe_upload_progress: false,
                probe_nemes_iis: false,
                nemes_poc,
                headers_only: false,
                fingerprint_file: None,
                fingerprint_library: None,
                allow_without_whitelist,
                allow_local_targets: true,
                allowed_networks: vec![],
                allowed_domains: vec![],
                allowed_ports: if allow_without_whitelist {
                    vec![]
                } else {
                    vec![80, 443, 8080, 8443]
                },
                proxy: None,
                database: "data/selfcheck.sqlite3".into(),
                users: if allow_anonymous {
                    BTreeMap::new()
                } else {
                    BTreeMap::from([(user.clone(), config::password_hash(&password, None)?)])
                },
            };
            config::write_config(&path, &cfg, true)?;
            let versions_path = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("nemes-versions.txt");
            if !versions_path.exists() {
                std::fs::write(&versions_path, include_str!("../nemes-versions.txt"))
                    .with_context(|| format!("写入版本核对模板 {} 失败", versions_path.display()))?;
            }
            println!(
                "NemesIIS 版本核对模板：{}（按需填写，模板本身不改变判定）",
                versions_path.display()
            );
            println!(
                "NemesIIS WinSxS 候选：{} 条已写入配置的 nemes_poc.winsxs（留空则用内置默认）",
                cfg.nemes_poc.winsxs.len()
            );
            if allow_anonymous {
                println!(
                    "配置已生成。免密码扫描已启用，各浏览器会话独立隔离。\n管理员账号: {user}\n管理员随机密码: {password}\n管理员入口: /admin"
                );
            } else {
                println!(
                    "配置已生成。首次账号: {user}\n随机密码: {password}\n请保存密码。管理员入口: /admin。"
                );
            }
            if allow_without_whitelist {
                println!("允许不配置白名单；已填写的限制仍生效。");
            } else {
                println!("扫描范围为空，需配置 allowed_networks 后检测。");
            }
        }
        Command::AddUser { config: path, user } => {
            ensure!(config::valid_user(&user), "账号格式错误");
            let mut cfg = config::load(&path)?;
            ensure!(!cfg.users.contains_key(&user), "账号已存在，不覆盖");
            let password = config::token(20);
            cfg.users
                .insert(user.clone(), config::password_hash(&password, None)?);
            config::write_config(&path, &cfg, false)?;
            println!("账号: {user}\n随机密码: {password}\n重启服务后生效。");
        }
        Command::AddAdmin { config: path, user } => {
            ensure!(config::valid_user(&user), "管理员账号格式错误");
            let mut cfg = config::load(&path)?;
            ensure!(!cfg.admins.contains_key(&user), "管理员账号已存在，不覆盖");
            let password = config::token(20);
            cfg.admins
                .insert(user.clone(), config::password_hash(&password, None)?);
            config::write_config(&path, &cfg, false)?;
            println!("管理员账号: {user}\n随机密码: {password}\n重启后访问 /admin 登录。");
        }
        Command::Serve {
            config: path,
            bind,
            port,
            fingerprints,
        } => {
            let path = std::fs::canonicalize(path)?;
            let mut cfg = config::load(&path)?;
            fingerprint_override(&mut cfg, fingerprints)?;
            cfg.validate(&path, bind)?;
            portal::serve(cfg, std::net::SocketAddr::new(bind, port)).await?;
        }
        Command::Check {
            target,
            config: path,
            headers_only,
            probe_nemes_iis,
            nemes_poc,
            nemes_poc_ack,
            nemes_poc_dots,
            nemes_winsxs,
            nemes_versions,
            nemes_poc_insecure_tls,
            nemes_poc_verify_tls,
            nemes_poc_page,
            nemes_poc_host,
            nemes_technique,
            nemes_max_segment,
            nemes_stop_on_first,
            nemes_nonce,
            read_retries,
            read_delay,
            nemes_timeout,
            nemes_exec,
            nemes_exec_ack,
            nemes_exec_cmd,
            no_fallback,
            nemes_poc_dump,
            input,
            ports,
            proxy,
            proxy_env,
            noproxy,
            concurrency,
            json: as_json,
            fingerprints,
        } => {
            let loaded: Result<config::Config> = (|| {
                let mut cfg = config::load(&path)?;
                fingerprint_override(&mut cfg, fingerprints.clone())?;
                cfg.validate(&path, "127.0.0.1".parse()?)?;
                if let Some(file) = fingerprints {
                    cfg.fingerprint_library = Some(fingerprints::Library::load(&file)?);
                }
                cfg.headers_only |= headers_only;
                cfg.probe_nemes_iis |= probe_nemes_iis;
                if nemes_poc
                    || nemes_poc_ack
                    || nemes_exec
                    || nemes_exec_ack
                    || !nemes_winsxs.is_empty()
                    || nemes_versions.is_some()
                {
                    cfg.probe_nemes_iis = true;
                }
                cfg.nemes_poc.enabled |= nemes_poc;
                if let Some(dots) = nemes_poc_dots {
                    cfg.nemes_poc.dots = dots;
                }
                if let Some(technique) = nemes_technique {
                    cfg.nemes_poc.technique = technique;
                }
                if let Some(max_segment) = nemes_max_segment {
                    cfg.nemes_poc.max_segment = max_segment;
                }
                cfg.nemes_poc.stop_on_first |= nemes_stop_on_first;
                if let Some(nonce) = nemes_nonce {
                    cfg.nemes_poc.nonce = Some(nonce);
                }
                if let Some(retries) = read_retries {
                    cfg.nemes_poc.read_retries = retries;
                }
                if let Some(delay) = read_delay {
                    cfg.nemes_poc.read_delay_ms = delay;
                }
                if let Some(secs) = nemes_timeout {
                    cfg.nemes_poc.timeout_secs = secs;
                }
                if !nemes_winsxs.is_empty() {
                    cfg.nemes_poc.winsxs = nemes_winsxs;
                }
                if let Some(file) = nemes_versions {
                    cfg.nemes_poc.versions_file =
                        Some(std::fs::canonicalize(file)?.to_string_lossy().into_owned());
                }
                cfg.nemes_poc.insecure_tls |= nemes_poc_insecure_tls;
                if nemes_poc_verify_tls {
                    cfg.nemes_poc.insecure_tls = false;
                }
                if no_fallback {
                    cfg.nemes_poc.fallback = false;
                }
                if let Some(page) = nemes_poc_page {
                    cfg.nemes_poc.page = Some(page);
                }
                if let Some(host) = nemes_poc_host {
                    cfg.nemes_poc.host_header = Some(host);
                }
                cfg.nemes_poc.concurrency = concurrency.clamp(1, 32);
                cfg.nemes_poc.exec_enabled |= nemes_exec;
                if nemes_exec || nemes_exec_ack {
                    cfg.nemes_poc.exec_command = nemes_exec_cmd;
                }
                // 先校验管理员可编辑部分（`ack` 必须为 false），再写入本次授权确认。
                cfg.nemes_poc.validate()?;
                cfg.nemes_poc.ack = nemes_poc_ack;
                cfg.nemes_poc.exec_ack = nemes_exec_ack;
                apply_proxy(&mut cfg, proxy, proxy_env, noproxy)?;
                Ok(cfg)
            })();
            let cfg = match loaded {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("配置错误: {e}");
                    std::process::exit(2);
                }
            };
            if nemes_poc_dump {
                let page = cfg.nemes_poc.page.clone().unwrap_or_else(|| "/".to_owned());
                let host = cfg.nemes_poc.host_header.clone().unwrap_or_default();
                print!(
                    "{}",
                    x2shell_check::nemes_template_dump(
                        &host,
                        &page,
                        cfg.nemes_poc.dots,
                        &cfg.nemes_poc.winsxs
                    )
                );
                return Ok(());
            }
            let targets = match build_targets(&target, input, ports.as_deref().unwrap_or("")) {
                Ok(targets) => targets,
                Err(error) => {
                    eprintln!("目标错误: {error}");
                    std::process::exit(2);
                }
            };
            if targets.len() > 1 && !as_json {
                eprintln!(
                    "共 {} 个目标，并发 {}",
                    targets.len(),
                    cfg.nemes_poc.concurrency
                );
            }
            let results = check_many(&targets, &cfg, as_json).await;
            let mut worst = 0u8;
            for (target, mut result) in results {
                let code = scanner::check_exit_code(&result);
                worst = worst.max(code);
                result["exit_code"] = serde_json::json!(code);
                result["patch_status"] = serde_json::json!(match code {
                    0 => "ok",
                    1 => "potentially_vulnerable",
                    _ => "unknown",
                });
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&result)?);
                } else {
                    println!(
                        "{}: {}\n{}",
                        result["verdict"].as_str().unwrap_or("无法判断"),
                        target,
                        result["reason"].as_str().unwrap_or("")
                    );
                }
            }
            // 退出码取最严重的一条：1（疑似受影响）> 3（未知）> 0。
            let code = if worst == 1 {
                1
            } else if worst == 3 {
                3
            } else {
                0
            };
            std::process::exit(code);
        }
        Command::NemesLab { mode, bind, port } => {
            x2shell_check::serve_nemes_lab(&mode, &bind, port).await?;
        }
        Command::NemesSelfTest { json: as_json } => {
            let report = x2shell_check::nemes_lab_self_check().await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("本地靶场自测（仅回环地址，无外部流量）");
                for row in report["modes"].as_array().cloned().unwrap_or_default() {
                    println!(
                        "  {:<8} 期望 {:<20} 实际 {:<20} {}",
                        row["mode"].as_str().unwrap_or("-"),
                        row["expected"].as_str().unwrap_or("-"),
                        row["status"].as_str().unwrap_or("-"),
                        if row["ok"] == true {
                            "通过"
                        } else {
                            "不符合预期"
                        }
                    );
                }
            }
            anyhow::ensure!(report["all_passed"] == true, "靶场自测未全部通过");
        }
        Command::NemesExec {
            target,
            cmd,
            config: path,
            nemes_exec_ack,
            nemes_poc_page,
            nemes_poc_dots,
            nemes_winsxs,
            nemes_technique,
            nemes_max_segment,
            nemes_nonce,
            read_retries,
            read_delay,
            nemes_timeout,
            nemes_stop_on_first,
            nemes_poc_insecure_tls,
            nemes_poc_verify_tls,
            no_fallback,
            nemes_poc_host,
            input,
            ports,
            proxy,
            proxy_env,
            noproxy,
            concurrency,
            fingerprints,
            json: as_json,
        } => {
            let loaded: Result<Config> = (|| {
                let mut cfg = config::load(&path)?;
                fingerprint_override(&mut cfg, fingerprints.clone())?;
                cfg.validate(&path, "127.0.0.1".parse()?)?;
                if let Some(file) = fingerprints {
                    cfg.fingerprint_library = Some(fingerprints::Library::load(&file)?);
                }
                cfg.probe_nemes_iis = true;
                cfg.nemes_poc.exec_enabled = true;
                cfg.nemes_poc.exec_command = cmd;
                if let Some(page) = nemes_poc_page {
                    cfg.nemes_poc.page = Some(page);
                }
                if let Some(dots) = nemes_poc_dots {
                    cfg.nemes_poc.dots = dots;
                }
                if !nemes_winsxs.is_empty() {
                    cfg.nemes_poc.winsxs = nemes_winsxs;
                }
                if let Some(value) = nemes_technique {
                    cfg.nemes_poc.technique = value;
                }
                if let Some(value) = nemes_max_segment {
                    cfg.nemes_poc.max_segment = value;
                }
                if let Some(value) = nemes_nonce {
                    cfg.nemes_poc.nonce = Some(value);
                }
                if let Some(value) = read_retries {
                    cfg.nemes_poc.read_retries = value;
                }
                if let Some(value) = read_delay {
                    cfg.nemes_poc.read_delay_ms = value;
                }
                if let Some(value) = nemes_timeout {
                    cfg.nemes_poc.timeout_secs = value;
                }
                cfg.nemes_poc.stop_on_first |= nemes_stop_on_first;
                cfg.nemes_poc.insecure_tls |= nemes_poc_insecure_tls;
                if nemes_poc_verify_tls {
                    cfg.nemes_poc.insecure_tls = false;
                }
                if no_fallback {
                    cfg.nemes_poc.fallback = false;
                }
                if let Some(host) = nemes_poc_host {
                    cfg.nemes_poc.host_header = Some(host);
                }
                cfg.nemes_poc.concurrency = concurrency.clamp(1, 32);
                // 先校验可持久化部分，再写入本次授权确认。
                cfg.nemes_poc.validate()?;
                cfg.nemes_poc.exec_ack = nemes_exec_ack;
                apply_proxy(&mut cfg, proxy, proxy_env, noproxy)?;
                Ok(cfg)
            })();
            let cfg = match loaded {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("配置错误: {e}");
                    std::process::exit(2);
                }
            };
            let targets = match build_targets(&target, input, ports.as_deref().unwrap_or("")) {
                Ok(targets) => targets,
                Err(error) => {
                    eprintln!("目标错误: {error}");
                    std::process::exit(2);
                }
            };
            let results = check_many(&targets, &cfg, as_json).await;
            let mut worst = 0u8;
            for (target, result) in results {
                let status = result["nemes_iis"]["exec"]["status"].as_str().unwrap_or("");
                worst = worst.max(match status {
                    "EXEC_CONFIRMED" => 1,
                    "" | "EXEC_SKIPPED" => 0,
                    _ => 3,
                });
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&result)?);
                    continue;
                }
                let exec = &result["nemes_iis"]["exec"];
                println!(
                    "{}: {}",
                    exec["status"].as_str().unwrap_or("EXEC_SKIPPED"),
                    target
                );
                if let Some(message) = exec["message"].as_str() {
                    println!("{message}");
                }
                if let Some(command) = exec["command"].as_str().filter(|v| !v.is_empty()) {
                    println!("命令: {command}");
                }
                if let Some(stdout) = exec["stdout"].as_str().filter(|v| !v.is_empty()) {
                    println!("stdout:\n{}", stdout.trim_end());
                }
                if let Some(stderr) = exec["stderr"].as_str().filter(|v| !v.is_empty()) {
                    println!("stderr:\n{}", stderr.trim_end());
                }
                if let Some(note) = result["nemes_iis"]["exec_note"].as_str() {
                    println!("{note}");
                }
            }
            if worst > 0 {
                std::process::exit(worst.into());
            }
        }
        Command::Collect(args) => {
            let fail_on_risk = args.fail_on_risk;
            let format = args.format;
            if args.demo {
                let report = x2shell_check::java4shell::demo_report();
                println!(
                    "{}",
                    x2shell_check::java4shell::format_audit(&report, format)?.trim_end()
                );
                ensure!(report["audit"]["demo_passed"] == true, "Java 演示判定失败");
                return Ok(());
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if !collect_worker {
                std::process::exit(supervise_collect(args.scan_timeout, format).await?);
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            watch_collect_supervisor(args.scan_timeout)?;
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let _ = collect_worker;
            let options = args.resolve()?;
            let java_only = options.java_command
                && !(options.nginx2root
                    || options.apache2root
                    || options.middleware
                    || options.php_command
                    || options.package_audit);
            ensure!(
                matches!(format, collector::CollectFormat::Json) || java_only,
                "文本和 CSV 格式只支持 Java 专项"
            );
            ensure!(
                !fail_on_risk
                    || options.java_command
                    || options.nginx2root
                    || options.apache2root
                    || options.middleware,
                "--fail-on-risk 需要启用至少一个专项"
            );
            #[cfg(target_os = "linux")]
            let report = collector::collect_with_options(&options).await;
            #[cfg(target_os = "macos")]
            let report = {
                ensure!(
                    java_only
                        && !options.java_attach
                        && !options.java_assume_flags_effective
                        && options.java_root.is_empty()
                        && options.java_jdk.is_empty()
                        && options.java_root_depth.is_none()
                        && options.java_cpuinfo.is_none(),
                    "macOS 仅支持 Java 启动器降级盘点与应用目录清单"
                );
                x2shell_check::java4shell::collect_macos(&options).await
            };
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let report = {
                let _ = &options;
                anyhow::bail!("主机采集支持 Linux，macOS 支持 Java 降级盘点");
                #[allow(unreachable_code)]
                serde_json::Value::Null
            };
            {
                use std::io::Write as _;
                let mut output = std::io::stdout().lock();
                writeln!(
                    output,
                    "{}",
                    x2shell_check::java4shell::format_audit(&report, format)?.trim_end()
                )?;
                output.flush()?;
            }
            if fail_on_risk {
                if report["audit"]["risk_gate_hit"] == true {
                    std::process::exit(1);
                }
                if report["audit"]["evidence_incomplete"] == true {
                    std::process::exit(3);
                }
            }
        }
        Command::OfflinePoc { json: as_json } => {
            let result = evidence_lab::offline_poc()?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("{}", evidence_lab::human_poc(&result));
            }
            ensure!(
                result["summary"]["all_passed"] == true,
                "离线证据规则验证失败"
            );
        }
        Command::CompareReports {
            before,
            after,
            json: as_json,
        } => {
            let before = evidence_lab::read_report(&before)?;
            let after = evidence_lab::read_report(&after)?;
            let result = evidence_lab::compare_reports(&before, &after)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("{}", evidence_lab::human_comparison(&result));
            }
        }
    }
    Ok(())
}
