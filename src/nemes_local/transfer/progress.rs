//! One foreground download job per process. No network handles, file names
//! or credentials cross from a worker into either desktop implementation.
use std::{
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Default)]
pub(crate) struct DownloadProgress {
    pub(crate) paused: bool,
    pub(crate) cancelled: bool,
    pub(crate) received: u64,
    // Exclude restored checkpoints so an offline cache cannot pass a network test.
    #[cfg(feature = "desktop")]
    pub(crate) network_bytes: u64,
    pub(crate) total: u64,
    pub(crate) retries: u32,
    pub(crate) speed: u64,
    pub(crate) eta: u64,
}

#[cfg(feature = "desktop")]
impl DownloadProgress {
    pub(crate) fn label(self) -> String {
        if self.cancelled {
            return "正在取消 / Cancelling".into();
        }
        if self.total == 0 {
            return if self.paused {
                "已暂停 / Paused".into()
            } else {
                String::new()
            };
        }
        let state = if self.paused {
            "已暂停 / Paused"
        } else if self.received == self.total {
            "核验中 / Verifying"
        } else {
            "已接收 / Received"
        };
        let mib = 1_048_576.;
        let mut label = format!(
            "{state}  {:.1}%  ·  {:.1} / {:.1} MiB  ·  重试 / Retries {}",
            self.received as f64 * 100. / self.total as f64,
            self.received as f64 / mib,
            self.total as f64 / mib,
            self.retries
        );
        if !self.paused && self.speed > 0 && self.eta > 0 {
            label.push_str(&format!(
                "  ·  {:.2} MiB/s  ·  剩余 / ETA {} s",
                self.speed as f64 / mib,
                self.eta
            ));
        }
        label
    }
}

#[derive(Default)]
struct Session {
    progress: DownloadProgress,
    sample: Option<(Instant, u64)>,
}

static JOB: Mutex<Session> = Mutex::new(Session {
    progress: DownloadProgress {
        paused: false,
        cancelled: false,
        received: 0,
        #[cfg(feature = "desktop")]
        network_bytes: 0,
        total: 0,
        retries: 0,
        speed: 0,
        eta: 0,
    },
    sample: None,
});
static CHANGED: Condvar = Condvar::new();

fn job() -> std::sync::MutexGuard<'static, Session> {
    JOB.lock().unwrap_or_else(|p| p.into_inner())
}

#[cfg(feature = "desktop")]
pub(crate) fn reset_download() {
    *job() = Session::default();
    CHANGED.notify_all();
}

#[cfg(feature = "desktop")]
pub(crate) fn pause_download(paused: bool) {
    let mut j = job();
    j.progress.paused = paused && !j.progress.cancelled;
    j.progress.speed = 0;
    j.progress.eta = 0;
    j.sample = None;
    CHANGED.notify_all();
}

#[cfg(feature = "desktop")]
pub(crate) fn cancel_download() {
    let mut j = job();
    j.progress.cancelled = true;
    j.progress.paused = false;
    CHANGED.notify_all();
}

#[cfg(feature = "desktop")]
pub(crate) fn download_progress() -> DownloadProgress {
    let j = job();
    let mut snapshot = j.progress;
    if j.sample
        .is_none_or(|(t, _)| t.elapsed() > Duration::from_secs(3))
        || snapshot.received == snapshot.total
    {
        snapshot.speed = 0;
        snapshot.eta = 0;
    }
    snapshot
}

pub(crate) fn cancelled() -> bool {
    job().progress.cancelled
}

// Wait between synchronous calls. User-requested pauses do not count against
// the package deadline. A blocked WinHTTP call still has its own timeout.
pub(super) fn ready() -> Option<Duration> {
    let mut j = job();
    let mut paused = Duration::ZERO;
    if j.progress.paused {
        let before = Instant::now();
        j = CHANGED
            .wait_while(j, |s| s.progress.paused)
            .unwrap_or_else(|p| p.into_inner());
        paused = before.elapsed();
    }
    (!j.progress.cancelled).then_some(paused)
}

pub(super) fn begin(total: u64, offset: u64) {
    let mut j = job();
    j.progress = DownloadProgress {
        paused: j.progress.paused,
        cancelled: j.progress.cancelled,
        total,
        received: offset,
        ..DownloadProgress::default()
    };
    j.sample = Some((Instant::now(), offset));
}

pub(super) fn retry() {
    job().progress.retries += 1;
}

pub(super) fn advanced(count: u64) {
    let mut j = job();
    // The transport is also used in concurrent test fixtures.
    j.progress.received = (j.progress.received + count).min(j.progress.total);
    #[cfg(feature = "desktop")]
    {
        j.progress.network_bytes = j.progress.network_bytes.saturating_add(count);
    }
    let got = j.progress.received;
    let (when, at) = *j.sample.get_or_insert_with(|| (Instant::now(), got));
    let elapsed = when.elapsed();
    if elapsed >= Duration::from_millis(400) {
        let speed = (got.saturating_sub(at) as f64 / elapsed.as_secs_f64()) as u64;
        j.progress.speed = speed;
        j.progress.eta = if speed == 0 {
            0
        } else {
            (j.progress.total - got).div_ceil(speed)
        };
        j.sample = Some((Instant::now(), got));
    }
}
