// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Peer-only application-runtime thread attribution. No transport policy changes.

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Default)]
pub(super) struct ApplicationThreadMetrics {
    started: AtomicUsize,
    stopped: AtomicUsize,
    live: AtomicUsize,
    peak: AtomicUsize,
    applications_started: AtomicUsize,
    applications_completed: AtomicUsize,
    applications_live: AtomicUsize,
    applications_peak: AtomicUsize,
    epoch: AtomicUsize,
    updating: AtomicUsize,
    saturated: AtomicBool,
}

#[derive(Debug)]
struct Snapshot {
    started: usize,
    stopped: usize,
    live: usize,
    peak: usize,
    applications_started: usize,
    applications_completed: usize,
    applications_live: usize,
    applications_peak: usize,
    epoch: usize,
    stable: bool,
    saturated: bool,
}

#[cfg(test)]
#[derive(Clone, Copy, Eq, PartialEq)]
enum SnapshotReadStep {
    ThreadTotals,
    ApplicationTotals,
    FirstTailRead,
}

impl ApplicationThreadMetrics {
    pub(super) fn from_environment() -> Option<Arc<Self>> {
        (std::env::var("XH3P_APP_THREAD_METRICS").as_deref() == Ok("1")
            || std::env::var_os("XH3P_APP_THREAD_METRICS_PATH").is_some())
        .then(|| Arc::new(Self::default()))
    }

    fn increment(&self, counter: &AtomicUsize) -> usize {
        let previous = counter
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                Some(value.saturating_add(1))
            })
            .unwrap_or_else(|value| value);
        if previous == usize::MAX {
            self.saturated.store(true, Ordering::SeqCst);
        }
        previous.saturating_add(1)
    }

    fn started(&self) {
        #[cfg(test)]
        self.started_inner(|| {});
        #[cfg(not(test))]
        self.started_inner();
    }

    fn started_inner(&self, #[cfg(test)] before_commit: impl FnOnce()) {
        self.increment(&self.updating);
        self.increment(&self.started);
        let live = self.increment(&self.live);
        self.peak.fetch_max(live, Ordering::SeqCst);
        #[cfg(test)]
        before_commit();
        self.increment(&self.epoch);
        self.updating.fetch_sub(1, Ordering::SeqCst);
    }

    fn stopped(&self) {
        self.increment(&self.updating);
        self.increment(&self.stopped);
        if self
            .live
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |live| {
                live.checked_sub(1)
            })
            .is_err()
        {
            self.saturated.store(true, Ordering::SeqCst);
        }
        self.increment(&self.epoch);
        self.updating.fetch_sub(1, Ordering::SeqCst);
    }

    pub(super) fn start_application(self: &Arc<Self>) -> ApplicationGuard {
        #[cfg(test)]
        {
            self.start_application_inner(|| {})
        }
        #[cfg(not(test))]
        {
            self.start_application_inner()
        }
    }

    fn start_application_inner(
        self: &Arc<Self>,
        #[cfg(test)] before_commit: impl FnOnce(),
    ) -> ApplicationGuard {
        self.increment(&self.updating);
        self.increment(&self.applications_started);
        let live = self.increment(&self.applications_live);
        self.applications_peak.fetch_max(live, Ordering::SeqCst);
        #[cfg(test)]
        before_commit();
        self.increment(&self.epoch);
        self.updating.fetch_sub(1, Ordering::SeqCst);
        ApplicationGuard(Arc::clone(self))
    }

    fn complete_application(&self) {
        self.increment(&self.updating);
        self.increment(&self.applications_completed);
        if self
            .applications_live
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |live| {
                live.checked_sub(1)
            })
            .is_err()
        {
            self.saturated.store(true, Ordering::SeqCst);
        }
        self.increment(&self.epoch);
        self.updating.fetch_sub(1, Ordering::SeqCst);
    }

    fn snapshot(&self) -> Snapshot {
        #[cfg(test)]
        {
            self.snapshot_inner(|_| {})
        }
        #[cfg(not(test))]
        {
            self.snapshot_inner()
        }
    }

    fn snapshot_inner(&self, #[cfg(test)] mut step: impl FnMut(SnapshotReadStep)) -> Snapshot {
        let writers_before = self.updating.load(Ordering::SeqCst);
        let epoch_before = self.epoch.load(Ordering::SeqCst);
        let started = self.started.load(Ordering::SeqCst);
        let stopped = self.stopped.load(Ordering::SeqCst);
        #[cfg(test)]
        step(SnapshotReadStep::ThreadTotals);
        let live = self.live.load(Ordering::SeqCst);
        let peak = self.peak.load(Ordering::SeqCst);
        let applications_started = self.applications_started.load(Ordering::SeqCst);
        let applications_completed = self.applications_completed.load(Ordering::SeqCst);
        #[cfg(test)]
        step(SnapshotReadStep::ApplicationTotals);
        let applications_live = self.applications_live.load(Ordering::SeqCst);
        let applications_peak = self.applications_peak.load(Ordering::SeqCst);
        // Read writers before the trailing epoch. A writer can finish between
        // these reads; observing its published epoch then rejects a mixed view.
        // Reversing them can see an old epoch followed by a newly zero writer
        // count and falsely label partially updated counters as stable.
        let writers_after = self.updating.load(Ordering::SeqCst);
        #[cfg(test)]
        step(SnapshotReadStep::FirstTailRead);
        let epoch = self.epoch.load(Ordering::SeqCst);
        // Writers publish saturation before their epoch and final decrement.
        // This trailing read therefore also rejects a saturated epoch.
        let saturated = self.saturated.load(Ordering::SeqCst);
        Snapshot {
            started,
            stopped,
            live,
            peak,
            applications_started,
            applications_completed,
            applications_live,
            applications_peak,
            epoch,
            stable: writers_before == 0
                && writers_after == 0
                && epoch_before == epoch
                && !saturated,
            saturated,
        }
    }

    pub(super) fn print(&self, phase: &str) {
        let snapshot = self.snapshot();
        println!(
            "XH3P_APP_THREADS|phase={phase}|live={}|started={}|stopped={}|peak={}|applications_live={}|applications_started={}|applications_completed={}|applications_peak={}|epoch={}|stable={}|saturated={}|scope=application-runtime",
            snapshot.live,
            snapshot.started,
            snapshot.stopped,
            snapshot.peak,
            snapshot.applications_live,
            snapshot.applications_started,
            snapshot.applications_completed,
            snapshot.applications_peak,
            snapshot.epoch,
            snapshot.stable,
            snapshot.saturated,
        );
    }

    pub(super) fn check_stopped(&self) -> Result<(), String> {
        let snapshot = self.snapshot();
        if snapshot.stable
            && snapshot.live == 0
            && snapshot.started == snapshot.stopped
            && snapshot.applications_live == 0
            && snapshot.applications_started == snapshot.applications_completed
        {
            Ok(())
        } else {
            Err(format!(
                "application runtime thread lifecycle residue: {snapshot:?}"
            ))
        }
    }
}

/// Created before spawning, so even a never-polled or panicking application is
/// counted until its owned future is actually dropped. It retains only metrics.
pub(super) struct ApplicationGuard(Arc<ApplicationThreadMetrics>);

impl Drop for ApplicationGuard {
    fn drop(&mut self) {
        self.0.complete_application();
    }
}

pub(super) fn application_runtime(
    metrics: Option<&Arc<ApplicationThreadMetrics>>,
) -> Result<tokio::runtime::Runtime, String> {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_all();
    if let Some(metrics) = metrics {
        let started = Arc::clone(metrics);
        let stopped = Arc::clone(metrics);
        // A current-thread runtime creates no scheduler workers; these hooks
        // observe its actual blocking-pool threads, including idle retirement.
        builder
            .on_thread_start(move || started.started())
            .on_thread_stop(move || stopped.stopped());
    }
    builder
        .build()
        .map_err(|error| format!("server runtime build failed: {error}"))
}

pub(super) struct ThreadMetricsJournal {
    file: Option<std::fs::File>,
    metrics: Option<Arc<ApplicationThreadMetrics>>,
    origin: Instant,
}

impl ThreadMetricsJournal {
    pub(super) fn new(metrics: Option<Arc<ApplicationThreadMetrics>>) -> Result<Self, String> {
        let file = std::env::var_os("XH3P_APP_THREAD_METRICS_PATH")
            .map(|path| {
                std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(path)
                    .map_err(|error| format!("create application thread metrics failed: {error}"))
            })
            .transpose()?;
        Ok(Self {
            file,
            metrics,
            origin: Instant::now(),
        })
    }

    pub(super) const fn has_file(&self) -> bool {
        self.file.is_some()
    }

    pub(super) fn record(&mut self, phase: &str) -> Result<(), String> {
        let (Some(file), Some(metrics)) = (&mut self.file, &self.metrics) else {
            return Ok(());
        };
        let unix_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| format!("application metrics clock failed: {error}"))?
            .as_micros();
        let snapshot = metrics.snapshot();
        writeln!(
            file,
            "{{\"unix_us\":{unix_us},\"elapsed_us\":{},\"phase\":\"{phase}\",\"live\":{},\"started\":{},\"stopped\":{},\"peak\":{},\"applications_live\":{},\"applications_started\":{},\"applications_completed\":{},\"applications_peak\":{},\"epoch\":{},\"stable\":{},\"saturated\":{}}}",
            self.origin.elapsed().as_micros(),
            snapshot.live, snapshot.started, snapshot.stopped, snapshot.peak,
            snapshot.applications_live, snapshot.applications_started,
            snapshot.applications_completed, snapshot.applications_peak,
            snapshot.epoch, snapshot.stable, snapshot.saturated,
        )
        .and_then(|()| file.flush())
        .map_err(|error| format!("write application thread metrics failed: {error}"))
    }
}

pub(super) fn parse_echo_endpoint(
    value: &str,
    allow_zero_port: bool,
) -> Result<SocketAddr, String> {
    let address = value
        .parse::<SocketAddr>()
        .map_err(|error| format!("invalid echo endpoint: {error}"))?;
    if !matches!(address, SocketAddr::V4(address) if address.ip().is_loopback())
        || (!allow_zero_port && address.port() == 0)
    {
        return Err("echo endpoint must be IPv4 loopback with an allowed port".to_owned());
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot_with_writer_finishing_between_tail_reads(application: bool) -> Snapshot {
        let metrics = Arc::new(ApplicationThreadMetrics::default());
        let (begin_sender, begin_receiver) = std::sync::mpsc::channel();
        let (modified_sender, modified_receiver) = std::sync::mpsc::channel();
        let (commit_sender, commit_receiver) = std::sync::mpsc::channel();
        let (done_sender, done_receiver) = std::sync::mpsc::channel();
        let wait_budget = std::time::Duration::from_secs(5);
        let snapshot = std::thread::scope(|scope| {
            let shared = Arc::clone(&metrics);
            let mutation = scope.spawn(move || {
                begin_receiver.recv_timeout(wait_budget).unwrap();
                let before_commit = || {
                    modified_sender.send(()).unwrap();
                    commit_receiver.recv_timeout(wait_budget).unwrap();
                };
                let guard = if application {
                    Some(shared.start_application_inner(before_commit))
                } else {
                    shared.started_inner(before_commit);
                    None
                };
                done_sender.send(()).unwrap();
                guard
            });
            let totals_read = if application {
                SnapshotReadStep::ApplicationTotals
            } else {
                SnapshotReadStep::ThreadTotals
            };
            let snapshot = metrics.snapshot_inner(|step| {
                if step == totals_read {
                    // Totals have already been read as zero. Let the actual
                    // writer publish live=1 but pause before epoch publication.
                    begin_sender.send(()).unwrap();
                    modified_receiver.recv_timeout(wait_budget).unwrap();
                } else if step == SnapshotReadStep::FirstTailRead {
                    // Finish the writer precisely between the two tail loads.
                    // Old epoch-then-writers order sees old epoch + writers=0.
                    commit_sender.send(()).unwrap();
                    done_receiver.recv_timeout(wait_budget).unwrap();
                }
            });
            let guard = mutation.join().unwrap();
            if application {
                drop(guard);
            } else {
                metrics.stopped();
            }
            snapshot
        });
        metrics.check_stopped().unwrap();
        snapshot
    }

    #[test]
    fn snapshot_rejects_thread_writer_finishing_between_tail_reads() {
        let snapshot = snapshot_with_writer_finishing_between_tail_reads(false);
        assert_eq!(
            (snapshot.started, snapshot.stopped, snapshot.live),
            (0, 0, 1)
        );
        assert!(
            !snapshot.stable,
            "mixed thread counters must never be stable"
        );
        assert_eq!(snapshot.epoch, 1);
    }

    #[test]
    fn snapshot_rejects_application_writer_finishing_between_tail_reads() {
        let snapshot = snapshot_with_writer_finishing_between_tail_reads(true);
        assert_eq!(
            (
                snapshot.applications_started,
                snapshot.applications_completed,
                snapshot.applications_live
            ),
            (0, 0, 1),
        );
        assert!(
            !snapshot.stable,
            "mixed application counters must never be stable"
        );
        assert_eq!(snapshot.epoch, 1);
    }

    #[test]
    fn external_echo_requires_numeric_ipv4_loopback_and_nonzero_port() {
        assert!(parse_echo_endpoint("127.0.0.1:12345", false).is_ok());
        assert!(parse_echo_endpoint("127.0.0.2:12345", false).is_ok());
        assert!(parse_echo_endpoint("127.0.0.1:0", true).is_ok());
        for value in [
            "127.0.0.1:0",
            "0.0.0.0:12345",
            "192.0.2.1:12345",
            "[::1]:12345",
            "localhost:12345",
        ] {
            assert!(parse_echo_endpoint(value, false).is_err(), "{value}");
        }
    }

    #[test]
    fn application_guards_balance_success_panic_cancellation_and_unpolled_drop() {
        let metrics = Arc::new(ApplicationThreadMetrics::default());
        let runtime = application_runtime(Some(&metrics)).unwrap();
        let guard = metrics.start_application();
        let unpolled = async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        };
        assert_eq!(metrics.snapshot().applications_live, 1);
        drop(unpolled);
        assert_eq!(metrics.snapshot().applications_live, 0);

        let guard = metrics.start_application();
        let successful = runtime.spawn(async move {
            let _guard = guard;
            17
        });
        assert_eq!(runtime.block_on(successful).unwrap(), 17);

        let guard = metrics.start_application();
        let panicking = runtime.spawn(async move {
            let _guard = guard;
            panic!("application metrics panic control");
        });
        assert!(runtime.block_on(panicking).unwrap_err().is_panic());

        let guard = metrics.start_application();
        let cancelled = runtime.spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        cancelled.abort();
        assert!(runtime.block_on(cancelled).unwrap_err().is_cancelled());
        drop(runtime);
        metrics.check_stopped().unwrap();
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.applications_live, 0);
        assert_eq!(snapshot.applications_started, 4);
        assert_eq!(snapshot.applications_completed, 4);
        assert_eq!(snapshot.applications_peak, 1);
    }

    #[test]
    fn blocking_thread_hooks_balance_after_explicit_runtime_drop() {
        let metrics = Arc::new(ApplicationThreadMetrics::default());
        let runtime = application_runtime(Some(&metrics)).unwrap();
        let (started, starts) = std::sync::mpsc::channel();
        let mut tasks = Vec::new();
        // Sender drop also releases workers if a preceding assertion fails.
        let mut completion_senders = Vec::new();
        for _ in 0..2 {
            let started = started.clone();
            let (release, released) = std::sync::mpsc::channel();
            completion_senders.push(release);
            tasks.push(runtime.spawn_blocking(move || {
                started.send(()).unwrap();
                let _released = released.recv();
            }));
        }
        for _ in 0..2 {
            starts
                .recv_timeout(std::time::Duration::from_secs(2))
                .unwrap();
        }
        let active = metrics.snapshot();
        assert!(active.stable);
        assert_eq!(
            (active.live, active.started, active.stopped, active.peak),
            (2, 2, 0, 2)
        );
        for release in completion_senders {
            release.send(()).unwrap();
        }
        runtime.block_on(async {
            for task in tasks {
                task.await.unwrap();
            }
        });
        drop(runtime);
        metrics.check_stopped().unwrap();
        let final_snapshot = metrics.snapshot();
        assert_eq!(
            (
                final_snapshot.live,
                final_snapshot.started,
                final_snapshot.stopped
            ),
            (0, 2, 2)
        );
        assert_eq!(final_snapshot.epoch, 4);
    }
}
