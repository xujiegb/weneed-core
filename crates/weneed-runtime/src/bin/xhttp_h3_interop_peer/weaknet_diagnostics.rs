// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Opt-in, single-fence diagnostics for a bounded weak-network investigation.
//! The existing evidence thread owns the file and performs all snapshots.
//! Fence hooks only enqueue two timestamped events; they never poll an executor.

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use weneed_runtime::XhttpH3PacketEndpointObserver;

const OFFSETS_MS: [u64; 10] = [0, 250, 1000, 3000, 6000, 11000, 20000, 31000, 45000, 59000];
const WINDOW: Duration = Duration::from_mins(1);
const SNAPSHOT_SECTION_CAP: usize = 128;

struct FenceEvent {
    phase: &'static str,
    at: Instant,
    unix_time_us: Option<u128>,
    error_code: u32,
}

#[derive(Clone)]
pub(super) struct FenceHandle {
    events: Sender<FenceEvent>,
    // Only the first before/after pair is recorded: at most two queued events.
    state: Arc<AtomicU8>,
}

impl FenceHandle {
    pub(super) fn before(&self, error_code: u32) {
        self.record(0, 1, "before", error_code);
    }

    pub(super) fn after(&self, error_code: u32) {
        self.record(1, 2, "after", error_code);
    }

    fn record(&self, previous: u8, next: u8, phase: &'static str, error_code: u32) {
        if self
            .state
            .compare_exchange(previous, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let event = FenceEvent {
                phase,
                at: Instant::now(),
                unix_time_us: unix_time_us(),
                error_code,
            };
            // Disconnection means the owned monitor already returned an error;
            // its join result remains authoritative at normal peer completion.
            let _ = self.events.send(event);
        }
    }
}

#[derive(Default)]
struct SnapshotSchedule {
    next: usize,
}

impl SnapshotSchedule {
    /// A late observer emits one current sample, never copies pretending to
    /// represent missed historical instants. Return skipped-start and selected
    /// indices so every missed offset can be reported explicitly.
    fn take_due(&mut self, elapsed: Duration) -> Option<(usize, usize)> {
        let &next_offset = OFFSETS_MS.get(self.next)?;
        if elapsed >= WINDOW || elapsed < Duration::from_millis(next_offset) {
            return None;
        }
        let skipped_start = self.next;
        while OFFSETS_MS
            .get(self.next + 1)
            .is_some_and(|&offset| elapsed >= Duration::from_millis(offset))
        {
            self.next += 1;
        }
        let selected = self.next;
        self.next += 1;
        Some((skipped_start, selected))
    }
}

pub(super) struct WeaknetDiagnostics {
    file: File,
    origin: Instant,
    events: Receiver<FenceEvent>,
    handle: FenceHandle,
    fence_after: Option<Instant>,
    baseline_written: bool,
    request_cursor: usize,
    schedule: SnapshotSchedule,
    snapshots_written: usize,
    finished: bool,
}

impl WeaknetDiagnostics {
    pub(super) fn from_environment() -> Result<Option<Self>, String> {
        std::env::var_os("XH3P_DIAGNOSTIC_PATH")
            .map(Self::open)
            .transpose()
    }

    fn open(path: impl AsRef<std::path::Path>) -> Result<Self, String> {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .map_err(|error| format!("create weaknet diagnostic journal failed: {error}"))?;
        let (sender, events) = mpsc::channel();
        let mut journal = Self {
            file,
            origin: Instant::now(),
            events,
            handle: FenceHandle {
                events: sender,
                state: Arc::new(AtomicU8::new(0)),
            },
            fence_after: None,
            baseline_written: false,
            request_cursor: 0,
            schedule: SnapshotSchedule::default(),
            snapshots_written: 0,
            finished: false,
        };
        journal.write_line(format!(
            "event=diagnostic_start schema_version=1 format=bounded_debug_lines scope=first_server_fence_only process_id={} unix_time_us={:?} elapsed_us=0 snapshot_offsets_ms={OFFSETS_MS:?} window_ms={} snapshot_section_cap={SNAPSHOT_SECTION_CAP} request_time=export_observation_not_arrival snapshot_time=current_observation_with_missed_offsets_reported",
            std::process::id(), unix_time_us(), WINDOW.as_millis(),
        ))?;
        journal.flush_file()?;
        Ok(journal)
    }

    pub(super) fn fence_handle(&self) -> FenceHandle {
        self.handle.clone()
    }

    pub(super) fn poll(
        &mut self,
        observer: &XhttpH3PacketEndpointObserver,
        phase: &str,
    ) -> Result<(), String> {
        if self.finished {
            return Ok(());
        }
        while let Ok(event) = self.events.try_recv() {
            self.write_line(format!(
                "event=fence phase={} elapsed_us={} unix_time_us={:?} error_code={}",
                event.phase,
                event.at.saturating_duration_since(self.origin).as_micros(),
                event.unix_time_us,
                event.error_code,
            ))?;
            if event.phase == "after" {
                self.fence_after = Some(event.at);
            }
        }

        let now = Instant::now();
        let elapsed = self.fence_after.map(|at| now.saturating_duration_since(at));
        if elapsed.is_some_and(|value| value >= WINDOW) {
            self.finish_record("window_expired")?;
            return self.flush_file();
        }

        // Incremental history with an independent cursor; original observation
        // output is untouched. Debug includes all public request identities and
        // headers without requiring a new library reexport or dependency.
        for request in observer.observations_since(self.request_cursor) {
            self.write_line(format!(
                "event=request_observed elapsed_us={} unix_time_us={:?} request={request:?}",
                self.origin.elapsed().as_micros(),
                unix_time_us(),
            ))?;
            self.request_cursor += 1;
        }

        if let Some(elapsed) = elapsed {
            if let Some((skipped_start, selected)) = self.schedule.take_due(elapsed) {
                self.write_snapshot(
                    observer,
                    "post_fence",
                    OFFSETS_MS.get(selected).copied(),
                    OFFSETS_MS.get(skipped_start..selected).unwrap_or_default(),
                )?;
                self.snapshots_written += 1;
            }
        } else if !self.baseline_written {
            self.write_snapshot(observer, "baseline", None, &[])?;
            self.baseline_written = true;
        }
        if phase == "monitor-finished" {
            self.finish_record("monitor_finished")?;
        }
        self.flush_file()
    }

    fn write_snapshot(
        &mut self,
        observer: &XhttpH3PacketEndpointObserver,
        kind: &str,
        scheduled_offset_ms: Option<u64>,
        skipped_offsets_ms: &[u64],
    ) -> Result<(), String> {
        // At most one baseline and ten sparse full copies, never every 100 ms.
        let started = Instant::now();
        let snapshot = observer.snapshot();
        let sample_id = scheduled_offset_ms.map_or_else(
            || "baseline".to_owned(),
            |_| self.snapshots_written.to_string(),
        );
        self.write_line(format!(
            "event=snapshot sample_id={sample_id} kind={kind} scheduled_offset_ms={scheduled_offset_ms:?} skipped_offsets_ms={skipped_offsets_ms:?} elapsed_us={} fence_after_elapsed_us={:?} unix_time_us={:?} snapshot_copy_us={} accepted_connections={} completed_connections={} accepted_requests={} completed_requests={} failed_connections={} failed_requests={} pending_admissions={} peak_pending_admissions={} endpoint_accepted_handshakes={:?} transport={:?}",
            started.saturating_duration_since(self.origin).as_micros(),
            self.fence_after.map(|at| started.saturating_duration_since(at).as_micros()),
            unix_time_us(), started.elapsed().as_micros(),
            snapshot.accepted_connections, snapshot.completed_connections,
            snapshot.accepted_requests, snapshot.completed_requests,
            snapshot.failed_connections, snapshot.failed_requests,
            snapshot.pending_admissions, snapshot.peak_pending_admissions,
            snapshot.endpoint_accepted_handshakes, snapshot.transport,
        ))?;
        // Each section reports its retained length and cap. Repeated snapshots
        // preserve Pending -> completion mutations within existing stage rows.
        for stage in snapshot.admission_stages.iter().take(SNAPSHOT_SECTION_CAP) {
            self.write_line(format!(
                "event=admission sample_id={sample_id} detail={stage:?}"
            ))?;
        }
        for closed in snapshot.connection_closes.iter().take(SNAPSHOT_SECTION_CAP) {
            self.write_line(format!(
                "event=connection_close sample_id={sample_id} detail={closed:?}"
            ))?;
        }
        for failure in snapshot.request_failures.iter().take(SNAPSHOT_SECTION_CAP) {
            self.write_line(format!(
                "event=request_failure sample_id={sample_id} detail={failure:?}"
            ))?;
        }
        for stage in snapshot.stages.iter().take(SNAPSHOT_SECTION_CAP) {
            self.write_line(format!(
                "event=stage sample_id={sample_id} detail={stage:?}"
            ))?;
        }
        self.write_line(format!(
            "event=snapshot_end sample_id={sample_id} section_cap={SNAPSHOT_SECTION_CAP} admissions_retained={} closes_retained={} failures_retained={} stages_retained={} observations_dropped={} admissions_dropped={} closes_dropped={} failures_dropped={} stages_dropped={}",
            snapshot.admission_stages.len(), snapshot.connection_closes.len(),
            snapshot.request_failures.len(), snapshot.stages.len(),
            snapshot.observations_dropped, snapshot.admission_stages_dropped,
            snapshot.connection_closes_dropped, snapshot.request_failures_dropped,
            snapshot.stages_dropped,
        ))
    }

    fn finish_record(&mut self, reason: &str) -> Result<(), String> {
        self.write_line(format!(
            "event=diagnostic_finished reason={reason} elapsed_us={} unix_time_us={:?} requests_written={} post_fence_snapshots={} unobserved_offsets_ms={:?} fence_pair_complete={}",
            self.origin.elapsed().as_micros(),
            unix_time_us(),
            self.request_cursor,
            self.snapshots_written,
            OFFSETS_MS.get(self.schedule.next..).unwrap_or_default(),
            self.fence_after.is_some(),
        ))?;
        self.finished = true;
        Ok(())
    }

    fn write_line(&mut self, value: impl std::fmt::Display) -> Result<(), String> {
        writeln!(self.file, "{value}")
            .map_err(|error| format!("write weaknet diagnostic journal failed: {error}"))
    }

    fn flush_file(&mut self) -> Result<(), String> {
        self.file
            .flush()
            .map_err(|error| format!("flush weaknet diagnostic journal failed: {error}"))
    }
}

fn unix_time_us() -> Option<u128> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|value| value.as_micros())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_schedule_emits_each_offset_once_and_stops_at_ten() {
        let mut schedule = SnapshotSchedule::default();
        for (index, offset) in OFFSETS_MS.iter().copied().enumerate() {
            let at = Duration::from_millis(offset);
            assert_eq!(schedule.take_due(at), Some((index, index)));
            assert_eq!(schedule.take_due(at), None);
        }
        assert_eq!(schedule.take_due(Duration::from_mins(1)), None);
        assert_eq!(schedule.next, 10);
    }

    #[test]
    fn late_observation_skips_history_and_expired_window_emits_nothing() {
        let mut schedule = SnapshotSchedule::default();
        assert_eq!(schedule.take_due(Duration::from_millis(3500)), Some((0, 3)));
        assert_eq!(schedule.take_due(Duration::from_millis(5999)), None);
        assert_eq!(schedule.take_due(Duration::from_mins(1)), None);
        assert_eq!(schedule.next, 4, "unsampled offsets remain reportable");
    }

    #[test]
    fn fence_hooks_queue_only_the_first_complete_pair() {
        let (events, received) = mpsc::channel();
        let handle = FenceHandle {
            events,
            state: Arc::new(AtomicU8::new(0)),
        };
        handle.after(0x100);
        assert!(received.try_recv().is_err());
        for _ in 0..10 {
            handle.before(0x100);
            handle.after(0x100);
        }
        let before = received.try_recv().unwrap();
        let after = received.try_recv().unwrap();
        assert_eq!((before.phase, after.phase), ("before", "after"));
        assert!(after.at >= before.at);
        assert!(received.try_recv().is_err());
    }

    #[test]
    fn diagnostic_open_refuses_to_overwrite_an_existing_journal() {
        let path = std::env::temp_dir().join(format!(
            "xhttp-h3-weaknet-journal-{}-{}.log",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        drop(WeaknetDiagnostics::open(&path).unwrap());
        let original = std::fs::read(&path).unwrap();
        assert!(WeaknetDiagnostics::open(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        std::fs::remove_file(path).unwrap();
    }
}
