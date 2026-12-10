// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Qualification control for real CoreHost/SOCKS sessions. Only stdin/stdout
//! commands coordinate the roles; every business byte uses the SOCKS socket.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use weneed_runtime::{
    CancellationToken, CoreControl, CoreNativeSocksSessionRecord, CoreRunReport,
    H1AckQualification, H1AckQualificationEvent, H1AckQualificationEventKind,
    H1AckQualificationPeriod, H1AckQualificationSessionSnapshot, H1AckQualificationSnapshot,
    H1AckQualificationWait,
};

use super::common;
use common::{AckQualificationMode, ClientMode, Command, Context, Role, emit, failure};

// Reuse the already exercised raw CSV serializer. Its direct-API coordination
// and data-plane entry points are never invoked by this SOCKS fixture.
#[allow(
    dead_code,
    reason = "Reuse only the unchanged bounded raw observation serializer"
)]
#[path = "../h1_async_comparison/ack_qualification.rs"]
mod direct_api_records;

pub const PERIODS: usize = 150;
pub const PROTOCOL_EVENTS: usize = 64;
pub const CANCEL_PHASES_MS: [u64; 4] = [0, 5, 10, 18];
const SAFETY_TIMEOUT: Duration = Duration::from_secs(30);
const ACK_INTERVAL: Duration = Duration::from_millis(20);

fn hold(context: &Context) -> Duration {
    Duration::from_secs(if context.config.concurrency == 1000 {
        12
    } else {
        4
    })
}

fn at(at: Instant, origin: Instant) -> String {
    at.checked_duration_since(origin).map_or_else(
        || "before-origin".to_owned(),
        |value| value.as_nanos().to_string(),
    )
}

fn optional_at(value: Option<Instant>, origin: Instant) -> String {
    value.map_or_else(|| "unavailable".to_owned(), |value| at(value, origin))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeneratorAckAction {
    Upload,
    /// Keep the accepted socket open until Core cancellation; read EOF without
    /// sending an application payload. This is an intentional business abort.
    ExpectCoreCancellation,
}

pub struct CoreSocksAckControl {
    context: Context,
    cancel_phase_ms: Option<u64>,
    cohort_received: AtomicBool,
    release_received: AtomicBool,
    ready: Mutex<BTreeSet<usize>>,
    release: watch::Sender<bool>,
}

impl CoreSocksAckControl {
    pub fn from_context(
        context: &Context,
        cancel_phase_ms: Option<u64>,
    ) -> io::Result<Option<Arc<Self>>> {
        if context.config.ack_qualification == AckQualificationMode::None
            || context.phase != "measure"
            || !matches!(context.config.role, Role::Client | Role::Generator)
        {
            return Ok(None);
        }
        let valid = context.config.waves == 1
            && context.config.payload_bytes == 4096
            && match context.config.ack_qualification {
                AckQualificationMode::Normal => {
                    [1, 100, 1000].contains(&context.config.concurrency)
                        && cancel_phase_ms.is_none()
                }
                AckQualificationMode::Cancel => {
                    context.config.concurrency == 1
                        && cancel_phase_ms.is_some_and(|phase| CANCEL_PHASES_MS.contains(&phase))
                }
                AckQualificationMode::Shared | AckQualificationMode::None => false,
            };
        if !valid {
            return Err(failure(
                "SOCKS ACK cohort/phase differs from the frozen normal or independent-Core cancellation design",
            ));
        }
        let (release, _) = watch::channel(false);
        Ok(Some(Arc::new(Self {
            context: context.clone(),
            cancel_phase_ms,
            cohort_received: AtomicBool::new(false),
            release_received: AtomicBool::new(false),
            ready: Mutex::new(BTreeSet::new()),
            release,
        })))
    }

    pub fn handle_command(&self, command: &Command) -> io::Result<()> {
        command.check_phase(&self.context.phase)?;
        match (self.context.config.role, command.name.as_str()) {
            (Role::Client, "ACK_COHORT_READY") => {
                let sessions = command
                    .required("sessions")?
                    .parse::<usize>()
                    .map_err(|_| failure("invalid ACK READY count"))?;
                if sessions != self.context.config.concurrency
                    || self.cohort_received.swap(true, Ordering::AcqRel)
                {
                    return Err(failure("ACK cohort count changed or READY was duplicated"));
                }
            }
            (Role::Generator, "ACK_RELEASE") => {
                if self.release_received.swap(true, Ordering::AcqRel) {
                    return Err(failure("duplicate ACK upload/cancellation release"));
                }
                self.release.send_replace(true);
            }
            _ => return Err(failure("ACK control command does not belong to this role")),
        }
        Ok(())
    }

    /// Called only after this actual SOCKS connection read all eight target
    /// banner bytes. A SOCKS CONNECT success alone must never call this hook.
    pub async fn generator_ready(
        &self,
        sequence: usize,
        peer_addr: SocketAddr,
        cancellation: &CancellationToken,
    ) -> io::Result<GeneratorAckAction> {
        if self.context.config.role != Role::Generator {
            return Err(failure("target banner observation belongs to generator"));
        }
        let observed = Instant::now();
        let all_ready = {
            let mut ready = self
                .ready
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if sequence >= self.context.config.concurrency || !ready.insert(sequence) {
                return Err(failure("duplicate or excess real SOCKS READY identity"));
            }
            ready.len() == self.context.config.concurrency
        };
        emit(
            &self.context,
            "ACK_SESSION_READY",
            &format!(
                "sequence={sequence}|peer_addr={peer_addr}|banner_bytes=8|application_payload_bytes=0|observed_ns={}",
                at(observed, self.context.config.epoch)
            ),
        );
        if all_ready {
            emit(
                &self.context,
                "ACK_COHORT_READY",
                &format!(
                    "sessions={}|banner_bytes_per_session=8|application_payload_bytes=0|proof=complete_target_banner",
                    self.context.config.concurrency
                ),
            );
        }
        let mut release = self.release.subscribe();
        let waiting = async {
            while !*release.borrow_and_update() {
                tokio::select! {
                    biased;
                    () = cancellation.cancelled() => return Err(failure("generator qualification gate aborted")),
                    result = release.changed() => result.map_err(io::Error::other)?,
                }
            }
            Ok(())
        };
        tokio::time::timeout(self.context.fixture_io_timeout(), waiting)
            .await
            .map_err(|_| failure("SOCKS ACK generator release watchdog"))??;
        Ok(
            if self.context.config.ack_qualification == AckQualificationMode::Cancel {
                GeneratorAckAction::ExpectCoreCancellation
            } else {
                GeneratorAckAction::Upload
            },
        )
    }
}

#[derive(Clone, Copy, Debug)]
struct PhaseObservation {
    wait: H1AckQualificationWait,
    phase_ms: u64,
    scheduled: Instant,
    released: Instant,
    core_cancel_invoked: Instant,
    core_cancel_returned: Instant,
}

struct PhaseRequest {
    wait: H1AckQualificationWait,
    phase_ms: u64,
    core: CoreControl,
    reply: mpsc::Sender<PhaseObservation>,
}

/// One fixed diagnostic thread in the client role. It uses the same absolute
/// real-wait scheduling as the earlier `PhaseClock`, but invokes the public Core
/// control directly so a later client poll cannot masquerade as the phase.
struct PhaseClock {
    sender: Option<mpsc::SyncSender<PhaseRequest>>,
    worker: Option<JoinHandle<()>>,
}

impl PhaseClock {
    fn new() -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel::<PhaseRequest>(1);
        let worker = thread::Builder::new()
            .name("h1-socks-ack-qualification-phase".to_owned())
            .stack_size(128 * 1024)
            .spawn(move || {
                while let Ok(request) = receiver.recv() {
                    let scheduled =
                        request.wait.registered + Duration::from_millis(request.phase_ms);
                    if let Some(remaining) = scheduled.checked_duration_since(Instant::now())
                        && !remaining.is_zero()
                    {
                        thread::sleep(remaining);
                    }
                    let released = Instant::now();
                    let core_cancel_invoked = Instant::now();
                    request.core.request_shutdown();
                    let core_cancel_returned = Instant::now();
                    let _ = request.reply.send(PhaseObservation {
                        wait: request.wait,
                        phase_ms: request.phase_ms,
                        scheduled,
                        released,
                        core_cancel_invoked,
                        core_cancel_returned,
                    });
                }
            })?;
        Ok(Self {
            sender: Some(sender),
            worker: Some(worker),
        })
    }

    fn schedule(
        &self,
        wait: H1AckQualificationWait,
        phase_ms: u64,
        core: CoreControl,
    ) -> io::Result<mpsc::Receiver<PhaseObservation>> {
        if !CANCEL_PHASES_MS.contains(&phase_ms)
            || wait.planned.duration_since(wait.registered) != ACK_INTERVAL
        {
            return Err(failure(
                "cancellation requires an actual unchanged 20ms ACK wait",
            ));
        }
        let (reply, receiver) = mpsc::channel();
        self.sender
            .as_ref()
            .ok_or_else(|| failure("phase owner is stopped"))?
            .try_send(PhaseRequest {
                wait,
                phase_ms,
                core,
                reply,
            })
            .map_err(io::Error::other)?;
        Ok(receiver)
    }

    fn shutdown(&mut self) -> io::Result<Duration> {
        let started = Instant::now();
        drop(self.sender.take());
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| failure("ACK phase owner panicked"))?;
        }
        Ok(started.elapsed())
    }
}

impl Drop for PhaseClock {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

enum Coordination {
    AwaitCohort,
    Normal {
        started: Instant,
        planned_end: Instant,
    },
    Cancel(mpsc::Receiver<PhaseObservation>),
    Released,
}

pub struct ClientQualification {
    context: Context,
    control: Arc<CoreSocksAckControl>,
    pub run: H1AckQualification,
    state: Coordination,
    cohort_received_at: Option<Instant>,
    cohort_ready: Option<Instant>,
    normal_released: Option<Instant>,
    phase_clock: Option<PhaseClock>,
    phase: Option<PhaseObservation>,
    native_finished: BTreeSet<String>,
}

impl ClientQualification {
    pub fn from_context(context: &Context, control: Arc<CoreSocksAckControl>) -> io::Result<Self> {
        if context.config.role != Role::Client {
            return Err(failure("ACK product observations belong to client"));
        }
        Ok(Self {
            context: context.clone(),
            control,
            run: H1AckQualification::new(context.config.concurrency, PERIODS, PROTOCOL_EVENTS)?,
            state: Coordination::AwaitCohort,
            cohort_received_at: None,
            cohort_ready: None,
            normal_released: None,
            phase_clock: (context.config.ack_qualification == AckQualificationMode::Cancel)
                .then(PhaseClock::new)
                .transpose()?,
            phase: None,
            native_finished: BTreeSet::new(),
        })
    }

    pub fn poll(&mut self, core: &CoreControl) -> io::Result<()> {
        if matches!(self.state, Coordination::AwaitCohort)
            && self.control.cohort_received.load(Ordering::Acquire)
        {
            self.start_cohort(core)?;
        }
        if let Coordination::Normal {
            started,
            planned_end,
        } = self.state
            && Instant::now() >= planned_end
        {
            let released = Instant::now();
            self.run.finish_steady(released)?;
            self.normal_released = Some(released);
            emit(
                &self.context,
                "ACK_WINDOW",
                &format!(
                    "start_ns={}|planned_end_ns={}|released_ns={}|requested_ms={}|hold_ms={}|periods_per_session=150|ready_proof=real_socks_target_banner",
                    at(started, self.context.config.epoch),
                    at(planned_end, self.context.config.epoch),
                    at(released, self.context.config.epoch),
                    hold(&self.context).as_millis(),
                    hold(&self.context).as_millis()
                ),
            );
            emit(
                &self.context,
                "ACK_RELEASE_READY",
                "reason=normal_window_finished|application_payload_bytes_before_release=0",
            );
            self.state = Coordination::Released;
        }
        if let Coordination::Cancel(receiver) = &self.state {
            match receiver.try_recv() {
                Ok(phase) => {
                    self.phase = Some(phase);
                    self.state = Coordination::Released;
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    return Err(failure(
                        "phase owner disconnected without a cancellation record",
                    ));
                }
            }
        }
        Ok(())
    }

    fn start_cohort(&mut self, core: &CoreControl) -> io::Result<()> {
        let received = *self.cohort_received_at.get_or_insert_with(Instant::now);
        let sessions = self.run.session_handles();
        if sessions.len() != self.context.config.concurrency {
            return Err(failure(
                "real target READY does not match ACK registration count",
            ));
        }
        let mut identities = BTreeSet::new();
        let mut all_alive = true;
        for session in &sessions {
            let snapshot = session.snapshot();
            if snapshot
                .protocol_session_id
                .as_ref()
                .is_none_or(|id| !identities.insert(id.clone()))
            {
                return Err(failure("target READY has no unique protocol identity"));
            }
            if !snapshot.ack_alive {
                if snapshot
                    .events
                    .iter()
                    .any(|event| event.kind == H1AckQualificationEventKind::AckTaskFinished)
                {
                    return Err(failure(
                        "a product ACK owner ended before the cohort window",
                    ));
                }
                all_alive = false;
            }
        }
        if !all_alive {
            if received.elapsed() >= SAFETY_TIMEOUT {
                return Err(failure(
                    "live ACK READY cohort exceeded the fixed safety budget",
                ));
            }
            return Ok(());
        }
        let ready = Instant::now();
        for session in &sessions {
            session.mark_ready(ready);
        }
        self.cohort_ready = Some(ready);
        if self.context.config.ack_qualification == AckQualificationMode::Normal {
            let hold = hold(&self.context);
            self.run.start_steady(ready, hold)?;
            self.state = Coordination::Normal {
                started: ready,
                planned_end: ready + hold,
            };
        } else {
            let previous = sessions[0].snapshot().waits_registered;
            let wait = sessions[0].wait_after_sync(previous, Instant::now() + SAFETY_TIMEOUT)?;
            let phase_ms = self
                .control
                .cancel_phase_ms
                .ok_or_else(|| failure("cancel phase missing"))?;
            let completion_rx = self
                .phase_clock
                .as_ref()
                .ok_or_else(|| failure("phase owner missing"))?
                .schedule(wait, phase_ms, core.clone())?;
            self.state = Coordination::Cancel(completion_rx);
        }
        Ok(())
    }

    pub fn observe_session(&mut self, record: &CoreNativeSocksSessionRecord) -> io::Result<()> {
        let Some(identity) = &record.report.protocol_session_id else {
            return Err(failure(
                "qualified native frontend finished without protocol identity",
            ));
        };
        if record.report.protocol_session_id_omitted
            || !self.native_finished.insert(identity.clone())
        {
            return Err(failure(
                "qualified native frontend identity is missing or duplicate",
            ));
        }
        let session = self
            .run
            .session_handles()
            .into_iter()
            .find(|session| session.snapshot().protocol_session_id.as_ref() == Some(identity))
            .ok_or_else(|| failure("native frontend protocol identity has no ACK observation"))?;
        let mut event = H1AckQualificationEvent::new(
            H1AckQualificationEventKind::SessionFinished,
            record.admitted_at + record.report.timings.session_finished,
        );
        "actual_native_core_socks_frontend_completion".clone_into(&mut event.detail);
        session.event(event);
        Ok(())
    }

    pub fn finish(
        &mut self,
        report: &CoreRunReport,
        shutdown_started: Instant,
        shutdown_finished: Instant,
    ) -> io::Result<()> {
        if let Coordination::Cancel(receiver) = &self.state {
            self.phase = Some(
                receiver
                    .recv_timeout(SAFETY_TIMEOUT)
                    .map_err(io::Error::other)?,
            );
            self.state = Coordination::Released;
        }
        let phase_join = self
            .phase_clock
            .as_mut()
            .map(PhaseClock::shutdown)
            .transpose()?;
        let snapshot = self.run.snapshot();
        let directory = self
            .context
            .config
            .ack_qualification_dir
            .as_deref()
            .ok_or_else(|| failure("ACK raw directory missing"))?;
        let stem = format!(
            "{}-{}-{}",
            self.context.config.run_id,
            self.context.config.client_mode.name(),
            self.context.phase
        );
        direct_api_records::write_snapshot(directory, &stem, &snapshot, &self.context)?;
        self.write_boundary(&stem, shutdown_started, shutdown_finished, phase_join)?;
        // Raw records above survive every validation failure.
        if report.start_failure().is_some()
            || report.runtime_failure().is_some()
            || !report.cleanup_failures().is_empty()
            || report.cleanup_failures_truncated()
            || report.shutdown_bound_exceeded()
        {
            return Err(failure(
                "Core reported a primary or resource shutdown failure",
            ));
        }
        if self.context.config.client_mode == ClientMode::NativeAsync
            && self.native_finished.len() != snapshot.expected_sessions
        {
            return Err(failure(
                "native frontend/ACK protocol identity coverage is incomplete",
            ));
        }
        match self.context.config.ack_qualification {
            AckQualificationMode::Normal => {
                if self.normal_released.is_none() {
                    return Err(failure(
                        "normal window never released the real SOCKS cohort",
                    ));
                }
                let summary = summarize_normal(&snapshot, hold(&self.context))?;
                emit(
                    &self.context,
                    "ACK_QUALIFICATION",
                    &format!(
                        "kind=normal|entry=corehost_socks|sessions={}|periods={}|median_wait_ns={}|p95_lateness_ns={}|p99_lateness_ns={}|maximum_lateness_ns={}|maximum_check_gap_ns={}|periods_per_session=150|hold_ms={}|phase_helper_threads=0|core_done_ns={}",
                        snapshot.sessions.len(),
                        summary.periods,
                        summary.median_wait.as_nanos(),
                        summary.p95_lateness.as_nanos(),
                        summary.p99_lateness.as_nanos(),
                        summary.maximum_lateness.as_nanos(),
                        summary.maximum_check_gap.as_nanos(),
                        hold(&self.context).as_millis(),
                        at(shutdown_finished, self.context.config.epoch)
                    ),
                );
            }
            AckQualificationMode::Cancel => {
                self.finish_cancel(&snapshot, shutdown_finished, phase_join)?;
            }
            AckQualificationMode::Shared | AckQualificationMode::None => {
                return Err(failure("unsupported ACK qualification scope"));
            }
        }
        Ok(())
    }

    fn write_boundary(
        &self,
        stem: &str,
        shutdown_started: Instant,
        shutdown_finished: Instant,
        phase_join: Option<Duration>,
    ) -> io::Result<()> {
        let directory = self
            .context
            .config
            .ack_qualification_dir
            .as_deref()
            .ok_or_else(|| failure("ACK output directory missing"))?;
        let mut output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(directory.join(format!("{stem}-core-boundary.csv")))?;
        writeln!(
            output,
            "entry,kind,cohort_ready_ns,core_wait_started_ns,core_done_ns,phase_ms,registered_ns,planned_ns,scheduled_ns,released_ns,core_cancel_invoked_ns,core_cancel_returned_ns,phase_helper_join_ns,qualification_done_ns,wait_id"
        )?;
        let origin = self.context.config.epoch;
        let phase = self.phase;
        writeln!(
            output,
            "corehost_socks,{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            self.context.config.ack_qualification.name(),
            optional_at(self.cohort_ready, origin),
            at(shutdown_started, origin),
            at(shutdown_finished, origin),
            phase.map_or_else(
                || "unavailable".to_owned(),
                |phase| phase.phase_ms.to_string()
            ),
            optional_at(phase.map(|phase| phase.wait.registered), origin),
            optional_at(phase.map(|phase| phase.wait.planned), origin),
            optional_at(phase.map(|phase| phase.scheduled), origin),
            optional_at(phase.map(|phase| phase.released), origin),
            optional_at(phase.map(|phase| phase.core_cancel_invoked), origin),
            optional_at(phase.map(|phase| phase.core_cancel_returned), origin),
            phase_join.map_or_else(
                || "0".to_owned(),
                |duration| duration.as_nanos().to_string()
            ),
            at(Instant::now(), origin),
            phase.map_or_else(
                || "unavailable".to_owned(),
                |phase| phase.wait.id.to_string()
            )
        )?;
        output.flush()
    }

    fn finish_cancel(
        &self,
        snapshot: &H1AckQualificationSnapshot,
        core_done: Instant,
        phase_join: Option<Duration>,
    ) -> io::Result<()> {
        if snapshot.sessions.len() != 1 || snapshot.ready_sessions != 1 {
            return Err(failure("Core cancellation requires one real ready session"));
        }
        let phase = self
            .phase
            .ok_or_else(|| failure("actual Core cancellation phase missing"))?;
        let session = &snapshot.sessions[0];
        validate_session(session)?;
        let event = |kind| {
            session
                .events
                .iter()
                .filter(|event| event.kind == kind && event.at >= phase.core_cancel_invoked)
                .map(|event| event.at)
                .min()
                .ok_or_else(|| failure(format!("missing actual {kind:?} after Core cancellation")))
        };
        let ack_done = event(H1AckQualificationEventKind::AckTaskFinished)?;
        let session_done = event(H1AckQualificationEventKind::SessionFinished)?;
        if phase.released < phase.scheduled
            || phase.core_cancel_invoked < phase.released
            || phase.core_cancel_returned < phase.core_cancel_invoked
            || ack_done > core_done
            || session_done > core_done
        {
            return Err(failure(
                "actual phase/owner/Core chronology is inconsistent",
            ));
        }
        let remaining = phase
            .wait
            .planned
            .checked_duration_since(phase.core_cancel_invoked);
        let mut violations = Vec::new();
        if phase.core_cancel_invoked >= phase.wait.planned {
            violations.push("cancel_after_original_wait_deadline");
        }
        if [0, 5, 10].contains(&phase.phase_ms)
            && remaining.is_none_or(|remaining| remaining < Duration::from_millis(8))
        {
            violations.push("early_phase_actual_remainder_below_8ms");
        }
        if remaining.is_some_and(|remaining| remaining >= Duration::from_millis(8))
            && self.context.config.client_mode == ClientMode::NativeAsync
        {
            if ack_done >= phase.wait.planned {
                violations.push("ACK_owner_not_before_original_deadline");
            }
            if ack_done.duration_since(phase.core_cancel_invoked) > Duration::from_millis(5) {
                violations.push("core_cancel_to_ACK_done_exceeds_5ms");
            }
        }
        let origin = self.context.config.epoch;
        emit(
            &self.context,
            "ACK_CANCEL",
            &format!(
                "scope=core_control_open_session|entry=corehost_socks|sequence={}|phase_ms={}|registered_ns={}|planned_ns={}|scheduled_ns={}|released_ns={}|core_cancel_invoked_ns={}|core_cancel_returned_ns={}|ack_done_ns={}|session_done_ns={}|core_done_ns={}|violations={:?}|phase_helper_threads=1|phase_helper_join_us={}|application_payload_bytes=0|wait_id={}",
                session.sequence,
                phase.phase_ms,
                at(phase.wait.registered, origin),
                at(phase.wait.planned, origin),
                at(phase.scheduled, origin),
                at(phase.released, origin),
                at(phase.core_cancel_invoked, origin),
                at(phase.core_cancel_returned, origin),
                at(ack_done, origin),
                at(session_done, origin),
                at(core_done, origin),
                violations,
                phase_join.map_or_else(
                    || "unavailable".to_owned(),
                    |duration| duration.as_micros().to_string()
                ),
                phase.wait.id
            ),
        );
        emit(
            &self.context,
            "ACK_RELEASE_READY",
            "reason=core_cancellation_finished|application_payload_bytes=0|expected_business_abort=true",
        );
        Ok(())
    }
}

struct NormalSummary {
    periods: usize,
    median_wait: Duration,
    p95_lateness: Duration,
    p99_lateness: Duration,
    maximum_lateness: Duration,
    maximum_check_gap: Duration,
}

fn validate_session(session: &H1AckQualificationSessionSnapshot) -> io::Result<()> {
    if !session.ready
        || session.ack_alive
        || session.event_overflow != 0
        || session.invalid_transitions != 0
        || session.protocol_session_id.is_none()
    {
        return Err(failure(format!(
            "session {} has incomplete identity/READY/ACK-owner evidence",
            session.sequence
        )));
    }
    Ok(())
}

fn valid_period(period: &H1AckQualificationPeriod, start: Instant, end: Instant) -> bool {
    period.wait.registered >= start
        && period
            .wait
            .planned
            .checked_duration_since(period.wait.registered)
            == Some(ACK_INTERVAL)
        && period.check_started >= period.wait.planned
        && period.check_started <= end
        && period
            .check_finished
            .is_some_and(|finished| finished >= period.check_started)
}

fn summarize_normal(
    snapshot: &H1AckQualificationSnapshot,
    hold: Duration,
) -> io::Result<NormalSummary> {
    let (Some(start), Some(end), Some(released)) = (
        snapshot.steady_started,
        snapshot.steady_deadline,
        snapshot.steady_finished,
    ) else {
        return Err(failure("normal ACK window boundary missing"));
    };
    if end.checked_duration_since(start) != Some(hold)
        || released < end
        || snapshot.periods_per_session != PERIODS
        || snapshot.sessions.len() != snapshot.expected_sessions
        || snapshot.ready_sessions != snapshot.expected_sessions
    {
        return Err(failure(
            "normal ACK cohort/window differs from registration",
        ));
    }
    let mut waits = Vec::with_capacity(snapshot.expected_sessions * PERIODS);
    let mut lateness = Vec::with_capacity(snapshot.expected_sessions * PERIODS);
    let mut maximum_check_gap = Duration::ZERO;
    for session in &snapshot.sessions {
        validate_session(session)?;
        if session.periods.len() != PERIODS {
            return Err(failure(
                "a session lacks its first 150 complete actual periods",
            ));
        }
        let mut previous = None;
        for period in &session.periods {
            if !valid_period(period, start, end) {
                return Err(failure(
                    "early, incomplete, or out-of-window product ACK check",
                ));
            }
            waits.push(period.check_started.duration_since(period.wait.registered));
            lateness.push(period.check_started.duration_since(period.wait.planned));
            if let Some(previous) = previous {
                maximum_check_gap =
                    maximum_check_gap.max(period.check_started.duration_since(previous));
            }
            previous = Some(period.check_started);
        }
    }
    waits.sort_unstable();
    lateness.sort_unstable();
    let quantile = |values: &[Duration], percent: usize| values[(values.len() - 1) * percent / 100];
    Ok(NormalSummary {
        periods: waits.len(),
        median_wait: quantile(&waits, 50),
        p95_lateness: quantile(&lateness, 95),
        p99_lateness: quantile(&lateness, 99),
        maximum_lateness: *lateness
            .last()
            .ok_or_else(|| failure("empty ACK period distribution"))?,
        maximum_check_gap,
    })
}
