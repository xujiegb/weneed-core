// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Opt-in actual-product ACK qualification support for the four-role fixture.
//! Formal comparison uses none of these gates or recorders.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::common::{AckQualificationMode, ClientMode, Context, emit, failure};
use tokio::sync::oneshot;
use weneed_runtime::{
    CancellationToken, H1AckQualification, H1AckQualificationEvent, H1AckQualificationEventKind,
    H1AckQualificationPeriod, H1AckQualificationSession, H1AckQualificationSessionSnapshot,
    H1AckQualificationSnapshot, H1AckQualificationWait,
};

pub const PERIODS: usize = 150;
pub const PROTOCOL_EVENTS: usize = 64;
pub const STEADY_HOLD: Duration = Duration::from_secs(4);
pub const SAFETY_TIMEOUT: Duration = Duration::from_secs(30);
pub const CANCEL_PHASES_MS: [u64; 4] = [0, 5, 10, 18];

fn steady_hold(context: &Context) -> Duration {
    if context.extended_ack_normal_window() {
        Duration::from_secs(12)
    } else {
        STEADY_HOLD
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SteadyBoundary {
    pub started: Instant,
    pub planned_end: Instant,
    pub released: Instant,
}

/// The client starts this after all expected response-ready observations. The
/// generator's global GO barrier must remain closed until this gate completes.
/// Tokio's long safety/hold timeout is not used to position any 0/5/10/18ms phase.
pub async fn steady_window(
    run: &H1AckQualification,
    cancellation: &CancellationToken,
    hold: Duration,
) -> io::Result<SteadyBoundary> {
    tokio::time::timeout(SAFETY_TIMEOUT, run.all_ready(cancellation))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "cohort READY exceeded the existing safety budget",
            )
        })??;
    let started = Instant::now();
    let planned_end = started + hold;
    run.start_steady(started, hold)?;
    tokio::select! {
        biased;
        () = cancellation.cancelled() => return Err(interrupted()),
        () = tokio::time::sleep_until(planned_end.into()) => {},
    }
    let released = Instant::now();
    run.finish_steady(released)?;
    // The recorder caps capture at planned_end even if this long wait wakes late.
    Ok(SteadyBoundary {
        started,
        planned_end,
        released,
    })
}

#[derive(Clone, Copy, Debug)]
pub struct PhaseRelease {
    pub wait: H1AckQualificationWait,
    pub phase_ms: u64,
    pub scheduled: Instant,
    pub released: Instant,
}

enum PhaseReply {
    Async(oneshot::Sender<PhaseRelease>),
    Sync(mpsc::Sender<PhaseRelease>),
}

struct PhaseRequest {
    wait: H1AckQualificationWait,
    phase_ms: u64,
    scheduled: Instant,
    reply: PhaseReply,
}

/// One fixed, explicitly owned qualification scheduler in either client mode.
/// It has one queued request and at most one active request, never one thread
/// per session. A close is still performed by the real client owner after its
/// notification; the helper does not replace or cancel the product token.
pub struct PhaseClock {
    sender: Option<SyncSender<PhaseRequest>>,
    worker: Option<JoinHandle<()>>,
}

impl PhaseClock {
    pub fn new() -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel::<PhaseRequest>(1);
        let worker = thread::Builder::new()
            .name("h1-ack-qualification-phase".to_owned())
            .stack_size(128 * 1024)
            .spawn(move || {
                while let Ok(request) = receiver.recv() {
                    if let Some(remaining) =
                        request.scheduled.checked_duration_since(Instant::now())
                        && !remaining.is_zero()
                    {
                        thread::sleep(remaining);
                    }
                    let release = PhaseRelease {
                        wait: request.wait,
                        phase_ms: request.phase_ms,
                        scheduled: request.scheduled,
                        released: Instant::now(),
                    };
                    match request.reply {
                        PhaseReply::Async(reply) => {
                            let _ = reply.send(release);
                        }
                        PhaseReply::Sync(reply) => {
                            let _ = reply.send(release);
                        }
                    }
                }
            })?;
        Ok(Self {
            sender: Some(sender),
            worker: Some(worker),
        })
    }

    fn request(
        &self,
        wait: H1AckQualificationWait,
        phase_ms: u64,
        reply: PhaseReply,
    ) -> io::Result<()> {
        if !CANCEL_PHASES_MS.contains(&phase_ms) || wait.registered > Instant::now() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid real ACK cancellation phase",
            ));
        }
        let scheduled = wait.registered + Duration::from_millis(phase_ms);
        if scheduled > wait.planned {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "phase is beyond the actual product wait deadline",
            ));
        }
        let sender = self
            .sender
            .as_ref()
            .ok_or_else(|| io::Error::other("qualification phase owner stopped"))?;
        sender
            .try_send(PhaseRequest {
                wait,
                phase_ms,
                scheduled,
                reply,
            })
            .map_err(|error| io::Error::new(io::ErrorKind::WouldBlock, error.to_string()))
    }

    pub fn schedule_async(
        &self,
        wait: H1AckQualificationWait,
        phase_ms: u64,
    ) -> io::Result<oneshot::Receiver<PhaseRelease>> {
        let (reply, receiver) = oneshot::channel();
        self.request(wait, phase_ms, PhaseReply::Async(reply))?;
        Ok(receiver)
    }

    pub fn schedule_sync(
        &self,
        wait: H1AckQualificationWait,
        phase_ms: u64,
    ) -> io::Result<mpsc::Receiver<PhaseRelease>> {
        let (reply, receiver) = mpsc::channel();
        self.request(wait, phase_ms, PhaseReply::Sync(reply))?;
        Ok(receiver)
    }

    /// Called by the external client round owner and included in its DRAIN cost.
    pub fn shutdown(&mut self) -> io::Result<Duration> {
        let started = Instant::now();
        drop(self.sender.take());
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| io::Error::other("qualification phase worker panicked"))?;
        }
        Ok(started.elapsed())
    }
}

impl Drop for PhaseClock {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[derive(Clone, Copy, Debug)]
pub struct NormalSummary {
    pub sessions: usize,
    pub periods: usize,
    pub median_wait: Duration,
    pub p95_lateness: Duration,
    pub p99_lateness: Duration,
    pub maximum_lateness: Duration,
}

fn quantile(sorted: &[Duration], percentage: usize) -> Duration {
    sorted[(sorted.len() - 1) * percentage / 100]
}

fn period_valid(period: &H1AckQualificationPeriod, start: Instant, end: Instant) -> bool {
    period.wait.registered >= start
        && period.check_started <= end
        && period.wait.planned >= period.wait.registered
        && period.check_started >= period.wait.planned
        && period
            .check_finished
            .is_some_and(|finished| finished >= period.check_started)
}

pub fn summarize_normal(
    snapshot: &H1AckQualificationSnapshot,
    expected_hold: Duration,
) -> io::Result<NormalSummary> {
    let (Some(start), Some(end), Some(released)) = (
        snapshot.steady_started,
        snapshot.steady_deadline,
        snapshot.steady_finished,
    ) else {
        return Err(io::Error::other(
            "normal qualification lacks a real steady-window boundary",
        ));
    };
    if end.checked_duration_since(start) != Some(expected_hold)
        || released < end
        || snapshot.periods_per_session != PERIODS
        || snapshot.sessions.len() != snapshot.expected_sessions
        || snapshot.ready_sessions != snapshot.expected_sessions
    {
        return Err(io::Error::other(
            "normal qualification differs from the registered cohort/window",
        ));
    }
    let mut waits = Vec::with_capacity(snapshot.expected_sessions * PERIODS);
    let mut lateness = Vec::with_capacity(snapshot.expected_sessions * PERIODS);
    for session in &snapshot.sessions {
        if session.periods.len() != PERIODS
            || !session.ready
            || session.ack_alive
            || session.invalid_transitions != 0
            || session.event_overflow != 0
            || session.protocol_session_id.is_none()
        {
            return Err(io::Error::other(format!(
                "session {} lacks 150 complete product periods or a closed valid owner",
                session.sequence
            )));
        }
        for period in &session.periods {
            if !period_valid(period, start, end) {
                return Err(io::Error::other(format!(
                    "session {} has an early/incomplete/out-of-window product period",
                    session.sequence
                )));
            }
            waits.push(period.check_started.duration_since(period.wait.registered));
            lateness.push(period.check_started.duration_since(period.wait.planned));
        }
        if !session.events.iter().any(|event| {
            event.kind == H1AckQualificationEventKind::UploadStarted && event.at >= end
        }) || session
            .events
            .iter()
            .any(|event| event.kind == H1AckQualificationEventKind::UploadStarted && event.at < end)
        {
            return Err(io::Error::other(
                "normal window lacks a correctly ordered actual upload-stage marker",
            ));
        }
    }
    waits.sort_unstable();
    lateness.sort_unstable();
    Ok(NormalSummary {
        sessions: snapshot.sessions.len(),
        periods: waits.len(),
        median_wait: quantile(&waits, 50),
        p95_lateness: quantile(&lateness, 95),
        p99_lateness: quantile(&lateness, 99),
        maximum_lateness: *lateness.last().unwrap(),
    })
}

#[derive(Clone, Copy, Debug)]
pub struct CancellationSummary {
    pub phase: PhaseRelease,
    pub close_invoked: Instant,
    pub cancellation_invoked: Instant,
    pub ack_task_finished: Instant,
    pub session_finished: Instant,
}

pub fn summarize_cancellation(
    session: &H1AckQualificationSessionSnapshot,
    phase: PhaseRelease,
) -> io::Result<CancellationSummary> {
    let find = |kind, after| {
        session
            .events
            .iter()
            .filter(|event| event.kind == kind && event.at >= after)
            .min_by_key(|event| event.at)
            .map(|event| event.at)
            .ok_or_else(|| io::Error::other(format!("missing actual product {kind:?} event")))
    };
    let eof = session
        .events
        .iter()
        .find(|event| {
            event.kind == H1AckQualificationEventKind::BusinessEof
                && event.at <= phase.wait.registered
        })
        .map(|event| event.at)
        .ok_or_else(|| io::Error::other("no business EOF precedes this real ACK registration"))?;
    let close_invoked = find(H1AckQualificationEventKind::CloseInvoked, phase.released)?;
    let cancellation_invoked = find(
        H1AckQualificationEventKind::CancellationInvoked,
        close_invoked,
    )?;
    let ack_task_finished = find(
        H1AckQualificationEventKind::AckTaskFinished,
        cancellation_invoked,
    )?;
    let session_finished = find(
        H1AckQualificationEventKind::SessionFinished,
        ack_task_finished,
    )?;
    if eof > phase.wait.registered
        || session.ack_alive
        || session.event_overflow != 0
        || session.invalid_transitions != 0
    {
        return Err(io::Error::other(
            "cancellation phase did not start at a live real ACK wait after business EOF",
        ));
    }
    Ok(CancellationSummary {
        phase,
        close_invoked,
        cancellation_invoked,
        ack_task_finished,
        session_finished,
    })
}

pub fn cancellation_failures(candidate: CancellationSummary) -> Vec<&'static str> {
    let mut failures = Vec::new();
    let remaining = candidate
        .phase
        .wait
        .planned
        .checked_duration_since(candidate.cancellation_invoked);
    if [0, 5, 10].contains(&candidate.phase.phase_ms)
        && remaining.is_none_or(|remaining| remaining < Duration::from_millis(8))
    {
        failures.push("nominal early phase misses the required actual 8ms remainder");
    }
    if remaining.is_some_and(|remaining| remaining >= Duration::from_millis(8)) {
        if candidate.ack_task_finished >= candidate.phase.wait.planned {
            failures.push("ACK owner did not terminate before the original deadline");
        }
        if candidate
            .ack_task_finished
            .duration_since(candidate.cancellation_invoked)
            > Duration::from_millis(5)
        {
            failures.push("actual cancel-to-ACK-owner-finished exceeds 5ms");
        }
    }
    failures
}

fn csv(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn output_file(path: &Path) -> io::Result<BufWriter<File>> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map(BufWriter::new)
}

fn time(at: Instant, origin: Instant) -> String {
    at.checked_duration_since(origin).map_or_else(
        || "before-origin".to_owned(),
        |value| value.as_nanos().to_string(),
    )
}

/// Raw rows precede validation. No invalid or overflowed run is silently replaced.
pub fn write_snapshot(
    directory: &Path,
    stem: &str,
    snapshot: &H1AckQualificationSnapshot,
    context: &Context,
) -> io::Result<()> {
    let origin = context.config.epoch;
    let fixture_timeout = context.fixture_io_timeout();
    let mut periods = output_file(&directory.join(format!("{stem}-periods.csv")))?;
    let mut events = output_file(&directory.join(format!("{stem}-events.csv")))?;
    let mut sessions = output_file(&directory.join(format!("{stem}-sessions.csv")))?;
    writeln!(
        periods,
        "sequence,protocol_session_id,period,wait_id,registered_ns,planned_ns,check_started_ns,check_finished_ns"
    )?;
    writeln!(
        events,
        "sequence,protocol_session_id,ordinal,kind,at_ns,operation,generation,offset,bytes,detail"
    )?;
    writeln!(
        sessions,
        "sequence,protocol_session_id,ready,ack_alive,waits,periodic_checks,initial_checks,progress_checks,selected_periods,extra_periods,event_overflow,invalid_transitions"
    )?;
    for session in &snapshot.sessions {
        let identity = csv(session
            .protocol_session_id
            .as_deref()
            .unwrap_or("unavailable"));
        for (index, period) in session.periods.iter().enumerate() {
            writeln!(
                periods,
                "{},{identity},{index},{},{},{},{},{}",
                session.sequence,
                period.wait.id,
                time(period.wait.registered, origin),
                time(period.wait.planned, origin),
                time(period.check_started, origin),
                period
                    .check_finished
                    .map_or_else(|| "unavailable".to_owned(), |at| time(at, origin))
            )?;
        }
        for (ordinal, event) in session.events.iter().enumerate() {
            writeln!(
                events,
                "{},{identity},{ordinal},{:?},{},{},{},{},{},{}",
                session.sequence,
                event.kind,
                time(event.at, origin),
                event
                    .operation
                    .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                event
                    .generation
                    .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                event
                    .offset
                    .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                event
                    .bytes
                    .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
                csv(&event.detail)
            )?;
        }
        writeln!(
            sessions,
            "{},{identity},{},{},{},{},{},{},{},{},{},{}",
            session.sequence,
            session.ready,
            session.ack_alive,
            session.waits_registered,
            session.periodic_checks,
            session.initial_checks,
            session.progress_checks,
            session.periods.len(),
            session.extra_periods,
            session.event_overflow,
            session.invalid_transitions
        )?;
    }
    periods.flush()?;
    events.flush()?;
    sessions.flush()?;
    let mut boundary = output_file(&directory.join(format!("{stem}-window.txt")))?;
    writeln!(
        boundary,
        "expected_sessions={} periods_per_session={} ready_sessions={} steady_start={:?} planned_end={:?} actual_release={:?} hold_ms={} qualification_fixture_timeout_ms={}",
        snapshot.expected_sessions,
        snapshot.periods_per_session,
        snapshot.ready_sessions,
        snapshot.steady_started.map(|at| time(at, origin)),
        snapshot.steady_deadline.map(|at| time(at, origin)),
        snapshot.steady_finished.map(|at| time(at, origin)),
        snapshot
            .steady_started
            .zip(snapshot.steady_deadline)
            .and_then(|(start, end)| end.checked_duration_since(start))
            .map_or_else(
                || "unavailable".to_owned(),
                |hold| hold.as_millis().to_string()
            ),
        fixture_timeout.as_millis(),
    )?;
    boundary.flush()
}

fn interrupted() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "ACK qualification role aborted")
}

pub struct ClientQualification {
    context: Context,
    pub run: H1AckQualification,
    gate: Mutex<u8>,
    gate_changed: Condvar,
    gate_async: tokio::sync::watch::Sender<u8>,
    phases: Mutex<BTreeMap<usize, PhaseRelease>>,
    phase_clock: Mutex<Option<PhaseClock>>,
}

impl ClientQualification {
    pub fn from_context(context: &Context) -> io::Result<Option<Arc<Self>>> {
        if context.config.ack_qualification == AckQualificationMode::None
            || context.phase != "measure"
        {
            return Ok(None);
        }
        let run = H1AckQualification::new(context.config.sessions(), PERIODS, PROTOCOL_EVENTS)?;
        let initial = if context.config.ack_qualification == AckQualificationMode::Cancel {
            2
        } else {
            0
        };
        let (gate_async, _) = tokio::sync::watch::channel(initial);
        let phase_clock = if context.config.ack_qualification == AckQualificationMode::Cancel {
            Some(PhaseClock::new()?)
        } else {
            None
        };
        Ok(Some(Arc::new(Self {
            context: context.clone(),
            run,
            gate: Mutex::new(initial),
            gate_changed: Condvar::new(),
            gate_async,
            phases: Mutex::new(BTreeMap::new()),
            phase_clock: Mutex::new(phase_clock),
        })))
    }

    fn release(&self, level: u8) {
        {
            let mut gate = self
                .gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *gate = (*gate).max(level);
        }
        self.gate_async.send_if_modified(|current| {
            if level > *current {
                *current = level;
                true
            } else {
                false
            }
        });
        self.gate_changed.notify_all();
    }

    pub async fn coordinate(&self, cancellation: &CancellationToken) -> io::Result<()> {
        let result = match self.context.config.ack_qualification {
            AckQualificationMode::Normal => {
                let hold = steady_hold(&self.context);
                steady_window(&self.run, cancellation, hold).await.map(|boundary| {
                    emit(
                        &self.context,
                        "ACK_WINDOW",
                        &format!(
                            "start_ns={}|planned_end_ns={}|released_ns={}|requested_ms={}|hold_ms={}|periods_per_session=150",
                            time(boundary.started, self.context.config.epoch),
                            time(boundary.planned_end, self.context.config.epoch),
                            time(boundary.released, self.context.config.epoch),
                            hold.as_millis(),
                            hold.as_millis(),
                        ),
                    );
                })
            }
            AckQualificationMode::Shared => {
                match tokio::time::timeout(SAFETY_TIMEOUT, self.run.all_ready(cancellation)).await {
                    Ok(result) => result,
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "shared cohort READY safety deadline",
                    )),
                }
            }
            AckQualificationMode::Cancel | AckQualificationMode::None => Ok(()),
        };
        self.release(
            if result.is_ok()
                && self.context.config.ack_qualification == AckQualificationMode::Shared
            {
                1
            } else {
                2
            },
        );
        result
    }

    pub async fn after_ready_async(
        &self,
        observation: &H1AckQualificationSession,
        sequence: usize,
        cancellation: &CancellationToken,
    ) -> io::Result<()> {
        observation.mark_ready(Instant::now());
        let needed = if sequence == 0 { 1 } else { 2 };
        let mut gate = self.gate_async.subscribe();
        let waiting = async {
            while *gate.borrow_and_update() < needed {
                tokio::select! {
                    biased;
                    () = cancellation.cancelled() => return Err(interrupted()),
                    result = gate.changed() => result.map_err(io::Error::other)?,
                }
            }
            Ok(())
        };
        tokio::time::timeout(self.context.fixture_io_timeout(), waiting)
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "qualification GO safety deadline")
            })?
    }

    pub fn after_ready_sync(
        &self,
        observation: &H1AckQualificationSession,
        sequence: usize,
    ) -> io::Result<()> {
        observation.mark_ready(Instant::now());
        let needed = if sequence == 0 { 1 } else { 2 };
        let deadline = Instant::now() + self.context.fixture_io_timeout();
        let mut gate = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *gate < needed {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "qualification GO safety deadline")
                })?;
            gate = self
                .gate_changed
                .wait_timeout(gate, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        Ok(())
    }

    fn phase_ms(sequence: usize) -> u64 {
        CANCEL_PHASES_MS[sequence % CANCEL_PHASES_MS.len()]
    }

    fn record_phase(&self, sequence: usize, phase: PhaseRelease) {
        self.phases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(sequence, phase);
    }

    pub async fn before_close_async(
        &self,
        observation: &H1AckQualificationSession,
        sequence: usize,
        cancellation: &CancellationToken,
    ) -> io::Result<()> {
        observation.event(H1AckQualificationEvent::new(
            H1AckQualificationEventKind::BusinessEof,
            Instant::now(),
        ));
        if self.context.config.ack_qualification == AckQualificationMode::Cancel {
            let previous = observation.snapshot().waits_registered;
            let wait = tokio::time::timeout(
                SAFETY_TIMEOUT,
                observation.wait_after(previous, cancellation),
            )
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "next actual ACK wait safety deadline",
                )
            })??;
            let receiver = self
                .phase_clock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .ok_or_else(|| failure("phase clock absent"))?
                .schedule_async(wait, Self::phase_ms(sequence))?;
            let phase = tokio::time::timeout(SAFETY_TIMEOUT, receiver)
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "phase delivery safety deadline")
                })?
                .map_err(io::Error::other)?;
            self.record_phase(sequence, phase);
        }
        observation.event(H1AckQualificationEvent::new(
            H1AckQualificationEventKind::CloseInvoked,
            Instant::now(),
        ));
        Ok(())
    }

    pub fn before_close_sync(
        &self,
        observation: &H1AckQualificationSession,
        sequence: usize,
    ) -> io::Result<()> {
        observation.event(H1AckQualificationEvent::new(
            H1AckQualificationEventKind::BusinessEof,
            Instant::now(),
        ));
        if self.context.config.ack_qualification == AckQualificationMode::Cancel {
            let previous = observation.snapshot().waits_registered;
            let wait = observation.wait_after_sync(previous, Instant::now() + SAFETY_TIMEOUT)?;
            let receiver = self
                .phase_clock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .ok_or_else(|| failure("phase clock absent"))?
                .schedule_sync(wait, Self::phase_ms(sequence))?;
            let phase = receiver
                .recv_timeout(SAFETY_TIMEOUT)
                .map_err(io::Error::other)?;
            self.record_phase(sequence, phase);
        }
        observation.event(H1AckQualificationEvent::new(
            H1AckQualificationEventKind::CloseInvoked,
            Instant::now(),
        ));
        Ok(())
    }

    pub fn session_finished(&self, observation: &H1AckQualificationSession, sequence: usize) {
        observation.event(H1AckQualificationEvent::new(
            H1AckQualificationEventKind::SessionFinished,
            Instant::now(),
        ));
        if sequence == 0 && self.context.config.ack_qualification == AckQualificationMode::Shared {
            self.release(2);
        }
    }

    pub fn failed(&self) {
        self.release(2);
    }

    pub fn upload_started(observation: &H1AckQualificationSession) {
        observation.event(H1AckQualificationEvent::new(
            H1AckQualificationEventKind::UploadStarted,
            Instant::now(),
        ));
    }

    pub fn finish(&self) -> io::Result<()> {
        let phase_join = self
            .phase_clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .map(PhaseClock::shutdown)
            .transpose()?;
        let snapshot = self.run.snapshot();
        let directory = self
            .context
            .config
            .ack_qualification_dir
            .as_deref()
            .ok_or_else(|| failure("qualification directory absent"))?;
        let stem = format!(
            "{}-{}-{}",
            self.context.config.run_id,
            self.context.config.client_mode.name(),
            self.context.phase
        );
        write_snapshot(directory, &stem, &snapshot, &self.context)?;
        match self.context.config.ack_qualification {
            AckQualificationMode::Normal => {
                let hold = steady_hold(&self.context);
                let summary = summarize_normal(&snapshot, hold)?;
                emit(
                    &self.context,
                    "ACK_QUALIFICATION",
                    &format!(
                        "kind=normal|sessions={}|periods={}|median_wait_ns={}|p95_lateness_ns={}|p99_lateness_ns={}|maximum_lateness_ns={}|periods_per_session=150|hold_ms={}",
                        summary.sessions,
                        summary.periods,
                        summary.median_wait.as_nanos(),
                        summary.p95_lateness.as_nanos(),
                        summary.p99_lateness.as_nanos(),
                        summary.maximum_lateness.as_nanos(),
                        hold.as_millis(),
                    ),
                );
            }
            AckQualificationMode::Cancel => self.finish_cancellation(&snapshot, phase_join)?,
            AckQualificationMode::Shared => {
                if snapshot.sessions.len() != self.context.config.sessions()
                    || snapshot.sessions.iter().any(|session| {
                        session.ack_alive
                            || !session.ready
                            || session.event_overflow != 0
                            || session.invalid_transitions != 0
                    })
                {
                    return Err(failure("shared qualification owner/cohort mismatch"));
                }
                let first_finished = snapshot
                    .sessions
                    .iter()
                    .find(|session| session.sequence == 0)
                    .and_then(|session| {
                        session.events.iter().find(|event| {
                            event.kind == H1AckQualificationEventKind::SessionFinished
                        })
                    })
                    .map(|event| event.at)
                    .ok_or_else(|| {
                        failure("shared first session did not reach actual Close completion")
                    })?;
                if snapshot
                    .sessions
                    .iter()
                    .filter(|session| session.sequence != 0)
                    .any(|session| {
                        !session.events.iter().any(|event| {
                            event.kind == H1AckQualificationEventKind::UploadStarted
                                && event.at >= first_finished
                        }) || session.events.iter().any(|event| {
                            event.kind == H1AckQualificationEventKind::UploadStarted
                                && event.at < first_finished
                        }) || !session
                            .events
                            .iter()
                            .any(|event| event.kind == H1AckQualificationEventKind::BusinessEof)
                            || !session.events.iter().any(|event| {
                                event.kind == H1AckQualificationEventKind::SessionFinished
                            })
                    })
                {
                    return Err(failure(
                        "shared sibling upload/EOF/Close order was not observed",
                    ));
                }
                emit(
                    &self.context,
                    "ACK_QUALIFICATION",
                    "kind=shared|scope=driver_and_endpoint|first_session_closed_before_other_uploads=true|global_active_endpoint_cancel=separate_product_fixture",
                );
            }
            AckQualificationMode::None => {}
        }
        Ok(())
    }

    fn finish_cancellation(
        &self,
        snapshot: &H1AckQualificationSnapshot,
        phase_join: Option<Duration>,
    ) -> io::Result<()> {
        let phases = self
            .phases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if phases.len() != 4 || snapshot.sessions.len() != 4 {
            return Err(failure("actual cancellation phase coverage is incomplete"));
        }
        for session in &snapshot.sessions {
            let phase = *phases
                .get(&session.sequence)
                .ok_or_else(|| failure("session phase absent"))?;
            let summary = summarize_cancellation(session, phase)?;
            let violations = if self.context.config.client_mode == ClientMode::NativeAsync {
                cancellation_failures(summary)
            } else {
                Vec::new()
            };
            emit(
                &self.context,
                "ACK_CANCEL",
                &format!(
                    "sequence={}|phase_ms={}|registered_ns={}|planned_ns={}|scheduled_ns={}|released_ns={}|close_invoked_ns={}|cancel_invoked_ns={}|ack_done_ns={}|session_done_ns={}|violations={:?}|phase_helper_threads=1|phase_helper_join_us={}",
                    session.sequence,
                    summary.phase.phase_ms,
                    time(summary.phase.wait.registered, self.context.config.epoch),
                    time(summary.phase.wait.planned, self.context.config.epoch),
                    time(summary.phase.scheduled, self.context.config.epoch),
                    time(summary.phase.released, self.context.config.epoch),
                    time(summary.close_invoked, self.context.config.epoch),
                    time(summary.cancellation_invoked, self.context.config.epoch),
                    time(summary.ack_task_finished, self.context.config.epoch),
                    time(summary.session_finished, self.context.config.epoch),
                    violations,
                    phase_join.map_or_else(
                        || "unavailable".to_owned(),
                        |duration| duration.as_micros().to_string()
                    )
                ),
            );
        }
        Ok(())
    }
}
