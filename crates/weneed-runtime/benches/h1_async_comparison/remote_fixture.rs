// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Revision-3 remote cleanup for one zero-payload Core cancellation sample.
//! Only the SOCKS bench explicitly calls these functions. The original
//! `run_server`/`run_target` functions and their ordinary contracts are untouched.

use std::fmt::Write as _;
use std::net::Shutdown;

use weneed_runtime::{
    H1RemoteFixtureEvent, H1RemoteFixtureObservation, H1RemoteFixtureSnapshot, H1RemoteFixtureStop,
    H1RemoteFixtureValue,
};

use super::{
    ApplicationResult, Arc, AsyncReadExt, AsyncTcpStream, AsyncWriteExt, CancellationToken,
    Context, Control, Gauge, H1ServerLifecycle, IO_TIMEOUT, Instant, JoinSet, LiveGuard, Mutex,
    Ordering, POLL_INTERVAL, RoundSummary, ServerOutcome, ServerOwner, ServerWork, SocketAddr,
    TARGET_READY, TcpListener, Variant, common, driver_summary, emit, failure, io, mpsc,
    prepare_server, record_application, sleep, timeout,
};
use common::{AckQualificationMode, Command, Role};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoteArm {
    pub nonce: String,
    pub protocol_session_id: String,
    pub proof_id: String,
    pub tcp_client: SocketAddr,
    pub tcp_server: SocketAddr,
}

pub type RemoteStop = RemoteArm;

#[derive(Clone)]
struct Binding {
    protocol_session_id: Option<String>,
    tcp_client: SocketAddr,
    tcp_server: SocketAddr,
}

#[derive(Default)]
struct RemoteState {
    binding: Option<Binding>,
    arm: Option<RemoteArm>,
    stop_receipt: Option<u64>,
    next_receipt: u64,
    rejected_commands: usize,
    prior_failure: bool,
    observed: Option<H1RemoteFixtureObservation>,
}

pub struct RemoteFixtureControl {
    context: Context,
    state: Mutex<RemoteState>,
    stop: CancellationToken,
}

impl RemoteFixtureControl {
    pub fn from_context(context: &Context) -> io::Result<Option<Arc<Self>>> {
        if context.phase != "measure"
            || context.config.ack_qualification != AckQualificationMode::Cancel
            || !matches!(context.config.role, Role::Server | Role::Target)
        {
            return Ok(None);
        }
        if context.config.variant != Variant::Baseline
            || context.config.concurrency != 1
            || context.config.waves != 1
            || context.config.payload_bytes != 4096
        {
            return Err(failure(
                "remote cleanup only supports the registered single-Core zero-payload cancellation diagnostic",
            ));
        }
        Ok(Some(Arc::new(Self {
            context: context.clone(),
            state: Mutex::new(RemoteState::default()),
            stop: CancellationToken::new(),
        })))
    }

    fn emit_locked(&self, state: &mut RemoteState, event: &str, fields: &str) -> u64 {
        state.next_receipt += 1;
        let sequence = state.next_receipt;
        let (nonce, session, proof) =
            state
                .arm
                .as_ref()
                .map_or(("unarmed", "unbound", "unarmed"), |arm| {
                    (
                        arm.nonce.as_str(),
                        arm.protocol_session_id.as_str(),
                        arm.proof_id.as_str(),
                    )
                });
        let tcp_client = state.binding.as_ref().map_or_else(
            || "unbound".to_owned(),
            |binding| binding.tcp_client.to_string(),
        );
        let tcp_server = state.binding.as_ref().map_or_else(
            || "unbound".to_owned(),
            |binding| binding.tcp_server.to_string(),
        );
        emit(
            &self.context,
            event,
            &format!(
                "nonce={nonce}|protocol_session_id={session}|proof_id={proof}|receipt_seq={sequence}|tcp_client={tcp_client}|tcp_server={tcp_server}|{fields}"
            ),
        );
        sequence
    }

    fn event(&self, event: &str, fields: &str) -> u64 {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.emit_locked(&mut state, event, fields)
    }

    fn fail(&self, reason: &str) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.prior_failure {
            return;
        }
        state.prior_failure = true;
        self.emit_locked(
            &mut state,
            "REMOTE_FAILURE",
            &format!("detail={}", common::field(reason)),
        );
    }

    fn bind(
        &self,
        binding: Binding,
        observed: Option<H1RemoteFixtureObservation>,
    ) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.binding.is_some() {
            return Err(failure(
                "remote role tried to bind a second actual connection",
            ));
        }
        let actual_session = binding
            .protocol_session_id
            .as_deref()
            .unwrap_or("not_carried_by_target_tcp")
            .to_owned();
        state.binding = Some(binding);
        state.observed = observed;
        self.emit_locked(&mut state, "REMOTE_BOUND", &format!("actual_protocol_session_id={actual_session}|session_source={}|actual_connections=1", if self.context.config.role == Role::Server { "server_application" } else { "sampler_server_cross_tuple_required" }));
        Ok(())
    }

    pub fn handle_command(&self, command: &Command) -> io::Result<()> {
        command.check_phase("measure")?;
        let value = RemoteArm {
            nonce: command.required("nonce")?.to_owned(),
            protocol_session_id: command.required("session")?.to_owned(),
            proof_id: command.required("proof")?.to_owned(),
            tcp_client: command
                .address("tcp_client")?
                .ok_or_else(|| failure("remote command requires tcp_client"))?,
            tcp_server: command
                .address("tcp_server")?
                .ok_or_else(|| failure("remote command requires tcp_server"))?,
        };
        match command.name.as_str() {
            "REMOTE_ARM" => self.arm(value),
            "REMOTE_STOP" => self.request_stop(&value),
            _ => Err(failure("unsupported remote command")),
        }
    }

    fn identity_matches(binding: &Binding, arm: &RemoteArm) -> bool {
        !arm.nonce.is_empty()
            && arm.nonce.len() <= 128
            && arm
                .nonce
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            && !arm.protocol_session_id.is_empty()
            && arm.protocol_session_id.len() <= 256
            && arm
                .protocol_session_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            && arm.proof_id.len() == 64
            && arm.proof_id.bytes().all(|byte| byte.is_ascii_hexdigit())
            && arm.tcp_client == binding.tcp_client
            && arm.tcp_server == binding.tcp_server
            && binding
                .protocol_session_id
                .as_ref()
                .is_none_or(|session| session == &arm.protocol_session_id)
    }

    pub fn arm(&self, arm: RemoteArm) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let valid = !state.prior_failure
            && state.arm.is_none()
            && state
                .binding
                .as_ref()
                .is_some_and(|binding| Self::identity_matches(binding, &arm));
        if !valid {
            state.rejected_commands += 1;
            self.emit_locked(
                &mut state,
                "REMOTE_REJECTED",
                "command=ARM|side_effects=false",
            );
            return Err(failure(
                "remote ARM is premature, repeated, wrong-identity or follows a hard failure",
            ));
        }
        state.arm = Some(arm);
        self.emit_locked(
            &mut state,
            "REMOTE_ARMED",
            "local_proof_verified_by=sampler|local_file_not_read_by_role=true|side_effects=false",
        );
        Ok(())
    }

    pub fn request_stop(&self, stop: &RemoteStop) -> io::Result<()> {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.prior_failure
                || state.stop_receipt.is_some()
                || state.arm.as_ref() != Some(stop)
            {
                state.rejected_commands += 1;
                self.emit_locked(
                    &mut state,
                    "REMOTE_REJECTED",
                    "command=STOP|side_effects=false",
                );
                return Err(failure(
                    "remote STOP is unarmed, repeated, wrong-identity or follows a hard failure",
                ));
            }
            let sequence = self.emit_locked(
                &mut state,
                "REMOTE_STOP_REQUESTED",
                "operation=explicit_fixture_stop",
            );
            if let Some(observation) = &state.observed {
                observation.request_stop(H1RemoteFixtureStop {
                    nonce: stop.nonce.clone(),
                    protocol_session_id: stop.protocol_session_id.clone(),
                    proof_id: stop.proof_id.clone(),
                    tcp_client: stop.tcp_client,
                    tcp_server: stop.tcp_server,
                    receipt_sequence: sequence,
                })?;
            }
            state.stop_receipt = Some(sequence);
        }
        self.stop.cancel();
        Ok(())
    }

    fn ready_for_terminal(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.arm.is_some()
            && state.stop_receipt.is_some()
            && !state.prior_failure
            && state.rejected_commands == 0
    }

    fn stop_receipt(&self) -> Option<u64> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stop_receipt
    }
}

fn local_ns(at: Instant, context: &Context) -> String {
    at.checked_duration_since(context.config.epoch).map_or_else(
        || "before_origin".to_owned(),
        |elapsed| elapsed.as_nanos().to_string(),
    )
}

fn publish_source_event(
    remote: &RemoteFixtureControl,
    event: &H1RemoteFixtureEvent,
    snapshot: &H1RemoteFixtureSnapshot,
) {
    let source_receipt = event
        .stop_receipt
        .map_or_else(|| "none".to_owned(), |value| value.to_string());
    let value = match event.value {
        H1RemoteFixtureValue::Io { kind, raw_os_error } => format!(
            "value=Io|io_kind={kind:?}|raw_os_error={}",
            raw_os_error.map_or_else(|| "none".to_owned(), |value| value.to_string())
        ),
        H1RemoteFixtureValue::Bytes(bytes) => format!("value=Bytes|bytes={bytes}"),
        value => format!("value={value:?}"),
    };
    remote.event("REMOTE_IO", &format!("source_seq={}|source_at_ns={}|operation_id={}|operation={:?}|source_stop_receipt={source_receipt}|original_completion_operation_id={}|target_handle_identity={}|{value}",
        event.source_sequence, local_ns(event.at, &remote.context), event.operation_id, event.operation,
        snapshot.original_completion_operation_id.map_or_else(|| "none".to_owned(), |value| value.to_string()),
        snapshot.target_handle_identity.map_or_else(|| "unavailable".to_owned(), |value| value.to_string())));
}

fn publish_server_observation(
    remote: &RemoteFixtureControl,
    observation: &H1RemoteFixtureObservation,
    cursor: &mut u64,
    invocation_published: &mut bool,
    returned_published: &mut bool,
) -> io::Result<H1RemoteFixtureSnapshot> {
    let snapshot = observation.snapshot();
    if let (Some(tcp_client), Some(tcp_server)) = (snapshot.tcp_client, snapshot.tcp_server) {
        let needs_binding = remote
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .binding
            .is_none();
        if needs_binding {
            remote.bind(
                Binding {
                    protocol_session_id: Some(snapshot.protocol_session_id.clone()),
                    tcp_client,
                    tcp_server,
                },
                Some(observation.clone()),
            )?;
        }
    }
    for event in snapshot
        .events
        .iter()
        .filter(|event| event.source_sequence > *cursor)
    {
        publish_source_event(remote, event, &snapshot);
    }
    if let Some(last) = snapshot.events.last() {
        *cursor = last.source_sequence;
    }
    if let Some(at) = snapshot.stop_invoked
        && !*invocation_published
    {
        remote.event("REMOTE_STOP_INVOKED", &format!("operation=application_exact_generation_abort_and_original_target_shutdown_both|source_at_ns={}|source_stop_receipt={}|affected_operation_ids={}|same_target_handle={}", local_ns(at, &remote.context), remote.stop_receipt().unwrap_or(0), snapshot.affected_operations.iter().map(u64::to_string).collect::<Vec<_>>().join(","), snapshot.same_target_handle));
        *invocation_published = true;
    }
    if let Some(at) = snapshot.stop_returned
        && !*returned_published
    {
        remote.event("REMOTE_STOP_RETURNED", &format!("operation=application_exact_generation_abort_and_original_target_shutdown_both|source_at_ns={}|source_stop_receipt={}|application_abort_calls={}|target_shutdown_calls={}|target_shutdown_errors={}|stop_failures={}", local_ns(at, &remote.context), remote.stop_receipt().unwrap_or(0), snapshot.application_abort_calls, snapshot.target_shutdown_calls, snapshot.target_shutdown_errors, snapshot.stop_failures));
        *returned_published = true;
    }
    Ok(snapshot)
}

pub fn run_server_controlled_cancel(
    context: &Context,
    control: &Control,
    ready: &mpsc::SyncSender<Result<SocketAddr, String>>,
    remote: &Arc<RemoteFixtureControl>,
) -> io::Result<RoundSummary> {
    let ServerOwner { runtime, mut work } = prepare_server(context, control)?;
    ready
        .send(Ok(work.server.local_address()))
        .map_err(|_| failure("supervisor dropped ready receiver"))?;
    let (observation, transport_force_calls, remote_work_failed) = runtime.block_on(async {
        let mut observation = None;
        let mut tasks = JoinSet::new();
        let mut cursor = 0;
        let mut invocation_published = false;
        let mut returned_published = false;
        let mut force_calls = 0;
        let mut failed = false;
        loop {
            tokio::select! {
                biased;
                () = control.abort.cancelled() => { remote.fail("uncontrolled server ABORT"); work.server.force_shutdown(); failed = true; break; }
                () = control.drain.cancelled() => { remote.fail("DRAIN preceded controlled server application completion"); work.server.force_shutdown(); failed = true; break; }
                () = sleep(POLL_INTERVAL) => {
                    if work.totals.claimed == 0 {
                        work.totals.claim_polls += 1;
                        let started = Instant::now();
                        let next = work.server.take_ready_vless_application();
                        work.totals.claim_us += started.elapsed().as_micros();
                        match next {
                            Ok(Some(application)) => {
                                work.totals.claimed = 1;
                                if let Some(wait) = application.experimental_ready_wait() { work.totals.ready_wait_us.push(wait.as_micros()); }
                                let session = application.experimental_session_id().unwrap_or("unavailable").to_owned();
                                let observed = match H1RemoteFixtureObservation::new(session.clone()) { Ok(value) => value, Err(error) => { remote.fail(&error.to_string()); failed = true; break; } };
                                emit(context, "CLAIM", &format!("claim_ordinal=1|protocol_session_id={session}|remote_fixture=true"));
                                let service = Arc::clone(&work.service);
                                let task_observed = observed.clone();
                                let gauge = Arc::clone(&work.applications);
                                let fixture_timeout = context.fixture_io_timeout();
                                tasks.spawn(async move {
                                    let _live = LiveGuard::new(gauge);
                                    let started = Instant::now();
                                    let result = timeout(fixture_timeout, service.handle_xhttp_h1_application_remote_fixture(application, task_observed)).await;
                                    let timed_out = result.is_err();
                                    ApplicationResult { ordinal: 1, protocol_session_id: session, elapsed_us: started.elapsed().as_micros(), timed_out, handle_polls: None,
                                        result: result.map_or_else(|_| Err("application exceeded original 30s fixture deadline".to_owned()), |result| result.map_err(|error| format!("{error:?}"))) }
                                });
                                observation = Some(observed);
                            }
                            Ok(None) => work.totals.empty_claims += 1,
                            Err(error) => { work.totals.claim_errors += 1; remote.fail(&error.to_string()); failed = true; break; }
                        }
                    }
                    if let Some(observed) = &observation {
                        match publish_server_observation(remote, observed, &mut cursor, &mut invocation_published, &mut returned_published) {
                            Ok(snapshot) => {
                                if snapshot.io_errors != 0 || snapshot.events_dropped != 0 || snapshot.unsupported_close_errors != 0 { remote.fail("raw server I/O or observation failure"); }
                                if snapshot.stop_returned.is_some() && force_calls == 0 {
                                    let invoked = Instant::now();
                                    work.server.force_shutdown();
                                    force_calls += 1;
                                    remote.event("REMOTE_TRANSPORT_STOP", &format!("source_stop_receipt={}|invoked_ns={}|returned_ns={}|exact_fixture_endpoint=true|force_calls={force_calls}", remote.stop_receipt().unwrap_or(0), local_ns(invoked, context), local_ns(Instant::now(), context)));
                                }
                            }
                            Err(error) => { remote.fail(&error.to_string()); failed = true; }
                        }
                    }
                    while let Some(joined) = tasks.try_join_next() { record_application(context, joined, &mut work.totals, &work.applications); }
                    if work.totals.claimed == 1 && tasks.is_empty() { break; }
                }
            }
        }
        // Failure cleanup is joined and still FAIL. No process kill qualifies.
        while let Some(joined) = tasks.join_next().await { record_application(context, joined, &mut work.totals, &work.applications); }
        if let Some(observed) = &observation
            && let Err(error) = publish_server_observation(remote, observed, &mut cursor, &mut invocation_published, &mut returned_published) {
                remote.fail(&error.to_string()); failed = true;
        }
        emit(context, "WORKLOAD_DONE", &format!("claimed={}|completed={}|cancelled={}|blocked={}|errors={}|timeouts={}|panics={}|remote_fixture=true", work.totals.claimed, work.totals.completed, work.totals.cancelled, work.totals.blocked, work.totals.errors, work.totals.timeouts, work.totals.panics));
        if work.totals.errors + work.totals.timeouts + work.totals.panics + work.totals.claim_errors != 0 { remote.fail("server application failed before remote qualification"); failed = true; }
        if !remote.stop.is_cancelled() && !failed {
            tokio::select! { () = remote.stop.cancelled() => {}, () = control.abort.cancelled() => { failed = true; }, () = control.drain.cancelled() => { failed = true; } }
        }
        if let Some(observed) = &observation {
            let snapshot = observed.snapshot();
            if snapshot.stop_invoked.is_none() && remote.ready_for_terminal() {
                remote.event("REMOTE_STOP_INVOKED", "operation=already_terminal_noop|source=original_application_eof");
                remote.event("REMOTE_STOP_RETURNED", "operation=already_terminal_noop|new_abort_calls=0|new_shutdown_calls=0");
            }
            remote.event("REMOTE_TERMINAL", &format!("stage=application|qualified={}|raw_terminal={:?}|workers_joined={}|active_operations={}|zero_application_payload={}|role_fully_drained=false", snapshot.qualified(TARGET_READY.len()), snapshot.terminal, snapshot.workers_joined, snapshot.active_operations, snapshot.application_read_bytes == 0 && snapshot.target_write_bytes == 0));
        }
        control.drain.cancelled().await;
        (observation, force_calls, failed)
    });
    let shutdown_started = Instant::now();
    drop(runtime);
    finish_remote_server(
        work,
        context,
        control,
        remote,
        observation.as_ref(),
        transport_force_calls,
        remote_work_failed,
        shutdown_started,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep raw server ownership and separate diagnostic outcome visible at the final join boundary"
)]
fn finish_remote_server(
    work: ServerWork,
    context: &Context,
    control: &Control,
    remote: &RemoteFixtureControl,
    observation: Option<&H1RemoteFixtureObservation>,
    transport_force_calls: usize,
    remote_work_failed: bool,
    shutdown_started: Instant,
) -> io::Result<RoundSummary> {
    let ServerWork {
        platform,
        dial_attempts,
        service,
        server,
        blocking,
        driver,
        applications,
        totals,
        ..
    } = work;
    drop(service);
    let address = server.local_address();
    let server = Arc::try_unwrap(server).map_err(|server| {
        server.force_shutdown();
        failure("remote application retained server Arc after joins")
    })?;
    let report = server
        .shutdown()
        .map_err(|error| failure(error.to_string()))?;
    let snapshot = report.transport().snapshot();
    let platform_report = platform.report();
    let attempts = dial_attempts.load(Ordering::SeqCst);
    let (driver_clean, driver_fields) = driver_summary(driver, 1);
    let rebind = common::rebinds(address);
    let shutdown_us = shutdown_started.elapsed().as_micros();
    let observed = observation.map(H1RemoteFixtureObservation::snapshot);
    let raw_allowed = totals.claimed == 1
        && totals.completed + totals.cancelled == 1
        && totals.blocked == 0
        && totals.errors == 0
        && totals.timeouts == 0
        && totals.panics == 0
        && totals.claim_errors == 0;
    let owners_clean = applications.clean()
        && blocking.clean()
        && driver_clean
        && attempts == 1
        && common::platform_clean(platform_report, 0, 0)
        && rebind
        && report.live_sessions() == 0
        && snapshot.lifecycle() == H1ServerLifecycle::Closed
        && snapshot.live_workers() == 0
        && snapshot.live_connections() == 0
        && snapshot.live_requests() == 0
        && snapshot.accepted_connections() > 0
        && snapshot.accepted_connections() == snapshot.completed_connections()
        && snapshot.accept_failures() == 0
        && snapshot.connection_panics() == 0
        && !report.transport().drain_timed_out()
        && !report.transport().report_threshold_exceeded();
    let qualified = !remote_work_failed
        && !control.abort.is_cancelled()
        && remote.ready_for_terminal()
        && raw_allowed
        && owners_clean
        && observed
            .as_ref()
            .is_some_and(|value| value.qualified(TARGET_READY.len()))
        && (snapshot.forced_aborts() == 0 || transport_force_calls == 1)
        && snapshot.forced_aborts() <= snapshot.accepted_connections();
    let outcome = ServerOutcome {
        platform,
        platform_report,
        applications,
        blocking,
        totals,
        report,
        snapshot,
        attempts,
        driver_clean,
        driver_fields,
        shutdown_us,
        rebind,
    };
    let mut summary = outcome.summary(context, control);
    let raw_clean = summary.clean;
    let _ = write!(
        summary.extra,
        "|remote_fixture=true|remote_fixture_qualified={qualified}|raw_round_clean={raw_clean}|remote_transport_force_calls={transport_force_calls}|remote_original_io_budget_ms={}|remote_original_drain_budget_ms={}|remote_owner_complete={owners_clean}",
        IO_TIMEOUT.as_millis(),
        common::DRAIN_TIMEOUT.as_millis()
    );
    remote.event("REMOTE_TERMINAL", &format!("stage=role|qualified={qualified}|role_fully_drained=true|owners_zero={owners_clean}|server_forced_aborts={}|transport_force_calls={transport_force_calls}|raw_round_clean={raw_clean}|raw_round_failure={}", snapshot.forced_aborts(), summary.failure));
    Ok(summary)
}

struct RemoteTargetResult {
    terminal: &'static str,
    payload_bytes: usize,
    banner_bytes: usize,
    error: Option<(io::ErrorKind, Option<i32>)>,
    shutdown_calls: usize,
    shutdown_errors: usize,
    elapsed_us: u128,
}

async fn remote_target_exchange(
    mut socket: AsyncTcpStream,
    remote: Arc<RemoteFixtureControl>,
    control: &Control,
) -> RemoteTargetResult {
    let started = Instant::now();
    let mut outcome = RemoteTargetResult {
        terminal: "unknown",
        payload_bytes: 0,
        banner_bytes: 0,
        error: None,
        shutdown_calls: 0,
        shutdown_errors: 0,
        elapsed_us: 0,
    };
    let operation = async {
        socket.set_nodelay(true)?;
        socket.write_all(TARGET_READY).await?;
        socket.flush().await?;
        outcome.banner_bytes = TARGET_READY.len();
        let entered = Instant::now();
        remote.event(
            "REMOTE_IO",
            &format!(
                "operation_id=1|operation=TargetPayloadRead|value=Entered|source_at_ns={}",
                local_ns(entered, &remote.context)
            ),
        );
        let mut byte = [0_u8; 1];
        let read = tokio::select! {
            biased;
            result = socket.read(&mut byte) => Some(result),
            () = remote.stop.cancelled() => None,
            () = control.abort.cancelled() => return Err(failure("uncontrolled target ABORT")),
        };
        match read {
            Some(Ok(0)) => {
                outcome.terminal = "PeerEofZeroPayload";
                remote.event("REMOTE_IO", "operation_id=1|operation=TargetPayloadRead|value=Bytes|bytes=0|source=peer_tcp_eof|command_cancelled_read=false");
            }
            Some(Ok(bytes)) => {
                outcome.payload_bytes = bytes;
                return Err(failure("cancellation target received application payload"));
            }
            Some(Err(error)) => return Err(error),
            None => {
                outcome.terminal = "ExplicitCommandCancelledPendingRead";
                remote.event("REMOTE_STOP_INVOKED", &format!("operation=TargetPendingReadDropAndShutdownBoth|operation_id=1|source_stop_receipt={}|read_future_returned=false|peer_eof=false", remote.stop_receipt().unwrap_or(0)));
                // The select dropped the read future. The same accepted socket
                // is converted without duplication and actually shut down.
                let socket = socket.into_std()?;
                outcome.shutdown_calls += 1;
                let called = Instant::now();
                let result = socket.shutdown(Shutdown::Both);
                let returned = Instant::now();
                if result.is_err() {
                    outcome.shutdown_errors += 1;
                }
                remote.event("REMOTE_STOP_RETURNED", &format!("operation=TargetPendingReadDropAndShutdownBoth|operation_id=1|source_stop_receipt={}|invoked_ns={}|returned_ns={}|shutdown_calls={}|shutdown_errors={}|raw_result={}", remote.stop_receipt().unwrap_or(0), local_ns(called, &remote.context), local_ns(returned, &remote.context), outcome.shutdown_calls, outcome.shutdown_errors, common::field(&format!("{result:?}"))));
                result?;
            }
        }
        Ok::<(), io::Error>(())
    };
    match timeout(IO_TIMEOUT, operation).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            outcome.terminal = "HardIoFailure";
            outcome.error = Some((error.kind(), error.raw_os_error()));
            remote.fail(&format!("target raw I/O failure: {error:?}"));
        }
        Err(_) => {
            outcome.terminal = "Timeout";
            outcome.error = Some((io::ErrorKind::TimedOut, None));
            remote.fail("target original 30s I/O deadline expired");
        }
    }
    outcome.elapsed_us = started.elapsed().as_micros();
    outcome
}

pub fn run_target_controlled_cancel(
    context: &Context,
    control: &Control,
    ready: &mpsc::SyncSender<Result<SocketAddr, String>>,
    remote: &Arc<RemoteFixtureControl>,
) -> io::Result<RoundSummary> {
    let listener = common::listener()?;
    let address = listener.local_addr()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let listener = {
        let _entered = runtime.enter();
        TcpListener::from_std(listener)?
    };
    let gauge = Arc::new(Gauge::default());
    ready
        .send(Ok(address))
        .map_err(|_| failure("supervisor dropped ready receiver"))?;
    let result = runtime.block_on(async {
        let accepted = tokio::select! {
            biased;
            () = control.abort.cancelled() => return Err(failure("target ABORT before accepted binding")),
            () = control.drain.cancelled() => return Err(failure("target DRAIN before accepted binding")),
            result = timeout(IO_TIMEOUT, listener.accept()) => result.map_err(|_| failure("target accept timeout"))??,
        };
        let (socket, tcp_client) = accepted;
        let tcp_server = socket.local_addr()?;
        remote.bind(Binding { protocol_session_id: None, tcp_client, tcp_server }, None)?;
        drop(listener);
        let mut tasks = JoinSet::new();
        let task_gauge = Arc::clone(&gauge);
        let task_remote = Arc::clone(remote);
        let task_control = control.clone();
        tasks.spawn(async move { let _live = LiveGuard::new(task_gauge); remote_target_exchange(socket, task_remote, &task_control).await });
        let result = tasks.join_next().await.ok_or_else(|| failure("target task disappeared"))?.map_err(|error| failure(format!("target task panic: {error}")))?;
        gauge.joined();
        emit(context, "SESSION", &format!("sequence=0|remote_fixture=true|raw_terminal={}|bytes_read={}|bytes_written={}|application_payload_bytes={}|io_kind={}|raw_os_error={}|elapsed_us={}|target_shutdown_calls={}|target_shutdown_errors={}", result.terminal, result.payload_bytes, result.banner_bytes, result.payload_bytes, result.error.map_or_else(|| "none".to_owned(), |error| format!("{:?}", error.0)), result.error.and_then(|error| error.1).map_or_else(|| "none".to_owned(), |value| value.to_string()), result.elapsed_us, result.shutdown_calls, result.shutdown_errors));
        emit(context, "WORKLOAD_DONE", &format!("accepted=1|completed=0|zero_payload_eof={}|explicit_cancelled={}|errors={}|timeouts={}|panics=0|remote_fixture=true", usize::from(result.terminal == "PeerEofZeroPayload"), usize::from(result.terminal == "ExplicitCommandCancelledPendingRead"), usize::from(result.error.is_some() && result.terminal != "Timeout"), usize::from(result.terminal == "Timeout")));
        if result.error.is_none() && !remote.stop.is_cancelled() {
            tokio::select! { () = remote.stop.cancelled() => {}, () = control.abort.cancelled() => remote.fail("target uncontrolled ABORT after EOF"), () = control.drain.cancelled() => remote.fail("target DRAIN before acknowledged STOP") }
        }
        if result.terminal == "PeerEofZeroPayload" && remote.ready_for_terminal() {
            remote.event("REMOTE_STOP_INVOKED", "operation=already_peer_eof_noop|source=peer_tcp_eof|peer_tuple_must_match_server_shutdown=true|peer_eof_fabricated=false");
            remote.event("REMOTE_STOP_RETURNED", "operation=already_peer_eof_noop|new_abort_calls=0|new_shutdown_calls=0");
        }
        remote.event("REMOTE_TERMINAL", &format!("stage=socket|raw_terminal={}|application_payload_bytes={}|socket_task_joined=true|role_fully_drained=false", result.terminal, result.payload_bytes));
        control.drain.cancelled().await;
        Ok::<_, io::Error>(result)
    });
    let shutdown_started = Instant::now();
    drop(runtime);
    let result = result?;
    let rebind = common::rebinds(address);
    let owners_clean = gauge.clean() && rebind;
    let qualified = remote.ready_for_terminal()
        && !control.abort.is_cancelled()
        && owners_clean
        && result.error.is_none()
        && result.payload_bytes == 0
        && result.banner_bytes == TARGET_READY.len()
        && result.shutdown_errors == 0
        && matches!(
            result.terminal,
            "PeerEofZeroPayload" | "ExplicitCommandCancelledPendingRead"
        );
    remote.event("REMOTE_TERMINAL", &format!("stage=role|qualified={qualified}|role_fully_drained=true|owners_zero={owners_clean}|raw_terminal={}|application_payload_bytes={}", result.terminal, result.payload_bytes));
    let raw_clean = !control.abort.is_cancelled()
        && owners_clean
        && result.error.is_none()
        && result.payload_bytes == 0
        && result.banner_bytes == TARGET_READY.len()
        && result.terminal == "PeerEofZeroPayload";
    Ok(RoundSummary {
        clean: raw_clean,
        success: 0,
        failure: usize::from(result.error.is_some())
            + usize::from(result.terminal == "ExplicitCommandCancelledPendingRead"),
        extra: format!(
            "{}|remote_fixture=true|remote_fixture_qualified={qualified}|accepted=1|completed=0|unique_sequences=0|errors={}|timeouts={}|panics=0|bytes_read={}|bytes_written={}|shutdown_us={}|listener_rebind={rebind}|target_shutdown_calls={}|target_shutdown_errors={}|raw_terminal={}|target_content_check=zero_application_payload_and_exact_ready_banner",
            gauge.fields("target_tasks"),
            usize::from(result.error.is_some() && result.terminal != "Timeout"),
            usize::from(result.terminal == "Timeout"),
            result.payload_bytes,
            result.banner_bytes,
            shutdown_started.elapsed().as_micros(),
            result.shutdown_calls,
            result.shutdown_errors,
            result.terminal
        ),
    })
}
