// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real Core partial SOCKS success-reply qualification; not an ACK timing run.
use super::*;
use crate::core_h2_reply_test_gate::CoreH2ReplyTestGate;
use crate::core_host_h2_native::NativeH2CoreTestFault;
use weneed_reality_server_flight::CancellationToken;
use std::sync::{Condvar, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Debug)]
struct TargetRecord {
    peer: SocketAddr,
    accepted_at: Instant,
    finished_at: Instant,
    input: Vec<u8>,
    output: usize,
    natural_eof: bool,
    error: Option<String>,
}
#[derive(Clone, Debug, Default)]
struct TargetState {
    accepted: usize,
    active: usize,
    records: Vec<TargetRecord>,
    accept_error: Option<String>,
}
#[derive(Default)]
struct TargetAudit {
    state: Mutex<TargetState>,
    changed: Condvar,
}
impl TargetAudit {
    fn snapshot(&self) -> TargetState {
        self.state.lock().unwrap().clone()
    }
    fn wait_quiescent(&self, deadline: Instant) -> io::Result<TargetState> {
        let mut state = self.state.lock().unwrap();
        while state.active != 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(fail("target did not naturally finish within original IO"));
            }
            state = self.changed.wait_timeout(state, remaining).unwrap().0;
        }
        Ok(state.clone())
    }
}

struct TargetOwner {
    address: SocketAddr,
    stop_accept: CancellationToken,
    audit: Arc<TargetAudit>,
    thread: Option<thread::JoinHandle<io::Result<()>>>,
}
impl TargetOwner {
    fn start(mode: &'static str, full: bool, gate: Arc<CoreH2ReplyTestGate>) -> io::Result<Self> {
        let listener = reservation()?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let audit = Arc::new(TargetAudit::default());
        let worker_audit = Arc::clone(&audit);
        let stop_accept = CancellationToken::new();
        let stop = stop_accept.clone();
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let mut tasks = tokio::task::JoinSet::new();
                loop {
                    let accepted = tokio::select! {
                        biased;
                        () = stop.cancelled() => break,
                        value = listener.accept() => value,
                    };
                    let (socket, peer) = match accepted {
                        Ok(value) => value,
                        Err(error) => {
                            worker_audit.state.lock().unwrap().accept_error =
                                Some(error.to_string());
                            break;
                        }
                    };
                    let accepted_at = Instant::now();
                    gate.target_accepted(address, peer, accepted_at);
                    {
                        let mut state = worker_audit.state.lock().unwrap();
                        state.accepted += 1;
                        if state.accepted > 2 {
                            state.accept_error = Some(
                                "bounded C1 target accepted more than two connections".to_owned(),
                            );
                            drop(socket);
                            break;
                        }
                        state.active += 1;
                    }
                    let audit = Arc::clone(&worker_audit);
                    tasks.spawn(async move {
                        let record = target_socket(socket, peer, accepted_at, mode, full).await;
                        let mut state = audit.state.lock().unwrap();
                        state.active -= 1;
                        state.records.push(record);
                        audit.changed.notify_all();
                    });
                }
                // Stop only accept after the real server owner has joined.
                // Every accepted socket keeps its original IO deadline and is
                // joined; stop_accept never tears down an active target early.
                drop(listener);
                while let Some(result) = tasks.join_next().await {
                    result.map_err(fail)?;
                }
                Ok(())
            })
        });
        Ok(Self {
            address,
            stop_accept,
            audit,
            thread: Some(thread),
        })
    }
    fn finish(mut self) -> io::Result<TargetState> {
        self.stop_accept.cancel();
        self.thread
            .take()
            .unwrap()
            .join()
            .map_err(|_| fail("Core26 target owner panicked"))??;
        Ok(self.audit.snapshot())
    }
}
impl Drop for TargetOwner {
    fn drop(&mut self) {
        self.stop_accept.cancel();
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}

async fn target_socket(
    mut socket: tokio::net::TcpStream,
    peer: SocketAddr,
    accepted_at: Instant,
    mode: &str,
    full: bool,
) -> TargetRecord {
    let mut input = Vec::new();
    let mut output = 0;
    let mut natural_eof = false;
    let operation = async {
        let mut buffer = [0; 64];
        loop {
            let count = socket.read(&mut buffer).await?;
            if count == 0 {
                natural_eof = true;
                break;
            }
            input.extend_from_slice(&buffer[..count]);
            require(
                input.len() <= 64,
                "unexpected upstream application/replay volume",
            )?;
            if full && input.len() >= CORE_UPLINK.len() {
                require(
                    input == CORE_UPLINK,
                    "positive target exact pipeline mismatch",
                )?;
                if mode != "packet-up" {
                    let count = socket.read(&mut buffer).await?;
                    if count != 0 {
                        input.extend_from_slice(&buffer[..count]);
                        return Err(fail("stream target extra pipeline before EOF"));
                    }
                    natural_eof = true;
                }
                socket.write_all(CORE_DOWNLINK).await?;
                output = CORE_DOWNLINK.len();
                socket.shutdown().await?;
                if mode == "packet-up" {
                    let count = socket.read(&mut buffer).await?;
                    if count != 0 {
                        input.extend_from_slice(&buffer[..count]);
                        return Err(fail("packet target extra pipeline before EOF"));
                    }
                    natural_eof = true;
                }
                break;
            }
        }
        Ok::<_, io::Error>(())
    };
    let result = tokio::time::timeout_at((accepted_at + IO).into(), operation)
        .await
        .map_err(fail)
        .and_then(std::convert::identity);
    // An original IO timeout is a recorded fixture failure, never natural EOF
    // and never eligible to manufacture a passing local/remote cleanup result.
    drop(socket);
    TargetRecord {
        peer,
        accepted_at,
        finished_at: Instant::now(),
        input,
        output,
        natural_eof,
        error: result.err().map(|error| error.to_string()),
    }
}

#[derive(Debug)]
struct WireRecord {
    peer: SocketAddr,
    reply_and_data: Vec<u8>,
    eof: bool,
    read_error: Option<io::ErrorKind>,
}
fn wire(address: SocketAddr, target: SocketAddr, mode: &str, full: bool) -> io::Result<WireRecord> {
    let mut socket = client(address)?;
    let peer = socket.local_addr()?;
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(&connect_request(target, 1));
    request.extend_from_slice(CORE_UPLINK);
    socket.write_all(&request)?;
    read_two(&mut socket, [5, 0])?;
    let mut reply_and_data = Vec::new();
    if full {
        let mut reply = [0; 10];
        socket.read_exact(&mut reply)?;
        reply_and_data.extend_from_slice(&reply);
        require(
            reply
                == weneed_socks_wire::encode_connect_reply(SocksReplyCode::Succeeded, address)
                    .as_slice(),
            "positive exact reply mismatch",
        )?;
        if mode != "packet-up" {
            socket.shutdown(Shutdown::Write)?;
        }
    }
    let mut eof = false;
    let mut read_error = None;
    loop {
        let mut bytes = [0; 64];
        match socket.read(&mut bytes) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(count) => {
                reply_and_data.extend_from_slice(&bytes[..count]);
                require(
                    reply_and_data.len() <= 64,
                    "excess SOCKS reply/application/replay output",
                )?;
            }
            Err(error) => {
                read_error = Some(error.kind());
                break;
            }
        }
    }
    Ok(WireRecord {
        peer,
        reply_and_data,
        eof,
        read_error,
    })
}

fn verify_record(
    record: &CoreNativeH2SocksSessionRecord,
    observed: &WireRecord,
    mode: &str,
    limit: Option<usize>,
    address: SocketAddr,
) -> io::Result<()> {
    let report = &record.report;
    require(
        record.id == 1
            && record.peer_addr == observed.peer
            && observed.eof
            && observed.read_error.is_none(),
        "original SOCKS peer identity or natural wire EOF missing",
    )?;
    let reply = weneed_socks_wire::encode_connect_reply(SocksReplyCode::Succeeded, address);
    require(
        report.counters.pipeline_bytes == CORE_UPLINK.len(),
        "combined pipeline was not actually retained in full",
    )?;
    if let Some(committed) = limit {
        require(
            observed.reply_and_data == reply.as_slice()[..committed],
            "partial prefix changed, replayed, or followed by second reply",
        )?;
        require(
            report.result
                == Err(AsyncSocksSessionError::Session(
                    SocksSessionError::ReplyWrite {
                        code: SocksReplyCode::Succeeded,
                        committed,
                        kind: io::ErrorKind::BrokenPipe,
                    },
                ))
                && report.connect_reply.is_none()
                && report.timings.connect_reply.is_none()
                && report.counters.connect_reply_bytes == committed as u64,
            "precise partial reply primary/result/success event changed",
        )?;
        require(
            report.timings.upload_ready.is_some()
                && report.timings.first_upload_submitted.is_none()
                && report.timings.first_upload.is_none()
                && report.timings.first_download.is_none()
                && report.counters.pipeline_committed == 0
                && report.counters.uplink.read_bytes == 0
                && report.counters.uplink.committed_bytes == 0
                && report.counters.downlink.committed_bytes == 0
                && report
                    .payload_progress
                    .is_none_or(|progress| progress.submitted() == 0 && progress.uncertain() == 0)
                && report.streaming.is_none_or(|stream| {
                    stream.write_calls == 0 && stream.queued_upload_bytes == 0
                }),
            "failed reply allowed application pipeline submission",
        )?;
        require(
            report.close_error.is_none() && report.timings.close_finished.is_some(),
            "original error retained but session cleanup failed",
        )?;
    } else {
        let mut expected = reply.as_slice().to_vec();
        expected.extend_from_slice(CORE_DOWNLINK);
        require(
            observed.reply_and_data == expected,
            "full-reply positive bytes mismatch",
        )?;
        successful_record(
            record,
            observed.peer,
            mode,
            BusinessCase {
                name: "core26-full-positive",
                auth: CoreAuth::NoAuth,
                wire: Wire::Combined,
                banner: false,
                builder: CoreBuilder::Injected,
            },
        )?;
    }
    Ok(())
}

fn one_case(mode: &'static str, limit: Option<usize>) -> io::Result<()> {
    let expected_responses = if mode == "stream-up" { 2 } else { 1 };
    let gate = Arc::new(CoreH2ReplyTestGate::new(1, expected_responses));
    let target = TargetOwner::start(mode, limit.is_none(), Arc::clone(&gate))?;
    let fixture = Fixture::start_external_target(mode, target.address)?;
    let held = reservation()?;
    let address = held.local_addr()?;
    let mut json = fixture.core_config(address, CoreAuth::NoAuth, false);
    configure_packet_case(mode, &mut json)?;
    let network = fixture::core_platform(false);
    let dns = Arc::new(AtomicUsize::new(0));
    let plan = fixture::prepare_core(
        parse_native_config_json(&json).map_err(fail)?,
        CoreBuilder::Injected,
        network.clone(),
        Arc::clone(&dns),
    )
    .map_err(fail)?;
    let plan = if let Some(committed) = limit {
        plan.with_native_h2_test_fault(NativeH2CoreTestFault::ConnectReplyFailAfter {
            session_id: 1,
            committed,
        })
    } else {
        plan
    };
    let plan = plan.with_native_h2_reply_test_gate(Arc::clone(&gate));
    drop(held);
    let core = plan.start().map_err(fail)?;
    let control = core.control();
    let observed = wire(address, target.address, mode, limit.is_none());
    let settled = if observed.is_ok() {
        wait_sessions(&control, 1)
    } else {
        Err(fail(
            "wire setup failed before natural-session qualification",
        ))
    };
    let core_report = core.shutdown().map_err(fail);
    let records = control.drain_native_h2_socks_sessions();
    let target_before_server = target.audit.wait_quiescent(Instant::now() + IO);
    let gate_snapshot = gate.snapshot();
    let server_shutdown_started = Instant::now();
    let server = fixture.finish();
    let target_address_for_gate = target.address;
    let targets = target.finish();
    eprintln!(
        "H2_CORE32_RAW|mode={mode}|prefix={limit:?}|wire={observed:?}|settled={settled:?}|core={core_report:?}|records={records:?}|before_server={target_before_server:?}|server_shutdown_started={server_shutdown_started:?}|server={server:?}|targets={targets:?}|reply_gate={gate_snapshot:?}|remote_cancel_exception_used=false"
    );
    let observed = observed?;
    assert_ready_gate(&gate_snapshot, expected_responses, target_address_for_gate)?;
    assert_gate_response_ids(&gate_snapshot, mode, expected_responses)?;
    settled?;
    let core_report = core_report?;
    owners(&core_report, 1)?;
    require(
        records.len() == 1 && dns.load(Ordering::Acquire) == 0 && network.report().failures() == 0,
        "Core record/DNS/platform qualification failed",
    )?;
    verify_record(&records[0], &observed, mode, limit, address)?;
    let native = core_report.native_h2_socks().unwrap();
    let minimum_request_owners = if mode == "stream-up" { 2 } else { 1 };
    let opened_stream_required = true;
    assert_local_reply_population(
        native,
        &control,
        limit,
        expected_responses,
        minimum_request_owners,
    )?;
    target_before_server?;
    let targets = targets?;
    assert_target_eof(&targets, limit, server_shutdown_started)?;
    let server = server?;
    let endpoint = assert_server_reply_sources(&server, limit)?;
    drop(TcpListener::bind(address)?);
    eprintln!(
        "H2_CORE32_CASE_PASS|mode={mode}|prefix={limit:?}|core_sessions=1|target_connections={}|server_applications={}|upstream_application_bytes={}|full_success_event_present={}|h2_streams_opened={}|request_tasks_started={}|opened_stream_required={opened_stream_required}|remote_exception=false",
        targets.accepted,
        endpoint.applications_received(),
        targets
            .records
            .iter()
            .map(|record| record.input.len())
            .sum::<usize>(),
        records[0].report.timings.connect_reply.is_some(),
        native.endpoint.as_ref().unwrap().parent.streams_opened,
        native
            .endpoint
            .as_ref()
            .unwrap()
            .parent
            .request_tasks_started,
    );
    Ok(())
}

#[test]
#[ignore = "nine real Core Reality/H2 partial-success reply controls, exact combined pipeline and natural owners"]
fn native_h2_core_reply_fault_after_original_http_headers_and_target_accept() -> io::Result<()> {
    let mut completed = 0;
    for mode in MODES {
        for limit in [Some(0), Some(3), None] {
            one_case(mode, limit)?;
            completed += 1;
        }
    }
    require(completed == 9, "Core32 gated population changed")?;
    eprintln!(
        "H2_CORE32_PASS|modes=3|real_core_cases={completed}|partial_faults=6|full_positives=3"
    );
    Ok(())
}

fn configure_packet_case(mode: &str, json: &mut String) -> io::Result<()> {
    if mode == "packet-up" {
        let mut value: serde_json::Value = serde_json::from_str(json).map_err(fail)?;
        let settings = value["outbound"][0]["transport"]["settings"]
            .as_object_mut()
            .ok_or_else(|| fail("single packet config expected"))?;
        settings.insert(
            "xmux".to_owned(),
            serde_json::json!({"maxRequests": 1000000}),
        );
        *json = value.to_string();
    }
    Ok(())
}

fn assert_ready_gate(
    gate_snapshot: &crate::core_h2_reply_test_gate::ReplyGateSnapshot,
    expected_responses: usize,
    target_address_for_gate: SocketAddr,
) -> io::Result<()> {
    require(
        gate_snapshot.armed
            && !gate_snapshot.invalid
            && gate_snapshot.ready_at.is_some()
            && gate_snapshot.expected_responses == expected_responses
            && gate_snapshot.headers.len() == expected_responses
            && gate_snapshot.target.is_some_and(|(listener, _, at)| {
                listener == target_address_for_gate
                    && gate_snapshot.ready_at.is_some_and(|ready| ready >= at)
            })
            && gate_snapshot.headers.iter().all(|header| {
                header.status == 200
                    && gate_snapshot
                        .ready_at
                        .is_some_and(|ready| ready >= header.received_at)
            }),
        "reply fault did not follow the original request HEADERS and actual target accept",
    )?;
    Ok(())
}

fn assert_local_reply_population(
    native: &crate::CoreNativeH2SocksReport,
    control: &crate::CoreControl,
    limit: Option<usize>,
    expected_responses: usize,
    minimum_request_owners: u64,
) -> io::Result<()> {
    require(
        native.endpoint.as_ref().is_some_and(|endpoint| {
            endpoint.parent.h2_connections >= 1
                && endpoint.parent.reality_authenticated_connections >= 1
                && endpoint.parent.request_tasks_started >= minimum_request_owners
                // This separate gated population requires every original
                // response path to have received HTTP HEADERS before fault.
                && endpoint.parent.streams_opened >= expected_responses as u64
        }),
        "actual authenticated Reality/H2 parent/request evidence absent",
    )?;
    require(
        native.snapshot.session_errors == usize::from(limit.is_some())
            && native.snapshot.cancelled == 0
            && native.endpoint_counters.sessions_started == 1
            && native.endpoint_counters.sessions_finished == 1
            && control
                .native_h2_socks_memory_snapshot()
                .is_some_and(|memory| memory.queue_len == 0),
        "actual Core session/error/endpoint/queue population changed",
    )?;
    Ok(())
}

fn assert_target_eof(
    targets: &TargetState,
    limit: Option<usize>,
    server_shutdown_started: Instant,
) -> io::Result<()> {
    require(
        targets.active == 0
            && targets.accepted == 1
            && targets.records.len() == targets.accepted
            && targets.accept_error.is_none(),
        "target original owner population invalid",
    )?;
    if limit.is_none() {
        require(
            targets.accepted == 1,
            "positive real target connection absent",
        )?;
    }
    for target in &targets.records {
        require(
            target.peer.ip().is_loopback()
                && target.accepted_at <= target.finished_at
                && target.finished_at <= server_shutdown_started
                && target.natural_eof
                && target.error.is_none(),
            "target did not naturally end before server shutdown; no cancellation exception applies",
        )?;
        let input = if limit.is_some() {
            &[][..]
        } else {
            CORE_UPLINK
        };
        require(
            target.input == input
                && target.output
                    == if limit.is_some() {
                        0
                    } else {
                        CORE_DOWNLINK.len()
                    },
            "application pipeline reached target despite failed reply",
        )?;
    }
    Ok(())
}

fn assert_server_reply_sources(
    server: &FixtureReport,
    limit: Option<usize>,
) -> io::Result<&crate::RealityXhttpH2EndpointReport> {
    require(
        server.targets == 0
            && server.observations > 0
            && server.server.server().is_some_and(|physical| {
                physical.handshake_failures() == 0
                    && physical.authenticated_failed() == 0
                    && physical.fallback_started() == 0
                    && physical.worker_panics() == 0
            }),
        "real Reality failure",
    )?;
    let h2 = server.server.h2();
    require(
        h2.parents_failed() == 0
            && h2.route_failures() == 0
            && h2.request_panics() == 0
            && h2.requests_aborted() == 0
            && h2.legacy_failures() == 0
            && h2.drain_timeouts() == 0
            && h2.completed_requests() == h2.accepted_requests(),
        "original H2 owner/request cleanup failed",
    )?;
    let endpoint = server
        .server
        .endpoint()
        .ok_or_else(|| fail("server application report absent"))?;
    // This negative deliberately closes the logical client before its SOCKS
    // success reply commits. The server may then observe the exact typed
    // ApplicationClosed while writing that application's VLESS response.
    // Preserve it as an application failure, and accept no other failure.
    let expected_response_closed = if limit.is_some() {
        endpoint.test_establishment_response_closed()
    } else {
        0
    };
    require(
        endpoint.applications_received() == 1
            && expected_response_closed <= 1
            && endpoint.application_failures() == expected_response_closed
            && endpoint.application_panics() == 0
            && endpoint.application_cleanup_failures() == 0
            && endpoint.applications_aborted_on_shutdown() == 0
            && !endpoint.shutdown_timed_out(),
        "server application cleanup failed",
    )?;
    if limit.is_none() {
        require(
            endpoint.applications_received() == 1,
            "positive server application absent",
        )?;
    }
    Ok(endpoint)
}

fn assert_gate_response_ids(
    gate_snapshot: &crate::core_h2_reply_test_gate::ReplyGateSnapshot,
    mode: &str,
    expected_responses: usize,
) -> io::Result<()> {
    let paths: std::collections::BTreeSet<_> = gate_snapshot
        .headers
        .iter()
        .map(|header| header.response_path)
        .collect();
    let required_paths: std::collections::BTreeSet<_> = if mode == "stream-up" {
        ["streaming_request", "streaming_upload"]
            .into_iter()
            .collect()
    } else if mode == "stream-one" {
        ["streaming_upload"].into_iter().collect()
    } else {
        ["streaming_request"].into_iter().collect()
    };
    require(
        paths == required_paths,
        "POST/GET response producer identities were not both observed",
    )?;
    let receipt_ids: std::collections::BTreeSet<_> = gate_snapshot
        .headers
        .iter()
        .map(|header| header.receipt_identity)
        .collect();
    require(
        !receipt_ids.contains(&0) && receipt_ids.len() == gate_snapshot.receipt_count,
        "original HTTP response receipt identities changed",
    )?;
    let wire_ids: std::collections::BTreeSet<_> = gate_snapshot
        .headers
        .iter()
        .map(|header| (header.parent_identity, header.stream_id))
        .collect();
    require(
        wire_ids.len() == expected_responses
            && wire_ids
                .iter()
                .all(|(parent, stream)| *parent != 0 && *stream != 0),
        "distinct original HTTP response parent/stream identities were not observed",
    )?;
    Ok(())
}
