// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! DRAFT ONLY: child of `core_host_native_tests.rs`; not registered or executed.
//!
//! Three ignored cases, three repetitions each. Native H1/plain, `NoAuth`, IPv4;
//! shared H4/A8, handshake/establishment3s, listener3s, Core20s, fixture8s.
//! No Packet ACK, 500ms Close, retry or independent-FIN contract is changed.
//! The deadline observation accepts a 2.9..=3.75s actual session terminal
//! interval and uses a 4s ingress watchdog; the product deadline remains 3s.
//! A future integration should add only:
//! `#[path = "core_host_native_protocol_tests.rs"] mod protocol_boundaries;`

use super::super::{LiteralResolver, outbound as h1_outbound, server_policy};
use super::*;
use std::sync::mpsc as sync_mpsc;
use tokio::sync::oneshot;
use weneed_routing_core::{DialError, Dialer};
use weneed_socks_wire::SocksReplyCode;
use weneed_vless_session::SessionError;

use crate::{
    AsyncSocksSessionError, CoreInstance, PlainVlessTcpServiceError, SocksRelayDirection,
    SocksRelayOperation, SocksSessionError, TcpDispatchError, VlessRuntimeError, VlessTcpService,
    XhttpH1PacketApplicationRouter, XhttpH1PacketEndpointReport, XhttpVlessApplicationError,
};

const PROTOCOL_REPEATS: usize = 3;
const PHASE_HOLD: Duration = Duration::from_secs(1);
const DEADLINE_OBSERVE: Duration = Duration::from_secs(4);
const TERMINAL_EARLIEST: Duration = Duration::from_millis(2900);
const TERMINAL_LATEST: Duration = Duration::from_millis(3750);
const FAILED_PIPELINE: &[u8] = b"must-not-cross-failed-connect";
const REJECTED_UUID: &str = "ffeeddcc-bbaa-9988-7766-554433221100";
const SILENT_CONNECTION_LIMIT: usize = 8;
const SILENT_TOTAL_BYTES: usize = 128 * 1024;

/// Drop always requests and joins the actual Core; the retained control is only
/// an observer and never substitutes for the owning Core handle.
struct ProtocolCore {
    owner: Option<CoreInstance>,
    control: CoreControl,
    listener: SocketAddr,
    resolver_calls: Arc<AtomicUsize>,
    network: PlatformNetwork,
}

impl ProtocolCore {
    fn start(server: SocketAddr) -> io::Result<Self> {
        Self::start_with_network(server, platform())
    }

    fn start_with_network(server: SocketAddr, network: PlatformNetwork) -> io::Result<Self> {
        let reservation = TcpListener::bind("127.0.0.1:0")?;
        let listener = reservation.local_addr()?;
        let resolver_calls = Arc::new(AtomicUsize::new(0));
        let prepared = prepare(
            &config_json(listener, server, Authentication::NoAuth, false),
            Some(CoreSocksExecutionMode::NativeH1Experimental),
            false,
            network.clone(),
            &resolver_calls,
        )?;
        let control = prepared.control();
        drop(reservation);
        let owner = prepared.start().map_err(failure)?;
        Ok(Self {
            owner: Some(owner),
            control,
            listener,
            resolver_calls,
            network,
        })
    }

    fn shutdown(&mut self) -> io::Result<Arc<CoreRunReport>> {
        let result = self
            .owner
            .take()
            .ok_or_else(|| failure("Core was already consumed"))?
            .shutdown()
            .map_err(failure);
        eprintln!("CORE_SOCKS_PROTOCOL_CORE shutdown={result:?}");
        result
    }

    fn drop_owner(&mut self) -> io::Result<Arc<CoreRunReport>> {
        drop(
            self.owner
                .take()
                .ok_or_else(|| failure("Core was already consumed"))?,
        );
        let result = self.control.wait().map_err(failure);
        eprintln!("CORE_SOCKS_PROTOCOL_CORE owner_drop={result:?}");
        result
    }

    fn record(&self) -> io::Result<CoreNativeSocksSessionRecord> {
        let mut records = self.control.drain_native_socks_sessions();
        // Preserve every raw bounded record before any assertion can return.
        eprintln!("CORE_SOCKS_PROTOCOL_RECORDS records={records:?}");
        require(
            records.len() == 1,
            "protocol qualification needs exactly one real SOCKS record",
        )?;
        Ok(records.remove(0))
    }
}

impl Drop for ProtocolCore {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() {
            let report = owner.shutdown();
            eprintln!("CORE_SOCKS_PROTOCOL_CORE_DROP report={report:?}");
        }
    }
}

fn complete_core(fixture: &ProtocolCore, report: &CoreRunReport) -> io::Result<()> {
    assert_native_cleanup(report)?;
    let native = report
        .native_socks()
        .ok_or_else(|| failure("native report missing"))?;
    let s = native.snapshot;
    require(
        s.frontend_tasks == 0
            && s.session_future_bytes == 0
            && s.relay_socket_reads_pending == 0
            && s.relay_socket_writes_pending == 0
            && s.driver.endpoints == 0,
        "frontend storage/socket-poll/protocol owners remain",
    )?;
    let endpoint = native
        .endpoint
        .ok_or_else(|| failure("native endpoint report missing"))?;
    require(
        endpoint.sessions_remaining == 0
            && endpoint.connections_remaining == 0
            && endpoint.requests_remaining == 0
            && endpoint.parent_pools_observed == endpoint.parent_pools_closed
            && !native.frontend_drain.timed_out()
            && !native.endpoint_drain.timed_out()
            && native.driver_shutdown_error.is_none(),
        "endpoint/driver did not completely drain",
    )?;
    require(
        fixture.resolver_calls.load(Ordering::Acquire) == 0,
        "literal protocol case called resolver",
    )?;
    drop(TcpListener::bind(fixture.listener)?);
    Ok(())
}

fn read_bounded_suffix(client: &mut TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(11);
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "fixed ingress observation deadline",
                )
            })?;
        client.set_read_timeout(Some(remaining))?;
        let mut buffer = [0_u8; 11];
        let count = client.read(&mut buffer)?;
        if count == 0 {
            return Ok(bytes);
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.len() > 10 {
            return Err(failure("second SOCKS reply or application suffix observed"));
        }
    }
}

fn clock_gate(at: Instant, limit: Instant) -> io::Result<()> {
    loop {
        let now = Instant::now();
        if now >= at {
            return Ok(());
        }
        if now >= limit {
            return Err(failure("fixed fixture clock gate expired"));
        }
        thread::sleep((at - now).min(POLL));
    }
}

#[test]
#[ignore = "real Core/SOCKS failure before success; closed H1 port; three bounded repetitions"]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the real refused Core and its full source/ownership assertions in one bounded case"
)]
fn core_socks_h1_refused_before_success_keeps_pipeline_local() -> io::Result<()> {
    for repeat in 0..PROTOCOL_REPEATS {
        let origin = Instant::now();
        let target = TcpListener::bind("127.0.0.1:0")?;
        target.set_nonblocking(true)?;
        let closed = TcpListener::bind("127.0.0.1:0")?;
        let server = closed.local_addr()?;
        drop(closed);
        let diagnostics = crate::H1ClientDiagnostics::new(32)?;
        let mut fixture = ProtocolCore::start_with_network(
            server,
            platform().with_h1_diagnostics(Arc::clone(&diagnostics)),
        )?;
        let wire = (|| -> io::Result<Vec<u8>> {
            let mut client = client_socket(fixture.listener)?;
            // One bounded combined write exercises the actual handshake prefix.
            // The record below must confirm it was really buffered, not assumed.
            let mut request = vec![5, 1, 0];
            request.extend_from_slice(&connect_request(target.local_addr()?));
            request.extend_from_slice(FAILED_PIPELINE);
            client.write_all(&request)?;
            read_two(&mut client, [5, 0])?;
            read_bounded_suffix(&mut client, origin + BUDGET)
        })();
        let core = fixture.shutdown();
        let record = fixture.record();
        eprintln!(
            "CORE_SOCKS_PROTOCOL case=pre-success-refused repeat={repeat} elapsed={:?} wire={wire:?} record={record:?}",
            origin.elapsed()
        );
        let core = core?;
        complete_core(&fixture, &core)?;
        let bytes = wire?;
        let record = record?;
        let observed = diagnostics.take_report();
        require(
            observed.dropped == 0,
            "refused Core source observations were lost",
        )?;
        let establishment: Vec<_> = observed
            .records
            .iter()
            .filter_map(|entry| match &entry.event {
                crate::H1ClientDiagnosticEvent::EstablishmentFailure(failure) => Some(failure),
                _ => None,
            })
            .collect();
        require(
            establishment.len() == 1,
            "refused Core must have one actual establishment return source",
        )?;
        let failed = establishment[0];
        require(
            failed.context.core_session == Some(record.id)
                && failed.context.native_session.is_some()
                && failed.context.protocol_session().is_some()
                && !failed.cause_truncated
                && failed.stage == crate::h1_client_diagnostics::H1EstablishmentStage::DownlinkOpen
                && failed.returned == crate::VlessXhttpClientSessionError::Transport,
            "real Core/request identity or pre-map establishment source is incomplete",
        )?;
        let request = observed
            .records
            .iter()
            .find_map(|entry| match &entry.event {
                crate::H1ClientDiagnosticEvent::RequestFailure(failure)
                    if failure.stage == "physical_connect" =>
                {
                    Some((entry.sequence, failure))
                }
                _ => None,
            })
            .ok_or_else(|| failure("missing preflight physical connect source"))?;
        require(
            request
                .1
                .context
                .as_ref()
                .is_some_and(|context| context.core_session == Some(record.id))
                && request.1.cause_debug == "Connect { kind: ConnectionRefused }"
                && !request.1.cause_truncated,
            "physical cause was flattened or crossed Core identity",
        )?;
        require(observed.records.iter().any(|entry| matches!(&entry.event,
            crate::H1ClientDiagnosticEvent::ConnectFailure { event, .. }
                if event.session == request.1.session && event.operation == request.1.operation
                    && event.platform_attempt_id.is_some()
                    && matches!(event.result, crate::NativeH1ConnectResult::Error(crate::PlatformNetworkError::Connect { .. }))
                    && entry.sequence < request.0)),
            "physical platform attempt does not causally match the failed H1 request")?;
        require(
            bytes.len() == 10 && bytes[..4] == [5, 1, 0, 1],
            "H1 transport failure must keep its stable GeneralFailure mapping",
        )?;
        require(
            matches!(
                record.report.result,
                Err(AsyncSocksSessionError::Session(
                    SocksSessionError::Dispatch(TcpDispatchError::VlessEstablishment)
                ))
            ) && record.report.connect_reply == Some(SocksReplyCode::GeneralFailure)
                && record.report.timings.upload_ready.is_none()
                && record.report.timings.first_upload_submitted.is_none(),
            "pre-success VLESS establishment failure changed or success leaked",
        )?;
        require(
            record.report.counters.pipeline_bytes == FAILED_PIPELINE.len()
                && record.report.counters.pipeline_committed == 0
                && record.report.counters.uplink.committed_bytes == 0
                && record.report.counters.downlink.committed_bytes == 0,
            "pipeline was not actually covered or was delivered after failed CONNECT",
        )?;
        require(
            fixture.network.report().connects_completed() == 0
                && fixture.network.report().failures() > 0,
            "closed physical H1 peer was not the real failure",
        )?;
        require(
            core.dispatcher().failed() == 1 && core.dispatcher().established() == 0,
            "dispatch failure was hidden as business success",
        )?;
        assert_no_outbound(&target)?;
    }
    Ok(())
}

#[derive(Clone)]
struct ForbiddenTargetDialer(Arc<AtomicUsize>);
impl Dialer for ForbiddenTargetDialer {
    type Connection = TcpStream;
    fn dial(&self, _: &weneed_routing_core::Destination) -> Result<TcpStream, DialError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(DialError::new(
            "wrong-UUID application unexpectedly reached target dial",
        ))
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct RejectTimeline {
    claimed: Option<Instant>,
    released: Option<Instant>,
    header_request_confirmed: Option<Instant>,
    handler_started: Option<Instant>,
    handler_finished: Option<Instant>,
}

#[derive(Debug)]
struct RejectOutcome {
    application: io::Result<Result<XhttpVlessApplicationTermination, XhttpVlessApplicationError>>,
    shutdown: io::Result<XhttpH1PacketEndpointReport>,
    timeline: RejectTimeline,
}

struct GatedRejectServer {
    address: SocketAddr,
    stop: CancellationToken,
    release: Option<oneshot::Sender<()>>,
    claimed: sync_mpsc::Receiver<Instant>,
    timeline: Arc<Mutex<RejectTimeline>>,
    dials: Arc<AtomicUsize>,
    worker: Option<JoinHandle<io::Result<RejectOutcome>>>,
}

fn reject_snapshot(value: &Mutex<RejectTimeline>) -> RejectTimeline {
    *value
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl GatedRejectServer {
    fn start() -> io::Result<Self> {
        let (ready, address) = sync_mpsc::sync_channel(1);
        let (claimed_tx, claimed) = sync_mpsc::sync_channel(1);
        let (release, released) = oneshot::channel();
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let timeline = Arc::new(Mutex::new(RejectTimeline::default()));
        let worker_timeline = Arc::clone(&timeline);
        let dials = Arc::new(AtomicUsize::new(0));
        let worker_dials = Arc::clone(&dials);
        let worker = thread::Builder::new()
            .name("core-protocol-gated-default-server".to_owned())
            .spawn(move || {
                run_reject_server(
                    &worker_stop,
                    &worker_timeline,
                    worker_dials,
                    &ready,
                    &claimed_tx,
                    released,
                )
            })?;
        let mut owner = Self {
            address: "127.0.0.1:0".parse().unwrap(),
            stop,
            release: Some(release),
            claimed,
            timeline,
            dials,
            worker: Some(worker),
        };
        owner.address = address.recv_timeout(BUDGET).map_err(failure)??;
        Ok(owner)
    }

    fn release_after_success(&mut self) -> io::Result<Instant> {
        let at = Instant::now();
        self.timeline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .released = Some(at);
        self.release
            .take()
            .ok_or_else(|| failure("application gate already released"))?
            .send(())
            .map_err(|()| failure("application gate receiver disappeared"))?;
        Ok(at)
    }

    fn finish(mut self) -> io::Result<RejectOutcome> {
        self.stop.cancel();
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        self.worker
            .take()
            .ok_or_else(|| failure("gated server already joined"))?
            .join()
            .map_err(|_| failure("gated default server panicked"))?
    }
}

impl Drop for GatedRejectServer {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            eprintln!("CORE_SOCKS_PROTOCOL_SERVER_DROP result={result:?}");
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One fixture owns the unchanged default bridge, real gate, endpoint and runtime teardown"
)]
fn run_reject_server(
    stop: &CancellationToken,
    timeline: &Arc<Mutex<RejectTimeline>>,
    dials: Arc<AtomicUsize>,
    ready: &sync_mpsc::SyncSender<io::Result<SocketAddr>>,
    claimed: &sync_mpsc::SyncSender<Instant>,
    release: oneshot::Receiver<()>,
) -> io::Result<RejectOutcome> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(4)
        .enable_all()
        .build()?;
    let plan = parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"vless-in","protocol":"vless","listen":{{"address":"127.0.0.1","port":443}},"settings":{{"users":[{{"uuid":"{REJECTED_UUID}"}}]}},"transport":{{"type":"tcp"}}}}],"outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"final":"direct"}}}}"#
    )).map_err(failure)?;
    let service = Arc::new(
        VlessTcpService::from_plans(
            &plan.inbounds()[0],
            plan.outbounds(),
            plan.routing(),
            LiteralResolver,
            ForbiddenTargetDialer(dials),
            FirstAddress,
        )
        .map_err(failure)?,
    );
    let template = h1_outbound("127.0.0.1:1".parse().unwrap());
    let server = XhttpH1PacketApplicationRouter::spawn_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        template.stream().unwrap().xhttp().unwrap(),
        server_policy(),
    )
    .map_err(failure)?;
    if ready.send(Ok(server.local_address())).is_err() {
        let shutdown = server.shutdown().map_err(failure);
        drop(runtime);
        return Ok(RejectOutcome {
            application: Err(failure("fixture caller disappeared before readiness")),
            shutdown,
            timeline: reject_snapshot(timeline),
        });
    }
    let application = runtime.block_on(async {
        tokio::time::timeout(BUDGET, async {
            let application = loop {
                if stop.is_cancelled() { return Err(failure("fixture stopped before real application claim")); }
                if let Some(application) = server.take_ready_vless_application().map_err(failure)? { break application; }
                tokio::time::sleep(Duration::from_millis(1)).await;
            };
            let at = Instant::now();
            timeline.lock().unwrap_or_else(std::sync::PoisonError::into_inner).claimed = Some(at);
            claimed.send(at).map_err(failure)?;
            tokio::select! {
                biased;
                () = stop.cancelled() => return Err(failure("fixture stopped with its application gate held")),
                result = release => result.map_err(|_| failure("application gate sender disappeared"))?,
            }
            // A response-committed application can be claimed before the upload
            // arrives. Require an actual completed HTTP request as well; with
            // no application payload and the downlink still open, this is the
            // VLESS-header packet request acknowledged by UploadReady.
            while server.snapshot().completed_requests() == 0 {
                if stop.is_cancelled() { return Err(failure("fixture stopped before header request completion")); }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            {
                let mut state = timeline.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                state.header_request_confirmed = Some(Instant::now());
                state.handler_started = Some(Instant::now());
            }
            let result = service.handle_xhttp_h1_application(application).await;
            timeline.lock().unwrap_or_else(std::sync::PoisonError::into_inner).handler_finished = Some(Instant::now());
            Ok(result)
        }).await.map_err(|_| failure("fixed 8s default-server gate/handler watchdog"))?
    });
    // Preserve the existing Close endpoint until the real Core has retired.
    runtime.block_on(stop.cancelled());
    let shutdown = server.shutdown().map_err(failure);
    drop(runtime);
    Ok(RejectOutcome {
        application,
        shutdown,
        timeline: reject_snapshot(timeline),
    })
}

fn complete_server(report: XhttpH1PacketEndpointReport) -> io::Result<()> {
    let transport = report.transport();
    let snapshot = transport.snapshot();
    require(
        report.live_sessions() == 0
            && snapshot.live_workers() == 0
            && snapshot.live_connections() == 0
            && snapshot.live_requests() == 0
            && snapshot.connection_panics() == 0
            && snapshot.forced_aborts() == 0
            && !transport.drain_timed_out()
            && !transport.report_threshold_exceeded(),
        "default server/runtime did not completely retire",
    )
}

#[test]
#[ignore = "real Core success then gated VLESS UnknownAccount response failure; three bounded repetitions"]
#[allow(
    clippy::too_many_lines,
    reason = "Bind real success, gate release, original server/client errors and both ownership reports"
)]
fn core_socks_h1_response_failure_after_success_never_sends_second_reply() -> io::Result<()> {
    for repeat in 0..PROTOCOL_REPEATS {
        let origin = Instant::now();
        let target = TcpListener::bind("127.0.0.1:0")?;
        target.set_nonblocking(true)?;
        let mut server = GatedRejectServer::start()?;
        let server_address = server.address;
        let dials = Arc::clone(&server.dials);
        let mut fixture = ProtocolCore::start(server.address)?;
        let wire = (|| -> io::Result<(Instant, Instant, Instant)> {
            let mut client = client_socket(fixture.listener)?;
            client.write_all(&[5, 1, 0])?;
            read_two(&mut client, [5, 0])?;
            client.write_all(&connect_request(target.local_addr()?))?;
            let claimed = server.claimed.recv_timeout(BUDGET).map_err(failure)?;
            read_connect_reply(&mut client, 0)?;
            let success = Instant::now();
            let held = reject_snapshot(&server.timeline);
            require(
                held.claimed == Some(claimed)
                    && held.released.is_none()
                    && held.handler_started.is_none(),
                "application handler ran before actual SOCKS success",
            )?;
            let release = server.release_after_success()?;
            let suffix = read_bounded_suffix(&mut client, origin + BUDGET)?;
            require(
                suffix.is_empty(),
                "post-success VLESS failure emitted another reply/application bytes",
            )?;
            Ok((success, release, Instant::now()))
        })();
        let core = fixture.shutdown();
        let record = fixture.record();
        let server_result = server.finish();
        eprintln!(
            "CORE_SOCKS_PROTOCOL case=post-success-unknown-account repeat={repeat} wire={wire:?} record={record:?} server={server_result:?}"
        );
        let core = core?;
        complete_core(&fixture, &core)?;
        let record = record?;
        let (success, released, eof) = wire?;
        let server = server_result?;
        let handler_started = server
            .timeline
            .handler_started
            .ok_or_else(|| failure("gated handler was not observed"))?;
        require(
            success <= released && released <= handler_started && handler_started <= eof,
            "observed success/release/protocol failure order differs",
        )?;
        require(
            matches!(
                server.application,
                Ok(Err(XhttpVlessApplicationError::Establish(
                    PlainVlessTcpServiceError::Vless(VlessRuntimeError::Session(
                        SessionError::UnknownAccount
                    ))
                )))
            ),
            "original service failure was not exact VLESS UnknownAccount",
        )?;
        complete_server(server.shutdown?)?;
        require(
            dials.load(Ordering::Acquire) == 0,
            "rejected VLESS UUID reached target dial",
        )?;
        assert_no_outbound(&target)?;
        require(
            record.report.connect_reply == Some(SocksReplyCode::Succeeded)
                && record.report.timings.upload_ready.is_some()
                && record.report.timings.connect_reply.is_some()
                && record.report.counters.connect_reply_bytes == 10,
            "actual UploadReady/complete SOCKS success was not covered",
        )?;
        require(
            matches!(
                record.report.result,
                Err(AsyncSocksSessionError::Session(
                    SocksSessionError::RelayIo {
                        direction: SocksRelayDirection::Downlink,
                        operation: SocksRelayOperation::Read,
                        kind: io::ErrorKind::Other,
                    }
                ))
            ),
            "post-success native VLESS response failure was hidden or reclassified",
        )?;
        require(
            record.report.counters.uplink.committed_bytes == 0
                && record.report.counters.downlink.committed_bytes == 0
                && record.report.timings.first_upload_submitted.is_none()
                && record.report.timings.first_download.is_none()
                && record.report.timings.close_finished.is_some(),
            "post-success failure leaked application data or skipped existing Close",
        )?;
        let packet = record
            .report
            .packet
            .ok_or_else(|| failure("header Packet facts missing"))?;
        require(
            packet.attempts >= 1 && packet.failed_operations == 0,
            "real VLESS-header packet was not delivered before the gated handler",
        )?;
        drop(TcpListener::bind(server_address)?);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default)]
struct SilentTimeline {
    accepted: usize,
    closed_by_core: usize,
    resets_by_core: usize,
    fixture_closed: usize,
    bytes_read: usize,
    http_request_seen: bool,
    first_accept: Option<Instant>,
    first_request: Option<Instant>,
    expired: bool,
    sockets_remaining: usize,
}

struct SilentConnection {
    stream: Option<TcpStream>,
    prefix: Vec<u8>,
}

struct SilentSockets<'a> {
    entries: Vec<SilentConnection>,
    timeline: &'a Mutex<SilentTimeline>,
}

impl Drop for SilentSockets<'_> {
    fn drop(&mut self) {
        for connection in &mut self.entries {
            if let Some(stream) = connection.stream.take() {
                drop(stream);
                let mut state = self
                    .timeline
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.fixture_closed += 1;
                state.sockets_remaining -= 1;
            }
        }
    }
}

struct SilentPeer {
    address: SocketAddr,
    stop: CancellationToken,
    timeline: Arc<Mutex<SilentTimeline>>,
    worker: Option<JoinHandle<io::Result<SilentTimeline>>>,
}

fn silent_snapshot(timeline: &Mutex<SilentTimeline>) -> SilentTimeline {
    *timeline
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl SilentPeer {
    fn start() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let timeline = Arc::new(Mutex::new(SilentTimeline::default()));
        let worker_timeline = Arc::clone(&timeline);
        let worker = thread::Builder::new()
            .name("core-protocol-silent-h1-peer".to_owned())
            .spawn(move || run_silent_peer(listener, &worker_stop, &worker_timeline))?;
        Ok(Self {
            address,
            stop,
            timeline,
            worker: Some(worker),
        })
    }

    fn finish(mut self) -> io::Result<SilentTimeline> {
        self.stop.cancel();
        self.worker
            .take()
            .ok_or_else(|| failure("silent peer already joined"))?
            .join()
            .map_err(|_| failure("silent peer panicked"))?
    }
}

impl Drop for SilentPeer {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let outcome = worker.join();
            eprintln!("CORE_SOCKS_PROTOCOL_SILENT_DROP outcome={outcome:?}");
        }
    }
}

fn run_silent_peer(
    listener: TcpListener,
    stop: &CancellationToken,
    timeline: &Mutex<SilentTimeline>,
) -> io::Result<SilentTimeline> {
    let deadline = Instant::now() + BUDGET;
    let mut connections = SilentSockets {
        entries: Vec::new(),
        timeline,
    };
    loop {
        if stop.is_cancelled() {
            break;
        }
        if Instant::now() >= deadline {
            timeline
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .expired = true;
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                require(
                    connections.entries.len() < SILENT_CONNECTION_LIMIT,
                    "silent H1 fixture connection capacity exceeded",
                )?;
                stream.set_nonblocking(true)?;
                let mut state = timeline
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.accepted += 1;
                state.sockets_remaining += 1;
                state.first_accept.get_or_insert_with(Instant::now);
                connections.entries.push(SilentConnection {
                    stream: Some(stream),
                    prefix: Vec::with_capacity(5),
                });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        for connection in &mut connections.entries {
            let Some(stream) = connection.stream.as_mut() else {
                continue;
            };
            let mut bytes = [0_u8; 1024];
            match stream.read(&mut bytes) {
                Ok(0) => {
                    drop(connection.stream.take());
                    let mut state = timeline
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.closed_by_core += 1;
                    state.sockets_remaining -= 1;
                }
                Ok(count) => {
                    let wanted = 5_usize.saturating_sub(connection.prefix.len()).min(count);
                    connection.prefix.extend_from_slice(&bytes[..wanted]);
                    let mut state = timeline
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.bytes_read += count;
                    require(
                        state.bytes_read <= SILENT_TOTAL_BYTES,
                        "silent H1 fixture read capacity exceeded",
                    )?;
                    if connection.prefix.starts_with(b"GET ")
                        || connection.prefix.starts_with(b"POST ")
                    {
                        state.http_request_seen = true;
                        state.first_request.get_or_insert_with(Instant::now);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                    // Keep the real RST distinct from EOF; this peer never calls
                    // it successful application traffic. The case still requires
                    // the original Core deadline error and full product cleanup.
                    drop(connection.stream.take());
                    let mut state = timeline
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.resets_by_core += 1;
                    state.sockets_remaining -= 1;
                }
                Err(error) => return Err(error),
            }
        }
        thread::sleep(POLL);
    }
    // No response is ever written. All fixture-owned descriptors are dropped
    // on every exit path before its actual owner thread joins.
    drop(connections);
    drop(listener);
    Ok(silent_snapshot(timeline))
}

#[derive(Debug)]
struct EstablishmentTimeline {
    connected: Instant,
    first_fragment: Instant,
    accepted_observed: Instant,
    method_rest_sent: Instant,
    method_received: Instant,
    connect_write_started: Instant,
    connect_write_finished: Instant,
    ingress_eof: Instant,
    reply_bytes: Vec<u8>,
}

fn staged_deadline_wire(
    fixture: &ProtocolCore,
    target: SocketAddr,
) -> io::Result<EstablishmentTimeline> {
    let connected = Instant::now();
    let mut client = client_socket(fixture.listener)?;
    client.write_all(&[5])?;
    let first_fragment = Instant::now();
    wait_snapshot(&fixture.control, |s| {
        s.accepted == 1 && s.active == 1 && s.handshakes == 1
    })?;
    let accepted_observed = Instant::now();
    let limit = accepted_observed + BUDGET;
    clock_gate(accepted_observed + PHASE_HOLD, limit)?;
    client.write_all(&[1, 0])?;
    let method_rest_sent = Instant::now();
    read_two(&mut client, [5, 0])?;
    let method_received = Instant::now();
    require(
        fixture.network.report().sockets_created() == 0,
        "H1 dispatch began before a complete CONNECT",
    )?;
    clock_gate(method_received + PHASE_HOLD, limit)?;
    let connect_write_started = Instant::now();
    client.write_all(&connect_request(target))?;
    let connect_write_finished = Instant::now();
    let reply_bytes = read_bounded_suffix(&mut client, accepted_observed + DEADLINE_OBSERVE)?;
    Ok(EstablishmentTimeline {
        connected,
        first_fragment,
        accepted_observed,
        method_rest_sent,
        method_received,
        connect_write_started,
        connect_write_finished,
        ingress_eof: Instant::now(),
        reply_bytes,
    })
}

#[test]
#[ignore = "actual Core admission deadline across delayed fragments and silent H1 peer; three bounded repetitions"]
#[allow(
    clippy::too_many_lines,
    reason = "Keep original admission, each observed phase, deadline result and Drop cleanup in one qualification"
)]
fn core_socks_establishment_deadline_is_not_refreshed_by_handshake_or_dispatch() -> io::Result<()> {
    for repeat in 0..PROTOCOL_REPEATS {
        let origin = Instant::now();
        let target = TcpListener::bind("127.0.0.1:0")?;
        target.set_nonblocking(true)?;
        let peer = SilentPeer::start()?;
        let peer_address = peer.address;
        let mut fixture = ProtocolCore::start(peer.address)?;
        let wire = staged_deadline_wire(&fixture, target.local_addr()?);
        let peer_before_drop = silent_snapshot(&peer.timeline);
        let owner_drop_started = Instant::now();
        let core = fixture.drop_owner();
        let core_terminal = Instant::now();
        let record = fixture.record();
        let peer_result = peer.finish();
        eprintln!(
            "CORE_SOCKS_PROTOCOL case=absolute-establishment-deadline repeat={repeat} origin={origin:?} wire={wire:?} peer_before_drop={peer_before_drop:?} owner_drop_started={owner_drop_started:?} core_terminal={core_terminal:?} record={record:?} peer={peer_result:?}"
        );
        let core = core?;
        complete_core(&fixture, &core)?;
        let wire = wire?;
        let record = record?;
        let peer = peer_result?;
        require(
            !peer.expired
                && peer.accepted > 0
                && peer.bytes_read > 0
                && peer.http_request_seen
                && peer.sockets_remaining == 0,
            "silent peer did not observe actual bounded H1 I/O",
        )?;
        require(
            peer.closed_by_core + peer.resets_by_core + peer.fixture_closed == peer.accepted,
            "silent peer socket ownership accounting differs",
        )?;
        require(
            record.admitted_at >= wire.connected && record.admitted_at <= wire.accepted_observed,
            "actual admission is outside the observed connection/accepted gate",
        )?;
        require(
            wire.first_fragment <= wire.accepted_observed
                && wire.method_rest_sent >= wire.accepted_observed + PHASE_HOLD
                && wire.connect_write_started >= wire.method_received + PHASE_HOLD
                && wire.connect_write_finished >= wire.connect_write_started,
            "actual fragment/method hold phases were not covered",
        )?;
        let handshake = record
            .report
            .timings
            .handshake_finished
            .ok_or_else(|| failure("completed handshake timing missing"))?;
        require(
            handshake >= PHASE_HOLD + PHASE_HOLD && handshake < PHASE_BUDGET,
            "CONNECT did not complete before the original product deadline",
        )?;
        require(
            core.dispatcher().dispatched() == 1
                && peer.first_request.is_some_and(|at| {
                    at >= wire.connect_write_started && at < record.admitted_at + PHASE_BUDGET
                }),
            "silent H1 operation was not reached in the original establishment lifetime",
        )?;
        require(
            record.report.timings.session_finished >= TERMINAL_EARLIEST
                && record.report.timings.session_finished <= TERMINAL_LATEST,
            "session terminal moved to a refreshed establishment/header timeout",
        )?;
        require(
            wire.ingress_eof <= wire.accepted_observed + DEADLINE_OBSERVE
                && record.report.timings.upload_ready.is_none()
                && record.report.connect_reply != Some(SocksReplyCode::Succeeded)
                && record.report.counters.uplink.committed_bytes == 0
                && record.report.counters.downlink.committed_bytes == 0,
            "late success or application data escaped the absolute deadline",
        )?;
        require(
            wire.reply_bytes.is_empty()
                || (wire.reply_bytes.len() >= 2
                    && wire.reply_bytes[0] == 5
                    && wire.reply_bytes[1] == SocksReplyCode::TtlExpired as u8),
            "deadline emitted another failure category or success",
        )?;
        require(
            matches!(
                record.report.result,
                Err(AsyncSocksSessionError::Session(
                    SocksSessionError::Dispatch(TcpDispatchError::DeadlineExceeded)
                        | SocksSessionError::ReplyDeadlineExceeded {
                            code: SocksReplyCode::TtlExpired,
                            ..
                        }
                ))
            ),
            "original absolute deadline error was erased or became ordinary transport failure",
        )?;
        assert_no_outbound(&target)?;
        drop(TcpListener::bind(peer_address)?);
    }
    Ok(())
}
