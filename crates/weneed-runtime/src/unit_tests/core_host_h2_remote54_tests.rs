// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Finite real Core remote-fault candidates. No alternate VLESS or dispatcher.
use super::*;
use crate::core_h2_remote54::{CoReady, Fault, Plan, Registration, Role, Script};
use crate::h2_recovery_probe40::Registry;
use crate::xhttp_h2_parent::{H2ResponseFailureFact, TestResponseHeaders};

#[derive(Clone, Debug, Default)]
struct Target54 {
    listener: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    accepted: Option<Instant>,
    received: Vec<u8>,
    sent: Vec<u8>,
    eof: Option<Instant>,
    write_end: Option<Instant>,
    no_connection_after_local_proof: Option<Instant>,
    finished: Option<Instant>,
    failure: Option<String>,
}
struct Wire54 {
    peer: SocketAddr,
    offered: Vec<u8>,
    wire: Vec<u8>,
    socket_end: Option<io::ErrorKind>,
    end_at: Instant,
    headers: Vec<TestResponseHeaders>,
    cancellation: Option<(Instant, Instant)>,
    resumed: Option<(u64, u64, u64)>,
}

impl std::fmt::Debug for Wire54 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wire54")
            .field("peer", &self.peer)
            .field("offered", &self.offered)
            .field("wire", &self.wire)
            .field("socket_end", &self.socket_end)
            .field("end_at", &self.end_at)
            .field("headers", &self.headers)
            .field("cancellation", &self.cancellation)
            .field("resumed", &self.resumed)
            .finish()
    }
}
fn late(plan: &Plan) -> bool {
    plan.fault != Fault::BeforeHeadersRst
}
fn recovery(plan: &Plan) -> bool {
    plan.mode == "packet-up" && plan.fault == Fault::Physical
}
async fn target54(
    listener: AsyncListener,
    script: Arc<Script>,
    state: Arc<Mutex<Target54>>,
    mut local_done: oneshot::Receiver<()>,
    pair_deadline: Instant,
) -> io::Result<()> {
    let deadline = pair_deadline.min(Instant::now() + IO);
    let result = bounded(deadline, async {
        state.lock().unwrap().listener = Some(listener.local_addr()?);
        // A pending accept may stop only AFTER actual client owners finished.
        // Once accepted, its socket is never closed by this diagnostic signal.
        let accepted = tokio::select! {
            biased;
            accepted=listener.accept()=>Some(accepted?),
            signal=&mut local_done=>{signal.map_err(fail)?;None},
        };
        let Some((mut socket, peer)) = accepted else {
            state.lock().unwrap().no_connection_after_local_proof = Some(Instant::now());
            return Ok(());
        };
        {
            let mut s = state.lock().unwrap();
            s.peer = Some(peer);
            s.accepted = Some(Instant::now());
        }
        let expected = if recovery(&script.plan) {
            128
        } else if script.plan.co_ready == CoReady::BeforeVlessReady {
            0
        } else {
            64
        };
        let mut input = [0; 64];
        loop {
            let count = socket.read(&mut input).await?;
            if count == 0 {
                state.lock().unwrap().eof = Some(Instant::now());
                break;
            }
            let total = {
                let mut s = state.lock().unwrap();
                s.received.extend_from_slice(&input[..count]);
                s.received.len()
            };
            require(
                total <= expected,
                "target received duplicate/unoffered application bytes",
            )?;
            socket.write_all(&input[..count]).await?;
            state
                .lock()
                .unwrap()
                .sent
                .extend_from_slice(&input[..count]);
            if recovery(&script.plan) && total == 128 {
                // Original packet known-length response, without generator FIN.
                socket.shutdown().await?;
                state.lock().unwrap().write_end = Some(Instant::now());
                read_eof(&mut socket).await?;
                state.lock().unwrap().eof = Some(Instant::now());
                break;
            }
        }
        if state.lock().unwrap().write_end.is_none() {
            socket.shutdown().await?;
            state.lock().unwrap().write_end = Some(Instant::now());
        }
        Ok(())
    })
    .await;
    {
        let mut s = state.lock().unwrap();
        s.finished = Some(Instant::now());
        s.failure = result.as_ref().err().map(ToString::to_string);
    }
    result
}
async fn local_finished54(control: &crate::CoreControl, deadline: Instant) -> io::Result<()> {
    bounded(deadline, async {
        loop {
            let s = control
                .native_h2_socks_snapshot()
                .ok_or_else(|| fail("missing actual Native Core"))?;
            if s.reports_completed == 1
                && s.tasks_finished == 1
                && s.tasks_joined == 1
                && s.active == 0
                && s.sockets == 0
                && s.frontend_tasks == 0
            {
                return Ok(());
            }
            // Observe real published counts. No new per-session watcher is spawned.
            tokio::time::sleep(POLL).await;
        }
    })
    .await
}
async fn wire54(
    socks: SocketAddr,
    target: SocketAddr,
    script: &Arc<Script>,
    control: &crate::CoreControl,
    registry: &Registry,
    deadline: Instant,
) -> io::Result<Wire54> {
    bounded(deadline, async {
        let mut socket = AsyncStream::connect(socks).await?;
        socket.set_nodelay(true)?;
        let peer = socket.local_addr()?;
        let payload = if script.plan.co_ready == CoReady::BeforeVlessReady {
            Vec::new()
        } else {
            bytes(1, false)
        };
        let mut offered = vec![5, 1, 0];
        offered.extend(connect_request(target, 1));
        offered.extend(&payload);
        socket.write_all(&offered).await?;
        let mut wire = vec![0; 2];
        socket.read_exact(&mut wire).await?;
        require(wire == [5, 0], "real SOCKS NoAuth selection changed")?;
        let mut headers = Vec::new();
        let mut cancellation = None;
        let mut resumed = None;
        if late(&script.plan) {
            let mut response = vec![0; 10 + 64];
            socket.read_exact(&mut response).await?;
            assert_remote_prefix(&response, &payload)?;
            wire.extend(response);
            observe_wire_headers(script, &mut headers, deadline).await?;
            let old = if recovery(&script.plan) {
                let probes = registry.all();
                require(probes.len() == 1, "same Core packet registry missing")?;
                let probe = probes[0].clone();
                let body = probe
                    .bodies()
                    .last()
                    .cloned()
                    .ok_or_else(|| fail("original packet body missing"))?;
                Some((probe.clone(), body.generation, probe.delivered_offset()))
            } else {
                None
            };
            script.trigger();
            if let Some((probe, generation, delivered)) = old {
                let body = probe.wait_hello(generation, delivered, deadline).await?;
                require(
                    body.generation > generation,
                    "physical loss did not use new reliable body",
                )?;
                resumed = Some((generation, body.generation, delivered));
                let tail = bytes(1, true);
                socket.write_all(&tail).await?;
                offered.extend(&tail);
            }
        }
        if script.plan.co_ready != CoReady::None {
            script
                .wait_fact("original_error_delivery_held", deadline)
                .await?;
            let invoked = Instant::now();
            control.request_shutdown();
            let returned = Instant::now();
            cancellation = Some((invoked, returned));
            script.release_core();
            script
                .wait_fact("original_Core_poll_after_release", deadline)
                .await?;
        }
        let mut buffer = [0; 128];
        let end;
        loop {
            match socket.read(&mut buffer).await {
                Ok(0) => {
                    end = None;
                    break;
                }
                Ok(count) => {
                    wire.extend(&buffer[..count]);
                    assert_remote_wire_bound(&wire)?;
                }
                Err(error) => {
                    end = Some(error.kind());
                    break;
                }
            }
        }
        let end_at = Instant::now();
        drop(socket);
        // Real client socket EOF/error is recorded, never changed to Cancelled.
        Ok(Wire54 {
            peer,
            offered,
            wire,
            socket_end: end,
            end_at,
            headers,
            cancellation,
            resumed,
        })
    })
    .await
}
fn owner_zero54(report: &CoreRunReport) -> io::Result<()> {
    let n = report
        .native_h2_socks()
        .ok_or_else(|| fail("missing Native owner report"))?;
    let s = n.snapshot;
    require(
        n.resource_cleanup_clean
            && s.accepted == 1
            && s.reports_completed == 1
            && s.tasks_started == 1
            && s.tasks_finished == 1
            && s.tasks_joined == 1
            && s.records_dropped == 0
            && s.task_panics == 0
            && s.tasks_aborted == 0,
        "original frontend owner population did not join",
    )?;
    require(
        s.active == 0
            && s.handshakes == 0
            && s.sockets == 0
            && s.reserved_active == 0
            && s.reserved_handshakes == 0
            && s.frontend_tasks == 0
            && s.session_future_bytes == 0
            && s.relay_socket_reads_pending == 0
            && s.relay_socket_writes_pending == 0,
        "original socket/permit/future still owned",
    )?;
    require(
        s.driver.worker_threads == 0
            && s.driver.tasks == 0
            && s.driver.sessions == 0
            && s.driver.admissions == 0
            && s.driver.endpoints == 0
            && s.driver.timer_subscriptions == 0
            && !s.driver.timer_helper_alive,
        "original client driver/helper owner not zero",
    )?;
    let e = n
        .endpoint
        .as_ref()
        .ok_or_else(|| fail("missing original endpoint"))?;
    require(
        e.parent.is_quiescent()
            && e.sessions_remaining == 0
            && e.admissions_remaining == 0
            && !e.shutdown_bound_exceeded,
        "original endpoint/parent did not join",
    )
}
fn typed_fault54(
    script: &Script,
    wire: &Wire54,
    failures: &[H2ResponseFailureFact],
) -> io::Result<()> {
    require(
        !script.invalid()
            && script
                .receipts()
                .iter()
                .all(|r| !r.test_failures_overflow() && r.join_outcome().is_some()),
        "observation overflow or original request unjoined",
    )?;
    let facts = script.facts();
    let routed = facts
        .iter()
        .filter_map(|f| f.request.as_ref())
        .collect::<Vec<_>>();
    require(
        !routed.is_empty(),
        "original server request identity missing",
    )?;
    if script.plan.fault == Fault::ProtocolReset {
        require(
            facts
                .iter()
                .any(|f| f.phase == "server_protocol_reset_send_result" && f.detail == "Ok(())")
                && script
                    .read_errors()
                    .iter()
                    .any(|f| f.peer_protocol_reset == Some(64)),
            "real RESET frame was not consumed as exact original PeerReset(64)",
        )?;
    } else if script.plan.fault == Fault::Physical {
        let cut = script
            .tcp_cut()
            .ok_or_else(|| fail("no original TCP shutdown proof"))?;
        require(
            cut.result.is_ok()
                && cut.physical_instances == 1
                && cut.h2_owner.is_some()
                && cut.local.is_some()
                && cut.peer.is_some()
                && cut.invoked <= cut.returned,
            "physical owner cut unbound/failed",
        )?;
        require(
            failures.iter().any(|f| f.io() && f.at >= cut.invoked),
            "original client h2 physical IO source missing",
        )?;
        if recovery(&script.plan) {
            require(
                wire.resumed.is_some() && script.physical_instances() == 2,
                "same packet session did not recover on exactly one new physical owner",
            )?;
        }
    } else {
        assert_remote_rst_sources(script, wire, failures, &facts)?;
    }
    Ok(())
}
fn record54(
    plan: &Plan,
    script: &Script,
    wire: &Wire54,
    record: &CoreNativeH2SocksSessionRecord,
) -> io::Result<()> {
    let p = &record.report;
    assert_remote_record_prefix(plan, wire, record)?;
    if plan.co_ready != CoReady::None {
        assert_remote_core_ready_result(p)?;
        let events = script.facts();
        let held = events
            .iter()
            .find(|f| f.phase == "original_error_delivery_held")
            .unwrap();
        let poll = events
            .iter()
            .find(|f| f.phase == "original_Core_poll_after_release")
            .unwrap();
        let cancellation = wire.cancellation.unwrap();
        require(
            held.at <= cancellation.0
                && cancellation.1 <= poll.at
                && poll.detail == "caller_cancelled=true;original_error_ready=true",
            "original authorities not jointly ready at actual Core poll",
        )?;
    } else if recovery(plan) {
        require(
            matches!(
                p.result,
                Ok(AsyncH2SocksSessionTermination::PacketClosed { .. })
            ) && p.close_error.is_none()
                && wire.wire[12..] == [bytes(1, false), bytes(1, true)].concat(),
            "packet physical recovery changed original full-session result/data",
        )?;
    } else {
        require(
            p.timings.cancellation_observed.is_none(),
            "remote fault replaced by Corewide cancellation",
        )?;
        let operations = script.operations();
        let reads = script.read_errors();
        let mapped = match p.result {
            Err(AsyncSocksSessionError::Session(SocksSessionError::RelayIo {
                direction: SocksRelayDirection::Downlink,
                operation: SocksRelayOperation::Read,
                kind,
            })) => reads.iter().any(|f| f.returned_kind == kind),
            Err(AsyncSocksSessionError::Session(
                SocksSessionError::RelayIo {
                    direction: SocksRelayDirection::Uplink,
                    operation: SocksRelayOperation::Write,
                    kind,
                }
                | SocksSessionError::InitialPayloadWrite { kind, .. },
            )) => operations
                .iter()
                .any(|f| f.operation == "write" && f.error == Some(kind)),
            Err(AsyncSocksSessionError::Session(SocksSessionError::RelayIo {
                direction: SocksRelayDirection::Uplink,
                operation: SocksRelayOperation::HalfClose,
                kind,
            })) => operations.iter().any(|f| {
                matches!(
                    f.operation,
                    "close_write" | "close_reader" | "close_receipts"
                ) && f.error == Some(kind)
            }),
            Err(AsyncSocksSessionError::Session(SocksSessionError::Dispatch(error))) => {
                !late(plan) && wire.wire[3] != 0 && error.socks_reply() == p.connect_reply.unwrap()
            }
            Ok(AsyncH2SocksSessionTermination::StreamingDirectionsClosed) => {
                plan.role == Role::UpPost
                    && reads.is_empty()
                    && p.upload_end.is_some()
                    && operations
                        .iter()
                        .any(|f| f.operation == "close_write" && f.error.is_none())
                    && script.facts().iter().any(|f| {
                        f.phase == "original_read_eof" && f.detail == "VLESS_validated=true"
                    })
            }
            _ => false,
        };
        require(
            mapped,
            &format!(
                "original primary source is unaccounted; preserve diagnostic FAIL: {:?}",
                p.result
            ),
        )?;
    }
    assert_remote_secondary_close(script, p)?;
    Ok(())
}
fn run54(plan: &Plan) -> io::Result<()> {
    let registration = Registration::new(plan.clone());
    let script = registration.script.clone();
    let (target_listener, target_address) = remote_target_listener()?;
    let fixture = Fixture::start_remote54(plan.mode, target_address, registration.path())?;
    let reserved = reservation()?;
    let socks = reserved.local_addr()?;
    registration.bind(fixture.remote54_server_address(), socks);
    let json = remote_core_config(&fixture, socks, &registration);
    let calls = Arc::new(AtomicUsize::new(0));
    let network = fixture::core_platform(false);
    let registry = Arc::new(Registry::default());
    let prepared = prepare_remote_core(&json, &network, &calls, &registry)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let listener = {
        let _entered = runtime.enter();
        AsyncListener::from_std(target_listener)?
    };
    drop(reserved);
    let core = prepared.start().map_err(fail)?;
    let control = core.control();
    let pair_deadline = Instant::now() + Duration::from_mins(3);
    let deadline = pair_deadline.min(Instant::now() + IO);
    let state = Arc::new(Mutex::new(Target54::default()));
    let (local_tx, local_rx) = oneshot::channel();
    let target_task = runtime.spawn(target54(
        listener,
        script.clone(),
        state.clone(),
        local_rx,
        pair_deadline,
    ));
    let traffic = runtime.block_on(wire54(
        socks,
        target_address,
        &script,
        &control,
        &registry,
        deadline,
    ));
    if traffic.is_err() {
        script.release_failure();
    }
    let local = runtime.block_on(local_finished54(&control, deadline));
    // Send only with actual proof. On failure, keep accept/session under its
    // original fixed IO deadline; dropping a Sender is not a local completion.
    if local.is_ok() {
        let _ = local_tx.send(());
    } else {
        drop(local_tx);
    }
    let target_join = runtime.block_on(target_task).map_err(fail).and_then(|r| r);
    script.release_failure();
    let shutdown = Instant::now();
    let core_report = core.shutdown().map_err(fail);
    let records = control.drain_native_h2_socks_sessions();
    let server = fixture.finish();
    let fatal84 = crate::core_remote_remaining84::take_fatals(script.test_path84());
    eprintln!("H2_CORE84_FATAL_SOURCE|facts={fatal84:?}");
    let target = state.lock().unwrap().clone();
    let receipts = script.receipts();
    let failures = response_failure_facts(&receipts);
    let joins = request_join_outcomes(&receipts);
    drop(runtime);
    eprintln!(
        "H2_CORE54_RAW|plan={plan:?}|traffic={traffic:?}|local={local:?}|target={target:?}|target_join={target_join:?}|request_facts={:?}|owned_sources={:?}|tcp_cut={:?}|read_errors={:?}|operations={:?}|typed_response_failures={failures:?}|request_joins={joins:?}|records={records:?}|Core_shutdown={shutdown:?}|Core={core_report:?}|server={server:?}|remote_exception=false|process={} ",
        script.facts(),
        script.owned_sources(),
        script.tcp_cut(),
        script.read_errors(),
        script.operations(),
        std::process::id()
    );
    let traffic = traffic?;
    local?;
    target_join?;
    let report = core_report?;
    let server = server?;
    owner_zero54(&report)?;
    require(records.len() == 1, "missing exact Core result")?;
    record54(plan, &script, &traffic, &records[0])?;
    typed_fault54(&script, &traffic, &failures)?;
    assert_remote_platform(&calls, &network)?;
    assert_remote_target_end(&target, shutdown)?;
    let expected = [bytes(1, false), bytes(1, true)].concat();
    assert_remote_target_payload(plan, &target, &expected)?;
    let endpoint = remote_endpoint(&server)?;
    assert_remote_application_sources(endpoint, &server)?;
    assert_remote_fatal_actor(plan, &script, &traffic, &fatal84)?;
    let h = server.server.h2();
    let events = script.facts();
    let route = remote_route_failures(&events);
    assert_remote_request_sources(h, &script, &route, endpoint)?;
    drop(TcpListener::bind(socks)?);
    drop(TcpListener::bind(target_address)?);
    eprintln!(
        "H2_CORE54_PASS|plan={plan:?}|Core=1|SOCKS=1|target_tasks_joined=1|all_original_owners_joined=true|fixture_current_thread_not_client_only=true"
    );
    Ok(())
}
macro_rules! case54 {
    ($name:ident,$mode:literal,$role:ident,$fault:ident,$co:ident) => {
        #[test]
        #[ignore = "real Core remote fault; finite source/EXE/PID-bound execution"]
        fn $name() -> io::Result<()> {
            run54(&Plan {
                mode: $mode,
                role: Role::$role,
                fault: Fault::$fault,
                co_ready: CoReady::$co,
            })
        }
    };
}
case54!(
    native_h2_core_packet_get_rst_before_headers,
    "packet-up",
    PacketGet,
    BeforeHeadersRst,
    None
);
case54!(
    native_h2_core_stream_one_rst_before_headers,
    "stream-one",
    OnePost,
    BeforeHeadersRst,
    None
);
case54!(
    native_h2_core_stream_up_post_rst_before_headers,
    "stream-up",
    UpPost,
    BeforeHeadersRst,
    None
);
case54!(
    native_h2_core_stream_up_get_rst_before_headers,
    "stream-up",
    UpGet,
    BeforeHeadersRst,
    None
);
case54!(
    native_h2_core_packet_peer_protocol_reset_after_prefix,
    "packet-up",
    PacketGet,
    ProtocolReset,
    None
);
case54!(
    native_h2_core_stream_one_rst_after_prefix,
    "stream-one",
    OnePost,
    AfterPrefixRst,
    None
);
case54!(
    native_h2_core_stream_up_post_rst_after_prefix,
    "stream-up",
    UpPost,
    AfterPrefixRst,
    None
);
case54!(
    native_h2_core_stream_up_get_rst_after_prefix,
    "stream-up",
    UpGet,
    AfterPrefixRst,
    None
);
case54!(
    native_h2_core_packet_physical_loss_recovers_same_session,
    "packet-up",
    PacketGet,
    Physical,
    None
);
case54!(
    native_h2_core_stream_one_physical_loss_after_prefix,
    "stream-one",
    OnePost,
    Physical,
    None
);
case54!(
    native_h2_core_stream_up_physical_loss_after_prefix,
    "stream-up",
    UpGet,
    Physical,
    None
);
case54!(
    native_h2_core_error_caller_co_ready_before_vless_response,
    "stream-one",
    OnePost,
    BeforeHeadersRst,
    BeforeVlessReady
);
case54!(
    native_h2_core_error_caller_co_ready_after_vless_response,
    "stream-one",
    OnePost,
    AfterPrefixRst,
    AfterVlessReady
);

async fn observe_wire_headers(
    script: &Script,
    headers: &mut Vec<TestResponseHeaders>,
    deadline: Instant,
) -> io::Result<()> {
    let receipts = script.receipts();
    require(!receipts.is_empty(), "no original request receipts")?;
    for receipt in receipts {
        headers.extend(bounded(deadline, receipt.wait_test_response_headers()).await?);
    }
    require(
        headers.len()
            == if script.plan.mode == "stream-up" {
                2
            } else {
                1
            },
        "original GET/POST header population changed",
    )?;
    require(
        headers.iter().all(|h| h.status == 200),
        "original successful headers missing",
    )?;
    Ok(())
}

fn assert_remote_rst_sources(
    script: &Script,
    wire: &Wire54,
    failures: &[H2ResponseFailureFact],
    facts: &[crate::core_h2_remote54::Fact],
) -> io::Result<()> {
    let phase = if late(&script.plan) {
        "server_rst_after_prefix"
    } else {
        "server_rst_before_headers"
    };
    let injection = facts
        .iter()
        .find(|f| f.phase == phase)
        .ok_or_else(|| fail("original SendResponse/SendStream reset missing"))?;
    let request = injection
        .request
        .as_ref()
        .ok_or_else(|| fail("reset request identity missing"))?;
    let expected_path = if matches!(script.plan.role, Role::OnePost | Role::UpPost) {
        "streaming_upload"
    } else {
        "streaming_request"
    };
    let source = failures
        .iter()
        .find(|f| {
            f.stream_id == request.stream_id
                && f.response_path == expected_path
                && f.remote()
                && f.reset()
                && f.reason == Some(h2::Reason::INTERNAL_ERROR)
                && f.at >= injection.at
        })
        .ok_or_else(|| fail("actual same-stream typed remote INTERNAL_ERROR missing"))?;
    if late(&script.plan) {
        require(
            wire.headers.iter().any(|h| {
                h.stream_id == source.stream_id
                    && h.parent_identity == source.parent_identity
                    && h.receipt_identity == source.receipt_identity
                    && h.received_at < injection.at
            }),
            "typed source not bound to original prefix's parent/receipt/stream",
        )?;
    } else {
        require(
            source.phase == "headers",
            "before-headers reset did not fail actual ResponseFuture",
        )?;
    }
    if script.plan.role == Role::UpPost && late(&script.plan) {
        require(
            source.discarding_payload,
            "auxiliary POST source lost original discard role",
        )?;
        // Producer failure is not renamed GET consumption. Primary is checked
        // separately against the actual read/write result below.
    }
    Ok(())
}

fn assert_remote_record_prefix(
    plan: &Plan,
    wire: &Wire54,
    record: &CoreNativeH2SocksSessionRecord,
) -> io::Result<()> {
    let p = &record.report;
    require(
        record.id == 1 && record.peer_addr == wire.peer && !p.protocol_session_id_omitted,
        "original Core/SOCKS peer/record identity missing",
    )?;
    require(
        p.counters.connect_reply_bytes == 10
            && wire.wire.len() >= 12
            && wire.wire[2] == 5
            && wire.wire[4..6] == [0, 1],
        "partial or duplicate SOCKS reply",
    )?;
    require(
        p.connect_reply.map(|code| code as u8) == Some(wire.wire[3]),
        "Core reply event differs from exact wire",
    )?;
    require(
        [bytes(1, false), bytes(1, true)]
            .concat()
            .starts_with(&wire.wire[12..]),
        "application wire contains a duplicate SOCKS reply or corrupted bytes",
    )?;
    if late(plan) && !recovery(plan) {
        require(
            wire.wire.len() == 76,
            "post-fault application suffix was fabricated/duplicated",
        )?;
    }
    require(
        p.counters.pipeline_committed <= p.counters.pipeline_bytes
            && p.counters.pipeline_bytes <= 64,
        "pipeline committed more than once",
    )?;
    if plan.co_ready != CoReady::BeforeVlessReady {
        require(
            p.counters.pipeline_bytes > 0,
            "combined CONNECT did not exercise pipeline retention",
        )?;
    }
    if late(plan) {
        require(
            p.connect_reply == Some(SocksReplyCode::Succeeded)
                && p.counters.downlink.committed_bytes >= 64
                && p.counters.uplink.committed_bytes >= 64,
            "confirmed prefix lost from actual counters",
        )?;
    }
    Ok(())
}

fn assert_remote_secondary_close(
    script: &Script,
    p: &crate::socks_h2_async_session::AsyncH2SocksSessionReport,
) -> io::Result<()> {
    if let Some(kind) = p.close_error {
        require(
            script.operations().iter().any(|f| {
                matches!(f.operation, "close_reader" | "close_receipts") && f.error == Some(kind)
            }),
            "unaccounted original secondary Close source",
        )?;
    }
    Ok(())
}

fn assert_remote_target_end(target: &Target54, shutdown: Instant) -> io::Result<()> {
    if let Some(accepted) = target.accepted {
        require(
            target.eof.is_some()
                && target.finished.is_some_and(|t| t < shutdown)
                && target.failure.is_none()
                && accepted < target.finished.unwrap(),
            "target connection did not end naturally before Core shutdown",
        )?;
    } else {
        require(
            target.no_connection_after_local_proof.is_some(),
            "unaccepted target owner not closed by exact local proof",
        )?;
    }
    Ok(())
}

fn assert_remote_application_sources(
    endpoint: &crate::RealityXhttpH2EndpointReport,
    server: &FixtureReport,
) -> io::Result<()> {
    require(
        endpoint.application_failures()
            == endpoint.test_local_fault_errors().len()
                + endpoint.test_peer_reset_errors().len()
                + endpoint.test_establishment_response_closed()
                + endpoint.test_registry_eof84().len(),
        "unaccounted original application failure; preserve FAIL and typed diagnostics",
    )?;
    require(
        endpoint.application_cleanup_failures() == 0
            && endpoint.applications_aborted_on_shutdown() == 0
            && !endpoint.shutdown_timed_out()
            && server.server.h2().request_panics() == 0,
        "original remote owners required abort/panic",
    )?;
    for eof in endpoint.test_registry_eof84() {
        if let Some(peer) = &eof.fact.closed.peer_source {
            require(
                peer.event.peer_cancel()
                    && server
                        .server
                        .h2()
                        .test_reset_requests()
                        .iter()
                        .any(|request| {
                            request.identity == peer.event.request
                                && request.events.contains(&peer.event)
                                && request.selected_failure.as_ref() == Some(peer)
                        }),
                "registry EOF peer source is not the exact recorded selected request failure",
            )?;
        }
    }
    eprintln!(
        "H2_CORE84_REGISTRY_EOF_SOURCE|facts={:?}",
        endpoint.test_registry_eof84()
    );
    Ok(())
}

fn assert_remote_fatal_actor(
    plan: &Plan,
    script: &Script,
    traffic: &Wire54,
    fatal84: &[crate::core_remote_remaining84::Fatal],
) -> io::Result<()> {
    if plan.fault == Fault::ProtocolReset {
        require(
            fatal84.len() == 1,
            "fatal RESET did not terminate its exact original actor",
        )?;
        let f = &fatal84[0];
        require(
            f.script == script.test_path84()
                && script.facts().iter().any(|event| {
                    event.phase == "server_protocol_reset"
                        && event.request.as_ref() == Some(&f.request)
                })
                && traffic
                    .headers
                    .iter()
                    .any(|header| header.stream_id == f.request.stream_id),
            "fatal actor source does not match the original response request",
        )?;
        require(
            f.end_result.is_ok()
                && f.abort_flags & f.abort_mask == f.abort_mask
                && f.abort_returned.is_some()
                && f.termination == Some(crate::ReliableDownlinkServerTermination::Closed)
                && f.actor_observed.is_some()
                && f.registry_closed.is_some()
                && f.removed.is_some()
                && f.same_generation_absent,
            "original fatal actor/registry termination incomplete",
        )?;
        require(
            f.send_end_returned <= f.abort_invoked
                && f.abort_invoked <= f.abort_returned.unwrap()
                && f.actor_observed.unwrap() <= f.registry_closed.unwrap(),
            "fatal peer action/source ordering changed",
        )?;
    } else {
        require(
            fatal84.is_empty(),
            "unrelated case claimed fatal actor action",
        )?;
    }
    Ok(())
}

fn assert_remote_request_sources(
    h: &crate::config_driven_reality_h2::ConfigDrivenH2RunReport,
    script: &Script,
    route: &[&crate::core_h2_remote54::Fact],
    endpoint: &crate::RealityXhttpH2EndpointReport,
) -> io::Result<()> {
    require(
        route.len() == h.route_failures()
            && route.iter().all(|e| {
                e.request.as_ref().is_some_and(|request| {
                    script.owned_sources().iter().any(|p| &p.request == request)
                })
            }),
        "original route failure lacks exact local producer source",
    )?;
    require(
        !h.test_reset_overflow()
            && h.requests_aborted() == 0
            && h.application_dispatch_failures() == 0
            && h.drain_timeouts() == 0
            && h.accepted_requests() == h.completed_requests()
            && endpoint.application_panics() == 0,
        "original server request/endpoint owner accounting incomplete",
    )?;
    // Original legacy/route failure counts remain visible. Every failed legacy
    // request must have this request's local producer proof or actual peer proof.
    for request in h.test_reset_requests() {
        require(
            !request.invalid,
            "original request proof overflow/inconsistent",
        )?;
        if request.legacy_failed == Some(true) {
            require(
                request.selected_failure.is_some()
                    || request
                        .selected_local_failure
                        .as_ref()
                        .is_some_and(|p| p.request == request.identity && p.recorded()),
                "selected original legacy failure lacks exact source",
            )?;
        }
    }
    Ok(())
}

fn prepare_remote_core(
    json: &str,
    network: &crate::PlatformNetwork,
    calls: &Arc<AtomicUsize>,
    registry: &Arc<Registry>,
) -> io::Result<crate::PreparedCorePlan> {
    let prepared = fixture::prepare_remote54(
        parse_core_config_json(json).map_err(fail)?,
        network.clone(),
        Arc::clone(calls),
        Arc::clone(registry),
    )
    .map_err(fail)?;
    Ok(prepared)
}

fn response_failure_facts(
    receipts: &[crate::xhttp_h2_parent::H2RequestJoinReceipt],
) -> Vec<H2ResponseFailureFact> {
    receipts
        .iter()
        .flat_map(crate::xhttp_h2_parent::H2RequestJoinReceipt::test_failures)
        .collect()
}
fn request_join_outcomes(
    receipts: &[crate::xhttp_h2_parent::H2RequestJoinReceipt],
) -> Vec<Option<crate::xhttp_h2_parent::H2RequestJoinOutcome>> {
    receipts
        .iter()
        .map(crate::xhttp_h2_parent::H2RequestJoinReceipt::join_outcome)
        .collect()
}

fn assert_remote_target_payload(plan: &Plan, target: &Target54, expected: &[u8]) -> io::Result<()> {
    require(
        target.received.len() <= if recovery(plan) { 128 } else { 64 }
            && expected.starts_with(&target.received)
            && target.sent == target.received,
        "target payload changed/duplicated",
    )?;
    Ok(())
}

fn remote_route_failures(
    events: &[crate::core_h2_remote54::Fact],
) -> Vec<&crate::core_h2_remote54::Fact> {
    events
        .iter()
        .filter(|e| e.phase == "original_request_completion" && e.detail == "route_failure")
        .collect::<Vec<_>>()
}

fn remote_target_listener() -> io::Result<(TcpListener, SocketAddr)> {
    let target_listener = reservation()?;
    let target_address = target_listener.local_addr()?;
    target_listener.set_nonblocking(true)?;
    Ok((target_listener, target_address))
}

fn remote_core_config(fixture: &Fixture, socks: SocketAddr, registration: &Registration) -> String {
    fixture
        .core_config(socks, CoreAuth::NoAuth, false)
        .replace("/xhttp/", registration.path())
}

fn assert_remote_platform(calls: &AtomicUsize, network: &crate::PlatformNetwork) -> io::Result<()> {
    require(
        calls.load(Ordering::Acquire) == 0 && network.report().failures() == 0,
        "unexpected resolver/platform failure",
    )?;
    Ok(())
}

fn assert_remote_prefix(response: &[u8], payload: &[u8]) -> io::Result<()> {
    require(
        response[..4] == [5, 0, 0, 1] && response[10..] == *payload,
        "pre-fault exact reply/prefix missing",
    )
}

fn assert_remote_wire_bound(wire: &[u8]) -> io::Result<()> {
    require(
        wire.len() <= 12 + 128,
        "duplicate payload/reply on SOCKS wire",
    )
}

fn assert_remote_core_ready_result(
    p: &crate::socks_h2_async_session::AsyncH2SocksSessionReport,
) -> io::Result<()> {
    let expected = match p.close_error {
        None => Ok(AsyncH2SocksSessionTermination::Cancelled),
        Some(kind) => Err(AsyncSocksSessionError::Session(
            SocksSessionError::RelayIo {
                direction: SocksRelayDirection::Uplink,
                operation: SocksRelayOperation::HalfClose,
                kind,
            },
        )),
    };
    require(
        p.result == expected && p.timings.cancellation_observed.is_some(),
        "co-ready did not preserve existing caller-first select and original Close precedence",
    )
}

fn remote_endpoint(server: &FixtureReport) -> io::Result<&crate::RealityXhttpH2EndpointReport> {
    server
        .server
        .endpoint()
        .ok_or_else(|| fail("missing server endpoint report"))
}
