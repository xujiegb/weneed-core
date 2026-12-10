// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One real IPv4 Reality/H2 parent, two finite siblings, original natural close.
//! This qualifies drain-then-GOAWAY; it does not claim an early-GOAWAY API.
use super::*;
use crate::xhttp_h2_parent::H2RequestJoinOutcome;

fn ensure(value: bool, detail: &'static str) -> io::Result<()> {
    if value {
        Ok(())
    } else {
        Err(io::Error::other(detail))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerClose {
    NotifyBeforeClientEof,
    NotifyAfterClientEof,
    MissingNotify,
}
#[derive(Debug, Default)]
struct RetirementFacts {
    stage: &'static str,
    socket_local: Option<SocketAddr>,
    socket_peer: Option<SocketAddr>,
    streams: Vec<u32>,
    events: Vec<&'static str>,
    goaway_last: Option<u32>,
    plaintext: usize,
    frames: usize,
}

// Sole owner of the authenticated handoff. No socket clone or additional reader.
struct Wire {
    tls: ServerConnection,
    socket: TcpStream,
    cancellation: CancellationToken,
    deadline: Instant,
}
impl Wire {
    fn check(&self) -> io::Result<()> {
        ensure(!self.cancellation.is_cancelled(), "peer owner cancelled")?;
        ensure(Instant::now() < self.deadline, "peer observation deadline")
    }
    fn receive(&mut self) -> io::Result<Option<bool>> {
        loop {
            self.check()?;
            match self.tls.read_tls(&mut self.socket) {
                Ok(0) => return Ok(None),
                Ok(_) => {
                    let state = self.tls.process_new_packets().map_err(io::Error::other)?;
                    return Ok(Some(state.peer_has_closed()));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
    }
}
impl Read for Wire {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        loop {
            self.check()?;
            match self.tls.reader().read(output) {
                Ok(n) => return Ok(n),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(error) => return Err(error),
            }
            match self.receive()? {
                Some(false) => (),
                Some(true) => {
                    return Err(io::Error::other(
                        "premature TLS close_notify with sibling open",
                    ));
                }
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
    }
}
impl Write for Wire {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.check()?;
        self.tls.writer().write(input)
    }
    fn flush(&mut self) -> io::Result<()> {
        while self.tls.wants_write() {
            self.check()?;
            match self.tls.write_tls(&mut self.socket) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(_) => (),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        self.socket.flush()
    }
}
fn next(wire: &mut Wire, facts: &mut RetirementFacts) -> io::Result<(u8, u8, u32, Vec<u8>)> {
    ensure(facts.frames < 32, "finite peer frame bound")?;
    let value = read_frame(wire)?;
    facts.frames += 1;
    facts.plaintext += 9 + value.3.len();
    ensure(facts.plaintext <= 65_536, "finite peer plaintext bound")?;
    Ok(value)
}
fn control(wire: &mut Wire, kind: u8, flags: u8, id: u32, payload: &[u8]) -> io::Result<()> {
    match kind {
        4 if id == 0 && flags == 0 => {
            frame(wire, 4, 1, 0, &[])?;
            wire.flush()
        }
        _ if (kind == 4 && id == 0 && flags == 1 && payload.is_empty())
            || (kind == 8 && payload.len() == 4) =>
        {
            Ok(())
        }
        _ => Err(io::Error::other("unexpected frame while sibling is open")),
    }
}

fn peer_siblings(
    wire: &mut Wire,
    facts: &mut RetirementFacts,
    retired: &mpsc::Receiver<()>,
) -> io::Result<()> {
    let mut preface = [0; 24];
    wire.read_exact(&mut preface)?;
    ensure(
        &preface == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        "missing actual H2 preface",
    )?;
    facts.plaintext = preface.len();
    frame(wire, 4, 0, 0, &[])?;
    wire.flush()?;
    while facts.streams.len() < 2 {
        let (kind, flags, id, payload) = next(wire, facts)?;
        if kind == 1 && id > 0 && id % 2 == 1 && flags & 5 == 5 {
            ensure(!facts.streams.contains(&id), "duplicate sibling stream")?;
            facts.streams.push(id);
            frame(wire, 1, 4, id, &[0x88])?;
            let first = facts.streams.len() == 1;
            frame(
                wire,
                0,
                u8::from(first),
                id,
                if first { b"A-complete" } else { b"B-prefix" },
            )?;
            wire.flush()?;
        } else {
            control(wire, kind, flags, id, &payload)?;
        }
    }
    retired
        .recv_timeout(wire.deadline.saturating_duration_since(Instant::now()))
        .map_err(io::Error::other)?;
    facts.events.push("pool_command_owner_dropped");
    // Actual peer PING/ACK gives the original connection driver work while
    // B is still open. This is not a synthetic GOAWAY or a payload release
    // contingent on local request completion: B is deliberately unfinished.
    frame(wire, 6, 0, 0, b"retire01")?;
    wire.flush()?;
    loop {
        let (kind, flags, id, payload) = next(wire, facts)?;
        if kind == 6 && flags == 1 && id == 0 && payload == b"retire01" {
            break;
        }
        control(wire, kind, flags, id, &payload)?;
    }
    facts.events.push("sibling_open_ping_ack_without_goaway");
    frame(wire, 0, 1, facts.streams[1], b"B-tail")?;
    wire.flush()?;
    facts.events.push("sibling_tail_flushed");

    Ok(())
}

fn parse_available(
    wire: &mut Wire,
    facts: &mut RetirementFacts,
    buffer: &mut Vec<u8>,
) -> io::Result<()> {
    while buffer.len() >= 9 {
        let length = u32::from_be_bytes([0, buffer[0], buffer[1], buffer[2]]) as usize;
        ensure(length <= 65_536, "finite peer frame bound")?;
        if buffer.len() < 9 + length {
            break;
        }
        ensure(facts.frames < 32, "frame overflow")?;
        facts.frames += 1;
        let kind = buffer[3];
        let flags = buffer[4];
        let id = u32::from_be_bytes(buffer[5..9].try_into().unwrap()) & 0x7fff_ffff;
        let payload = &buffer[9..9 + length];
        if kind == 7 {
            ensure(
                id == 0 && flags == 0 && payload.len() >= 8 && facts.goaway_last.is_none(),
                "invalid or repeated GOAWAY",
            )?;
            let last = u32::from_be_bytes(payload[..4].try_into().unwrap()) & 0x7fff_ffff;
            let error = u32::from_be_bytes(payload[4..8].try_into().unwrap());
            // No server-initiated streams exist. Client request IDs are
            // not the meaning of a client GOAWAY last-stream-id.
            ensure(last == 0 && error == 0, "GOAWAY last-stream/error differs")?;
            facts.goaway_last = Some(last);
            facts.events.push("client_goaway_decrypted");
        } else {
            control(wire, kind, flags, id, payload)?;
        }
        drop(buffer.drain(..9 + length));
    }

    Ok(())
}

fn tcp_eof(wire: &mut Wire, facts: &mut RetirementFacts) -> io::Result<()> {
    // Rustls read_tls itself returns 0 after close_notify without
    // consulting the socket. Only this same owner's raw TCP read
    // can establish FIN; reset/aborted errors remain failures.
    loop {
        wire.check()?;
        match wire.socket.read(&mut [0; 1]) {
            Ok(0) => {
                facts.events.push("client_tcp_eof");
                return Ok(());
            }
            Ok(_) => {
                return Err(io::Error::other("transport bytes after TLS close_notify"));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
}

fn peer_closing(
    wire: &mut Wire,
    facts: &mut RetirementFacts,
    close: PeerClose,
) -> io::Result<()> {
    // Parse all plaintext from each original TLS processing step before
    // evaluating its IoState close flag. Application records preceding an
    // alert may be returned together in one transport read.
    let mut buffer = Vec::new();
    loop {
        let state = wire.receive()?;
        let mut bytes = [0; 4096];
        loop {
            match wire.tls.reader().read(&mut bytes) {
                Ok(0) => break,
                Ok(n) => {
                    facts.plaintext += n;
                    ensure(facts.plaintext <= 65_536, "finite peer plaintext bound")?;
                    buffer.extend_from_slice(&bytes[..n]);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        parse_available(wire, facts, &mut buffer)?;
        if state == Some(true) {
            ensure(
                facts.goaway_last.is_some() && buffer.is_empty(),
                "notify before complete GOAWAY",
            )?;
            facts.events.push("client_tls_close_notify");
            if close == PeerClose::NotifyBeforeClientEof {
                peer_notify_and_shutdown(wire, facts)?;
            }
            facts.stage = "client_tcp_eof_read";
            tcp_eof(wire, facts)?;
            if close == PeerClose::NotifyAfterClientEof {
                // Same authenticated owner; the client's actual TCP EOF is
                // the trigger. No controller release, sleep or new deadline.
                peer_notify_and_shutdown(wire, facts)?;
            }
            // MissingNotify deliberately retains the old passive-drop peer.
            return Ok(());
        }
        ensure(
            state.is_some(),
            "transport EOF without authenticated close_notify",
        )?;
    }
}

fn peer_notify_and_shutdown(wire: &mut Wire, facts: &mut RetirementFacts) -> io::Result<()> {
    facts.stage = "peer_reply_notify_flush";
    wire.tls.send_close_notify();
    wire.flush()?;
    facts.events.push("peer_tls_close_notify_flushed");
    facts.stage = "peer_shutdown_write";
    wire.socket.shutdown(Shutdown::Write)?;
    facts.events.push("peer_tcp_write_shutdown");
    Ok(())
}
fn retirement_peer(
    mut server: RealityServer,
    retired: mpsc::Receiver<()>,
    close: PeerClose,
) -> Peer<(RetirementFacts, io::Result<()>)> {
    Peer::spawn(move |cancel| {
        let mut facts = RetirementFacts::default();
        let result = (|| -> io::Result<()> {
            let deadline = Instant::now() + OBSERVATION_BOUND;
            let pending = server.accept(cancel.clone()).map_err(io::Error::other)?;
            let AcceptedConnection::Authenticated(session) =
                pending.handshake().map_err(io::Error::other)?
            else {
                return Err(io::Error::other("expected authenticated Reality handoff"));
            };
            let handoff = (*session)
                .with_cancellation_poll(cancel, Duration::from_millis(20))?
                .into_relay_handoff()
                .map_err(io::Error::other)?;
            let (tls, socket, cancellation, poll) = handoff.into_parts();
            socket.set_read_timeout(Some(poll))?;
            socket.set_write_timeout(Some(poll))?;
            facts.socket_local = Some(socket.local_addr()?);
            facts.socket_peer = Some(socket.peer_addr()?);
            let mut wire = Wire {
                tls,
                socket,
                cancellation,
                deadline,
            };

            peer_siblings(&mut wire, &mut facts, &retired)?;
            peer_closing(&mut wire, &mut facts, close)
        })();
        (facts, result)
    })
}
async fn exchange(
    pool: NativeH2ParentPool,
    registry: &NativeH2ParentRegistry,
    retired_tx: mpsc::SyncSender<()>,
    deadline: Instant,
) -> io::Result<NativeH2RegistryReport> {
    let mut receipts = Vec::new();
    let mut bodies = Vec::new();
    for label in ["a", "b"] {
        let request = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://www.microsoft.com/native-retire/{label}"))
            .version(http::Version::HTTP_2)
            .body(())
            .unwrap();
        let pending = pool
            .stage_streaming_request(
                PacketParent::Existing,
                request,
                Duration::from_secs(2),
                H2RequestCancellation::single(CancellationToken::new()),
                Some(deadline),
            )
            .await
            .map_err(|e| io::Error::other(format!("original stage: {e:?}")))?;
        receipts.push(pending.request_receipt());
        let response = pending
            .wait()
            .await
            .map_err(|e| io::Error::other(format!("original open: {e:?}")))?;
        ensure(response.status == 200, "unexpected sibling status")?;
        bodies.push(response.body);
    }
    let mut b = bodies.pop().unwrap();
    let mut a = bodies.pop().unwrap();
    let mut a_bytes = Vec::new();
    let mut bytes = [0; 16];
    loop {
        let n = a.read(&mut bytes).await?;
        if n == 0 {
            break;
        }
        a_bytes.extend_from_slice(&bytes[..n]);
        ensure(a_bytes.len() <= 10, "A body overflow")?;
    }
    ensure(a_bytes == b"A-complete", "A bytes changed")?;
    drop(a);
    ensure(
        receipts[0].wait_joined().await == H2RequestJoinOutcome::Joined,
        "A original request did not join",
    )?;
    let mut b_bytes = Vec::new();
    while b_bytes.len() < 8 {
        let n = b.read(&mut bytes[..8 - b_bytes.len()]).await?;
        ensure(n != 0, "premature B EOF")?;
        b_bytes.extend_from_slice(&bytes[..n]);
    }
    ensure(
        b_bytes == b"B-prefix" && receipts[1].join_outcome().is_none(),
        "B not actually in flight",
    )?;
    ensure(
        registry
            .snapshot()
            .control_frames
            .io_accepted
            .complete_goaway_frames
            == 0,
        "GOAWAY before retirement",
    )?;
    // No cancellation, artificial healthy bit, or new shutdown algorithm.
    // The sole command sender drops; receiver None closes admission while
    // the original request owner still owns B's real unfinished response.
    drop(pool);
    retired_tx.send(()).map_err(io::Error::other)?;
    loop {
        let n = b.read(&mut bytes).await?;
        if n == 0 {
            break;
        }
        b_bytes.extend_from_slice(&bytes[..n]);
        ensure(b_bytes.len() <= 14, "B body overflow")?;
    }
    ensure(b_bytes == b"B-prefixB-tail", "B sibling lost bytes")?;
    drop(b);
    ensure(
        receipts[1].wait_joined().await == H2RequestJoinOutcome::Joined,
        "B original request did not join",
    )?;
    quiescent(registry, deadline).await
}
fn verify_retirement(
    report: &NativeH2RegistryReport,
    facts: &RetirementFacts,
    pool_cancelled: bool,
    close: PeerClose,
) -> io::Result<()> {
    ensure(
        !pool_cancelled
            && report.is_quiescent()
            && report.parent_tasks_started == 1
            && report.h2_connections == 1
            && report.reality_authenticated_connections == 1
            && report.streams_opened == 2
            && report.request_tasks_started == 2
            && report.connection_tasks_started == 1
            && report.expected_connection_aborts == 0
            && report.connection_errors == u64::from(close == PeerClose::MissingNotify)
            && report.parent_panics == 0
            && report.request_panics == 0
            && report.parent_tasks_cancelled_joined == 0
            && report.request_tasks_cancelled_joined == 0,
        "original owner, natural retirement or no-fallback requirement failed",
    )?;
    let frames = report.control_frames;
    let goaway = frames
        .io_accepted
        .last_goaway
        .ok_or_else(|| io::Error::other("original GOAWAY observer missing"))?;
    ensure(
        frames.io_instances_attached == 1
            && frames.io_instances_drop_started == 1
            && frames.io_accepted.complete_goaway_frames == 1
            && frames.io_accepted.complete_rst_frames == 0
            && frames.received.complete_goaway_frames == 0
            && frames.received.complete_rst_frames == 0
            && goaway.connection_id != 0
            && goaway.owner_id == 0
            && goaway.stream_id == 0
            && goaway.error_code == 0
            && goaway.goaway_last_stream_id == facts.goaway_last,
        "original frame observer differs from actual peer",
    )?;
    let mut expected = vec![
        "pool_command_owner_dropped",
        "sibling_open_ping_ack_without_goaway",
        "sibling_tail_flushed",
        "client_goaway_decrypted",
        "client_tls_close_notify",
    ];
    if close == PeerClose::NotifyBeforeClientEof {
        expected.extend(["peer_tls_close_notify_flushed", "peer_tcp_write_shutdown"]);
    }
    expected.push("client_tcp_eof");
    if close == PeerClose::NotifyAfterClientEof {
        expected.extend(["peer_tls_close_notify_flushed", "peer_tcp_write_shutdown"]);
    }
    ensure(facts.events == expected, "actual peer event order differs")?;
    ensure(
        if close == PeerClose::MissingNotify {
            frames.received.io_error_calls != 0
        } else {
            frames.received.io_error_calls == 0
        },
        "missing notify error was swallowed or a positive hit original I/O failure",
    )?;

    Ok(())
}
#[tokio::test(flavor = "current_thread")]
async fn native_h2_natural_retirement_drains_sibling_then_goaway_notify_tcp_eof() -> io::Result<()>
{
    // Both positives send a real peer close_notify: by default after observing
    // the original client TCP EOF, or before EOF in the recorded comparison.
    // The old no-notify passive Drop is covered by the separate negative.
    let reply_before_eof = match std::env::var("WENEED_TEST_H2_RETIRE_REPLY_BEFORE_EOF") {
        Err(std::env::VarError::NotPresent) => false,
        Ok(value) if value == "0" => false,
        Ok(value) if value == "1" => true,
        _ => return Err(io::Error::other("invalid retirement diagnostic mode")),
    };
    let close = if reply_before_eof {
        PeerClose::NotifyBeforeClientEof
    } else {
        PeerClose::NotifyAfterClientEof
    };
    run_retirement(close).await
}

#[tokio::test(flavor = "current_thread")]
async fn native_h2_natural_retirement_missing_peer_notify_retains_connection_error() -> io::Result<()> {
    run_retirement(PeerClose::MissingNotify).await
}

async fn run_retirement(close: PeerClose) -> io::Result<()> {
    let reply_before_eof = close == PeerClose::NotifyBeforeClientEof;
    let (target_listener, target_address) = listener();
    let target = observation_peer(target_listener, false);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_plan(target_address, false),
        target_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::H2,
    )
    .map_err(io::Error::other)?;
    let address = server.local_addr().map_err(io::Error::other)?;
    let key = server.public_key();
    let (retired_tx, retired_rx) = mpsc::sync_channel(1);
    let peer = retirement_peer(server, retired_rx, close);
    let registration = Registration::new(address);
    let recording = Arc::new(RecordingPolicy::default());
    let platform = PlatformNetwork::new(
        recording.clone(),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let connector = Arc::new(connector(
        key,
        None,
        deadlines(),
        platform.clone(),
        ORDINARY_ROOT,
    ));
    let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
    let stop = CancellationToken::new();
    let pool =
        NativeH2ParentPool::new_lazy(connector, address, None, stop.clone(), registry.clone());
    let deadline = Instant::now() + OBSERVATION_BOUND;
    let outcome = tokio::time::timeout_at(
        deadline.into(),
        exchange(pool, &registry, retired_tx, deadline),
    )
    .await
    .map_err(|_| io::Error::other("original observation bound exceeded"))
    .and_then(|result| result);
    // Only after a recorded natural finish on success. On failure this is
    // ordinary cleanup, never counted as successful natural retirement.
    let report = registry.shutdown().await;
    if outcome.is_err() {
        peer.cancellation.cancel();
        target.cancellation.cancel();
    }
    let peer_result = peer.join();
    let target_result = target.join();
    let sockets = registration.probe.snapshot();
    eprintln!(
        "NATIVE_H2_RETIRE_RAW|reply_before_eof={reply_before_eof}|peer_close={close:?}|natural={outcome:?}|report={report:?}|peer={peer_result:?}|sockets={sockets:?}|target={target_result:?}"
    );
    outcome?;
    let (facts, peer_outcome) = peer_result;
    peer_outcome?;
    target_result?;
    verify_retirement(&report, &facts, stop.is_cancelled(), close)?;
    ensure(
        !sockets.invalid && sockets.sockets.len() == 1 && sockets.gates.len() == 1,
        "original socket facts missing",
    )?;
    let socket = &sockets.sockets[0];
    ensure(
        if close == PeerClose::MissingNotify {
            socket.peer_close_notify.is_none() && socket.plaintext_eof.is_none()
        } else {
            matches!(
                (
                    socket.peer_close_notify,
                    socket.plaintext_eof,
                    socket.transport_eof_return,
                    socket.dropped,
                ),
                (Some(notify), Some(plaintext), Some(transport), Some(dropped))
                    if notify <= plaintext && plaintext <= transport && transport <= dropped
            )
        },
        "original TLS close-notify/EOF observation differs from peer scenario",
    )?;
    ensure(
        facts.socket_local == Some(address)
            && facts.socket_peer == Some(socket.local)
            && socket.peer == address
            && socket.dropped.is_some()
            && sockets.gates[0].branch == Branch::AuthenticatedAccepted
            && platform.report().sockets_created() == 1
            && platform.report().connects_completed() == 1
            && platform.report().failures() == 0
            && recording.descriptors.lock().unwrap().len() == 1,
        "original authenticated socket identity differs",
    )?;
    drop(TcpListener::bind(address)?);
    Ok(())
}
