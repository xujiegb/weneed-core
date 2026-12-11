// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Four real Native pool caller controls. Explicit finite H2 peer, not Core.
use super::*;
use crate::PacketPreflightFailure;
use crate::native_h2_security_gate::{Branch, Registration};
use crate::xhttp_h2_parent::H2RequestCancellation;
use crate::xhttp_h2_parent::asynchronous::{
    NativeH2ParentPool, NativeH2ParentRegistry, NativeH2RegistryReport,
};
use weneed_reality_wire::RealityCertificateVerification;
use std::sync::mpsc;
use weneed_transport_core::PacketParent;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case {
    AuthenticatedNotify,
    Fallback,
    Http1,
    WrongProof,
}
#[derive(Clone)]
enum PeerExit {
    Eof,
    Io {
        kind: io::ErrorKind,
        raw_os: Option<i32>,
        alert: Option<rustls::AlertDescription>,
    },
    RuntimeEof,
    RuntimeAlert(rustls::AlertDescription),
    Other(String),
}
impl std::fmt::Debug for PeerExit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Eof => formatter.write_str("Eof"),
            Self::Io {
                kind,
                raw_os,
                alert,
            } => formatter
                .debug_struct("Io")
                .field("kind", kind)
                .field("raw_os", raw_os)
                .field("alert", alert)
                .finish(),
            Self::RuntimeEof => formatter.write_str("RuntimeEof"),
            Self::RuntimeAlert(alert) => {
                formatter.debug_tuple("RuntimeAlert").field(alert).finish()
            }
            Self::Other(detail) => formatter.debug_tuple("Other").field(detail).finish(),
        }
    }
}
#[derive(Clone, Debug, Default)]
struct PeerRecord {
    socket_peer: Option<SocketAddr>,
    handshake_completed: bool,
    stage: &'static str,
    plaintext: usize,
    request_headers: usize,
    request_data: usize,
    stream: Option<u32>,
    response_flushed: Option<Instant>,
    notify_invoked: Option<Instant>,
    notify_returned: Option<Instant>,
    exit: Option<PeerExit>,
    finished: Option<Instant>,
}
fn short(text: impl std::fmt::Debug) -> String {
    let s = format!("{text:?}");
    s.chars().take(512).collect()
}
fn io_exit(error: &io::Error) -> PeerExit {
    let alert = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
        .and_then(|e| match e {
            rustls::Error::AlertReceived(alert) => Some(*alert),
            _ => None,
        });
    PeerExit::Io {
        kind: error.kind(),
        raw_os: error.raw_os_error(),
        alert,
    }
}
fn runtime_exit(error: weneed_reality_server_runtime::RuntimeError) -> PeerExit {
    match error {
        weneed_reality_server_runtime::RuntimeError::UnexpectedEof(_) => PeerExit::RuntimeEof,
        weneed_reality_server_runtime::RuntimeError::Rustls(rustls::Error::AlertReceived(alert)) => {
            PeerExit::RuntimeAlert(alert)
        }
        weneed_reality_server_runtime::RuntimeError::Io { source, .. } => io_exit(&source),
        other => PeerExit::Other(short(other)),
    }
}
fn peer_closed(exit: Option<&PeerExit>, auth_failure: bool) -> bool {
    match exit {
        Some(PeerExit::Eof | PeerExit::RuntimeEof | PeerExit::Io {
            kind:
                io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted,
            ..
        }) => true,
        Some(
            PeerExit::Io {
                kind: io::ErrorKind::InvalidData,
                alert: Some(_),
                ..
            }
            | PeerExit::RuntimeAlert(_),
        ) => auth_failure,
        _ => false,
    }
}
fn ordinary_peer(listener: TcpListener) -> Peer<PeerRecord> {
    Peer::spawn(move |cancel| {
        let mut record = PeerRecord {
            stage: "accept",
            ..Default::default()
        };
        let operation = (|| -> io::Result<()> {
            let mut socket = accept(&listener, &cancel)?;
            record.socket_peer = socket.peer_addr().ok();
            record.stage = "TLS handshake";
            let mut connection = ServerConnection::new(ordinary_server(Some(b"h2"))).unwrap();
            let mut handshake_error = None;
            while connection.is_handshaking() {
                if let Err(error) = connection.complete_io(&mut socket) {
                    handshake_error = Some(error);
                    break;
                }
            }
            record.handshake_completed = !connection.is_handshaking();
            // Capture available decrypted bytes even when the original caller has
            // already dropped before this peer processed Client Finished.
            let mut bytes = [0; 4096];
            loop {
                match connection.reader().read(&mut bytes) {
                    Ok(0) => break,
                    Ok(n) => record.plaintext += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if handshake_error.is_some() => {
                        record.exit = Some(io_exit(&e));
                        break;
                    }
                    Err(e) => {
                        record.exit = Some(io_exit(&e));
                        break;
                    }
                }
            }
            if let Some(error) = handshake_error {
                record.exit = Some(io_exit(&error));
                return Ok(());
            }
            record.stage = "post-handshake plaintext read";
            let mut stream = StreamOwned::new(connection, socket);
            loop {
                match stream.read(&mut bytes) {
                    Ok(0) => {
                        record.exit = Some(PeerExit::Eof);
                        break;
                    }
                    Ok(n) => {
                        record.plaintext += n;
                        if record.plaintext > 65536 {
                            return Err(io::Error::other("unexpected peer plaintext overflow"));
                        }
                    }
                    Err(error) => {
                        record.exit = Some(io_exit(&error));
                        break;
                    }
                }
            }
            Ok(())
        })();
        if let Err(error) = operation {
            record.exit = Some(io_exit(&error));
        }
        record.finished = Some(Instant::now());
        record
    })
}
fn frame<W: Write>(stream: &mut W, kind: u8, flags: u8, id: u32, payload: &[u8]) -> io::Result<()> {
    let length = u32::try_from(payload.len()).unwrap();
    let mut header = [0; 9];
    header[..3].copy_from_slice(&length.to_be_bytes()[1..]);
    header[3] = kind;
    header[4] = flags;
    header[5..].copy_from_slice(&id.to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(payload)
}
fn read_frame<R: Read>(stream: &mut R) -> io::Result<(u8, u8, u32, Vec<u8>)> {
    let mut header = [0; 9];
    stream.read_exact(&mut header)?;
    let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
    if length > 65536 {
        return Err(io::Error::other("finite frame bound exceeded"));
    }
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload)?;
    Ok((
        header[3],
        header[4],
        u32::from_be_bytes(header[5..9].try_into().unwrap()) & 0x7fff_ffff,
        payload,
    ))
}
fn authenticated_peer(
    mut server: RealityServer,
    positive: bool,
    close: mpsc::Receiver<()>,
) -> Peer<PeerRecord> {
    Peer::spawn(move |cancel| {
        let mut record = PeerRecord {
            stage: "Reality handshake",
            ..Default::default()
        };
        let pending = match server.accept(cancel.clone()) {
            Ok(pending) => pending,
            Err(error) => {
                record.exit = Some(PeerExit::Other(short(error)));
                record.finished = Some(Instant::now());
                return record;
            }
        };
        let accepted = pending.handshake();
        let session = match accepted {
            Ok(AcceptedConnection::Authenticated(session)) => {
                record.handshake_completed = true;
                session
            }
            Ok(_) => {
                record.exit = Some(PeerExit::Other("unexpected Reality fallback".into()));
                record.finished = Some(Instant::now());
                return record;
            }
            Err(error) => {
                record.exit = Some(runtime_exit(error));
                record.finished = Some(Instant::now());
                return record;
            }
        };
        let operation = (|| -> io::Result<()> {
            // close_write belongs to the existing cancellation-aware handoff,
            // not to the raw authenticated session returned by handshake.
            let mut session =
                (*session).with_cancellation_poll(cancel, Duration::from_millis(20))?;
            if positive {
                send_authenticated_h2_response(&mut session, &mut record)?;
                record.stage = "wait actual client response receipt";
                close.recv_timeout(OBSERVATION_BOUND).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "client did not consume real response",
                    )
                })?;
                record.stage = "original authenticated close_write";
                record.notify_invoked = Some(Instant::now());
                session.close_write()?;
                record.notify_returned = Some(Instant::now());
            }
            record.stage = "post-gate/close original plaintext read";
            let mut bytes = [0; 4096];
            loop {
                match session.read(&mut bytes) {
                    Ok(0) => {
                        record.exit = Some(PeerExit::Eof);
                        break;
                    }
                    Ok(n) => {
                        record.plaintext += n;
                        if record.plaintext > 65536 {
                            return Err(io::Error::other("unexpected plaintext overflow"));
                        }
                    }
                    Err(error) => {
                        record.exit = Some(io_exit(&error));
                        break;
                    }
                }
            }
            Ok(())
        })();
        if let Err(error) = operation {
            record.exit = Some(io_exit(&error));
        }
        // The authenticated handoff was consumed and dropped by operation.
        record.finished = Some(Instant::now());
        record
    })
}
async fn quiescent(
    registry: &NativeH2ParentRegistry,
    deadline: Instant,
) -> io::Result<NativeH2RegistryReport> {
    tokio::time::timeout_at(deadline.into(), async {
        loop {
            let report = registry.snapshot();
            if report.parent_tasks_finished == 1 && report.active_parent_tasks == 0 {
                return report;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| io::Error::other("original H2 parent future did not naturally finish"))
}
async fn run(case: Case) -> io::Result<()> {
    let positive = case == Case::AuthenticatedNotify;
    let mut target = None;
    let (close_tx, close_rx) = mpsc::sync_channel(1);
    let (address, key, verify, peer) = if case == Case::Fallback {
        let (listener, address) = listener();
        (address, public_key(), None, ordinary_peer(listener))
    } else {
        let AuthenticatedPeerSetup {
            server,
            address,
            key,
            verify,
        } = authenticated_peer_setup(case, &mut target)?;
        (
            address,
            key,
            verify,
            authenticated_peer(server, positive, close_rx),
        )
    };
    let registration = Registration::new(address);
    let recording = Arc::new(RecordingPolicy::default());
    let platform = PlatformNetwork::new(
        recording.clone(),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let connector = Arc::new(connector(
        key,
        verify.as_deref(),
        deadlines(),
        platform.clone(),
        ORDINARY_ROOT,
    ));
    let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
    let stop = CancellationToken::new();
    let pool =
        NativeH2ParentPool::new_lazy(connector, address, None, stop.clone(), registry.clone());
    let started = Instant::now();
    let deadline = started + OBSERVATION_BOUND;
    let mut receipt = None;
    let mut headers = Vec::new();
    let mut body_bytes = Vec::new();
    let outcome = tokio::time::timeout_at(
        deadline.into(),
        security_caller(
            &pool,
            positive,
            &close_tx,
            &mut receipt,
            &mut headers,
            &mut body_bytes,
        ),
    )
    .await
    .map_err(|_| io::Error::other("original caller observation bound exceeded"))
    .and_then(|r| r);
    let natural = if outcome.is_ok() {
        quiescent(&registry, deadline).await
    } else {
        Err(io::Error::other(
            "caller failed before natural join observation",
        ))
    };
    // This always joins the original registry, including a failed control.
    let shutdown = registry.shutdown().await;
    drop(pool);
    drop(stop);
    let peer = peer.join();
    let target = target.map(super::Peer::join);
    let facts = registration.probe.snapshot();
    let errors = receipt
        .as_ref()
        .map(crate::xhttp_h2_parent::H2RequestJoinReceipt::test_failures);
    let joined = receipt
        .as_ref()
        .map(crate::xhttp_h2_parent::H2RequestJoinReceipt::join_outcome);
    eprintln!(
        "NATIVE_H2_SECURITY_GATE_RAW|case={case:?}|caller={outcome:?}|natural={natural:?}|registry={shutdown:?}|facts={facts:?}|headers={headers:?}|body={body_bytes:?}|request_join={joined:?}|typed_failures={errors:?}|peer={peer:?}|observation_target={target:?}|platform={:?}|process={}",
        platform.report(),
        std::process::id()
    );
    outcome?;
    let natural = natural?;
    if let Some(result) = target {
        result?;
    }
    verify_security_owners(&natural, &shutdown)?;
    let socket = verify_gate_identity(case, address, &facts, &peer)?;
    verify_security_branch(positive, case, &shutdown, &peer, &headers, socket)?;
    assert_security_socket_transaction(&platform, &recording)?;
    drop(TcpListener::bind(address)?);
    eprintln!(
        "NATIVE_H2_SECURITY_GATE_PASS|case={case:?}|Native_caller=1|physical_socket=1|Core=0|VLESS=0|all_original_owners_joined=true"
    );
    Ok(())
}
#[tokio::test(flavor = "current_thread")]
async fn native_h2_caller_authenticated_h2_and_peer_close_notify() -> io::Result<()> {
    run(Case::AuthenticatedNotify).await
}
#[tokio::test(flavor = "current_thread")]
async fn native_h2_caller_rejects_trusted_webpki_fallback() -> io::Result<()> {
    run(Case::Fallback).await
}
#[tokio::test(flavor = "current_thread")]
async fn native_h2_caller_rejects_authenticated_http1_alpn() -> io::Result<()> {
    run(Case::Http1).await
}
#[tokio::test(flavor = "current_thread")]
async fn native_h2_caller_retains_original_tls_authentication_failure() -> io::Result<()> {
    run(Case::WrongProof).await
}

#[path = "reality_client_native_h2_retirement_tests.rs"]
mod retirement;

fn send_authenticated_h2_response(
    session: &mut weneed_reality_server_runtime::CancellationAwareAuthenticatedSession,
    record: &mut PeerRecord,
) -> io::Result<()> {
    record.stage = "real H2 preface/request";
    let mut preface = [0; 24];
    session.read_exact(&mut preface)?;
    record.plaintext += 24;
    if &preface != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
        return Err(io::Error::other("actual Native H2 preface missing"));
    }
    frame(session, 4, 0, 0, &[])?;
    session.flush()?;
    let mut selected = None;
    for _ in 0..32 {
        let (kind, flags, id, payload) = read_frame(session)?;
        record.plaintext += 9 + payload.len();
        match kind {
            4 if id == 0 => {
                if flags & 1 == 0 {
                    frame(session, 4, 1, 0, &[])?;
                    session.flush()?;
                }
            }
            8 => (),
            1 if id > 0 && id % 2 == 1 && flags & 5 == 5 => {
                record.request_headers += 1;
                record.stream = Some(id);
                selected = Some(id);
                break;
            }
            0 => {
                record.request_data += payload.len();
                return Err(io::Error::other("unexpected request DATA"));
            }
            _ => return Err(io::Error::other("unexpected pre-request H2 frame")),
        }
    }
    let id = selected.ok_or_else(|| io::Error::other("no actual request HEADERS"))?;
    // HPACK static index 8 is :status 200. Actual client h2 decodes it.
    frame(session, 1, 4, id, &[0x88])?;
    frame(session, 0, 1, id, b"pong")?;
    session.flush()?;
    record.response_flushed = Some(Instant::now());
    Ok(())
}

struct AuthenticatedPeerSetup {
    server: RealityServer,
    address: SocketAddr,
    key: [u8; 32],
    verify: Option<Vec<u8>>,
}
fn authenticated_peer_setup(
    case: Case,
    target: &mut Option<Peer<io::Result<()>>>,
) -> io::Result<AuthenticatedPeerSetup> {
    let proof = case == Case::WrongProof;
    let (target_listener, target_address) = listener();
    *target = Some(observation_peer(target_listener, proof));
    let profile = if case == Case::Http1 {
        RealityServerAlpnProfile::Http1
    } else {
        RealityServerAlpnProfile::H2
    };
    let server = RealityServer::bind_with_alpn_profile(
        &reality_plan(target_address, proof),
        target_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        profile,
    )
    .map_err(io::Error::other)?;
    let address = server.local_addr().map_err(io::Error::other)?;
    let key = server.public_key();
    let verify = if proof {
        Some(
            RealityCertificateTemplate::generate_with_mldsa65_seed(&[0x42; 32])
                .unwrap()
                .mldsa65_verify_key()
                .unwrap()
                .to_vec(),
        )
    } else {
        None
    };

    Ok(AuthenticatedPeerSetup {
        server,
        address,
        key,
        verify,
    })
}
async fn security_caller(
    pool: &NativeH2ParentPool,
    positive: bool,
    close_tx: &mpsc::SyncSender<()>,
    receipt: &mut Option<crate::xhttp_h2_parent::asynchronous::NativeH2RequestReceipt>,
    headers: &mut Vec<crate::xhttp_h2_parent::TestResponseHeaders>,
    body_bytes: &mut Vec<u8>,
) -> io::Result<bool> {
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://www.microsoft.com/native-h2_security_gate")
        .version(http::Version::HTTP_2)
        .body(())
        .unwrap();
    let staged = pool
        .stage_streaming_request(
            PacketParent::Existing,
            request,
            Duration::from_secs(2),
            H2RequestCancellation::single(CancellationToken::new()),
            None,
        )
        .await;
    match staged {
        Err(error) => {
            if positive || error != PacketPreflightFailure::Unavailable {
                return Err(io::Error::other(format!(
                    "unexpected caller result {error:?}"
                )));
            }
            Ok(false)
        }
        Ok(pending) => {
            *receipt = Some(pending.request_receipt());
            if !positive {
                return Err(io::Error::other(
                    "security negative submitted an H2 request",
                ));
            }
            let response = pending
                .wait()
                .await
                .map_err(|error| io::Error::other(format!("original H2 open: {error:?}")))?;
            *headers = receipt
                .as_ref()
                .unwrap()
                .wait_test_response_headers()
                .await?;
            let mut body = response.body;
            let mut bytes = [0; 16];
            loop {
                let n = body.read(&mut bytes).await?;
                if n == 0 {
                    break;
                }
                body_bytes.extend_from_slice(&bytes[..n]);
                if body_bytes.len() > 4 {
                    return Err(io::Error::other("response byte overflow"));
                }
            }
            if response.status != 200 || body_bytes.as_slice() != b"pong" {
                return Err(io::Error::other("original response changed"));
            }
            drop(body);
            let _ = close_tx.send(());
            Ok(true)
        }
    }
}

fn verify_security_owners(
    natural: &NativeH2RegistryReport,
    shutdown: &NativeH2RegistryReport,
) -> io::Result<()> {
    if natural.parent_tasks_finished != 1
        || natural.active_parent_tasks != 0
        || !shutdown.is_quiescent()
        || shutdown.parent_tasks_started != 1
        || shutdown.parent_tasks_joined != 1
        || shutdown.parent_panics != 0
        || shutdown.request_panics != 0
        || shutdown.parent_tasks_cancelled_joined != 0
        || shutdown.expected_connection_aborts != 0
    {
        return Err(io::Error::other(
            "original registry owners did not join naturally",
        ));
    }
    Ok(())
}

fn verify_gate_identity<'a>(
    case: Case,
    address: SocketAddr,
    facts: &'a crate::native_h2_security_gate::Snapshot,
    peer: &PeerRecord,
) -> io::Result<&'a crate::native_h2_security_gate::SocketFact> {
    if facts.invalid
        || facts.gates.len() != 1
        || facts.sockets.len() != 1
        || facts.sockets[0].dropped.is_none()
    {
        return Err(io::Error::other("original gate/socket proof missing"));
    }
    let gate = &facts.gates[0];
    let socket = &facts.sockets[0];
    let branch = match case {
        Case::AuthenticatedNotify => Branch::AuthenticatedAccepted,
        Case::Fallback => Branch::FallbackRejected,
        Case::Http1 => Branch::AuthenticatedAlpnRejected,
        Case::WrongProof => Branch::ConnectorTlsRejected,
    };
    if socket.peer != address
        || socket.local.port() == 0
        || gate.at < socket.created
        || if case == Case::WrongProof {
            socket.dropped.unwrap() > gate.at
        } else {
            gate.at > socket.dropped.unwrap()
        }
    {
        return Err(io::Error::other(
            "gate fact lost original socket identity/drop ordering",
        ));
    }
    if case == Case::Fallback && peer.socket_peer != Some(socket.local) {
        return Err(io::Error::other(
            "ordinary peer does not match original client socket",
        ));
    }
    if gate.branch != branch {
        return Err(io::Error::other("actual caller gate branch changed"));
    }
    if case == Case::WrongProof {
        if !gate.invalid_certificate {
            return Err(io::Error::other("original TLS certificate failure missing"));
        }
    } else {
        let expected = if case == Case::Fallback {
            RealityCertificateVerification::WebPkiFallback
        } else {
            RealityCertificateVerification::RealityAuthenticated
        };
        let alpn = if case == Case::Http1 {
            &b"http/1.1"[..]
        } else {
            &b"h2"[..]
        };
        if gate.verification != Some(expected) || !gate.tls13 || gate.alpn.as_deref() != Some(alpn)
        {
            return Err(io::Error::other(
                "actual TLS trust/version/ALPN differs from gate",
            ));
        }
    }
    Ok(socket)
}

fn verify_security_branch(
    positive: bool,
    case: Case,
    shutdown: &NativeH2RegistryReport,
    peer: &PeerRecord,
    headers: &[crate::xhttp_h2_parent::TestResponseHeaders],
    socket: &crate::native_h2_security_gate::SocketFact,
) -> io::Result<()> {
    if positive {
        if shutdown.h2_connections != 1
            || shutdown.streams_opened != 1
            || shutdown.reality_authenticated_connections != 1
            || shutdown.request_tasks_started != 1
            || shutdown.connection_tasks_started != 1
            || shutdown.connection_errors != 0
            || peer.request_headers != 1
            || peer.request_data != 0
            || headers.len() != 1
            || headers[0].stream_id != peer.stream.unwrap()
            || socket.plaintext_queued < 24
        {
            return Err(io::Error::other(
                "positive caller/peer request identity mismatch",
            ));
        }
        let notify = socket
            .peer_close_notify
            .ok_or_else(|| io::Error::other("original IoState did not observe close_notify"))?;
        let eof = socket
            .plaintext_eof
            .ok_or_else(|| io::Error::other("original TLS plaintext EOF missing"))?;
        if !peer.handshake_completed
            || peer.notify_invoked.is_none_or(|at| at > notify)
            || peer.notify_returned.is_none()
            || notify > eof
            || eof > socket.dropped.unwrap()
            || socket.transport_eof_return.is_some()
            || !peer_closed(peer.exit.as_ref(), false)
        {
            return Err(io::Error::other(
                "close_notify/EOF/socket ownership order changed",
            ));
        }
    } else {
        if shutdown.h2_connections != 0
            || shutdown.streams_opened != 0
            || shutdown.request_tasks_started != 0
            || shutdown.connection_tasks_started != 0
            || socket.plaintext_write_calls != 0
            || socket.plaintext_queued != 0
            || peer.plaintext != 0
            || !peer_closed(peer.exit.as_ref(), case == Case::WrongProof)
        {
            return Err(io::Error::other(
                "negative emitted application bytes or peer did not observe original close",
            ));
        }
        let authenticated = u64::from(case == Case::Http1);
        if shutdown.reality_authenticated_connections != authenticated {
            return Err(io::Error::other(
                "original authenticated counter differs from rejected branch",
            ));
        }
    }
    Ok(())
}

fn assert_security_socket_transaction(
    platform: &PlatformNetwork,
    recording: &RecordingPolicy,
) -> io::Result<()> {
    let report = platform.report();
    if report.sockets_created() != 1
        || report.connects_started() != 1
        || report.connects_completed() != 1
        || report.failures() != 0
        || recording.descriptors.lock().unwrap().len() != 1
    {
        return Err(io::Error::other("physical socket transaction changed"));
    }
    Ok(())
}

#[path = "reality_client_native_h2_server_close_tests.rs"]
mod server_close_tests;
