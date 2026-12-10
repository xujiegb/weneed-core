// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real native-client Packet faults through the unchanged default H1 server.

use std::sync::Mutex;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::task::JoinSet;
use weneed_transport_core::{PACKET_ACK_HEADER_NAME, PacketAckCapability};

use super::*;

#[cfg(feature = "experimental-h1-async-socks")]
#[path = "core_host_native_ack_hold_tests.rs"]
mod core_downlink_eof;
#[cfg(feature = "experimental-h1-async-socks")]
#[path = "core_host_native_recovery_tests.rs"]
mod core_socks;
#[cfg(feature = "experimental-h1-async-socks")]
#[path = "core_host_socks_close_gate_tests.rs"]
mod core_socks_close_gate;

#[path = "vless_xhttp_async_fenced_tests.rs"]
mod fenced;
#[path = "vless_xhttp_async_ownership_tests.rs"]
mod owned_shutdown;
#[path = "vless_xhttp_async_reliable_recovery_tests.rs"]
mod reliable_recovery;
use crate::xhttp_h1_codec::{
    H1BodyFraming, H1ChunkDecoder, H1HeadDecode, decode_h1_request_head, decode_h1_response_head,
};

const MAX_PROXY_CONNECTIONS: usize = 8;
const MAX_POST_RECORDS: usize = 8;
const RECOVERY_PAYLOAD_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FaultCase {
    DropResponse,
    #[cfg(feature = "experimental-h1-async-socks")]
    HoldResponse,
    WrongAck,
    MissingAck,
    DropWrite,
    CancelWrite,
    TimeoutResponse,
}

impl FaultCase {
    fn succeeds(self) -> bool {
        #[cfg(feature = "experimental-h1-async-socks")]
        if matches!(self, Self::HoldResponse) {
            return true;
        }
        matches!(
            self,
            Self::DropResponse | Self::TimeoutResponse | Self::MissingAck
        )
    }

    fn retries(self) -> bool {
        matches!(self, Self::DropResponse | Self::TimeoutResponse)
    }

    fn releases_late(self) -> bool {
        matches!(
            self,
            Self::DropWrite | Self::CancelWrite | Self::TimeoutResponse
        )
    }
}

#[derive(Clone)]
struct PostRecord {
    connection: u64,
    session: String,
    sequence: u64,
    head: Vec<u8>,
    payload: Vec<u8>,
    upstream_status: Option<u16>,
    upstream_acks: Vec<Vec<u8>>,
}

#[derive(Clone, Default)]
struct ProxyReport {
    accepted: usize,
    completed: usize,
    expected_disconnects: Vec<String>,
    errors: Vec<String>,
    posts: Vec<PostRecord>,
    faults: usize,
    late_ack_releases: usize,
}

struct ProxyShared {
    case: FaultCase,
    #[cfg(feature = "experimental-h1-async-socks")]
    held_at: Arc<std::sync::OnceLock<Instant>>,
    #[cfg(feature = "experimental-h1-async-socks")]
    close_requests: Arc<AtomicUsize>,
    report: Mutex<ProxyReport>,
    fault_ready: Mutex<Option<oneshot::Sender<()>>>,
    fault_release: Mutex<Option<oneshot::Receiver<()>>>,
}

struct FaultControl {
    ready: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
    #[cfg(feature = "experimental-h1-async-socks")]
    held_at: Arc<std::sync::OnceLock<Instant>>,
    #[cfg(feature = "experimental-h1-async-socks")]
    close_requests: Arc<AtomicUsize>,
}

struct FaultProxy {
    stop: CancellationToken,
    worker: Option<tokio::task::JoinHandle<ProxyReport>>,
}

impl FaultProxy {
    fn start(
        listener: tokio::net::TcpListener,
        upstream: SocketAddr,
        case: FaultCase,
    ) -> (Self, FaultControl) {
        let (ready_tx, ready) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        #[cfg(feature = "experimental-h1-async-socks")]
        let held_at = Arc::new(std::sync::OnceLock::new());
        #[cfg(feature = "experimental-h1-async-socks")]
        let close_requests = Arc::new(AtomicUsize::new(0));
        let shared = Arc::new(ProxyShared {
            case,
            #[cfg(feature = "experimental-h1-async-socks")]
            held_at: Arc::clone(&held_at),
            #[cfg(feature = "experimental-h1-async-socks")]
            close_requests: Arc::clone(&close_requests),
            report: Mutex::new(ProxyReport::default()),
            fault_ready: Mutex::new(Some(ready_tx)),
            fault_release: Mutex::new(Some(release_rx)),
        });
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let worker = tokio::spawn(async move {
            let mut workers = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    () = worker_stop.cancelled() => break,
                    Some(result) = workers.join_next(), if !workers.is_empty() => {
                        record_proxy_completion(&shared, result);
                    }
                    accepted = listener.accept() => {
                        let (stream, _) = match accepted {
                            Ok(accepted) => accepted,
                            Err(error) => {
                                shared.report.lock().unwrap().errors.push(error.to_string());
                                break;
                            }
                        };
                        if workers.len() >= MAX_PROXY_CONNECTIONS
                            || shared.report.lock().unwrap().accepted >= MAX_PROXY_CONNECTIONS {
                            shared.report.lock().unwrap().errors.push("proxy connection bound exceeded".to_owned());
                            break;
                        }
                        let connection = {
                            let mut report = shared.report.lock().unwrap();
                            report.accepted += 1;
                            report.accepted as u64
                        };
                        let shared = Arc::clone(&shared);
                        let stop = worker_stop.clone();
                        workers.spawn(async move {
                            tokio::select! {
                                biased;
                                () = stop.cancelled() => Ok(()),
                                result = proxy_connection(stream, upstream, connection, shared) => result,
                            }
                        });
                    }
                }
            }
            worker_stop.cancel();
            while let Some(result) = workers.join_next().await {
                record_proxy_completion(&shared, result);
            }
            shared.report.lock().unwrap().clone()
        });
        (
            Self {
                stop,
                worker: Some(worker),
            },
            FaultControl {
                ready,
                release,
                #[cfg(feature = "experimental-h1-async-socks")]
                held_at,
                #[cfg(feature = "experimental-h1-async-socks")]
                close_requests,
            },
        )
    }

    async fn finish(mut self) -> io::Result<ProxyReport> {
        self.stop.cancel();
        let mut worker = self
            .worker
            .take()
            .ok_or_else(|| failure("proxy already joined"))?;
        match tokio::time::timeout(BUDGET, &mut worker).await {
            Ok(result) => result.map_err(failure),
            Err(error) => {
                worker.abort();
                let _ = worker.await;
                Err(failure(format!("proxy join: {error}")))
            }
        }
    }
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            // Dropping the supervisor also drops its JoinSet, aborting only
            // this fixture's children on a panic/error cleanup path.
            worker.abort();
        }
    }
}

fn record_proxy_completion(
    shared: &ProxyShared,
    result: Result<io::Result<()>, tokio::task::JoinError>,
) {
    let mut report = shared.report.lock().unwrap();
    report.completed += 1;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error))
            if matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
            ) =>
        {
            report.expected_disconnects.push(error.to_string());
        }
        Ok(Err(error)) => report.errors.push(error.to_string()),
        Err(error) => report.errors.push(error.to_string()),
    }
}

async fn raw_head(reader: &mut BufReader<tokio::net::TcpStream>) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        require(
            bytes.len() < H1CodecLimits::default().max_head_bytes(),
            "proxy head bound exceeded",
        )?;
        let mut byte = [0; 1];
        if reader.read(&mut byte).await? == 0 {
            return if bytes.is_empty() {
                Ok(None)
            } else {
                Err(failure("proxy received a truncated head"))
            };
        }
        bytes.push(byte[0]);
    }
    Ok(Some(bytes))
}

async fn proxy_response_body(
    source: &mut BufReader<tokio::net::TcpStream>,
    target: &mut tokio::net::TcpStream,
    framing: H1BodyFraming,
) -> io::Result<bool> {
    let mut wire = [0_u8; 4096];
    match framing {
        H1BodyFraming::None => {}
        H1BodyFraming::ContentLength(mut remaining) => {
            require(
                remaining <= H1CodecLimits::default().max_body_bytes(),
                "proxy response bound exceeded",
            )?;
            while remaining != 0 {
                let count = remaining.min(wire.len());
                source.read_exact(&mut wire[..count]).await?;
                target.write_all(&wire[..count]).await?;
                remaining -= count;
            }
        }
        H1BodyFraming::Chunked => {
            let mut decoder = H1ChunkDecoder::new_streaming(H1CodecLimits::default());
            let mut payload = Vec::new();
            while !decoder.is_complete() {
                let available = source.fill_buf().await?;
                require(!available.is_empty(), "proxy framed response ended early")?;
                let progress = decoder.decode(available, &mut payload).map_err(failure)?;
                let consumed = progress.consumed();
                require(consumed > 0, "proxy chunk decoder made no progress")?;
                target.write_all(&available[..consumed]).await?;
                source.consume(consumed);
                payload.clear();
            }
        }
        H1BodyFraming::CloseDelimited => {
            tokio::io::copy(source, target).await?;
            target.shutdown().await?;
            return Ok(false);
        }
    }
    target.flush().await?;
    Ok(true)
}

fn rewrite_ack(head: &[u8], missing: bool) -> Vec<u8> {
    let mut rewritten = Vec::with_capacity(head.len());
    for line in head.split_inclusive(|byte| *byte == b'\n') {
        if line
            .iter()
            .position(|byte| *byte == b':')
            .is_some_and(|colon| {
                line[..colon].eq_ignore_ascii_case(PACKET_ACK_HEADER_NAME.as_bytes())
            })
        {
            if !missing {
                rewritten.extend_from_slice(
                    format!("{PACKET_ACK_HEADER_NAME}: not-an-exact-sequence\r\n").as_bytes(),
                );
            }
        } else {
            rewritten.extend_from_slice(line);
        }
    }
    rewritten
}

#[allow(clippy::too_many_lines, reason = "mock recovery proxy handler drives HTTP parsing, fault-case branching, and replay accounting in one state machine")] // Keep the finite request fault, original forwarding and acknowledgement gates in one ordered fixture.
async fn proxy_connection(
    client: tokio::net::TcpStream,
    upstream: SocketAddr,
    connection: u64,
    shared: Arc<ProxyShared>,
) -> io::Result<()> {
    let mut client = BufReader::new(client);
    let mut server = BufReader::new(tokio::net::TcpStream::connect(upstream).await?);
    while let Some(request_wire) = raw_head(&mut client).await? {
        let H1HeadDecode::Complete { head, consumed } =
            decode_h1_request_head(&request_wire, H1CodecLimits::default()).map_err(failure)?
        else {
            return Err(failure("complete proxy request did not decode"));
        };
        require(
            consumed == request_wire.len(),
            "proxy request included trailing bytes",
        )?;
        #[cfg(feature = "experimental-h1-async-socks")]
        if head.method() == "GET"
            && head.headers().iter().any(|header| {
                header.name().eq_ignore_ascii_case(
                    weneed_transport_core::downlink::RELIABLE_DOWNLINK_CLOSE_HEADER_NAME,
                )
            })
        {
            shared.close_requests.fetch_add(1, Ordering::SeqCst);
        }
        let length = match head.framing() {
            H1BodyFraming::None => 0,
            H1BodyFraming::ContentLength(length) => length,
            _ => return Err(failure("fixture request used an unexpected body framing")),
        };
        require(
            length <= 131_072,
            "proxy request exceeded existing fixture packet cap",
        )?;
        let mut payload = vec![0; length];
        client.read_exact(&mut payload).await?;
        let post = if head.method() == "POST" {
            let path = head.target().split('?').next().unwrap_or_default();
            let (prefix, sequence) = path
                .rsplit_once('/')
                .ok_or_else(|| failure("POST sequence was absent"))?;
            let sequence = sequence.parse::<u64>().map_err(failure)?;
            let session = prefix
                .rsplit('/')
                .next()
                .ok_or_else(|| failure("POST session was absent"))?;
            let mut report = shared.report.lock().unwrap();
            require(
                report.posts.len() < MAX_POST_RECORDS,
                "proxy POST record bound exceeded",
            )?;
            let index = report.posts.len();
            report.posts.push(PostRecord {
                connection,
                session: session.to_owned(),
                sequence,
                head: request_wire.clone(),
                payload: payload.clone(),
                upstream_status: None,
                upstream_acks: Vec::new(),
            });
            Some((index, sequence))
        } else {
            None
        };
        server.get_mut().write_all(&request_wire).await?;
        server.get_mut().write_all(&payload).await?;
        server.get_mut().flush().await?;
        let response_wire = raw_head(&mut server)
            .await?
            .ok_or_else(|| failure("upstream response head was absent"))?;
        let H1HeadDecode::Complete {
            head: response,
            consumed,
        } = decode_h1_response_head(&response_wire, head.method(), H1CodecLimits::default())
            .map_err(failure)?
        else {
            return Err(failure("complete proxy response did not decode"));
        };
        require(
            consumed == response_wire.len(),
            "proxy response head included trailing bytes",
        )?;
        let inject = if let Some((index, sequence)) = post {
            let acks = response
                .headers()
                .iter()
                .filter(|header| header.name().eq_ignore_ascii_case(PACKET_ACK_HEADER_NAME))
                .map(|header| header.value().to_vec())
                .collect::<Vec<_>>();
            let mut report = shared.report.lock().unwrap();
            report.posts[index].upstream_status = Some(response.status());
            report.posts[index].upstream_acks = acks.clone();
            require(
                response.status() == 200 && acks == [sequence.to_string().into_bytes()],
                "default server did not provide its real exact Packet ACK",
            )?;
            let inject = sequence == 1 && report.faults == 0;
            if inject {
                report.faults += 1;
            }
            inject
        } else {
            false
        };
        let forwarded = if inject {
            require(
                matches!(
                    response.framing(),
                    H1BodyFraming::None | H1BodyFraming::ContentLength(0)
                ),
                "faulted Packet response unexpectedly had a body",
            )?;
            let ready = shared
                .fault_ready
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| failure("fault readiness was already consumed"))?;
            let release = shared
                .fault_release
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| failure("fault release was already consumed"))?;
            #[cfg(feature = "experimental-h1-async-socks")]
            shared.held_at.get_or_init(Instant::now);
            ready
                .send(())
                .map_err(|()| failure("fault caller disappeared"))?;
            release.await.map_err(failure)?;
            match shared.case {
                FaultCase::DropResponse => return Ok(()),
                #[cfg(feature = "experimental-h1-async-socks")]
                FaultCase::HoldResponse => response_wire,
                FaultCase::WrongAck => rewrite_ack(&response_wire, false),
                FaultCase::MissingAck => rewrite_ack(&response_wire, true),
                FaultCase::DropWrite | FaultCase::CancelWrite | FaultCase::TimeoutResponse => {
                    shared.report.lock().unwrap().late_ack_releases += 1;
                    response_wire
                }
            }
        } else {
            response_wire
        };
        client.get_mut().write_all(&forwarded).await?;
        client.get_mut().flush().await?;
        if !proxy_response_body(&mut server, client.get_mut(), response.framing()).await?
            || !head.keep_alive()
            || !response.keep_alive()
        {
            return Ok(());
        }
    }
    Ok(())
}

async fn recovery_target(
    listener: tokio::net::TcpListener,
    upload: &[u8],
    download: &[u8],
    observed: Arc<TargetObservation>,
    received: oneshot::Sender<()>,
    finish: oneshot::Receiver<bool>,
    expect_peer_eof: bool,
) -> io::Result<Vec<u8>> {
    let (mut socket, _) = listener.accept().await?;
    observed.connections.fetch_add(1, Ordering::SeqCst);
    let mut bytes = vec![0; upload.len()];
    socket.read_exact(&mut bytes).await?;
    observed.received.store(bytes.len(), Ordering::SeqCst);
    received
        .send(())
        .map_err(|()| failure("target receipt caller disappeared"))?;
    if finish.await.map_err(failure)? {
        socket.write_all(download).await?;
        socket.flush().await?;
        socket.shutdown().await?;
    }
    if expect_peer_eof {
        let mut extra = [0; 1];
        require(
            socket.read(&mut extra).await? == 0,
            "R4 or caller replay delivered duplicate target bytes",
        )?;
    }
    // Whole caller-token cancellation also withdraws Close authority. That
    // case explicitly closes the target fixture after its exact receipt;
    // it does not claim a remotely signalled EOF/Close result.
    drop(socket);
    require(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err(),
        "fault recovery redialled the target",
    )?;
    Ok(bytes)
}

#[derive(Debug)]
struct RecoveryClientOutcome {
    progress: VlessPayloadProgress,
    packets: VlessXhttpH1AsyncPacketCounters,
    received: Vec<u8>,
    write_failure: Option<VlessPayloadWriteFailure>,
    replay_rejected: bool,
}

#[allow(clippy::too_many_arguments, reason = "test helper threads explicit recovery barriers, endpoint handles, and case parameters")]
async fn recovery_client(
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    target: SocketAddr,
    upload: &[u8],
    download: &[u8],
    case: FaultCase,
    request: &CancellationToken,
    fault: FaultControl,
    target_received: oneshot::Receiver<()>,
    target_finish: oneshot::Sender<bool>,
) -> io::Result<RecoveryClientOutcome> {
    let destination =
        weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port());
    let (mut reader, mut writer) = endpoint
        .establish(&destination, Instant::now() + BUDGET, request)
        .await
        .map_err(failure)?
        .into_parts();
    let work = async {
        let mut writing = Box::pin(writer.write(upload));
        tokio::select! {
            result = &mut writing => return Err(failure(format!("write bypassed the armed fault: {result:?}"))),
            ready = fault.ready => ready.map_err(failure)?,
        }
        target_received.await.map_err(failure)?;
        let mut write_failure = None;
        let replay_rejected;
        if matches!(case, FaultCase::DropWrite | FaultCase::CancelWrite) {
            if case == FaultCase::CancelWrite {
                request.cancel();
                let error = writing.await.expect_err("cancelled committed write succeeded");
                write_failure = error.get_ref().and_then(|error| error.downcast_ref::<VlessPayloadWriteFailure>()).copied();
                require(write_failure.is_some_and(|error| error.disposition() == VlessPayloadDisposition::Uncertain), "cancelled submitted write lost its Uncertain disposition")?;
            } else {
                drop(writing);
            }
            require(writer.progress().uncertain() == upload.len(), "abandoned committed write did not retain Uncertain bytes")?;
            let before = writer.packet_counters().attempts;
            replay_rejected = writer.write(b"must-not-be-replayed").await.is_err();
            require(replay_rejected && writer.packet_counters().attempts == before, "abandoned write submitted another Packet operation")?;
            fault.release.send(()).map_err(|()| failure("late ACK gate disappeared"))?;
        } else if case == FaultCase::TimeoutResponse {
            // The proxy holds a real, already-ACKed response until the native
            // request's unchanged fifteen-second ACK deadline forces R4. The
            // second parent is served normally while this one remains held.
            let result = writing.await;
            fault.release.send(()).map_err(|()| failure("timed-out ACK gate disappeared"))?;
            require(result? == upload.len(), "timed-out response did not recover through R4")?;
            replay_rejected = false;
        } else {
            fault.release.send(()).map_err(|()| failure("fault gate disappeared"))?;
            let result = writing.await;
            if case.succeeds() {
                require(result? == upload.len(), "successful Packet write accepted the wrong range")?;
                replay_rejected = false;
            } else {
                let error = result.err().ok_or_else(|| failure("wrong Packet ACK was accepted"))?;
                write_failure = error.get_ref().and_then(|error| error.downcast_ref::<VlessPayloadWriteFailure>()).copied();
                require(write_failure.is_some_and(|error| error.disposition() == VlessPayloadDisposition::Uncertain), "wrong ACK lost its terminal Uncertain disposition")?;
                let before = writer.packet_counters().attempts;
                replay_rejected = writer.write(b"must-not-be-replayed").await.is_err();
                require(replay_rejected && writer.packet_counters().attempts == before, "failed write submitted an outer replay")?;
            }
        }
        target_finish.send(case.succeeds()).map_err(|_| failure("target finish gate disappeared"))?;
        let mut received = Vec::new();
        if case.succeeds() {
            received.resize(download.len(), 0);
            read_exact_native(&mut reader, &mut received).await?;
            require(reader.read(&mut [0; 1]).await? == 0, "fault case did not reach target EOF")?;
        }
        Ok(RecoveryClientOutcome {
            progress: writer.progress(), packets: writer.packet_counters(), received,
            write_failure, replay_rejected,
        })
    }.await;
    if work.is_err() {
        writer.abort();
    }
    let close = writer.close_write().await;
    let outcome = work?;
    close?;
    Ok(outcome)
}

#[allow(clippy::too_many_lines, reason = "end-to-end recovery fault-case runner coordinates target, mock proxy, client recovery, and counter assertions sequentially")]
fn run_fault(case: FaultCase, repeat: usize) -> io::Result<()> {
    let target_listener = TcpListener::bind("127.0.0.1:0")?;
    target_listener.set_nonblocking(true)?;
    let target_address = target_listener.local_addr()?;
    let proxy_listener = TcpListener::bind("127.0.0.1:0")?;
    proxy_listener.set_nonblocking(true)?;
    let proxy_address = proxy_listener.local_addr()?;
    let budget = if case == FaultCase::TimeoutResponse {
        Duration::from_secs(25)
    } else {
        BUDGET
    };
    let server = DefaultServer::with_budget(target_address, budget)?;
    let server_address = server.address;
    let dials = Arc::clone(&server.dials);
    let observed = Arc::new(TargetObservation::default());
    let mut driver = VlessXhttpH1AsyncDriver::new(4)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &outbound(proxy_address),
        platform,
        if case == FaultCase::TimeoutResponse {
            client_policy_with_lifetime(Duration::from_secs(30))
        } else {
            client_policy()
        },
    )
    .map_err(failure)?
    .spawn_async(&driver, proxy_address)
    .map_err(failure)?;
    let upload = payload(RECOVERY_PAYLOAD_BYTES, 11 + repeat);
    let download = payload(RECOVERY_PAYLOAD_BYTES, 89 + repeat);
    let request = CancellationToken::new();
    let (client, target, endpoint_report, proxy) = driver.block_on(async {
        let target_listener = tokio::net::TcpListener::from_std(target_listener)?;
        let proxy_listener = tokio::net::TcpListener::from_std(proxy_listener)?;
        let (proxy, fault) = FaultProxy::start(proxy_listener, server_address, case);
        let (received_tx, received) = oneshot::channel();
        let (target_finish, target_finishing) = oneshot::channel();
        let (client, target) = tokio::join!(
            tokio::time::timeout(
                budget,
                recovery_client(
                    &endpoint,
                    target_address,
                    &upload,
                    &download,
                    case,
                    &request,
                    fault,
                    received,
                    target_finish,
                )
            ),
            tokio::time::timeout(
                budget,
                recovery_target(
                    target_listener,
                    &upload,
                    &download,
                    Arc::clone(&observed),
                    received_tx,
                    target_finishing,
                    case != FaultCase::CancelWrite,
                )
            ),
        );
        let client = client.map_err(failure).and_then(std::convert::identity);
        let target = target.map_err(failure).and_then(std::convert::identity);
        if client.is_err() || target.is_err() {
            request.cancel();
        }
        let endpoint_report = endpoint.shutdown().await;
        let proxy = proxy.finish().await;
        Ok::<_, io::Error>((client, target, endpoint_report, proxy))
    })?;
    let counters = endpoint.counters();
    let capability = endpoint.xmux_status().map_err(failure)?.peer_capability();
    drop(endpoint);
    let driver_report = driver.shutdown();
    let server_report = server.finish();
    let client_observation = client.as_ref().map(|client| {
        (
            observation(&client.received),
            client.progress,
            client.packets,
            client.write_failure,
            client.replay_rejected,
        )
    });
    let post_observations = proxy.as_ref().map(|proxy| {
        proxy
            .posts
            .iter()
            .map(|post| {
                (
                    post.connection,
                    post.session.clone(),
                    post.sequence,
                    observation(&post.payload),
                    post.head.len(),
                    post.upstream_status,
                    post.upstream_acks.clone(),
                )
            })
            .collect::<Vec<_>>()
    });
    eprintln!(
        "H1_NATIVE_PACKET_FAULT case={case:?} repeat={repeat} client={client_observation:?} target={:?} target_connections={} dials={} counters={counters:?} capability={capability:?} posts={post_observations:?} proxy={:?} endpoint={endpoint_report:?} driver={driver_report:?} server={server_report:?}",
        target.as_ref().map(|bytes| observation(bytes)),
        observed.connections.load(Ordering::SeqCst),
        dials.load(Ordering::SeqCst),
        proxy.as_ref().map(|proxy| (
            proxy.accepted,
            proxy.completed,
            proxy.faults,
            proxy.late_ack_releases,
            &proxy.expected_disconnects,
            &proxy.errors
        )),
    );
    // Keep every original outcome until all native, proxy and default-server
    // owners have joined; negative application outcomes are never erased.
    let client = client?;
    let target = target?;
    let proxy = proxy?;
    let driver_report = driver_report?;
    let server_report = server_report?;
    require(target == upload, "real target payload changed")?;
    require(
        observed.connections.load(Ordering::SeqCst) == 1 && dials.load(Ordering::SeqCst) == 1,
        "native fault created another logical target connection",
    )?;
    require(
        proxy.errors.is_empty() && proxy.accepted == proxy.completed && proxy.faults == 1,
        "proxy owners or fault counts did not close exactly",
    )?;
    let initial = proxy
        .posts
        .iter()
        .filter(|post| post.sequence == 0)
        .collect::<Vec<_>>();
    let business = proxy
        .posts
        .iter()
        .filter(|post| post.sequence == 1)
        .collect::<Vec<_>>();
    require(
        initial.len() == 1,
        "VLESS request was submitted more than once",
    )?;
    let expected_business = if case.retries() { 2 } else { 1 };
    require(
        business.len() == expected_business && proxy.posts.len() == expected_business + 1,
        "Packet fault caused an extra sequence or outer replay",
    )?;
    require(
        business
            .iter()
            .all(|post| post.session == initial[0].session && post.payload == upload),
        "Packet retry changed session or payload",
    )?;
    if case.retries() {
        require(
            business[0].connection != business[1].connection,
            "R4 did not obtain a new physical TCP parent",
        )?;
        require(
            business[0].head == business[1].head,
            "R4 rebuilt different immutable request bytes",
        )?;
        require(
            counters.packet_attempts == 3
                && counters.packet_retries == 1
                && counters.packet_exact_acked == 2,
            "response-loss R4 counters did not match wire attempts",
        )?;
    } else {
        require(
            counters.packet_attempts == 2 && counters.packet_retries == 0,
            "terminal or missing ACK was retried",
        )?;
    }
    if case.succeeds() {
        require(
            client.received == download,
            "faulted native download changed",
        )?;
        require(
            client.progress.submitted() == upload.len() && client.progress.uncertain() == 0,
            "successful write lost submission boundary",
        )?;
        require(
            counters.packet_failures == 0,
            "successful fault resolution retained a failed operation",
        )?;
    } else {
        require(
            client.received.is_empty() && client.replay_rejected,
            "terminal write permitted subsequent delivery or replay",
        )?;
        require(
            client.progress.submitted() == 0
                && client.progress.acknowledged() == 0
                && client.progress.uncertain() == upload.len(),
            "terminal submitted write lost exact Uncertain range",
        )?;
        require(
            counters.packet_failures == 1 && counters.packet_exact_acked == 1,
            "terminal Packet outcome overwrote or lost the initial exact ACK",
        )?;
    }
    if case == FaultCase::MissingAck {
        require(
            counters.packet_unconfirmed == 1
                && client.progress.acknowledged() == 0
                && capability == PacketAckCapability::LegacyOrMixed,
            "missing ACK was promoted to exact confirmation or retained unsafe retry capability",
        )?;
    } else {
        require(
            counters.packet_unconfirmed == 0,
            "unexpected legacy delivery occurred",
        )?;
    }
    if case.retries() {
        require(
            client.progress.acknowledged() == upload.len(),
            "successful R4 did not confirm application bytes",
        )?;
    }
    require(
        proxy.late_ack_releases == usize::from(case.releases_late()),
        "late ACK release did not match the armed cancellation/timeout fault",
    )?;
    require(
        counters.packet_active == 0,
        "native packet owner survived cleanup",
    )?;
    require(
        endpoint_report.connections_remaining == 0
            && endpoint_report.requests_remaining == 0
            && endpoint_report.sessions_remaining == 0
            && endpoint_report.close_errors == 0,
        "native endpoint fault cleanup retained owners or Close errors",
    )?;
    let final_snapshot = driver_report.snapshot;
    require(
        final_snapshot.worker_threads == 0
            && final_snapshot.tasks == 0
            && final_snapshot.sessions == 0
            && final_snapshot.timer_subscriptions == 0
            && !final_snapshot.timer_helper_alive
            && final_snapshot.cleanup_panics == 0
            && final_snapshot.cleanup_failures == 0
            && final_snapshot.tasks_started == final_snapshot.tasks_finished,
        "native driver fault cleanup did not join every owner",
    )?;
    let application = server_report.application.map_err(failure)?;
    require(
        application == XhttpVlessApplicationTermination::EndOfStream
            || (!case.succeeds() && application == XhttpVlessApplicationTermination::Cancelled),
        "default server returned an unexpected application termination",
    )?;
    let shutdown = server_report.shutdown.map_err(failure)?;
    let transport = shutdown.transport();
    let snapshot = transport.snapshot();
    require(
        shutdown.live_sessions() == 0
            && snapshot.live_connections() == 0
            && snapshot.live_requests() == 0
            && snapshot.live_workers() == 0
            && !transport.drain_timed_out(),
        "default server retained owners after Packet fault",
    )?;
    drop(TcpListener::bind(proxy_address)?);
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(())
}

#[test]
fn native_product_lost_http_response_retries_same_packet_on_fresh_parent_once() {
    for repeat in 0..REPEATS {
        run_fault(FaultCase::DropResponse, repeat).unwrap();
    }
}

#[test]
fn native_product_wrong_packet_ack_is_uncertain_terminal_without_outer_replay() {
    for repeat in 0..REPEATS {
        run_fault(FaultCase::WrongAck, repeat).unwrap();
    }
}

#[test]
fn native_product_missing_packet_ack_remains_unconfirmed_without_retry() {
    for repeat in 0..REPEATS {
        run_fault(FaultCase::MissingAck, repeat).unwrap();
    }
}

#[test]
fn native_product_dropped_submitted_write_keeps_uncertain_and_ignores_late_ack() {
    for repeat in 0..REPEATS {
        run_fault(FaultCase::DropWrite, repeat).unwrap();
    }
}

#[test]
fn native_product_cancelled_submitted_write_keeps_uncertain_and_ignores_late_ack() {
    for repeat in 0..REPEATS {
        run_fault(FaultCase::CancelWrite, repeat).unwrap();
    }
}

#[test]
fn native_product_response_timeout_retries_same_packet_once_without_duplicate_target_data() {
    for repeat in 0..REPEATS {
        run_fault(FaultCase::TimeoutResponse, repeat).unwrap();
    }
}

fn unsupported_outbound(
    address: SocketAddr,
    domain_server: bool,
) -> weneed_config_adapter::OutboundHandlerPlan {
    let server = if domain_server {
        "example.com".to_owned()
    } else {
        address.ip().to_string()
    };
    let flow = if domain_server {
        ""
    } else {
        ",\"flow\":\"xtls-rprx-vision\""
    };
    parse_outbound_handler_json(&format!(
        r#"{{"protocol":"vless","settings":{{"address":"{server}","port":{},"id":"{UUID}","encryption":"none"{flow}}},"streamSettings":{{"network":"xhttp","security":"none","xhttpSettings":{{"mode":"packet-up","host":"example.com","path":"/xhttp/"}}}}}}"#,
        address.port(),
    )).unwrap()
}

#[allow(clippy::too_many_lines, reason = "end-to-end rejected-initial-shapes test verifies malformed response handling across variants sequentially")] // Preserve the rejected-shape setup, cancellation, ownership observations and real joins together.
fn run_rejected_initial_shapes() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let mut driver = VlessXhttpH1AsyncDriver::new(2)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &outbound(address),
        platform.clone(),
        client_policy(),
    )
    .map_err(failure)?
    .spawn_async(&driver, address)
    .map_err(failure)?;
    let (precancelled, expired, domain_target, udp_target, endpoint_report) =
        driver.block_on(async {
            let destination = weneed_routing_core::Destination::new(
                Network::Tcp,
                Host::Ip(address.ip()),
                address.port(),
            );
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let precancelled = endpoint
                .begin(&destination, Instant::now() + BUDGET, &cancelled)
                .await;
            let expired = endpoint
                .begin(
                    &destination,
                    Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
                    &CancellationToken::new(),
                )
                .await;
            let domain = weneed_routing_core::Destination::new(
                Network::Tcp,
                Host::Domain(DomainName::new("target.example").map_err(failure)?),
                443,
            );
            let domain_target = endpoint
                .begin(&domain, Instant::now() + BUDGET, &CancellationToken::new())
                .await;
            let udp = weneed_routing_core::Destination::new(
                Network::Udp,
                Host::Ip(address.ip()),
                address.port(),
            );
            let udp_target = endpoint
                .begin(&udp, Instant::now() + BUDGET, &CancellationToken::new())
                .await;
            let report = endpoint.shutdown().await;
            Ok::<_, io::Error>((precancelled, expired, domain_target, udp_target, report))
        })?;
    let rejected_builds = [true, false].map(|domain_server| {
        VlessXhttpH1ClientEndpointPlan::from_outbound(
            &unsupported_outbound(address, domain_server),
            platform.clone(),
            client_policy(),
        )
        .and_then(|plan| plan.spawn_async(&driver, address))
        .is_err()
    });
    let counters = endpoint.counters();
    drop(endpoint);
    let driver_report = driver.shutdown()?;
    eprintln!(
        "H1_NATIVE_REJECTED_INITIAL precancel={:?} expired={:?} domain={:?} udp={:?} builds={rejected_builds:?} platform={:?} counters={counters:?} endpoint={endpoint_report:?} driver={driver_report:?}",
        precancelled.as_ref().err(),
        expired.as_ref().err(),
        domain_target.as_ref().err(),
        udp_target.as_ref().err(),
        platform.report()
    );
    require(
        matches!(precancelled, Err(VlessXhttpClientSessionError::Cancelled)),
        "pre-cancelled native establishment proceeded",
    )?;
    require(
        matches!(expired, Err(VlessXhttpClientSessionError::DeadlineExceeded)),
        "expired native establishment proceeded",
    )?;
    require(
        domain_target.is_err() && udp_target.is_err() && rejected_builds == [true, true],
        "unsupported native shape silently used another path",
    )?;
    require(
        platform.report().sockets_created() == 0
            && platform.report().connects_started() == 0
            && counters.packet_attempts == 0,
        "rejected initial shape started TCP or Packet work",
    )?;
    require(
        matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "rejected shape reached the loopback server",
    )?;
    require(
        endpoint_report.sessions_remaining == 0
            && endpoint_report.connections_remaining == 0
            && endpoint_report.requests_remaining == 0
            && driver_report.snapshot.sessions == 0
            && driver_report.snapshot.tasks == 0
            && driver_report.snapshot.timer_subscriptions == 0
            && !driver_report.snapshot.timer_helper_alive,
        "rejected shape leaked native ownership",
    )?;
    Ok(())
}

#[test]
fn native_product_precancel_expired_and_unsupported_shapes_start_no_tcp() {
    for _ in 0..REPEATS {
        run_rejected_initial_shapes().unwrap();
    }
}
