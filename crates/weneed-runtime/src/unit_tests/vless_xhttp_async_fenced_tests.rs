// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Draft: explicit fenced templates over the native H1 adapter and default bridge.
//! No automatic endpoint negotiation or synchronous HTTP client is used.

use std::collections::VecDeque;

use http::Request;
use weneed_transport_core::downlink::{
    DownlinkFrame, DownlinkFrameDecoder, DownlinkFrameType,
    RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME, RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_HEADER_NAME, RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME,
    RELIABLE_DOWNLINK_FENCING_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_VALUE,
};
use weneed_transport_core::{
    PacketAckScope, PacketDeliveryMode, PacketParent, PacketProgress, PacketReady,
};

use super::*;
#[path = "vless_xhttp_async_fenced_generation_tests.rs"]
mod generations;
use crate::xhttp_h1_client::asynchronous::{
    AsyncH1Body, AsyncH1Pool, AsyncH1RequestIdentity, AsyncH1RequestRole, AsyncH1Response,
};
use crate::xhttp_packet_request::{
    PacketCommittedOutcome, PacketHeader, PacketHttpEndpoint, PacketHttpScheme,
    PacketRequestPlanner, PacketRequestTemplate, PacketUpSelection, ResolvedPacketFetchHeaders,
    SystemPacketRequestRandom,
};
use crate::xhttp_packet_up::{PacketHttpAttemptOutcome, complete_packet_http_attempt};
use crate::xhttp_request_cancellation::XhttpRequestCancellation;

const FENCED_SESSION: &str = "native-fenced-main";
const FENCED_INITIAL: &[u8] = b"abcdef";
const FENCED_CONTINUE: &[u8] = b"ghi";
const FENCED_UPLOAD: &[u8] = b"native-up-0";

fn explicit_request(
    session: &str,
    ack: Option<u64>,
    attempt: Option<u64>,
    offer: bool,
) -> io::Result<Request<()>> {
    let mut request = Request::builder()
        .method("GET")
        .uri(format!("http://example.com/xhttp/{session}"))
        .header(
            RELIABLE_DOWNLINK_HEADER_NAME,
            RELIABLE_DOWNLINK_HEADER_VALUE,
        );
    if let Some(ack) = ack {
        request = request.header(RELIABLE_DOWNLINK_ACK_HEADER_NAME, ack.to_string());
    }
    if offer || attempt.is_some() {
        request = request.header(RELIABLE_DOWNLINK_FENCING_HEADER_NAME, "1");
    }
    if let Some(attempt) = attempt {
        request = request.header(RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME, attempt.to_string());
    }
    request.body(()).map_err(failure)
}

fn only_header<'a>(headers: &'a http::HeaderMap, name: &str) -> io::Result<Option<&'a [u8]>> {
    let mut values = headers.get_all(name).iter();
    let first = values.next().map(http::HeaderValue::as_bytes);
    require(
        values.next().is_none(),
        "native fenced response duplicated a protocol header",
    )?;
    Ok(first)
}

async fn native_get(
    pool: &AsyncH1Pool,
    request: Request<()>,
    operation: u64,
    role: AsyncH1RequestRole,
) -> io::Result<AsyncH1Response> {
    pool.open_stream(
        PacketParent::Existing,
        request,
        BUDGET,
        XhttpRequestCancellation::single(CancellationToken::new()),
        None,
        AsyncH1RequestIdentity {
            diagnostic: None,
            session: 1,
            operation,
            attempt: 0,
            role,
        },
    )
    .await
    .map_err(|error| failure(format!("native fenced GET: {error:?}")))
}

struct NativeFencedDownlink {
    body: AsyncH1Body,
    decoder: DownlinkFrameDecoder,
    frames: VecDeque<DownlinkFrame>,
}

impl NativeFencedDownlink {
    async fn attach(
        pool: &AsyncH1Pool,
        ack: Option<u64>,
        attempt: Option<u64>,
        offer: bool,
    ) -> io::Result<Self> {
        let response = native_get(
            pool,
            explicit_request(FENCED_SESSION, ack, attempt, offer)?,
            attempt.unwrap_or(0),
            if attempt.is_some() {
                AsyncH1RequestRole::Resume
            } else {
                AsyncH1RequestRole::Downlink
            },
        )
        .await?;
        require(
            response.status == 200,
            "native explicit fenced attach was rejected",
        )?;
        require(
            only_header(&response.headers, RELIABLE_DOWNLINK_FENCING_HEADER_NAME)?
                == (offer || attempt.is_some()).then_some(b"1".as_slice()),
            "native fenced offer/echo changed",
        )?;
        let expected_attempt = attempt.map(|value| value.to_string());
        require(
            only_header(&response.headers, RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)?
                == expected_attempt.as_deref().map(str::as_bytes),
            "native fenced attempt echo changed",
        )?;
        if let Some(ack) = ack {
            require(
                only_header(&response.headers, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME)?
                    == Some(ack.to_string().as_bytes()),
                "native fenced applied ACK changed",
            )?;
        }
        Ok(Self {
            body: response.body,
            decoder: DownlinkFrameDecoder::new(),
            frames: VecDeque::new(),
        })
    }

    async fn frame(&mut self) -> io::Result<Option<DownlinkFrame>> {
        loop {
            if let Some(frame) = self.frames.pop_front() {
                return Ok(Some(frame));
            }
            let mut bytes = [0; 4096];
            let count = self.body.read(&mut bytes).await?;
            if count == 0 {
                return Ok(None);
            }
            let mut offset = 0;
            while offset < count {
                let progress = self.decoder.push(&bytes[offset..count]).map_err(failure)?;
                require(
                    progress.consumed() > 0,
                    "native fencing frame decoder made no progress",
                )?;
                offset += progress.consumed();
                if let Some(frame) = progress.into_frame() {
                    require(
                        self.frames.len() < 32,
                        "native fenced frame queue bound exceeded",
                    )?;
                    self.frames.push_back(frame);
                }
            }
        }
    }

    async fn hello(&mut self, expected: u64) -> io::Result<()> {
        let frame = self
            .frame()
            .await?
            .ok_or_else(|| failure("native fenced Hello was absent"))?;
        require(
            frame.kind() == DownlinkFrameType::Hello && frame.value() == expected,
            "native fenced Hello offset changed",
        )
    }

    async fn data(&mut self, start: u64, length: usize) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        while bytes.len() < length {
            let frame = self
                .frame()
                .await?
                .ok_or_else(|| failure("native fenced body ended before data"))?;
            require(
                frame.kind() == DownlinkFrameType::Data
                    && frame.value() == start + bytes.len() as u64,
                "native fenced data was not contiguous",
            )?;
            require(
                bytes.len() + frame.payload().len() <= length,
                "native fenced data exceeded its expected range",
            )?;
            bytes.extend_from_slice(frame.payload());
        }
        Ok(bytes)
    }

    async fn finish(&mut self, offset: u64) -> io::Result<()> {
        let close = self
            .frame()
            .await?
            .ok_or_else(|| failure("native fenced Close was absent"))?;
        require(
            close.kind() == DownlinkFrameType::Close && close.value() == offset,
            "native fenced Close offset changed",
        )?;
        require(
            self.frame().await?.is_none(),
            "native fenced data followed Close",
        )
    }
}

fn native_vless_packet(target: SocketAddr) -> io::Result<Vec<u8>> {
    let mut packet = Vec::new();
    weneed_vless_wire::encode_request(
        &mut packet,
        &weneed_vless_wire::RequestHeader {
            user_id: [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ],
            command: weneed_vless_wire::Command::Tcp,
            destination: Some(weneed_vless_wire::Destination {
                address: weneed_vless_wire::Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                port: target.port(),
            }),
            addons: weneed_vless_wire::HeaderAddons::default(),
        },
    )
    .map_err(failure)?;
    packet.extend_from_slice(FENCED_UPLOAD);
    Ok(packet)
}

#[allow(clippy::large_futures, reason = "unit-test helper awaits native H1 pool POST flow inline on test task stack")] // Exercise the original bounded packet commit future without adding a fixture allocation.
async fn native_post(
    pool: &AsyncH1Pool,
    address: SocketAddr,
    sequence: u64,
    payload: &[u8],
) -> io::Result<()> {
    let outbound = outbound(address);
    let template = PacketRequestTemplate::from_xhttp(
        outbound.stream().unwrap().xhttp().unwrap(),
        PacketUpSelection::Explicit,
        PacketHttpEndpoint::new(PacketHttpScheme::Http, "example.com").map_err(failure)?,
        ResolvedPacketFetchHeaders::new(vec![
            PacketHeader::new("User-Agent", b"native-fenced-test".to_vec()).map_err(failure)?,
        ])
        .map_err(failure)?,
    )
    .map_err(failure)?;
    let mut planner =
        PacketRequestPlanner::new(template, FENCED_SESSION, SystemPacketRequestRandom::new());
    let (in_flight, attempt) =
        PacketReady::new(Arc::new(PacketAckScope::new()), sequence, payload.to_vec())
            .map_err(failure)?
            .begin();
    let request = planner.bind_request(&attempt).map_err(failure)?;
    let lease = pool
        .acquire(
            request.parent(),
            XhttpRequestCancellation::single(CancellationToken::new()),
            None,
            AsyncH1RequestIdentity {
                diagnostic: None,
                session: 1,
                operation: sequence,
                attempt: 0,
                role: AsyncH1RequestRole::Packet,
            },
        )
        .await
        .map_err(|error| failure(format!("native fenced packet preflight: {error:?}")))?;
    let exchange = lease
        .stage_packet(request)
        .map_err(|error| failure(format!("native fenced packet stage: {error:?}")))?;
    let outcome = match exchange.commit().await {
        PacketCommittedOutcome::Response { status, ack } => {
            PacketHttpAttemptOutcome::Response { status, ack }
        }
        PacketCommittedOutcome::Ambiguous(error) => PacketHttpAttemptOutcome::Ambiguous(error),
        PacketCommittedOutcome::Terminal(error) => PacketHttpAttemptOutcome::Terminal(error),
    };
    require(
        matches!(complete_packet_http_attempt(in_flight, outcome),
        PacketProgress::Delivered(delivery) if delivery.mode() == PacketDeliveryMode::ExactAck),
        "native fenced packet did not receive exact ACK",
    )
}

async fn reject_stale(
    pool: &AsyncH1Pool,
    attempt: Option<u64>,
    offered_ack: u64,
) -> io::Result<()> {
    // A valid but rejected resume echoes only its request's fencing metadata,
    // never an inferred server-highest attempt. Its ACK must not be applied.
    let mut response = native_get(
        pool,
        explicit_request(FENCED_SESSION, Some(offered_ack), attempt, false)?,
        100 + attempt.unwrap_or(0),
        AsyncH1RequestRole::Resume,
    )
    .await?;
    require(
        response.status == 409,
        "native fenced stale/unnumbered attach was accepted",
    )?;
    require(
        only_header(&response.headers, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME)?.is_none(),
        "native rejected resume applied ACK",
    )?;
    require(
        only_header(&response.headers, RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME)?
            == Some(b"1".as_slice()),
        "native 409 lost ACK capability evidence",
    )?;
    require(
        only_header(&response.headers, RELIABLE_DOWNLINK_FENCING_HEADER_NAME)?
            == attempt.map(|_| b"1".as_slice()),
        "native rejection changed request fencing echo",
    )?;
    let expected_attempt = attempt.map(|value| value.to_string());
    require(
        only_header(&response.headers, RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)?
            == expected_attempt.as_deref().map(str::as_bytes),
        "native rejection changed request attempt echo",
    )?;
    require(
        response.body.read(&mut [0; 1]).await? == 0,
        "native rejection carried a body",
    )
}

async fn fenced_target(
    listener: tokio::net::TcpListener,
    next: oneshot::Receiver<()>,
    finish: oneshot::Receiver<()>,
) -> io::Result<Vec<u8>> {
    let (mut target, _) = listener.accept().await?;
    let mut uploaded = vec![0; FENCED_UPLOAD.len()];
    target.read_exact(&mut uploaded).await?;
    target.write_all(FENCED_INITIAL).await?;
    target.flush().await?;
    next.await.map_err(failure)?;
    target.write_all(FENCED_CONTINUE).await?;
    target.flush().await?;
    finish.await.map_err(failure)?;
    target.shutdown().await?;
    let mut extra = [0; 1];
    require(
        target.read(&mut extra).await? == 0,
        "explicit duplicate Packet probe reached the target again",
    )?;
    drop(target);
    require(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err(),
        "native fencing redialled the target",
    )?;
    Ok(uploaded)
}

#[allow(clippy::large_futures, reason = "unit-test helper drives native fenced H1 session flow inline for clear failure traces")] // Keep the validated real packet/replay futures and their fault ordering unchanged.
async fn native_fenced_flow(
    pool: &AsyncH1Pool,
    address: SocketAddr,
    target: SocketAddr,
    next: oneshot::Sender<()>,
    finish: oneshot::Sender<()>,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut old = NativeFencedDownlink::attach(pool, None, None, true).await?;
    old.hello(0).await?;
    let packet = native_vless_packet(target)?;
    native_post(pool, address, 0, &packet).await?;
    require(
        old.data(0, 8).await? == b"\0\0abcdef",
        "native initial VLESS/fenced data changed",
    )?;
    let mut replacement = NativeFencedDownlink::attach(pool, Some(3), Some(7), false).await?;
    replacement.hello(8).await?;
    let replay = replacement.data(3, 5).await?;
    require(replay == b"bcdef", "native explicit fenced replay changed")?;
    // The real native old body remains alive until replacement preface,
    // Hello and replay have all been read. Its later Drop must be scoped.
    drop(old);
    reject_stale(pool, None, 8).await?;
    reject_stale(pool, Some(7), 8).await?;
    next.send(())
        .map_err(|()| failure("native target continuation owner disappeared"))?;
    let continued = replacement.data(8, FENCED_CONTINUE.len()).await?;
    require(
        continued == FENCED_CONTINUE,
        "late old native body Drop stopped the replacement sink",
    )?;
    native_post(pool, address, 0, &packet).await?; // Explicit known-ACK wire dedup probe, not automatic replay.
    finish
        .send(())
        .map_err(|()| failure("native target finish owner disappeared"))?;
    replacement.finish(11).await?;
    Ok((replay, continued))
}

fn run_native_fenced_flow(repeat: usize) -> io::Result<()> {
    let target_listener = TcpListener::bind("127.0.0.1:0")?;
    target_listener.set_nonblocking(true)?;
    let target_address = target_listener.local_addr()?;
    let server = DefaultServer::new(target_address)?;
    let address = server.address;
    let dials = Arc::clone(&server.dials);
    let mut driver = VlessXhttpH1AsyncDriver::new(4)?;
    let pool = AsyncH1Pool::new(
        address,
        None,
        PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
        ),
        client_policy().pool(),
        CancellationToken::new(),
    );
    let (client, target, cleanup) = driver.block_on(async {
        let listener = tokio::net::TcpListener::from_std(target_listener)?;
        let (next, waiting) = oneshot::channel();
        let (finish, finishing) = oneshot::channel();
        let (client, target) = tokio::join!(
            bounded(native_fenced_flow(
                &pool,
                address,
                target_address,
                next,
                finish
            )),
            bounded(fenced_target(listener, waiting, finishing)),
        );
        let cleanup = pool.shutdown().await;
        Ok::<_, io::Error>((client, target, cleanup))
    })?;
    let roles = pool.role_counts();
    let driver_report = driver.shutdown();
    let server_report = server.finish();
    eprintln!(
        "H1_NATIVE_EXPLICIT_FENCING repeat={repeat} client={:?} target={:?} dials={} pool={cleanup:?} roles={roles:?} driver={driver_report:?} server={server_report:?}",
        client
            .as_ref()
            .map(|(replay, continued)| (observation(replay), observation(continued))),
        target.as_ref().map(|bytes| observation(bytes)),
        dials.load(Ordering::SeqCst)
    );
    client?;
    require(
        target? == FENCED_UPLOAD && dials.load(Ordering::SeqCst) == 1,
        "native fenced target identity/data changed",
    )?;
    let snapshot = cleanup.snapshot();
    require(
        snapshot.live_connections() == 0
            && snapshot.live_requests() == 0
            && snapshot.queued_waiters() == 0
            && snapshot.connecting() == 0,
        "native fenced physical ownership remains",
    )?;
    let driver_report = driver_report?;
    require(
        driver_report.snapshot.worker_threads == 0
            && driver_report.snapshot.tasks == 0
            && driver_report.snapshot.timer_subscriptions == 0
            && !driver_report.snapshot.timer_helper_alive,
        "native fenced driver did not stop",
    )?;
    let server_report = server_report?;
    require(
        server_report.application.map_err(failure)?
            == XhttpVlessApplicationTermination::EndOfStream,
        "default fenced bridge did not end with EOF",
    )?;
    let shutdown = server_report.shutdown.map_err(failure)?;
    let transport = shutdown.transport();
    let server_snapshot = transport.snapshot();
    require(
        shutdown.live_sessions() == 0
            && server_snapshot.live_connections() == 0
            && server_snapshot.live_requests() == 0
            && server_snapshot.live_workers() == 0
            && !transport.drain_timed_out(),
        "default fenced bridge retained owners",
    )?;
    drop(TcpListener::bind(address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(())
}

#[test]
fn native_explicit_fenced_wire_replay_and_old_body_drop_preserve_default_target() {
    for repeat in 0..REPEATS {
        run_native_fenced_flow(repeat).unwrap();
    }
}

// Existing writer hooks require the server experiment feature, but this
// fixture still dispatches through the default application bridge.
#[cfg(feature = "experimental-h1-async")]
mod writer_failure {
    use super::*;
    use crate::xhttp_h1_test_hooks::{DownlinkHeadGate, DownlinkWriteFault};
    use weneed_transport_core::downlink::RELIABLE_DOWNLINK_PREFACE;

    const AFTER_OLD_DROP: &[u8] = b"jkl";

    struct ReleaseGate(Arc<DownlinkHeadGate>);
    impl Drop for ReleaseGate {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    fn default_server_with_gate(
        target: SocketAddr,
        point: DownlinkWriteFault,
    ) -> io::Result<(DefaultServer, Arc<DownlinkHeadGate>)> {
        let (ready, receive) = mpsc::sync_channel(1);
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let dials = Arc::new(AtomicUsize::new(0));
        let worker_dials = Arc::clone(&dials);
        let worker = thread::Builder::new().name("native-fenced-default-writer-fixture".to_owned())
            .spawn(move || -> Result<ServerOutcome, String> {
                let runtime = tokio::runtime::Builder::new_current_thread().max_blocking_threads(4)
                    .enable_all().build().map_err(|error| error.to_string())?;
                let plan = parse_core_config_json(&format!(
                    r#"{{"inbounds":[{{"protocol":"vless","port":443,"settings":{{"clients":[{{"id":"{UUID}"}}],"decryption":"none"}}}}],"outbounds":[{{"protocol":"freedom","tag":"direct"}}]}}"#
                )).map_err(|error| error.to_string())?;
                let service = Arc::new(VlessTcpService::from_plans(
                    &plan.inbounds()[0], plan.outbounds(), plan.routing(), LiteralResolver,
                    TargetDialer { address: target, calls: worker_dials, budget: BUDGET }, FirstAddress,
                ).map_err(|error| error.to_string())?);
                let template = outbound("127.0.0.1:1".parse().map_err(|error: std::net::AddrParseError| error.to_string())?);
                let server = XhttpH1PacketApplicationRouter::spawn_endpoint(
                    "127.0.0.1:0".parse().map_err(|error: std::net::AddrParseError| error.to_string())?,
                    template.stream().unwrap().xhttp().unwrap(), server_policy(),
                ).map_err(|error| error.to_string())?;
                let gate = server.install_downlink_write_gate_for_test(FENCED_SESSION, 7, point);
                if ready.send((server.local_address(), Arc::clone(&gate))).is_err() {
                    return Ok(ServerOutcome {
                        application: Err("native writer fixture readiness owner disappeared".to_owned()),
                        shutdown: server.shutdown().map_err(|error| error.to_string()),
                    });
                }
                let application = runtime.block_on(async {
                    let application = tokio::time::timeout(BUDGET, async {
                        loop {
                            if worker_stop.is_cancelled() { return Err("native writer fixture cancelled before application".to_owned()); }
                            if let Some(application) = server.take_ready_vless_application().map_err(|error| error.to_string())? { return Ok(application); }
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    }).await.map_err(|error| error.to_string())??;
                    tokio::time::timeout(BUDGET, service.handle_xhttp_h1_application(application))
                        .await.map_err(|error| error.to_string())?.map_err(|error| format!("{error:?}"))
                });
                runtime.block_on(worker_stop.cancelled());
                gate.release();
                let shutdown = server.shutdown().map_err(|error| error.to_string());
                drop(runtime);
                Ok(ServerOutcome { application, shutdown })
            })?;
        let mut owner = DefaultServer {
            address: "127.0.0.1:0".parse().unwrap(),
            stop,
            worker: Some(worker),
            dials,
            #[cfg(feature = "experimental-h1-async-socks")]
            application_gate: None,
        };
        let (address, gate) = receive.recv_timeout(START_BUDGET).map_err(failure)?;
        owner.address = address;
        Ok((owner, gate))
    }

    fn expected_prefix(point: DownlinkWriteFault) -> io::Result<Vec<u8>> {
        match point {
            DownlinkWriteFault::Head | DownlinkWriteFault::BodyChunk(1) => Ok(Vec::new()),
            DownlinkWriteFault::BodyChunk(2) => Ok(RELIABLE_DOWNLINK_PREFACE.to_vec()),
            DownlinkWriteFault::BodyChunk(3) => {
                let hello = DownlinkFrame::new(DownlinkFrameType::Hello, 8, Vec::new())
                    .map_err(failure)?
                    .encode()
                    .map_err(failure)?;
                Ok([RELIABLE_DOWNLINK_PREFACE.as_slice(), &hello].concat())
            }
            DownlinkWriteFault::BodyChunk(_) => Err(failure("invalid native writer fault point")),
        }
    }

    async fn collect_failed_body(mut body: AsyncH1Body) -> io::Result<(String, Vec<u8>)> {
        let mut bytes = Vec::new();
        let mut buffer = [0; 128];
        loop {
            match body.read(&mut buffer).await {
                Ok(0) => return Err(failure("faulted candidate body completed cleanly")),
                Ok(count) => {
                    require(
                        bytes.len() + count <= 128,
                        "failed candidate prefix exceeded its bound",
                    )?;
                    bytes.extend_from_slice(&buffer[..count]);
                }
                Err(error) => return Ok((format!("{:?}: {error}", error.kind()), bytes)),
            }
        }
    }

    async fn failed_native_attach(
        pool: &AsyncH1Pool,
        gate: &DownlinkHeadGate,
        point: DownlinkWriteFault,
    ) -> io::Result<(String, Vec<u8>)> {
        let request = explicit_request(FENCED_SESSION, Some(3), Some(7), false)?;
        if point == DownlinkWriteFault::Head {
            let mut open = Box::pin(native_get(pool, request, 7, AsyncH1RequestRole::Resume));
            tokio::select! {
                () = gate.wait_entered() => {},
                response = &mut open => return Err(failure(format!("candidate escaped head gate: {}", response.is_ok()))),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            gate.disconnect();
            let error = open
                .await
                .err()
                .ok_or_else(|| failure("failed native candidate received a response head"))?;
            Ok((error.to_string(), Vec::new()))
        } else {
            let response = native_get(pool, request, 7, AsyncH1RequestRole::Resume).await?;
            require(
                response.status == 200
                    && only_header(&response.headers, RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)?
                        == Some(b"7".as_slice())
                    && only_header(&response.headers, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME)?
                        == Some(b"3".as_slice()),
                "native failed body candidate did not expose prepared attempt/ACK",
            )?;
            let mut body = Box::pin(collect_failed_body(response.body));
            tokio::select! {
                () = gate.wait_entered() => {},
                result = &mut body => return Err(failure(format!("candidate escaped body gate: {result:?}"))),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            gate.disconnect();
            body.await
        }
    }

    async fn target(
        listener: tokio::net::TcpListener,
        after_failure: oneshot::Receiver<()>,
        after_drop: oneshot::Receiver<()>,
        finish: oneshot::Receiver<()>,
    ) -> io::Result<Vec<u8>> {
        let (mut target, _) = listener.accept().await?;
        let mut uploaded = vec![0; FENCED_UPLOAD.len()];
        target.read_exact(&mut uploaded).await?;
        target.write_all(FENCED_INITIAL).await?;
        target.flush().await?;
        after_failure.await.map_err(failure)?;
        target.write_all(FENCED_CONTINUE).await?;
        target.flush().await?;
        after_drop.await.map_err(failure)?;
        target.write_all(AFTER_OLD_DROP).await?;
        target.flush().await?;
        finish.await.map_err(failure)?;
        target.shutdown().await?;
        let mut extra = [0; 1];
        require(
            target.read(&mut extra).await? == 0,
            "native candidate failure caused duplicate target data",
        )?;
        drop(target);
        require(
            tokio::time::timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "native failed candidate redialled the target",
        )?;
        Ok(uploaded)
    }

    struct TargetCommands {
        after_failure: oneshot::Sender<()>,
        after_drop: oneshot::Sender<()>,
        finish: oneshot::Sender<()>,
    }

    #[derive(Debug)]
    struct FailedCandidateEvidence {
        prefix: Vec<u8>,
        error: String,
        old_continued: Vec<u8>,
        replay: Vec<u8>,
        new_continued: Vec<u8>,
    }

    #[allow(clippy::large_futures, reason = "unit-test caller awaits fenced H1 pool operations directly on test task stack")] // Preserve the native packet future and the four registered writer-failure boundaries.
    async fn caller(
        pool: &AsyncH1Pool,
        address: SocketAddr,
        target_address: SocketAddr,
        gate: &DownlinkHeadGate,
        point: DownlinkWriteFault,
        commands: TargetCommands,
    ) -> io::Result<FailedCandidateEvidence> {
        let mut old = NativeFencedDownlink::attach(pool, None, None, true).await?;
        old.hello(0).await?;
        let packet = native_vless_packet(target_address)?;
        native_post(pool, address, 0, &packet).await?;
        require(
            old.data(0, 8).await? == b"\0\0abcdef",
            "native initial candidate data changed",
        )?;
        let (error, prefix) = failed_native_attach(pool, gate, point).await?;
        require(
            prefix == expected_prefix(point)?,
            "native adapter lost the actual partial candidate prefix",
        )?;
        commands
            .after_failure
            .send(())
            .map_err(|()| failure("target failure-continuation gate disappeared"))?;
        let old_continued = old.data(8, FENCED_CONTINUE.len()).await?;
        require(
            old_continued == FENCED_CONTINUE,
            "failed native candidate displaced the old valid sink",
        )?;
        reject_stale(pool, None, 11).await?;
        reject_stale(pool, Some(7), 11).await?;
        let mut replacement = NativeFencedDownlink::attach(pool, Some(3), Some(8), false).await?;
        replacement.hello(11).await?;
        let replay = replacement.data(3, 8).await?;
        require(
            replay == b"bcdefghi",
            "consumed failed attempt/ACK changed native replay",
        )?;
        drop(old);
        commands
            .after_drop
            .send(())
            .map_err(|()| failure("target late-Drop gate disappeared"))?;
        let new_continued = replacement.data(11, AFTER_OLD_DROP.len()).await?;
        require(
            new_continued == AFTER_OLD_DROP,
            "late native old-body Drop stopped the replacement generation",
        )?;
        native_post(pool, address, 0, &packet).await?;
        commands
            .finish
            .send(())
            .map_err(|()| failure("target terminal gate disappeared"))?;
        replacement.finish(14).await?;
        Ok(FailedCandidateEvidence {
            prefix,
            error,
            old_continued,
            replay,
            new_continued,
        })
    }

    #[allow(clippy::too_many_lines, reason = "end-to-end failed-candidate recovery test coordinates fault injection and pool assertions sequentially")]
    fn run_failed_candidate(point: DownlinkWriteFault, repeat: usize) -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let target_address = listener.local_addr()?;
        let (server, gate) = default_server_with_gate(target_address, point)?;
        let _release = ReleaseGate(Arc::clone(&gate));
        let address = server.address;
        let dials = Arc::clone(&server.dials);
        let mut driver = VlessXhttpH1AsyncDriver::new(4)?;
        let pool = AsyncH1Pool::new(
            address,
            None,
            PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
            ),
            client_policy().pool(),
            CancellationToken::new(),
        );
        let (client, target, cleanup) = driver.block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener)?;
            let (failed, failure_wait) = oneshot::channel();
            let (dropped, drop_wait) = oneshot::channel();
            let (finish, finished) = oneshot::channel();
            let (client, target) = tokio::join!(
                bounded(caller(
                    &pool,
                    address,
                    target_address,
                    &gate,
                    point,
                    TargetCommands {
                        after_failure: failed,
                        after_drop: dropped,
                        finish
                    }
                )),
                bounded(target(listener, failure_wait, drop_wait, finished)),
            );
            gate.release();
            let cleanup = pool.shutdown().await;
            Ok::<_, io::Error>((client, target, cleanup))
        })?;
        let records = gate.records();
        let writes = gate.writes();
        let driver_report = driver.shutdown();
        let server_report = server.finish();
        eprintln!(
            "H1_NATIVE_FENCED_WRITER_FAILURE point={point:?} repeat={repeat} client={client:?} target={:?} dials={} records={records:?} writes={writes:?} pool={cleanup:?} driver={driver_report:?} server={server_report:?}",
            target.as_ref().map(|bytes| observation(bytes)),
            dials.load(Ordering::SeqCst)
        );
        let client = client?;
        require(
            !client.error.is_empty()
                && client.prefix == expected_prefix(point)?
                && client.old_continued == FENCED_CONTINUE
                && client.replay == b"bcdefghi"
                && client.new_continued == AFTER_OLD_DROP,
            "native failed-candidate wire evidence was incomplete",
        )?;
        require(
            target? == FENCED_UPLOAD && dials.load(Ordering::SeqCst) == 1,
            "native writer failure changed target identity/data",
        )?;
        require(
            records.len() == 3
                && records.iter().all(|record| {
                    record.session_id == FENCED_SESSION
                        && record.status == 200
                        && record.identity.application_generation
                            == records[0].identity.application_generation
                        && record.identity.sink_generation > 0
                        && record.bytes_written_before_head == 0
                        && record.fencing.as_deref() == Some("1")
                }),
            "native writer gate did not bind actual application/sink/connection identities",
        )?;
        require(
            records[0].identity.sink_generation < records[1].identity.sink_generation
                && records[1].identity.sink_generation < records[2].identity.sink_generation
                && records[0].connection_id != records[1].connection_id
                && records[1].connection_id != records[2].connection_id
                && records[1].attempt.as_deref() == Some("7")
                && records[1].applied.as_deref() == Some("3")
                && records[2].attempt.as_deref() == Some("8")
                && records[2].applied.as_deref() == Some("3"),
            "failed candidate rolled back attempt/ACK or reused the wrong generation",
        )?;
        match point {
            DownlinkWriteFault::Head => require(writes.is_empty(), "head failure wrote a body")?,
            DownlinkWriteFault::BodyChunk(chunk) => {
                let expected = match chunk {
                    1 => (9, 0),
                    2 => (16, 14),
                    3 => (21, 36),
                    _ => return Err(failure("invalid body point")),
                };
                require(
                    writes.len() == 1
                        && writes[0].identity == records[1].identity
                        && writes[0].connection_id == records[1].connection_id
                        && writes[0].chunk == chunk
                        && writes[0].payload_len == expected.0
                        && writes[0].body_wire_bytes_before_chunk == expected.1,
                    "native body failure did not occur at the actual selected writer boundary",
                )?;
            }
        }
        let snapshot = cleanup.snapshot();
        require(
            snapshot.live_connections() == 0
                && snapshot.live_requests() == 0
                && snapshot.queued_waiters() == 0,
            "native failed candidate retained pool ownership",
        )?;
        let driver_report = driver_report?;
        require(
            driver_report.snapshot.worker_threads == 0
                && driver_report.snapshot.tasks == 0
                && driver_report.snapshot.timer_subscriptions == 0
                && !driver_report.snapshot.timer_helper_alive,
            "native failed-candidate driver did not stop",
        )?;
        let server_report = server_report?;
        require(
            server_report.application.map_err(failure)?
                == XhttpVlessApplicationTermination::EndOfStream,
            "default bridge did not complete after failed native candidate",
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
            "default failed-candidate server retained owners",
        )?;
        drop(TcpListener::bind(address)?);
        drop(TcpListener::bind(target_address)?);
        Ok(())
    }

    #[test]
    fn native_fenced_failed_writer_head_preface_hello_replay_preserves_old_sink() {
        for point in [
            DownlinkWriteFault::Head,
            DownlinkWriteFault::BodyChunk(1),
            DownlinkWriteFault::BodyChunk(2),
            DownlinkWriteFault::BodyChunk(3),
        ] {
            for repeat in 0..REPEATS {
                run_failed_candidate(point, repeat).unwrap();
            }
        }
    }
}
