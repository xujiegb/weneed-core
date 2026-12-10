// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real H1/TCP qualification for the explicitly selected application driver.
//! The synchronous public client owns its blocking caller; the candidate never
//! obtains that worker. All spawned caller/shutdown handles are joined.

#[path = "xhttp_h1_async_deadline_tests.rs"]
mod deadlines;

#[path = "xhttp_h1_async_fencing_tests.rs"]
mod fencing;

use std::collections::VecDeque;
use std::future::Future;

use weneed_transport_core::PACKET_ACK_HEADER_NAME;
use weneed_transport_core::downlink::{DownlinkFrame, RELIABLE_DOWNLINK_ACK_HEADER_NAME};

use super::*;
use crate::{
    H1AsyncApplicationDriver, H1AsyncApplicationError, H1AsyncApplicationPolicy,
    H1AsyncApplicationSnapshot, H1ResponseHead, VlessXhttpH1ClientEndpoint,
    XhttpH1PacketEndpointReport, XhttpH1PacketServerEndpoint, XhttpH1VlessApplication,
};

const IO_BUDGET: Duration = Duration::from_secs(3);
const BANNER: &[u8] = b"H1READY!";
type TestService = VlessTcpService<NeverResolver, FailingDialer, FirstAddress>;
type ApplicationResult = Result<XhttpVlessApplicationTermination, H1AsyncApplicationError>;

fn diagnostic(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

fn fixture_outbound(server: SocketAddr) -> weneed_config_adapter::OutboundHandlerPlan {
    // The slow qualification sends 128 payload packets plus the VLESS header
    // and reliable controls. Keep the original topology and buffers, but use
    // the registered experiment's request budget instead of the old smoke
    // fixture's 20-request retirement limit.
    parse_outbound_handler_json(&format!(
        r#"{{
            "protocol":"vless","tag":"plain-h1-xhttp",
            "settings":{{
                "address":"{}","port":{},"id":"{VLESS_UUID}",
                "encryption":"none"
            }},
            "streamSettings":{{
                "network":"xhttp","security":"none",
                "xhttpSettings":{{
                    "host":"example.com","path":"/xhttp/","mode":"packet-up",
                    "headers":{{"User-Agent":"curl"}},
                    "uplinkDataPlacement":"body","scMaxEachPostBytes":131072,
                    "scMaxBufferedPosts":4,
                    "xmux":{{"maxConnections":1,"hMaxRequestTimes":100000}}
                }}
            }}
        }}"#,
        server.ip(),
        server.port(),
    ))
    .unwrap()
}

fn byte_observation(result: &io::Result<Vec<u8>>) -> Result<(usize, u64), &io::Error> {
    result.as_ref().map(|bytes| {
        let checksum = bytes.iter().fold(0_u64, |sum, byte| {
            sum.wrapping_mul(257).wrapping_add(u64::from(*byte))
        });
        (bytes.len(), checksum)
    })
}

fn evidence(
    case: &str,
    main: &dyn std::fmt::Debug,
    target: &dyn std::fmt::Debug,
    application: &dyn std::fmt::Debug,
    metrics: H1AsyncApplicationSnapshot,
    cleanup: &dyn std::fmt::Debug,
) {
    eprintln!(
        "H1_ASYNC_CASE {case} main={main:?} target={target:?} application={application:?} metrics={metrics:?} cleanup={cleanup:?}"
    );
}

fn require(condition: bool, message: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(diagnostic(message))
    }
}

fn require_read(read: usize) -> io::Result<()> {
    if read == 0 {
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "HTTP peer ended",
        ))
    } else {
        Ok(())
    }
}

fn injected_abort(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
    )
}

async fn bounded<T>(future: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout(IO_BUDGET, future).await.map_err(diagnostic)?
}

struct Fixture {
    server: XhttpH1PacketServerEndpoint,
    driver: H1AsyncApplicationDriver,
    service: Arc<TestService>,
    blocking_dials: Arc<AtomicUsize>,
}

impl Fixture {
    fn new(plan: &weneed_config_adapter::CoreConfigPlan, io_budget: Duration) -> Self {
        let template = fixture_outbound("127.0.0.1:1".parse().unwrap());
        let server = XhttpH1PacketApplicationRouter::spawn_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            template.stream().unwrap().xhttp().unwrap(),
            h1_xhttp_server_policy(),
        )
        .unwrap();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
        );
        let driver = H1AsyncApplicationDriver::new(
            platform,
            H1AsyncApplicationPolicy::new(io_budget, Duration::from_secs(1)).unwrap(),
        )
        .unwrap();
        let blocking_dials = Arc::new(AtomicUsize::new(0));
        let service = Arc::new(
            VlessTcpService::from_plans(
                &plan.inbounds()[0],
                plan.outbounds(),
                plan.routing(),
                NeverResolver,
                FailingDialer {
                    calls: Arc::clone(&blocking_dials),
                },
                FirstAddress,
            )
            .unwrap(),
        );
        Self {
            server,
            driver,
            service,
            blocking_dials,
        }
    }

    fn client(&self) -> Arc<VlessXhttpH1ClientEndpoint> {
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
        );
        Arc::new(
            VlessXhttpH1ClientEndpointPlan::from_outbound(
                &fixture_outbound(self.server.local_address()),
                platform,
                h1_xhttp_client_policy(),
            )
            .unwrap()
            .spawn(self.server.local_address())
            .unwrap(),
        )
    }

    async fn application(&self) -> io::Result<XhttpH1VlessApplication> {
        bounded(async {
            loop {
                if let Some(application) = self
                    .server
                    .take_ready_vless_application()
                    .map_err(diagnostic)?
                {
                    return Ok(application);
                }
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
    }

    async fn serve(&self, cancellation: CancellationToken) -> io::Result<ApplicationResult> {
        let application = self.application().await?;
        Ok(self
            .driver
            .handle(Arc::clone(&self.service), application, cancellation)
            .await)
    }

    async fn shutdown(
        self,
    ) -> io::Result<(H1AsyncApplicationSnapshot, XhttpH1PacketEndpointReport)> {
        let address = self.server.local_address();
        let report = tokio::task::spawn_blocking(move || self.server.shutdown())
            .await
            .map_err(diagnostic)?
            .map_err(diagnostic)?;
        let snapshot = self.driver.snapshot();
        // Assertions are deliberately after endpoint join and exact listener rebind.
        let rebound = TcpListener::bind(address)?;
        drop(rebound);
        require(
            self.blocking_dials.load(Ordering::SeqCst) == 0,
            "candidate used blocking service dialer",
        )?;
        require(
            snapshot.live_applications == 0 && snapshot.active_relay_futures == 0,
            "candidate owners remain",
        )?;
        require(report.live_sessions() == 0, "server sessions remain")?;
        let transport = report.transport();
        let owners = transport.snapshot();
        require(
            owners.live_connections() == 0
                && owners.live_requests() == 0
                && owners.live_workers() == 0,
            "HTTP owners remain",
        )?;
        require(
            !transport.drain_timed_out()
                && owners.forced_aborts() == 0
                && owners.connection_panics() == 0,
            "server required forced or failed cleanup",
        )?;
        Ok((snapshot, report))
    }
}

async fn shutdown_client(
    client: Arc<VlessXhttpH1ClientEndpoint>,
) -> io::Result<Arc<crate::VlessXhttpH1ClientEndpointReport>> {
    let report = tokio::task::spawn_blocking(move || client.shutdown())
        .await
        .map_err(diagnostic)?;
    require(
        report.live_connections() == 0 && report.live_requests() == 0,
        "client owners remain",
    )?;
    require(
        report.pool_shutdown_overruns() == 0,
        "client shutdown exceeded budget",
    )?;
    require(
        report.parent_pools_observed() == report.parent_pools_closed(),
        "client parent remains",
    )?;
    require(
        report.packet_ack_capability() == VlessXhttpPacketAckCapability::Supported,
        "packet ACK was not negotiated",
    )?;
    Ok(report)
}

fn ip_destination(address: SocketAddr) -> weneed_routing_core::Destination {
    weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(address.ip()), address.port())
}

async fn target_exchange(
    listener: tokio::net::TcpListener,
    expected: &[u8],
    banner: bool,
    slow: bool,
) -> io::Result<Vec<u8>> {
    bounded(async {
        let (mut socket, _) = listener.accept().await?;
        if banner {
            socket.write_all(BANNER).await?;
        }
        let mut received = vec![0; expected.len()];
        // Charge I/O and late timer wakeups to the fixed per-direction cadence.
        let mut read_tick = tokio::time::Instant::now();
        for chunk in received.chunks_mut(if slow { 1024 } else { 16384 }) {
            if slow {
                read_tick += Duration::from_millis(1);
                tokio::time::sleep_until(read_tick).await;
            }
            socket.read_exact(chunk).await?;
        }
        let mut write_tick = tokio::time::Instant::now();
        for chunk in expected.chunks(if slow { 1024 } else { 16384 }) {
            socket.write_all(chunk).await?;
            if slow {
                write_tick += Duration::from_millis(1);
                tokio::time::sleep_until(write_tick).await;
            }
        }
        socket.shutdown().await?;
        let mut extra = Vec::new();
        socket.read_to_end(&mut extra).await?;
        require(
            extra.is_empty(),
            "target received duplicate or trailing upload",
        )?;
        require(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "target accepted duplicate connection",
        )?;
        Ok(received)
    })
    .await
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep all role results available until diagnostics and cleanup"
)]
async fn native_exchange(banner: bool, pipeline: bool, slow: bool) {
    let fixture = Fixture::new(&core(None, "direct"), IO_BUDGET);
    let client = fixture.client();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let payload: Vec<u8> = (0..if slow { 131_072 } else { 4096 })
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    let cancellation = CancellationToken::new();
    let worker_client = Arc::clone(&client);
    let worker_cancel = cancellation.clone();
    let sent = payload.clone();
    let caller = tokio::task::spawn_blocking(
        move || -> (io::Result<Vec<u8>>, crate::PacketAttemptMetrics) {
            let _previous = crate::take_packet_attempt_metrics();
            let result = (|| {
                let destination = ip_destination(address);
                let deadline = Instant::now() + IO_BUDGET;
                let (mut reader, mut writer) = if pipeline {
                    worker_client
                        .begin(&destination, deadline, &worker_cancel)
                        .map_err(diagnostic)?
                        .into_parts()
                } else {
                    worker_client
                        .establish(&destination, deadline, &worker_cancel)
                        .map_err(diagnostic)?
                        .into_parts()
                };
                if banner {
                    let mut greeting = [0; BANNER.len()];
                    reader.read_exact(&mut greeting)?;
                    require(greeting == BANNER, "banner changed")?;
                }
                let mut write_tick = Instant::now();
                for chunk in sent.chunks(if slow { 1024 } else { 16384 }) {
                    writer.write_all(chunk)?;
                    writer.flush()?;
                    if slow {
                        write_tick += Duration::from_millis(1);
                        if let Some(remaining) = write_tick.checked_duration_since(Instant::now()) {
                            thread::sleep(remaining);
                        }
                    }
                }
                let mut received = vec![0; sent.len()];
                let mut read_tick = Instant::now();
                for chunk in received.chunks_mut(if slow { 1024 } else { 16384 }) {
                    if slow {
                        read_tick += Duration::from_millis(1);
                        if let Some(remaining) = read_tick.checked_duration_since(Instant::now()) {
                            thread::sleep(remaining);
                        }
                    }
                    reader.read_exact(chunk)?;
                }
                require(
                    reader.read(&mut [0; 1])? == 0,
                    "client did not receive clean EOF",
                )?;
                Ok(received)
            })();
            if result.is_err() {
                worker_cancel.cancel();
            }
            (result, crate::take_packet_attempt_metrics())
        },
    );
    let (caller_result, target_result, application_result) = tokio::join!(
        caller,
        target_exchange(listener, &payload, banner, slow),
        fixture.serve(cancellation),
    );
    let client_cleanup = shutdown_client(client).await;
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    let caller_observation = caller_result
        .as_ref()
        .map(|(result, attempts)| (byte_observation(result), attempts));
    evidence(
        &format!("native banner={banner} pipeline={pipeline} slow={slow}"),
        &(&caller_observation, &client_cleanup),
        &byte_observation(&target_result),
        &application_result,
        metrics,
        &cleanup,
    );
    let (snapshot, _) = cleanup.unwrap();
    let client_report = client_cleanup.unwrap();
    let (received, attempts) = caller_result.unwrap();
    assert_eq!(received.unwrap(), payload);
    assert!(attempts.attempts >= 2);
    assert_eq!(attempts.attempts, attempts.exact_acked);
    assert_eq!(attempts.retries, 0);
    assert_eq!(attempts.failed_operations, 0);
    assert_eq!(attempts.unconfirmed_deliveries, 0);
    assert_eq!(target_result.unwrap(), payload);
    assert_eq!(
        application_result.unwrap().unwrap(),
        XhttpVlessApplicationTermination::EndOfStream
    );
    assert_eq!(client_report.parent_pools_observed(), 1);
    assert_eq!(snapshot.target_connect_attempts, 1);
    assert_eq!(snapshot.target_connect_completed, 1);
    assert_eq!(snapshot.completed, 1);
    assert_eq!(snapshot.failed, 0);
    assert_eq!(snapshot.bytes_up, payload.len() as u64);
    assert_eq!(
        snapshot.bytes_down,
        (payload.len() + if banner { BANNER.len() } else { 0 }) as u64
    );
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_silent_target_allows_wait_response_before_upload() {
    native_exchange(false, false, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_banner_target_preserves_native_two_stage_establishment() {
    native_exchange(true, false, false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_native_pipeline_and_slow_bidirectional_io_are_exact() {
    native_exchange(false, true, true).await;
}

// The manual peer below speaks real H1 and the existing reliable frame codec.
// It gives precise packet boundaries and a real TCP parent-loss injection.
struct WireDownlink {
    reader: BufReader<tokio::net::TcpStream>,
    decoder: DownlinkFrameDecoder,
    frames: VecDeque<DownlinkFrame>,
}

async fn response_head(
    reader: &mut BufReader<tokio::net::TcpStream>,
    method: &str,
) -> io::Result<H1ResponseHead> {
    let mut encoded = Vec::new();
    loop {
        let mut line = Vec::new();
        require_read(reader.read_until(b'\n', &mut line).await?)?;
        let done = line == b"\r\n";
        encoded.extend_from_slice(&line);
        require(encoded.len() <= 16384, "oversized test HTTP head")?;
        if done {
            break;
        }
    }
    match decode_h1_response_head(&encoded, method, H1CodecLimits::default()).map_err(diagnostic)? {
        H1HeadDecode::Complete { head, .. } => Ok(head),
        H1HeadDecode::Incomplete => Err(diagnostic("incomplete HTTP head")),
    }
}

async fn response_chunk(
    reader: &mut BufReader<tokio::net::TcpStream>,
) -> io::Result<Option<Vec<u8>>> {
    let mut line = String::new();
    require_read(reader.read_line(&mut line).await?)?;
    let size = usize::from_str_radix(line.trim().split(';').next().unwrap_or_default(), 16)
        .map_err(diagnostic)?;
    require(size <= 262_144, "oversized test H1 chunk")?;
    if size == 0 {
        loop {
            line.clear();
            require_read(reader.read_line(&mut line).await?)?;
            if line == "\r\n" {
                return Ok(None);
            }
        }
    }
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes).await?;
    let mut end = [0; 2];
    reader.read_exact(&mut end).await?;
    require(end == *b"\r\n", "invalid chunk delimiter")?;
    Ok(Some(bytes))
}

impl WireDownlink {
    async fn open(address: SocketAddr, ack: Option<u64>) -> io::Result<Self> {
        bounded(async {
            let mut reader = BufReader::new(tokio::net::TcpStream::connect(address).await?);
            let ack = ack.map_or_else(String::new, |value| format!("{RELIABLE_DOWNLINK_ACK_HEADER_NAME}: {value}\r\n"));
            reader.get_mut().write_all(format!(
                "GET /xhttp/async-test HTTP/1.1\r\nHost: example.com\r\n{RELIABLE_DOWNLINK_HEADER_NAME}: {RELIABLE_DOWNLINK_HEADER_VALUE}\r\n{ack}\r\n"
            ).as_bytes()).await?;
            let head = response_head(&mut reader, "GET").await?;
            require(head.status() == 200 && head.framing() == H1BodyFraming::Chunked, "reliable attach rejected")?;
            Ok(Self { reader, decoder: DownlinkFrameDecoder::new(), frames: VecDeque::new() })
        }).await
    }

    async fn frame(&mut self) -> io::Result<Option<DownlinkFrame>> {
        bounded(async {
            loop {
                if let Some(frame) = self.frames.pop_front() {
                    return Ok(Some(frame));
                }
                let Some(chunk) = response_chunk(&mut self.reader).await? else {
                    return Ok(None);
                };
                let mut offset = 0;
                while offset < chunk.len() {
                    let progress = self.decoder.push(&chunk[offset..]).map_err(diagnostic)?;
                    require(progress.consumed() != 0, "frame decoder made no progress")?;
                    offset += progress.consumed();
                    if let Some(frame) = progress.into_frame() {
                        self.frames.push_back(frame);
                    }
                }
            }
        })
        .await
    }

    async fn data(&mut self, minimum: usize) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        while bytes.len() < minimum {
            let frame = self
                .frame()
                .await?
                .ok_or_else(|| diagnostic("downlink ended before payload"))?;
            match frame.kind() {
                DownlinkFrameType::Data => bytes.extend_from_slice(frame.payload()),
                DownlinkFrameType::Close | DownlinkFrameType::Reset => {
                    return Err(diagnostic("downlink closed before payload"));
                }
                _ => {}
            }
        }
        Ok(bytes)
    }

    async fn finish(mut self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let mut closed = false;
        while let Some(frame) = self.frame().await? {
            match frame.kind() {
                DownlinkFrameType::Data => bytes.extend_from_slice(frame.payload()),
                DownlinkFrameType::Close => closed = true,
                DownlinkFrameType::Reset => return Err(diagnostic("unexpected reliable reset")),
                _ => {}
            }
        }
        require(closed, "missing reliable Close before HTTP EOF")?;
        Ok(bytes)
    }

    async fn finish_aborted(mut self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        loop {
            match self.frame().await {
                Ok(Some(frame)) => match frame.kind() {
                    DownlinkFrameType::Data => bytes.extend_from_slice(frame.payload()),
                    DownlinkFrameType::Reset => return Ok(bytes),
                    _ => {}
                },
                Ok(None) => return Ok(bytes),
                Err(error) if injected_abort(&error) => return Ok(bytes),
                Err(error) => return Err(error),
            }
        }
    }
}

fn wire_packet(destination: Destination, flow: Option<&str>, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::new();
    {
        let mut cursor = Cursor::new(&mut packet);
        outbound(flow)
            .send_request(&mut cursor, destination)
            .unwrap();
    }
    packet.extend_from_slice(payload);
    packet
}

async fn post_packet(address: SocketAddr, sequence: u64, packet: &[u8]) -> io::Result<()> {
    bounded(async {
        let mut reader = BufReader::new(tokio::net::TcpStream::connect(address).await?);
        reader.get_mut().write_all(format!(
            "POST /xhttp/async-test/{sequence} HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", packet.len()
        ).as_bytes()).await?;
        reader.get_mut().write_all(packet).await?;
        let head = response_head(&mut reader, "POST").await?;
        let expected_ack = sequence.to_string();
        require(head.status() == 200 && head.framing() == H1BodyFraming::ContentLength(0), "packet POST rejected")?;
        require(head.headers().iter().any(|header| header.name().eq_ignore_ascii_case(PACKET_ACK_HEADER_NAME) && header.value() == expected_ack.as_bytes()), "packet exact ACK absent")?;
        Ok(())
    }).await
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_coalesced_header_payload_and_parent_recovery_do_not_redial_or_replay_upload() {
    let fixture = Fixture::new(&core(None, "direct"), IO_BUDGET);
    let address = fixture.server.local_address();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = listener.local_addr().unwrap();
    let cancellation = CancellationToken::new();
    let workload = async {
        let result = async {
            let mut first = WireDownlink::open(address, None).await?;
            let packet = wire_packet(
                Destination {
                    port: target_address.port(),
                    address: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                },
                None,
                CLIENT_PAYLOAD,
            );
            post_packet(address, 0, &packet).await?;
            let first_data = first.data(2 + BANNER.len()).await?;
            require(
                first_data == [b"\0\0".as_slice(), BANNER].concat(),
                "initial VLESS response/banner changed",
            )?;
            // Drop the actual TCP stream. Offset zero deliberately requests
            // legal retained-byte replay; no second VLESS request is emitted.
            drop(first);
            let mut resumed = WireDownlink::open(address, Some(0)).await?;
            let replay = resumed.data(first_data.len()).await?;
            require(replay == first_data, "parent recovery replay changed bytes")?;
            post_packet(address, 0, &packet).await?; // Exact L1 duplicate, same ACK.
            post_packet(address, 1, TARGET_PAYLOAD).await?;
            resumed.finish().await
        }
        .await;
        if result.is_err() {
            cancellation.cancel();
        }
        result
    };
    let target = bounded(async {
        let (mut socket, _) = listener.accept().await?;
        socket.write_all(BANNER).await?;
        let expected = [CLIENT_PAYLOAD, TARGET_PAYLOAD].concat();
        let mut actual = vec![0; expected.len()];
        socket.read_exact(&mut actual).await?;
        socket.write_all(TARGET_PAYLOAD).await?;
        socket.shutdown().await?;
        let mut trailing = Vec::new();
        socket.read_to_end(&mut trailing).await?;
        require(trailing.is_empty(), "L1 duplicate reached target twice")?;
        require(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "recovery redialed target",
        )?;
        Ok(actual)
    });
    let (wire, target, application) =
        tokio::join!(workload, target, fixture.serve(cancellation.clone()));
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    evidence(
        "coalesced-parent-recovery",
        &byte_observation(&wire),
        &byte_observation(&target),
        &application,
        metrics,
        &cleanup,
    );
    let (snapshot, report) = cleanup.unwrap();
    assert_eq!(wire.unwrap(), TARGET_PAYLOAD);
    assert_eq!(target.unwrap(), [CLIENT_PAYLOAD, TARGET_PAYLOAD].concat());
    assert_eq!(
        application.unwrap().unwrap(),
        XhttpVlessApplicationTermination::EndOfStream
    );
    assert_eq!(snapshot.target_connect_attempts, 1);
    assert_eq!(snapshot.target_connect_completed, 1);
    assert_eq!(
        snapshot.bytes_up,
        (CLIENT_PAYLOAD.len() + TARGET_PAYLOAD.len()) as u64
    );
    assert!(report.transport().snapshot().accepted_connections() >= 5);
}

#[derive(Clone, Copy, Debug)]
enum IncompleteEnd {
    Cancel,
    Timeout,
    Drop,
}

fn incomplete_header_case(end: IncompleteEnd) {
    let thread_starts = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&thread_starts);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .on_thread_start(move || {
            observed.fetch_add(1, Ordering::SeqCst);
        })
        .build()
        .unwrap();
    runtime.block_on(async {
        let fixture = Fixture::new(&core(None, "direct"), Duration::from_millis(120));
        let address = fixture.server.local_address();
        let cancellation = CancellationToken::new();
        let setup = async {
            let downlink = WireDownlink::open(address, None).await?;
            post_packet(address, 0, &[0, 0x00, 0x11]).await?;
            let application = fixture.application().await?;
            Ok::<_, io::Error>((downlink, application))
        }
        .await;
        let result = match setup {
            Ok((downlink, application)) => {
                let service = Arc::clone(&fixture.service);
                let drive = async {
                    let mut handle = Box::pin(fixture.driver.handle(
                        service,
                        application,
                        cancellation.clone(),
                    ));
                    if matches!(end, IncompleteEnd::Timeout) {
                        return Some(handle.await);
                    }
                    tokio::select! {
                        result = &mut handle => return Some(result),
                        () = sleep(Duration::from_millis(20)) => {}
                    }
                    if matches!(end, IncompleteEnd::Drop) {
                        drop(handle); // The owned future itself is the injected Drop.
                        None
                    } else {
                        cancellation.cancel();
                        Some(handle.await)
                    }
                };
                let read = async {
                    if matches!(end, IncompleteEnd::Drop) {
                        downlink.finish_aborted().await
                    } else {
                        downlink.finish().await
                    }
                };
                let (termination, wire) = tokio::join!(drive, read);
                Ok((termination, wire))
            }
            Err(error) => Err(error),
        };
        // Shutdown itself uses a bounded blocking caller; capture before it.
        let candidate_thread_starts = thread_starts.load(Ordering::SeqCst);
        let metrics = fixture.driver.snapshot();
        let cleanup = fixture.shutdown().await;
        evidence(
            &format!("incomplete-{end:?}"),
            &candidate_thread_starts,
            &"no target",
            &result,
            metrics,
            &cleanup,
        );
        let (snapshot, _) = cleanup.unwrap();
        let (termination, wire) = result.unwrap();
        assert!(
            wire.unwrap().is_empty(),
            "incomplete header emitted VLESS success"
        );
        match end {
            IncompleteEnd::Cancel => assert!(matches!(
                termination,
                Some(Err(H1AsyncApplicationError::Cancelled))
            )),
            IncompleteEnd::Timeout => assert!(matches!(
                termination,
                Some(Err(H1AsyncApplicationError::Timeout("VLESS header")))
            )),
            IncompleteEnd::Drop => assert!(termination.is_none()),
        }
        assert_eq!(
            candidate_thread_starts, 0,
            "candidate allocated a runtime blocking worker"
        );
        assert_eq!(snapshot.target_connect_attempts, 0);
        assert_eq!(snapshot.peak_relay_futures, 0);
        assert_eq!(snapshot.bytes_down, 0);
        assert_eq!(snapshot.peak_applications, 1);
    });
}

#[test]
fn h1_async_incomplete_header_cancel_joins_without_blocking_worker() {
    incomplete_header_case(IncompleteEnd::Cancel);
}

#[test]
fn h1_async_incomplete_header_timeout_joins_without_blocking_worker() {
    incomplete_header_case(IncompleteEnd::Timeout);
}

#[test]
fn h1_async_incomplete_header_drop_retires_exact_owner_without_blocking_worker() {
    incomplete_header_case(IncompleteEnd::Drop);
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_unsupported_domain_vision_encryption_send_no_success_or_target_dial() {
    for case in 0..3 {
        let secret = base64url_no_pad(&[7; X25519_KEY_LEN]);
        let plan = match case {
            1 => core(Some("xtls-rprx-vision"), "direct"),
            2 => encrypted_core(&secret),
            _ => core(None, "direct"),
        };
        let fixture = Fixture::new(&plan, IO_BUDGET);
        let address = fixture.server.local_address();
        let cancellation = CancellationToken::new();
        let workload = async {
            let result = async {
                let downlink = WireDownlink::open(address, None).await?;
                if case != 2 {
                    let destination = Destination {
                        port: 1,
                        address: if case == 0 {
                            Address::Domain("origin.example".to_owned())
                        } else {
                            Address::Ipv4(std::net::Ipv4Addr::LOCALHOST)
                        },
                    };
                    let packet = wire_packet(
                        destination,
                        if case == 1 {
                            Some("xtls-rprx-vision")
                        } else {
                            None
                        },
                        &[],
                    );
                    post_packet(address, 0, &packet).await?;
                }
                downlink.finish().await
            }
            .await;
            if result.is_err() {
                cancellation.cancel();
            }
            result
        };
        let (wire, application) = tokio::join!(workload, fixture.serve(cancellation.clone()));
        let metrics = fixture.driver.snapshot();
        let cleanup = fixture.shutdown().await;
        evidence(
            &format!("unsupported-{case}"),
            &byte_observation(&wire),
            &"no target",
            &application,
            metrics,
            &cleanup,
        );
        let (snapshot, _) = cleanup.unwrap();
        assert!(
            wire.unwrap().is_empty(),
            "unsupported case {case} emitted VLESS success"
        );
        let expected = match case {
            0 => "domain destination",
            1 => "Vision body",
            _ => "VLESS Encryption",
        };
        assert!(
            matches!(application.unwrap(), Err(H1AsyncApplicationError::Unsupported(reason)) if reason == expected)
        );
        assert_eq!(snapshot.target_connect_attempts, 0);
        assert_eq!(snapshot.bytes_down, 0);
        assert_eq!(snapshot.failed, 1);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_legacy_rejection_closes_the_claimed_application() {
    let fixture = Fixture::new(&core(None, "direct"), IO_BUDGET);
    let address = fixture.server.local_address();
    let workload = bounded(async {
        let mut reader = BufReader::new(tokio::net::TcpStream::connect(address).await?);
        reader
            .get_mut()
            .write_all(
                b"GET /xhttp/async-test HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
            )
            .await?;
        let head = response_head(&mut reader, "GET").await?;
        require(head.status() == 200, "legacy response was not committed")?;
        let mut bytes = Vec::new();
        loop {
            match response_chunk(&mut reader).await {
                Ok(Some(chunk)) => bytes.extend_from_slice(&chunk),
                Ok(None) => break,
                Err(error) if injected_abort(&error) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(bytes)
    });
    let (wire, application) = tokio::join!(workload, fixture.serve(CancellationToken::new()));
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    evidence(
        "legacy-rejection",
        &byte_observation(&wire),
        &"no target",
        &application,
        metrics,
        &cleanup,
    );
    let (snapshot, _) = cleanup.unwrap();
    assert_eq!(wire.unwrap(), [] as [u8; 0]);
    assert!(matches!(
        application.unwrap(),
        Err(H1AsyncApplicationError::Unsupported("legacy stream-down"))
    ));
    assert_eq!(snapshot.target_connect_attempts, 0);
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "Keep both real sessions and all cleanup evidence together"
)]
async fn h1_async_one_session_cancel_preserves_other_session_in_same_real_parent_pool() {
    let fixture = Fixture::new(&core(None, "direct"), IO_BUDGET);
    let client = fixture.client();
    let first_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first_address = first_listener.local_addr().unwrap();
    let second_address = second_listener.local_addr().unwrap();
    let first_cancel = CancellationToken::new();
    let second_cancel = CancellationToken::new();
    let cancel_from_client = first_cancel.clone();
    let first_on_error = first_cancel.clone();
    let second_on_error = second_cancel.clone();
    let worker_client = Arc::clone(&client);
    let (first_closed_sender, first_closed_receiver) = sync_mpsc::channel();
    let caller = tokio::task::spawn_blocking(move || -> io::Result<(String, String, Vec<u8>)> {
        let result = (|| {
            let first = worker_client
                .establish(
                    &ip_destination(first_address),
                    Instant::now() + IO_BUDGET,
                    &CancellationToken::new(),
                )
                .map_err(diagnostic)?;
            let second = worker_client
                .establish(
                    &ip_destination(second_address),
                    Instant::now() + IO_BUDGET,
                    &CancellationToken::new(),
                )
                .map_err(diagnostic)?;
            let (mut first_reader, first_writer) = first.into_parts();
            let (mut second_reader, mut second_writer) = second.into_parts();
            let first_id = first_writer
                .experimental_h1_session_id()
                .ok_or_else(|| diagnostic("first H1 session ID absent"))?
                .to_owned();
            let second_id = second_writer
                .experimental_h1_session_id()
                .ok_or_else(|| diagnostic("second H1 session ID absent"))?
                .to_owned();
            cancel_from_client.cancel();
            // Application cancellation is an orderly Close at the H1 peer.
            require(
                first_reader.read(&mut [0; 1])? == 0,
                "cancelled session did not terminate",
            )?;
            first_closed_receiver
                .recv_timeout(IO_BUDGET)
                .map_err(diagnostic)?;
            second_writer.write_all(CLIENT_PAYLOAD)?;
            second_writer.flush()?;
            let mut actual = vec![0; CLIENT_PAYLOAD.len()];
            second_reader.read_exact(&mut actual)?;
            require(
                second_reader.read(&mut [0; 1])? == 0,
                "second session did not end cleanly",
            )?;
            drop((first_reader, first_writer, second_reader, second_writer));
            Ok((first_id, second_id, actual))
        })();
        if result.is_err() {
            first_on_error.cancel();
            second_on_error.cancel();
        }
        result
    });
    let first_target = bounded(async {
        let (mut socket, _) = first_listener.accept().await?;
        let mut actual = Vec::new();
        socket.read_to_end(&mut actual).await?;
        first_closed_sender.send(()).map_err(diagnostic)?;
        require(
            timeout(Duration::from_millis(20), first_listener.accept())
                .await
                .is_err(),
            "first target redialed",
        )?;
        Ok(actual)
    });
    let applications = async {
        let first = fixture.application().await?;
        let first_id = first
            .experimental_session_id()
            .ok_or_else(|| diagnostic("first application ID absent"))?
            .to_owned();
        let first_future = fixture
            .driver
            .handle(Arc::clone(&fixture.service), first, first_cancel);
        let second_future = async {
            let second = fixture.application().await?;
            let second_id = second
                .experimental_session_id()
                .ok_or_else(|| diagnostic("second application ID absent"))?
                .to_owned();
            let result = fixture
                .driver
                .handle(Arc::clone(&fixture.service), second, second_cancel)
                .await;
            Ok::<_, io::Error>((second_id, result))
        };
        let (first_result, second_result) = tokio::join!(first_future, second_future);
        Ok::<_, io::Error>((first_id, first_result, second_result?))
    };
    let (caller, first_target, second_target, applications) = tokio::join!(
        caller,
        first_target,
        target_exchange(second_listener, CLIENT_PAYLOAD, false, false),
        applications,
    );
    let client_cleanup = shutdown_client(client).await;
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    evidence(
        "same-parent-local-cancel",
        &(&caller, &client_cleanup),
        &(
            byte_observation(&first_target),
            byte_observation(&second_target),
        ),
        &applications,
        metrics,
        &cleanup,
    );
    let (snapshot, report) = cleanup.unwrap();
    let client_report = client_cleanup.unwrap();
    let (first_id, second_id, received) = caller.unwrap().unwrap();
    let (first_application_id, first_result, (second_application_id, second_result)) =
        applications.unwrap();
    assert_ne!(first_id, second_id);
    assert_eq!(first_id, first_application_id);
    assert_eq!(second_id, second_application_id);
    assert_eq!(first_target.unwrap(), [] as [u8; 0]);
    assert_eq!(second_target.unwrap(), CLIENT_PAYLOAD);
    assert_eq!(received, CLIENT_PAYLOAD);
    assert_eq!(
        first_result.unwrap(),
        XhttpVlessApplicationTermination::Cancelled
    );
    assert_eq!(
        second_result.unwrap(),
        XhttpVlessApplicationTermination::EndOfStream
    );
    assert_eq!(client_report.parent_pools_observed(), 1);
    assert_eq!(client_report.parent_pools_closed(), 1);
    assert_eq!(snapshot.target_connect_attempts, 2);
    assert_eq!(snapshot.peak_applications, 2);
    assert_eq!(snapshot.cancelled, 1);
    assert_eq!(snapshot.completed, 1);
    // This endpoint admits at most three physical sockets; both retained
    // downlinks plus packet/control requests necessarily use the same pool.
    assert!(report.transport().snapshot().peak_connections() <= 3);
}

async fn silent_target_until_eof(listener: tokio::net::TcpListener) -> io::Result<Vec<u8>> {
    bounded(async {
        let (mut socket, _) = listener.accept().await?;
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes).await?;
        require(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "silent target redialed",
        )?;
        Ok(bytes)
    })
    .await
}

async fn established_terminal_case(drop_future: bool) {
    let fixture = Fixture::new(
        &core(None, "direct"),
        if drop_future {
            IO_BUDGET
        } else {
            Duration::from_millis(150)
        },
    );
    let address = fixture.server.local_address();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = listener.local_addr().unwrap();
    let cancellation = CancellationToken::new();
    let (established_sender, established_receiver) = oneshot::channel();
    let workload = async {
        let result = async {
            let mut downlink = WireDownlink::open(address, None).await?;
            let packet = wire_packet(
                Destination {
                    port: target_address.port(),
                    address: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
                },
                None,
                &[],
            );
            post_packet(address, 0, &packet).await?;
            let success = downlink.data(2).await?;
            require(success == [0, 0], "established response changed")?;
            established_sender
                .send(())
                .map_err(|()| diagnostic("application ended before response observation"))?;
            let tail = if drop_future {
                downlink.finish_aborted().await?
            } else {
                downlink.finish().await?
            };
            require(tail.is_empty(), "silent target produced bytes")?;
            Ok::<_, io::Error>(success)
        }
        .await;
        if result.is_err() {
            cancellation.cancel();
        }
        result
    };
    let target = silent_target_until_eof(listener);
    let application = async {
        let application = fixture.application().await?;
        let mut handle = Box::pin(fixture.driver.handle(
            Arc::clone(&fixture.service),
            application,
            cancellation.clone(),
        ));
        if !drop_future {
            return Ok(Some(handle.await));
        }
        tokio::select! {
            result = &mut handle => Ok(Some(result)),
            ready = established_receiver => {
                ready.map_err(diagnostic)?;
                // Both relay futures are live, and the target TCP socket is
                // owned by the future being dropped. No JoinHandle is aborted.
                drop(handle);
                Ok::<_, io::Error>(None)
            }
        }
    };
    let (wire, target, application) = tokio::join!(workload, target, application);
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    evidence(
        &format!("established drop={drop_future}"),
        &byte_observation(&wire),
        &byte_observation(&target),
        &application,
        metrics,
        &cleanup,
    );
    let (snapshot, _) = cleanup.unwrap();
    assert_eq!(wire.unwrap(), [0, 0]);
    assert_eq!(target.unwrap(), [] as [u8; 0]);
    let application = application.unwrap();
    if drop_future {
        assert!(application.is_none());
        assert_eq!(snapshot.completed, 0);
        assert_eq!(snapshot.failed, 0);
    } else {
        assert!(
            matches!(application, Some(Err(H1AsyncApplicationError::Lifecycle(XhttpVlessApplicationError::Direction { source: XhttpVlessDirectionError::Io(error), .. }))) if error.kind() == io::ErrorKind::TimedOut)
        );
        assert_eq!(snapshot.timeouts, 1);
        assert_eq!(snapshot.failed, 1);
    }
    assert_eq!(snapshot.target_connect_attempts, 1);
    assert_eq!(snapshot.target_connect_completed, 1);
    assert_eq!(snapshot.peak_relay_futures, 2);
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_established_idle_read_timeout_preserves_failure_and_closes_target() {
    established_terminal_case(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_established_future_drop_joins_target_and_both_relay_owners() {
    established_terminal_case(true).await;
}

const AFTER_RETRY: &[u8] = b"after-retry";

#[derive(Debug)]
struct RetryCallerEvidence {
    session: String,
    sibling: String,
    before: crate::VlessPayloadProgress,
    after_retry: crate::VlessPayloadProgress,
    prior_attempts: crate::PacketAttemptMetrics,
    received: Vec<u8>,
    sibling_received: Vec<u8>,
}

fn exact_client_eof(
    reader: &mut crate::VlessXhttpClientReadHalf,
    length: usize,
) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes)?;
    require(
        reader.read(&mut [0; 1])? == 0,
        "native client did not receive exact EOF",
    )?;
    Ok(bytes)
}

fn retry_caller(
    client: &VlessXhttpH1ClientEndpoint,
    addresses: [SocketAddr; 2],
    cancellation: &CancellationToken,
    identity: oneshot::Sender<String>,
    ready: &sync_mpsc::Receiver<()>,
) -> io::Result<RetryCallerEvidence> {
    let first = client
        .establish(
            &ip_destination(addresses[0]),
            Instant::now() + IO_BUDGET,
            cancellation,
        )
        .map_err(diagnostic)?;
    let second = client
        .establish(
            &ip_destination(addresses[1]),
            Instant::now() + IO_BUDGET,
            cancellation,
        )
        .map_err(diagnostic)?;
    let (mut reader, mut writer) = first.into_parts();
    let (mut sibling_reader, mut sibling_writer) = second.into_parts();
    let session = writer
        .experimental_h1_session_id()
        .ok_or_else(|| diagnostic("missing main H1 UUID"))?
        .to_owned();
    let sibling = sibling_writer
        .experimental_h1_session_id()
        .ok_or_else(|| diagnostic("missing sibling H1 UUID"))?
        .to_owned();
    writer.write_all(CLIENT_PAYLOAD)?; // seq1 is confirmed before seq2 is offered.
    writer.flush()?;
    let before = writer.payload_progress();
    let prior_attempts = crate::take_packet_attempt_metrics();
    eprintln!(
        "H1_ASYNC_R4 seq1_ack session={session} progress={before:?} attempts={prior_attempts:?}"
    );
    identity
        .send(session.clone())
        .map_err(|_| diagnostic("gate installer ended"))?;
    ready.recv_timeout(IO_BUDGET).map_err(diagnostic)?;
    writer.write_all(TARGET_PAYLOAD)?; // Exactly one outer call; R4 owns any retry.
    writer.flush()?;
    let after_retry = writer.payload_progress();
    writer.write_all(AFTER_RETRY)?;
    writer.flush()?;
    sibling_writer.write_all(CLIENT_PAYLOAD)?;
    sibling_writer.flush()?;
    let length = CLIENT_PAYLOAD.len() + TARGET_PAYLOAD.len() + AFTER_RETRY.len();
    let received = exact_client_eof(&mut reader, length)?;
    let sibling_received = exact_client_eof(&mut sibling_reader, CLIENT_PAYLOAD.len())?;
    Ok(RetryCallerEvidence {
        session,
        sibling,
        before,
        after_retry,
        prior_attempts,
        received,
        sibling_received,
    })
}

async fn retry_target(
    listener: tokio::net::TcpListener,
    admitted: oneshot::Sender<()>,
) -> io::Result<Vec<u8>> {
    bounded(async {
        let (mut socket, _) = listener.accept().await?;
        let length = CLIENT_PAYLOAD.len() + TARGET_PAYLOAD.len();
        let mut bytes = vec![0; length + AFTER_RETRY.len()];
        socket.read_exact(&mut bytes[..length]).await?;
        admitted
            .send(())
            .map_err(|()| diagnostic("packet loss coordinator ended"))?;
        socket.read_exact(&mut bytes[length..]).await?;
        socket.write_all(&bytes).await?;
        socket.shutdown().await?;
        let mut trailing = Vec::new();
        socket.read_to_end(&mut trailing).await?;
        require(trailing.is_empty(), "R4 retry duplicated target payload")?;
        require(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "R4 retry redialed target",
        )?;
        Ok(bytes)
    })
    .await
}

async fn serve_pair(
    fixture: &Fixture,
    cancellation: CancellationToken,
) -> io::Result<[ApplicationResult; 2]> {
    let first = fixture.application().await?;
    let first = fixture
        .driver
        .handle(Arc::clone(&fixture.service), first, cancellation.clone());
    let (first, second) = tokio::join!(first, fixture.serve(cancellation));
    Ok([first, second?])
}

async fn disconnect_admitted_packet(
    fixture: &Fixture,
    identity: oneshot::Receiver<String>,
    ready: sync_mpsc::Sender<()>,
    admitted: oneshot::Receiver<()>,
    cancellation: &CancellationToken,
) -> io::Result<Arc<crate::xhttp_h1_test_hooks::PacketHeadGate>> {
    let session = bounded(async { identity.await.map_err(diagnostic) }).await?;
    let gate = fixture
        .server
        .install_packet_head_gate_for_test(&session, 2);
    let result = bounded(async {
        ready.send(()).map_err(diagnostic)?;
        let entered = gate.wait_entered().await;
        require(
            entered.status == 200 && entered.ack.as_deref() == Some("2"),
            "selected packet was not admitted with exact ACK",
        )?;
        admitted.await.map_err(diagnostic)?; // Actual target read, not just registry acceptance.
        gate.disconnect(); // Close only this POST TCP owner before response bytes.
        Ok(())
    })
    .await;
    gate.release(); // Also releases a held response on every failed setup path.
    if result.is_err() {
        cancellation.cancel();
    }
    result.map(|()| gate)
}

fn assert_retry_evidence(
    caller: &RetryCallerEvidence,
    attempts: crate::PacketAttemptMetrics,
    records: &[crate::xhttp_h1_test_hooks::PacketHeadObservation],
) {
    let expected = [CLIENT_PAYLOAD, TARGET_PAYLOAD, AFTER_RETRY].concat();
    assert_ne!(caller.session, caller.sibling);
    assert_eq!(caller.received, expected);
    assert_eq!(caller.sibling_received, CLIENT_PAYLOAD);
    assert_eq!(caller.before.submitted(), CLIENT_PAYLOAD.len());
    assert_eq!(caller.before.acknowledged(), CLIENT_PAYLOAD.len());
    assert_eq!(caller.before.uncertain(), 0);
    assert_eq!(
        caller.after_retry.submitted(),
        CLIENT_PAYLOAD.len() + TARGET_PAYLOAD.len()
    );
    assert_eq!(
        caller.after_retry.acknowledged(),
        CLIENT_PAYLOAD.len() + TARGET_PAYLOAD.len()
    );
    assert_eq!(caller.after_retry.uncertain(), 0);
    assert_eq!(caller.prior_attempts.attempts, 3); // Two VLESS heads and main seq1.
    assert_eq!(caller.prior_attempts.exact_acked, 3);
    assert_eq!(caller.prior_attempts.retries, 0);
    assert_eq!(caller.prior_attempts.failed_operations, 0);
    assert_eq!(caller.prior_attempts.unconfirmed_deliveries, 0);
    assert_eq!(attempts.retries, 1);
    assert_eq!(attempts.attempts, 4); // seq2 twice, seq3 once, sibling seq1 once.
    assert_eq!(attempts.exact_acked, 3);
    assert_eq!(attempts.failed_operations, 0);
    assert_eq!(attempts.unconfirmed_deliveries, 0);
    assert_eq!(records.len(), 2);
    assert_ne!(records[0].connection_id, records[1].connection_id);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, TARGET_PAYLOAD);
    for record in records {
        assert_eq!(record.session_id, caller.session);
        assert_eq!(record.sequence, 2);
        assert_eq!(record.status, 200);
        assert_eq!(record.ack.as_deref(), Some("2"));
        assert_eq!(record.payload_len, TARGET_PAYLOAD.len());
        assert_eq!(record.payload_sha256.as_slice(), digest.as_ref());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_native_r4_retry_after_target_admission_preserves_exact_ack_and_sibling() {
    let fixture = Fixture::new(&core(None, "direct"), IO_BUDGET);
    let client = fixture.client();
    let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addresses = [first.local_addr().unwrap(), second.local_addr().unwrap()];
    let cancellation = CancellationToken::new();
    let (identity_tx, identity_rx) = oneshot::channel();
    let (ready_tx, ready_rx) = sync_mpsc::channel();
    let (admitted_tx, admitted_rx) = oneshot::channel();
    let worker_client = Arc::clone(&client);
    let worker_cancel = cancellation.clone();
    let caller = tokio::task::spawn_blocking(move || {
        let _previous = crate::take_packet_attempt_metrics();
        let result = retry_caller(
            &worker_client,
            addresses,
            &worker_cancel,
            identity_tx,
            &ready_rx,
        );
        let attempts = crate::take_packet_attempt_metrics();
        if result.is_err() {
            worker_cancel.cancel();
        }
        (result, attempts)
    });
    let (caller, target, sibling, application, gate) = tokio::join!(
        caller,
        retry_target(first, admitted_tx),
        target_exchange(second, CLIENT_PAYLOAD, false, false),
        serve_pair(&fixture, cancellation.clone()),
        disconnect_admitted_packet(&fixture, identity_rx, ready_tx, admitted_rx, &cancellation),
    );
    let records = gate.as_ref().map(|gate| gate.records());
    let client_cleanup = shutdown_client(client).await;
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    evidence(
        "native-r4-post-head-loss",
        &(&caller, &records, &client_cleanup),
        &(byte_observation(&target), byte_observation(&sibling)),
        &application,
        metrics,
        &cleanup,
    );
    let (snapshot, _) = cleanup.unwrap();
    let client_report = client_cleanup.unwrap();
    let (caller, attempts) = caller.unwrap();
    assert_retry_evidence(&caller.unwrap(), attempts, &records.unwrap());
    assert_eq!(
        target.unwrap(),
        [CLIENT_PAYLOAD, TARGET_PAYLOAD, AFTER_RETRY].concat()
    );
    assert_eq!(sibling.unwrap(), CLIENT_PAYLOAD);
    for result in application.unwrap() {
        assert_eq!(
            result.unwrap(),
            XhttpVlessApplicationTermination::EndOfStream
        );
    }
    assert_eq!(client_report.parent_pools_observed(), 1);
    assert_eq!(snapshot.target_connect_attempts, 2);
    assert_eq!(snapshot.target_connect_completed, 2);
    assert_eq!(snapshot.completed, 2);
    assert_eq!(snapshot.failed, 0);
    assert_eq!(snapshot.active_actor_writes, 0);
}

#[derive(Debug)]
struct PressureRead {
    session: String,
    bytes: Vec<u8>,
    aborted: bool,
}

#[derive(Debug)]
struct PressureObservation {
    session: String,
    occupied: usize,
    capacity: usize,
    pending: H1AsyncApplicationSnapshot,
    cancelled: H1AsyncApplicationSnapshot,
}

fn pressure_caller(
    client: &VlessXhttpH1ClientEndpoint,
    target: SocketAddr,
    cancellation: &CancellationToken,
    established: oneshot::Sender<String>,
    read: &sync_mpsc::Receiver<()>,
) -> io::Result<PressureRead> {
    // The request scope remains independent of application cancellation so
    // its real reliable reader can drain the server's terminal response.
    let session = client
        .establish(
            &ip_destination(target),
            Instant::now() + IO_BUDGET,
            &CancellationToken::new(),
        )
        .map_err(diagnostic)?;
    let (mut reader, writer) = session.into_parts();
    let session = writer
        .experimental_h1_session_id()
        .ok_or_else(|| diagnostic("missing pressure H1 UUID"))?
        .to_owned();
    established
        .send(session.clone())
        .map_err(|_| diagnostic("pressure coordinator ended"))?;
    read.recv_timeout(IO_BUDGET).map_err(diagnostic)?;
    let mut bytes = Vec::new();
    let mut buffer = [0; 16_384];
    let aborted = loop {
        match reader.read(&mut buffer) {
            Ok(0) => break false,
            Ok(count) => bytes.extend_from_slice(&buffer[..count]),
            Err(error) if cancellation.is_cancelled() && injected_abort(&error) => break true,
            Err(error) => return Err(error),
        }
    };
    drop((reader, writer));
    Ok(PressureRead {
        session,
        bytes,
        aborted,
    })
}

async fn pressure_target(
    listener: tokio::net::TcpListener,
    start: oneshot::Receiver<()>,
    payload: &[u8],
    cancellation: &CancellationToken,
) -> io::Result<usize> {
    bounded(async {
        let (mut socket, _) = listener.accept().await?;
        start.await.map_err(diagnostic)?;
        let mut sent = 0;
        while sent < payload.len() {
            match socket.write(&payload[sent..]).await {
                Ok(0) => return Err(diagnostic("target write made no progress")),
                Ok(count) => sent += count,
                Err(error) if cancellation.is_cancelled() && injected_abort(&error) => break,
                Err(error) => return Err(error),
            }
        }
        let mut extra = Vec::new();
        match socket.read_to_end(&mut extra).await {
            Ok(_) => {}
            Err(error) if cancellation.is_cancelled() && injected_abort(&error) => {}
            Err(error) => return Err(error),
        }
        require(
            extra.is_empty(),
            "pressure target received unexpected upload",
        )?;
        require(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "pressure target was redialed",
        )?;
        Ok(sent)
    })
    .await
}

async fn cancel_saturated_downlink(
    fixture: &Fixture,
    gate: &crate::xhttp_h1_test_hooks::DownlinkConsumeGate,
    established: oneshot::Receiver<String>,
    target_start: oneshot::Sender<()>,
    read_start: sync_mpsc::Sender<()>,
    cancellation: &CancellationToken,
) -> io::Result<PressureObservation> {
    let result = bounded(async {
        let session = established.await.map_err(diagnostic)?;
        require(
            gate.session_id().as_deref() == Some(session.as_str()),
            "consume gate bound another UUID",
        )?;
        let before = fixture.driver.snapshot().actor_write_pending_polls;
        gate.pause();
        target_start
            .send(())
            .map_err(|()| diagnostic("pressure target ended"))?;
        gate.wait_entered().await;
        let (occupied, capacity, pending) = loop {
            let snapshot = fixture.driver.snapshot();
            if let Some((occupied, capacity)) = gate.queue_occupancy()
                && occupied == capacity
                && capacity > 0
                && snapshot.active_actor_writes == 1
                && snapshot.actor_write_pending_polls > before
            {
                break (occupied, capacity, snapshot);
            }
            tokio::task::yield_now().await;
        };
        eprintln!("H1_ASYNC_PRESSURE saturated session={session} occupied={occupied} capacity={capacity} pending={pending:?}");
        cancellation.cancel();
        let cancelled = loop {
            let snapshot = fixture.driver.snapshot();
            if snapshot.active_actor_writes == 0 {
                break snapshot;
            }
            tokio::task::yield_now().await;
        };
        Ok(PressureObservation {
            session,
            occupied,
            capacity,
            pending,
            cancelled,
        })
    })
    .await;
    // Neither an assertion nor a failed observation may strand the owned
    // transport behind the gate. Release also permits normal Close drain.
    if result.is_err() {
        cancellation.cancel();
    }
    gate.release();
    let resumed = read_start.send(()).map_err(diagnostic);
    result.and_then(|observation| resumed.map(|()| observation))
}

fn assert_pressure_evidence(
    read: &PressureRead,
    observation: &PressureObservation,
    payload: &[u8],
    sent: usize,
    attempts: crate::PacketAttemptMetrics,
) {
    assert_eq!(read.session, observation.session);
    assert_eq!(observation.occupied, observation.capacity);
    assert!(observation.capacity > 0);
    assert_eq!(observation.pending.active_actor_writes, 1);
    assert!(observation.pending.actor_write_pending_polls > 0);
    assert_eq!(observation.cancelled.active_actor_writes, 0);
    assert_ne!(read.bytes, [] as [u8; 0]);
    assert!(read.bytes.len() <= sent && sent <= payload.len());
    assert_eq!(read.bytes, payload[..read.bytes.len()]);
    assert_eq!(attempts.attempts, 1);
    assert_eq!(attempts.exact_acked, 1);
    assert_eq!(attempts.retries, 0);
    assert_eq!(attempts.failed_operations, 0);
    assert_eq!(attempts.unconfirmed_deliveries, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_native_full_downlink_queue_cancellation_wakes_pending_actor_write() {
    let fixture = Fixture::new(&core(None, "direct"), IO_BUDGET);
    let client = fixture.client();
    let gate = fixture.server.install_downlink_consume_gate_for_test("");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let payload: Vec<u8> = (0..262_144)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    let cancellation = CancellationToken::new();
    let (established_tx, established_rx) = oneshot::channel();
    let (target_tx, target_rx) = oneshot::channel();
    let (read_tx, read_rx) = sync_mpsc::channel();
    let worker_client = Arc::clone(&client);
    let worker_cancel = cancellation.clone();
    let caller = tokio::task::spawn_blocking(move || {
        let _previous = crate::take_packet_attempt_metrics();
        let result = pressure_caller(
            &worker_client,
            address,
            &worker_cancel,
            established_tx,
            &read_rx,
        );
        let attempts = crate::take_packet_attempt_metrics();
        if result.is_err() {
            worker_cancel.cancel();
        }
        (result, attempts)
    });
    let (caller, target, application, observation) = tokio::join!(
        caller,
        pressure_target(listener, target_rx, &payload, &cancellation),
        fixture.serve(cancellation.clone()),
        cancel_saturated_downlink(
            &fixture,
            &gate,
            established_rx,
            target_tx,
            read_tx,
            &cancellation
        ),
    );
    gate.release();
    let client_cleanup = shutdown_client(client).await;
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    let main = caller.as_ref().map(|(result, attempts)| {
        (
            result
                .as_ref()
                .map(|read| (&read.session, read.bytes.len(), read.aborted)),
            attempts,
        )
    });
    evidence(
        "native-hard-backpressure",
        &(&main, &observation, &client_cleanup),
        &target,
        &application,
        metrics,
        &cleanup,
    );
    let (snapshot, _) = cleanup.unwrap();
    let client_report = client_cleanup.unwrap();
    let (read, attempts) = caller.unwrap();
    assert_pressure_evidence(
        &read.unwrap(),
        &observation.unwrap(),
        &payload,
        target.unwrap(),
        attempts,
    );
    assert_eq!(
        application.unwrap().unwrap(),
        XhttpVlessApplicationTermination::Cancelled
    );
    assert_eq!(client_report.parent_pools_observed(), 1);
    assert_eq!(snapshot.target_connect_attempts, 1);
    assert_eq!(snapshot.target_connect_completed, 1);
    assert_eq!(snapshot.cancelled, 1);
    assert_eq!(snapshot.failed, 0);
    assert_eq!(snapshot.active_actor_writes, 0);
    assert_eq!(gate.queue_occupancy(), None);
}
