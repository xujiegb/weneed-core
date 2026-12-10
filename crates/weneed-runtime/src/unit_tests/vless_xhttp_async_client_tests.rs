// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native-client qualification against the default H1 application bridge.
//! No server candidate driver or synchronous client fallback is selected.
//!
//! Fixture correction after native-lib03/test-1.log: the original Concurrent
//! case sent eight 16KiB POSTs before response validation while the fixture's
//! application dispatcher could still be in its 1ms admission wait. Header
//! plus three payload POSTs exhausted the configured four-packet inbox; the
//! fifth POST was rejected before the application was taken. Those original
//! failure/source/EXE records remain intact. This was real bounded admission
//! rejection, not silent byte loss. The applicable startup-pipeline contract
//! covers an initial payload call, so this case uses one 131072B caller write;
//! the existing 64KiB product cap divides it into two POSTs (three including
//! the VLESS header, within the unchanged four-entry inbox). native-lib04
//! completed exact business but retained a mistaken two-total-POST assertion.
//! This correction follows the unchanged product cap, retaining both failures.
//! The caller write remains at the already configured payload limit.
//! It still uses `begin.into_parts` and concurrent read/write without waiting
//! for the VLESS response. Slow retains 64 payload POSTs and concurrent I/O.

use std::future::{Future, poll_fn};

#[cfg(feature = "experimental-h1-async-socks")]
#[path = "core_host_native_tests.rs"]
mod core_host_native;

#[path = "vless_xhttp_async_establishment_diagnostics_tests.rs"]
mod establishment_diagnostics;

#[path = "vless_xhttp_async_global_cancel_tests.rs"]
mod global_cancel;
#[path = "vless_xhttp_async_recovery_tests.rs"]
mod recovery;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::Poll;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use weneed_config_adapter::{parse_core_config_json, parse_outbound_handler_json};
use weneed_routing_core::{
    DialError, Dialer, DomainName, FirstAddress, Host, Network, ResolveError, ResolveQuery,
    Resolver,
};

use super::*;
use crate::{
    AllowAllSocketPolicy, H1CodecLimits, H1PacketPoolPolicy, H1ServerPolicy, H1ServerTimeouts,
    PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose, VlessTcpService,
    VlessXhttpH1ClientEndpointPlan, VlessXhttpH1ClientEndpointPolicy,
    XhttpH1PacketApplicationRouter, XhttpH1PacketEndpointReport, XhttpVlessApplicationTermination,
};

const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const BUDGET: Duration = Duration::from_secs(8);
const START_BUDGET: Duration = Duration::from_secs(3);
const BANNER: &[u8] = b"native-h1-target-banner";
const CANCEL_PREFIX: usize = 17;
const REPEATS: usize = 3;
#[cfg(feature = "experimental-h1-async-socks")]
use crate::xhttp_vless_application::{
    bridge_observation::BridgeProbe, controlled_close_observation::ControlledCloseGate,
};

fn failure(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

fn require(condition: bool, message: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(failure(message))
    }
}

fn outbound(server: SocketAddr) -> weneed_config_adapter::OutboundHandlerPlan {
    parse_outbound_handler_json(&format!(
        r#"{{
            "protocol":"vless","tag":"native-h1-qualification",
            "settings":{{"address":"{}","port":{},"id":"{UUID}","encryption":"none"}},
            "streamSettings":{{"network":"xhttp","security":"none","xhttpSettings":{{
                "host":"example.com","path":"/xhttp/","mode":"packet-up",
                "headers":{{"User-Agent":"curl"}},"uplinkDataPlacement":"body",
                "scMaxEachPostBytes":131072,"scMaxBufferedPosts":4,
                "xmux":{{"maxConnections":1,"hMaxRequestTimes":100000}}
            }}}}
        }}"#,
        server.ip(),
        server.port()
    ))
    .unwrap()
}

fn client_policy() -> VlessXhttpH1ClientEndpointPolicy {
    client_policy_with_lifetime(Duration::from_secs(10))
}

fn client_policy_with_lifetime(max_lifetime: Duration) -> VlessXhttpH1ClientEndpointPolicy {
    VlessXhttpH1ClientEndpointPolicy::new(
        H1PacketPoolPolicy::new(
            Some(3),
            Duration::from_secs(2),
            Duration::from_secs(2),
            max_lifetime,
            Duration::from_secs(2),
            Duration::from_secs(2),
            H1CodecLimits::default(),
        )
        .unwrap(),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap()
}

fn server_policy() -> H1ServerPolicy {
    server_policy_with_lifetime(Duration::from_secs(10))
}

fn server_policy_with_lifetime(max_lifetime: Duration) -> H1ServerPolicy {
    H1ServerPolicy::new(
        8,
        32,
        H1ServerTimeouts::new(
            Duration::from_secs(2),
            Duration::from_secs(3),
            max_lifetime,
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
        .unwrap(),
        H1CodecLimits::default(),
    )
    .unwrap()
}

struct LiteralResolver;

impl Resolver for LiteralResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("literal native H1 target unexpectedly entered DNS")
    }
}

struct TargetDialer {
    address: SocketAddr,
    calls: Arc<AtomicUsize>,
    budget: Duration,
}

impl Dialer for TargetDialer {
    type Connection = TcpStream;

    fn dial(&self, _: &weneed_routing_core::Destination) -> Result<TcpStream, DialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let socket = TcpStream::connect_timeout(&self.address, START_BUDGET)
            .map_err(|error| DialError::new(error.to_string()))?;
        socket
            .set_read_timeout(Some(self.budget))
            .map_err(|error| DialError::new(error.to_string()))?;
        socket
            .set_write_timeout(Some(self.budget))
            .map_err(|error| DialError::new(error.to_string()))?;
        Ok(socket)
    }
}

#[derive(Debug)]
struct ServerOutcome {
    application: Result<XhttpVlessApplicationTermination, String>,
    shutdown: Result<XhttpH1PacketEndpointReport, String>,
}

/// One explicit fixture caller owns the default bridge's runtime. The bridge
/// keeps its existing blocking workers; dropping this owner joins all of them.
struct DefaultServer {
    address: SocketAddr,
    stop: CancellationToken,
    worker: Option<JoinHandle<Result<ServerOutcome, String>>>,
    dials: Arc<AtomicUsize>,
    #[cfg(feature = "experimental-h1-async-socks")]
    application_gate: Option<ControlledCloseGate>,
}

impl DefaultServer {
    fn new(target: SocketAddr) -> io::Result<Self> {
        Self::with_budget(target, BUDGET)
    }

    fn with_budget(target: SocketAddr, budget: Duration) -> io::Result<Self> {
        Self::with_budget_observed(
            target,
            budget,
            #[cfg(feature = "experimental-h1-async-socks")]
            None,
        )
    }

    #[cfg(feature = "experimental-h1-async-socks")]
    fn with_controlled_close(target: SocketAddr, gate: ControlledCloseGate) -> io::Result<Self> {
        Self::with_budget_observed(target, BUDGET, Some(gate))
    }

    fn with_budget_observed(
        target: SocketAddr,
        budget: Duration,
        #[cfg(feature = "experimental-h1-async-socks")] application_gate: Option<
            ControlledCloseGate,
        >,
    ) -> io::Result<Self> {
        #[cfg(feature = "experimental-h1-async-socks")]
        let worker_gate = application_gate.clone();
        let (ready, address) = mpsc::sync_channel(1);
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let dials = Arc::new(AtomicUsize::new(0));
        let worker_dials = Arc::clone(&dials);
        let worker = thread::Builder::new().name("native-h1-default-server-fixture".to_owned())
            .spawn(move || -> Result<ServerOutcome, String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .max_blocking_threads(4).enable_all().build().map_err(|error| error.to_string())?;
                let plan = parse_core_config_json(&format!(
                    r#"{{"inbounds":[{{"protocol":"vless","port":443,"settings":{{"clients":[{{"id":"{UUID}"}}],"decryption":"none"}}}}],"outbounds":[{{"protocol":"freedom","tag":"direct"}}]}}"#
                )).map_err(|error| error.to_string())?;
                let service = Arc::new(VlessTcpService::from_plans(
                    &plan.inbounds()[0], plan.outbounds(), plan.routing(), LiteralResolver,
                    TargetDialer { address: target, calls: worker_dials, budget }, FirstAddress,
                ).map_err(|error| error.to_string())?);
                let template = outbound("127.0.0.1:1".parse().map_err(|error: std::net::AddrParseError| error.to_string())?);
                let server = XhttpH1PacketApplicationRouter::spawn_endpoint(
                    "127.0.0.1:0".parse().map_err(|error: std::net::AddrParseError| error.to_string())?,
                    template.stream().unwrap().xhttp().unwrap(),
                    if budget == BUDGET { server_policy() } else { server_policy_with_lifetime(budget + Duration::from_secs(2)) },
                ).map_err(|error| error.to_string())?;
                if ready.send(server.local_address()).is_err() {
                    return Ok(ServerOutcome {
                        application: Err("fixture owner disappeared before readiness".to_owned()),
                        shutdown: server.shutdown().map_err(|error| error.to_string()),
                    });
                }
                let application = runtime.block_on(async {
                    let ready = tokio::time::timeout(budget, async {
                        loop {
                            if worker_stop.is_cancelled() {
                                return Err("fixture stopped before application admission".to_owned());
                            }
                            if let Some(application) = server.take_ready_vless_application()
                                .map_err(|error| error.to_string())? {
                                return Ok(application);
                            }
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    }).await.map_err(|error| format!("default application admission: {error}"))??;
                    #[cfg(feature = "experimental-h1-async-socks")]
                    if let Some(gate) = &worker_gate {
                        let session = ready.experimental_session_id().ok_or_else(|| {
                            "controlled Close requires a reliable session identity".to_owned()
                        })?;
                        let probe = BridgeProbe::new(0, session.to_owned());
                        probe.attach_controlled_close(gate.clone());
                        let result = tokio::time::timeout(budget, service.handle_xhttp_h1_application_observed_for_test(ready, probe.clone()))
                            .await.map_err(|error| format!("default application deadline: {error}"))?;
                        probe.observe_controlled_application_result(&result, Instant::now());
                        return result.map_err(|error| format!("{error:?}"));
                    }
                    tokio::time::timeout(budget, service.handle_xhttp_h1_application(ready))
                        .await.map_err(|error| format!("default application deadline: {error}"))?
                        .map_err(|error| format!("{error:?}"))
                });
                // Keep the endpoint alive until native Close/endpoint cleanup
                // finishes, so server shutdown does not manufacture an error.
                runtime.block_on(worker_stop.cancelled());
                let shutdown = server.shutdown().map_err(|error| error.to_string());
                drop(runtime);
                Ok(ServerOutcome { application, shutdown })
            })?;
        let mut owner = Self {
            address: "127.0.0.1:0".parse().unwrap(),
            stop,
            worker: Some(worker),
            dials,
            #[cfg(feature = "experimental-h1-async-socks")]
            application_gate,
        };
        owner.address = address.recv_timeout(START_BUDGET).map_err(failure)?;
        Ok(owner)
    }

    fn finish(mut self) -> io::Result<ServerOutcome> {
        #[cfg(feature = "experimental-h1-async-socks")]
        if let Some(gate) = &self.application_gate {
            gate.fixture_stopping(Instant::now());
        }
        self.stop.cancel();
        self.worker
            .take()
            .ok_or_else(|| failure("server fixture was already joined"))?
            .join()
            .map_err(|_| failure("default server fixture panicked"))?
            .map_err(failure)
    }
}

impl Drop for DefaultServer {
    fn drop(&mut self) {
        #[cfg(feature = "experimental-h1-async-socks")]
        if let Some(gate) = &self.application_gate {
            gate.fixture_stopping(Instant::now());
        }
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Case {
    Silent,
    Banner,
    Concurrent,
    Slow,
    CancelRead,
}

impl Case {
    fn length(self) -> usize {
        match self {
            Self::Concurrent => 131_072,
            Self::Slow => 65_536,
            _ => 4096,
        }
    }

    fn chunk(self) -> usize {
        if matches!(self, Self::Slow) {
            1024
        } else {
            16384
        }
    }

    fn upload_chunk(self) -> usize {
        if matches!(self, Self::Concurrent) {
            self.length()
        } else {
            self.chunk()
        }
    }

    fn target_eof(self) -> bool {
        matches!(self, Self::Silent | Self::Banner)
    }
}

#[derive(Default)]
struct TargetObservation {
    connections: AtomicUsize,
    received: AtomicUsize,
}

struct SendGates {
    first: oneshot::Sender<()>,
    tail: oneshot::Sender<()>,
}

struct ReceiveGates {
    first: oneshot::Receiver<()>,
    tail: oneshot::Receiver<()>,
}

fn gates() -> (SendGates, ReceiveGates) {
    let (first_tx, first_rx) = oneshot::channel();
    let (tail_tx, tail_rx) = oneshot::channel();
    (
        SendGates {
            first: first_tx,
            tail: tail_tx,
        },
        ReceiveGates {
            first: first_rx,
            tail: tail_rx,
        },
    )
}

fn payload(length: usize, salt: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from((index * 17 + salt) % 251).unwrap())
        .collect()
}

fn observation(bytes: &[u8]) -> (usize, u64) {
    (
        bytes.len(),
        bytes.iter().fold(0_u64, |hash, byte| {
            hash.wrapping_mul(257).wrapping_add(u64::from(*byte))
        }),
    )
}

async fn bounded<T>(future: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(BUDGET, future)
        .await
        .map_err(failure)?
}

async fn target_exchange(
    listener: tokio::net::TcpListener,
    upload: &[u8],
    download: &[u8],
    case: Case,
    observed: Arc<TargetObservation>,
    gates: Option<ReceiveGates>,
) -> io::Result<Vec<u8>> {
    let (socket, _) = listener.accept().await?;
    observed.connections.fetch_add(1, Ordering::SeqCst);
    let (mut reader, mut writer) = socket.into_split();
    let (uploaded, upload_ready) = oneshot::channel();
    let read = async {
        let mut bytes = vec![0; upload.len()];
        for chunk in bytes.chunks_mut(case.chunk()) {
            if matches!(case, Case::Slow) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            reader.read_exact(chunk).await?;
            observed.received.fetch_add(chunk.len(), Ordering::SeqCst);
        }
        let _ = uploaded.send(());
        Ok::<_, io::Error>(bytes)
    };
    let write = async {
        if matches!(case, Case::Banner) {
            writer.write_all(BANNER).await?;
        }
        if matches!(case, Case::Silent | Case::Banner) {
            upload_ready.await.map_err(failure)?;
        }
        if let Some(gates) = gates {
            gates.first.await.map_err(failure)?;
            writer.write_all(&download[..CANCEL_PREFIX]).await?;
            gates.tail.await.map_err(failure)?;
            writer.write_all(&download[CANCEL_PREFIX..]).await?;
        } else {
            for chunk in download.chunks(case.chunk()) {
                writer.write_all(chunk).await?;
                if matches!(case, Case::Slow) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        }
        Ok::<_, io::Error>(())
    };
    let (read, write) = tokio::join!(read, write);
    write?;
    let received = read?;
    if case.target_eof() {
        writer.shutdown().await?;
    }
    let mut extra = [0; 1];
    require(
        reader.read(&mut extra).await? == 0,
        "target received duplicate or trailing upload",
    )?;
    drop((reader, writer));
    require(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err(),
        "target accepted a duplicate connection",
    )?;
    Ok(received)
}

async fn read_exact_native(
    reader: &mut VlessXhttpH1AsyncReadHalf,
    output: &mut [u8],
) -> io::Result<()> {
    let mut offset = 0;
    while offset < output.len() {
        let read = reader.read(&mut output[offset..]).await?;
        require(read > 0, "native client reached EOF before exact payload")?;
        offset += read;
    }
    Ok(())
}

async fn drop_pending_read(reader: &mut VlessXhttpH1AsyncReadHalf) -> io::Result<()> {
    let mut output = [0xA5; 31];
    let result = {
        let mut waiting = Box::pin(reader.read(&mut output));
        poll_fn(|context| {
            Poll::Ready(match waiting.as_mut().poll(context) {
                Poll::Pending => Ok(()),
                Poll::Ready(result) => Err(failure(format!(
                    "gated native read unexpectedly completed: {result:?}"
                ))),
            })
        })
        .await
    };
    result?;
    require(
        output == [0xA5; 31],
        "cancelled read modified caller output",
    )
}

#[derive(Debug)]
struct ClientOutcome {
    received: Vec<u8>,
    progress: VlessPayloadProgress,
    response_before_upload: bool,
    cancelled_reads: usize,
}

#[allow(clippy::too_many_arguments, reason = "test helper passes explicit client exchange parameters and fault-injection channels")] // Explicit, bounded roles in this qualification fixture.
async fn client_exchange(
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    address: SocketAddr,
    upload: &[u8],
    download: &[u8],
    case: Case,
    observed: &TargetObservation,
    request: &CancellationToken,
    gates: Option<SendGates>,
) -> io::Result<ClientOutcome> {
    let destination =
        weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(address.ip()), address.port());
    let ready = endpoint
        .begin(&destination, Instant::now() + BUDGET, request)
        .await
        .map_err(failure)?;
    let response_before_upload = !matches!(case, Case::Concurrent);
    let (mut reader, mut writer) = if response_before_upload {
        let established = ready.wait_response().await.map_err(failure)?;
        require(
            observed.received.load(Ordering::SeqCst) == 0,
            "target received upload before VLESS response gate",
        )?;
        established.into_parts()
    } else {
        ready.into_parts()
    };
    if matches!(case, Case::Banner) {
        let mut banner = vec![0; BANNER.len()];
        read_exact_native(&mut reader, &mut banner).await?;
        require(banner == BANNER, "target banner changed")?;
        require(
            observed.received.load(Ordering::SeqCst) == 0,
            "banner wait uploaded payload early",
        )?;
    }
    let write = async {
        for chunk in upload.chunks(case.upload_chunk()) {
            writer.write_all(chunk).await?;
            writer.flush().await?;
            if matches!(case, Case::Slow) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        Ok::<_, io::Error>(writer.progress())
    };
    let read = async {
        let mut received = vec![0; download.len()];
        let cancelled_reads = if let Some(gates) = gates {
            drop_pending_read(&mut reader).await?;
            gates
                .first
                .send(())
                .map_err(|()| failure("target first-data gate disappeared"))?;
            read_exact_native(&mut reader, &mut received[..CANCEL_PREFIX]).await?;
            drop_pending_read(&mut reader).await?;
            gates
                .tail
                .send(())
                .map_err(|()| failure("target tail-data gate disappeared"))?;
            read_exact_native(&mut reader, &mut received[CANCEL_PREFIX..]).await?;
            2
        } else {
            for chunk in received.chunks_mut(case.chunk()) {
                if matches!(case, Case::Slow) {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                read_exact_native(&mut reader, chunk).await?;
            }
            0
        };
        if case.target_eof() {
            require(
                reader.read(&mut [0; 1]).await? == 0,
                "native client did not observe clean target EOF",
            )?;
        }
        Ok::<_, io::Error>((received, cancelled_reads))
    };
    let (written, received) = tokio::join!(write, read);
    // Always run explicit cleanup before returning either direction's error.
    if written.is_err() || received.is_err() {
        reader.abort();
    }
    let closed = writer.close_write().await;
    let progress = written?;
    let (received, cancelled_reads) = received?;
    closed?;
    // The common PacketVlessReaderOwner rejects reads after explicit local
    // close with BrokenPipe. Clean target EOF was tested before close above.
    require(
        reader
            .read(&mut [0; 1])
            .await
            .is_err_and(|error| error.kind() == io::ErrorKind::BrokenPipe),
        "explicitly closed native reader did not preserve BrokenPipe",
    )?;
    Ok(ClientOutcome {
        received,
        progress,
        response_before_upload,
        cancelled_reads,
    })
}

#[allow(clippy::too_many_lines, reason = "end-to-end XHTTP async client test driver executes server setup, client exchanges, shutdown, and counter checks sequentially")] // Keep all outcomes until every fixture owner has joined.
fn run_case(case: Case, repeat: usize) -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let target_address = listener.local_addr()?;
    let server = DefaultServer::new(target_address)?;
    let server_address = server.address;
    let dials = Arc::clone(&server.dials);
    let observed = Arc::new(TargetObservation::default());
    let mut driver = VlessXhttpH1AsyncDriver::new(4)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &outbound(server_address),
        platform,
        client_policy(),
    )
    .map_err(failure)?
    .spawn_async(&driver, server_address)
    .map_err(failure)?;
    endpoint.set_ack_trace_capacity(128);
    let upload = payload(case.length(), 5 + repeat);
    let download = payload(case.length(), 97 + repeat);
    let request = CancellationToken::new();
    let (client, target, endpoint_report) = driver.block_on(async {
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let (send, receive) = if matches!(case, Case::CancelRead) {
            let (send, receive) = gates();
            (Some(send), Some(receive))
        } else {
            (None, None)
        };
        let (client, target) = tokio::join!(
            bounded(client_exchange(
                &endpoint,
                target_address,
                &upload,
                &download,
                case,
                &observed,
                &request,
                send
            )),
            bounded(target_exchange(
                listener,
                &upload,
                &download,
                case,
                Arc::clone(&observed),
                receive
            )),
        );
        if client.is_err() || target.is_err() {
            request.cancel();
        }
        let endpoint_report = endpoint.shutdown().await;
        Ok::<_, io::Error>((client, target, endpoint_report))
    })?;
    let counters = endpoint.counters();
    let before_shutdown = driver.snapshot();
    let events = endpoint.take_ack_events();
    drop(endpoint);
    let driver_report = driver.shutdown();
    let server_report = server.finish();
    let client_observation = client.as_ref().map(|value| {
        (
            observation(&value.received),
            value.progress,
            value.response_before_upload,
            value.cancelled_reads,
        )
    });
    let target_observation = target.as_ref().map(|bytes| observation(bytes));
    eprintln!(
        "H1_NATIVE_CASE case={case:?} repeat={repeat} client={client_observation:?} target={target_observation:?} dials={} target_connections={} target_received={} counters={counters:?} ack_trace_events={} ack_trace_dropped={} endpoint={endpoint_report:?} driver_before={before_shutdown:?} driver_final={driver_report:?} server={server_report:?}",
        dials.load(Ordering::SeqCst),
        observed.connections.load(Ordering::SeqCst),
        observed.received.load(Ordering::SeqCst),
        events.len(),
        counters.trace_dropped,
    );
    // Fail only after native, target and default server resources are retired.
    let client = client?;
    let target = target?;
    let driver_report = driver_report?;
    let server_report = server_report?;
    require(
        client.received == download,
        "native download bytes changed or replayed",
    )?;
    require(
        target == upload,
        "real target upload bytes changed or duplicated",
    )?;
    require(
        dials.load(Ordering::SeqCst) == 1 && observed.connections.load(Ordering::SeqCst) == 1,
        "target was dialled more than once",
    )?;
    require(
        counters.packet_attempts >= 2 && counters.packet_attempts == counters.packet_exact_acked,
        "native Packet attempts did not all receive exact ACK",
    )?;
    require(
        counters.packet_retries == 0
            && counters.packet_unconfirmed == 0
            && counters.packet_failures == 0
            && counters.packet_active == 0,
        "native packet terminal counters contain failure or live ownership",
    )?;
    if matches!(case, Case::Concurrent) {
        require(
            counters.packet_attempts == 1 + upload.len().div_ceil(PACKET_WRITE_CHUNK_BYTES) as u64
                && !client.response_before_upload,
            "startup pipeline must preserve the existing 64KiB packet cap without waiting for response",
        )?;
    }
    if !case.target_eof() {
        require(
            counters.role_requests[4] == 1 && counters.role_responses[4] == 1,
            "explicit native Close did not complete exactly one HTTP control",
        )?;
    }
    if matches!(case, Case::CancelRead) {
        require(
            client.cancelled_reads == 2,
            "both gated native reads were not cancelled and resumed",
        )?;
    }
    require(
        client.progress.submitted() == upload.len()
            && client.progress.acknowledged() == upload.len()
            && client.progress.uncertain() == 0,
        "native upload completion boundary changed",
    )?;
    require(
        endpoint_report.connections_remaining == 0
            && endpoint_report.requests_remaining == 0
            && endpoint_report.sessions_remaining == 0
            && endpoint_report.close_errors == 0,
        "native endpoint owners or cleanup errors remain",
    )?;
    let final_snapshot = driver_report.snapshot;
    require(
        final_snapshot.worker_threads == 0
            && final_snapshot.sessions == 0
            && final_snapshot.tasks == 0
            && final_snapshot.timer_subscriptions == 0
            && !final_snapshot.timer_helper_alive
            && final_snapshot.cleanup_panics == 0
            && final_snapshot.cleanup_failures == 0,
        "native shared driver did not completely stop",
    )?;
    require(
        final_snapshot.tasks_started == final_snapshot.tasks_finished,
        "native task starts and exits differ",
    )?;
    require(
        server_report.application.map_err(failure)?
            == XhttpVlessApplicationTermination::EndOfStream,
        "default application did not finish with EOF",
    )?;
    let server_report = server_report.shutdown.map_err(failure)?;
    let transport = server_report.transport();
    let snapshot = transport.snapshot();
    require(
        server_report.live_sessions() == 0
            && snapshot.live_connections() == 0
            && snapshot.live_requests() == 0
            && snapshot.live_workers() == 0
            && !transport.drain_timed_out(),
        "default H1 server owners or drain failure remain",
    )?;
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(())
}

#[test]
fn native_shutdown_with_retained_begin_future_does_not_wait_for_the_caller() {
    let mut blocked = Vec::new();
    for repeat in 0..REPEATS {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut driver = VlessXhttpH1AsyncDriver::new(2).unwrap();
        let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
            &outbound(address),
            PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
            ),
            client_policy(),
        )
        .unwrap()
        .spawn_async(&driver, address)
        .unwrap();
        let request = CancellationToken::new();
        let destination = weneed_routing_core::Destination::new(
            Network::Tcp,
            Host::Ip(address.ip()),
            address.port(),
        );
        let mut opening = Box::pin(endpoint.begin(&destination, Instant::now() + BUDGET, &request));
        let pending = driver.block_on(poll_fn(|context| {
            Poll::Ready(opening.as_mut().poll(context).is_pending())
        }));
        assert!(pending, "silent peer unexpectedly completed establishment");
        let independent = driver.block_on(async {
            tokio::time::timeout(Duration::from_millis(100), endpoint.shutdown())
                .await
                .is_ok()
        });
        // The caller deliberately retains the Pending future throughout
        // shutdown. It is dropped only after the bounded observation, so a
        // RED implementation can still release every owner before failing.
        drop(opening);
        let endpoint_report = driver.block_on(endpoint.shutdown());
        drop(endpoint);
        let report = driver.shutdown().unwrap();
        drop(listener);
        eprintln!(
            "H1_NATIVE_RETAINED_BEGIN repeat={repeat} independent_shutdown={independent} endpoint={endpoint_report:?} driver={report:?}"
        );
        assert_eq!(report.snapshot.tasks, 0);
        assert_eq!(report.snapshot.sessions, 0);
        assert_eq!(report.snapshot.timer_subscriptions, 0);
        assert_eq!(endpoint_report.connections_remaining, 0);
        if !independent {
            blocked.push(repeat);
        }
    }
    assert!(
        blocked.is_empty(),
        "shutdown waited for externally retained begin futures in repeats {blocked:?}"
    );
}

#[test]
fn native_h1_silent_two_stage_response_precedes_upload() {
    for repeat in 0..REPEATS {
        run_case(Case::Silent, repeat).unwrap();
    }
}

#[test]
fn native_h1_banner_is_read_before_upload() {
    for repeat in 0..REPEATS {
        run_case(Case::Banner, repeat).unwrap();
    }
}

#[test]
fn native_h1_pipeline_has_exact_concurrent_bidirectional_data() {
    for repeat in 0..REPEATS {
        run_case(Case::Concurrent, repeat).unwrap();
    }
}

#[test]
fn native_h1_slow_read_write_preserve_backpressure_and_close_owners() {
    for repeat in 0..REPEATS {
        run_case(Case::Slow, repeat).unwrap();
    }
}

#[test]
fn native_h1_cancelled_read_future_resumes_without_loss_or_duplicate_delivery() {
    for repeat in 0..REPEATS {
        run_case(Case::CancelRead, repeat).unwrap();
    }
}
