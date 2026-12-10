// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A response-confirmation timeout must remain a failure without stopping admission.

use std::{
    future::poll_fn,
    io::{self, IoSliceMut},
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use bytes::Bytes;
use http::{Request, StatusCode};
use tokio::task::JoinHandle;
use weneed_h3_transport::{
    client::{H3ClientConnection, recv_full_body},
    endpoint::{H3EndpointOwner, STEP_TIMEOUT, bounded, immediate_rebind, join_task},
    error::{H3Error, protocol_violation},
    h3, h3_quinn,
    quinn::{self, AsyncUdpSocket, Runtime, UdpPoller, udp},
    server::H3ResponseFinishPhase,
    task_runtime::{LiveCounts, LiveGuard, Snapshot, TrackedRuntime},
    tls,
};

use super::{Harness, SERVER_NAME};

const BLOCKED_SESSION: &str = "confirmation-timeout";
const FRESH_SESSION: &str = "fresh-after-confirmation-timeout";
const PAYLOAD: &[u8] = b"legal-packet-payload";
const CASE_BUDGET: Duration = Duration::from_secs(30);

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

#[test]
fn response_confirmation_timeout_keeps_listener_and_failure_record() {
    let harness = Harness::start();
    let observer = harness.server.observer();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test current-thread runtime");
    let result =
        runtime.block_on(async { tokio::time::timeout(CASE_BUDGET, run_case(&harness)).await });
    // Always finish the actual endpoint shutdown before asserting the result.
    // Historical request work failure is read separately from owned cleanup.
    let terminal = harness.server.shutdown();
    let final_snapshot = observer.snapshot();
    drop(runtime);
    let evidence = result
        .expect("isolation case exceeded its whole-test budget")
        .expect("isolation fixture and owned client cleanup must succeed");
    eprintln!(
        "H3_CONFIRMATION_ISOLATION|dropped_client_datagrams={}|completed_before_fresh={}|fresh={:?}|terminal={:?}|accepted_connections={}|transport={:?}",
        evidence.dropped_datagrams,
        evidence.completed_before_fresh,
        evidence.fresh,
        terminal,
        final_snapshot.accepted_connections,
        final_snapshot.transport,
    );
    assert!(evidence.dropped_datagrams > 0);
    assert!(evidence.completed_before_fresh >= 1);
    assert_eq!(final_snapshot.transport, Snapshot::ZERO);
    assert!(
        final_snapshot
            .stages
            .iter()
            .any(|stage| { stage.name == "rebind" && stage.succeeded == Some(true) })
    );
    assert!(
        evidence.fresh.is_ok(),
        "one response-confirmation timeout stopped subsequent legitimate admission: {:?}",
        evidence.fresh
    );
    assert_eq!(final_snapshot.accepted_connections, 2);
    let report = terminal.expect("isolated request failure must permit normal owned shutdown");
    assert_eq!(report.failed_requests(), 1);
    assert_eq!(report.failed_connections(), 1);
    assert_eq!(report.request_failures_dropped(), 0);
    assert_eq!(final_snapshot.failed_requests, 1);
    assert_eq!(final_snapshot.failed_connections, 1);
    assert_eq!(final_snapshot.request_failures_dropped, 0);
    assert_eq!(final_snapshot.request_failures.len(), 1);
    let failure = &final_snapshot.request_failures[0];
    assert_eq!(failure.request.request_index(), 0);
    assert_eq!(failure.request.method(), "POST");
    assert_eq!(failure.request.session_id(), Some(BLOCKED_SESSION));
    assert_eq!(failure.request.sequence(), Some("0"));
    assert_eq!(failure.request.role(), "packet");
    assert_eq!(failure.request.remote_address(), evidence.blocked_local);
    assert_eq!(failure.operation, crate::H3RequestOperation::ResponseFinish);
    assert_eq!(failure.scope, crate::H3RequestFailureScope::Connection);
    assert_eq!(
        failure.finish_phase,
        H3ResponseFinishPhase::WaitingForTransportCompletion
    );
    assert!(matches!(
        failure.error.as_ref(),
        H3Error::Timeout("server response finish")
    ));
    assert!(failure.elapsed >= STEP_TIMEOUT);
    assert!(final_snapshot.close_deadline_coverage_complete);
    assert_eq!(final_snapshot.observed_closed_connections, 2);
    assert!(
        final_snapshot
            .stages
            .iter()
            .all(|stage| stage.succeeded != Some(false))
    );
    assert!(
        !final_snapshot
            .stages
            .iter()
            .any(|stage| stage.name == "forced_endpoint_close")
    );
}

struct CaseEvidence {
    dropped_datagrams: usize,
    completed_before_fresh: usize,
    fresh: Result<(), H3Error>,
    blocked_local: SocketAddr,
}

async fn run_case(harness: &Harness) -> Result<CaseEvidence, H3Error> {
    let observer = harness.server.observer();
    let address = harness.server.local_address();
    let counts = Arc::new(LiveCounts::default());
    let gate = Arc::new(AckGate::default());
    let mut blocked = BlockedClient::connect(
        address,
        tls::client_config(harness.roots.clone())?,
        &counts,
        Arc::clone(&gate),
    )
    .await?;
    gate.pause_receive();
    let mut stream = send_post(&mut blocked.sender, address, BLOCKED_SESSION).await?;
    bounded(
        "server holds blocked request",
        observer.wait_live_requests(1),
    )
    .await?;
    gate.block_send.store(true, Ordering::Release);
    gate.resume_receive();
    check_response(&mut stream).await?;
    drop(stream);
    // This is deliberate network fault duration, not a modified production
    // timeout. The client runtime continues polling while every ACK is dropped.
    tokio::time::sleep(STEP_TIMEOUT + Duration::from_secs(1)).await;
    let completed_before_fresh = observer.snapshot().completed_requests;
    let fresh = fresh_post(address, tls::client_config(harness.roots.clone())?).await;
    let dropped_datagrams = gate.dropped_datagrams.load(Ordering::Acquire);
    let blocked_local = blocked.local;
    blocked.close().await?;
    assert_eq!(counts.snapshot(), Snapshot::ZERO);
    Ok(CaseEvidence {
        dropped_datagrams,
        completed_before_fresh,
        fresh,
        blocked_local,
    })
}

type ResponseStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn send_post(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    address: SocketAddr,
    session: &str,
) -> Result<ResponseStream, H3Error> {
    let request = Request::post(format!(
        "https://{SERVER_NAME}:{}/xhttp/{session}/0",
        address.port()
    ))
    .body(())?;
    let mut stream = bounded("isolation POST headers", sender.send_request(request)).await??;
    bounded(
        "isolation POST data",
        stream.send_data(Bytes::from_static(PAYLOAD)),
    )
    .await??;
    bounded("isolation POST FIN", stream.finish()).await??;
    Ok(stream)
}

async fn check_response(stream: &mut ResponseStream) -> Result<(), H3Error> {
    let response = bounded("isolation response headers", stream.recv_response()).await??;
    if response.status() != StatusCode::OK
        || response
            .headers()
            .get("x-xhttp-packet-ack")
            .and_then(|value| value.to_str().ok())
            != Some("0")
    {
        return Err(protocol_violation(
            "legal POST did not return sequence-zero ACK",
        ));
    }
    if !recv_full_body(stream).await?.is_empty() {
        return Err(protocol_violation("packet ACK response body was not empty"));
    }
    Ok(())
}

async fn fresh_post(address: SocketAddr, config: quinn::ClientConfig) -> Result<(), H3Error> {
    let counts = Arc::new(LiveCounts::default());
    let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::client(loopback(), config, &counts, &tracked)?;
    let connected = H3ClientConnection::connect(&owner, address, SERVER_NAME, &counts).await;
    let result = match connected {
        Ok(client) => {
            let mut sender = client.send_request_handle();
            let exchange = match send_post(&mut sender, address, FRESH_SESSION).await {
                Ok(mut stream) => check_response(&mut stream).await,
                Err(error) => Err(error),
            };
            drop(sender);
            let closed = client.close().await;
            exchange.and(closed)
        }
        Err(error) => Err(error),
    };
    let local = owner.close_and_drain().await?;
    immediate_rebind(local)?;
    assert_eq!(counts.snapshot(), Snapshot::ZERO);
    result
}

struct BlockedClient {
    endpoint: quinn::Endpoint,
    tracked: Arc<TrackedRuntime>,
    connection: quinn::Connection,
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    driver: JoinHandle<Result<(), H3Error>>,
    endpoint_guard: LiveGuard,
    connection_guard: LiveGuard,
    gate: Arc<AckGate>,
    local: SocketAddr,
}

impl BlockedClient {
    async fn connect(
        server: SocketAddr,
        config: quinn::ClientConfig,
        counts: &Arc<LiveCounts>,
        gate: Arc<AckGate>,
    ) -> Result<Self, H3Error> {
        let socket = UdpSocket::bind(loopback())?;
        let local = socket.local_addr()?;
        let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
        let socket = Arc::new(AckGatedSocket {
            inner: tracked.wrap_udp_socket(socket)?,
            gate: Arc::clone(&gate),
        });
        let runtime: Arc<dyn Runtime> = tracked.clone();
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            runtime,
        )?;
        let endpoint_guard = LiveCounts::guard(&counts.endpoints);
        endpoint.set_default_client_config(config);
        let connection = bounded(
            "blocked client connect",
            endpoint.connect(server, SERVER_NAME)?,
        )
        .await??;
        let connection_guard = LiveCounts::guard(&counts.connections);
        let (mut driver, sender) = bounded(
            "blocked client HTTP/3 setup",
            h3::client::new(h3_quinn::Connection::new(connection.clone())),
        )
        .await??;
        let task_guard = LiveCounts::guard(&counts.tasks);
        let driver = tokio::spawn(async move {
            let _guard = task_guard;
            let error = poll_fn(|context| driver.poll_close(context)).await;
            if error.is_h3_no_error() {
                Ok(())
            } else {
                Err(error.into())
            }
        });
        Ok(Self {
            endpoint,
            tracked,
            connection,
            sender,
            driver,
            endpoint_guard,
            connection_guard,
            gate,
            local,
        })
    }

    async fn close(self) -> Result<(), H3Error> {
        self.gate.block_send.store(false, Ordering::Release);
        self.gate.resume_receive();
        self.connection
            .close(0x100_u32.into(), b"confirmation fault fixture cleanup");
        drop(self.sender);
        let driver = join_task("blocked client driver", self.driver).await;
        drop(self.connection);
        drop(self.connection_guard);
        let idle = bounded("blocked client wait_idle", self.endpoint.wait_idle()).await;
        drop(self.endpoint);
        drop(self.endpoint_guard);
        self.tracked.drain().await?;
        let rebound = immediate_rebind(self.local);
        idle?;
        rebound?;
        // The bad connection may be closed with a peer error by isolation. Task
        // join/timeout errors remain fixture failures rather than being ignored.
        match driver {
            Ok(()) | Err(H3Error::H3Connection(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[derive(Debug, Default)]
struct AckGate {
    block_send: AtomicBool,
    dropped_datagrams: AtomicUsize,
    receive: Mutex<ReceiveGate>,
}

#[derive(Debug, Default)]
struct ReceiveGate {
    paused: bool,
    waiter: Option<Waker>,
}

impl AckGate {
    fn pause_receive(&self) {
        self.receive.lock().expect("test receive gate mutex").paused = true;
    }

    fn resume_receive(&self) {
        let waiter = {
            let mut gate = self.receive.lock().expect("test receive gate mutex");
            gate.paused = false;
            gate.waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

#[derive(Debug)]
struct AckGatedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    gate: Arc<AckGate>,
}

impl AsyncUdpSocket for AckGatedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &udp::Transmit<'_>) -> io::Result<()> {
        if self.gate.block_send.load(Ordering::Acquire) {
            self.gate.dropped_datagrams.fetch_add(1, Ordering::AcqRel);
            Ok(())
        } else {
            self.inner.try_send(transmit)
        }
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        {
            let mut gate = self.gate.receive.lock().expect("test receive gate mutex");
            if gate.paused {
                gate.waiter = Some(context.waker().clone());
                return Poll::Pending;
            }
        }
        self.inner.poll_recv(context, buffers, metadata)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
