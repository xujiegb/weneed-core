// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real H3 control HEADERS and response FIN have separate ownership.
//! The peer releases HEADERS first and keeps FIN behind an explicit gate.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};

use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use weneed_h3_transport::endpoint::H3EndpointOwner;
use weneed_h3_transport::server::H3ServerConnection;
use weneed_h3_transport::task_runtime::{LiveCounts, Snapshot, TrackedRuntime};
use weneed_h3_transport::tls;

use super::*;
use crate::xhttp_h3_client::{H3PacketParentPool, H3SharedPool, H3SharedPoolInner};

const SERVER_NAME: &str = "h3.test";
const HEAD_BUDGET: Duration = Duration::from_secs(3);
const FIN_HELD_OBSERVATION: Duration = Duration::from_millis(100);

struct FinGatePeer {
    pool: H3SharedPool,
    cancellation: CancellationToken,
    head_sent: Receiver<()>,
    fin_gate: Option<tokio::sync::oneshot::Sender<bool>>,
    client: Option<JoinHandle<()>>,
    response: Receiver<Result<DownlinkHttpResponse, DownlinkOpenError>>,
    server: Option<JoinHandle<Result<Snapshot, String>>>,
    template: DownlinkRequestTemplate,
    control_diagnostics: Arc<Mutex<H3ControlResponseDiagnostics>>,
}

impl FinGatePeer {
    fn start(kind: ControlRequest, timeout: Duration) -> Self {
        let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()]).unwrap();
        let certificate = CertificateDer::from(certified.cert);
        let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let (address_tx, address_rx) = mpsc::channel();
        let (head_tx, head_sent) = mpsc::channel();
        let (fin_tx, fin_rx) = tokio::sync::oneshot::channel();
        let server = spawn_fin_gate_server(certificate, private_key, address_tx, head_tx, fin_rx);
        let address = address_rx.recv_timeout(HEAD_BUDGET).unwrap();
        let cancellation = CancellationToken::new();
        let pool = H3SharedPoolInner::new(H3PacketParentPool::new(
            address,
            SERVER_NAME,
            tls::client_config(roots).unwrap(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            CancellationToken::new(),
        ));
        let template = DownlinkRequestTemplate::from_request(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "https://{SERVER_NAME}:{}/control/session",
                    address.port()
                ))
                .body(())
                .unwrap(),
        )
        .unwrap();
        let request = template.build(kind).unwrap();
        let control_diagnostics = Arc::new(Mutex::new(H3ControlResponseDiagnostics::default()));
        let transport = H3DownlinkTransport {
            pool: Arc::clone(&pool),
            cancellation: XhttpRequestCancellation::single(cancellation.clone()),
            close_cancellation: XhttpRequestCancellation::single(cancellation.clone()),
            header_timeout: timeout,
            control_diagnostics: Arc::clone(&control_diagnostics),
        };
        let (response_tx, response) = mpsc::channel();
        let client = thread::spawn(move || {
            let result = transport
                .stage(PacketParent::Fresh, request, timeout)
                .and_then(PendingDownlinkResponse::wait);
            let _ = response_tx.send(result);
        });
        Self {
            pool,
            cancellation,
            head_sent,
            fin_gate: Some(fin_tx),
            client: Some(client),
            response,
            server: Some(server),
            template,
            control_diagnostics,
        }
    }

    fn wait_head(&self) {
        self.head_sent.recv_timeout(HEAD_BUDGET).unwrap();
    }

    fn assert_fin_still_owned(&self) {
        match self.response.recv_timeout(FIN_HELD_OBSERVATION) {
            Err(RecvTimeoutError::Timeout) => {}
            Ok(Ok(response)) => panic!(
                "H3 control returned after HEADERS with FIN still held: status={}, applied={:?}, completion={:?}",
                response.status,
                applied_ack(&response.headers),
                response.control_completion,
            ),
            Ok(Err(error)) => panic!("control failed before the FIN gate: {error:?}"),
            Err(error) => panic!("control worker disappeared before the FIN gate: {error}"),
        }
    }

    fn release_fin(&mut self) {
        self.fin_gate.take().unwrap().send(true).unwrap();
    }

    fn receive(&self) -> DownlinkHttpResponse {
        self.response.recv_timeout(HEAD_BUDGET).unwrap().unwrap()
    }

    fn diagnostics(&self) -> H3ControlResponseDiagnostics {
        self.control_diagnostics.lock().unwrap().clone()
    }

    fn shutdown(&mut self, normal: bool) {
        self.cancellation.cancel();
        if let Some(gate) = self.fin_gate.take() {
            let _ = gate.send(false);
        }
        let client = self.client.take().map(JoinHandle::join);
        while let Ok(response) = self.response.try_recv() {
            drop(response);
        }
        let pool_result = self.pool.take().map(|pool| {
            let counts = Arc::clone(pool.counts());
            let shutdown = pool.shutdown();
            (counts.snapshot(), shutdown)
        });
        let server = self.server.take().map(JoinHandle::join);
        // Join all owners before checking results, so a failed assertion cannot
        // leave the other thread detached during unwinding.
        if let Some(client) = client {
            client.unwrap();
        }
        if let Some((snapshot, shutdown)) = pool_result {
            assert_eq!(snapshot, Snapshot::ZERO);
            if normal {
                assert_eq!(shutdown.unwrap().snapshot(), Snapshot::ZERO);
            }
        }
        if let Some(server) = server {
            assert_eq!(server.unwrap().unwrap(), Snapshot::ZERO);
        }
    }
}

impl Drop for FinGatePeer {
    fn drop(&mut self) {
        // Every test owns and joins both threads, including assertion failures.
        // Avoid a second panic obscuring the original regression evidence.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.shutdown(false);
        }));
    }
}

fn spawn_fin_gate_server(
    certificate: CertificateDer<'static>,
    private_key: PrivatePkcs8KeyDer<'static>,
    address_tx: mpsc::Sender<SocketAddr>,
    head_tx: mpsc::Sender<()>,
    fin_rx: tokio::sync::oneshot::Receiver<bool>,
) -> JoinHandle<Result<Snapshot, String>> {
    thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let counts = Arc::new(LiveCounts::default());
            let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
            let owner = H3EndpointOwner::server(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                tls::server_config(vec![certificate], private_key.into())
                    .map_err(|error| error.to_string())?,
                &counts,
                &tracked,
            )
            .map_err(|error| error.to_string())?;
            address_tx
                .send(owner.local_addr().map_err(|error| error.to_string())?)
                .map_err(|error| error.to_string())?;
            let mut connection = H3ServerConnection::accept(&owner, &counts)
                .await
                .map_err(|error| error.to_string())?;
            let mut request = connection
                .recv_request(&counts)
                .await
                .map_err(|error| error.to_string())?;
            request
                .recv_full_body()
                .await
                .map_err(|error| error.to_string())?;
            request
                .send_response_head(
                    http::Response::builder()
                        .status(200)
                        .header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME, "1")
                        .header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME, "7")
                        .body(())
                        .unwrap(),
                )
                .await
                .map_err(|error| error.to_string())?;
            if h3_control_request(request.request()).is_some() {
                request
                    .send_data(bytes::Bytes::from_static(b"finite control response body"))
                    .await
                    .map_err(|error| error.to_string())?;
            }
            head_tx.send(()).map_err(|error| error.to_string())?;
            let release_fin = fin_rx.await.unwrap_or(false);
            let finish = if release_fin {
                request.finish().await.map_err(|error| error.to_string())
            } else {
                Ok(())
            };
            drop(request);
            let shutdown = if release_fin {
                connection
                    .shutdown()
                    .await
                    .map_err(|error| error.to_string())
            } else {
                // Fault cleanup does not claim successful HTTP completion.
                connection.close_abrupt(
                    u32::try_from(weneed_h3_transport::h3::error::Code::H3_NO_ERROR.value()).unwrap(),
                    b"control response fault cleanup",
                );
                drop(connection);
                Ok(())
            };
            owner
                .close_and_drain()
                .await
                .map_err(|error| error.to_string())?;
            finish?;
            shutdown?;
            Ok(counts.snapshot())
        })
    })
}

fn completion_outcome(response: &DownlinkHttpResponse) -> Option<Result<(), DownlinkOpenError>> {
    response
        .control_completion
        .as_ref()
        .map(|completion| completion.outcome)
}

fn assert_ack_survives_completion(
    response: DownlinkHttpResponse,
    template: &DownlinkRequestTemplate,
    diagnostics: &Arc<Mutex<H3ControlResponseDiagnostics>>,
) {
    assert_eq!(response.status, 200);
    assert_eq!(applied_ack(&response.headers), Ok(Some(7)));
    let mut controller = AckController::new(true, Arc::new(H2XmuxAckSlowProbeLimiter::default()));
    controller.control_diagnostics = Some(Arc::clone(diagnostics));
    controller.note_delivered(7, Duration::ZERO);
    controller.inflight = Some(AckInFlight {
        offset: 7,
        generation: controller.generation,
        response: Box::new(H3ReadyDownlinkResponse {
            response: Some(response),
        }),
        _slow_probe: None,
        #[cfg(feature = "experimental-h1-async-client")]
        qualification: None,
    });
    assert!(
        controller
            .prepare_poll(template, ACK_FLUSH_DELAY)
            .unwrap()
            .is_none()
    );
    assert_eq!(controller.acknowledged, 7);
    assert!(controller.inflight.is_none());
    assert!(
        controller
            .prepare_poll(template, ACK_MAX_ELAPSED)
            .unwrap()
            .is_none()
    );
    assert!(controller.next_attempt.is_none());
    let diagnostics = diagnostics.lock().unwrap();
    assert_eq!(diagnostics.confirmed_ack_offset, Some(7));
    assert_eq!(
        diagnostics.confirmed_ack_source,
        Some(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME),
    );
}

#[test]
fn h3_ack_only_waits_for_fin_and_retains_exact_ack() {
    let mut peer = FinGatePeer::start(ControlRequest::AckOnly(7), ACK_REQUEST_TIMEOUT);
    peer.wait_head();
    peer.assert_fin_still_owned();
    peer.release_fin();
    let response = peer.receive();
    assert_eq!(completion_outcome(&response), Some(Ok(())));
    assert_ack_survives_completion(response, &peer.template, &peer.control_diagnostics);
    assert_eq!(peer.diagnostics().ack_responses_completed, 1);
    peer.shutdown(true);
}

#[test]
fn h3_close_waits_for_fin() {
    let mut peer = FinGatePeer::start(ControlRequest::Close(7), CLOSE_REQUEST_TIMEOUT);
    peer.wait_head();
    peer.assert_fin_still_owned();
    peer.release_fin();
    let response = peer.receive();
    assert_eq!(completion_outcome(&response), Some(Ok(())));
    assert_eq!(peer.diagnostics().close.unwrap().completion, Ok(()));
    drop(response);
    peer.shutdown(true);
}

#[test]
fn h3_ack_timeout_preserves_head_confirmation_without_retry() {
    let mut peer = FinGatePeer::start(ControlRequest::AckOnly(7), Duration::from_millis(300));
    peer.wait_head();
    peer.assert_fin_still_owned();
    let response = peer.receive();
    assert_eq!(
        completion_outcome(&response),
        Some(Err(DownlinkOpenError::TimedOut))
    );
    assert_ack_survives_completion(response, &peer.template, &peer.control_diagnostics);
    assert_eq!(
        peer.diagnostics().last_ack_failure.unwrap().completion,
        Err(io::ErrorKind::TimedOut),
    );
    peer.shutdown(false);
}

#[test]
fn h3_ack_cancellation_preserves_head_confirmation_without_retry() {
    let mut peer = FinGatePeer::start(ControlRequest::AckOnly(7), ACK_REQUEST_TIMEOUT);
    peer.wait_head();
    peer.assert_fin_still_owned();
    peer.cancellation.cancel();
    let response = peer.receive();
    assert_eq!(
        completion_outcome(&response),
        Some(Err(DownlinkOpenError::Cancelled))
    );
    assert_ack_survives_completion(response, &peer.template, &peer.control_diagnostics);
    assert_eq!(
        peer.diagnostics().last_ack_failure.unwrap().completion,
        Err(io::ErrorKind::ConnectionAborted),
    );
    peer.shutdown(false);
}

#[test]
fn h3_close_timeout_keeps_completion_failure_visible() {
    let mut peer = FinGatePeer::start(ControlRequest::Close(7), CLOSE_REQUEST_TIMEOUT);
    peer.wait_head();
    peer.assert_fin_still_owned();
    let response = peer.receive();
    assert_eq!(
        completion_outcome(&response),
        Some(Err(DownlinkOpenError::TimedOut))
    );
    assert_eq!(
        peer.diagnostics().close.unwrap().completion,
        Err(io::ErrorKind::TimedOut)
    );
    drop(response);
    peer.shutdown(false);
}

#[test]
fn h3_ack_stream_failure_keeps_raw_completion_error_and_exact_ack() {
    let mut peer = FinGatePeer::start(ControlRequest::AckOnly(7), ACK_REQUEST_TIMEOUT);
    peer.wait_head();
    peer.assert_fin_still_owned();
    peer.fin_gate.take().unwrap().send(false).unwrap();
    let response = peer.receive();
    assert!(matches!(
        completion_outcome(&response),
        Some(Err(
            DownlinkOpenError::Transport | DownlinkOpenError::ConnectionLost
        )),
    ));
    let failure = peer.diagnostics().last_ack_failure.unwrap();
    assert!(failure.completion.is_err());
    assert!(
        failure
            .error_detail
            .as_ref()
            .is_some_and(|detail| !detail.is_empty())
    );
    assert_ack_survives_completion(response, &peer.template, &peer.control_diagnostics);
    peer.shutdown(false);
}

#[test]
fn h3_long_get_returns_on_headers_with_fin_held() {
    let mut peer = FinGatePeer::start(ControlRequest::Initial, ACK_REQUEST_TIMEOUT);
    peer.wait_head();
    let response = peer.receive();
    assert_eq!(response.status, 200);
    assert_eq!(response.control_completion, None);
    assert_eq!(peer.diagnostics(), H3ControlResponseDiagnostics::default());
    drop(response);
    peer.shutdown(false);
}

#[test]
fn h3_diagnostics_keep_last_failure_without_inventing_exact_ack() {
    let diagnostics = Arc::new(Mutex::new(H3ControlResponseDiagnostics::default()));
    for completion in [
        ControlResponseCompletion::failure(DownlinkOpenError::Transport, "界".repeat(1500)),
        ControlResponseCompletion {
            outcome: Ok(()),
            error_detail: None,
        },
    ] {
        let response =
            observe_h3_control_stage(&diagnostics, Some(ControlRequest::AckOnly(7)), || {
                Ok(H3ReadyDownlinkResponse {
                    response: Some(DownlinkHttpResponse {
                        status: 200,
                        headers: HeaderMap::new(),
                        body: Box::new(io::empty()),
                        control_completion: Some(completion),
                    }),
                })
            })
            .unwrap();
        drop(response);
    }
    let mut legacy = AckController::new(false, Arc::new(H2XmuxAckSlowProbeLimiter::default()));
    legacy.control_diagnostics = Some(Arc::clone(&diagnostics));
    legacy.note_delivered(7, Duration::ZERO);
    assert!(legacy.confirm_response(7, &HeaderMap::new()));
    assert_eq!(legacy.acknowledged, 7);
    let diagnostics = diagnostics.lock().unwrap();
    assert_eq!(diagnostics.ack_responses_completed, 1);
    assert_eq!(diagnostics.ack_responses_failed, 1);
    assert_eq!(diagnostics.last_ack.as_ref().unwrap().completion, Ok(()));
    let failure = diagnostics.last_ack_failure.as_ref().unwrap();
    assert_eq!(failure.completion, Err(io::ErrorKind::Other));
    assert_eq!(failure.error_detail.as_ref().unwrap().len(), 1023);
    assert_eq!(diagnostics.confirmed_ack_offset, None);
    assert_eq!(diagnostics.confirmed_ack_source, None);
}
