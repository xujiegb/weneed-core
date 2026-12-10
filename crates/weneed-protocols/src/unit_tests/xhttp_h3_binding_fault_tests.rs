// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! 覆盖：畸形 packet 头（响应面）、握手中取消、attempt 预算耗尽、
//! abrupt QUIC close（池形态）、空闲步进超时;parent loss 级联由
//! `xhttp_h3_chain_tests::socks_vless_h3_packet_up_echo_fenced_parent_loss_cascade`
//! 覆盖。每用例终态归零（池五零/服务端五零/rogue 终局干净）。
use std::collections::VecDeque;
use std::io::Read as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use weneed_config_adapter::parse_xhttp_json;
use weneed_h3_transport::endpoint::H3EndpointOwner;
use weneed_h3_transport::error::H3Error;
use weneed_h3_transport::server::H3ServerConnection;
use weneed_h3_transport::task_runtime::{LiveCounts, Snapshot, TrackedRuntime};
use weneed_h3_transport::tls;
use weneed_transport_core::{PacketAckScope, PacketParent, PacketProgress, PacketReady};
use crate::xhttp_h3_client::{
    H3PacketAttemptDriver, H3PacketParentPool, H3SharedPool, H3SharedPoolInner,
};
use crate::xhttp_h3_client::g1_observation::G1Observation;
use crate::xhttp_packet_request::{PacketPreflightFailure, SystemPacketRequestRandom};
use crate::xhttp_packet_up::{
    PacketDriveError, PacketRetryWait, PacketRetryWaitError, drive_packet_up,
};
use crate::xhttp_reliable_downlink::H3ReliableDownlinkReader;
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use crate::xhttp_xmux::{H2XmuxAckSlowProbeLimiter, H2XmuxAckWorkerBudget};
use crate::{
    CancellationToken, PacketHeader, PacketRequestTemplate, PacketUpSelection,
    ResolvedPacketFetchHeaders, XhttpH2ApplicationSession, XhttpH3PacketServerEndpoint,
};

const SERVER_NAME: &str = "h3.test";
const BUDGET: Duration = Duration::from_secs(15);

/// 在独立线程上执行触岛的阻塞调用（tokio 运行时线程禁止 `block_on`）。
fn blocking<T: Send + 'static>(task: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::spawn(task).join().unwrap()
}

/// 立即返回的重试等待（故障电池只验证 typed 结果,不需要退避延迟）。
struct NoWait;

impl PacketRetryWait for NoWait {
    fn wait(&mut self, _delay: Duration) -> Result<(), PacketRetryWaitError> {
        Ok(())
    }
}

/// rogue 服务端动作（按请求逐个消费;耗尽后回落 `AckNormal`）。
#[derive(Clone)]
enum RogueAction {
    /// 200 + 两个 `x-xhttp-packet-ack` 头（畸形 packet 头形态）。
    AckTwice,
    /// 200 + 单个有效 ack + N 字节响应体（排干帽违例形态）。
    AckWithBody(usize),
    /// 200 + 单个有效 ack（按 seq 回显）。
    AckNormal,
    /// 读完请求体后按 QUIC 层关闭连接（attempt 预算耗尽形态）。
    CloseAfterRequest,
}

#[derive(Default)]
struct RogueObservations {
    connections: usize,
    requests: Vec<String>,
}

/// 可编程的 H3 rogue 服务端：真实 QUIC/H3 接受,按脚本动作响应;
/// 终局与 `pool_tests` `TestServer` 同口径（drain + rebind + 五零）。
struct RogueServer {
    address: SocketAddr,
    roots: RootCertStore,
    stop: Arc<AtomicBool>,
    observations: Arc<Mutex<RogueObservations>>,
    terminal: Arc<Mutex<Option<Result<(), String>>>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl RogueServer {
    fn authority(&self) -> String {
        format!("{SERVER_NAME}:{}", self.address.port())
    }

    fn start(script: Vec<RogueAction>) -> Self {
        Self::start_observed(script, None)
    }

    fn start_observed(script: Vec<RogueAction>, observer: Option<Arc<G1Observation>>) -> Self {
        let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
            .expect("rcgen certificate");
        let certificate = CertificateDer::from(certified.cert);
        let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).expect("root store");
        let stop = Arc::new(AtomicBool::new(false));
        let observations = Arc::new(Mutex::new(RogueObservations::default()));
        let terminal = Arc::new(Mutex::new(None));
        let (address_tx, address_rx) = mpsc::channel();
        let (thread_stop, thread_observations, thread_terminal) = (
            Arc::clone(&stop),
            Arc::clone(&observations),
            Arc::clone(&terminal),
        );
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rogue island");
            let result = runtime
                .block_on(rogue_main(
                    address_tx,
                    certificate,
                    private_key,
                    thread_stop,
                    thread_observations,
                    script,
                    observer,
                ))
                .map_err(|error| {
                    eprintln!("H3_ROGUE_TERMINAL_ERROR error={error:?}");
                    format!("{error}")
                });
            *thread_terminal.lock().unwrap() = Some(result);
        });
        let address = address_rx.recv().expect("rogue address");
        Self {
            address,
            roots,
            stop,
            observations,
            terminal,
            thread: Some(thread),
        }
    }

    fn observed(&self) -> (usize, usize) {
        let observations = self.observations.lock().unwrap();
        (observations.connections, observations.requests.len())
    }

    fn stop(self) {
        assert_eq!(self.stop_result(), Ok(()), "rogue terminal must be clean");
    }

    fn stop_result(mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::Release);
        self.thread
            .take()
            .expect("rogue thread")
            .join()
            .map_err(|_| "rogue thread panicked".to_owned())?;
        self.terminal.lock().unwrap().take()
            .ok_or_else(|| "rogue terminal result missing".to_owned())?
    }
}

impl Drop for RogueServer {
    fn drop(&mut self) {
        if let Some(worker) = self.thread.take() {
            self.stop.store(true, Ordering::Release);
            let _ = worker.join();
        }
    }
}

#[derive(Clone, Copy)]
struct ResponseScope {
    connection: usize,
    request_index: usize,
    client: SocketAddr,
    server: SocketAddr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResponseDisposition {
    Finished,
    CapRejected,
}

fn expected_cap_rejection(
    action: &str,
    body_bytes: usize,
    phase: weneed_h3_transport::server::H3ResponseFinishPhase,
    error: &H3Error,
    exact_cap_evidence: bool,
) -> bool {
    action == "AckWithBody"
        && body_bytes == crate::xhttp_h3_client::H3_RESPONSE_BODY_DRAIN_CAP + 1
        && phase == weneed_h3_transport::server::H3ResponseFinishPhase::WaitingForTransportCompletion
        && matches!(error, H3Error::H3SendCompletion(weneed_h3_transport::h3::quic::StreamErrorIncoming::StreamTerminated { error_code: 0 }))
        && exact_cap_evidence
}

async fn observed_response(
    request: &mut weneed_h3_transport::server::H3Request,
    response: http::Response<()>,
    body: Bytes,
    observer: Option<&G1Observation>,
    scope: ResponseScope,
    action: &'static str,
) -> Result<ResponseDisposition, H3Error> {
    let ResponseScope { connection, request_index, .. } = scope;
    let body_bytes = body.len();
    let context = observer.map(|_| format!("connection={connection} request={request_index} action={action} stream={} uri={} body_bytes={}", request.stream_id(), request.request().uri(), body.len()));
    let record = |stage, result: &Result<(), H3Error>, phase| {
        if let Some(observer) = observer {
            observer.rogue(stage, format!("{} phase={phase:?} result={result:?}", context.as_deref().unwrap_or_default()));
            if action == "AckWithBody" && observer.is_controlled() && (result.is_err() || stage == "finish_return") {
                observer.response_ended();
            }
        }
    };
    record("head_start", &Ok(()), request.response_finish_phase());
    let result = request.send_response_head(response).await;
    record("head_return", &result, request.response_finish_phase());
    result?;
    record("data_start", &Ok(()), request.response_finish_phase());
    let result = request.send_data(body).await;
    record("data_return", &result, request.response_finish_phase());
    result?;
    record("finish_start", &Ok(()), request.response_finish_phase());
    let result = if let Some(observer) = observer && observer.is_controlled() && action == "AckWithBody" {
        // The control and finish share the original ten-second finish bound.
        let deadline = tokio::time::Instant::now() + weneed_h3_transport::endpoint::STEP_TIMEOUT;
        match tokio::time::timeout_at(deadline, async {
            let stopped = request.stopped().await;
            observer.rogue("controlled_peer_stop", format!("{} stopped={stopped:?}", context.as_deref().unwrap_or_default()));
            if let Ok(Some(code)) = stopped { observer.controlled_stop(code); }
            request.finish().await
        }).await {
            Ok(result) => result,
            Err(_) => Err(H3Error::Timeout("G1 controlled response finish")),
        }
    } else { request.finish().await };
    record("finish_return", &result, request.response_finish_phase());
    match result {
        Ok(()) => Ok(ResponseDisposition::Finished),
        Err(error) => {
            if let Some(observer) = observer && expected_cap_rejection(
                action, body_bytes, request.response_finish_phase(), &error,
                observer.matches_cap(&request.request().uri().to_string(), request.stream_id(), body_bytes, connection, scope.client, scope.server),
            ) {
                observer.expected_rejection(format!("{} phase={:?} original_error={error:?}", context.as_deref().unwrap_or_default(), request.response_finish_phase()));
                Ok(ResponseDisposition::CapRejected)
            } else {
                Err(error)
            }
        }
    }
}

#[allow(clippy::too_many_lines, reason = "Keep the finite response script and its unconditional endpoint cleanup in one fixture")]
async fn rogue_main(
    address_tx: mpsc::Sender<SocketAddr>,
    certificate: CertificateDer<'static>,
    private_key: PrivatePkcs8KeyDer<'static>,
    stop: Arc<AtomicBool>,
    observations: Arc<Mutex<RogueObservations>>,
    script: Vec<RogueAction>,
    observer: Option<Arc<G1Observation>>,
) -> Result<(), H3Error> {
    let counts = Arc::new(LiveCounts::default());
    let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::server(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        tls::server_config(vec![certificate], private_key.into())?,
        &counts,
        &tracked,
    )?;
    let server_address = owner.local_addr()?;
    address_tx
        .send(server_address)
        .map_err(|_| H3Error::Protocol("address channel closed".to_owned()))?;
    let mut script: VecDeque<RogueAction> = script.into();
    let operation = async {
    'connections: loop {
        if stop.load(Ordering::Acquire) {
            break 'connections;
        }
        let mut connection = match H3ServerConnection::accept(&owner, &counts).await {
            Ok(connection) => connection,
            Err(H3Error::Timeout(_)) => continue 'connections,
            Err(error) => return Err(error),
        };
        let connection_index = {
            let mut ledger = observations.lock().unwrap();
            ledger.connections += 1;
            ledger.connections
        };
        if let Some(observer) = &observer {
            let quic = connection.quic_handle();
            observer.rogue("connection_accepted", format!("connection={connection_index} raw_stable_id={} local={:?} remote={}", quic.stable_id(), owner.local_addr().ok(), quic.remote_address()));
        }
        'requests: loop {
            if stop.load(Ordering::Acquire) {
                connection.shutdown().await?;
                continue 'connections;
            }
            let mut request = match connection.recv_request(&counts).await {
                Ok(request) => request,
                Err(H3Error::Timeout(_)) => continue 'requests,
                Err(_) => continue 'connections,
            };
            let seq = request
                .request()
                .uri()
                .query()
                .and_then(|query| {
                    query
                        .split('&')
                        .find_map(|pair| pair.strip_prefix("seq="))
                })
                .map(str::to_owned);
            let uri = request.request().uri().to_string();
            let _body = request.recv_full_body().await?;
            let request_index = {
                let mut ledger = observations.lock().unwrap();
                ledger.requests.push(uri);
                ledger.requests.len()
            };
            let action = script.pop_front().unwrap_or(RogueAction::AckNormal);
            let ack = seq.unwrap_or_default();
            let response_scope = ResponseScope { connection: connection_index, request_index, client: connection.remote_address(), server: server_address };
            match action {
                RogueAction::AckTwice => {
                    let response = http::Response::builder()
                        .status(StatusCode::OK)
                        .header("x-xhttp-packet-ack", ack.as_str())
                        .header("x-xhttp-packet-ack", ack.as_str())
                        .body(())
                        .map_err(|error| H3Error::Protocol(format!("response build: {error}")))?;
                    observed_response(&mut request, response, Bytes::new(), observer.as_deref(), response_scope, "AckTwice").await?;
                }
                RogueAction::AckWithBody(bytes) => {
                    let response = http::Response::builder()
                        .status(StatusCode::OK)
                        .header("x-xhttp-packet-ack", ack.as_str())
                        .body(())
                        .map_err(|error| H3Error::Protocol(format!("response build: {error}")))?;
                    if observed_response(&mut request, response, Bytes::from(vec![0_u8; bytes]), observer.as_deref(), response_scope, "AckWithBody").await? == ResponseDisposition::CapRejected {
                        // Retire this scripted fault response and its connection;
                        // keep the endpoint available for the original Fresh retry.
                        continue 'connections;
                    }
                }
                RogueAction::AckNormal => {
                    let response = http::Response::builder()
                        .status(StatusCode::OK)
                        .header("x-xhttp-packet-ack", ack.as_str())
                        .body(())
                        .map_err(|error| H3Error::Protocol(format!("response build: {error}")))?;
                    observed_response(&mut request, response, Bytes::new(), observer.as_deref(), response_scope, "AckNormal").await?;
                }
                RogueAction::CloseAfterRequest => {
                    drop(request);
                    connection
                        .quic_handle()
                        .close(0x100_u32.into(), b"rogue-close");
                    continue 'connections;
                }
            }
        }
    }
    Ok::<(), H3Error>(())
    }.await;
    if let Some(observer) = &observer {
        observer.rogue("operation_return", format!("result={operation:?}"));
    }
    let cleanup = async {
    let local_address = owner.close_and_drain().await?;
    weneed_h3_transport::endpoint::immediate_rebind(local_address)?;
    if counts.snapshot() != Snapshot::ZERO {
        return Err(H3Error::Protocol(format!(
            "rogue terminal residue: {:?}",
            counts.snapshot()
        )));
    }
    Ok::<(), H3Error>(())
    }.await;
    if let Some(observer) = &observer {
        observer.rogue("cleanup_return", format!("result={cleanup:?} snapshot={:?}", counts.snapshot()));
    }
    match (operation, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(primary), Err(cleanup)) => Err(H3Error::TerminalCleanup { primary: Box::new(primary), cleanup: Box::new(cleanup) }),
    }
}

fn template(authority: &str) -> PacketRequestTemplate {
    PacketRequestTemplate::from_xhttp(
        &parse_xhttp_json(
            r#"{"mode":"packet-up","path":"api","seqPlacement":"query","seqKey":"seq","xPaddingBytes":"1-1"}"#,
        )
        .unwrap(),
        PacketUpSelection::Explicit,
        crate::PacketHttpEndpoint::new(crate::PacketHttpScheme::H3, authority).unwrap(),
        ResolvedPacketFetchHeaders::new(vec![
            PacketHeader::new("User-Agent", b"h3-binding-fault".to_vec()).unwrap(),
        ])
        .unwrap(),
    )
    .unwrap()
}

fn pool_for_cancellation(
    address: SocketAddr,
    roots: &RootCertStore,
    cancellation: CancellationToken,
) -> H3PacketParentPool {
    H3PacketParentPool::new(
        address,
        SERVER_NAME,
        tls::client_config(roots.clone()).unwrap(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        cancellation,
    )
}

fn drive_one(
    pool: &mut H3PacketParentPool,
    template: &PacketRequestTemplate,
    scope: &Arc<PacketAckScope>,
    sequence: u64,
    payload: &[u8],
) -> Result<weneed_transport_core::PacketDelivery, PacketDriveError> {
    let observer = pool.g1_observation();
    let ready = PacketReady::new(Arc::clone(scope), sequence, payload.to_vec()).unwrap();
    let mut driver = H3PacketAttemptDriver::new(
        template.clone(),
        "session",
        SystemPacketRequestRandom::new(),
        &mut *pool,
    );
    if let Some(observer) = observer {
        drive_packet_up(ready, &mut ObservedAttempt { driver: &mut driver, observer: &observer }, &mut NoWait)
    } else {
        drive_packet_up(ready, &mut driver, &mut NoWait)
    }
}

struct ObservedAttempt<'a, D> {
    driver: &'a mut D,
    observer: &'a G1Observation,
}

impl<D: crate::xhttp_packet_up::PacketHttpAttemptDriver> crate::xhttp_packet_up::PacketHttpAttemptDriver for ObservedAttempt<'_, D> {
    fn execute(&mut self, attempt: &weneed_transport_core::PacketAttempt) -> crate::xhttp_packet_up::PacketHttpAttemptOutcome {
        self.observer.begin_attempt(attempt);
        let outcome = self.driver.execute(attempt);
        self.observer.client("attempt_return", format!("outcome={outcome:?}"));
        outcome
    }
}

fn enable_ack(scope: &Arc<PacketAckScope>) {
    let (in_flight, attempt) = PacketReady::new(Arc::clone(scope), 0, b"proof".to_vec())
        .unwrap()
        .begin();
    let progress = in_flight.complete(weneed_transport_core::PacketAttemptOutcome::Response {
        status: 200,
        ack: weneed_transport_core::PacketAckHeader::Value(attempt.expected_ack()),
    });
    assert!(matches!(progress, PacketProgress::Delivered(_)));
}

/// G1（绑定层）：畸形 packet 头（响应面）——重复 ACK 头得 typed
/// `MultipleAckHeaders`;响应体超排干帽得 Ambiguous 并可重试交付;
/// 绑定不被污染（后续正常交付）,终态归零。
#[test]
fn malformed_packet_response_headers_typed_and_pool_unharmed() {
    run_g1(false);
}

#[test]
#[ignore = "bounded local ordering control after the actual response drain cap and stream drop"]
fn g1_cap_stop_ordering_control() {
    run_g1(true);
}

#[test]
fn g1_expected_rejection_requires_exact_cap_and_finish_source() {
    use weneed_h3_transport::h3::quic::StreamErrorIncoming;
    use weneed_h3_transport::server::H3ResponseFinishPhase;
    let cap = crate::xhttp_h3_client::H3_RESPONSE_BODY_DRAIN_CAP;
    let stop = H3Error::H3SendCompletion(StreamErrorIncoming::StreamTerminated { error_code: 0 });
    let phase = H3ResponseFinishPhase::WaitingForTransportCompletion;
    assert!(expected_cap_rejection("AckWithBody", cap + 1, phase, &stop, true));
    for action in ["AckTwice", "AckNormal"] {
        assert!(!expected_cap_rejection(action, cap + 1, phase, &stop, true));
    }
    for wrong_phase in [H3ResponseFinishPhase::NotStarted, H3ResponseFinishPhase::SubmittingFin, H3ResponseFinishPhase::Acknowledged] {
        assert!(!expected_cap_rejection("AckWithBody", cap + 1, wrong_phase, &stop, true));
    }
    assert!(!expected_cap_rejection("AckWithBody", cap, phase, &stop, true));
    assert!(!expected_cap_rejection("AckWithBody", cap + 1, phase, &stop, false));
    for error in [H3Error::Timeout("server response finish"), H3Error::H3SendCompletion(StreamErrorIncoming::StreamTerminated { error_code: 1 })] {
        assert!(!expected_cap_rejection("AckWithBody", cap + 1, phase, &error, true));
    }
    let client: SocketAddr = "127.0.0.1:5010".parse().unwrap();
    let server: SocketAddr = "127.0.0.1:5011".parse().unwrap();
    let uri = "https://h3.test:5011/api/session?seq=8";
    let observer = G1Observation::default();
    assert!(!observer.matches_cap(uri, 4, cap + 1, 1, client, server));
    observer.connected(123, Some(client), server);
    observer.cap_rejected(uri.to_owned(), 4, cap + 1, cap);
    assert!(observer.matches_cap(uri, 4, cap + 1, 1, client, server));
    assert!(!observer.matches_cap("https://h3.test:5011/api/session?seq=7", 4, cap + 1, 1, client, server));
    assert!(!observer.matches_cap(uri, 0, cap + 1, 1, client, server));
    assert!(!observer.matches_cap(uri, 4, cap, 1, client, server));
    assert!(!observer.matches_cap(uri, 4, cap + 1, 2, client, server));
    assert!(!observer.matches_cap(uri, 4, cap + 1, 1, server, client));
    observer.cap_rejected(uri.to_owned(), 4, cap + 1, cap);
    assert!(!observer.matches_cap(uri, 4, cap + 1, 1, client, server), "duplicate cap evidence is ambiguous");
}

fn run_g1(controlled: bool) {
    let observer = Arc::new(if controlled { G1Observation::controlled() } else { G1Observation::default() });
    let rogue = RogueServer::start_observed(vec![
        RogueAction::AckTwice,
        RogueAction::AckWithBody(crate::xhttp_h3_client::H3_RESPONSE_BODY_DRAIN_CAP + 1),
        RogueAction::AckNormal,
    ], Some(Arc::clone(&observer)));
    let template = template(&rogue.authority());
    let scope = Arc::new(PacketAckScope::new());
    enable_ack(&scope);
    // 第二个 packet 用独立 scope（会话语义）:Multiple/不一致 ACK 会把
    // 原 scope 的能力观测降级（L1 契约,`observe_missing_or_inconsistent_ack`）,
    // 同 scope 后续的 Ambiguous 不再可重试。
    let scope_retry = Arc::new(PacketAckScope::new());
    enable_ack(&scope_retry);
    let (first, second, report) = blocking({
        let (template, scope, scope_retry, roots, observer) = (
            template.clone(),
            Arc::clone(&scope),
            Arc::clone(&scope_retry),
            rogue.roots.clone(),
            Arc::clone(&observer),
        );
        let address = rogue.address;
        move || {
            let mut pool = pool_for_cancellation(address, &roots, CancellationToken::new());
            pool.set_g1_observation(observer);
            let first = drive_one(&mut pool, &template, &scope, 7, b"one");
            let second = drive_one(&mut pool, &template, &scope_retry, 8, b"two");
            let report = pool.shutdown();
            (first, second, report)
        }
    });
    let server_observations = Arc::clone(&rogue.observations);
    let terminal = rogue.stop_result();
    let (connections, requests) = {
        let ledger = server_observations.lock().unwrap();
        (ledger.connections, ledger.requests.len())
    };
    observer.print_report();
    eprintln!("H3_G1_RESULTS first={first:?} second={second:?} pool={report:?} rogue={terminal:?} connections={connections} requests={requests}");
    let observations = observer.report();
    assert_eq!(observations.dropped, 0, "G1 observation overflow");
    assert!(observations.records.iter().all(|record| !record.detail_truncated), "G1 observation detail truncated");
    assert_eq!(observations.caps.len(), 1, "the actual response drain cap must be observed once");
    if controlled {
        assert_eq!(observations.control_wait_completed, Some(true), "the control wait must complete within the original response deadline");
        assert_eq!(observations.controlled_stop_code, Some(0), "the control must observe the actual stream stop code");
        assert_eq!(observations.expected_rejections, 1, "the actual cap rejection must be retained");
    }
    assert!(
        matches!(
            first,
            Err(PacketDriveError::Send(
                weneed_transport_core::PacketSendError::MultipleAckHeaders
            ))
        ),
        "duplicate ACK headers must be typed MultipleAckHeaders, got {first:?}"
    );
    let delivery = second.unwrap_or_else(|error| {
        panic!("drain-cap violation must be retryable Ambiguous, got {error:?}")
    });
    assert_eq!(delivery.sequence(), 8);

    assert_eq!(requests, 3, "each attempt maps to one H3 request");
    assert_eq!(connections, 2, "retry after Ambiguous takes a Fresh parent");
    assert_eq!(report.unwrap().snapshot(), Snapshot::ZERO);
    assert_eq!(terminal, Ok(()), "rogue terminal must be clean");
}

struct Harness {
    server: XhttpH3PacketServerEndpoint,
    roots: RootCertStore,
}

impl Harness {
    fn start() -> Self {
        let plan = parse_xhttp_json(
            r#"{"mode":"packet-up","path":"/xhttp/","scMaxEachPostBytes":131072,"scMaxBufferedPosts":30}"#,
        )
        .unwrap();
        let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
            .expect("rcgen certificate");
        let certificate = CertificateDer::from(certified.cert);
        let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let server_config =
            tls::server_config(vec![certificate.clone()], private_key.into()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let server = XhttpH3PacketServerEndpoint::spawn(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &plan,
            server_config,
        )
        .unwrap();
        Self { server, roots }
    }

    fn pool(&self) -> H3SharedPool {
        H3SharedPoolInner::new(H3PacketParentPool::new(
            self.server.local_address(),
            SERVER_NAME,
            tls::client_config(self.roots.clone()).unwrap(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            CancellationToken::new(),
        ))
    }

    fn absolute(&self, path: &str) -> String {
        format!("https://{SERVER_NAME}:{}{path}", self.server.local_address().port())
    }

    async fn take_application(&self) -> XhttpH2ApplicationSession {
        let deadline = Instant::now() + BUDGET;
        loop {
            if let Some(application) = self.server.take_ready_application().unwrap() {
                return application;
            }
            assert!(Instant::now() < deadline, "application handoff timed out");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    fn open_reader(&self, session: &str) -> H3ReliableDownlinkReader {
        let pool = self.pool();
        let request = Request::builder()
            .method(Method::GET)
            .uri(self.absolute(&format!("/xhttp/{session}")))
            .header("User-Agent", "h3-binding-fault")
            .body(())
            .unwrap();
        blocking(move || {
            H3ReliableDownlinkReader::open_with_pool(
                pool,
                request,
                XhttpRequestCancellation::single(CancellationToken::new()),
                XhttpRequestCancellation::single(CancellationToken::new()),
                Duration::from_secs(5),
                Arc::new(H2XmuxAckSlowProbeLimiter::default()),
                &Arc::new(H2XmuxAckWorkerBudget::new(1)),
            )
            .unwrap()
        })
    }
}

/// G6（绑定层）：空闲步进超时——下行长读连续经历 3+ 个 1s 空闲步进
/// 不得误报 EOF/错误;数据迟来后逐字节交付,终态归零。
#[tokio::test(flavor = "current_thread")]
async fn idle_step_timeouts_never_false_eof_and_late_data_arrives() {
    const LATE: &[u8] = b"idle-step-late-payload-0123";
    let harness = Harness::start();
    let reader = harness.open_reader("session-idle-steps");
    let application = harness.take_application().await;

    let reader_task = tokio::task::spawn_blocking(move || {
        let mut reader = reader;
        let mut drained = vec![0_u8; LATE.len()];
        reader.read_exact(&mut drained).unwrap();
        (reader, drained)
    });
    // 读线程在岛上连续空转 3+ 个 1s 步进;此期间服务端无任何下行字节。
    tokio::time::sleep(Duration::from_millis(3300)).await;
    application
        .write_downlink(Bytes::from_static(LATE))
        .await
        .unwrap();
    let (mut reader, drained) = reader_task.await.unwrap();
    assert_eq!(drained, LATE, "late data must arrive byte-exact after idle steps");

    blocking(move || {
        let _ = reader.close();
    });
    let report = blocking(move || harness.server.shutdown()).unwrap();
    assert_eq!(report.transport(), Snapshot::ZERO);
    assert_eq!(report.live_sessions(), 0);
}

/// G2（绑定层）：握手中取消——endpoint 取消、请求级取消、外层 deadline
/// 已过三类在 acquire 域全部 typed `Cancelled`,岛从未启动（五零天然
/// 成立）;取消后池照常可用,终态归零。
#[test]
fn handshake_cancellation_is_typed_preflight_and_pool_recovers() {
    let rogue = RogueServer::start(vec![]);

    // (a) endpoint 取消先于首次 acquire：岛惰性,从未启动。
    let cancellation = CancellationToken::new();
    let mut pool =
        pool_for_cancellation(rogue.address, &rogue.roots, cancellation.clone());
    cancellation.cancel();
    let outcome = pool.acquire_with_cancellations(PacketParent::Existing, None, None);
    assert!(
        matches!(outcome, Err(PacketPreflightFailure::Cancelled)),
        "endpoint-cancelled acquire must be typed Cancelled"
    );
    assert_eq!(pool.counts().snapshot(), Snapshot::ZERO);
    let report = blocking(move || pool.shutdown()).unwrap();
    assert_eq!(report.snapshot(), Snapshot::ZERO);

    // (b) 请求级取消 + (c) 外层 deadline 已过：同域 typed;池随后照常服务。
    let mut pool = pool_for_cancellation(rogue.address, &rogue.roots, CancellationToken::new());
    let request_token = CancellationToken::new();
    request_token.cancel();
    let request_cancellation = XhttpRequestCancellation::single(request_token);
    let outcome = pool.acquire_with_cancellations(
        PacketParent::Existing,
        Some(request_cancellation),
        None,
    );
    assert!(
        matches!(outcome, Err(PacketPreflightFailure::Cancelled)),
        "request-cancelled acquire must be typed Cancelled"
    );
    let outcome = pool.acquire_with_cancellations(
        PacketParent::Existing,
        None,
        Some(Instant::now().checked_sub(Duration::from_secs(1)).unwrap()),
    );
    assert!(
        matches!(outcome, Err(PacketPreflightFailure::Cancelled)),
        "expired outer deadline must be typed Cancelled"
    );

    let template = template(&rogue.authority());
    let scope = Arc::new(PacketAckScope::new());
    enable_ack(&scope);
    let (delivered, report) = blocking({
        let (template, scope) = (template.clone(), Arc::clone(&scope));
        move || {
            let delivered = drive_one(&mut pool, &template, &scope, 3, b"recovered");
            let report = pool.shutdown().unwrap();
            (delivered, report)
        }
    });
    assert!(
        delivered.is_ok(),
        "pool must recover after cancelled acquires, got {delivered:?}"
    );
    assert_eq!(report.snapshot(), Snapshot::ZERO);
    rogue.stop();
}

/// G3（绑定层）：attempt 预算耗尽——rogue 对每个请求读完即按 QUIC 层
/// 关闭连接,三次 attempt（1 Existing + 2 Fresh）全部 `ConnectionLost`
/// 后得 typed `AttemptsExhausted`;每次 Fresh 都是新物理连接,终态归零。
#[test]
fn attempt_budget_exhaustion_is_typed_with_fresh_parents() {
    let rogue = RogueServer::start(vec![
        RogueAction::CloseAfterRequest,
        RogueAction::CloseAfterRequest,
        RogueAction::CloseAfterRequest,
    ]);
    let template = template(&rogue.authority());
    let scope = Arc::new(PacketAckScope::new());
    enable_ack(&scope);
    let (outcome, report) = blocking({
        let (template, scope, roots) = (template.clone(), Arc::clone(&scope), rogue.roots.clone());
        let address = rogue.address;
        move || {
            let mut pool = pool_for_cancellation(address, &roots, CancellationToken::new());
            let outcome = drive_one(&mut pool, &template, &scope, 5, b"budget");
            let report = pool.shutdown().unwrap();
            (outcome, report)
        }
    });
    assert!(
        matches!(
            outcome,
            Err(PacketDriveError::Send(
                weneed_transport_core::PacketSendError::AttemptsExhausted(_)
            ))
        ),
        "exhausted attempts must be typed AttemptsExhausted, got {outcome:?}"
    );
    let (connections, requests) = rogue.observed();
    assert_eq!(requests, 3, "1 initial + 2 fresh retries");
    assert_eq!(connections, 3, "every retry after loss takes a new QUIC parent");
    assert_eq!(report.snapshot(), Snapshot::ZERO);
    rogue.stop();
}

/// G5（绑定层）：abrupt QUIC close（池形态）——健康 parent 被强断后,
/// 下一个 `Existing` acquire 检测 `close_reason` 并换新 parent;
/// 零残余,rogue 观测两次连接。
#[test]
fn abrupt_close_rotates_parent_with_zero_residue() {
    let rogue = RogueServer::start(vec![]);
    let template = template(&rogue.authority());
    let scope = Arc::new(PacketAckScope::new());
    enable_ack(&scope);
    let (first, first_parent, second, second_parent, report) = blocking({
        let (template, scope, roots) = (template.clone(), Arc::clone(&scope), rogue.roots.clone());
        let address = rogue.address;
        move || {
            let mut pool = pool_for_cancellation(address, &roots, CancellationToken::new());
            let first = drive_one(&mut pool, &template, &scope, 7, b"one");
            let first_parent = pool.current_stable_id();
            pool.close_abrupt_current(0x100, b"binding-fault parent loss");
            let second = drive_one(&mut pool, &template, &scope, 8, b"two");
            let second_parent = pool.current_stable_id();
            let report = pool.shutdown().unwrap();
            (first, first_parent, second, second_parent, report)
        }
    });
    assert!(first.is_ok(), "first delivery must succeed, got {first:?}");
    let first_parent = first_parent.unwrap();
    assert!(
        second.is_ok(),
        "delivery after abrupt close must recover on a new parent, got {second:?}"
    );
    let second_parent = second_parent.unwrap();
    assert_ne!(
        first_parent, second_parent,
        "Existing acquire must rotate away from the abruptly closed parent"
    );
    let (connections, _) = rogue.observed();
    assert_eq!(connections, 2, "rogue must observe the rotated connection");
    assert_eq!(report.snapshot(), Snapshot::ZERO);
    rogue.stop();
}
