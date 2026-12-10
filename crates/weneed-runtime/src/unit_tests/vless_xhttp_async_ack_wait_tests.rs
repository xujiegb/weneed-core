// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Child of reliable recovery: the actual native ACK-only HTTP response wait.

use super::*;
use crate::xhttp_h1_ack_qualification::{
    H1AckQualification, H1AckQualificationEventKind, H1AckQualificationSession,
    H1AckQualificationSessionSnapshot,
};
use weneed_transport_core::downlink::RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME;

const ACK_HTTP_BUDGET: Duration = Duration::from_secs(2);
const ACK_CANCEL_OBSERVATION: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AckWaitCase {
    SessionCancellation,
    OriginalDeadline,
}
#[derive(Clone, Debug)]
struct AckGet {
    connection: u64,
    session: String,
    kind: GetKind,
    ack: Option<u64>,
    status: Option<u16>,
    applied: Option<u64>,
}

#[derive(Clone, Debug, Default)]
struct AckProxyReport {
    accepted: usize,
    completed: usize,
    gets: Vec<AckGet>,
    posts: Vec<(u64, String, u64)>,
    held_responses: usize,
    held_at: Option<Instant>,
    released_at: Option<Instant>,
    forwarded_at: Option<Instant>,
    expected_disconnects: Vec<String>,
    errors: Vec<String>,
}

struct AckProxyShared {
    report: Mutex<AckProxyReport>,
    victim: Mutex<Option<(String, u64)>>,
    ready: Mutex<Option<oneshot::Sender<()>>>,
    release: Mutex<Option<oneshot::Receiver<()>>>,
    changed: tokio::sync::Notify,
}

struct AckControl {
    shared: Arc<AckProxyShared>,
    ready: oneshot::Receiver<()>,
    release: Option<oneshot::Sender<()>>,
}

impl AckControl {
    fn release_response(&mut self) -> io::Result<()> {
        self.release
            .take()
            .ok_or_else(|| failure("ACK response gate was already released"))?
            .send(())
            .map_err(|()| failure("ACK response owner disappeared"))
    }
}

struct AckProxy {
    stop: CancellationToken,
    worker: Option<tokio::task::JoinHandle<AckProxyReport>>,
}

fn ack_proxy_completion(
    shared: &AckProxyShared,
    result: Result<io::Result<()>, tokio::task::JoinError>,
) {
    let mut report = shared.report.lock().unwrap();
    report.completed += 1;
    match result {
        Ok(Ok(())) => (),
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

impl AckProxy {
    fn start(listener: tokio::net::TcpListener, upstream: SocketAddr) -> (Self, AckControl) {
        let (ready_tx, ready) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        let shared = Arc::new(AckProxyShared {
            report: Mutex::new(AckProxyReport::default()),
            victim: Mutex::new(None),
            ready: Mutex::new(Some(ready_tx)),
            release: Mutex::new(Some(release_rx)),
            changed: tokio::sync::Notify::new(),
        });
        let worker_shared = Arc::clone(&shared);
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let worker = tokio::spawn(async move {
            let mut jobs = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    () = worker_stop.cancelled() => break,
                    Some(result) = jobs.join_next(), if !jobs.is_empty() => ack_proxy_completion(&worker_shared, result),
                    accepted = listener.accept() => {
                        let (stream, _) = match accepted {
                            Ok(value) => value,
                            Err(error) => { worker_shared.report.lock().unwrap().errors.push(error.to_string()); break; }
                        };
                        let connection = {
                            let mut report = worker_shared.report.lock().unwrap();
                            if report.accepted >= MAX_PROXY_CONNECTIONS {
                                report.errors.push("ACK proxy connection bound exceeded".to_owned());
                                break;
                            }
                            report.accepted += 1;
                            report.accepted as u64
                        };
                        let shared = Arc::clone(&worker_shared);
                        let stop = worker_stop.clone();
                        jobs.spawn(async move {
                            tokio::select! {
                                biased;
                                () = stop.cancelled() => Ok(()),
                                result = ack_proxy_connection(stream, upstream, connection, shared) => result,
                            }
                        });
                    }
                }
            }
            worker_stop.cancel();
            while let Some(result) = jobs.join_next().await {
                ack_proxy_completion(&worker_shared, result);
            }
            worker_shared.report.lock().unwrap().clone()
        });
        (
            Self {
                stop,
                worker: Some(worker),
            },
            AckControl {
                shared,
                ready,
                release: Some(release),
            },
        )
    }

    async fn finish(mut self) -> io::Result<AckProxyReport> {
        self.stop.cancel();
        let mut worker = self
            .worker
            .take()
            .ok_or_else(|| failure("ACK proxy already joined"))?;
        match tokio::time::timeout(BUDGET, &mut worker).await {
            Ok(result) => result.map_err(failure),
            Err(error) => {
                worker.abort();
                let _ = worker.await;
                Err(failure(error))
            }
        }
    }
}

impl Drop for AckProxy {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            worker.abort();
        }
    }
}

#[allow(clippy::too_many_lines, reason = "mock XHTTP ACK-wait proxy handler sequences request parsing, fault injection, and response pacing in one state machine")] // One bounded forwarding path owns the original request and held response.
async fn ack_proxy_connection(
    stream: tokio::net::TcpStream,
    upstream: SocketAddr,
    connection: u64,
    shared: Arc<AckProxyShared>,
) -> io::Result<()> {
    let mut client = BufReader::new(stream);
    let mut server = BufReader::new(tokio::net::TcpStream::connect(upstream).await?);
    while let Some(wire) = raw_head(&mut client).await? {
        let H1HeadDecode::Complete { head, consumed } =
            decode_h1_request_head(&wire, H1CodecLimits::default()).map_err(failure)?
        else {
            return Err(failure("ACK proxy request did not decode"));
        };
        require(
            consumed == wire.len(),
            "ACK proxy request included trailing bytes",
        )?;
        let length = match head.framing() {
            H1BodyFraming::None => 0,
            H1BodyFraming::ContentLength(length) => length,
            _ => return Err(failure("ACK proxy request framing changed")),
        };
        require(
            length <= 131_072,
            "ACK proxy request exceeded the existing bound",
        )?;
        let mut payload = vec![0; length];
        client.read_exact(&mut payload).await?;
        let get = if head.method() == "GET" {
            let (session, kind, ack) = parse_get(&head)?;
            let mut report = shared.report.lock().unwrap();
            require(
                report.gets.len() < MAX_GET_RECORDS,
                "ACK proxy GET bound exceeded",
            )?;
            let index = report.gets.len();
            report.gets.push(AckGet {
                connection,
                session,
                kind,
                ack,
                status: None,
                applied: None,
            });
            Some(index)
        } else {
            require(head.method() == "POST", "ACK proxy method changed")?;
            let path = head.target().split('?').next().unwrap_or_default();
            let (prefix, sequence) = path
                .rsplit_once('/')
                .ok_or_else(|| failure("ACK proxy POST sequence absent"))?;
            let session = prefix.rsplit('/').next().unwrap_or_default().to_owned();
            let sequence = sequence.parse::<u64>().map_err(failure)?;
            let mut report = shared.report.lock().unwrap();
            require(
                report.posts.len() < MAX_POST_RECORDS,
                "ACK proxy POST bound exceeded",
            )?;
            report.posts.push((connection, session, sequence));
            None
        };
        server.get_mut().write_all(&wire).await?;
        server.get_mut().write_all(&payload).await?;
        server.get_mut().flush().await?;
        let response_wire = raw_head(&mut server)
            .await?
            .ok_or_else(|| failure("ACK upstream response was absent"))?;
        let H1HeadDecode::Complete {
            head: response,
            consumed,
        } = decode_h1_response_head(&response_wire, head.method(), H1CodecLimits::default())
            .map_err(failure)?
        else {
            return Err(failure("ACK upstream response did not decode"));
        };
        require(
            consumed == response_wire.len(),
            "ACK upstream response included trailing bytes",
        )?;
        let hold = if let Some(index) = get {
            let victim = shared.victim.lock().unwrap().clone();
            let applied = single_header(
                response.headers(),
                RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME,
            )?
            .map(|value| {
                std::str::from_utf8(value)
                    .map_err(failure)?
                    .parse::<u64>()
                    .map_err(failure)
            })
            .transpose()?;
            let mut report = shared.report.lock().unwrap();
            report.gets[index].status = Some(response.status());
            report.gets[index].applied = applied;
            report.gets[index].kind == GetKind::Ack
                && victim.as_ref().is_some_and(|(session, offset)| {
                    report.gets[index].session == *session
                        && report.gets[index].ack == Some(*offset)
                })
        } else {
            false
        };
        if hold {
            require(
                response.status() == 200
                    && matches!(
                        response.framing(),
                        H1BodyFraming::None | H1BodyFraming::ContentLength(0)
                    ),
                "held ACK was not the default server's successful empty response",
            )?;
            {
                let mut report = shared.report.lock().unwrap();
                report.held_responses += 1;
                report.held_at = Some(Instant::now());
            }
            let ready = shared
                .ready
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| failure("a duplicate victim ACK reached the gate"))?;
            let release = shared
                .release
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| failure("ACK release was consumed"))?;
            ready
                .send(())
                .map_err(|()| failure("ACK observer disappeared"))?;
            release.await.map_err(failure)?;
            shared.report.lock().unwrap().released_at = Some(Instant::now());
        }
        let forwarded = async {
            client.get_mut().write_all(&response_wire).await?;
            client.get_mut().flush().await?;
            proxy_response_body(&mut server, client.get_mut(), response.framing()).await
        }
        .await;
        if hold {
            // Completion is the original response forwarding attempt, even
            // when the already cancelled/deadline-expired client rejects it.
            shared.report.lock().unwrap().forwarded_at = Some(Instant::now());
            shared.changed.notify_waiters();
        }
        let keep_alive = forwarded?;
        if !keep_alive || !head.keep_alive() || !response.keep_alive() {
            return Ok(());
        }
    }
    Ok(())
}

async fn wait_ack_forwarded(shared: &AckProxyShared) {
    loop {
        let changed = shared.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if shared.report.lock().unwrap().forwarded_at.is_some() {
            return;
        }
        changed.await;
    }
}

async fn ack_wait_targets(
    listener: tokio::net::TcpListener,
    traffic: &Traffic,
    observed: Arc<TargetObservation>,
    allow_b: oneshot::Receiver<()>,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let (mut a, _) = listener.accept().await?;
    let (mut b, _) = listener.accept().await?;
    observed.connections.fetch_add(2, Ordering::SeqCst);
    let a_work = async {
        let mut received = vec![0; UPLOAD_PART];
        a.read_exact(&mut received).await?;
        observed
            .received
            .fetch_add(received.len(), Ordering::SeqCst);
        require(received == traffic.a_upload, "ACK target A upload changed")?;
        a.write_all(&traffic.a_download[..A_PREFIX]).await?;
        a.flush().await?;
        require(
            a.read(&mut [0; 1]).await? == 0,
            "ACK target A received duplicate upload after retirement",
        )?;
        Ok::<_, io::Error>(received)
    };
    let b_work = async {
        let mut received = vec![0; 3 * UPLOAD_PART];
        let mut allow_b = Some(allow_b);
        for index in 0..3 {
            let range = index * UPLOAD_PART..(index + 1) * UPLOAD_PART;
            b.read_exact(&mut received[range.clone()]).await?;
            observed.received.fetch_add(UPLOAD_PART, Ordering::SeqCst);
            require(
                received[range.clone()] == traffic.b_upload[range],
                "ACK sibling upload changed",
            )?;
            if let Some(allow) = allow_b.take() {
                allow.await.map_err(failure)?;
            }
            b.write_all(&traffic.b_download[index * B_PART..(index + 1) * B_PART])
                .await?;
            b.flush().await?;
        }
        b.shutdown().await?;
        require(
            b.read(&mut [0; 1]).await? == 0,
            "ACK sibling upload was replayed",
        )?;
        Ok::<_, io::Error>(received)
    };
    let (a_result, b_result) = tokio::join!(a_work, b_work);
    drop((a, b));
    let result = (a_result?, b_result?);
    require(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err(),
        "ACK wait redialled a target",
    )?;
    Ok(result)
}

async fn wait_applied_ack(
    qualification: &H1AckQualificationSession,
    offset: u64,
    detail_prefix: &str,
    caller: &CancellationToken,
) -> io::Result<H1AckQualificationSessionSnapshot> {
    let mut previous = 0;
    loop {
        let snapshot = qualification.snapshot();
        if snapshot.events.iter().any(|event| {
            event.kind == H1AckQualificationEventKind::ControllerApplied
                && event.offset == Some(offset)
                && event.detail.starts_with(detail_prefix)
        }) {
            return Ok(snapshot);
        }
        // Observe the existing registration watch after controller work;
        // there is no polling sleep, artificial clock, or added product hook.
        previous = qualification.wait_after(previous, caller).await?.id;
    }
}

async fn ack_owner_closed(session: &SessionShared) -> io::Result<()> {
    loop {
        let changed = session.close_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let result = session
            .close_result
            .lock()
            .unwrap()
            .as_ref()
            .map(|result| result.as_ref().copied().map_err(NativeIoFailure::error));
        if let Some(result) = result {
            result?;
            let slot = session.read.lock().unwrap();
            require(
                session.closed.load(Ordering::Acquire) && !slot.busy && slot.state.is_none(),
                "ACK owner retained its native reader",
            )?;
            drop(slot);
            require(
                session.tasks.permit.lock().unwrap().is_none(),
                "ACK owner retained its session permit",
            )?;
            return Ok(());
        }
        changed.await;
    }
}

fn body_generation(
    reader: &VlessXhttpH1AsyncReadHalf,
) -> io::Result<(u64, weneed_transport_core::downlink::DownlinkBodyGeneration)> {
    let slot = reader.session.read.lock().unwrap();
    require(
        !slot.busy,
        "ACK fixture observed a body still owned by an active read",
    )?;
    let snapshot = slot
        .state
        .as_ref()
        .ok_or_else(|| failure("ACK fixture lost its native body"))?
        .reader
        .test_read_snapshot();
    Ok((
        snapshot.0,
        snapshot
            .1
            .ok_or_else(|| failure("ACK fixture did not use a real reliable body generation"))?,
    ))
}

#[derive(Debug)]
struct AckWaitOutcome {
    a_session: String,
    b_session: String,
    offset: u64,
    operation: u64,
    generation: u64,
    body_before: (u64, weneed_transport_core::downlink::DownlinkBodyGeneration),
    body_held: (u64, weneed_transport_core::downlink::DownlinkBodyGeneration),
    a_prefix: Vec<u8>,
    b_received: Vec<u8>,
    a_progress: VlessPayloadProgress,
    b_progress: VlessPayloadProgress,
    held_at: Instant,
    execution_at: Instant,
    deadline_applied_at: Option<Instant>,
    cancelled_at: Instant,
    retired_at: Instant,
    before_hold: VlessXhttpH1AsyncCounters,
    before_abort: VlessXhttpH1AsyncCounters,
    after_retirement: VlessXhttpH1AsyncCounters,
    final_a: H1AckQualificationSessionSnapshot,
    final_b: H1AckQualificationSessionSnapshot,
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines, reason = "test helper threads explicit ACK-wait barriers, fault controls, and per-phase assertions in one sequential flow")] // One original ACK identity is observed through its held response and owned retirement.
async fn ack_wait_client(
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    target: SocketAddr,
    traffic: &Traffic,
    case: AckWaitCase,
    mut control: AckControl,
    allow_b: oneshot::Sender<()>,
    qa: H1AckQualificationSession,
    qb: H1AckQualificationSession,
) -> io::Result<AckWaitOutcome> {
    require(
        crate::xhttp_reliable_downlink::ACK_REQUEST_TIMEOUT == ACK_HTTP_BUDGET,
        "ACK fixture no longer matches the original control budget",
    )?;
    let request_a = CancellationToken::new();
    let request_b = CancellationToken::new();
    let destination =
        weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port());
    let (mut reader_a, mut writer_a) = endpoint
        .experimental_establish_with_ack_qualification(
            &destination,
            Instant::now() + BUDGET,
            &request_a,
            qa.clone(),
        )
        .await
        .map_err(failure)?
        .into_parts();
    let (mut reader_b, mut writer_b) = endpoint
        .experimental_establish_with_ack_qualification(
            &destination,
            Instant::now() + BUDGET,
            &request_b,
            qb.clone(),
        )
        .await
        .map_err(failure)?
        .into_parts();
    single_actual_pool(endpoint)?;
    let a_session = writer_a.session_id().to_owned();
    let b_session = writer_b.session_id().to_owned();
    let prefix = response_prefix_len()? as u64;
    wait_applied_ack(&qa, prefix, "Confirmed", &request_a).await?;
    wait_applied_ack(&qb, prefix, "Confirmed", &request_b).await?;
    let body_before = body_generation(&reader_a)?;
    let offset = prefix + A_PREFIX as u64;
    *control.shared.victim.lock().unwrap() = Some((a_session.clone(), offset));
    let before_hold = endpoint.counters();
    // All initial ACKs have completed, and B's next target bytes remain gated.
    // No extra physical slot is created for this scenario.
    writer_a.write_all(&traffic.a_upload).await?;
    writer_b.write_all(&traffic.b_upload[..UPLOAD_PART]).await?;
    let mut a_prefix = vec![0; A_PREFIX];
    read_exact_native(&mut reader_a, &mut a_prefix).await?;
    (&mut control.ready).await.map_err(failure)?;
    let body_held = body_generation(&reader_a)?;
    let held_snapshot = qa.snapshot();
    let decisions = held_snapshot
        .events
        .iter()
        .filter(|event| {
            event.kind == H1AckQualificationEventKind::Decision && event.offset == Some(offset)
        })
        .collect::<Vec<_>>();
    require(
        decisions.len() == 1,
        "held ACK did not have one original controller decision",
    )?;
    let operation = decisions[0]
        .operation
        .ok_or_else(|| failure("held ACK lost its operation token"))?;
    let generation = decisions[0]
        .generation
        .ok_or_else(|| failure("held ACK lost its generation"))?;
    let executions = held_snapshot
        .events
        .iter()
        .filter(|event| {
            event.kind == H1AckQualificationEventKind::HttpExecutionBegin
                && event.operation == Some(operation)
                && event.generation == Some(generation)
                && event.offset == Some(offset)
        })
        .collect::<Vec<_>>();
    require(
        executions.len() == 1,
        "held ACK did not enter the actual native HTTP execution once",
    )?;
    let execution_at = executions[0].at;
    let held_at = control
        .shared
        .report
        .lock()
        .unwrap()
        .held_at
        .ok_or_else(|| failure("held ACK lacked its wire gate time"))?;
    allow_b
        .send(())
        .map_err(|()| failure("ACK sibling target owner disappeared"))?;
    let mut b_received = vec![0; 3 * B_PART];
    read_exact_native(&mut reader_b, &mut b_received[..B_PART]).await?;
    single_actual_pool(endpoint)?;
    require(
        qb.snapshot().ack_alive && !reader_b.session.cancellation.is_cancelled(),
        "held ACK stopped the live sibling",
    )?;
    let a_progress = writer_a.progress();
    let observer = Arc::clone(&reader_a.session);
    let deadline_applied_at = if case == AckWaitCase::OriginalDeadline {
        let failed = wait_applied_ack(&qa, offset, "HTTP_open_failed", &request_a).await?;
        let failures = failed
            .events
            .iter()
            .filter(|event| {
                event.kind == H1AckQualificationEventKind::ControllerApplied
                    && event.operation == Some(operation)
                    && event.generation == Some(generation)
                    && event.offset == Some(offset)
                    && event.detail.starts_with("HTTP_open_failed")
            })
            .collect::<Vec<_>>();
        require(
            failures.len() == 1,
            "the original ACK deadline did not preserve its one identified failure",
        )?;
        Some(failures[0].at)
    } else {
        None
    };
    let before_abort = endpoint.counters();
    let cancelled_at = Instant::now();
    reader_a.abort();
    tokio::time::timeout(ACK_CANCEL_OBSERVATION, ack_owner_closed(&observer))
        .await
        .map_err(failure)??;
    let retired_at = Instant::now();
    let after_retirement = endpoint.counters();
    require(
        !qa.snapshot().ack_alive
            && observer.cancellation.is_cancelled()
            && !request_a.is_cancelled()
            && !request_b.is_cancelled(),
        "ACK cancellation did not use only the real local session authority",
    )?;
    control.release_response()?;
    wait_ack_forwarded(&control.shared).await;
    drop((reader_a, writer_a, observer));
    for index in 1..3 {
        writer_b
            .write_all(&traffic.b_upload[index * UPLOAD_PART..(index + 1) * UPLOAD_PART])
            .await?;
        read_exact_native(
            &mut reader_b,
            &mut b_received[index * B_PART..(index + 1) * B_PART],
        )
        .await?;
    }
    require(
        reader_b.read(&mut [0; 1]).await? == 0,
        "ACK sibling did not reach exact natural EOF",
    )?;
    let b_progress = writer_b.progress();
    writer_b.close_write().await?;
    single_actual_pool(endpoint)?;
    Ok(AckWaitOutcome {
        a_session,
        b_session,
        offset,
        operation,
        generation,
        body_before,
        body_held,
        a_prefix,
        b_received,
        a_progress,
        b_progress,
        held_at,
        execution_at,
        deadline_applied_at,
        cancelled_at,
        retired_at,
        before_hold,
        before_abort,
        after_retirement,
        final_a: qa.snapshot(),
        final_b: qb.snapshot(),
    })
}

#[allow(clippy::too_many_lines, reason = "end-to-end ACK-wait scenario coordinates target, mock proxy, client task, and post-close assertions sequentially")] // Preserve all wire, stage, data and raw owner outcomes after actual cleanup.
fn run_ack_wait(case: AckWaitCase, repeat: usize) -> io::Result<()> {
    let target_listener = TcpListener::bind("127.0.0.1:0")?;
    target_listener.set_nonblocking(true)?;
    let target_address = target_listener.local_addr()?;
    let proxy_listener = TcpListener::bind("127.0.0.1:0")?;
    proxy_listener.set_nonblocking(true)?;
    let proxy_address = proxy_listener.local_addr()?;
    let server = MultiDefaultServer::new(target_address)?;
    let server_address = server.address;
    let dials = Arc::clone(&server.dials);
    let observed = Arc::new(TargetObservation::default());
    let traffic = Traffic::new(repeat);
    let run = H1AckQualification::new(2, 1, 256)?;
    let qa = run.session(0)?;
    let qb = run.session(1)?;
    let mut driver = VlessXhttpH1AsyncDriver::new(4)?;
    let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &outbound(proxy_address),
        PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
        ),
        client_policy(),
    )
    .map_err(failure)?
    .spawn_async(&driver, proxy_address)
    .map_err(failure)?;
    let (client, target, endpoint_report, proxy) = driver.block_on(async {
        let target_listener = tokio::net::TcpListener::from_std(target_listener)?;
        let proxy_listener = tokio::net::TcpListener::from_std(proxy_listener)?;
        let (proxy, control) = AckProxy::start(proxy_listener, server_address);
        let (allow_b, b_allowed) = oneshot::channel();
        let (client, target) = tokio::join!(
            bounded(ack_wait_client(
                &endpoint,
                target_address,
                &traffic,
                case,
                control,
                allow_b,
                qa,
                qb
            )),
            bounded(ack_wait_targets(
                target_listener,
                &traffic,
                Arc::clone(&observed),
                b_allowed
            )),
        );
        let endpoint_report = endpoint.shutdown().await;
        let proxy = proxy.finish().await;
        Ok::<_, io::Error>((client, target, endpoint_report, proxy))
    })?;
    let counters = endpoint.counters();
    drop(endpoint);
    let driver_report = driver.shutdown();
    let server_report = server.finish();
    eprintln!(
        "H1_NATIVE_ACK_RESPONSE_WAIT case={case:?} repeat={repeat} client={client:?} target={:?} proxy={proxy:?} dials={} counters={counters:?} endpoint={endpoint_report:?} driver={driver_report:?} server={server_report:?} ack_http_budget_us=2000000",
        target
            .as_ref()
            .map(|(a, b)| (observation(a), observation(b))),
        dials.load(Ordering::SeqCst)
    );
    let client = client?;
    let (a_target, b_target) = target?;
    let proxy = proxy?;
    let driver_report = driver_report?;
    let server_report = server_report?;
    let prefix = response_prefix_len()? as u64;
    require(
        client.body_before.0 == prefix
            && client.body_held.0 == client.offset
            && client.body_before.1 == client.body_held.1
            && client.generation == 1
            && client.final_a.protocol_session_id.as_deref() == Some(client.a_session.as_str())
            && client.final_b.protocol_session_id.as_deref() == Some(client.b_session.as_str()),
        "ACK wait changed its protocol session/body generation/offset",
    )?;
    require(
        client.a_prefix == traffic.a_download[..A_PREFIX]
            && client.b_received == traffic.b_download
            && a_target == traffic.a_upload
            && b_target == traffic.b_upload
            && dials.load(Ordering::SeqCst) == 2
            && observed.connections.load(Ordering::SeqCst) == 2,
        "held ACK lost/duplicated data, redialled a target or stopped the sibling",
    )?;
    require(
        client.a_progress.acknowledged() == UPLOAD_PART
            && client.b_progress.acknowledged() == 3 * UPLOAD_PART
            && client.a_progress.uncertain() == 0
            && client.b_progress.uncertain() == 0,
        "held ACK changed Packet confirmation",
    )?;
    let held = proxy
        .gets
        .iter()
        .filter(|get| {
            get.session == client.a_session
                && get.kind == GetKind::Ack
                && get.ack == Some(client.offset)
        })
        .collect::<Vec<_>>();
    require(
        held.len() == 1
            && held[0].status == Some(200)
            && held[0].applied == Some(client.offset)
            && proxy.held_responses == 1
            && proxy
                .released_at
                .is_some_and(|released| released >= client.retired_at)
            && proxy
                .released_at
                .zip(proxy.forwarded_at)
                .is_some_and(|(released, forwarded)| forwarded >= released),
        "the held ACK was not the single original exact upstream reply or was released before retirement",
    )?;
    let stage_events = client
        .final_a
        .events
        .iter()
        .filter(|event| {
            event.operation == Some(client.operation)
                && event.generation == Some(client.generation)
                && event.offset == Some(client.offset)
        })
        .collect::<Vec<_>>();
    for kind in [
        H1AckQualificationEventKind::Decision,
        H1AckQualificationEventKind::HttpExecutionBegin,
        H1AckQualificationEventKind::FirstWriteCompleted,
        H1AckQualificationEventKind::FlushCompleted,
    ] {
        require(
            stage_events
                .iter()
                .filter(|event| event.kind == kind)
                .count()
                == 1,
            "held ACK stage did not execute each original boundary once",
        )?;
    }
    require(
        client
            .final_a
            .events
            .iter()
            .filter(|event| {
                event.kind == H1AckQualificationEventKind::Decision
                    && event.offset == Some(client.offset)
            })
            .count()
            == 1
            && stage_events.iter().all(|event| {
                event.kind != H1AckQualificationEventKind::ResponseReady
                    && event.kind != H1AckQualificationEventKind::ControllerRejected
                    && !(event.kind == H1AckQualificationEventKind::ControllerApplied
                        && event.detail.starts_with("Confirmed"))
            }),
        "late ACK confirmed a retired stage or a second operation was submitted",
    )?;
    require(
        client
            .retired_at
            .saturating_duration_since(client.cancelled_at)
            <= ACK_CANCEL_OBSERVATION
            && client.cancelled_at >= client.held_at
            && client.held_at >= client.execution_at,
        "ACK cancellation did not stop the held native owner within its observation bound",
    )?;
    match case {
        AckWaitCase::SessionCancellation => require(
            client.deadline_applied_at.is_none()
                && client
                    .retired_at
                    .saturating_duration_since(client.execution_at)
                    < ACK_HTTP_BUDGET
                && client.before_abort.h1_deadlines == client.before_hold.h1_deadlines
                && stage_events
                    .iter()
                    .all(|event| event.kind != H1AckQualificationEventKind::ControllerApplied),
            "session cancellation waited for the ACK deadline or applied an abandoned result",
        )?,
        AckWaitCase::OriginalDeadline => require(
            client.deadline_applied_at.is_some_and(|at| {
                at.saturating_duration_since(client.execution_at) >= ACK_HTTP_BUDGET
                    && at <= client.cancelled_at
            }) && client.before_abort.h1_deadlines == client.before_hold.h1_deadlines + 1
                && stage_events
                    .iter()
                    .filter(|event| {
                        event.kind == H1AckQualificationEventKind::ControllerApplied
                            && event.detail.starts_with("HTTP_open_failed")
                    })
                    .count()
                    == 1,
            "ACK timeout did not retain the original identified failure before cleanup",
        )?,
    }
    require(
        client.after_retirement.h1_deadlines == client.before_abort.h1_deadlines
            && counters.h1_deadlines == client.before_abort.h1_deadlines
            && client.before_abort.h1_cancellations >= client.before_hold.h1_cancellations
            && client.after_retirement.h1_cancellations >= client.before_abort.h1_cancellations
            && counters.h1_cancellations >= client.after_retirement.h1_cancellations,
        "ACK wait cleanup erased raw failures or caused another deadline",
    )?;
    require(
        proxy.gets.iter().all(|get| {
            get.kind != GetKind::Resume
                && get.connection > 0
                && get.connection <= proxy.accepted as u64
        }) && proxy.accepted == proxy.completed
            && proxy.errors.is_empty()
            && proxy.posts.len() == 6,
        "held ACK caused replay or left a proxy owner/error",
    )?;
    require(
        counters.packet_attempts == 6
            && counters.packet_exact_acked == 6
            && counters.packet_retries == 0
            && counters.packet_failures == 0
            && counters.packet_unconfirmed == 0
            && counters.packet_active == 0
            && counters.ack_stopped == 2
            && !client.final_a.ack_alive
            && !client.final_b.ack_alive
            && client.final_a.event_overflow == 0
            && client.final_b.event_overflow == 0
            && client.final_a.invalid_transitions == 0
            && client.final_b.invalid_transitions == 0,
        "ACK stage or Packet/qualification owners did not retire exactly",
    )?;
    require(
        endpoint_report.parent_pools_observed == 1
            && endpoint_report.parent_pools_closed == 1
            && endpoint_report.sessions_remaining == 0
            && endpoint_report.connections_remaining == 0
            && endpoint_report.requests_remaining == 0
            && endpoint_report.close_errors == 0
            && endpoint_report.pool_shutdown_overruns == 0,
        "ACK wait escaped the original pool or left endpoint resources",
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
            && final_snapshot.tasks_started == final_snapshot.tasks_finished
            && !driver_report.external_shutdown_helper,
        "ACK wait did not join all driver owners",
    )?;
    require(
        server_report.admitted == 2 && server_report.applications.len() == 2,
        "ACK wait changed default application admission",
    )?;
    for (identity, result) in server_report.applications {
        let termination = result.map_err(failure)?;
        require(
            termination == XhttpVlessApplicationTermination::EndOfStream
                || (identity == 0 && termination == XhttpVlessApplicationTermination::Cancelled),
            "ACK wait failed the application or sibling",
        )?;
    }
    let server = server_report.shutdown.map_err(failure)?;
    let transport = server.transport();
    let snapshot = transport.snapshot();
    require(
        server.live_sessions() == 0
            && snapshot.live_connections() == 0
            && snapshot.live_requests() == 0
            && snapshot.live_workers() == 0
            && !transport.drain_timed_out(),
        "ACK wait server did not drain",
    )?;
    drop(TcpListener::bind(proxy_address)?);
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(())
}

fn assert_ack_wait_repeats(case: AckWaitCase) {
    let outcomes = (0..REPEATS)
        .map(|repeat| run_ack_wait(case, repeat))
        .collect::<Vec<_>>();
    assert!(
        outcomes.iter().all(Result::is_ok),
        "ACK response wait failed after all repeat owners cleaned: {outcomes:?}"
    );
}

#[test]
fn native_ack_only_response_session_cancel_retires_original_stage_and_preserves_sibling() {
    assert_ack_wait_repeats(AckWaitCase::SessionCancellation);
}

#[test]
fn native_ack_only_response_original_deadline_preserves_failure_generation_and_sibling() {
    assert_ack_wait_repeats(AckWaitCase::OriginalDeadline);
}
