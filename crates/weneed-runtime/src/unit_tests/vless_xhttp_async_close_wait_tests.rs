// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Child of `reliable_recovery`: hold a real default-server Close response.
//! The original response bytes and 500ms product budget stay unchanged.

use super::*;

const CLOSE_HTTP_BUDGET: Duration = Duration::from_millis(500);
const CANCEL_DRAIN_BOUND: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CloseWaitCase {
    DropWaitThenWaitAgain,
    DropWaitThenBothHalves,
    OriginalDeadline,
    CallerCancellation,
}

#[derive(Clone, Debug)]
struct CloseGet {
    connection: u64,
    session: String,
    kind: GetKind,
    ack: Option<u64>,
    status: Option<u16>,
}

#[derive(Clone, Debug, Default)]
struct CloseProxyReport {
    accepted: usize,
    completed: usize,
    gets: Vec<CloseGet>,
    posts: Vec<(u64, String, u64)>,
    held_responses: usize,
    held_at: Option<Instant>,
    released_at: Option<Instant>,
    forwarded_at: Option<Instant>,
    expected_disconnects: Vec<String>,
    errors: Vec<String>,
}

struct CloseProxyShared {
    report: Mutex<CloseProxyReport>,
    victim: Mutex<Option<String>>,
    ready: Mutex<Option<oneshot::Sender<()>>>,
    release: Mutex<Option<oneshot::Receiver<()>>>,
    changed: tokio::sync::Notify,
}

struct CloseControl {
    shared: Arc<CloseProxyShared>,
    ready: oneshot::Receiver<()>,
    release: Option<oneshot::Sender<()>>,
}

impl CloseControl {
    fn release_response(&mut self) -> io::Result<()> {
        self.release
            .take()
            .ok_or_else(|| failure("Close response gate was already released"))?
            .send(())
            .map_err(|()| failure("Close response owner disappeared"))
    }
}

struct CloseProxy {
    stop: CancellationToken,
    worker: Option<tokio::task::JoinHandle<CloseProxyReport>>,
}

fn close_proxy_completion(
    shared: &CloseProxyShared,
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

impl CloseProxy {
    fn start(listener: tokio::net::TcpListener, upstream: SocketAddr) -> (Self, CloseControl) {
        let (ready_tx, ready) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        let shared = Arc::new(CloseProxyShared {
            report: Mutex::new(CloseProxyReport::default()),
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
                    Some(result) = jobs.join_next(), if !jobs.is_empty() => close_proxy_completion(&worker_shared, result),
                    accepted = listener.accept() => {
                        let (stream, _) = match accepted {
                            Ok(value) => value,
                            Err(error) => { worker_shared.report.lock().unwrap().errors.push(error.to_string()); break; }
                        };
                        let connection = {
                            let mut report = worker_shared.report.lock().unwrap();
                            if report.accepted >= MAX_PROXY_CONNECTIONS {
                                report.errors.push("Close proxy connection bound exceeded".to_owned());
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
                                result = close_proxy_connection(stream, upstream, connection, shared) => result,
                            }
                        });
                    }
                }
            }
            worker_stop.cancel();
            while let Some(result) = jobs.join_next().await {
                close_proxy_completion(&worker_shared, result);
            }
            worker_shared.report.lock().unwrap().clone()
        });
        (
            Self {
                stop,
                worker: Some(worker),
            },
            CloseControl {
                shared,
                ready,
                release: Some(release),
            },
        )
    }

    async fn finish(mut self) -> io::Result<CloseProxyReport> {
        self.stop.cancel();
        let mut worker = self
            .worker
            .take()
            .ok_or_else(|| failure("Close proxy already joined"))?;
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

impl Drop for CloseProxy {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            worker.abort();
        }
    }
}

#[allow(clippy::too_many_lines, reason = "mock XHTTP close-wait proxy handler drives multi-phase request/close sequencing inline")] // One bounded forwarding path owns the original request and held response.
async fn close_proxy_connection(
    stream: tokio::net::TcpStream,
    upstream: SocketAddr,
    connection: u64,
    shared: Arc<CloseProxyShared>,
) -> io::Result<()> {
    let mut client = BufReader::new(stream);
    let mut server = BufReader::new(tokio::net::TcpStream::connect(upstream).await?);
    while let Some(wire) = raw_head(&mut client).await? {
        let H1HeadDecode::Complete { head, consumed } =
            decode_h1_request_head(&wire, H1CodecLimits::default()).map_err(failure)?
        else {
            return Err(failure("Close proxy request did not decode"));
        };
        require(
            consumed == wire.len(),
            "Close proxy request included trailing bytes",
        )?;
        let length = match head.framing() {
            H1BodyFraming::None => 0,
            H1BodyFraming::ContentLength(length) => length,
            _ => return Err(failure("Close proxy request framing changed")),
        };
        require(
            length <= 131_072,
            "Close proxy request exceeded the existing bound",
        )?;
        let mut payload = vec![0; length];
        client.read_exact(&mut payload).await?;
        let get = if head.method() == "GET" {
            let (session, kind, ack) = parse_get(&head)?;
            let mut report = shared.report.lock().unwrap();
            require(
                report.gets.len() < MAX_GET_RECORDS,
                "Close proxy GET bound exceeded",
            )?;
            let index = report.gets.len();
            report.gets.push(CloseGet {
                connection,
                session,
                kind,
                ack,
                status: None,
            });
            Some(index)
        } else {
            require(head.method() == "POST", "Close proxy method changed")?;
            let path = head.target().split('?').next().unwrap_or_default();
            let (prefix, sequence) = path
                .rsplit_once('/')
                .ok_or_else(|| failure("Close proxy POST sequence absent"))?;
            let session = prefix.rsplit('/').next().unwrap_or_default().to_owned();
            let sequence = sequence.parse::<u64>().map_err(failure)?;
            let mut report = shared.report.lock().unwrap();
            require(
                report.posts.len() < MAX_POST_RECORDS,
                "Close proxy POST bound exceeded",
            )?;
            report.posts.push((connection, session, sequence));
            None
        };
        server.get_mut().write_all(&wire).await?;
        server.get_mut().write_all(&payload).await?;
        server.get_mut().flush().await?;
        let response_wire = raw_head(&mut server)
            .await?
            .ok_or_else(|| failure("Close upstream response was absent"))?;
        let H1HeadDecode::Complete {
            head: response,
            consumed,
        } = decode_h1_response_head(&response_wire, head.method(), H1CodecLimits::default())
            .map_err(failure)?
        else {
            return Err(failure("Close upstream response did not decode"));
        };
        require(
            consumed == response_wire.len(),
            "Close upstream response included trailing bytes",
        )?;
        let hold = if let Some(index) = get {
            let victim = shared.victim.lock().unwrap().clone();
            let mut report = shared.report.lock().unwrap();
            report.gets[index].status = Some(response.status());
            report.gets[index].kind == GetKind::Close
                && victim.as_deref() == Some(report.gets[index].session.as_str())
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
                "held Close was not the default server's successful empty response",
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
                .ok_or_else(|| failure("a duplicate victim Close reached the gate"))?;
            let release = shared
                .release
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| failure("Close release was consumed"))?;
            ready
                .send(())
                .map_err(|()| failure("Close observer disappeared"))?;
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

async fn wait_close_forwarded(shared: &CloseProxyShared) {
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

async fn close_wait_targets(
    listener: tokio::net::TcpListener,
    traffic: &Traffic,
    observed: Arc<TargetObservation>,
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
        require(
            received == traffic.a_upload,
            "Close target A received different upload bytes",
        )?;
        a.write_all(&traffic.a_download[..A_PREFIX]).await?;
        a.flush().await?;
        require(
            a.read(&mut [0; 1]).await? == 0,
            "Close retried target A upload",
        )?;
        Ok::<_, io::Error>(received)
    };
    let b_work = async {
        let mut received = vec![0; 3 * UPLOAD_PART];
        for index in 0..3 {
            let range = index * UPLOAD_PART..(index + 1) * UPLOAD_PART;
            b.read_exact(&mut received[range.clone()]).await?;
            observed.received.fetch_add(UPLOAD_PART, Ordering::SeqCst);
            require(
                received[range.clone()] == traffic.b_upload[range],
                "Close sibling upload changed",
            )?;
            b.write_all(&traffic.b_download[index * B_PART..(index + 1) * B_PART])
                .await?;
            b.flush().await?;
        }
        b.shutdown().await?;
        require(
            b.read(&mut [0; 1]).await? == 0,
            "Close sibling upload was replayed",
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
        "Close opened a replacement target",
    )?;
    Ok(result)
}

async fn closed_owner(session: &SessionShared) -> io::Result<()> {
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
                "Close result retained its native reader",
            )?;
            drop(slot);
            require(
                session.tasks.permit.lock().unwrap().is_none(),
                "Close result retained its session permit",
            )?;
            return Ok(());
        }
        changed.await;
    }
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools, reason = "test outcome struct records independent boolean observations across close-wait phases")] // Independent observations of pending, release and cancellation boundaries.
struct CloseWaitOutcome {
    a_session: String,
    b_session: String,
    a_prefix: Vec<u8>,
    b_received: Vec<u8>,
    a_progress: VlessPayloadProgress,
    b_progress: VlessPayloadProgress,
    first_pending_after_wire_close: bool,
    second_pending_after_first_drop: Option<bool>,
    closed_before_release: bool,
    closed_elapsed_us: u128,
    cancel_elapsed_us: Option<u128>,
    deadlines_before_hold: u64,
    deadlines_after_close: u64,
    cancellations_before_source: u64,
    cancellations_after_close: u64,
    request_a_cancelled: bool,
    request_b_cancelled: bool,
}

async fn poll_close_once<F: Future<Output = io::Result<()>>>(
    mut closing: std::pin::Pin<&mut F>,
) -> io::Result<bool> {
    poll_fn(|context| {
        Poll::Ready(match closing.as_mut().poll(context) {
            Poll::Pending => Ok(true),
            Poll::Ready(result) => Err(failure(format!(
                "Close waiter finished while its real response remained held: {result:?}"
            ))),
        })
    })
    .await
}

#[allow(clippy::too_many_lines, reason = "close-wait client test driver coordinates phased uplink/downlink shutdown and assertions sequentially")] // Keep each held public owner and its real response gate in one scope.
async fn close_wait_client(
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    target: SocketAddr,
    traffic: &Traffic,
    case: CloseWaitCase,
    mut control: CloseControl,
) -> io::Result<CloseWaitOutcome> {
    let request_a = CancellationToken::new();
    let request_b = CancellationToken::new();
    let destination =
        weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port());
    let (mut reader_a, mut writer_a) = endpoint
        .establish(&destination, Instant::now() + BUDGET, &request_a)
        .await
        .map_err(failure)?
        .into_parts();
    let (mut reader_b, mut writer_b) = endpoint
        .establish(&destination, Instant::now() + BUDGET, &request_b)
        .await
        .map_err(failure)?
        .into_parts();
    single_actual_pool(endpoint)?;
    let a_session = writer_a.session_id().to_owned();
    let b_session = writer_b.session_id().to_owned();
    *control.shared.victim.lock().unwrap() = Some(a_session.clone());
    writer_a.write_all(&traffic.a_upload).await?;
    let mut a_prefix = vec![0; A_PREFIX];
    read_exact_native(&mut reader_a, &mut a_prefix).await?;
    writer_b.write_all(&traffic.b_upload[..UPLOAD_PART]).await?;
    let mut b_received = vec![0; 3 * B_PART];
    read_exact_native(&mut reader_b, &mut b_received[..B_PART]).await?;
    let a_progress = writer_a.progress();
    let observer = Arc::clone(&reader_a.session);
    let deadlines_before_hold = endpoint.counters().h1_deadlines;
    let close_started = Instant::now();
    let mut first = Box::pin(writer_a.close_write());
    tokio::select! {
        ready = &mut control.ready => ready.map_err(failure)?,
        result = &mut first => return Err(failure(format!("Close finished before its real wire response gate: {result:?}"))),
    }
    let first_pending_after_wire_close = poll_close_once(first.as_mut()).await?;
    // A real successful upstream Close response is now held. This Drop must
    // leave the original owned request running without creating another one.
    drop(first);
    let mut reader_a = Some(reader_a);
    let mut writer_a = Some(writer_a);
    if case == CloseWaitCase::DropWaitThenBothHalves {
        drop(reader_a.take());
        drop(writer_a.take());
    }
    // The sibling exchanges exact data while A's original Close response is
    // still withheld, using the same unmodified physical pool and capacity.
    writer_b
        .write_all(&traffic.b_upload[UPLOAD_PART..2 * UPLOAD_PART])
        .await?;
    read_exact_native(&mut reader_b, &mut b_received[B_PART..2 * B_PART]).await?;
    single_actual_pool(endpoint)?;
    require(
        observer.close_result.lock().unwrap().is_none(),
        "Close stopped before its hold was deliberately ended",
    )?;
    let cancellations_before_source = endpoint.counters().h1_cancellations;
    let mut second_pending_after_first_drop = None;
    let mut cancel_elapsed_us = None;
    let closed_before_release = match case {
        CloseWaitCase::DropWaitThenWaitAgain => {
            let mut second = Box::pin(writer_a.as_mut().unwrap().close_write());
            second_pending_after_first_drop = Some(poll_close_once(second.as_mut()).await?);
            control.release_response()?;
            second.await?;
            false
        }
        CloseWaitCase::DropWaitThenBothHalves => {
            control.release_response()?;
            closed_owner(&observer).await?;
            false
        }
        CloseWaitCase::OriginalDeadline => {
            closed_owner(&observer).await?;
            require(
                close_started.elapsed() >= CLOSE_HTTP_BUDGET,
                "Close finished before the original 500ms response budget",
            )?;
            true
        }
        CloseWaitCase::CallerCancellation => {
            let cancelled_at = Instant::now();
            request_a.cancel();
            tokio::time::timeout(CANCEL_DRAIN_BOUND, closed_owner(&observer))
                .await
                .map_err(failure)??;
            cancel_elapsed_us = Some(cancelled_at.elapsed().as_micros());
            true
        }
    };
    closed_owner(&observer).await?;
    let closed_elapsed_us = close_started.elapsed().as_micros();
    let after_close = endpoint.counters();
    if closed_before_release {
        control.release_response()?;
    }
    wait_close_forwarded(&control.shared).await;
    drop((reader_a, writer_a, observer));
    // This third exchange is after the original late response was attempted.
    writer_b
        .write_all(&traffic.b_upload[2 * UPLOAD_PART..])
        .await?;
    read_exact_native(&mut reader_b, &mut b_received[2 * B_PART..]).await?;
    require(
        reader_b.read(&mut [0; 1]).await? == 0,
        "Close sibling did not reach exact EOF",
    )?;
    let b_progress = writer_b.progress();
    writer_b.close_write().await?;
    single_actual_pool(endpoint)?;
    Ok(CloseWaitOutcome {
        a_session,
        b_session,
        a_prefix,
        b_received,
        a_progress,
        b_progress,
        first_pending_after_wire_close,
        second_pending_after_first_drop,
        closed_before_release,
        closed_elapsed_us,
        cancel_elapsed_us,
        deadlines_before_hold,
        deadlines_after_close: after_close.h1_deadlines,
        cancellations_before_source,
        cancellations_after_close: after_close.h1_cancellations,
        request_a_cancelled: request_a.is_cancelled(),
        request_b_cancelled: request_b.is_cancelled(),
    })
}

#[allow(clippy::too_many_lines, reason = "end-to-end close-wait test case sets up target, proxy, and client tasks and verifies full cleanup sequentially")] // Aggregate exact wire/data and all owner outcomes only after cleanup.
fn run_close_wait(case: CloseWaitCase, repeat: usize) -> io::Result<()> {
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
        let (proxy, control) = CloseProxy::start(proxy_listener, server_address);
        let (client, target) = tokio::join!(
            bounded(close_wait_client(
                &endpoint,
                target_address,
                &traffic,
                case,
                control
            )),
            bounded(close_wait_targets(
                target_listener,
                &traffic,
                Arc::clone(&observed)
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
        "H1_NATIVE_WIRE_CLOSE_WAIT case={case:?} repeat={repeat} client={client:?} target={:?} proxy={proxy:?} dials={} counters={counters:?} endpoint={endpoint_report:?} driver={driver_report:?} server={server_report:?} close_http_budget_us=500000 close_reply_held=true",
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
    require(
        client.first_pending_after_wire_close
            && client.second_pending_after_first_drop
                == if case == CloseWaitCase::DropWaitThenWaitAgain {
                    Some(true)
                } else {
                    None
                },
        "Close waiter did not remain pending at the real response boundary",
    )?;
    require(
        client.closed_before_release
            == matches!(
                case,
                CloseWaitCase::OriginalDeadline | CloseWaitCase::CallerCancellation
            ),
        "Close release ordering changed",
    )?;
    require(
        client.a_prefix == traffic.a_download[..A_PREFIX]
            && client.b_received == traffic.b_download
            && a_target == traffic.a_upload
            && b_target == traffic.b_upload
            && dials.load(Ordering::SeqCst) == 2
            && observed.connections.load(Ordering::SeqCst) == 2,
        "held Close lost/duplicated data, redialled a target or stopped its sibling",
    )?;
    require(
        client.a_progress.acknowledged() == UPLOAD_PART
            && client.b_progress.acknowledged() == 3 * UPLOAD_PART
            && client.a_progress.uncertain() == 0
            && client.b_progress.uncertain() == 0,
        "held Close changed Packet confirmation",
    )?;
    let a_close = proxy
        .gets
        .iter()
        .filter(|get| get.session == client.a_session && get.kind == GetKind::Close)
        .collect::<Vec<_>>();
    let b_close = proxy
        .gets
        .iter()
        .filter(|get| get.session == client.b_session && get.kind == GetKind::Close)
        .collect::<Vec<_>>();
    require(
        a_close.len() == 1
            && a_close[0].status == Some(200)
            && a_close[0].ack == Some((response_prefix_len()? + A_PREFIX) as u64)
            && b_close.is_empty(),
        "held Close was duplicated or changed its delivered ACK",
    )?;
    require(
        proxy.gets.iter().all(|get| {
            get.kind != GetKind::Resume
                && get.connection > 0
                && get.connection <= proxy.accepted as u64
        }) && proxy.held_responses == 1
            && proxy.held_at.is_some()
            && proxy
                .released_at
                .zip(proxy.forwarded_at)
                .is_some_and(|(released, forwarded)| forwarded >= released)
            && proxy.accepted == proxy.completed
            && proxy.errors.is_empty(),
        "late Close response revived a request or left a proxy owner/error",
    )?;
    require(
        proxy.posts.len() == 6
            && counters.packet_attempts == 6
            && counters.packet_exact_acked == 6
            && counters.packet_retries == 0
            && counters.packet_failures == 0
            && counters.packet_unconfirmed == 0
            && counters.packet_active == 0
            && counters.ack_stopped == 2,
        "held Close changed Packet or ACK owner totals",
    )?;
    require(
        client.request_a_cancelled == (case == CloseWaitCase::CallerCancellation)
            && !client.request_b_cancelled,
        "Close cancellation escaped its caller authority",
    )?;
    match case {
        CloseWaitCase::OriginalDeadline => require(
            client.deadlines_after_close == client.deadlines_before_hold + 1
                && client.closed_elapsed_us >= CLOSE_HTTP_BUDGET.as_micros(),
            "Close did not preserve the original deadline failure",
        )?,
        CloseWaitCase::CallerCancellation => require(
            client.deadlines_after_close == client.deadlines_before_hold
                && client.cancellations_after_close == client.cancellations_before_source + 1
                && client
                    .cancel_elapsed_us
                    .is_some_and(|elapsed| elapsed <= CANCEL_DRAIN_BOUND.as_micros())
                && client.closed_elapsed_us < CLOSE_HTTP_BUDGET.as_micros(),
            "Close cancellation waited for its deadline or erased the raw failure",
        )?,
        CloseWaitCase::DropWaitThenWaitAgain | CloseWaitCase::DropWaitThenBothHalves => require(
            client.deadlines_after_close == client.deadlines_before_hold
                && client.cancellations_after_close == client.cancellations_before_source
                && client.closed_elapsed_us < CLOSE_HTTP_BUDGET.as_micros(),
            "dropping only Close wait/owners cancelled or timed out its original request",
        )?,
    }
    require(
        endpoint_report.parent_pools_observed == 1
            && endpoint_report.parent_pools_closed == 1
            && endpoint_report.sessions_remaining == 0
            && endpoint_report.connections_remaining == 0
            && endpoint_report.requests_remaining == 0
            && endpoint_report.close_errors == 0
            && endpoint_report.pool_shutdown_overruns == 0,
        "held Close escaped the same pool or left endpoint owners/errors",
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
        "held Close did not join all native owners",
    )?;
    require(
        server_report.admitted == 2 && server_report.applications.len() == 2,
        "held Close changed default application admission",
    )?;
    for (identity, result) in server_report.applications {
        let termination = result.map_err(failure)?;
        require(
            termination == XhttpVlessApplicationTermination::EndOfStream
                || (identity == 0 && termination == XhttpVlessApplicationTermination::Cancelled),
            "held Close failed its application or sibling",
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
        "held Close default server did not drain",
    )?;
    drop(TcpListener::bind(proxy_address)?);
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(())
}

fn assert_close_repeats(case: CloseWaitCase) {
    let outcomes = (0..REPEATS)
        .map(|repeat| run_close_wait(case, repeat))
        .collect::<Vec<_>>();
    assert!(
        outcomes.iter().all(Result::is_ok),
        "wire Close wait failed after all repeat owners were cleaned: {outcomes:?}"
    );
}

#[test]
fn native_wire_close_response_wait_drop_then_reawait_keeps_one_request_and_sibling() {
    assert_close_repeats(CloseWaitCase::DropWaitThenWaitAgain);
}

#[test]
fn native_wire_close_response_wait_drop_then_halves_drop_keeps_one_request_and_sibling() {
    assert_close_repeats(CloseWaitCase::DropWaitThenBothHalves);
}

#[test]
fn native_wire_close_response_original_deadline_retires_request_and_preserves_sibling() {
    assert_close_repeats(CloseWaitCase::OriginalDeadline);
}

#[test]
fn native_wire_close_response_caller_cancel_wakes_request_and_preserves_sibling() {
    assert_close_repeats(CloseWaitCase::CallerCancellation);
}
