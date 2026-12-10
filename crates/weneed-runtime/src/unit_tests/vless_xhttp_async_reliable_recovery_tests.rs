// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One real reliable downlink interruption with a live sibling in the same pool.

use tokio::sync::mpsc as async_mpsc;
use weneed_transport_core::downlink::{
    DownlinkFrameDecoder, DownlinkFrameType, RELIABLE_DOWNLINK_ACK_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME, RELIABLE_DOWNLINK_CLOSE_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_VALUE,
};

use super::*;
#[path = "vless_xhttp_async_ack_wait_tests.rs"]
mod ack_wait;
#[path = "vless_xhttp_async_close_wait_tests.rs"]
mod close_wait;
#[cfg(feature = "experimental-h1-async-socks")]
#[path = "core_host_native_resume_tests.rs"]
mod core_socks_resume;
#[path = "vless_xhttp_async_recovery_drop_tests.rs"]
mod drop_boundaries;
#[path = "vless_xhttp_async_reconnect_owner_drop_tests.rs"]
mod owner_drop;
#[path = "vless_xhttp_async_partial_replay_drop_tests.rs"]
mod partial_replay;

const A_PREFIX: usize = 17;
const A_REPLAY: usize = 53;
const A_TAIL: usize = 97;
const B_PART: usize = 31;
const UPLOAD_PART: usize = 64;
const MAX_GET_RECORDS: usize = 64;
const MAX_FRAME_RECORDS: usize = 32;
const RAW_FRAME_BOUND: usize = 128 * 1024;

#[derive(Debug)]
pub(super) struct MultiServerOutcome {
    pub(super) admitted: usize,
    pub(super) applications: Vec<(usize, Result<XhttpVlessApplicationTermination, String>)>,
    pub(super) shutdown: Result<XhttpH1PacketEndpointReport, String>,
}

pub(super) struct MultiDefaultServer {
    pub(super) address: SocketAddr,
    stop: CancellationToken,
    worker: Option<JoinHandle<Result<MultiServerOutcome, String>>>,
    pub(super) dials: Arc<AtomicUsize>,
}

impl MultiDefaultServer {
    pub(super) fn new(target: SocketAddr) -> io::Result<Self> {
        let (ready, address) = mpsc::sync_channel(1);
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let dials = Arc::new(AtomicUsize::new(0));
        let worker_dials = Arc::clone(&dials);
        let worker = thread::Builder::new().name("native-h1-two-app-default-fixture".to_owned())
            .spawn(move || -> Result<MultiServerOutcome, String> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .max_blocking_threads(8).enable_all().build().map_err(|error| error.to_string())?;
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
                if ready.send(server.local_address()).is_err() {
                    return Ok(MultiServerOutcome {
                        admitted: 0, applications: vec![(usize::MAX, Err("fixture readiness owner disappeared".to_owned()))],
                        shutdown: server.shutdown().map_err(|error| error.to_string()),
                    });
                }
                let (admitted, applications) = runtime.block_on(async {
                    let mut jobs = JoinSet::new();
                    let mut admitted = 0;
                    let admission = tokio::time::timeout(BUDGET, async {
                        while admitted < 2 {
                            if worker_stop.is_cancelled() { return Err("fixture stopped before both admissions".to_owned()); }
                            if let Some(application) = server.take_ready_vless_application().map_err(|error| error.to_string())? {
                                let identity = admitted;
                                admitted += 1;
                                let service = Arc::clone(&service);
                                jobs.spawn(async move {
                                    let outcome = tokio::time::timeout(BUDGET, service.handle_xhttp_h1_application(application))
                                        .await.map_err(|error| format!("default bridge deadline: {error}"))
                                        .and_then(|result| result.map_err(|error| format!("{error:?}")));
                                    (identity, outcome)
                                });
                            } else {
                                tokio::select! {
                                    () = worker_stop.cancelled() => return Err("fixture admission cancelled".to_owned()),
                                    () = tokio::time::sleep(Duration::from_millis(1)) => {}
                                }
                            }
                        }
                        Ok::<_, String>(())
                    }).await;
                    let mut outcomes = Vec::new();
                    if let Err(error) = admission.map_err(|error| error.to_string()).and_then(|result| result) {
                        outcomes.push((usize::MAX, Err(error)));
                    }
                    while let Some(result) = jobs.join_next().await {
                        outcomes.push(result.unwrap_or_else(|error| (usize::MAX, Err(format!("default bridge join: {error}")))));
                    }
                    (admitted, outcomes)
                });
                runtime.block_on(worker_stop.cancelled());
                let shutdown = server.shutdown().map_err(|error| error.to_string());
                drop(runtime);
                Ok(MultiServerOutcome { admitted, applications, shutdown })
            })?;
        let mut owner = Self {
            address: "127.0.0.1:0".parse().unwrap(),
            stop,
            worker: Some(worker),
            dials,
        };
        owner.address = address.recv_timeout(START_BUDGET).map_err(failure)?;
        Ok(owner)
    }

    pub(super) fn finish(mut self) -> io::Result<MultiServerOutcome> {
        self.stop.cancel();
        self.worker
            .take()
            .ok_or_else(|| failure("multi server was already joined"))?
            .join()
            .map_err(|_| failure("multi default server panicked"))?
            .map_err(failure)
    }
}

impl Drop for MultiDefaultServer {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GetKind {
    Initial,
    Resume,
    Ack,
    Close,
}

#[derive(Clone)]
struct WireFrame {
    kind: DownlinkFrameType,
    offset: u64,
    payload: Vec<u8>,
}

#[derive(Clone)]
struct GetRecord {
    connection: u64,
    session: String,
    kind: GetKind,
    ack: Option<u64>,
    status: Option<u16>,
    frames: Vec<WireFrame>,
}

#[derive(Clone, Default)]
struct ReliableProxyReport {
    accepted: usize,
    completed: usize,
    interruptions: usize,
    resumed_headers_held: usize,
    expected_disconnects: Vec<String>,
    errors: Vec<String>,
    gets: Vec<GetRecord>,
    posts: Vec<(u64, String, u64)>,
}

#[derive(Clone)]
struct Victim {
    session: String,
    offset: u64,
    replay: Vec<u8>,
}

struct ReliableProxyShared {
    report: Mutex<ReliableProxyReport>,
    victim: Mutex<Option<Victim>>,
    cut: CancellationToken,
    held: Mutex<Option<oneshot::Sender<()>>>,
    resume_ready: Mutex<Option<oneshot::Sender<()>>>,
    resume_release: Mutex<Option<oneshot::Receiver<()>>>,
}

struct ReliableProxyControl {
    shared: Arc<ReliableProxyShared>,
    held: oneshot::Receiver<()>,
    resume_ready: oneshot::Receiver<()>,
    resume_release: oneshot::Sender<()>,
}

struct ReliableProxy {
    stop: CancellationToken,
    worker: Option<tokio::task::JoinHandle<ReliableProxyReport>>,
}

impl ReliableProxy {
    fn start(
        listener: tokio::net::TcpListener,
        upstream: SocketAddr,
    ) -> (Self, ReliableProxyControl) {
        let (held_tx, held) = oneshot::channel();
        let (resume_ready_tx, resume_ready) = oneshot::channel();
        let (resume_release, resume_release_rx) = oneshot::channel();
        let shared = Arc::new(ReliableProxyShared {
            report: Mutex::new(ReliableProxyReport::default()),
            victim: Mutex::new(None),
            cut: CancellationToken::new(),
            held: Mutex::new(Some(held_tx)),
            resume_ready: Mutex::new(Some(resume_ready_tx)),
            resume_release: Mutex::new(Some(resume_release_rx)),
        });
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let worker_shared = Arc::clone(&shared);
        let worker = tokio::spawn(async move {
            let mut jobs = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    () = worker_stop.cancelled() => break,
                    Some(result) = jobs.join_next(), if !jobs.is_empty() => reliable_proxy_completion(&worker_shared, result),
                    accepted = listener.accept() => {
                        let (stream, _) = match accepted {
                            Ok(value) => value,
                            Err(error) => { worker_shared.report.lock().unwrap().errors.push(error.to_string()); break; }
                        };
                        let connection = {
                            let mut report = worker_shared.report.lock().unwrap();
                            if report.accepted >= MAX_PROXY_CONNECTIONS {
                                report.errors.push("reliable proxy connection bound exceeded".to_owned());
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
                                result = reliable_proxy_connection(stream, upstream, connection, shared) => result,
                            }
                        });
                    }
                }
            }
            worker_stop.cancel();
            while let Some(result) = jobs.join_next().await {
                reliable_proxy_completion(&worker_shared, result);
            }
            worker_shared.report.lock().unwrap().clone()
        });
        (
            Self {
                stop,
                worker: Some(worker),
            },
            ReliableProxyControl {
                shared,
                held,
                resume_ready,
                resume_release,
            },
        )
    }

    async fn finish(mut self) -> io::Result<ReliableProxyReport> {
        self.stop.cancel();
        let mut worker = self
            .worker
            .take()
            .ok_or_else(|| failure("reliable proxy already joined"))?;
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

impl Drop for ReliableProxy {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            worker.abort();
        }
    }
}

fn reliable_proxy_completion(
    shared: &ReliableProxyShared,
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

fn single_header<'a>(
    headers: &'a [crate::xhttp_h1_codec::H1Header],
    name: &str,
) -> io::Result<Option<&'a [u8]>> {
    let mut values = headers
        .iter()
        .filter(|header| header.name().eq_ignore_ascii_case(name));
    let value = values.next().map(crate::xhttp_h1_codec::H1Header::value);
    require(
        values.next().is_none(),
        "proxy observed duplicate protocol metadata",
    )?;
    Ok(value)
}

fn parse_get(
    head: &crate::xhttp_h1_codec::H1RequestHead,
) -> io::Result<(String, GetKind, Option<u64>)> {
    let path = head
        .target()
        .split('?')
        .next()
        .unwrap_or_default()
        .trim_end_matches('/');
    let session = path
        .rsplit('/')
        .next()
        .ok_or_else(|| failure("GET session was absent"))?
        .to_owned();
    let ack = single_header(head.headers(), RELIABLE_DOWNLINK_ACK_HEADER_NAME)?
        .map(|value| {
            std::str::from_utf8(value)
                .map_err(failure)?
                .parse::<u64>()
                .map_err(failure)
        })
        .transpose()?;
    let kind = if single_header(head.headers(), RELIABLE_DOWNLINK_CLOSE_HEADER_NAME)?.is_some() {
        GetKind::Close
    } else if single_header(head.headers(), RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME)?.is_some() {
        GetKind::Ack
    } else if ack.is_some() {
        GetKind::Resume
    } else {
        GetKind::Initial
    };
    Ok((session, kind, ack))
}

#[allow(clippy::too_many_lines, reason = "mock reliable-recovery proxy handler coordinates dual-client request sequencing and fault injection inline")] // Keep original wire forwarding and the controlled resume/ACK gates in their established order.
async fn reliable_proxy_connection(
    stream: tokio::net::TcpStream,
    upstream: SocketAddr,
    connection: u64,
    shared: Arc<ReliableProxyShared>,
) -> io::Result<()> {
    let mut client = BufReader::new(stream);
    let mut server = BufReader::new(tokio::net::TcpStream::connect(upstream).await?);
    while let Some(wire) = raw_head(&mut client).await? {
        let H1HeadDecode::Complete { head, consumed } =
            decode_h1_request_head(&wire, H1CodecLimits::default()).map_err(failure)?
        else {
            return Err(failure("reliable proxy request did not decode"));
        };
        require(
            consumed == wire.len(),
            "reliable proxy request had trailing bytes",
        )?;
        let length = match head.framing() {
            H1BodyFraming::None => 0,
            H1BodyFraming::ContentLength(length) => length,
            _ => return Err(failure("reliable proxy unexpected request framing")),
        };
        require(length <= 131_072, "reliable proxy request cap exceeded")?;
        let mut body = vec![0; length];
        client.read_exact(&mut body).await?;
        let get = if head.method() == "GET" {
            let (session, kind, ack) = parse_get(&head)?;
            let mut report = shared.report.lock().unwrap();
            require(
                report.gets.len() < MAX_GET_RECORDS,
                "reliable GET record cap exceeded",
            )?;
            let index = report.gets.len();
            report.gets.push(GetRecord {
                connection,
                session,
                kind,
                ack,
                status: None,
                frames: Vec::new(),
            });
            Some(index)
        } else {
            require(head.method() == "POST", "unexpected native request method")?;
            let path = head.target().split('?').next().unwrap_or_default();
            let (prefix, sequence) = path
                .rsplit_once('/')
                .ok_or_else(|| failure("POST sequence missing"))?;
            let session = prefix.rsplit('/').next().unwrap_or_default().to_owned();
            let sequence = sequence.parse::<u64>().map_err(failure)?;
            let mut report = shared.report.lock().unwrap();
            require(
                report.posts.len() < MAX_POST_RECORDS,
                "reliable test POST cap exceeded",
            )?;
            report.posts.push((connection, session, sequence));
            None
        };
        server.get_mut().write_all(&wire).await?;
        server.get_mut().write_all(&body).await?;
        server.get_mut().flush().await?;
        let response_wire = raw_head(&mut server)
            .await?
            .ok_or_else(|| failure("reliable upstream head absent"))?;
        let H1HeadDecode::Complete {
            head: response,
            consumed,
        } = decode_h1_response_head(&response_wire, head.method(), H1CodecLimits::default())
            .map_err(failure)?
        else {
            return Err(failure("reliable upstream response did not decode"));
        };
        require(
            consumed == response_wire.len(),
            "reliable response head had trailing bytes",
        )?;
        let framed = if let Some(index) = get {
            let (session, kind) = {
                let mut report = shared.report.lock().unwrap();
                report.gets[index].status = Some(response.status());
                (report.gets[index].session.clone(), report.gets[index].kind)
            };
            let framed = matches!(kind, GetKind::Initial | GetKind::Resume);
            if framed {
                require(
                    response.status() == 200
                        && single_header(response.headers(), RELIABLE_DOWNLINK_HEADER_NAME)?
                            == Some(RELIABLE_DOWNLINK_HEADER_VALUE.as_bytes()),
                    "native recovery lost reliable capability or received a non-200 response",
                )?;
            }
            let victim = shared.victim.lock().unwrap().clone();
            if kind == GetKind::Resume && victim.is_some_and(|victim| victim.session == session) {
                shared.report.lock().unwrap().resumed_headers_held += 1;
                let ready =
                    shared.resume_ready.lock().unwrap().take().ok_or_else(|| {
                        failure("multiple victim reconnects reached the gated proxy")
                    })?;
                let release = shared
                    .resume_release
                    .lock()
                    .unwrap()
                    .take()
                    .ok_or_else(|| failure("resume release was consumed"))?;
                ready
                    .send(())
                    .map_err(|()| failure("resume observer disappeared"))?;
                release.await.map_err(failure)?;
            }
            framed
        } else {
            false
        };
        client.get_mut().write_all(&response_wire).await?;
        client.get_mut().flush().await?;
        let keep_alive = if framed {
            require(
                response.framing() == H1BodyFraming::Chunked,
                "reliable proxy expected the default chunked writer",
            )?;
            copy_reliable_body(&mut server, client.get_mut(), get.unwrap(), &shared).await?
        } else {
            proxy_response_body(&mut server, client.get_mut(), response.framing()).await?
        };
        if !keep_alive || !head.keep_alive() || !response.keep_alive() {
            return Ok(());
        }
    }
    Ok(())
}

async fn copy_reliable_body(
    source: &mut BufReader<tokio::net::TcpStream>,
    target: &mut tokio::net::TcpStream,
    index: usize,
    shared: &ReliableProxyShared,
) -> io::Result<bool> {
    let mut chunks = H1ChunkDecoder::new_streaming(H1CodecLimits::default());
    let mut frames = DownlinkFrameDecoder::new();
    let mut raw = Vec::new();
    let mut decoded = Vec::new();
    let mut holding = false;
    let mut held_data = Vec::new();
    while !chunks.is_complete() {
        let available = source.fill_buf().await?;
        require(
            !available.is_empty(),
            "reliable proxy body ended before its chunk terminator",
        )?;
        let progress = chunks.decode(available, &mut decoded).map_err(failure)?;
        let consumed = progress.consumed();
        require(
            consumed > 0 && raw.len() + consumed <= RAW_FRAME_BOUND,
            "reliable proxy frame buffer bound exceeded",
        )?;
        raw.extend_from_slice(&available[..consumed]);
        source.consume(consumed);
        let victim = shared.victim.lock().unwrap().clone();
        let mut offset = 0;
        let mut complete_frame = false;
        while offset < decoded.len() {
            let progress = frames.push(&decoded[offset..]).map_err(failure)?;
            require(
                progress.consumed() > 0,
                "reliable frame decoder did not progress",
            )?;
            offset += progress.consumed();
            if let Some(frame) = progress.into_frame() {
                complete_frame = true;
                let (kind, value, payload) = frame.into_parts();
                let mut report = shared.report.lock().unwrap();
                let get = &mut report.gets[index];
                require(
                    get.frames.len() < MAX_FRAME_RECORDS,
                    "reliable frame record bound exceeded",
                )?;
                if let Some(victim) = &victim
                    && get.kind == GetKind::Initial
                    && get.session == victim.session
                    && kind == DownlinkFrameType::Data
                    && value >= victim.offset
                {
                    holding = true;
                    require(
                        value == victim.offset + held_data.len() as u64,
                        "held original stream data was not contiguous",
                    )?;
                    held_data.extend_from_slice(&payload);
                    require(
                        victim.replay.starts_with(&held_data),
                        "held original data did not match target replay range",
                    )?;
                }
                get.frames.push(WireFrame {
                    kind,
                    offset: value,
                    payload,
                });
            }
        }
        decoded.clear();
        if holding {
            if victim
                .as_ref()
                .is_some_and(|victim| held_data == victim.replay)
            {
                let held = shared
                    .held
                    .lock()
                    .unwrap()
                    .take()
                    .ok_or_else(|| failure("original body was interrupted twice"))?;
                held.send(())
                    .map_err(|()| failure("held-data observer disappeared"))?;
                shared.cut.cancelled().await;
                shared.report.lock().unwrap().interruptions += 1;
                return Ok(false);
            }
        } else if complete_frame || chunks.is_complete() {
            target.write_all(&raw).await?;
            target.flush().await?;
            raw.clear();
        }
    }
    require(
        !holding && raw.is_empty(),
        "reliable proxy ended with withheld bytes",
    )?;
    Ok(true)
}

struct Traffic {
    a_upload: Vec<u8>,
    a_download: Vec<u8>,
    b_upload: Vec<u8>,
    b_download: Vec<u8>,
}

impl Traffic {
    fn new(repeat: usize) -> Self {
        Self {
            a_upload: payload(UPLOAD_PART, 3 + repeat),
            a_download: payload(A_PREFIX + A_REPLAY + A_TAIL, 71 + repeat),
            b_upload: payload(3 * UPLOAD_PART, 19 + repeat),
            b_download: payload(3 * B_PART, 113 + repeat),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ACommand {
    Prefix,
    Replay,
    Tail,
}

async fn target_pair(
    listener: tokio::net::TcpListener,
    traffic: &Traffic,
    observed: Arc<TargetObservation>,
    mut commands: async_mpsc::Receiver<ACommand>,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    // Native A is fully established before B is begun, so acceptance order
    // identifies target owners; their distinct upload bytes verify that order.
    let (mut a, _) = listener.accept().await?;
    observed.connections.fetch_add(1, Ordering::SeqCst);
    let (mut b, _) = listener.accept().await?;
    observed.connections.fetch_add(1, Ordering::SeqCst);
    let a_work = async {
        let mut received = vec![0; UPLOAD_PART];
        a.read_exact(&mut received).await?;
        observed
            .received
            .fetch_add(received.len(), Ordering::SeqCst);
        require(
            received == traffic.a_upload,
            "target A received another logical session's upload",
        )?;
        for (expected, bytes) in [
            (ACommand::Prefix, &traffic.a_download[..A_PREFIX]),
            (
                ACommand::Replay,
                &traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY],
            ),
            (ACommand::Tail, &traffic.a_download[A_PREFIX + A_REPLAY..]),
        ] {
            require(
                commands.recv().await == Some(expected),
                "target A gate order changed",
            )?;
            a.write_all(bytes).await?;
            a.flush().await?;
        }
        let mut extra = [0; 1];
        require(
            a.read(&mut extra).await? == 0,
            "target A received duplicate or trailing upload",
        )?;
        Ok::<_, io::Error>(received)
    };
    let b_work = async {
        let mut received = vec![0; 3 * UPLOAD_PART];
        for part in 0..3 {
            let range = part * UPLOAD_PART..(part + 1) * UPLOAD_PART;
            b.read_exact(&mut received[range.clone()]).await?;
            observed.received.fetch_add(UPLOAD_PART, Ordering::SeqCst);
            require(
                received[range.clone()] == traffic.b_upload[range],
                "target B upload changed across A recovery/cancellation",
            )?;
            b.write_all(&traffic.b_download[part * B_PART..(part + 1) * B_PART])
                .await?;
            b.flush().await?;
        }
        b.shutdown().await?;
        let mut extra = [0; 1];
        require(
            b.read(&mut extra).await? == 0,
            "target B received duplicate or trailing upload",
        )?;
        Ok::<_, io::Error>(received)
    };
    let (a_result, b_result) = tokio::join!(a_work, b_work);
    drop((a, b));
    let a_result = a_result?;
    let b_result = b_result?;
    require(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err(),
        "reliable recovery redialled a target TCP connection",
    )?;
    Ok((a_result, b_result))
}

fn single_actual_pool(endpoint: &VlessXhttpH1AsyncClientEndpoint) -> io::Result<usize> {
    let created = endpoint.inner.pools.lock().unwrap().created;
    require(
        created == 1,
        "two sessions did not retain one actual native parent pool",
    )?;
    require(
        endpoint.xmux_status().map_err(failure)?.physical_clients() == 1,
        "XMUX replaced or duplicated the shared parent client",
    )?;
    Ok(created)
}

#[derive(Debug)]
struct PairOutcome {
    a_session: String,
    b_session: String,
    a_received: Vec<u8>,
    b_received: Vec<u8>,
    a_progress: VlessPayloadProgress,
    b_progress: VlessPayloadProgress,
    b_packets: VlessXhttpH1AsyncPacketCounters,
    pool_before: usize,
    pool_during: usize,
    pool_after_cancel: usize,
}

fn response_prefix_len() -> io::Result<usize> {
    let mut bytes = Vec::new();
    weneed_vless_wire::encode_response(&mut bytes, &weneed_vless_wire::HeaderAddons::default())
        .map_err(failure)?;
    Ok(bytes.len())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines, reason = "dual-client recovery helper threads explicit synchronization barriers and verifies both sessions sequentially")]
async fn client_pair(
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    target: SocketAddr,
    traffic: &Traffic,
    request: &CancellationToken,
    commands: async_mpsc::Sender<ACommand>,
    control: ReliableProxyControl,
) -> io::Result<PairOutcome> {
    let destination =
        weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port());
    let (mut reader_a, mut writer_a) = endpoint
        .establish(&destination, Instant::now() + BUDGET, request)
        .await
        .map_err(failure)?
        .into_parts();
    let (mut reader_b, mut writer_b) = endpoint
        .establish(&destination, Instant::now() + BUDGET, request)
        .await
        .map_err(failure)?
        .into_parts();
    let a_session = writer_a.session_id().to_owned();
    let b_session = writer_b.session_id().to_owned();
    require(
        a_session != b_session,
        "two native sessions reused their logical ID",
    )?;
    let resume_offset = (response_prefix_len()? + A_PREFIX) as u64;
    *control.shared.victim.lock().unwrap() = Some(Victim {
        session: a_session.clone(),
        offset: resume_offset,
        replay: traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY].to_vec(),
    });
    let work = async {
        let pool_before = single_actual_pool(endpoint)?;
        writer_a.write_all(&traffic.a_upload).await?;
        writer_b.write_all(&traffic.b_upload[..UPLOAD_PART]).await?;
        let mut b_received = vec![0; 3 * B_PART];
        read_exact_native(&mut reader_b, &mut b_received[..B_PART]).await?;
        commands.send(ACommand::Prefix).await.map_err(failure)?;
        let mut a_received = vec![0; A_PREFIX + A_REPLAY + A_TAIL];
        read_exact_native(&mut reader_a, &mut a_received[..A_PREFIX]).await?;
        require(a_received[..A_PREFIX] == traffic.a_download[..A_PREFIX], "native A prefix was not delivered exactly")?;
        commands.send(ACommand::Replay).await.map_err(failure)?;
        control.held.await.map_err(failure)?;
        control.shared.cut.cancel();
        let mut recovering = Box::pin(read_exact_native(
            &mut reader_a, &mut a_received[A_PREFIX..A_PREFIX + A_REPLAY],
        ));
        tokio::select! {
            ready = control.resume_ready => ready.map_err(failure)?,
            result = &mut recovering => return Err(failure(format!("A recovery completed before its gated replacement response: {result:?}"))),
        }
        {
            let report = control.shared.report.lock().unwrap();
            let resume = report.gets.iter().find(|get| get.kind == GetKind::Resume && get.session == a_session)
                .ok_or_else(|| failure("original native resume request was not observed"))?;
            require(resume.ack == Some(resume_offset), "native resume offset included unconsumed target data")?;
        }
        // A holds a real replacement HTTP lease while its response is gated.
        // B must progress now using the same bounded physical pool.
        writer_b.write_all(&traffic.b_upload[UPLOAD_PART..2 * UPLOAD_PART]).await?;
        read_exact_native(&mut reader_b, &mut b_received[B_PART..2 * B_PART]).await?;
        let pool_during = single_actual_pool(endpoint)?;
        control.resume_release.send(()).map_err(|()| failure("replacement response gate disappeared"))?;
        recovering.await?;
        require(a_received[A_PREFIX..A_PREFIX + A_REPLAY] == traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY], "native replay changed or duplicated the held target bytes")?;
        commands.send(ACommand::Tail).await.map_err(failure)?;
        read_exact_native(&mut reader_a, &mut a_received[A_PREFIX + A_REPLAY..]).await?;
        reader_a.abort();
        writer_a.close_write().await?;
        let pool_after_cancel = single_actual_pool(endpoint)?;
        writer_b.write_all(&traffic.b_upload[2 * UPLOAD_PART..]).await?;
        read_exact_native(&mut reader_b, &mut b_received[2 * B_PART..]).await?;
        require(reader_b.read(&mut [0; 1]).await? == 0, "sibling B did not finish with exact target EOF")?;
        Ok(PairOutcome {
            a_session, b_session, a_received, b_received,
            a_progress: writer_a.progress(), b_progress: writer_b.progress(), b_packets: writer_b.packet_counters(),
            pool_before, pool_during, pool_after_cancel,
        })
    }.await;
    if work.is_err() {
        reader_a.abort();
        reader_b.abort();
    }
    let (a_close, b_close) = tokio::join!(writer_a.close_write(), writer_b.close_write());
    let outcome = work?;
    a_close?;
    b_close?;
    Ok(outcome)
}

fn replay_bytes(get: &GetRecord, start: u64, length: usize) -> io::Result<Vec<u8>> {
    require(
        get.frames
            .first()
            .is_some_and(|frame| frame.kind == DownlinkFrameType::Hello),
        "replacement body did not start with its original Hello",
    )?;
    let mut bytes = Vec::new();
    for frame in get
        .frames
        .iter()
        .filter(|frame| frame.kind == DownlinkFrameType::Data)
    {
        if bytes.len() == length {
            break;
        }
        require(
            frame.offset == start + bytes.len() as u64,
            "replacement replay was not contiguous at the requested offset",
        )?;
        let needed = length - bytes.len();
        bytes.extend_from_slice(&frame.payload[..needed.min(frame.payload.len())]);
    }
    require(
        bytes.len() == length,
        "replacement wire omitted retained replay bytes",
    )?;
    Ok(bytes)
}

#[allow(clippy::too_many_lines, reason = "end-to-end shared reliable recovery test coordinates target, proxy, dual clients, and cleanup checks sequentially")]
fn run_shared_recovery(repeat: usize) -> io::Result<()> {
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
    let request = CancellationToken::new();
    let (client, target, endpoint_report, proxy) = driver.block_on(async {
        let target_listener = tokio::net::TcpListener::from_std(target_listener)?;
        let proxy_listener = tokio::net::TcpListener::from_std(proxy_listener)?;
        let (proxy, control) = ReliableProxy::start(proxy_listener, server_address);
        let (send, receive) = async_mpsc::channel(3);
        let (client, target) = tokio::join!(
            bounded(client_pair(
                &endpoint,
                target_address,
                &traffic,
                &request,
                send,
                control
            )),
            bounded(target_pair(
                target_listener,
                &traffic,
                Arc::clone(&observed),
                receive
            )),
        );
        if client.is_err() || target.is_err() {
            request.cancel();
        }
        let endpoint_report = endpoint.shutdown().await;
        let proxy = proxy.finish().await;
        Ok::<_, io::Error>((client, target, endpoint_report, proxy))
    })?;
    let counters = endpoint.counters();
    drop(endpoint);
    let driver_report = driver.shutdown();
    let server_report = server.finish();
    let client_observation = client.as_ref().map(|client| {
        (
            &client.a_session,
            &client.b_session,
            observation(&client.a_received),
            observation(&client.b_received),
            client.a_progress,
            client.b_progress,
            client.b_packets,
            client.pool_before,
            client.pool_during,
            client.pool_after_cancel,
        )
    });
    let get_observations = proxy.as_ref().map(|proxy| {
        proxy
            .gets
            .iter()
            .map(|get| {
                (
                    get.connection,
                    &get.session,
                    get.kind,
                    get.ack,
                    get.status,
                    get.frames
                        .iter()
                        .map(|frame| (frame.kind, frame.offset, observation(&frame.payload)))
                        .collect::<Vec<_>>(),
                )
            })
            .collect::<Vec<_>>()
    });
    eprintln!(
        "H1_NATIVE_RELIABLE_RECOVERY repeat={repeat} client={client_observation:?} target={:?} connections={} dials={} counters={counters:?} gets={get_observations:?} proxy={:?} endpoint={endpoint_report:?} driver={driver_report:?} server={server_report:?}",
        target
            .as_ref()
            .map(|(a, b)| (observation(a), observation(b))),
        observed.connections.load(Ordering::SeqCst),
        dials.load(Ordering::SeqCst),
        proxy.as_ref().map(|proxy| (
            proxy.accepted,
            proxy.completed,
            proxy.interruptions,
            proxy.resumed_headers_held,
            &proxy.posts,
            &proxy.expected_disconnects,
            &proxy.errors
        )),
    );
    let client = client?;
    let (target_a, target_b) = target?;
    let proxy = proxy?;
    let driver_report = driver_report?;
    let server_report = server_report?;
    require(
        target_a == traffic.a_upload && target_b == traffic.b_upload,
        "target uploads changed during shared-pool recovery",
    )?;
    require(
        client.a_received == traffic.a_download && client.b_received == traffic.b_download,
        "native downlink repeated or lost target data",
    )?;
    require(
        observed.connections.load(Ordering::SeqCst) == 2 && dials.load(Ordering::SeqCst) == 2,
        "native recovery replaced a logical target TCP connection",
    )?;
    require(
        proxy.accepted == proxy.completed
            && proxy.errors.is_empty()
            && proxy.interruptions == 1
            && proxy.resumed_headers_held == 1,
        "reliable proxy fault or ownership accounting diverged",
    )?;
    let a_initial = proxy
        .gets
        .iter()
        .filter(|get| get.session == client.a_session && get.kind == GetKind::Initial)
        .collect::<Vec<_>>();
    let a_resume = proxy
        .gets
        .iter()
        .filter(|get| get.session == client.a_session && get.kind == GetKind::Resume)
        .collect::<Vec<_>>();
    let b_initial = proxy
        .gets
        .iter()
        .filter(|get| get.session == client.b_session && get.kind == GetKind::Initial)
        .collect::<Vec<_>>();
    require(
        a_initial.len() == 1 && a_resume.len() == 1 && b_initial.len() == 1,
        "logical stream initial/resume counts changed",
    )?;
    require(
        proxy
            .gets
            .iter()
            .all(|get| get.session != client.b_session || get.kind != GetKind::Resume),
        "A's interruption forced B to recover",
    )?;
    let resume_offset = (response_prefix_len()? + A_PREFIX) as u64;
    require(
        a_resume[0].ack == Some(resume_offset) && a_resume[0].connection != a_initial[0].connection,
        "replacement GET lost its exact ACK offset or reused the failed physical body",
    )?;
    let original_held = a_initial[0]
        .frames
        .iter()
        .filter(|frame| frame.kind == DownlinkFrameType::Data && frame.offset >= resume_offset)
        .flat_map(|frame| frame.payload.iter().copied())
        .collect::<Vec<_>>();
    let expected_replay = &traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY];
    require(
        original_held == expected_replay
            && replay_bytes(a_resume[0], resume_offset, A_REPLAY)? == expected_replay,
        "wire did not prove retained original data followed by genuine replay",
    )?;
    let final_a_offset = (response_prefix_len()? + traffic.a_download.len()) as u64;
    require(
        proxy.gets.iter().any(|get| {
            get.session == client.a_session
                && get.kind == GetKind::Close
                && get.ack == Some(final_a_offset)
        }),
        "local A cancellation lost its original bounded Close/ACK contract",
    )?;
    require(
        client.pool_before == 1
            && client.pool_during == 1
            && client.pool_after_cancel == 1
            && endpoint_report.parent_pools_observed == 1,
        "isolation was obtained by using different actual pools",
    )?;
    require(
        client.a_progress.acknowledged() == UPLOAD_PART
            && client.b_progress.acknowledged() == 3 * UPLOAD_PART
            && client.a_progress.uncertain() == 0
            && client.b_progress.uncertain() == 0,
        "completed upload confirmation was damaged by downlink recovery",
    )?;
    require(
        client.b_packets.retries == 0
            && client.b_packets.failed_operations == 0
            && client.b_packets.active_operations == 0,
        "sibling B upload was retried, cancelled or left active",
    )?;
    require(
        counters.packet_attempts == 6
            && counters.packet_exact_acked == 6
            && counters.packet_retries == 0
            && counters.packet_unconfirmed == 0
            && counters.packet_failures == 0
            && counters.packet_active == 0,
        "downlink fault changed Packet upload outcomes",
    )?;
    require(
        endpoint_report.sessions_remaining == 0
            && endpoint_report.connections_remaining == 0
            && endpoint_report.requests_remaining == 0
            && endpoint_report.close_errors == 0,
        "native shared endpoint did not reclaim recovery owners",
    )?;
    let final_snapshot = driver_report.snapshot;
    require(
        final_snapshot.worker_threads == 0
            && final_snapshot.sessions == 0
            && final_snapshot.tasks == 0
            && final_snapshot.timer_subscriptions == 0
            && !final_snapshot.timer_helper_alive
            && final_snapshot.cleanup_panics == 0
            && final_snapshot.tasks_started == final_snapshot.tasks_finished,
        "native driver did not join shared recovery ownership",
    )?;
    require(
        server_report.admitted == 2 && server_report.applications.len() == 2,
        "default server did not run exactly two original application bridges",
    )?;
    for (identity, result) in server_report.applications {
        let termination = result.map_err(failure)?;
        require(
            termination == XhttpVlessApplicationTermination::EndOfStream
                || (identity == 0 && termination == XhttpVlessApplicationTermination::Cancelled),
            "default application failed or sibling B was cancelled",
        )?;
    }
    let shutdown = server_report.shutdown.map_err(failure)?;
    let transport = shutdown.transport();
    let snapshot = transport.snapshot();
    require(
        shutdown.live_sessions() == 0
            && snapshot.live_connections() == 0
            && snapshot.live_requests() == 0
            && snapshot.live_workers() == 0
            && !transport.drain_timed_out(),
        "default server retained shared recovery resources",
    )?;
    drop(TcpListener::bind(proxy_address)?);
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(())
}

#[test]
fn native_reliable_parent_loss_replays_exactly_and_same_pool_sibling_survives_local_cancel() {
    for repeat in 0..REPEATS {
        run_shared_recovery(repeat).unwrap();
    }
}
