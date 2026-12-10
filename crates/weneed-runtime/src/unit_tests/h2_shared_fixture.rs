// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::type_complexity,
    reason = "Finite integration fixture keeps original peer/task ownership and failure cleanup visible together"
)]
//! Complete finite peer/lane assembly for the six Native shared groups.
//! Peer handshakes use fixed external workers; every pressure client future
//! executes on the observed Core driver, never on this peer/generator runtime.
use super::super::*;
use super::pressure::{self, FlowEvent, FlowTrace, RealityPressureReport, SharedCoordinate};
use super::{SharedPressureSet, execute_shared_native_cohort};
use crate::reality_async::{RustlsAsyncStream, SharedRealityEvent, SharedRealityProbe};
use crate::reality_client::{NativeRealityEstablished, RealityClientConnector};
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use bytes::Bytes;
use std::sync::{Condvar, Mutex, atomic::AtomicBool};
use tokio::sync::{Notify, mpsc, oneshot};

const LANES: usize = pressure::PRESSURE_LANES;
const MAX_ROUNDS: usize = 1024;
const EVENTS_PER_LANE: usize = 32768;
// Existing registered identity: tests/reality_client_lifecycle.rs MLDSA65_SEED.
const MLDSA_SEED: [u8; 32] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
];

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for shift in [18, 12, 6, 0].into_iter().take(chunk.len() + 1) {
            output.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
        }
    }
    output
}

#[derive(Debug)]
struct PulseTick {
    serial: u64,
    sequence: usize,
    source: crate::H2AckCoreSessionSource,
    wait_id: u64,
    registered: Instant,
    planned: Instant,
    completed: Instant,
}
struct NormalPulse {
    serial: Mutex<u64>,
    changed: Condvar,
    wake: Notify,
    finished: AtomicBool,
    successful: AtomicBool,
    history: Mutex<Vec<PulseTick>>,
}
impl NormalPulse {
    fn new() -> Self {
        Self {
            serial: Mutex::new(0),
            changed: Condvar::new(),
            wake: Notify::new(),
            finished: AtomicBool::new(false),
            successful: AtomicBool::new(false),
            history: Mutex::new(Vec::new()),
        }
    }
    fn current(&self) -> u64 {
        *self.serial.lock().unwrap()
    }
    fn publish(
        &self,
        sequence: usize,
        source: crate::H2AckCoreSessionSource,
        wait: crate::H2AckQualificationWait,
        completed: Instant,
    ) -> io::Result<()> {
        let mut history = self.history.lock().unwrap();
        if history.len() == 8192 {
            drop(history);
            self.finish(false);
            return Err(fail("actual normal pulse observation overflow"));
        }
        let mut serial = self.serial.lock().unwrap();
        *serial += 1;
        history.push(PulseTick {
            serial: *serial,
            sequence,
            source,
            wait_id: wait.id,
            registered: wait.registered,
            planned: wait.planned,
            completed,
        });
        drop(serial);
        drop(history);
        self.changed.notify_all();
        self.wake.notify_waiters();
        Ok(())
    }
    fn finish(&self, success: bool) {
        self.successful.store(success, Ordering::Release);
        self.finished.store(true, Ordering::Release);
        self.changed.notify_all();
        self.wake.notify_waiters();
    }
    fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
    fn wait_blocking(&self, previous: u64, deadline: Instant) -> io::Result<()> {
        let mut value = self.serial.lock().unwrap();
        while *value <= previous && !self.is_finished() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(fail(
                    "original network pressure phase expired before actual ACK progress",
                ));
            }
            value = self.changed.wait_timeout(value, remaining).unwrap().0;
        }
        Ok(())
    }
    async fn wait(&self, previous: u64, deadline: Instant) -> io::Result<()> {
        loop {
            let changed = self.wake.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.current() > previous || self.is_finished() {
                return Ok(());
            }
            tokio::time::timeout_at(deadline.into(), changed)
                .await
                .map_err(fail)?;
        }
    }
}

async fn actual_ack_clock(
    run: H2AckQualification,
    pulse: Arc<NormalPulse>,
    deadline: Instant,
) -> io::Result<()> {
    let mut registrations = run.shared_session_changes();
    let cancellation = CancellationToken::new();
    while !pulse.is_finished() {
        let _ = registrations.borrow_and_update();
        if let Some(session) = run.shared_live_session() {
            let mut previous = session.latest_wait().map_or(0, |wait| wait.id);
            loop {
                let wait = session.wait_after(previous, &cancellation);
                let changed = pulse.wake.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if pulse.is_finished() {
                    return Ok(());
                }
                tokio::select! {
                    result=wait=>match result {Ok(wait)=>{previous=wait.id;if let (Some(source),Some(completed))=session.shared_tick_identity(){pulse.publish(session.qualification_sequence(),source,wait,completed)?;}},Err(_)=>break},
                    ()=&mut changed=>{},
                    ()=tokio::time::sleep_until(deadline.into())=>return Err(fail("shared coordinator original deadline")),
                }
            }
        } else {
            let changed = pulse.wake.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if pulse.is_finished() {
                return Ok(());
            }
            tokio::select! {
                value=registrations.changed()=>value.map_err(fail)?,
                ()=&mut changed=>{},
                ()=tokio::time::sleep_until(deadline.into())=>return Err(fail("no normal ACK owner before original deadline")),
            }
        }
    }
    Ok(())
}

struct FlowRound {
    trace: Arc<FlowTrace>,
    pending: oneshot::Receiver<u32>,
}
struct RoundInput {
    round: usize,
    deadline: Instant,
    flow: Option<FlowRound>,
    tls_pending: Option<std::sync::mpsc::Receiver<()>>,
    protocol_done: oneshot::Receiver<()>,
    peer_done: oneshot::Sender<()>,
    client_done: oneshot::Receiver<()>,
}
type LaneInput = Arc<Mutex<Option<RoundInput>>>;
struct PeerJob {
    lane: usize,
    round: usize,
    deadline: Instant,
    accepted_peer: SocketAddr,
    server_address: SocketAddr,
    handoff: crate::AuthenticatedRelayHandoff,
    flow: Option<FlowRound>,
    reply: std::sync::mpsc::SyncSender<io::Result<PeerConnectionReport>>,
    network_hold: Option<(Instant, Instant, u64, u64)>,
    protocol_done: oneshot::Receiver<()>,
    peer_done: oneshot::Sender<()>,
    client_done: oneshot::Receiver<()>,
}
#[derive(Debug)]
struct PeerConnectionReport {
    lane: usize,
    round: usize,
    peer: SocketAddr,
    server_address: SocketAddr,
    begin: Instant,
    end: Instant,
    streams: Vec<u32>,
    network_hold: Option<(Instant, Instant, u64, u64)>,
}
struct DoneSignal(Option<oneshot::Sender<()>>);
impl Drop for DoneSignal {
    fn drop(&mut self) {
        if let Some(done) = self.0.take() {
            let _ = done.send(());
        }
    }
}
struct PeerThread {
    stop: CancellationToken,
    done: Option<oneshot::Receiver<()>>,
    handle: Option<std::thread::JoinHandle<io::Result<Vec<PeerConnectionReport>>>>,
}

async fn serve_flow(
    request: http::Request<h2::RecvStream>,
    mut response: h2::server::SendResponse<Bytes>,
    flow: FlowRound,
    pulse: Arc<NormalPulse>,
    round: usize,
    deadline: Instant,
) -> io::Result<()> {
    require(
        request.method() == http::Method::POST
            && request.uri().path() == "/h2-pressure"
            && request
                .headers()
                .get("x-pressure-round")
                .and_then(|v| v.to_str().ok())
                == Some(round.to_string().as_str()),
        "pressure peer request identity",
    )?;
    let (held, held_notice) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let receive = pressure::receive_flow_pressure(request.into_body(), flow.trace, held, released);
    let coordinate = async move {
        let peer_stream = held_notice.await.map_err(fail)?;
        let client_stream = flow.pending.await.map_err(fail)?;
        require(
            peer_stream == client_stream,
            "actual flow stream ids differ",
        )?;
        let previous = pulse.current();
        pulse.wait(previous + 1, deadline).await?;
        release
            .send(())
            .map_err(|()| fail("original flow credit owner disappeared"))
    };
    let (read, credit) = tokio::join!(receive, coordinate);
    read?;
    credit?;
    response
        .send_response(
            http::Response::builder()
                .status(200)
                .body(())
                .map_err(fail)?,
            true,
        )
        .map_err(fail)?;
    Ok(())
}

async fn serve_peer(job: PeerJob, pulse: Arc<NormalPulse>) -> io::Result<PeerConnectionReport> {
    let begin = Instant::now();
    let lane = job.lane;
    let round = job.round;
    let peer = job.accepted_peer;
    let server_address = job.server_address;
    let network_hold = job.network_hold;
    let (mut tls, cancellation, cancellation_poll) =
        RustlsAsyncStream::from_authenticated_handoff(job.handoff)?;
    require(
        !cancellation_poll.is_zero(),
        "original peer cancellation poll missing",
    )?;
    let deadline = job.deadline;
    let served = async {
        tokio::select! {biased; ()=cancellation.cancelled()=>return Err(fail("pressure peer cancelled during TLS handoff")),result=tls.complete_server_handshake()=>{result?;},}
        let mut builder = h2::server::Builder::new();
        // Original P01 defaults; never reduced to manufacture window pressure.
        builder
            .header_table_size(4096)
            .max_concurrent_streams(250)
            .initial_window_size(1024 * 1024)
            .initial_connection_window_size(1024 * 1024)
            .max_frame_size(1024 * 1024)
            .max_header_list_size(8512);
        let handshake_deadline = deadline.min(Instant::now() + Duration::from_secs(10));
        let mut connection = tokio::time::timeout_at(
            handshake_deadline.into(),
            builder.handshake::<_, Bytes>(&mut tls),
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
        let mut handler: Option<
            std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send>>,
        > = None;
        let mut flow = job.flow;
        let mut streams = Vec::new();
        let mut stopping = false;
        let mut shutdown_deadline = deadline;
        let mut protocol_done = job.protocol_done;
        loop {
            tokio::select! {
                completed=&mut protocol_done,if !stopping=>{
                    completed.map_err(fail)?;
                    eprintln!("H2_SHARED_PEER_PROTOCOL_DONE|lane={lane}|round={round}|graceful=true");
                    connection.graceful_shutdown();stopping=true;shutdown_deadline=deadline.min(Instant::now()+Duration::from_secs(5));
                },
                ()=cancellation.cancelled(),if !stopping=>{connection.graceful_shutdown();stopping=true;shutdown_deadline=deadline.min(Instant::now()+Duration::from_secs(5));},
                ()=tokio::time::sleep_until(shutdown_deadline.into()),if stopping=>return Err(fail("original peer H2 shutdown budget exceeded")),
                result=async {handler.as_mut().unwrap().await},if handler.is_some()=>{drop(handler.take());result?;},
                request=connection.accept()=>match request {
                    Some(request)=>{
                        let (request,response)=request.map_err(|error|fail(format!("peer lane={lane} round={round} accept: {error:?}")))?;
                        let input=flow.take().ok_or_else(||fail("unexpected pressure HTTP request"))?;
                        streams.push(request.body().stream_id().as_u32());
                        handler=Some(Box::pin(serve_flow(request,response,input,pulse.clone(),round,deadline)));
                    },None=>break,
                }
            }
        }
        drop(connection);
        if let Some(handler) = handler {
            handler.await?;
        }
        require(
            (lane < 8 && streams.is_empty()) || (lane >= 8 && streams.len() == 1 && flow.is_none()),
            "peer pressure stream population",
        )?;
        Ok(streams)
    };
    let streams = tokio::time::timeout_at(deadline.into(), served)
        .await
        .map_err(fail)??;
    job.peer_done.send(()).map_err(|()| {
        fail(format!(
            "peer lane={lane} round={round} client closed before original driver receipt"
        ))
    })?;
    tokio::time::timeout_at(deadline.into(), job.client_done)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    // Both original h2 drivers are terminal before either fixture drops its
    // TLS/socket owner; no cross-process inference or replacement connection.
    drop(tls);
    Ok(PeerConnectionReport {
        lane,
        round,
        peer,
        server_address,
        begin,
        end: Instant::now(),
        streams,
        network_hold,
    })
}

struct PeerFleet<'a> {
    threads: Vec<PeerThread>,
    observation: fixture::Worker<io::Result<usize>>,
    supervisor: Option<tokio::task::JoinHandle<io::Result<usize>>>,
    sender: Option<mpsc::Sender<PeerJob>>,
    lanes: Vec<(SocketAddr, RealityClientConnector, LaneInput)>,
    pulse: Arc<NormalPulse>,
    clock: Option<tokio::task::JoinHandle<io::Result<()>>>,
    runtime: &'a tokio::runtime::Runtime,
    finished: bool,
}

impl<'a> PeerFleet<'a> {
    fn start(runtime: &'a tokio::runtime::Runtime, pulse: Arc<NormalPulse>) -> io::Result<Self> {
        let observed = fixture::listener()?;
        let observed_addr = observed.local_addr()?;
        let observation = fixture::observation_with_config(
            observed,
            crate::reality_client::native_tests::large_observation_server_config(),
        );
        let (sender, mut receiver) = mpsc::channel::<PeerJob>(LANES);
        let server_pulse = pulse.clone();
        let supervisor=runtime.spawn(async move {
            let mut jobs=JoinSet::new();let mut completed=0usize;let mut first_failure=None;
            loop { tokio::select! {
                next=receiver.recv()=>match next {Some(job)=>{
                    let pulse=server_pulse.clone();let reply=job.reply.clone();
                    jobs.spawn(async move {let result=serve_peer(job,pulse).await;let ok=result.is_ok();let message=result.as_ref().err().map(ToString::to_string);let _=reply.send(result);(ok,message)});
                },None=>break},
                result=jobs.join_next(),if !jobs.is_empty()=>if let Some(result)=result {completed+=1;match result{Ok((ok,message))=>if !ok && first_failure.is_none(){first_failure=message;},Err(error)=>{if first_failure.is_none(){first_failure=Some(error.to_string());}}}}
            }}
            while let Some(result)=jobs.join_next().await {completed+=1;match result{Ok((ok,message))=>if !ok && first_failure.is_none(){first_failure=message;},Err(error)=>{if first_failure.is_none(){first_failure=Some(error.to_string());}}}}
            if let Some(error)=first_failure{return Err(fail(error));}Ok(completed)
        });
        let mut fleet = Self {
            threads: Vec::new(),
            observation,
            supervisor: Some(supervisor),
            sender: Some(sender),
            lanes: Vec::new(),
            pulse,
            clock: None,
            runtime,
            finished: false,
        };
        for lane in 0..LANES {
            let mldsa =
                if (pressure::LANES_PER_CLASS..2 * pressure::LANES_PER_CLASS).contains(&lane) {
                    format!(",\"mldsa65Seed\":\"{}\"", base64url(&MLDSA_SEED))
                } else {
                    String::new()
                };
            let json = format!(
                r#"{{"target":"{observed_addr}","serverNames":["{}"],"privateKey":"{}","shortIds":["{}"]{mldsa}}}"#,
                fixture::NAME,
                fixture::PRIVATE,
                fixture::SHORT
            );
            let weneed_config_adapter::RealityPlan::Server(plan) =
                weneed_config_adapter::parse_reality_json(&json).map_err(fail)?
            else {
                return Err(fail("peer server plan"));
            };
            let mut server = crate::RealityServer::bind_with_alpn_profile(
                &plan,
                observed_addr,
                "127.0.0.1:0".parse().unwrap(),
                crate::RealityServerAlpnProfile::H2,
            )
            .map_err(fail)?;
            let address = server.local_addr()?;
            let verify = server.mldsa65_verify_key().map(base64url);
            require(
                verify.is_some() == (4..8).contains(&lane),
                "actual pressure MLDSA identity missing",
            )?;
            let verify_json = verify.as_ref().map_or(String::new(), |value| {
                format!(",\"mldsa65Verify\":\"{value}\"")
            });
            let json = format!(
                r#"{{"fingerprint":"chrome","serverName":"{}","publicKey":"{}","shortId":"{}"{verify_json}}}"#,
                fixture::NAME,
                base64url(&server.public_key()),
                fixture::SHORT
            );
            let weneed_config_adapter::RealityPlan::Client(plan) =
                weneed_config_adapter::parse_reality_json(&json).map_err(fail)?
            else {
                return Err(fail("peer client plan"));
            };
            let security = fixture::core_security()?;
            let connector = RealityClientConnector::from_plan_with_platform(
                &plan,
                security.client_version(),
                Arc::clone(security.crypto_provider()),
                Arc::clone(security.fallback_verifier()),
                security.endpoint_policy().reality(),
                fixture::core_platform(false),
            )
            .map_err(fail)?;
            eprintln!(
                "H2_SHARED_PEER_IDENTITY|lane={lane}|address={address}|mldsa={}|verify_sha256={}",
                verify.is_some(),
                verify
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), |key| digest(key.as_bytes()))
            );
            let input = Arc::new(Mutex::new(None::<RoundInput>));
            let thread_input = input.clone();
            let pulse = fleet.pulse.clone();
            let stop = CancellationToken::new();
            let thread_stop = stop.clone();
            let send = fleet.sender.as_ref().unwrap().clone();
            let (finished, done) = oneshot::channel();
            let handle = std::thread::Builder::new()
                .name(format!("h2-pressure-peer-{lane}"))
                .spawn(move || {
                    let _done = DoneSignal(Some(finished));
                    let mut reports = Vec::new();
                    loop {
                        let pending = match server.accept(thread_stop.clone()) {
                            Ok(pending) => pending,
                            Err(crate::RealityListenerError::Cancelled) => break,
                            Err(error) => return Err(fail(error)),
                        };
                        let peer = pending.peer_addr();
                        let input = thread_input.lock().unwrap().take().ok_or_else(|| {
                            fail("physical pressure connection lacks registered round")
                        })?;
                        let network_hold = if lane < 4 {
                            input
                                .tls_pending
                                .ok_or_else(|| {
                                    fail("network pressure lacks original TLS pending notice")
                                })?
                                .recv_timeout(
                                    input.deadline.saturating_duration_since(Instant::now()),
                                )
                                .map_err(fail)?;
                            let begin = Instant::now();
                            let previous = pulse.current();
                            pulse.wait_blocking(previous + 1, input.deadline)?;
                            Some((begin, Instant::now(), previous, pulse.current()))
                        } else {
                            None
                        };
                        let accepted = pending.handshake().map_err(fail)?;
                        let crate::AcceptedConnection::Authenticated(session) = accepted else {
                            return Err(fail("pressure peer fallback"));
                        };
                        let handoff = session
                            .with_cancellation_poll(thread_stop.clone(), POLL)?
                            .into_relay_handoff()
                            .map_err(fail)?;
                        let (reply, receipt) = std::sync::mpsc::sync_channel(1);
                        send.blocking_send(PeerJob {
                            lane,
                            round: input.round,
                            deadline: input.deadline,
                            accepted_peer: peer,
                            server_address: address,
                            handoff,
                            flow: input.flow,
                            reply,
                            network_hold,
                            protocol_done: input.protocol_done,
                            peer_done: input.peer_done,
                            client_done: input.client_done,
                        })
                        .map_err(fail)?;
                        let report = receipt
                            .recv_timeout(input.deadline.saturating_duration_since(Instant::now()))
                            .map_err(fail)??;
                        reports.push(report);
                        if reports.len() > MAX_ROUNDS {
                            return Err(fail("peer total connection bound exceeded"));
                        }
                    }
                    Ok(reports)
                })?;
            fleet.threads.push(PeerThread {
                stop,
                done: Some(done),
                handle: Some(handle),
            });
            fleet.lanes.push((address, connector, input));
        }
        Ok(fleet)
    }

    fn setup(
        &mut self,
        control: &crate::CoreControl,
        run: &H2AckQualification,
        runtime: &tokio::runtime::Runtime,
        deadline: Instant,
    ) -> io::Result<SharedPressureSet> {
        self.clock =
            Some(runtime.spawn(actual_ack_clock(run.clone(), self.pulse.clone(), deadline)));
        let mut reality = Vec::new();
        let mut flow = Vec::new();
        for (lane, (address, connector, input)) in
            std::mem::take(&mut self.lanes).into_iter().enumerate()
        {
            let pulse = self.pulse.clone();
            let core = control.clone();
            let task = control.spawn_native_h2_shared_pressure(move |cancel| async move {
                let result = run_lane(
                    lane,
                    address,
                    connector,
                    input,
                    pulse.clone(),
                    cancel,
                    deadline,
                )
                .await;
                if result.is_err() {
                    pulse.finish(false);
                    core.request_shutdown();
                }
                result
            })?;
            if lane < 8 {
                reality.push(task);
            } else {
                flow.push(task);
            }
        }
        let live = control
            .native_h2_socks_snapshot()
            .ok_or_else(|| fail("actual shared Core snapshot missing"))?;
        require(
            live.accepted == 0
                && live.driver.worker_threads == 2
                && live.driver.session_capacity == 2048
                && live.driver.admission_capacity == 2048
                && live.driver.sessions == 12
                && live.driver.admissions == 12
                && live.driver.timer_helper_alive,
            "fixed Core/auxiliary pressure population mismatch before normal traffic",
        )?;
        eprintln!(
            "H2_SHARED_CORE_LIVE|normal_socks_accepted=0|auxiliary_driver_tasks=12|snapshot={live:?}"
        );
        let pulse = self.pulse.clone();
        Ok(SharedPressureSet {
            reality,
            flow,
            finished: Some(Box::new(move |success| pulse.finish(success))),
        })
    }

    fn finish(&mut self) -> io::Result<Vec<PeerConnectionReport>> {
        if self.finished {
            return Err(fail("peer fleet already joined"));
        }
        self.finished = true;
        self.pulse
            .finish(self.pulse.successful.load(Ordering::Acquire));
        for thread in &self.threads {
            thread.stop.cancel();
        }
        let runtime = self.runtime;
        let mut errors = runtime.block_on(async {
            let mut errors = Vec::new();
            if let Some(clock) = self.clock.take() {
                match clock.await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => errors.push(error.to_string()),
                    Err(error) => errors.push(error.to_string()),
                }
            }
            for thread in &mut self.threads {
                if let Some(done) = thread.done.take() {
                    let completion = done.await;
                    if let Err(error) = completion {
                        errors.push(error.to_string());
                    }
                }
            }
            self.sender.take();
            if let Some(supervisor) = self.supervisor.take() {
                match supervisor.await {
                    Ok(Ok(_)) => {}
                    Ok(Err(error)) => errors.push(error.to_string()),
                    Err(error) => errors.push(error.to_string()),
                }
            }
            errors
        });
        let mut reports = Vec::new();
        for thread in &mut self.threads {
            if let Some(handle) = thread.handle.take() {
                match handle.join() {
                    Ok(Ok(mut rows)) => reports.append(&mut rows),
                    Ok(Err(error)) => errors.push(error.to_string()),
                    Err(_) => errors.push("peer thread panicked".to_owned()),
                }
            }
        }
        match self.observation.join() {
            Ok(observations) => {
                if observations != reports.len() {
                    errors.push("pressure observation/physical connection mismatch".to_owned());
                }
            }
            Err(error) => errors.push(error.to_string()),
        }
        if !errors.is_empty() {
            return Err(fail(format!("peer original joins failed: {errors:?}")));
        }
        Ok(reports)
    }
}

impl Drop for PeerFleet<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let result = self.finish();
            eprintln!("H2_SHARED_PEER_EMERGENCY_JOIN|result={result:?}|qualification=false");
        }
    }
}

async fn flow_exchange(
    mut stream: crate::reality_async::EstablishedRealityAsyncStream,
    round: usize,
    trace: Arc<FlowTrace>,
    pending: oneshot::Sender<u32>,
    deadline: Instant,
    protocol_done: oneshot::Sender<()>,
    peer_done: oneshot::Receiver<()>,
    client_done: oneshot::Sender<()>,
) -> io::Result<()> {
    let (mut sender, connection) = h2::client::handshake(&mut stream).await.map_err(fail)?;
    let keepalive = sender.clone();
    let operation = async move {
        sender = sender.ready().await.map_err(fail)?;
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("https://{}/h2-pressure", fixture::NAME))
            .header("x-pressure-round", round.to_string())
            .body(())
            .map_err(fail)?;
        let header_deadline = deadline.min(Instant::now() + Duration::from_secs(8));
        let (response, body) = sender.send_request(request, false).map_err(fail)?;
        let receive = async {
            let response = tokio::time::timeout_at(header_deadline.into(), response)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            require(response.status() == 200, "flow peer status")?;
            let mut body = response.into_body();
            while let Some(data) = body.data().await {
                let data = data.map_err(fail)?;
                require(data.is_empty(), "unexpected flow response payload")?;
            }
            Ok::<_, io::Error>(())
        };
        let (sent, received) = tokio::join!(
            pressure::send_flow_pressure(body, trace, Some(pending)),
            receive
        );
        sent?;
        received?;
        drop(sender);
        protocol_done
            .send(())
            .map_err(|()| fail("flow peer completion receiver dropped"))?;
        Ok::<_, io::Error>(())
    };
    let (operation, driver) = tokio::join!(operation, connection);
    drop(keepalive);
    eprintln!("H2_SHARED_FLOW_DRIVER|round={round}|operation={operation:?}|driver={driver:?}");
    operation?;
    driver.map_err(fail)?;
    client_done
        .send(())
        .map_err(|()| fail("flow peer lost client driver receipt"))?;
    peer_done.await.map_err(fail)?;
    drop(stream);
    Ok(())
}

async fn run_lane(
    lane: usize,
    address: SocketAddr,
    connector: RealityClientConnector,
    input: LaneInput,
    pulse: Arc<NormalPulse>,
    cancel: CancellationToken,
    deadline: Instant,
) -> io::Result<RealityPressureReport> {
    let probe = Arc::new(SharedRealityProbe::default());
    let connector = connector.with_shared_probe(probe.clone());
    let began = Instant::now();
    let mut authenticated = began;
    let mut protocol_finished = began;
    let mut observations = Vec::new();
    let mut flow_events = Vec::new();
    let mut rounds = 0;
    while !pulse.is_finished() {
        if rounds == MAX_ROUNDS {
            return Err(fail(
                "finite pressure lane exhausted before normal completion",
            ));
        }
        let round_deadline = deadline.min(Instant::now() + IO);
        let trace = Arc::new(FlowTrace::default());
        let (pending, pending_rx) = oneshot::channel();
        let (protocol_done, protocol_done_rx) = oneshot::channel();
        let (peer_done_tx, peer_done) = oneshot::channel();
        let (client_done, client_done_rx) = oneshot::channel();
        let tls_pending = if lane < 4 {
            let (notice, received) = std::sync::mpsc::sync_channel(1);
            probe.arm_pending_notice(notice)?;
            Some(received)
        } else {
            None
        };
        *input.lock().unwrap() = Some(RoundInput {
            round: rounds,
            deadline: round_deadline,
            flow: (lane >= 8).then_some(FlowRound {
                trace: trace.clone(),
                pending: pending_rx,
            }),
            tls_pending,
            protocol_done: protocol_done_rx,
            peer_done: peer_done_tx,
            client_done: client_done_rx,
        });
        let connection = connector
            .connect_native(
                address,
                None,
                Some(round_deadline),
                XhttpRequestCancellation::single(cancel.clone()),
            )
            .await
            .map_err(fail)?;
        let NativeRealityEstablished::RealityAuthenticated(stream) = connection else {
            return Err(fail("pressure client WebPKI fallback"));
        };
        authenticated = Instant::now();
        if lane < 8 {
            tokio::time::timeout_at(
                round_deadline.into(),
                pressure::h2_ping_exchange(stream, protocol_done, peer_done, client_done),
            )
            .await
            .map_err(fail)??;
        } else {
            tokio::time::timeout_at(
                round_deadline.into(),
                flow_exchange(
                    stream,
                    rounds,
                    trace.clone(),
                    pending,
                    round_deadline,
                    protocol_done,
                    peer_done,
                    client_done,
                ),
            )
            .await
            .map_err(fail)??;
        }
        protocol_finished = Instant::now();
        let (mut events, overflow) = probe.take();
        require(
            overflow == 0
                && events
                    .iter()
                    .filter(|event| matches!(event, SharedRealityEvent::TcpConnected { .. }))
                    .count()
                    == 1
                && events.iter().any(|event| {
                    matches!(
                        event,
                        SharedRealityEvent::PacketCpu {
                            authenticated_before: false,
                            authenticated_after: true,
                            succeeded: true,
                            ..
                        }
                    )
                }),
            "real pressure authentication evidence missing",
        )?;
        let mut flow = trace.snapshot();
        if lane >= 8 {
            let (at, local, peer) = events
                .iter()
                .find_map(|event| match event {
                    SharedRealityEvent::TcpConnected {
                        at, local, peer, ..
                    } => Some((*at, *local, *peer)),
                    _ => None,
                })
                .unwrap();
            flow_events.push(FlowEvent::Connection {
                at,
                round: rounds,
                local,
                peer,
            });
        }
        require(
            observations.len() + events.len() + flow_events.len() + flow.len() <= EVENTS_PER_LANE,
            "fixed per-lane event capacity exceeded",
        )?;
        observations.append(&mut events);
        flow_events.append(&mut flow);
        rounds += 1;
    }
    require(rounds > 0, "empty pressure lane")?;
    eprintln!(
        "H2_SHARED_LANE_COMPLETE|lane={lane}|rounds={rounds}|event_bound={EVENTS_PER_LANE}|actual_events={}",
        observations.len() + flow_events.len()
    );
    Ok(RealityPressureReport {
        began,
        authenticated,
        protocol_finished,
        observations,
        flow_events,
    })
}

#[test]
#[ignore = "finite actual Reality/MLDSA pressure-peer driver closure control; not shared qualification"]
fn pressure_ping_original_driver_close_round_trip() -> io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let pulse = Arc::new(NormalPulse::new());
    let mut fleet = PeerFleet::start(&runtime, pulse)?;
    let (address, connector, input) = fleet.lanes.remove(4);
    let result = runtime.block_on(async {
        for round in 0..4 {
            let deadline = Instant::now() + IO;
            let (protocol_done, protocol_done_rx) = oneshot::channel();
            let (peer_done_tx, peer_done) = oneshot::channel();
            let (client_done, client_done_rx) = oneshot::channel();
            *input.lock().unwrap() = Some(RoundInput {
                round, deadline, flow: None, tls_pending: None,
                protocol_done: protocol_done_rx, peer_done: peer_done_tx, client_done: client_done_rx,
            });
            let established = connector.connect_native(address, None, Some(deadline), XhttpRequestCancellation::single(CancellationToken::new())).await.map_err(fail)?;
            let NativeRealityEstablished::RealityAuthenticated(stream) = established else {return Err(fail("control entered fallback"));};
            tokio::time::timeout_at(deadline.into(), pressure::h2_ping_exchange(stream, protocol_done, peer_done, client_done)).await.map_err(fail)??;
            eprintln!("H2_PRESSURE_CLOSE_CONTROL|lane=4|round={round}|original_client_and_peer_driver_done=true");
        }
        Ok::<_, io::Error>(())
    });
    let peers = fleet.finish();
    eprintln!(
        "H2_PRESSURE_CLOSE_CONTROL_FINAL|client={result:?}|peers={peers:?}|shared_qualification=false"
    );
    result?;
    let peers = peers?;
    require(
        peers.len() == 4
            && peers
                .iter()
                .all(|peer| peer.lane == 4 && peer.streams.is_empty()),
        "four original pressure ping peer records missing",
    )
}

pub(super) fn dump_pressure_events(
    coordinate: SharedCoordinate,
    reality: &[RealityPressureReport],
    flow: &[RealityPressureReport],
    origin: Instant,
) {
    for (lane, report) in reality.iter().chain(flow).enumerate() {
        eprintln!(
            "H2_SHARED_LANE_BOUNDARY|C={}|group={}|lane={lane}|begin_ns={}|last_authenticated_ns={}|protocol_end_ns={}",
            coordinate.concurrency,
            coordinate.group,
            stamp(Some(report.began), origin),
            stamp(Some(report.authenticated), origin),
            stamp(Some(report.protocol_finished), origin)
        );
        let mut round = 0;
        let mut connected = false;
        for event in &report.observations {
            match event {
                SharedRealityEvent::TcpConnected {
                    at,
                    local,
                    peer,
                    thread,
                } => {
                    if connected {
                        round += 1;
                    }
                    connected = true;
                    eprintln!(
                        "H2_SHARED_REALITY|C={}|group={}|lane={lane}|round={round}|event=tcp_connected|at_ns={}|local={local}|peer={peer}|thread={thread:?}",
                        coordinate.concurrency,
                        coordinate.group,
                        stamp(Some(*at), origin)
                    );
                }
                SharedRealityEvent::HandshakeReadPending { at, thread } => eprintln!(
                    "H2_SHARED_REALITY|C={}|group={}|lane={lane}|round={round}|event=handshake_read_pending|at_ns={}|thread={thread:?}",
                    coordinate.concurrency,
                    coordinate.group,
                    stamp(Some(*at), origin)
                ),
                SharedRealityEvent::PacketCpu {
                    began,
                    ended,
                    authenticated_before,
                    authenticated_after,
                    succeeded,
                    thread,
                } => eprintln!(
                    "H2_SHARED_REALITY|C={}|group={}|lane={lane}|round={round}|event=original_packet_cpu|begin_ns={}|end_ns={}|authenticated_before={authenticated_before}|authenticated_after={authenticated_after}|succeeded={succeeded}|thread={thread:?}",
                    coordinate.concurrency,
                    coordinate.group,
                    stamp(Some(*began), origin),
                    stamp(Some(*ended), origin)
                ),
            }
        }
        for event in &report.flow_events {
            match event {
                FlowEvent::Connection {
                    at,
                    round: current,
                    local,
                    peer,
                } => {
                    round = *current;
                    eprintln!(
                        "H2_SHARED_FLOW|C={}|group={}|lane={lane}|round={round}|event=connection|at_ns={}|local={local}|peer={peer}",
                        coordinate.concurrency,
                        coordinate.group,
                        stamp(Some(*at), origin)
                    );
                }
                FlowEvent::SendBegin { at, stream } => eprintln!(
                    "H2_SHARED_FLOW|C={}|group={}|lane={lane}|round={round}|stream={stream}|event=send_begin|at_ns={}",
                    coordinate.concurrency,
                    coordinate.group,
                    stamp(Some(*at), origin)
                ),
                FlowEvent::CapacityPending {
                    at,
                    stream,
                    available,
                    sent,
                } => eprintln!(
                    "H2_SHARED_FLOW|C={}|group={}|lane={lane}|round={round}|stream={stream}|event=capacity_pending|at_ns={}|available={available}|sent={sent}",
                    coordinate.concurrency,
                    coordinate.group,
                    stamp(Some(*at), origin)
                ),
                FlowEvent::CapacityReady {
                    at,
                    stream,
                    available,
                } => eprintln!(
                    "H2_SHARED_FLOW|C={}|group={}|lane={lane}|round={round}|stream={stream}|event=capacity_ready|at_ns={}|available={available}",
                    coordinate.concurrency,
                    coordinate.group,
                    stamp(Some(*at), origin)
                ),
                FlowEvent::SendEnd { at, stream, sent } => eprintln!(
                    "H2_SHARED_FLOW|C={}|group={}|lane={lane}|round={round}|stream={stream}|event=send_end|at_ns={}|sent={sent}",
                    coordinate.concurrency,
                    coordinate.group,
                    stamp(Some(*at), origin)
                ),
                FlowEvent::PeerCreditHeld {
                    at,
                    stream,
                    received,
                    available,
                    used,
                } => eprintln!(
                    "H2_SHARED_FLOW|C={}|group={}|lane={lane}|round={round}|stream={stream}|event=peer_credit_held|at_ns={}|received={received}|available={available}|used={used}",
                    coordinate.concurrency,
                    coordinate.group,
                    stamp(Some(*at), origin)
                ),
                FlowEvent::PeerCreditReleased {
                    at,
                    stream,
                    released,
                    available,
                    used,
                } => eprintln!(
                    "H2_SHARED_FLOW|C={}|group={}|lane={lane}|round={round}|stream={stream}|event=peer_credit_released|at_ns={}|released={released}|available={available}|used={used}",
                    coordinate.concurrency,
                    coordinate.group,
                    stamp(Some(*at), origin)
                ),
                FlowEvent::PeerEof {
                    at,
                    stream,
                    received,
                } => eprintln!(
                    "H2_SHARED_FLOW|C={}|group={}|lane={lane}|round={round}|stream={stream}|event=peer_eof|at_ns={}|received={received}",
                    coordinate.concurrency,
                    coordinate.group,
                    stamp(Some(*at), origin)
                ),
            }
        }
    }
}

pub(super) fn registered_group(coordinate: SharedCoordinate) -> io::Result<()> {
    require(
        !cfg!(debug_assertions),
        "shared qualification requires release",
    )?;
    let origin = Instant::now();
    let deadline = origin + ROUND;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let target = StdListener::bind("127.0.0.1:0")?;
    target.set_nonblocking(true)?;
    let target_address = target.local_addr()?;
    let target = {
        let _entered = runtime.enter();
        Arc::new(TcpListener::from_std(target)?)
    };
    let normal_peer = Fixture::start_external_target("packet-up", target_address)?;
    let reservation = StdListener::bind("127.0.0.1:0")?;
    let original = normal_peer.core_config(reservation.local_addr()?, CoreAuth::NoAuth, false);
    let marker = "\"scStreamUpServerSecs\":20";
    require(
        original.matches(marker).count() == 1,
        "shared config marker",
    )?;
    let json = original.replace(
        marker,
        "\"scStreamUpServerSecs\":20,\"xmux\":{\"hMaxRequestTimes\":1000000}",
    );
    let exe = std::env::current_exe()?;
    let exe_before = digest(&std::fs::read(&exe)?);
    let source = std::env::var("WENEED_H2_ACK_SOURCE_SHA256").map_err(fail)?;
    require(
        source.len() == 64 && source.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "shared source identity declaration",
    )?;
    eprintln!(
        "H2_SHARED_IDENTITY|C={}|group={}|pid={}|exe={}|exe_sha256={exe_before}|source={source}|config_sha256={}|normal_socks={}|aux_driver_lanes=12|max_connections={}|max_events={}|native_workers=2|fixture_runtime=current_thread|peer_handshake_workers=12|pressure_observation_workers=1",
        coordinate.concurrency,
        coordinate.group,
        std::process::id(),
        exe.display(),
        digest(json.as_bytes()),
        coordinate.concurrency,
        LANES * MAX_ROUNDS,
        LANES * EVENTS_PER_LANE
    );
    let pulse = Arc::new(NormalPulse::new());
    let mut peers = PeerFleet::start(&runtime, pulse)?;
    let result = execute_shared_native_cohort(
        &normal_peer,
        &json,
        reservation,
        &runtime,
        target.clone(),
        coordinate,
        origin,
        deadline,
        |control, run, deadline| peers.setup(control, run, &runtime, deadline),
    );
    let pressure_peers = peers.finish();
    for tick in peers.pulse.history.lock().unwrap().iter() {
        eprintln!(
            "H2_SHARED_NORMAL_PULSE|C={}|group={}|serial={}|sequence={}|core_source={:?}|wait_id={}|registered_ns={}|planned_ns={}|previous_check_finished_ns={}",
            coordinate.concurrency,
            coordinate.group,
            tick.serial,
            tick.sequence,
            tick.source,
            tick.wait_id,
            stamp(Some(tick.registered), origin),
            stamp(Some(tick.planned), origin),
            stamp(Some(tick.completed), origin)
        );
    }
    drop(peers);
    let target_refs = Arc::strong_count(&target);
    drop(target);
    drop(runtime);
    let normal_server = normal_peer.finish();
    let exe_after = digest(&std::fs::read(&exe)?);
    eprintln!(
        "H2_SHARED_FINAL|C={}|group={}|client={result:?}|pressure_peers={pressure_peers:?}|normal_server={normal_server:?}|target_refs={target_refs}|exe_after={exe_after}",
        coordinate.concurrency, coordinate.group
    );
    if let Ok(reports) = &pressure_peers {
        for peer in reports {
            eprintln!(
                "H2_SHARED_PEER_CONNECTION|C={}|group={}|lane={}|round={}|accepted_peer={}|server_address={}|h2_begin_ns={}|h2_end_ns={}|streams={:?}",
                coordinate.concurrency,
                coordinate.group,
                peer.lane,
                peer.round,
                peer.peer,
                peer.server_address,
                stamp(Some(peer.begin), origin),
                stamp(Some(peer.end), origin),
                peer.streams
            );
            if let Some((begin, end, previous, current)) = peer.network_hold {
                eprintln!(
                    "H2_SHARED_NETWORK_HOLD|C={}|group={}|lane={}|round={}|begin_ns={}|end_ns={}|pulse_before={previous}|pulse_after={current}",
                    coordinate.concurrency,
                    coordinate.group,
                    peer.lane,
                    peer.round,
                    stamp(Some(begin), origin),
                    stamp(Some(end), origin)
                );
            }
        }
    }
    let (snapshot, reality, flow) = result?;
    let mut client_threads = std::collections::HashSet::new();
    for report in reality.iter().chain(&flow) {
        for event in &report.observations {
            let thread = match event {
                SharedRealityEvent::TcpConnected { thread, .. }
                | SharedRealityEvent::HandshakeReadPending { thread, .. }
                | SharedRealityEvent::PacketCpu { thread, .. } => *thread,
            };
            client_threads.insert(thread);
        }
    }
    require(
        !client_threads.is_empty() && client_threads.len() <= 2,
        "pressure executed outside fixed two Core workers",
    )?;
    let pressure_peers = pressure_peers?;
    server_clean(&normal_server?, coordinate.concurrency)?;
    require(
        target_refs == 1 && exe_after == exe_before,
        "shared final original owners/EXE",
    )?;
    let mut pressure_clients = Vec::new();
    for (lane, report) in reality.iter().chain(&flow).enumerate() {
        let mut round = 0;
        for event in &report.observations {
            if let SharedRealityEvent::TcpConnected { local, peer, .. } = event {
                pressure_clients.push((lane, round, *local, *peer));
                round += 1;
            }
        }
    }
    require(
        pressure_clients.len() == pressure_peers.len()
            && pressure_clients.iter().all(|client| {
                pressure_peers
                    .iter()
                    .filter(|peer| {
                        (peer.lane, peer.round, peer.peer, peer.server_address) == *client
                    })
                    .count()
                    == 1
            }),
        "actual pressure client/peer connection identities differ",
    )?;
    eprintln!(
        "H2_SHARED_PASS|C={}|group={}|normal_sessions={}|normal_periods={}|pressure_connections={}|all_original_client_peer_helpers_joined=true|cpu_lanes=original_mldsa65_verifier",
        coordinate.concurrency,
        coordinate.group,
        snapshot.sessions.len(),
        coordinate.concurrency * 150,
        pressure_peers.len()
    );
    Ok(())
}
