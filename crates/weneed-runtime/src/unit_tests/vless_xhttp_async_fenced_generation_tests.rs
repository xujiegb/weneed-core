// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Draft child of fenced: late native-body Drop after same wire-session reuse.
#![cfg(feature = "experimental-h1-async")]

use crate::xhttp_h1_application_router::{XhttpH1VlessApplication, XhttpH1VlessApplicationInner};
use crate::xhttp_h1_test_hooks::DownlinkHeadGate;
use crate::xhttp_reliable_downlink::CLOSE_REQUEST_TIMEOUT;
use crate::xhttp_reliable_downlink_registry::XhttpH2ApplicationDownlink;
use weneed_transport_core::downlink::RELIABLE_DOWNLINK_CLOSE_HEADER_NAME;

use super::*;

const SIBLING_SESSION: &str = "native-fenced-generation-sibling";
const OLD_UPLOAD: &[u8] = b"native-old-0";
const NEW_UPLOAD: &[u8] = b"native-new-0";
const NEW_ALIVE: &[u8] = b"native-new-1";
const SIB_UPLOAD: &[u8] = b"native-sib-0";
const SIB_ALIVE: &[u8] = b"native-sib-1";

type GenerationHold = Arc<Mutex<Option<XhttpH2ApplicationDownlink>>>;

#[derive(Debug)]
struct GenerationServerOutcome {
    applications: Vec<(usize, Result<XhttpVlessApplicationTermination, String>)>,
    identities: Vec<(usize, String, usize)>,
    shutdown: Result<XhttpH1PacketEndpointReport, String>,
}

struct GenerationServer {
    address: SocketAddr,
    stop: CancellationToken,
    worker: Option<JoinHandle<Result<GenerationServerOutcome, String>>>,
    dials: Arc<AtomicUsize>,
    hold: GenerationHold,
    probe: Arc<DownlinkHeadGate>,
}

impl GenerationServer {
    fn new(target: SocketAddr) -> io::Result<Self> {
        let (ready, receive) = mpsc::sync_channel(1);
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let dials = Arc::new(AtomicUsize::new(0));
        let worker_dials = Arc::clone(&dials);
        let hold: GenerationHold = Arc::new(Mutex::new(None));
        let worker_hold = Arc::clone(&hold);
        let worker = thread::Builder::new().name("native-fenced-generations-default-fixture".to_owned())
            .spawn(move || -> Result<GenerationServerOutcome,String> {
                let runtime = tokio::runtime::Builder::new_current_thread().max_blocking_threads(8).enable_all().build().map_err(|error|error.to_string())?;
                let plan = parse_core_config_json(&format!(
                    r#"{{"inbounds":[{{"protocol":"vless","port":443,"settings":{{"clients":[{{"id":"{UUID}"}}],"decryption":"none"}}}}],"outbounds":[{{"protocol":"freedom","tag":"direct"}}]}}"#
                )).map_err(|error|error.to_string())?;
                let service = Arc::new(VlessTcpService::from_plans(&plan.inbounds()[0],plan.outbounds(),plan.routing(),LiteralResolver,
                    TargetDialer {address:target,calls:worker_dials,budget:BUDGET},FirstAddress).map_err(|error|error.to_string())?);
                let template = outbound("127.0.0.1:1".parse().map_err(|error:std::net::AddrParseError|error.to_string())?);
                let server = XhttpH1PacketApplicationRouter::spawn_endpoint(
                    "127.0.0.1:0".parse().map_err(|error:std::net::AddrParseError|error.to_string())?,
                    template.stream().unwrap().xhttp().unwrap(),server_policy()).map_err(|error|error.to_string())?;
                // No request selects this attempt. This existing hook records
                // real identities without holding or failing a writer.
                let probe = server.install_downlink_head_gate_for_test(FENCED_SESSION,u64::MAX);
                if ready.send((server.local_address(),Arc::clone(&probe))).is_err() {
                    return Ok(GenerationServerOutcome {applications:vec![(usize::MAX,Err("generation fixture readiness lost".to_owned()))],identities:Vec::new(),
                        shutdown:server.shutdown().map_err(|error|error.to_string())});
                }
                let (applications,identities) = runtime.block_on(async {
                    let mut jobs = JoinSet::new();
                    let mut identities = Vec::new();
                    let admission = tokio::time::timeout(BUDGET,async {
                        while identities.len()<3 {
                            if worker_stop.is_cancelled() {return Err("generation fixture stopped before all applications".to_owned());}
                            if let Some(application) = server.take_ready_vless_application().map_err(|error|error.to_string())? {
                                let index=identities.len();
                                let session=application.experimental_session_id().ok_or_else(||"generation session identity absent".to_owned())?.to_owned();
                                let generation=application.application_generation_for_test().ok_or_else(||"generation identity absent".to_owned())?;
                                let application=if index==0 {
                                    let XhttpH1VlessApplicationInner::Reliable(application)=application.into_inner() else {return Err("generation fixture selected legacy mode".to_owned());};
                                    // This clone cannot keep a logical session
                                    // open by itself; it only prevents pointer
                                    // reuse while identity observations overlap.
                                    *worker_hold.lock().unwrap()=Some(application.downlink());
                                    XhttpH1VlessApplication::reliable(application)
                                } else {application};
                                identities.push((index,session,generation));
                                let service=Arc::clone(&service);
                                jobs.spawn(async move {
                                    let result=tokio::time::timeout(BUDGET,service.handle_xhttp_h1_application(application)).await
                                        .map_err(|error|error.to_string()).and_then(|result|result.map_err(|error|format!("{error:?}")));
                                    (index,result)
                                });
                            } else {tokio::time::sleep(Duration::from_millis(1)).await;}
                        }
                        Ok::<_,String>(())
                    }).await;
                    let mut outcomes=Vec::new();
                    if let Err(error)=admission.map_err(|error|error.to_string()).and_then(|result|result) {outcomes.push((usize::MAX,Err(error)));}
                    while let Some(result)=jobs.join_next().await {outcomes.push(result.unwrap_or_else(|error|(usize::MAX,Err(error.to_string()))));}
                    (outcomes,identities)
                });
                runtime.block_on(worker_stop.cancelled());
                let retained_generation=worker_hold.lock().unwrap().take();
                drop(retained_generation);
                probe.release();
                let shutdown=server.shutdown().map_err(|error|error.to_string());
                drop(runtime);
                Ok(GenerationServerOutcome {applications,identities,shutdown})
            })?;
        let (address, probe) = match receive.recv_timeout(START_BUDGET) {
            Ok(value) => value,
            Err(error) => {
                stop.cancel();
                let _ = worker.join();
                return Err(failure(error));
            }
        };
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
            dials,
            hold,
            probe,
        })
    }

    fn finish(mut self) -> io::Result<GenerationServerOutcome> {
        self.stop.cancel();
        let held = self.hold.lock().unwrap().take();
        drop(held);
        self.probe.release();
        self.worker
            .take()
            .ok_or_else(|| failure("generation server already joined"))?
            .join()
            .map_err(|_| failure("generation server panicked"))?
            .map_err(failure)
    }
}

impl Drop for GenerationServer {
    fn drop(&mut self) {
        self.stop.cancel();
        self.probe.release();
        let held = self.hold.lock().unwrap().take();
        drop(held);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn packet_for(target: SocketAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    weneed_vless_wire::encode_request(
        &mut bytes,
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
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

#[allow(clippy::large_futures, reason = "unit-test helper awaits multi-stage H1 pool request state machine directly on test task stack")] // Exercise the original bounded packet commit future without changing its allocation or timing.
async fn post_for(
    pool: &AsyncH1Pool,
    address: SocketAddr,
    session: &str,
    identity: u64,
    sequence: u64,
    payload: &[u8],
) -> io::Result<()> {
    let outbound = outbound(address);
    let template = PacketRequestTemplate::from_xhttp(
        outbound.stream().unwrap().xhttp().unwrap(),
        PacketUpSelection::Explicit,
        PacketHttpEndpoint::new(PacketHttpScheme::Http, "example.com").map_err(failure)?,
        ResolvedPacketFetchHeaders::new(vec![
            PacketHeader::new("User-Agent", b"native-generation-test".to_vec()).map_err(failure)?,
        ])
        .map_err(failure)?,
    )
    .map_err(failure)?;
    let mut planner =
        PacketRequestPlanner::new(template, session, SystemPacketRequestRandom::new());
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
                session: identity,
                operation: sequence,
                attempt: 1,
                role: AsyncH1RequestRole::Packet,
            },
        )
        .await
        .map_err(|error| failure(format!("generation packet preflight: {error:?}")))?;
    let exchange = lease
        .stage_packet(request)
        .map_err(|error| failure(format!("generation packet stage: {error:?}")))?;
    let outcome = match exchange.commit().await {
        PacketCommittedOutcome::Response { status, ack } => {
            PacketHttpAttemptOutcome::Response { status, ack }
        }
        PacketCommittedOutcome::Ambiguous(error) => PacketHttpAttemptOutcome::Ambiguous(error),
        PacketCommittedOutcome::Terminal(error) => PacketHttpAttemptOutcome::Terminal(error),
    };
    require(
        matches!(complete_packet_http_attempt(in_flight,outcome),PacketProgress::Delivered(delivery) if delivery.mode()==PacketDeliveryMode::ExactAck),
        "generation packet did not receive exact ACK",
    )
}

async fn attach_for(
    pool: &AsyncH1Pool,
    session: &str,
    identity: u64,
    ack: Option<u64>,
    attempt: Option<u64>,
    offer: bool,
) -> io::Result<NativeFencedDownlink> {
    let response = pool
        .open_stream(
            PacketParent::Existing,
            explicit_request(session, ack, attempt, offer)?,
            BUDGET,
            XhttpRequestCancellation::single(CancellationToken::new()),
            None,
            AsyncH1RequestIdentity {
                diagnostic: None,
                session: identity,
                operation: attempt.unwrap_or(0),
                attempt: 0,
                role: if attempt.is_some() {
                    AsyncH1RequestRole::Resume
                } else {
                    AsyncH1RequestRole::Downlink
                },
            },
        )
        .await
        .map_err(|error| failure(format!("generation GET: {error:?}")))?;
    require(response.status == 200, "generation attach rejected")?;
    require(
        only_header(&response.headers, RELIABLE_DOWNLINK_FENCING_HEADER_NAME)?
            == (offer || attempt.is_some()).then_some(b"1".as_slice()),
        "generation fencing echo changed",
    )?;
    let expected = attempt.map(|value| value.to_string());
    require(
        only_header(&response.headers, RELIABLE_DOWNLINK_ATTEMPT_HEADER_NAME)?
            == expected.as_deref().map(str::as_bytes),
        "generation attempt echo changed",
    )?;
    if let Some(ack) = ack {
        require(
            only_header(&response.headers, RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME)?
                == Some(ack.to_string().as_bytes()),
            "generation applied ACK changed",
        )?;
    }
    Ok(NativeFencedDownlink {
        body: response.body,
        decoder: DownlinkFrameDecoder::new(),
        frames: VecDeque::new(),
    })
}

async fn wire_close(pool: &AsyncH1Pool) -> io::Result<()> {
    let mut request = explicit_request(FENCED_SESSION, None, None, false)?;
    request.headers_mut().insert(
        RELIABLE_DOWNLINK_CLOSE_HEADER_NAME,
        http::HeaderValue::from_static("1"),
    );
    let mut response = pool
        .open_stream(
            PacketParent::Existing,
            request,
            CLOSE_REQUEST_TIMEOUT,
            XhttpRequestCancellation::single(CancellationToken::new()),
            None,
            AsyncH1RequestIdentity {
                diagnostic: None,
                session: 1,
                operation: 100,
                attempt: 0,
                role: AsyncH1RequestRole::Close,
            },
        )
        .await
        .map_err(|error| failure(format!("generation Close: {error:?}")))?;
    require(
        response.status == 200 && response.body.read(&mut [0; 1]).await? == 0,
        "generation wire Close did not complete",
    )
}

#[derive(Debug)]
struct GenerationClientEvidence {
    old_prefix: Vec<u8>,
    new_prefix: Vec<u8>,
    new_alive: Vec<u8>,
    sibling_alive: Vec<u8>,
    live_before_drop: usize,
}

#[allow(clippy::large_futures, reason = "unit-test helper drives generation-fenced H1 client lifecycle inline for clear backtraces")] // Preserve the measured native packet futures and generation/drop sequence in this finite fixture.
async fn generation_client(
    pool: &AsyncH1Pool,
    address: SocketAddr,
    target: SocketAddr,
    hold: GenerationHold,
) -> io::Result<GenerationClientEvidence> {
    let mut old_offer = attach_for(pool, FENCED_SESSION, 1, None, None, true).await?;
    old_offer.hello(0).await?;
    post_for(
        pool,
        address,
        FENCED_SESSION,
        1,
        0,
        &packet_for(target, OLD_UPLOAD)?,
    )
    .await?;
    require(
        old_offer.data(0, 8).await? == b"\0\0abcdef",
        "old target prefix changed",
    )?;
    let mut old = attach_for(pool, FENCED_SESSION, 1, Some(0), Some(1), false).await?;
    old.hello(8).await?;
    let old_prefix = old.data(0, 8).await?;
    drop(old_offer);
    let mut sibling = attach_for(pool, SIBLING_SESSION, 2, None, None, false).await?;
    sibling.hello(0).await?;
    post_for(
        pool,
        address,
        SIBLING_SESSION,
        2,
        0,
        &packet_for(target, SIB_UPLOAD)?,
    )
    .await?;
    require(
        sibling.data(0, 6).await? == b"\0\0SIB0",
        "sibling initial prefix changed",
    )?;
    wire_close(pool).await?;
    require(
        hold.lock().unwrap().is_some(),
        "old generation identity was not retained",
    )?;
    // Packet admission get_or_create is an original wire seam. This ordering
    // leaves a POST/control slot while old and sibling bodies remain owned;
    // the pool cap is not widened to stage the new generation.
    post_for(
        pool,
        address,
        FENCED_SESSION,
        3,
        0,
        &packet_for(target, NEW_UPLOAD)?,
    )
    .await?;
    let mut new_offer = attach_for(pool, FENCED_SESSION, 3, None, None, true).await?;
    new_offer.hello(0).await?;
    require(
        new_offer.data(0, 6).await? == b"\0\0NEW0",
        "new target did not authenticate and respond",
    )?;
    drop(new_offer);
    let mut new = attach_for(pool, FENCED_SESSION, 3, Some(0), Some(1), false).await?;
    new.hello(6).await?;
    let new_prefix = new.data(0, 6).await?;
    require(
        new_prefix == b"\0\0NEW0",
        "new generation explicit replay changed",
    )?;
    let live_before_drop = pool.snapshot().leased_connections();
    require(
        live_before_drop == 3 && pool.snapshot().connection_limit() == 3,
        "generation fixture did not retain the three original bounded owners",
    )?;
    drop(old);
    let retained_generation = hold.lock().unwrap().take();
    drop(retained_generation);
    post_for(pool, address, FENCED_SESSION, 3, 1, NEW_ALIVE).await?;
    let new_alive = new.data(6, 4).await?;
    new.finish(10).await?;
    post_for(pool, address, SIBLING_SESSION, 2, 1, SIB_ALIVE).await?;
    let sibling_alive = sibling.data(6, 4).await?;
    sibling.finish(10).await?;
    require(
        new_alive == b"NEW1" && sibling_alive == b"SIB1",
        "late old generation Drop stopped new or sibling data",
    )?;
    Ok(GenerationClientEvidence {
        old_prefix,
        new_prefix,
        new_alive,
        sibling_alive,
        live_before_drop,
    })
}

async fn target_generation(mut stream: tokio::net::TcpStream, index: usize) -> io::Result<Vec<u8>> {
    let (initial, alive, first, last) = match index {
        0 => (OLD_UPLOAD, None, b"abcdef".as_slice(), b"".as_slice()),
        1 => (
            SIB_UPLOAD,
            Some(SIB_ALIVE),
            b"SIB0".as_slice(),
            b"SIB1".as_slice(),
        ),
        2 => (
            NEW_UPLOAD,
            Some(NEW_ALIVE),
            b"NEW0".as_slice(),
            b"NEW1".as_slice(),
        ),
        _ => return Err(failure("unexpected generation target")),
    };
    let mut bytes = vec![0; initial.len()];
    stream.read_exact(&mut bytes).await?;
    require(
        bytes == initial,
        "generation target acceptance order/data changed",
    )?;
    stream.write_all(first).await?;
    stream.flush().await?;
    if let Some(alive) = alive {
        let mut next = vec![0; alive.len()];
        stream.read_exact(&mut next).await?;
        require(next == alive, "generation target live continuation changed")?;
        bytes.extend_from_slice(&next);
        stream.write_all(last).await?;
        stream.flush().await?;
        stream.shutdown().await?;
    }
    let mut extra = [0; 1];
    require(
        stream.read(&mut extra).await? == 0,
        "generation target received duplicate/trailing bytes",
    )?;
    Ok(bytes)
}

async fn targets(listener: tokio::net::TcpListener) -> io::Result<Vec<(usize, Vec<u8>)>> {
    let mut jobs = JoinSet::new();
    for index in 0..3 {
        let (stream, _) = listener.accept().await?;
        jobs.spawn(async move { (index, target_generation(stream, index).await) });
    }
    let mut results = Vec::new();
    while let Some(result) = jobs.join_next().await {
        let (index, bytes) = result.map_err(failure)?;
        results.push((index, bytes?));
    }
    require(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err(),
        "generation fixture accepted an extra target TCP",
    )?;
    results.sort_by_key(|(index, _)| *index);
    Ok(results)
}

#[allow(clippy::too_many_lines, reason = "end-to-end fenced-generation drop test verifies proxy, pool transitions, and post-drop cleanup sequentially")]
fn run_generation_drop(repeat: usize) -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let target = listener.local_addr()?;
    let server = GenerationServer::new(target)?;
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
    let (client, target_result, cleanup) = driver.block_on(async {
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let (client, target_result) = tokio::join!(
            bounded(generation_client(
                &pool,
                address,
                target,
                Arc::clone(&server.hold)
            )),
            bounded(targets(listener))
        );
        let held = server.hold.lock().unwrap().take();
        drop(held);
        let cleanup = pool.shutdown().await;
        Ok::<_, io::Error>((client, target_result, cleanup))
    })?;
    let records = server.probe.records();
    let driver_report = driver.shutdown();
    let server_report = server.finish();
    eprintln!(
        "H1_NATIVE_FENCED_GENERATION_DROP repeat={repeat} client={client:?} targets={:?} dials={} records={records:?} pool={cleanup:?} driver={driver_report:?} server={server_report:?}",
        target_result.as_ref().map(|results| results
            .iter()
            .map(|(index, bytes)| (*index, observation(bytes)))
            .collect::<Vec<_>>()),
        dials.load(Ordering::SeqCst)
    );
    let client = client?;
    let target_result = target_result?;
    let driver_report = driver_report?;
    let server_report = server_report?;
    require(
        client.old_prefix == b"\0\0abcdef"
            && client.new_prefix == b"\0\0NEW0"
            && client.new_alive == b"NEW1"
            && client.sibling_alive == b"SIB1"
            && client.live_before_drop == 3,
        "native generation overlap did not preserve exact live data",
    )?;
    require(
        dials.load(Ordering::SeqCst) == 3 && target_result.len() == 3,
        "old/new/sibling target identity count changed",
    )?;
    require(
        target_result[0].1 == OLD_UPLOAD
            && target_result[1].1 == [SIB_UPLOAD, SIB_ALIVE].concat()
            && target_result[2].1 == [NEW_UPLOAD, NEW_ALIVE].concat(),
        "generation target bytes changed or repeated",
    )?;
    require(
        records.len() == 4
            && records.iter().all(|record| {
                record.session_id == FENCED_SESSION
                    && record.status == 200
                    && record.fencing.as_deref() == Some("1")
            }),
        "generation wire identity records incomplete",
    )?;
    let old = records[0].identity.application_generation;
    let new = records[2].identity.application_generation;
    require(
        old != new
            && records[1].identity.application_generation == old
            && records[3].identity.application_generation == new,
        "wire Close did not create a distinct retained application generation",
    )?;
    require(
        records[0].identity.sink_generation < records[1].identity.sink_generation
            && records[2].identity.sink_generation < records[3].identity.sink_generation
            && records[1].attempt.as_deref() == Some("1")
            && records[3].attempt.as_deref() == Some("1"),
        "fencing attempt reset or per-generation sink identity changed",
    )?;
    require(
        server_report.identities.len() == 3
            && server_report.identities[0].1 == FENCED_SESSION
            && server_report.identities[1].1 == SIBLING_SESSION
            && server_report.identities[2].1 == FENCED_SESSION
            && server_report.identities[0].2 == old
            && server_report.identities[2].2 == new,
        "default bridge identities did not match old/new wire generations",
    )?;
    require(
        server_report.applications.len() == 3,
        "default generation bridge count changed",
    )?;
    for (index, result) in server_report.applications {
        let end = result.map_err(failure)?;
        require(
            end == XhttpVlessApplicationTermination::EndOfStream
                || (index == 0 && end == XhttpVlessApplicationTermination::Cancelled),
            "late old Drop cancelled/failed a new or sibling bridge",
        )?;
    }
    let snapshot = cleanup.snapshot();
    require(
        snapshot.live_connections() == 0
            && snapshot.live_requests() == 0
            && snapshot.queued_waiters() == 0
            && snapshot.connecting() == 0,
        "native generation pool did not drain",
    )?;
    require(
        driver_report.snapshot.worker_threads == 0
            && driver_report.snapshot.tasks == 0
            && driver_report.snapshot.timer_subscriptions == 0
            && !driver_report.snapshot.timer_helper_alive,
        "native generation driver did not stop",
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
        "default generation server retained owners",
    )?;
    drop(TcpListener::bind(address)?);
    drop(TcpListener::bind(target)?);
    Ok(())
}

#[test]
fn native_fenced_old_body_drop_keeps_reused_application_generation_and_pool_sibling() {
    for repeat in 0..REPEATS {
        run_generation_drop(repeat).unwrap();
    }
}
