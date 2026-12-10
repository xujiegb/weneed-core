// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Child of `vless_xhttp_async_reliable_recovery_tests`. Reuse its exact
//! `ReliableProxy`, `MultiDefaultServer`, `target_pair`, Traffic and frame limits.
//! One ignored test x3; each repetition has one real Native Core and two SOCKS
//! sessions. A=64 upload / 17+53+97 download, B=3x64 upload / 3x31 download,
//! unchanged `Traffic::new` seeds and 8s fixture. Core H4/A8/3s/20s is unchanged.
//! A separate two-worker fixture runtime drives only generator/proxy/target
//! I/O, never a Core frontend task. It remains alive during synchronous Core
//! shutdown and is dropped/joined on this outer test thread.

use super::super::super::core_host_native as core_helpers;
use super::*;
use crate::{AsyncSocksSessionTermination, CoreNativeSocksSessionRecord, CoreSocksExecutionMode};

struct CoreResumeClientOutcome {
    a_session: String,
    b_session: String,
    a_peer: SocketAddr,
    b_peer: SocketAddr,
    a_received: Vec<u8>,
    b_received: Vec<u8>,
    cut_at: Instant,
    resume_ready_at: Instant,
    sibling_progress_at: Instant,
    resume_released_at: Instant,
    a_closed_at: Instant,
    b_eof_at: Instant,
}

async fn open_core_socks(
    listener: SocketAddr,
    target: SocketAddr,
) -> io::Result<tokio::net::TcpStream> {
    let mut socket = tokio::net::TcpStream::connect(listener).await?;
    socket.set_nodelay(true)?;
    socket.write_all(&[5, 1, 0]).await?;
    let mut method = [0_u8; 2];
    socket.read_exact(&mut method).await?;
    require(method == [5, 0], "Core Resume SOCKS method changed")?;
    socket
        .write_all(&core_helpers::connect_request(target))
        .await?;
    let mut reply = [0_u8; 10];
    socket.read_exact(&mut reply).await?;
    require(
        reply[..4] == [5, 0, 0, 1],
        "Core Resume CONNECT did not succeed",
    )?;
    Ok(socket)
}

async fn actual_initial_session(
    shared: &Arc<ReliableProxyShared>,
    total: usize,
    excluded: Option<&str>,
) -> io::Result<String> {
    loop {
        let sessions = {
            let report = shared.report.lock().unwrap();
            report
                .gets
                .iter()
                .filter(|get| get.kind == GetKind::Initial)
                .map(|get| get.session.clone())
                .collect::<Vec<_>>()
        };
        require(
            sessions.len() <= total,
            "Core Resume created an extra initial downlink",
        )?;
        if sessions.len() == total {
            let mut selected = sessions
                .into_iter()
                .filter(|session| Some(session.as_str()) != excluded);
            let session = selected
                .next()
                .ok_or_else(|| failure("Core Resume initial session missing"))?;
            require(
                selected.next().is_none(),
                "Core Resume initial session identity is ambiguous",
            )?;
            return Ok(session);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn accepted_targets(observed: &TargetObservation, expected: usize) -> io::Result<()> {
    loop {
        let count = observed.connections.load(Ordering::SeqCst);
        require(
            count <= expected,
            "Core Resume target acceptance order changed",
        )?;
        if count == expected {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Preserve the original finite prefix/replay/resume/sibling gate sequence"
)]
async fn core_resume_pair(
    listener: SocketAddr,
    target: SocketAddr,
    traffic: &Traffic,
    commands: async_mpsc::Sender<ACommand>,
    control: ReliableProxyControl,
    observed: &TargetObservation,
) -> io::Result<CoreResumeClientOutcome> {
    let mut a = open_core_socks(listener, target).await?;
    let a_peer = a.local_addr()?;
    let a_session = actual_initial_session(&control.shared, 1, None).await?;
    // SOCKS success is UploadReady, so explicitly wait for the first actual
    // target acceptance before opening B. Do not infer target order from it.
    accepted_targets(observed, 1).await?;
    let mut b = open_core_socks(listener, target).await?;
    let b_peer = b.local_addr()?;
    let b_session = actual_initial_session(&control.shared, 2, Some(&a_session)).await?;
    accepted_targets(observed, 2).await?;
    let resume_offset = (response_prefix_len()? + A_PREFIX) as u64;
    *control.shared.victim.lock().unwrap() = Some(Victim {
        session: a_session.clone(),
        offset: resume_offset,
        replay: traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY].to_vec(),
    });
    a.write_all(&traffic.a_upload).await?;
    b.write_all(&traffic.b_upload[..UPLOAD_PART]).await?;
    let mut a_received = vec![0_u8; traffic.a_download.len()];
    let mut b_received = vec![0_u8; traffic.b_download.len()];
    b.read_exact(&mut b_received[..B_PART]).await?;
    require(
        b_received[..B_PART] == traffic.b_download[..B_PART],
        "Core Resume initial sibling bytes changed",
    )?;
    commands.send(ACommand::Prefix).await.map_err(failure)?;
    a.read_exact(&mut a_received[..A_PREFIX]).await?;
    require(
        a_received[..A_PREFIX] == traffic.a_download[..A_PREFIX],
        "Core Resume prefix was not delivered exactly",
    )?;
    commands.send(ACommand::Replay).await.map_err(failure)?;
    control.held.await.map_err(failure)?;
    let cut_at = Instant::now();
    control.shared.cut.cancel();
    let mut recovering = Box::pin(a.read_exact(&mut a_received[A_PREFIX..A_PREFIX + A_REPLAY]));
    tokio::select! {
        ready = control.resume_ready => ready.map_err(failure)?,
        result = &mut recovering => return Err(failure(format!("Core Resume completed before replacement response release: {result:?}"))),
    }
    let resume_ready_at = Instant::now();
    {
        let report = control.shared.report.lock().unwrap();
        let resume = report
            .gets
            .iter()
            .find(|get| get.kind == GetKind::Resume && get.session == a_session)
            .ok_or_else(|| failure("Core did not issue an actual Resume GET"))?;
        require(
            resume.ack == Some(resume_offset),
            "Core Resume ACK included undelivered/withheld bytes",
        )?;
    }
    b.write_all(&traffic.b_upload[UPLOAD_PART..2 * UPLOAD_PART])
        .await?;
    b.read_exact(&mut b_received[B_PART..2 * B_PART]).await?;
    require(
        b_received[B_PART..2 * B_PART] == traffic.b_download[B_PART..2 * B_PART],
        "Core sibling did not progress while A owned its real gated Resume response",
    )?;
    let sibling_progress_at = Instant::now();
    let resume_released_at = Instant::now();
    control
        .resume_release
        .send(())
        .map_err(|()| failure("Core Resume release gate disappeared"))?;
    recovering.await?;
    require(
        a_received[A_PREFIX..A_PREFIX + A_REPLAY]
            == traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY],
        "Core Resume replay changed or duplicated the retained original data",
    )?;
    commands.send(ACommand::Tail).await.map_err(failure)?;
    a.read_exact(&mut a_received[A_PREFIX + A_REPLAY..]).await?;
    require(
        a_received == traffic.a_download,
        "Core Resume tail changed or replayed application bytes",
    )?;
    a.shutdown().await?;
    require(
        a.read(&mut [0_u8; 1]).await? == 0,
        "A packet full Close appended a second reply or application data",
    )?;
    let a_closed_at = Instant::now();
    b.write_all(&traffic.b_upload[2 * UPLOAD_PART..]).await?;
    b.read_exact(&mut b_received[2 * B_PART..]).await?;
    require(
        b_received == traffic.b_download,
        "Core sibling bytes changed after A full Close",
    )?;
    // Existing target_pair performs B's natural write EOF here, while this
    // generator has not closed its own B write direction.
    require(
        b.read(&mut [0_u8; 1]).await? == 0,
        "Core did not expose the sibling target's natural EOF",
    )?;
    let b_eof_at = Instant::now();
    Ok(CoreResumeClientOutcome {
        a_session,
        b_session,
        a_peer,
        b_peer,
        a_received,
        b_received,
        cut_at,
        resume_ready_at,
        sibling_progress_at,
        resume_released_at,
        a_closed_at,
        b_eof_at,
    })
}

fn check_core_resume_wire(
    proxy: &ReliableProxyReport,
    client: &CoreResumeClientOutcome,
    traffic: &Traffic,
) -> io::Result<()> {
    require(
        proxy.accepted == proxy.completed
            && proxy.errors.is_empty()
            && proxy.interruptions == 1
            && proxy.resumed_headers_held == 1,
        "Core reliable proxy did not retain its original one-cut/one-resume bounded contract",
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
        "Core initial/Resume logical identities changed",
    )?;
    require(
        proxy
            .gets
            .iter()
            .all(|get| get.session != client.b_session || get.kind != GetKind::Resume),
        "A interruption forced a legal Core sibling to reconnect",
    )?;
    let offset = (response_prefix_len()? + A_PREFIX) as u64;
    require(
        a_resume[0].ack == Some(offset) && a_resume[0].connection != a_initial[0].connection,
        "Core Resume changed the delivered offset or reused the failed body",
    )?;
    let withheld = a_initial[0]
        .frames
        .iter()
        .filter(|frame| frame.kind == DownlinkFrameType::Data && frame.offset >= offset)
        .flat_map(|frame| frame.payload.iter().copied())
        .collect::<Vec<_>>();
    let expected = &traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY];
    require(
        withheld == expected && replay_bytes(a_resume[0], offset, A_REPLAY)? == expected,
        "Core wire did not prove actual withheld data followed by genuine exact replay",
    )?;
    let final_offset = (response_prefix_len()? + traffic.a_download.len()) as u64;
    require(
        proxy.gets.iter().any(|get| {
            get.session == client.a_session
                && get.kind == GetKind::Close
                && get.ack == Some(final_offset)
        }),
        "Core A full Close lost its exact final delivered ACK offset",
    )
}

fn core_record(
    records: &[CoreNativeSocksSessionRecord],
    peer: SocketAddr,
) -> io::Result<&CoreNativeSocksSessionRecord> {
    records
        .iter()
        .find(|record| record.peer_addr == peer)
        .ok_or_else(|| failure("Core Resume peer report missing"))
}

#[allow(
    clippy::too_many_lines,
    reason = "All source-specific fault outcomes stay owned until Core, proxy, target and server finish"
)]
fn run_core_resume(repeat: usize) -> io::Result<()> {
    let target_listener = TcpListener::bind("127.0.0.1:0")?;
    target_listener.set_nonblocking(true)?;
    let target_addr = target_listener.local_addr()?;
    let proxy_listener = TcpListener::bind("127.0.0.1:0")?;
    proxy_listener.set_nonblocking(true)?;
    let proxy_addr = proxy_listener.local_addr()?;
    let server = MultiDefaultServer::new(target_addr)?;
    let server_addr = server.address;
    let dials = Arc::clone(&server.dials);
    let traffic = Traffic::new(repeat);
    let observed = Arc::new(TargetObservation::default());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let (proxy, proxy_control) = runtime.block_on(async {
        let listener = tokio::net::TcpListener::from_std(proxy_listener)?;
        Ok::<_, io::Error>(ReliableProxy::start(listener, server_addr))
    })?;
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let listener = reservation.local_addr()?;
    let calls = Arc::new(AtomicUsize::new(0));
    let prepared = core_helpers::prepare(
        &core_helpers::config_json(
            listener,
            proxy_addr,
            core_helpers::Authentication::NoAuth,
            false,
        ),
        Some(CoreSocksExecutionMode::NativeH1Experimental),
        false,
        core_helpers::platform(),
        &calls,
    )?;
    drop(reservation);
    let core = prepared.start().map_err(failure)?;
    let control = core.control();
    let work = runtime.block_on(async {
        let listener_target = tokio::net::TcpListener::from_std(target_listener)?;
        let (commands, receive) = async_mpsc::channel(3);
        let (client, target) = tokio::join!(
            bounded(core_resume_pair(
                listener,
                target_addr,
                &traffic,
                commands,
                proxy_control,
                &observed
            )),
            bounded(target_pair(
                listener_target,
                &traffic,
                Arc::clone(&observed),
                receive
            )),
        );
        Ok::<_, io::Error>((client, target))
    });
    let report = core.shutdown().map_err(failure);
    let records = control.drain_native_socks_sessions();
    let proxy = runtime.block_on(proxy.finish());
    let server = server.finish();
    drop(runtime);
    let client_summary = work.as_ref().ok().map(|(client, _)| {
        client.as_ref().map(|client| {
            (
                &client.a_session,
                &client.b_session,
                client.a_peer,
                client.b_peer,
                observation(&client.a_received),
                observation(&client.b_received),
                client.cut_at,
                client.resume_ready_at,
                client.sibling_progress_at,
                client.resume_released_at,
                client.a_closed_at,
                client.b_eof_at,
            )
        })
    });
    let target_summary = work.as_ref().ok().map(|(_, target)| {
        target
            .as_ref()
            .map(|(a, b)| (observation(a), observation(b)))
    });
    let proxy_summary = proxy.as_ref().map(|proxy| {
        (
            proxy.accepted,
            proxy.completed,
            proxy.interruptions,
            proxy.resumed_headers_held,
            &proxy.errors,
            &proxy.expected_disconnects,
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
                .collect::<Vec<_>>(),
        )
    });
    eprintln!(
        "CORE_SOCKS_RELIABLE_RESUME repeat={repeat} client={client_summary:?} target={target_summary:?} proxy={proxy_summary:?} core={report:?} records={records:?} server={server:?} work_error={:?} dials={} resolver_calls={}",
        work.as_ref().err().map(ToString::to_string),
        dials.load(Ordering::SeqCst),
        calls.load(Ordering::SeqCst)
    );
    let (client, target) = work?;
    let client = client?;
    let (target_a, target_b) = target?;
    let proxy = proxy?;
    let report = report?;
    let server = server?;
    core_helpers::assert_native_cleanup(&report)?;
    require(report.is_clean(), "Core Resume left a Core-level failure")?;
    require(
        target_a == traffic.a_upload
            && target_b == traffic.b_upload
            && client.a_received == traffic.a_download
            && client.b_received == traffic.b_download,
        "Core Resume changed exact original application bytes",
    )?;
    require(
        observed.connections.load(Ordering::SeqCst) == 2
            && dials.load(Ordering::SeqCst) == 2
            && calls.load(Ordering::SeqCst) == 0,
        "Core Resume redialled a logical target or entered DNS",
    )?;
    check_core_resume_wire(&proxy, &client, &traffic)?;
    require(
        records.len() == 2,
        "Core Resume lost a sibling's final record",
    )?;
    for (peer, upload, download) in [
        (client.a_peer, UPLOAD_PART, traffic.a_download.len()),
        (client.b_peer, 3 * UPLOAD_PART, traffic.b_download.len()),
    ] {
        let record = core_record(&records, peer)?;
        require(
            matches!(
                record.report.result,
                Ok(AsyncSocksSessionTermination::PacketClosed { .. })
            ) && record.report.close_error.is_none(),
            "Core Resume sibling did not finish through its packet Close contract",
        )?;
        let progress = record
            .report
            .payload_progress
            .ok_or_else(|| failure("Core Resume payload progress missing"))?;
        require(
            progress.submitted() == upload
                && progress.acknowledged() == upload
                && progress.uncertain() == 0
                && record.report.counters.downlink.committed_bytes == download as u64,
            "Core Resume damaged upload confirmation or downstream delivery boundaries",
        )?;
    }
    let native = report
        .native_socks()
        .ok_or_else(|| failure("Core Resume endpoint report missing"))?;
    let counters = native.endpoint_counters;
    require(
        counters.packet_attempts == 6
            && counters.packet_exact_acked == 6
            && counters.packet_retries == 0
            && counters.packet_unconfirmed == 0
            && counters.packet_failures == 0
            && counters.packet_active == 0,
        "downlink reconnect changed the original six Packet upload outcomes",
    )?;
    require(
        native
            .endpoint
            .is_some_and(|endpoint| endpoint.parent_pools_observed == 1),
        "Core sibling isolation was obtained by creating separate endpoint pools",
    )?;
    require(
        client.cut_at <= client.resume_ready_at
            && client.resume_ready_at <= client.sibling_progress_at
            && client.sibling_progress_at <= client.resume_released_at
            && client.resume_released_at <= client.a_closed_at
            && client.a_closed_at <= client.b_eof_at,
        "Core Resume/sibling gate timing order changed",
    )?;
    require(
        server.admitted == 2 && server.applications.len() == 2,
        "Core Resume did not use exactly two original default bridges",
    )?;
    for (identity, result) in server.applications {
        let termination = result.map_err(failure)?;
        require(
            termination == XhttpVlessApplicationTermination::EndOfStream
                || (identity == 0 && termination == XhttpVlessApplicationTermination::Cancelled),
            "Core Resume cancelled or failed the legal B sibling",
        )?;
    }
    let shutdown = server.shutdown.map_err(failure)?;
    let transport = shutdown.transport();
    let state = transport.snapshot();
    require(
        shutdown.live_sessions() == 0
            && state.live_connections() == 0
            && state.live_requests() == 0
            && state.live_workers() == 0
            && !transport.drain_timed_out(),
        "Core Resume retained default-server ownership",
    )?;
    drop(TcpListener::bind(listener)?);
    drop(TcpListener::bind(proxy_addr)?);
    drop(TcpListener::bind(server_addr)?);
    drop(TcpListener::bind(target_addr)?);
    Ok(())
}

#[test]
#[ignore = "real Native Core/SOCKS reliable Resume with one live sibling, original gates and seeds, three repetitions"]
fn core_socks_reliable_resume_preserves_delivered_offset_and_the_live_sibling() -> io::Result<()> {
    for repeat in 0..3 {
        run_core_resume(repeat)?;
    }
    Ok(())
}
