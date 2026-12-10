// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Draft child of `reliable_recovery`: both public halves Drop during real resume.

use super::*;

async fn owner_drop_targets(
    listener: tokio::net::TcpListener,
    traffic: &Traffic,
    observed: Arc<TargetObservation>,
    mut commands: async_mpsc::Receiver<ACommand>,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let (mut a, _) = listener.accept().await?;
    let (mut b, _) = listener.accept().await?;
    observed.connections.fetch_add(2, Ordering::SeqCst);
    let a_work = async {
        let mut bytes = vec![0; UPLOAD_PART];
        a.read_exact(&mut bytes).await?;
        observed.received.fetch_add(bytes.len(), Ordering::SeqCst);
        require(
            bytes == traffic.a_upload,
            "owner-drop target A upload identity changed",
        )?;
        for (command, part) in [
            (ACommand::Prefix, &traffic.a_download[..A_PREFIX]),
            (
                ACommand::Replay,
                &traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY],
            ),
        ] {
            require(
                commands.recv().await == Some(command),
                "owner-drop target A command order changed",
            )?;
            a.write_all(part).await?;
            a.flush().await?;
        }
        // The undisclosed replay is deliberately never application-ACKed.
        // Local session Drop must close this existing target, not redial it.
        let mut extra = [0; 1];
        require(
            a.read(&mut extra).await? == 0,
            "owner Drop replayed target A upload",
        )?;
        Ok::<_, io::Error>(bytes)
    };
    let b_work = async {
        let mut bytes = vec![0; 3 * UPLOAD_PART];
        for index in 0..3 {
            let range = index * UPLOAD_PART..(index + 1) * UPLOAD_PART;
            b.read_exact(&mut bytes[range.clone()]).await?;
            observed.received.fetch_add(UPLOAD_PART, Ordering::SeqCst);
            require(
                bytes[range.clone()] == traffic.b_upload[range],
                "owner-drop sibling upload changed",
            )?;
            b.write_all(&traffic.b_download[index * B_PART..(index + 1) * B_PART])
                .await?;
            b.flush().await?;
        }
        b.shutdown().await?;
        let mut extra = [0; 1];
        require(
            b.read(&mut extra).await? == 0,
            "owner Drop replayed sibling upload",
        )?;
        Ok::<_, io::Error>(bytes)
    };
    let (a_result, b_result) = tokio::join!(a_work, b_work);
    drop((a, b));
    let a_result = a_result?;
    let b_result = b_result?;
    require(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err(),
        "owner-drop recovery redialled a target",
    )?;
    Ok((a_result, b_result))
}

async fn wait_session_closed(session: &SessionShared) -> io::Result<()> {
    loop {
        let changed = session.close_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let outcome = session
            .close_result
            .lock()
            .unwrap()
            .as_ref()
            .map(|result| result.as_ref().copied().map_err(NativeIoFailure::error));
        if let Some(result) = outcome {
            result?;
            require(
                session.closed.load(Ordering::Acquire),
                "owner close result preceded its closed state",
            )?;
            let slot = session.read.lock().unwrap();
            require(
                !slot.busy && slot.state.is_none(),
                "closed owner retained a native reader",
            )?;
            return Ok(());
        }
        changed.await;
    }
}

fn native_live_connections(endpoint: &VlessXhttpH1AsyncClientEndpoint) -> usize {
    let pools = endpoint.inner.pools.lock().unwrap().active();
    pools
        .iter()
        .map(|pool| pool.snapshot().live_connections())
        .sum()
}

async fn wait_proxy_balance(
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    shared: &ReliableProxyShared,
    held_extra: usize,
) -> io::Result<usize> {
    // Only a bounded fixture observation loop. No product timer/retry input
    // or native pool state is modified. B stays idle during this observation.
    for check in 0..8_000 {
        let native = native_live_connections(endpoint);
        let proxy = {
            let report = shared.report.lock().unwrap();
            require(
                report.errors.is_empty(),
                "owner-drop proxy failed during quiescence",
            )?;
            require(
                report.completed <= report.accepted,
                "owner-drop proxy completion count exceeded admissions",
            )?;
            report.accepted - report.completed
        };
        if proxy == native + held_extra {
            return Ok(check);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    Err(failure(
        "owner-drop proxy did not retire its held physical response",
    ))
}

struct OwnerDropOutcome {
    a_session: String,
    b_session: String,
    a_prefix: Vec<u8>,
    b_received: Vec<u8>,
    a_progress: VlessPayloadProgress,
    b_progress: VlessPayloadProgress,
    b_packets: VlessXhttpH1AsyncPacketCounters,
    quiescence_checks: (usize, usize),
}

#[allow(clippy::too_many_lines, reason = "reconnect owner-drop client driver sequences uplink stall, owner drop, and observation assertions inline")]
async fn owner_drop_client(
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    target: SocketAddr,
    traffic: &Traffic,
    request: &CancellationToken,
    commands: async_mpsc::Sender<ACommand>,
    control: ReliableProxyControl,
) -> io::Result<OwnerDropOutcome> {
    let destination =
        weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port());
    let (reader_a, writer_a) = endpoint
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
    // This temporary diagnostic reference has no public read/write owner.
    // It is released immediately after observing the real owned retirement.
    let observer = Arc::clone(&reader_a.session);
    let mut reader_a = Some(reader_a);
    let mut writer_a = Some(writer_a);
    let expected_offset = (response_prefix_len()? + A_PREFIX) as u64;
    *control.shared.victim.lock().unwrap() = Some(Victim {
        session: a_session.clone(),
        offset: expected_offset,
        replay: traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY].to_vec(),
    });
    let work = async {
        single_actual_pool(endpoint)?;
        writer_a.as_mut().unwrap().write_all(&traffic.a_upload).await?;
        writer_b.write_all(&traffic.b_upload[..UPLOAD_PART]).await?;
        let mut b_received = vec![0;3*B_PART];
        read_exact_native(&mut reader_b,&mut b_received[..B_PART]).await?;
        commands.send(ACommand::Prefix).await.map_err(failure)?;
        let mut a_prefix = vec![0;A_PREFIX];
        read_exact_native(reader_a.as_mut().unwrap(),&mut a_prefix).await?;
        commands.send(ACommand::Replay).await.map_err(failure)?;
        control.held.await.map_err(failure)?;
        control.shared.cut.cancel();
        let mut undisclosed = vec![0;A_REPLAY];
        let mut recovering = Box::pin(read_exact_native(reader_a.as_mut().unwrap(),&mut undisclosed));
        tokio::select! {
            ready = control.resume_ready => ready.map_err(failure)?,
            result = &mut recovering => return Err(failure(format!("owner-drop recovery escaped its gate: {result:?}"))),
        }
        writer_b.write_all(&traffic.b_upload[UPLOAD_PART..2*UPLOAD_PART]).await?;
        read_exact_native(&mut reader_b,&mut b_received[B_PART..2*B_PART]).await?;
        drop(recovering);
        require(undisclosed.iter().all(|byte| *byte == 0), "held replacement delivered data before owner Drop")?;
        let a_progress = writer_a.as_ref().unwrap().progress();
        drop(reader_a.take());
        drop(writer_a.take());
        wait_session_closed(&observer).await?;
        drop(observer);
        single_actual_pool(endpoint)?;
        {
            let report = control.shared.report.lock().unwrap();
            require(report.gets.iter().any(|get| get.session == a_session && get.kind == GetKind::Close
                && get.ack == Some(expected_offset) && get.status == Some(200)), "owner Drop did not send its original bounded Close at the delivered offset")?;
        }
        // After all unrelated socket completions settle there is exactly one
        // proxy-only connection: the abandoned resume held at its head gate.
        let before = wait_proxy_balance(endpoint,&control.shared,1).await?;
        control.resume_release.send(()).map_err(|()| failure("late resume response gate disappeared"))?;
        let after = wait_proxy_balance(endpoint,&control.shared,0).await?;
        writer_b.write_all(&traffic.b_upload[2*UPLOAD_PART..]).await?;
        read_exact_native(&mut reader_b,&mut b_received[2*B_PART..]).await?;
        require(reader_b.read(&mut [0;1]).await? == 0, "B did not continue after the abandoned response finished late")?;
        Ok(OwnerDropOutcome { a_session,b_session,a_prefix,b_received,a_progress,b_progress:writer_b.progress(),
            b_packets:writer_b.packet_counters(),quiescence_checks:(before,after) })
    }.await;
    if work.is_err() {
        reader_b.abort();
        if let Some(reader) = &reader_a {
            reader.abort();
        }
    }
    if let Some(writer) = &mut writer_a {
        let _ = writer.close_write().await;
    }
    let b_close = writer_b.close_write().await;
    let outcome = work?;
    b_close?;
    Ok(outcome)
}

#[allow(clippy::too_many_lines, reason = "end-to-end reconnect owner-drop test coordinates target, mock proxy, owner drop, and cleanup assertions sequentially")]
fn run_reconnect_owner_drop(repeat: usize) -> io::Result<()> {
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
        let (send, receive) = async_mpsc::channel(2);
        let (client, target) = tokio::join!(
            bounded(owner_drop_client(
                &endpoint,
                target_address,
                &traffic,
                &request,
                send,
                control
            )),
            bounded(owner_drop_targets(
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
    eprintln!(
        "H1_NATIVE_RECONNECT_OWNER_DROP repeat={repeat} client={:?} target={:?} dials={} counters={counters:?} proxy={:?} endpoint={endpoint_report:?} driver={driver_report:?} server={server_report:?}",
        client.as_ref().map(|client| (
            &client.a_session,
            &client.b_session,
            observation(&client.a_prefix),
            observation(&client.b_received),
            client.a_progress,
            client.b_progress,
            client.b_packets,
            client.quiescence_checks
        )),
        target
            .as_ref()
            .map(|(a, b)| (observation(a), observation(b))),
        dials.load(Ordering::SeqCst),
        proxy.as_ref().map(|proxy| (
            proxy.accepted,
            proxy.completed,
            proxy.interruptions,
            proxy.resumed_headers_held,
            proxy
                .gets
                .iter()
                .map(|get| (&get.session, get.kind, get.ack, get.status))
                .collect::<Vec<_>>(),
            &proxy.expected_disconnects,
            &proxy.errors
        ))
    );
    let client = client?;
    let (target_a, target_b) = target?;
    let proxy = proxy?;
    let driver_report = driver_report?;
    let server_report = server_report?;
    require(
        client.a_prefix == traffic.a_download[..A_PREFIX]
            && client.b_received == traffic.b_download
            && target_a == traffic.a_upload
            && target_b == traffic.b_upload,
        "reconnect owner Drop changed delivered or target bytes",
    )?;
    require(
        dials.load(Ordering::SeqCst) == 2 && observed.connections.load(Ordering::SeqCst) == 2,
        "reconnect owner Drop redialled a target",
    )?;
    require(
        proxy.errors.is_empty()
            && proxy.accepted == proxy.completed
            && proxy.interruptions == 1
            && proxy.resumed_headers_held == 1,
        "reconnect owner Drop left proxy ownership or lost its real fault",
    )?;
    require(
        proxy
            .gets
            .iter()
            .filter(|get| get.session == client.a_session && get.kind == GetKind::Resume)
            .count()
            == 1
            && proxy
                .gets
                .iter()
                .all(|get| get.session != client.b_session || get.kind != GetKind::Resume),
        "late response restarted A or interrupted B",
    )?;
    require(
        client.a_progress.acknowledged() == UPLOAD_PART
            && client.a_progress.uncertain() == 0
            && client.b_progress.acknowledged() == 3 * UPLOAD_PART
            && client.b_progress.uncertain() == 0
            && client.b_packets.failed_operations == 0
            && client.b_packets.retries == 0,
        "downlink owner Drop damaged exact upload ownership",
    )?;
    require(
        counters.packet_attempts == 6
            && counters.packet_exact_acked == 6
            && counters.packet_retries == 0
            && counters.packet_failures == 0
            && counters.packet_unconfirmed == 0
            && counters.packet_active == 0,
        "reconnect owner Drop changed Packet terminal accounting",
    )?;
    require(
        endpoint_report.parent_pools_observed == 1
            && endpoint_report.connections_remaining == 0
            && endpoint_report.requests_remaining == 0
            && endpoint_report.sessions_remaining == 0
            && endpoint_report.close_errors == 0,
        "reconnect owner Drop escaped to a new pool or retained native owners",
    )?;
    require(
        driver_report.snapshot.worker_threads == 0
            && driver_report.snapshot.sessions == 0
            && driver_report.snapshot.tasks == 0
            && driver_report.snapshot.timer_subscriptions == 0
            && !driver_report.snapshot.timer_helper_alive
            && driver_report.snapshot.cleanup_panics == 0
            && driver_report.snapshot.tasks_started == driver_report.snapshot.tasks_finished,
        "reconnect owner Drop did not drain driver ownership",
    )?;
    require(
        server_report.admitted == 2 && server_report.applications.len() == 2,
        "reconnect owner Drop changed default app count",
    )?;
    for (identity, result) in server_report.applications {
        let termination = result.map_err(failure)?;
        require(
            termination == XhttpVlessApplicationTermination::EndOfStream
                || (identity == 0 && termination == XhttpVlessApplicationTermination::Cancelled),
            "reconnect owner Drop failed or cancelled sibling default bridge",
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
        "reconnect owner Drop left default server ownership",
    )?;
    drop(TcpListener::bind(proxy_address)?);
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(())
}

#[test]
fn native_reconnect_halves_drop_retires_pending_response_and_keeps_same_pool_sibling() {
    for repeat in 0..REPEATS {
        run_reconnect_owner_drop(repeat).unwrap();
    }
}
