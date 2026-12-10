// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Draft child of the real reliable-recovery fixture: public read-wait Drop.

use super::*;

struct DroppedWaitOutcome {
    pair: PairOutcome,
    dropped_waits: usize,
}

#[allow(clippy::too_many_lines, reason = "recovery-drop client helper sequences reconnect wait, owner drop, and post-drop assertions inline")]
async fn client_with_dropped_recovery_wait(
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    target: SocketAddr,
    traffic: &Traffic,
    request: &CancellationToken,
    commands: async_mpsc::Sender<ACommand>,
    control: ReliableProxyControl,
) -> io::Result<DroppedWaitOutcome> {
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
    *control.shared.victim.lock().unwrap() = Some(Victim {
        session: a_session.clone(),
        offset: (response_prefix_len()? + A_PREFIX) as u64,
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
        commands.send(ACommand::Replay).await.map_err(failure)?;
        control.held.await.map_err(failure)?;
        control.shared.cut.cancel();
        let mut recovering = Box::pin(read_exact_native(&mut reader_a, &mut a_received[A_PREFIX..A_PREFIX + A_REPLAY]));
        tokio::select! {
            ready = control.resume_ready => ready.map_err(failure)?,
            result = &mut recovering => return Err(failure(format!("gated recovery completed before wait Drop: {result:?}"))),
        }
        // The original replacement GET already received a real response at
        // the proxy; only its delivery is gated. Cancel the public wait,
        // not the session, and then also cancel one subsequent wait.
        drop(recovering);
        require(a_received[A_PREFIX..A_PREFIX + A_REPLAY].iter().all(|byte| *byte == 0),
            "gated cancelled read modified caller output")?;
        drop_pending_read(&mut reader_a).await?;
        writer_b.write_all(&traffic.b_upload[UPLOAD_PART..2 * UPLOAD_PART]).await?;
        read_exact_native(&mut reader_b, &mut b_received[B_PART..2 * B_PART]).await?;
        let pool_during = single_actual_pool(endpoint)?;
        control.resume_release.send(()).map_err(|()| failure("retained reconnect response disappeared"))?;
        read_exact_native(&mut reader_a, &mut a_received[A_PREFIX..A_PREFIX + A_REPLAY]).await?;
        commands.send(ACommand::Tail).await.map_err(failure)?;
        read_exact_native(&mut reader_a, &mut a_received[A_PREFIX + A_REPLAY..]).await?;
        reader_a.abort();
        writer_a.close_write().await?;
        let pool_after_cancel = single_actual_pool(endpoint)?;
        writer_b.write_all(&traffic.b_upload[2 * UPLOAD_PART..]).await?;
        read_exact_native(&mut reader_b, &mut b_received[2 * B_PART..]).await?;
        require(reader_b.read(&mut [0;1]).await? == 0, "sibling ended incorrectly after recovery read-wait Drop")?;
        Ok(DroppedWaitOutcome {
            pair: PairOutcome {
                a_session, b_session, a_received, b_received,
                a_progress: writer_a.progress(), b_progress: writer_b.progress(), b_packets: writer_b.packet_counters(),
                pool_before, pool_during, pool_after_cancel,
            },
            dropped_waits: 2,
        })
    }.await;
    if work.is_err() {
        reader_a.abort();
        reader_b.abort();
    }
    let (a_close, b_close) = tokio::join!(writer_a.close_write(), writer_b.close_write());
    let result = work?;
    a_close?;
    b_close?;
    Ok(result)
}

#[allow(clippy::too_many_lines, reason = "end-to-end dropped recovery-wait test verifies target, proxy fault, drop, and resource cleanup sequentially")]
fn run_dropped_recovery_wait(repeat: usize) -> io::Result<()> {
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
            bounded(client_with_dropped_recovery_wait(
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
    eprintln!(
        "H1_NATIVE_RECONNECT_WAIT_DROP repeat={repeat} client={:?} target={:?} dials={} counters={counters:?} proxy={:?} endpoint={endpoint_report:?} driver={driver_report:?} server={server_report:?}",
        client.as_ref().map(|outcome| (
            outcome.dropped_waits,
            observation(&outcome.pair.a_received),
            observation(&outcome.pair.b_received),
            outcome.pair.a_progress,
            outcome.pair.b_progress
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
                .map(|get| (get.connection, &get.session, get.kind, get.ack, get.status))
                .collect::<Vec<_>>(),
            &proxy.errors
        )),
    );
    let outcome = client?;
    let pair = outcome.pair;
    let (target_a, target_b) = target?;
    let proxy = proxy?;
    let driver_report = driver_report?;
    let server_report = server_report?;
    require(
        outcome.dropped_waits == 2
            && pair.a_received == traffic.a_download
            && pair.b_received == traffic.b_download,
        "cancelled recovery waits lost or duplicated application data",
    )?;
    require(
        target_a == traffic.a_upload
            && target_b == traffic.b_upload
            && dials.load(Ordering::SeqCst) == 2
            && observed.connections.load(Ordering::SeqCst) == 2,
        "cancelled recovery wait replaced a target or replayed upload",
    )?;
    let resume = proxy
        .gets
        .iter()
        .filter(|get| get.session == pair.a_session && get.kind == GetKind::Resume)
        .collect::<Vec<_>>();
    let initial = proxy
        .gets
        .iter()
        .filter(|get| get.session == pair.a_session && get.kind == GetKind::Initial)
        .collect::<Vec<_>>();
    let expected_offset = (response_prefix_len()? + A_PREFIX) as u64;
    require(
        resume.len() == 1
            && initial.len() == 1
            && resume[0].connection != initial[0].connection
            && resume[0].ack == Some(expected_offset),
        "read-wait Drop restarted the original reconnect operation or changed its ACK",
    )?;
    require(
        replay_bytes(resume[0], expected_offset, A_REPLAY)?
            == traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY],
        "retained reconnect did not deliver its original wire replay",
    )?;
    require(
        proxy
            .gets
            .iter()
            .all(|get| get.session != pair.b_session || get.kind != GetKind::Resume),
        "cancelled A wait forced B recovery",
    )?;
    require(
        proxy.errors.is_empty()
            && proxy.accepted == proxy.completed
            && proxy.interruptions == 1
            && proxy.resumed_headers_held == 1,
        "recovery wait-drop fixture owners or fault counts diverged",
    )?;
    require(
        pair.pool_before == 1
            && pair.pool_during == 1
            && pair.pool_after_cancel == 1
            && endpoint_report.parent_pools_observed == 1,
        "recovery wait Drop escaped to a different physical pool",
    )?;
    require(
        pair.a_progress.acknowledged() == UPLOAD_PART
            && pair.b_progress.acknowledged() == 3 * UPLOAD_PART
            && pair.a_progress.uncertain() == 0
            && pair.b_progress.uncertain() == 0
            && pair.b_packets.failed_operations == 0
            && pair.b_packets.retries == 0,
        "cancelled read wait affected upload ownership",
    )?;
    require(
        counters.packet_attempts == 6
            && counters.packet_exact_acked == 6
            && counters.packet_retries == 0
            && counters.packet_failures == 0
            && counters.packet_unconfirmed == 0
            && counters.packet_active == 0,
        "cancelled read wait changed Packet accounting",
    )?;
    require(
        endpoint_report.sessions_remaining == 0
            && endpoint_report.connections_remaining == 0
            && endpoint_report.requests_remaining == 0
            && endpoint_report.close_errors == 0,
        "cancelled read wait left native endpoint ownership",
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
        "cancelled read wait left native driver ownership",
    )?;
    require(
        server_report.admitted == 2 && server_report.applications.len() == 2,
        "default bridge admission count changed",
    )?;
    for (identity, result) in server_report.applications {
        let termination = result.map_err(failure)?;
        require(
            termination == XhttpVlessApplicationTermination::EndOfStream
                || (identity == 0 && termination == XhttpVlessApplicationTermination::Cancelled),
            "cancelled read wait failed the default bridge or sibling",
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
        "default wait-drop server ownership remains",
    )?;
    drop(TcpListener::bind(proxy_address)?);
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(())
}

#[test]
fn native_reconnect_read_wait_drop_reuses_pending_get_and_preserves_same_pool_sibling() {
    for repeat in 0..REPEATS {
        run_dropped_recovery_wait(repeat).unwrap();
    }
}
