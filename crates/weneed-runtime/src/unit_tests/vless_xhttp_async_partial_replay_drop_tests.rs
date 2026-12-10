// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Draft child of `reliable_recovery`: prove native partial replay consumption before read Drop.

use weneed_transport_core::downlink::DownlinkBodyGeneration;

use super::*;

type ReadSnapshot = (u64, Option<DownlinkBodyGeneration>, usize, usize);

#[derive(Clone, Default)]
struct PartialReport {
    accepted: usize,
    completed: usize,
    original_cut_eofs: usize,
    partials: usize,
    prefix: Vec<u8>,
    frame_payload: usize,
    payload_prefix: usize,
    expected_disconnects: Vec<String>,
    errors: Vec<String>,
}

struct PartialShared {
    base: Arc<ReliableProxyShared>,
    report: Mutex<PartialReport>,
    ready: Mutex<Option<oneshot::Sender<usize>>>,
    release: Mutex<Option<oneshot::Receiver<()>>>,
}

struct PartialControl {
    ready: oneshot::Receiver<usize>,
    release: oneshot::Sender<()>,
}

struct PartialRelay {
    stop: CancellationToken,
    task: Option<tokio::task::JoinHandle<PartialReport>>,
}

impl PartialRelay {
    fn start(
        listener: tokio::net::TcpListener,
        upstream: SocketAddr,
        base: Arc<ReliableProxyShared>,
    ) -> (Self, PartialControl) {
        let (ready_tx, ready) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        let shared = Arc::new(PartialShared {
            base,
            report: Mutex::new(PartialReport::default()),
            ready: Mutex::new(Some(ready_tx)),
            release: Mutex::new(Some(release_rx)),
        });
        let stop = CancellationToken::new();
        let task_stop = stop.clone();
        let task = tokio::spawn(async move {
            let mut jobs = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    () = task_stop.cancelled() => break,
                    Some(result) = jobs.join_next(), if !jobs.is_empty() => partial_completion(&shared, result),
                    accepted = listener.accept() => {
                        let (stream, _) = match accepted { Ok(value) => value, Err(error) => { shared.report.lock().unwrap().errors.push(error.to_string()); break; } };
                        {
                            let mut report = shared.report.lock().unwrap();
                            if report.accepted == MAX_PROXY_CONNECTIONS { report.errors.push("partial relay connection bound exceeded".to_owned()); break; }
                            report.accepted += 1;
                        }
                        let stop = task_stop.clone();
                        let shared = Arc::clone(&shared);
                        jobs.spawn(async move {
                            tokio::select! {
                                biased;
                                () = stop.cancelled() => Ok(()),
                                result = partial_connection(stream, upstream, shared) => result,
                            }
                        });
                    }
                }
            }
            task_stop.cancel();
            while let Some(result) = jobs.join_next().await {
                partial_completion(&shared, result);
            }
            shared.report.lock().unwrap().clone()
        });
        (
            Self {
                stop,
                task: Some(task),
            },
            PartialControl { ready, release },
        )
    }

    async fn finish(mut self) -> io::Result<PartialReport> {
        self.stop.cancel();
        let mut task = self
            .task
            .take()
            .ok_or_else(|| failure("partial relay already joined"))?;
        match tokio::time::timeout(BUDGET, &mut task).await {
            Ok(result) => result.map_err(failure),
            Err(error) => {
                task.abort();
                let _ = task.await;
                Err(failure(error))
            }
        }
    }
}

impl Drop for PartialRelay {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn partial_completion(
    shared: &PartialShared,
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

async fn partial_connection(
    stream: tokio::net::TcpStream,
    upstream: SocketAddr,
    shared: Arc<PartialShared>,
) -> io::Result<()> {
    let mut client = BufReader::new(stream);
    let mut server = BufReader::new(tokio::net::TcpStream::connect(upstream).await?);
    while let Some(wire) = raw_head(&mut client).await? {
        let H1HeadDecode::Complete { head, consumed } =
            decode_h1_request_head(&wire, H1CodecLimits::default()).map_err(failure)?
        else {
            return Err(failure("partial relay request did not decode"));
        };
        require(
            consumed == wire.len(),
            "partial relay request had trailing bytes",
        )?;
        let length = match head.framing() {
            H1BodyFraming::None => 0,
            H1BodyFraming::ContentLength(length) => length,
            _ => return Err(failure("unexpected partial relay request framing")),
        };
        require(
            length <= 131_072,
            "partial relay request exceeded fixture cap",
        )?;
        let mut payload = vec![0; length];
        client.read_exact(&mut payload).await?;
        let get = if head.method() == "GET" {
            Some(parse_get(&head)?)
        } else {
            None
        };
        server.get_mut().write_all(&wire).await?;
        server.get_mut().write_all(&payload).await?;
        server.get_mut().flush().await?;
        let response_wire = raw_head(&mut server)
            .await?
            .ok_or_else(|| failure("partial relay response head missing"))?;
        let H1HeadDecode::Complete {
            head: response,
            consumed,
        } = decode_h1_response_head(&response_wire, head.method(), H1CodecLimits::default())
            .map_err(failure)?
        else {
            return Err(failure("partial relay response did not decode"));
        };
        require(
            consumed == response_wire.len(),
            "partial relay response head had trailing bytes",
        )?;
        client.get_mut().write_all(&response_wire).await?;
        client.get_mut().flush().await?;
        let victim = shared.base.victim.lock().unwrap().clone();
        let selected = get.as_ref().is_some_and(|(session, kind, _)| {
            *kind == GetKind::Resume
                && victim
                    .as_ref()
                    .is_some_and(|victim| victim.session == *session)
        });
        let result = if selected {
            require(
                response.status() == 200 && response.framing() == H1BodyFraming::Chunked,
                "partial replay response was not a real successful chunked body",
            )?;
            partial_replay_body(&mut server, client.get_mut(), &shared).await
        } else {
            proxy_response_body(&mut server, client.get_mut(), response.framing()).await
        };
        let keep_alive = match result {
            Ok(keep_alive) => keep_alive,
            Err(error)
                if expected_original_cut(&error)
                    && get.as_ref().is_some_and(|(session, kind, _)| {
                        *kind == GetKind::Initial
                            && shared
                                .base
                                .victim
                                .lock()
                                .unwrap()
                                .as_ref()
                                .is_some_and(|victim| victim.session == *session)
                    })
                    && shared.base.cut.is_cancelled() =>
            {
                // The underlying fixture deliberately terminated precisely
                // this original GET before HTTP chunk completion.
                shared.report.lock().unwrap().original_cut_eofs += 1;
                eprintln!("H1_NATIVE_PARTIAL_REPLAY_ORIGINAL_CUT {error}");
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if !keep_alive || !head.keep_alive() || !response.keep_alive() {
            return Ok(());
        }
    }
    Ok(())
}

fn expected_original_cut(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    ) || error.to_string() == "proxy framed response ended early"
}

async fn encoded_chunk(target: &mut tokio::net::TcpStream, bytes: &[u8]) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    require(
        bytes.len() <= H1CodecLimits::default().max_body_bytes(),
        "partial relay chunk exceeded production decoder cap",
    )?;
    target
        .write_all(format!("{:x}\r\n", bytes.len()).as_bytes())
        .await?;
    target.write_all(bytes).await?;
    target.write_all(b"\r\n").await?;
    target.flush().await
}

async fn partial_replay_body(
    source: &mut BufReader<tokio::net::TcpStream>,
    target: &mut tokio::net::TcpStream,
    shared: &PartialShared,
) -> io::Result<bool> {
    let mut chunks = H1ChunkDecoder::new_streaming(H1CodecLimits::default());
    let mut detector = DownlinkFrameDecoder::new();
    let mut decoded = Vec::new();
    let mut protocol = Vec::new();
    let mut parsed = 0;
    let mut delivered_partial = false;
    while !chunks.is_complete() {
        let available = source.fill_buf().await?;
        require(
            !available.is_empty(),
            "partial replay upstream ended before chunk completion",
        )?;
        let progress = chunks.decode(available, &mut decoded).map_err(failure)?;
        require(
            progress.consumed() > 0,
            "partial relay chunk decoder did not progress",
        )?;
        source.consume(progress.consumed());
        if delivered_partial {
            encoded_chunk(target, &decoded).await?;
            decoded.clear();
            continue;
        }
        require(
            protocol.len() + decoded.len() <= RAW_FRAME_BOUND,
            "partial replay detector exceeded bound",
        )?;
        protocol.extend_from_slice(&decoded);
        decoded.clear();
        let mut cut = None;
        while parsed < protocol.len() {
            let progress = detector.push(&protocol[parsed..]).map_err(failure)?;
            require(
                progress.consumed() > 0,
                "partial replay detector did not progress",
            )?;
            parsed += progress.consumed();
            if let Some(frame) = progress.into_frame()
                && frame.kind() == DownlinkFrameType::Data
            {
                let victim = shared
                    .base
                    .victim
                    .lock()
                    .unwrap()
                    .clone()
                    .ok_or_else(|| failure("partial victim identity missing"))?;
                require(
                    frame.value() == victim.offset && !frame.payload().is_empty(),
                    "partial relay did not identify the first retained replay Data frame",
                )?;
                let payload_prefix = frame.payload().len().saturating_sub(1).min(5);
                // This locates the payload inside the original wire,
                // without re-encoding or changing the reliable frame.
                let end = parsed - frame.payload().len() + payload_prefix;
                cut = Some((end, frame.payload().len(), payload_prefix));
                break;
            }
        }
        if let Some((end, frame_payload, payload_prefix)) = cut {
            require(
                end < parsed,
                "partial relay accidentally sent a complete Data frame",
            )?;
            encoded_chunk(target, &protocol[..end]).await?;
            {
                let mut report = shared.report.lock().unwrap();
                report.partials += 1;
                report.prefix = protocol[..end].to_vec();
                report.frame_payload = frame_payload;
                report.payload_prefix = payload_prefix;
            }
            let ready = shared
                .ready
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| failure("partial event was emitted twice"))?;
            let release = shared
                .release
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| failure("partial release was consumed"))?;
            ready
                .send(end)
                .map_err(|_| failure("partial observer disappeared"))?;
            release.await.map_err(failure)?;
            encoded_chunk(target, &protocol[end..]).await?;
            protocol.clear();
            delivered_partial = true;
        }
    }
    require(
        delivered_partial && chunks.trailers().is_empty(),
        "partial relay missed Data or encountered unsupported fixture trailers",
    )?;
    target.write_all(b"0\r\n\r\n").await?;
    target.flush().await?;
    Ok(true)
}

async fn restored_snapshot(session: &SessionShared) -> io::Result<ReadSnapshot> {
    loop {
        let changed = session.read_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let snapshot = {
            let slot = session.read.lock().unwrap();
            require(
                slot.error.is_none(),
                "owned reader reported an error while restoring partial replay",
            )?;
            if slot.busy {
                None
            } else {
                Some(
                    slot.state
                        .as_ref()
                        .ok_or_else(|| failure("partial replay reader was retired"))?
                        .reader
                        .test_read_snapshot(),
                )
            }
        };
        if let Some(snapshot) = snapshot {
            return Ok(snapshot);
        }
        changed.await;
    }
}

async fn partial_target(
    listener: tokio::net::TcpListener,
    traffic: &Traffic,
    mut commands: async_mpsc::Receiver<ACommand>,
) -> io::Result<Vec<u8>> {
    let (mut target, _) = listener.accept().await?;
    let mut uploaded = vec![0; UPLOAD_PART];
    target.read_exact(&mut uploaded).await?;
    for (command, bytes) in [
        (ACommand::Prefix, &traffic.a_download[..A_PREFIX]),
        (
            ACommand::Replay,
            &traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY],
        ),
        (ACommand::Tail, &traffic.a_download[A_PREFIX + A_REPLAY..]),
    ] {
        require(
            commands.recv().await == Some(command),
            "partial target command order changed",
        )?;
        target.write_all(bytes).await?;
        target.flush().await?;
    }
    let mut extra = [0; 1];
    require(
        target.read(&mut extra).await? == 0,
        "partial replay redelivered upload to target",
    )?;
    drop(target);
    require(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err(),
        "partial replay redialled the target",
    )?;
    Ok(uploaded)
}

struct PartialClientOutcome {
    session: String,
    received: Vec<u8>,
    before: ReadSnapshot,
    after_drop: ReadSnapshot,
    prefix_bytes: usize,
    progress: VlessPayloadProgress,
}

#[allow(clippy::too_many_arguments, reason = "test helper threads explicit partial-replay barriers, endpoint handles, and observation channels")]
async fn partial_client(
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    target: SocketAddr,
    traffic: &Traffic,
    request: &CancellationToken,
    commands: async_mpsc::Sender<ACommand>,
    base: ReliableProxyControl,
    partial: PartialControl,
) -> io::Result<PartialClientOutcome> {
    let destination =
        weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port());
    let (mut reader, mut writer) = endpoint
        .establish(&destination, Instant::now() + BUDGET, request)
        .await
        .map_err(failure)?
        .into_parts();
    let session = writer.session_id().to_owned();
    let session_state = Arc::clone(&reader.session);
    let expected_offset = (response_prefix_len()? + A_PREFIX) as u64;
    *base.shared.victim.lock().unwrap() = Some(Victim {
        session: session.clone(),
        offset: expected_offset,
        replay: traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY].to_vec(),
    });
    let work = async {
        writer.write_all(&traffic.a_upload).await?;
        commands.send(ACommand::Prefix).await.map_err(failure)?;
        let mut received = vec![0;traffic.a_download.len()];
        read_exact_native(&mut reader, &mut received[..A_PREFIX]).await?;
        let before = restored_snapshot(&session_state).await?;
        require(before.0 == expected_offset, "completed native prefix ACK is wrong")?;
        commands.send(ACommand::Replay).await.map_err(failure)?;
        base.held.await.map_err(failure)?;
        base.shared.cut.cancel();
        let mut recovering = Box::pin(read_exact_native(&mut reader, &mut received[A_PREFIX..A_PREFIX+A_REPLAY]));
        tokio::select! {
            ready = base.resume_ready => ready.map_err(failure)?,
            result = &mut recovering => return Err(failure(format!("recovery bypassed gated response: {result:?}"))),
        }
        base.resume_release.send(()).map_err(|()| failure("base resume gate disappeared"))?;
        let prefix_bytes = tokio::select! {
            ready = partial.ready => ready.map_err(failure)?,
            result = &mut recovering => return Err(failure(format!("partial replay completed a whole frame: {result:?}"))),
        };
        // Fixed, predeclared intervention window; actual native consumption
        // is required by the snapshot below, never inferred from this delay.
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(recovering);
        let after_drop = restored_snapshot(&session_state).await?;
        require(after_drop.0 == expected_offset && after_drop.1.is_some() && after_drop.1 != before.1
            && after_drop.2 == prefix_bytes && after_drop.3 == 0,
            "cancel phase was not an actually consumed, unparsed-buffer-empty partial replay in the new native generation")?;
        require(received[A_PREFIX..A_PREFIX+A_REPLAY].iter().all(|byte| *byte == 0), "partial replay was delivered before the cancelled read completed")?;
        partial.release.send(()).map_err(|()| failure("partial remainder gate disappeared"))?;
        read_exact_native(&mut reader, &mut received[A_PREFIX..A_PREFIX+A_REPLAY]).await?;
        commands.send(ACommand::Tail).await.map_err(failure)?;
        read_exact_native(&mut reader, &mut received[A_PREFIX+A_REPLAY..]).await?;
        Ok(PartialClientOutcome { session, received, before, after_drop, prefix_bytes, progress: writer.progress() })
    }.await;
    if work.is_err() {
        reader.abort();
    }
    let closed = writer.close_write().await;
    let outcome = work?;
    closed?;
    Ok(outcome)
}

#[allow(clippy::too_many_lines, reason = "end-to-end partial-replay drop test executes target, proxy fault, client drop, and cleanup checks sequentially")]
fn run_partial_replay_drop(repeat: usize) -> io::Result<()> {
    let target_listener = TcpListener::bind("127.0.0.1:0")?;
    target_listener.set_nonblocking(true)?;
    let target_address = target_listener.local_addr()?;
    let base_listener = TcpListener::bind("127.0.0.1:0")?;
    base_listener.set_nonblocking(true)?;
    let base_address = base_listener.local_addr()?;
    let client_listener = TcpListener::bind("127.0.0.1:0")?;
    client_listener.set_nonblocking(true)?;
    let client_address = client_listener.local_addr()?;
    let server = DefaultServer::new(target_address)?;
    let server_address = server.address;
    let dials = Arc::clone(&server.dials);
    let traffic = Traffic::new(repeat);
    let mut driver = VlessXhttpH1AsyncDriver::new(4)?;
    let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &outbound(client_address),
        PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
        ),
        client_policy(),
    )
    .map_err(failure)?
    .spawn_async(&driver, client_address)
    .map_err(failure)?;
    let request = CancellationToken::new();
    let (client, target, endpoint_report, base_report, partial_report) =
        driver.block_on(async {
            let target_listener = tokio::net::TcpListener::from_std(target_listener)?;
            let base_listener = tokio::net::TcpListener::from_std(base_listener)?;
            let client_listener = tokio::net::TcpListener::from_std(client_listener)?;
            let (base_proxy, base) = ReliableProxy::start(base_listener, server_address);
            let (partial_proxy, partial) =
                PartialRelay::start(client_listener, base_address, Arc::clone(&base.shared));
            let (send, receive) = async_mpsc::channel(3);
            let (client, target) = tokio::join!(
                bounded(partial_client(
                    &endpoint,
                    target_address,
                    &traffic,
                    &request,
                    send,
                    base,
                    partial
                )),
                bounded(partial_target(target_listener, &traffic, receive)),
            );
            if client.is_err() || target.is_err() {
                request.cancel();
            }
            let endpoint_report = endpoint.shutdown().await;
            let partial_report = partial_proxy.finish().await;
            let base_report = base_proxy.finish().await;
            Ok::<_, io::Error>((client, target, endpoint_report, base_report, partial_report))
        })?;
    let counters = endpoint.counters();
    drop(endpoint);
    let driver_report = driver.shutdown();
    let server_report = server.finish();
    eprintln!(
        "H1_NATIVE_PARTIAL_REPLAY_DROP repeat={repeat} client={:?} target={:?} dials={} counters={counters:?} base={:?} partial={:?} endpoint={endpoint_report:?} driver={driver_report:?} server={server_report:?}",
        client.as_ref().map(|client| (
            observation(&client.received),
            client.before,
            client.after_drop,
            client.prefix_bytes,
            client.progress
        )),
        target.as_ref().map(|bytes| observation(bytes)),
        dials.load(Ordering::SeqCst),
        base_report.as_ref().map(|base| (
            base.accepted,
            base.completed,
            base.interruptions,
            base.resumed_headers_held,
            &base.errors
        )),
        partial_report.as_ref().map(|partial| (
            partial.accepted,
            partial.completed,
            partial.original_cut_eofs,
            partial.partials,
            observation(&partial.prefix),
            partial.frame_payload,
            partial.payload_prefix,
            &partial.expected_disconnects,
            &partial.errors
        ))
    );
    let client = client?;
    let target = target?;
    let base = base_report?;
    let partial = partial_report?;
    let driver_report = driver_report?;
    let server_report = server_report?;
    require(
        client.received == traffic.a_download
            && target == traffic.a_upload
            && dials.load(Ordering::SeqCst) == 1,
        "partial replay lost/duplicated bytes or redialled the target",
    )?;
    require(
        partial.partials == 1
            && partial.original_cut_eofs == 1
            && partial.payload_prefix < partial.frame_payload
            && partial.prefix.len() == client.prefix_bytes
            && partial.accepted == partial.completed
            && partial.errors.is_empty(),
        "partial replay phase/relay accounting was not exact",
    )?;
    require(
        base.accepted == base.completed
            && base.errors.is_empty()
            && base.interruptions == 1
            && base.resumed_headers_held == 1,
        "base recovery fixture did not close",
    )?;
    let resume = base
        .gets
        .iter()
        .filter(|get| get.session == client.session && get.kind == GetKind::Resume)
        .collect::<Vec<_>>();
    let offset = (response_prefix_len()? + A_PREFIX) as u64;
    require(
        resume.len() == 1
            && resume[0].ack == Some(offset)
            && replay_bytes(resume[0], offset, A_REPLAY)?
                == traffic.a_download[A_PREFIX..A_PREFIX + A_REPLAY],
        "partial read Drop restarted or changed the original replay operation",
    )?;
    require(
        counters.packet_attempts == 2
            && counters.packet_exact_acked == 2
            && counters.packet_retries == 0
            && counters.packet_failures == 0
            && counters.packet_active == 0
            && counters.packet_unconfirmed == 0,
        "partial downlink read changed Packet outcomes",
    )?;
    require(
        endpoint_report.parent_pools_observed == 1
            && endpoint_report.connections_remaining == 0
            && endpoint_report.requests_remaining == 0
            && endpoint_report.sessions_remaining == 0
            && endpoint_report.close_errors == 0,
        "partial replay retained native ownership",
    )?;
    require(
        driver_report.snapshot.worker_threads == 0
            && driver_report.snapshot.sessions == 0
            && driver_report.snapshot.tasks == 0
            && driver_report.snapshot.timer_subscriptions == 0
            && !driver_report.snapshot.timer_helper_alive
            && driver_report.snapshot.cleanup_panics == 0
            && driver_report.snapshot.tasks_started == driver_report.snapshot.tasks_finished,
        "partial replay retained driver ownership",
    )?;
    let termination = server_report.application.map_err(failure)?;
    require(
        matches!(
            termination,
            XhttpVlessApplicationTermination::EndOfStream
                | XhttpVlessApplicationTermination::Cancelled
        ),
        "partial replay default application failed",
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
        "partial replay default server retained ownership",
    )?;
    drop(TcpListener::bind(client_address)?);
    drop(TcpListener::bind(base_address)?);
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(())
}

#[test]
fn native_partial_replay_consumed_before_read_drop_keeps_decoder_and_ack_offset() {
    for repeat in 0..REPEATS {
        run_partial_replay_drop(repeat).unwrap();
    }
}
