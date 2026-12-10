// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! New `CoreHost`/SOCKS evidence; old direct-endpoint cases retain their identity.

use super::*;
use weneed_runtime::CoreSocksExecutionMode;

#[derive(Clone, Copy, Debug)]
enum Order {
    UploadFirst,
    BannerFirst,
    Pipeline,
}

impl Order {
    const fn label(self) -> &'static str {
        match self {
            Self::UploadFirst => "upload-first",
            Self::BannerFirst => "banner-first",
            Self::Pipeline => "combined-pipeline",
        }
    }
}

#[test]
#[ignore = "new CoreHost/SOCKS entry; requires the three hash-pinned local Go peers"]
fn core_socks_go_plain_packet_and_same_port_fallback() {
    for peer in [PeerKind::Official, PeerKind::V9d, PeerKind::FinalV27] {
        for order in [Order::UploadFirst, Order::BannerFirst, Order::Pipeline] {
            for repeat in 0..3 {
                run_pair(peer, order, repeat).unwrap_or_else(|error| {
                    panic!(
                        "Core SOCKS {} {} repeat {repeat}: {error}",
                        peer.label(),
                        order.label()
                    );
                });
            }
        }
    }
}

#[test]
#[ignore = "bounded Sync EOF/prefix impact; three fixed Go peers, three actual same-port pairs each"]
fn core_socks_go_pipeline_and_same_port_fallback_impact() {
    for peer in [PeerKind::Official, PeerKind::V9d, PeerKind::FinalV27] {
        for repeat in 0..3 {
            run_pair(peer, Order::Pipeline, repeat).unwrap_or_else(|error| {
                panic!(
                    "Core SOCKS pipeline impact {} repeat {repeat}: {error}",
                    peer.label()
                );
            });
        }
    }
}

fn peer_for_pair(peer: PeerKind, order: Order, repeat: usize) -> Result<H1ProcessPeer, String> {
    let binary = peer_binary(peer)?;
    let case_dir = interop_root().join("core-socks-go").join(format!(
        "{}-{}-{repeat}",
        peer.label(),
        order.label()
    ));
    fs::create_dir(&case_dir).map_err(|error| {
        format!(
            "fresh Core SOCKS peer directory {}: {error}",
            case_dir.display()
        )
    })?;
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
    let server_addr = reservation.local_addr().map_err(display_error)?;
    let config = h1_go_server_json(H1InteropSecurity::Plain, false, server_addr, None);
    let config_path = case_dir.join("server.json");
    fs::write(&config_path, &config).map_err(display_error)?;
    run_xray_config_preflight(&binary, &config_path, &case_dir, peer)?;
    drop(reservation);
    let mut server = ManagedXray::spawn(
        &binary,
        &config_path,
        case_dir.join("server.log"),
        case_dir.join("server-process.txt"),
        false,
    )?;
    wait_for_server_ready(server_addr, &mut server)?;
    Ok(H1ProcessPeer {
        server_addr,
        config_redacted_sha256: redacted_config_sha256(&config),
        server,
        observation: None,
    })
}

fn core_config(socks: SocketAddr, server: SocketAddr) -> String {
    format!(
        r#"{{
        "inbounds":[{{"protocol":"socks","tag":"core-socks-go","listen":"{}","port":{},"settings":{{"auth":"noauth","udp":false}}}}],
        "outbounds":[{{"protocol":"vless","tag":"h1-core-go","settings":{{"address":"{}","port":{},"id":"{VLESS_UUID}","encryption":"none"}},
          "streamSettings":{{"network":"xhttp","security":"none","xhttpSettings":{{"host":"{SERVER_NAME}","path":"/xhttp/","mode":"packet-up","headers":{{"User-Agent":"curl"}},"xPaddingBytes":100,"uplinkDataPlacement":"body","scMaxEachPostBytes":4096,"scMaxBufferedPosts":8,"xmux":{{"maxConnections":{H1_XMUX_CONNECTIONS},"hMaxRequestTimes":20}}}}}}}}]}}"#,
        socks.ip(),
        socks.port(),
        server.ip(),
        server.port()
    )
}

fn native_core_policy() -> CoreHostPolicy {
    let base = core_policy();
    CoreHostPolicy::new(1, base.listener(), POLL, POLL, Duration::from_secs(25)).unwrap()
}

fn target_for_order(order: Order) -> Result<H1TargetFixture, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
    let address = listener.local_addr().map_err(display_error)?;
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    let worker = thread::Builder::new()
        .name("core-socks-go-target".to_owned())
        .spawn(move || {
            let mut socket = accept_with_deadline(&listener, PROCESS_START_TIMEOUT, &worker_stop)
                .map_err(display_error)?;
            set_socket_timeouts(&socket)?;
            if matches!(order, Order::BannerFirst) {
                socket.write_all(H1_INTEROP_READY).map_err(display_error)?;
            }
            let mut upload = vec![0; H1_INTEROP_UPLINK.len()];
            socket.read_exact(&mut upload).map_err(display_error)?;
            if upload != H1_INTEROP_UPLINK {
                return Err("Core SOCKS Go target upload mismatch".to_owned());
            }
            if !matches!(order, Order::BannerFirst) {
                socket.write_all(H1_INTEROP_READY).map_err(display_error)?;
            }
            socket
                .write_all(H1_INTEROP_DOWNLINK)
                .map_err(display_error)?;
            socket.flush().map_err(display_error)?;
            // Keep the target open until SOCKS uplink EOF triggers the established
            // packet-up full Close. This is not an independent upload-FIN test.
            let mut extra = [0; 1];
            if socket.read(&mut extra).map_err(display_error)? != 0 {
                return Err("Core SOCKS Go target received duplicate/trailing upload".to_owned());
            }
            Ok(())
        })
        .map_err(display_error)?;
    Ok(H1TargetFixture {
        address,
        stop,
        worker: Some(worker),
    })
}

fn socks_exchange_order(
    socks: SocketAddr,
    target: SocketAddr,
    order: Order,
) -> Result<SocketAddr, String> {
    let mut socket = TcpStream::connect(socks).map_err(display_error)?;
    set_socket_timeouts(&socket)?;
    let peer = socket.local_addr().map_err(display_error)?;
    let mut request = socks_connect_request(target);
    if matches!(order, Order::Pipeline) {
        request.extend_from_slice(H1_INTEROP_UPLINK);
    }
    socket.write_all(&request).map_err(display_error)?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).map_err(display_error)?;
    if method != [5, 0] {
        return Err(format!("Core SOCKS method {method:?}"));
    }
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).map_err(display_error)?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err(format!("Core SOCKS CONNECT {reply:?}"));
    }
    let mut ready = vec![0; H1_INTEROP_READY.len()];
    if matches!(order, Order::BannerFirst) {
        socket.read_exact(&mut ready).map_err(display_error)?;
    }
    if !matches!(order, Order::Pipeline) {
        socket.write_all(H1_INTEROP_UPLINK).map_err(display_error)?;
    }
    if !matches!(order, Order::BannerFirst) {
        socket.read_exact(&mut ready).map_err(display_error)?;
    }
    if ready != H1_INTEROP_READY {
        return Err("Core SOCKS Go banner mismatch".to_owned());
    }
    let mut download = vec![0; H1_INTEROP_DOWNLINK.len()];
    socket.read_exact(&mut download).map_err(display_error)?;
    if download != H1_INTEROP_DOWNLINK {
        return Err("Core SOCKS Go downlink mismatch".to_owned());
    }
    socket.shutdown(Shutdown::Write).map_err(display_error)?;
    let mut trailing = Vec::new();
    socket.read_to_end(&mut trailing).map_err(display_error)?;
    if !trailing.is_empty() {
        return Err("Core SOCKS Go trailing downlink or second CONNECT reply".to_owned());
    }
    Ok(peer)
}

#[allow(
    clippy::too_many_lines,
    reason = "One explicitly owned native-to-Sync fallback pair keeps both generation reports and the same peer alive"
)]
fn run_pair(peer_kind: PeerKind, order: Order, repeat: usize) -> Result<(), String> {
    fs::create_dir_all(interop_root().join("core-socks-go")).map_err(display_error)?;
    let peer = peer_for_pair(peer_kind, order, repeat)?;
    let server = peer.server_addr();
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
    let socks = reservation.local_addr().map_err(display_error)?;
    let config = core_config(socks, server);
    let config_hash = redacted_config_sha256(&config);
    drop(reservation);
    // Explicit fallback is a complete first-generation stop before a new Sync
    // prepare/start on the exact same listener/configuration/Go server.
    for mode in [
        CoreSocksExecutionMode::NativeH1Experimental,
        CoreSocksExecutionMode::Sync,
    ] {
        let target = target_for_order(order)?;
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
        );
        let core = CoreInstanceBuilder::new(
            parse_core_config_json(&config).map_err(display_error)?,
            NeverResolver,
            FirstAddress,
            platform,
            native_core_policy(),
        )
        .with_vless_client(client_security())
        .with_socks_execution_mode(mode)
        .prepare()
        .map_err(display_error)?
        .start()
        .map_err(display_error)?;
        let control = core.control();
        let client_peer = socks_exchange_order(socks, target.address(), order)?;
        target.join()?;
        let report = core.shutdown().map_err(display_error)?;
        if !report.is_clean()
            || report.dispatcher().established() != 1
            || report.socks_execution_mode() != mode
        {
            return Err(format!("Core SOCKS Go terminal report: {report:?}"));
        }
        if mode == CoreSocksExecutionMode::NativeH1Experimental {
            let native = report
                .native_socks()
                .ok_or_else(|| "native report absent".to_owned())?;
            if native.snapshot.records_dropped != 0
                || native.snapshot.active != 0
                || native.snapshot.handshakes != 0
                || native.snapshot.reserved_active != 0
                || native.snapshot.reserved_handshakes != 0
                || native.snapshot.close_errors != 0
            {
                return Err(format!("native Core Go counters: {native:?}"));
            }
            let records = control.drain_native_socks_sessions();
            let [record] = records.as_slice() else {
                return Err(format!(
                    "expected one Core SOCKS record, got {}",
                    records.len()
                ));
            };
            if record.peer_addr != client_peer
                || record.report.connect_reply != Some(weneed_socks_wire::SocksReplyCode::Succeeded)
                || record.report.protocol_session_id.is_none()
                || record.report.protocol_session_id_omitted
            {
                return Err(format!("Core SOCKS record identity/reply: {record:?}"));
            }
            if matches!(order, Order::Pipeline)
                && record.report.counters.pipeline_committed != H1_INTEROP_UPLINK.len()
            {
                return Err(format!(
                    "Core SOCKS pipeline not committed exactly once: {record:?}"
                ));
            }
            let progress = record
                .report
                .payload_progress
                .ok_or_else(|| "Core SOCKS Go payload progress absent".to_owned())?;
            let packet = record
                .report
                .packet
                .ok_or_else(|| "Core SOCKS Go Packet outcome absent".to_owned())?;
            let exact_peer = native.endpoint.is_some_and(|endpoint| {
                endpoint.packet_ack_capability
                    == weneed_runtime::VlessXhttpPacketAckCapability::Supported
            });
            if progress.submitted() != H1_INTEROP_UPLINK.len()
                || progress.uncertain() != 0
                || packet.failed_operations != 0
                || packet.active_operations != 0
                || (exact_peer && progress.acknowledged() != H1_INTEROP_UPLINK.len())
            {
                return Err(format!(
                    "Core SOCKS Go upload did not complete its selected delivery contract: {record:?}"
                ));
            }
            // Legacy accepted-delivery counters remain raw; they are not
            // exact Packet ACKs and are not abandoned-write uncertainty.
            println!(
                "CORE_SOCKS_GO_SESSION|peer={}|order={}|repeat={repeat}|mode={mode:?}|record={record:?}",
                peer_kind.label(),
                order.label()
            );
        } else {
            let [listener] = report.listeners() else {
                return Err("Sync listener report absent".to_owned());
            };
            let counters = listener.report().report();
            if counters.completed() + counters.cancelled() != 1 || counters.failed() != 0 {
                return Err(format!(
                    "Sync Core SOCKS session termination did not reconcile after exact application data: {report:?}"
                ));
            }
        }
        // Retaining a control and cached result cannot retain the listening
        // socket, driver, helper, or a session from this generation.
        assert_rebind(socks, "Core SOCKS generation")?;
        let repeated = control.shutdown_and_wait().map_err(display_error)?;
        if !Arc::ptr_eq(&report, &repeated) {
            return Err("Core SOCKS repeated shutdown changed terminal report identity".to_owned());
        }
        println!(
            "CORE_SOCKS_GO_CORE|peer={}|order={}|repeat={repeat}|mode={mode:?}|config_sha256={config_hash}|report={report:?}",
            peer_kind.label(),
            order.label()
        );
    }
    let process = peer.shutdown()?;
    assert_rebind(server, "Core SOCKS Go server")?;
    println!(
        "CORE_SOCKS_GO_PAIR|peer={}|order={}|repeat={repeat}|pid={}|exit={:?}|server_config_sha256={}|fallback=same-config/same-port/native-retired-before-sync|status=pass",
        peer_kind.label(),
        order.label(),
        process.pid,
        process.status.code(),
        process.config_redacted_sha256
    );
    Ok(())
}
