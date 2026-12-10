// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Child of `core_host_native_tests`. One ignored test, three repetitions.
//! Reuse the basic 512-byte request/response generator, H4/A8, 3s establishment,
//! 20s Core shutdown and 8s target fixture. The sole new stimulus is an actual
//! accepted SOCKS client's `SO_LINGER=0` close after exact bidirectional business.

use super::*;
use crate::{AsyncSocksSessionError, SocksRelayDirection, SocksRelayOperation, SocksSessionError};

fn rst_exchange(
    listener: SocketAddr,
    target: SocketAddr,
    upload: &[u8],
    response: &[u8],
) -> io::Result<(SocketAddr, Instant)> {
    let mut socket = client_socket(listener)?;
    let peer = socket.local_addr()?;
    socket.write_all(&[5, 1, 0])?;
    read_two(&mut socket, [5, 0])?;
    socket.write_all(&connect_request(target))?;
    read_connect_reply(&mut socket, 0)?;
    socket.write_all(upload)?;
    let mut received = vec![0; response.len()];
    socket.read_exact(&mut received)?;
    require(received == response, "pre-RST application response changed")?;
    socket2::SockRef::from(&socket).set_linger(Some(Duration::ZERO))?;
    let invoked = Instant::now();
    drop(socket);
    Ok((peer, invoked))
}

fn wait_rst_record(control: &CoreControl, deadline: Instant) -> io::Result<()> {
    loop {
        let state = control
            .native_socks_snapshot()
            .ok_or_else(|| failure("RST observation owner missing"))?;
        if state.reports_completed == 1 && state.active == 0 {
            return Ok(());
        }
        require(
            state.owner_alive && state.listener_alive,
            "inbound RST stopped the Core owner",
        )?;
        require(
            Instant::now() < deadline,
            "RST session did not retire inside the original fixture window",
        )?;
        thread::sleep(POLL);
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep all real error and cleanup outcomes until target/Core/server owners join"
)]
fn run_rst(repeat: usize) -> io::Result<()> {
    let deadline = Instant::now() + BUDGET;
    let upload = payload(u8::try_from(repeat).unwrap());
    let response = payload(91);
    let target = TargetOwner::start(upload.clone(), response.clone(), false)?;
    let target_addr = target.address;
    let target_timeline = Arc::clone(&target.timeline);
    let server = DefaultServer::new(target_addr)?;
    let server_addr = server.address;
    let dials = Arc::clone(&server.dials);
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let listener = reservation.local_addr()?;
    let calls = Arc::new(AtomicUsize::new(0));
    let prepared = prepare(
        &config_json(listener, server_addr, Authentication::NoAuth, false),
        Some(CoreSocksExecutionMode::NativeH1Experimental),
        false,
        platform(),
        &calls,
    )?;
    drop(reservation);
    let core = prepared.start().map_err(failure)?;
    let control = core.control();
    let exchange = rst_exchange(listener, target_addr, &upload, &response);
    let retired = exchange
        .as_ref()
        .map_err(failure)
        .and_then(|_| wait_rst_record(&control, deadline));
    if exchange.is_err() || retired.is_err() {
        target.stop.cancel();
    }
    let report = core.shutdown().map_err(failure);
    let records = control.drain_native_socks_sessions();
    let target_result = target.finish();
    let server_result = server.finish();
    eprintln!(
        "CORE_SOCKS_INBOUND_RST repeat={repeat} exchange={exchange:?} retired={retired:?} target={target_result:?} target_timeline={:?} core={report:?} records={records:?} server={server_result:?} dials={} resolver_calls={}",
        target_snapshot(&target_timeline),
        dials.load(Ordering::SeqCst),
        calls.load(Ordering::SeqCst)
    );
    let (peer, invoked) = exchange?;
    retired?;
    let report = report?;
    let target = target_result?;
    let server = server_result?;
    assert_native_cleanup(&report)?;
    require(
        report.start_failure().is_none() && report.runtime_failure().is_none(),
        "inbound RST became a Core-level failure",
    )?;
    let [record] = records.as_slice() else {
        return Err(failure("inbound RST session record missing"));
    };
    require(
        record.peer_addr == peer,
        "inbound RST was attributed to another SOCKS peer",
    )?;
    // Do not add a broad platform-error whitelist. If a host reports another
    // precise error, retain that original run and inspect the platform contract.
    require(
        matches!(
            record.report.result,
            Err(AsyncSocksSessionError::Session(
                SocksSessionError::RelayIo {
                    direction: SocksRelayDirection::Uplink,
                    operation: SocksRelayOperation::Read,
                    kind: io::ErrorKind::ConnectionReset,
                }
            ))
        ),
        "actual SOCKS RST was not classified as an uplink read ConnectionReset",
    )?;
    require(
        record.report.timings.cancellation_observed.is_none()
            && record.report.close_error.is_none(),
        "inbound RST was relabelled as Core cancellation or lost full Close cleanup",
    )?;
    let closed = record
        .admitted_at
        .checked_add(
            record
                .report
                .timings
                .close_finished
                .ok_or_else(|| failure("RST Close completion missing"))?,
        )
        .ok_or_else(|| failure("RST Close timestamp overflow"))?;
    require(
        closed >= invoked,
        "RST cleanup preceded the actual reset stimulus",
    )?;
    require(
        record.report.counters.connect_reply_bytes == 10,
        "RST path changed committed CONNECT reply bytes",
    )?;
    // The client has been destroyed, so this is not a claim to observe new
    // wire bytes after RST. Existing live post-success error tests cover the
    // no-second-reply contract; here the recorded committed reply stays fixed.
    let native = report
        .native_socks()
        .ok_or_else(|| failure("RST native owner report missing"))?;
    require(
        native.exit_error.is_none()
            && native.snapshot.session_errors == 1
            && native.snapshot.packet_closed == 0
            && native.snapshot.cancelled == 0,
        "RST/natural EOF/Core cancellation terminal categories were merged",
    )?;
    require(
        target.received == upload.len()
            && dials.load(Ordering::SeqCst) == 1
            && calls.load(Ordering::SeqCst) == 0,
        "RST target bytes, dial identity or no-DNS rule changed",
    )?;
    let application = server.application.map_err(failure)?;
    require(
        matches!(
            application,
            XhttpVlessApplicationTermination::EndOfStream
                | XhttpVlessApplicationTermination::Cancelled
        ),
        "RST did not retire the existing default application",
    )?;
    let shutdown = server.shutdown.map_err(failure)?;
    let transport = shutdown.transport();
    let state = transport.snapshot();
    require(
        shutdown.live_sessions() == 0
            && state.live_connections() == 0
            && state.live_requests() == 0
            && state.live_workers() == 0
            && !transport.drain_timed_out(),
        "RST left default-server ownership alive",
    )?;
    drop(TcpListener::bind(listener)?);
    drop(TcpListener::bind(server_addr)?);
    drop(TcpListener::bind(target_addr)?);
    Ok(())
}

#[test]
#[ignore = "actual inbound SOCKS SO_LINGER0 RST after 512B business; three fixed Core repetitions"]
fn core_socks_inbound_rst_is_a_read_error_and_reclaims_its_session() -> io::Result<()> {
    for repeat in 0..3 {
        run_rst(repeat)?;
    }
    Ok(())
}
