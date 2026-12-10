// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Child of `core_host_native_ack_hold_tests`: reuse its real ACK/echo gates,
//! exact seq1 payload, default server, 8s fixture and 3s/20s Core budgets.

use super::*;
use crate::socks_session::packet_eof_test_hooks::{self, Point};

#[derive(Debug)]
struct SyncAckOutcome {
    held_at: Instant,
    natural_eof: Instant,
    blocked: Result<usize, io::ErrorKind>,
    while_held: packet_eof_test_hooks::Snapshot,
    ack_released: Instant,
    client_eof: Instant,
    close_requests_before_release: usize,
}

#[test]
#[ignore = "Sync natural downlink EOF with real seq1 exact ACK held; original 25ms and all owners joined"]
fn sync_packet_natural_eof_preserves_the_started_exact_ack_write() -> io::Result<()> {
    run_sync_ack()
}

#[allow(
    clippy::too_many_lines,
    reason = "Always release the real gates and join Core/fixtures before judging RED or GREEN"
)]
fn run_sync_ack() -> io::Result<()> {
    let deadline = Instant::now() + BUDGET;
    let target = TcpListener::bind("127.0.0.1:0")?;
    target.set_nonblocking(true)?;
    let target_addr = target.local_addr()?;
    let proxy = TcpListener::bind("127.0.0.1:0")?;
    proxy.set_nonblocking(true)?;
    let proxy_addr = proxy.local_addr()?;
    let server = DefaultServer::new(target_addr)?;
    let bytes = payload(4096, 71);
    let mut harness = AckHarness::new(target, proxy, server.address, bytes.clone(), deadline)?;
    let closes = Arc::clone(&harness.close_requests);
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
        Some(CoreSocksExecutionMode::Sync),
        false,
        core_helpers::platform(),
        &calls,
    )?;
    drop(reservation);
    let core = prepared.start().map_err(failure)?;
    let mut probe = None;
    let mut registration = None;
    let observed = (|| -> io::Result<SyncAckOutcome> {
        let mut client = core_helpers::client_socket(listener)?;
        let installed = packet_eof_test_hooks::install(client.local_addr()?, false, deadline)?;
        let current = installed.probe();
        probe = Some(Arc::clone(&current));
        registration = Some(installed);
        let mut request = vec![5, 1, 0];
        request.extend_from_slice(&core_helpers::connect_request(target_addr));
        send(&mut client, &request, deadline)?;
        core_helpers::read_two(&mut client, [5, 0])?;
        core_helpers::read_connect_reply(&mut client, 0)?;
        let mut banner = vec![0; ACK_HOLD_READY.len()];
        exact(&mut client, &mut banner, deadline)?;
        require(banner == ACK_HOLD_READY, "Sync ACK gate banner mismatch")?;
        send(&mut client, &bytes, deadline)?;
        let held_at = harness.await_held(deadline)?;
        harness.release_echo()?;
        let mut echo = vec![0; bytes.len()];
        exact(&mut client, &mut echo, deadline)?;
        require(echo == bytes, "Sync ACK gate echo mismatch")?;
        let natural_eof = current
            .wait(Point::NaturalEof)?
            .natural_eof
            .ok_or_else(|| failure("Sync natural downlink EOF absent"))?;
        client.set_read_timeout(Some(HOLD))?;
        let blocked = client.read(&mut [0; 1]).map_err(|error| error.kind());
        let blocked_returned = Instant::now();
        let while_held = current.snapshot();
        let close_requests_before_release = closes.load(Ordering::SeqCst);
        let ack_released = Instant::now();
        harness.release_ack()?;
        let client_eof = if blocked == Ok(0) {
            blocked_returned
        } else {
            client.set_read_timeout(Some(time_left(deadline)?))?;
            require(
                client.read(&mut [0; 1])? == 0,
                "Sync ACK gate trailing bytes",
            )?;
            Instant::now()
        };
        let _ = client.shutdown(std::net::Shutdown::Both);
        Ok(SyncAckOutcome {
            held_at,
            natural_eof,
            blocked,
            while_held,
            ack_released,
            client_eof,
            close_requests_before_release,
        })
    })();
    // A RED may expose EOF while ACK is held. Release real fixture controls
    // before Core shutdown so failure reporting cannot leak blocked owners.
    let _ = harness.release_echo();
    let _ = harness.release_ack();
    if let Some(probe) = &probe {
        probe.release();
    }
    let core_report = core.shutdown().map_err(failure);
    let (target_report, proxy_report) = harness.finish();
    let server_report = server.finish();
    let final_probe = probe.as_ref().map(|probe| probe.snapshot());
    drop(registration);
    let proxy_summary = proxy_report.as_ref().map(|proxy| {
        (
            proxy.accepted,
            proxy.completed,
            proxy.faults,
            proxy.late_ack_releases,
            &proxy.errors,
            proxy
                .posts
                .iter()
                .map(|post| {
                    (
                        post.sequence,
                        post.payload.len(),
                        post.upstream_status,
                        &post.upstream_acks,
                    )
                })
                .collect::<Vec<_>>(),
        )
    });
    eprintln!(
        "SYNC_PACKET_EOF_ACK observed={observed:?} final_probe={final_probe:?} closes={} core={core_report:?} target={target_report:?} proxy={proxy_summary:?}",
        closes.load(Ordering::SeqCst)
    );
    let observed = observed?;
    let final_probe = final_probe.ok_or_else(|| failure("Sync ACK probe absent"))?;
    let core_report = core_report?;
    let target_report = target_report?;
    let proxy_report = proxy_report?;
    let server_report = server_report?;
    require(
        matches!(
            observed.blocked,
            Err(io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        ),
        "SOCKS EOF escaped before the actual Packet ACK completed",
    )?;
    require(
        observed.while_held.upload_calls == 1
            && observed.while_held.upload_completed.is_none()
            && observed.while_held.upload_error.is_none(),
        "Started Sync Packet Write was cancelled or completed while its exact ACK remained held",
    )?;
    require(
        final_probe.upload_calls == 1
            && final_probe.upload_bytes_completed == 4096
            && final_probe.upload_error.is_none()
            && final_probe
                .upload_completed
                .is_some_and(|at| observed.ack_released <= at && at <= observed.client_eof),
        "Sync Packet Write lost its original successful ACK completion",
    )?;
    require(
        final_probe
            .target_released
            .is_some_and(|at| at <= observed.client_eof)
            && !final_probe.gate_timed_out,
        "Final target owner outlived client EOF",
    )?;
    require(
        observed.held_at <= observed.natural_eof && observed.natural_eof <= observed.ack_released,
        "Actual ACK/EOF order was not covered",
    )?;
    require(
        observed.close_requests_before_release == 0 && closes.load(Ordering::SeqCst) == 0,
        "Natural reliable Close unexpectedly sent a Close HTTP request",
    )?;
    require(
        target_report.bytes == 4096 && target_report.received_at <= target_report.echo_done,
        "Sync ACK target did not retain the original payload",
    )?;
    require(
        proxy_report.faults == 1
            // HoldResponse forwards the original ACK; late_ack_releases counts
            // only DropWrite/CancelWrite/TimeoutResponse in the shared proxy.
            && proxy_report.late_ack_releases == 0
            && proxy_report.posts.len() == 2
            && proxy_report.posts[0].sequence == 0
            && proxy_report.posts[1].sequence == 1
            && proxy_report.posts[1].payload == bytes
            && proxy_report.accepted == proxy_report.completed
            && proxy_report.errors.is_empty(),
        "Sync ACK proxy retried, lost ACK, or retained an owner",
    )?;
    require(
        core_report.is_clean() && core_report.listeners()[0].report().report().failed() == 0,
        "Sync Core did not finish both directions cleanly",
    )?;
    require(
        server_report.application.map_err(failure)?
            == XhttpVlessApplicationTermination::EndOfStream
            && server_report.shutdown.map_err(failure)?.live_sessions() == 0,
        "Default server retained a session",
    )?;
    Ok(())
}
