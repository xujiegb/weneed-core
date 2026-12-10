// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Child of the existing Close HTTP gate tests. Reuse the unchanged transparent
//! proxy and the two-application default server; gate the actual final local
//! target owner, because natural reliable EOF has no Close HTTP request.

use super::super::reliable_recovery::MultiDefaultServer;
use super::*;
use crate::socks_session::packet_eof_test_hooks::{self, Point};
use std::io::{Read as _, Write as _};
use std::sync::OnceLock;

struct NaturalTargetPair {
    address: SocketAddr,
    stop: CancellationToken,
    worker: Option<JoinHandle<io::Result<usize>>>,
}

impl NaturalTargetPair {
    fn start() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = CancellationToken::new();
        let stopped = stop.clone();
        let worker = thread::Builder::new()
            .name("sync-packet-natural-pair-target".to_owned())
            .spawn(move || {
                let deadline = Instant::now() + BUDGET;
                let mut completed = 0;
                while completed < 2 {
                    let mut socket = loop {
                        if stopped.is_cancelled() {
                            return Ok(completed);
                        }
                        require(
                            Instant::now() < deadline,
                            "Natural pair target accept deadline",
                        )?;
                        match listener.accept() {
                            Ok((socket, _)) => break socket,
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(1));
                            }
                            Err(error) => return Err(error),
                        }
                    };
                    socket.set_read_timeout(Some(Duration::from_millis(20)))?;
                    socket.set_write_timeout(Some(BUDGET))?;
                    let mut bytes = [0_u8; 512];
                    let mut offset = 0;
                    while offset < bytes.len() {
                        let count =
                            target_read(&mut socket, &mut bytes[offset..], &stopped, deadline)?;
                        require(count != 0, "Natural pair target early upload EOF")?;
                        offset += count;
                    }
                    require(bytes == [0x5a; 512], "Natural pair target payload mismatch")?;
                    socket.write_all(&[0xa5; 512])?;
                    socket.shutdown(std::net::Shutdown::Write)?;
                    require(
                        target_read(&mut socket, &mut [0; 1], &stopped, deadline)? == 0,
                        "Natural pair target duplicate payload",
                    )?;
                    completed += 1;
                }
                Ok(completed)
            })?;
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
        })
    }

    fn finish(mut self) -> io::Result<usize> {
        self.stop.cancel();
        self.worker
            .take()
            .ok_or_else(|| failure("Natural pair target already joined"))?
            .join()
            .map_err(|_| failure("Natural pair target panicked"))?
    }
}

impl Drop for NaturalTargetPair {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn exchange_prefix(client: &mut TcpStream, target: SocketAddr) -> io::Result<[u8; 10]> {
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(&core_fixture::connect_request(target));
    client.write_all(&request)?;
    core_fixture::read_two(client, [5, 0])?;
    let mut reply = [0; 10];
    client.read_exact(&mut reply)?;
    require(
        reply[0] == 5 && reply[2] == 0 && reply[3] == 1,
        "Second SOCKS reply framing changed",
    )?;
    Ok(reply)
}

fn exchange_payload(client: &mut TcpStream) -> io::Result<()> {
    client.write_all(&[0x5a; 512])?;
    let mut bytes = [0; 512];
    client.read_exact(&mut bytes)?;
    require(bytes == [0xa5; 512], "Natural pair SOCKS payload mismatch")
}

#[derive(Debug)]
struct PairOutcome {
    first_peer: SocketAddr,
    first_eof: Instant,
    second_reply: [u8; 10],
    second_eof: Option<Instant>,
}

#[derive(Debug)]
struct OwnerGateOutcome {
    entered: packet_eof_test_hooks::Snapshot,
    released_at: Instant,
    early_second_reply: Option<[u8; 10]>,
}

#[test]
#[ignore = "Sync cap1/cMaxReuse1 natural EOF then second real SOCKS session; actual final target handle gated"]
fn sync_packet_eof_releases_its_last_internal_parent_before_next_session() -> io::Result<()> {
    run_pair()
}

#[allow(
    clippy::too_many_lines,
    reason = "Preserve all RED observations and join every real fixture/Core before returning failure"
)]
fn run_pair() -> io::Result<()> {
    let deadline = Instant::now() + BUDGET;
    let target = NaturalTargetPair::start()?;
    let server = MultiDefaultServer::new(target.address)?;
    let proxy = CloseProxy::start(server.address, false)?;
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let address = reservation.local_addr()?;
    let original = core_fixture::config_json(
        address,
        proxy.address,
        core_fixture::Authentication::NoAuth,
        false,
    );
    let needle = "\"maxConnections\":1,\"hMaxRequestTimes\":100000";
    require(
        original.matches(needle).count() == 1,
        "Fixed XMUX fixture seam changed",
    )?;
    let config = original.replace(needle,
        "\"maxConcurrency\":1,\"maxConnections\":1,\"cMaxReuseTimes\":1,\"hMaxRequestTimes\":100000");
    let calls = Arc::new(AtomicUsize::new(0));
    let prepared = core_fixture::prepare(
        &config,
        Some(CoreSocksExecutionMode::Sync),
        false,
        core_fixture::platform(),
        &calls,
    )?;
    drop(reservation);
    let core = prepared.start().map_err(failure)?;
    let mut registration = None;
    let mut probe = None;
    let observed = (|| -> io::Result<(io::Result<PairOutcome>, io::Result<OwnerGateOutcome>)> {
        let mut first = core_fixture::client_socket(address)?;
        let first_peer = first.local_addr()?;
        let installed = packet_eof_test_hooks::install(first_peer, true, deadline)?;
        let current = installed.probe();
        registration = Some(installed);
        probe = Some(Arc::clone(&current));
        let first_eof = Arc::new(OnceLock::new());
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        Ok(thread::scope(|scope| {
            let controller_probe = Arc::clone(&current);
            let controller_eof = Arc::clone(&first_eof);
            let controller = scope.spawn(move || {
                let observed = (|| -> io::Result<OwnerGateOutcome> {
                    let entered = controller_probe.wait(Point::TargetRelease)?;
                    // The held resource is the actual last relay target handle.
                    // This test-only 25ms hold is not a product/wave delay.
                    thread::sleep(Duration::from_millis(25));
                    let early_second_reply = if controller_eof.get().is_some() {
                        // RED: the generator already received EOF. Keep the
                        // actual old owner until its next legal admit responds.
                        Some(
                            reply_rx
                                .recv_timeout(
                                    deadline
                                        .saturating_duration_since(Instant::now())
                                        .min(Duration::from_secs(1)),
                                )
                                .map_err(failure)?,
                        )
                    } else {
                        None
                    };
                    Ok(OwnerGateOutcome {
                        entered,
                        released_at: Instant::now(),
                        early_second_reply,
                    })
                })();
                controller_probe.release();
                observed
            });
            let generator = (|| -> io::Result<PairOutcome> {
                let reply = exchange_prefix(&mut first, target.address)?;
                require(reply[1] == 0, "First Sync SOCKS session was rejected")?;
                exchange_payload(&mut first)?;
                require(
                    first.read(&mut [0; 1])? == 0,
                    "First Sync SOCKS trailing bytes",
                )?;
                let eof = Instant::now();
                let _ = first_eof.set(eof);
                let _ = first.shutdown(std::net::Shutdown::Both);
                // Same actual boundary in RED and GREEN; it owns no transport.
                current.wait(Point::TargetRelease)?;
                let mut second = core_fixture::client_socket(address)?;
                let second_reply = exchange_prefix(&mut second, target.address)?;
                let _ = reply_tx.send(second_reply);
                let second_eof = if second_reply[1] == 0 {
                    exchange_payload(&mut second)?;
                    require(
                        second.read(&mut [0; 1])? == 0,
                        "Second Sync SOCKS trailing bytes",
                    )?;
                    Some(Instant::now())
                } else {
                    None
                };
                let _ = second.shutdown(std::net::Shutdown::Both);
                Ok(PairOutcome {
                    first_peer,
                    first_eof: eof,
                    second_reply,
                    second_eof,
                })
            })();
            if generator.is_err() {
                current.release();
            }
            let controller = controller
                .join()
                .map_err(|_| failure("Owner gate controller panicked"))
                .and_then(std::convert::identity);
            (generator, controller)
        }))
    })();
    if let Some(probe) = &probe {
        probe.release();
    }
    let core_report = core.shutdown().map_err(failure);
    let proxy_report = proxy.finish();
    let server_report = server.finish();
    let target_report = target.finish();
    let final_probe = probe.as_ref().map(|probe| probe.snapshot());
    drop(registration);
    eprintln!(
        "SYNC_PACKET_EOF_CAP1 observed={observed:?} probe={final_probe:?} target={target_report:?} core={core_report:?}"
    );
    let (generator, controller) = observed?;
    let generator = generator?;
    let controller = controller?;
    let final_probe = final_probe.ok_or_else(|| failure("Final owner probe absent"))?;
    let core_report = core_report?;
    let proxy_report = proxy_report?;
    let server_report = server_report?;
    let target_report = target_report?;
    require(
        controller.entered.target_handle_address.is_some()
            && controller.entered.directions_joined.is_some()
            && !final_probe.gate_timed_out,
        "Actual final target owner boundary was not reached",
    )?;
    require(
        controller.early_second_reply.is_none()
            && final_probe
                .target_released
                .is_some_and(|at| controller.released_at <= at && at <= generator.first_eof),
        "Generator EOF became visible while the previous internal parent was still owned",
    )?;
    require(
        generator.second_reply[1] == 0 && generator.second_eof.is_some(),
        "Next real cap1 session was rejected after prior EOF",
    )?;
    require(
        generator.first_peer.port() != 0 && target_report == 2 && server_report.admitted == 2,
        "Two real sessions were not completed",
    )?;
    require(
        proxy_report.close_requests == 0
            && proxy_report.accepted == proxy_report.joined
            && proxy_report.panics == 0
            && proxy_report.errors.iter().all(|kind| {
                matches!(
                    kind,
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                )
            }),
        "Natural EOF generated Close HTTP or retained a proxy owner",
    )?;
    require(
        server_report
            .applications
            .iter()
            .all(|(_, result)| matches!(result, Ok(XhttpVlessApplicationTermination::EndOfStream)))
            && server_report.shutdown.map_err(failure)?.live_sessions() == 0,
        "Default server did not close both real applications",
    )?;
    require(
        core_report.is_clean()
            && core_report.listeners()[0].report().report().failed() == 0
            && core_report.listeners()[0].report().report().completed() == 2,
        "Sync Core failed or retained an owner",
    )?;
    let endpoint = core_report
        .vless_h1_endpoints()
        .first()
        .ok_or_else(|| failure("Sync H1 report absent"))?
        .report();
    require(
        endpoint.parent_pools_observed() == 2
            && endpoint.parent_pools_closed() == 2
            && endpoint.live_connections() == 0
            && endpoint.live_requests() == 0,
        "Physical parent accounting did not close both cap1 generations",
    )?;
    Ok(())
}
