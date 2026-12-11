// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-only empirical probe, included as a child of `socks_handshake`.
//! Six fresh loopback connections; no product timeout or error-path changes.

use super::*;
use std::net::TcpListener;
use std::sync::{Arc, mpsc};
use std::thread;

use crate::h1_client_diagnostics::SocksFrontendObservation;
use crate::{
    H1ClientDiagnosticEvent, H1ClientDiagnostics, SocksFrontendPhase, SocksFrontendRecordKind,
};

const TOTAL: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(1);
const HOLD: Duration = Duration::from_millis(25);
const FIXTURE: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug)]
enum SendBuffer {
    Default,
    Zero,
}

#[derive(Debug)]
#[allow(
    dead_code,
    reason = "Preserve all projected source fields in the bounded experiment output"
)]
struct Source {
    kind: SocksFrontendRecordKind,
    at: Instant,
    phase: SocksFrontendPhase,
    operation: &'static str,
    io_kind: Option<io::ErrorKind>,
    raw: Option<i32>,
    offered: Option<usize>,
    committed: Option<usize>,
    write_returned_bytes: u64,
    caller_cancelled: bool,
    cause: String,
}

fn left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "8s method-send fixture expired"))
}

fn client_write(mut socket: &TcpStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    socket.set_write_timeout(Some(left(deadline)?))?;
    Write::write_all(&mut socket, bytes)
}

#[test]
#[ignore = "Windows empirical Method send timeout probe: three fixed default/zero-SNDBUF pairs; records NoReproduction"]
fn windows_real_noauth_method_send_timeout_vs_peer_delivery_probe() -> io::Result<()> {
    // Fixed order before sampling. Only the accepted server socket's SNDBUF differs.
    for (pair, order) in [
        [SendBuffer::Default, SendBuffer::Zero],
        [SendBuffer::Zero, SendBuffer::Default],
        [SendBuffer::Default, SendBuffer::Zero],
    ]
    .into_iter()
    .enumerate()
    {
        for mode in order {
            run_case(pair + 1, mode)?;
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "Collect both original TCP outcomes and join watchdog/worker before checking fixture validity"
)]
fn run_case(pair: usize, mode: SendBuffer) -> io::Result<()> {
    let origin = Instant::now();
    let fixture_deadline = origin + FIXTURE;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let client = Arc::new(TcpStream::connect_timeout(
        &address,
        left(fixture_deadline)?,
    )?);
    // Match the real generator; identical in both members of each pair.
    client.set_nodelay(true)?;
    listener.set_nonblocking(true)?;
    let (mut socket, peer) = loop {
        match listener.accept() {
            Ok(value) => break value,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(left(fixture_deadline)?.min(POLL));
            }
            Err(error) => return Err(error),
        }
    };
    drop(listener);
    let admitted = Instant::now();
    socket.set_nonblocking(false)?;
    let options = socket2::SockRef::from(&socket);
    let send_buffer_before = options.send_buffer_size()?;
    if matches!(mode, SendBuffer::Zero) {
        options.set_send_buffer_size(0)?;
    }
    let send_buffer_actual = options.send_buffer_size()?;
    let server_nodelay = socket.nodelay()?;
    let local = socket.local_addr()?;
    let cancellation = CancellationToken::new();
    let sink = H1ClientDiagnostics::new(16)?;
    let observer: Arc<SocksFrontendObservation> = Arc::from(SocksFrontendObservation::new(
        Arc::clone(&sink),
        Some(peer),
        Some(local),
        admitted,
        Some(admitted + TOTAL),
        Some(admitted + TOTAL),
    ));
    let config = weneed_config_adapter::parse_native_config_json(
        r#"{
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{
                "tag":"socks-in",
                "protocol":"socks",
                "listen":{"address":"127.0.0.1","port":1080},
                "settings":{"versions":["5"],"udpRelay":false}
            }],
            "outbound":[{"tag":"direct","protocol":"direct"}],
            "route":{"final":"direct"}
        }"#,
    )
    .map_err(io::Error::other)?;
    // Queue the real greeting before starting the original driver. This avoids
    // manufacturing a pre-Method read-timeout while the fixture sets up owners.
    client_write(&client, &[5, 1, 0], fixture_deadline)?;
    let greeting_sent = Instant::now();
    let (done, stop_watchdog) = mpsc::sync_channel(1);
    let watchdog_client = Arc::clone(&client);
    let watchdog_cancel = cancellation.clone();
    let watchdog = thread::Builder::new()
        .name("method-send-probe-watchdog".to_owned())
        .spawn(move || {
            match stop_watchdog
                .recv_timeout(fixture_deadline.saturating_duration_since(Instant::now()))
            {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => (false, None),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    watchdog_cancel.cancel();
                    let closed = watchdog_client
                        .shutdown(std::net::Shutdown::Both)
                        .map_err(|error| error.kind());
                    (true, Some(closed))
                }
            }
        })?;
    let worker_cancel = cancellation.clone();
    let worker_observer = Arc::clone(&observer);
    let worker = match thread::Builder::new()
        .name("method-send-original-handshake".to_owned())
        .spawn(move || {
            let result = perform_socks_handshake_observed(
                &mut socket,
                config.inbounds()[0].socks().expect("fixed SOCKS plan"),
                admitted,
                SocksHandshakePolicy::new(TOTAL, POLL).expect("original fixed policy"),
                &worker_cancel,
                Some(&worker_observer),
            );
            let parsed_connect = result
                .as_ref()
                .is_ok_and(|pending| pending.port() == 80);
            let returned = Instant::now();
            let result = result.map(|_| ());
            drop(socket);
            (result, parsed_connect, returned, Instant::now())
        }) {
        Ok(worker) => worker,
        Err(error) => {
            cancellation.cancel();
            let _ = client.shutdown(std::net::Shutdown::Both);
            let _ = done.send(());
            let _ = watchdog.join();
            return Err(error);
        }
    };
    let mut method = [0_u8; 2];
    let mut received = 0;
    let mut method_received_at = None;
    let mut connect_sent_at = None;
    let mut phase_after_method = None;
    let mut phase_after_hold = None;
    let client_result = (|| -> io::Result<()> {
        while received < method.len() {
            client.set_read_timeout(Some(left(fixture_deadline)?))?;
            let count = Read::read(&mut client.as_ref(), &mut method[received..])?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "method reply incomplete",
                ));
            }
            received += count;
        }
        method_received_at = Some(Instant::now());
        phase_after_method = Some(observer.position("peer_received_method").phase);
        if method != [5, 0] {
            return Err(io::Error::other("NoAuth reply differs from 05 00"));
        }
        thread::sleep(HOLD);
        phase_after_hold = Some(observer.position("after_25ms_control").phase);
        // No outbound is created: the original function only parses this request.
        client_write(
            &client,
            &[5, 1, 0, 1, 127, 0, 0, 1, 0, 80],
            fixture_deadline,
        )?;
        connect_sent_at = Some(Instant::now());
        Ok(())
    })();
    let client_error = client_result
        .as_ref()
        .err()
        .map(|error| (error.kind(), error.raw_os_error(), error.to_string()));
    if client_result.is_err() {
        cancellation.cancel();
        let _ = client.shutdown(std::net::Shutdown::Both);
    }
    let worker_result = worker.join();
    let _ = done.send(());
    let watchdog_result = watchdog.join();
    let _ = client.shutdown(std::net::Shutdown::Both);
    drop(client);
    drop(observer);
    let report = sink.take_report();
    let mut sources = Vec::new();
    for record in report.records {
        if let H1ClientDiagnosticEvent::SocksFrontendFailure(event) = record.event {
            sources.push(Source {
                kind: event.kind,
                at: event.at,
                phase: event.position.phase,
                operation: event.position.operation,
                io_kind: event.io_kind,
                raw: event.raw_os_error,
                offered: event.position.offered,
                committed: event.position.committed,
                write_returned_bytes: event.counts.write_returned_bytes,
                caller_cancelled: event.caller_cancelled,
                cause: event.cause_debug,
            });
        }
    }
    let method_timeout = sources.iter().any(|source| {
        source.kind == SocksFrontendRecordKind::IoSource
            && source.phase == SocksFrontendPhase::Method
            && source.operation == "write"
            && source.io_kind == Some(io::ErrorKind::TimedOut)
            && source.raw == Some(10060)
            && !source.caller_cancelled
            && source.at < admitted + TOTAL
    });
    let witness = method_timeout && received == 2 && method == [5, 0];
    eprintln!(
        "WINDOWS_METHOD_SEND_PROBE pair={pair} mode={mode:?} local={local} peer={peer} send_buffer_before={send_buffer_before} send_buffer_actual={send_buffer_actual} server_nodelay={server_nodelay} original_total_ms=30000 original_poll_ms=1 fixture_ms=8000 origin={origin:?} admitted={admitted:?} greeting_sent={greeting_sent:?} peer_method_bytes={received} peer_method={method:?} method_received_at={method_received_at:?} connect_sent_at={connect_sent_at:?} phase_after_method={phase_after_method:?} phase_after_hold={phase_after_hold:?} client_error={client_error:?} worker={worker_result:?} watchdog={watchdog_result:?} observed={} dropped={} sources={sources:?} mechanism_observed={witness} historical_attribution=false",
        report.observed, report.dropped
    );
    let Ok((_result, parsed, _returned, _closed)) = worker_result else {
        return Err(io::Error::other(
            "original handshake probe worker panicked after cleanup",
        ));
    };
    let (watchdog_fired, _) =
        watchdog_result.map_err(|_| io::Error::other("fixture watchdog panicked"))?;
    if watchdog_fired || report.dropped != 0 {
        return Err(io::Error::other(
            "method-send fixture incomplete or diagnostic overflow",
        ));
    }
    if matches!(mode, SendBuffer::Zero) && send_buffer_actual != 0 {
        return Err(io::Error::other(
            "Windows did not accept the requested test-only zero SNDBUF",
        ));
    }
    if client_result.is_ok() && !parsed && !method_timeout {
        return Err(io::Error::other(
            "unexpected handshake failure; original source is retained above",
        ));
    }
    // PASS means this bounded experiment completed. Neither a witness nor its
    // absence changes the original handshake result or any formal criterion.
    Ok(())
}
