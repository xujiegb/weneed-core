// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real TCP handshake and delayed handoff compatibility controls.
//! Timing alone does not prove the socket mode; mode restoration has separate seam controls.

use super::*;
use std::net::{Shutdown, TcpListener};
use std::sync::{Arc, mpsc};
use std::thread;

const FIXTURE: Duration = Duration::from_secs(4);
const DELAY: Duration = Duration::from_millis(25);
const PREFIX: &[u8; 4] = b"pref";
const MARKER: &[u8; 4] = b"next";

struct Peer {
    socket: TcpStream,
    cancellation: CancellationToken,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.cancellation.cancel();
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

#[derive(Debug)]
struct Returned {
    prefix_in_handshake: usize,
    delayed_read_us: u128,
    diagnostic_observed: u64,
    diagnostic_dropped: u64,
}

#[test]
#[ignore = "Windows real fragmented NoAuth/Password handshake, prefix and delayed handoff"]
fn windows_fragmented_handshakes_preserve_prefix_and_delayed_handoff() -> io::Result<()> {
    for password in [false, true] {
        run_handshake(password)?;
    }
    Ok(())
}

fn run_handshake(password: bool) -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let client = TcpStream::connect_timeout(&address, FIXTURE)?;
    listener.set_nonblocking(true)?;
    let accept_deadline = Instant::now() + FIXTURE;
    let (server, _) = loop {
        match listener.accept() {
            Ok(accepted) => break accepted,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= accept_deadline {
                    return Err(io::Error::other("bounded fixture accept expired"));
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return Err(error),
        }
    };
    drop(listener);
    server.set_nonblocking(false)?;
    let admitted = Instant::now();
    let cancellation = CancellationToken::new();
    let mut peer = Peer {
        socket: client,
        cancellation: cancellation.clone(),
    };
    peer.socket.set_nodelay(true)?;
    peer.socket.set_read_timeout(Some(FIXTURE))?;
    peer.socket.set_write_timeout(Some(FIXTURE))?;
    let (at_handoff, wait_handoff) = mpsc::sync_channel(1);
    let worker = thread::Builder::new()
        .name("windows-frontend-business-control".to_owned())
        .spawn(move || server_handshake(server, admitted, password, &cancellation, &at_handoff))?;
    // Keep all post-spawn errors inside this closure so both socket shutdown and
    // the join happen before returning a fixture failure.
    let peer_result = (|| -> io::Result<()> {
        peer.socket.write_all(&[5])?;
        thread::sleep(DELAY);
        peer.socket.write_all(&[1, if password { 2 } else { 0 }])?;
        let mut reply = [0_u8; 2];
        peer.socket.read_exact(&mut reply)?;
        if reply != [5, if password { 2 } else { 0 }] {
            return Err(io::Error::other("method selection differs"));
        }
        if password {
            peer.socket.write_all(&[1, 1, b'u'])?;
            thread::sleep(DELAY);
            peer.socket.write_all(&[1, b'p'])?;
            peer.socket.read_exact(&mut reply)?;
            if reply != [1, 0] {
                return Err(io::Error::other("password reply differs"));
            }
        }
        peer.socket.write_all(&[5, 1, 0, 1, 127])?;
        thread::sleep(DELAY);
        peer.socket
            .write_all(&[0, 0, 1, 0, 80, b'p', b'r', b'e', b'f'])?;
        wait_handoff
            .recv_timeout(FIXTURE)
            .map_err(io::Error::other)?;
        thread::sleep(DELAY);
        peer.socket.write_all(MARKER)?;
        let mut echoed = [0_u8; 4];
        peer.socket.read_exact(&mut echoed)?;
        if echoed != *MARKER {
            return Err(io::Error::other("post-handoff marker differs"));
        }
        Ok(())
    })();
    drop(peer);
    let returned = worker
        .join()
        .map_err(|_| io::Error::other("handshake worker panicked"))?;
    eprintln!(
        "WINDOWS_FRONTEND_BUSINESS password={password} peer={peer_result:?} worker={returned:?} original_total_ms=30000 original_poll_ms=1 fixture_ms=4000"
    );
    peer_result?;
    let returned = returned?;
    // Report the delay without treating scheduler-dependent elapsed time as a
    // proof of socket mode or an independently required minimum duration.
    eprintln!(
        "WINDOWS_FRONTEND_DELAYED_READ us={}",
        returned.delayed_read_us
    );
    if returned.prefix_in_handshake > PREFIX.len()
        || returned.diagnostic_observed != 0
        || returned.diagnostic_dropped != 0
    {
        return Err(io::Error::other("unexpected prefix or diagnostic failure"));
    }
    Ok(())
}

fn server_handshake(
    mut socket: TcpStream,
    admitted: Instant,
    password: bool,
    cancellation: &CancellationToken,
    at_handoff: &mpsc::SyncSender<()>,
) -> io::Result<Returned> {
    let json = if password {
        r#"{
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{
                "tag":"socks-in",
                "protocol":"socks",
                "listen":{"address":"127.0.0.1","port":1080},
                "settings":{"versions":["5"],"udpRelay":false,"users":[{"username":"u","password":"p"}]}
            }],
            "outbound":[{"tag":"direct","protocol":"direct"}],
            "route":{"final":"direct"}
        }"#
    } else {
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
        }"#
    };
    let config =
        weneed_config_adapter::parse_native_config_json(json).map_err(io::Error::other)?;
    let inbound = &config.inbounds()[0];
    let sink = crate::H1ClientDiagnostics::new(16)?;
    let deadline = admitted + Duration::from_secs(30);
    let observer = crate::h1_client_diagnostics::SocksFrontendObservation::new(
        Arc::clone(&sink),
        Some(socket.peer_addr()?),
        Some(socket.local_addr()?),
        admitted,
        Some(deadline),
        Some(deadline),
    );
    let pending = perform_socks_handshake_observed(
        &mut socket,
        inbound.socks().expect("fixed SOCKS fixture"),
        admitted,
        SocksHandshakePolicy::new(Duration::from_secs(30), Duration::from_millis(1))
            .expect("original policy"),
        cancellation,
        Some(&observer),
    )
    .map_err(io::Error::other)?;
    if pending.port() != 80 || socket.read_timeout()?.is_some() || socket.write_timeout()?.is_some()
    {
        return Err(io::Error::other(
            "destination or cleared kernel timeout handoff differs",
        ));
    }
    let prefix_in_handshake = pending.initial_payload().len();
    if prefix_in_handshake > PREFIX.len()
        || pending.initial_payload() != &PREFIX[..prefix_in_handshake]
    {
        return Err(io::Error::other("initial prefix changed or duplicated"));
    }
    socket.set_read_timeout(Some(FIXTURE))?;
    socket.set_write_timeout(Some(FIXTURE))?;
    let mut prefix = *PREFIX;
    prefix[..prefix_in_handshake].copy_from_slice(pending.initial_payload());
    socket.read_exact(&mut prefix[prefix_in_handshake..])?;
    if prefix != *PREFIX {
        return Err(io::Error::other("socket-buffer suffix changed or missing"));
    }
    at_handoff.send(()).map_err(io::Error::other)?;
    let before = Instant::now();
    let mut marker = [0_u8; 4];
    socket.read_exact(&mut marker)?;
    let delayed_read_us = before.elapsed().as_micros();
    if marker != *MARKER {
        return Err(io::Error::other("delayed handoff bytes changed"));
    }
    socket.write_all(&marker)?;
    drop(socket);
    drop(observer);
    let report = sink.take_report();
    Ok(Returned {
        prefix_in_handshake,
        delayed_read_us,
        diagnostic_observed: report.observed,
        diagnostic_dropped: report.dropped,
    })
}
