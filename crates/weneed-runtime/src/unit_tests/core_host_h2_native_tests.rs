// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! K1/K2/K3 real Native Core qualifications; child of `lifecycle_tests`.
//! One exact libtest per group, with the finite internal population printed.

use super::fixture::{
    self, CORE_BANNER, CORE_DOWNLINK, CORE_UPLINK, CoreAuth, CoreBuilder, Fixture, FixtureReport,
    IO, POLL, StartedCore, fail, require,
};
use crate::{
    AsyncH2SocksSessionTermination, AsyncSocksSessionError, CoreNativeH2SocksPrepareError,
    CoreNativeH2SocksSessionRecord, CorePrepareError, CoreRunReport, CoreSocksExecutionMode,
    PlatformNetworkReport, SocksHandshakeError, SocksHandshakeIoError, SocksHandshakeRejection,
    SocksSessionError,
};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;
use weneed_config_adapter::parse_native_config_json;
use weneed_socks_wire::{SocksReplyCode, SocksWireError};

const MODES: [&str; 3] = ["packet-up", "stream-one", "stream-up"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Wire {
    Fragmented,
    Combined,
}

#[derive(Clone, Copy, Debug)]
struct BusinessCase {
    name: &'static str,
    auth: CoreAuth,
    wire: Wire,
    banner: bool,
    builder: CoreBuilder,
}

const AUTH_CASES: [BusinessCase; 3] = [
    BusinessCase {
        name: "noauth_fragmented_banner_first",
        auth: CoreAuth::NoAuth,
        wire: Wire::Fragmented,
        banner: true,
        builder: CoreBuilder::Injected,
    },
    BusinessCase {
        name: "password_fragmented",
        auth: CoreAuth::Password,
        wire: Wire::Fragmented,
        banner: false,
        builder: CoreBuilder::Injected,
    },
    BusinessCase {
        name: "password_combined_pipeline",
        auth: CoreAuth::Password,
        wire: Wire::Combined,
        banner: false,
        builder: CoreBuilder::Configured,
    },
];

fn reservation() -> io::Result<TcpListener> {
    TcpListener::bind("127.0.0.1:0")
}

fn client(address: SocketAddr) -> io::Result<TcpStream> {
    let client = TcpStream::connect(address)?;
    client.set_read_timeout(Some(IO))?;
    client.set_write_timeout(Some(IO))?;
    Ok(client)
}

fn send(client: &mut TcpStream, bytes: &[u8], wire: Wire) -> io::Result<()> {
    if wire == Wire::Fragmented {
        for byte in bytes {
            client.write_all(&[*byte])?;
            // Fixed fragmentation stimulus using the fixture's existing poll;
            // this is not a new handshake deadline or a product retry loop.
            thread::sleep(POLL);
        }
        Ok(())
    } else {
        client.write_all(bytes)
    }
}

fn read_two(client: &mut TcpStream, expected: [u8; 2]) -> io::Result<()> {
    let mut actual = [0_u8; 2];
    client.read_exact(&mut actual)?;
    require(
        actual == expected,
        &format!("SOCKS method/auth reply: {actual:?} != {expected:?}"),
    )
}

fn connect_request(address: SocketAddr, command: u8) -> Vec<u8> {
    let IpAddr::V4(ip) = address.ip() else {
        panic!("literal IPv4 test target")
    };
    let mut request = vec![5, command, 0, 1];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&address.port().to_be_bytes());
    request
}

fn password_request(password: &[u8]) -> Vec<u8> {
    let mut request = vec![1, 4];
    request.extend_from_slice(b"user");
    request.push(u8::try_from(password.len()).unwrap());
    request.extend_from_slice(password);
    request
}

fn connect_reply(client: &mut TcpStream, address: SocketAddr, code: u8) -> io::Result<()> {
    let mut actual = [0_u8; 10];
    client.read_exact(&mut actual)?;
    let IpAddr::V4(ip) = address.ip() else {
        unreachable!()
    };
    let mut expected = [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
    expected[4..8].copy_from_slice(&ip.octets());
    expected[8..].copy_from_slice(&address.port().to_be_bytes());
    require(
        actual == expected,
        &format!("SOCKS CONNECT reply: {actual:?} != {expected:?}"),
    )
}

fn exact(client: &mut TcpStream, bytes: &[u8]) -> io::Result<()> {
    let mut actual = vec![0; bytes.len()];
    client.read_exact(&mut actual)?;
    require(actual == bytes, "exact downstream bytes changed")
}

fn eof(client: &mut TcpStream) -> io::Result<()> {
    let mut extra = [0_u8; 1];
    require(
        client.read(&mut extra)? == 0,
        "unexpected trailing bytes or second SOCKS reply",
    )
}

// A socket EOF alone does not prove that its original session future/report
// finished. Observe that owner before asking Core to cancel any remaining work.
// IO is the existing fixture observation ceiling, not a new product deadline.
fn wait_sessions(control: &crate::CoreControl, expected: usize) -> io::Result<()> {
    let deadline = Instant::now() + IO;
    loop {
        let snapshot = control.native_h2_socks_snapshot();
        if snapshot.is_some_and(|s| {
            s.reports_completed == expected
                && s.tasks_finished == expected
                && s.tasks_joined == expected
                && s.active == 0
                && s.sockets == 0
                && s.frontend_tasks == 0
        }) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(fail(format!(
                "original session owners did not finish: {snapshot:?}"
            )));
        }
        thread::sleep(POLL);
    }
}

fn exchange(
    address: SocketAddr,
    target: SocketAddr,
    mode: &str,
    case: BusinessCase,
) -> io::Result<SocketAddr> {
    let mut client = client(address)?;
    let peer = client.local_addr()?;
    let method = if case.auth == CoreAuth::NoAuth { 0 } else { 2 };
    let greeting = [5, 1, method];
    if case.wire == Wire::Combined {
        let mut request = greeting.to_vec();
        if case.auth == CoreAuth::Password {
            request.extend_from_slice(&password_request(b"secret"));
        }
        request.extend_from_slice(&connect_request(target, 1));
        request.extend_from_slice(CORE_UPLINK);
        send(&mut client, &request, case.wire)?;
        read_two(&mut client, [5, method])?;
        if case.auth == CoreAuth::Password {
            read_two(&mut client, [1, 0])?;
        }
        connect_reply(&mut client, address, 0)?;
    } else {
        send(&mut client, &greeting, case.wire)?;
        read_two(&mut client, [5, method])?;
        if case.auth == CoreAuth::Password {
            send(&mut client, &password_request(b"secret"), case.wire)?;
            read_two(&mut client, [1, 0])?;
        }
        send(&mut client, &connect_request(target, 1), case.wire)?;
        connect_reply(&mut client, address, 0)?;
        if case.banner {
            exact(&mut client, CORE_BANNER)?;
        }
        client.write_all(CORE_UPLINK)?;
    }
    if mode != "packet-up" {
        client.shutdown(Shutdown::Write)?;
    }
    exact(&mut client, CORE_DOWNLINK)?;
    eof(&mut client)?;
    // Packet holds upload open until the full response and EOF, then drops
    // this socket. Streaming ended upload before awaiting the target's tail.
    Ok(peer)
}

fn owners(report: &CoreRunReport, expected: usize) -> io::Result<()> {
    require(
        report.socks_execution_mode() == CoreSocksExecutionMode::NativeH2Experimental,
        "wrong real Core execution mode",
    )?;
    let native = report
        .native_h2_socks()
        .ok_or_else(|| fail("missing Native H2 report"))?;
    let snapshot = native.snapshot;
    require(
        report.is_clean() && native.clean && native.resource_cleanup_clean,
        &format!("unclean Core: {report:?}"),
    )?;
    require(
        snapshot.accepted == expected
            && snapshot.reports_completed == expected
            && snapshot.tasks_started == expected
            && snapshot.tasks_finished == expected
            && snapshot.tasks_joined == expected,
        "frontend population did not finish exactly once",
    )?;
    require(
        snapshot.active == 0
            && snapshot.handshakes == 0
            && snapshot.sockets == 0
            && snapshot.reserved_active == 0
            && snapshot.reserved_handshakes == 0
            && snapshot.frontend_tasks == 0
            && snapshot.session_future_bytes == 0
            && snapshot.relay_socket_reads_pending == 0
            && snapshot.relay_socket_writes_pending == 0,
        "frontend/socket/permit population not zero",
    )?;
    require(
        snapshot.records_dropped == 0 && snapshot.task_panics == 0 && snapshot.tasks_aborted == 0,
        "missing records or unexpected task termination",
    )?;
    require(
        snapshot.driver.worker_threads == 0
            && snapshot.driver.tasks == 0
            && snapshot.driver.sessions == 0
            && snapshot.driver.admissions == 0
            && snapshot.driver.endpoints == 0,
        "driver still owns resources",
    )?;
    let endpoint = native
        .endpoint
        .as_ref()
        .ok_or_else(|| fail("missing endpoint terminal report"))?;
    require(
        endpoint.parent.is_quiescent()
            && endpoint.sessions_remaining == 0
            && endpoint.admissions_remaining == 0
            && endpoint.close_errors == 0
            && !endpoint.shutdown_bound_exceeded,
        "endpoint/parent did not join",
    )
}

fn successful_record(
    record: &CoreNativeH2SocksSessionRecord,
    peer: SocketAddr,
    mode: &str,
    case: BusinessCase,
) -> io::Result<()> {
    let report = &record.report;
    let counters = &report.counters;
    let down = CORE_DOWNLINK.len() + if case.banner { CORE_BANNER.len() } else { 0 };
    require(
        record.id == 1 && record.peer_addr == peer,
        "record lost actual socket identity",
    )?;
    require(
        report.connect_reply == Some(SocksReplyCode::Succeeded) && report.close_error.is_none(),
        "reply/close result changed",
    )?;
    require(
        counters.uplink.read_bytes == CORE_UPLINK.len() as u64
            && counters.uplink.committed_bytes == CORE_UPLINK.len() as u64
            && counters.downlink.read_bytes == down as u64
            && counters.downlink.committed_bytes == down as u64,
        "directional byte accounting changed",
    )?;
    require(
        counters.pipeline_bytes <= CORE_UPLINK.len()
            && counters.pipeline_committed == counters.pipeline_bytes,
        "pipeline transferred more than once",
    )?;
    if case.wire == Wire::Combined {
        require(
            counters.pipeline_bytes != 0,
            "combined case did not actually retain pipeline bytes",
        )?;
    }
    if case.wire == Wire::Fragmented {
        let minimum = if case.auth == CoreAuth::Password {
            3
        } else {
            2
        };
        require(
            counters.handshake_partial_reads > minimum,
            "fragmented stimulus was not observed across extra reads",
        )?;
    }
    let reply = report
        .timings
        .connect_reply
        .ok_or_else(|| fail("reply commit not observed"))?;
    let submitted = report
        .timings
        .first_upload_submitted
        .ok_or_else(|| fail("application submission not observed"))?;
    require(
        reply <= submitted,
        "application submitted before full SOCKS success",
    )?;
    if case.banner {
        require(
            report
                .timings
                .first_download
                .zip(report.timings.first_upload)
                .is_some_and(|(down, up)| down <= up),
            "server-first banner did not precede application upload",
        )?;
    }
    require(
        counters.uplink.first_write_failure.is_none()
            && counters.downlink.first_write_failure.is_none(),
        "typed write failure on successful case",
    )?;
    if mode == "packet-up" {
        require(
            matches!(
                report.result,
                Ok(AsyncH2SocksSessionTermination::PacketClosed { .. })
            ) && report
                .payload_progress
                .is_some_and(|p| p.submitted() == CORE_UPLINK.len() && p.uncertain() == 0)
                && report.exact_ack_observed.is_some()
                && report.upload_end.is_none(),
            "Packet ending/progress changed",
        )?;
    } else {
        require(
            report.result == Ok(AsyncH2SocksSessionTermination::StreamingDirectionsClosed)
                && report.upload_end.is_some()
                && report.timings.upload_eof.is_some()
                && report.timings.downlink_eof.is_some()
                && report.payload_progress.is_none()
                && report.exact_ack_observed.is_none()
                && report.timings.first_upload_exact_acked.is_none(),
            "stream ending or Packet N/A changed",
        )?;
    }
    Ok(())
}

fn server_finished(server: &FixtureReport) -> io::Result<()> {
    require(
        server.targets == 1 && server.observations == 1,
        "target/Reality population changed",
    )?;
    let endpoint = server
        .server
        .endpoint()
        .ok_or_else(|| fail("server endpoint missing"))?;
    require(
        endpoint.applications_received() == 1
            && endpoint.application_failures() == 0
            && endpoint.application_cleanup_failures() == 0
            && endpoint.applications_aborted_on_shutdown() == 0
            && !endpoint.shutdown_timed_out(),
        "server application did not finish cleanly",
    )?;
    require(
        server.server.h2().route_failures() == 0 && server.server.h2().request_panics() == 0,
        "server H2 route/owner failure",
    )
}

fn business(mode: &'static str, case: BusinessCase, routes: bool) -> io::Result<()> {
    let fixture = Fixture::start_core_exchange(mode, case.banner)?;
    let target_state = Arc::clone(&fixture.target_state);
    let reserved = reservation()?;
    let address = reserved.local_addr()?;
    let mut json = fixture.core_config(address, case.auth, routes);
    if routes {
        // A legal IPv4 source and an explicit VLESS route must actually work.
        let mut value: serde_json::Value = serde_json::from_str(&json).map_err(fail)?;
        value["outbound"][0]["dial"] = serde_json::json!({"bindAddress4": "127.0.0.1"});
        json = value.to_string();
    }
    let StartedCore {
        core,
        control,
        address,
        network,
        resolver_calls,
    } = fixture::start_core(&json, reserved, case.builder)?;
    let outcome = exchange(address, fixture.target_address, mode, case);
    let settled = if outcome.is_ok() {
        wait_sessions(&control, 1)
    } else {
        Ok(())
    };
    let report = core.shutdown().map_err(fail);
    let records = control.drain_native_h2_socks_sessions();
    let snapshot = control.native_h2_socks_snapshot();
    let memory = control.native_h2_socks_memory_snapshot();
    let server = fixture.finish();
    eprintln!(
        "H2_CORE05_BUSINESS mode={mode} case={} auth={:?} wire={:?} builder={:?} routes={routes} exchange={outcome:?} settled={settled:?} core={report:?} records={records:?} target={:?} server={server:?}",
        case.name,
        case.auth,
        case.wire,
        case.builder,
        target_state.core_observation()
    );
    let peer = outcome?;
    settled?;
    let report = report?;
    owners(&report, 1)?;
    let finished = report.native_h2_socks().unwrap().snapshot;
    require(
        finished.cancelled == 0
            && finished.session_errors == 0
            && finished.address_rejected == 0
            && finished.blocked == 0
            && finished.packet_closed == usize::from(mode == "packet-up")
            && finished.streaming_closed == usize::from(mode != "packet-up"),
        "normal completion was replaced by cancellation/error",
    )?;
    require(records.len() == 1, "one Core session record required")?;
    require(
        snapshot == report.native_h2_socks().map(|r| r.snapshot),
        "retained CoreControl lost terminal snapshot",
    )?;
    require(
        memory.is_some_and(|m| m.queue_len == 0),
        "record drain did not transfer storage",
    )?;
    successful_record(&records[0], peer, mode, case)?;
    let observed = target_state
        .core_observation()
        .ok_or_else(|| fail("target observations missing"))?;
    require(
        observed.received == CORE_UPLINK
            && observed.target_eof
            && observed.sent_bytes
                == CORE_DOWNLINK.len() + if case.banner { CORE_BANNER.len() } else { 0 }
            && observed.banner_before_uplink == case.banner
            && observed.tail_after_uplink_eof == (mode != "packet-up"),
        "target bytes/EOF ordering changed",
    )?;
    server_finished(&server?)?;
    if case.builder == CoreBuilder::Injected {
        require(
            resolver_calls.load(Ordering::Acquire) == 0,
            "injected resolver was called",
        )?;
    }
    require(
        network.report().failures() == 0 && network.report().connects_completed() != 0,
        "successful route did not use the real platform socket",
    )?;
    drop(TcpListener::bind(address)?);
    eprintln!(
        "H2_CORE05_CASE_PASS mode={mode} case={} sessions=1 records=1 target_eof=true owners_joined=true",
        case.name
    );
    Ok(())
}

#[test]
#[ignore = "nine bounded real Native Core auth/wire cases; explicit local Reality/H2 run"]
fn native_h2_core_auth_wire_and_pipeline() -> io::Result<()> {
    let mut completed = 0;
    for mode in MODES {
        for case in AUTH_CASES {
            business(mode, case, false)?;
            completed += 1;
        }
    }
    require(completed == 9, "K1 internal population changed")?;
    eprintln!("H2_CORE05_K1 cases=9 completed={completed} modes=3");
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum Rejection {
    Method,
    Password,
    Udp,
    Domain,
    Ipv6,
    Blackhole,
}
const REJECTIONS: [Rejection; 6] = [
    Rejection::Method,
    Rejection::Password,
    Rejection::Udp,
    Rejection::Domain,
    Rejection::Ipv6,
    Rejection::Blackhole,
];

fn reject(address: SocketAddr, case: Rejection) -> io::Result<SocketAddr> {
    let mut client = client(address)?;
    let peer = client.local_addr()?;
    if matches!(case, Rejection::Method) {
        client.write_all(&[5, 1, 0])?;
        read_two(&mut client, [5, 255])?;
    } else {
        client.write_all(&[5, 1, 2])?;
        read_two(&mut client, [5, 2])?;
        let mut auth = password_request(if matches!(case, Rejection::Password) {
            b"wrong"
        } else {
            b"secret"
        });
        if matches!(case, Rejection::Password) {
            auth.extend_from_slice(&connect_request("127.0.0.1:7".parse().unwrap(), 1));
            auth.extend_from_slice(b"must-not-escape");
        }
        client.write_all(&auth)?;
        read_two(
            &mut client,
            if matches!(case, Rejection::Password) {
                [1, 1]
            } else {
                [1, 0]
            },
        )?;
        if !matches!(case, Rejection::Password) {
            let (request, code) = match case {
                Rejection::Udp => (connect_request("127.0.0.1:7".parse().unwrap(), 3), 7),
                Rejection::Domain => (b"\x05\x01\x00\x03\x0bexample.com\x00\x50".to_vec(), 8),
                Rejection::Ipv6 => {
                    let mut request = vec![5, 1, 0, 4];
                    request.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
                    request.extend_from_slice(&80_u16.to_be_bytes());
                    (request, 8)
                }
                Rejection::Blackhole => (connect_request("127.0.0.2:7".parse().unwrap(), 1), 2),
                _ => unreachable!(),
            };
            client.write_all(&request)?;
            connect_reply(&mut client, address, code)?;
        }
    }
    eof(&mut client)?;
    Ok(peer)
}

fn rejection_record(
    record: &CoreNativeH2SocksSessionRecord,
    case: Rejection,
    peer: SocketAddr,
) -> io::Result<()> {
    require(
        record.peer_addr == peer,
        "rejection record lost socket identity",
    )?;
    let report = &record.report;
    match case {
        Rejection::Domain | Rejection::Ipv6 => require(
            report.result == Ok(AsyncH2SocksSessionTermination::AddressRejected)
                && report.connect_reply == Some(SocksReplyCode::AddressTypeNotSupported),
            "address rejection changed",
        )?,
        Rejection::Blackhole => require(
            report.result == Ok(AsyncH2SocksSessionTermination::Blocked)
                && report.connect_reply == Some(SocksReplyCode::ConnectionNotAllowed),
            "Blackhole must remain successful Blocked termination after its actual reply",
        )?,
        Rejection::Method | Rejection::Password => {
            let expected = if matches!(case, Rejection::Method) {
                SocksHandshakeRejection::NoAcceptableMethod
            } else {
                SocksHandshakeRejection::InvalidCredentials
            };
            require(
                report.result
                    == Err(AsyncSocksSessionError::Session(
                        SocksSessionError::Handshake(SocksHandshakeIoError::Rejected(expected)),
                    ))
                    && report.connect_reply.is_none(),
                "method/auth rejection was reclassified",
            )?;
        }
        Rejection::Udp => require(
            report.result
                == Err(AsyncSocksSessionError::Session(
                    SocksSessionError::Handshake(SocksHandshakeIoError::Machine(
                        SocksHandshakeError::ConnectRejected {
                            wire: SocksWireError::UnsupportedCommand { command: 3 },
                            reply: SocksReplyCode::CommandNotSupported,
                        },
                    )),
                ))
                && report.connect_reply == Some(SocksReplyCode::CommandNotSupported),
            "UDP rejection changed",
        )?,
    }
    require(
        report.payload_progress.is_none()
            && report.close_error.is_none()
            && report.counters.uplink.read_bytes == 0
            && report.counters.downlink.read_bytes == 0,
        "rejection acquired a transport/application owner",
    )
}

fn no_outbound(sentinel: &TcpListener) -> io::Result<()> {
    match sentinel.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(error) => Err(error),
        Ok((socket, _)) => {
            drop(socket);
            Err(fail("rejected case dialled physical outbound"))
        }
    }
}

#[test]
#[ignore = "eighteen exact real SOCKS rejections and three allowed-route controls"]
fn native_h2_core_rejections_and_blackhole_never_dial() -> io::Result<()> {
    let mut rejected = 0;
    let mut positive = 0;
    for mode in MODES {
        let sentinel = reservation()?;
        sentinel.set_nonblocking(true)?;
        let reserved = reservation()?;
        let json = fixture::core_config_json(
            mode,
            reserved.local_addr()?,
            sentinel.local_addr()?,
            CoreAuth::Password,
            true,
        );
        let StartedCore {
            core,
            control,
            address,
            network,
            resolver_calls,
        } = fixture::start_core(&json, reserved, CoreBuilder::Injected)?;
        let business = REJECTIONS
            .into_iter()
            .map(|case| reject(address, case).map(|peer| (case, peer)))
            .collect::<io::Result<Vec<_>>>();
        let settled = if business.is_ok() {
            wait_sessions(&control, 6)
        } else {
            Ok(())
        };
        let report = core.shutdown().map_err(fail);
        let records = control.drain_native_h2_socks_sessions();
        eprintln!(
            "H2_CORE05_REJECT mode={mode} wire={business:?} settled={settled:?} core={report:?} records={records:?}"
        );
        let peers = business?;
        settled?;
        let report = report?;
        owners(&report, 6)?;
        require(records.len() == 6, "K2 rejection population lost records")?;
        for (case, peer) in peers {
            let matches: Vec<_> = records
                .iter()
                .filter(|record| record.peer_addr == peer)
                .collect();
            require(
                matches.len() == 1,
                "rejection record identity was missing/duplicated",
            )?;
            rejection_record(matches[0], case, peer)?;
            eprintln!("H2_CORE05_REJECT_PASS mode={mode} case={case:?} peer={peer}");
            rejected += 1;
        }
        let snapshot = report.native_h2_socks().unwrap().snapshot;
        require(
            snapshot.address_rejected == 2
                && snapshot.blocked == 1
                && snapshot.session_errors == 3
                && snapshot.cancelled == 0
                && snapshot.packet_closed == 0
                && snapshot.streaming_closed == 0,
            "rejection category population changed",
        )?;
        require(
            report.dispatcher().established() == 0
                && network.report() == PlatformNetworkReport::default()
                && resolver_calls.load(Ordering::Acquire) == 0,
            "rejection entered outbound I/O or injected DNS",
        )?;
        no_outbound(&sentinel)?;
        let parent = report
            .native_h2_socks()
            .unwrap()
            .endpoint
            .as_ref()
            .unwrap()
            .parent;
        require(
            parent.h2_connections == 0 && parent.parent_tasks_started == 0,
            "rejection allocated a parent",
        )?;
        drop(TcpListener::bind(address)?);
        let case = BusinessCase {
            name: "allowed_ipv4_source_and_vless_route",
            auth: CoreAuth::Password,
            wire: Wire::Combined,
            banner: false,
            builder: CoreBuilder::Injected,
        };
        business_case_route(mode, case)?;
        positive += 1;
    }
    require(
        rejected == 18 && positive == 3,
        "K2 internal population changed",
    )?;
    eprintln!("H2_CORE05_K2 rejections={rejected} allowed_routes={positive} completed=21");
    Ok(())
}

fn business_case_route(mode: &'static str, case: BusinessCase) -> io::Result<()> {
    business(mode, case, true)
}

fn with_json(base: &serde_json::Value, edit: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut value = base.clone();
    edit(&mut value);
    value.to_string()
}

#[derive(Clone, Copy, Debug)]
enum ScopeError {
    Native(&'static str),
    Endpoint,
    InboundCount,
    NativeVlessExecutionModeConflict,
}

#[test]
fn native_h2_core_static_scope_rejects_after_valid_parse() -> io::Result<()> {
    let sentinel = reservation()?;
    sentinel.set_nonblocking(true)?;
    let reserved = reservation()?;
    let second_reserved = reservation()?;
    let base = fixture::core_config_json(
        "stream-one",
        reserved.local_addr()?,
        sentinel.local_addr()?,
        CoreAuth::NoAuth,
        false,
    );
    let base_value: serde_json::Value = serde_json::from_str(&base).map_err(fail)?;
    let encrypted_value = {
        let mut value = base_value.clone();
        value["outbound"][0]["settings"]["encryption"] = serde_json::json!({
            "mode": "random",
            "rtt": "1rtt",
            "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
            "publicKeys": [fixture::PUBLIC]
        });
        value
    };
    let encrypted_base = encrypted_value.to_string();
    let scope = scope_cases(
        &base_value,
        &encrypted_value,
        second_reserved.local_addr()?.port(),
    );
    require(scope.len() == 13, "K3 scenario list changed")?;
    let mut accepted = 0;
    let mut rejected = 0;
    for builder in [CoreBuilder::Injected, CoreBuilder::Configured] {
        let network = fixture::core_platform(true);
        let calls = Arc::new(AtomicUsize::new(0));
        for positive_json in [&base, &encrypted_base] {
            let good = parse_native_config_json(positive_json)
                .map_err(|error| fail(format!("positive fixture JSON/parser failure: {error}")))?;
            let prepared =
                fixture::prepare_core(good, builder, network.clone(), Arc::clone(&calls))
                    .map_err(fail)?;
            require(
                prepared.status().socks_execution_mode()
                    == CoreSocksExecutionMode::NativeH2Experimental,
                "positive prepare selected another mode",
            )?;
            drop(prepared);
            accepted += 1;
        }
        for (name, json, expected) in &scope {
            let parsed = parse_native_config_json(json).map_err(|error| {
                fail(format!(
                    "K3 fixture/parser failure {name}/{builder:?}; NOT a Native scope pass: {error}"
                ))
            })?;
            let outcome =
                fixture::prepare_core(parsed, builder, network.clone(), Arc::clone(&calls));
            let matched = scope_error_matches(expected, outcome.as_ref().err());
            require(
                matched,
                &format!("K3 Native prepare category mismatch {name}/{builder:?}: {outcome:?}"),
            )?;
            require(
                network.report() == PlatformNetworkReport::default(),
                "pure Native prepare performed platform I/O",
            )?;
            if builder == CoreBuilder::Injected {
                require(
                    calls.load(Ordering::Acquire) == 0,
                    "pure Native prepare called injected resolver",
                )?;
            }
            no_outbound(&sentinel)?;
            rejected += 1;
            eprintln!(
                "H2_CORE05_SCOPE_PASS builder={builder:?} case={name} parser=accepted native_prepare=rejected start_called=false platform_sockets=0"
            );
        }
    }
    require(
        accepted == 4 && rejected == 26,
        "K3 internal population changed",
    )?;
    eprintln!(
        "H2_CORE05_K3 builders=2 positive_prepare={accepted} parser_accepted_negative={rejected} native_rejected={rejected}"
    );
    Ok(())
}

#[path = "core_host_h2_lifecycle_tests.rs"]
mod lifecycle_tests;

#[path = "core_host_h2_partial_reply_tests.rs"]
mod partial_reply_tests;

#[path = "core_host_h2_reply_gate_tests.rs"]
mod reply_gate_tests;

#[path = "core_host_h2_reset_proof_tests.rs"]
mod reset_proof_tests;

#[path = "core_host_h2_isolation_tests.rs"]
mod isolation_tests;

type ScopeCase = (&'static str, String, ScopeError);
fn scope_cases(
    base: &serde_json::Value,
    encrypted: &serde_json::Value,
    second_port: u16,
) -> Vec<ScopeCase> {
    vec![
        (
            "dns",
            with_json(base, |v| {
                v["dns"] = serde_json::json!({
                    "resolvers": [{
                        "tag": "r",
                        "type": "udp",
                        "server": {"address": "127.0.0.1", "port": 53}
                    }],
                    "final": "r"
                });
            }),
            ScopeError::Native("configured DNS"),
        ),
        (
            "physical_domain",
            with_json(base, |v| {
                v["outbound"][0]["server"]["address"] = serde_json::json!("scope.invalid");
            }),
            ScopeError::Native("non-IPv4 physical server"),
        ),
        (
            "physical_ipv6",
            with_json(base, |v| {
                v["outbound"][0]["server"]["address"] = serde_json::json!("::1");
            }),
            ScopeError::Native("non-IPv4 physical server"),
        ),
        (
            "non_loopback_listener",
            with_json(base, |v| {
                v["inbound"][0]["listen"]["address"] = serde_json::json!("192.0.2.1");
            }),
            ScopeError::Native("non-IPv4-loopback listener"),
        ),
        (
            "ipv6_listener",
            with_json(base, |v| {
                v["inbound"][0]["listen"]["address"] = serde_json::json!("::1");
            }),
            ScopeError::Native("non-IPv4-loopback listener"),
        ),
        (
            "multiple_inbounds",
            with_json(base, |v| {
                let mut second = v["inbound"][0].clone();
                second["tag"] = serde_json::json!("second");
                second["listen"]["port"] = serde_json::json!(second_port);
                v["inbound"].as_array_mut().unwrap().push(second);
            }),
            ScopeError::InboundCount,
        ),
        (
            "multiple_vless",
            with_json(base, |v| {
                let mut second = v["outbound"][0].clone();
                second["tag"] = serde_json::json!("other");
                v["outbound"].as_array_mut().unwrap().push(second);
            }),
            ScopeError::Native("VLESS outbound count"),
        ),
        (
            "no_vless",
            with_json(base, |v| {
                v["outbound"] = serde_json::json!([{
                    "tag": "other",
                    "protocol": "socks",
                    "server": {"address": "127.0.0.1", "port": 9}
                }]);
                v["route"] = serde_json::json!({"final": "other"});
            }),
            ScopeError::NativeVlessExecutionModeConflict,
        ),
        (
            "freedom",
            with_json(base, |v| {
                v["outbound"]
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::json!({"protocol": "direct", "tag": "direct"}));
            }),
            ScopeError::Native("Freedom outbound"),
        ),
        (
            "plain_h2c",
            with_json(base, |v| {
                v["outbound"][0].as_object_mut().unwrap().remove("security");
                if let Some(settings) = v["outbound"][0]["transport"]["settings"].as_object_mut() {
                    settings.remove("httpVersion");
                }
            }),
            ScopeError::Endpoint,
        ),
        (
            "ordinary_tls_http1_in_h2_mode",
            with_json(base, |v| {
                v["outbound"][0]["security"] = serde_json::json!({
                    "type": "tls",
                    "settings": {"serverName": "www.microsoft.com", "alpn": ["http/1.1"]}
                });
                if let Some(settings) = v["outbound"][0]["transport"]["settings"].as_object_mut() {
                    settings.remove("httpVersion");
                }
            }),
            ScopeError::Endpoint,
        ),
        (
            "raw_tcp",
            with_json(base, |v| {
                v["outbound"][0]["transport"] = serde_json::json!({"type": "tcp"});
                v["outbound"][0].as_object_mut().unwrap().remove("security");
            }),
            ScopeError::Endpoint,
        ),
        (
            "vision",
            with_json(encrypted, |v| {
                v["outbound"][0]["settings"]["flow"] = serde_json::json!("vision");
            }),
            ScopeError::Native("VLESS flow"),
        ),
    ]
}

fn scope_error_matches(expected: &ScopeError, error: Option<&CorePrepareError>) -> bool {
    match (expected, error) {
        (
            ScopeError::Native(expected),
            Some(CorePrepareError::NativeH2Socks(CoreNativeH2SocksPrepareError::Unsupported(
                actual,
            ))),
        ) => expected == actual,
        (
            ScopeError::Endpoint,
            Some(CorePrepareError::NativeH2Socks(CoreNativeH2SocksPrepareError::Endpoint {
                ..
            })),
        )
        | (
            ScopeError::InboundCount,
            Some(CorePrepareError::TooManyInbounds { count: 2, limit: 1 }),
        )
        | (
            ScopeError::NativeVlessExecutionModeConflict,
            Some(CorePrepareError::NativeVlessExecutionModeConflict),
        ) => true,
        _ => false,
    }
}
