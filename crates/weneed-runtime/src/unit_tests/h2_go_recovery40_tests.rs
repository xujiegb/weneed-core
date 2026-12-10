// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real fixed-Go fault tests, distinct from fallback/normal performance matrices.
use crate::h2_go_test_support::fixture;
use crate::h2_recovery_probe40::{Probe, Registry};
use crate::{
    AllowAllSocketPolicy, CoreInstanceBuilder, CoreSocksExecutionMode, H2AckQualification,
    PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    UploadReadyVlessXhttpH2AsyncSession, VlessXhttpClientEndpointPlan,
    VlessXhttpH2AsyncClientEndpoint, VlessXhttpH2AsyncDriver, VlessXhttpH2AsyncPacketWriteHalf,
    VlessXhttpH2AsyncReadHalf,
};
use weneed_reality_server_flight::CancellationToken;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use weneed_config_adapter::parse_core_config_json;
use weneed_routing_core::{Destination, FirstAddress, Host, Network};

const IO: Duration = Duration::from_secs(15);
const EXIT: Duration = Duration::from_secs(5);
const PREFIX: usize = 512;
const TOTAL: usize = 8192;
fn fail(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}
fn require(value: bool, text: &str) -> io::Result<()> {
    if value { Ok(()) } else { Err(fail(text)) }
}
fn upload() -> Vec<u8> {
    (0_i32..4096)
        .map(|n| ((n * 17 + 41) % 251).to_le_bytes()[0])
        .collect()
}
fn download() -> Vec<u8> {
    (0..TOTAL)
        .map(|n| ((n * 29 + 13) % 253).to_le_bytes()[0])
        .collect()
}
fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    )
}

#[derive(Clone, Copy)]
enum Release {
    Tail,
    Lost,
    Stop,
}
struct Target {
    address: SocketAddr,
    release: mpsc::SyncSender<Release>,
    owner: Option<JoinHandle<io::Result<String>>>,
}
impl Target {
    fn start() -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let (release, released) = mpsc::sync_channel(1);
        let owner = thread::spawn(move || {
            let deadline = Instant::now() + IO;
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        if released.try_recv().is_ok() {
                            return Err(fail("target stopped before actual accept"));
                        }
                        if Instant::now() >= deadline {
                            return Err(fail("target accept deadline"));
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => return Err(error),
                }
            };
            // Accepted Windows sockets inherit the nonblocking listener mode;
            // this fixed target worker uses blocking reads with original IO
            // timeouts, so explicitly restore its intended socket mode.
            socket.set_nonblocking(false)?;
            fixture::set_socket_timeouts(&socket).map_err(fail)?;
            let peer = socket.peer_addr()?;
            let mut actual = vec![0; upload().len()];
            socket.read_exact(&mut actual)?;
            require(actual == upload(), "target upload mismatch/replay")?;
            socket.write_all(&download()[..PREFIX])?;
            let release = released.recv_timeout(IO).map_err(fail)?;
            match release {
                Release::Tail => {
                    socket.write_all(&download()[PREFIX..])?;
                    socket.shutdown(Shutdown::Write)?;
                }
                Release::Lost => {}
                Release::Stop => {
                    let _ = socket.shutdown(Shutdown::Both);
                    return Err(fail("target cleanup stop"));
                }
            }
            let mut extra = [0; 1];
            let terminal = socket.read(&mut extra);
            // The fixed peer process was actually killed in Lost; only reset/EOF
            // is expected here, never arbitrary application payload or timeout.
            match (release, terminal) {
                (_, Ok(0)) => {}
                (Release::Lost, Err(error))
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                    ) => {}
                (_, result) => {
                    return Err(fail(format!("target trailing data/terminal: {result:?}")));
                }
            }
            Ok(format!(
                "address={address};peer={peer};accepted=1;uploaded={};prefix={PREFIX};tail={};no_extra_uplink=true;joined=true",
                actual.len(),
                matches!(release, Release::Tail)
            ))
        });
        Ok(Self {
            address,
            release,
            owner: Some(owner),
        })
    }
    fn release(&self, mode: Release) -> io::Result<()> {
        self.release.send(mode).map_err(fail)
    }
    fn join(&mut self) -> io::Result<String> {
        self.owner
            .take()
            .ok_or_else(|| fail("target already joined"))?
            .join()
            .map_err(|_| fail("target panic"))?
    }
}
impl Drop for Target {
    fn drop(&mut self) {
        if self.owner.is_some() {
            let _ = self.release.try_send(Release::Stop);
            let _ = self.join();
        }
    }
}

struct PeerOwner {
    binary: PathBuf,
    config: PathBuf,
    address: SocketAddr,
    dir: PathBuf,
    server: Option<fixture::ManagedXray>,
    generation: usize,
}
impl PeerOwner {
    fn start(peer: fixture::Peer, dir: &Path, observation: SocketAddr) -> io::Result<Self> {
        let (binary, hash) = fixture::registered_peer(peer).map_err(fail)?;
        let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = reservation.local_addr()?;
        let config = dir.join("server.json");
        fs::write(
            &config,
            fixture::server_json("packet-up", address, observation),
        )?;
        fs::write(
            dir.join("fixed-peer.txt"),
            format!(
                "label={}\npath={}\nsha256={hash}\n",
                peer.identity().0,
                binary.display()
            ),
        )?;
        let mut preflight = fixture::ManagedXray::spawn(
            &binary,
            &config,
            dir.join("preflight.log"),
            dir.join("preflight-process.txt"),
            true,
        )
        .map_err(fail)?;
        require(
            preflight.wait_for_exit(EXIT).map_err(fail)?.success(),
            "original Go config preflight failed",
        )?;
        drop(reservation);
        let mut owner = Self {
            binary,
            config,
            address,
            dir: dir.to_owned(),
            server: None,
            generation: 0,
        };
        owner.launch()?;
        Ok(owner)
    }
    fn launch(&mut self) -> io::Result<()> {
        require(
            self.server.is_none() && self.generation < 2,
            "bounded Go generations exceeded",
        )?;
        self.generation += 1;
        let mut server = fixture::ManagedXray::spawn(
            &self.binary,
            &self.config,
            self.dir.join(format!("server{}.log", self.generation)),
            self.dir
                .join(format!("server{}-process.txt", self.generation)),
            false,
        )
        .map_err(fail)?;
        fixture::wait_for_server_ready(self.address, &mut server).map_err(fail)?;
        eprintln!(
            "H2_RECOVERY40_GO generation={} pid={} address={}",
            self.generation,
            server.pid(),
            self.address
        );
        self.server = Some(server);
        Ok(())
    }
    fn stop(&mut self) -> io::Result<()> {
        if let Some(mut server) = self.server.take() {
            server.terminate().map_err(fail)?;
        }
        Ok(())
    }
    fn restart(&mut self) -> io::Result<()> {
        self.stop()?;
        self.launch()
    }
}

async fn exact_read(reader: &mut VlessXhttpH2AsyncReadHalf, count: usize) -> io::Result<Vec<u8>> {
    let mut result = vec![0; count];
    let mut offset = 0;
    while offset < count {
        let read = reader.read(&mut result[offset..]).await?;
        require(read > 0, "premature native EOF")?;
        offset += read;
    }
    Ok(result)
}
async fn exact_tail(reader: &mut VlessXhttpH2AsyncReadHalf) -> io::Result<()> {
    require(
        exact_read(reader, TOTAL - PREFIX).await? == download()[PREFIX..],
        "resumed native tail differs/replayed",
    )?;
    let mut extra = [0; 1];
    require(
        reader.read(&mut extra).await? == 0,
        "native trailing downlink bytes",
    )
}
fn socks_open(address: SocketAddr, target: SocketAddr) -> io::Result<TcpStream> {
    let std::net::IpAddr::V4(ip) = target.ip() else {
        return Err(fail("literal IPv4 required"));
    };
    let mut socket = TcpStream::connect(address)?;
    fixture::set_socket_timeouts(&socket).map_err(fail)?;
    let mut bytes = vec![5, 1, 0, 5, 1, 0, 1];
    bytes.extend(ip.octets());
    bytes.extend(target.port().to_be_bytes());
    bytes.extend(upload());
    socket.write_all(&bytes)?;
    let mut method = [0; 2];
    socket.read_exact(&mut method)?;
    require(method == [5, 0], "SOCKS method failure")?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply)?;
    require(reply[..4] == [5, 0, 0, 1], "SOCKS CONNECT failure")?;
    let mut prefix = vec![0; PREFIX];
    socket.read_exact(&mut prefix)?;
    require(prefix == download()[..PREFIX], "SOCKS prefix mismatch")?;
    Ok(socket)
}
fn socks_tail(socket: &mut TcpStream) -> io::Result<()> {
    let mut tail = vec![0; TOTAL - PREFIX];
    socket.read_exact(&mut tail)?;
    require(
        tail == download()[PREFIX..],
        "resumed SOCKS tail differs/replayed",
    )?;
    let mut extra = [0; 1];
    require(
        socket.read(&mut extra)? == 0,
        "SOCKS trailing downlink bytes",
    )
}
fn record_probes(dir: &Path, registry: &Registry) -> io::Result<()> {
    for (index, probe) in registry.all().iter().enumerate() {
        let events = probe.events();
        let bodies = probe
            .bodies()
            .iter()
            .map(|body| {
                format!(
                    "generation={};resume={};at={:?};join={:?}",
                    body.generation,
                    body.delivered,
                    body.at,
                    body.receipt.join_outcome()
                )
            })
            .collect::<Vec<_>>();
        fs::write(
            dir.join(format!("protocol-{index}.txt")),
            format!(
                "protocol={}\nevents={events:#?}\nbodies={bodies:#?}\n",
                probe.protocol
            ),
        )?;
        events?;
        require(
            probe.bodies().iter().all(|body| {
                body.receipt.join_outcome().is_some_and(|outcome| {
                    !outcome.is_panicked()
                        && outcome != crate::xhttp_h2_parent::H2RequestJoinOutcome::NotStarted
                })
            }),
            "original body receipt did not reach an actual non-panicked terminal owner join",
        )?;
    }
    Ok(())
}
fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut encoded = String::with_capacity(64);
    for &byte in digest.as_ref() {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 15)]));
    }
    encoded
}
fn bind_raw_files(dir: &Path) -> io::Result<String> {
    use std::fmt::Write as _;
    let mut files = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    files.sort_by_key(std::fs::DirEntry::file_name);
    let mut lines = String::from("file\tbytes\tsha256\n");
    for file in files {
        require(
            file.file_type()?.is_file(),
            "unexpected nested raw evidence directory",
        )?;
        let bytes = fs::read(file.path())?;
        let hash = sha256_hex(&bytes);
        writeln!(
            lines,
            "{}\t{}\t{hash}",
            file.file_name().to_string_lossy(),
            bytes.len()
        )
        .expect("writing to a String cannot fail");
    }
    fs::write(dir.join("raw-sha256.tsv"), &lines)?;
    Ok(sha256_hex(lines.as_bytes()))
}
fn exact_packet(probe: &Probe) -> io::Result<()> {
    let proof = probe.proof()?;
    require(
        proof.live
            && proof.submitted == upload().len()
            && proof.acknowledged == upload().len()
            && proof.uncertain == 0
            && proof.exact_acked > 0
            && proof.unconfirmed == 0,
        &format!("exact ACK/progress/live proof missing: {proof:?}"),
    )
}
fn assert_recovery(probe: &Probe, original: u64, resume: u64) -> io::Result<()> {
    let bodies = probe.bodies();
    require(
        bodies.len() == 2
            && bodies[0].generation == original
            && bodies[1].generation > original
            && bodies[1].delivered == resume,
        "original and resumed body identities/offset not exactly two generations",
    )?;
    require(
        probe.delivered_offset() == resume + (TOTAL - PREFIX) as u64,
        "L1 delivered offset differs from exact app tail",
    )?;
    let events = probe.events()?;
    require(
        events
            .iter()
            .any(|event| event.kind == "rst-io-accepted" && event.generation == original),
        "original body RST not observed at IO",
    )?;
    require(
        events
            .iter()
            .filter(|event| event.kind == "Hello" && event.detail.starts_with("Ok("))
            .count()
            == 2,
        "missing/extra accepted HELLO",
    )
}

fn direct(peer: &mut PeerOwner, dir: &Path, fresh_loss: bool) -> io::Result<()> {
    let registry = Arc::new(Registry::default());
    let security = fixture::client_security();
    let config = parse_core_config_json(&fixture::client_json(
        "packet-up",
        "127.0.0.1:1080".parse().unwrap(),
        peer.address,
    ))
    .map_err(fail)?;
    let mut driver = VlessXhttpH2AsyncDriver::new(2048, EXIT)?;
    let endpoint = VlessXhttpClientEndpointPlan::from_outbound(
        &config.outbounds()[0],
        platform(),
        security.endpoint_policy(),
    )
    .map_err(fail)?
    .spawn_async_h2(
        &driver,
        peer.address,
        security.client_version(),
        Arc::clone(security.crypto_provider()),
        Arc::clone(security.fallback_verifier()),
    )
    .map_err(fail)?;
    endpoint.set_recovery40(Arc::clone(&registry));
    let mut targets = vec![Target::start()?];
    let primary = direct_business(
        &driver,
        &endpoint,
        peer,
        &mut targets,
        &registry,
        fresh_loss,
    );
    let endpoint_report = driver.block_on(endpoint.shutdown());
    let endpoint_counters = endpoint.counters();
    drop(endpoint);
    let driver_report = driver.shutdown();
    // Peer must close target-side resources before helpers are joined, including failure paths.
    let peer_stop = peer.stop();
    let target_reports = targets
        .iter_mut()
        .map(|target| {
            let _ = target.release.try_send(Release::Stop);
            target.join()
        })
        .collect::<Vec<_>>();
    let probes = record_probes(dir, &registry);
    fs::write(
        dir.join("direct-outcome.txt"),
        format!(
            "primary={primary:?}\nendpoint={endpoint_report:#?}\ncounters={endpoint_counters:#?}\ndriver={driver_report:#?}\npeer={peer_stop:?}\ntargets={target_reports:#?}\nprobes={probes:?}\n"
        ),
    )?;
    primary?;
    peer_stop?;
    probes?;
    assert_direct_population(&registry, fresh_loss, &endpoint_counters)?;
    for target in target_reports {
        target?;
    }
    assert_direct_endpoint(&endpoint_report, fresh_loss)?;
    let report = driver_report?;
    assert_direct_driver(&report)
}
fn direct_business(
    driver: &VlessXhttpH2AsyncDriver,
    endpoint: &VlessXhttpH2AsyncClientEndpoint,
    peer: &mut PeerOwner,
    targets: &mut Vec<Target>,
    registry: &Registry,
    fresh_loss: bool,
) -> io::Result<()> {
    let caller = CancellationToken::new();
    let (mut reader, mut writer) = open_direct(driver, endpoint, targets[0].address, &caller)?;
    let probe = registry.find(writer.session_id())?;
    exact_packet(&probe)?;
    let resume = probe.delivered_offset();
    require(resume >= PREFIX as u64, "missing real L1 delivered prefix")?;
    eprintln!(
        "H2_RECOVERY40_BOUND entry=direct protocol={} resume={} proof={:?}",
        probe.protocol,
        resume,
        probe.proof()?
    );
    if fresh_loss {
        lose_direct_session(peer, &targets[0], driver, &mut reader, &caller, &probe)?;
        let _ = driver.block_on(writer.close_write());
        drop(reader);
        drop(writer);
        targets.push(Target::start()?);
        let fresh_caller = CancellationToken::new();
        let (mut reader, mut writer) =
            open_direct(driver, endpoint, targets[1].address, &fresh_caller)?;
        let fresh = registry.find(writer.session_id())?;
        require(
            fresh.protocol != probe.protocol,
            "explicit fresh direct reused protocol id",
        )?;
        exact_packet(&fresh)?;
        targets[1].release(Release::Tail)?;
        driver
            .block_on(tokio_deadline(exact_tail(&mut reader), Instant::now() + IO))
            .map_err(fail)??;
        driver.block_on(writer.close_write())?;
        eprintln!(
            "H2_RECOVERY40_FRESH_SUCCESS entry=direct old={} new={} accepted_sessions=2",
            probe.protocol, fresh.protocol
        );
    } else {
        let deadline = Instant::now() + IO;
        let original = driver.block_on(probe.abort_original(deadline))?;
        let (tail, resumed) = driver.block_on(async {
            tokio::join!(
                tokio::time::timeout_at(deadline.into(), exact_tail(&mut reader)),
                async {
                    let body = probe
                        .wait_hello(original.generation, resume, deadline)
                        .await?;
                    targets[0].release(Release::Tail)?;
                    Ok::<_, io::Error>(body.generation)
                }
            )
        });
        tail.map_err(fail)??;
        resumed?;
        assert_recovery(&probe, original.generation, resume)?;
        require(
            !caller.is_cancelled(),
            "caller cancelled during positive same-session recovery",
        )?;
        driver.block_on(writer.close_write())?;
    }
    Ok(())
}

fn lose_direct_session(
    peer: &mut PeerOwner,
    target: &Target,
    driver: &VlessXhttpH2AsyncDriver,
    reader: &mut VlessXhttpH2AsyncReadHalf,
    caller: &CancellationToken,
    probe: &Probe,
) -> io::Result<()> {
    // Explicit independent fault: old fixed Go process/state is destroyed.
    // No caller/session/endpoint token is cancelled by this fixture.
    peer.restart()?;
    target.release(Release::Lost)?;
    require(
        !caller.is_cancelled(),
        "caller unexpectedly cancelled before old-session read",
    )?;
    let mut tail = [0; 1];
    let result = driver.block_on(tokio_deadline(
        async { reader.read(&mut tail).await },
        Instant::now() + IO,
    ));
    require(
        matches!(&result, Ok(Err(error)) if error.kind() != io::ErrorKind::TimedOut),
        &format!("old direct session did not fail exactly, result={result:?}"),
    )?;
    eprintln!(
        "H2_RECOVERY40_FRESH_REJECT entry=direct protocol={} proof={} read={result:?}",
        probe.protocol,
        probe.fresh_failure()?
    );
    let terminal_progress = probe.proof()?;
    require(
        terminal_progress.submitted == upload().len()
            && terminal_progress.acknowledged == upload().len()
            && terminal_progress.uncertain == 0
            && terminal_progress.unconfirmed == 0,
        "committed old direct upload changed across fresh failure",
    )?;
    eprintln!(
        "H2_RECOVERY40_TERMINAL_PROGRESS protocol={} proof={terminal_progress:?}",
        probe.protocol
    );
    Ok(())
}

async fn tokio_deadline<T>(
    future: impl std::future::Future<Output = T>,
    deadline: Instant,
) -> Result<T, tokio::time::error::Elapsed> {
    tokio::time::timeout_at(deadline.into(), future).await
}
fn open_direct(
    driver: &VlessXhttpH2AsyncDriver,
    endpoint: &VlessXhttpH2AsyncClientEndpoint,
    target: SocketAddr,
    caller: &CancellationToken,
) -> io::Result<(VlessXhttpH2AsyncReadHalf, VlessXhttpH2AsyncPacketWriteHalf)> {
    driver.block_on(async {
        let destination = Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port());
        let session = endpoint
            .begin(&destination, Instant::now() + IO, caller)
            .await
            .map_err(fail)?;
        let UploadReadyVlessXhttpH2AsyncSession::Packet {
            mut reader,
            mut writer,
        } = session
        else {
            return Err(fail("packet-up required"));
        };
        let bytes = upload();
        let mut offset = 0;
        while offset < bytes.len() {
            let sent = writer.write(&bytes[offset..]).await?;
            require(sent > 0, "zero native upload")?;
            offset += sent;
        }
        require(
            tokio::time::timeout(IO, exact_read(&mut reader, PREFIX))
                .await
                .map_err(fail)??
                == download()[..PREFIX],
            "native prefix mismatch",
        )?;
        Ok((reader, writer))
    })
}

fn core(peer: &mut PeerOwner, dir: &Path, fresh_loss: bool) -> io::Result<()> {
    let registry = Arc::new(Registry::default());
    let expected = if fresh_loss { 2 } else { 1 };
    let qualification = H2AckQualification::new(expected, 1, 256)?;
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let socks = reservation.local_addr()?;
    let config = parse_core_config_json(&fixture::client_json("packet-up", socks, peer.address))
        .map_err(fail)?;
    let mut security = fixture::client_security().with_h2_ack_qualification(qualification.clone());
    security.recovery40 = Some(Arc::clone(&registry));
    let prepared = CoreInstanceBuilder::new(
        config,
        fixture::NeverResolver,
        FirstAddress,
        platform(),
        fixture::core_policy(),
    )
    .with_vless_client(security)
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeH2Experimental)
    .prepare()
    .map_err(fail)?;
    drop(reservation);
    let core = prepared.start().map_err(fail)?;
    let control = core.control();
    // This reactor awaits observation/receipt futures only. Every transport,
    // ACK task and reconnect remains on the one actual Core-owned Native driver.
    let observation = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let mut targets = vec![Target::start()?];
    let primary = core_business(
        &CoreBusiness {
            socks,
            qualification: &qualification,
            registry: &registry,
            observation: &observation,
            control: &control,
            expected,
            fresh_loss,
        },
        peer,
        &mut targets,
    );
    let report = core.shutdown().map_err(fail);
    let peer_stop = peer.stop();
    let targets = targets
        .iter_mut()
        .map(|target| {
            let _ = target.release.try_send(Release::Stop);
            target.join()
        })
        .collect::<Vec<_>>();
    let probes = record_probes(dir, &registry);
    let snapshot = control.native_h2_socks_snapshot();
    let records = control.drain_native_h2_socks_sessions();
    let qualified = qualification.snapshot();
    fs::write(
        dir.join("core-outcome.txt"),
        format!(
            "primary={primary:?}\ncore={report:#?}\nsnapshot={snapshot:#?}\nrecords={records:#?}\nqualification={qualified:#?}\npeer={peer_stop:?}\ntargets={targets:#?}\nprobes={probes:?}\n"
        ),
    )?;
    primary?;
    peer_stop?;
    probes?;
    for target in targets {
        target?;
    }
    let report = report?;
    assert_core_recovery(
        &report, snapshot.as_ref(), &records, &qualified, expected, fresh_loss,
    )?;
    Ok(())
}

struct CoreBusiness<'a> {
    socks: SocketAddr,
    qualification: &'a H2AckQualification,
    registry: &'a Registry,
    observation: &'a tokio::runtime::Runtime,
    control: &'a crate::CoreControl,
    expected: usize,
    fresh_loss: bool,
}

fn core_business(
    context: &CoreBusiness<'_>,
    peer: &mut PeerOwner,
    targets: &mut Vec<Target>,
) -> io::Result<()> {
    let CoreBusiness {
        qualification,
        registry,
        observation,
        control,
        expected,
        ..
    } = *context;
    let mut socket = socks_open(context.socks, targets[0].address)?;
    let actual_peer = socket.local_addr()?;
    let session = qualification
        .find_session_by_socks_peer(actual_peer)
        .ok_or_else(|| fail("actual SOCKS peer absent from Core qualification"))?;
    let source = session.snapshot();
    let (probe, deadline) = core_source(&source, registry, actual_peer)?;
    let resume = probe.delivered_offset();
    require(
        resume >= PREFIX as u64,
        "Core original L1 delivered prefix missing",
    )?;
    eprintln!(
        "H2_RECOVERY40_BOUND entry=core peer={actual_peer} protocol={} resume={resume} source={source:?} proof={:?}",
        probe.protocol,
        probe.proof()?
    );
    if context.fresh_loss {
        lose_core_session(peer, &targets[0], &mut socket, &probe, actual_peer)?;
        drop(socket);
        targets.push(Target::start()?);
        let mut socket = socks_open(context.socks, targets[1].address)?;
        let peer2 = socket.local_addr()?;
        let source2 = qualification
            .find_session_by_socks_peer(peer2)
            .ok_or_else(|| fail("fresh actual Core source absent"))?
            .snapshot();
        let fresh = registry.find(
            source2
                .protocol_session_id
                .as_deref()
                .ok_or_else(|| fail("fresh actual protocol absent"))?,
        )?;
        require(
            peer2 != actual_peer
                && fresh.protocol != probe.protocol
                && source2.core_session != source.core_session,
            "explicit fresh SOCKS/Core source/protocol must differ",
        )?;
        let deadline = Instant::now() + IO;
        while exact_packet(&fresh).is_err() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(1));
        }
        exact_packet(&fresh)?;
        targets[1].release(Release::Tail)?;
        socks_tail(&mut socket)?;
        drop(socket);
        eprintln!(
            "H2_RECOVERY40_FRESH_SUCCESS entry=core old={} new={} old_peer={actual_peer} new_peer={peer2} accepted_sessions=2",
            probe.protocol, fresh.protocol
        );
    } else {
        let original = observation.block_on(probe.abort_original(deadline))?;
        observation.block_on(probe.wait_hello(original.generation, resume, deadline))?;
        targets[0].release(Release::Tail)?;
        socks_tail(&mut socket)?;
        assert_recovery(&probe, original.generation, resume)?;
        require(
            socket.local_addr()? == actual_peer,
            "same-session recovery changed local SOCKS",
        )?;
        drop(socket);
    }
    wait_core_owners(control, expected)?;
    Ok(())
}

fn core_source(
    source: &crate::H2AckQualificationSessionSnapshot,
    registry: &Registry,
    actual_peer: SocketAddr,
) -> io::Result<(Arc<Probe>, Instant)> {
    require(
        source.core_session.is_some() && source.socks_peer == Some(actual_peer),
        "Core source/actual peer missing",
    )?;
    let probe = registry.find(
        source
            .protocol_session_id
            .as_deref()
            .ok_or_else(|| fail("actual Core protocol absent"))?,
    )?;
    // ACK may complete after the target receives the packet, so observe the
    // original counters within the existing IO bound without synthesizing ACK.
    let deadline = Instant::now() + IO;
    while exact_packet(&probe).is_err() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(1));
    }
    exact_packet(&probe)?;
    Ok((probe, deadline))
}

fn lose_core_session(
    peer: &mut PeerOwner,
    target: &Target,
    socket: &mut TcpStream,
    probe: &Probe,
    actual_peer: SocketAddr,
) -> io::Result<()> {
    peer.restart()?;
    target.release(Release::Lost)?;
    let mut extra = [0; 1];
    let terminal = socket.read(&mut extra);
    require(
        matches!(&terminal, Ok(0))
            || matches!(&terminal, Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe)),
        "old SOCKS must reach actual error/EOF, not timeout or replayed data",
    )?;
    let rejection = probe.fresh_failure()?;
    eprintln!(
        "H2_RECOVERY40_FRESH_REJECT entry=core protocol={} original_socket={actual_peer} terminal={terminal:?} proof={rejection}",
        probe.protocol
    );
    Ok(())
}

fn wait_core_owners(control: &crate::CoreControl, expected: usize) -> io::Result<()> {
    let deadline = Instant::now() + IO;
    loop {
        let snapshot = control
            .native_h2_socks_snapshot()
            .ok_or_else(|| fail("Native Core snapshot absent"))?;
        if snapshot.tasks_joined == expected {
            break;
        }
        if Instant::now() >= deadline {
            return Err(fail(format!(
                "original Core session owners not joined: {snapshot:?}"
            )));
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

fn run(peer: fixture::Peer, through_core: bool, fresh_loss: bool) -> io::Result<()> {
    let root = PathBuf::from(
        std::env::var_os("WENEED_H2_RECOVERY40_ROOT")
            .ok_or_else(|| fail("WENEED_H2_RECOVERY40_ROOT required"))?,
    );
    let source = std::env::var("WENEED_H2_ACK_SOURCE_SHA256").map_err(fail)?;
    require(
        source.len() == 64 && source.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "runner source manifest SHA256 required",
    )?;
    fs::create_dir_all(&root)?;
    let dir = root.join(format!(
        "{}-{}-{}-{}-{}",
        peer.identity().0,
        if through_core { "core" } else { "direct" },
        if fresh_loss { "fresh-loss" } else { "rst" },
        std::process::id(),
        fixture::unix_millis()
    ));
    fs::create_dir(&dir)?;
    let exe = std::env::current_exe()?;
    let exe_hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &fs::read(&exe)?);
    fs::write(
        dir.join("identity.txt"),
        format!(
            "source={source}\nexe={}\nexe_sha={:02x?}\npid={}\n",
            exe.display(),
            exe_hash.as_ref(),
            std::process::id()
        ),
    )?;
    let observation = fixture::ObservationTarget::spawn().map_err(fail)?;
    let mut peer = PeerOwner::start(peer, &dir, observation.address)?;
    let primary = if through_core {
        core(&mut peer, &dir, fresh_loss)
    } else {
        direct(&mut peer, &dir, fresh_loss)
    };
    let peer_stop = peer.stop();
    let observation = observation.shutdown().map_err(fail);
    fs::write(
        dir.join("outcome.txt"),
        format!("primary={primary:?}\npeer_stop={peer_stop:?}\nobservation={observation:?}\n"),
    )?;
    let raw_hash = bind_raw_files(&dir)?;
    eprintln!(
        "H2_RECOVERY40_RAW source={source} raw_sha256={raw_hash} evidence={}",
        dir.display()
    );
    primary?;
    peer_stop?;
    fixture::validate_observation(observation?).map_err(fail)?;
    require(
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &fs::read(&exe)?).as_ref()
            == exe_hash.as_ref(),
        "EXE changed during test",
    )?;
    eprintln!(
        "H2_RECOVERY40_PASS source={source} core={through_core} fresh_loss={fresh_loss} evidence={}",
        dir.display()
    );
    Ok(())
}
macro_rules! cases { ($peer:expr,$direct:ident,$core:ident,$direct_fresh:ident,$core_fresh:ident) => {
    #[test] #[ignore="fixed Go process; actual original GET RST and same-session recovery"] fn $direct()->io::Result<()>{run($peer,false,false)}
    #[test] #[ignore="fixed Go process; actual same SOCKS/Core recovery"] fn $core()->io::Result<()>{run($peer,true,false)}
    #[test] #[ignore="independent fault: fixed Go state loss, old session failure then explicit fresh"] fn $direct_fresh()->io::Result<()>{run($peer,false,true)}
    #[test] #[ignore="independent fault: original SOCKS failure then explicit second Core session"] fn $core_fresh()->io::Result<()>{run($peer,true,true)}
}; }
cases!(
    fixture::Peer::V9d,
    direct_v9d_rst,
    core_v9d_rst,
    direct_v9d_fresh_loss,
    core_v9d_fresh_loss
);
cases!(
    fixture::Peer::FinalV27,
    direct_final_v27_rst,
    core_final_v27_rst,
    direct_final_v27_fresh_loss,
    core_final_v27_fresh_loss
);

fn assert_direct_population(
    registry: &Registry,
    fresh_loss: bool,
    endpoint_counters: &crate::VlessXhttpH2AsyncCounters,
) -> io::Result<()> {
    require(
        registry.all().len() == if fresh_loss { 2 } else { 1 },
        "direct logical session population differs",
    )?;
    let expected = if fresh_loss { 2 } else { 1 };
    require(
        endpoint_counters.sessions_started == expected
            && endpoint_counters.sessions_finished == expected
            && endpoint_counters.ack_stopped == expected
            && endpoint_counters.packet_active == 0
            && endpoint_counters.packet_unconfirmed == 0,
        "direct original session/ACK population or uncertain boundary differs",
    )?;
    Ok(())
}

fn assert_direct_endpoint(
    endpoint_report: &crate::VlessXhttpH2AsyncEndpointReport,
    fresh_loss: bool,
) -> io::Result<()> {
    require(
        endpoint_report.sessions_remaining == 0
            && endpoint_report.admissions_remaining == 0
            && endpoint_report.parent.is_quiescent()
            && endpoint_report.parent.request_panics == 0
            && endpoint_report.parent.parent_panics == 0
            && !endpoint_report.shutdown_bound_exceeded,
        "direct endpoint owners not fully joined",
    )?;
    if !fresh_loss {
        require(
            endpoint_report.close_errors == 0,
            "positive recovery ended with close error",
        )?;
    }
    Ok(())
}

fn assert_direct_driver(report: &crate::VlessXhttpH2AsyncDriverReport) -> io::Result<()> {
    let snapshot = report.snapshot;
    require(
        snapshot.worker_threads == 0
            && snapshot.tasks == 0
            && snapshot.sessions == 0
            && snapshot.admissions == 0
            && snapshot.tasks_started == snapshot.tasks_finished
            && snapshot.cleanup_panics == 0
            && snapshot.cleanup_failures == 0
            && snapshot.timer_subscriptions == 0
            && !snapshot.timer_helper_alive
            && !report.shutdown_bound_exceeded,
        "direct driver owners/timer not fully joined",
    )
}

fn assert_core_recovery(
    report: &crate::CoreRunReport,
    snapshot: Option<&crate::CoreNativeH2SocksSnapshot>,
    records: &[crate::CoreNativeH2SocksSessionRecord],
    qualified: &crate::H2AckQualificationSnapshot,
    expected: usize,
    fresh_loss: bool,
) -> io::Result<()> {
    let native = report
        .native_h2_socks()
        .ok_or_else(|| fail("Native report absent"))?;
    let endpoint = native
        .endpoint
        .as_ref()
        .ok_or_else(|| fail("Native endpoint report absent"))?;
    let driver = native
        .driver
        .as_ref()
        .ok_or_else(|| fail("Native driver report absent"))?;
    let snapshot = snapshot.ok_or_else(|| fail("Native snapshot absent"))?;
    require(
        native.endpoint_counters.sessions_started == expected as u64
            && native.endpoint_counters.sessions_finished == expected as u64
            && native.endpoint_counters.ack_stopped == expected as u64,
        "Core original Native session/ACK population differs",
    )?;
    require(
        snapshot.accepted == expected
            && snapshot.tasks_started == expected
            && snapshot.tasks_finished == expected
            && snapshot.tasks_joined == expected
            && snapshot.reports_completed == expected
            && snapshot.records_dropped == 0
            && records.len() == expected,
        "actual Core population/owner accounting mismatch",
    )?;
    require(
        endpoint.sessions_remaining == 0
            && endpoint.admissions_remaining == 0
            && endpoint.parent.is_quiescent()
            && endpoint.parent.request_panics == 0
            && endpoint.parent.parent_panics == 0
            && !endpoint.shutdown_bound_exceeded
            && driver.snapshot.tasks == 0
            && driver.snapshot.sessions == 0
            && driver.snapshot.worker_threads == 0
            && driver.snapshot.tasks_started == driver.snapshot.tasks_finished
            && driver.snapshot.cleanup_panics == 0
            && driver.snapshot.cleanup_failures == 0
            && driver.snapshot.timer_subscriptions == 0
            && !driver.snapshot.timer_helper_alive,
        "Core physical/ACK/driver owners not joined",
    )?;
    require(
        qualified.sessions.len() == expected
            && qualified.core.is_some()
            && qualified.core_finished_at.is_some()
            && qualified.registration_failures == 0
            && qualified.invalid_core_bindings == 0
            && qualified.duplicate_core_sessions == 0
            && qualified.duplicate_protocol_sessions == 0,
        "Core qualification metadata registration failed",
    )?;
    assert_recovery_session_sources(qualified, records)?;
    require(
        records
            .iter()
            .filter(|record| record.report.result.is_err())
            .count()
            == usize::from(fresh_loss),
        "fresh-loss must retain one actual failed Core session; positive must retain none",
    )?;
    if !fresh_loss {
        require(
            report.is_clean() && native.clean && native.resource_cleanup_clean,
            "positive Core recovery was not clean",
        )?;
    }
    Ok(())
}

fn assert_recovery_session_sources(
    qualified: &crate::H2AckQualificationSnapshot,
    records: &[crate::CoreNativeH2SocksSessionRecord],
) -> io::Result<()> {
    for session in &qualified.sessions {
        let crate::H2AckCoreSessionSource::NativeCore { core_session_id } = session
            .core_session
            .ok_or_else(|| fail("original Core source missing"))?
        else {
            return Err(fail("Native test unexpectedly used Sync source"));
        };
        let record = records
            .iter()
            .find(|record| record.id == core_session_id)
            .ok_or_else(|| fail("actual Core completion record missing"))?;
        require(
            Some(record.peer_addr) == session.socks_peer
                && record.report.protocol_session_id == session.protocol_session_id
                && !record.report.protocol_session_id_omitted
                && record.report.exact_ack_observed == Some(true),
            "Core completion record does not match original peer/protocol/exact ACK",
        )?;
        let progress = record
            .report
            .payload_progress
            .ok_or_else(|| fail("Core terminal packet progress missing"))?;
        require(
            progress.submitted() == upload().len()
                && progress.acknowledged() == upload().len()
                && progress.uncertain() == 0,
            "Core terminal submitted/acknowledged/uncertain boundary differs",
        )?;
        require(
            session.core_session.is_some()
                && session.socks_peer.is_some()
                && session.protocol_session_id.is_some()
                && session.ack_exited_at.is_some()
                && session.ack_joined_at.is_some()
                && session.ack_join_panicked == Some(false)
                && session.session_finished_at.is_some()
                && session.frontend_finished_at.is_some(),
            "original session/ACK/frontend owner evidence missing",
        )?;
        require(
            session.ack_exited_at <= session.ack_joined_at
                && session.ack_joined_at <= session.session_finished_at
                && session.session_finished_at <= session.frontend_finished_at
                && session.frontend_finished_at <= qualified.core_finished_at,
            "original owner timestamps are not in exit/join/session/frontend/Core order",
        )?;
    }
    Ok(())
}
