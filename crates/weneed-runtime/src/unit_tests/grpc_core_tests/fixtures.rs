// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Owned loopback targets and formal Core setup. No global DNS or listeners.
use super::*;

pub(super) const UUID: &str = "00000000-0000-0000-0000-000000000001";
pub(super) const TARGET_DOMAIN: &str = "grpc-target.invalid";
pub(super) const BOUND: Duration = Duration::from_secs(15);

pub(super) struct NoLocalDns;
impl Resolver for NoLocalDns {
    fn lookup(&self, name: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("Core resolved a tunneled business domain outside its configuration: {name:?}");
    }
}

pub(super) fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(8), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener = SocksListenerPolicy::new(16, 16, poll, BOUND, session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, BOUND)
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            max_connections: 1,
            max_streams_per_connection: 8,
            idle_retention: Duration::from_secs(30),
            ..GrpcCorePolicy::strict()
        })
}

pub(super) fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::VlessRawTcp)
            .with(PlatformNetworkPurpose::RealityTcp)
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::DnsTcp)
            .with(PlatformNetworkPurpose::DnsClassicUdp),
    )
}

pub(super) fn reservation() -> TcpListener {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
}

pub(super) fn client_value(address: SocketAddr, server: SocketAddr, multi: bool) -> Value {
    json!({
        "inbounds":[{"tag":"local","listen":"127.0.0.1","port":address.port(),
            "protocol":"socks","settings":{"auth":"noauth"}}],
        "outbounds":[{"tag":"blocked","protocol":"blackhole"},{"tag":"grpc","protocol":"vless",
            "settings":{"address":server.ip().to_string(),"port":server.port(),"id":UUID,"encryption":"none"},
            "streamSettings":{"network":"grpc","security":"none",
                "grpcSettings":{"serviceName":"/GrpcCore/Upload|Batched","multiMode":multi,
                    "authority":"authority.grpc-core.invalid","user_agent":"grpc-core-acceptance"}}}],
        "routing":{"domainStrategy":"AsIs","rules":[{"type":"field",
            "domain":[format!("full:{TARGET_DOMAIN}")],"outboundTag":"grpc"}]}
    })
}

pub(super) fn server_value(address: SocketAddr) -> Value {
    json!({
        "inbounds":[{"tag":"grpc-server","listen":"127.0.0.1","port":address.port(),"protocol":"vless",
            "settings":{"decryption":"none","clients":[{"id":UUID}]},
            "streamSettings":{"network":"grpc","security":"none",
                "grpcSettings":{"serviceName":"/GrpcCore/Upload|Batched"}}}],
        "outbounds":[{"tag":"blocked","protocol":"blackhole"},{"tag":"direct","protocol":"freedom"}],
        "dns":{"hosts":{(format!("full:{TARGET_DOMAIN}")):"127.0.0.1"}},
        "routing":{"domainStrategy":"AsIs","rules":[{"type":"field",
            "domain":[format!("full:{TARGET_DOMAIN}")],"outboundTag":"direct"}]}
    })
}

pub(super) fn start_client(value: &Value, listener: TcpListener) -> CoreInstance {
    let plan = parse_core_config_json(&value.to_string()).unwrap();
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform(), policy())
        .prepare()
        .unwrap();
    assert!(prepared.control().native_raw_socks_snapshot().is_none());
    start_reserved_with_debug(listener, || prepared.start())
}

pub(super) fn start_server(value: &Value, listener: TcpListener) -> CoreInstance {
    let plan = parse_core_config_json(&value.to_string()).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform(), policy())
        .prepare()
        .unwrap();
    assert!(prepared.control().native_vless_server_snapshot().is_none());
    start_reserved_with_debug(listener, || prepared.start())
}

pub(super) struct Pair {
    pub client: CoreInstance,
    pub server: CoreInstance,
}

impl Pair {
    pub fn plain(multi: bool) -> Self {
        let listener = reservation();
        let server = start_server(&server_value(listener.local_addr().unwrap()), listener);
        let listener = reservation();
        let client = start_client(
            &client_value(
                listener.local_addr().unwrap(),
                server.listener_addrs()[0],
                multi,
            ),
            listener,
        );
        Self { client, server }
    }
}

pub(super) fn bounded(socket: &TcpStream) {
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(BOUND)).unwrap();
    socket.set_write_timeout(Some(BOUND)).unwrap();
}

pub(super) fn socks_connect(address: SocketAddr, target: SocketAddr, pipeline: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(TARGET_DOMAIN.len()).unwrap()];
    request.extend_from_slice(TARGET_DOMAIN.as_bytes());
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(pipeline);
    socket.write_all(&request).unwrap();
    let mut header = [0; 4];
    socket.read_exact(&mut header).unwrap();
    assert_eq!(&header[..3], &[5, 0, 0], "SOCKS connect failed: {header:?}");
    let tail = match header[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut length = [0];
            socket.read_exact(&mut length).unwrap();
            usize::from(length[0]) + 2
        }
        other => panic!("invalid SOCKS address type {other}"),
    };
    socket.read_exact(&mut vec![0; tail]).unwrap();
    socket
}

pub(super) fn payload(length: usize, salt: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from((index * 31 + salt) % 251).unwrap())
        .collect()
}

pub(super) fn sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut output = String::with_capacity(64);
    for byte in digest.as_ref() {
        write!(output, "{byte:02x}").unwrap();
    }
    output
}

pub(super) fn expect_eof(socket: &mut TcpStream) {
    let mut byte = [0];
    assert_eq!(
        socket.read(&mut byte).unwrap(),
        0,
        "unexpected business suffix"
    );
}

pub(super) struct Target {
    pub address: SocketAddr,
    stop: Arc<AtomicBool>,
    active: Arc<Mutex<Option<TcpStream>>>,
    owner: Option<JoinHandle<()>>,
}

impl Target {
    pub fn after_upload_eof(upload: Vec<u8>, download: Vec<u8>) -> Self {
        Self::script(move |mut socket| {
            let mut received = Vec::new();
            (&mut socket)
                .take(u64::try_from(upload.len() + 1).unwrap())
                .read_to_end(&mut received)
                .unwrap();
            assert_eq!(
                received, upload,
                "target requires exact upload followed by EOF"
            );
            socket.write_all(&download).unwrap();
            socket.shutdown(Shutdown::Write).unwrap();
            eprintln!(
                "GRPC_TARGET upload_len={} upload_sha256={} download_len={} download_sha256={} upload_eof_before_reply=true",
                received.len(),
                sha256(&received),
                download.len(),
                sha256(&download)
            );
        })
    }

    pub fn script(run: impl FnOnce(TcpStream) + Send + 'static) -> Self {
        let listener = reservation();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(Mutex::new(None));
        let thread_stop = Arc::clone(&stop);
        let thread_active = Arc::clone(&active);
        let owner = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + BOUND;
            loop {
                if thread_stop.load(Ordering::Acquire) {
                    return;
                }
                match listener.accept() {
                    Ok((socket, _)) => {
                        bounded(&socket);
                        *thread_active.lock().unwrap() = Some(socket.try_clone().unwrap());
                        run(socket);
                        *thread_active.lock().unwrap() = None;
                        return;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "target accept deadline");
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => panic!("target accept: {error}"),
                }
            }
        });
        Self {
            address,
            stop,
            active,
            owner: Some(owner),
        }
    }

    pub fn join(mut self) {
        self.owner.take().unwrap().join().unwrap();
        assert!(
            TcpListener::bind(self.address).is_ok(),
            "target listener retained"
        );
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(socket) = self.active.lock().unwrap().as_ref() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        if let Some(owner) = self.owner.take() {
            let _ = owner.join();
        }
    }
}

pub(super) fn exchange(client: SocketAddr, target: SocketAddr, salt: usize) {
    let upload = payload(70_003, salt);
    let download = payload(79_111, salt + 1);
    let mut socket = socks_connect(client, target, &upload[..57]);
    socket.write_all(&upload[57..]).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut received = vec![0; download.len()];
    socket.read_exact(&mut received).unwrap();
    assert_eq!(received, download);
    expect_eof(&mut socket);
    eprintln!(
        "GRPC_CLIENT upload_len={} upload_sha256={} download_len={} download_sha256={} finish_upload_before_response=true",
        upload.len(),
        sha256(&upload),
        received.len(),
        sha256(&received)
    );
}

pub(super) fn wait_client(control: &CoreControl, expected: usize) -> CoreNativeRawSocksSnapshot {
    let deadline = Instant::now() + BOUND;
    loop {
        let snapshot = control.native_raw_socks_snapshot().unwrap();
        if snapshot.tasks_joined >= expected {
            return snapshot;
        }
        assert!(Instant::now() < deadline, "client drain: {snapshot:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

pub(super) fn finish_client(
    core: CoreInstance,
    expected: usize,
    cancelled: usize,
) -> Vec<CoreNativeRawSocksSessionRecord> {
    let control = core.control();
    wait_client(&control, expected);
    let address = core.listener_addrs()[0];
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.tasks_started, raw.snapshot.tasks_joined);
    assert_eq!(
        (
            raw.snapshot.task_panics,
            raw.snapshot.tasks_aborted,
            raw.snapshot.active,
            raw.snapshot.raw_io,
            raw.snapshot.worker_threads
        ),
        (0, 0, 0, 0, 0)
    );
    let grpc = raw.snapshot.grpc.expect("actual gRPC client counters");
    assert_eq!(grpc.streams_opened, expected, "{grpc:?}");
    assert_eq!(
        (
            grpc.physical_connections,
            grpc.active_streams,
            grpc.pending_admission
        ),
        (0, 0, 0)
    );
    assert_eq!(
        grpc.parent_tasks_started, grpc.parent_tasks_joined,
        "{grpc:?}"
    );
    assert_eq!(
        grpc.parent_tasks_finished, grpc.parent_tasks_joined,
        "{grpc:?}"
    );
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), expected);
    let cancelled_records = records
        .iter()
        .filter(|record| record.report.result == Ok(AsyncRawSocksSessionTermination::Cancelled))
        .count();
    assert_eq!(cancelled_records, cancelled, "{records:?}");
    for record in records
        .iter()
        .filter(|record| record.report.result != Ok(AsyncRawSocksSessionTermination::Cancelled))
    {
        assert_eq!(
            record.report.result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
            "{record:?}"
        );
        assert!(record.report.close_error.is_none(), "{record:?}");
        assert!(record.report.io.first_failure.is_none(), "{record:?}");
        assert!(
            matches!(
                record.report.upload_end,
                Some(VlessRawUploadEnd::GrpcRequestEndStream { .. })
            ),
            "{record:?}"
        );
    }
    eprintln!("GRPC_CLIENT_TERMINAL grpc={grpc:?} reports={records:?}");
    assert!(
        TcpListener::bind(address).is_ok(),
        "client listener retained"
    );
    records
}

// Debug-only: keep the original drop-then-start sequence, but report failures.
pub(super) fn start_reserved_with_debug<T, E: std::fmt::Debug>(
    listener: TcpListener,
    start: impl FnOnce() -> Result<T, E>,
) -> T {
    let address = listener.local_addr().unwrap();
    #[cfg(target_os = "linux")]
    let before_drop = rebind_kernel_snapshot(address);
    drop(listener);
    match start() {
        Ok(core) => core,
        Err(error) => {
            #[cfg(target_os = "linux")]
            eprintln!(
                "GRPC_START_DEBUG address={address} pid={} error={error:?}\nBEFORE_RESERVATION_DROP:\n{before_drop}\nAFTER_FAILED_START:\n{}",
                std::process::id(),
                rebind_kernel_snapshot(address),
            );
            panic!("reserved listener start failed: address={address} error={error:?}");
        }
    }
}

// Debug-only: observe the kernel's actual TCP state and matching owned file descriptors.
// Keep the original rebind requirement unchanged.
#[cfg(target_os = "linux")]
pub(super) fn rebind_kernel_snapshot(address: SocketAddr) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let mut inodes = std::collections::BTreeSet::new();
    let port = format!("{:04X}", address.port());
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        match std::fs::read_to_string(table) {
            Ok(content) => {
                for line in content.lines().skip(1) {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    if fields.len() < 10 || !fields[1].ends_with(&format!(":{port}")) {
                        continue;
                    }
                    let state = match fields[3] {
                        "01" => "ESTABLISHED",
                        "04" => "FIN_WAIT1",
                        "05" => "FIN_WAIT2",
                        "06" => "TIME_WAIT",
                        "07" => "CLOSE",
                        "08" => "CLOSE_WAIT",
                        "09" => "LAST_ACK",
                        "0A" => "LISTEN",
                        "0B" => "CLOSING",
                        other => other,
                    };
                    let _ = writeln!(out, "{table} local={} remote={} state={state} inode={} raw={line}", fields[1], fields[2], fields[9]);
                    if fields[9] != "0" {
                        inodes.insert(format!("socket:[{}]", fields[9]));
                    }
                }
            }
            Err(error) => { let _ = writeln!(out, "{table} error={error:?}"); }
        }
    }
    match std::fs::read_dir("/proc/self/fd") {
        Ok(entries) => {
            for entry in entries.flatten() {
                if let Ok(target) = std::fs::read_link(entry.path()) {
                    if inodes.contains(target.to_string_lossy().as_ref()) {
                        let _ = writeln!(out, "OWNED_FD {} -> {}", entry.path().display(), target.display());
                    }
                }
            }
        }
        Err(error) => { let _ = writeln!(out, "fd scan error={error:?}"); }
    }
    if out.is_empty() {
        out.push_str("no matching TCP rows or owned descriptors");
    }
    out
}

pub(super) fn finish_server(
    core: CoreInstance,
    requests: usize,
    healthy: usize,
) -> RawServerAsyncSnapshot {
    let control = core.control();
    let address = core.listener_addrs()[0];
    #[cfg(target_os = "linux")]
    let before_shutdown = rebind_kernel_snapshot(address);
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded(), "{report:?}");
    let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
        panic!("actual gRPC server report missing: {report:?}");
    };
    assert_eq!(grpc.requests_received, requests, "{grpc:?}");
    assert_eq!(grpc.requests_rejected, 0, "{grpc:?}");
    assert_eq!(
        (
            grpc.parents_active,
            grpc.parent_handshakes_active,
            grpc.queued_rpcs,
            grpc.parent_task_panics
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(
        grpc.parent_tasks_started, grpc.parent_tasks_joined,
        "{grpc:?}"
    );
    assert_eq!(
        grpc.parent_tasks_finished, grpc.parent_tasks_joined,
        "{grpc:?}"
    );
    assert!(grpc.sessions.sessions_completed() >= healthy, "{grpc:?}");
    if healthy == requests {
        assert_eq!(grpc.sessions.relay_failures(), 0, "{grpc:?}");
    }
    let snapshot = control.native_vless_server_snapshot().unwrap();
    assert_eq!(
        (
            snapshot.active,
            snapshot.handshakes,
            snapshot.session_tasks,
            snapshot.raw_io,
            snapshot.worker_threads,
            snapshot.tasks_aborted
        ),
        (0, 0, 0, 0, 0, 0)
    );
    assert_eq!(
        snapshot.tasks_started, snapshot.tasks_joined,
        "{snapshot:?}"
    );
    eprintln!("GRPC_SERVER_TERMINAL grpc={grpc:?} snapshot={snapshot:?}");
    if let Err(error) = TcpListener::bind(address) {
        #[cfg(target_os = "linux")]
        eprintln!(
            "GRPC_REBIND_DEBUG address={address} pid={} errno={:?} kind={:?}\nBEFORE_SHUTDOWN:\n{before_shutdown}\nAFTER_FAILED_BIND:\n{}",
            std::process::id(),
            error.raw_os_error(),
            error.kind(),
            rebind_kernel_snapshot(address),
        );
        panic!("server listener retained: address={address} error={error:?}");
    }
    snapshot
}
