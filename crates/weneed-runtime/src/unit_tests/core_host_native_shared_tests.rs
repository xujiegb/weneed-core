// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Process-isolated Password/ACK/shared-admission qualification.
//! This child module reuses its parent's real default H1 `GlobalServer` fixture.
//! The client child owns one Core, its libtest worker and a command-only socket.

use super::*;
use crate::xhttp_h1_ack_qualification::H1AckQualificationEvent;
use crate::{
    AsyncSocksSessionError, AsyncSocksSessionTermination, CoreControl, CoreHostPolicy,
    CoreInstance, CoreInstanceBuilder, CoreNativeSocksSessionRecord, CoreNativeSocksSnapshot,
    CoreRunReport, CoreSocksExecutionMode, CoreVlessClientConfig, RealityClientDeadlinePolicy,
    SocksHandshakeIoError, SocksHandshakePolicy, SocksHandshakeRejection, SocksListenerPolicy,
    SocksRelayDirection, SocksSessionError, SocksSessionPolicy, VlessXhttpClientEndpointPolicy,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use tokio::net::TcpStream as AsyncTcpStream;
use weneed_socks_wire::SocksReplyCode;

const PARENT_TEST: &str =
    "vless_xhttp_client::asynchronous::tests::global_cancel::shared::core_password_shared_parent";
const CHILD_TEST: &str =
    "vless_xhttp_client::asynchronous::tests::global_cancel::shared::core_password_shared_child";
const SHARED_BYTES: usize = 4096;
const SHARED_BURSTS: usize = 16;
const SHARED_PERIODS: usize = 150;
const SHARED_CAPACITY: usize = 2048;
const SHARED_POLL: Duration = Duration::from_millis(1);
const SHARED_CORE_STOP: Duration = Duration::from_secs(26);
const SHARED_CONTROL_LIMIT: usize = 8192;
const SHARED_CAPTURE_LIMIT: usize = 4096;
const SHARED_PASSWORD: &[u8] = b"secret";

#[derive(Clone)]
struct SharedSettings {
    count: usize,
    repeat: usize,
    nonce: String,
    directory: PathBuf,
}

impl SharedSettings {
    fn environment() -> io::Result<Self> {
        let value = |name| {
            std::env::var(name)
                .map_err(|_| failure(format!("missing explicit shared qualification {name}")))
        };
        let count = value("WENEED_H1_SHARED_C")?
            .parse::<usize>()
            .map_err(failure)?;
        let repeat = value("WENEED_H1_SHARED_REPEAT")?
            .parse::<usize>()
            .map_err(failure)?;
        let nonce = value("WENEED_H1_SHARED_NONCE")?;
        let directory = PathBuf::from(value("WENEED_H1_SHARED_DIRECTORY")?);
        require(
            [100, 1000].contains(&count) && (1..=3).contains(&repeat),
            "shared cohort is outside the registered six runs",
        )?;
        require(
            nonce.len() == 32 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "shared nonce must be a fresh 128-bit identity",
        )?;
        require(
            directory.is_dir(),
            "shared evidence directory must already exist",
        )?;
        Ok(Self {
            count,
            repeat,
            nonce,
            directory,
        })
    }

    fn hold(&self) -> Duration {
        Duration::from_secs(if self.count == 1000 { 12 } else { 4 })
    }
    fn emit(&self, name: &str, fields: &str) {
        eprintln!(
            "H1_SHARED_{name}|nonce={}|pid={}|c={}|repeat={}|{fields}",
            self.nonce,
            std::process::id(),
            self.count,
            self.repeat
        );
    }
}

fn shared_file(directory: &Path, name: &str) -> io::Result<BufWriter<File>> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(directory.join(name))
        .map(BufWriter::new)
}

fn shared_ns(at: Instant, origin: Instant) -> u128 {
    at.saturating_duration_since(origin).as_nanos()
}
fn shared_csv(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

struct SharedControl {
    stream: TcpStream,
    buffered: Vec<u8>,
}

impl SharedControl {
    fn new(stream: TcpStream) -> io::Result<Self> {
        stream.set_nodelay(true)?;
        stream.set_nonblocking(true)?;
        Ok(Self {
            stream,
            buffered: Vec::new(),
        })
    }

    fn send(&mut self, line: &str) -> io::Result<()> {
        require(
            line.len() < SHARED_CONTROL_LIMIT && !line.contains('\n'),
            "invalid shared control frame",
        )?;
        let mut bytes = line.as_bytes().to_vec();
        bytes.push(b'\n');
        let deadline = Instant::now() + GLOBAL_START;
        let mut offset = 0;
        while offset < bytes.len() {
            match self.stream.write(&bytes[offset..]) {
                Ok(0) => return Err(failure("shared control writer closed")),
                Ok(written) => offset += written,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    require(Instant::now() < deadline, "shared control write deadline")?;
                    thread::sleep(SHARED_POLL);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn next(&mut self) -> io::Result<Option<String>> {
        if let Some(position) = self.buffered.iter().position(|byte| *byte == b'\n') {
            let tail = self.buffered.split_off(position + 1);
            let mut line = std::mem::replace(&mut self.buffered, tail);
            line.pop();
            return String::from_utf8(line).map(Some).map_err(failure);
        }
        let mut bytes = [0_u8; 1024];
        match self.stream.read(&mut bytes) {
            Ok(0) => Err(failure("shared control peer ended before STOP/FINISHED")),
            Ok(read) => {
                require(
                    self.buffered.len() + read <= SHARED_CONTROL_LIMIT,
                    "shared control buffer bound",
                )?;
                self.buffered.extend_from_slice(&bytes[..read]);
                self.next()
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn wait(&mut self, deadline: Instant) -> io::Result<String> {
        loop {
            if let Some(line) = self.next()? {
                return Ok(line);
            }
            require(Instant::now() < deadline, "shared command deadline")?;
            thread::sleep(SHARED_POLL);
        }
    }
}

struct SharedCapture {
    receiver: mpsc::Receiver<String>,
    workers: Vec<JoinHandle<io::Result<()>>>,
}

impl SharedCapture {
    fn start(child: &mut Child, settings: &SharedSettings) -> io::Result<Self> {
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| failure("child stdout missing"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| failure("child stderr missing"))?;
        let (sender, receiver) = mpsc::sync_channel::<String>(SHARED_CAPTURE_LIMIT);
        let mut workers: Vec<JoinHandle<io::Result<()>>> = Vec::new();
        let readers: Vec<(&str, Box<dyn Read + Send>, BufWriter<File>)> = vec![
            (
                "stdout",
                Box::new(stdout),
                shared_file(&settings.directory, "client-stdout.log")?,
            ),
            (
                "stderr",
                Box::new(stderr),
                shared_file(&settings.directory, "client-stderr.log")?,
            ),
        ];
        for (label, reader, writer) in readers {
            let sender = sender.clone();
            let worker = thread::Builder::new()
                .name(format!("shared-child-{label}-capture"))
                .spawn(move || {
                    let mut writer = writer;
                    for line in BufReader::new(reader).lines() {
                        let line = line?;
                        writeln!(writer, "{line}")?;
                        writer.flush()?;
                        if line.starts_with("H1_SHARED_") && sender.send(line).is_err() {
                            break;
                        }
                    }
                    writer.flush()
                });
            match worker {
                Ok(worker) => workers.push(worker),
                Err(error) => {
                    // The child cannot prepare before START. Reclaim this held
                    // child first so every already-started pipe reader gets EOF.
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(receiver);
                    for worker in workers {
                        let _ = worker.join();
                    }
                    return Err(error);
                }
            }
        }
        Ok(Self { receiver, workers })
    }

    fn pump(&self) {
        while let Ok(line) = self.receiver.try_recv() {
            eprintln!("{line}");
        }
    }

    fn finish(&mut self) -> io::Result<()> {
        while self.workers.iter().any(|worker| !worker.is_finished()) {
            self.pump();
            thread::sleep(SHARED_POLL);
        }
        self.pump();
        for worker in self.workers.drain(..) {
            worker
                .join()
                .map_err(|_| failure("shared child capture panicked"))??;
        }
        Ok(())
    }
}

struct SharedChild {
    child: Child,
    control: Option<SharedControl>,
    capture: Option<SharedCapture>,
    finished: bool,
}

impl SharedChild {
    fn spawn(
        settings: &SharedSettings,
        server: SocketAddr,
        listener: &TcpListener,
    ) -> io::Result<Self> {
        let executable = std::env::current_exe()?;
        let mut command = Command::new(&executable);
        command
            .args([
                CHILD_TEST,
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("WENEED_H1_SHARED_CHILD", "1")
            .env("WENEED_H1_SHARED_C", settings.count.to_string())
            .env("WENEED_H1_SHARED_REPEAT", settings.repeat.to_string())
            .env("WENEED_H1_SHARED_NONCE", &settings.nonce)
            .env("WENEED_H1_SHARED_DIRECTORY", &settings.directory)
            .env("WENEED_H1_SHARED_SERVER", server.to_string())
            .env("WENEED_H1_SHARED_CONTROL", listener.local_addr()?.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0800_0000);
        }
        let child = command.spawn()?;
        let mut owner = Self {
            child,
            control: None,
            capture: None,
            finished: false,
        };
        settings.emit("CHILD_PROCESS", &format!("child_pid={}|client_structure_threads=8|client_os_thread_bound=12|client_control_sockets=1|exe={}", owner.child.id(), executable.display()));
        owner.capture = Some(SharedCapture::start(&mut owner.child, settings)?);
        let deadline = Instant::now() + GLOBAL_START;
        loop {
            owner.pump();
            match listener.accept() {
                Ok((socket, peer)) => {
                    require(
                        peer.ip().is_loopback() && peer.is_ipv4(),
                        "shared control is not loopback IPv4",
                    )?;
                    let mut control = SharedControl::new(socket)?;
                    let hello = control.wait(deadline)?;
                    require(
                        hello == format!("HELLO|{}|{}", settings.nonce, owner.child.id()),
                        "shared control nonce/PID mismatch",
                    )?;
                    owner.control = Some(control);
                    return Ok(owner);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    require(
                        owner.child.try_wait()?.is_none(),
                        "shared child exited before control identity",
                    )?;
                    require(
                        Instant::now() < deadline,
                        "shared child control connect deadline",
                    )?;
                    thread::sleep(SHARED_POLL);
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn pump(&self) {
        if let Some(capture) = &self.capture {
            capture.pump();
        }
    }
    fn send(&mut self, command: &str) -> io::Result<()> {
        self.control
            .as_mut()
            .ok_or_else(|| failure("shared child control absent"))?
            .send(command)
    }

    fn wait(&mut self, prefix: &str, budget: Duration) -> io::Result<String> {
        let deadline = Instant::now() + budget;
        loop {
            self.pump();
            if let Some(line) = self
                .control
                .as_mut()
                .ok_or_else(|| failure("child control absent"))?
                .next()?
            {
                require(
                    line.split('|').next() == Some(prefix),
                    &format!("unexpected shared child command: {line}"),
                )?;
                return Ok(line);
            }
            require(
                self.child.try_wait()?.is_none(),
                "shared client exited before its expected control boundary",
            )?;
            require(Instant::now() < deadline, "shared child boundary deadline")?;
            thread::sleep(SHARED_POLL);
        }
    }

    fn finish(&mut self) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(35);
        let status = loop {
            self.pump();
            if let Some(status) = self.child.try_wait()? {
                break status;
            }
            require(
                Instant::now() < deadline,
                "shared child complete-process exit deadline",
            )?;
            thread::sleep(SHARED_POLL);
        };
        if let Some(capture) = &mut self.capture {
            capture.finish()?;
        }
        drop(self.control.take());
        self.finished = true;
        require(status.success(), "shared child libtest failed")
    }
}

impl Drop for SharedChild {
    fn drop(&mut self) {
        if !self.finished {
            if let Some(control) = &mut self.control {
                let _ = control.send("STOP");
                let _ = control.stream.shutdown(std::net::Shutdown::Both);
            }
            let deadline = Instant::now() + Duration::from_secs(35);
            loop {
                self.pump();
                match self.child.try_wait() {
                    Ok(Some(_)) => break,
                    _ if Instant::now() >= deadline => {
                        eprintln!(
                            "H1_SHARED_CHILD_CONTAINMENT|child_pid={}|forced=true",
                            self.child.id()
                        );
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        break;
                    }
                    _ => thread::sleep(Duration::from_millis(5)),
                }
            }
            if let Some(capture) = &mut self.capture {
                let _ = capture.finish();
            }
        }
    }
}

fn shared_pattern(sequence: usize, repeat: usize) -> Vec<u8> {
    let mut bytes = (0..SHARED_BYTES)
        .map(|offset| u8::try_from((offset + sequence * 13 + repeat * 7) % 251).unwrap())
        .collect::<Vec<_>>();
    bytes[..8].copy_from_slice(&(sequence as u64).to_be_bytes());
    bytes[8..16].copy_from_slice(&(repeat as u64).to_be_bytes());
    bytes
}

fn shared_password(password: &[u8]) -> Vec<u8> {
    let mut bytes = vec![1, 4];
    bytes.extend_from_slice(b"user");
    bytes.push(u8::try_from(password.len()).unwrap());
    bytes.extend_from_slice(password);
    bytes
}

fn shared_connect(target: SocketAddr) -> io::Result<Vec<u8>> {
    let SocketAddr::V4(target) = target else {
        return Err(failure("shared target must be IPv4"));
    };
    let mut bytes = vec![5, 1, 0, 1];
    bytes.extend_from_slice(&target.ip().octets());
    bytes.extend_from_slice(&target.port().to_be_bytes());
    Ok(bytes)
}

async fn shared_read_two(socket: &mut AsyncTcpStream, expected: [u8; 2]) -> io::Result<()> {
    let mut response = [0; 2];
    socket.read_exact(&mut response).await?;
    require(
        response == expected,
        "shared SOCKS method/auth reply differs",
    )
}

async fn shared_auth(
    socket: &mut AsyncTcpStream,
    password: &[u8],
    success: bool,
) -> io::Result<()> {
    socket.write_all(&[5, 1, 2]).await?;
    shared_read_two(socket, [5, 2]).await?;
    socket.write_all(&shared_password(password)).await?;
    shared_read_two(socket, [1, u8::from(!success)]).await
}

async fn shared_reply(socket: &mut AsyncTcpStream, expected: u8) -> io::Result<()> {
    let mut response = [0; 10];
    socket.read_exact(&mut response).await?;
    require(
        response[..4] == [5, expected, 0, 1],
        "shared CONNECT reply differs",
    )
}

async fn shared_eof(socket: &mut AsyncTcpStream) -> io::Result<()> {
    let mut byte = [0; 1];
    require(
        socket.read(&mut byte).await? == 0,
        "unexpected trailing bytes instead of shared EOF",
    )
}

#[derive(Debug)]
struct SharedSocket {
    sequence: usize,
    peer: SocketAddr,
    stream: AsyncTcpStream,
}

async fn open_shared_cohort(
    settings: &SharedSettings,
    socks: SocketAddr,
    target: SocketAddr,
) -> io::Result<Vec<SharedSocket>> {
    let mut tasks = JoinSet::new();
    for sequence in 0..settings.count {
        tasks.spawn(async move {
            tokio::time::timeout(GLOBAL_START, async {
                let mut stream = AsyncTcpStream::connect(socks).await?;
                stream.set_nodelay(true)?;
                let peer = stream.local_addr()?;
                shared_auth(&mut stream, SHARED_PASSWORD, true).await?;
                stream.write_all(&shared_connect(target)?).await?;
                shared_reply(&mut stream, 0).await?;
                let mut banner = [0; 8];
                stream.read_exact(&mut banner).await?;
                require(
                    &banner == GLOBAL_BANNER,
                    "shared cohort did not read the exact real target banner",
                )?;
                Ok::<_, io::Error>(SharedSocket {
                    sequence,
                    peer,
                    stream,
                })
            })
            .await
            .map_err(failure)?
        });
    }
    let mut sockets = Vec::with_capacity(settings.count);
    let mut errors = Vec::new();
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(socket)) => sockets.push(socket),
            other => errors.push(format!("{other:?}")),
        }
    }
    require(
        errors.is_empty(),
        &format!("shared cohort establishment failures: {errors:?}"),
    )?;
    Ok(sockets)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SharedBurstKind {
    NoAuth,
    WrongPassword,
    PartialConnect,
    Blackhole,
}

impl SharedBurstKind {
    fn for_index(index: usize) -> io::Result<Self> {
        match index / 4 {
            0 => Ok(Self::NoAuth),
            1 => Ok(Self::WrongPassword),
            2 => Ok(Self::PartialConnect),
            3 => Ok(Self::Blackhole),
            _ => Err(failure("shared burst index outside 16")),
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::NoAuth => "noauth_rejected",
            Self::WrongPassword => "password_rejected",
            Self::PartialConnect => "partial_connect_eof",
            Self::Blackhole => "blackhole",
        }
    }
}

struct SharedBurst {
    index: usize,
    peer: SocketAddr,
    stream: AsyncTcpStream,
}

async fn prepare_shared_burst(socks: SocketAddr) -> io::Result<Vec<SharedBurst>> {
    let mut sockets = Vec::with_capacity(SHARED_BURSTS);
    for index in 0..SHARED_BURSTS {
        let stream = tokio::time::timeout(GLOBAL_START, AsyncTcpStream::connect(socks))
            .await
            .map_err(failure)??;
        stream.set_nodelay(true)?;
        sockets.push(SharedBurst {
            index,
            peer: stream.local_addr()?,
            stream,
        });
    }
    Ok(sockets)
}

async fn execute_shared_burst(
    settings: &SharedSettings,
    sockets: Vec<SharedBurst>,
    origin: Instant,
) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    for mut socket in sockets {
        tasks.spawn(async move {
            let kind = SharedBurstKind::for_index(socket.index)?;
            let started = Instant::now();
            let mut held = Duration::ZERO;
            let result = tokio::time::timeout(GLOBAL_START, async {
                match kind {
                    SharedBurstKind::NoAuth => {
                        socket.stream.write_all(&[5, 1, 0]).await?;
                        shared_read_two(&mut socket.stream, [5, 255]).await?;
                    }
                    SharedBurstKind::WrongPassword => {
                        shared_auth(&mut socket.stream, b"wrong", false).await?;
                    }
                    SharedBurstKind::PartialConnect => {
                        shared_auth(&mut socket.stream, SHARED_PASSWORD, true).await?;
                        socket.stream.write_all(&[5, 1, 0, 1, 127]).await?;
                        socket.stream.flush().await?;
                        let hold_started = Instant::now();
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        held = hold_started.elapsed();
                        socket.stream.shutdown().await?;
                    }
                    SharedBurstKind::Blackhole => {
                        shared_auth(&mut socket.stream, SHARED_PASSWORD, true).await?;
                        socket
                            .stream
                            .write_all(&shared_connect("127.0.0.2:9".parse().unwrap())?)
                            .await?;
                        shared_reply(&mut socket.stream, 2).await?;
                    }
                }
                shared_eof(&mut socket.stream).await
            })
            .await
            .map_err(failure)
            .and_then(|result| result);
            Ok::<_, io::Error>((
                socket.index,
                socket.peer,
                kind,
                started,
                Instant::now(),
                held,
                result,
            ))
        });
    }
    let mut writer = shared_file(&settings.directory, "parent-burst.csv")?;
    writeln!(
        writer,
        "index,peer,kind,started_ns,finished_ns,held_ns,ok,error"
    )?;
    let mut errors = Vec::new();
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok((index, peer, kind, started, finished, held, result))) => {
                writeln!(
                    writer,
                    "{index},{peer},{},{},{},{},{},{}",
                    kind.name(),
                    shared_ns(started, origin),
                    shared_ns(finished, origin),
                    held.as_nanos(),
                    result.is_ok(),
                    shared_csv(&format!("{:?}", result.as_ref().err()))
                )?;
                if let Err(error) = result {
                    errors.push(format!("burst {index}: {error}"));
                }
            }
            other => errors.push(format!("burst task: {other:?}")),
        }
    }
    writer.flush()?;
    require(
        errors.is_empty(),
        &format!("shared burst wire failures: {errors:?}"),
    )
}

async fn finish_shared_cohort(
    settings: &SharedSettings,
    sockets: Vec<SharedSocket>,
    origin: Instant,
) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    for mut socket in sockets {
        let repeat = settings.repeat;
        tasks.spawn(async move {
            let started = Instant::now();
            let result = tokio::time::timeout(GLOBAL_START, async {
                let payload = shared_pattern(socket.sequence, repeat);
                socket.stream.write_all(&payload).await?;
                socket.stream.flush().await?;
                let mut echoed = vec![0; SHARED_BYTES];
                socket.stream.read_exact(&mut echoed).await?;
                require(
                    echoed == payload,
                    "shared cohort exact application echo mismatch",
                )?;
                // Exact echo proves target delivery. The frontend waits for its
                // own Packet write before reading this subsequent input EOF;
                // final child packet counters separately prove ACK certainty.
                socket.stream.shutdown().await?;
                shared_eof(&mut socket.stream).await
            })
            .await
            .map_err(failure)
            .and_then(|result| result);
            (
                socket.sequence,
                socket.peer,
                started,
                Instant::now(),
                result,
            )
        });
    }
    let mut writer = shared_file(&settings.directory, "parent-business.csv")?;
    writeln!(
        writer,
        "sequence,peer,started_ns,finished_ns,bytes_each_direction,exact_and_eof,error"
    )?;
    let mut errors = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((sequence, peer, started, finished, result)) => {
                writeln!(
                    writer,
                    "{sequence},{peer},{},{},{SHARED_BYTES},{},{}",
                    shared_ns(started, origin),
                    shared_ns(finished, origin),
                    result.is_ok(),
                    shared_csv(&format!("{:?}", result.as_ref().err()))
                )?;
                if let Err(error) = result {
                    errors.push(format!("cohort {sequence}: {error}"));
                }
            }
            Err(error) => errors.push(format!("cohort join: {error}")),
        }
    }
    writer.flush()?;
    require(
        errors.is_empty(),
        &format!("shared cohort business failures: {errors:?}"),
    )
}

#[derive(Debug)]
struct SharedTargetRow {
    sequence: Option<usize>,
    read_bytes: usize,
    written_bytes: usize,
    banner: bool,
    eof: bool,
    error: Option<String>,
}
#[derive(Debug, Default)]
struct SharedTargetReport {
    accepted: usize,
    rows: Vec<SharedTargetRow>,
    errors: Vec<String>,
}
struct SharedTarget {
    address: SocketAddr,
    stop: CancellationToken,
    worker: Option<JoinHandle<io::Result<SharedTargetReport>>>,
}

impl SharedTarget {
    fn start(settings: &SharedSettings) -> io::Result<Self> {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())?;
        socket.listen(4096)?;
        socket.set_nonblocking(true)?;
        let listener: TcpListener = socket.into();
        let address = listener.local_addr()?;
        let stop = CancellationToken::new();
        let worker_stop = stop.clone();
        let settings = settings.clone();
        let worker = thread::Builder::new().name("shared-parent-target".to_owned()).spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let mut tasks = JoinSet::new();
                let mut report = SharedTargetReport::default();
                loop {
                    tokio::select! {
                        biased;
                        () = worker_stop.cancelled() => break,
                        result = tasks.join_next(), if !tasks.is_empty() => {
                            match result {
                                Some(Ok(row)) => report.rows.push(row),
                                Some(Err(error)) => report.errors.push(format!("target join: {error}")),
                                None => {},
                            }
                        }
                        accepted = listener.accept() => {
                            let (stream, _) = accepted?;
                            report.accepted += 1;
                            if report.accepted > settings.count {
                                report.errors.push("unregistered target connection".to_owned());
                                drop(stream);
                                break;
                            }
                            let count = settings.count;
                            let repeat = settings.repeat;
                            tasks.spawn(shared_target_exchange(stream, count, repeat));
                        }
                    }
                }
                drop(listener);
                while let Some(result) = tasks.join_next().await {
                    match result { Ok(row) => report.rows.push(row), Err(error) => report.errors.push(format!("target join: {error}")) }
                }
                Ok::<_, io::Error>(report)
            })
        })?;
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
        })
    }

    fn finish(&mut self) -> io::Result<SharedTargetReport> {
        self.stop.cancel();
        self.worker
            .take()
            .ok_or_else(|| failure("target already joined"))?
            .join()
            .map_err(|_| failure("shared target owner panicked"))?
    }
}
impl Drop for SharedTarget {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

async fn shared_target_exchange(
    mut socket: AsyncTcpStream,
    count: usize,
    repeat: usize,
) -> SharedTargetRow {
    let mut row = SharedTargetRow {
        sequence: None,
        read_bytes: 0,
        written_bytes: 0,
        banner: false,
        eof: false,
        error: None,
    };
    let result = tokio::time::timeout(GLOBAL_LIFETIME, async {
        socket.set_nodelay(true)?;
        socket.write_all(GLOBAL_BANNER).await?;
        socket.flush().await?;
        row.banner = true;
        let mut payload = vec![0; SHARED_BYTES];
        while row.read_bytes < payload.len() {
            let read = socket.read(&mut payload[row.read_bytes..]).await?;
            require(read != 0, "target EOF before full shared payload")?;
            row.read_bytes += read;
        }
        let sequence = usize::try_from(u64::from_be_bytes(payload[..8].try_into().unwrap()))
            .map_err(failure)?;
        row.sequence = Some(sequence);
        require(
            sequence < count && payload == shared_pattern(sequence, repeat),
            "shared target exact payload/identity mismatch",
        )?;
        while row.written_bytes < payload.len() {
            let written = socket.write(&payload[row.written_bytes..]).await?;
            require(written != 0, "shared target writer returned zero")?;
            row.written_bytes += written;
        }
        socket.flush().await?;
        // Keep the target alive after echo. The generator initiates its SOCKS
        // write EOF only after exact echo, and Core's existing packet-up Close
        // closes this physical target. No eager target FIN races upload ACK.
        shared_eof(&mut socket).await?;
        row.eof = true;
        socket.shutdown().await
    })
    .await
    .map_err(failure)
    .and_then(|result| result);
    row.error = result.err().map(|error| error.to_string());
    row
}

struct SharedResolver(Arc<AtomicUsize>);
impl Resolver for SharedResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(ResolveError::failed(
            "shared literal Core unexpectedly requested DNS",
        ))
    }
}

fn shared_core_policy() -> CoreHostPolicy {
    let handshake = SocksHandshakePolicy::new(GLOBAL_START, SHARED_POLL).unwrap();
    let session = SocksSessionPolicy::new(handshake, GLOBAL_START, SHARED_POLL).unwrap();
    let listener = SocksListenerPolicy::new(
        SHARED_CAPACITY,
        SHARED_CAPACITY,
        SHARED_POLL,
        GLOBAL_DRAIN,
        session,
    )
    .unwrap();
    CoreHostPolicy::new(1, listener, SHARED_POLL, SHARED_POLL, SHARED_CORE_STOP).unwrap()
}
fn shared_client_config(run: H1AckQualification) -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<rustls::RootCertStore>();
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let reality =
        RealityClientDeadlinePolicy::new(GLOBAL_START, GLOBAL_START, GLOBAL_START, SHARED_POLL)
            .unwrap();
    let endpoint = VlessXhttpClientEndpointPolicy::new(
        reality,
        GLOBAL_START,
        SHARED_POLL,
        Duration::from_secs(5),
    )
    .unwrap();
    CoreVlessClientConfig::new(endpoint, [26, 6, 27], provider, verifier)
        .with_h1_ack_qualification(run)
}
fn shared_config(socks: SocketAddr, server: SocketAddr, count: usize) -> String {
    let parents = count.div_ceil(3).max(2);
    format!(
        r#"{{"inbounds":[{{"protocol":"socks","tag":"shared-password","listen":"{}","port":{},"settings":{{"auth":"password","accounts":[{{"user":"user","pass":"secret"}}],"udp":false}}}}],"outbounds":[{{"protocol":"vless","tag":"shared-h1","settings":{{"address":"{}","port":{},"id":"{UUID}","encryption":"none"}},"streamSettings":{{"network":"xhttp","security":"none","xhttpSettings":{{"host":"www.microsoft.com","path":"/xhttp/","mode":"packet-up","headers":{{"User-Agent":"curl"}},"xPaddingBytes":100,"uplinkDataPlacement":"body","scMaxEachPostBytes":4096,"scMaxBufferedPosts":8,"scStreamUpServerSecs":20,"xmux":{{"maxConcurrency":3,"maxConnections":{parents},"cMaxReuseTimes":0,"hMaxRequestTimes":100000,"hMaxReusableSecs":600}}}}}}}},{{"protocol":"blackhole","tag":"shared-blocked"}}],"routing":{{"domainStrategy":"AsIs","rules":[{{"type":"field","ip":["127.0.0.2/32"],"outboundTag":"shared-blocked"}}]}}}}"#,
        socks.ip(),
        socks.port(),
        server.ip(),
        server.port(),
    )
}

fn shared_snapshot(settings: &SharedSettings, stage: &str, snapshot: &CoreNativeSocksSnapshot) {
    settings.emit("CLIENT_SNAPSHOT", &format!(
        "stage={stage}|active={}|handshakes={}|sockets={}|reserved_active={}|reserved_handshakes={}|active_peak={}|handshake_peak={}|tasks_started={}|tasks_finished={}|tasks_joined={}|frontend_tasks={}|future_bytes={}|task_panics={}|tasks_aborted={}|accept_failures={}|owner_panics={}|records_dropped={}|accepted={}|session_errors={}|blocked={}|cancelled={}|packet_closed={}|close_errors={}|auth_workers={}|auth_capacity={}|auth_queued={}|auth_queue_peak={}|auth_active={}|auth_active_peak={}|auth_submitted={}|auth_finished={}|auth_skipped={}|auth_dropped_replies={}|auth_panics={}|driver_workers={}|driver_sessions={}|driver_admissions={}|driver_endpoints={}|driver_tasks={}|driver_cleanup_panics={}|driver_cleanup_failures={}|timer_subscriptions={}|timer_helper_alive={}|listener_alive={}|owner_alive={}",
        snapshot.active, snapshot.handshakes, snapshot.sockets, snapshot.reserved_active, snapshot.reserved_handshakes,
        snapshot.active_peak, snapshot.handshake_peak, snapshot.tasks_started, snapshot.tasks_finished, snapshot.tasks_joined,
        snapshot.frontend_tasks, snapshot.session_future_bytes, snapshot.task_panics, snapshot.tasks_aborted, snapshot.accept_failures, snapshot.owner_panics,
        snapshot.records_dropped, snapshot.accepted, snapshot.session_errors, snapshot.blocked, snapshot.cancelled, snapshot.packet_closed, snapshot.close_errors,
        snapshot.auth.worker_alive, snapshot.auth.queue_capacity, snapshot.auth.queued, snapshot.auth.queue_peak, snapshot.auth.active, snapshot.auth.active_peak,
        snapshot.auth.submitted, snapshot.auth.finished, snapshot.auth.skipped, snapshot.auth.dropped_replies, snapshot.auth.panics,
        snapshot.driver.worker_threads, snapshot.driver.sessions, snapshot.driver.admissions, snapshot.driver.endpoints, snapshot.driver.tasks,
        snapshot.driver.cleanup_panics, snapshot.driver.cleanup_failures, snapshot.driver.timer_subscriptions, snapshot.driver.timer_helper_alive, snapshot.listener_alive, snapshot.owner_alive,
    ));
}

struct SharedTracker {
    records: Vec<CoreNativeSocksSessionRecord>,
    ids: BTreeSet<usize>,
    burst: BTreeMap<SocketAddr, SharedBurstKind>,
    ack: BTreeMap<String, H1AckQualificationSession>,
    raw: BufWriter<File>,
    errors: Vec<String>,
}
impl SharedTracker {
    fn new(settings: &SharedSettings) -> io::Result<Self> {
        let mut raw = shared_file(&settings.directory, "client-sessions.csv")?;
        writeln!(
            raw,
            "id,peer,protocol_session_id,category,result,uplink_read,uplink_committed,downlink_read,downlink_committed,packet_attempts,packet_exact_acked,packet_unconfirmed,packet_failed,packet_active,close_error,session_finished_ns"
        )?;
        Ok(Self {
            records: Vec::with_capacity(settings.count + SHARED_BURSTS),
            ids: BTreeSet::new(),
            burst: BTreeMap::new(),
            ack: BTreeMap::new(),
            raw,
            errors: Vec::new(),
        })
    }

    fn bind_ack(&mut self, run: &H1AckQualification, count: usize) -> io::Result<()> {
        let handles = run.session_handles();
        require(
            handles.len() == count,
            "shared real banner cohort differs from ACK handle count",
        )?;
        for handle in handles {
            let snapshot = handle.snapshot();
            let identity = snapshot
                .protocol_session_id
                .ok_or_else(|| failure("shared ACK protocol identity absent"))?;
            require(
                snapshot.ack_alive,
                "shared ready cohort has no live actual ACK owner",
            )?;
            require(
                self.ack.insert(identity, handle).is_none(),
                "duplicate shared ACK protocol identity",
            )?;
        }
        Ok(())
    }

    fn plan_burst(&mut self, command: &str) -> io::Result<()> {
        require(self.burst.is_empty(), "shared burst planned twice")?;
        let mut indices = BTreeSet::new();
        for field in command.split('|').skip(1) {
            let (index, peer) = field
                .split_once(',')
                .ok_or_else(|| failure("malformed shared burst tuple"))?;
            let index = index.parse::<usize>().map_err(failure)?;
            let peer = peer.parse::<SocketAddr>().map_err(failure)?;
            require(
                index < SHARED_BURSTS
                    && indices.insert(index)
                    && peer.is_ipv4()
                    && peer.ip().is_loopback(),
                "invalid shared burst identity",
            )?;
            require(
                self.burst
                    .insert(peer, SharedBurstKind::for_index(index)?)
                    .is_none(),
                "duplicate shared burst peer tuple",
            )?;
        }
        require(
            self.burst.len() == SHARED_BURSTS,
            "burst must contain exactly 16 tuples",
        )
    }

    fn collect(&mut self, control: &CoreControl, origin: Instant) -> io::Result<()> {
        for record in control.drain_native_socks_sessions() {
            let identity = record.report.protocol_session_id.as_deref();
            let category = self.burst.get(&record.peer_addr).map_or(
                if identity.is_some() {
                    "cohort"
                } else {
                    "unregistered"
                },
                |kind| kind.name(),
            );
            let packet = record.report.packet;
            let packet_field = |value: Option<u64>| {
                value.map_or_else(|| "unavailable".to_owned(), |value| value.to_string())
            };
            writeln!(
                self.raw,
                "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                record.id,
                record.peer_addr,
                shared_csv(identity.unwrap_or("unavailable")),
                category,
                shared_csv(&format!("{:?}", record.report.result)),
                record.report.counters.uplink.read_bytes,
                record.report.counters.uplink.committed_bytes,
                record.report.counters.downlink.read_bytes,
                record.report.counters.downlink.committed_bytes,
                packet_field(packet.map(|packet| packet.attempts)),
                packet_field(packet.map(|packet| packet.exact_acked)),
                packet_field(packet.map(|packet| packet.unconfirmed_deliveries)),
                packet_field(packet.map(|packet| packet.failed_operations)),
                packet_field(packet.map(|packet| packet.active_operations)),
                shared_csv(&format!("{:?}", record.report.close_error)),
                shared_ns(
                    record.admitted_at + record.report.timings.session_finished,
                    origin
                )
            )?;
            if !self.ids.insert(record.id) {
                self.errors
                    .push(format!("duplicate frontend id {}", record.id));
            }
            if let Some(identity) = identity {
                if let Some(ack) = self.ack.get(identity) {
                    let mut event = H1AckQualificationEvent::new(
                        H1AckQualificationEventKind::SessionFinished,
                        record.admitted_at + record.report.timings.session_finished,
                    );
                    event.detail = "actual_shared_password_core_frontend_completion".to_owned();
                    ack.event(event);
                } else {
                    self.errors.push(
                        "frontend protocol identity is outside the registered cohort".to_owned(),
                    );
                }
            }
            self.records.push(record);
        }
        self.raw.flush()
    }

    fn burst_finished(&self) -> usize {
        self.records
            .iter()
            .filter(|record| self.burst.contains_key(&record.peer_addr))
            .count()
    }
    fn cohort_finished(&self) -> usize {
        self.records
            .iter()
            .filter(|record| record.report.protocol_session_id.is_some())
            .count()
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep the exact four burst classes and unchanged cohort contract in one validation boundary"
    )]
    fn validate(&self, settings: &SharedSettings) -> io::Result<()> {
        require(
            self.errors.is_empty(),
            &format!("shared record errors: {:?}", self.errors),
        )?;
        require(
            self.records.len() == settings.count + SHARED_BURSTS
                && self.burst_finished() == SHARED_BURSTS
                && self.cohort_finished() == settings.count,
            "shared exact frontend population differs",
        )?;
        let mut protocols = BTreeSet::new();
        let mut kinds = [0_usize; 4];
        for record in &self.records {
            let report = &record.report;
            require(
                report.close_error.is_none(),
                "shared session retained an actual Close error",
            )?;
            if let Some(kind) = self.burst.get(&record.peer_addr) {
                require(
                    report.protocol_session_id.is_none() && report.packet.is_none(),
                    "burst incorrectly created a VLESS/ACK session",
                )?;
                let expected = match kind {
                    SharedBurstKind::NoAuth => {
                        kinds[0] += 1;
                        Err(AsyncSocksSessionError::Session(
                            SocksSessionError::Handshake(SocksHandshakeIoError::Rejected(
                                SocksHandshakeRejection::NoAcceptableMethod,
                            )),
                        ))
                    }
                    SharedBurstKind::WrongPassword => {
                        kinds[1] += 1;
                        Err(AsyncSocksSessionError::Session(
                            SocksSessionError::Handshake(SocksHandshakeIoError::Rejected(
                                SocksHandshakeRejection::InvalidCredentials,
                            )),
                        ))
                    }
                    SharedBurstKind::PartialConnect => {
                        kinds[2] += 1;
                        Err(AsyncSocksSessionError::Session(
                            SocksSessionError::Handshake(SocksHandshakeIoError::UnexpectedEof),
                        ))
                    }
                    SharedBurstKind::Blackhole => {
                        kinds[3] += 1;
                        Ok(AsyncSocksSessionTermination::Blocked)
                    }
                };
                require(
                    report.result == expected,
                    &format!("unexpected result for {:?}: {:?}", kind, report.result),
                )?;
                require(
                    report.connect_reply
                        == if *kind == SharedBurstKind::Blackhole {
                            Some(SocksReplyCode::ConnectionNotAllowed)
                        } else {
                            None
                        },
                    "burst CONNECT response category differs",
                )?;
            } else {
                let identity = report
                    .protocol_session_id
                    .as_ref()
                    .ok_or_else(|| failure("cohort protocol identity absent"))?;
                require(
                    protocols.insert(identity) && self.ack.contains_key(identity),
                    "cohort protocol identity duplicate or not ACK-observed",
                )?;
                require(
                    report.result
                        == Ok(AsyncSocksSessionTermination::PacketClosed {
                            direction: SocksRelayDirection::Uplink,
                        }),
                    "cohort did not complete via the registered whole-session upload EOF",
                )?;
                require(
                    report.connect_reply == Some(SocksReplyCode::Succeeded),
                    "cohort SOCKS success absent",
                )?;
                require(
                    report.counters.uplink.read_bytes == SHARED_BYTES as u64
                        && report.counters.uplink.committed_bytes == SHARED_BYTES as u64
                        && report.counters.downlink.read_bytes
                            == (SHARED_BYTES + GLOBAL_BANNER.len()) as u64
                        && report.counters.downlink.committed_bytes
                            == (SHARED_BYTES + GLOBAL_BANNER.len()) as u64,
                    "cohort exact application byte ownership differs",
                )?;
                let packet = report
                    .packet
                    .ok_or_else(|| failure("cohort packet accounting absent"))?;
                require(
                    packet.attempts >= 2
                        && packet.exact_acked >= 2
                        && packet.unconfirmed_deliveries == 0
                        && packet.failed_operations == 0
                        && packet.active_operations == 0,
                    "cohort upload is unconfirmed, failed, or still active",
                )?;
            }
        }
        require(
            kinds == [4, 4, 4, 4],
            "shared burst categories do not match 4/4/4/4",
        )
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One explicit owner tree and its frozen resource ledger are validated together"
)]
fn shared_validate_core(
    report: &CoreRunReport,
    settings: &SharedSettings,
    resolver_calls: usize,
) -> io::Result<()> {
    require(
        report.socks_execution_mode() == CoreSocksExecutionMode::NativeH1Experimental
            && report.start_failure().is_none()
            && report.runtime_failure().is_none()
            && report.cleanup_failures().is_empty()
            && !report.cleanup_failures_truncated()
            && !report.shutdown_bound_exceeded(),
        "shared Core has a primary/cleanup failure",
    )?;
    require(resolver_calls == 0, "shared allowed route executed DNS")?;
    let native = report
        .native_socks()
        .ok_or_else(|| failure("native shared Core report absent"))?;
    require(
        native.resource_cleanup_clean
            && native.exit_error.is_none()
            && native.driver_shutdown_error.is_none(),
        "shared native resource cleanup failed",
    )?;
    let s = native.snapshot;
    require(
        s.accepted == settings.count + SHARED_BURSTS
            && s.reports_completed == settings.count + SHARED_BURSTS
            && s.session_errors == 12
            && s.blocked == 4
            && s.packet_closed == settings.count
            && s.cancelled == 0
            && s.close_errors == 0,
        "shared native terminal populations differ from explicit expected faults",
    )?;
    require(
        !s.listener_alive
            && !s.owner_alive
            && s.reserved_active == 0
            && s.reserved_handshakes == 0
            && s.active == 0
            && s.handshakes == 0
            && s.sockets == 0
            && s.frontend_tasks == 0
            && s.session_future_bytes == 0
            && s.relay_socket_reads_pending == 0
            && s.relay_socket_writes_pending == 0
            && s.tasks_started == s.tasks_finished
            && s.tasks_started == s.tasks_joined
            && s.task_panics == 0
            && s.tasks_aborted == 0
            && s.accept_failures == 0
            && s.owner_panics == 0
            && s.records_dropped == 0,
        "shared frontend/task/permit/socket owners remain",
    )?;
    require(
        s.active_capacity == SHARED_CAPACITY
            && s.handshake_capacity == SHARED_CAPACITY
            && s.active_peak >= settings.count + SHARED_BURSTS
            && s.active_peak <= SHARED_CAPACITY
            && s.handshake_peak <= SHARED_CAPACITY,
        "shared admission bound or actual overlap differs",
    )?;
    require(
        s.auth.worker_alive == 0
            && s.auth.queue_capacity == SHARED_CAPACITY
            && s.auth.queued == 0
            && s.auth.active == 0
            && s.auth.active_peak == 1
            && s.auth.queue_peak <= SHARED_CAPACITY
            // The fixed worker owns every pure handshake advance, including
            // method parsing, so count actual jobs instead of assuming one job
            // per credential verification or socket read boundary.
            && s.auth.submitted >= settings.count + 12
            && s.auth.finished == s.auth.submitted
            && s.auth.skipped == 0
            && s.auth.dropped_replies == 0
            && s.auth.panics == 0,
        "shared fixed authentication owner/queue accounting differs",
    )?;
    require(
        s.driver.worker_threads == 0
            && s.driver.sessions == 0
            && s.driver.admissions == 0
            && s.driver.endpoints == 0
            && s.driver.tasks == 0
            && s.driver.tasks_started == s.driver.tasks_finished
            && s.driver.cleanup_panics == 0
            && s.driver.cleanup_failures == 0
            && s.driver.timer_subscriptions == 0
            && !s.driver.timer_helper_alive,
        "shared driver or ACK timer owners remain",
    )?;
    let endpoint = native
        .endpoint
        .ok_or_else(|| failure("shared endpoint report absent"))?;
    require(
        endpoint.sessions_remaining == 0
            && endpoint.connections_remaining == 0
            && endpoint.requests_remaining == 0
            && endpoint.close_errors == 0
            && endpoint.pool_shutdown_overruns == 0
            && endpoint.parent_pools_observed == endpoint.parent_pools_closed,
        "shared endpoint session/pool/request owners remain",
    )?;
    let auth = native
        .auth
        .ok_or_else(|| failure("shared Password owner report absent"))?;
    require(!auth.join_panicked, "shared authentication join panicked")
}

#[derive(Clone, Copy, Default)]
struct SharedWindow {
    started: Option<Instant>,
    planned_end: Option<Instant>,
    released: Option<Instant>,
    burst_started: Option<Instant>,
    burst_finished: Option<Instant>,
    business_checked: bool,
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One child worker owns the real window, command socket and complete observation transaction"
)]
fn shared_child_interaction(
    settings: &SharedSettings,
    channel: &mut SharedControl,
    core: &CoreControl,
    run: &H1AckQualification,
    tracker: &mut SharedTracker,
    origin: Instant,
    window: &mut SharedWindow,
) -> io::Result<()> {
    let mut sampled = Instant::now();
    let absolute_safety = Instant::now() + Duration::from_mins(2);
    loop {
        tracker.collect(core, origin)?;
        if let Some(command) = channel.next()? {
            match command.split('|').next().unwrap_or_default() {
                "COHORT_READY" => {
                    require(
                        window.started.is_none()
                            && command == format!("COHORT_READY|{}", settings.count),
                        "shared READY command differs or repeated",
                    )?;
                    let deadline = Instant::now() + GLOBAL_START;
                    loop {
                        let handles = run.session_handles();
                        let ready = handles.len() == settings.count
                            && handles.iter().all(|handle| {
                                let snapshot = handle.snapshot();
                                snapshot.protocol_session_id.is_some() && snapshot.ack_alive
                            });
                        if ready {
                            break;
                        }
                        require(Instant::now() < deadline, "shared actual ACK READY timeout")?;
                        thread::sleep(SHARED_POLL);
                    }
                    tracker.bind_ack(run, settings.count)?;
                    let started = Instant::now();
                    for handle in tracker.ack.values() {
                        handle.mark_ready(started);
                    }
                    run.start_steady(started, settings.hold())?;
                    window.started = Some(started);
                    window.planned_end = Some(started + settings.hold());
                    settings.emit("CLIENT_WINDOW_START", &format!("start_ns={}|end_ns={}|hold_ms={}|ack_sessions={}|actual_target_banner_proof=true", shared_ns(started, origin), shared_ns(started + settings.hold(), origin), settings.hold().as_millis(), tracker.ack.len()));
                    channel.send("WINDOW_STARTED")?;
                }
                "BURST_BEGIN" => {
                    require(
                        window.started.is_some() && window.burst_started.is_none(),
                        "shared burst must occur once after window start",
                    )?;
                    tracker.plan_burst(&command)?;
                    let deadline = window.planned_end.unwrap();
                    loop {
                        let snapshot = core
                            .native_socks_snapshot()
                            .ok_or_else(|| failure("shared live Core snapshot unavailable"))?;
                        if snapshot.active == settings.count + SHARED_BURSTS
                            && snapshot.handshakes == SHARED_BURSTS
                        {
                            shared_snapshot(settings, "burst_all_admitted", &snapshot);
                            break;
                        }
                        require(
                            Instant::now() < deadline,
                            "all 16 burst handshakes did not overlap the live cohort window",
                        )?;
                        tracker.collect(core, origin)?;
                        thread::sleep(SHARED_POLL);
                    }
                    let started = Instant::now();
                    require(
                        started < deadline,
                        "shared burst admission was outside steady window",
                    )?;
                    window.burst_started = Some(started);
                    settings.emit("CLIENT_BURST_BEGIN", &format!("at_ns={}|cohort_live={}|burst_admitted=16|authentication_started_after_this_ack=true", shared_ns(started, origin), settings.count));
                    channel.send("BURST_ACCEPTED")?;
                }
                "BURST_DONE" => {
                    require(
                        window.burst_started.is_some() && window.burst_finished.is_none(),
                        "unexpected shared burst completion",
                    )?;
                    let finished = Instant::now();
                    require(
                        finished < window.planned_end.unwrap(),
                        "actual burst completion did not overlap steady window",
                    )?;
                    window.burst_finished = Some(finished);
                    while tracker.burst_finished() != SHARED_BURSTS {
                        tracker.collect(core, origin)?;
                        require(
                            Instant::now() < window.planned_end.unwrap(),
                            "burst frontend completion escaped steady window",
                        )?;
                        thread::sleep(SHARED_POLL);
                    }
                    require(
                        run.session_handles().len() == settings.count
                            && tracker.cohort_finished() == 0
                            && tracker
                                .ack
                                .values()
                                .all(|handle| handle.snapshot().ack_alive),
                        "a burst fault stopped or added a cohort ACK owner",
                    )?;
                    settings.emit(
                        "CLIENT_BURST_DONE",
                        &format!(
                            "at_ns={}|expected_errors=12|expected_blocked=4|cohort_ack_alive={}",
                            shared_ns(finished, origin),
                            settings.count
                        ),
                    );
                    if let Some(snapshot) = core.native_socks_snapshot() {
                        shared_snapshot(settings, "burst_finished", &snapshot);
                    }
                    channel.send("BURST_CHECKED")?;
                }
                "BUSINESS_DONE" => {
                    require(
                        window.released.is_some() && !window.business_checked,
                        "shared business completion before release or duplicate",
                    )?;
                    let deadline = Instant::now() + GLOBAL_START;
                    while tracker.cohort_finished() != settings.count {
                        tracker.collect(core, origin)?;
                        require(
                            Instant::now() < deadline,
                            "shared complete frontend ownership deadline",
                        )?;
                        thread::sleep(SHARED_POLL);
                    }
                    tracker.validate(settings)?;
                    window.business_checked = true;
                    channel.send("BUSINESS_CHECKED")?;
                }
                "STOP" => {
                    require(
                        window.business_checked,
                        "shared stopped before all exact cohort business/owners completed",
                    )?;
                    return Ok(());
                }
                _ => return Err(failure("unknown shared child control command")),
            }
        }
        if let Some(end) = window.planned_end
            && window.released.is_none()
            && Instant::now() >= end
        {
            require(
                window.burst_finished.is_some(),
                "steady window ended before actual burst completion",
            )?;
            let released = Instant::now();
            run.finish_steady(released)?;
            window.released = Some(released);
            settings.emit(
                "CLIENT_WINDOW_END",
                &format!(
                    "end_ns={}|released_ns={}|periods_per_session=150",
                    shared_ns(end, origin),
                    shared_ns(released, origin)
                ),
            );
            channel.send("RELEASE")?;
        }
        if sampled.elapsed() >= Duration::from_millis(100) {
            if let Some(snapshot) = core.native_socks_snapshot() {
                shared_snapshot(settings, "running", &snapshot);
            }
            sampled = Instant::now();
        }
        require(
            Instant::now() < absolute_safety,
            "shared child interaction total watchdog",
        )?;
        thread::sleep(SHARED_POLL);
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Commit all raw observations before checking the complete per-session qualification"
)]
fn shared_ack_files(
    settings: &SharedSettings,
    run: &H1AckQualification,
    origin: Instant,
    window: SharedWindow,
    core_done: Instant,
) -> io::Result<usize> {
    let snapshot = run.snapshot();
    let mut periods = shared_file(&settings.directory, "client-ack-periods.csv")?;
    let mut events = shared_file(&settings.directory, "client-ack-events.csv")?;
    let mut sessions = shared_file(&settings.directory, "client-ack-sessions.csv")?;
    writeln!(
        periods,
        "sequence,protocol_session_id,ordinal,wait_id,registered_ns,planned_ns,check_started_ns,check_finished_ns"
    )?;
    writeln!(events, "sequence,protocol_session_id,kind,at_ns,detail")?;
    writeln!(
        sessions,
        "sequence,protocol_session_id,ready,ack_alive,selected_periods,extra_periods,event_overflow,invalid_transitions"
    )?;
    for session in &snapshot.sessions {
        let identity = shared_csv(
            session
                .protocol_session_id
                .as_deref()
                .unwrap_or("unavailable"),
        );
        for (ordinal, period) in session.periods.iter().enumerate() {
            writeln!(
                periods,
                "{},{identity},{ordinal},{},{},{},{},{}",
                session.sequence,
                period.wait.id,
                shared_ns(period.wait.registered, origin),
                shared_ns(period.wait.planned, origin),
                shared_ns(period.check_started, origin),
                period.check_finished.map_or_else(
                    || "unavailable".to_owned(),
                    |at| shared_ns(at, origin).to_string()
                )
            )?;
        }
        for event in &session.events {
            writeln!(
                events,
                "{},{identity},{:?},{},{}",
                session.sequence,
                event.kind,
                shared_ns(event.at, origin),
                shared_csv(&event.detail)
            )?;
        }
        writeln!(
            sessions,
            "{},{identity},{},{},{},{},{},{}",
            session.sequence,
            session.ready,
            session.ack_alive,
            session.periods.len(),
            session.extra_periods,
            session.event_overflow,
            session.invalid_transitions
        )?;
    }
    periods.flush()?;
    events.flush()?;
    sessions.flush()?;
    let mut boundary = shared_file(&settings.directory, "client-window.csv")?;
    writeln!(
        boundary,
        "started_ns,end_ns,released_ns,burst_started_ns,burst_finished_ns,core_done_ns"
    )?;
    let value = |at: Option<Instant>| {
        at.map_or_else(
            || "unavailable".to_owned(),
            |at| shared_ns(at, origin).to_string(),
        )
    };
    writeln!(
        boundary,
        "{},{},{},{},{},{}",
        value(window.started),
        value(window.planned_end),
        value(window.released),
        value(window.burst_started),
        value(window.burst_finished),
        shared_ns(core_done, origin)
    )?;
    boundary.flush()?;
    let (Some(start), Some(end), Some(released), Some(burst_start), Some(burst_end)) = (
        window.started,
        window.planned_end,
        window.released,
        window.burst_started,
        window.burst_finished,
    ) else {
        return Err(failure(
            "shared actual window/burst chronology is incomplete",
        ));
    };
    require(
        end.duration_since(start) == settings.hold()
            && released >= end
            && burst_start >= start
            && burst_start < burst_end
            && burst_end < end,
        "shared actual overlap differs from the frozen window",
    )?;
    require(
        snapshot.sessions.len() == settings.count && snapshot.ready_sessions == settings.count,
        "shared ACK cohort population differs",
    )?;
    let mut total = 0;
    for session in &snapshot.sessions {
        require(
            session.protocol_session_id.is_some()
                && session.ready
                && !session.ack_alive
                && session.periods.len() == SHARED_PERIODS
                && session.event_overflow == 0
                && session.invalid_transitions == 0,
            "shared ACK owner lost identity, cycles, or terminal evidence",
        )?;
        for period in &session.periods {
            require(
                period.wait.registered >= start
                    && period.wait.planned.duration_since(period.wait.registered)
                        == Duration::from_millis(20)
                    && period.check_started >= period.wait.planned
                    && period.check_started <= end
                    && period
                        .check_finished
                        .is_some_and(|finished| finished >= period.check_started),
                "shared real controller check is early, incomplete, or outside the window",
            )?;
            total += 1;
        }
        for kind in [
            H1AckQualificationEventKind::AckTaskFinished,
            H1AckQualificationEventKind::SessionFinished,
        ] {
            require(
                session
                    .events
                    .iter()
                    .any(|event| event.kind == kind && event.at <= core_done),
                "shared ACK/frontend owner completion was not observed before Core exit",
            )?;
        }
    }
    Ok(total)
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep external attachment, Core creation, cleanup and post-Core sampling in one owned transaction"
)]
fn run_shared_child() -> io::Result<()> {
    require(
        std::env::var("WENEED_H1_SHARED_CHILD").is_ok_and(|value| value == "1"),
        "shared child requires its owning parent",
    )?;
    let settings = SharedSettings::environment()?;
    let origin = Instant::now();
    let address = |name| -> io::Result<SocketAddr> {
        let address = std::env::var(name)
            .map_err(failure)?
            .parse::<SocketAddr>()
            .map_err(failure)?;
        require(
            address.is_ipv4() && address.ip().is_loopback(),
            "shared child control/server address is not IPv4 loopback",
        )?;
        Ok(address)
    };
    let mut channel = SharedControl::new(TcpStream::connect_timeout(
        &address("WENEED_H1_SHARED_CONTROL")?,
        GLOBAL_START,
    )?)?;
    channel.send(&format!("HELLO|{}|{}", settings.nonce, std::process::id()))?;
    settings.emit(
        "CLIENT_WAIT",
        "core_prepared=false|product_workers=0|control_socket_only=true",
    );
    require(
        channel.wait(Instant::now() + GLOBAL_START)? == "START",
        "client cannot prepare before externally sampled START",
    )?;
    settings.emit(
        "CLIENT_PREPARE_BEGIN",
        &format!(
            "at_ns={}|core_structure_threads=6|fixture_structure_threads=2|os_bound=12",
            shared_ns(Instant::now(), origin)
        ),
    );
    let run = H1AckQualification::new(settings.count, SHARED_PERIODS, 64)?;
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let socks = reservation.local_addr()?;
    let config = parse_core_config_json(&shared_config(
        socks,
        address("WENEED_H1_SHARED_SERVER")?,
        settings.count,
    ))
    .map_err(failure)?;
    let prepared = CoreInstanceBuilder::new(
        config,
        SharedResolver(Arc::clone(&resolver_calls)),
        FirstAddress,
        platform.clone(),
        shared_core_policy(),
    )
    .with_vless_client(shared_client_config(run.clone()))
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeH1Experimental)
    .prepare()
    .map_err(failure)?;
    drop(reservation);
    let core: CoreInstance = prepared.start().map_err(failure)?;
    let control = core.control();
    let mut tracker = SharedTracker::new(&settings)?;
    let mut window = SharedWindow::default();
    channel.send(&format!("READY|{socks}"))?;
    settings.emit("CLIENT_READY", &format!("socks={socks}|h_capacity=2048|a_capacity=2048|auth_workers=1|auth_queue_capacity=2048|core_structure_threads=6|fixture_structure_threads=2|os_bound=12"));
    let interaction = shared_child_interaction(
        &settings,
        &mut channel,
        &control,
        &run,
        &mut tracker,
        origin,
        &mut window,
    );
    let shutdown_started = Instant::now();
    let report = core.shutdown().map_err(failure)?;
    let core_done = Instant::now();
    let records = tracker.collect(&control, origin);
    let ack = shared_ack_files(&settings, &run, origin, window, core_done);
    let mut raw = shared_file(&settings.directory, "client-core-report.txt")?;
    writeln!(raw, "{report:#?}")?;
    raw.flush()?;
    if let Some(native) = report.native_socks() {
        shared_snapshot(&settings, "core_stopped", &native.snapshot);
    }
    let core_valid =
        shared_validate_core(&report, &settings, resolver_calls.load(Ordering::SeqCst));
    let records_valid = tracker.validate(&settings);
    let mut errors = Vec::new();
    for (stage, result) in [
        ("interaction", interaction),
        ("records", records),
        ("core", core_valid),
        ("record_validation", records_valid),
    ] {
        if let Err(error) = result {
            errors.push(format!("{stage}: {error}"));
        }
    }
    let periods = match ack {
        Ok(periods) => periods.to_string(),
        Err(error) => {
            errors.push(format!("ACK: {error}"));
            "unavailable".to_owned()
        }
    };
    let uncertain: u64 = tracker
        .records
        .iter()
        .filter_map(|record| record.report.packet)
        .map(|packet| packet.unconfirmed_deliveries)
        .sum();
    let qualified = errors.is_empty();
    settings.emit("CLIENT_FINAL", &format!(
        "qualified={qualified}|raw_core_clean={}|core_resource_clean={}|cohort_records={}|burst_records={}|expected_handshake_errors=12|expected_blocked=4|periods={periods}|uncertain={uncertain}|resolver_calls={}|core_done_ns={}|core_shutdown_ns={}|classification=exact_4_4_4_4_expected_faults_plus_unchanged_cohort",
        report.is_clean(), report.native_socks().is_some_and(|native| native.resource_cleanup_clean), tracker.cohort_finished(), tracker.burst_finished(),
        resolver_calls.load(Ordering::SeqCst), shared_ns(core_done, origin), core_done.duration_since(shutdown_started).as_nanos(),
    ));
    let mut validation = shared_file(&settings.directory, "client-validation.txt")?;
    writeln!(validation, "qualified={qualified}\n{errors:#?}")?;
    validation.flush()?;
    channel.send(&format!("FINISHED|{}", usize::from(qualified)))?;
    require(
        channel.wait(Instant::now() + GLOBAL_START)? == "EXIT",
        "shared child EXIT handshake absent",
    )?;
    require(
        qualified,
        &format!("shared child qualification failures: {errors:?}"),
    )
}

fn shared_validate_parent(
    settings: &SharedSettings,
    target: &SharedTargetReport,
    server: &GlobalApplicationReport,
) -> io::Result<()> {
    require(
        target.accepted == settings.count
            && target.rows.len() == settings.count
            && target.errors.is_empty(),
        "shared target owner population/fault differs",
    )?;
    let mut identities = BTreeSet::new();
    for row in &target.rows {
        require(
            row.error.is_none()
                && row.banner
                && row.eof
                && row.read_bytes == SHARED_BYTES
                && row.written_bytes == SHARED_BYTES
                && row.sequence.is_some_and(|sequence| {
                    sequence < settings.count && identities.insert(sequence)
                }),
            "shared target exact business or full-Close EOF evidence failed",
        )?;
    }
    require(
        server.started == settings.count
            && server.finished == settings.count
            && server.eof + server.cancelled == settings.count
            && server.failures.is_empty()
            && !server.drain_overrun
            && server.sessions_before_transport_shutdown == 0
            && server.close_finished == settings.count
            && server.close_ok == settings.count
            && server.strict_close_ok == settings.count
            && server.actors_closed == settings.count,
        "shared default server owners or classified closure failed",
    )?;
    let transport = server
        .shutdown
        .as_ref()
        .ok_or_else(|| failure("shared server shutdown report absent"))?
        .as_ref()
        .map_err(failure)?;
    let snapshot = transport.transport().snapshot();
    require(
        transport.live_sessions() == 0
            && snapshot.live_workers() == 0
            && snapshot.live_connections() == 0
            && snapshot.live_requests() == 0
            && !transport.transport().drain_timed_out()
            && !transport.transport().report_threshold_exceeded(),
        "shared default server physical owners remain",
    )
}

#[allow(
    clippy::too_many_lines,
    reason = "Preserve explicit fixture/child/data/control ordering and complete owned cleanup"
)]
fn run_shared_parent() -> io::Result<()> {
    require(
        cfg!(any(
            feature = "experimental-h1-async",
            feature = "experimental-h3"
        )),
        "shared fixture strict default-server owner proof requires its qualification feature",
    )?;
    require(
        std::env::var("WENEED_H1_SHARED_SUPERVISED").is_ok_and(|value| value == "1"),
        "shared parent requires the owned external sampler",
    )?;
    let settings = SharedSettings::environment()?;
    let origin = Instant::now();
    settings.emit("PARENT_START", &format!("test={PARENT_TEST}|cohort={}|burst=16|client_isolation=self_child|data_plane=standard_socks5_password", settings.count));
    let mut target = SharedTarget::start(&settings)?;
    let server = GlobalServer::start(target.address, settings.count)?;
    let server_address = server.address;
    let target_address = target.address;
    let command_listener = TcpListener::bind("127.0.0.1:0")?;
    command_listener.set_nonblocking(true)?;
    let mut child = SharedChild::spawn(&settings, server_address, &command_listener)?;
    drop(command_listener);
    // The external owner attaches by PID+start+EXE and forces a baseline sample
    // before this one command permits any Core preparation or runtime creation.
    let mut attached = String::new();
    io::stdin().read_line(&mut attached)?;
    require(
        attached.trim() == format!("ATTACHED|{}", settings.nonce),
        "external client sampling attachment was not acknowledged",
    )?;
    child.send("START")?;
    let ready = child.wait("READY", GLOBAL_START)?;
    let socks = ready
        .split_once('|')
        .ok_or_else(|| failure("child SOCKS address absent"))?
        .1
        .parse::<SocketAddr>()
        .map_err(failure)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let sockets = runtime.block_on(open_shared_cohort(&settings, socks, target_address))?;
    settings.emit(
        "PARENT_COHORT_READY",
        &format!(
            "sessions={}|target_banner_bytes_each=8|application_bytes=0|at_ns={}",
            settings.count,
            shared_ns(Instant::now(), origin)
        ),
    );
    child.send(&format!("COHORT_READY|{}", settings.count))?;
    child.wait("WINDOW_STARTED", GLOBAL_START)?;
    let burst = runtime.block_on(prepare_shared_burst(socks))?;
    let mut plan = "BURST_BEGIN".to_owned();
    for socket in &burst {
        write!(plan, "|{},{}", socket.index, socket.peer).map_err(failure)?;
    }
    child.send(&plan)?;
    child.wait("BURST_ACCEPTED", GLOBAL_START)?;
    runtime.block_on(execute_shared_burst(&settings, burst, origin))?;
    child.send("BURST_DONE")?;
    child.wait("BURST_CHECKED", GLOBAL_START)?;
    child.wait("RELEASE", settings.hold() + GLOBAL_START)?;
    runtime.block_on(finish_shared_cohort(&settings, sockets, origin))?;
    drop(runtime);
    let target_report = target.finish()?;
    let mut target_raw = shared_file(&settings.directory, "parent-target-report.txt")?;
    writeln!(target_raw, "{target_report:#?}")?;
    target_raw.flush()?;
    child.send("BUSINESS_DONE")?;
    child.wait("BUSINESS_CHECKED", GLOBAL_START)?;
    settings.emit(
        "PARENT_CLIENT_STOP",
        &format!(
            "cohort_exact={}|at_ns={}",
            settings.count,
            shared_ns(Instant::now(), origin)
        ),
    );
    child.send("STOP")?;
    let child_finished = child.wait("FINISHED", Duration::from_secs(35))?;
    settings.emit(
        "CLIENT_DRAIN_READY",
        &format!(
            "child_pid={}|core_finished=true|await_external_boundary=true",
            child.child.id()
        ),
    );
    let mut drained = String::new();
    io::stdin().read_line(&mut drained)?;
    require(
        drained.trim() == format!("DRAIN_CAPTURED|{}", settings.nonce),
        "external post-Core sample was not acknowledged",
    )?;
    child.send("EXIT")?;
    let child_exit = child.finish();
    let server_wait = server.close_applications_until(Instant::now() + GLOBAL_DRAIN)?;
    let server_report = server.finish()?;
    let mut server_raw = shared_file(&settings.directory, "parent-server-report.txt")?;
    writeln!(server_raw, "{server_report:#?}")?;
    server_raw.flush()?;
    require(
        !server_wait.overrun,
        "shared default application closure exceeded its original drain budget",
    )?;
    shared_validate_parent(&settings, &target_report, &server_report)?;
    require(
        child_finished == "FINISHED|1",
        "child did not qualify its exact expected fault cohort",
    )?;
    child_exit?;
    drop(TcpListener::bind(socks)?);
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    settings.emit("PARENT_FINAL", &format!("qualified=true|cohort_exact={}|target_eof={}|server_applications={}|server_eof={}|server_cancelled={}|expected_burst_connections=16|child_exited=true|owners_remaining=0|elapsed_ns={}",
        settings.count, target_report.rows.len(), server_report.finished, server_report.eof, server_report.cancelled, shared_ns(Instant::now(), origin)));
    Ok(())
}

#[test]
#[ignore = "explicit supervised C100/C1000 Password/ACK shared cohort; parent owns self-child and all fixture resources"]
fn core_password_shared_parent() -> io::Result<()> {
    run_shared_parent()
}

#[test]
#[ignore = "internal self-child entry only; external sampler must bind PID/start/EXE before Core preparation"]
fn core_password_shared_child() -> io::Result<()> {
    run_shared_child()
}
