#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Explicit local receive-capacity diagnostic, not a QUIC acceptance test.
//! Both cases continuously drain TokioRuntime/quinn-udp; no receiver delay is
//! injected. Loss is a measurement, not an all-packets-arrive assertion.

use std::{
    future::poll_fn,
    io::{self, IoSliceMut},
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::{Arc, mpsc},
    task::Poll,
    thread,
    time::{Duration, Instant},
};

use quinn::{
    AsyncUdpSocket, Runtime,
    udp::{RecvMeta, UdpSocketState},
};

const SENDERS: usize = 334;
const BURSTS: usize = 3;
const PAYLOAD_BYTES: usize = 1200;
const CASE_BUDGET: Duration = Duration::from_secs(2);
const BURST_INTERVAL: Duration = Duration::from_millis(25);
// Pre-registered comparison: vendor/quinn/perf defaults to 2M (2 MiB).
const LARGE_RECEIVE_BUFFER: usize = 2 * 1024 * 1024;

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn payload(sequence: usize) -> [u8; PAYLOAD_BYTES] {
    let mut bytes = [0_u8; PAYLOAD_BYTES];
    let sequence = u32::try_from(sequence).expect("bounded sequence fits u32");
    bytes[..4].copy_from_slice(&sequence.to_le_bytes());
    for (offset, byte) in bytes[4..].iter_mut().enumerate() {
        *byte = sequence.to_le_bytes()[offset % 4]
            ^ u8::try_from(offset % 251).expect("modulo fits u8");
    }
    bytes
}

// A deterministic diagnostic hash, accompanied by an exact byte comparison.
fn payload_hash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

#[derive(Default)]
struct Sent {
    // (sequence, microseconds since the common case origin)
    records: Vec<(usize, u128)>,
    errors: Vec<String>,
    elapsed_us: u128,
}

#[derive(Default)]
struct Received {
    // (sequence, microseconds since origin, hash of actual received bytes)
    records: Vec<(usize, u128, u64)>,
    errors: Vec<String>,
    pending_barrier_us: Option<u128>,
    elapsed_us: u128,
    poll_calls: usize,
    timed_out: bool,
}

fn send_bursts(
    senders: &[UdpSocket],
    destination: SocketAddr,
    payloads: &[[u8; PAYLOAD_BYTES]],
    barrier: &mpsc::Receiver<Instant>,
    origin: Instant,
) -> Sent {
    let mut sent = Sent::default();
    let Ok(ready_at) = barrier.recv_timeout(CASE_BUDGET) else {
        sent.errors
            .push("receive-pending barrier unavailable".to_owned());
        return sent;
    };
    for burst in 0..BURSTS {
        let scheduled = ready_at + BURST_INTERVAL * u32::try_from(burst).expect("bounded burst");
        if let Some(delay) = scheduled.checked_duration_since(Instant::now()) {
            // Only the sender waits between bursts. The receiver remains active.
            thread::sleep(delay);
        }
        for (sender_id, socket) in senders.iter().enumerate() {
            let sequence = burst * SENDERS + sender_id;
            if origin.elapsed() >= CASE_BUDGET {
                sent.errors
                    .push(format!("sender deadline before sequence {sequence}"));
                sent.elapsed_us = origin.elapsed().as_micros();
                return sent;
            }
            match socket.send_to(&payloads[sequence], destination) {
                Ok(PAYLOAD_BYTES) => sent.records.push((sequence, origin.elapsed().as_micros())),
                Ok(size) => sent
                    .errors
                    .push(format!("sequence {sequence}: short send {size}")),
                Err(error) => sent
                    .errors
                    .push(format!("sequence {sequence}: send {error:?}")),
            }
        }
    }
    sent.elapsed_us = origin.elapsed().as_micros();
    sent
}

async fn receive_bursts(
    socket: &Arc<dyn AsyncUdpSocket>,
    sender_addresses: &[SocketAddr],
    payloads: &[[u8; PAYLOAD_BYTES]],
    barrier: mpsc::Sender<Instant>,
    origin: Instant,
) -> Received {
    let mut received = Received::default();
    let mut barrier = Some(barrier);
    let mut storage =
        vec![vec![0_u8; PAYLOAD_BYTES * socket.max_receive_segments()]; quinn::udp::BATCH_SIZE];
    let mut buffers: Vec<_> = storage
        .iter_mut()
        .map(|bytes| IoSliceMut::new(bytes))
        .collect();
    let mut metadata = vec![RecvMeta::default(); buffers.len()];
    let deadline = tokio::time::Instant::from_std(origin + CASE_BUDGET);
    loop {
        let datagrams = poll_fn(|cx| {
            received.poll_calls += 1;
            let result = socket.poll_recv(cx, &mut buffers, &mut metadata);
            if result.is_pending()
                && let Some(barrier) = barrier.take()
            {
                let ready_at = Instant::now();
                received.pending_barrier_us = Some(ready_at.duration_since(origin).as_micros());
                if barrier.send(ready_at).is_err() {
                    return Poll::Ready(Err(io::Error::other("sender dropped pending barrier")));
                }
            }
            result
        });
        let count = match tokio::time::timeout_at(deadline, datagrams).await {
            Ok(Ok(count)) => count,
            Ok(Err(error)) => {
                received.errors.push(format!("poll_recv: {error:?}"));
                break;
            }
            Err(_) => {
                received.timed_out = true;
                break;
            }
        };
        for (buffer, meta) in buffers.iter().zip(&metadata).take(count) {
            if meta.len > buffer.len() || meta.stride == 0 {
                received
                    .errors
                    .push(format!("invalid receive metadata: {meta:?}"));
                continue;
            }
            for packet in buffer[..meta.len].chunks(meta.stride) {
                let elapsed_us = origin.elapsed().as_micros();
                let Some(header) = packet.get(..4) else {
                    received
                        .errors
                        .push(format!("short datagram: {} bytes", packet.len()));
                    continue;
                };
                let sequence =
                    usize::try_from(u32::from_le_bytes(header.try_into().expect("four bytes")))
                        .expect("bounded wire sequence fits usize");
                if sequence >= payloads.len() {
                    received
                        .errors
                        .push(format!("unexpected sequence {sequence} from {}", meta.addr));
                    continue;
                }
                if packet != payloads[sequence] || meta.addr != sender_addresses[sequence % SENDERS]
                {
                    received.errors.push(format!(
                        "payload/source mismatch for sequence {sequence} from {}",
                        meta.addr
                    ));
                }
                received
                    .records
                    .push((sequence, elapsed_us, payload_hash(packet)));
            }
        }
    }
    received.elapsed_us = origin.elapsed().as_micros();
    received
}

fn report_measurement(
    name: &str,
    received: &Received,
    sent: &thread::Result<Sent>,
    payload_count: usize,
    peek_result: &str,
) -> bool {
    let mut counts = vec![0_usize; payload_count];
    for &(sequence, _, _) in &received.records {
        counts[sequence] += 1;
    }
    let missing: Vec<_> = counts
        .iter()
        .enumerate()
        .filter_map(|(id, count)| (*count == 0).then_some(id))
        .collect();
    let duplicates: Vec<_> = counts
        .iter()
        .enumerate()
        .filter_map(|(id, count)| (*count > 1).then_some((id, *count)))
        .collect();
    println!(
        "udp_burst case={name} received_records_seq_us_hash={:?} received_errors={:?} missing={missing:?} duplicates={duplicates:?} pending_barrier_us={:?} poll_calls={} receive_elapsed_us={} timed_out={} peek_available=true peek={peek_result:?}",
        received.records,
        received.errors,
        received.pending_barrier_us,
        received.poll_calls,
        received.elapsed_us,
        received.timed_out
    );
    if let Ok(sent) = sent {
        println!(
            "udp_burst case={name} sent_records_seq_us={:?} send_errors={:?} send_elapsed_us={} sender_joined=true",
            sent.records, sent.errors, sent.elapsed_us
        );
        sent.errors.is_empty() && sent.records.len() == payload_count
    } else {
        println!("udp_burst case={name} sender_joined=true sender_panicked=true");
        false
    }
}

fn run_case(name: &str, requested_buffer: Option<usize>) -> io::Result<()> {
    let setup_started = Instant::now();
    let mut addresses = Vec::with_capacity(SENDERS + 1);
    // Keep setup and measurement inside a closure so every error path drops all
    // owned sockets/runtime before the single rebind pass below.
    let outcome = (|| -> io::Result<bool> {
        let socket = UdpSocket::bind(loopback())?;
        let destination = socket.local_addr()?;
        addresses.push(destination);
        let state = UdpSocketState::new((&socket).into())?;
        let original_buffer = state.recv_buffer_size((&socket).into())?;
        if let Some(bytes) = requested_buffer {
            state.set_recv_buffer_size((&socket).into(), bytes)?;
        }
        let configured_buffer = state.recv_buffer_size((&socket).into())?;
        // Safe, non-consuming post-timeout peek; this duplicate is owned here.
        let probe = socket.try_clone()?;
        let mut senders = Vec::with_capacity(SENDERS);
        for _ in 0..SENDERS {
            let sender = UdpSocket::bind(loopback())?;
            addresses.push(sender.local_addr()?);
            sender.set_nonblocking(true)?;
            senders.push(sender);
        }
        let payloads: Vec<_> = (0..SENDERS * BURSTS).map(payload).collect();
        let expected_hashes: Vec<_> = payloads.iter().map(|bytes| payload_hash(bytes)).collect();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let async_socket = {
            let _entered = runtime.enter();
            quinn::TokioRuntime.wrap_udp_socket(socket)?
        };
        let wrapped_buffer = state.recv_buffer_size((&probe).into())?;
        println!(
            "udp_burst case={name} pid={} platform={} architecture={} runtime=current_thread sender_workers=1 senders={SENDERS} bursts={BURSTS} payload_bytes={PAYLOAD_BYTES} burst_interval_ms=25 budget_ms=2000 original_rcvbuf={original_buffer} requested_rcvbuf={requested_buffer:?} configured_rcvbuf={configured_buffer} wrapped_rcvbuf={wrapped_buffer} receiver={destination} batch_size={} gro_segments={} setup_us={} cpu_available=false cpu_reason=no_safe_std_cpu_clock os_udp_counters_available=false os_udp_counters_source=parent_sampler",
            std::process::id(),
            std::env::consts::OS,
            std::env::consts::ARCH,
            quinn::udp::BATCH_SIZE,
            async_socket.max_receive_segments(),
            setup_started.elapsed().as_micros()
        );
        println!(
            "udp_burst case={name} sender_addresses={:?} expected_hashes={expected_hashes:?}",
            &addresses[1..]
        );
        let origin = Instant::now();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (received, sent) = thread::scope(|scope| {
            let sender_sockets = &senders;
            let sender_payloads = &payloads;
            let sender = scope.spawn(move || {
                send_bursts(
                    sender_sockets,
                    destination,
                    sender_payloads,
                    &ready_rx,
                    origin,
                )
            });
            let received = runtime.block_on(receive_bursts(
                &async_socket,
                &addresses[1..],
                &payloads,
                ready_tx,
                origin,
            ));
            // Always join the sole worker before returning, including receive errors.
            (received, sender.join())
        });
        let mut peek = [0_u8; PAYLOAD_BYTES];
        let peek_result = match probe.peek_from(&mut peek) {
            Ok((bytes, source)) => format!(
                "queued bytes={bytes} source={source} hash={}",
                payload_hash(&peek[..bytes])
            ),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                "empty_would_block".to_owned()
            }
            Err(error) => format!("error {error:?}"),
        };
        let sender_ok = report_measurement(name, &received, &sent, payloads.len(), &peek_result);
        Ok(sender_ok
            && received.errors.is_empty()
            && received.pending_barrier_us.is_some()
            && original_buffer > 0
            && configured_buffer > 0
            && wrapped_buffer == configured_buffer)
    })();
    finish_case(name, &addresses, setup_started, outcome)
}

fn finish_case(
    name: &str,
    addresses: &[SocketAddr],
    setup_started: Instant,
    outcome: io::Result<bool>,
) -> io::Result<()> {
    // Retain all rebound sockets until the pass finishes; exactly one attempt
    // per released local address, no retries and no reuse-address option.
    let mut rebound = Vec::with_capacity(addresses.len());
    let mut rebind_errors = Vec::new();
    for address in addresses {
        match UdpSocket::bind(address) {
            Ok(socket) => rebound.push(socket),
            Err(error) => rebind_errors.push(format!("{address}: {error:?}")),
        }
    }
    println!(
        "udp_burst case={name} sockets_dropped={} rebind_attempts={} rebound={} rebind_errors={rebind_errors:?} total_us={}",
        addresses.len(),
        addresses.len(),
        rebound.len(),
        setup_started.elapsed().as_micros()
    );
    drop(rebound);
    if !rebind_errors.is_empty() {
        return Err(io::Error::other(format!(
            "{name}: rebind failed: {rebind_errors:?}; measurement={outcome:?}"
        )));
    }
    if !outcome? {
        return Err(io::Error::other(format!(
            "{name}: diagnostic harness integrity failure"
        )));
    }
    Ok(())
}

#[test]
#[ignore = "explicit bounded 127.0.0.1 UDP capacity diagnostic; run serially with --nocapture"]
fn udp_receive_capacity_original_and_2mib_active_drain() {
    // Execute both pre-registered cases even if one reports a harness error.
    let original = run_case("original", None);
    let large = run_case("2mib", Some(LARGE_RECEIVE_BUFFER));
    assert!(
        original.is_ok() && large.is_ok(),
        "original={original:?}; 2mib={large:?}"
    );
}
