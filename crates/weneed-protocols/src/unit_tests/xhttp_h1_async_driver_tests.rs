// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real TCP qualification of the candidate's private target-write operation.

use super::*;
use crate::{AllowAllSocketPolicy, PlatformNetworkCoverage};

async fn fill_until_write_deadline(
    driver: &H1AsyncApplicationDriver,
    client: &mut tokio::net::TcpStream,
    payload: &[u8],
) -> (usize, Result<(), H1AsyncApplicationError>) {
    let (_read, mut write) = client.split();
    let cancellation = CancellationToken::new();
    // Windows can accept one large write in full before its actual send
    // becomes pending. Consecutive candidate operations cross that boundary.
    // At 256 KiB per operation this cap permits at most 64 MiB, never an
    // unbounded fill-until-it-hangs loop.
    for successful in 0..256 {
        if let Err(error) = driver
            .write_target(&mut write, payload, &cancellation)
            .await
        {
            return (successful, Err(error));
        }
    }
    (256, Ok(())) // Explicit fixture failure if no actual backpressure arose.
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_target_write_timeout_keeps_exact_partial_progress_on_real_tcp() {
    let listener = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    listener.set_recv_buffer_size(4096).unwrap();
    listener
        .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    listener.listen(1).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().as_socket().unwrap();
    let listener = tokio::net::TcpListener::from_std(listener.into()).unwrap();
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_send_buffer_size(4096).unwrap();
    let (client, peer) = tokio::join!(socket.connect(address), listener.accept());
    let mut client = client.unwrap();
    let (mut peer, _) = peer.unwrap();
    let send_buffer = socket2::SockRef::from(&client).send_buffer_size().unwrap();
    let receive_buffer = socket2::SockRef::from(&peer).recv_buffer_size().unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let driver = H1AsyncApplicationDriver::new(
        platform,
        H1AsyncApplicationPolicy::new(Duration::from_millis(150), Duration::from_secs(1)).unwrap(),
    )
    .unwrap();
    let payload = vec![0x5a; 256 << 10];
    let start = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        fill_until_write_deadline(&driver, &mut client, &payload),
    )
    .await;
    let elapsed = start.elapsed();
    let snapshot = driver.snapshot();
    // Only after the operation's real deadline may the receiver drain the
    // kernel buffers. Neither side is aborted to manufacture a timeout.
    let drain = tokio::time::timeout(Duration::from_secs(3), async {
        let mut bytes = Vec::new();
        let (shutdown, read) = tokio::join!(client.shutdown(), peer.read_to_end(&mut bytes));
        shutdown?;
        read?;
        Ok::<_, io::Error>(bytes)
    })
    .await;
    drop((client, peer, listener));
    let rebound = std::net::TcpListener::bind(address).map(drop);
    eprintln!(
        "H1_ASYNC_TARGET_WRITE result={result:?} elapsed={elapsed:?} send_buffer={send_buffer} receive_buffer={receive_buffer} snapshot={snapshot:?} drain={:?} rebound={rebound:?}",
        drain.as_ref().map(|result| result.as_ref().map(Vec::len))
    );
    let (successful, result) = result.unwrap();
    assert!(matches!(
        result,
        Err(H1AsyncApplicationError::Timeout("target write"))
    ));
    assert!(successful < 256);
    assert!(elapsed >= Duration::from_millis(125) && elapsed < Duration::from_secs(2));
    assert!(send_buffer <= 65_536 && receive_buffer <= 65_536);
    assert!(snapshot.bytes_up > 0 && snapshot.bytes_up >= (successful * payload.len()) as u64);
    assert!(snapshot.bytes_up < ((successful + 1) * payload.len()) as u64);
    assert_eq!(snapshot.timeouts, 1);
    assert!(snapshot.write_wait_count > 0);
    assert_eq!(snapshot.live_applications, 0);
    assert_eq!(snapshot.active_relay_futures, 0);
    assert_eq!(snapshot.active_actor_writes, 0);
    let drained = drain.unwrap().unwrap();
    assert_eq!(drained.len() as u64, snapshot.bytes_up);
    assert!(drained.iter().all(|byte| *byte == 0x5a));
    rebound.unwrap();
}
