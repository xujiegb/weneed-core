// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::atomic::{AtomicUsize, Ordering};

use http::Method;

use super::*;
use crate::xhttp_h1_codec::H1CodecLimits;

async fn response_peer(
    listener: tokio::net::TcpListener,
    response: &'static [u8],
) -> io::Result<()> {
    let (mut peer, _) = listener.accept().await?;
    let mut request = Vec::new();
    let mut buffer = [0; 2048];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = peer.read(&mut buffer).await?;
        if read == 0 || request.len() + read > 4096 {
            return Err(io::Error::other(
                "body fixture did not receive one bounded HTTP head",
            ));
        }
        request.extend_from_slice(&buffer[..read]);
    }
    peer.write_all(response).await?;
    let read = peer.read(&mut buffer).await?;
    if read != 0 {
        return Err(io::Error::other(
            "body fixture received unexpected trailing request bytes",
        ));
    }
    Ok(())
}

async fn join_response_peer(
    mut peer: tokio::task::JoinHandle<io::Result<()>>,
) -> io::Result<()> {
    match tokio::time::timeout(Duration::from_secs(2), &mut peer).await {
        Ok(result) => result.map_err(|error| io::Error::other(error.to_string()))?,
        Err(error) => {
            peer.abort();
            let _ = peer.await;
            Err(io::Error::other(format!(
                "body fixture join timed out: {error}"
            )))
        }
    }
}

#[tokio::test]
async fn native_body_readiness_preserves_legacy_bytes_without_consumption() {
    for response_bytes in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\n"
            .as_slice(),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(response_peer(listener, response_bytes));
        let pool = AsyncH1Pool::new(
            address,
            None,
            PlatformNetwork::default(),
            H1PacketPoolPolicy::default(),
            CancellationToken::new(),
        );
        let result = async {
            let request = Request::builder()
                .method(Method::GET)
                .uri(format!("http://{address}/readiness"))
                .body(())
                .unwrap();
            let mut response = pool
                .open_stream(
                    PacketParent::Existing,
                    request,
                    Duration::from_secs(1),
                    XhttpRequestCancellation::single(CancellationToken::new()),
                    None,
                    AsyncH1RequestIdentity {
                        diagnostic: None,
                        session: 1,
                        operation: 1,
                        attempt: 1,
                        role: AsyncH1RequestRole::Downlink,
                    },
                )
                .await
                .map_err(|error| io::Error::other(format!("{error:?}")))?;
            response.body.ensure_read_ready().await?;
            let before = (
                response.body.offset,
                response.body.remaining,
                response.body.body_bytes,
            );
            for _ in 0..3 {
                response.body.ensure_read_ready().await?;
                if before
                    != (
                        response.body.offset,
                        response.body.remaining,
                        response.body.body_bytes,
                    )
                {
                    return Err(io::Error::other("HTTP readiness consumed body data"));
                }
            }
            let mut prefix = [0; 2];
            if response.body.consume_ready(&mut prefix)? != Some(2) || &prefix != b"da" {
                return Err(io::Error::other("HTTP readiness prefix changed"));
            }
            let mut tail = [0; 2];
            if response.body.read(&mut tail).await? != 2 || &tail != b"ta" {
                return Err(io::Error::other("HTTP readiness tail changed"));
            }
            response.body.ensure_read_ready().await?;
            if response.body.consume_ready(&mut [0; 1])? != Some(0) {
                return Err(io::Error::other("HTTP readiness did not preserve EOF"));
            }
            Ok::<_, io::Error>(())
        }
        .await;
        pool.cancel();
        let shutdown = pool.shutdown().await;
        let joined = join_response_peer(peer).await;
        eprintln!("NATIVE_BODY_READY result={result:?} peer={joined:?} shutdown={shutdown:?}");
        assert!(result.is_ok());
        assert!(joined.is_ok());
        assert_eq!(shutdown.snapshot().live_connections(), 0);
        assert_eq!(shutdown.snapshot().live_requests(), 0);
    }
}

#[tokio::test]
async fn native_buffered_stream_bytes_remain_deliverable_after_parent_lifetime() {
    let mut failures = Vec::new();
    for repeat in 0..3 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(response_peer(
            listener,
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata",
        ));
        let policy = H1PacketPoolPolicy::new(
            Some(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_millis(50),
            Duration::from_secs(1),
            Duration::from_secs(1),
            H1CodecLimits::default(),
        )
        .unwrap();
        let pool = AsyncH1Pool::new(
            address,
            None,
            PlatformNetwork::default(),
            policy,
            CancellationToken::new(),
        );
        let result = async {
            let request = Request::get(format!("http://{address}/buffered-lifetime"))
                .body(())
                .unwrap();
            let mut response = pool
                .open_stream(
                    PacketParent::Existing,
                    request,
                    Duration::from_secs(1),
                    XhttpRequestCancellation::single(CancellationToken::new()),
                    None,
                    AsyncH1RequestIdentity {
                        diagnostic: None,
                        session: repeat,
                        operation: 1,
                        attempt: 0,
                        role: AsyncH1RequestRole::Downlink,
                    },
                )
                .await
                .map_err(|error| io::Error::other(format!("{error:?}")))?;
            response.body.ensure_read_ready().await?;
            tokio::time::sleep_until(
                (response.body.deadline + Duration::from_millis(10)).into(),
            )
            .await;
            let mut data = [0; 4];
            let read = response.body.consume_ready(&mut data)?;
            if read != Some(4) || &data != b"data" {
                return Err(io::Error::other("buffered body bytes changed"));
            }
            Ok::<_, io::Error>(())
        }
        .await;
        pool.cancel();
        let report = pool.shutdown().await;
        let joined = join_response_peer(peer).await;
        eprintln!(
            "NATIVE_BUFFERED_LIFETIME repeat={repeat} result={result:?} peer={joined:?} report={report:?}"
        );
        assert!(joined.is_ok());
        assert_eq!(report.snapshot().live_connections(), 0);
        if result.is_err() {
            failures.push(repeat);
        }
    }
    assert!(
        failures.is_empty(),
        "native body rejected already-buffered bytes in repeats {failures:?}; synchronous H1 applies the lifetime only before socket I/O"
    );
}

#[tokio::test]
async fn native_stream_maxlife_expiry_is_directly_classified_without_erasing_deadline() {
    for repeat in 0..3 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(response_peer(
            listener,
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        ));
        let policy = H1PacketPoolPolicy::new(
            Some(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_millis(50),
            Duration::from_secs(1),
            Duration::from_secs(1),
            H1CodecLimits::default(),
        )
        .unwrap();
        let pool = AsyncH1Pool::new(
            address,
            None,
            PlatformNetwork::default(),
            policy,
            CancellationToken::new(),
        );
        let result = async {
            let request = Request::builder()
                .method(Method::GET)
                .uri(format!("http://{address}/maxlife"))
                .body(())
                .unwrap();
            let mut response = pool
                .open_stream(
                    PacketParent::Existing,
                    request,
                    Duration::from_secs(1),
                    XhttpRequestCancellation::single(CancellationToken::new()),
                    None,
                    AsyncH1RequestIdentity {
                        diagnostic: None,
                        session: 2,
                        operation: repeat,
                        attempt: 1,
                        role: AsyncH1RequestRole::Downlink,
                    },
                )
                .await
                .map_err(|error| io::Error::other(format!("{error:?}")))?;
            response.body.ensure_read_ready().await
        }
        .await;
        pool.cancel();
        let shutdown = pool.shutdown().await;
        let joined = join_response_peer(peer).await;
        let snapshot = shutdown.snapshot();
        eprintln!(
            "NATIVE_BODY_MAXLIFE repeat={repeat} result={result:?} peer={joined:?} raw_deadlines={} actual_lifetime={} shutdown={shutdown:?}",
            snapshot.deadline_expiries(),
            snapshot.stream_lifetime_expiries()
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(joined.is_ok());
        assert_eq!(snapshot.deadline_expiries(), 1);
        assert_eq!(snapshot.stream_lifetime_expiries(), 1);
        assert_eq!(snapshot.live_connections(), 0);
        assert_eq!(snapshot.live_requests(), 0);
    }
}

#[test]
fn weak_observation_does_not_retain_pool_and_terminal_counts_fire_once() {
    let terminal = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&terminal);
    let pool = AsyncH1Pool::new_observed(
        SocketAddr::from(([127, 0, 0, 1], 9)),
        None,
        PlatformNetwork::default(),
        H1PacketPoolPolicy::default(),
        CancellationToken::new(),
        Some(Arc::new(move |snapshot, roles| {
            observed.lock().unwrap().push((snapshot, roles));
        })),
    );
    // Synthetic completed history isolates observation ownership; no socket
    // or network operation is created by this deterministic control.
    pool.inner.state().metrics.connects = 7;
    pool.inner
        .role(AsyncH1RequestRole::Packet, |role| role.connects = 7);
    let weak = pool.downgrade();
    let last_owner = weak.upgrade().unwrap();
    drop(pool);
    assert!(weak.is_live());
    assert!(terminal.lock().unwrap().is_empty());
    drop(last_owner);
    assert!(!weak.is_live());
    assert!(weak.upgrade().is_none());
    let terminal = terminal.lock().unwrap();
    assert_eq!(terminal.len(), 1);
    let (snapshot, roles) = terminal[0];
    assert_eq!(snapshot.lifecycle(), H1PacketPoolLifecycle::Closed);
    assert_eq!(snapshot.live_connections(), 0);
    assert_eq!(snapshot.live_requests(), 0);
    assert_eq!(snapshot.connects(), 7);
    assert_eq!(roles[AsyncH1RequestRole::Packet.index()].connects, 7);
}

#[test]
fn terminal_observer_runs_after_abort_and_preserves_inconsistent_residue() {
    let aborts = Arc::new(AtomicUsize::new(0));
    let observed_aborts = Arc::clone(&aborts);
    let terminal = Arc::new(Mutex::new(None));
    let observed = Arc::clone(&terminal);
    let pool = AsyncH1Pool::new_observed(
        SocketAddr::from(([127, 0, 0, 1], 9)),
        None,
        PlatformNetwork::default(),
        H1PacketPoolPolicy::default(),
        CancellationToken::new(),
        Some(Arc::new(move |snapshot, _| {
            assert_eq!(observed_aborts.load(Ordering::Acquire), 1);
            *observed.lock().unwrap() = Some(snapshot);
        })),
    );
    // A real lease retains Inner and cannot coexist with final Drop. Inject
    // an inconsistent ledger entry to ensure defensive aborts occur before
    // the callback and that reporting never hides an accounting failure.
    {
        let mut state = pool.inner.state();
        state.live_requests = 1;
        state.leased.insert(
            1,
            Arc::new(move || {
                aborts.fetch_add(1, Ordering::AcqRel);
            }),
        );
    }
    drop(pool);
    let snapshot = terminal.lock().unwrap().unwrap();
    assert_eq!(snapshot.lifecycle(), H1PacketPoolLifecycle::Draining);
    assert_eq!(snapshot.leased_connections(), 1);
    assert_eq!(snapshot.live_requests(), 1);
}
