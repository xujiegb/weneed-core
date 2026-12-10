// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A real incomplete TLS handshake must not serialize unrelated admission.

use super::*;
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use weneed_h3_transport::client::H3ClientConnection;
use weneed_h3_transport::endpoint::{
    H3EndpointOwner, NORMAL_SHUTDOWN_BUDGET, STEP_TIMEOUT, immediate_rebind,
    protocol_drain_deadline,
};
use weneed_h3_transport::task_runtime::{LiveCounts, TrackedRuntime};

#[derive(Debug, Default)]
struct RelayReport {
    client_forwarded: usize,
    server_withheld: usize,
    server_released: usize,
}

struct GatedRelay {
    client_address: SocketAddr,
    server_address: SocketAddr,
    first_response: oneshot::Receiver<()>,
    release: watch::Sender<bool>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<RelayReport, String>>,
}

impl GatedRelay {
    async fn start(target: SocketAddr) -> Result<Self, String> {
        let client_side = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|error| error.to_string())?;
        let server_side = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|error| error.to_string())?;
        let client_address = client_side
            .local_addr()
            .map_err(|error| error.to_string())?;
        let server_address = server_side
            .local_addr()
            .map_err(|error| error.to_string())?;
        let (first, first_response) = oneshot::channel();
        let (release, mut gate) = watch::channel(false);
        let (stop, mut stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut report = RelayReport::default();
            let mut first = Some(first);
            let mut client = None;
            let mut from_client = vec![0; 65_536];
            let mut from_server = vec![0; 65_536];
            let mut released = false;
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => return Ok(report),
                    changed = gate.changed() => {
                        changed.map_err(|error| error.to_string())?;
                        released = *gate.borrow_and_update();
                    }
                    datagram = client_side.recv_from(&mut from_client) => {
                        let (length, address) = datagram.map_err(|error| error.to_string())?;
                        if client.is_some_and(|old| old != address) {
                            return Err("stalled relay was used by an unrelated client".to_owned());
                        }
                        client = Some(address);
                        server_side.send_to(&from_client[..length], target)
                            .await.map_err(|error| error.to_string())?;
                        report.client_forwarded += 1;
                    }
                    datagram = server_side.recv_from(&mut from_server) => {
                        let (length, address) = datagram.map_err(|error| error.to_string())?;
                        if address != target {
                            return Err("relay received a packet from an unexpected endpoint".to_owned());
                        }
                        if let Some(first) = first.take() {
                            let _ = first.send(());
                        }
                        if released {
                            client_side.send_to(&from_server[..length], client.ok_or("missing relay client")?)
                                .await.map_err(|error| error.to_string())?;
                            report.server_released += 1;
                        } else {
                            // No delayed packet is replayed during cleanup: doing
                            // so would manufacture a long handshake RTT sample.
                            report.server_withheld += 1;
                        }
                    }
                }
            }
        });
        Ok(Self {
            client_address,
            server_address,
            first_response,
            release,
            stop,
            task,
        })
    }

    async fn close(self) -> Result<RelayReport, String> {
        let Self {
            stop,
            mut task,
            client_address,
            server_address,
            ..
        } = self;
        let _ = stop.send(());
        let result = if let Ok(result) = tokio::time::timeout(STEP_TIMEOUT, &mut task).await {
            result.map_err(|error| error.to_string())?
        } else {
            task.abort();
            let _ = task.await;
            return Err("relay join exceeded its cleanup budget".to_owned());
        };
        immediate_rebind(client_address).map_err(|error| error.to_string())?;
        immediate_rebind(server_address).map_err(|error| error.to_string())?;
        result
    }
}

fn client_owner(roots: RootCertStore) -> (H3EndpointOwner, Arc<LiveCounts>) {
    let counts = Arc::new(LiveCounts::default());
    let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::client(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        tls::client_config(roots).unwrap(),
        &counts,
        &tracked,
    )
    .unwrap();
    (owner, counts)
}

async fn ordinary_success_while_first_pending(
    harness: &Harness,
    owner: &H3EndpointOwner,
    counts: &Arc<LiveCounts>,
    connection: &mut Option<H3ClientConnection>,
    first_admission: usize,
) -> Result<(), String> {
    const UPLOAD: &[u8] = b"independent-handshake-upload";
    const DOWNLINK: &[u8] = b"independent-handshake-downlink";
    *connection = Some(
        H3ClientConnection::connect(owner, harness.server.local_address(), SERVER_NAME, counts)
            .await
            .map_err(|error| format!("independent connection: {error:?}"))?,
    );
    let connection = connection
        .as_mut()
        .ok_or("independent connection disappeared")?;
    let mut sender = connection.send_request_handle();
    let mut request = harness.reliable_get("independent-handshake");
    insert(&mut request, RELIABLE, "1");
    let mut downlink = sender
        .send_request(request)
        .await
        .map_err(|error| error.to_string())?;
    downlink.finish().await.map_err(|error| error.to_string())?;
    let response = downlink
        .recv_response()
        .await
        .map_err(|error| error.to_string())?;
    if response.status() != StatusCode::OK {
        return Err(format!("independent reliable GET: {}", response.status()));
    }
    let mut application = ApplicationProbe::new(harness.take_application().await);
    let request = Request::builder()
        .method(Method::POST)
        .uri(harness.absolute("/xhttp/independent-handshake/0"))
        .header("Content-Length", UPLOAD.len())
        .body(())
        .map_err(|error| error.to_string())?;
    let response = connection
        .post(request, Bytes::from_static(UPLOAD), counts)
        .await
        .map_err(|error| format!("independent POST: {error:?}"))?;
    if response.status != StatusCode::OK
        || !response.body.is_empty()
        || response
            .headers
            .get("x-xhttp-packet-ack")
            .and_then(|value| value.to_str().ok())
            != Some("0")
    {
        return Err(format!(
            "independent POST did not succeed with exact ACK 0: {response:?}"
        ));
    }
    application.wait_uploaded(UPLOAD.len()).await?;
    application
        .downlink
        .write(Bytes::from_static(DOWNLINK))
        .await
        .map_err(|error| error.to_string())?;
    application
        .close(tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET, UPLOAD)
        .await?;
    let bytes = weneed_h3_transport::client::recv_full_body(&mut downlink)
        .await
        .map_err(|error| error.to_string())?;
    let mut trace = ReliableTrace::new();
    trace.append(&bytes)?;
    trace.finish(DOWNLINK)?;
    let snapshot = harness.server.observer().snapshot();
    if !snapshot.admission_stages.iter().any(|stage| {
        stage.admission_id == first_admission
            && stage.name == "quic_handshake"
            && stage.elapsed.is_none()
    }) {
        return Err(format!(
            "independent success waited for the first handshake to end: {snapshot:?}"
        ));
    }
    if snapshot.pending_admissions != 1
        || snapshot.peak_pending_admissions < 2
        || snapshot.peak_pending_admissions > crate::xhttp_h3_server::MAX_PENDING_H3_ADMISSIONS
    {
        return Err(format!(
            "unbounded or unaccounted establishment work: {snapshot:?}"
        ));
    }
    if connection.close_reason().is_some() || harness.server.session_count() != 0 {
        return Err("independent request lost its connection or application lease".to_owned());
    }
    Ok(())
}

async fn close_client(
    owner: H3EndpointOwner,
    connection: Option<H3ClientConnection>,
    counts: Arc<LiveCounts>,
) -> Result<(), String> {
    let quic = connection
        .as_ref()
        .map(|connection| connection.connection().clone());
    let connection_result = match connection {
        Some(connection) => connection.close().await.map_err(|error| error.to_string()),
        None => Ok(()),
    };
    let stats = owner.endpoint().stats();
    // Only a completed, now-closed, fully owned connection may supply its
    // actual timer. Unknown cancelled handshakes retain the ordinary budget.
    let known_close = quic
        .as_ref()
        .filter(|connection| {
            connection_result.is_ok()
                && stats.outgoing_handshakes == 1
                && stats.accepted_handshakes == 0
                && connection.close_reason().is_some()
        })
        .and_then(quinn::Connection::close_deadline);
    drop(quic);
    let deadline = protocol_drain_deadline(known_close, Instant::now() + NORMAL_SHUTDOWN_BUDGET);
    let terminal = owner.close_and_drain_until(deadline, |_, _, _| {}).await;
    let rebind = terminal
        .map_err(|error| error.to_string())
        .and_then(|address| immediate_rebind(address).map_err(|error| error.to_string()));
    connection_result?;
    rebind?;
    if counts.snapshot() != Snapshot::ZERO {
        return Err(format!("client ownership residue: {:?}", counts.snapshot()));
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn stalled_quic_handshake_does_not_block_another_connection() {
    let harness = Harness::start();
    let observer = harness.server.observer();
    let (stalled_owner, stalled_counts) = client_owner(harness.roots.clone());
    let (normal_owner, normal_counts) = client_owner(harness.roots.clone());
    let mut relay = GatedRelay::start(harness.server.local_address())
        .await
        .unwrap();
    let connecting = stalled_owner
        .endpoint()
        .connect(relay.client_address, SERVER_NAME);
    let mut normal_connection = None;
    let mut first_admission_id = None;
    let outcome = async {
        if let Err(error) = &connecting {
            return Err(format!("stalled fixture connect: {error:?}"));
        }
        tokio::time::timeout(STEP_TIMEOUT, &mut relay.first_response)
            .await.map_err(|_| "stalled fixture never received a server flight".to_owned())?
            .map_err(|error| error.to_string())?;
        let first_admission = tokio::time::timeout(
            STEP_TIMEOUT,
            observer.wait_pending_handshake(relay.server_address),
        ).await.map_err(|_| "server never owned the stalled handshake".to_owned())?;
        first_admission_id = Some(first_admission);
        let started = Instant::now();
        let result = tokio::time::timeout(
            STEP_TIMEOUT,
            ordinary_success_while_first_pending(
                &harness, &normal_owner, &normal_counts, &mut normal_connection, first_admission,
            ),
        ).await.unwrap_or_else(|_| Err("independent request exceeded the ordinary 10-second budget".to_owned()));
        println!("R21_A_HANDSHAKE_HOL|first_admission={first_admission}|ordinary_elapsed_us={}|result={result:?}", started.elapsed().as_micros());
        result
    }.await;
    println!(
        "R21_A_HANDSHAKE_HOL_BEFORE_CLEANUP|outcome={outcome:?}|snapshot={:?}",
        observer.snapshot()
    );

    let mut server_endpoint = Some(harness.server);
    let mut server_thread = None;
    let stop_pending = if outcome.is_ok() {
        let server = server_endpoint.take().expect("owned server endpoint");
        server_thread = Some(std::thread::spawn(move || server.shutdown()));
        let retired =
            tokio::time::timeout(REQUEST_RETIRE_BUDGET, observer.wait_no_pending_admissions())
                .await;
        let snapshot = observer.snapshot();
        if retired.is_err()
            || !snapshot.admission_stages.iter().any(|stage| {
                Some(stage.admission_id) == first_admission_id
                    && stage.name == "quic_handshake"
                    && stage.cancelled
                    && stage.elapsed.is_some()
            })
        {
            Err(format!(
                "endpoint stop did not retire its owned handshake: {snapshot:?}"
            ))
        } else {
            Ok(())
        }
    } else {
        Ok(())
    };

    // Cancel the incomplete fixture before releasing future reverse traffic;
    // discarded old flights never create an artificial ten-second RTT sample.
    drop(connecting);
    relay.release.send_replace(true);
    let normal_terminal = close_client(normal_owner, normal_connection, normal_counts).await;
    let stalled_terminal = close_client(stalled_owner, None, stalled_counts).await;
    let server_terminal = match server_thread {
        Some(thread) => thread
            .join()
            .map_err(|_| "server shutdown task panicked".to_owned())
            .and_then(|result| result.map_err(|error| error.to_string())),
        None => blocking(move || {
            server_endpoint
                .take()
                .expect("owned server endpoint")
                .shutdown()
        })
        .map_err(|error| error.to_string()),
    }
    .map(|report| (report.transport(), report.live_sessions()));
    let relay_terminal = relay.close().await;
    let final_snapshot = observer.snapshot();
    println!(
        "R21_A_HANDSHAKE_HOL_CLEANUP|pending_stop={stop_pending:?}|normal={normal_terminal:?}|stalled={stalled_terminal:?}|server={server_terminal:?}|relay={relay_terminal:?}|snapshot={final_snapshot:?}"
    );
    assert!(outcome.is_ok(), "{outcome:?}");
    assert!(stop_pending.is_ok(), "{stop_pending:?}");
    assert!(normal_terminal.is_ok(), "{normal_terminal:?}");
    assert!(stalled_terminal.is_ok(), "{stalled_terminal:?}");
    assert!(
        matches!(server_terminal, Ok((Snapshot::ZERO, 0))),
        "{server_terminal:?}"
    );
    assert!(relay_terminal.is_ok(), "{relay_terminal:?}");
    assert_closed_handshake_ownership(&final_snapshot);
}

fn assert_closed_handshake_ownership(snapshot: &crate::H3ServerLifecycleSnapshot) {
    assert_eq!(snapshot.pending_admissions, 0);
    assert!(!snapshot.close_deadline_coverage_complete);
    assert!(
        snapshot
            .idle_wait_budget
            .is_some_and(|budget| budget <= STEP_TIMEOUT)
    );
}
