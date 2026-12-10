// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

use std::sync::mpsc;
use tokio::sync::oneshot;

use crate::xhttp_h3_server::H3RequestObservation;

const OWNERSHIP_BUDGET: Duration = Duration::from_secs(20);
const ACKED_RECORD: &[u8] = b"0001|close-scope-acknowledged\n";
const PENDING_RECORD: &[u8] = b"0002|close-scope-withheld-ack\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OwnershipCase {
    CancelAndLoseParent,
    RecoverParent,
}

struct OwnershipTarget {
    address: SocketAddr,
    received: oneshot::Receiver<Vec<u8>>,
    finish: mpsc::Sender<()>,
    worker: std::thread::JoinHandle<(Vec<u8>, usize)>,
}

impl OwnershipTarget {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let (received_tx, received) = oneshot::channel();
        let (finish, finish_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let deadline = Instant::now() + OWNERSHIP_BUDGET;
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "ownership target was not dialled"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("ownership target accept failed: {error}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket.set_read_timeout(Some(OWNERSHIP_BUDGET)).unwrap();
            let mut bytes = vec![0; ACKED_RECORD.len() + PENDING_RECORD.len()];
            socket.read_exact(&mut bytes).unwrap();
            received_tx.send(bytes.clone()).unwrap();
            // Keep the real target open across parent loss. Final EOF and any
            // extra bytes are checked only after the client endpoint is closed.
            finish_rx.recv_timeout(OWNERSHIP_BUDGET).unwrap();
            socket.shutdown(Shutdown::Write).unwrap();
            socket.read_to_end(&mut bytes).unwrap();
            let mut connections = 1;
            loop {
                match listener.accept() {
                    Ok((extra, _)) => {
                        connections += 1;
                        extra.shutdown(Shutdown::Both).unwrap();
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("ownership target final accept failed: {error}"),
                }
            }
            (bytes, connections)
        });
        Self {
            address,
            received,
            finish,
            worker,
        }
    }
}

struct OwnershipEndpoints {
    server: crate::XhttpH3PacketServerEndpoint,
    client: Arc<VlessXhttpH3ClientEndpoint>,
}

impl OwnershipEndpoints {
    fn start() -> Self {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

        let certified = rcgen::generate_simple_self_signed(vec!["h3.test".to_owned()]).unwrap();
        let certificate = CertificateDer::from(certified.cert);
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let config =
            weneed_h3_transport::tls::server_config(vec![certificate.clone()], key.into()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let xhttp = parse_xhttp_json(
            r#"{"mode":"packet-up","host":"h3.test","path":"/api/","scMaxEachPostBytes":65536,"xmux":{"maxConnections":1}}"#,
        )
        .unwrap();
        let server = crate::XhttpH3PacketServerEndpoint::spawn(
            "127.0.0.1:0".parse().unwrap(),
            &xhttp,
            config,
        )
        .unwrap();
        let server_address = server.local_address();
        let outbound = parse_outbound_handler_json(&format!(
            r#"{{"protocol":"vless","tag":"close-scope-ownership","settings":{{"address":"127.0.0.1","port":{},"id":"{ID}","encryption":"none"}},"streamSettings":{{"network":"xhttp","security":"tls","tlsSettings":{{"serverName":"h3.test","alpn":["h3"]}},"xhttpSettings":{{"mode":"packet-up","host":"h3.test","path":"/api/","scMaxEachPostBytes":65536,"xmux":{{"maxConnections":1}}}}}}}}"#,
            server_address.port(),
        ))
        .unwrap();
        let client = Arc::new(
            VlessXhttpH3ClientEndpointPlan::from_outbound(
                &outbound,
                VlessXhttpH3ClientEndpointPolicy::new("127.0.0.1:0".parse().unwrap(), D_BUDGET)
                    .unwrap(),
            )
            .unwrap()
            .spawn(server_address, roots)
            .unwrap(),
        );
        Self { server, client }
    }
}

#[derive(Debug)]
struct OwnershipWriteReport {
    result: Result<usize, VlessPayloadWriteFailure>,
    progress: VlessPayloadProgress,
    terminal_probe: Option<VlessPayloadWriteFailure>,
}

fn ownership_write_failure(error: &io::Error) -> VlessPayloadWriteFailure {
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    *error
        .get_ref()
        .expect("payload error source")
        .downcast_ref::<VlessPayloadWriteFailure>()
        .expect("real product payload ownership report")
}

fn ownership_client(
    client: &VlessXhttpH3ClientEndpoint,
    target: SocketAddr,
    cancellation: &CancellationToken,
    acknowledged: oneshot::Sender<VlessPayloadProgress>,
    business_writes: &AtomicUsize,
) -> OwnershipWriteReport {
    let destination = RoutingDestination::new(Network::Tcp, Host::Ip(target.ip()), target.port());
    let session = client
        .establish(&destination, Instant::now() + D_BUDGET, cancellation)
        .unwrap();
    let (reader, mut writer) = session.into_parts();
    business_writes.fetch_add(1, Ordering::SeqCst);
    assert_eq!(writer.write(ACKED_RECORD).unwrap(), ACKED_RECORD.len());
    acknowledged.send(writer.payload_progress()).unwrap();
    // This is the sole outer write for record 0002. Any second HTTP POST must
    // come from the existing packet operation's retry/dedup state machine.
    business_writes.fetch_add(1, Ordering::SeqCst);
    let result = writer
        .write(PENDING_RECORD)
        .map_err(|error| ownership_write_failure(&error));
    let progress = writer.payload_progress();
    let terminal_probe = result.is_err().then(|| {
        let error = writer.write(PENDING_RECORD).unwrap_err();
        ownership_write_failure(&error)
    });
    writer.close_write().unwrap();
    drop(writer);
    drop(reader);
    OwnershipWriteReport {
        result,
        progress,
        terminal_probe,
    }
}

fn check_ownership_write(case: OwnershipCase, write: &OwnershipWriteReport) {
    assert_eq!(
        write.progress.submitted(),
        ACKED_RECORD.len()
            + match case {
                OwnershipCase::CancelAndLoseParent => 0,
                OwnershipCase::RecoverParent => PENDING_RECORD.len(),
            }
    );
    match case {
        OwnershipCase::CancelAndLoseParent => {
            let failure = write.result.unwrap_err();
            assert_eq!(failure.disposition(), VlessPayloadDisposition::Uncertain);
            assert_eq!(failure.offered(), PENDING_RECORD.len());
            assert_eq!(failure.unsubmitted(), 0);
            assert_eq!(failure.progress(), write.progress);
            assert_eq!(write.progress.acknowledged(), ACKED_RECORD.len());
            assert_eq!(write.progress.uncertain(), PENDING_RECORD.len());
            let probe = write.terminal_probe.expect("terminal owner probe");
            assert_eq!(probe.disposition(), VlessPayloadDisposition::NotSubmitted);
            assert_eq!(probe.unsubmitted(), PENDING_RECORD.len());
            assert_eq!(probe.progress(), write.progress);
        }
        OwnershipCase::RecoverParent => {
            assert_eq!(write.result.unwrap(), PENDING_RECORD.len());
            assert_eq!(
                write.progress.acknowledged(),
                ACKED_RECORD.len() + PENDING_RECORD.len(),
            );
            assert_eq!(write.progress.uncertain(), 0);
            assert!(write.terminal_probe.is_none());
        }
    }
}

fn check_ownership_attempts(
    case: OwnershipCase,
    observations: &[H3RequestObservation],
    stopped: &H3RequestObservation,
) {
    let packets: Vec<_> = observations
        .iter()
        .filter(|item| item.role() == "packet")
        .collect();
    // Preserve identities even if a following ownership assertion fails.
    let identities: Vec<_> = packets
        .iter()
        .map(|item| {
            (
                item.sequence(),
                item.connection_generation(),
                item.connection_id(),
                item.stream_id(),
                item.request_index(),
            )
        })
        .collect();
    println!(
        "H3_CLOSE_SCOPE_PACKET_ATTEMPTS|case={case:?}|session={:?}|identity_fields=sequence,generation,raw_stable_id,stream_id,request_index|attempts={identities:?}",
        stopped.session_id()
    );
    assert!(
        packets
            .iter()
            .all(|item| item.session_id() == stopped.session_id())
    );
    for sequence in ["0", "1"] {
        let matches: Vec<_> = packets
            .iter()
            .filter(|item| item.sequence() == Some(sequence))
            .collect();
        assert_eq!(matches.len(), 1, "earlier packet {sequence} was replayed");
        assert_eq!(matches[0].connection_generation(), stopped.connection_generation());
        assert_eq!(matches[0].connection_id(), stopped.connection_id());
    }
    let pending: Vec<_> = packets
        .iter()
        .filter(|item| item.sequence() == Some("2"))
        .collect();
    let attempts = match case {
        OwnershipCase::CancelAndLoseParent => 1,
        OwnershipCase::RecoverParent => 2,
    };
    assert_eq!(pending.len(), attempts);
    assert_eq!(packets.len(), 2 + attempts);
    assert_eq!(pending[0].request_index(), stopped.request_index());
    assert_eq!(pending[0].connection_generation(), stopped.connection_generation());
    if case == OwnershipCase::RecoverParent {
        // Quinn's allocation address can be reused after parent retirement.
        // Retained observations require the actual accepted-parent ordinal.
        assert!(
            pending[1].connection_generation() > stopped.connection_generation(),
            "packet retry did not use a newly accepted parent"
        );
        assert!(
            pending[1].request_index() > stopped.request_index(),
            "packet retry did not advance the actual endpoint request index"
        );
    }

}

fn start_ownership_worker(
    client: Arc<VlessXhttpH3ClientEndpoint>,
    target: SocketAddr,
    cancellation: CancellationToken,
    acknowledged: oneshot::Sender<VlessPayloadProgress>,
    business_writes: Arc<AtomicUsize>,
) -> std::thread::JoinHandle<OwnershipWriteReport> {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            ownership_client(
                &client,
                target,
                &cancellation,
                acknowledged,
                &business_writes,
            )
        })
        .unwrap()
}

async fn ownership_application(
    server: &crate::XhttpH3PacketServerEndpoint,
) -> crate::XhttpH2ApplicationSession {
    tokio::time::timeout(D_BUDGET, async {
        loop {
            if let Some(application) = server.take_ready_application().unwrap() {
                break application;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap()
}

fn check_ownership_cleanup(
    case: OwnershipCase,
    client: &VlessXhttpH3ClientEndpointReport,
    server: &crate::XhttpH3PacketEndpointReport,
    counts: &[Arc<weneed_h3_transport::task_runtime::LiveCounts>],
) {
    let expected_failed = usize::from(case == OwnershipCase::CancelAndLoseParent);
    // The original parent retains the actual non-H3_NO_ERROR driver ending
    // in the cancelled case. Recovery retires it and closes its new parent.
    assert_eq!(client.parent_pools_failed(), expected_failed);
    assert_eq!(
        client.parent_pools_closed() + client.parent_pools_failed(),
        client.parent_pools_observed()
    );
    assert_eq!(counts.len(), 1);
    for counts in counts {
        let snapshot = counts.snapshot();
        println!("H3_CLOSE_SCOPE_CLIENT_RESOURCES|case={case:?}|snapshot={snapshot:?}");
        assert_eq!(snapshot, weneed_h3_transport::task_runtime::Snapshot::ZERO);
    }
    assert_eq!(
        server.transport(),
        weneed_h3_transport::task_runtime::Snapshot::ZERO
    );
    assert_eq!(server.live_sessions(), 0);
}

async fn ownership_case(case: OwnershipCase) {
    let target = OwnershipTarget::start();
    let service = d_service(target.address);
    let OwnershipEndpoints { server, client } = OwnershipEndpoints::start();
    let observer = server.observer();
    let gate = observer.install_packet_head_gate_for_test(None, "2");
    let cancellation = CancellationToken::new();
    let business_writes = Arc::new(AtomicUsize::new(0));
    let (acknowledged_tx, acknowledged_rx) = oneshot::channel();
    let worker = start_ownership_worker(
        Arc::clone(&client),
        target.address,
        cancellation.clone(),
        acknowledged_tx,
        Arc::clone(&business_writes),
    );
    let application = ownership_application(&server).await;
    let session = application.session_id().to_owned();
    let application = tokio::spawn(service.handle_xhttp_application(application));
    let acknowledged = tokio::time::timeout(D_BUDGET, acknowledged_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(acknowledged.submitted(), ACKED_RECORD.len());
    assert_eq!(acknowledged.acknowledged(), ACKED_RECORD.len());
    assert_eq!(acknowledged.uncertain(), 0);
    let stopped = tokio::time::timeout(D_BUDGET, gate.wait_entered())
        .await
        .unwrap();
    assert_eq!(stopped.session_id(), Some(session.as_str()));
    assert_eq!(stopped.sequence(), Some("2"));
    assert_eq!(observer.snapshot().accepted_connections, 1);
    assert_eq!(
        client.manager.peer_capability(),
        weneed_transport_core::PacketAckCapability::Supported
    );
    let client_counts = client.parent_pools.counts_for_test();
    let actual = tokio::time::timeout(D_BUDGET, target.received)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(actual, [ACKED_RECORD, PENDING_RECORD].concat());
    assert!(
        !worker.is_finished(),
        "ACK-gated product write completed early"
    );
    if case == OwnershipCase::CancelAndLoseParent {
        // Cancellation establishes the non-recoverable logical terminal;
        // physical loss wakes the in-progress response step. Pure loss below
        // retains the product's existing exact-ACK retry eligibility.
        cancellation.cancel();
    }
    server.close_connections_abrupt(0x102, b"close scope ownership parent loss");
    gate.release();
    let write = tokio::time::timeout(
        OWNERSHIP_BUDGET,
        tokio::task::spawn_blocking(move || worker.join().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    let client_report = tokio::task::spawn_blocking(move || client.shutdown())
        .await
        .unwrap();
    target.finish.send(()).unwrap();
    let (actual, target_connections) = tokio::time::timeout(
        OWNERSHIP_BUDGET,
        tokio::task::spawn_blocking(move || target.worker.join().unwrap()),
    )
    .await
    .unwrap()
    .unwrap();
    tokio::time::timeout(OWNERSHIP_BUDGET, application)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let observations = server.observations();
    let server_report = tokio::task::spawn_blocking(move || server.shutdown())
        .await
        .unwrap()
        .unwrap();
    println!(
        "H3_CLOSE_SCOPE_OWNERSHIP|case={case:?}|session={session}|before={acknowledged:?}|write={write:?}|business_write_calls={}|target_connections={target_connections}|target_bytes={}|target={actual:?}|client={client_report:?}|server={server_report:?}",
        business_writes.load(Ordering::SeqCst),
        actual.len()
    );
    assert_eq!(actual, [ACKED_RECORD, PENDING_RECORD].concat());
    assert_eq!(target_connections, 1);
    assert_eq!(business_writes.load(Ordering::SeqCst), 2);
    check_ownership_write(case, &write);
    check_ownership_attempts(case, &observations, &stopped);
    check_ownership_cleanup(case, &client_report, &server_report, &client_counts);
}

#[tokio::test(flavor = "current_thread")]
async fn packet_ack_pending_cancel_and_parent_loss_reports_real_target_uncertainty() {
    ownership_case(OwnershipCase::CancelAndLoseParent).await;
}

#[tokio::test(flavor = "current_thread")]
async fn packet_ack_pending_parent_loss_retries_same_packet_without_target_duplication() {
    ownership_case(OwnershipCase::RecoverParent).await;
}
