#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! loopback 全链实测：真实 TLS 的 HTTP/3 POST 双向交换 + 生命周期归零，
//! 以及握手中取消的取消传播。安全边界在此以实测复核：普通 QUIC TLS
//! over UDP、无 Reality、无 TCP 假设、无 H2 连接所有权。

use std::{
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::time::timeout;

use weneed_h3_transport::{
    client::H3ClientConnection,
    endpoint::{H3EndpointOwner, immediate_rebind, join_task},
    error::H3Error,
    interop::{
        REQUEST_BODY, RESPONSE_BODY, SERVER_NAME, interop_request, interop_response,
        verify_request_head, verify_response_head,
    },
    server::H3ServerConnection,
    task_runtime::{LiveCounts, Snapshot, TrackedRuntime},
    tls,
};

#[path = "loopback/local_shutdown.rs"]
mod local_shutdown;

#[path = "loopback/peer_address_policy.rs"]
mod peer_address_policy;

#[path = "loopback/request_resolver_retirement.rs"]
mod request_resolver_retirement;

/// 整个 loopback 用例的绝对预算（对齐 bakeoff 的 30 秒口径）。
const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(30);

fn loopback_addr() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

/// 真实 TLS:rcgen（aws-lc-rs）自签 localhost 证书;客户端只信任该证书并做
/// 正常名称验证。
fn localhost_tls() -> Result<(quinn::ServerConfig, quinn::ClientConfig), H3Error> {
    let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
        .map_err(|error| H3Error::Protocol(format!("rcgen certificate failed: {error}")))?;
    let certificate = CertificateDer::from(certified.cert);
    let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let server = tls::server_config(vec![certificate.clone()], private_key.into())?;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(certificate)
        .map_err(|error| H3Error::Protocol(format!("root store rejected certificate: {error}")))?;
    let client = tls::client_config(roots)?;
    Ok((server, client))
}

#[tokio::test(flavor = "current_thread")]
async fn loopback_post_bidirectional_exchange_with_lifecycle_zero() {
    timeout(LOOPBACK_TIMEOUT, run_positive_exchange())
        .await
        .expect("loopback exchange exceeded its 30-second absolute timeout")
        .expect("loopback exchange must pass");
}

async fn run_positive_exchange() -> Result<(), H3Error> {
    let counts = Arc::new(LiveCounts::default());
    let (server_config, client_config) = localhost_tls()?;

    let server_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let server_owner =
        H3EndpointOwner::server(loopback_addr(), server_config, &counts, &server_runtime)?;
    let server_address = server_owner.local_addr()?;
    let server_counts = Arc::clone(&counts);
    let server_task = tokio::spawn(async move { run_server(server_owner, server_counts).await });

    let client_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let client_owner =
        H3EndpointOwner::client(loopback_addr(), client_config, &counts, &client_runtime)?;
    let client_address = client_owner.local_addr()?;
    run_client(client_owner, server_address, &counts).await?;
    join_task("server owner task", server_task).await?;

    assert_ne!(
        server_address, client_address,
        "loopback endpoints must bind distinct addresses"
    );
    assert_eq!(
        counts.snapshot(),
        Snapshot::ZERO,
        "terminal live counts must be zero"
    );
    Ok(())
}

async fn run_client(
    owner: H3EndpointOwner,
    server_address: SocketAddr,
    counts: &Arc<LiveCounts>,
) -> Result<(), H3Error> {
    let mut connection =
        H3ClientConnection::connect(&owner, server_address, SERVER_NAME, counts).await?;
    assert_eq!(
        connection.remote_address(),
        server_address,
        "client remote address must be reciprocal"
    );
    let authority = format!("{SERVER_NAME}:{}", server_address.port());
    let response = connection
        .post(
            interop_request(&authority)?,
            Bytes::from_static(REQUEST_BODY),
            counts,
        )
        .await?;
    verify_response_head(response.status, &response.headers)?;
    assert_eq!(
        response.body, RESPONSE_BODY,
        "client response body mismatch"
    );
    connection.close().await?;
    let local_address = owner.close_and_drain().await?;
    immediate_rebind(local_address)?;
    Ok(())
}

async fn run_server(owner: H3EndpointOwner, counts: Arc<LiveCounts>) -> Result<(), H3Error> {
    let local_address = owner.local_addr()?;
    let authority = format!("{SERVER_NAME}:{}", local_address.port());
    let mut connection = H3ServerConnection::accept(&owner, &counts).await?;
    let mut request = connection.recv_request(&counts).await?;
    verify_request_head(request.request(), &authority)?;
    let request_body = request.recv_full_body().await?;
    assert_eq!(request_body, REQUEST_BODY, "server request body mismatch");
    request
        .respond(interop_response()?, Bytes::from_static(RESPONSE_BODY))
        .await?;
    connection.shutdown().await?;
    let local_address = owner.close_and_drain().await?;
    immediate_rebind(local_address)?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn handshake_cancellation_leaves_zero_residue() {
    timeout(LOOPBACK_TIMEOUT, run_handshake_cancellation())
        .await
        .expect("handshake cancellation exceeded its 30-second absolute timeout")
        .expect("handshake cancellation must pass");
}

/// 握手中取消:对端是一个持有 socket 但绝不回应的黑洞;客户端 connect 在
/// 步进预算处超时,`Connecting` 被丢弃后端点必须完整归零。
async fn run_handshake_cancellation() -> Result<(), H3Error> {
    let blackhole = UdpSocket::bind(loopback_addr())?;
    let target = blackhole.local_addr()?;

    let counts = Arc::new(LiveCounts::default());
    let (_, client_config) = localhost_tls()?;
    let runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::client(loopback_addr(), client_config, &counts, &runtime)?;

    let Err(error) = H3ClientConnection::connect(&owner, target, SERVER_NAME, &counts).await else {
        panic!("connecting to a blackhole must fail");
    };
    assert!(
        matches!(error, H3Error::Timeout("client QUIC connect")),
        "blackhole connect must surface the bounded step timeout, got: {error}"
    );

    let local_address = owner.close_and_drain().await?;
    immediate_rebind(local_address)?;
    assert_eq!(
        counts.snapshot(),
        Snapshot::ZERO,
        "cancelled handshake must leave zero residue"
    );
    drop(blackhole);
    Ok(())
}
