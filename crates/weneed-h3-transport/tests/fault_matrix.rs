// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

//! H3 故障电池（对齐 H2 同级标准适配）:ALPN 不符 typed 拒绝、畸形输入、
//! 空闲/超时、关闭语义与物理 parent 丢失（H3 MVP 的适用形态 = 承载 QUIC
//! 连接的对端 abrupt close）。握手中取消由 `loopback.rs` 覆盖。每用例终态
//! 归零（任务 join、endpoint idle、drain、rebind、五零）。

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::time::timeout;

use weneed_h3_transport::{
    client::H3ClientConnection,
    endpoint::{H3EndpointOwner, immediate_rebind, join_task, join_task_within},
    error::H3Error,
    interop::SERVER_NAME,
    server::H3ServerConnection,
    task_runtime::{LiveCounts, Snapshot, TrackedRuntime},
    tls,
};

const FAULT_TIMEOUT: Duration = Duration::from_secs(30);

fn loopback_addr() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn localhost_certificate() -> Result<(Vec<CertificateDer<'static>>, PrivatePkcs8KeyDer<'static>, rustls::RootCertStore), H3Error> {
    let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
        .map_err(|error| H3Error::Protocol(format!("rcgen certificate failed: {error}")))?;
    let certificate = CertificateDer::from(certified.cert);
    let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(certificate.clone())
        .map_err(|error| H3Error::Protocol(format!("root store rejected certificate: {error}")))?;
    Ok((vec![certificate], private_key, roots))
}

fn client_config(roots: rustls::RootCertStore) -> Result<quinn::ClientConfig, H3Error> {
    tls::client_config(roots)
}

/// 与红线服务端同构但 ALPN offer 为 `h2` 的错误配置（故障注入,不经 `tls.rs`）。
fn mismatched_alpn_server_config(
    certificates: Vec<CertificateDer<'static>>,
    private_key: PrivatePkcs8KeyDer<'static>,
) -> Result<quinn::ServerConfig, H3Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key.into())?;
    tls_config.alpn_protocols = vec![b"h2".to_vec()];
    tls_config.max_early_data_size = 0;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls_config).map_err(H3Error::QuicCrypto)?,
    )))
}

fn redline_server_config(
    certificates: Vec<CertificateDer<'static>>,
    private_key: PrivatePkcs8KeyDer<'static>,
) -> Result<quinn::ServerConfig, H3Error> {
    tls::server_config(certificates, private_key.into())
}

async fn drain_and_assert_zero(
    owner: H3EndpointOwner,
    counts: &LiveCounts,
) -> Result<(), H3Error> {
    let local_address = owner.close_and_drain().await?;
    immediate_rebind(local_address)?;
    assert_eq!(counts.snapshot(), Snapshot::ZERO);
    Ok(())
}

/// F1:ALPN 不符——服务端只 offer `h2`,客户端要求 `h3`;双方必须在握手处
/// 得到 typed 连接错误,且终态归零。
#[tokio::test(flavor = "current_thread")]
async fn alpn_mismatch_typed_rejection_lifecycle_zero() {
    timeout(FAULT_TIMEOUT, run_alpn_mismatch())
        .await
        .expect("alpn mismatch case exceeded its 30-second absolute timeout")
        .expect("alpn mismatch case must pass");
}

async fn run_alpn_mismatch() -> Result<(), H3Error> {
    let (certificates, private_key, roots) = localhost_certificate()?;

    let server_counts = Arc::new(LiveCounts::default());
    let server_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&server_counts.tasks)));
    let server_owner = H3EndpointOwner::server(
        loopback_addr(),
        mismatched_alpn_server_config(certificates, private_key)?,
        &server_counts,
        &server_runtime,
    )?;
    let server_address = server_owner.local_addr()?;
    let server_counts_task = Arc::clone(&server_counts);
    let server_task = tokio::spawn(async move {
        let Err(error) = H3ServerConnection::accept(&server_owner, &server_counts_task).await else { panic!("mismatched ALPN handshake must fail") };
        assert!(
            matches!(error, H3Error::Connection(_)),
            "server must surface a typed connection error, got: {error}"
        );
        drain_and_assert_zero(server_owner, &server_counts_task).await
    });

    let client_counts = Arc::new(LiveCounts::default());
    let client_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&client_counts.tasks)));
    let client_owner = H3EndpointOwner::client(
        loopback_addr(),
        client_config(roots)?,
        &client_counts,
        &client_runtime,
    )?;
    let Err(client_error) = H3ClientConnection::connect(&client_owner, server_address, SERVER_NAME, &client_counts).await else { panic!("mismatched ALPN handshake must fail") };
    assert!(
        matches!(client_error, H3Error::Connection(_)),
        "client must surface a typed connection error, got: {client_error}"
    );
    drain_and_assert_zero(client_owner, &client_counts).await?;
    join_task("alpn-mismatch server task", server_task).await?;
    Ok(())
}

/// F2:畸形输入——客户端绕过 H3 层,在 uni 流上伪造控制流并递交非 SETTINGS
/// 首帧;服务端必须在 H3 初始化处得到 typed 连接错误,终态归零。
#[tokio::test(flavor = "current_thread")]
async fn malformed_control_stream_typed_rejection_lifecycle_zero() {
    timeout(FAULT_TIMEOUT, run_malformed_control_stream())
        .await
        .expect("malformed-input case exceeded its 30-second absolute timeout")
        .expect("malformed-input case must pass");
}

async fn run_malformed_control_stream() -> Result<(), H3Error> {
    let (certificates, private_key, roots) = localhost_certificate()?;

    let server_counts = Arc::new(LiveCounts::default());
    let server_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&server_counts.tasks)));
    let server_owner = H3EndpointOwner::server(
        loopback_addr(),
        redline_server_config(certificates, private_key)?,
        &server_counts,
        &server_runtime,
    )?;
    let server_address = server_owner.local_addr()?;
    let server_counts_task = Arc::clone(&server_counts);
    let server_task = tokio::spawn(async move {
        // QUIC 握手与 H3 构造合法;畸形在请求接受（控制流解析）处爆炸。
        let mut connection = H3ServerConnection::accept(&server_owner, &server_counts_task).await?;
        let Err(error) = connection.recv_request(&server_counts_task).await else { panic!("malformed control stream must not yield a request") };
        assert!(
            matches!(error, H3Error::H3Connection(_)),
            "server must surface a typed H3 rejection, got: {error}"
        );
        drop(connection);
        drain_and_assert_zero(server_owner, &server_counts_task).await
    });

    let client_counts = Arc::new(LiveCounts::default());
    let client_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&client_counts.tasks)));
    let client_owner = H3EndpointOwner::client(
        loopback_addr(),
        client_config(roots)?,
        &client_counts,
        &client_runtime,
    )?;
    let connection = client_owner
        .endpoint()
        .connect(server_address, SERVER_NAME)?
        .await?;
    let connection_guard = LiveCounts::guard(&client_counts.connections);
    tls::ensure_h3_alpn(&connection)?;
    // 伪造一条"控制流"(流类型 0x00)并递交 HEADERS 首帧(首帧必须是 SETTINGS)。
    let mut uni = connection.open_uni().await?;
    uni.write_all(&[0x00, 0x01, 0x00])
        .await
        .map_err(|error| H3Error::Protocol(format!("malformed write failed: {error}")))?;
    uni.finish()
        .map_err(|error| H3Error::Protocol(format!("malformed finish failed: {error}")))?;
    let terminal = connection.closed().await;
    drop(uni);
    drop(connection_guard);
    drop(connection);
    assert!(
        matches!(terminal, quinn::ConnectionError::ApplicationClosed(_) | quinn::ConnectionError::LocallyClosed),
        "client must observe a typed connection terminal, got: {terminal}"
    );
    drain_and_assert_zero(client_owner, &client_counts).await?;
    join_task("malformed-input server task", server_task).await?;
    Ok(())
}

/// F3:空闲/超时——连接与 H3 会话建立后客户端不发请求;服务端在请求接受
/// 步进预算处得到 typed 超时,终态归零。
#[tokio::test(flavor = "current_thread")]
async fn idle_connection_step_timeout_lifecycle_zero() {
    timeout(Duration::from_secs(45), run_idle_timeout())
        .await
        .expect("idle-timeout case exceeded its 45-second absolute timeout")
        .expect("idle-timeout case must pass");
}

async fn run_idle_timeout() -> Result<(), H3Error> {
    let (certificates, private_key, roots) = localhost_certificate()?;

    let server_counts = Arc::new(LiveCounts::default());
    let server_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&server_counts.tasks)));
    let server_owner = H3EndpointOwner::server(
        loopback_addr(),
        redline_server_config(certificates, private_key)?,
        &server_counts,
        &server_runtime,
    )?;
    let server_address = server_owner.local_addr()?;
    let server_counts_task = Arc::clone(&server_counts);
    let server_task = tokio::spawn(async move {
        let mut connection = H3ServerConnection::accept(&server_owner, &server_counts_task).await?;
        let Err(error) = connection.recv_request(&server_counts_task).await else { panic!("idle connection must not yield a request") };
        assert!(
            matches!(error, H3Error::Timeout("server request admission")),
            "server must surface the bounded admission timeout, got: {error}"
        );
        drop(connection);
        drain_and_assert_zero(server_owner, &server_counts_task).await
    });

    let client_counts = Arc::new(LiveCounts::default());
    let client_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&client_counts.tasks)));
    let client_owner = H3EndpointOwner::client(
        loopback_addr(),
        client_config(roots)?,
        &client_counts,
        &client_runtime,
    )?;
    let connection =
        H3ClientConnection::connect(&client_owner, server_address, SERVER_NAME, &client_counts).await?;
    // 服务端先在 10 秒步进预算处超时再归零,join 预算必须大于该和。
    join_task_within("idle server task", server_task, Duration::from_secs(25)).await?;
    connection.close().await?;
    drain_and_assert_zero(client_owner, &client_counts).await?;
    Ok(())
}

/// F4:关闭语义/物理 parent 丢失——客户端在正常会话中途以 QUIC 层 abrupt
/// close（无 H3 GOAWAY）断开承载连接（H3 MVP 的"物理 parent"适用形态）;
/// 服务端必须在请求接受处得到 typed 连接终态,终态归零。
#[tokio::test(flavor = "current_thread")]
async fn abrupt_quic_close_without_goaway_typed_detection_lifecycle_zero() {
    timeout(FAULT_TIMEOUT, run_abrupt_close())
        .await
        .expect("abrupt-close case exceeded its 30-second absolute timeout")
        .expect("abrupt-close case must pass");
}

async fn run_abrupt_close() -> Result<(), H3Error> {
    let (certificates, private_key, roots) = localhost_certificate()?;

    let server_counts = Arc::new(LiveCounts::default());
    let server_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&server_counts.tasks)));
    let server_owner = H3EndpointOwner::server(
        loopback_addr(),
        redline_server_config(certificates, private_key)?,
        &server_counts,
        &server_runtime,
    )?;
    let server_address = server_owner.local_addr()?;
    let server_counts_task = Arc::clone(&server_counts);
    let server_task = tokio::spawn(async move {
        let mut connection = H3ServerConnection::accept(&server_owner, &server_counts_task).await?;
        let Err(error) = connection.recv_request(&server_counts_task).await else { panic!("abruptly closed connection must not yield a request") };
        assert!(
            matches!(error, H3Error::H3Connection(_)),
            "server must surface a typed H3 connection terminal, got: {error}"
        );
        drop(connection);
        drain_and_assert_zero(server_owner, &server_counts_task).await
    });

    let client_counts = Arc::new(LiveCounts::default());
    let client_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&client_counts.tasks)));
    let client_owner = H3EndpointOwner::client(
        loopback_addr(),
        client_config(roots)?,
        &client_counts,
        &client_runtime,
    )?;
    let connection =
        H3ClientConnection::connect(&client_owner, server_address, SERVER_NAME, &client_counts).await?;
    connection.close_abrupt(0x100, b"phase2-fault-parent-loss");
    // 本方发起的 abrupt close 对 h3 驱动呈正常终止;关键是驱动任务在预算内
    // 合流（不挂起）且服务端得到 typed 检测。
    connection.close().await?;
    drain_and_assert_zero(client_owner, &client_counts).await?;
    join_task("abrupt-close server task", server_task).await?;
    Ok(())
}
