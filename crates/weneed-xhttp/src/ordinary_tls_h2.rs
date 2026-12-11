// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ordinary TLS carrier for the existing H2 parent owners.
//!
//! It owns no executor, task, pool or retry. The caller supplies immutable
//! verification policy and the same non-refreshing connection budget as REALITY.

use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Instant;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ProtocolVersion};
use weneed_reality_server_flight::CancellationToken;

use crate::deadline::ClientConnectionLifetime;
use crate::{
    PlatformNetwork, PlatformNetworkPurpose, RealityClientDeadlinePolicy, RealityClientPhase,
};

#[derive(Clone, Debug)]
pub struct OrdinaryTlsH2Connector {
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    platform: PlatformNetwork,
    deadlines: RealityClientDeadlinePolicy,
    require_tls13: bool,
    ech: Option<crate::ech_client::PreparedClientEch>,
    tls_meta: Option<crate::raw_tls_config::ClientTlsSessionTemplate>,
}

impl OrdinaryTlsH2Connector {
    #[must_use]
    pub fn new(
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        platform: PlatformNetwork,
        deadlines: RealityClientDeadlinePolicy,
    ) -> Self {
        Self {
            config,
            server_name,
            platform,
            deadlines,
            require_tls13: false,
            ech: None,
            tls_meta: None,
        }
    }

    #[must_use]
    pub fn with_tls_meta(
        mut self,
        tls_meta: Option<crate::raw_tls_config::ClientTlsSessionTemplate>,
    ) -> Self {
        self.tls_meta = tls_meta;
        self
    }

    #[must_use]
    pub fn capture_guard(
        &self,
        peer_certs: Option<&[rustls::pki_types::CertificateDer<'_>]>,
    ) -> Option<crate::raw_tls_config::ClientTlsSessionGuard> {
        match (&self.tls_meta, peer_certs) {
            (Some(meta), certs) => Some(meta.capture(certs)),
            (None, Some(certs)) => {
                crate::raw_tls_config::min_cert_chain_not_after_unix_secs(certs).map(|na| {
                    crate::raw_tls_config::ClientTlsSessionGuard {
                        tls_auth_gen: None,
                        client_cert_gen: None,
                        cert_not_after_unix_secs: Some(na),
                        ntp_clock: None,
                    }
                })
            }
            (None, None) => None,
        }
    }

    #[must_use]
    pub fn with_ech(
        mut self,
        ech: Option<crate::ech_client::PreparedClientEch>,
    ) -> Self {
        self.ech = ech;
        self
    }

    #[must_use]
    pub const fn platform(&self) -> &PlatformNetwork {
        &self.platform
    }

    #[must_use]
    pub fn require_tls13(mut self, required: bool) -> Self {
        self.require_tls13 = required;
        self
    }

    fn check_version(&self, version: Option<ProtocolVersion>) -> io::Result<()> {
        if self.require_tls13 && version != Some(ProtocolVersion::TLSv1_3) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XHTTP H2 TLS policy requires TLS 1.3",
            ));
        }
        Ok(())
    }

    fn connect_with_config(
        &self,
        config: &Arc<ClientConfig>,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        cancellation: &CancellationToken,
    ) -> io::Result<(TcpStream, ClientConnection)> {
        let start = Instant::now();
        let lifetime = ClientConnectionLifetime::new_at_with_outer_deadline(
            start,
            self.deadlines,
            outer_deadline,
            cancellation.clone(),
        )
        .map_err(io::Error::other)?;
        let dial = lifetime
            .phase_at(RealityClientPhase::TcpDial, start)
            .map_err(io::Error::other)?;
        let dial_cancel = dial.cancellation();
        let mut socket = self
            .platform
            .connect_tcp(
                PlatformNetworkPurpose::FreedomTcp,
                address,
                source,
                dial.deadline(),
                self.deadlines.cancellation_poll(),
                dial_cancel,
            )
            .map_err(io::Error::other)?;
        let handshake = lifetime
            .phase_at(RealityClientPhase::TlsHandshake, Instant::now())
            .map_err(io::Error::other)?;
        let mut connection =
            ClientConnection::new(Arc::clone(config), self.server_name.clone())
                .map_err(io::Error::other)?;
        crate::xhttp_h1_security::drive_tls_handshake(
            &mut connection,
            &mut socket,
            handshake.deadline(),
            self.deadlines.cancellation_poll(),
            handshake.cancellation(),
            None,
        )
        .map_err(io::Error::other)?;
        handshake
            .remaining_at(Instant::now())
            .map_err(io::Error::other)?;
        self.check_version(connection.protocol_version())?;
        ensure_h2(connection.alpn_protocol())?;
        socket.set_read_timeout(None)?;
        socket.set_write_timeout(None)?;
        socket.set_nodelay(true)?;
        Ok((socket, connection))
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn connect(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        cancellation: &CancellationToken,
    ) -> io::Result<(TcpStream, ClientConnection)> {
        let Some(ech) = &self.ech else {
            return self.connect_with_config(&self.config, address, source, outer_deadline, cancellation);
        };
        let resolve_deadline = outer_deadline.unwrap_or_else(|| Instant::now() + self.deadlines.total());
        let attempt1 = ech.resolve_sync(&self.config, resolve_deadline)?;
        match self.connect_with_config(&attempt1.config, address, source, outer_deadline, cancellation) {
            Ok(ready) => {
                attempt1.mark_authenticated();
                Ok(ready)
            }
            Err(err) => {
                if !cancellation.is_cancelled()
                    && let Some(retry_bytes) = attempt1.take_retry_configs()
                {
                    let attempt2 = match ech.build_retry_attempt(&self.config, &retry_bytes, resolve_deadline) {
                        Ok(attempt2) => attempt2,
                        Err(e) => {
                            attempt1.mark_failed();
                            return Err(e);
                        }
                    };
                    match self.connect_with_config(
                        &attempt2.config,
                        address,
                        source,
                        outer_deadline,
                        cancellation,
                    ) {
                        Ok(ready) => {
                            attempt2.mark_authenticated();
                            Ok(ready)
                        }
                        Err(err2) => {
                            attempt2.mark_failed();
                            Err(err2)
                        }
                    }
                } else {
                    attempt1.mark_failed();
                    Err(err)
                }
            }
        }
    }

    #[cfg(feature = "experimental-h2-async")]
    async fn finish_native_tls_handshake<IO>(
        &self,
        socket: IO,
        config: &Arc<ClientConfig>,
        lifetime: &ClientConnectionLifetime,
        cancellation: &crate::xhttp_request_cancellation::XhttpRequestCancellation,
    ) -> io::Result<crate::reality_async::RustlsAsyncStream<ClientConnection, IO>>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
    {
        let check = || {
            if cancellation.is_cancelled() {
                Err(crate::PlatformNetworkError::Cancelled)
            } else {
                Ok(())
            }
        };
        let handshake = lifetime
            .phase_at(RealityClientPhase::TlsHandshake, Instant::now())
            .map_err(io::Error::other)?;
        check().map_err(io::Error::other)?;
        let connection = ClientConnection::new(Arc::clone(config), self.server_name.clone())
            .map_err(io::Error::other)?;
        let mut stream = crate::reality_async::RustlsAsyncStream::new(socket, connection)
            .with_client_config_ktls(config);
        tokio::select! {
            biased;
            () = cancellation.cancelled() => return Err(io::Error::from(io::ErrorKind::Interrupted)),
            () = tokio::time::sleep_until(handshake.deadline().into()) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
            result = stream.complete_client_handshake() => result?,
        }
        check().map_err(io::Error::other)?;
        handshake
            .remaining_at(Instant::now())
            .map_err(io::Error::other)?;
        self.check_version(stream.negotiated_protocol_version())?;
        ensure_h2(stream.negotiated_alpn())?;
        Ok(stream)
    }

    #[cfg(feature = "experimental-h2-async")]
    async fn connect_native_with_config_io<IO, F>(
        &self,
        config: &Arc<ClientConfig>,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        cancellation: &crate::xhttp_request_cancellation::XhttpRequestCancellation,
        wrap: &F,
    ) -> io::Result<crate::reality_async::RustlsAsyncStream<ClientConnection, IO>>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
        F: Fn(tokio::net::TcpStream) -> IO + Sync,
    {
        let check = || {
            if cancellation.is_cancelled() {
                Err(crate::PlatformNetworkError::Cancelled)
            } else {
                Ok(())
            }
        };
        check().map_err(io::Error::other)?;
        let start = Instant::now();
        let lifetime = ClientConnectionLifetime::new_at_with_outer_deadline(
            start,
            self.deadlines,
            outer_deadline,
            cancellation.first().clone(),
        )
        .map_err(io::Error::other)?;
        let dial = lifetime
            .phase_at(RealityClientPhase::TcpDial, start)
            .map_err(io::Error::other)?;
        let socket = self
            .platform
            .connect_tcp_tokio_event(
                PlatformNetworkPurpose::FreedomTcp,
                address,
                source,
                dial.deadline(),
                check,
                cancellation.cancelled(),
            )
            .await
            .map_err(io::Error::other)?;
        self.finish_native_tls_handshake(wrap(socket), config, &lifetime, cancellation)
            .await
    }

    #[cfg(feature = "experimental-h2-async")]
    async fn connect_native_with_config_platform(
        &self,
        config: &Arc<ClientConfig>,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        cancellation: &crate::xhttp_request_cancellation::XhttpRequestCancellation,
    ) -> io::Result<
        crate::reality_async::RustlsAsyncStream<
            ClientConnection,
            weneed_platform_net::PlatformTcpStream,
        >,
    > {
        if cancellation.is_cancelled() {
            return Err(io::Error::other(crate::PlatformNetworkError::Cancelled));
        }
        let start = Instant::now();
        let lifetime = ClientConnectionLifetime::new_at_with_outer_deadline(
            start,
            self.deadlines,
            outer_deadline,
            cancellation.first().clone(),
        )
        .map_err(io::Error::other)?;
        let dial = lifetime
            .phase_at(RealityClientPhase::TcpDial, start)
            .map_err(io::Error::other)?;
        let socket = self
            .platform
            .connect_tcp_platform_event(
                PlatformNetworkPurpose::FreedomTcp,
                address,
                source,
                dial.deadline(),
                cancellation,
                false,
            )
            .await
            .map_err(io::Error::other)?;
        self.finish_native_tls_handshake(socket, config, &lifetime, cancellation)
            .await
    }

    #[cfg(feature = "experimental-h2-async")]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn connect_native(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        cancellation: crate::xhttp_request_cancellation::XhttpRequestCancellation,
    ) -> io::Result<crate::reality_async::RustlsAsyncStream<ClientConnection>> {
        self.connect_native_io(address, source, outer_deadline, cancellation, |s| s)
            .await
    }

    #[cfg(feature = "experimental-h2-async")]
    /// Establishes ordinary TLS H2 over [`weneed_platform_net::PlatformTcpStream`],
    /// using deferred OS TCP Fast Open (`SYN`-with-data) when eligible so the TLS
    /// `ClientHello` rides directly inside the initial SYN packet.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn connect_native_platform(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        cancellation: crate::xhttp_request_cancellation::XhttpRequestCancellation,
    ) -> io::Result<
        crate::reality_async::RustlsAsyncStream<
            ClientConnection,
            weneed_platform_net::PlatformTcpStream,
        >,
    > {
        let Some(ech) = &self.ech else {
            return self
                .connect_native_with_config_platform(
                    &self.config,
                    address,
                    source,
                    outer_deadline,
                    &cancellation,
                )
                .await;
        };
        let resolve_deadline =
            outer_deadline.unwrap_or_else(|| Instant::now() + self.deadlines.total());
        let attempt1 = ech.resolve_async(&self.config, resolve_deadline).await?;
        match self
            .connect_native_with_config_platform(
                &attempt1.config,
                address,
                source,
                outer_deadline,
                &cancellation,
            )
            .await
        {
            Ok(stream) => {
                attempt1.mark_authenticated();
                Ok(stream)
            }
            Err(err) => {
                if !cancellation.is_cancelled()
                    && let Some(retry_bytes) = attempt1.take_retry_configs()
                {
                    let attempt2 =
                        match ech.build_retry_attempt(&self.config, &retry_bytes, resolve_deadline)
                        {
                            Ok(attempt2) => attempt2,
                            Err(e) => {
                                attempt1.mark_failed();
                                return Err(e);
                            }
                        };
                    match self
                        .connect_native_with_config_platform(
                            &attempt2.config,
                            address,
                            source,
                            outer_deadline,
                            &cancellation,
                        )
                        .await
                    {
                        Ok(stream) => {
                            attempt2.mark_authenticated();
                            Ok(stream)
                        }
                        Err(err2) => {
                            attempt2.mark_failed();
                            Err(err2)
                        }
                    }
                } else {
                    attempt1.mark_failed();
                    Err(err)
                }
            }
        }
    }

    #[cfg(feature = "experimental-h2-async")]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn connect_native_anti_dpi(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        cancellation: crate::xhttp_request_cancellation::XhttpRequestCancellation,
        anti_dpi: crate::anti_dpi::AntiDpiTcpConfig,
    ) -> io::Result<
        crate::reality_async::RustlsAsyncStream<
            ClientConnection,
            crate::anti_dpi::AntiDpiTcpStream,
        >,
    > {
        self.connect_native_io(address, source, outer_deadline, cancellation, move |s| {
            crate::anti_dpi::AntiDpiTcpStream::new(s, anti_dpi.clone())
        })
        .await
    }

    #[cfg(feature = "experimental-h2-async")]
    async fn connect_native_io<IO, F>(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
        outer_deadline: Option<Instant>,
        cancellation: crate::xhttp_request_cancellation::XhttpRequestCancellation,
        wrap: F,
    ) -> io::Result<crate::reality_async::RustlsAsyncStream<ClientConnection, IO>>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
        F: Fn(tokio::net::TcpStream) -> IO + Sync,
    {
        let Some(ech) = &self.ech else {
            return self
                .connect_native_with_config_io(
                    &self.config,
                    address,
                    source,
                    outer_deadline,
                    &cancellation,
                    &wrap,
                )
                .await;
        };
        let resolve_deadline =
            outer_deadline.unwrap_or_else(|| Instant::now() + self.deadlines.total());
        let attempt1 = ech.resolve_async(&self.config, resolve_deadline).await?;
        match self
            .connect_native_with_config_io(
                &attempt1.config,
                address,
                source,
                outer_deadline,
                &cancellation,
                &wrap,
            )
            .await
        {
            Ok(stream) => {
                attempt1.mark_authenticated();
                Ok(stream)
            }
            Err(err) => {
                if !cancellation.is_cancelled()
                    && let Some(retry_bytes) = attempt1.take_retry_configs()
                {
                    let attempt2 =
                        match ech.build_retry_attempt(&self.config, &retry_bytes, resolve_deadline)
                        {
                            Ok(attempt2) => attempt2,
                            Err(e) => {
                                attempt1.mark_failed();
                                return Err(e);
                            }
                        };
                    match self
                        .connect_native_with_config_io(
                            &attempt2.config,
                            address,
                            source,
                            outer_deadline,
                            &cancellation,
                            &wrap,
                        )
                        .await
                    {
                        Ok(stream) => {
                            attempt2.mark_authenticated();
                            Ok(stream)
                        }
                        Err(err2) => {
                            attempt2.mark_failed();
                            Err(err2)
                        }
                    }
                } else {
                    attempt1.mark_failed();
                    Err(err)
                }
            }
        }
    }
}

fn ensure_h2(alpn: Option<&[u8]>) -> io::Result<()> {
    if alpn == Some(b"h2") {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ordinary TLS H2 requires negotiated h2",
        ))
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/ordinary_tls_h2_tests.rs"]
mod tests;
