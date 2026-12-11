// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ProtocolVersion, StreamOwned};
use weneed_reality_server_flight::CancellationToken;

use crate::xhttp_h1_client::{
    H1ConnectError, H1ConnectionIo, H1EstablishedConnection, H1PacketConnector,
    PlatformH1PacketConnector,
};
use crate::{
    EstablishedRealityClient, PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose,
    RealityClientConnector, RealityClientDeadlineError, RealityClientRuntimeError,
    RealityClientStream,
};

const HTTP1_ALPN: &[u8] = b"http/1.1";

#[derive(Clone)]
pub struct TlsH1PacketConnector {
    address: SocketAddr,
    source: Option<IpAddr>,
    platform: PlatformNetwork,
    poll_interval: Duration,
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    require_tls13: bool,
    ech: Option<crate::ech_client::PreparedClientEch>,
    tls_meta: Option<Box<crate::raw_tls_config::ClientTlsSessionTemplate>>,
}

impl TlsH1PacketConnector {
    #[must_use]
    pub fn new(
        address: SocketAddr,
        source: Option<IpAddr>,
        platform: PlatformNetwork,
        poll_interval: Duration,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Self {
        Self {
            address,
            source,
            platform,
            poll_interval,
            config,
            server_name,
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
        self.tls_meta = tls_meta.map(Box::new);
        self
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
    pub fn require_tls13(mut self, required: bool) -> Self {
        self.require_tls13 = required;
        self
    }

    fn connect_with_config(
        &self,
        config: &Arc<ClientConfig>,
        deadline: Instant,
        endpoint_cancellation: &CancellationToken,
        request_cancellation: Option<&CancellationToken>,
    ) -> Result<H1EstablishedConnection<TlsH1ClientStream>, H1ConnectError> {
        let cancellation = request_cancellation.unwrap_or(endpoint_cancellation);
        check_connect_context(deadline, endpoint_cancellation, request_cancellation)?;
        let permit = self
            .platform
            .reserve_outbound_socket()
            .map_err(map_platform_error)?;
        let mut socket = self
            .platform
            .connect_tcp(
                PlatformNetworkPurpose::FreedomTcp,
                self.address,
                self.source,
                deadline,
                self.poll_interval,
                cancellation,
            )
            .map_err(map_platform_error)?;
        socket.set_nodelay(true).map_err(H1ConnectError::Io)?;
        let mut connection =
            ClientConnection::new(Arc::clone(config), self.server_name.clone())
                .map_err(|error| H1ConnectError::Io(io::Error::other(error)))?;
        drive_tls_handshake(
            &mut connection,
            &mut socket,
            deadline,
            self.poll_interval,
            endpoint_cancellation,
            request_cancellation,
        )?;
        if self.require_tls13 && connection.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
            let _ = socket.shutdown(Shutdown::Both);
            return Err(H1ConnectError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "XHTTP H1 TLS policy requires TLS 1.3",
            )));
        }
        if !h1_alpn_is_compatible(connection.alpn_protocol()) {
            let _ = socket.shutdown(Shutdown::Both);
            return Err(H1ConnectError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS peer selected an application protocol incompatible with HTTP/1.1",
            )));
        }
        socket.set_read_timeout(None).map_err(H1ConnectError::Io)?;
        socket.set_write_timeout(None).map_err(H1ConnectError::Io)?;
        check_connect_context(deadline, endpoint_cancellation, request_cancellation)?;
        let abort_socket = socket.try_clone().map_err(H1ConnectError::Io)?;
        let abort = Arc::new(crate::platform_network::OutboundSocket::new(abort_socket, permit));
        let tls_guard = match (self.tls_meta.as_deref(), connection.peer_certificates()) {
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
        };
        Ok(H1EstablishedConnection::new(
            TlsH1ClientStream {
                inner: StreamOwned::new(connection, socket),
                tls_guard,
            },
            abort,
        ))
    }
}

impl fmt::Debug for TlsH1PacketConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsH1PacketConnector")
            .field("address", &"[redacted]")
            .field("source", &self.source.map(|_| "[configured]"))
            .field("poll_interval", &self.poll_interval)
            .finish_non_exhaustive()
    }
}

pub struct TlsH1ClientStream {
    inner: StreamOwned<ClientConnection, TcpStream>,
    tls_guard: Option<crate::raw_tls_config::ClientTlsSessionGuard>,
}

impl fmt::Debug for TlsH1ClientStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsH1ClientStream")
            .field("alpn", &self.inner.conn.alpn_protocol())
            .finish_non_exhaustive()
    }
}

impl Read for TlsH1ClientStream {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.inner.read(output)
    }
}

impl Write for TlsH1ClientStream {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.inner.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl H1ConnectionIo for TlsH1ClientStream {
    fn set_h1_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_read_timeout(timeout)
    }

    fn set_h1_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_write_timeout(timeout)
    }

    fn is_tls_stale(&self) -> bool {
        self.tls_guard
            .as_ref()
            .is_some_and(crate::raw_tls_config::ClientTlsSessionGuard::is_stale)
    }
}

impl H1PacketConnector for TlsH1PacketConnector {
    type Stream = TlsH1ClientStream;

    fn connect(
        &self,
        deadline: Instant,
        endpoint_cancellation: &CancellationToken,
        request_cancellation: Option<&CancellationToken>,
    ) -> Result<H1EstablishedConnection<Self::Stream>, H1ConnectError> {
        let Some(ech) = &self.ech else {
            return self.connect_with_config(
                &self.config,
                deadline,
                endpoint_cancellation,
                request_cancellation,
            );
        };
        let attempt1 = ech
            .resolve_sync(&self.config, deadline)
            .map_err(H1ConnectError::Io)?;
        match self.connect_with_config(
            &attempt1.config,
            deadline,
            endpoint_cancellation,
            request_cancellation,
        ) {
            Ok(ready) => {
                attempt1.mark_authenticated();
                Ok(ready)
            }
            Err(err) => {
                if !endpoint_cancellation.is_cancelled()
                    && !request_cancellation.is_some_and(CancellationToken::is_cancelled)
                    && let Some(retry_bytes) = attempt1.take_retry_configs()
                {
                    let attempt2 = match ech.build_retry_attempt(&self.config, &retry_bytes, deadline) {
                        Ok(attempt2) => attempt2,
                        Err(e) => {
                            attempt1.mark_failed();
                            return Err(H1ConnectError::Io(e));
                        }
                    };
                    match self.connect_with_config(
                        &attempt2.config,
                        deadline,
                        endpoint_cancellation,
                        request_cancellation,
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
}

#[derive(Clone)]
pub struct RealityH1PacketConnector {
    address: SocketAddr,
    source: Option<IpAddr>,
    connector: Arc<RealityClientConnector>,
}

impl RealityH1PacketConnector {
    #[must_use]
    pub fn new(
        address: SocketAddr,
        source: Option<IpAddr>,
        connector: Arc<RealityClientConnector>,
    ) -> Self {
        Self {
            address,
            source,
            connector,
        }
    }
}

impl fmt::Debug for RealityH1PacketConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityH1PacketConnector")
            .field("address", &"[redacted]")
            .field("source", &self.source.map(|_| "[configured]"))
            .finish_non_exhaustive()
    }
}

impl H1PacketConnector for RealityH1PacketConnector {
    type Stream = RealityClientStream;

    fn connect(
        &self,
        deadline: Instant,
        endpoint_cancellation: &CancellationToken,
        request_cancellation: Option<&CancellationToken>,
    ) -> Result<H1EstablishedConnection<Self::Stream>, H1ConnectError> {
        check_connect_context(deadline, endpoint_cancellation, request_cancellation)?;
        let cancellation = request_cancellation
            .unwrap_or(endpoint_cancellation)
            .clone();
        let established = self
            .connector
            .connect_with_context(self.address, self.source, Some(deadline), cancellation)
            .map_err(map_reality_error)?;
        let stream = match established {
            EstablishedRealityClient::RealityAuthenticated(stream) => stream,
            EstablishedRealityClient::WebPkiFallback(stream) => {
                self.connector.crawl_webpki_fallback_sync(stream);
                return Err(H1ConnectError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Reality authentication fell back to ordinary WebPKI",
                )));
            }
        };
        if !h1_alpn_is_compatible(stream.negotiated_alpn()) {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(H1ConnectError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "Reality peer selected an application protocol incompatible with HTTP/1.1",
            )));
        }
        check_connect_context(deadline, endpoint_cancellation, request_cancellation)?;
        let abort_socket = stream
            .tcp_stream()
            .try_clone()
            .map_err(H1ConnectError::Io)?;
        let abort = Arc::new(move || {
            let _ = abort_socket.shutdown(Shutdown::Both);
        });
        Ok(H1EstablishedConnection::new(stream, abort))
    }
}

impl H1ConnectionIo for RealityClientStream {
    fn set_h1_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.tcp_stream().set_read_timeout(timeout)
    }

    fn set_h1_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.tcp_stream().set_write_timeout(timeout)
    }
}

#[derive(Clone)]
#[allow(
    clippy::large_enum_variant,
    reason = "Plain variant stays inline for low-overhead plain H1 dials; LinuxNetnsHandle expands it on Linux"
)]
pub enum VlessH1PacketConnector {
    Plain(PlatformH1PacketConnector),
    Tls(Box<TlsH1PacketConnector>),
    Reality(RealityH1PacketConnector),
}

impl fmt::Debug for VlessH1PacketConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("VlessH1PacketConnector")
            .field(&match self {
                Self::Plain(_) => "plain",
                Self::Tls(_) => "tls",
                Self::Reality(_) => "reality",
            })
            .finish()
    }
}

pub enum VlessH1Connection {
    Plain(TcpStream),
    Tls(TlsH1ClientStream),
    Reality(RealityClientStream),
}

impl fmt::Debug for VlessH1Connection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessH1Connection")
            .field(
                "security",
                &match self {
                    Self::Plain(_) => "none",
                    Self::Tls(_) => "tls",
                    Self::Reality(_) => "reality",
                },
            )
            .finish_non_exhaustive()
    }
}

impl Read for VlessH1Connection {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(output),
            Self::Tls(stream) => stream.read(output),
            Self::Reality(stream) => stream.read(output),
        }
    }
}

impl Write for VlessH1Connection {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(input),
            Self::Tls(stream) => stream.write(input),
            Self::Reality(stream) => stream.write(input),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
            Self::Reality(stream) => stream.flush(),
        }
    }
}

impl H1ConnectionIo for VlessH1Connection {
    fn set_h1_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.set_h1_read_timeout(timeout),
            Self::Tls(stream) => stream.set_h1_read_timeout(timeout),
            Self::Reality(stream) => stream.set_h1_read_timeout(timeout),
        }
    }

    fn set_h1_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.set_h1_write_timeout(timeout),
            Self::Tls(stream) => stream.set_h1_write_timeout(timeout),
            Self::Reality(stream) => stream.set_h1_write_timeout(timeout),
        }
    }

    fn is_tls_stale(&self) -> bool {
        match self {
            Self::Plain(stream) => stream.is_tls_stale(),
            Self::Tls(stream) => stream.is_tls_stale(),
            Self::Reality(stream) => stream.is_tls_stale(),
        }
    }
}

impl H1PacketConnector for VlessH1PacketConnector {
    type Stream = VlessH1Connection;

    fn connect(
        &self,
        deadline: Instant,
        endpoint_cancellation: &CancellationToken,
        request_cancellation: Option<&CancellationToken>,
    ) -> Result<H1EstablishedConnection<Self::Stream>, H1ConnectError> {
        match self {
            Self::Plain(connector) => connector
                .connect(deadline, endpoint_cancellation, request_cancellation)
                .map(|connection| connection.map_stream(VlessH1Connection::Plain)),
            Self::Tls(connector) => connector
                .connect(deadline, endpoint_cancellation, request_cancellation)
                .map(|connection| connection.map_stream(VlessH1Connection::Tls)),
            Self::Reality(connector) => connector
                .connect(deadline, endpoint_cancellation, request_cancellation)
                .map(|connection| connection.map_stream(VlessH1Connection::Reality)),
        }
    }
}

/// # Errors
///
/// Returns `H1ConnectError` if validation, state transition, or transport execution fails.
pub fn drive_tls_handshake(
    connection: &mut ClientConnection,
    socket: &mut TcpStream,
    deadline: Instant,
    poll_interval: Duration,
    endpoint_cancellation: &CancellationToken,
    request_cancellation: Option<&CancellationToken>,
) -> Result<(), H1ConnectError> {
    loop {
        check_connect_context(deadline, endpoint_cancellation, request_cancellation)?;
        if connection.wants_write() {
            socket
                .set_write_timeout(Some(io_slice(deadline, poll_interval)?))
                .map_err(H1ConnectError::Io)?;
            match connection.write_tls(socket) {
                Ok(0) => {
                    return Err(H1ConnectError::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS handshake writer made no progress",
                    )));
                }
                Ok(_) => continue,
                Err(error) if retryable(&error) => continue,
                Err(error) => return Err(H1ConnectError::Io(error)),
            }
        }
        if !connection.is_handshaking() {
            return Ok(());
        }
        if connection.wants_read() {
            socket
                .set_read_timeout(Some(io_slice(deadline, poll_interval)?))
                .map_err(H1ConnectError::Io)?;
            match connection.read_tls(socket) {
                Ok(0) => {
                    return Err(H1ConnectError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed during the TLS handshake",
                    )));
                }
                Ok(_) => connection
                    .process_new_packets()
                    .map_err(|error| H1ConnectError::Io(io::Error::other(error)))?,
                Err(error) if retryable(&error) => continue,
                Err(error) => return Err(H1ConnectError::Io(error)),
            };
            continue;
        }
        return Err(H1ConnectError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS handshake requested neither read nor write",
        )));
    }
}

fn check_connect_context(
    deadline: Instant,
    endpoint_cancellation: &CancellationToken,
    request_cancellation: Option<&CancellationToken>,
) -> Result<(), H1ConnectError> {
    if endpoint_cancellation.is_cancelled()
        || request_cancellation.is_some_and(CancellationToken::is_cancelled)
    {
        Err(H1ConnectError::Cancelled)
    } else if Instant::now() >= deadline {
        Err(H1ConnectError::TimedOut)
    } else {
        Ok(())
    }
}

fn io_slice(deadline: Instant, poll_interval: Duration) -> Result<Duration, H1ConnectError> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(H1ConnectError::TimedOut)?;
    Ok(remaining.min(poll_interval).max(Duration::from_millis(1)))
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn h1_alpn_is_compatible(protocol: Option<&[u8]>) -> bool {
    protocol.is_none_or(|protocol| protocol == HTTP1_ALPN)
}

fn map_platform_error(error: PlatformNetworkError) -> H1ConnectError {
    match error {
        PlatformNetworkError::Cancelled => H1ConnectError::Cancelled,
        PlatformNetworkError::DeadlineExceeded => H1ConnectError::TimedOut,
        error => H1ConnectError::Io(io::Error::other(error)),
    }
}

fn map_reality_error(error: RealityClientRuntimeError) -> H1ConnectError {
    match error {
        RealityClientRuntimeError::Deadline(RealityClientDeadlineError::Cancelled { .. })
        | RealityClientRuntimeError::Platform(PlatformNetworkError::Cancelled) => {
            H1ConnectError::Cancelled
        }
        RealityClientRuntimeError::Deadline(
            RealityClientDeadlineError::Expired { .. }
            | RealityClientDeadlineError::DeadlineOverflow { .. },
        )
        | RealityClientRuntimeError::Platform(PlatformNetworkError::DeadlineExceeded) => {
            H1ConnectError::TimedOut
        }
        error => H1ConnectError::Io(io::Error::other(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h1_alpn_accepts_prior_knowledge_or_http1_but_not_h2() {
        assert!(h1_alpn_is_compatible(None));
        assert!(h1_alpn_is_compatible(Some(b"http/1.1")));
        assert!(!h1_alpn_is_compatible(Some(b"h2")));
    }
}
