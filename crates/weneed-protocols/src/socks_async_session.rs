// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Common SOCKS observations and unchanged H1 public reports and adapters.

use std::fmt;
use std::io;
#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-vless-raw-async"
))]
use std::time::Duration;
use std::time::Instant;

#[cfg(feature = "experimental-h1-async-socks")]
use crate::VlessXhttpH1AsyncPacketCounters;
use crate::{SocksHandshakeError, SocksHandshakeIoError, SocksRelayDirection, SocksSessionError};
use weneed_socks_wire::SocksReplyCode;

#[cfg(feature = "experimental-h1-async-socks")]
pub use crate::native_socks_transport::NativeSocksDispatcher as AsyncSocksSessionDispatcher;
#[cfg(feature = "experimental-h1-async-socks")]
pub type AsyncSocksDispatchOutcome =
    crate::native_socks_transport::NativeDispatch<crate::UploadReadyVlessXhttpH1AsyncSession>;

#[cfg(all(test, feature = "experimental-h1-async-socks"))]
use crate::native_socks_relay::{HandshakeCompletion, drive_handshake};

/// Fixed-size milestone observations, not a per-read/per-packet trace.
/// Submission is recovered from the native owner during final cleanup; its
/// callback can arrive later than other milestones. Always order by `at`, not
/// callback arrival, and never infer an I/O phase from callback order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncSocksSessionEvent {
    MethodReplyCommitted,
    PasswordReplyCommitted,
    /// Emitted exactly once even when the task is dropped during handshake.
    HandshakeFinished,
    UploadReady,
    ConnectReplyCommitted(SocksReplyCode),
    FirstApplicationSubmitted,
    FirstApplicationCommitted(SocksRelayDirection),
    FirstUploadExactAcked,
    DownlinkEofObserved,
    CancellationObserved,
    RelayFinished,
    CloseFinished,
    RelaySocketReadPendingStarted,
    RelaySocketReadPendingFinished,
    RelaySocketWritePendingStarted,
    RelaySocketWritePendingFinished,
}

/// Zero-cost erasure from any `O: AsyncSocksSessionObserver + ?Sized` to
/// `&dyn AsyncSocksSessionObserver` without altering generic caller bounds.
pub trait AsDynSocksSessionObserver {
    fn as_dyn_observer(&self) -> &(dyn AsyncSocksSessionObserver + '_);
}

impl<T: AsyncSocksSessionObserver> AsDynSocksSessionObserver for T {
    #[inline]
    fn as_dyn_observer(&self) -> &(dyn AsyncSocksSessionObserver + '_) {
        self
    }
}

/// Implementations are bounded, synchronous owner bookkeeping. They must not
/// block, panic, retain credentials, or open an unbounded event queue.
pub trait AsyncSocksSessionObserver: AsDynSocksSessionObserver + Send + Sync {
    #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    fn test_reply_gate(
        &self,
    ) -> Option<std::sync::Arc<crate::core_h2_reply_test_gate::CoreH2ReplyTestGate>> {
        None
    }
    #[cfg(any(test, feature = "test-support"))]
    fn test_connect_reply_failure_after(&self) -> Option<usize> {
        None
    }
    fn core_session_id(&self) -> Option<usize> {
        None
    }
    fn socks_peer_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }
    fn observe(&self, event: AsyncSocksSessionEvent, at: Instant);
}

impl AsyncSocksSessionObserver for () {
    fn observe(&self, _event: AsyncSocksSessionEvent, _at: Instant) {}
}

#[cfg(feature = "experimental-h1-async-socks")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncSocksSessionTermination {
    Blocked,
    AddressRejected,
    /// Packet-up ends the whole logical session on the first direction EOF.
    /// This is deliberately not named TCP half-close or two-direction EOF.
    PacketClosed {
        direction: SocksRelayDirection,
    },
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncSocksSessionError {
    Session(SocksSessionError),
    AuthenticationExecutor(io::ErrorKind),
}

impl From<SocksSessionError> for AsyncSocksSessionError {
    fn from(error: SocksSessionError) -> Self {
        Self::Session(error)
    }
}

impl From<SocksHandshakeIoError> for AsyncSocksSessionError {
    fn from(error: SocksHandshakeIoError) -> Self {
        SocksSessionError::Handshake(error).into()
    }
}

impl From<SocksHandshakeError> for AsyncSocksSessionError {
    fn from(error: SocksHandshakeError) -> Self {
        SocksHandshakeIoError::Machine(error).into()
    }
}

impl fmt::Display for AsyncSocksSessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(error) => fmt::Display::fmt(error, formatter),
            Self::AuthenticationExecutor(kind) => {
                write!(formatter, "SOCKS authentication executor failed: {kind:?}")
            }
        }
    }
}

impl std::error::Error for AsyncSocksSessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Session(error) => Some(error),
            Self::AuthenticationExecutor(_) => None,
        }
    }
}

#[cfg(any(
    feature = "experimental-h1-async-socks",
    feature = "experimental-vless-raw-async"
))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AsyncSocksSessionTimings {
    // All milestones are elapsed from admission, never refreshed deadlines.
    pub method_reply: Option<Duration>,
    pub password_reply: Option<Duration>,
    pub handshake_finished: Option<Duration>,
    pub upload_ready: Option<Duration>,
    pub connect_reply: Option<Duration>,
    /// Actual first application packet submission at the native owner. A
    /// write call that is cancelled before submission leaves this absent.
    pub first_upload_submitted: Option<Duration>,
    /// First successful application write under the selected Packet delivery
    /// contract. A legacy accepted delivery is not an exact ACK observation.
    pub first_upload: Option<Duration>,
    /// First successful application write return backed by an exact Packet
    /// ACK. Legacy accepted deliveries leave this absent.
    pub first_upload_exact_acked: Option<Duration>,
    pub first_download: Option<Duration>,
    /// Natural downlink EOF, before joining an already-started upload write.
    pub downlink_eof: Option<Duration>,
    pub cancellation_observed: Option<Duration>,
    pub relay_finished: Option<Duration>,
    pub close_finished: Option<Duration>,
    pub close_duration: Option<Duration>,
    pub session_finished: Duration,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AsyncSocksDirectionCounters {
    pub pending_reads: usize,
    pub pending_writes: usize,
    /// The first real typed payload-write failure, if one was returned. A
    /// dropped write has no returned error and is reflected in final progress.
    pub first_write_failure: Option<crate::VlessPayloadWriteFailure>,
    /// Maximum bytes actually awaiting output after a read or pipeline handoff.
    pub buffered_bytes_peak: usize,
    /// Bytes removed from this direction's input, including the SOCKS prefix.
    pub read_bytes: u64,
    /// Bytes whose corresponding output write returned success.
    pub committed_bytes: u64,
    pub reads: u64,
    pub writes: u64,
    pub partial_reads: u64,
    pub partial_writes: u64,
    pub first_committed: Option<Instant>,
    /// Uplink-only observation; the downlink counter leaves this absent.
    pub first_exact_acked: Option<Instant>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AsyncSocksSessionCounters {
    pub handshake_read_bytes: u64,
    pub handshake_write_bytes: u64,
    pub handshake_partial_reads: u64,
    pub handshake_partial_writes: u64,
    pub connect_reply_bytes: u64,
    pub connect_reply_partial_writes: u64,
    pub pipeline_bytes: usize,
    pub pipeline_committed: usize,
    pub uplink: AsyncSocksDirectionCounters,
    pub downlink: AsyncSocksDirectionCounters,
}

#[cfg(feature = "experimental-h1-async-socks")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsyncSocksSessionReport {
    /// Diagnostic identity only; copying is bounded to 256 bytes.
    pub protocol_session_id: Option<String>,
    pub protocol_session_id_omitted: bool,
    pub payload_progress: Option<crate::VlessPayloadProgress>,
    pub result: Result<AsyncSocksSessionTermination, AsyncSocksSessionError>,
    pub timings: AsyncSocksSessionTimings,
    pub counters: AsyncSocksSessionCounters,
    pub connect_reply: Option<SocksReplyCode>,
    /// Preserved separately when an earlier I/O failure owns `result`.
    pub close_error: Option<io::ErrorKind>,
    pub packet: Option<VlessXhttpH1AsyncPacketCounters>,
}

#[cfg(feature = "experimental-h1-async-socks")]
impl AsyncSocksSessionReport {
    fn new() -> Self {
        Self {
            protocol_session_id: None,
            protocol_session_id_omitted: false,
            payload_progress: None,
            result: Err(SocksSessionError::RelayAborted.into()),
            timings: AsyncSocksSessionTimings::default(),
            counters: AsyncSocksSessionCounters::default(),
            connect_reply: None,
            close_error: None,
            packet: None,
        }
    }
}

#[cfg(feature = "experimental-h1-async-socks")]
mod h1_adapter {
    use super::{
        AsyncSocksSessionCounters, AsyncSocksSessionError, AsyncSocksSessionEvent,
        AsyncSocksSessionObserver, AsyncSocksSessionReport, AsyncSocksSessionTermination, Duration,
        Instant, SocksRelayDirection, SocksSessionError, io,
    };
    use crate::native_socks_transport::{
        CaptureNativeWrite, ExactAckObservation, NativeFrontendReport, NativeSocksRead,
        NativeSocksWrite, NativeUploadReady, PacketRelayReport,
    };
    use crate::{
        UploadReadyVlessXhttpH1AsyncSession, VlessXhttpH1AsyncReadHalf, VlessXhttpH1AsyncWriteHalf,
    };
    use tokio::net::TcpStream;
    use weneed_reality_server_flight::CancellationToken;

    impl NativeSocksRead for VlessXhttpH1AsyncReadHalf {
        async fn read<'a>(&'a mut self, output: &'a mut [u8]) -> io::Result<usize> {
            self.read(output).await
        }
    }

    impl NativeSocksWrite for VlessXhttpH1AsyncWriteHalf {
        fn session_id(&self) -> Option<&str> {
            Some(self.session_id())
        }
        async fn write<'a>(&'a mut self, input: &'a [u8]) -> io::Result<usize> {
            self.write(input).await
        }
        fn exact_ack_observation(&self) -> ExactAckObservation {
            if self.progress().acknowledged() != 0 {
                ExactAckObservation::Observed
            } else {
                ExactAckObservation::NotObserved
            }
        }
        async fn close_session(&mut self) -> io::Result<()> {
            self.close_write().await
        }
        fn abort_session(&self) {
            self.abort();
        }
    }

    impl NativeFrontendReport for AsyncSocksSessionReport {
        type End = AsyncSocksSessionTermination;
        fn new_report() -> Self {
            Self::new()
        }
        fn counters_mut(&mut self) -> &mut AsyncSocksSessionCounters {
            &mut self.counters
        }
        fn observe(
            &mut self,
            event: AsyncSocksSessionEvent,
            at: Instant,
            admitted_at: Instant,
        ) -> bool {
            let elapsed = Some(at.saturating_duration_since(admitted_at));
            match event {
                AsyncSocksSessionEvent::MethodReplyCommitted => self.timings.method_reply = elapsed,
                AsyncSocksSessionEvent::PasswordReplyCommitted => {
                    self.timings.password_reply = elapsed;
                }
                AsyncSocksSessionEvent::HandshakeFinished => {
                    self.timings.handshake_finished = elapsed;
                }
                AsyncSocksSessionEvent::UploadReady => self.timings.upload_ready = elapsed,
                AsyncSocksSessionEvent::ConnectReplyCommitted(code) => {
                    self.connect_reply = Some(code);
                    self.timings.connect_reply = elapsed;
                }
                AsyncSocksSessionEvent::CancellationObserved => {
                    if self.timings.cancellation_observed.is_some() {
                        return false;
                    }
                    self.timings.cancellation_observed = elapsed;
                }
                AsyncSocksSessionEvent::CloseFinished => self.timings.close_finished = elapsed,
                AsyncSocksSessionEvent::FirstApplicationSubmitted => {
                    self.timings.first_upload_submitted = elapsed;
                }
                AsyncSocksSessionEvent::FirstApplicationCommitted(SocksRelayDirection::Uplink) => {
                    self.timings.first_upload = elapsed;
                }
                AsyncSocksSessionEvent::FirstApplicationCommitted(
                    SocksRelayDirection::Downlink,
                ) => self.timings.first_download = elapsed,
                AsyncSocksSessionEvent::FirstUploadExactAcked => {
                    self.timings.first_upload_exact_acked = elapsed;
                }
                AsyncSocksSessionEvent::DownlinkEofObserved => self.timings.downlink_eof = elapsed,
                AsyncSocksSessionEvent::RelayFinished => self.timings.relay_finished = elapsed,
                AsyncSocksSessionEvent::RelaySocketReadPendingStarted
                | AsyncSocksSessionEvent::RelaySocketReadPendingFinished
                | AsyncSocksSessionEvent::RelaySocketWritePendingStarted
                | AsyncSocksSessionEvent::RelaySocketWritePendingFinished => {}
            }
            true
        }
        fn record_protocol_id(&mut self, id: Option<&str>) {
            if let Some(id) = id {
                if id.len() <= 256 {
                    self.protocol_session_id = Some(id.to_owned());
                } else {
                    self.protocol_session_id_omitted = true;
                }
            }
        }
        fn blocked() -> Self::End {
            Self::End::Blocked
        }
        fn address_rejected() -> Self::End {
            Self::End::AddressRejected
        }
        fn cancelled() -> Self::End {
            Self::End::Cancelled
        }
        fn is_cancelled(end: &Self::End) -> bool {
            matches!(end, Self::End::Cancelled)
        }
        fn set_result(&mut self, value: Result<Self::End, AsyncSocksSessionError>) {
            self.result = value;
        }
        fn set_close_error(&mut self, kind: Option<io::ErrorKind>) {
            self.close_error = kind;
        }
        fn set_close_duration(&mut self, duration: Duration) {
            self.timings.close_duration = Some(duration);
        }
        fn finish_session_time(&mut self, duration: Duration) {
            self.timings.session_finished = duration;
        }
        fn finish_relay(
            &mut self,
            downlink_eof_at: Option<Instant>,
            at: Instant,
            admitted_at: Instant,
        ) {
            self.timings.downlink_eof =
                downlink_eof_at.map(|at| at.saturating_duration_since(admitted_at));
            self.timings.relay_finished = Some(at.saturating_duration_since(admitted_at));
            self.timings.first_upload = self
                .counters
                .uplink
                .first_committed
                .map(|value| value.saturating_duration_since(admitted_at));
            self.timings.first_upload_exact_acked = self
                .counters
                .uplink
                .first_exact_acked
                .map(|value| value.saturating_duration_since(admitted_at));
            self.timings.first_download = self
                .counters
                .downlink
                .first_committed
                .map(|value| value.saturating_duration_since(admitted_at));
        }
    }

    impl CaptureNativeWrite<VlessXhttpH1AsyncWriteHalf> for AsyncSocksSessionReport {
        fn capture_write(
            &mut self,
            writer: &VlessXhttpH1AsyncWriteHalf,
            admitted_at: Instant,
        ) -> Option<Instant> {
            self.packet = Some(writer.packet_counters());
            self.payload_progress = Some(writer.progress());
            let submitted_at = writer.first_payload_submitted_at();
            if let Some(at) = submitted_at {
                self.timings.first_upload_submitted =
                    Some(at.saturating_duration_since(admitted_at));
            }
            submitted_at
        }
    }

    impl PacketRelayReport<VlessXhttpH1AsyncWriteHalf> for AsyncSocksSessionReport {
        fn packet_closed(direction: SocksRelayDirection) -> Self::End {
            Self::End::PacketClosed { direction }
        }
    }

    impl NativeUploadReady for UploadReadyVlessXhttpH1AsyncSession {
        type Report = AsyncSocksSessionReport;
        async fn serve_ready<'a, O: AsyncSocksSessionObserver + ?Sized>(
            self,
            mut client: TcpStream,
            initial_payload: Vec<u8>,
            reply_version: crate::socks_handshake::SocksReplyVersion,
            deadline: Instant,
            admitted_at: Instant,
            _relay_poll_interval: Duration,
            cancellation: &'a CancellationToken,
            observer: &'a O,
            report: &'a mut Self::Report,
        ) -> Result<AsyncSocksSessionTermination, SocksSessionError> {
            let (reader, writer) = self.into_parts();
            crate::native_socks_relay::serve_packet_ready(
                &mut client,
                reader,
                writer,
                initial_payload,
                crate::native_socks_relay::SocksServeContext {
                    reply_version,
                    skip_connect_reply: false,
                    deadline,
                    admitted_at,
                    cancellation,
                    observer: observer.as_dyn_observer(),
                    policy: None,
                },
                report,
            )
            .await
        }
    }
}

#[cfg(all(test, feature = "experimental-h1-async-socks"))]
mod tests {
    use std::collections::VecDeque;
    use std::io;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};
    use crate::native_socks_relay::SocksReplyContext;

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use weneed_config_adapter::{InboundHandlerPlan, parse_native_config_json};
    use weneed_reality_server_flight::CancellationToken;

    use super::{
        AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
        AsyncSocksSessionReport, HandshakeCompletion, drive_handshake,
    };
    use crate::{SocksHandshakeIoError, SocksHandshakeResponsePhase, SocksSessionError};

    struct ScriptedIo {
        input: VecDeque<u8>,
        read_limit: usize,
        output: Vec<u8>,
        fail_write_after: Option<usize>,
    }

    impl ScriptedIo {
        fn new(input: &[u8], read_limit: usize) -> Self {
            Self {
                input: input.iter().copied().collect(),
                read_limit,
                output: Vec::new(),
                fail_write_after: None,
            }
        }
    }

    impl AsyncRead for ScriptedIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let count = self
                .input
                .len()
                .min(self.read_limit)
                .min(output.remaining());
            for _ in 0..count {
                output.put_slice(&[self.input.pop_front().unwrap()]);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ScriptedIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self
                .fail_write_after
                .is_some_and(|limit| self.output.len() >= limit)
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "private fixture failure",
                )));
            }
            let count = input.len().min(1);
            self.output.extend_from_slice(&input[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Default)]
    struct Observer(Mutex<Vec<AsyncSocksSessionEvent>>);

    impl AsyncSocksSessionObserver for Observer {
        fn observe(&self, event: AsyncSocksSessionEvent, _at: Instant) {
            self.0.lock().unwrap().push(event);
        }
    }

    struct OwnedInbound(weneed_config_adapter::CoreConfigPlan);

    impl std::ops::Deref for OwnedInbound {
        type Target = InboundHandlerPlan;

        fn deref(&self) -> &Self::Target {
            &self.0.inbounds()[0]
        }
    }

    fn plan() -> OwnedInbound {
        OwnedInbound(
            parse_native_config_json(
                r#"{
                    "general":{"schema":{"major":1,"minor":0}},
                    "inbound":[{
                        "tag":"socks-in",
                        "protocol":"socks",
                        "listen":{"address":"127.0.0.1","port":1080},
                        "settings":{"versions":["5"],"udpRelay":false}
                    }],
                    "outbound":[{"tag":"direct","protocol":"direct"}],
                    "route":{"final":"direct"}
                }"#,
            )
            .unwrap(),
        )
    }

    fn no_auth_request() -> Vec<u8> {
        [5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80].to_vec()
    }

    #[tokio::test]
    async fn async_handshake_commits_partial_method_before_exact_pipeline_handoff() {
        let plan = plan();
        let mut request = no_auth_request();
        request.extend_from_slice(b"exact-once");
        let mut io = ScriptedIo::new(&request, usize::MAX);
        let cancellation = CancellationToken::new();
        let observer = Observer::default();
        let admitted = Instant::now();
        let mut report = AsyncSocksSessionReport::new();
        let pending = drive_handshake(
            &mut io,
            plan.socks().unwrap(),
            false,
            None,
            SocksReplyContext {
                deadline: admitted + Duration::from_secs(1),
                admitted_at: admitted,
                cancellation: &cancellation,
                observer: &observer,
            },
            &mut report,
        )
        .await
        .unwrap();
        assert_eq!(io.output, [5, 0]);
        assert_eq!(pending.initial_payload(), b"exact-once");
        assert_eq!(report.counters.handshake_write_bytes, 2);
        assert_eq!(report.counters.handshake_partial_writes, 1);
        assert_eq!(
            *observer.0.lock().unwrap(),
            [AsyncSocksSessionEvent::MethodReplyCommitted]
        );
    }

    #[tokio::test]
    async fn async_handshake_accepts_single_byte_fragmentation() {
        let plan = plan();
        let mut io = ScriptedIo::new(&no_auth_request(), 1);
        let admitted = Instant::now();
        let mut report = AsyncSocksSessionReport::new();
        let pending = drive_handshake(
            &mut io,
            plan.socks().unwrap(),
            false,
            None,
            SocksReplyContext {
                deadline: admitted + Duration::from_secs(1),
                admitted_at: admitted,
                cancellation: &CancellationToken::new(),
                observer: &(),
            },
            &mut report,
        )
        .await
        .unwrap();
        assert_eq!(pending.port(), 80);
        assert_eq!(pending.initial_payload(), [] as [u8; 0]);
        assert_eq!(report.counters.handshake_read_bytes, 13);
        assert_eq!(io.output, [5, 0]);
    }

    #[tokio::test]
    async fn async_handshake_partial_reply_failure_keeps_committed_prefix_and_redacts_io() {
        let plan = plan();
        let mut io = ScriptedIo::new(&no_auth_request(), usize::MAX);
        io.fail_write_after = Some(1);
        let admitted = Instant::now();
        let mut report = AsyncSocksSessionReport::new();
        let error = drive_handshake(
            &mut io,
            plan.socks().unwrap(),
            false,
            None,
            SocksReplyContext {
                deadline: admitted + Duration::from_secs(1),
                admitted_at: admitted,
                cancellation: &CancellationToken::new(),
                observer: &(),
            },
            &mut report,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            AsyncSocksSessionError::Session(SocksSessionError::Handshake(
                SocksHandshakeIoError::Write {
                    phase: SocksHandshakeResponsePhase::Method,
                    committed: 1,
                    kind: io::ErrorKind::BrokenPipe
                }
            ))
        );
        assert_eq!(io.output, [5]);
        assert_eq!(report.counters.handshake_write_bytes, 1);
        assert!(!error.to_string().contains("private fixture"));
    }

    #[tokio::test]
    async fn async_handshake_cancellation_and_expired_admission_precede_input() {
        let plan = plan();
        let mut io = ScriptedIo::new(&no_auth_request(), usize::MAX);
        let admitted = Instant::now();
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let mut report = AsyncSocksSessionReport::new();
        let result = drive_handshake(
            &mut io,
            plan.socks().unwrap(),
            false,
            None,
            SocksReplyContext {
                deadline: admitted + Duration::from_secs(1),
                admitted_at: admitted,
                cancellation: &cancellation,
                observer: &(),
            },
            &mut report,
        )
        .await;
        assert!(matches!(
            result,
            Err(AsyncSocksSessionError::Session(
                SocksSessionError::Handshake(SocksHandshakeIoError::Cancelled)
            ))
        ));
        let result = drive_handshake(
            &mut io,
            plan.socks().unwrap(),
            false,
            None,
            SocksReplyContext {
                deadline: admitted,
                admitted_at: admitted,
                cancellation: &CancellationToken::new(),
                observer: &(),
            },
            &mut report,
        )
        .await;
        assert!(matches!(
            result,
            Err(AsyncSocksSessionError::Session(
                SocksSessionError::Handshake(SocksHandshakeIoError::DeadlineExceeded)
            ))
        ));
        assert_eq!(io.input.len(), 13);
        assert_eq!(io.output, [] as [u8; 0]);
    }

    #[tokio::test]
    async fn dropping_a_pending_handshake_releases_its_phase_owner_once() {
        let plan = plan();
        let observer = Observer::default();
        let mut report = AsyncSocksSessionReport::new();
        let (mut client, _peer) = tokio::io::duplex(32);
        let admitted = Instant::now();
        let cancellation = CancellationToken::new();
        let mut job = Box::pin(async {
            let _completion = HandshakeCompletion(&observer);
            drive_handshake(
                &mut client,
                plan.socks().unwrap(),
                false,
                None,
                SocksReplyContext {
                    deadline: admitted + Duration::from_secs(1),
                    admitted_at: admitted,
                    cancellation: &cancellation,
                    observer: &observer,
                },
                &mut report,
            )
            .await
        });
        assert!(
            std::future::poll_fn(|context| Poll::Ready(job.as_mut().poll(context).is_pending()))
                .await
        );
        drop(job);
        assert_eq!(
            *observer.0.lock().unwrap(),
            [AsyncSocksSessionEvent::HandshakeFinished]
        );
    }
}
