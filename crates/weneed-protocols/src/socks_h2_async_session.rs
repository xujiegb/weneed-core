// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! H2-specific SOCKS reports and static adapters to the shared frontend.

use std::io;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use tokio::net::TcpStream;
use weneed_socks_wire::SocksReplyCode;

use crate::native_socks_relay::{SocksServeContext, serve_packet_ready, serve_stream_ready};
use crate::native_socks_transport::{
    CaptureNativeWrite, ExactAckObservation, NativeFrontendReport, NativeSocksRead,
    NativeSocksWrite, NativeStreamingWrite, NativeUploadReady, PacketRelayReport,
    StreamingRelayReport, UploadEndObservation,
};
use crate::socks_async_session::{
    AsyncSocksSessionCounters, AsyncSocksSessionError, AsyncSocksSessionEvent,
    AsyncSocksSessionObserver,
};
use crate::vless_xhttp_client::h2_asynchronous::{
    UploadReadyVlessXhttpH2AsyncSession, VlessXhttpH2AsyncPacketCounters,
    VlessXhttpH2AsyncPacketWriteHalf, VlessXhttpH2AsyncReadHalf, VlessXhttpH2AsyncStreamCounters,
    VlessXhttpH2AsyncStreamingWriteHalf,
};
use crate::{SocksRelayDirection, SocksSessionError, VlessPayloadProgress};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncH2SocksSessionTermination {
    Blocked,
    AddressRejected,
    /// Packet-up retains its full logical-session close on first direction EOF.
    PacketClosed {
        direction: SocksRelayDirection,
    },
    /// Both local directions ended and the writer's upload-end operation returned.
    StreamingDirectionsClosed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsyncH2SocksUploadEnd {
    /// Successful return from the original upload marker enqueue operation.
    MarkerAccepted { after_admission: Duration },
    /// Reserved for an adapter that actually observes `END_STREAM` submission.
    EndStreamSubmitted { after_admission: Duration },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AsyncH2SocksSessionTimings {
    pub method_reply: Option<Duration>,
    pub password_reply: Option<Duration>,
    pub handshake_finished: Option<Duration>,
    pub upload_ready: Option<Duration>,
    pub connect_reply: Option<Duration>,
    /// Native writer's first application submission observation, when present.
    pub first_upload_submitted: Option<Duration>,
    /// First successful write return under this mode's delivery contract.
    pub first_upload: Option<Duration>,
    /// Packet-only exact ACK backed write return; streaming leaves this absent.
    pub first_upload_exact_acked: Option<Duration>,
    pub first_download: Option<Duration>,
    pub upload_eof: Option<Duration>,
    pub downlink_eof: Option<Duration>,
    pub cancellation_observed: Option<Duration>,
    pub relay_finished: Option<Duration>,
    pub close_finished: Option<Duration>,
    pub close_duration: Option<Duration>,
    pub session_finished: Duration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsyncH2SocksSessionReport {
    pub protocol_session_id: Option<String>,
    pub protocol_session_id_omitted: bool,
    /// Packet progress only; streaming queue acceptance does not create ACK progress.
    pub payload_progress: Option<VlessPayloadProgress>,
    /// None means no Packet observation applies, rather than a zero ACK latency.
    pub exact_ack_observed: Option<bool>,
    pub result: Result<AsyncH2SocksSessionTermination, AsyncSocksSessionError>,
    pub timings: AsyncH2SocksSessionTimings,
    pub counters: AsyncSocksSessionCounters,
    pub connect_reply: Option<SocksReplyCode>,
    pub close_error: Option<io::ErrorKind>,
    pub packet: Option<VlessXhttpH2AsyncPacketCounters>,
    /// App/queue handoffs, not proof of target consumption or wire `END_STREAM`.
    pub streaming: Option<VlessXhttpH2AsyncStreamCounters>,
    pub upload_end: Option<AsyncH2SocksUploadEnd>,
}

impl NativeFrontendReport for AsyncH2SocksSessionReport {
    type End = AsyncH2SocksSessionTermination;
    fn new_report() -> Self {
        Self {
            protocol_session_id: None,
            protocol_session_id_omitted: false,
            payload_progress: None,
            exact_ack_observed: None,
            result: Err(SocksSessionError::RelayAborted.into()),
            timings: AsyncH2SocksSessionTimings::default(),
            counters: AsyncSocksSessionCounters::default(),
            connect_reply: None,
            close_error: None,
            packet: None,
            streaming: None,
            upload_end: None,
        }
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
            AsyncSocksSessionEvent::PasswordReplyCommitted => self.timings.password_reply = elapsed,
            AsyncSocksSessionEvent::HandshakeFinished => self.timings.handshake_finished = elapsed,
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
            AsyncSocksSessionEvent::FirstApplicationCommitted(SocksRelayDirection::Downlink) => {
                self.timings.first_download = elapsed;
            }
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
    fn normal_packet_close(end: &Self::End) -> bool {
        matches!(end, Self::End::PacketClosed { .. })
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
            .map(|at| at.saturating_duration_since(admitted_at));
        self.timings.first_upload_exact_acked = self
            .counters
            .uplink
            .first_exact_acked
            .map(|at| at.saturating_duration_since(admitted_at));
        self.timings.first_download = self
            .counters
            .downlink
            .first_committed
            .map(|at| at.saturating_duration_since(admitted_at));
    }
}

impl NativeSocksRead for VlessXhttpH2AsyncReadHalf {
    async fn read<'a>(&'a mut self, output: &'a mut [u8]) -> io::Result<usize> {
        self.read(output).await
    }
}
impl NativeSocksWrite for VlessXhttpH2AsyncPacketWriteHalf {
    #[cfg(test)]
    fn test_response_receipts(&self) -> Vec<crate::xhttp_h2_parent::H2RequestJoinReceipt> {
        VlessXhttpH2AsyncPacketWriteHalf::test_response_receipts(self)
    }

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
        self.close_session_immediately().await
    }
    async fn close_session_after_relay(&mut self, normal_packet_close: bool) -> io::Result<()> {
        if normal_packet_close { self.close_write().await } else { self.close_session_immediately().await }
    }
    fn abort_session(&self) {
        self.abort();
    }
}
impl NativeSocksWrite for VlessXhttpH2AsyncStreamingWriteHalf {
    #[cfg(test)]
    fn test_response_receipts(&self) -> Vec<crate::xhttp_h2_parent::H2RequestJoinReceipt> {
        VlessXhttpH2AsyncStreamingWriteHalf::test_response_receipts(self)
    }

    fn session_id(&self) -> Option<&str> {
        self.session_id()
    }
    async fn write<'a>(&'a mut self, input: &'a [u8]) -> io::Result<usize> {
        self.write(input).await
    }
    fn exact_ack_observation(&self) -> ExactAckObservation {
        ExactAckObservation::NotApplicable
    }
    async fn close_session(&mut self) -> io::Result<()> {
        self.close_session().await
    }
    fn abort_session(&self) {
        self.abort();
    }
}
impl NativeStreamingWrite for VlessXhttpH2AsyncStreamingWriteHalf {
    type EndObservation = UploadEndObservation;
    async fn finish_upload(&mut self) -> io::Result<UploadEndObservation> {
        self.close_write().await?;
        Ok(UploadEndObservation::MarkerAccepted { at: Instant::now() })
    }
}
impl CaptureNativeWrite<VlessXhttpH2AsyncPacketWriteHalf> for AsyncH2SocksSessionReport {
    fn capture_write(
        &mut self,
        writer: &VlessXhttpH2AsyncPacketWriteHalf,
        admitted_at: Instant,
    ) -> Option<Instant> {
        self.packet = Some(writer.packet_counters());
        let progress = writer.progress();
        self.exact_ack_observed = Some(progress.acknowledged() != 0);
        self.payload_progress = Some(progress);
        let submitted = writer.first_payload_submitted_at();
        if let Some(at) = submitted {
            self.timings.first_upload_submitted = Some(at.saturating_duration_since(admitted_at));
        }
        submitted
    }
}
impl CaptureNativeWrite<VlessXhttpH2AsyncStreamingWriteHalf> for AsyncH2SocksSessionReport {
    fn capture_write(
        &mut self,
        writer: &VlessXhttpH2AsyncStreamingWriteHalf,
        admitted_at: Instant,
    ) -> Option<Instant> {
        self.streaming = Some(writer.counters());
        let submitted = writer.first_payload_submitted_at();
        if let Some(at) = submitted {
            self.timings.first_upload_submitted = Some(at.saturating_duration_since(admitted_at));
        }
        submitted
    }
}
impl PacketRelayReport<VlessXhttpH2AsyncPacketWriteHalf> for AsyncH2SocksSessionReport {
    fn packet_closed(direction: SocksRelayDirection) -> Self::End {
        Self::End::PacketClosed { direction }
    }
}
impl StreamingRelayReport<VlessXhttpH2AsyncStreamingWriteHalf> for AsyncH2SocksSessionReport {
    fn upload_eof(&mut self, at: Instant, admitted_at: Instant) {
        self.timings.upload_eof = Some(at.saturating_duration_since(admitted_at));
    }
    fn upload_finished(&mut self, observation: UploadEndObservation, admitted_at: Instant) {
        self.upload_end = Some(match observation {
            UploadEndObservation::MarkerAccepted { at } => AsyncH2SocksUploadEnd::MarkerAccepted {
                after_admission: at.saturating_duration_since(admitted_at),
            },
            UploadEndObservation::EndStreamSubmitted { at } => {
                AsyncH2SocksUploadEnd::EndStreamSubmitted {
                    after_admission: at.saturating_duration_since(admitted_at),
                }
            }
        });
    }
    fn streaming_closed() -> Self::End {
        Self::End::StreamingDirectionsClosed
    }
}

impl NativeUploadReady for UploadReadyVlessXhttpH2AsyncSession {
    type Report = AsyncH2SocksSessionReport;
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
    ) -> Result<AsyncH2SocksSessionTermination, SocksSessionError> {
        let serve_ctx = SocksServeContext {
            reply_version,
            skip_connect_reply: false,
            deadline,
            admitted_at,
            cancellation,
            observer: observer.as_dyn_observer(),
            policy: None,
        };
        match self {
            Self::Packet { reader, writer } => {
                serve_packet_ready(&mut client, reader, writer, initial_payload, serve_ctx, report)
                    .await
            }
            Self::Streaming { reader, writer } => {
                serve_stream_ready(&mut client, reader, writer, initial_payload, serve_ctx, report)
                    .await
            }
        }
    }
}
