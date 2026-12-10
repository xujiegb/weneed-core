// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::net::SocketAddr;

use http::header::CACHE_CONTROL;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use weneed_transport_core::PacketInboxError;

use crate::xhttp_application_request::{ExtractedMetadata, XhttpApplicationRequestPlan};
use crate::xhttp_packet_up_server::PacketUpServerError;
use crate::xhttp_reliable_downlink_registry::{
    PacketUpAdmission, PacketUpDownlinkAckOutcome, RealityH2ReliableDownlinkRegistry,
    RealityH2ReliableDownlinkRegistryError,
};
use crate::xhttp_reliable_downlink_server::{
    RealityH2ReliableDownlinkServerError, clear_ack_evidence, write_ack_evidence,
};

/// Diagnostic fact from the exact registry admission error. This does not
/// change the existing HTTP rejection or imply a cause for older missing logs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketAdmissionRejection {
    pub observed_at: std::time::Instant,
    pub sequence: u64,
    pub payload_bytes: usize,
    pub payload_capacity: usize,
    pub session_sha256: [u8; 32],
    pub packet_error: Option<PacketUpServerError>,
    pub original_debug: Box<str>,
}
impl PacketAdmissionRejection {
    fn observed(
        error: &RealityH2ReliableDownlinkRegistryError,
        session: &str,
        sequence: u64,
        bytes: usize,
        capacity: usize,
    ) -> Self {
        let mut debug = format!("{error:?}");
        let mut end = debug.len().min(512);
        while !debug.is_char_boundary(end) {
            end -= 1;
        }
        debug.truncate(end);
        Self {
            observed_at: std::time::Instant::now(),
            sequence,
            payload_bytes: bytes,
            payload_capacity: capacity,
            session_sha256: crate::hooks::sha256_bytes(session.as_bytes()),
            packet_error: match error {
                RealityH2ReliableDownlinkRegistryError::PacketUp(error) => Some(*error),
                _ => None,
            },
            original_debug: debug.into_boxed_str(),
        }
    }
}
#[derive(Clone)]
pub struct XhttpPacketApplication {
    plan: XhttpApplicationRequestPlan,
    registry: RealityH2ReliableDownlinkRegistry,
    emit_exact_ack: bool,
}

impl XhttpPacketApplication {
    pub const fn new(
        plan: XhttpApplicationRequestPlan,
        registry: RealityH2ReliableDownlinkRegistry,
    ) -> Self {
        Self {
            plan,
            registry,
            emit_exact_ack: true,
        }
    }

    #[cfg(feature = "transport-xhttp")]
    #[must_use]
    pub fn without_uplink_ack(mut self) -> Self {
        self.emit_exact_ack = false;
        self
    }

    pub const fn plan(&self) -> &XhttpApplicationRequestPlan {
        &self.plan
    }

    pub const fn registry(&self) -> &RealityH2ReliableDownlinkRegistry {
        &self.registry
    }

    /// # Errors
    ///
    /// Returns `XhttpPacketApplicationError` if validation, state transition, or transport execution fails.
    pub async fn admit_packet_up(
        &self,
        metadata: ExtractedMetadata,
        payload: Vec<u8>,
        request_headers: &HeaderMap,
        response_headers: HeaderMap,
        peer: Option<SocketAddr>,
    ) -> Result<XhttpPacketApplicationResponse, XhttpPacketApplicationError> {
        self.admit_packet_up_with_wait(metadata, payload, request_headers, response_headers, None, peer)
            .await
    }

    /// # Errors
    ///
    /// Returns `XhttpPacketApplicationError` if validation, state transition, or transport execution fails.
    pub async fn admit_packet_up_h1(
        &self,
        metadata: ExtractedMetadata,
        payload: Vec<u8>,
        request_headers: &HeaderMap,
        response_headers: HeaderMap,
        context: crate::xhttp_h1_packet_backpressure::H1PacketAdmissionContext<'_>,
        peer: Option<SocketAddr>,
    ) -> Result<XhttpPacketApplicationResponse, XhttpPacketApplicationError> {
        self.admit_packet_up_with_wait(
            metadata,
            payload,
            request_headers,
            response_headers,
            Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H1(context)),
            peer,
        )
        .await
    }
    /// # Errors
    ///
    /// Returns `XhttpPacketApplicationError` if validation, state transition, or transport execution fails.
    pub async fn admit_packet_up_h2(
        &self,
        metadata: ExtractedMetadata,
        payload: Vec<u8>,
        request_headers: &HeaderMap,
        response_headers: HeaderMap,
        context: crate::xhttp_h2_packet_backpressure::H2PacketAdmissionContext<'_>,
        peer: Option<SocketAddr>,
    ) -> Result<XhttpPacketApplicationResponse, XhttpPacketApplicationError> {
        self.admit_packet_up_with_wait(
            metadata,
            payload,
            request_headers,
            response_headers,
            Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H2(context)),
            peer,
        )
        .await
    }
    async fn admit_packet_up_with_wait(
        &self,
        metadata: ExtractedMetadata,
        payload: Vec<u8>,
        request_headers: &HeaderMap,
        mut response_headers: HeaderMap,
        wait_for_capacity: Option<
            crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext<'_>,
        >,
        peer: Option<SocketAddr>,
    ) -> Result<XhttpPacketApplicationResponse, XhttpPacketApplicationError> {
        let Ok(sequence) = metadata.sequence.parse::<u64>() else {
            return Ok(XhttpPacketApplicationResponse::rejected(
                StatusCode::INTERNAL_SERVER_ERROR,
                response_headers,
            ));
        };
        let offered_bytes = payload.len();
        let offered_capacity = payload.capacity();
        let admitted = match wait_for_capacity {
            Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H1(context)) => {
                self.registry
                    .admit_packet_up_h1(
                        &metadata.session_id,
                        sequence,
                        payload,
                        request_headers,
                        context,
                        peer,
                    )
                    .await
            }
            Some(crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext::H2(context)) => {
                self.registry
                    .admit_packet_up_h2(
                        &metadata.session_id,
                        sequence,
                        payload,
                        request_headers,
                        context,
                        peer,
                    )
                    .await
            }
            None => {
                self.registry
                    .admit_packet_up_from(&metadata.session_id, sequence, payload, request_headers, peer)
                    .await
            }
        };
        let native = self.plan.is_native();
        let admission = match admitted {
            Ok(admission) => admission,
            Err(error) => {
                let mut response = XhttpPacketApplicationResponse::rejected(
                    packet_up_rejection_status(&error, native),
                    response_headers,
                );
                response.rejection = Some(PacketAdmissionRejection::observed(
                    &error,
                    &metadata.session_id,
                    sequence,
                    offered_bytes,
                    offered_capacity,
                ));
                return Ok(response);
            }
        };
        if native && admission.accepted() != weneed_transport_core::PacketUpAccept::New {
            return Ok(XhttpPacketApplicationResponse::rejected(
                StatusCode::CONFLICT,
                response_headers,
            ));
        }

        match admission.downlink_ack() {
            PacketUpDownlinkAckOutcome::Applied(offset) => {
                write_ack_evidence(&mut response_headers, Some(offset))?;
            }
            PacketUpDownlinkAckOutcome::Absent
            | PacketUpDownlinkAckOutcome::NoSession
            | PacketUpDownlinkAckOutcome::Malformed
            | PacketUpDownlinkAckOutcome::Rejected => {
                clear_ack_evidence(&mut response_headers);
            }
        }
        response_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if self.emit_exact_ack {
            let ack = HeaderValue::from_str(&metadata.sequence)
                .map_err(|_| XhttpPacketApplicationError::InvariantViolation)?;
            response_headers.insert(packet_ack_header(), ack);
        } else {
            response_headers.remove(packet_ack_header());
        }
        Ok(XhttpPacketApplicationResponse {
            rejection: None,
            status: StatusCode::OK,
            headers: response_headers,
            outcome: XhttpPacketApplicationOutcome::Admitted(admission),
        })
    }
}

pub struct XhttpPacketApplicationResponse {
    rejection: Option<PacketAdmissionRejection>,
    status: StatusCode,
    headers: HeaderMap,
    outcome: XhttpPacketApplicationOutcome,
}

impl XhttpPacketApplicationResponse {
    pub fn take_rejection(&mut self) -> Option<PacketAdmissionRejection> {
        self.rejection.take()
    }
    fn rejected(status: StatusCode, headers: HeaderMap) -> Self {
        Self {
            rejection: None,
            status,
            headers,
            outcome: XhttpPacketApplicationOutcome::Rejected,
        }
    }

    #[must_use]
    pub fn into_parts(self) -> (StatusCode, HeaderMap, XhttpPacketApplicationOutcome) {
        (self.status, self.headers, self.outcome)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhttpPacketApplicationOutcome {
    Admitted(PacketUpAdmission),
    Rejected,
}

#[derive(Debug)]
pub enum XhttpPacketApplicationError {
    Server(RealityH2ReliableDownlinkServerError),
    InvariantViolation,
}

impl fmt::Display for XhttpPacketApplicationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Server(error) => write!(formatter, "XHTTP response construction failed: {error}"),
            Self::InvariantViolation => {
                formatter.write_str("XHTTP packet application invariant was violated")
            }
        }
    }
}

impl Error for XhttpPacketApplicationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Server(error) => Some(error),
            Self::InvariantViolation => None,
        }
    }
}

impl From<RealityH2ReliableDownlinkServerError> for XhttpPacketApplicationError {
    fn from(error: RealityH2ReliableDownlinkServerError) -> Self {
        Self::Server(error)
    }
}

fn packet_up_rejection_status(
    error: &RealityH2ReliableDownlinkRegistryError,
    native: bool,
) -> StatusCode {
    match error {
        RealityH2ReliableDownlinkRegistryError::InvalidSessionId => StatusCode::BAD_REQUEST,
        RealityH2ReliableDownlinkRegistryError::ClientAuthForbidden => StatusCode::FORBIDDEN,
        RealityH2ReliableDownlinkRegistryError::SessionCapacityExceeded => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        RealityH2ReliableDownlinkRegistryError::PacketUp(PacketUpServerError::Inbox(
            PacketInboxError::PacketBudgetExceeded | PacketInboxError::ByteBudgetExceeded,
        )) if native => StatusCode::SERVICE_UNAVAILABLE,
        RealityH2ReliableDownlinkRegistryError::PacketUp(PacketUpServerError::Inbox(
            PacketInboxError::DuplicatePayloadConflict | PacketInboxError::SequenceExhausted,
        )) if native => StatusCode::CONFLICT,
        RealityH2ReliableDownlinkRegistryError::PacketUp(PacketUpServerError::Inbox(
            PacketInboxError::PayloadTooLarge { .. },
        )) => StatusCode::PAYLOAD_TOO_LARGE,
        RealityH2ReliableDownlinkRegistryError::ApplicationConflict
        | RealityH2ReliableDownlinkRegistryError::UploadSourceConflict
        | RealityH2ReliableDownlinkRegistryError::DuplicateStreamUp => StatusCode::CONFLICT,
        RealityH2ReliableDownlinkRegistryError::NoTokioRuntime
        | RealityH2ReliableDownlinkRegistryError::ApplicationPolicy(_)
        | RealityH2ReliableDownlinkRegistryError::SessionNotFound
        | RealityH2ReliableDownlinkRegistryError::ApplicationNotReady
        | RealityH2ReliableDownlinkRegistryError::ApplicationAlreadyTaken
        | RealityH2ReliableDownlinkRegistryError::ApplicationClosed
        | RealityH2ReliableDownlinkRegistryError::PacketUp(_)
        | RealityH2ReliableDownlinkRegistryError::Server(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

#[must_use]
pub fn packet_ack_header() -> HeaderName {
    HeaderName::from_static("x-xhttp-packet-ack")
}
