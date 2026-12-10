// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! Runtime-independent Reality and XHTTP transport state machines.

pub mod diag_observe;
pub mod downlink;
mod packet;
mod reality;

pub use packet::{
    AmbiguousPacketFailure, PACKET_ACK_HEADER_NAME, PacketAckCapability, PacketAckHeader,
    PacketAckScope, PacketAttempt, PacketAttemptOutcome, PacketDelivery, PacketDeliveryMode,
    PacketDrain, PacketInFlight, PacketInbox, PacketInboxError, PacketInboxLimits,
    PacketLimitsError, PacketParent, PacketProgress, PacketReady, PacketRetryCause,
    PacketRetryPolicy, PacketSendError, PacketTerminalFailure, PacketUpAccept,
    packet_payload_digest,
};
pub use reality::{
    AcceptedRealityConnection, AuthenticatedRealitySession, FallbackRealitySession,
    PhysicalRealityClientConnection, RealityClientConnectionError, RealityClientConnectionFactory,
    RealityClientConnectionLease, RealityRuntime,
};
