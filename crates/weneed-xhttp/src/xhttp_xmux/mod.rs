// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use weneed_config_adapter::{Int32Range, Presence, XmuxPlan};
use weneed_transport_core::{PacketAckCapability, PacketDelivery, PacketParent};

use crate::xhttp_h1_client::{H1PacketConnector, H1PacketParentLease, H1PacketParentPool};
use crate::xhttp_h2_parent::{
    H2RequestCancellation, RealityH2PacketParentLease, RealityH2PacketParentPool,
};
#[cfg(feature = "experimental-h3")]
use crate::xhttp_h3_client::{H3PacketParentLease, H3SharedPool};
use crate::xhttp_packet_request::{
    PacketParentPool, PacketPreflightFailure, PacketRequestBuildError, PacketRequestRandom,
    PacketRequestRandomError, PacketRequestTemplate,
};
use crate::xhttp_packet_session::{
    PacketAckPeerGeneration, PacketUpOperation, PacketUpSession, PacketUpSessionError,
    PacketUpSessionStatus,
};
use crate::xhttp_packet_up::PacketDriveError;
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
use crate::xhttp_request_cancellation::XhttpRequestCancellation;

const DEFAULT_MIN_CONCURRENCY: i32 = 32;
const DEFAULT_MAX_CONCURRENCY: i32 = 64;
const DEFAULT_MAX_CONNECTIONS: i32 = 3;
const DEFAULT_MIN_REQUESTS: i32 = 600;
const DEFAULT_MAX_REQUESTS: i32 = 900;
const DEFAULT_MIN_REUSABLE_SECS: i32 = 1800;
const DEFAULT_MAX_REUSABLE_SECS: i32 = 3000;
const UNLIMITED_REQUESTS: i64 = -1;
const ACK_SLOW_PROBE_CONCURRENCY: usize = 4;
const ACK_SLOW_PROBE_START_INTERVAL: Duration = Duration::from_millis(250);
const ACK_WORKER_CAPACITY: usize = 1024;


mod policy_and_budget;
mod client_state;
mod manager;
mod session_and_pools;

#[cfg(test)]
use policy_and_budget::SampleRange;

pub use policy_and_budget::{H2XmuxAckWorkerBudget, H2XmuxAckWorkerPermit, H2XmuxAckSlowProbeLimiter, H2XmuxAckSlowProbeTicket, H2XmuxAckSlowProbePermit, XmuxRandom, XmuxClock, SystemXmuxClock, H2XmuxError, H2XmuxOperationError, H2XmuxPolicy, H2XmuxClientStatus, H2XmuxManagerStatus};
pub use client_state::H2XmuxContinuationOwner;
pub use manager::{H2XmuxNumericReport, H2XmuxManager};
pub use session_and_pools::{H2XmuxPacketUpSession, H2XmuxPacketUpOperation, H2XmuxRequestLease, H2XmuxPoolHandle};
#[cfg(any(
feature = "experimental-h1-async-client",
feature = "experimental-h2-async"
))]
pub use session_and_pools::H2XmuxAsyncOperationGuard;

#[cfg(test)]
#[path = "../unit_tests/inline/xhttp_xmux_tests.rs"]
mod tests;
