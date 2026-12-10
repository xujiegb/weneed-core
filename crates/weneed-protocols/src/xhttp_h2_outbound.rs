// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native XHTTP request streams over scoped HTTP/2 connections.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as SyncMutex, Weak};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::SendStream;
use h2::client::{ResponseFuture, SendRequest};
use http::{HeaderValue, Request, StatusCode, Version, header::ACCEPT_ENCODING};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::{Mutex, watch};
use weneed_config_adapter::{
    NativeXhttpDownloadPlan, NativeXmuxCapacity, NativeXmuxPlan, StreamSecurityPlan, XhttpMode,
};

use crate::connection_budget::{ConnectionBudget, ConnectionPermit};
use crate::h2_peer_settings::FirstServerSettingsIo;
use crate::vless_raw_io::RawIo;
use crate::vless_raw_native::VlessRawPrepareError;
use crate::vless_raw_state::{
    VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
use crate::vless_xhttp_client::{
    materialize_stream_template_with_version, resolve_fetch_headers, sample_native_xmux,
};
use crate::xhttp_packet_request::{
    PacketHttpEndpoint, PacketHttpScheme, SystemPacketRequestRandom, XhttpStreamRequestKind,
    XhttpStreamRequestTemplate,
};
use crate::{CancellationToken, PathLease, ResolverScope};
pub use crate::xhttp_tcp_tasks::XhttpTcpTasks as DriverRegistry;

const IDLE_GRACE: Duration = Duration::from_secs(2);

#[path = "xhttp_h2_streaming_outbound.rs"]
mod streaming;
pub use streaming::{StreamingIo, UploadPlan, uses_native_upload};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SlotKind {
    Fixed,
    Packet,
}

type DialPacket = Arc<
    dyn Fn(Instant) -> Pin<Box<dyn Future<Output = Result<Reservation, VlessRawFailure>> + Send>>
        + Send
        + Sync,
>;

#[derive(Clone)]
pub struct PacketRedial {
    dial: DialPacket,
    registry: Weak<DriverRegistry>,
}

impl PacketRedial {
    pub fn new(registry: &Arc<DriverRegistry>, dial: DialPacket) -> Self {
        Self { dial, registry: Arc::downgrade(registry) }
    }
}

pub enum NegotiatedTcp {
    Http1(Box<RawIo>),
    Http2 {
        upload: Reservation,
        download: Option<Reservation>,
    },
}

pub fn has_download(stream: &weneed_config_adapter::StreamPlan) -> bool {
    stream.xhttp_download().is_some_and(|leg| {
        leg.transport
            .native()
            .and_then(|plan| plan.xmux_for(weneed_config_adapter::XhttpHttpVersion::H2))
            .is_some()
    })
}

pub struct DownloadPlan {
    template: XhttpStreamRequestTemplate,
    pub pool: ParentPool,
}

pub struct ParentPool {
    security: Security,
    xmux: NativeXmuxPlan,
    max_header_list_size: u32,
    keep_alive: Option<Duration>,
    budget: Option<Arc<ConnectionBudget>>,
    scale_up: usize,
    max_streams: usize,
    parents: Mutex<Vec<Weak<Parent>>>,
}

pub struct Dial<'a> {
    pub server: SocketAddr,
    pub scope: Option<ResolverScope>,
    pub deadline: Instant,
    pub cancel: &'a CancellationToken,
}

pub type ConnectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<RawIo, VlessRawFailure>> + Send + 'a>>;

impl DownloadPlan {
    /// Prepares a native HTTP/2 XHTTP download plan from `leg`.
    ///
    /// # Errors
    /// Returns a prepare error if security, mode, headers, template, or XMUX limits are invalid.
    pub fn prepare(leg: &NativeXhttpDownloadPlan) -> Result<Self, VlessRawPrepareError> {
        let invalid = VlessRawPrepareError::Configuration;
        let security = Security::prepare(&leg.security)?;
        let settings = &leg.transport;
        let kind = match settings.mode() {
            XhttpMode::StreamUp => XhttpStreamRequestKind::StreamDown,
            XhttpMode::PacketUp => XhttpStreamRequestKind::PacketDown,
            _ => return Err(invalid("unexpected H2 download mode")),
        };
        Ok(Self {
            template: prepare_template(settings, security, kind)?,
            pool: ParentPool::prepare(settings, security)?,
        })
    }

    /// Opens an HTTP/2 XHTTP download stream on a reserved parent slot for `session`.
    ///
    /// # Errors
    /// Returns a failure if request materialization, header-budget validation, submission,
    /// cancellation, or the establishment deadline fails.
    pub async fn open(
        &self,
        reservation: Reservation,
        session: &str,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<DownloadIo, VlessRawFailure> {
        open_download(&self.template, reservation, session, deadline, cancel).await
    }
}

async fn open_download(
    template: &XhttpStreamRequestTemplate,
    mut reservation: Reservation,
    session: &str,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<DownloadIo, VlessRawFailure> {
    let request = materialize(template, session)?;
    if let Some(configured) = template.header_limits()
        && !crate::xhttp_h2_parent::request_fits_header_budget(
            &request, configured, reservation.peer_header_limit(),
        )
    {
        return Err(failure(Kind::Io(io::ErrorKind::InvalidInput)));
    }
    let (response, _) = reservation.submit(request, true, deadline, cancel).await?;
    Ok(DownloadIo {
        reader: ResponseReader::new(response),
        _slot: reservation,
    })
}

#[derive(Clone, Copy)]
enum Security {
    Plain,
    Tls,
    Reality,
}

impl Security {
    fn prepare(security: &StreamSecurityPlan) -> Result<Self, VlessRawPrepareError> {
        match security {
            StreamSecurityPlan::None => Ok(Self::Plain),
            StreamSecurityPlan::Tls(_) => Ok(Self::Tls),
            StreamSecurityPlan::Reality(weneed_config_adapter::RealityPlan::Client(_)) => {
                Ok(Self::Reality)
            }
            StreamSecurityPlan::Reality(_) => Err(VlessRawPrepareError::Unsupported(
                "H2 outbound transport security",
            )),
        }
    }

    fn scheme(self) -> PacketHttpScheme {
        match self {
            Self::Plain => PacketHttpScheme::Http,
            Self::Tls | Self::Reality => PacketHttpScheme::Https,
        }
    }

    fn accepts_alpn(self, alpn: Option<&[u8]>) -> bool {
        match self {
            Self::Plain => alpn.is_none(),
            Self::Tls => alpn == Some(b"h2"),
            // Spec L1589: REALITY mirrors target ALPN; never reject post-auth ALPN mismatch.
            Self::Reality => true,
        }
    }
}

fn prepare_template(
    settings: &weneed_config_adapter::XhttpPlan,
    security: Security,
    kind: XhttpStreamRequestKind,
) -> Result<XhttpStreamRequestTemplate, VlessRawPrepareError> {
    let invalid = VlessRawPrepareError::Configuration;
    let endpoint = PacketHttpEndpoint::new(security.scheme(), settings.host())
        .map_err(|_| invalid("invalid H2 XHTTP authority"))?;
    let headers =
        resolve_fetch_headers(settings).map_err(|_| invalid("invalid H2 XHTTP headers"))?;
    XhttpStreamRequestTemplate::from_xhttp(settings, kind, endpoint, headers)
        .map_err(|_| invalid("invalid H2 XHTTP request"))
}

fn materialize(
    template: &XhttpStreamRequestTemplate,
    session: &str,
) -> Result<Request<()>, VlessRawFailure> {
    let mut request = materialize_stream_template_with_version(
        template,
        session,
        &mut SystemPacketRequestRandom::new(),
        Version::HTTP_2,
    )
    .map_err(|error| VlessRawFailure::io(Phase::Connect, &io::Error::other(error)))?;
    request
        .headers_mut()
        .entry(ACCEPT_ENCODING)
        .or_insert(HeaderValue::from_static("identity"));
    Ok(request)
}

impl ParentPool {
    fn prepare(
        settings: &weneed_config_adapter::XhttpPlan,
        security: Security,
    ) -> Result<Self, VlessRawPrepareError> {
        let invalid = VlessRawPrepareError::Configuration;
        let Some(xmux) = settings
            .native()
            .and_then(|plan| plan.xmux_for(weneed_config_adapter::XhttpHttpVersion::H2))
        else {
            return Err(invalid("native H2 requires an XMUX plan"));
        };
        let NativeXmuxCapacity::Multiplexed {
            max_connections,
            max_streams_per_connection,
        } = xmux.capacity
        else {
            return Err(invalid("H2 requires a connection limit"));
        };
        let sample = |range| {
            sample_native_xmux(range)
                .map_err(|_| invalid("cannot sample H2 download XMUX capacity"))
        };
        let max_header_list_size = settings
            .outbound_header_limits()
            .map_or(16 * 1024, |limits| limits.protocol);
        let keep_alive = (xmux.keep_alive_secs > 0)
            .then(|| Duration::from_secs(u64::from(xmux.keep_alive_secs)));
        Ok(Self {
            security,
            xmux,
            max_header_list_size,
            keep_alive,
            budget: ConnectionBudget::bounded(sample(max_connections)?),
            scale_up: sample(xmux.scale_up_streams)? as usize,
            max_streams: max_streams_per_connection as usize,
            parents: Mutex::new(Vec::new()),
        })
    }

    /// Reserves one HTTP/2 stream slot from a reusable or newly dialed parent connection.
    ///
    /// # Errors
    /// Returns a failure if pool admission, dialing, handshake, cancellation, or the deadline fails.
    pub async fn reserve(
        &self,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        slot: SlotKind,
        connect: impl Future<Output = Result<RawIo, VlessRawFailure>>,
    ) -> Result<Reservation, VlessRawFailure> {
        self.reserve_request(registry, dial, slot, false, connect)
            .await
    }

    /// Negotiates ALPN over TCP and returns either a raw HTTP/1.1 connection or reserved HTTP/2 slots.
    ///
    /// # Errors
    /// Returns a failure if pool admission, dialing, ALPN validation, H2 handshake, cancellation,
    /// or the deadline fails.
    pub async fn negotiate<'a>(
        &self,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        split: bool,
        upload_kind: SlotKind,
        mut connect: impl FnMut() -> ConnectFuture<'a>,
    ) -> Result<NegotiatedTcp, VlessRawFailure> {
        guard_reservation(registry, dial, async {
            let mut parents = self.parents.lock().await;
            parents.retain(|parent| parent.strong_count() != 0);
            let shared = split
                .then(|| Self::reusable(&parents, dial, &[upload_kind, SlotKind::Fixed], None))
                .flatten();
            let reusable = shared
                .clone()
                .or_else(|| Self::reusable(&parents, dial, &[upload_kind], None));
            let prefer_new = reusable
                .as_ref()
                .is_none_or(|parent| !self.below_watermark(parent));
            let physical = if prefer_new {
                self.try_physical()
            } else {
                PhysicalSlot::Exhausted
            };
            let parent = if let PhysicalSlot::Admitted(physical) = physical {
                match connect().await {
                    Ok(io) => match (self.security, io.negotiated_alpn()) {
                        (Security::Reality, _) | (_, Some(b"h2")) => {
                            let parent = self.start(io, physical, registry, dial).await?;
                            parents.push(Arc::downgrade(&parent));
                            parent
                        }
                        (_, None | Some(b"http/1.1")) => {
                            return Ok(NegotiatedTcp::Http1(Box::new(io)));
                        }
                        _ => return Err(failure(Kind::ProtocolVersion)),
                    },
                    Err(error)
                        if error.kind
                            == Kind::Platform(crate::PlatformNetworkError::OutboundSocketLimit) =>
                    {
                        reusable.ok_or(error)?
                    }
                    Err(error) => return Err(error),
                }
            } else {
                reusable.ok_or_else(|| failure(Kind::Io(io::ErrorKind::WouldBlock)))?
            };
            if split {
                let (upload, download) = self
                    .complete_pair(
                        &mut parents,
                        registry,
                        dial,
                        upload_kind,
                        PairCandidates {
                            primary: parent,
                            shared,
                        },
                        connect(),
                    )
                    .await?;
                Ok(NegotiatedTcp::Http2 {
                    upload,
                    download: Some(download),
                })
            } else {
                let [upload] = parent.reserve([upload_kind])?;
                Ok(NegotiatedTcp::Http2 {
                    upload,
                    download: None,
                })
            }
        })
        .await
    }

    /// Reserves a replacement packet-up HTTP/2 slot on an existing or newly dialed parent.
    ///
    /// # Errors
    /// Returns a failure if waiting for connection capacity, dialing, H2 handshake, cancellation,
    /// or the deadline fails.
    pub async fn rotate_packet(
        &self,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        connect: impl Future<Output = Result<RawIo, VlessRawFailure>>,
    ) -> Result<Reservation, VlessRawFailure> {
        self.reserve_request(registry, dial, SlotKind::Packet, true, connect)
            .await
    }

    async fn reserve_request(
        &self,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        slot: SlotKind,
        wait_for_connection: bool,
        connect: impl Future<Output = Result<RawIo, VlessRawFailure>>,
    ) -> Result<Reservation, VlessRawFailure> {
        guard_reservation(registry, dial, async {
            let mut parents = self.parents.lock().await;
            parents.retain(|parent| parent.strong_count() != 0);
            let reusable = Self::reusable(&parents, dial, &[slot], None);
            let parent = self
                .select_parent(
                    &mut parents,
                    registry,
                    dial,
                    reusable,
                    wait_for_connection,
                    connect,
                )
                .await?;
            let [slot] = parent.reserve([slot])?;
            Ok(slot)
        })
        .await
    }

    /// Reserves paired upload and download HTTP/2 slots across one or two pooled parents.
    ///
    /// # Errors
    /// Returns a failure if pool admission, dialing, H2 handshake, cancellation, or the deadline fails.
    pub async fn reserve_pair<'a>(
        &self,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        upload_slot: SlotKind,
        mut connect: impl FnMut() -> ConnectFuture<'a>,
    ) -> Result<(Reservation, Reservation), VlessRawFailure> {
        guard_reservation(registry, dial, async {
            let mut parents = self.parents.lock().await;
            parents.retain(|parent| parent.strong_count() != 0);
            let slots = [upload_slot, SlotKind::Fixed];
            let shared = Self::reusable(&parents, dial, &slots, None);
            let reusable = shared
                .clone()
                .or_else(|| Self::reusable(&parents, dial, &[upload_slot], None));
            let parent = self
                .select_parent(&mut parents, registry, dial, reusable, false, connect())
                .await?;
            self.complete_pair(
                &mut parents,
                registry,
                dial,
                upload_slot,
                PairCandidates {
                    primary: parent,
                    shared,
                },
                connect(),
            )
            .await
        })
        .await
    }

    async fn complete_pair(
        &self,
        parents: &mut Vec<Weak<Parent>>,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        upload_slot: SlotKind,
        candidates: PairCandidates,
        connect: ConnectFuture<'_>,
    ) -> Result<(Reservation, Reservation), VlessRawFailure> {
        let PairCandidates {
            primary: parent,
            shared,
        } = candidates;
        let slots = [upload_slot, SlotKind::Fixed];
        if let Ok([upload, download]) = parent.reserve(slots) {
            return Ok((upload, download));
        }
        if let Some(shared) = shared
            && !Arc::ptr_eq(&shared, &parent)
            && let Ok([upload, download]) = shared.reserve(slots)
        {
            return Ok((upload, download));
        }
        let [upload] = parent.reserve([upload_slot])?;
        let reusable = Self::reusable(parents, dial, &[SlotKind::Fixed], Some(&parent));
        let secondary = self
            .select_parent(parents, registry, dial, reusable, false, connect)
            .await?;
        let [download] = secondary.reserve([SlotKind::Fixed])?;
        Ok((upload, download))
    }

    fn reusable(
        parents: &[Weak<Parent>],
        dial: &Dial<'_>,
        slots: &[SlotKind],
        exclude: Option<&Arc<Parent>>,
    ) -> Option<Arc<Parent>> {
        parents
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|parent| {
                exclude.is_none_or(|exclude| !Arc::ptr_eq(parent, exclude))
                    && parent.server == dial.server
                    && parent.scope == dial.scope
                    && parent.available(slots)
            })
            .min_by_key(|parent| parent.active.borrow().flows)
    }

    async fn select_parent(
        &self,
        parents: &mut Vec<Weak<Parent>>,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
        reusable: Option<Arc<Parent>>,
        wait_for_connection: bool,
        connect: impl Future<Output = Result<RawIo, VlessRawFailure>>,
    ) -> Result<Arc<Parent>, VlessRawFailure> {
        let prefer_new = reusable
            .as_ref()
            .is_none_or(|parent| !self.below_watermark(parent));
        let physical = if prefer_new {
            if wait_for_connection
                && reusable.is_none()
                && let Some(budget) = &self.budget
            {
                PhysicalSlot::Admitted(Some(budget.wait_reserve().await))
            } else {
                self.try_physical()
            }
        } else {
            PhysicalSlot::Exhausted
        };
        if let PhysicalSlot::Admitted(physical) = physical {
            let io = match connect.await {
                Err(error)
                    if error.kind
                        == Kind::Platform(crate::PlatformNetworkError::OutboundSocketLimit) =>
                {
                    return reusable.ok_or(error);
                }
                result => result?,
            };
            let parent = self.start(io, physical, registry, dial).await?;
            parents.push(Arc::downgrade(&parent));
            Ok(parent)
        } else {
            reusable.ok_or_else(|| failure(Kind::Io(io::ErrorKind::WouldBlock)))
        }
    }

    fn below_watermark(&self, parent: &Parent) -> bool {
        self.scale_up == 0 || parent.active.borrow().flows < self.scale_up
    }

    fn try_physical(&self) -> PhysicalSlot {
        match &self.budget {
            None => PhysicalSlot::Admitted(None),
            Some(budget) => budget
                .reserve()
                .map_or(PhysicalSlot::Exhausted, |permit| {
                    PhysicalSlot::Admitted(Some(permit))
                }),
        }
    }

    async fn start(
        &self,
        io: RawIo,
        physical: Option<ConnectionPermit>,
        registry: &DriverRegistry,
        dial: &Dial<'_>,
    ) -> Result<Arc<Parent>, VlessRawFailure> {
        if !self.security.accepts_alpn(io.negotiated_alpn()) {
            return Err(failure(Kind::ProtocolVersion));
        }
        let path = io.network_lease().cloned();
        let tls_guard = io.effective_tls_session_guard();
        let (io, activity) = crate::grpc_activity::H2ActivityIo::new(
            io,
            crate::grpc_activity::H2ReadRole::Client,
        );
        let (io, settings) = FirstServerSettingsIo::new(io);
        let (sender, mut driver) = h2::client::Builder::new()
            .max_header_list_size(self.max_header_list_size)
            .enable_push(false)
            .handshake(io)
            .await
            .map_err(h2_failure)?;
        tokio::select! {
            settings = settings => settings.map_err(|_| failure(Kind::ProtocolVersion))?,
            _ = &mut driver => return Err(failure(Kind::Io(io::ErrorKind::UnexpectedEof))),
        }
        let mut keepalive = self
            .keep_alive
            .map(|interval| {
                let ping = driver
                    .ping_pong()
                    .ok_or_else(|| failure(Kind::Internal))?;
                crate::grpc_activity::H2Keepalive::new(
                    ping,
                    activity,
                    Some(interval),
                    interval.max(Duration::from_secs(15)),
                )
                .map_err(|_| failure(Kind::Internal))
            })
            .transpose()?;
        let sample = |range| sample_native_xmux(range).map_err(|_| failure(Kind::Internal));
        let uses = sample(self.xmux.max_reuse_times)?;
        let requests = sample(self.xmux.max_requests)?;
        let seconds = sample(self.xmux.max_reusable_secs)?;
        let reusable_until = if seconds == 0 {
            None
        } else {
            Some(
                Instant::now()
                    .checked_add(Duration::from_secs(u64::from(seconds)))
                    .ok_or_else(|| failure(Kind::Internal))?,
            )
        };
        let parent = Arc::new(Parent {
            sender,
            path,
            tls_guard,
            server: dial.server,
            scope: dial.scope,
            max_streams: self.max_streams,
            active: watch::Sender::new(Active::default()),
            alive: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            limits: SyncMutex::new(Limits {
                uses: (uses != 0).then_some(uses),
                requests: (requests != 0).then_some(requests),
                reusable_until,
            }),
        });
        let guard = ParentDriver(Arc::clone(&parent));
        let stop = registry.stop().clone();
        registry.launch(async move {
            let _physical = physical;
            tokio::pin!(driver);
            loop {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => break,
                    () = wait_for_path(guard.0.path.as_ref()) => break,
                    () = guard.0.wait_idle() => break,
                    _ = &mut driver => break,
                    event = std::future::poll_fn(|cx| match keepalive.as_mut() {
                        Some(ka) => ka.poll_event(cx, true),
                        None => Poll::Pending,
                    }), if keepalive.is_some() => {
                        if event.is_err() {
                            break;
                        }
                    }
                }
            }
            drop(guard);
        })?;
        Ok(parent)
    }
}

async fn guard_reservation<T>(
    registry: &DriverRegistry,
    dial: &Dial<'_>,
    operation: impl Future<Output = Result<T, VlessRawFailure>>,
) -> Result<T, VlessRawFailure> {
    tokio::select! {
        biased;
        () = registry.stop().cancelled() => Err(failure(Kind::Cancelled)),
        () = dial.cancel.cancelled() => Err(failure(Kind::Cancelled)),
        () = tokio::time::sleep_until(dial.deadline.into()) => Err(failure(Kind::Deadline)),
        result = operation => result,
    }
}

struct Limits {
    uses: Option<u32>,
    requests: Option<u32>,
    reusable_until: Option<Instant>,
}

impl Limits {
    fn expired(&self) -> bool {
        self.reusable_until
            .is_some_and(|expiry| Instant::now() >= expiry)
    }

    fn available(&self, slots: usize) -> bool {
        self.uses != Some(0)
            && self
                .requests
                .is_none_or(|remaining| remaining as usize >= slots)
            && !self.expired()
    }
}

struct PairCandidates {
    primary: Arc<Parent>,
    shared: Option<Arc<Parent>>,
}

enum PhysicalSlot {
    Admitted(Option<ConnectionPermit>),
    Exhausted,
}

#[derive(Clone, Copy, Default)]
struct Active {
    requests: usize,
    flows: usize,
    packet_writers: usize,
    posts: usize,
}

struct Parent {
    sender: SendRequest<Bytes>,
    path: Option<PathLease>,
    tls_guard: Option<crate::raw_tls_config::ClientTlsSessionGuard>,
    server: SocketAddr,
    scope: Option<ResolverScope>,
    max_streams: usize,
    active: watch::Sender<Active>,
    alive: AtomicBool,
    draining: AtomicBool,
    limits: SyncMutex<Limits>,
}

impl Parent {
    fn limits(&self) -> std::sync::MutexGuard<'_, Limits> {
        self.limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_tls_stale(&self) -> bool {
        self.tls_guard
            .as_ref()
            .is_some_and(crate::raw_tls_config::ClientTlsSessionGuard::is_stale)
    }

    fn can_submit(&self) -> bool {
        self.alive.load(Ordering::Acquire)
            && self.path.as_ref().is_none_or(|path| !path.is_cancelled())
            && !self.is_tls_stale()
    }

    fn has_slots(&self, slots: usize, includes_post: bool) -> bool {
        let active = *self.active.borrow();
        // An idle packet writer shares one guaranteed upload opportunity with other writers.
        let progress =
            usize::from(active.packet_writers != 0 && active.posts == 0 && !includes_post);
        let needed = active.requests.saturating_add(slots + progress);
        self.can_submit()
            && !self.draining.load(Ordering::Acquire)
            && (self.max_streams == 0 || needed <= self.max_streams)
            && needed <= self.sender.current_max_send_streams()
    }

    fn drain(&self) {
        self.draining.store(true, Ordering::Release);
        self.active.send_modify(|_| {});
    }

    fn available(&self, slots: &[SlotKind]) -> bool {
        self.has_slots(slots.len(), slots.contains(&SlotKind::Packet))
            && self.limits().available(slots.len())
    }

    fn reserve<const N: usize>(
        self: &Arc<Self>,
        slots: [SlotKind; N],
    ) -> Result<[Reservation; N], VlessRawFailure> {
        let requests_to_claim = u32::try_from(N).map_err(|_| failure(Kind::Internal))?;
        let mut limits = self.limits();
        let has_packet = slots.contains(&SlotKind::Packet);
        if !limits.available(N) || !self.has_slots(N, has_packet) {
            return Err(failure(Kind::Io(io::ErrorKind::WouldBlock)));
        }
        self.active.send_modify(|active| {
            active.requests += N;
            active.flows += 1;
            if has_packet {
                active.packet_writers += 1;
                active.posts += 1;
            }
        });
        if let Some(uses) = &mut limits.uses {
            *uses -= 1;
        }
        if let Some(requests) = &mut limits.requests {
            *requests -= requests_to_claim;
        }
        let flow = Arc::new(FlowUse {
            parent: Arc::clone(self),
            submitted: AtomicBool::new(false),
        });
        Ok(slots.map(|kind| Reservation {
            flow: Arc::clone(&flow),
            kind,
            held: true,
            sent: false,
            packet_writer: kind == SlotKind::Packet,
        }))
    }

    async fn wait_idle(&self) {
        let mut active = self.active.subscribe();
        loop {
            let observed = *active.borrow_and_update();
            if observed.requests == 0 {
                let limits = self.limits();
                let current = *self.active.borrow();
                if current.requests == 0
                    && (self.draining.load(Ordering::Acquire)
                        || self.is_tls_stale()
                        || limits.requests == Some(0)
                        || limits.expired()
                        || (current.flows == 0 && !limits.available(1)))
                {
                    self.alive.store(false, Ordering::Release);
                    return;
                }
            }
            if observed.flows == 0 {
                tokio::select! {
                    _ = active.changed() => {},
                    () = tokio::time::sleep(IDLE_GRACE) => {
                        let _limits = self.limits();
                        if self.active.borrow().flows == 0 {
                            self.alive.store(false, Ordering::Release);
                            return;
                        }
                    },
                }
            } else {
                let _ = active.changed().await;
            }
        }
    }
}

struct ParentDriver(Arc<Parent>);

impl Drop for ParentDriver {
    fn drop(&mut self) {
        self.0.alive.store(false, Ordering::Release);
        self.0.active.send_modify(|_| {});
    }
}

struct FlowUse {
    parent: Arc<Parent>,
    submitted: AtomicBool,
}

impl Drop for FlowUse {
    fn drop(&mut self) {
        let mut limits = self.parent.limits();
        if !self.submitted.load(Ordering::Acquire)
            && let Some(uses) = &mut limits.uses
        {
            *uses += 1;
        }
        self.parent.active.send_modify(|active| active.flows -= 1);
    }
}

pub struct Reservation {
    flow: Arc<FlowUse>,
    kind: SlotKind,
    held: bool,
    sent: bool,
    packet_writer: bool,
}

impl Reservation {
    /// The session retains one writer registration while its requests own
    /// independent permits. Idle writers keep a progress slot available.
    fn split_packet_writer(&mut self) -> Self {
        debug_assert!(self.kind == SlotKind::Packet && self.packet_writer);
        self.packet_writer = false;
        let mut writer = self.packet_request();
        writer.packet_writer = true;
        writer
    }

    fn packet_request(&self) -> Self {
        debug_assert!(self.kind == SlotKind::Packet);
        Self {
            flow: Arc::clone(&self.flow),
            kind: SlotKind::Packet,
            held: false,
            sent: false,
            packet_writer: false,
        }
    }

    fn parent(&self) -> &Parent {
        &self.flow.parent
    }

    fn peer_header_limit(&self) -> Option<u64> {
        self.parent().sender.peer_max_header_list_size().map(u64::from)
    }

    async fn submit(
        &mut self,
        request: Request<()>,
        end: bool,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(ResponseFuture, SendStream<Bytes>), VlessRawFailure> {
        let sender = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(failure(Kind::Cancelled)),
            () = tokio::time::sleep_until(deadline.into()) => return Err(failure(Kind::Deadline)),
            sender = self.parent().sender.clone().ready() => sender.map_err(h2_failure)?,
        };
        if cancel.is_cancelled()
            || self
                .parent()
                .path
                .as_ref()
                .is_some_and(PathLease::is_cancelled)
        {
            return Err(failure(Kind::Cancelled));
        }
        if Instant::now() >= deadline {
            return Err(failure(Kind::Deadline));
        }
        self.submit_ready(sender, request, end)
    }

    async fn submit_packet(
        &mut self,
        request: Request<()>,
        end: bool,
    ) -> Result<(ResponseFuture, SendStream<Bytes>), VlessRawFailure> {
        debug_assert!(self.kind == SlotKind::Packet && self.held && !self.sent);
        let sender = self
            .parent()
            .sender
            .clone()
            .ready()
            .await
            .map_err(h2_failure)?;
        self.submit_ready(sender, request, end)
    }

    /// A completed packet leaves no reservation. Returns false when its parent must rotate.
    async fn reserve_next_packet(&mut self) -> Result<bool, VlessRawFailure> {
        debug_assert!(self.kind == SlotKind::Packet);
        if self.held {
            return Ok(true);
        }
        let parent = &self.flow.parent;
        let mut changes = parent.active.subscribe();
        loop {
            drop(changes.borrow_and_update());
            {
                let mut limits = parent.limits();
                if parent.path.as_ref().is_some_and(PathLease::is_cancelled) {
                    return Err(failure(Kind::Cancelled));
                }
                if parent.draining.load(Ordering::Acquire)
                    || limits.expired()
                    || limits.requests == Some(0)
                {
                    return Ok(false);
                }
                if !parent.alive.load(Ordering::Acquire) {
                    return Err(failure(Kind::Cancelled));
                }
                if parent.max_streams == 0 || parent.active.borrow().requests < parent.max_streams {
                    if let Some(requests) = &mut limits.requests {
                        *requests -= 1;
                    }
                    parent.active.send_modify(|active| {
                        active.requests += 1;
                        active.posts += 1;
                    });
                    self.held = true;
                    return Ok(true);
                }
            }
            changes
                .changed()
                .await
                .map_err(|_| failure(Kind::Cancelled))?;
        }
    }

    fn submit_ready(
        &mut self,
        mut sender: SendRequest<Bytes>,
        request: Request<()>,
        end: bool,
    ) -> Result<(ResponseFuture, SendStream<Bytes>), VlessRawFailure> {
        if self
            .parent()
            .path
            .as_ref()
            .is_some_and(PathLease::is_cancelled)
        {
            return Err(failure(Kind::Cancelled));
        }
        debug_assert!(self.held && !self.sent);
        let streams = sender.send_request(request, end).map_err(h2_failure)?;
        self.sent = true;
        self.flow.submitted.store(true, Ordering::Release);
        Ok(streams)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut limits = self.parent().limits();
        if self.held
            && !self.sent
            && let Some(requests) = &mut limits.requests
        {
            *requests += 1;
        }
        self.parent().active.send_modify(|active| {
            if self.held {
                active.requests -= 1;
            }
            if self.kind == SlotKind::Packet {
                active.packet_writers -= usize::from(self.packet_writer);
                active.posts -= usize::from(self.held);
            }
        });
    }
}

enum ReadState {
    Headers(ResponseFuture),
    Body(h2::RecvStream),
    End,
}

pub struct DownloadIo {
    reader: ResponseReader,
    _slot: Reservation,
}

impl AsyncRead for DownloadIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, output)
    }
}

struct ResponseReader {
    state: ReadState,
    buffered: Bytes,
}

impl ResponseReader {
    fn new(response: ResponseFuture) -> Self {
        Self {
            state: ReadState::Headers(response),
            buffered: Bytes::new(),
        }
    }
}

impl AsyncRead for ResponseReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.buffered.is_empty() {
            match &mut self.state {
                ReadState::Headers(headers) => {
                    let result = ready!(Pin::new(headers).poll(cx)).map_err(io::Error::other);
                    self.state = ReadState::End;
                    let response = result?;
                    if response.status() != StatusCode::OK {
                        return Poll::Ready(Err(io::Error::other("XHTTP/H2 download rejected")));
                    }
                    self.state = ReadState::Body(response.into_body());
                }
                ReadState::Body(body) => match ready!(body.poll_data(cx)) {
                    Some(Ok(bytes)) => {
                        body.flow_control()
                            .release_capacity(bytes.len())
                            .map_err(io::Error::other)?;
                        self.buffered = bytes;
                    }
                    Some(Err(error)) => {
                        self.state = ReadState::End;
                        return Poll::Ready(Err(io::Error::other(error)));
                    }
                    None => self.state = ReadState::End,
                },
                ReadState::End => return Poll::Ready(Ok(())),
            }
        }
        let count = output.remaining().min(self.buffered.len());
        output.put_slice(&self.buffered.split_to(count));
        Poll::Ready(Ok(()))
    }
}

async fn wait_for_path(path: Option<&PathLease>) {
    if let Some(path) = path {
        path.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn failure(kind: Kind) -> VlessRawFailure {
    VlessRawFailure::new(Phase::Connect, kind)
}

fn h2_failure(error: h2::Error) -> VlessRawFailure {
    VlessRawFailure::io(Phase::Connect, &io::Error::other(error))
}

#[cfg(test)]
mod tests {
    use super::Security;

    #[test]
    fn c10_xhttp_h2_security_accepts_alpn_skips_post_auth_rejection_on_reality() {
        for (alpn, plain, tls, reality) in [
            (None, true, false, true),
            (Some(b"".as_slice()), false, false, true),
            (Some(b"h2".as_slice()), false, true, true),
            (Some(b"http/1.1".as_slice()), false, false, true),
            (Some(b"h3".as_slice()), false, false, true),
        ] {
            assert_eq!(Security::Plain.accepts_alpn(alpn), plain);
            assert_eq!(Security::Tls.accepts_alpn(alpn), tls);
            assert_eq!(Security::Reality.accepts_alpn(alpn), reality);
        }
    }
}
