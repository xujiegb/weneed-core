// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroUsize;

use serde_json::Value;
use weneed_routing_core::DnsResolverId;
use zeroize::Zeroizing;

use crate::json::{JsonObject, field_path, parse_root};
use crate::legacy_sha1;
use crate::reality::{decode_base64url, decode_secret_fixed_base64url};
use crate::{ConfigError, ConfigErrorKind, DirectDialSources};

const X25519_KEY_LEN: usize = 32;
const MLKEM768_SEED_LEN: usize = 64;
const MLKEM768_PUBLIC_KEY_LEN: usize = 1_184;
const VISION_FLOW: &str = "xtls-rprx-vision";
const ENCRYPTION_NAME: &str = "mlkem768x25519plus";

/// IP address or unresolved domain accepted by the public adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AddressPlan {
    Ip(IpAddr),
    Domain(String),
}

impl AddressPlan {
    #[must_use]
    pub fn as_text(&self) -> String {
        match self {
            Self::Ip(address) => address.to_string(),
            Self::Domain(domain) => domain.clone(),
        }
    }
}

/// VLESS flow selected for one account.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VlessFlow {
    #[default]
    None,
    Vision,
    VisionUdp443,
}

/// Public-key masking mode used by legacy Xray VLESS encryption handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessXorMode {
    Native,
    XorPublic,
    Random,
}

/// VLESS encryption handshake reuse mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessRoundTrip {
    ZeroRtt,
    OneRtt,
}

/// One validated probability/range triple from VLESS encryption padding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessPaddingRange {
    probability_percent: u8,
    from: u32,
    to: u32,
}

impl VlessPaddingRange {
    pub(crate) const fn native(probability_percent: u8, from: u32, to: u32) -> Self {
        Self {
            probability_percent,
            from,
            to,
        }
    }

    #[must_use]
    pub const fn probability_percent(self) -> u8 {
        self.probability_percent
    }

    #[must_use]
    pub const fn from(self) -> u32 {
        self.from
    }

    #[must_use]
    pub const fn to(self) -> u32 {
        self.to
    }
}

/// Validated custom VLESS encryption padding policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlessPaddingPlan {
    lengths: Vec<VlessPaddingRange>,
    gaps_millis: Vec<VlessPaddingRange>,
    closed: bool,
}

impl VlessPaddingPlan {
    pub(crate) fn native(
        lengths: Vec<VlessPaddingRange>,
        gaps_millis: Vec<VlessPaddingRange>,
    ) -> Self {
        Self {
            lengths,
            gaps_millis,
            closed: true,
        }
    }

    #[must_use]
    pub const fn closed(&self) -> bool {
        self.closed
    }

    #[must_use]
    pub fn lengths(&self) -> &[VlessPaddingRange] {
        &self.lengths
    }

    #[must_use]
    pub fn gaps_millis(&self) -> &[VlessPaddingRange] {
        &self.gaps_millis
    }
}

/// Client-side public key in a chained ML-KEM/X25519 handshake.
#[derive(Clone, Eq, PartialEq)]
pub enum VlessPublicKey {
    X25519([u8; X25519_KEY_LEN]),
    MlKem768(Box<[u8; MLKEM768_PUBLIC_KEY_LEN]>),
}

impl VlessPublicKey {
    #[must_use]
    pub const fn bytes(&self) -> &[u8] {
        match self {
            Self::X25519(value) => value,
            Self::MlKem768(value) => value.as_slice(),
        }
    }
}

impl fmt::Debug for VlessPublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::X25519(_) => "X25519",
            Self::MlKem768(_) => "ML-KEM-768",
        };
        formatter
            .debug_struct("VlessPublicKey")
            .field("kind", &kind)
            .field("bytes", &"[redacted]")
            .finish()
    }
}

/// Server-side secret key seed in a chained ML-KEM/X25519 handshake.
pub enum VlessSecretKey {
    X25519(Zeroizing<[u8; X25519_KEY_LEN]>),
    MlKem768(Zeroizing<[u8; MLKEM768_SEED_LEN]>),
}

impl VlessSecretKey {
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::X25519(value) => value.as_slice(),
            Self::MlKem768(value) => value.as_slice(),
        }
    }
}

impl fmt::Debug for VlessSecretKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::X25519(_) => "X25519",
            Self::MlKem768(_) => "ML-KEM-768",
        };
        formatter
            .debug_struct("VlessSecretKey")
            .field("kind", &kind)
            .field("bytes", &"[redacted]")
            .finish()
    }
}

/// Validated inbound decryption policy.
pub enum VlessInboundDecryptionPlan {
    None,
    MlKem768X25519Plus {
        xor_mode: VlessXorMode,
        seconds_from: u64,
        seconds_to: Option<u64>,
        closed_ticket_range: bool,
        ticket_limits: Option<VlessTicketLimits>,
        padding: Option<VlessPaddingPlan>,
        secret_keys: Vec<VlessSecretKey>,
    },
}

/// Native ticket and replay capacity limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessTicketLimits {
    pub max_sessions: NonZeroUsize,
    pub max_replays: NonZeroUsize,
    pub max_replays_per_session: NonZeroUsize,
}

impl VlessInboundDecryptionPlan {
    #[must_use]
    pub const fn xor_mode(&self) -> Option<VlessXorMode> {
        match self {
            Self::None => None,
            Self::MlKem768X25519Plus { xor_mode, .. } => Some(*xor_mode),
        }
    }

    #[must_use]
    pub fn secret_keys(&self) -> &[VlessSecretKey] {
        match self {
            Self::None => &[],
            Self::MlKem768X25519Plus { secret_keys, .. } => secret_keys,
        }
    }
}

impl fmt::Debug for VlessInboundDecryptionPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("None"),
            Self::MlKem768X25519Plus {
                xor_mode,
                seconds_from,
                seconds_to,
                closed_ticket_range,
                ticket_limits,
                padding,
                secret_keys,
            } => formatter
                .debug_struct("MlKem768X25519Plus")
                .field("xor_mode", xor_mode)
                .field("seconds_from", seconds_from)
                .field("seconds_to", seconds_to)
                .field("closed_ticket_range", closed_ticket_range)
                .field("ticket_limits", ticket_limits)
                .field("padding", padding)
                .field("secret_key_count", &secret_keys.len())
                .finish(),
        }
    }
}

/// Validated outbound encryption policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VlessOutboundEncryptionPlan {
    None,
    MlKem768X25519Plus {
        xor_mode: VlessXorMode,
        round_trip: VlessRoundTrip,
        padding: Option<VlessPaddingPlan>,
        public_keys: Vec<VlessPublicKey>,
    },
}

/// Formats a 16-byte VLESS UUID into canonical 36-char lowercase hyphenated text.
#[must_use]
pub fn format_canonical_vless_uuid(id: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7],
        id[8], id[9], id[10], id[11], id[12], id[13], id[14], id[15],
    )
}

/// One validated inbound VLESS account.
pub struct VlessInboundUserPlan {
    id: [u8; 16],
    canonical_uuid: Zeroizing<Box<str>>,
    email: String,
    native_name: bool,
    level: u32,
    flow: VlessFlow,
    flow_source_path: String,
    vision_padding: VisionPaddingPlan,
    control: crate::native::NativeAccountControl,
    account_id: Box<str>,
}

impl VlessInboundUserPlan {
    pub(crate) fn native(
        id: [u8; 16],
        name: String,
        flow: VlessFlow,
        flow_source_path: String,
        control: crate::native::NativeAccountControl,
    ) -> Self {
        let account_id = crate::native::vless_account_id(&id);
        let canonical_uuid = Zeroizing::new(format_canonical_vless_uuid(&id).into_boxed_str());
        Self {
            id,
            canonical_uuid,
            email: name,
            native_name: true,
            level: 0,
            flow,
            flow_source_path,
            vision_padding: VisionPaddingPlan::default(),
            control,
            account_id,
        }
    }

    pub(crate) const fn with_vision_padding(mut self, vision_padding: VisionPaddingPlan) -> Self {
        self.vision_padding = vision_padding;
        self
    }

    /// Validated `enabled`/`notBefore`/`expiresAt`/`policy` controls for this VLESS account.
    #[must_use]
    pub const fn control(&self) -> &crate::native::NativeAccountControl {
        &self.control
    }

    /// Deterministic non-credential account identifier.
    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Canonical 36-char lowercase UUID credential (redacted in `Debug` and ordinary logs).
    #[must_use]
    pub fn canonical_uuid(&self) -> &str {
        &self.canonical_uuid
    }

    pub(crate) fn flow_source_path(&self) -> &str {
        &self.flow_source_path
    }

    #[must_use]
    pub const fn id(&self) -> [u8; 16] {
        self.id
    }

    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    /// The native display name, which does not participate in legacy email indexing.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.native_name.then_some(self.email.as_str())
    }

    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }

    #[must_use]
    pub const fn flow(&self) -> VlessFlow {
        self.flow
    }

    #[must_use]
    pub const fn vision_padding(&self) -> VisionPaddingPlan {
        self.vision_padding
    }
}

impl fmt::Debug for VlessInboundUserPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessInboundUserPlan")
            .field("id", &"[redacted]")
            .field(
                "email",
                &if self.email.is_empty() {
                    "[empty]"
                } else {
                    "[redacted]"
                },
            )
            .field("level", &self.level)
            .field("flow", &self.flow)
            .field("flow_source_path", &self.flow_source_path)
            .field("vision_padding", &self.vision_padding)
            .finish_non_exhaustive()
    }
}

/// Validated TCP Brutal congestion control parameters for `multiplex.brutal`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeBrutalPlan {
    pub enabled: bool,
    pub up_mbps: u64,
    pub down_mbps: u64,
}

/// Supported native VLESS outbound `multiplex.protocol` backends.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NativeMultiplexProtocol {
    #[default]
    H2Mux,
    SMux,
    YaMux,
    MuxCool,
}

/// Validated inbound `vless.multiplex` (`sing-mux` demultiplexing) settings.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativeInboundMultiplexPlan {
    pub enabled: bool,
    pub require_padding: bool,
    pub brutal: Option<NativeBrutalPlan>,
}

/// Validated outbound `vless.multiplex` (`sing-mux` / `muxCool`) settings and pool watermarks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeOutboundMultiplexPlan {
    pub enabled: bool,
    pub protocol: NativeMultiplexProtocol,
    pub max_connections: u32,
    pub scale_up_streams: u32,
    pub max_streams_per_connection: u32,
    pub padding: bool,
    pub only_tcp: bool,
    pub brutal: Option<NativeBrutalPlan>,
}

/// VLESS outbound UDP encapsulation mode (`settings.udpEncoding`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VlessUdpEncoding {
    #[default]
    Xudp,
    Native,
    PacketAddr,
}

/// Validated VLESS outbound XUDP cross-session mux pool settings (`settings.xudpMux`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessXudpMuxPlan {
    pub enabled: bool,
    pub max_connections: u32,
    pub max_sessions_per_connection: u32,
}

/// Validated Vision first-packet random padding parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VisionPaddingPlan {
    pub long_threshold_bytes: u32,
    pub long_min_bytes: u32,
    pub long_max_bytes: u32,
    pub short_max_bytes: u32,
}

impl Default for VisionPaddingPlan {
    fn default() -> Self {
        Self {
            long_threshold_bytes: 900,
            long_min_bytes: 900,
            long_max_bytes: 1400,
            short_max_bytes: 256,
        }
    }
}

/// Validated VLESS inbound settings.
#[derive(Debug)]
pub struct VlessInboundPlan {
    users: Vec<VlessInboundUserPlan>,
    reverse_user_keys: Vec<[u8; 16]>,
    decryption: VlessInboundDecryptionPlan,
    udp_relay: bool,
    udp_nat: crate::NativeTunUdpNatPlan,
    native_route_id: Option<bool>,
    default_flow: Option<VlessFlow>,
    default_vision_padding: VisionPaddingPlan,
    allows_vision: bool,
    multiplex: Option<NativeInboundMultiplexPlan>,
    fallbacks: Box<[crate::AnyTlsFallbackPlan]>,
}

impl VlessInboundPlan {
    pub(crate) fn native(
        users: Vec<VlessInboundUserPlan>,
        decryption: VlessInboundDecryptionPlan,
        udp_relay: bool,
        route_id_from_uuid: bool,
        default_flow: Option<VlessFlow>,
        allows_vision: bool,
    ) -> Self {
        Self {
            users,
            reverse_user_keys: Vec::new(),
            decryption,
            udp_relay,
            udp_nat: crate::NativeTunUdpNatPlan::default(),
            native_route_id: Some(route_id_from_uuid),
            default_flow,
            default_vision_padding: VisionPaddingPlan::default(),
            allows_vision,
            multiplex: None,
            fallbacks: Box::new([]),
        }
    }

    pub(crate) const fn with_default_vision_padding(
        mut self,
        vision_padding: VisionPaddingPlan,
    ) -> Self {
        self.default_vision_padding = vision_padding;
        self
    }

    pub(crate) const fn with_udp_nat(mut self, udp_nat: crate::NativeTunUdpNatPlan) -> Self {
        self.udp_nat = udp_nat;
        self
    }

    pub(crate) const fn with_multiplex(
        mut self,
        multiplex: Option<NativeInboundMultiplexPlan>,
    ) -> Self {
        self.multiplex = multiplex;
        self
    }

    pub(crate) fn with_fallbacks(mut self, fallbacks: Box<[crate::AnyTlsFallbackPlan]>) -> Self {
        self.fallbacks = fallbacks;
        self
    }

    #[must_use]
    pub fn fallbacks(&self) -> &[crate::AnyTlsFallbackPlan] {
        &self.fallbacks
    }

    #[must_use]
    pub const fn multiplex(&self) -> Option<&NativeInboundMultiplexPlan> {
        self.multiplex.as_ref()
    }

    #[must_use]
    pub const fn default_flow(&self) -> Option<VlessFlow> {
        self.default_flow
    }

    #[must_use]
    pub const fn default_vision_padding(&self) -> VisionPaddingPlan {
        self.default_vision_padding
    }

    #[must_use]
    pub const fn allows_vision(&self) -> bool {
        self.allows_vision
    }

    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    #[must_use]
    pub const fn udp_nat(&self) -> crate::NativeTunUdpNatPlan {
        self.udp_nat
    }

    /// Whether this native inbound exposes the verified request's route ID.
    #[must_use]
    pub const fn route_id_from_uuid(&self) -> bool {
        matches!(self.native_route_id, Some(true))
    }

    /// Whether account authentication compares all bytes of the received UUID.
    #[must_use]
    pub const fn uses_exact_uuid(&self) -> bool {
        matches!(self.native_route_id, Some(false))
    }

    #[must_use]
    pub fn users(&self) -> &[VlessInboundUserPlan] {
        &self.users
    }

    #[must_use]
    pub fn reverse_user_keys(&self) -> &[[u8; 16]] {
        &self.reverse_user_keys
    }

    pub(crate) fn set_reverse_user_keys(&mut self, keys: Vec<[u8; 16]>) {
        self.reverse_user_keys = keys;
    }

    #[must_use]
    pub const fn decryption(&self) -> &VlessInboundDecryptionPlan {
        &self.decryption
    }
}

/// One validated outbound VLESS account.
pub struct VlessOutboundUserPlan {
    id: [u8; 16],
    email: String,
    level: u32,
    flow: VlessFlow,
    flow_source_path: String,
    vision_padding: VisionPaddingPlan,
    encryption: VlessOutboundEncryptionPlan,
}

impl VlessOutboundUserPlan {
    pub(crate) fn flow_source_path(&self) -> &str {
        &self.flow_source_path
    }

    #[must_use]
    pub const fn id(&self) -> [u8; 16] {
        self.id
    }

    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }

    #[must_use]
    pub const fn flow(&self) -> VlessFlow {
        self.flow
    }

    #[must_use]
    pub const fn vision_padding(&self) -> VisionPaddingPlan {
        self.vision_padding
    }

    #[must_use]
    pub const fn encryption(&self) -> &VlessOutboundEncryptionPlan {
        &self.encryption
    }
}

impl fmt::Debug for VlessOutboundUserPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessOutboundUserPlan")
            .field("id", &"[redacted]")
            .field(
                "email",
                &if self.email.is_empty() {
                    "[empty]"
                } else {
                    "[redacted]"
                },
            )
            .field("level", &self.level)
            .field("flow", &self.flow)
            .field("flow_source_path", &self.flow_source_path)
            .field("vision_padding", &self.vision_padding)
            .field("encryption", &self.encryption)
            .finish()
    }
}

/// Validated VLESS outbound endpoint and account.
#[derive(Debug)]
pub struct VlessOutboundPlan {
    address: AddressPlan,
    port: u16,
    unix_path: Option<Box<str>>,
    discovery: Option<crate::ServerDiscoveryPlan>,
    physical_resolver: Option<DnsResolverId>,
    physical_sources: DirectDialSources,
    user: VlessOutboundUserPlan,
    tcp_relay: bool,
    udp_relay: bool,
    multiplex: Option<NativeOutboundMultiplexPlan>,
    udp_encoding: VlessUdpEncoding,
    xudp_mux: Option<VlessXudpMuxPlan>,
    udp_association_mode: crate::UdpAssociationMode,
    is_native: bool,
}

impl VlessOutboundPlan {
    pub(crate) fn native(
        address: AddressPlan,
        port: u16,
        id: [u8; 16],
        flow: VlessFlow,
        flow_source_path: String,
        encryption: VlessOutboundEncryptionPlan,
        udp_relay: bool,
    ) -> Self {
        Self {
            address,
            port,
            unix_path: None,
            discovery: None,
            physical_resolver: None,
            physical_sources: DirectDialSources::default(),
            user: VlessOutboundUserPlan {
                id,
                email: String::new(),
                level: 0,
                flow,
                flow_source_path,
                vision_padding: VisionPaddingPlan::default(),
                encryption,
            },
            tcp_relay: true,
            udp_relay,
            multiplex: None,
            udp_encoding: VlessUdpEncoding::Xudp,
            xudp_mux: None,
            udp_association_mode: crate::UdpAssociationMode::Auto,
            is_native: true,
        }
    }

    pub(crate) fn with_unix_path(mut self, unix_path: Option<Box<str>>) -> Self {
        self.unix_path = unix_path;
        self
    }

    pub(crate) fn with_discovery(
        mut self,
        discovery: Option<crate::ServerDiscoveryPlan>,
    ) -> Self {
        self.discovery = discovery;
        self
    }

    pub(crate) const fn with_tcp_relay(mut self, tcp_relay: bool) -> Self {
        self.tcp_relay = tcp_relay;
        self
    }

    pub(crate) const fn with_multiplex(
        mut self,
        multiplex: Option<NativeOutboundMultiplexPlan>,
    ) -> Self {
        self.multiplex = multiplex;
        self
    }

    pub(crate) const fn with_udp_encoding(mut self, udp_encoding: VlessUdpEncoding) -> Self {
        self.udp_encoding = udp_encoding;
        self
    }

    pub(crate) const fn with_xudp_mux(mut self, xudp_mux: Option<VlessXudpMuxPlan>) -> Self {
        self.xudp_mux = xudp_mux;
        self
    }

    pub(crate) const fn with_udp_association_mode(
        mut self,
        mode: crate::UdpAssociationMode,
    ) -> Self {
        self.udp_association_mode = mode;
        self
    }

    pub(crate) const fn with_vision_padding(mut self, vision_padding: VisionPaddingPlan) -> Self {
        self.user.vision_padding = vision_padding;
        self
    }

    #[must_use]
    pub const fn vision_padding(&self) -> VisionPaddingPlan {
        self.user.vision_padding
    }

    #[must_use]
    pub fn unix_path(&self) -> Option<&str> {
        self.unix_path.as_deref()
    }

    #[must_use]
    pub const fn is_unix(&self) -> bool {
        self.unix_path.is_some()
    }

    #[must_use]
    pub const fn discovery(&self) -> Option<&crate::ServerDiscoveryPlan> {
        self.discovery.as_ref()
    }

    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        self.tcp_relay
    }

    #[must_use]
    pub const fn is_native(&self) -> bool {
        self.is_native
    }

    #[must_use]
    pub const fn multiplex(&self) -> Option<&NativeOutboundMultiplexPlan> {
        self.multiplex.as_ref()
    }

    #[must_use]
    pub const fn udp_encoding(&self) -> VlessUdpEncoding {
        self.udp_encoding
    }

    #[must_use]
    pub const fn xudp_mux(&self) -> Option<&VlessXudpMuxPlan> {
        self.xudp_mux.as_ref()
    }

    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    #[must_use]
    pub const fn udp_association_mode(&self) -> crate::UdpAssociationMode {
        self.udp_association_mode
    }

    /// Resolver selected for the proxy's physical server address.
    #[must_use]
    pub const fn physical_resolver(&self) -> Option<DnsResolverId> {
        self.physical_resolver
    }

    /// Literal source addresses for the proxy's physical socket.
    #[must_use]
    pub const fn physical_sources(&self) -> DirectDialSources {
        self.physical_sources
    }

    pub(crate) const fn with_physical_dial(
        mut self,
        resolver: Option<DnsResolverId>,
        sources: DirectDialSources,
    ) -> Self {
        self.physical_resolver = resolver;
        self.physical_sources = sources;
        self
    }

    #[must_use]
    pub const fn address(&self) -> &AddressPlan {
        &self.address
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub const fn user(&self) -> &VlessOutboundUserPlan {
        &self.user
    }
}

/// Parses one official VLESS inbound `settings` object.
///
/// # Errors
///
/// Returns a path-aware error when the JSON is malformed, an official field
/// has an invalid value, or the effective configuration requests behavior the
/// independent runtime has not implemented.
pub fn parse_vless_inbound_json(input: &str) -> Result<VlessInboundPlan, ConfigError> {
    parse_vless_inbound_object(parse_root(input)?)
}

/// Parses one official VLESS outbound `settings` object.
///
/// # Errors
///
/// Returns a path-aware error when the JSON is malformed, an official field
/// has an invalid value, or the effective configuration requests behavior the
/// independent runtime has not implemented.
pub fn parse_vless_outbound_json(input: &str) -> Result<VlessOutboundPlan, ConfigError> {
    parse_vless_outbound_object(parse_root(input)?)
}

pub(crate) fn parse_vless_inbound_object(
    mut object: JsonObject,
) -> Result<VlessInboundPlan, ConfigError> {
    let source_path = object.path().to_owned();
    let users = take_optional_array(&mut object, "users")?;
    let clients = take_optional_array(&mut object, "clients")?;
    let decryption_text = Zeroizing::new(take_string_or_empty(&mut object, "decryption")?);
    let fallbacks = take_optional_array(&mut object, "fallbacks")?;
    let default_flow = parse_inbound_flow(
        &take_string_or_empty(&mut object, "flow")?,
        &object.field_path("flow"),
    )?;
    let testseed = take_u32_array_or_empty(&mut object, "testseed")?;
    object.finish()?;

    if !testseed.is_empty() {
        return Err(unsupported_field(&source_path, "testseed"));
    }
    let decryption =
        parse_inbound_decryption(&decryption_text, &field_path(&source_path, "decryption"))?;
    if fallbacks.is_some() && !matches!(decryption, VlessInboundDecryptionPlan::None) {
        return Err(ConfigError::new(
            field_path(&source_path, "fallbacks"),
            ConfigErrorKind::ConflictingFields {
                first: "fallbacks",
                second: "decryption",
            },
        ));
    }
    if fallbacks.as_ref().is_some_and(|values| !values.is_empty()) {
        return Err(unsupported_field(&source_path, "fallbacks"));
    }

    let (users, users_field) = match clients {
        Some(values) => (values, "clients"),
        None => (users.unwrap_or_default(), "users"),
    };
    let users_path = field_path(&source_path, users_field);
    let users = users
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            parse_inbound_user(
                value,
                &format!("{users_path}[{index}]"),
                default_flow,
                &field_path(&source_path, "flow"),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(VlessInboundPlan {
        users,
        reverse_user_keys: Vec::new(),
        decryption,
        udp_relay: true,
        udp_nat: crate::NativeTunUdpNatPlan::default(),
        native_route_id: None,
        default_flow: (default_flow != VlessFlow::None).then_some(default_flow),
        default_vision_padding: VisionPaddingPlan::default(),
        allows_vision: true,
        multiplex: None,
        fallbacks: Box::new([]),
    })
}

fn parse_inbound_user(
    value: Value,
    path: &str,
    default_flow: VlessFlow,
    default_flow_path: &str,
) -> Result<VlessInboundUserPlan, ConfigError> {
    let mut object = JsonObject::from_value(value, path.to_owned())?;
    let email = take_string_or_empty(&mut object, "email")?;
    let level = take_u32_or_zero(&mut object, "level")?;
    let id_text = take_string_or_empty(&mut object, "id")?;
    let flow_text = take_string_or_empty(&mut object, "flow")?;
    let encryption = take_string_or_empty(&mut object, "encryption")?;
    let reverse = take_optional_value(&mut object, "reverse")?;
    let testpre = take_u32_or_zero(&mut object, "testpre")?;
    let testseed = take_u32_array_or_empty(&mut object, "testseed")?;
    object.finish()?;

    if !encryption.is_empty() {
        return Err(ConfigError::new(
            field_path(path, "encryption"),
            ConfigErrorKind::InvalidValue {
                reason: "VLESS inbound users cannot contain encryption",
            },
        ));
    }
    reject_account_extensions(path, reverse.as_ref(), testpre, &testseed)?;
    let flow = if flow_text.is_empty() {
        default_flow
    } else {
        parse_inbound_flow(&flow_text, &field_path(path, "flow"))?
    };
    let flow_source_path = if flow_text.is_empty() && default_flow != VlessFlow::None {
        default_flow_path.to_owned()
    } else {
        field_path(path, "flow")
    };
    let id = parse_xray_uuid(&id_text, &field_path(path, "id"))?;
    let account_id = crate::native::vless_account_id(&id);
    let canonical_uuid = Zeroizing::new(format_canonical_vless_uuid(&id).into_boxed_str());
    Ok(VlessInboundUserPlan {
        id,
        canonical_uuid,
        email,
        native_name: false,
        level,
        flow,
        flow_source_path,
        vision_padding: VisionPaddingPlan::default(),
        control: crate::native::NativeAccountControl::default(),
        account_id,
    })
}

pub(crate) fn parse_vless_outbound_object(
    mut object: JsonObject,
) -> Result<VlessOutboundPlan, ConfigError> {
    let source_path = object.path().to_owned();
    let address = take_optional_string(&mut object, "address")?;
    let port = take_u16_or_zero(&mut object, "port")?;
    let level = take_u32_or_zero(&mut object, "level")?;
    let email = take_string_or_empty(&mut object, "email")?;
    let id = take_string_or_empty(&mut object, "id")?;
    let flow = take_string_or_empty(&mut object, "flow")?;
    let seed = take_string_or_empty(&mut object, "seed")?;
    let encryption = take_string_or_empty(&mut object, "encryption")?;
    let reverse = take_optional_value(&mut object, "reverse")?;
    let testpre = take_u32_or_zero(&mut object, "testpre")?;
    let testseed = take_u32_array_or_empty(&mut object, "testseed")?;
    let vnext = take_optional_array(&mut object, "vnext")?;
    object.finish()?;

    if let Some(address) = address {
        if !seed.is_empty() {
            return Err(unsupported_field(&source_path, "seed"));
        }
        reject_account_extensions(&source_path, reverse.as_ref(), testpre, &testseed)?;
        let user = parse_outbound_user_fields(&source_path, &id, email, level, &flow, &encryption)?;
        return Ok(VlessOutboundPlan {
            address: parse_address(address, &field_path(&source_path, "address"))?,
            port: require_port(port, &field_path(&source_path, "port"))?,
            unix_path: None,
            discovery: None,
            physical_resolver: None,
            physical_sources: DirectDialSources::default(),
            user,
            tcp_relay: true,
            udp_relay: true,
            multiplex: None,
            udp_encoding: VlessUdpEncoding::Xudp,
            xudp_mux: None,
            udp_association_mode: crate::UdpAssociationMode::Auto,
            is_native: false,
        });
    }

    let endpoints = vnext.unwrap_or_default();
    let mut ep_iter = endpoints.into_iter();
    let (Some(single_ep), None) = (ep_iter.next(), ep_iter.next()) else {
        return Err(invalid_value(
            &field_path(&source_path, "vnext"),
            "VLESS vnext must contain exactly one endpoint",
        ));
    };
    parse_vnext_endpoint(
        single_ep,
        &format!("{}[0]", field_path(&source_path, "vnext")),
    )
}

fn parse_vnext_endpoint(value: Value, path: &str) -> Result<VlessOutboundPlan, ConfigError> {
    let mut object = JsonObject::from_value(value, path.to_owned())?;
    let address = take_optional_string(&mut object, "address")?
        .ok_or_else(|| missing_field(path, "address"))?;
    let port = take_u16_or_zero(&mut object, "port")?;
    let users = take_optional_array(&mut object, "users")?.unwrap_or_default();
    object.finish()?;
    let mut user_iter = users.into_iter();
    let (Some(single_user), None) = (user_iter.next(), user_iter.next()) else {
        return Err(invalid_value(
            &field_path(path, "users"),
            "VLESS vnext users must contain exactly one account",
        ));
    };
    let user = parse_outbound_user_value(
        single_user,
        &format!("{}[0]", field_path(path, "users")),
    )?;
    Ok(VlessOutboundPlan {
        address: parse_address(address, &field_path(path, "address"))?,
        port: require_port(port, &field_path(path, "port"))?,
        unix_path: None,
        discovery: None,
        physical_resolver: None,
        physical_sources: DirectDialSources::default(),
        user,
        tcp_relay: true,
        udp_relay: true,
        multiplex: None,
        udp_encoding: VlessUdpEncoding::Xudp,
        xudp_mux: None,
        udp_association_mode: crate::UdpAssociationMode::Auto,
        is_native: false,
    })
}

fn parse_outbound_user_value(
    value: Value,
    path: &str,
) -> Result<VlessOutboundUserPlan, ConfigError> {
    let mut object = JsonObject::from_value(value, path.to_owned())?;
    let email = take_string_or_empty(&mut object, "email")?;
    let level = take_u32_or_zero(&mut object, "level")?;
    let id = take_string_or_empty(&mut object, "id")?;
    let flow = take_string_or_empty(&mut object, "flow")?;
    let encryption = take_string_or_empty(&mut object, "encryption")?;
    let reverse = take_optional_value(&mut object, "reverse")?;
    let testpre = take_u32_or_zero(&mut object, "testpre")?;
    let testseed = take_u32_array_or_empty(&mut object, "testseed")?;
    object.finish()?;
    reject_account_extensions(path, reverse.as_ref(), testpre, &testseed)?;
    parse_outbound_user_fields(path, &id, email, level, &flow, &encryption)
}

fn parse_outbound_user_fields(
    path: &str,
    id_text: &str,
    email: String,
    level: u32,
    flow_text: &str,
    encryption_text: &str,
) -> Result<VlessOutboundUserPlan, ConfigError> {
    Ok(VlessOutboundUserPlan {
        id: parse_xray_uuid(id_text, &field_path(path, "id"))?,
        email,
        level,
        flow: parse_outbound_flow(flow_text, &field_path(path, "flow"))?,
        flow_source_path: field_path(path, "flow"),
        vision_padding: VisionPaddingPlan::default(),
        encryption: parse_outbound_encryption(encryption_text, &field_path(path, "encryption"))?,
    })
}

pub(crate) fn parse_inbound_decryption(
    input: &str,
    path: &str,
) -> Result<VlessInboundDecryptionPlan, ConfigError> {
    if input == "none" {
        return Ok(VlessInboundDecryptionPlan::None);
    }
    if input.is_empty() {
        return Err(invalid_value(
            path,
            "VLESS inbound decryption must be set to none or a supported encryption suite",
        ));
    }
    let parts = input.split('.').collect::<Vec<_>>();
    let [suite_name, xor_part, sec_part, rest @ ..] = parts.as_slice() else {
        return Err(unsupported_value(path));
    };
    if *suite_name != ENCRYPTION_NAME || rest.is_empty() {
        return Err(unsupported_value(path));
    }
    let xor_mode = parse_xor_mode(xor_part, path)?;
    let seconds = sec_part.strip_suffix('s').unwrap_or(sec_part);
    let (seconds_from, seconds_to) = parse_seconds_range(seconds, path)?;
    let (padding, keys) = split_padding_and_keys(rest, path)?;
    let secret_keys = keys
        .into_iter()
        .map(|key| parse_secret_key(key, path))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(VlessInboundDecryptionPlan::MlKem768X25519Plus {
        xor_mode,
        seconds_from,
        seconds_to,
        closed_ticket_range: false,
        ticket_limits: None,
        padding: parse_padding(padding, path)?,
        secret_keys,
    })
}

pub(crate) fn parse_outbound_encryption(
    input: &str,
    path: &str,
) -> Result<VlessOutboundEncryptionPlan, ConfigError> {
    if input == "none" {
        return Ok(VlessOutboundEncryptionPlan::None);
    }
    if input.is_empty() {
        return Err(invalid_value(
            path,
            "VLESS outbound encryption must be set to none or a supported encryption suite",
        ));
    }
    let parts = input.split('.').collect::<Vec<_>>();
    let [suite_name, xor_part, rtt_part, rest @ ..] = parts.as_slice() else {
        return Err(unsupported_value(path));
    };
    if *suite_name != ENCRYPTION_NAME || rest.is_empty() {
        return Err(unsupported_value(path));
    }
    let xor_mode = parse_xor_mode(xor_part, path)?;
    let round_trip = match *rtt_part {
        "0rtt" => VlessRoundTrip::ZeroRtt,
        "1rtt" => VlessRoundTrip::OneRtt,
        _ => return Err(unsupported_value(path)),
    };
    let (padding, keys) = split_padding_and_keys(rest, path)?;
    let public_keys = keys
        .into_iter()
        .map(|key| parse_public_key(key, path))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(VlessOutboundEncryptionPlan::MlKem768X25519Plus {
        xor_mode,
        round_trip,
        padding: parse_padding(padding, path)?,
        public_keys,
    })
}

fn split_padding_and_keys<'a>(
    parts: &'a [&'a str],
    path: &str,
) -> Result<(Vec<&'a str>, Vec<&'a str>), ConfigError> {
    let mut padding = Vec::new();
    let mut keys = Vec::new();
    let mut saw_key = false;
    for &part in parts {
        if part.len() < 20 {
            if saw_key {
                return Err(invalid_value(
                    path,
                    "VLESS padding components must precede every encoded key",
                ));
            }
            padding.push(part);
        } else {
            saw_key = true;
            keys.push(part);
        }
    }
    if keys.is_empty() {
        return Err(invalid_value(
            path,
            "VLESS encryption must contain at least one encoded key",
        ));
    }
    Ok((padding, keys))
}

fn parse_padding(parts: Vec<&str>, path: &str) -> Result<Option<VlessPaddingPlan>, ConfigError> {
    if parts.is_empty() {
        return Ok(None);
    }
    let mut lengths = Vec::new();
    let mut gaps_millis = Vec::new();
    let mut maximum_length = 0_u32;
    for (index, part) in parts.into_iter().enumerate() {
        let components = part.split('-').collect::<Vec<_>>();
        let [prob_part, from_part, to_part] = components.as_slice() else {
            return Err(invalid_value(
                path,
                "VLESS padding components must use probability-from-to syntax",
            ));
        };
        if prob_part.is_empty() || from_part.is_empty() || to_part.is_empty() {
            return Err(invalid_value(
                path,
                "VLESS padding components must use probability-from-to syntax",
            ));
        }
        let probability = prob_part
            .parse::<u8>()
            .ok()
            .filter(|value| *value <= 100)
            .ok_or_else(|| invalid_value(path, "padding probability must be from 0 to 100"))?;
        let from = from_part
            .parse::<u32>()
            .map_err(|_| invalid_value(path, "padding range must contain unsigned integers"))?;
        let to = to_part
            .parse::<u32>()
            .map_err(|_| invalid_value(path, "padding range must contain unsigned integers"))?;
        if from > to {
            return Err(invalid_value(path, "padding range cannot be inverted"));
        }
        let range = VlessPaddingRange {
            probability_percent: probability,
            from,
            to,
        };
        if index == 0 && (u32::from(probability) < 100 || from < 35 || to < 35) {
            return Err(invalid_value(
                path,
                "first padding length must have probability 100 and bounds of at least 35",
            ));
        }
        if index.is_multiple_of(2) {
            maximum_length = maximum_length
                .checked_add(to)
                .ok_or_else(|| invalid_value(path, "total padding length overflows"))?;
            lengths.push(range);
        } else {
            gaps_millis.push(range);
        }
    }
    if maximum_length > 65_553 {
        return Err(invalid_value(
            path,
            "total padding length must not exceed 65553 bytes",
        ));
    }
    Ok(Some(VlessPaddingPlan {
        lengths,
        gaps_millis,
        closed: false,
    }))
}

fn parse_xor_mode(value: &str, path: &str) -> Result<VlessXorMode, ConfigError> {
    match value {
        "native" => Ok(VlessXorMode::Native),
        "xorpub" => Ok(VlessXorMode::XorPublic),
        "random" => Ok(VlessXorMode::Random),
        _ => Err(unsupported_value(path)),
    }
}

fn parse_seconds_range(value: &str, path: &str) -> Result<(u64, Option<u64>), ConfigError> {
    let (from, to) = value
        .split_once('-')
        .map_or((value, None), |(from, to)| (from, Some(to)));
    let from = from
        .parse::<u64>()
        .map_err(|_| invalid_value(path, "ticket lifetime must be an unsigned integer or range"))?;
    let to = to
        .map(|value| {
            value.parse::<u64>().map_err(|_| {
                invalid_value(path, "ticket lifetime must be an unsigned integer or range")
            })
        })
        .transpose()?;
    if to.is_some_and(|to| from > to) {
        return Err(invalid_value(
            path,
            "ticket lifetime range cannot be inverted",
        ));
    }
    Ok((from, to))
}

pub(crate) fn parse_public_key(value: &str, path: &str) -> Result<VlessPublicKey, ConfigError> {
    match value.len() {
        43 => decode_base64url(value, X25519_KEY_LEN, path)?
            .try_into()
            .map(VlessPublicKey::X25519)
            .map_err(|_| invalid_value(path, "invalid X25519 public-key length")),
        1_579 => decode_base64url(value, MLKEM768_PUBLIC_KEY_LEN, path)?
            .into_boxed_slice()
            .try_into()
            .map(VlessPublicKey::MlKem768)
            .map_err(|_| invalid_value(path, "invalid ML-KEM-768 public-key length")),
        _ => Err(invalid_value(
            path,
            "VLESS outbound keys must decode to 32 or 1184 bytes",
        )),
    }
}

pub(crate) fn parse_secret_key(value: &str, path: &str) -> Result<VlessSecretKey, ConfigError> {
    match value.len() {
        43 => decode_secret_fixed_base64url(value, path).map(VlessSecretKey::X25519),
        86 => decode_secret_fixed_base64url(value, path).map(VlessSecretKey::MlKem768),
        _ => Err(invalid_value(
            path,
            "VLESS inbound keys must decode to 32 or 64 bytes",
        )),
    }
}

fn parse_inbound_flow(value: &str, path: &str) -> Result<VlessFlow, ConfigError> {
    match value {
        "" => Ok(VlessFlow::None),
        VISION_FLOW => Ok(VlessFlow::Vision),
        _ => Err(unsupported_value(path)),
    }
}

fn parse_outbound_flow(value: &str, path: &str) -> Result<VlessFlow, ConfigError> {
    match value {
        "" => Ok(VlessFlow::None),
        VISION_FLOW => Ok(VlessFlow::Vision),
        "xtls-rprx-vision-udp443" => Ok(VlessFlow::VisionUdp443),
        _ => Err(unsupported_value(path)),
    }
}

fn parse_xray_uuid(input: &str, path: &str) -> Result<[u8; 16], ConfigError> {
    let bytes = input.as_bytes();
    if bytes.len() < 32 || bytes.len() > 36 {
        if bytes.is_empty() || bytes.len() > 30 {
            return Err(invalid_value(path, "invalid VLESS UUID"));
        }
        return Ok(uuid_v5_nil(bytes));
    }

    let groups = [8_usize, 4, 4, 4, 12];
    let mut source = bytes;
    let mut output = [0_u8; 16];
    let mut offset = 0;
    for group in groups {
        if let Some(rest) = source.strip_prefix(b"-") {
            source = rest;
        }
        let Some((segment, rest)) = source.split_at_checked(group) else {
            return Err(invalid_value(path, "invalid VLESS UUID"));
        };
        let (pairs, _) = segment.as_chunks::<2>();
        for &[hi, lo] in pairs {
            let high = hex_value(hi).ok_or_else(|| invalid_value(path, "invalid VLESS UUID"))?;
            let low = hex_value(lo).ok_or_else(|| invalid_value(path, "invalid VLESS UUID"))?;
            let Some(slot) = output.get_mut(offset) else {
                return Err(invalid_value(path, "invalid VLESS UUID"));
            };
            *slot = (high << 4) | low;
            offset += 1;
        }
        source = rest;
    }
    Ok(output)
}

pub(crate) fn uuid_v5_nil(input: &[u8]) -> [u8; 16] {
    let mut namespaced = Zeroizing::new(Vec::with_capacity(16 + input.len()));
    namespaced.extend_from_slice(&[0_u8; 16]);
    namespaced.extend_from_slice(input);
    let digest = legacy_sha1::digest(&namespaced);
    let mut uuid = [0_u8; 16];
    for (dst, &src) in uuid.iter_mut().zip(digest.iter()) {
        *dst = src;
    }
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    uuid
}

pub(crate) fn parse_address(value: String, path: &str) -> Result<AddressPlan, ConfigError> {
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return Err(invalid_value(
            path,
            "address must be non-empty and contain no whitespace",
        ));
    }
    if value.starts_with("env:") {
        return Err(ConfigError::new(
            path,
            ConfigErrorKind::UnsupportedField {
                field: "address".to_owned(),
            },
        ));
    }
    let candidate = value
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(&value);
    Ok(candidate.parse::<IpAddr>().map_or_else(
        |_| AddressPlan::Domain(value),
        |address| match address {
            IpAddr::V6(address) => address
                .to_ipv4_mapped()
                .map_or(AddressPlan::Ip(IpAddr::V6(address)), |address| {
                    AddressPlan::Ip(IpAddr::V4(address))
                }),
            address @ IpAddr::V4(_) => AddressPlan::Ip(address),
        },
    ))
}

fn require_port(port: u16, path: &str) -> Result<u16, ConfigError> {
    if port == 0 {
        Err(invalid_value(path, "VLESS endpoint port must be non-zero"))
    } else {
        Ok(port)
    }
}

fn reject_account_extensions(
    parent: &str,
    reverse: Option<&Value>,
    testpre: u32,
    testseed: &[u32],
) -> Result<(), ConfigError> {
    if reverse.is_some() {
        return Err(unsupported_field(parent, "reverse"));
    }
    if testpre != 0 {
        return Err(unsupported_field(parent, "testpre"));
    }
    if !testseed.is_empty() {
        return Err(unsupported_field(parent, "testseed"));
    }
    Ok(())
}

fn take_optional_array(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<Vec<Value>>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(values)) => Ok(Some(values)),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "array" },
        )),
    }
}

fn take_optional_value(object: &mut JsonObject, field: &str) -> Result<Option<Value>, ConfigError> {
    Ok(object.take(field)?.filter(|value| !value.is_null()))
}

fn take_optional_string(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<String>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_string_or_empty(object: &mut JsonObject, field: &str) -> Result<String, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "string" },
        )),
    }
}

fn take_u16_or_zero(object: &mut JsonObject, field: &str) -> Result<u16, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(value)) => value
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| {
                ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "u16" })
            }),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "unsigned 16-bit integer",
            },
        )),
    }
}

fn take_u32_or_zero(object: &mut JsonObject, field: &str) -> Result<u32, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(value)) => value
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| {
                ConfigError::new(path, ConfigErrorKind::IntegerOutOfRange { target: "u32" })
            }),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType {
                expected: "unsigned 32-bit integer",
            },
        )),
    }
}

fn take_u32_array_or_empty(object: &mut JsonObject, field: &str) -> Result<Vec<u32>, ConfigError> {
    let path = object.field_path(field);
    match object.take(field)? {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) => values
            .into_iter()
            .enumerate()
            .map(|(index, value)| {
                value
                    .as_u64()
                    .and_then(|value| u32::try_from(value).ok())
                    .ok_or_else(|| {
                        ConfigError::new(
                            format!("{path}[{index}]"),
                            ConfigErrorKind::IntegerOutOfRange { target: "u32" },
                        )
                    })
            })
            .collect(),
        Some(_) => Err(ConfigError::new(
            path,
            ConfigErrorKind::WrongType { expected: "array" },
        )),
    }
}

fn missing_field(parent: &str, field: &str) -> ConfigError {
    ConfigError::new(
        field_path(parent, field),
        ConfigErrorKind::MissingField {
            field: field.to_owned(),
        },
    )
}

fn unsupported_field(parent: &str, field: &str) -> ConfigError {
    ConfigError::new(
        field_path(parent, field),
        ConfigErrorKind::UnsupportedField {
            field: field.to_owned(),
        },
    )
}

fn unsupported_value(path: &str) -> ConfigError {
    ConfigError::new(
        path,
        ConfigErrorKind::InvalidValue {
            reason: "value is outside the implemented VLESS compatibility surface",
        },
    )
}

fn invalid_value(path: &str, reason: &'static str) -> ConfigError {
    ConfigError::new(path, ConfigErrorKind::InvalidValue { reason })
}

const fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
    const X25519_ZERO: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn clients_alias_overrides_users_and_inherits_global_flow() {
        let plan = parse_vless_inbound_json(&format!(
            r#"{{
                "users":[{{"id":"bad"}}],
                "clients":[{{"id":"{UUID}","email":"private@example.com","level":3}}],
                "decryption":"none","flow":"xtls-rprx-vision"
            }}"#
        ))
        .unwrap();
        assert_eq!(plan.users().len(), 1);
        assert_eq!(plan.users()[0].flow(), VlessFlow::Vision);
        assert_eq!(plan.users()[0].level(), 3);
        let debug = format!("{:?}", plan.users()[0]);
        assert!(!debug.contains(UUID));
        assert!(!debug.contains("private@example.com"));
    }

    #[test]
    fn parses_short_ids_with_xray_legacy_sha1_semantics() {
        let id = parse_xray_uuid("example", "$.id").unwrap();
        assert_eq!(
            id,
            [
                0xfe, 0xb5, 0x44, 0x31, 0x30, 0x1b, 0x52, 0xbb, 0xa6, 0xdd, 0xe1, 0xe9, 0x3e, 0x81,
                0xbb, 0x9e,
            ]
        );
        assert_eq!(id[6] >> 4, 5);
        assert_eq!(id[8] >> 6, 2);
    }

    #[test]
    fn preserves_xray_loose_uuid_group_parsing() {
        let id = parse_xray_uuid("00112233445566778899aabbccddeeffjunk", "$.id").unwrap();
        assert_eq!(
            id,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ]
        );
        assert!(parse_xray_uuid("1234567890123456789012345678901", "$.id").is_err());
    }

    #[test]
    fn parses_simplified_outbound_and_shadows_vnext() {
        let plan = parse_vless_outbound_json(&format!(
            r#"{{
                "address":"edge.example","port":443,"id":"{UUID}",
                "flow":"xtls-rprx-vision","encryption":"none",
                "vnext":[{{"definitely":"ignored"}}]
            }}"#
        ))
        .unwrap();
        assert_eq!(
            plan.address(),
            &AddressPlan::Domain("edge.example".to_owned())
        );
        assert_eq!(plan.port(), 443);
        assert_eq!(plan.user().flow(), VlessFlow::Vision);
        assert!(matches!(
            plan.user().encryption(),
            VlessOutboundEncryptionPlan::None
        ));
    }

    #[test]
    fn normalizes_bracketed_and_mapped_ip_literals() {
        assert_eq!(
            parse_address("[2001:db8::1]".to_owned(), "$.address").unwrap(),
            AddressPlan::Ip("2001:db8::1".parse().unwrap())
        );
        assert_eq!(
            parse_address("::ffff:192.0.2.1".to_owned(), "$.address").unwrap(),
            AddressPlan::Ip("192.0.2.1".parse().unwrap())
        );
    }

    #[test]
    fn parses_target_mlkem_encryption_and_zeroizes_server_material() {
        let mlkem_public = "A".repeat(1_579);
        let mlkem_seed = "A".repeat(86);
        let outbound = parse_vless_outbound_json(&format!(
            r#"{{"vnext":[{{"address":"edge.example","port":443,"users":[{{
                "id":"{UUID}","encryption":"mlkem768x25519plus.random.1rtt.100-111-1111.75-0-111.{X25519_ZERO}.{mlkem_public}"
            }}]}}]}}"#
        ))
        .unwrap();
        let VlessOutboundEncryptionPlan::MlKem768X25519Plus {
            xor_mode,
            round_trip,
            padding,
            public_keys,
        } = outbound.user().encryption()
        else {
            panic!("expected encrypted outbound");
        };
        assert_eq!(*xor_mode, VlessXorMode::Random);
        assert_eq!(*round_trip, VlessRoundTrip::OneRtt);
        assert_eq!(padding.as_ref().unwrap().lengths().len(), 1);
        assert_eq!(public_keys.len(), 2);

        let inbound = parse_vless_inbound_json(&format!(
            r#"{{"users":[],"decryption":"mlkem768x25519plus.random.1800-3000s.100-111-1111.75-0-111.{mlkem_seed}.{X25519_ZERO}"}}"#
        ))
        .unwrap();
        let debug = format!("{:?}", inbound.decryption());
        assert!(debug.contains("secret_key_count"));
        assert!(!debug.contains(&mlkem_seed));
        assert!(!debug.contains(X25519_ZERO));
        assert_eq!(inbound.decryption().secret_keys().len(), 2);
    }

    #[test]
    fn rejects_effective_extensions_and_invalid_composition() {
        let reverse = parse_vless_outbound_json(&format!(
            r#"{{"address":"edge.example","port":443,"id":"{UUID}","encryption":"none","reverse":{{}}}}"#
        ))
        .unwrap_err();
        assert_eq!(reverse.path(), "$.reverse");

        let fallback = parse_vless_inbound_json(&format!(
            r#"{{"users":[{{"id":"{UUID}"}}],"decryption":"mlkem768x25519plus.native.0s.{X25519_ZERO}","fallbacks":[]}}"#
        ))
        .unwrap_err();
        assert_eq!(fallback.path(), "$.fallbacks");
    }

    #[test]
    fn rejects_nonzero_port_and_padding_failures_at_source_paths() {
        let port = parse_vless_outbound_json(&format!(
            r#"{{"address":"edge.example","id":"{UUID}","encryption":"none"}}"#
        ))
        .unwrap_err();
        assert_eq!(port.path(), "$.port");

        let padding = parse_vless_outbound_json(&format!(
            r#"{{"address":"edge.example","port":443,"id":"{UUID}","encryption":"mlkem768x25519plus.native.1rtt.50-1-2.{X25519_ZERO}"}}"#
        ))
        .unwrap_err();
        assert_eq!(padding.path(), "$.encryption");
    }
}
