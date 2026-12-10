// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Full-stack `vless_xhttp_client` duplex & H3 close-scope ownership tests
//! retained in `weneed-runtime` because they exercise `VlessTcpService`,
//! `serve_socks_session`, and `SocksSessionDispatcher`.

#[allow(unused_imports, reason = "shared test harness import consumed by included duplex and H3 close-scope submodules")]
use std::io::{self, Cursor, Read, Write};
use std::net::{IpAddr, SocketAddr};
#[allow(unused_imports, reason = "shared test harness import consumed by included duplex and H3 close-scope submodules")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[allow(unused_imports, reason = "shared test harness import consumed by included duplex and H3 close-scope submodules")]
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[allow(unused_imports, reason = "shared test harness import consumed by included duplex and H3 close-scope submodules")]
use bytes::Bytes;
#[allow(unused_imports, reason = "shared test harness import consumed by included duplex and H3 close-scope submodules")]
use http::Request;
#[allow(unused_imports, reason = "shared test harness import consumed by included duplex and H3 close-scope submodules")]
use weneed_config_adapter::{OutboundHandlerPlan, parse_outbound_handler_json};
#[allow(unused_imports, reason = "shared test harness import consumed by included duplex and H3 close-scope submodules")]
use weneed_routing_core::{Destination as RoutingDestination, DomainName, Host, Network};
#[allow(unused_imports, reason = "shared test harness import consumed by included duplex and H3 close-scope submodules")]
use weneed_vless_wire::decode_request;

#[allow(unused_imports, reason = "shared test harness import consumed by included duplex and H3 close-scope submodules")]
use crate::vless::VlessOutboundRuntime;
use crate::vless_xhttp_client::*;
#[allow(unused_imports, reason = "shared test harness import consumed by included duplex and H3 close-scope submodules")]
use crate::xhttp_h2_parent::{H2RequestCancellation, RealityH2PacketParentPool};
#[allow(unused_imports, reason = "shared test harness import consumed by included duplex and H3 close-scope submodules")]
use crate::xhttp_packet_request::SystemPacketRequestRandom;
#[allow(unused_imports, reason = "shared test harness import consumed by included duplex and H3 close-scope submodules")]
use crate::xhttp_xmux::H2XmuxManager;
use crate::{
    AllowAllSocketPolicy, CancellationToken, H1PacketPoolPolicy, PlatformNetwork,
    PlatformNetworkCoverage, PlatformNetworkPurpose, RealityClientDeadlinePolicy,
};

const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

struct TestH2Driver(tokio::task::JoinHandle<()>);

impl TestH2Driver {
    async fn join(self) -> Result<(), tokio::task::JoinError> {
        self.0.await
    }
}

fn endpoint_policy() -> VlessXhttpClientEndpointPolicy {
    VlessXhttpClientEndpointPolicy::new(
        RealityClientDeadlinePolicy::new(
            Duration::from_secs(10),
            Duration::from_secs(3),
            Duration::from_secs(5),
            Duration::from_millis(20),
        )
        .unwrap(),
        Duration::from_secs(5),
        Duration::from_millis(20),
        Duration::from_secs(2),
    )
    .unwrap()
}

fn h1_endpoint_policy() -> VlessXhttpH1ClientEndpointPolicy {
    VlessXhttpH1ClientEndpointPolicy::new(
        H1PacketPoolPolicy::default(),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap()
}

fn platform(covered: bool) -> PlatformNetwork {
    let coverage = if covered {
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp)
    } else {
        PlatformNetworkCoverage::none()
    };
    PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage)
}

fn outbound(
    mode: &str,
    host: &str,
    outer_fields: &str,
    stream_fields: &str,
) -> OutboundHandlerPlan {
    outbound_with_flow(mode, host, outer_fields, stream_fields, "")
}

fn outbound_with_flow(
    mode: &str,
    host: &str,
    outer_fields: &str,
    stream_fields: &str,
    flow: &str,
) -> OutboundHandlerPlan {
    let flow = if flow.is_empty() {
        String::new()
    } else {
        format!(",\"flow\":\"{flow}\"")
    };
    parse_outbound_handler_json(&format!(
        r#"{{
            "protocol":"vless","tag":"proxy"{outer_fields},
            "settings":{{
                "address":"edge.example","port":8443,"id":"{ID}",
                "encryption":"none"{flow}
            }},
            "streamSettings":{{
                "network":"xhttp","security":"reality"{stream_fields},
                "realitySettings":{{
                    "fingerprint":"chrome","serverName":"reality.example",
                    "password":"{ZERO_KEY}","shortId":"1020304050607080"
                }},
                "xhttpSettings":{{
                    "mode":"{mode}","host":"{host}","path":"api",
                    "headers":{{"User-Agent":"chrome","X-Keep":"configured"}}
                }}
            }}
        }}"#,
    ))
    .unwrap()
}

async fn collect_packet_request_body(request: &mut Request<h2::RecvStream>) -> Vec<u8> {
    let mut payload = Vec::new();
    while let Some(data) = request.body_mut().data().await {
        let data = data.unwrap();
        request
            .body_mut()
            .flow_control()
            .release_capacity(data.len())
            .unwrap();
        payload.extend_from_slice(&data);
    }
    payload
}

mod duplex {
    include!("vless_xhttp_client_duplex_tests.rs");

    #[cfg(feature = "experimental-h3")]
    mod close_scope_ownership {
        include!("vless_xhttp_h3_close_scope_ownership_tests.rs");
    }
}
