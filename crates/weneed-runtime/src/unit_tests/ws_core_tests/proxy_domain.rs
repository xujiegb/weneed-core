// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The proxy domain, HTTP Host, TLS identity and tunneled target remain
//! distinct through the public default Core startup and resolution paths.

use super::*;

struct OneProxyResolver {
    expected: &'static str,
    calls: Arc<Mutex<Vec<String>>>,
}

impl Resolver for OneProxyResolver {
    fn lookup(&self, domain: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        assert_eq!(
            domain.as_str(),
            self.expected,
            "resolver received a business target or rewritten proxy"
        );
        let mut calls = self.calls.lock().unwrap();
        calls.push(domain.as_str().to_owned());
        assert_eq!(
            calls.len(),
            1,
            "one physical proxy plan must resolve once at startup"
        );
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

pub(super) fn run(configured: bool) {
    let case = if configured { CASES[1] } else { CASES[0] };
    let proxy = if configured {
        "configured-proxy.ws-core.invalid"
    } else {
        "injected-proxy.ws-core.invalid"
    };
    let expected_host = if configured { TLS_NAME } else { proxy };
    let certificates = Certificates::new(if configured {
        "proxy-configured"
    } else {
        "proxy-injected"
    });
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let server_address = reservation.local_addr().unwrap();
    let mut server_config = server_value(case, server_address, &certificates, false);
    server_config["inbounds"][0]["streamSettings"]["wsSettings"]["host"] = json!(expected_host);
    drop(reservation);
    let server = start_server_value(&server_config);

    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut value = client_value(
        case,
        reservation.local_addr().unwrap(),
        server_address,
        &certificates,
        false,
    );
    value["outbounds"][1]["settings"]["address"] = json!(proxy);
    value["outbounds"][1]["streamSettings"]["wsSettings"]
        .as_object_mut()
        .unwrap()
        .remove("host");
    let calls = Arc::new(Mutex::new(Vec::new()));
    let prepared = if configured {
        value["dns"] = json!({"hosts":{(format!("full:{proxy}")):"127.0.0.1"}});
        ConfiguredCoreInstanceBuilder::new(
            parse_core_config_json(&value.to_string()).unwrap(),
            FirstAddress,
            platform(),
            policy(),
        )
        .prepare()
        .unwrap()
    } else {
        CoreInstanceBuilder::new(
            parse_core_config_json(&value.to_string()).unwrap(),
            OneProxyResolver {
                expected: proxy,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
            platform(),
            policy(),
        )
        .prepare()
        .unwrap()
    };
    assert!(
        calls.lock().unwrap().is_empty(),
        "prepare must not resolve a proxy"
    );
    drop(reservation);
    // Configured startup must start its DNS owner before resolving the WS
    // endpoint. A resolver-not-ready bootstrap error is a real test failure.
    let client = prepared.start().unwrap();
    if !configured {
        assert_eq!(*calls.lock().unwrap(), vec![proxy.to_owned()]);
    }
    let target = TargetPeer::spawn(1, payload(70_003, 17), payload(79_111, 29));
    exchange(client.listener_addrs()[0], target.address, case, 0);
    target.join();
    let (records, report) = finish_client_report(client, case);
    assert_client_direct(&records, false);
    if configured {
        let dns = report.configured_network().unwrap();
        assert_eq!(
            dns.lookups_succeeded(),
            1,
            "physical proxy lookup must occur once: {dns:?}"
        );
        assert_eq!(dns.lookups_failed(), 0, "{dns:?}");
        assert_eq!(
            (dns.udp_queries(), dns.configured_tcp_queries()),
            (0, 0),
            "configured hosts must not use an external DNS server"
        );
    } else {
        assert_eq!(*calls.lock().unwrap(), vec![proxy.to_owned()]);
        assert!(report.configured_network().is_none());
    }
    let _ = finish_server(server, case, 1);
    eprintln!(
        "WS_PROXY_DOMAIN configured={configured} original_proxy={proxy} resolved_ip=127.0.0.1 expected_http_host={expected_host} tls_identity={} business_target={TARGET_DOMAIN} physical_lookup_count=1",
        if configured { TLS_NAME } else { "none" }
    );
}
