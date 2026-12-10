// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Complete normal prepare/start -> DNS packet -> scoped native routing paths.
use super::*;

struct FixedPathRequired;
impl crate::PlatformSocketPolicy for FixedPathRequired {
    fn requires_network_path(&self) -> bool {
        true
    }
    fn protect(
        &self,
        _: crate::PlatformSocketDescriptor,
        _: crate::PlatformSocketRef<'_>,
    ) -> Result<(), crate::PlatformPolicyError> {
        Ok(())
    }
}

fn fixed_dns_authority(available: bool) -> crate::NetworkAuthority {
    crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: available.then_some(crate::PathId(7)),
        paths: vec![
            crate::NetworkPath::new(crate::PathId(7), Some(Ipv4Addr::LOCALHOST.into()))
                .with_available(available),
        ],
        resolver_view: 1,
    })
    .unwrap()
}

fn upstream_dns_config(endpoint: SocketAddr) -> Value {
    let mut value = direct_config();
    value["dns"] = json!({"queryStrategy":"UseIPv4","servers":[{"address":endpoint.ip().to_string(),"port":endpoint.port(),"queryStrategy":"UseIPv4","timeoutMs":1000}]});
    value
}

#[tokio::test]
async fn tun_dns_current_missing_fixed_path_replies_servfail_without_stale_drop() {
    let authority = fixed_dns_authority(false);
    let platform =
        PlatformNetwork::new(Arc::new(FixedPathRequired), PlatformNetworkCoverage::all())
            .with_network_authority(authority);
    let value = upstream_dns_config("127.0.0.1:9".parse().unwrap());
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let core = prepare(&value, platform.clone())
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    let destination = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 53);
    inject(
        &mut app,
        &UdpDatagram {
            source: source(1).into(),
            destination: destination.into(),
            payload: request("no-path.test", 0x2741),
        },
    )
    .await;
    tokio::time::timeout(BOUND, async {
        while core
            .dns_snapshot()
            .is_none_or(|snapshot| snapshot.responses + snapshot.stale_drops == 0)
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let observed = core.dns_snapshot().unwrap();
    let reply = if observed.responses != 0 {
        Some(receive(&mut app).await)
    } else {
        None
    };
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert!(report.configured_dns_joined);
    assert_eq!(
        observed.stale_drops, 0,
        "a failure in the current scope must produce SERVFAIL"
    );
    let reply = reply.expect("current missing path response");
    assert_eq!(
        (reply.source, reply.destination),
        (destination.into(), source(1).into())
    );
    assert_eq!(&reply.payload[..2], &0x2741_u16.to_be_bytes());
    assert_eq!(reply.payload[3] & 15, 2);
    assert_eq!(observed.responses, 1);
    assert_eq!(observed.failed, 1);
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(report.network_active_leases, 0);
}

#[tokio::test]
async fn tun_dns_old_scope_upstream_reply_is_dropped_after_current_view_changes() {
    let upstream = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let endpoint = upstream.local_addr().unwrap();
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let mut bytes = [0_u8; 512];
        let (count, peer) = upstream.recv_from(&mut bytes).await.unwrap();
        entered.send(()).unwrap();
        released.await.unwrap();
        let mut answer = bytes[..count].to_vec();
        answer[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        answer[6..8].copy_from_slice(&1_u16.to_be_bytes());
        answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        upstream.send_to(&answer, peer).await.unwrap();
    });
    let authority = fixed_dns_authority(true);
    let platform =
        PlatformNetwork::new(Arc::new(FixedPathRequired), PlatformNetworkCoverage::all())
            .with_network_authority(authority.clone());
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let core = prepare(&upstream_dns_config(endpoint), platform.clone())
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    inject(
        &mut app,
        &UdpDatagram {
            source: source(1).into(),
            destination: SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 53).into(),
            payload: request("late-scope.test", 0x2742),
        },
    )
    .await;
    tokio::time::timeout(BOUND, ready).await.unwrap().unwrap();
    authority
        .apply_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 2,
            default_ipv4: Some(crate::PathId(7)),
            paths: vec![crate::NetworkPath::new(
                crate::PathId(7),
                Some(Ipv4Addr::LOCALHOST.into()),
            )],
            resolver_view: 2,
        })
        .unwrap();
    release.send(()).unwrap();
    upstream_task.await.unwrap();
    tokio::time::timeout(BOUND, async {
        while core
            .dns_snapshot()
            .is_none_or(|snapshot| snapshot.stale_drops == 0)
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let unexpected_reply = app.try_recv().unwrap();
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert!(report.configured_dns_joined);
    assert!(unexpected_reply.is_none());
    let final_dns = report.dns.unwrap();
    assert_eq!(final_dns.responses, 0);
    assert_eq!(final_dns.stale_drops, 1);
    assert_eq!(report.network_active_leases, 0);
}

fn request(name: &str, id: u16) -> Vec<u8> {
    let mut bytes = vec![0; 12];
    bytes[..2].copy_from_slice(&id.to_be_bytes());
    bytes[2] = 1;
    bytes[5] = 1;
    for label in name.split('.') {
        bytes.push(u8::try_from(label.len()).unwrap());
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes.extend_from_slice(&[0, 1, 0, 1]);
    bytes
}
fn dns_config(outbounds: Value, rules: Value) -> Value {
    let mut value = configuration(outbounds, rules);
    value["dns"] = json!({"queryStrategy":"UseIPv4","hosts":{
        "direct.test":"127.0.0.1", "other.test":"127.0.0.1", "proxy.test":"203.0.113.10"
    }});
    value
}
async fn query(link: &mut MemoryPacketIo, client: SocketAddrV4, name: &str) {
    let bytes = request(name, 0x2718);
    let destination = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 53);
    inject(
        link,
        &UdpDatagram {
            source: client.into(),
            destination: destination.into(),
            payload: bytes.clone(),
        },
    )
    .await;
    let reply = receive(link).await;
    assert_eq!(
        (reply.source, reply.destination),
        (destination.into(), client.into())
    );
    assert_eq!(&reply.payload[..2], &bytes[..2]);
    assert_eq!(reply.payload[3] & 15, 0);
    assert!(u16::from_be_bytes([reply.payload[6], reply.payload[7]]) > 0);
}

#[tokio::test]
async fn tun_dns_normal_entry_domain_identity_selects_direct_for_tcp_and_udp() {
    for strategy in ["AsIs", "IPIfNonMatch", "IPOnDemand"] {
        let echo = Echo::start().await;
        let target = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let tcp_address = ipv4(target.local_addr().unwrap());
        let target_task = tokio::spawn(async move {
            let (mut socket, _) = target.accept().await.unwrap();
            let mut bytes = Vec::new();
            socket.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"tcp-domain-upload");
            socket.write_all(b"tcp-domain-reply").await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let mut value = dns_config(
            json!([{"tag":"block","protocol":"blackhole"},{"tag":"direct","protocol":"freedom"}]),
            json!([{"type":"field","domain":["full:direct.test"],"outboundTag":"direct"}]),
        );
        value["dns"]["hosts"]["direct.test"] = json!(["127.0.0.1", "127.0.0.2"]);
        value["routing"]["domainStrategy"] = json!(strategy);
        let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core = prepare(&value, network())
            .start(device, TunTcpConfig::default())
            .await
            .unwrap();
        query(&mut app, source(1), "direct.test").await;
        // Preserve the packet's second DNS address in packet replies/records,
        // while the unchanged Freedom domain policy dials its selected first.
        let original_udp = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), echo.target.port());
        let original_tcp = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), tcp_address.port());
        let udp = datagram(source(1), original_udp, 31, 7);
        inject(&mut app, &udp).await;
        let reply = receive(&mut app).await;
        assert_eq!(reply.payload, udp.payload);
        assert_eq!(reply.source, std::net::SocketAddr::V4(original_udp));
        let (client, mut stream, _) =
            spawn_client(app, TunTcpConfig::default(), source(1), original_tcp).unwrap();
        tokio::time::timeout(BOUND, async {
            stream.write_all(b"tcp-domain-upload").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"tcp-domain-reply");
        })
        .await
        .unwrap();
        target_task.await.unwrap();
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:#?}");
        assert!(report.configured_dns_joined);
        assert!(
            report
                .records
                .iter()
                .any(
                    |record| record.logical_domain.as_deref() == Some("direct.test")
                        && record.outbound_index == Some(1)
                )
        );
        assert!(
            report
                .udp
                .records
                .iter()
                .any(
                    |record| record.logical_domain.as_deref() == Some("direct.test")
                        && record.outbound_index == Some(1)
                )
        );
        assert_eq!(report.records[0].destination, std::net::SocketAddr::V4(original_tcp));
        assert_eq!(report.udp.records[0].destination, std::net::SocketAddr::V4(original_udp));
        assert_eq!(report.dns.unwrap().associations, 0);
        client.stop().await.unwrap();
        assert_eq!(echo.finish().await.len(), 1);
        eprintln!(
            "TUN_DNS_DOMAIN strategy={strategy} original=127.0.0.2 actual_direct=127.0.0.1 tcp=direct udp=direct clean=true"
        );
    }
}

#[tokio::test]
async fn tun_dns_client_isolation_conflict_fallback_and_existing_udp_lease() {
    let echo = Echo::start().await;
    let value = dns_config(
        json!([{"tag":"block","protocol":"blackhole"},{"tag":"direct","protocol":"freedom"}]),
        json!([{"type":"field","domain":["full:direct.test"],"outboundTag":"direct"}]),
    );
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let core = prepare(&value, network())
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    // Both clients use the same DNS ID and receive the same real IPv4 address.
    let destination = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 53);
    for (client, name) in [(source(1), "direct.test"), (source(2), "other.test")] {
        inject(
            &mut app,
            &UdpDatagram {
                source: client.into(),
                destination: destination.into(),
                payload: request(name, 19),
            },
        )
        .await;
    }
    let mut replies = vec![receive(&mut app).await, receive(&mut app).await];
    replies.sort_by_key(|reply| reply.destination);
    assert_eq!(replies[0].destination, std::net::SocketAddr::V4(source(1)));
    assert_eq!(replies[1].destination, std::net::SocketAddr::V4(source(2)));
    for reply in replies {
        assert_eq!(&reply.payload[..2], &19u16.to_be_bytes());
    }
    let admitted = datagram(source(1), echo.target, 13, 2);
    inject(&mut app, &admitted).await;
    assert_eq!(receive(&mut app).await.payload, admitted.payload);
    inject(&mut app, &datagram(source(2), echo.target, 17, 3)).await;
    wait(&core, |snapshot| snapshot.blocked_datagrams == 1).await;
    query(&mut app, source(1), "other.test").await;
    let mut fresh = source(1);
    fresh.set_port(fresh.port() + 100);
    inject(&mut app, &datagram(fresh, echo.target, 19, 4)).await;
    wait(&core, |snapshot| snapshot.blocked_datagrams == 2).await;
    // An established session retains its original route and physical lease.
    inject(&mut app, &admitted).await;
    assert_eq!(receive(&mut app).await.payload, admitted.payload);
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert_eq!(report.dns.unwrap().ambiguous, 1);
    let conflict = report
        .udp
        .records
        .iter()
        .find(|record| record.source == std::net::SocketAddr::V4(fresh))
        .unwrap();
    assert_eq!(conflict.logical_domain, None);
    assert_eq!(conflict.outbound_index, Some(0));
    let isolated = report
        .udp
        .records
        .iter()
        .find(|record| record.source == std::net::SocketAddr::V4(source(2)))
        .unwrap();
    assert_eq!(isolated.logical_domain.as_deref(), Some("other.test"));
    assert_eq!(isolated.outbound_index, Some(0));
    assert_eq!(echo.finish().await.len(), 2);
}

#[tokio::test]
async fn tun_dns_rule_order_preserves_three_domain_strategies() {
    for (strategy, expected) in [("AsIs", 0), ("IPIfNonMatch", 0), ("IPOnDemand", 1)] {
        let echo = Echo::start().await;
        let mut value = dns_config(
            json!([{"tag":"block","protocol":"blackhole"},{"tag":"direct","protocol":"freedom"}]),
            json!([
                {"type":"field","ip":["127.0.0.1/32"],"outboundTag":"direct"},
                {"type":"field","domain":["full:direct.test"],"outboundTag":"block"}
            ]),
        );
        value["routing"]["domainStrategy"] = json!(strategy);
        let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core = prepare(&value, network())
            .start(device, TunTcpConfig::default())
            .await
            .unwrap();
        query(&mut app, source(1), "direct.test").await;
        inject(&mut app, &datagram(source(1), echo.target, 11, 1)).await;
        if expected == 1 {
            assert_eq!(receive(&mut app).await.payload.len(), 11);
        } else {
            wait(&core, |snapshot| snapshot.blocked_datagrams == 1).await;
        }
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:#?}");
        assert_eq!(report.udp.records[0].outbound_index, Some(expected));
        assert_eq!(echo.finish().await.len(), usize::from(expected == 1));
    }
}

#[tokio::test]
async fn tun_dns_verified_domain_reaches_actual_tcp_and_udp_vless_headers() {
    use std::io::{Read, Write};
    use weneed_vless_session::{Account, AccountRegistry, InboundSession};
    use weneed_vless_wire::{Address, Command, HeaderAddons};
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let registry = AccountRegistry::new();
        let mut uuid = [0u8; 16];
        uuid[15] = 1;
        registry
            .add(Account::new(uuid, String::new(), 0, String::new()))
            .unwrap();
        for command in [Command::Udp, Command::Tcp] {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(BOUND)).unwrap();
            socket.set_write_timeout(Some(BOUND)).unwrap();
            let session = InboundSession::new()
                .read_request(&mut socket, &registry)
                .unwrap();
            assert_eq!(session.request().command(), command);
            let destination = session.request().destination().unwrap();
            assert_eq!(
                destination.address,
                Address::Domain("proxy.test".to_owned())
            );
            assert_eq!(destination.port, 4567);
            session
                .send_response(&mut socket, HeaderAddons::default())
                .unwrap();
            if command == Command::Udp {
                let bytes = weneed_vless_wire::decode_datagram(&mut socket).unwrap();
                assert_eq!(bytes, b"udp-domain-wire");
                weneed_vless_wire::encode_datagram(&mut socket, &bytes).unwrap();
            } else {
                let mut bytes = Vec::new();
                socket.read_to_end(&mut bytes).unwrap();
                assert_eq!(bytes, b"tcp-domain-wire");
                socket.write_all(b"tcp-proxy-reply").unwrap();
            }
            socket.shutdown(std::net::Shutdown::Both).unwrap();
        }
    });
    let value = dns_config(
        json!([
            {"tag":"block","protocol":"blackhole"},
            {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":proxy.port(),"users":[{"id":"00000000-0000-0000-0000-000000000001","encryption":"none"}]}]},"streamSettings":{"network":"raw","security":"none"}}
        ]),
        json!([{"type":"field","domain":["full:proxy.test"],"outboundTag":"proxy"}]),
    );
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let core = prepare(&value, network())
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    query(&mut app, source(1), "proxy.test").await;
    let destination = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 4567);
    inject(
        &mut app,
        &UdpDatagram {
            source: source(1).into(),
            destination: destination.into(),
            payload: b"udp-domain-wire".to_vec(),
        },
    )
    .await;
    assert_eq!(receive(&mut app).await.payload, b"udp-domain-wire");
    let (client, mut stream, _) =
        spawn_client(app, TunTcpConfig::default(), source(1), destination).unwrap();
    tokio::time::timeout(BOUND, async {
        stream.write_all(b"tcp-domain-wire").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"tcp-proxy-reply");
    })
    .await
    .unwrap();
    peer.join().unwrap();
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert_eq!(
        report.udp.records[0].logical_domain.as_deref(),
        Some("proxy.test")
    );
    assert_eq!(report.udp.records[0].outbound_index, Some(1));
    assert_eq!(
        report.records[0].logical_domain.as_deref(),
        Some("proxy.test")
    );
    assert_eq!(report.records[0].outbound_index, Some(1));
    client.stop().await.unwrap();
}

#[tokio::test]
async fn tun_dns_identity_scope_is_required_even_for_as_is_blackhole() {
    use crate::{
        NetworkAdmissionError, NetworkAuthority, NetworkPath, NetworkSourceSnapshot, PathId,
        PlatformNetworkError, TcpDispatchError,
    };
    use weneed_routing_core::{Destination, Host, Network};
    let initial = NetworkSourceSnapshot {
        source_epoch: 81,
        accepted_sequence: 1,
        default_ipv4: Some(PathId(7)),
        paths: vec![NetworkPath::new(
            PathId(7),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        )],
        resolver_view: 1,
    };
    let authority = NetworkAuthority::from_snapshot(initial.clone()).unwrap();
    let platform = network().with_network_authority(authority.clone());
    let value = configuration(
        json!([{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}]),
        json!([{"type":"field","domain":["full:identity.test"],"outboundTag":"block"}]),
    );
    let config = parse_core_config_json(&value.to_string()).unwrap();
    let bundle = crate::tcp_outbound::raw::prepare_tun(
        &config,
        NoDns,
        FirstAddress,
        platform.clone(),
        policy(),
        None,
        None,
    )
    .unwrap();
    let scope = authority.resolver_scope();
    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
    let logical = Destination::new(
        Network::Udp,
        Host::Domain(DomainName::new("identity.test").unwrap()),
        9,
    );
    let cancel = CancellationToken::new();
    let deadline = std::time::Instant::now() + BOUND;
    let current = bundle
        .udp
        .as_ref()
        .unwrap()
        .open_destination(target.into(), logical.clone(), deadline, &cancel, Some(scope), None)
        .await
        .unwrap();
    assert_eq!(current.outbound_index, 1);
    assert!(current.connection.is_none());
    let mut changed = initial;
    changed.accepted_sequence = 2;
    changed.resolver_view = 2;
    authority.apply_snapshot(changed).unwrap();
    let stale = bundle
        .udp
        .as_ref()
        .unwrap()
        .open_destination(target.into(), logical, deadline, &cancel, Some(scope), None)
        .await;
    assert!(matches!(
        stale,
        Err(crate::tun_udp_outbound::TunUdpError::Dispatch(
            TcpDispatchError::Platform(PlatformNetworkError::NetworkAdmission(
                NetworkAdmissionError::StaleResolverScope
            ))
        ))
    ));
    let pending = crate::PendingSocksConnect::new(
        crate::SocksConnectHost::Domain(b"identity.test".to_vec().into()),
        9,
        Vec::new(),
    );
    let stale = bundle
        .dispatcher
        .dispatch_socks_scoped(&pending, None, deadline, &cancel, Some(scope), None)
        .await;
    assert!(matches!(
        stale,
        Err(TcpDispatchError::Platform(
            PlatformNetworkError::NetworkAdmission(NetworkAdmissionError::StaleResolverScope)
        ))
    ));
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(authority.snapshot().active_leases, 0);
}
