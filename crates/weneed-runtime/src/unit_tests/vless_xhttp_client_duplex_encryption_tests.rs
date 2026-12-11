// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

// These tests run real Encryption handshakes and authenticated records over a
// controlled packet adapter. The SOCKS leg is TCP; the packet leg is a channel,
// so these are not physical H1/H2/H3 or Go interoperability measurements.
// Exact ACKs below are controlled adapter outcomes, not network ACK evidence.

struct DEncryptedPeer {
    incoming: std::sync::mpsc::Receiver<Vec<u8>>,
    current: Cursor<Vec<u8>>,
    response: std::sync::mpsc::Sender<Vec<u8>>,
    session: Arc<DControlledSession>,
    cancellation: CancellationToken,
    deadline: Instant,
}

impl Read for DEncryptedPeer {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        loop {
            let count = self.current.read(output)?;
            if count != 0 || output.is_empty() {
                return Ok(count);
            }
            // Drain bytes already accepted before observing closure. Otherwise
            // a racing cancellation could hide a duplicate or partial record.
            match self.incoming.try_recv() {
                Ok(bytes) => {
                    self.current = Cursor::new(bytes);
                    continue;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => return Ok(0),
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
            if self.session.closed.load(Ordering::Acquire) || self.cancellation.is_cancelled() {
                return Ok(0);
            }
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "encrypted peer bound",
                ));
            }
            match self
                .incoming
                .recv_timeout(remaining.min(Duration::from_millis(10)))
            {
                Ok(bytes) => self.current = Cursor::new(bytes),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Ok(0),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

impl Write for DEncryptedPeer {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.response.send(input.to_vec()).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "encrypted response owner closed")
        })?;
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct DEncryptedObserved {
    payload: Vec<u8>,
    terminal_error: Option<io::ErrorKind>,
}

struct DEncryptedFixture {
    ready: UploadReadyVlessXhttpClientSession,
    session: Arc<DControlledSession>,
    validated: Arc<AtomicBool>,
    reader_closed: Arc<AtomicBool>,
    request_cancellation: CancellationToken,
    registry: Arc<VlessXhttpSessionRegistry>,
    peer: std::thread::JoinHandle<DEncryptedObserved>,
}

fn d_encryption_runtimes() -> (
    VlessOutboundRuntime,
    crate::vless_encryption_handshake::ServerEncryptionRuntime,
) {
    // Same fixed test-key derivation and bounded padding as existing VLESS
    // runtime/process fixtures. No external credentials or crypto substitutes.
    let secret = [0x41; weneed_vless_encryption::X25519_KEY_LEN];
    let public = weneed_vless_encryption::x25519_public_key(&secret).unwrap();
    let encode = |bytes: &[u8]| {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut result = String::new();
        for chunk in bytes.chunks(3) {
            let value = (u32::from(chunk[0]) << 16)
                | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
                | u32::from(*chunk.get(2).unwrap_or(&0));
            for shift in [18, 12, 6, 0].into_iter().take(chunk.len() + 1) {
                result.push(char::from(ALPHABET[((value >> shift) & 63) as usize]));
            }
        }
        result
    };
    let plan = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"peer","protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":443}},
                "settings":{{
                    "users":[{{"uuid":"{ID}"}}],
                    "decryption":{{
                        "scheme":"mlkem768x25519plus","mode":"random",
                        "ticketSecs":{{"min":60,"max":60}},
                        "padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}],
                        "privateKeys":["{}"]
                    }}
                }},
                "transport":{{"type":"tcp"}},
                "security":{{"type":"none"}}
            }}],
            "outbound":[{{
                "tag":"proxy","protocol":"vless",
                "server":{{"address":"edge.example","port":443}},
                "settings":{{
                    "uuid":"{ID}",
                    "encryption":{{
                        "scheme":"mlkem768x25519plus","mode":"random","rtt":"1rtt",
                        "padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}],
                        "publicKeys":["{}"]
                    }}
                }},
                "transport":{{"type":"tcp"}},
                "security":{{"type":"none"}}
            }}],
            "route":{{"rules":[],"final":"proxy"}}
        }}"#,
        encode(&secret),
        encode(&public)
    ))
    .unwrap();
    let weneed_config_adapter::OutboundProtocolPlan::Vless(outbound) = plan.outbounds()[0].protocol()
    else {
        panic!("expected VLESS outbound");
    };
    let inbound = plan.inbounds()[0].vless().unwrap();
    (
        VlessOutboundRuntime::from_plan(outbound).unwrap(),
        crate::vless_encryption_handshake::ServerEncryptionRuntime::from_plan(inbound.decryption())
            .unwrap()
            .unwrap(),
    )
}

fn d_encrypted_controlled(
    max_payload_bytes: usize,
    budget: Duration,
    peer_action: impl FnOnce(crate::EncryptedVlessStream<DEncryptedPeer>) -> DEncryptedObserved
    + Send
    + 'static,
) -> DEncryptedFixture {
    let (vless, encryption) = d_encryption_runtimes();
    let (response, incoming) = std::sync::mpsc::channel();
    let (uploaded, upload_receiver) = std::sync::mpsc::channel();
    let session = Arc::new(DControlledSession {
        written: Mutex::new(Vec::new()),
        closed: AtomicBool::new(false),
        observe: AtomicBool::new(true),
        failure: AtomicUsize::new(0),
        uploaded,
    });
    let cancellation = CancellationToken::new();
    let request_cancellation = CancellationToken::new();
    let validated = Arc::new(AtomicBool::new(false));
    let reader_closed = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + budget;
    let reader = DControlledReader {
        incoming,
        current: Cursor::new(Vec::new()),
        cancellation: cancellation.clone(),
        request_cancellation: request_cancellation.clone(),
        deadline,
        validated: Arc::clone(&validated),
        closed: Arc::clone(&reader_closed),
        eof: false,
    };
    let transport = VlessXhttpTransport::Packet(Box::new(PacketVlessTransport {
        reader: Some(Box::new(reader)),
        session: session.clone(),
        cancellation,
        request_cancellation: request_cancellation.clone(),
        max_payload_bytes,
        establishment_deadline: deadline,
        transferred: false,
    }));
    let peer = DEncryptedPeer {
        incoming: upload_receiver,
        current: Cursor::new(Vec::new()),
        response,
        session: Arc::clone(&session),
        cancellation: request_cancellation.clone(),
        deadline: deadline + D_BUDGET,
    };
    let peer = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut stream = encryption.handshake(peer).unwrap();
            let request = decode_request(&mut stream).unwrap();
            assert_eq!(request.command, weneed_vless_wire::Command::Tcp);
            peer_action(stream)
        })
        .unwrap();
    let registry = Arc::new(VlessXhttpSessionRegistry::default());
    let destination =
        RoutingDestination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 443);
    let endpoint_cancellation = CancellationToken::new();
    let ready = VlessEstablishmentContext {
        #[cfg(feature = "experimental-h1-async-client")]
        source_observer: None,
        vless: &vless,
        destination: &destination,
        deadline,
        endpoint_cancellation: &endpoint_cancellation,
        request_cancellation: &request_cancellation,
    }
    .begin(transport, || Ok(()), |control| registry.register(control))
    .unwrap();
    session.written.lock().unwrap().clear();
    assert!(!validated.load(Ordering::Acquire));
    DEncryptedFixture {
        ready,
        session,
        validated,
        reader_closed,
        request_cancellation,
        registry,
        peer,
    }
}

fn d_encrypted_fault_peer(
    mut stream: crate::EncryptedVlessStream<DEncryptedPeer>,
    fault: &str,
) -> DEncryptedObserved {
    let mut payload = vec![0; D_PAYLOAD.len()];
    stream.read_exact(&mut payload).unwrap();
    assert_eq!(payload, D_PAYLOAD);
    match fault {
        "cancel" => stream.get_ref().cancellation.cancel(),
        // Hold the response sender until the client's original absolute
        // deadline closes the session. A channel disconnect is not a timeout.
        "timeout" => {}
        _ => {
            let mut response = d_fault_response(fault);
            if matches!(fault, "malformed" | "addons") {
                // Put application-looking bytes in the same authenticated
                // record as the invalid header; none may reach SOCKS.
                response.extend_from_slice(D_REPLY);
            }
            stream.write_all(&response).unwrap();
            // Invalid response validation may already have closed its owner.
            let _ = stream.get_ref().response.send(Vec::new());
        }
    }
    let terminal_error = stream
        .read_to_end(&mut payload)
        .err()
        .map(|error| error.kind());
    DEncryptedObserved {
        payload,
        terminal_error,
    }
}

struct DCountingReadyDispatcher {
    inner: DReadyDispatcher,
    attempts: AtomicUsize,
}

impl crate::SocksSessionDispatcher for DCountingReadyDispatcher {
    fn dispatch_socks(
        &self,
        pending: crate::PendingSocksConnect,
        now: Instant,
        cancellation: &CancellationToken,
    ) -> Result<crate::TcpDispatchOutcome, crate::TcpDispatchError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        crate::SocksSessionDispatcher::dispatch_socks(&self.inner, pending, now, cancellation)
    }
}

#[test]
fn d_encrypted_socks_response_faults_preserve_single_decrypted_payload() {
    for pipelined in [false, true] {
        for fault in ["valid", "eof", "malformed", "addons", "timeout", "cancel"] {
            let fixture = d_encrypted_controlled(
                1024,
                if fault == "timeout" {
                    Duration::from_secs(1)
                } else {
                    D_BUDGET
                },
                move |stream| d_encrypted_fault_peer(stream, fault),
            );
            let dispatcher = DCountingReadyDispatcher {
                inner: DReadyDispatcher(Mutex::new(Some(fixture.ready))),
                attempts: AtomicUsize::new(0),
            };
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            client.set_read_timeout(Some(D_BUDGET)).unwrap();
            let (server, _) = listener.accept().unwrap();
            let plan = parse_native_config_json(
                r#"{"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"socks","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},"settings":{"versions":["5"],"udpRelay":false}}],"outbound":[{"tag":"direct","protocol":"direct"}],"route":{"rules":[],"final":"direct"}}"#,
            )
            .unwrap();
            let cancellation = CancellationToken::new();
            std::thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    crate::serve_socks_session(
                        server,
                        plan.inbounds()[0].socks().unwrap(),
                        &dispatcher,
                        Instant::now(),
                        crate::SocksSessionPolicy::new(
                            crate::SocksHandshakePolicy::new(
                                Duration::from_secs(1),
                                Duration::from_millis(10),
                            )
                            .unwrap(),
                            D_BUDGET,
                            Duration::from_millis(10),
                        )
                        .unwrap(),
                        &cancellation,
                    )
                });
                let mut connect = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 1, 187];
                if pipelined {
                    connect.extend_from_slice(D_PAYLOAD);
                }
                client.write_all(&connect).unwrap();
                let mut method_and_success = [0; 12];
                client.read_exact(&mut method_and_success).unwrap();
                assert_eq!(&method_and_success[..6], &[5, 0, 5, 0, 0, 1]);
                if !pipelined {
                    client.write_all(D_PAYLOAD).unwrap();
                }
                let mut response = Vec::new();
                client.read_to_end(&mut response).unwrap();
                assert_eq!(response, if fault == "valid" { D_REPLY } else { &[] });
                client.shutdown(Shutdown::Both).unwrap();
                let result = worker.join().unwrap();
                assert_eq!(result.is_ok(), fault == "valid", "{fault}: {result:?}");
            });
            let observed = fixture.peer.join().unwrap();
            assert_eq!(observed.payload, D_PAYLOAD);
            assert_eq!(observed.terminal_error, None);
            assert_eq!(dispatcher.attempts.load(Ordering::SeqCst), 1);
            assert_eq!(fixture.validated.load(Ordering::Acquire), fault == "valid");
            assert!(fixture.session.closed.load(Ordering::Acquire));
            assert!(fixture.reader_closed.load(Ordering::Acquire));
            assert!(fixture.registry.entries.lock().unwrap().is_empty());
            println!(
                "D_ENCRYPTED_SOCKS|adapter=controlled-packet|pipelined={pipelined}|fault={fault}|success_replies=1|dispatch_attempts=1|decrypted_payload_copies=1|unvalidated_application_bytes=0|leases=0"
            );
        }
    }
}

fn d_assert_encrypted_write_failure(
    writer: &mut VlessXhttpClientWriteHalf,
    session: &DControlledSession,
    fault: &str,
    offered: &[u8],
    wire_before: usize,
) {
    let error = writer.write(offered).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    let failure = error
        .get_ref()
        .unwrap()
        .downcast_ref::<VlessPayloadWriteFailure>()
        .unwrap();
    let uncertain = matches!(fault, "wire-prefix" | "ambiguous");
    assert_eq!(failure.offered(), offered.len());
    assert_eq!(
        failure.disposition(),
        if uncertain {
            VlessPayloadDisposition::Uncertain
        } else {
            VlessPayloadDisposition::NotSubmitted
        }
    );
    assert_eq!(
        failure.unsubmitted(),
        if uncertain { 17 } else { offered.len() }
    );
    assert_eq!(failure.progress().submitted(), D_PAYLOAD.len());
    assert_eq!(failure.progress().acknowledged(), 0);
    assert_eq!(
        failure.progress().uncertain(),
        if uncertain {
            weneed_vless_encryption::MAX_RECORD_PLAINTEXT_LEN
        } else {
            0
        }
    );
    let wire_after = session.written.lock().unwrap().len();
    assert_eq!(
        wire_after - wire_before,
        match fault {
            "wire-prefix" => 64,
            "ambiguous" => 1,
            _ => 0,
        }
    );
    assert!(writer.write(offered).is_err());
    let close_error = writer.close_write().unwrap_err();
    assert_eq!(
        close_error.kind(),
        match fault {
            "ambiguous" => io::ErrorKind::WouldBlock,
            "cancel" => io::ErrorKind::BrokenPipe,
            _ => io::ErrorKind::ConnectionAborted,
        }
    );
    assert_eq!(session.written.lock().unwrap().len(), wire_after);
}

#[test]
fn d_encrypted_packet_close_after_downlink_eof_is_idempotent() {
    let fixture = d_encrypted_controlled(64, D_BUDGET, |stream| {
        d_encrypted_fault_peer(stream, "valid")
    });
    let (mut reader, mut writer) = fixture.ready.into_parts();
    writer.write_all(D_PAYLOAD).unwrap();
    let committed = writer.payload_progress();
    let wire_bytes = fixture.session.written.lock().unwrap().len();
    let mut response = Vec::new();
    reader.read_to_end(&mut response).unwrap();
    assert_eq!(response, D_REPLY);
    assert!(fixture.validated.load(Ordering::Acquire));
    // Deterministically reproduce the SOCKS downlink worker finishing before
    // the local client shuts its uplink: dropping the reader closes packet-up.
    drop(reader);
    assert!(fixture.session.closed.load(Ordering::Acquire));
    assert!(fixture.reader_closed.load(Ordering::Acquire));
    writer.close_write().unwrap();
    writer.close_write().unwrap();
    assert_eq!(writer.payload_progress(), committed);
    assert!(writer.write(b"after-close").is_err());
    assert_eq!(fixture.session.written.lock().unwrap().len(), wire_bytes);
    drop(writer);
    let observed = fixture.peer.join().unwrap();
    assert_eq!(observed.payload, D_PAYLOAD);
    assert_eq!(observed.terminal_error, None);
    assert!(fixture.registry.entries.lock().unwrap().is_empty());
}

#[test]
fn d_encrypted_record_partial_commit_retains_application_ownership() {
    // 64-byte packets force the large encrypted application record to span
    // several commits; packet byte counts must never become plaintext counts.
    for fault in [
        "success",
        "cancel",
        "unsubmitted",
        "wire-prefix",
        "ambiguous",
    ] {
        let fixture = d_encrypted_controlled(64, D_BUDGET, |mut stream| {
            let mut payload = Vec::new();
            let terminal_error = stream
                .read_to_end(&mut payload)
                .err()
                .map(|error| error.kind());
            DEncryptedObserved {
                payload,
                terminal_error,
            }
        });
        let (reader, mut writer) = fixture.ready.into_parts();
        writer.write_all(D_PAYLOAD).unwrap();
        let first_progress = writer.payload_progress();
        assert_eq!(first_progress.submitted(), D_PAYLOAD.len());
        assert_eq!(first_progress.acknowledged(), 0);
        assert_eq!(first_progress.uncertain(), 0);
        let before = fixture.session.written.lock().unwrap().len();
        match fault {
            "cancel" => fixture.request_cancellation.cancel(),
            "unsubmitted" => fixture.session.failure.store(1, Ordering::Release),
            "wire-prefix" => fixture.session.failure.store(3, Ordering::Release),
            "ambiguous" => fixture.session.failure.store(2, Ordering::Release),
            _ => {}
        }
        let record_limit = weneed_vless_encryption::MAX_RECORD_PLAINTEXT_LEN;
        let offered = vec![0x6d; record_limit + 17];
        if fault == "success" {
            assert_eq!(writer.write(&offered).unwrap(), record_limit);
            assert_eq!(
                writer.payload_progress().submitted(),
                D_PAYLOAD.len() + record_limit
            );
            assert_eq!(writer.payload_progress().acknowledged(), 0);
            assert_eq!(writer.payload_progress().uncertain(), 0);
        } else {
            d_assert_encrypted_write_failure(
                &mut writer,
                &fixture.session,
                fault,
                &offered,
                before,
            );
        }
        drop(writer);
        drop(reader);
        let observed = fixture.peer.join().unwrap();
        if fault == "success" {
            assert_eq!(
                observed.payload,
                [D_PAYLOAD, &offered[..record_limit]].concat()
            );
            assert_eq!(observed.terminal_error, None);
        } else {
            assert_eq!(observed.payload, D_PAYLOAD);
            assert_eq!(
                observed.terminal_error,
                if matches!(fault, "wire-prefix" | "ambiguous") {
                    Some(io::ErrorKind::UnexpectedEof)
                } else {
                    None
                }
            );
        }
        assert!(fixture.session.closed.load(Ordering::Acquire));
        assert!(fixture.reader_closed.load(Ordering::Acquire));
        assert!(fixture.registry.entries.lock().unwrap().is_empty());
        println!(
            "D_ENCRYPTED_OWNERSHIP|adapter=controlled-packet|fault={fault}|first_payload_copies=1|record_plaintext_limit={record_limit}|leases=0"
        );
    }
}
