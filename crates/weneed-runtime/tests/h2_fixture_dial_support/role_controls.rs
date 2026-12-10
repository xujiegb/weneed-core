// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(test)]
mod tests {
    use std::net::Shutdown;

    use super::*;
    use weneed_runtime::PlatformNetworkReport;

    fn dialer(address: SocketAddr, round_deadline: Instant) -> ExactDialer {
        ExactDialer {
            address,
            stop: CancellationToken::new(),
            calls: Arc::new(AtomicUsize::new(0)),
            platform: PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
            ),
            round_deadline,
        }
    }

    fn destination(address: SocketAddr) -> Destination {
        Destination::new(Network::Tcp, Host::Ip(address.ip()), address.port())
    }

    #[test]
    fn exact_dialer_loopback_uses_one_socket_and_preserves_nagle_default() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let target = listener.local_addr().unwrap();
        let fixture = dialer(target, Instant::now() + Duration::from_secs(2));
        let connected = fixture.dial(&destination(target));
        let accepted = listener.accept();
        let exchange = match (connected, accepted) {
            (Ok(mut client), Ok((mut server, _))) => (|| -> io::Result<bool> {
                client.set_read_timeout(Some(Duration::from_secs(1)))?;
                client.set_write_timeout(Some(Duration::from_secs(1)))?;
                server.set_nonblocking(false)?;
                server.set_read_timeout(Some(Duration::from_secs(1)))?;
                server.set_write_timeout(Some(Duration::from_secs(1)))?;
                let nodelay = client.nodelay()?;
                client.write_all(b"request")?;
                client.shutdown(Shutdown::Write)?;
                let mut request = [0_u8; 7];
                server.read_exact(&mut request)?;
                let mut tail = [0_u8; 1];
                if request != *b"request" || server.read(&mut tail)? != 0 {
                    return Err(fail("target request or actual upload EOF differs"));
                }
                server.write_all(b"response")?;
                server.shutdown(Shutdown::Write)?;
                let mut response = [0_u8; 8];
                client.read_exact(&mut response)?;
                if response != *b"response" || client.read(&mut tail)? != 0 {
                    return Err(fail("client response or actual download EOF differs"));
                }
                Ok(nodelay)
            })(),
            result => Err(fail(format!(
                "loopback connection did not complete: {result:?}"
            ))),
        };
        // Both connected sockets leave the match scope before assertions.
        drop(listener);
        let calls = fixture.calls.load(Ordering::Acquire);
        let report = fixture.platform.report();
        drop(fixture);
        println!(
            "H2_FIXTURE_DIAL_CONTROL|case=loopback|calls={calls}|exchange={exchange:?}|report={report:?}|socket_owners_dropped=true"
        );
        assert!(!exchange.expect("real bidirectional exchange and EOF"));
        assert_eq!(calls, 1);
        assert_eq!(report.sockets_created(), 1);
        assert_eq!(report.policy_calls(), 1);
        assert_eq!(report.sockets_protected(), 1);
        assert_eq!(report.sockets_bound(), 1);
        assert_eq!(report.connects_started(), 1);
        assert_eq!(report.connects_completed(), 1);
        assert_eq!(report.failures(), 0);
    }

    #[test]
    fn exact_dialer_precancel_and_target_rejection_have_no_socket_side_effects() {
        let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let cases = [
            ("precancel", true, destination(target)),
            (
                "network",
                false,
                Destination::new(Network::Udp, Host::Ip(target.ip()), target.port()),
            ),
            (
                "host",
                false,
                Destination::new(
                    Network::Tcp,
                    Host::Ip("127.0.0.2".parse().unwrap()),
                    target.port(),
                ),
            ),
            (
                "port",
                false,
                Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port() + 1),
            ),
        ];
        let mut observations = Vec::new();
        for (name, precancel, request) in cases {
            let fixture = dialer(target, Instant::now() + Duration::from_secs(2));
            if precancel {
                fixture.cancel();
            }
            let result = fixture
                .dial(&request)
                .map(drop)
                .map_err(|error| error.to_string());
            observations.push((
                name,
                result,
                fixture.calls.load(Ordering::Acquire),
                fixture.platform.report(),
            ));
            drop(fixture);
        }
        for (name, result, calls, report) in observations {
            println!(
                "H2_FIXTURE_DIAL_CONTROL|case={name}|calls={calls}|result={result:?}|report={report:?}|owners_dropped=true"
            );
            assert_eq!(
                result,
                Err(DialError::new("target rejected or dialer cancelled").to_string())
            );
            assert_eq!(calls, 0);
            assert_eq!(report, PlatformNetworkReport::default());
        }
    }

    #[cfg(windows)]
    #[derive(Clone, Debug)]
    struct DialCompletion {
        result: Result<(), String>,
        called_at: Instant,
        returned_at: Instant,
    }

    #[cfg(windows)]
    struct PendingObservation {
        cancellation_case: bool,
        observed_started: usize,
        pending_after_old_cutoff: bool,
        held_for: Duration,
        snapshot_while_pending: PlatformNetworkReport,
        round_deadline: Instant,
        cancelled_at: Option<Instant>,
        completion_observed: bool,
        joined: thread::Result<DialCompletion>,
        calls: usize,
        final_report: PlatformNetworkReport,
    }

    #[cfg(windows)]
    fn pending_control(cancellation_case: bool) -> io::Result<PendingObservation> {
        use socket2::{Domain, Protocol, SockAddr, Socket, Type};

        let non_listener = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        non_listener.bind(&SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 0))))?;
        let target = non_listener
            .local_addr()?
            .as_socket()
            .ok_or_else(|| fail("non-listener did not expose its IPv4 socket"))?;
        // Only this instance's existing round deadline is shortened. The
        // actual ExactDialer still uses its production IO/POLL implementation.
        let round_deadline = Instant::now()
            + if cancellation_case {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(250)
            };
        let fixture = Arc::new(dialer(target, round_deadline));
        let worker_fixture = Arc::clone(&fixture);
        let (finished, completion) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            let called_at = Instant::now();
            let result = worker_fixture
                .dial(&destination(target))
                .map(drop)
                .map_err(|error| error.to_string());
            let observed = DialCompletion {
                result,
                called_at,
                returned_at: Instant::now(),
            };
            let _ = finished.send(observed.clone());
            observed
        });
        // Observe the real PlatformNetwork counter, not a substitute connect
        // loop. No retry or second dial can be performed by this controller.
        let observation_limit = Instant::now() + Duration::from_secs(1);
        while fixture.platform.report().connects_started() == 0
            && !worker.is_finished()
            && Instant::now() < observation_limit
        {
            thread::sleep(Duration::from_millis(1));
        }
        let observed_started = fixture.platform.report().connects_started();
        let hold_started = Instant::now();
        let early = completion.recv_timeout(Duration::from_millis(75));
        let held_for = hold_started.elapsed();
        let pending_after_old_cutoff = matches!(early, Err(mpsc::RecvTimeoutError::Timeout));
        let snapshot_while_pending = fixture.platform.report();
        let cancelled_at = cancellation_case.then(|| {
            let at = Instant::now();
            fixture.cancel();
            at
        });
        let completion_observed =
            early.is_ok() || completion.recv_timeout(Duration::from_secs(1)).is_ok();
        if !completion_observed {
            fixture.cancel();
        }
        // Every assertion is delayed until the original worker and held
        // non-listener socket have both been reclaimed, even for a bad result.
        let joined = worker.join();
        let calls = fixture.calls.load(Ordering::Acquire);
        let final_report = fixture.platform.report();
        drop(fixture);
        drop(non_listener);
        Ok(PendingObservation {
            cancellation_case,
            observed_started,
            pending_after_old_cutoff,
            held_for,
            snapshot_while_pending,
            round_deadline,
            cancelled_at,
            completion_observed,
            joined,
            calls,
            final_report,
        })
    }

    #[cfg(windows)]
    #[test]
    fn exact_dialer_windows_pending_survives_fifty_ms_and_obeys_round_or_cancel() {
        use weneed_runtime::PlatformNetworkError;

        // Both controls return only after their original thread joins; collect
        // both before assertions so a deadline failure cannot hide cancel data.
        let deadline = pending_control(false);
        let cancellation = pending_control(true);
        for observation in [deadline, cancellation] {
            let observation = observation.expect("bounded non-listener setup");
            let case = if observation.cancellation_case {
                "pending-cancel"
            } else {
                "pending-round-deadline"
            };
            println!(
                "H2_FIXTURE_DIAL_CONTROL|case={case}|started_observed={}|pending_after_50ms={}|hold_us={}|completion_observed={}|thread_joined={}|calls={}|pending_report={:?}|final_report={:?}|completion={:?}|cancel_to_return_us={:?}",
                observation.observed_started,
                observation.pending_after_old_cutoff,
                observation.held_for.as_micros(),
                observation.completion_observed,
                observation.joined.is_ok(),
                observation.calls,
                observation.snapshot_while_pending,
                observation.final_report,
                observation.joined.as_ref().ok(),
                observation
                    .cancelled_at
                    .and_then(
                        |at| observation.joined.as_ref().ok().map(|finished| finished
                            .returned_at
                            .saturating_duration_since(at)
                            .as_micros())
                    ),
            );
            let finished = observation.joined.expect("original dial worker joined");
            assert_eq!(observation.observed_started, 1);
            assert!(observation.pending_after_old_cutoff);
            assert!(observation.held_for >= Duration::from_millis(50));
            assert!(observation.completion_observed);
            assert_eq!(observation.calls, 1);
            assert_eq!(observation.snapshot_while_pending.sockets_created(), 1);
            assert_eq!(observation.snapshot_while_pending.connects_started(), 1);
            assert_eq!(observation.snapshot_while_pending.connects_completed(), 0);
            assert_eq!(observation.snapshot_while_pending.failures(), 0);
            assert_eq!(observation.final_report.sockets_created(), 1);
            assert_eq!(observation.final_report.policy_calls(), 1);
            assert_eq!(observation.final_report.sockets_protected(), 1);
            assert_eq!(observation.final_report.sockets_bound(), 1);
            assert_eq!(observation.final_report.connects_started(), 1);
            assert_eq!(observation.final_report.connects_completed(), 0);
            assert_eq!(observation.final_report.failures(), 1);
            if let Some(cancelled_at) = observation.cancelled_at {
                assert!(finished.returned_at >= cancelled_at);
                assert!(
                    finished.returned_at.duration_since(cancelled_at) < Duration::from_millis(100)
                );
                assert_eq!(
                    finished.result,
                    Err(DialError::new(PlatformNetworkError::Cancelled.to_string()).to_string())
                );
            } else {
                assert!(finished.returned_at >= observation.round_deadline);
                assert!(
                    finished.returned_at.duration_since(finished.called_at)
                        > Duration::from_millis(50)
                );
                assert!(
                    finished
                        .returned_at
                        .duration_since(observation.round_deadline)
                        < Duration::from_secs(1)
                );
                assert_eq!(
                    finished.result,
                    Err(
                        DialError::new(PlatformNetworkError::DeadlineExceeded.to_string())
                            .to_string()
                    )
                );
            }
        }
    }
}

