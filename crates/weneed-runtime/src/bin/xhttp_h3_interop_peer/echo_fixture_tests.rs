// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn echo_until_stop_requires_explicit_positive_bounded_lifetime() {
    assert!(matches!(
        EchoAcceptLifetime::from_options(false, None),
        Ok(EchoAcceptLifetime::PerConnection)
    ));
    assert!(matches!(
        EchoAcceptLifetime::from_options(true, Some(1)),
        Ok(EchoAcceptLifetime::UntilStop { .. })
    ));
    for options in [
        (true, None),
        (true, Some(0)),
        (false, Some(1)),
        (true, Some(u64::MAX)),
    ] {
        assert!(EchoAcceptLifetime::from_options(options.0, options.1).is_err());
    }
    let missing_budget = ["--stop-flag", "unused", "--accept-until-stop"].map(str::to_owned);
    assert!(
        run_echo(&missing_budget)
            .unwrap_err()
            .contains("positive --max-runtime-secs")
    );
    let missing_stop = ["--accept-until-stop", "--max-runtime-secs", "1"].map(str::to_owned);
    assert!(
        run_echo(&missing_stop)
            .unwrap_err()
            .contains("requires --stop-flag")
    );
}

#[test]
fn expired_echo_lifetime_is_failure_even_if_stop_is_also_set() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let task = spawn_echo(
        listener,
        None,
        ECHO_READ_TIMEOUT,
        1,
        None,
        Some(Arc::new(AtomicBool::new(true))),
        EchoAcceptLifetime::UntilStop {
            deadline: Instant::now(),
        },
    );
    let report = task.join().unwrap();
    assert_eq!(
        report.transport_error.as_deref(),
        Some("echo maximum runtime expired")
    );
    assert_eq!(
        (report.accepted, report.spawned, report.completed),
        (0, 0, 0)
    );
    let _rebound = TcpListener::bind(address).unwrap();
}

#[test]
fn echo_lifetime_expiry_still_joins_admitted_worker() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let deadline = Instant::now() + Duration::from_secs(1);
    let task = spawn_echo(
        listener,
        None,
        Duration::from_secs(3),
        2,
        None,
        Some(Arc::clone(&stop)),
        EchoAcceptLifetime::UntilStop { deadline },
    );
    let mut socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket.write_all(b"alive").unwrap();
    let mut echoed = [0; 5];
    socket.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"alive");
    // Expire only the accept lifetime while an admitted worker still waits
    // for the ordinary client EOF. A stop arriving afterwards cannot mask it.
    std::thread::sleep(
        deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(20),
    );
    stop.store(true, Ordering::Release);
    assert!(
        !task.is_finished(),
        "expiry must not detach the admitted worker"
    );
    socket.shutdown(Shutdown::Write).unwrap();
    assert_eq!(socket.read(&mut [0]).unwrap(), 0);
    drop(socket);
    let report = task.join().unwrap();
    assert_eq!(
        report.transport_error.as_deref(),
        Some("echo maximum runtime expired")
    );
    assert_eq!(
        (report.accepted, report.spawned, report.completed),
        (1, 1, 1)
    );
    assert_eq!((report.worker_errors, report.panics), (0, 0));
    let _rebound = TcpListener::bind(address).unwrap();
}

#[test]
fn stopping_echo_joins_admitted_worker_preserves_bytes_and_rebinds() {
    for banner in [None, Some(CLIENT_ECHO_BANNER.as_slice())] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let echo = EchoOwner::spawn(
            listener,
            banner,
            Duration::from_secs(2),
            2,
            None,
            EchoAcceptLifetime::PerConnection,
            "test",
        );
        let mut socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        if let Some(banner) = banner {
            let mut received = vec![0; banner.len()];
            socket.read_exact(&mut received).unwrap();
            assert_eq!(received, banner);
        }
        let payload = [0, 255, b'a', b'\n', 1, 2];
        socket.write_all(&payload).unwrap();
        let mut received = [0; 6];
        socket.read_exact(&mut received).unwrap();
        assert_eq!(received, payload);
        // The second reserved connection never arrives. Stop must leave
        // the admitted worker owned until its ordinary write EOF.
        echo.stop();
        socket.shutdown(Shutdown::Write).unwrap();
        assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        drop(socket);
        let report = echo.join().unwrap();
        assert_eq!(
            (report.accepted, report.spawned, report.completed),
            (1, 1, 1)
        );
        assert_eq!((report.worker_errors, report.panics), (0, 0));
        let _rebound = TcpListener::bind(address).unwrap();
    }
}

#[test]
fn echo_worker_error_is_observed_without_changing_legacy_policy() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    // A zero read timeout is rejected by TcpStream before any read. This
    // deterministically exercises the legacy worker-error policy.
    let echo = EchoOwner::spawn(
        listener,
        None,
        Duration::ZERO,
        2,
        None,
        EchoAcceptLifetime::PerConnection,
        "test",
    );
    let mut socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let _closed = socket.read(&mut [0]);
    echo.stop();
    let report = echo.join().unwrap();
    assert_eq!(
        (report.accepted, report.spawned, report.completed),
        (1, 1, 1)
    );
    assert_eq!(report.worker_errors, 1);
    assert!(report.first_worker_error.is_some());
    assert!(report.transport_error.is_none());
}
