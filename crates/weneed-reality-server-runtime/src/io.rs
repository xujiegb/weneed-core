// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Instant;

use crate::{PhaseBudget, RuntimeError};

pub(crate) fn read_with_budget(
    stream: &mut TcpStream,
    output: &mut [u8],
    budget: &PhaseBudget,
    operation: &'static str,
) -> Result<usize, RuntimeError> {
    loop {
        let timeout = budget.io_slice_at(Instant::now())?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|error| RuntimeError::io("setting socket read timeout", error))?;
        match stream.read(output) {
            Ok(read) => return Ok(read),
            Err(error) if is_retryable_io(&error) => {
                budget.remaining_at(Instant::now())?;
            }
            Err(error) => return Err(RuntimeError::io(operation, error)),
        }
    }
}

pub(crate) fn write_all_with_budget(
    stream: &mut TcpStream,
    mut input: &[u8],
    budget: &PhaseBudget,
    operation: &'static str,
) -> Result<(), RuntimeError> {
    while !input.is_empty() {
        let timeout = budget.io_slice_at(Instant::now())?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|error| RuntimeError::io("setting socket write timeout", error))?;
        match stream.write(input) {
            Ok(0) => {
                return Err(RuntimeError::io(
                    operation,
                    io::Error::new(io::ErrorKind::WriteZero, "socket write returned zero"),
                ));
            }
            Ok(written) => {
                input = input.get(written..).ok_or_else(|| {
                    RuntimeError::io(
                        operation,
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "socket write exceeded input slice",
                        ),
                    )
                })?;
            }
            Err(error) if is_retryable_io(&error) => {
                budget.remaining_at(Instant::now())?;
            }
            Err(error) => return Err(RuntimeError::io(operation, error)),
        }
    }
    Ok(())
}

pub(crate) fn flush_with_budget(
    stream: &mut TcpStream,
    budget: &PhaseBudget,
    operation: &'static str,
) -> Result<(), RuntimeError> {
    loop {
        let timeout = budget.io_slice_at(Instant::now())?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|error| RuntimeError::io("setting socket write timeout", error))?;
        match stream.flush() {
            Ok(()) => return Ok(()),
            Err(error) if is_retryable_io(&error) => {
                budget.remaining_at(Instant::now())?;
            }
            Err(error) => return Err(RuntimeError::io(operation, error)),
        }
    }
}

pub(crate) fn clear_temporary_deadlines(stream: &TcpStream) -> Result<(), RuntimeError> {
    stream
        .set_read_timeout(None)
        .map_err(|error| RuntimeError::io("clearing socket read timeout", error))?;
    stream
        .set_write_timeout(None)
        .map_err(|error| RuntimeError::io("clearing socket write timeout", error))
}

pub(crate) fn is_retryable_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    use weneed_reality_server_flight::CancellationToken;

    use super::*;
    use crate::{ConnectionLifetime, FlightDeadlinePolicy, FlightPhase};

    fn phase(start: Instant, cancellation: CancellationToken) -> PhaseBudget {
        let policy = FlightDeadlinePolicy::new(
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_millis(20),
        )
        .unwrap();
        ConnectionLifetime::new_at(start, policy, cancellation)
            .unwrap()
            .phase_at(FlightPhase::ClientHello, start)
            .unwrap()
    }

    #[test]
    fn read_wait_is_cancelled_without_refreshing_phase_budget() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(300));
        });
        let mut client = TcpStream::connect(address).unwrap();
        let cancellation = CancellationToken::new();
        let budget = phase(Instant::now(), cancellation.clone());
        let cancel_worker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            cancellation.cancel();
        });

        let error = read_with_budget(&mut client, &mut [0u8; 1], &budget, "test read").unwrap_err();
        assert!(matches!(
            error,
            RuntimeError::Deadline(crate::DeadlineError::Cancelled {
                phase: FlightPhase::ClientHello
            })
        ));
        cancel_worker.join().unwrap();
        peer.join().unwrap();
    }

    #[test]
    fn transient_socket_errors_are_retryable() {
        for kind in [
            io::ErrorKind::TimedOut,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::Interrupted,
        ] {
            assert!(is_retryable_io(&io::Error::from(kind)));
        }
        assert!(!is_retryable_io(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
    }
}
