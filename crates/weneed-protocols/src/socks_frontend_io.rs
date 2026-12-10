// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Socket-mode transaction for the single-owner Windows SOCKS frontend.

#[cfg(windows)]
use std::io;

pub use weneed_xhttp::socks_types::{
    SocksFrontendRestoreFailure, SocksFrontendSocketFailure, SocksFrontendSocketOperation,
};

#[cfg(windows)]
pub use backend::{
    FrontendError, FrontendPrimary, FrontendSocket, with_windows_frontend_io,
};

#[cfg(windows)]
mod backend {
    use std::net::{Shutdown, TcpStream};
    use std::time::Duration;

    use weneed_reality_server_flight::CancellationToken;

    use super::{
        SocksFrontendRestoreFailure, SocksFrontendSocketFailure, SocksFrontendSocketOperation, io,
    };
    use crate::socks_handshake::HandshakeIo;

    /// Narrow control seam: production borrows the existing `TcpStream` only.
    pub trait FrontendSocket: HandshakeIo {
        /// Toggles non-blocking I/O mode on the frontend socket.
        ///
        /// # Errors
        ///
        /// Returns an `io::Error` if the underlying socket control syscall fails.
        fn set_nonblocking(&mut self, nonblocking: bool) -> io::Result<()>;
        /// Shuts down both read and write halves of the frontend socket.
        ///
        /// # Errors
        ///
        /// Returns an `io::Error` if the shutdown syscall fails.
        fn shutdown_both(&mut self) -> io::Result<()>;
    }

    impl FrontendSocket for TcpStream {
        fn set_nonblocking(&mut self, nonblocking: bool) -> io::Result<()> {
            TcpStream::set_nonblocking(self, nonblocking)
        }

        fn shutdown_both(&mut self) -> io::Result<()> {
            self.shutdown(Shutdown::Both)
        }
    }

    pub enum FrontendPrimary<E> {
        Operation(E),
        Control(SocksFrontendSocketFailure),
    }

    pub enum FrontendError<E> {
        Primary(FrontendPrimary<E>),
        Restore {
            primary: Option<FrontendPrimary<E>>,
            failure: SocksFrontendRestoreFailure,
        },
    }

    /// No clones, readiness owner, worker, or timer are created by this guard.
    pub struct WindowsFrontendIo<'a, S: FrontendSocket> {
        socket: &'a mut S,
        #[cfg(feature = "experimental-h1-async-client")]
        cancellation: &'a CancellationToken,
        #[cfg(feature = "experimental-h1-async-client")]
        observer: Option<&'a crate::h1_client_diagnostics::SocksFrontendObservation>,
        restore_needed: bool,
    }

    /// Executes `action` with the Windows frontend socket temporarily switched into non-blocking
    /// mode and restores blocking mode before returning.
    ///
    /// # Errors
    ///
    /// Returns [`FrontendError`] if lifetime checks, socket mode control, `action`, or restoring
    /// blocking mode fails.
    pub fn with_windows_frontend_io<S, C, T, E>(
        socket: &mut S,
        clock: &mut C,
        cancellation: &CancellationToken,
        #[cfg(feature = "experimental-h1-async-client")] observer: Option<
            &crate::h1_client_diagnostics::SocksFrontendObservation,
        >,
        mut check_lifetime: impl FnMut(&mut C) -> Result<(), E>,
        action: impl FnOnce(&mut WindowsFrontendIo<'_, S>, &mut C) -> Result<T, E>,
    ) -> Result<T, FrontendError<E>>
    where
        S: FrontendSocket,
    {
        #[cfg(not(feature = "experimental-h1-async-client"))]
        let _ = cancellation;
        // A pre-cancelled/expired operation performs no socket-control syscall.
        check_lifetime(clock)
            .map_err(|error| FrontendError::Primary(FrontendPrimary::Operation(error)))?;
        let mut frontend = WindowsFrontendIo {
            socket,
            #[cfg(feature = "experimental-h1-async-client")]
            cancellation,
            #[cfg(feature = "experimental-h1-async-client")]
            observer,
            restore_needed: false,
        };
        let operation = (|| {
            for control in [
                SocksFrontendSocketOperation::ClearReadTimeout,
                SocksFrontendSocketOperation::ClearWriteTimeout,
                SocksFrontendSocketOperation::EnterNonblocking,
            ] {
                check_lifetime(clock).map_err(FrontendPrimary::Operation)?;
                frontend.restore_needed = true;
                frontend
                    .control(control)
                    .map_err(FrontendPrimary::Control)?;
            }
            action(&mut frontend, clock).map_err(FrontendPrimary::Operation)
        })();
        if let Err(failure) = frontend.restore() {
            return Err(FrontendError::Restore {
                primary: operation.err(),
                failure,
            });
        }
        let result = operation.map_err(FrontendError::Primary)?;
        // Cleanup does not refresh the deadline. A successful write/parse alone
        // cannot authorize a handoff after cancellation or deadline expiration.
        check_lifetime(clock)
            .map_err(|error| FrontendError::Primary(FrontendPrimary::Operation(error)))?;
        Ok(result)
    }

    impl<S: FrontendSocket> WindowsFrontendIo<'_, S> {
        fn control(
            &mut self,
            operation: SocksFrontendSocketOperation,
        ) -> Result<(), SocksFrontendSocketFailure> {
            let result = match operation {
                SocksFrontendSocketOperation::ClearReadTimeout => {
                    self.socket.set_read_timeout(None)
                }
                SocksFrontendSocketOperation::ClearWriteTimeout => {
                    self.socket.set_write_timeout(None)
                }
                SocksFrontendSocketOperation::EnterNonblocking => self.socket.set_nonblocking(true),
                SocksFrontendSocketOperation::RestoreBlocking => self.socket.set_nonblocking(false),
                SocksFrontendSocketOperation::ShutdownBoth => self.socket.shutdown_both(),
            };
            result.map_err(|error| {
                #[cfg(feature = "experimental-h1-async-client")]
                if let Some(observer) = self.observer {
                    let name = match operation {
                        SocksFrontendSocketOperation::ClearReadTimeout => "clear_read_timeout",
                        SocksFrontendSocketOperation::ClearWriteTimeout => "clear_write_timeout",
                        SocksFrontendSocketOperation::EnterNonblocking => "enter_nonblocking",
                        SocksFrontendSocketOperation::RestoreBlocking => "restore_blocking",
                        SocksFrontendSocketOperation::ShutdownBoth => "shutdown_both",
                    };
                    observer.io_error(
                        observer.position(name),
                        &error,
                        self.cancellation.is_cancelled(),
                    );
                }
                SocksFrontendSocketFailure {
                    operation,
                    kind: error.kind(),
                    raw_os_error: error.raw_os_error(),
                }
            })
        }

        fn restore(&mut self) -> Result<(), SocksFrontendRestoreFailure> {
            if !self.restore_needed {
                return Ok(());
            }
            // Exactly one explicit restoration attempt. Drop does not retry a
            // reported failure or conceal its result with a later success.
            self.restore_needed = false;
            self.control(SocksFrontendSocketOperation::RestoreBlocking)
                .map_err(|restore| SocksFrontendRestoreFailure {
                    restore,
                    shutdown: self
                        .control(SocksFrontendSocketOperation::ShutdownBoth)
                        .err(),
                })
        }
    }

    impl<S: FrontendSocket> Drop for WindowsFrontendIo<'_, S> {
        fn drop(&mut self) {
            // Only unwinding uses this fallback; normal returns use restore().
            // There is no handoff while unwinding, and a failure disables I/O.
            let _ = self.restore();
        }
    }

    impl<S: FrontendSocket> HandshakeIo for WindowsFrontendIo<'_, S> {
        fn peer_ip(&self) -> Option<std::net::IpAddr> {
            self.socket.peer_ip()
        }

        #[cfg(feature = "experimental-h1-async-client")]
        fn diagnostic_observer(
            &self,
        ) -> Option<&crate::h1_client_diagnostics::SocksFrontendObservation> {
            self.observer
        }

        fn safe_nonblocking(&self) -> bool {
            true
        }

        fn wait_slice(&mut self, duration: Duration) {
            // The driver supplies min(original remaining deadline, poll).
            // This is a software scheduling wait, never an io::Error timeout.
            #[cfg(feature = "experimental-h1-async-client")]
            if let Some(observer) = self.observer {
                let started = std::time::Instant::now();
                self.socket.wait_slice(duration);
                observer.software_wait(duration, started.elapsed());
                return;
            }
            self.socket.wait_slice(duration);
        }

        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            #[cfg(feature = "experimental-h1-async-client")]
            if let Some(observer) = self.observer {
                observer.read_started();
            }
            let result = self.socket.read(buffer);
            #[cfg(feature = "experimental-h1-async-client")]
            if let (Some(observer), Ok(count)) = (self.observer, &result) {
                observer.read_returned(*count);
            }
            result
        }

        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            #[cfg(feature = "experimental-h1-async-client")]
            if let Some(observer) = self.observer {
                observer.write_started();
            }
            let result = self.socket.write(buffer);
            #[cfg(feature = "experimental-h1-async-client")]
            if let (Some(observer), Ok(count)) = (self.observer, &result) {
                observer.write_returned(*count);
            }
            result
        }

        fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> io::Result<()> {
            // Both kernel timeouts were cleared once before entering this mode.
            Ok(())
        }

        fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
    }
}
