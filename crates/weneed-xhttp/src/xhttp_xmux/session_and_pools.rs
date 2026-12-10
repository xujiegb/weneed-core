// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AtomicBool, H1PacketConnector, H1PacketParentLease, H1PacketParentPool,
    H2RequestCancellation, H2XmuxAckSlowProbeLimiter, H2XmuxAckWorkerBudget,
    H2XmuxContinuationOwner, H2XmuxError, H2XmuxManager, H2XmuxOperationError, Instant, Mutex,
    Ordering, PacketAckPeerGeneration, PacketDelivery, PacketParent, PacketParentPool,
    PacketPreflightFailure, PacketRequestRandom, PacketUpOperation, PacketUpSession,
    PacketUpSessionError, PacketUpSessionStatus, RealityH2PacketParentLease,
    RealityH2PacketParentPool,
};
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
use super::{PacketDriveError, XhttpRequestCancellation};
#[cfg(feature = "experimental-h3")]
use super::{H3PacketParentLease, H3SharedPool};
use super::client_state::{
    H2XmuxClient, H2XmuxContinuationReservation, H2XmuxContinuationShared,
    H2XmuxHandoffCompletion,
};

pub(super) struct H2XmuxLogicalLifetime<P>
where
    P: Send + 'static,
{
    pub(super) admission: Arc<H2XmuxClient<P>>,
    pub(super) released: AtomicBool,
}

impl<P> H2XmuxLogicalLifetime<P>
where
    P: Send + 'static,
{
    pub(super) fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            self.admission.done_running();
        }
    }
}

/// One XMUX-admitted packet-up logical session.
pub struct H2XmuxPacketUpSession<P>
where
    P: Send + 'static,
{
    pub(super) manager: H2XmuxManager<P>,
    pub(super) logical: PacketUpSession,
    pub(super) current_upload: Arc<Mutex<Option<Arc<H2XmuxClient<P>>>>>,
    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub(super) async_upload_selection: Arc<tokio::sync::Mutex<()>>,
    pub(super) continuation: Arc<H2XmuxContinuationShared<P>>,
    pub(super) lifetime: Arc<H2XmuxLogicalLifetime<P>>,
}

impl<P> H2XmuxPacketUpSession<P>
where
    P: Send + 'static,
{
    #[must_use]
    pub fn session_id(&self) -> &str {
        self.logical.session_id()
    }

    /// Pure identity of the admission owner, without manager pruning or lease acquisition.
    #[cfg(feature = "experimental-h1-async-client")]
    #[must_use]
    pub fn diagnostic_admission_parent_id(&self) -> u64 {
        self.lifetime.admission.id
    }

    #[must_use]
    pub fn status(&self) -> PacketUpSessionStatus {
        self.logical.status()
    }

    #[must_use]
    pub fn peer_generation(&self) -> PacketAckPeerGeneration {
        self.logical.peer_generation()
    }

    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    #[must_use]
    pub fn cancellation(&self) -> weneed_reality_server_flight::CancellationToken {
        self.logical.cancellation()
    }

    #[must_use]
    pub fn ack_slow_probe_limiter(&self) -> Arc<H2XmuxAckSlowProbeLimiter> {
        self.manager.ack_slow_probe_limiter()
    }

    #[must_use]
    pub fn ack_worker_budget(&self) -> Arc<H2XmuxAckWorkerBudget> {
        self.manager.ack_worker_budget()
    }

    /// Reserves the next packet sequence under the logical session.
    ///
    /// # Errors
    ///
    /// Returns the underlying closed, failed, or exhausted session error.
    pub fn reserve(
        &self,
        payload: Vec<u8>,
    ) -> Result<H2XmuxPacketUpOperation<P>, PacketUpSessionError> {
        match self.logical.reserve(payload) {
            Ok(operation) => Ok(H2XmuxPacketUpOperation {
                manager: self.manager.clone(),
                current_upload: Arc::clone(&self.current_upload),
                #[cfg(any(
                    feature = "experimental-h1-async-client",
                    feature = "experimental-h2-async"
                ))]
                async_upload_selection: Arc::clone(&self.async_upload_selection),
                #[cfg(any(
                    feature = "experimental-h1-async-client",
                    feature = "experimental-h2-async"
                ))]
                async_cancellation: self.cancellation(),
                continuation: Arc::clone(&self.continuation),
                lifetime: Arc::clone(&self.lifetime),
                operation: Some(operation),
                completed: false,
            }),
            Err(error) => {
                self.lifetime.release();
                Err(error)
            }
        }
    }

    pub fn close(&self) {
        self.logical.close();
        self.release_continuation();
        self.lifetime.release();
    }

    pub(super) fn release_continuation(&self) {
        let reservation = if let Ok(mut continuation) = self.continuation.state.lock() {
            continuation.held.take()
        } else {
            self.lifetime.admission.latch_accounting_fatal();
            None
        };
        drop(reservation);
        self.continuation.notify_handoff();
    }

    #[cfg(test)]
    pub(super) fn begin_admission_request(&self) -> Result<H2XmuxRequestLease<P>, H2XmuxError> {
        if self.logical.status().phase() != crate::xhttp_packet_session::PacketUpSessionPhase::Open
        {
            return Err(H2XmuxError::ClientUnavailable);
        }
        let client = Arc::clone(&self.lifetime.admission);
        if !client.try_begin_request(self.manager.inner.clock.now())? {
            return Err(H2XmuxError::ClientUnavailable);
        }
        Ok(H2XmuxRequestLease {
            client,
            active: true,
            handoff: None,
        })
    }

    /// # Errors
    ///
    /// Returns `H2XmuxError` if validation, state transition, or transport execution fails.
    pub fn begin_reliable_admission_request(
        &self,
    ) -> Result<(H2XmuxRequestLease<P>, Option<H2XmuxContinuationOwner<P>>), H2XmuxError> {
        if self.logical.status().phase() != crate::xhttp_packet_session::PacketUpSessionPhase::Open
        {
            return Err(H2XmuxError::ClientUnavailable);
        }
        let client = Arc::clone(&self.lifetime.admission);
        let Some(protected) = client.try_begin_reliable_initial(self.manager.inner.clock.now())?
        else {
            return Err(H2XmuxError::ClientUnavailable);
        };
        let request = H2XmuxRequestLease {
            client: Arc::clone(&client),
            active: true,
            handoff: None,
        };
        if !protected {
            return Ok((request, None));
        }

        let mut reservation = H2XmuxContinuationReservation {
            generation: 0,
            client: Arc::clone(&client),
            active: true,
        };
        let generation = {
            let mut continuation = self
                .continuation
                .state
                .lock()
                .map_err(|_| H2XmuxError::StatePoisoned)?;
            if continuation.held.is_some() || continuation.handoff_generation.is_some() {
                return Err(H2XmuxError::StatePoisoned);
            }
            let generation = continuation.next_generation;
            continuation.next_generation = continuation
                .next_generation
                .checked_add(1)
                .ok_or(H2XmuxError::CounterOverflow)?;
            reservation.generation = generation;
            continuation.held = Some(reservation);
            generation
        };
        Ok((
            request,
            Some(H2XmuxContinuationOwner {
                shared: Arc::clone(&self.continuation),
                generation,
                client,
                active: true,
            }),
        ))
    }

    /// All later reconnect/ACK/Close traffic retains this admission owner and
    /// uses its pool handle without consuming another XMUX request budget.
    ///
    /// # Errors
    ///
    /// Returns `H2XmuxError` if validation, state transition, or transport execution fails.
    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub fn begin_reliable_admission_request_with_cancellation(
        &self,
        cancellation: &XhttpRequestCancellation,
    ) -> Result<(H2XmuxRequestLease<P>, Option<H2XmuxContinuationOwner<P>>), H2XmuxError> {
        if cancellation.is_cancelled() {
            return Err(H2XmuxError::Cancelled);
        }
        let request = self.begin_reliable_admission_request()?;
        if cancellation.is_cancelled() {
            drop(request);
            return Err(H2XmuxError::Cancelled);
        }
        Ok(request)
    }
}

impl<P> Drop for H2XmuxPacketUpSession<P>
where
    P: Send + 'static,
{
    fn drop(&mut self) {
        self.logical.close();
        self.release_continuation();
        self.lifetime.release();
    }
}

/// One reserved packet operation whose HTTP-parent request is accounted by
/// the owning XMUX manager.
pub struct H2XmuxPacketUpOperation<P>
where
    P: Send + 'static,
{
    pub(super) manager: H2XmuxManager<P>,
    pub(super) current_upload: Arc<Mutex<Option<Arc<H2XmuxClient<P>>>>>,
    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub(super) async_upload_selection: Arc<tokio::sync::Mutex<()>>,
    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub(super) async_cancellation: weneed_reality_server_flight::CancellationToken,
    pub(super) continuation: Arc<H2XmuxContinuationShared<P>>,
    pub(super) lifetime: Arc<H2XmuxLogicalLifetime<P>>,
    pub(super) operation: Option<PacketUpOperation>,
    pub(super) completed: bool,
}

impl<P> H2XmuxPacketUpOperation<P>
where
    P: Send + 'static,
{
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.operation
            .as_ref()
            .map_or(u64::MAX, PacketUpOperation::sequence)
    }

    pub(super) fn acquire_packet_request(&self) -> Result<H2XmuxRequestLease<P>, H2XmuxError> {
        match self.manager.acquire_request(&self.current_upload) {
            Ok(request) => Ok(request),
            Err(H2XmuxError::ClientUnavailable) => self
                .manager
                .try_consume_continuation_request(&self.current_upload, &self.continuation)?
                .ok_or(H2XmuxError::ClientUnavailable),
            Err(error) => Err(error),
        }
    }

    /// Acquires the original XMUX request ownership for a native executor.
    /// Both this guard and the returned packet operation must reach a terminal
    /// result or be dropped; no network I/O runs while selecting a client.
    ///
    /// # Errors
    ///
    /// Returns `H2XmuxOperationError` if validation, state transition, or transport execution fails.
    #[cfg(any(
        feature = "experimental-h1-async-client",
        feature = "experimental-h2-async"
    ))]
    pub async fn begin_async(
        mut self,
        cancellation: &XhttpRequestCancellation,
    ) -> Result<(H2XmuxAsyncOperationGuard<P>, PacketUpOperation), H2XmuxOperationError> {
        let cancellation = cancellation.with_authorities([self.async_cancellation.clone()]);
        let selection = tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                return Err(H2XmuxOperationError::Xmux(H2XmuxError::Cancelled));
            }
            selection = self.async_upload_selection.lock() => selection,
        };
        let request = match self
            .manager
            .acquire_request_async(&self.current_upload, &cancellation)
            .await
        {
            Ok(request) => request,
            Err(H2XmuxError::ClientUnavailable) => self
                .manager
                .try_consume_continuation_request_async(
                    &self.current_upload,
                    &self.continuation,
                    &cancellation,
                )
                .await
                .map_err(H2XmuxOperationError::Xmux)?
                .ok_or(H2XmuxOperationError::Xmux(H2XmuxError::ClientUnavailable))?,
            Err(error) => return Err(H2XmuxOperationError::Xmux(error)),
        };
        drop(selection);
        if cancellation.is_cancelled() {
            return Err(H2XmuxOperationError::Xmux(H2XmuxError::Cancelled));
        }
        let operation = self
            .operation
            .take()
            .ok_or(H2XmuxOperationError::Xmux(H2XmuxError::StatePoisoned))?;
        Ok((
            H2XmuxAsyncOperationGuard {
                request,
                operation: self,
            },
            operation,
        ))
    }

    /// Drives the frozen packet over an XMUX-accounted H2 parent.
    ///
    /// # Errors
    ///
    /// Returns manager selection/accounting failures or the bounded packet
    /// delivery error. Every error fails and releases the logical session.
    pub fn drive_planned<R: PacketRequestRandom>(
        mut self,
        random: &mut R,
    ) -> Result<PacketDelivery, H2XmuxOperationError>
    where
        P: PacketParentPool,
    {
        let request = match self.acquire_packet_request() {
            Ok(request) => request,
            Err(error) => {
                drop(self.operation.take());
                self.lifetime.release();
                self.completed = true;
                return Err(H2XmuxOperationError::Xmux(error));
            }
        };
        let mut pool = H2XmuxRequestPool {
            client: Arc::clone(&request.client),
        };
        let operation = self
            .operation
            .take()
            .ok_or(H2XmuxOperationError::Xmux(H2XmuxError::StatePoisoned))?;
        let result = operation
            .drive_planned(random, &mut pool)
            .map_err(H2XmuxOperationError::Drive);
        drop(request);
        if result.is_err() {
            self.lifetime.release();
        }
        self.completed = true;
        result
    }
}

impl<P> Drop for H2XmuxPacketUpOperation<P>
where
    P: Send + 'static,
{
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        drop(self.operation.take());
        self.lifetime.release();
        self.completed = true;
    }
}

/// The request field drops first, returning its budget/handoff ownership before
/// the abandoned operation releases the logical admission lifetime.
#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
#[must_use = "an XMUX operation guard must complete or release its request ownership"]
pub struct H2XmuxAsyncOperationGuard<P>
where
    P: Send + 'static,
{
    pub(super) request: H2XmuxRequestLease<P>,
    pub(super) operation: H2XmuxPacketUpOperation<P>,
}

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
impl<P> H2XmuxAsyncOperationGuard<P>
where
    P: Send + 'static,
{
    #[must_use]
    pub fn pool_handle(&self) -> H2XmuxPoolHandle<P> {
        self.request.pool_handle()
    }

    /// # Errors
    ///
    /// Returns `H2XmuxOperationError` if validation, state transition, or transport execution fails.
    pub fn finish(
        self,
        result: Result<PacketDelivery, PacketDriveError>,
    ) -> Result<PacketDelivery, H2XmuxOperationError> {
        let Self {
            request,
            mut operation,
        } = self;
        drop(request);
        if result.is_err() {
            operation.lifetime.release();
        }
        operation.completed = true;
        result.map_err(H2XmuxOperationError::Drive)
    }
}

impl H2XmuxPacketUpOperation<RealityH2PacketParentPool> {
    /// # Errors
    ///
    /// Returns `H2XmuxOperationError` if validation, state transition, or transport execution fails.
    pub fn drive_planned_with_cancellations<R: PacketRequestRandom>(
        mut self,
        random: &mut R,
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> Result<PacketDelivery, H2XmuxOperationError> {
        let request = match self.acquire_packet_request() {
            Ok(request) => request,
            Err(error) => {
                drop(self.operation.take());
                self.lifetime.release();
                self.completed = true;
                return Err(H2XmuxOperationError::Xmux(error));
            }
        };
        let mut pool = RealityH2XmuxRequestPool {
            client: Arc::clone(&request.client),
            request_cancellation,
            outer_deadline,
        };
        let operation = self
            .operation
            .take()
            .ok_or(H2XmuxOperationError::Xmux(H2XmuxError::StatePoisoned))?;
        let result = operation
            .drive_planned(random, &mut pool)
            .map_err(H2XmuxOperationError::Drive);
        drop(request);
        if result.is_err() {
            self.lifetime.release();
        }
        self.completed = true;
        result
    }
}

impl<C> H2XmuxPacketUpOperation<H1PacketParentPool<C>>
where
    C: H1PacketConnector,
{
    /// # Errors
    ///
    /// Returns `H2XmuxOperationError` if validation, state transition, or transport execution fails.
    pub fn drive_planned_with_cancellations<R: PacketRequestRandom>(
        mut self,
        random: &mut R,
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> Result<PacketDelivery, H2XmuxOperationError> {
        let request = match self.acquire_packet_request() {
            Ok(request) => request,
            Err(error) => {
                drop(self.operation.take());
                self.lifetime.release();
                self.completed = true;
                return Err(H2XmuxOperationError::Xmux(error));
            }
        };
        let mut pool = H1XmuxRequestPool {
            client: Arc::clone(&request.client),
            request_cancellation,
            outer_deadline,
        };
        let operation = self
            .operation
            .take()
            .ok_or(H2XmuxOperationError::Xmux(H2XmuxError::StatePoisoned))?;
        let result = operation
            .drive_planned(random, &mut pool)
            .map_err(H2XmuxOperationError::Drive);
        drop(request);
        if result.is_err() {
            self.lifetime.release();
        }
        self.completed = true;
        result
    }
}

pub struct H2XmuxRequestLease<P>
where
    P: Send + 'static,
{
    pub(super) client: Arc<H2XmuxClient<P>>,
    pub(super) active: bool,
    pub(super) handoff: Option<H2XmuxHandoffCompletion<P>>,
}

impl<P> H2XmuxRequestLease<P>
where
    P: Send + 'static,
{
    #[must_use]
    pub fn pool_handle(&self) -> H2XmuxPoolHandle<P> {
        H2XmuxPoolHandle {
            client: Arc::clone(&self.client),
        }
    }
}

impl<P> Drop for H2XmuxRequestLease<P>
where
    P: Send + 'static,
{
    fn drop(&mut self) {
        if self.active {
            self.client.done_request();
            self.active = false;
        }
        drop(self.handoff.take());
    }
}

pub struct H2XmuxPoolHandle<P>
where
    P: Send + 'static,
{
    pub(super) client: Arc<H2XmuxClient<P>>,
}

impl<P> H2XmuxPoolHandle<P>
where
    P: Send + 'static,
{
    /// # Errors
    ///
    /// Returns `H2XmuxError` if validation, state transition, or transport execution fails.
    pub fn with_pool<T>(
        &self,
        operation: impl FnOnce(&mut P) -> T,
    ) -> Result<T, H2XmuxError> {
        let mut pool = self.client.pool.lock().map_err(|_| {
            self.client.retire();
            H2XmuxError::StatePoisoned
        })?;
        Ok(operation(&mut pool))
    }
}

pub(super) struct H2XmuxRequestPool<P>
where
    P: Send + 'static,
{
    pub(super) client: Arc<H2XmuxClient<P>>,
}

pub(super) struct RealityH2XmuxRequestPool {
    pub(super) client: Arc<H2XmuxClient<RealityH2PacketParentPool>>,
    pub(super) request_cancellation: H2RequestCancellation,
    pub(super) outer_deadline: Option<Instant>,
}

pub(super) struct H1XmuxRequestPool<C>
where
    C: H1PacketConnector,
{
    pub(super) client: Arc<H2XmuxClient<H1PacketParentPool<C>>>,
    pub(super) request_cancellation: H2RequestCancellation,
    pub(super) outer_deadline: Option<Instant>,
}

impl<C> PacketParentPool for H1XmuxRequestPool<C>
where
    C: H1PacketConnector,
{
    type Lease = H1PacketParentLease<C>;

    fn acquire(
        &mut self,
        requirement: PacketParent,
    ) -> Result<Self::Lease, PacketPreflightFailure> {
        let pool = self.client.pool.lock().map_err(|_| {
            self.client.retire();
            PacketPreflightFailure::LocalConstruction
        })?;
        pool.acquire_with_cancellations(
            requirement,
            self.request_cancellation.clone(),
            self.outer_deadline,
        )
    }
}

impl PacketParentPool for RealityH2XmuxRequestPool {
    type Lease = RealityH2PacketParentLease;

    fn acquire(
        &mut self,
        requirement: PacketParent,
    ) -> Result<Self::Lease, PacketPreflightFailure> {
        let pool = self.client.pool.lock().map_err(|_| {
            self.client.retire();
            PacketPreflightFailure::LocalConstruction
        })?;
        pool.acquire_packet_with_cancellations(
            requirement,
            self.request_cancellation.clone(),
            self.outer_deadline,
        )
    }
}

impl<P> PacketParentPool for H2XmuxRequestPool<P>
where
    P: PacketParentPool + Send + 'static,
{
    type Lease = P::Lease;

    fn acquire(
        &mut self,
        requirement: PacketParent,
    ) -> Result<Self::Lease, PacketPreflightFailure> {
        let mut pool = self.client.pool.lock().map_err(|_| {
            self.client.retire();
            PacketPreflightFailure::LocalConstruction
        })?;
        pool.acquire(requirement)
    }
}

/// H3 的 XMUX 请求池适配器：与
/// `H1XmuxRequestPool` 同构,把请求级取消与外层 deadline 透传到共享 H3 池。
#[cfg(feature = "experimental-h3")]
pub(super) struct H3XmuxRequestPool {
    pub(super) client: Arc<H2XmuxClient<H3SharedPool>>,
    pub(super) request_cancellation: H2RequestCancellation,
    pub(super) outer_deadline: Option<Instant>,
}

#[cfg(feature = "experimental-h3")]
impl PacketParentPool for H3XmuxRequestPool {
    type Lease = H3PacketParentLease;

    fn acquire(
        &mut self,
        requirement: PacketParent,
    ) -> Result<Self::Lease, PacketPreflightFailure> {
        let pool = self.client.pool.lock().map_err(|_| {
            self.client.retire();
            PacketPreflightFailure::LocalConstruction
        })?;
        pool.acquire_with_cancellations(
            requirement,
            Some(self.request_cancellation.clone()),
            self.outer_deadline,
        )
    }
}

#[cfg(feature = "experimental-h3")]
impl H2XmuxPacketUpOperation<H3SharedPool> {
    /// # Errors
    ///
    /// Returns `H2XmuxOperationError` if validation, state transition, or transport execution fails.
    pub fn drive_planned_with_cancellations<R: PacketRequestRandom>(
        mut self,
        random: &mut R,
        request_cancellation: H2RequestCancellation,
        outer_deadline: Option<Instant>,
    ) -> Result<PacketDelivery, H2XmuxOperationError> {
        let request = match self.acquire_packet_request() {
            Ok(request) => request,
            Err(error) => {
                drop(self.operation.take());
                self.lifetime.release();
                self.completed = true;
                return Err(H2XmuxOperationError::Xmux(error));
            }
        };
        let mut pool = H3XmuxRequestPool {
            client: Arc::clone(&request.client),
            request_cancellation,
            outer_deadline,
        };
        let operation = self
            .operation
            .take()
            .ok_or(H2XmuxOperationError::Xmux(H2XmuxError::StatePoisoned))?;
        let result = operation
            .drive_planned(random, &mut pool)
            .map_err(H2XmuxOperationError::Drive);
        drop(request);
        if result.is_err() {
            self.lifetime.release();
        }
        self.completed = true;
        result
    }
}

