// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;
use rustc_hash::FxHashMap;
use tokio::sync::mpsc;
use weneed_netstack_proto::{NetstackShard, ShardConfig};
use weneed_netstack_proto::budget::{MemoryCharge, MemoryGovernor, NetstackBudgetConfig};
use weneed_netstack_proto::wire::fragment::{FragmentReassemblyConfig, SharedFragmentReassembler};
use weneed_netstack_proto::tcp::FlowTuple;
use weneed_netstack_proto::wire::compact_bytes;
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, IpPacket};

use super::sharded::{ShardCommand, remove_index_entry};

const DIRECTORY_SHARDS: usize = 32;
// The two latest timestamps share a wake hint. Their exact deadlines are kept in the buckets.
const LAST_TICKS: u64 = u64::MAX - 1;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Ipv4RouteKey {
    local_ip: [u8; 4],
    remote_ip: [u8; 4],
    local_port: u16,
    remote_port: u16,
}

impl Ipv4RouteKey {
    #[inline]
    fn from_tuple(flow: FlowTuple) -> Option<Self> {
        match (flow.local.address, flow.remote.address) {
            (IpAddress::V4(local_ip), IpAddress::V4(remote_ip)) => Some(Self {
                local_ip, remote_ip, local_port: flow.local.port, remote_port: flow.remote.port,
            }),
            _ => None,
        }
    }
}

#[derive(Default)]
struct DirectoryShard {
    ipv4: FxHashMap<Ipv4RouteKey, Weak<TcpRoute>>,
    other: FxHashMap<FlowTuple, Weak<TcpRoute>>,
}

impl DirectoryShard {
    fn get(&self, flow: &FlowTuple) -> Option<&Weak<TcpRoute>> {
        if let Some(ipv4) = Ipv4RouteKey::from_tuple(*flow) {
            self.ipv4.get(&ipv4)
        } else {
            self.other.get(flow)
        }
    }

    fn insert(&mut self, flow: FlowTuple, route: Weak<TcpRoute>) {
        if let Some(ipv4) = Ipv4RouteKey::from_tuple(flow) {
            self.ipv4.insert(ipv4, route);
        } else {
            self.other.insert(flow, route);
        }
    }

    fn remove_if_ptr(&mut self, flow: &FlowTuple, target: *const TcpRoute) {
        if let Some(ipv4) = Ipv4RouteKey::from_tuple(*flow) {
            if self.ipv4.get(&ipv4).is_some_and(|entry| std::ptr::eq(entry.as_ptr(), target)) {
                remove_index_entry(&mut self.ipv4, &ipv4, 16);
            }
        } else if self.other.get(flow).is_some_and(|entry| std::ptr::eq(entry.as_ptr(), target)) {
            remove_index_entry(&mut self.other, flow, 16);
        }
    }
}

struct StripedDirectory {
    shards: [Mutex<DirectoryShard>; DIRECTORY_SHARDS],
}

impl StripedDirectory {
    fn new() -> Self {
        Self { shards: std::array::from_fn(|_| Mutex::new(DirectoryShard::default())) }
    }

    #[inline]
    fn shard(&self, flow: &FlowTuple) -> &Mutex<DirectoryShard> {
        #[allow(
            clippy::cast_possible_truncation,
            reason = "Only the low bits of the 64-bit hash are needed after masking by DIRECTORY_SHARDS - 1."
        )]
        let index = (flow.symmetric_hash() as usize) & (DIRECTORY_SHARDS - 1);
        &self.shards[index]
    }
}

pub(crate) struct TcpRoute {
    pub(crate) flow: FlowTuple,
    pub(crate) worker: usize,
    directory: Weak<StripedDirectory>,
}

impl Drop for TcpRoute {
    fn drop(&mut self) {
        if let Some(directory) = self.directory.upgrade() {
            let mut entries = directory.shard(&self.flow).lock().unwrap_or_else(PoisonError::into_inner);
            entries.remove_if_ptr(&self.flow, self);
        }
    }
}

pub(crate) enum IngressFrame {
    Wire(Bytes),
    Reassembled(IpHeader, Bytes),
}

pub(crate) struct ForwardedFrame {
    ingress_worker: usize,
    frame: IngressFrame,
    route: Option<Arc<TcpRoute>>,
    charge: MemoryCharge,
}

impl ForwardedFrame {
    pub(crate) fn into_parts(self) -> (IngressFrame, Option<Arc<TcpRoute>>, usize) {
        // Reassembly and destination receive queues make their own reservations.
        // Return mailbox credit before admission, including ordinary-pool fallback.
        drop(self.charge);
        (self.frame, self.route, self.ingress_worker)
    }
}

/// One directory per logical interface. Equal transparent tuples on other netifs are independent.
pub(crate) struct QueueGroup {
    directory: Arc<StripedDirectory>,
    members: Vec<usize>,
    senders: Arc<Vec<mpsc::WeakUnboundedSender<ShardCommand>>>,
    hash: RandomState,
    fragments: Box<[OnceLock<Box<SharedFragmentReassembler>>]>,
    fragment_config: FragmentReassemblyConfig,
    budget: NetstackBudgetConfig,
    fragment_deadline: AtomicU64,
    live_workers: AtomicUsize,
    pub(crate) epoch: tokio::time::Instant,
    handoff_memory: MemoryGovernor,
    ordinary_memory: MemoryGovernor,
}

/// Constructed before spawning its worker so an unpolled, cancelled task also retires its membership.
pub(crate) struct QueueMembership {
    pub(crate) group: Arc<QueueGroup>,
    worker: usize,
}

impl Drop for QueueMembership {
    fn drop(&mut self) { self.group.worker_stopped(self.worker); }
}

impl QueueGroup {
    pub(crate) fn new(members: Vec<usize>, senders: Arc<Vec<mpsc::WeakUnboundedSender<ShardCommand>>>,
        handoff_memory: MemoryGovernor, ordinary_memory: MemoryGovernor, config: &ShardConfig) -> Self {
        Self { directory: Arc::new(StripedDirectory::new()),
            fragments: (0..members.len()).map(|_| OnceLock::new()).collect(),
            live_workers: AtomicUsize::new(members.len()), fragment_config: config.fragment, budget: config.budget,
            fragment_deadline: AtomicU64::new(u64::MAX), epoch: tokio::time::Instant::now(), members,
            senders, hash: RandomState::new(), handoff_memory, ordinary_memory }
    }

    pub(crate) fn membership(self: &Arc<Self>, worker: usize) -> QueueMembership {
        QueueMembership { group: Arc::clone(self), worker }
    }

    pub(crate) fn lookup(&self, flow: &FlowTuple) -> Option<Arc<TcpRoute>> {
        self.directory.shard(flow).lock().unwrap_or_else(PoisonError::into_inner).get(flow).and_then(Weak::upgrade)
    }

    pub(crate) fn claim(&self, flow: FlowTuple, worker: usize) -> Arc<TcpRoute> {
        let mut entries = self.directory.shard(&flow).lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(route) = entries.get(&flow).and_then(Weak::upgrade) { return route; }
        let route = Arc::new(TcpRoute { flow, worker, directory: Arc::downgrade(&self.directory) });
        entries.insert(flow, Arc::downgrade(&route));
        route
    }

    pub(crate) fn reassemble(&self, shard: &NetstackShard, packet: &IpPacket<'_>, len: usize, now: u64) -> Option<(IpHeader, Bytes)> {
        let index = usize::try_from(self.hash.hash_one(packet.fragment_key()) % self.fragments.len() as u64).ok()?;
        let bucket = self.fragments[index].get_or_init(|| Box::new(SharedFragmentReassembler::new(
            self.fragment_config, &self.budget, &self.ordinary_memory)));
        let (completed, next) = shard.reassemble_shared_for_dispatch(bucket, packet, len, now);
        if let Some(next) = next { self.note_fragment_deadline(next); }
        completed
    }

    fn note_fragment_deadline(&self, at: u64) {
        self.fragment_deadline.fetch_min(at.min(LAST_TICKS), Ordering::AcqRel);
    }

    pub(crate) fn next_fragment_deadline(&self) -> Option<u64> {
        match self.fragment_deadline.load(Ordering::Acquire) {
            u64::MAX => None,
            LAST_TICKS => {
                let earliest = || self.fragments.iter().filter_map(OnceLock::get)
                    .filter_map(|bucket| bucket.next_expiration()).min();
                let mut next = earliest();
                if next.is_none() && self.fragment_deadline.compare_exchange(
                    LAST_TICKS, u64::MAX, Ordering::AcqRel, Ordering::Acquire).is_ok()
                {
                    // Discard an empty bucket's stale hint. An intervening insertion
                    // either appears in this second scan or publishes its own minimum.
                    next = earliest();
                    if let Some(at) = next { self.note_fragment_deadline(at); }
                }
                next
            }
            at => Some(at),
        }
    }

    pub(crate) fn expire_fragments(&self, now: u64) {
        let due = self.fragment_deadline.load(Ordering::Acquire);
        if due == u64::MAX || due > now || self.fragment_deadline.compare_exchange(due, u64::MAX, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return;
        }
        // Clear the old minimum before scanning. Concurrent insertions can only lower the next one.
        for bucket in self.fragments.iter().filter_map(OnceLock::get) {
            if let Some(at) = bucket.expire(now) { self.note_fragment_deadline(at); }
        }
    }

    fn worker_stopped(&self, retired: usize) {
        if self.live_workers.fetch_sub(1, Ordering::AcqRel) == 1 {
            for bucket in self.fragments.iter().filter_map(OnceLock::get) { bucket.clear(); }
            self.fragment_deadline.store(u64::MAX, Ordering::Release);
        } else if self.next_fragment_deadline().is_some() {
            // A sleeping sibling may never have observed the retiring worker's deadline.
            for &worker in &self.members {
                if worker != retired && let Some(tx) = self.senders[worker].upgrade()
                    && tx.send(ShardCommand::RefreshFragmentTimer).is_ok() { break; }
            }
        }
    }

    pub(crate) fn forward(&self, ingress_worker: usize, worker: usize, frame: IngressFrame, route: Option<Arc<TcpRoute>>) -> bool {
        let len = match &frame { IngressFrame::Wire(b) | IngressFrame::Reassembled(_, b) => b.len() };
        let Some(tx) = self.senders[worker].upgrade() else { return false };
        let required = len.saturating_add(std::mem::size_of::<ShardCommand>());
        // A reassembled datagram can exceed one link MTU. Large frames on a small
        // configuration may use ordinary credit; the control reserve stays available.
        let pool = if required > self.handoff_memory.limit() { &self.ordinary_memory } else { &self.handoff_memory };
        let Ok(charge) = pool.try_charge(required) else {
            return false;
        };
        // A device Bytes slice can share an arbitrarily large RX batch allocation.
        // Bound the retained backing allocation by the credit held in this mailbox.
        let frame = match frame {
            IngressFrame::Wire(raw) => IngressFrame::Wire(compact_bytes(raw)),
            owned @ IngressFrame::Reassembled(..) => owned,
        };
        tx.send(ShardCommand::Ingress(ForwardedFrame { ingress_worker, frame, route, charge })).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_fragment_timers_distinguish_last_tick_from_an_empty_group() {
        use weneed_netstack_proto::wire::ip::write_ipv4_fragment;
        let raw = write_ipv4_fragment([192, 0, 2, 1], [192, 0, 2, 2], 9, 17, 0, true, &[0; 8]).unwrap();
        let packet = IpPacket::parse(&raw).unwrap();
        for (start, timeout, due) in [(0, 0, 0), (7, 4, 11), (0, u64::MAX, u64::MAX),
            (u64::MAX - 3, 17, u64::MAX)] {
            let (first, _first_rx) = mpsc::unbounded_channel();
            let (second, mut second_rx) = mpsc::unbounded_channel();
            let config = ShardConfig { fragment: FragmentReassemblyConfig { timeout_ms: timeout, ..Default::default() },
                ..Default::default() };
            let pool = MemoryGovernor::new(1024);
            let group = Arc::new(QueueGroup::new(vec![0, 1], Arc::new(vec![first.downgrade(), second.downgrade()]),
                pool.clone(), pool.clone(), &config));
            let owner = group.membership(0);
            let _survivor = group.membership(1);
            let shard = NetstackShard::with_governor(config, pool.clone());
            assert_eq!(group.next_fragment_deadline(), None);
            assert!(group.reassemble(&shard, &packet, raw.len(), start).is_none());
            assert_eq!(group.next_fragment_deadline(), Some(due), "start={start}, timeout={timeout}");
            drop(owner);
            assert!(matches!(second_rx.try_recv(), Ok(ShardCommand::RefreshFragmentTimer)));
            if due > start {
                group.expire_fragments(due - 1);
                assert_eq!(group.next_fragment_deadline(), Some(due));
            }
            assert_eq!(pool.used(), 8);
            group.expire_fragments(due);
            assert_eq!(pool.used(), 0);
            assert_eq!(group.next_fragment_deadline(), None);
            group.expire_fragments(due);
            assert_eq!(group.next_fragment_deadline(), None);
        }
    }

    #[test]
    fn earlier_fragment_expiry_preserves_a_live_last_tick_and_completing_it_clears_the_hint() {
        use weneed_netstack_proto::wire::ip::{write_ipv4_fragment, write_ipv6_fragment};
        use weneed_netstack_proto::wire::transport::write_udp;
        let udp = write_udp(IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2]), 1200, 3400, b"payload!").unwrap();
        let head = write_ipv4_fragment([192, 0, 2, 1], [192, 0, 2, 2], 12, 17, 0, true, &udp[..8]).unwrap();
        let tail = write_ipv4_fragment([192, 0, 2, 1], [192, 0, 2, 2], 12, 17, 8, false, &udp[8..]).unwrap();
        let v6 = write_udp(IpAddress::V6([1; 16]), IpAddress::V6([2; 16]), 1200, 3400, b"payload!").unwrap();
        let shorter = write_ipv6_fragment([1; 16], [2; 16], 13, 17, 0, true, &v6[..8]).unwrap();
        for start in [2, u64::MAX - 60_001] {
            let config = ShardConfig { fragment: FragmentReassemblyConfig { timeout_ms: u64::MAX, ..Default::default() },
                ..Default::default() };
            let (tx, _rx) = mpsc::unbounded_channel();
            let pool = MemoryGovernor::new(1024);
            let group = QueueGroup::new(vec![0, 1], Arc::new(vec![tx.downgrade(), tx.downgrade()]),
                pool.clone(), pool.clone(), &config);
            let shard = NetstackShard::with_governor(config, pool.clone());
            let submit = |raw: &[u8], now| group.reassemble(&shard, &IpPacket::parse(raw).unwrap(), raw.len(), now);
            assert!(submit(&head, start).is_none());
            assert!(submit(&shorter, start).is_none());
            let early = start + 60_000;
            assert_eq!(group.next_fragment_deadline(), Some(early));
            group.expire_fragments(early - 1);
            assert_eq!(pool.used(), 16);
            group.expire_fragments(early);
            assert_eq!(pool.used(), 8);
            assert_eq!(group.next_fragment_deadline(), Some(u64::MAX));
            assert_eq!(submit(&tail, early).unwrap().1.as_ref(), udp.as_slice());
            assert_eq!(pool.used(), 0);
            assert_eq!(group.next_fragment_deadline(), None);
        }
    }

    #[test]
    fn unpolled_queue_membership_releases_last_shared_fragment_credit() {
        use weneed_netstack_proto::wire::ip::write_ipv4_fragment;
        let (tx, _rx) = mpsc::unbounded_channel();
        let pool = MemoryGovernor::new(1024);
        let group = Arc::new(QueueGroup::new(vec![0,1], Arc::new(vec![tx.downgrade(),tx.downgrade()]),
            pool.clone(), pool.clone(), &ShardConfig::default()));
        let first = group.membership(0);
        let second = group.membership(1);
        let unpolled = async move { drop(second); };
        let shard = NetstackShard::with_governor(ShardConfig::default(), pool.clone());
        let raw = write_ipv4_fragment([192,0,2,1], [192,0,2,2], 31, 17, 0, true, &[1; 8]).unwrap();
        assert!(group.reassemble(&shard, &IpPacket::parse(&raw).unwrap(), raw.len(), 0).is_none());
        drop(first);
        assert_eq!(pool.used(), 8);
        drop(unpolled);
        assert_eq!(pool.used(), 0);
        assert_eq!(group.next_fragment_deadline(), None);
    }

    #[test]
    fn sparse_multi_queue_route_indexes_keep_only_the_surviving_routes() {
        use weneed_netstack_proto::tcp::IpEndpoint;
        let (tx, _rx) = mpsc::unbounded_channel();
        let pool = MemoryGovernor::new(1024);
        let group = QueueGroup::new(vec![0, 1], Arc::new(vec![tx.downgrade(), tx.downgrade()]), pool.clone(), pool, &ShardConfig::default());
        let mut live = Vec::new();
        let mut transient = Vec::new();
        let mut occupied = [[false; DIRECTORY_SHARDS]; 2];
        for port in 20_000..28_192_u16 {
            for (family, (a, b)) in [(IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2])),
                (IpAddress::V6([1; 16]), IpAddress::V6([2; 16]))].into_iter().enumerate() {
                let flow = FlowTuple::new(IpEndpoint::new(a, port), IpEndpoint::new(b, 443));
                let route = group.claim(flow, family);
                let index = group.directory.shards.iter().position(|slot| std::ptr::eq(slot, group.directory.shard(&flow))).unwrap();
                if occupied[family][index] { transient.push(route); }
                else { occupied[family][index] = true; live.push(route); }
            }
        }
        assert_eq!(live.len(), 2 * DIRECTORY_SHARDS);
        drop(transient);
        for route in &live {
            assert!(Arc::ptr_eq(route, &group.lookup(&route.flow).unwrap()));
        }
        let mut largest = 0;
        for shard in &group.directory.shards {
            let guard = shard.lock().unwrap();
            assert_eq!((guard.ipv4.len(), guard.other.len()), (1, 1));
            largest = largest.max(guard.ipv4.capacity()).max(guard.other.capacity());
        }
        assert!(largest <= 128, "one live tuple per stripe and family, largest capacity {largest}");
    }


    #[test]
    fn dequeued_large_frame_releases_ordinary_credit_before_destination_admission() {
        let slab: Arc<[u8]> = vec![0x5a; 8192].into();
        let backing = Arc::downgrade(&slab);
        let payload = Bytes::from_owner(slab).slice(512..2560);
        let required = payload.len() + std::mem::size_of::<ShardCommand>();
        let ordinary = MemoryGovernor::new(required);
        let handoff = MemoryGovernor::new(512);
        let (sender, mut receiver) = mpsc::unbounded_channel();
        let group = QueueGroup::new(vec![0], Arc::new(vec![sender.downgrade()]), handoff.clone(), ordinary.clone(), &ShardConfig::default());
        assert!(group.forward(1, 0, IngressFrame::Wire(payload), None));
        assert!(backing.upgrade().is_none());
        assert_eq!(handoff.used(), 0);
        assert_eq!(ordinary.used(), required);
        let ShardCommand::Ingress(message) = receiver.try_recv().unwrap() else { panic!("unexpected command") };
        let (IngressFrame::Wire(bytes), None, 1) = message.into_parts() else { panic!("unexpected frame") };
        assert_eq!(bytes.as_ref(), &[0x5a; 2048]);
        let charge = ordinary.try_charge(bytes.len()).expect("destination can admit dequeued bytes");
        assert_eq!(ordinary.used(), bytes.len());
        drop(charge);
        assert_eq!(ordinary.used(), 0);
    }
}
