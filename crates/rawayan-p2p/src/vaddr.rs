//! Virtual relay addresses (SPEC §12.6): each index names one `(relay, NodeId)`.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;

use rawayan::Overlay;

/// Entries the table holds at most.
pub(crate) const MAX_ENTRIES: usize = 1024;

struct Entry {
    peer: Peer,
    /// Connections using the entry; a pinned entry is never evicted.
    pins: u32,
    /// The tick of the last use, the entry's key in `lru` while unpinned.
    used: u64,
}

/// `(relay NodeId, peer NodeId)` as raw key bytes, as the relay stamps them.
pub(crate) type Peer = ([u8; 32], [u8; 32]);

/// Maps virtual addresses to relayed peers and back. Indexes come from a
/// counter that never repeats, so an evicted address never names a new peer.
#[derive(Default)]
pub(crate) struct VaddrTable {
    next: u32,
    exhausted: bool,
    entries: HashMap<u32, Entry>,
    by_peer: HashMap<Peer, u32>,
    /// Unpinned entries by last use, oldest first.
    lru: BTreeMap<u64, u32>,
    tick: u64,
}

impl VaddrTable {
    /// The peer behind `addr`, marking it used.
    pub(crate) fn peer(&mut self, addr: SocketAddr) -> Option<Peer> {
        let index = index(addr)?;
        self.touch(index);
        self.entries.get(&index).map(|e| e.peer)
    }

    /// The address `peer` already has, marking it used.
    pub(crate) fn known(&mut self, peer: Peer) -> Option<SocketAddr> {
        let index = *self.by_peer.get(&peer)?;
        self.touch(index);
        Some(Overlay::virtual_addr(index))
    }

    /// The address for `peer`, added if new. `None` when the table is full of
    /// pinned entries or the counter has run out.
    pub(crate) fn addr(&mut self, peer: Peer) -> Option<SocketAddr> {
        if let Some(addr) = self.known(peer) {
            return Some(addr);
        }
        if self.exhausted {
            return None;
        }
        if self.entries.len() >= MAX_ENTRIES {
            let (_, old) = self.lru.pop_first()?;
            if let Some(e) = self.entries.remove(&old) {
                self.by_peer.remove(&e.peer);
            }
        }
        let index = self.next;
        match self.next.checked_add(1) {
            Some(n) => self.next = n,
            None => self.exhausted = true,
        }
        let used = self.next_tick();
        self.entries.insert(
            index,
            Entry {
                peer,
                pins: 0,
                used,
            },
        );
        self.by_peer.insert(peer, index);
        self.lru.insert(used, index);
        Some(Overlay::virtual_addr(index))
    }

    /// Whether a connection has pinned the address of `peer`.
    pub(crate) fn is_pinned(&self, peer: Peer) -> bool {
        self.by_peer
            .get(&peer)
            .and_then(|i| self.entries.get(i))
            .is_some_and(|e| e.pins > 0)
    }

    /// Keeps `addr` from eviction until a matching [`VaddrTable::unpin`].
    /// False when the address names no entry.
    pub(crate) fn pin(&mut self, addr: SocketAddr) -> bool {
        let Some(e) = index(addr).and_then(|i| self.entries.get_mut(&i)) else {
            return false;
        };
        if e.pins == 0 {
            self.lru.remove(&e.used);
        }
        e.pins = e.pins.saturating_add(1);
        true
    }

    /// Undoes one [`VaddrTable::pin`]; the last one makes the entry evictable again.
    pub(crate) fn unpin(&mut self, addr: SocketAddr) {
        let tick = self.next_tick();
        let Some(index) = index(addr) else { return };
        let Some(e) = self.entries.get_mut(&index) else {
            return;
        };
        if e.pins == 0 {
            return;
        }
        e.pins -= 1;
        if e.pins == 0 {
            e.used = tick;
            self.lru.insert(tick, index);
        }
    }

    fn touch(&mut self, index: u32) {
        let tick = self.next_tick();
        let Some(e) = self.entries.get_mut(&index) else {
            return;
        };
        if e.pins == 0 {
            self.lru.remove(&e.used);
            self.lru.insert(tick, index);
        }
        e.used = tick;
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.saturating_add(1);
        self.tick
    }
}

/// The index of a virtual address, the low 32 bits of its IP.
fn index(addr: SocketAddr) -> Option<u32> {
    match addr {
        SocketAddr::V6(a) if Overlay::is_virtual(addr) => {
            u32::try_from(u128::from(*a.ip()) & 0xffff_ffff).ok()
        }
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn peer(i: u32) -> Peer {
        let mut node = [0u8; 32];
        node[..4].copy_from_slice(&i.to_be_bytes());
        ([7; 32], node)
    }

    #[test]
    fn same_peer_same_address_and_back() {
        let mut t = VaddrTable::default();
        let a = t.addr(peer(1)).unwrap();
        let b = t.addr(peer(2)).unwrap();
        assert_ne!(a, b);
        assert_eq!(t.addr(peer(1)), Some(a));
        assert_eq!(t.peer(a), Some(peer(1)));
        assert_eq!(t.peer(b), Some(peer(2)));
        assert_eq!(t.peer(Overlay::virtual_addr(99)), None);
        assert_eq!(t.peer("127.0.0.1:1".parse().unwrap()), None);
    }

    #[test]
    fn full_table_evicts_least_recently_used_and_never_reuses_an_index() {
        let mut t = VaddrTable::default();
        let first = t.addr(peer(0)).unwrap();
        let second = t.addr(peer(1)).unwrap();
        for i in 2..MAX_ENTRIES as u32 {
            t.addr(peer(i)).unwrap();
        }
        // Using `first` makes `second` the oldest.
        assert!(t.peer(first).is_some());
        let new = t.addr(peer(5000)).unwrap();
        assert_eq!(t.entries.len(), MAX_ENTRIES);
        assert_eq!(t.peer(second), None);
        assert_eq!(t.peer(first), Some(peer(0)));
        // An evicted peer comes back on a fresh index.
        let again = t.addr(peer(1)).unwrap();
        assert!(again != second && again != new);
    }

    #[test]
    fn pinned_entries_stay_and_a_table_of_pins_refuses() {
        let mut t = VaddrTable::default();
        let addrs: Vec<_> = (0..MAX_ENTRIES as u32)
            .map(|i| t.addr(peer(i)).unwrap())
            .collect();
        for a in &addrs {
            assert!(t.pin(*a));
        }
        assert_eq!(t.addr(peer(5000)), None);
        assert_eq!(t.entries.len(), MAX_ENTRIES);
        // One unpin frees exactly that entry for eviction.
        t.unpin(addrs[3]);
        assert!(t.addr(peer(5000)).is_some());
        assert_eq!(t.peer(addrs[3]), None);
        assert_eq!(t.peer(addrs[4]), Some(peer(4)));
        assert!(!t.pin(addrs[3]));
    }

    #[test]
    fn pins_count() {
        let mut t = VaddrTable::default();
        let a = t.addr(peer(1)).unwrap();
        assert!(t.pin(a) && t.pin(a));
        t.unpin(a);
        assert!(t.lru.is_empty(), "one pin left");
        t.unpin(a);
        t.unpin(a);
        assert_eq!(t.lru.len(), 1);
    }

    #[test]
    fn exhausted_counter_refuses_new_peers() {
        let mut t = VaddrTable {
            next: u32::MAX,
            ..VaddrTable::default()
        };
        let last = t.addr(peer(1)).unwrap();
        assert_eq!(last, Overlay::virtual_addr(u32::MAX));
        assert_eq!(t.addr(peer(2)), None);
        assert_eq!(t.addr(peer(1)), Some(last));
    }
}
