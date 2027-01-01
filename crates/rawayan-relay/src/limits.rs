//! Connection slots per source address and the per-session send bucket (SPEC §12.11).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rawayan_p2p::limit::{self, Rate};
use tokio::sync::oneshot;

use crate::Limits;

/// Send rate tokens each Send costs beyond its length, for the work every frame takes.
pub(crate) const FRAME_COST: u64 = 64;

/// A source holding one handshake keeps it this long, so a burst of new sources is refused rather than evicted.
const MIN_EVICT_AGE: Duration = Duration::from_millis(500);

/// Which cap refused a new connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// TCP connections from the address or /64, or from the IPv6 /48.
    Conns,
    /// Connections before Auth, from the address, from the IPv6 /48 or in total.
    PreAuth,
    /// TLS handshakes in progress from the address, or in total with none to evict.
    Handshakes,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Count {
    conns: u64,
    pre_auth: u64,
    handshakes: u64,
}

#[derive(Debug, Default)]
struct State {
    /// One entry per IPv4 address or IPv6 /64 holding an open connection.
    per_addr: HashMap<IpAddr, Count>,
    /// The same per IPv6 /48, where `handshakes` stays 0.
    per_48: HashMap<IpAddr, Count>,
    pre_auth: u64,
    /// TLS handshakes in progress by id, so oldest first. At most `handshakes_total`.
    handshakes: BTreeMap<u64, Handshake>,
    next_id: u64,
    evicted: u64,
}

#[derive(Debug)]
struct Handshake {
    key: IpAddr,
    since: Instant,
    /// Dropped with the entry, which wakes [`Slots::evicted`].
    _stop: oneshot::Sender<()>,
}

fn slash_48(key: IpAddr) -> Option<IpAddr> {
    key.is_ipv6().then(|| limit::key_24_48(key))
}

impl State {
    /// Frees handshake slot `id`. False if it was already freed.
    fn end_handshake(&mut self, id: u64) -> bool {
        let Some(handshake) = self.handshakes.remove(&id) else {
            return false;
        };
        if let Some(count) = self.per_addr.get_mut(&handshake.key) {
            count.handshakes = count.handshakes.saturating_sub(1);
        }
        true
    }

    /// Ends the oldest handshake of the IPv4 address or IPv6 /48 holding the most,
    /// unless it holds only one and that is younger than [`MIN_EVICT_AGE`].
    // Known limit: while every source holds one handshake younger than MIN_EVICT_AGE, a newcomer is still refused; raise --tls-handshakes-total if the metrics show refusals.
    // The count is linear in the total and runs under the slot lock: keep running counts if the total goes above about 256.
    fn evict(&mut self, now: Instant) -> bool {
        let source = |h: &Handshake| slash_48(h.key).unwrap_or(h.key);
        let mut held = HashMap::new();
        for h in self.handshakes.values() {
            *held.entry(source(h)).or_insert(0u64) += 1;
        }
        let most = held.values().copied().max();
        let id = self
            .handshakes
            .iter()
            .find(|(_, h)| held.get(&source(h)).copied() == most)
            .filter(|(_, h)| {
                most > Some(1) || now.saturating_duration_since(h.since) >= MIN_EVICT_AGE
            })
            .map(|(&id, _)| id);
        // Its pre-Auth slot stays until its task drops the socket, which bounds open sockets.
        let evicted = id.is_some_and(|id| self.end_handshake(id));
        self.evicted += u64::from(evicted);
        evicted
    }

    /// Gives back the pre-Auth slot, the connection slot, or both.
    fn release(&mut self, key: IpAddr, pre_auth: bool, conn: bool) {
        release_in(&mut self.per_addr, key, pre_auth, conn);
        if let Some(net) = slash_48(key) {
            release_in(&mut self.per_48, net, pre_auth, conn);
        }
        if pre_auth {
            self.pre_auth = self.pre_auth.saturating_sub(1);
        }
    }
}

fn release_in(map: &mut HashMap<IpAddr, Count>, key: IpAddr, pre_auth: bool, conn: bool) {
    let Some(count) = map.get_mut(&key) else {
        return;
    };
    if pre_auth {
        count.pre_auth = count.pre_auth.saturating_sub(1);
    }
    if conn {
        count.conns = count.conns.saturating_sub(1);
        if count.conns == 0 {
            map.remove(&key);
        }
    }
}

/// The connection counts of SPEC §12.11. Every slot is released by dropping
/// the [`Slots`] that took it, so a task that ends any way gives it back.
#[derive(Debug)]
pub(crate) struct Conns {
    conns_per_addr: u64,
    conns_per_48: u64,
    pre_auth_per_addr: u64,
    pre_auth_per_48: u64,
    pre_auth_total: u64,
    handshakes_per_addr: u64,
    handshakes_total: u64,
    state: Mutex<State>,
}

impl Conns {
    pub(crate) fn new(limits: &Limits) -> Self {
        Self {
            conns_per_addr: limits.conns_per_addr,
            conns_per_48: limits.conns_per_48,
            pre_auth_per_addr: limits.pre_auth_per_addr,
            pre_auth_per_48: limits.pre_auth_per_48,
            pre_auth_total: limits.pre_auth_total,
            handshakes_per_addr: limits.tls_handshakes_per_addr,
            handshakes_total: limits.tls_handshakes_total,
            state: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes a connection, a pre-Auth and a TLS handshake slot for a TCP
    /// connection from `ip`, all three or none. When only the handshake total
    /// is reached, another handshake may be evicted to make room.
    pub(crate) fn accept(self: &Arc<Self>, ip: IpAddr) -> Result<Slots, Refused> {
        self.accept_at(ip, Instant::now())
    }

    fn accept_at(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Result<Slots, Refused> {
        let key = limit::key_32_64(ip);
        let net = slash_48(key);
        let mut s = self.lock();
        let have = s.per_addr.get(&key).copied().unwrap_or_default();
        let in_net = net
            .and_then(|n| s.per_48.get(&n))
            .copied()
            .unwrap_or_default();
        if have.conns >= self.conns_per_addr || (net.is_some() && in_net.conns >= self.conns_per_48)
        {
            return Err(Refused::Conns);
        }
        // Known limit: all sources share the total; raise --pre-auth-total if the metrics show refusals.
        if have.pre_auth >= self.pre_auth_per_addr
            || (net.is_some() && in_net.pre_auth >= self.pre_auth_per_48)
            || s.pre_auth >= self.pre_auth_total
        {
            return Err(Refused::PreAuth);
        }
        if have.handshakes >= self.handshakes_per_addr
            || (s.handshakes.len() as u64 >= self.handshakes_total && !s.evict(now))
        {
            return Err(Refused::Handshakes);
        }
        let (stop, stopped) = oneshot::channel();
        let id = s.next_id;
        s.next_id += 1;
        let handshake = Handshake {
            key,
            since: now,
            _stop: stop,
        };
        s.handshakes.insert(id, handshake);
        s.pre_auth += 1;
        if let Some(net) = net {
            let count = s.per_48.entry(net).or_default();
            count.conns += 1;
            count.pre_auth += 1;
        }
        let count = s.per_addr.entry(key).or_default();
        count.conns += 1;
        count.pre_auth += 1;
        count.handshakes += 1;
        Ok(Slots {
            conns: Arc::clone(self),
            key,
            id,
            pre_auth: true,
            stopped,
        })
    }

    /// Connections before Auth and TLS handshakes in progress, in total.
    pub(crate) fn in_progress(&self) -> (u64, u64) {
        let s = self.lock();
        (s.pre_auth, s.handshakes.len() as u64)
    }

    /// TLS handshakes evicted to admit a newer connection.
    pub(crate) fn evicted(&self) -> u64 {
        self.lock().evicted
    }
}

/// The slots one TCP connection holds.
#[derive(Debug)]
pub(crate) struct Slots {
    conns: Arc<Conns>,
    key: IpAddr,
    id: u64,
    pre_auth: bool,
    stopped: oneshot::Receiver<()>,
}

impl Slots {
    /// Resolves once the handshake slot is gone. Do not call after [`Slots::end_handshake`].
    pub(crate) async fn evicted(&mut self) {
        let _ = (&mut self.stopped).await;
    }

    /// The TLS handshake finished. False if the connection was evicted first.
    pub(crate) fn end_handshake(&mut self) -> bool {
        self.conns.lock().end_handshake(self.id)
    }

    /// The session passed Auth.
    pub(crate) fn end_pre_auth(&mut self) {
        if std::mem::take(&mut self.pre_auth) {
            self.conns.lock().release(self.key, true, false);
        }
    }
}

impl Drop for Slots {
    fn drop(&mut self) {
        let mut s = self.conns.lock();
        s.end_handshake(self.id);
        s.release(self.key, self.pre_auth, true);
    }
}

/// One session's send rate. A session is the only one for its NodeId, so a
/// bucket per session is exact per NodeId and grows with the session count only.
#[derive(Debug)]
pub(crate) struct Bucket {
    rate: Rate,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    pub(crate) fn new(rate: Rate, now: Instant) -> Self {
        Self {
            rate,
            tokens: rate.burst as f64,
            last: now,
        }
    }

    /// Takes `cost` tokens if the bucket holds them.
    pub(crate) fn take(&mut self, cost: u64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens =
            (self.tokens + elapsed * self.rate.per_sec as f64).min(self.rate.burst as f64);
        self.last = self.last.max(now);
        let cost = cost as f64;
        if self.tokens < cost {
            return false;
        }
        self.tokens -= cost;
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    fn conns(limits: Limits) -> Arc<Conns> {
        Arc::new(Conns::new(&limits))
    }

    fn v6(host: u64) -> IpAddr {
        IpAddr::V6(Ipv6Addr::from(
            0x2001_0db8_0001_0002_u128 << 64 | u128::from(host),
        ))
    }

    fn v4(a: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(a))
    }

    /// Takes a slot and finishes TLS and Auth on it, as an honest client would.
    fn authed(c: &Arc<Conns>, ip: IpAddr) -> Result<Slots, Refused> {
        let mut s = c.accept(ip)?;
        s.end_handshake();
        s.end_pre_auth();
        Ok(s)
    }

    #[test]
    fn one_slash_64_gets_16_connections() {
        let c = conns(Limits::default());
        let results: Vec<_> = (0..100).map(|i| authed(&c, v6(i))).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 16);
        assert!(
            results
                .iter()
                .skip(16)
                .all(|r| r.as_ref().err() == Some(&Refused::Conns))
        );
        // Another /64 has its own count.
        let other = IpAddr::V6(Ipv6Addr::from(0x2001_0db8_0001_0003_u128 << 64));
        assert!(authed(&c, other).is_ok());
        drop(results);
        assert!(authed(&c, v6(7)).is_ok());
    }

    #[test]
    fn per_address_pre_auth_and_handshakes() {
        let c = conns(Limits::default());
        let ip = v4(0xcb00_7101);
        let hs: Vec<_> = (0..5).map(|_| c.accept(ip)).collect();
        assert_eq!(hs.iter().filter(|r| r.is_ok()).count(), 4);
        assert_eq!(hs[4].as_ref().err(), Some(&Refused::Handshakes));
        drop(hs);
        let mut pre: Vec<_> = (0..9)
            .map(|_| {
                c.accept(ip).map(|mut s| {
                    s.end_handshake();
                    s
                })
            })
            .collect();
        assert_eq!(pre.pop().unwrap().err(), Some(Refused::PreAuth));
        assert!(pre.iter().all(Result::is_ok));
        // The next /32 is a different address for IPv4.
        assert!(c.accept(v4(0xcb00_7102)).is_ok());
    }

    #[test]
    fn totals() {
        let c = conns(Limits::default());
        let t0 = Instant::now();
        let hs: Vec<_> = (0..65).map(|i| c.accept_at(v4(i << 8), t0)).collect();
        assert_eq!(hs.iter().filter(|r| r.is_ok()).count(), 64);
        assert_eq!(c.in_progress(), (64, 64));
        drop(hs);
        let pre: Vec<_> = (0..1025)
            .map(|i| {
                c.accept(v4(i << 8)).map(|mut s| {
                    s.end_handshake();
                    s
                })
            })
            .collect();
        assert_eq!(pre.iter().filter(|r| r.is_ok()).count(), 1024);
        assert_eq!(pre[1024].as_ref().err(), Some(&Refused::PreAuth));
        assert_eq!(c.in_progress(), (1024, 0));
        drop(pre);
        // Every slot came back and the map holds nothing.
        assert_eq!(c.in_progress(), (0, 0));
        assert!(c.lock().per_addr.is_empty());
    }

    #[test]
    fn a_newcomer_gets_a_slot_when_few_addresses_hold_them_all() {
        let c = conns(Limits::default());
        let _held: Vec<_> = (0..64)
            .map(|i| c.accept(v4((i / 4) << 8)).unwrap())
            .collect();
        assert!(c.accept(v4(0xc633_6407)).is_ok());
    }

    #[test]
    fn one_handshake_per_source_is_evicted_only_once_old() {
        let c = conns(Limits::default());
        let t0 = Instant::now();
        let mut held: Vec<_> = (0..64)
            .map(|i| c.accept_at(v4(i << 8), t0).unwrap())
            .collect();
        let newcomer = v4(0xc633_6407);
        let young = t0 + MIN_EVICT_AGE - Duration::from_millis(1);
        assert_eq!(
            c.accept_at(newcomer, young).err(),
            Some(Refused::Handshakes)
        );
        assert_eq!(c.evicted(), 0);
        assert!(c.accept_at(newcomer, t0 + MIN_EVICT_AGE).is_ok());
        assert!(!held[0].end_handshake(), "the oldest went");
        assert!(held[1].end_handshake());
    }

    #[test]
    fn eviction_takes_the_oldest_of_the_source_holding_most() {
        let c = conns(Limits::default());
        let mut single = c.accept(v4(0xc633_6401)).unwrap();
        // 63 handshakes from one /48, four per /64: one source for the choice.
        let mut many: Vec<_> = (0..63)
            .map(|i: u128| {
                let ip = 0x2001_0db8_0001_u128 << 80 | (i / 4) << 64 | (i % 4);
                c.accept(IpAddr::V6(Ipv6Addr::from(ip))).unwrap()
            })
            .collect();
        let _newcomer = c.accept(v4(0xc633_6402)).unwrap();
        assert_eq!(c.evicted(), 1);
        assert!(single.end_handshake(), "older, but its source holds one");
        assert!(!many[0].end_handshake());
        assert!(many[1].end_handshake());
    }

    #[test]
    fn young_handshakes_of_one_slash_48_are_one_source() {
        let c = conns(Limits::default());
        let t0 = Instant::now();
        // One per /64, none old enough to be evicted as a lone source.
        let _held: Vec<_> = (0..64)
            .map(|i: u128| {
                let ip = 0x2001_0db8_0001_u128 << 80 | i << 64;
                c.accept_at(IpAddr::V6(Ipv6Addr::from(ip)), t0).unwrap()
            })
            .collect();
        assert!(c.accept_at(v4(0xc633_6407), t0).is_ok());
        assert_eq!(c.evicted(), 1);
    }

    #[test]
    fn an_evicted_slot_is_freed_once() {
        let c = conns(Limits {
            tls_handshakes_total: 1,
            ..Limits::default()
        });
        let t0 = Instant::now();
        let mut first = c.accept_at(v4(1), t0).unwrap();
        let second = c.accept_at(v4(2), t0 + MIN_EVICT_AGE).unwrap();
        // The evicted connection holds its pre-Auth slot while its socket is open.
        assert_eq!(c.in_progress(), (2, 1));
        assert!(!first.end_handshake());
        drop(first);
        assert_eq!(c.in_progress(), (1, 1));
        // Evicted and dropped without looking.
        let third = c.accept_at(v4(2), t0 + 2 * MIN_EVICT_AGE).unwrap();
        drop(second);
        drop(third);
        assert_eq!(c.in_progress(), (0, 0));
        assert_eq!(c.evicted(), 2);
        assert!(c.lock().per_addr.is_empty());
    }

    #[test]
    fn a_handshake_total_of_zero_refuses() {
        let c = conns(Limits {
            tls_handshakes_total: 0,
            ..Limits::default()
        });
        assert_eq!(c.accept(v4(1)).err(), Some(Refused::Handshakes));
    }

    #[test]
    fn one_slash_48_gets_1024_connections() {
        let c = conns(Limits::default());
        let ip = |net: u128, host: u128| {
            IpAddr::V6(Ipv6Addr::from(
                0x2001_0db8_0001_u128 << 80 | net << 64 | host,
            ))
        };
        // 65 /64s of one /48, 16 connections each.
        let held: Vec<_> = (0..65 * 16)
            .map(|i| authed(&c, ip(i / 16, i % 16)))
            .collect();
        assert_eq!(held.iter().filter(|r| r.is_ok()).count(), 1024);
        assert_eq!(
            authed(&c, ip(64, 0)).err(),
            Some(Refused::Conns),
            "a fresh /64 of a full /48"
        );
        assert!(authed(&c, IpAddr::V6(Ipv6Addr::from(0x2001_0db8_0002_u128 << 80))).is_ok());
        // IPv4 has no such cap, also when a dual-stack socket maps it into one /48.
        let mapped: Vec<_> = (0..65 * 16)
            .map(|i| authed(&c, IpAddr::V6(Ipv4Addr::from(i << 8).to_ipv6_mapped())))
            .collect();
        assert!(mapped.iter().all(Result::is_ok));
        drop(held);
        assert!(authed(&c, ip(64, 0)).is_ok());
        drop(mapped);
        assert!(c.lock().per_48.is_empty());
    }

    #[test]
    fn one_slash_48_gets_64_pre_auth_connections() {
        let c = conns(Limits::default());
        let ip = |net: u128, host: u128| {
            IpAddr::V6(Ipv6Addr::from(
                0x2001_0db8_0001_u128 << 80 | net << 64 | host,
            ))
        };
        // Past TLS and before Auth, spread over the /64s of one /48.
        let mut held: Vec<_> = (0..128 * 8)
            .filter_map(|i| {
                let mut s = c.accept(ip(i / 8, i % 8)).ok()?;
                s.end_handshake();
                Some(s)
            })
            .collect();
        assert_eq!(held.len(), 64);
        let refused = |host| c.accept(ip(200, host)).err();
        assert_eq!(refused(0), Some(Refused::PreAuth));
        assert!(c.accept(v4(0xc633_6407)).is_ok());
        let other = IpAddr::V6(Ipv6Addr::from(0x2001_0db8_0002_u128 << 80));
        assert!(c.accept(other).is_ok());
        // Auth gives a share back, and so does closing.
        held[0].end_pre_auth();
        let authed_again = c.accept(ip(200, 1)).unwrap();
        assert_eq!(refused(2), Some(Refused::PreAuth));
        drop(held.pop());
        let closed_again = c.accept(ip(200, 3)).unwrap();
        assert_eq!(refused(4), Some(Refused::PreAuth));
        drop((held, authed_again, closed_again));
        // An evicted connection keeps its share until it is dropped.
        let mut handshaking: Vec<_> = (0..64)
            .map(|i| c.accept(ip(i / 4, i % 4)).unwrap())
            .collect();
        assert!(c.accept(v4(0xc633_6407)).is_ok());
        assert_eq!(c.evicted(), 1);
        assert_eq!(refused(5), Some(Refused::PreAuth));
        drop(handshaking.remove(0));
        assert!(c.accept(ip(200, 6)).is_ok());
        drop(handshaking);
        assert_eq!(c.in_progress(), (0, 0));
        assert!(c.lock().per_48.is_empty());
    }

    #[test]
    fn send_bucket() {
        let t0 = Instant::now();
        let mut b = Bucket::new(
            Rate {
                per_sec: 1 << 20,
                burst: 128 << 10,
            },
            t0,
        );
        assert_eq!((0..200).filter(|_| b.take(1472, t0)).count(), 89);
        assert!(!b.take(1472, t0));
        assert!(b.take(1472, t0 + Duration::from_millis(2)));
        let later = t0 + Duration::from_secs(10);
        assert_eq!((0..200).filter(|_| b.take(1472, later)).count(), 89);
    }
}
