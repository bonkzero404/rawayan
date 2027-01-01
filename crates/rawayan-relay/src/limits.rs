//! Connection slots per source address and the per-session send bucket (SPEC §12.11).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use rawayan_p2p::limit::{self, Rate};

use crate::Limits;

/// Send rate tokens each Send costs beyond its length, for the work every frame takes.
pub(crate) const FRAME_COST: u64 = 64;

/// Which cap refused a new connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    /// TCP connections from the address or /64, or from the IPv6 /48.
    Conns,
    /// Connections before Auth, from the address or in total.
    PreAuth,
    /// TLS handshakes in progress, from the address or in total.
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
    /// Open connections per IPv6 /48.
    per_48: HashMap<IpAddr, u64>,
    pre_auth: u64,
    handshakes: u64,
}

fn slash_48(key: IpAddr) -> Option<IpAddr> {
    key.is_ipv6().then(|| limit::key_24_48(key))
}

/// The connection counts of SPEC §12.11. Every slot is released by dropping
/// the [`Slots`] that took it, so a task that ends any way gives it back.
#[derive(Debug)]
pub(crate) struct Conns {
    conns_per_addr: u64,
    conns_per_48: u64,
    pre_auth_per_addr: u64,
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
    /// connection from `ip`, all three or none.
    pub(crate) fn accept(self: &Arc<Self>, ip: IpAddr) -> Result<Slots, Refused> {
        let key = limit::key_32_64(ip);
        let net = slash_48(key);
        let mut s = self.lock();
        let have = s.per_addr.get(&key).copied().unwrap_or_default();
        let in_net = net.and_then(|n| s.per_48.get(&n)).copied().unwrap_or(0);
        if have.conns >= self.conns_per_addr || (net.is_some() && in_net >= self.conns_per_48) {
            return Err(Refused::Conns);
        }
        if have.pre_auth >= self.pre_auth_per_addr || s.pre_auth >= self.pre_auth_total {
            return Err(Refused::PreAuth);
        }
        if have.handshakes >= self.handshakes_per_addr || s.handshakes >= self.handshakes_total {
            return Err(Refused::Handshakes);
        }
        s.pre_auth += 1;
        s.handshakes += 1;
        if let Some(net) = net {
            *s.per_48.entry(net).or_default() += 1;
        }
        let count = s.per_addr.entry(key).or_default();
        count.conns += 1;
        count.pre_auth += 1;
        count.handshakes += 1;
        Ok(Slots {
            conns: Arc::clone(self),
            key,
            pre_auth: true,
            handshake: true,
        })
    }

    /// Connections before Auth and TLS handshakes in progress, in total.
    pub(crate) fn in_progress(&self) -> (u64, u64) {
        let s = self.lock();
        (s.pre_auth, s.handshakes)
    }

    fn release(&self, key: IpAddr, pre_auth: bool, handshake: bool, conn: bool) {
        let mut s = self.lock();
        let s = &mut *s;
        let Some(count) = s.per_addr.get_mut(&key) else {
            return;
        };
        if pre_auth {
            count.pre_auth = count.pre_auth.saturating_sub(1);
            s.pre_auth = s.pre_auth.saturating_sub(1);
        }
        if handshake {
            count.handshakes = count.handshakes.saturating_sub(1);
            s.handshakes = s.handshakes.saturating_sub(1);
        }
        if conn {
            count.conns = count.conns.saturating_sub(1);
        }
        if count.conns == 0 {
            s.per_addr.remove(&key);
        }
        if !conn {
            return;
        }
        if let Some(net) = slash_48(key) {
            if let Some(conns) = s.per_48.get_mut(&net) {
                *conns = conns.saturating_sub(1);
                if *conns == 0 {
                    s.per_48.remove(&net);
                }
            }
        }
    }
}

/// The slots one TCP connection holds.
#[derive(Debug)]
pub(crate) struct Slots {
    conns: Arc<Conns>,
    key: IpAddr,
    pre_auth: bool,
    handshake: bool,
}

impl Slots {
    /// The TLS handshake finished.
    pub(crate) fn end_handshake(&mut self) {
        if std::mem::take(&mut self.handshake) {
            self.conns.release(self.key, false, true, false);
        }
    }

    /// The session passed Auth.
    pub(crate) fn end_pre_auth(&mut self) {
        if std::mem::take(&mut self.pre_auth) {
            self.conns.release(self.key, true, false, false);
        }
    }
}

impl Drop for Slots {
    fn drop(&mut self) {
        self.conns
            .release(self.key, self.pre_auth, self.handshake, true);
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
        let hs: Vec<_> = (0..65).map(|i| c.accept(v4(i << 8))).collect();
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
