//! Rate limits keyed by an address prefix or a NodeId, in a fixed table that no
//! peer can grow (SPEC §12.11). The relay and the punch agent share it.

use std::hash::{BuildHasher, Hash, RandomState};
use std::net::IpAddr;
use std::time::Instant;

/// A token-bucket rate: `per_sec` tokens refill each second, up to `burst`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    /// Tokens added per second.
    pub per_sec: u64,
    /// The most tokens a bucket holds, and what a new bucket starts with.
    pub burst: u64,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate: Rate, now: Instant) -> Self {
        Self {
            tokens: rate.burst as f64,
            last: now,
        }
    }

    fn refill(&mut self, rate: Rate, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate.per_sec as f64).min(rate.burst as f64);
        self.last = self.last.max(now);
    }
}

/// [`PrefixLimiter::BUCKETS`] token buckets indexed by a keyed hash of the key,
/// plus an optional global bucket that every allowed call also draws from.
///
/// The hash is std's `RandomState` (SipHash-1-3 under a random key), so a peer
/// cannot aim many keys at one bucket. Keys that collide share a bucket, which
/// only makes their limit stricter.
#[derive(Debug)]
pub struct PrefixLimiter {
    hasher: RandomState,
    rate: Rate,
    buckets: Box<[Bucket]>,
    global: Option<(Rate, Bucket)>,
}

impl PrefixLimiter {
    /// The table size, fixed whatever the keys.
    pub const BUCKETS: usize = 4096;

    /// A table of full buckets with `rate` per key and, with `global`, a cap
    /// on the sum over all keys.
    pub fn new(rate: Rate, global: Option<Rate>, now: Instant) -> Self {
        Self {
            hasher: RandomState::new(),
            rate,
            buckets: vec![Bucket::new(rate, now); Self::BUCKETS].into_boxed_slice(),
            global: global.map(|g| (g, Bucket::new(g, now))),
        }
    }

    /// Takes `cost` tokens from the key's bucket and the global one if both
    /// hold that many, and says whether it did. A refused call takes nothing.
    pub fn allow<K: Hash + ?Sized>(&mut self, key: &K, cost: u64, now: Instant) -> bool {
        // The table size is a power of two, so the mask keeps the index in range.
        let index = self.hasher.hash_one(key) as usize & (Self::BUCKETS - 1);
        let Some(bucket) = self.buckets.get_mut(index) else {
            return false;
        };
        let cost = cost as f64;
        bucket.refill(self.rate, now);
        if bucket.tokens < cost {
            return false;
        }
        if let Some((rate, global)) = &mut self.global {
            global.refill(*rate, now);
            if global.tokens < cost {
                return false;
            }
            global.tokens -= cost;
        }
        bucket.tokens -= cost;
        true
    }
}

const _: () = assert!(PrefixLimiter::BUCKETS.is_power_of_two());

/// The key for limits per /24 (IPv4) or /48 (IPv6): signature checks,
/// reflector and DNS replies.
pub fn key_24_48(ip: IpAddr) -> IpAddr {
    prefix(ip, 24, 48)
}

/// The key for limits per /24 (IPv4) or /64 (IPv6): the probe budget and the
/// discovery store.
pub fn key_24_64(ip: IpAddr) -> IpAddr {
    prefix(ip, 24, 64)
}

/// The key for limits per IPv4 address or IPv6 /64: connection counts.
pub fn key_32_64(ip: IpAddr) -> IpAddr {
    prefix(ip, 32, 64)
}

/// `ip` with its host bits cleared. An IPv4-mapped IPv6 address from a
/// dual-stack socket counts as IPv4; as IPv6 every IPv4 peer would share one /48.
fn prefix(ip: IpAddr, v4_bits: u32, v6_bits: u32) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let mask = u32::MAX.checked_shl(32 - v4_bits).unwrap_or(0);
            IpAddr::V4((u32::from(a) & mask).into())
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX.checked_shl(128 - v6_bits).unwrap_or(0);
            IpAddr::V6((u128::from(a) & mask).into())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn per_key_rate_and_refill() {
        let t0 = Instant::now();
        let mut l = PrefixLimiter::new(
            Rate {
                per_sec: 4,
                burst: 4,
            },
            None,
            t0,
        );
        assert_eq!((0..10).filter(|_| l.allow(b"node", 1, t0)).count(), 4);
        assert!(!l.allow(b"node", 1, t0 + Duration::from_millis(200)));
        assert!(l.allow(b"node", 1, t0 + Duration::from_millis(250)));
        let later = t0 + Duration::from_secs(60);
        assert_eq!((0..10).filter(|_| l.allow(b"node", 1, later)).count(), 4);
        // A clock that goes back refills nothing, and does not rewind the bucket.
        assert!(!l.allow(b"node", 1, t0));
        assert!(!l.allow(b"node", 1, later));
        // Costs larger than the burst never pass.
        // `other` may share the bucket `node` emptied, so give it time to refill.
        let refilled = later + Duration::from_secs(1);
        assert!(!l.allow(b"other", 5, refilled));
        assert!(l.allow(b"other", 4, refilled));
    }

    #[test]
    fn million_keys_leave_the_table_unchanged() {
        let t0 = Instant::now();
        let mut l = PrefixLimiter::new(
            Rate {
                per_sec: 1,
                burst: 1,
            },
            None,
            t0,
        );
        let allowed = (0u32..1_000_000).filter(|i| l.allow(i, 1, t0)).count();
        assert_eq!(l.buckets.len(), PrefixLimiter::BUCKETS);
        // One token per bucket: colliding keys share it, so no more than the
        // table size pass, and with a million keys every bucket is used.
        assert_eq!(allowed, PrefixLimiter::BUCKETS);
    }

    #[test]
    fn global_cap_bounds_the_sum() {
        let t0 = Instant::now();
        let mut l = PrefixLimiter::new(
            Rate {
                per_sec: 10,
                burst: 10,
            },
            Some(Rate {
                per_sec: 100,
                burst: 100,
            }),
            t0,
        );
        let allowed = (0u32..1000).filter(|i| l.allow(i, 1, t0)).count();
        assert_eq!(allowed, 100);
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!((1000u32..2000).filter(|i| l.allow(i, 1, t1)).count(), 100);
        // A refusal by the global cap leaves the key's own tokens alone.
        let mut one = PrefixLimiter::new(
            Rate {
                per_sec: 0,
                burst: 2,
            },
            Some(Rate {
                per_sec: 0,
                burst: 1,
            }),
            t0,
        );
        assert!(one.allow(b"a", 1, t0));
        assert!(!one.allow(b"a", 1, t0));
        assert!(one.global.is_some_and(|(_, g)| g.tokens == 0.0));
        assert_eq!(one.buckets.iter().filter(|b| b.tokens == 1.0).count(), 1);
    }

    #[test]
    fn prefix_keys() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(key_24_48(ip("203.0.113.77")), ip("203.0.113.0"));
        assert_eq!(key_32_64(ip("203.0.113.77")), ip("203.0.113.77"));
        assert_eq!(key_24_48(ip("2001:db8:1:2:3::9")), ip("2001:db8:1::"));
        assert_eq!(key_24_64(ip("2001:db8:1:2:3::9")), ip("2001:db8:1:2::"));
        assert_eq!(key_32_64(ip("2001:db8:1:2:3::9")), ip("2001:db8:1:2::"));
        // IPv4-mapped addresses key by their IPv4 prefix, not one shared /48.
        assert_eq!(key_24_48(ip("::ffff:203.0.113.77")), ip("203.0.113.0"));
        assert_ne!(
            key_24_48(ip("::ffff:198.51.100.1")),
            key_24_48(ip("::ffff:203.0.113.1"))
        );
    }
}
