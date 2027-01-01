//! The discovery record store and its UDP DNS server (SPEC §12.8).

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rawayan_p2p::id::NodeId;
use rawayan_p2p::limit::{self, PrefixLimiter, Rate};
use rawayan_p2p::wire::dns::{self, MAX_MESSAGE};
use rawayan_p2p::wire::domain;
use rawayan_p2p::wire::record::Record;
use tokio::net::UdpSocket;

use crate::metrics::Metrics;
use crate::{Limits, Shared};

/// At most one publish per NodeId in this window.
const PUBLISH_INTERVAL: Duration = Duration::from_secs(10);

/// The discovery records of one relay, accepted for its own `--domain` only.
pub(crate) struct DnsStore {
    domain: String,
    max: usize,
    per_prefix: usize,
    /// At most this many NodeIds inside the publish window, the session limit.
    publishers: usize,
    inner: Mutex<Store>,
}

struct Entry {
    bytes: Vec<u8>,
    seq: u64,
    expires: u32,
    /// The publishing session's /24 or /48.
    prefix: IpAddr,
}

/// The records and three indexes over them; every index entry belongs to a
/// stored record, so all four are bounded by `DnsStore::max`.
struct Store {
    records: HashMap<[u8; 32], Entry>,
    by_expiry: BTreeSet<(u32, [u8; 32])>,
    by_prefix: HashMap<IpAddr, BTreeSet<(u32, [u8; 32])>>,
    /// `(records, prefix)`, so the last entry is the largest prefix.
    by_size: BTreeSet<(usize, IpAddr)>,
    /// Exact per NodeId, not a shared bucket table, so one node never spends
    /// another's slot. Both hold the NodeIds that passed the rate check in the last
    /// [`PUBLISH_INTERVAL`], at most `DnsStore::publishers`.
    last_publish: HashMap<[u8; 32], Instant>,
    publish_order: BTreeSet<(Instant, [u8; 32])>,
}

impl Store {
    fn prefix_len(&self, prefix: &IpAddr) -> usize {
        self.by_prefix.get(prefix).map_or(0, BTreeSet::len)
    }

    fn resize(&mut self, prefix: IpAddr, from: usize, to: usize) {
        self.by_size.remove(&(from, prefix));
        if to > 0 {
            self.by_size.insert((to, prefix));
        } else {
            self.by_prefix.remove(&prefix);
        }
    }

    fn insert(&mut self, id: [u8; 32], entry: Entry) {
        let (prefix, expires) = (entry.prefix, entry.expires);
        let n = self.prefix_len(&prefix);
        self.by_prefix
            .entry(prefix)
            .or_default()
            .insert((expires, id));
        self.resize(prefix, n, n + 1);
        self.by_expiry.insert((expires, id));
        self.records.insert(id, entry);
    }

    fn remove(&mut self, id: &[u8; 32]) {
        let Some(entry) = self.records.remove(id) else {
            return;
        };
        let key = (entry.expires, *id);
        self.by_expiry.remove(&key);
        let n = self.prefix_len(&entry.prefix);
        if let Some(set) = self.by_prefix.get_mut(&entry.prefix) {
            set.remove(&key);
        }
        self.resize(entry.prefix, n, n.saturating_sub(1));
    }

    /// Whether `node_id` may publish at `now`. A refusal spends nothing; a pass
    /// spends the window whatever the record turns out to be.
    fn allow_publish(&mut self, node_id: &[u8; 32], now: Instant, cap: usize) -> bool {
        while let Some(&(at, id)) = self.publish_order.first() {
            if now.saturating_duration_since(at) < PUBLISH_INTERVAL {
                break;
            }
            self.publish_order.remove(&(at, id));
            self.last_publish.remove(&id);
        }
        if self.last_publish.contains_key(node_id) || self.last_publish.len() >= cap {
            return false;
        }
        self.last_publish.insert(*node_id, now);
        self.publish_order.insert((now, *node_id));
        true
    }

    fn evict_soonest(&mut self, prefix: &IpAddr) {
        let first = self.by_prefix.get(prefix).and_then(|set| set.first());
        if let Some(&(_, id)) = first {
            self.remove(&id);
        }
    }

    /// Drops every record expired at `unix`. Each record is dropped once, so
    /// the cost spreads over the publishes that stored them.
    fn purge(&mut self, unix: u64) {
        while let Some(&(expires, id)) = self.by_expiry.first() {
            if u64::from(expires) > unix {
                break;
            }
            self.remove(&id);
        }
    }
}

impl DnsStore {
    pub(crate) fn new(domain: &str, limits: &Limits) -> Self {
        let size = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
        Self {
            domain: domain.to_owned(),
            max: size(limits.records),
            per_prefix: size(limits.records_per_prefix),
            publishers: size(limits.sessions),
            inner: Mutex::new(Store {
                records: HashMap::new(),
                by_expiry: BTreeSet::new(),
                by_prefix: HashMap::new(),
                by_size: BTreeSet::new(),
                last_publish: HashMap::new(),
                publish_order: BTreeSet::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Store> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stores `record` published by the session authenticated as `node`
    /// from TCP source `source`, and returns whether it was stored.
    pub(crate) fn publish(&self, record: &[u8], node: &NodeId, source: IpAddr) -> bool {
        self.publish_at(record, node, source, Instant::now(), unix_now())
    }

    fn publish_at(
        &self,
        record: &[u8],
        node: &NodeId,
        source: IpAddr,
        now: Instant,
        unix: u64,
    ) -> bool {
        let node_id = node.as_bytes();
        let mut s = self.lock();
        // The rate check comes before the signature, so a flood costs no Ed25519 work.
        if !s.allow_publish(node_id, now, self.publishers) {
            return false;
        }
        s.purge(unix);
        let min_seq = match s.records.get(node_id) {
            Some(old) => old.seq.checked_add(1),
            None => Some(0),
        };
        let Some(min_seq) = min_seq else {
            return false;
        };
        // Verifying against the session's NodeId refuses a record for any other node.
        // Known limit: the Ed25519 check runs under the store lock, at most one per NodeId per 10 s, so DNS lookups wait behind it; verify outside the lock if profiles show the contention.
        let Ok(verified) = Record::verify(record, &self.domain, node, unix, min_seq) else {
            return false;
        };
        s.remove(node_id);
        let prefix = limit::key_24_48(source);
        if s.prefix_len(&prefix) >= self.per_prefix {
            s.evict_soonest(&prefix);
        } else if s.records.len() >= self.max {
            if let Some(&(_, largest)) = s.by_size.last() {
                s.evict_soonest(&largest);
            }
        }
        // Only reached with a limit of zero.
        if s.prefix_len(&prefix) >= self.per_prefix || s.records.len() >= self.max {
            return false;
        }
        let entry = Entry {
            bytes: record.to_vec(),
            seq: verified.seq,
            expires: verified.expires,
            prefix,
        };
        s.insert(*node_id, entry);
        true
    }

    /// The stored record for `node` if it has not expired at `unix`.
    fn lookup(&self, node: &NodeId, unix: u64) -> Option<Vec<u8>> {
        let s = self.lock();
        let entry = s.records.get(node.as_bytes())?;
        (u64::from(entry.expires) > unix).then(|| entry.bytes.clone())
    }

    /// Records held, expired ones included until the next publish purges them.
    pub(crate) fn stored(&self) -> usize {
        self.lock().records.len()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Per /24 or /48, with the global cap.
fn reply_limiter(limits: &Limits, now: Instant) -> PrefixLimiter {
    let rate = |n| Rate {
        per_sec: n,
        burst: n,
    };
    PrefixLimiter::new(
        rate(limits.dns_per_prefix),
        Some(rate(limits.dns_total)),
        now,
    )
}

/// The reply to `query` from `from`, or `None` to drop it. The rate is
/// checked first, so a flood is refused before any parsing.
fn reply(
    store: &DnsStore,
    limiter: &mut PrefixLimiter,
    query: &[u8],
    from: IpAddr,
    now: Instant,
    unix: u64,
    metrics: &Metrics,
) -> Option<Vec<u8>> {
    if !limiter.allow(&limit::key_24_48(from), 1, now) {
        metrics.dns_dropped_rate.fetch_add(1, Relaxed);
        return None;
    }
    let Some(reply) = dns::answer_query(query, &store.domain, |node| store.lookup(node, unix))
    else {
        metrics.dns_dropped_invalid.fetch_add(1, Relaxed);
        return None;
    };
    metrics.dns_replies.fetch_add(1, Relaxed);
    Some(reply)
}

/// Answers TXT queries on `--dns` from `shared.records`; returns at once
/// without `--dns`. Refuses a domain that `domain::is_valid` refuses, since
/// above 150 bytes a reply could pass 512 bytes.
pub(crate) async fn run(shared: &Arc<Shared>) -> io::Result<()> {
    let (Some(config), Some(store)) = (&shared.config.dns, &shared.records) else {
        return Ok(());
    };
    if !domain::is_valid(&config.domain) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--domain must be lowercase LDH labels of at most 150 bytes",
        ));
    }
    let socket = UdpSocket::bind(config.addr).await?;
    serve(&socket, store, shared).await
}

pub(crate) async fn serve(socket: &UdpSocket, store: &DnsStore, shared: &Shared) -> io::Result<()> {
    let mut limiter = reply_limiter(&shared.config.limits, Instant::now());
    // One byte over the limit, so a longer query arrives truncated and is dropped.
    let mut buf = [0u8; MAX_MESSAGE + 1];
    loop {
        // Errors here are per datagram (an ICMP report on some systems), not fatal.
        let Ok((len, from)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        let query = buf.get(..len).unwrap_or_default();
        let answer = reply(
            store,
            &mut limiter,
            query,
            from.ip(),
            Instant::now(),
            unix_now(),
            &shared.metrics,
        );
        if let Some(answer) = answer {
            let _ = socket.send_to(&answer, from).await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::{Config, Dns};
    use rawayan_p2p::id::SecretKey;
    use simple_dns::{CLASS, Name, Packet, PacketFlag, QCLASS, QTYPE, Question, RCODE, TYPE};
    use std::net::Ipv4Addr;
    use std::time::Duration;

    const DOMAIN: &str = "example.org";
    const UNIX: u64 = 1_800_000_000;

    fn config() -> Config {
        let args = format!("--key k --listen 127.0.0.1:0 --dns 127.0.0.1:0 --domain {DOMAIN}");
        Config::parse(args.split_whitespace().map(String::from)).unwrap()
    }

    fn store(records: u64) -> DnsStore {
        let limits = Limits {
            records,
            ..Limits::default()
        };
        DnsStore::new(DOMAIN, &limits)
    }

    fn key(i: u32) -> SecretKey {
        let mut seed = [1u8; 32];
        seed[..4].copy_from_slice(&i.to_be_bytes());
        SecretKey::from_bytes(&seed)
    }

    /// A record for key `i`, expiring `ttl` seconds after [`UNIX`].
    fn record(i: u32, seq: u64, ttl: u64) -> Vec<u8> {
        Record {
            seq,
            expires: u32::try_from(UNIX + ttl).unwrap(),
            relay_id: [3; 32],
            relay_host: "relay.example.org".into(),
            relay_port: 443,
            direct: vec![],
        }
        .sign(&key(i), DOMAIN)
        .unwrap()
    }

    fn v4(a: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(a))
    }

    /// Publishes key `i`'s record from `source`, 10 s after the last call.
    fn publish(s: &DnsStore, i: u32, ttl: u64, source: IpAddr, clock: &mut Instant) -> bool {
        *clock += PUBLISH_INTERVAL;
        s.publish_at(&record(i, 1, ttl), &key(i).node_id(), source, *clock, UNIX)
    }

    fn has(s: &DnsStore, i: u32) -> bool {
        s.lookup(&key(i).node_id(), UNIX).is_some()
    }

    fn prefix_count(s: &DnsStore, prefix: IpAddr) -> usize {
        s.lock().prefix_len(&prefix)
    }

    #[test]
    fn publish_rules() {
        let s = store(100_000);
        let t0 = Instant::now();
        let id = key(1).node_id();
        let src = v4(0xc000_0201);
        assert!(s.publish_at(&record(1, 5, 3600), &id, src, t0, UNIX));
        assert_eq!(s.lookup(&key(1).node_id(), UNIX), Some(record(1, 5, 3600)));
        // Within 10 s even a valid newer record is refused.
        let t9 = t0 + Duration::from_secs(9);
        assert!(!s.publish_at(&record(1, 6, 3600), &id, src, t9, UNIX));
        // A refused record spends the slot too: the rate is checked before anything else.
        let t10 = t0 + Duration::from_secs(10);
        assert!(!s.publish_at(&record(1, 5, 3600), &id, src, t10, UNIX));
        let t15 = t0 + Duration::from_secs(15);
        assert!(!s.publish_at(&record(1, 6, 3600), &id, src, t15, UNIX));
        let t20 = t0 + Duration::from_secs(20);
        assert!(s.publish_at(&record(1, 6, 3600), &id, src, t20, UNIX));
        assert_eq!(s.lookup(&key(1).node_id(), UNIX), Some(record(1, 6, 3600)));
        // An expired record is not served.
        assert!(s.lookup(&key(1).node_id(), UNIX + 3600).is_none());
    }

    #[test]
    fn publish_limit_is_exact_per_node_id() {
        let s = store(100_000);
        let t0 = Instant::now();
        // 300 NodeIds at one instant would share some of the 4096 buckets of a
        // limiter table; each is limited on its own, so all are stored.
        for i in 0..300 {
            let id = key(i).node_id();
            assert!(
                s.publish_at(&record(i, 1, 3600), &id, v4(i << 8), t0, UNIX),
                "{i}"
            );
        }
        assert_eq!(s.stored(), 300);
    }

    #[test]
    fn publish_window_holds_at_most_the_session_limit() {
        let limits = Limits {
            sessions: 2,
            ..Limits::default()
        };
        let s = DnsStore::new(DOMAIN, &limits);
        let t0 = Instant::now();
        let try_at = |i: u32, now| {
            let id = key(i).node_id();
            s.publish_at(&record(i, 1, 3600), &id, v4(1), now, UNIX)
        };
        assert!(try_at(1, t0) && try_at(2, t0));
        assert!(!try_at(3, t0 + Duration::from_secs(9)));
        assert_eq!(s.lock().last_publish.len(), 2);
        // The first two leave the window at 10 s and make room.
        assert!(try_at(3, t0 + PUBLISH_INTERVAL));
        let st = s.lock();
        assert_eq!((st.last_publish.len(), st.publish_order.len()), (1, 1));
    }

    #[test]
    fn publish_for_another_node_refused() {
        let s = store(100_000);
        let mut clock = Instant::now();
        let session = key(1).node_id();
        // Key 2's record, valid for key 2, sent on key 1's session.
        assert!(!s.publish_at(&record(2, 1, 3600), &session, v4(1), clock, UNIX));
        assert!(!has(&s, 1) && !has(&s, 2));
        // And key 2 cannot overwrite key 1 either.
        assert!(publish(&s, 1, 3600, v4(1), &mut clock));
        let other = key(2).node_id();
        assert!(!s.publish_at(
            &record(1, 9, 3600),
            &other,
            v4(1),
            clock + PUBLISH_INTERVAL,
            UNIX
        ));
        assert_eq!(s.lookup(&key(1).node_id(), UNIX), Some(record(1, 1, 3600)));
    }

    #[test]
    fn a_refused_publish_does_no_curve_arithmetic() {
        use std::hint::black_box;
        let s = store(100_000);
        let node = key(1).node_id();
        assert!(!s.publish(b"", &node, v4(1)), "spends the 10 s");
        // Best of 5, so a preempted round does not fail it.
        let best = |f: &dyn Fn()| {
            let round = |_| {
                let t = Instant::now();
                (0..10).for_each(|_| f());
                t.elapsed()
            };
            (0..5).map(round).min().unwrap()
        };
        let refused = best(&|| {
            black_box(s.publish(black_box(b""), &node, v4(1)));
        });
        let decode = best(&|| {
            black_box(NodeId::from_bytes(black_box(node.as_bytes())).ok());
        });
        assert!(refused * 10 < decode, "{refused:?} against {decode:?}");
    }

    #[test]
    fn wrong_domain_refused() {
        let s = store(100_000);
        let k = key(1);
        let other = Record {
            seq: 1,
            expires: u32::try_from(UNIX + 60).unwrap(),
            relay_id: [3; 32],
            relay_host: "relay.example.org".into(),
            relay_port: 443,
            direct: vec![],
        }
        .sign(&k, "example.com")
        .unwrap();
        let id = k.node_id();
        assert!(!s.publish_at(&other, &id, v4(1), Instant::now(), UNIX));
    }

    #[test]
    fn prefix_cap_keeps_other_prefixes() {
        let s = store(100_000);
        let mut clock = Instant::now();
        // Ten records from another /24, expiring sooner than any below.
        for i in 0..10 {
            assert!(publish(&s, 10_000 + i, 60, v4(0xc633_6400 | i), &mut clock));
        }
        // 257 from one /24, the first expiring soonest.
        for i in 0..257 {
            assert!(publish(
                &s,
                i,
                3600 + u64::from(i),
                v4(0xcb00_7100 | (i % 256)),
                &mut clock
            ));
        }
        assert_eq!(prefix_count(&s, v4(0xcb00_7100)), 256);
        assert_eq!(prefix_count(&s, v4(0xc633_6400)), 10);
        assert!((0..10).all(|i| has(&s, 10_000 + i)));
        // The 257th replaced its own prefix's soonest-expiring record.
        assert!(!has(&s, 0) && has(&s, 1) && has(&s, 256));
        assert_eq!(s.stored(), 266);
        // A /48 counts as one IPv6 prefix.
        let v6 = |i: u32| IpAddr::V6((0x2001_0db8_0000_0001_u128 << 64 | u128::from(i)).into());
        for i in 0..300 {
            assert!(publish(&s, 20_000 + i, 3600, v6(i), &mut clock));
        }
        assert_eq!(prefix_count(&s, limit::key_24_48(v6(0))), 256);
    }

    #[test]
    fn full_store_evicts_from_the_largest_prefix() {
        let s = store(10);
        let mut clock = Instant::now();
        for i in 0..2 {
            assert!(publish(&s, 100 + i, 60, v4(0xc633_6400 + i), &mut clock));
        }
        for i in 0..8 {
            assert!(publish(
                &s,
                i,
                3600 + u64::from(i),
                v4(0xcb00_7100 | i),
                &mut clock
            ));
        }
        assert_eq!(s.stored(), 10);
        // A newcomer from a third prefix pushes out the largest prefix's
        // soonest expiry, not the small prefix's sooner records.
        assert!(publish(&s, 200, 3600, v4(0x0a00_0001), &mut clock));
        assert_eq!(s.stored(), 10);
        assert!(has(&s, 100) && has(&s, 101) && has(&s, 200));
        assert!(!has(&s, 0) && has(&s, 1));
    }

    #[test]
    fn one_slash_48_is_one_publisher_prefix() {
        let s = store(10);
        let mut clock = Instant::now();
        // Three nodes behind one IPv4 /24.
        for i in 0..3 {
            assert!(publish(&s, 100 + i, 3600, v4(0xc633_6400 + i), &mut clock));
        }
        // One record from each of nine /64s of one /48, with room left for seven.
        let v6 =
            |net: u32| IpAddr::V6(((0x2001_0db8_0001_u128 << 16 | u128::from(net)) << 64).into());
        for n in 0..9 {
            assert!(publish(&s, 1000 + n, 3600, v6(n), &mut clock));
        }
        assert_eq!(s.stored(), 10);
        assert!((0..3).all(|i| has(&s, 100 + i)));
    }

    #[test]
    fn expired_records_are_purged() {
        let s = store(100_000);
        let mut clock = Instant::now();
        assert!(publish(&s, 1, 60, v4(1), &mut clock));
        let id = key(2).node_id();
        let later = record(2, 1, 3600);
        assert!(s.publish_at(&later, &id, v4(1), clock + PUBLISH_INTERVAL, UNIX + 60));
        assert_eq!(s.stored(), 1);
        assert_eq!(prefix_count(&s, v4(0)), 1);
    }

    fn txt_query(name: &str, qtype: QTYPE) -> Vec<u8> {
        let mut packet = Packet::new_query(7);
        packet.questions.push(Question::new(
            Name::new(name).unwrap(),
            qtype,
            QCLASS::CLASS(CLASS::IN),
            false,
        ));
        packet.build_bytes_vec().unwrap()
    }

    fn rcode(reply: &[u8]) -> RCODE {
        let packet = Packet::parse(reply).unwrap();
        assert!(packet.has_flags(PacketFlag::RESPONSE));
        packet.rcode()
    }

    #[test]
    fn answers_exact_txt_names_only() {
        let s = store(100_000);
        let m = Metrics::default();
        let t0 = Instant::now();
        let mut l = reply_limiter(&Limits::default(), t0);
        assert!(publish(&s, 1, 3600, v4(1), &mut { t0 }));
        let node = key(1).node_id();
        let q = dns::query(1, &node, DOMAIN).unwrap();
        let r = reply(&s, &mut l, &q, v4(1), t0, UNIX, &m).unwrap();
        let answer = dns::parse_answer(&r, 1, &node, DOMAIN).unwrap();
        assert_eq!((answer.record, answer.ttl), (record(1, 1, 3600), 300));
        assert!(r.len() < MAX_MESSAGE);

        let name = format!("_rawayan.{node}.{DOMAIN}");
        let any = txt_query(&name, QTYPE::ANY);
        let r = reply(&s, &mut l, &any, v4(1), t0, UNIX, &m).unwrap();
        assert_eq!(rcode(&r), RCODE::Refused);
        assert!(Packet::parse(&r).unwrap().answers.is_empty());
        assert!(r.len() <= any.len());
        for bad in [
            format!("_rawayan.{node}.example.com"),
            format!("x._rawayan.{node}.{DOMAIN}"),
            format!("{node}.{DOMAIN}"),
            "example.org".to_owned(),
        ] {
            let q = txt_query(&bad, QTYPE::TYPE(TYPE::TXT));
            let r = reply(&s, &mut l, &q, v4(1), t0, UNIX, &m).unwrap();
            assert_eq!(rcode(&r), RCODE::Refused, "{bad}");
        }
        let a = txt_query(&name, QTYPE::TYPE(TYPE::A));
        assert_eq!(
            rcode(&reply(&s, &mut l, &a, v4(1), t0, UNIX, &m).unwrap()),
            RCODE::Refused
        );
        let absent = dns::query(2, &key(2).node_id(), DOMAIN).unwrap();
        let r = reply(&s, &mut l, &absent, v4(1), t0, UNIX, &m).unwrap();
        assert_eq!(rcode(&r), RCODE::NameError);
        assert!(reply(&s, &mut l, &[0; 11], v4(1), t0, UNIX, &m).is_none());
        assert_eq!(m.dns_dropped_invalid.load(Relaxed), 1);
    }

    #[test]
    fn reply_rate_limits() {
        let s = store(100_000);
        let m = Metrics::default();
        let t0 = Instant::now();
        let mut l = reply_limiter(&Limits::default(), t0);
        let q = dns::query(1, &key(1).node_id(), DOMAIN).unwrap();
        let answered = |l: &mut PrefixLimiter, ips: &mut dyn Iterator<Item = IpAddr>, now| {
            ips.filter(|&ip| reply(&s, l, &q, ip, now, UNIX, &m).is_some())
                .count()
        };
        let one_24 = |n: u32| (0..n).map(|i| v4(0xcb00_7100 | (i % 256)));
        assert_eq!(answered(&mut l, &mut one_24(100), t0), 20);
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(answered(&mut l, &mut one_24(100), t1), 20);
        // Two prefixes may share a bucket, so the /48 comes a second after the /24.
        let t2 = t1 + Duration::from_secs(1);
        let v6 =
            (0..100u32).map(|i| IpAddr::V6((0x2001_0db8_0007_u128 << 80 | u128::from(i)).into()));
        assert_eq!(answered(&mut l, &mut v6.into_iter(), t2), 20);
        // Spread over many prefixes, the total holds at 2000 a second.
        let t3 = t2 + Duration::from_secs(1);
        let mut spread = (0..100_000u32).map(|i| v4(i << 8));
        assert_eq!(answered(&mut l, &mut spread, t3), 2000);
        let t4 = t3 + Duration::from_secs(1);
        let mut spread = (0..100_000u32).map(|i| v4(i << 8 | 1));
        assert_eq!(answered(&mut l, &mut spread, t4), 2000);
        assert_eq!(
            format!("{l:?}").matches("Bucket {").count(),
            PrefixLimiter::BUCKETS + 1
        );
    }

    #[tokio::test]
    async fn run_refuses_a_long_domain() {
        let mut c = config();
        let long = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(23));
        c.dns = Some(Dns {
            addr: "127.0.0.1:0".parse().unwrap(),
            domain: long,
        });
        let shared = Arc::new(Shared::new(c));
        let result = tokio::time::timeout(Duration::from_secs(5), run(&shared))
            .await
            .expect("run served a 151-byte domain");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn serves_over_udp() {
        let shared = Arc::new(Shared::new(config()));
        let k = SecretKey::generate();
        let unix = unix_now();
        let bytes = Record {
            seq: 1,
            expires: u32::try_from(unix + 3600).unwrap(),
            relay_id: [3; 32],
            relay_host: "relay.example.org".into(),
            relay_port: 443,
            direct: vec![],
        }
        .sign(&k, DOMAIN)
        .unwrap();
        let store = shared.records.as_ref().unwrap();
        assert!(store.publish(&bytes, &k.node_id(), v4(0x7f00_0001)));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server = Arc::clone(&shared);
        tokio::spawn(async move {
            let store = server.records.as_ref().unwrap();
            serve(&socket, store, &server).await
        });
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&dns::query(42, &k.node_id(), DOMAIN).unwrap(), addr)
            .await
            .unwrap();
        let mut buf = [0u8; 1024];
        let (len, src) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("no answer")
            .unwrap();
        assert_eq!(src, addr);
        let answer = dns::parse_answer(&buf[..len], 42, &k.node_id(), DOMAIN).unwrap();
        let record = Record::verify(&answer.record, DOMAIN, &k.node_id(), unix, 0).unwrap();
        assert_eq!(record.seq, 1);
    }
}
