//! Signed DNS discovery (SPEC §12.8).

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rawayan::proto::random::{OsRandom, Random};
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep, timeout};

use crate::id::{NodeId, SecretKey};
use crate::relay_client::{RelayAddr, RelayClient, WeakRelayClient};
use crate::wire::dns::{self, DnsError, MAX_MESSAGE};
use crate::wire::domain;
use crate::wire::record::{MAX_DIRECT, MAX_LIFETIME, Record};

/// How long one query waits for its answer.
const TRY_TIMEOUT: Duration = Duration::from_secs(2);
const TRIES: usize = 2;
/// NodeIds whose record a [`Discovery`] caches.
const MAX_CACHE: usize = 1024;
/// Seconds of wall time, which keeps running while the machine sleeps, unlike `Instant`.
const REPUBLISH: u64 = 12 * 3600;
/// One hour under the limit, so a relay whose clock is behind ours still accepts it.
const LIFETIME: u64 = MAX_LIFETIME - 3600;
const _: () = assert!(REPUBLISH < LIFETIME);
/// Above the relay's one publish per 10 s, which the resend on reconnect may have spent.
const PUBLISH_GAP: Duration = Duration::from_secs(11);
/// How often the publish task looks at the session before and after its first publish.
const TICK_START: Duration = Duration::from_secs(1);
const TICK: Duration = Duration::from_secs(60);
/// Read at most this much of `/etc/resolv.conf`.
const MAX_RESOLV_CONF: u64 = 64 << 10;

/// Where an endpoint publishes and looks up discovery records. Discovery is off
/// unless the application sets one. Clones share the record cache.
#[derive(Clone, Debug)]
pub struct Discovery {
    domain: String,
    resolver: Option<SocketAddr>,
    publish_direct: bool,
    cache: Arc<Mutex<HashMap<[u8; 32], Cached>>>,
}

impl Discovery {
    /// Discovery under `domain`, which must be 1 to 150 bytes of lowercase
    /// LDH labels with no trailing dot; anything else is `InvalidInput`. The
    /// resolver is the first `nameserver` in `/etc/resolv.conf` with an IP
    /// address it can parse (one with a `%zone` is skipped), on port 53.
    /// Without one, lookups find nothing until [`Discovery::resolver`] sets it.
    pub fn new(domain: &str) -> io::Result<Self> {
        if !domain::is_valid(domain) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a discovery domain is 1 to 150 bytes of lowercase LDH labels",
            ));
        }
        Ok(Self {
            domain: domain.to_owned(),
            resolver: system_resolver(),
            publish_direct: false,
            cache: Arc::default(),
        })
    }

    /// The DNS server lookups go to, instead of the one from `/etc/resolv.conf`.
    pub fn resolver(mut self, addr: SocketAddr) -> Self {
        self.resolver = Some(addr);
        self
    }

    /// Whether the published record also carries the addresses the relay's
    /// reflector sees this endpoint from. Off by default, because anyone who
    /// knows the NodeId can then read this node's IP address.
    pub fn publish_direct(mut self, on: bool) -> Self {
        self.publish_direct = on;
        self
    }
}

/// What a verified discovery record names.
#[derive(Clone, Debug)]
pub(crate) struct Resolved {
    /// The home relay's NodeId, pinned when dialing it.
    pub(crate) relay_id: [u8; 32],
    /// Lowercase letters, digits, `-` and `.`.
    pub(crate) relay_host: String,
    pub(crate) relay_port: u16,
    /// At most 4, empty unless the peer opted in. Not yet passed through the
    /// candidate filter (SPEC §12.7); the caller does that.
    pub(crate) direct: Vec<SocketAddr>,
}

impl From<Record> for Resolved {
    fn from(r: Record) -> Self {
        Self {
            relay_id: r.relay_id,
            relay_host: r.relay_host,
            relay_port: r.relay_port,
            direct: r.direct,
        }
    }
}

#[derive(Debug)]
struct Cached {
    /// The highest seq seen for the NodeId; kept after `until` passes.
    seq: u64,
    until: Instant,
    /// The record's expiry in unix seconds, which a suspend can pass before `until`.
    expires: u32,
    resolved: Resolved,
}

/// Looks up and verifies the record for `node_id`: a cached one while it is
/// fresh, else one query with two tries. `None` without a resolver, on
/// timeout, NXDOMAIN, or when no answer verifies with a seq at least the
/// highest seen.
pub(crate) async fn resolve(discovery: &Discovery, node_id: &[u8; 32]) -> Option<Resolved> {
    let node = NodeId::from_bytes(node_id).ok()?;
    let min_seq = match lock(&discovery.cache).get(node_id) {
        Some(c) if c.until > Instant::now() && u64::from(c.expires) > unix_now() => {
            return Some(c.resolved.clone());
        }
        Some(c) => c.seq,
        None => 0,
    };
    let resolver = discovery.resolver?;
    let mut found = None;
    for _ in 0..TRIES {
        if let Ok(answer) = query(resolver, &node, &discovery.domain, min_seq).await {
            found = answer;
            break;
        }
    }
    let (record, ttl) = found?;
    let entry = Cached {
        seq: record.seq,
        until: Instant::now() + cache_for(ttl, record.expires, unix_now()),
        expires: record.expires,
        resolved: record.into(),
    };
    let resolved = entry.resolved.clone();
    store(&mut lock(&discovery.cache), *node_id, entry);
    Some(resolved)
}

/// One try from a fresh socket with a random ID. `Ok(None)` when the
/// resolver answered with an error or without a record. Anything not from
/// the resolver or not matching the query is skipped, and so is a record
/// that does not verify, since a forger may answer first.
async fn query(
    resolver: SocketAddr,
    node: &NodeId,
    domain: &str,
    min_seq: u64,
) -> io::Result<Option<(Record, u32)>> {
    let local: IpAddr = match resolver {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((local, 0)).await?;
    let mut id = [0u8; 2];
    OsRandom.fill(&mut id);
    let id = u16::from_be_bytes(id);
    let request = dns::query(id, node, domain).map_err(io::Error::other)?;
    socket.send_to(&request, resolver).await?;
    // One byte over the limit, so a longer reply arrives truncated and is refused.
    let mut buf = [0u8; MAX_MESSAGE + 1];
    let answer = async {
        loop {
            let (len, from) = socket.recv_from(&mut buf).await?;
            // Not SocketAddr equality: a V6 source may carry flow info the configured address lacks.
            if from.ip() != resolver.ip() || from.port() != resolver.port() {
                continue;
            }
            let reply = buf.get(..len).unwrap_or_default();
            match dns::parse_answer(reply, id, node, domain) {
                Ok(a) => {
                    if let Ok(r) = Record::verify(&a.record, domain, node, unix_now(), min_seq) {
                        return Ok(Some((r, a.ttl)));
                    }
                }
                Err(DnsError::Rcode | DnsError::NoRecord) => return Ok(None),
                Err(_) => {}
            }
        }
    };
    timeout(TRY_TIMEOUT, answer)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// The earlier of the TTL and the record's expiry, from `unix`.
fn cache_for(ttl: u32, expires: u32, unix: u64) -> Duration {
    Duration::from_secs(u64::from(ttl).min(u64::from(expires).saturating_sub(unix)))
}

/// Caches `entry` unless a higher seq is cached; a full cache first drops
/// the entry that goes stale soonest.
fn store(cache: &mut HashMap<[u8; 32], Cached>, node_id: [u8; 32], entry: Cached) {
    match cache.get(&node_id) {
        Some(old) if old.seq > entry.seq => return,
        Some(_) => {}
        None if cache.len() >= MAX_CACHE => {
            // Known limit: the evicted NodeId's seq floor is lost, so a rollback older than the cache's churn is accepted; keep floors separately if that matters.
            let soonest = cache.iter().min_by_key(|(_, c)| c.until).map(|(k, _)| *k);
            if let Some(k) = soonest {
                cache.remove(&k);
            }
        }
        None => {}
    }
    cache.insert(node_id, entry);
}

/// Spawns the task that publishes this node's record through `relay`, the
/// home relay session, once it is up, on change and every 12 h. With
/// [`Discovery::publish_direct`] the first publish also waits for one
/// reflect; if that fails the record names only the relay until a later
/// reflect, once a minute, succeeds. A new reflector key (hourly) or a
/// reconnect reflects again. The task ends with the session. Call it inside
/// the tokio runtime.
pub(crate) fn publish(discovery: Discovery, relay: &RelayClient, key: SecretKey) {
    tokio::spawn(publish_task(discovery, relay.downgrade(), key));
}

async fn publish_task(d: Discovery, relay: WeakRelayClient, key: SecretKey) {
    let mut seq = 0;
    let mut direct = Vec::new();
    let mut reflected = None;
    // The unix time the last record was signed at, and its direct addresses.
    let mut published: Option<(u64, Vec<SocketAddr>)> = None;
    let mut link: Option<((u64, u32), Instant)> = None;
    loop {
        // Upgraded only for this pass, so the task never keeps the session up.
        let Some(client) = relay.upgrade() else {
            return;
        };
        let now = client.link();
        if now != link.map(|l| l.0) {
            link = now.map(|l| (l, Instant::now()));
        }
        if let Some(l) = now.filter(|&l| d.publish_direct && reflected != Some(l)) {
            if let Ok(addrs) = client.reflect().await {
                direct = addrs.to_vec();
                direct.dedup();
                direct.truncate(MAX_DIRECT);
                reflected = Some(l);
            }
        }
        let settled = link.is_some_and(|(_, since)| since.elapsed() >= PUBLISH_GAP);
        let unix = unix_now();
        let due = match &published {
            // In the pass that reflected, so the first record carries what it found.
            None => now.is_some(),
            Some((at, sent)) => republish_due(*at, sent, &direct, settled, unix),
        };
        if due {
            seq = next_seq(seq, SystemTime::now());
            // A relay host that is not lowercase LDH of at most 63 bytes, an
            // IPv6 literal for one, cannot go in a record, now or later.
            let Some(record) = sign(&d, &key, client.relay(), seq, &direct, unix) else {
                return;
            };
            if client.publish(&record).is_ok() {
                published = Some((unix, direct.clone()));
            }
        }
        drop(client);
        sleep(if published.is_some() {
            TICK
        } else {
            TICK_START
        })
        .await;
    }
}

/// Whether a record signed at unix time `at` with `sent` is replaced. Judged
/// by the wall clock, like the record's expiry, and only once `settled`.
fn republish_due(
    at: u64,
    sent: &[SocketAddr],
    direct: &[SocketAddr],
    settled: bool,
    unix: u64,
) -> bool {
    settled && (unix >= at.saturating_add(REPUBLISH) || sent != direct)
}

/// Unix milliseconds, so a restarted node starts above what it published before.
fn next_seq(prev: u64, now: SystemTime) -> u64 {
    let ms = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    ms.max(prev.saturating_add(1))
}

fn sign(
    d: &Discovery,
    key: &SecretKey,
    relay: &RelayAddr,
    seq: u64,
    direct: &[SocketAddr],
    unix: u64,
) -> Option<Vec<u8>> {
    let record = Record {
        seq,
        expires: u32::try_from(unix.saturating_add(LIFETIME)).ok()?,
        relay_id: *relay.node_id.as_bytes(),
        relay_host: relay.host.to_ascii_lowercase(),
        relay_port: relay.port,
        direct: direct.to_vec(),
    };
    record.sign(key, &d.domain).ok()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn system_resolver() -> Option<SocketAddr> {
    let mut text = String::new();
    File::open("/etc/resolv.conf")
        .ok()?
        .take(MAX_RESOLV_CONF)
        .read_to_string(&mut text)
        .ok()?;
    first_nameserver(&text)
}

fn first_nameserver(resolv_conf: &str) -> Option<SocketAddr> {
    resolv_conf.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        let ip = (words.next()? == "nameserver").then(|| words.next()?.parse::<IpAddr>().ok());
        Some(SocketAddr::new(ip.flatten()?, 53))
    })
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    use super::*;

    const DOMAIN: &str = "example.org";

    fn key() -> SecretKey {
        SecretKey::from_bytes(&[5; 32])
    }

    fn node() -> [u8; 32] {
        *key().node_id().as_bytes()
    }

    /// A valid record whose relay port tells the answers apart.
    fn signed(seq: u64, port: u16) -> Vec<u8> {
        Record {
            seq,
            expires: u32::try_from(unix_now() + 3600).unwrap(),
            relay_id: [3; 32],
            relay_host: "relay.example.org".into(),
            relay_port: port,
            direct: vec![],
        }
        .sign(&key(), DOMAIN)
        .unwrap()
    }

    fn answer(query: &[u8], record: &[u8]) -> Vec<u8> {
        dns::answer_query(query, DOMAIN, |_| Some(record.to_vec())).unwrap()
    }

    /// A DNS server that sends back whatever `reply` returns for each
    /// query, and counts the queries.
    async fn resolver(
        mut reply: impl FnMut(&[u8], SocketAddr) -> Vec<Vec<u8>> + Send + 'static,
    ) -> (Discovery, Arc<AtomicUsize>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let d = Discovery::new(DOMAIN)
            .unwrap()
            .resolver(socket.local_addr().unwrap());
        let queries = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&queries);
        tokio::spawn(async move {
            let mut buf = [0u8; 600];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                count.fetch_add(1, Relaxed);
                for out in reply(&buf[..len], from) {
                    let _ = socket.send_to(&out, from).await;
                }
            }
        });
        (d, queries)
    }

    fn make_stale(d: &Discovery) {
        for c in lock(&d.cache).values_mut() {
            c.until = Instant::now();
        }
    }

    async fn port(d: &Discovery) -> Option<u16> {
        resolve(d, &node()).await.map(|r| r.relay_port)
    }

    #[tokio::test]
    async fn cached_until_stale_and_never_rolled_back() {
        let current = Arc::new(Mutex::new(signed(5, 1005)));
        let served = Arc::clone(&current);
        let (d, queries) = resolver(move |q, _| vec![answer(q, &lock(&served))]).await;
        assert_eq!(port(&d).await, Some(1005));
        *lock(&current) = signed(6, 1006);
        assert_eq!(port(&d).await, Some(1005), "not served from the cache");
        assert_eq!(queries.load(Relaxed), 1);
        make_stale(&d);
        assert_eq!(port(&d).await, Some(1006));
        // A lower seq never verifies, so both tries time out.
        *lock(&current) = signed(4, 1004);
        make_stale(&d);
        assert_eq!(port(&d).await, None, "rolled back to a lower seq");
        assert_eq!(queries.load(Relaxed), 4);
    }

    #[tokio::test]
    async fn an_expired_record_is_not_served_from_the_cache() {
        let current = Arc::new(Mutex::new(signed(5, 1005)));
        let served = Arc::clone(&current);
        let (d, queries) = resolver(move |q, _| vec![answer(q, &lock(&served))]).await;
        assert_eq!(port(&d).await, Some(1005));
        *lock(&current) = signed(6, 1006);
        // A suspend past the expiry leaves `until` ahead, since `Instant` stood still.
        for c in lock(&d.cache).values_mut() {
            c.expires = u32::try_from(unix_now()).unwrap();
        }
        assert_eq!(port(&d).await, Some(1006));
        assert_eq!(queries.load(Relaxed), 2);
    }

    #[tokio::test]
    async fn answers_from_elsewhere_or_for_another_query_are_skipped() {
        let spoof = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (d, _) = resolver(move |q, from| {
            // A replayed genuine record with the right ID, from another port.
            spoof.send_to(&answer(q, &signed(9, 9)), from).unwrap();
            let mut other_id = q.to_vec();
            other_id[1] ^= 1;
            vec![answer(&other_id, &signed(10, 10)), answer(q, &signed(1, 1))]
        })
        .await;
        assert_eq!(port(&d).await, Some(1));
    }

    #[tokio::test]
    async fn a_lost_query_is_tried_again() {
        let mut seen = 0;
        let (d, queries) = resolver(move |q, _| {
            seen += 1;
            // The first query goes unanswered.
            if seen == 1 {
                vec![]
            } else {
                vec![answer(q, &signed(1, 1))]
            }
        })
        .await;
        assert_eq!(port(&d).await, Some(1));
        assert_eq!(queries.load(Relaxed), 2);
    }

    #[tokio::test]
    async fn nxdomain_is_final() {
        let (d, queries) =
            resolver(|q, _| vec![dns::answer_query(q, DOMAIN, |_| None).unwrap()]).await;
        assert_eq!(port(&d).await, None);
        assert_eq!(queries.load(Relaxed), 1);
    }

    #[test]
    fn new_refuses_a_bad_domain() {
        let at_max = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(22));
        assert!(Discovery::new(&at_max).is_ok());
        for bad in [
            format!("{at_max}c"),
            "Example.org".into(),
            "example.org.".into(),
        ] {
            let err = Discovery::new(&bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{bad}");
        }
    }

    #[test]
    fn first_usable_nameserver() {
        let conf = "# generated\nsearch lan\nnameserver fe80::1%eth0\n\
                    nameserver 192.0.2.53\nnameserver 192.0.2.54\n";
        assert_eq!(first_nameserver(conf), "192.0.2.53:53".parse().ok());
        assert_eq!(
            first_nameserver("nameserver 2001:db8::53"),
            "[2001:db8::53]:53".parse().ok()
        );
        assert_eq!(first_nameserver("search lan\n;nameserver 192.0.2.1"), None);
    }

    #[test]
    fn cached_for_the_earlier_of_ttl_and_expiry() {
        let unix = 1_800_000_000;
        let expires = |s: u64| u32::try_from(unix + s).unwrap();
        assert_eq!(cache_for(300, expires(100), unix), Duration::from_secs(100));
        assert_eq!(
            cache_for(300, expires(1000), unix),
            Duration::from_secs(300)
        );
        assert_eq!(cache_for(u32::MAX, expires(0), unix), Duration::ZERO);
    }

    #[tokio::test]
    async fn cache_is_bounded_and_keeps_the_higher_seq() {
        let entry = |seq, port| Cached {
            seq,
            until: Instant::now() + Duration::from_secs(seq),
            expires: u32::MAX,
            resolved: Resolved {
                relay_id: [0; 32],
                relay_host: "r".into(),
                relay_port: port,
                direct: vec![],
            },
        };
        let mut cache = HashMap::new();
        for i in 0..=MAX_CACHE {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            store(&mut cache, id, entry(i as u64 + 1, 0));
        }
        assert_eq!(cache.len(), MAX_CACHE);
        assert!(
            !cache.contains_key(&[0; 32]),
            "the soonest stale entry stays"
        );
        let id = *cache.keys().next().unwrap();
        let seq = cache[&id].seq;
        store(&mut cache, id, entry(seq - 1, 7));
        assert_eq!(cache[&id].seq, seq);
        store(&mut cache, id, entry(seq, 7));
        assert_eq!(cache[&id].resolved.relay_port, 7);
    }

    #[test]
    fn republish_follows_the_wall_clock() {
        let at = 1_800_000_000;
        let a: [SocketAddr; 1] = ["192.0.2.1:4433".parse().unwrap()];
        assert!(!republish_due(at, &a, &a, true, at + REPUBLISH - 1));
        assert!(republish_due(at, &a, &a, true, at + REPUBLISH));
        // Woken from a 16 h suspend: no awake time passed, but the record is near expiry.
        assert!(republish_due(at, &a, &a, true, at + 16 * 3600));
        assert!(republish_due(at, &a, &[], true, at));
        assert!(!republish_due(at, &a, &[], false, at + REPUBLISH));
    }

    #[test]
    fn published_records_verify_and_seq_rises() {
        let d = Discovery::new(DOMAIN).unwrap();
        let relay: RelayAddr = format!("{}@Relay.Example.org:443", key().node_id())
            .parse()
            .unwrap();
        let unix = unix_now();
        let direct = ["192.0.2.1:4433".parse().unwrap()];
        let bytes = sign(&d, &key(), &relay, 3, &direct, unix).unwrap();
        let r = Record::verify(&bytes, DOMAIN, &key().node_id(), unix, 3).unwrap();
        assert_eq!(r.relay_host, "relay.example.org");
        assert_eq!(r.direct, direct);
        assert!(u64::from(r.expires) < unix + MAX_LIFETIME);
        let v6: RelayAddr = format!("{}@[2001:db8::1]:443", key().node_id())
            .parse()
            .unwrap();
        assert_eq!(sign(&d, &key(), &v6, 3, &[], unix), None);

        let now = SystemTime::now();
        let first = next_seq(0, now);
        assert!(first > 1_700_000_000_000);
        assert_eq!(next_seq(first, now), first + 1);
        assert_eq!(next_seq(u64::MAX, now), u64::MAX);
    }
}
