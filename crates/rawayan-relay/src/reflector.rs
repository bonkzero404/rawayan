//! The stateless UDP reflector on two ports (SPEC §12.5).

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rawayan_p2p::limit::{self, PrefixLimiter, Rate};
use rawayan_p2p::wire::reflect::{self, REPLY_LEN, REQUEST_LEN, Reply, Request};
use rawayan_proto::random::{OsRandom, Random};
use tokio::net::UdpSocket;
use zeroize::Zeroizing;

use crate::metrics::Metrics;
use crate::{Limits, Shared};

/// The reflector root key, drawn once at start. Each `udp_key` derives from it,
/// and the server reads it for Ready and KeyUpdate (SPEC §12.4).
pub(crate) struct Keys {
    root: Zeroizing<[u8; 32]>,
}

impl Keys {
    pub(crate) fn new() -> Self {
        let mut root = Zeroizing::new([0u8; 32]);
        OsRandom.fill(root.as_mut_slice());
        Self { root }
    }

    /// The key Ready and KeyUpdate hand to `node_id` for `epoch`.
    pub(crate) fn udp_key(&self, node_id: &[u8; 32], epoch: u32) -> [u8; 32] {
        reflect::udp_key(&self.root, node_id, epoch)
    }
}

/// Hours since the Unix epoch, the `epoch` of Ready and KeyUpdate.
pub(crate) fn epoch(now: SystemTime) -> u32 {
    let hours = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 3600);
    u32::try_from(hours).unwrap_or(u32::MAX)
}

/// The reply limits, shared by both ports. No other state: a request carries
/// everything needed to check it.
struct Reflector {
    per_node: PrefixLimiter,
    /// Per /24 or /48, with the global cap.
    per_prefix: PrefixLimiter,
}

impl Reflector {
    fn new(limits: &Limits, now: Instant) -> Self {
        let rate = |n| Rate {
            per_sec: n,
            burst: n,
        };
        Self {
            per_node: PrefixLimiter::new(rate(limits.reflector_per_node), None, now),
            per_prefix: PrefixLimiter::new(
                rate(limits.reflector_per_prefix),
                Some(rate(limits.reflector_total)),
                now,
            ),
        }
    }

    /// The reply to `datagram` from `from`, or `None` to drop it. Requests
    /// tagged for `epoch` or the one before it are accepted.
    fn answer(
        &mut self,
        keys: &Keys,
        datagram: &[u8],
        from: SocketAddr,
        epoch: u32,
        now: Instant,
        metrics: &Metrics,
    ) -> Option<[u8; REPLY_LEN]> {
        let accepted = |e: u32| e == epoch || Some(e) == epoch.checked_sub(1);
        // The tag is checked before the limits: the NodeId in an untagged request
        // is the sender's choice, so a forgery must not spend a real node's tokens.
        let Ok(request) = Request::open(datagram, |id, e| accepted(e).then(|| keys.udp_key(id, e)))
        else {
            metrics.reflector_dropped_invalid.fetch_add(1, Relaxed);
            return None;
        };
        if !self.per_node.allow(&request.node_id, 1, now)
            || !self.per_prefix.allow(&limit::key_24_48(from.ip()), 1, now)
        {
            metrics.reflector_dropped_rate.fetch_add(1, Relaxed);
            return None;
        }
        metrics.reflector_replies.fetch_add(1, Relaxed);
        let reply = Reply {
            nonce: request.nonce,
            addr: from,
        };
        Some(reply.encode(&keys.udp_key(&request.node_id, request.epoch)))
    }
}

/// Answers reflector requests on both `--reflector-ports`, at the IP of `--listen`.
pub(crate) async fn run(shared: &Arc<Shared>) -> io::Result<()> {
    let ip = shared.config.listen.ip();
    let [a, b] = shared.config.reflector_ports;
    let a = UdpSocket::bind((ip, a)).await?;
    let b = UdpSocket::bind((ip, b)).await?;
    serve([&a, &b], shared).await
}

pub(crate) async fn serve(sockets: [&UdpSocket; 2], shared: &Shared) -> io::Result<()> {
    let state = Mutex::new(Reflector::new(&shared.config.limits, Instant::now()));
    let [a, b] = sockets;
    tokio::try_join!(serve_port(a, &state, shared), serve_port(b, &state, shared))?;
    Ok(())
}

async fn serve_port(
    socket: &UdpSocket,
    state: &Mutex<Reflector>,
    shared: &Shared,
) -> io::Result<()> {
    // One byte over a request, so a longer datagram arrives truncated to a wrong length.
    let mut buf = [0u8; REQUEST_LEN + 1];
    loop {
        // Errors here are per datagram (an ICMP report on some systems), not fatal.
        let Ok((len, from)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        let reply = state.lock().unwrap_or_else(PoisonError::into_inner).answer(
            &shared.keys,
            buf.get(..len).unwrap_or_default(),
            from,
            epoch(SystemTime::now()),
            Instant::now(),
            &shared.metrics,
        );
        if let Some(reply) = reply {
            // A full send buffer or an unreachable source loses this reply only.
            let _ = socket.send_to(&reply, from).await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::Config;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    const EPOCH: u32 = 500_000;

    fn shared() -> Shared {
        let args = "--key k --listen 127.0.0.1:0".split_whitespace();
        Shared::new(Config::parse(args.map(String::from)).unwrap())
    }

    fn node(i: u32) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&i.to_be_bytes());
        id
    }

    fn request(keys: &Keys, node_id: [u8; 32], epoch: u32) -> [u8; REQUEST_LEN] {
        Request {
            node_id,
            epoch,
            nonce: [5; 12],
        }
        .encode(&keys.udp_key(&node_id, epoch))
    }

    fn from(ip: u32, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port)
    }

    /// Replies to one request per `(node, source)`, all at `now`.
    fn count(
        r: &mut Reflector,
        s: &Shared,
        reqs: impl Iterator<Item = (u32, SocketAddr)>,
        now: Instant,
    ) -> usize {
        reqs.filter(|&(n, addr)| {
            let req = request(&s.keys, node(n), EPOCH);
            r.answer(&s.keys, &req, addr, EPOCH, now, &s.metrics)
                .is_some()
        })
        .count()
    }

    #[test]
    fn reply_names_the_source_and_is_smaller() {
        let s = shared();
        let mut r = Reflector::new(&s.config.limits, Instant::now());
        let addr = from(0xcb00_7107, 40_000);
        let req = request(&s.keys, node(1), EPOCH);
        let reply = r
            .answer(&s.keys, &req, addr, EPOCH, Instant::now(), &s.metrics)
            .unwrap();
        assert!(reply.len() < req.len());
        let back = Reply::decode(&reply, &s.keys.udp_key(&node(1), EPOCH)).unwrap();
        assert_eq!((back.nonce, back.addr), ([5; 12], addr));
        // Anything but an exact request gets nothing, so nothing can be amplified.
        for len in [0, 1, REQUEST_LEN - 1, REQUEST_LEN + 1] {
            let mut long = [0u8; REQUEST_LEN + 1];
            long[..REQUEST_LEN].copy_from_slice(&req);
            assert!(
                r.answer(
                    &s.keys,
                    &long[..len],
                    addr,
                    EPOCH,
                    Instant::now(),
                    &s.metrics
                )
                .is_none()
            );
        }
        assert_eq!(s.metrics.reflector_replies.load(Relaxed), 1);
    }

    #[test]
    fn forged_tag_or_stale_epoch_gets_no_reply() {
        let s = shared();
        let mut r = Reflector::new(&s.config.limits, Instant::now());
        let now = Instant::now();
        let addr = from(0xc000_0201, 1);
        let ok = request(&s.keys, node(1), EPOCH);
        for i in [0, 4, 36, 40, 52, REQUEST_LEN - 1] {
            let mut bad = ok;
            bad[i] ^= 1;
            assert!(
                r.answer(&s.keys, &bad, addr, EPOCH, now, &s.metrics)
                    .is_none(),
                "byte {i}"
            );
        }
        // A key from another relay's root does not pass either.
        let other = Keys::new();
        let forged = request(&other, node(1), EPOCH);
        assert!(
            r.answer(&s.keys, &forged, addr, EPOCH, now, &s.metrics)
                .is_none()
        );
        let prev = request(&s.keys, node(1), EPOCH - 1);
        assert!(
            r.answer(&s.keys, &prev, addr, EPOCH, now, &s.metrics)
                .is_some()
        );
        for epoch in [EPOCH - 2, EPOCH + 1] {
            let stale = request(&s.keys, node(1), epoch);
            assert!(
                r.answer(&s.keys, &stale, addr, EPOCH, now, &s.metrics)
                    .is_none(),
                "{epoch}"
            );
        }
        assert_eq!(s.metrics.reflector_dropped_invalid.load(Relaxed), 9);
    }

    #[test]
    fn per_node_limit() {
        let s = shared();
        let t0 = Instant::now();
        let mut r = Reflector::new(&s.config.limits, t0);
        // One node from many prefixes, as with a replayed request and spoofed sources.
        let reqs = |base: u32| (0..100).map(move |i| (1, from((base + i) << 8, 1)));
        assert_eq!(count(&mut r, &s, reqs(0), t0), 4);
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(count(&mut r, &s, reqs(1000), t1), 4);
        // A forged request naming the node spends none of its tokens.
        let t2 = t1 + Duration::from_secs(1);
        let mut forged = request(&s.keys, node(1), EPOCH);
        forged[REQUEST_LEN - 1] ^= 1;
        for _ in 0..10 {
            r.answer(&s.keys, &forged, from(1, 1), EPOCH, t2, &s.metrics);
        }
        assert_eq!(count(&mut r, &s, reqs(2000), t2), 4);
    }

    #[test]
    fn per_prefix_limit() {
        let s = shared();
        let t0 = Instant::now();
        let mut r = Reflector::new(&s.config.limits, t0);
        let one_24 = |base| (0..200).map(move |i| (base + i, from(0xcb00_7100 | (i % 256), 1)));
        assert_eq!(count(&mut r, &s, one_24(0), t0), 64);
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(count(&mut r, &s, one_24(1000), t1), 64);
        // A different /24 has its own budget; two prefixes may share a bucket, so try eight.
        assert!((0..8).any(|p| {
            let other = (0..100).map(|i| (5000 + p * 100 + i, from(0xcb00_7200 + (p << 8) + i, 1)));
            count(&mut r, &s, other, t1) == 64
        }));
        // IPv6 sources share a /48, a second later in case its bucket is one used above.
        let t2 = t1 + Duration::from_secs(1);
        let v6 = (6000..6100).map(|i| {
            let ip = 0x2001_0db8_0001_u128 << 80 | u128::from(i);
            (i, SocketAddr::new(IpAddr::V6(ip.into()), 1))
        });
        assert_eq!(count(&mut r, &s, v6, t2), 64);
    }

    #[test]
    fn global_limit() {
        let s = shared();
        let t0 = Instant::now();
        let mut r = Reflector::new(&s.config.limits, t0);
        let spread = |base: u32| (base..base + 6000).map(|i| (i, from(i << 8, 1)));
        assert_eq!(count(&mut r, &s, spread(0), t0), 5000);
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(count(&mut r, &s, spread(10_000), t1), 5000);
    }

    #[test]
    fn spoofed_prefixes_leave_memory_unchanged() {
        let s = shared();
        let t0 = Instant::now();
        let mut r = Reflector::new(&s.config.limits, t0);
        // The limiter tables are the reflector's only state.
        let buckets = |r: &Reflector| {
            [&r.per_node, &r.per_prefix].map(|l| format!("{l:?}").matches("Bucket {").count())
        };
        let before = buckets(&r);
        assert_eq!(before, [PrefixLimiter::BUCKETS, PrefixLimiter::BUCKETS + 1]);
        let mut total = 0;
        for second in 0..3u32 {
            let now = t0 + Duration::from_secs(second.into());
            let base = second * 100_000;
            let n = count(
                &mut r,
                &s,
                (base..base + 100_000).map(|i| (i, from((i % 100_000) << 8 | 1, 1))),
                now,
            );
            assert!(n <= 5000, "{n} replies in second {second}");
            total += n;
        }
        assert!(total <= 3 * 5000);
        assert_eq!(buckets(&r), before);
    }

    #[tokio::test]
    async fn both_ports_answer_over_udp() {
        let s = Arc::new(shared());
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ports = [a.local_addr().unwrap(), b.local_addr().unwrap()];
        let server = Arc::clone(&s);
        tokio::spawn(async move { serve([&a, &b], &server).await });
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let epoch = epoch(SystemTime::now());
        let key = s.keys.udp_key(&node(9), epoch);
        let req = request(&s.keys, node(9), epoch);
        for port in ports {
            client.send_to(&req, port).await.unwrap();
            let mut buf = [0u8; 128];
            let (len, src) =
                tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
                    .await
                    .expect("no reply")
                    .unwrap();
            assert_eq!((len, src), (REPLY_LEN, port));
            let reply = Reply::decode(&buf[..len], &key).unwrap();
            assert_eq!(reply.addr, client.local_addr().unwrap());
        }
        // A forged request is dropped: the next datagram to arrive is the valid reply.
        let mut forged = req;
        forged[REQUEST_LEN - 1] ^= 1;
        client.send_to(&forged, ports[0]).await.unwrap();
        client.send_to(&req, ports[0]).await.unwrap();
        let mut buf = [0u8; 128];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
            .await
            .expect("no reply")
            .unwrap();
        assert!(Reply::decode(&buf[..len], &key).is_ok());
        assert_eq!(s.metrics.reflector_dropped_invalid.load(Relaxed), 1);
    }
}
