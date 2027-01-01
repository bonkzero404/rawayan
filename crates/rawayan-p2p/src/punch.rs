//! Candidate gathering, probing and the relay-to-direct upgrade (SPEC §12.7).
//!
//! Each connection gets an agent task. The agents of one endpoint share a
//! [`PunchShared`]: the gathered local candidates, the probe budget and the
//! backoff table, so the probes toward one destination stay bounded however
//! many connections and peers name it.

use std::collections::VecDeque;
use std::future::pending;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rawayan::proto::conn::PathError;
use rawayan::{Overlay, PathEvent};
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{MissedTickBehavior, interval, sleep_until, timeout};

use crate::id::NodeId;
use crate::limit::{PrefixLimiter, Rate, key_24_64};
use crate::relay_client::RelayClient;

/// Local candidates sent, and peer candidates probed in one round.
const MAX_CANDIDATES: usize = 8;
/// The least time between two CANDIDATES rounds, and between two probe
/// rounds of one connection.
const ROUND_GAP: Duration = Duration::from_secs(30);
/// While on the relay, a new probe round starts this often.
const RETRY: Duration = Duration::from_secs(60);
/// A path validated this soon after the first may still win on RTT.
const SWITCH_WINDOW: Duration = Duration::from_millis(50);
/// How often an agent looks at the local addresses.
const TICK: Duration = Duration::from_secs(5);
/// How often the reflexive addresses are asked for again.
const REFLECT_EVERY: Duration = Duration::from_secs(60);
/// How long the first gathering waits for the home relay session.
const READY_WAIT: Duration = Duration::from_secs(10);
/// How long a gathering waits for its STUN servers. A server that has not
/// answered by then is skipped until the next gathering.
const STUN_WAIT: Duration = Duration::from_secs(2);
/// `probe_path` calls per destination /24 or /64, for probes of an address
/// that has not answered the peer naming it.
const PROBES: Rate = Rate {
    per_sec: 4,
    burst: 4,
};
const BACKOFF_MIN: Duration = Duration::from_secs(60);
const BACKOFF_MAX: Duration = Duration::from_secs(30 * 60);
/// Entries in the backoff table and in the set of answered addresses.
const MAX_TRACKED: usize = 1024;

/// Punching state of one endpoint, shared by all its connections.
pub(crate) struct PunchShared {
    relay: Option<RelayClient>,
    overlay: Overlay,
    /// Lets loopback candidates through, for tests on one host only.
    loopback: bool,
    budget: Mutex<Budget>,
    /// Written by the gather task, which this struct aborts when dropped.
    local: watch::Receiver<Local>,
    _gather: Stop,
}

impl std::fmt::Debug for PunchShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PunchShared").finish_non_exhaustive()
    }
}

impl PunchShared {
    /// `relay` is the home relay session, `None` when the endpoint has none.
    /// `stun` lists the servers asked for extra reflexive addresses; they ride
    /// on the home relay's overlay, so without a relay they are not asked.
    pub(crate) fn new(
        runtime: &Handle,
        relay: Option<RelayClient>,
        overlay: Overlay,
        loopback: bool,
        stun: Vec<SocketAddr>,
    ) -> Self {
        let (tx, local) = watch::channel(Local::default());
        let task = gather(relay.clone(), overlay.clone(), loopback, stun, tx);
        Self {
            relay,
            overlay,
            loopback,
            budget: Mutex::new(Budget::new(Instant::now())),
            local,
            _gather: Stop(runtime.spawn(task)),
        }
    }

    fn budget(&self) -> MutexGuard<'_, Budget> {
        self.budget.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a dial may send its Initial to `addr`, a direct address that
    /// a discovery record named.
    pub(crate) fn dialable(&self, addr: SocketAddr) -> bool {
        allowed(addr, &self.local_ips(), self.loopback)
    }

    /// Of `addrs`, those a session may connect to for a relay that a
    /// discovery record named.
    pub(crate) fn relay_addrs(&self, addrs: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
        let ips = self.local_ips();
        addrs
            .filter(|&a| relay_allowed(a, &ips, self.loopback))
            .collect()
    }

    fn local_ips(&self) -> Vec<IpAddr> {
        (base(&self.overlay, self.relay.as_ref()).iter())
            .map(SocketAddr::ip)
            .collect()
    }
}

/// The socket's own address, or with a wildcard bind the address the OS
/// picks toward the relay's reflector (a UDP `connect`, then `local_addr`).
fn base(overlay: &Overlay, relay: Option<&RelayClient>) -> Option<SocketAddr> {
    let socket = overlay.local_addr().ok()?;
    if !socket.ip().is_unspecified() {
        return Some(socket);
    }
    // Known limit: without a home relay a wildcard-bound endpoint has no route-local candidate; route toward the peer if that matters.
    let to = relay?.reflector()?;
    let any = match (to, socket) {
        (SocketAddr::V4(_), _) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        (SocketAddr::V6(_), SocketAddr::V6(_)) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        (SocketAddr::V6(_), SocketAddr::V4(_)) => return None,
    };
    let probe = UdpSocket::bind((any, 0)).ok()?;
    probe.connect(to).ok()?;
    Some(SocketAddr::new(
        probe.local_addr().ok()?.ip(),
        socket.port(),
    ))
}

/// The endpoint's local candidates, as the gather task last published them.
#[derive(Clone, Default, PartialEq)]
struct Local {
    /// Filtered and at most 8; `None` until the first reflect has finished.
    // Known limit: peer-reflexive local candidates (SPEC 12.7) are not gathered, since PATH_RESPONSE does not say where it saw us; add them if the core learns an observed-address frame.
    list: Option<Vec<SocketAddr>>,
    /// The local IPs that decide which private peer addresses pass.
    ips: Vec<IpAddr>,
}

/// Asks each STUN server on its own, in parallel, and keeps the answers that
/// arrive within `wait`. A dead server loses its own address and holds the
/// others back for `wait` at most. The answers keep the order of `servers`, so
/// an unchanged set gives an unchanged candidate list.
async fn stun_each(relay: &RelayClient, servers: &[SocketAddr], wait: Duration) -> Vec<SocketAddr> {
    let mut asks = JoinSet::new();
    for (i, &server) in servers.iter().enumerate() {
        let relay = relay.clone();
        asks.spawn(async move { (i, relay.stun(server).await.ok()) });
    }
    let deadline = Instant::now() + wait;
    let mut answers = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match timeout(left, asks.join_next()).await {
            Ok(Some(Ok((i, Some(addr))))) => answers.push((i, addr)),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    answers.sort_by_key(|&(i, _)| i);
    answers.into_iter().map(|(_, addr)| addr).collect()
}

/// Gathers the local candidates for every agent of an endpoint, so no agent
/// waits on the reflector. The reflector and the STUN servers are asked again
/// every minute or when the base address changes.
async fn gather(
    relay: Option<RelayClient>,
    overlay: Overlay,
    loopback: bool,
    stun: Vec<SocketAddr>,
    tx: watch::Sender<Local>,
) {
    if let Some(r) = &relay {
        // A wildcard-bound socket has no base address before the session is up.
        let _ = timeout(READY_WAIT, r.wait_ready()).await;
    }
    let mut reflected: Option<(Instant, Option<SocketAddr>)> = None;
    let mut reflexive: Vec<SocketAddr> = Vec::new();
    let mut tick = interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let base = base(&overlay, relay.as_ref());
        let ips: Vec<IpAddr> = base.iter().map(SocketAddr::ip).collect();
        let now = Instant::now();
        let due = reflected
            .is_none_or(|(at, b)| b != base || now.saturating_duration_since(at) >= REFLECT_EVERY);
        if due {
            // Agents filter on the new base while the reflector answers.
            tx.send_if_modified(|l| {
                if l.ips == ips {
                    return false;
                }
                l.ips.clone_from(&ips);
                true
            });
            reflexive = match &relay {
                Some(r) => {
                    let (relay_side, stun_side) =
                        tokio::join!(r.reflect_each(), stun_each(r, &stun, STUN_WAIT));
                    relay_side.into_iter().flatten().chain(stun_side).collect()
                }
                None => Vec::new(),
            };
            reflected = Some((now, base));
        }
        let mut list: Vec<SocketAddr> = Vec::new();
        for a in base.iter().chain(&reflexive) {
            if !list.contains(a) && allowed(*a, &ips, loopback) {
                list.push(*a);
            }
        }
        list.truncate(MAX_CANDIDATES);
        let new = Local {
            list: Some(list),
            ips,
        };
        tx.send_if_modified(|l| {
            if *l == new {
                return false;
            }
            *l = new;
            true
        });
    }
}

/// Whether a packet may go to `addr`, a candidate from either list (SPEC §12.7).
fn allowed(addr: SocketAddr, locals: &[IpAddr], loopback: bool) -> bool {
    addr.port() >= 1024 && allowed_host(addr, locals, loopback)
}

/// [`allowed`] for a relay's TCP address, where port 443 passes too.
fn relay_allowed(addr: SocketAddr, locals: &[IpAddr], loopback: bool) -> bool {
    (addr.port() == 443 || addr.port() >= 1024) && allowed_host(addr, locals, loopback)
}

/// [`allowed`] without the port rule.
/// Private and CGNAT addresses pass only within a /24 or /64 of one of `locals`.
fn allowed_host(addr: SocketAddr, locals: &[IpAddr], loopback: bool) -> bool {
    if Overlay::is_virtual(addr) {
        return false;
    }
    let ip = match addr.ip() {
        IpAddr::V6(a) => embedded_v4(a).map_or(addr.ip(), IpAddr::V4),
        v4 => v4,
    };
    if ip.is_loopback() {
        return loopback;
    }
    let private = match ip {
        IpAddr::V4(a) => {
            if a.is_unspecified() || a.is_multicast() || a.is_broadcast() || a.is_link_local() {
                return false;
            }
            a.is_private() || u32::from(a) & 0xffc0_0000 == 0x6440_0000
        }
        IpAddr::V6(a) => {
            let bits = u128::from(a);
            if a.is_unspecified()
                || a.is_multicast()
                || a.to_ipv4_mapped().is_some()
                || bits >> 118 == 0x3fa
            {
                return false;
            }
            bits >> 121 == 0x7e || bits >> 118 == 0x3fb
        }
    };
    !private || locals.iter().any(|l| key_24_64(*l) == key_24_64(ip))
}

/// The IPv4 address that a 6to4 or NAT64 address leads to (RFC 3056, RFC 6052, RFC 8215).
fn embedded_v4(a: Ipv6Addr) -> Option<Ipv4Addr> {
    let bits = u128::from(a);
    let six_to_four = bits >> 112 == 0x2002;
    let nat64 = bits >> 32 == 0x0064_ff9b << 64 || bits >> 80 == 0x0064_ff9b_0001;
    if six_to_four {
        Some(Ipv4Addr::from((bits >> 80) as u32))
    } else {
        nat64.then(|| Ipv4Addr::from(bits as u32))
    }
}

/// The endpoint-wide probe budget and backoff table.
struct Budget {
    limiter: PrefixLimiter,
    /// Paths that validated; that peer's probes of that address skip the limiter.
    answered: VecDeque<Named>,
    /// Oldest first; a new failure moves an entry to the back.
    backoff: VecDeque<Backoff>,
}

/// An address as one peer named it. Keyed by both, so one peer's failed probes
/// or validated path change nothing for another peer's.
type Named = (NodeId, SocketAddr);

struct Backoff {
    named: Named,
    fails: u32,
    until: Option<Instant>,
}

impl Budget {
    fn new(now: Instant) -> Self {
        Self {
            limiter: PrefixLimiter::new(PROBES, None, now),
            answered: VecDeque::new(),
            backoff: VecDeque::new(),
        }
    }

    /// Takes a probe of `named` from the budget, or says it must be skipped.
    fn allow(&mut self, named: Named, now: Instant) -> bool {
        if (self.backoff.iter()).any(|b| b.named == named && b.until.is_some_and(|u| now < u)) {
            return false;
        }
        // Known limit: all peers share a prefix's probe budget; give each peer a share if direct paths fail because of it.
        self.answered.contains(&named) || self.limiter.allow(&key_24_64(named.1.ip()), 1, now)
    }

    fn failed(&mut self, named: Named, now: Instant) {
        let mut b = match self.backoff.iter().position(|b| b.named == named) {
            Some(i) => self.backoff.remove(i),
            None => None,
        }
        .unwrap_or(Backoff {
            named,
            fails: 0,
            until: None,
        });
        b.fails = b.fails.saturating_add(1);
        if b.fails >= 2 {
            let doublings = (b.fails - 2).min(6);
            let wait = BACKOFF_MIN.saturating_mul(1 << doublings).min(BACKOFF_MAX);
            b.until = Some(now + wait);
        }
        if self.backoff.len() >= MAX_TRACKED {
            self.backoff.pop_front();
        }
        self.backoff.push_back(b);
    }

    fn answered(&mut self, named: Named) {
        self.backoff.retain(|b| b.named != named);
        if !self.answered.contains(&named) {
            if self.answered.len() >= MAX_TRACKED {
                self.answered.pop_front();
            }
            self.answered.push_back(named);
        }
    }
}

/// CANDIDATES rounds: round 1 once there is something to send, then one per
/// change, at most once per [`ROUND_GAP`].
#[derive(Default)]
struct Rounds {
    round: u64,
    sent: Option<(Instant, Vec<SocketAddr>)>,
}

impl Rounds {
    fn next(&mut self, list: &[SocketAddr], now: Instant) -> Option<u64> {
        match &self.sent {
            None if list.is_empty() => return None,
            Some((at, sent)) if sent == list || now.saturating_duration_since(*at) < ROUND_GAP => {
                return None;
            }
            _ => {}
        }
        self.round = self.round.saturating_add(1);
        self.sent = Some((now, list.to_vec()));
        Some(self.round)
    }
}

/// Aborts the agent when the last [`crate::Connection`] handle goes, so the
/// agent's own handle does not keep the connection open.
#[derive(Debug)]
pub(crate) struct Stop(JoinHandle<()>);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Spawns the punching agent for a connection the endpoint just established.
pub(crate) fn start(
    runtime: &Handle,
    conn: rawayan::Connection,
    peer: NodeId,
    shared: Arc<PunchShared>,
    client: bool,
) -> Stop {
    Stop(runtime.spawn(Agent::new(conn, peer, shared, client).run()))
}

struct Agent {
    conn: rawayan::Connection,
    /// The NodeId TLS proved for the other end.
    peer: NodeId,
    shared: Arc<PunchShared>,
    client: bool,
    rounds: Rounds,
    local: Vec<SocketAddr>,
    ips: Vec<IpAddr>,
    /// Probes of the current round with their start, at most 8.
    probing: Vec<(SocketAddr, Instant)>,
    round_at: Option<Instant>,
    /// The peer list the current round probed.
    round_list: Vec<SocketAddr>,
    /// The peer sent a list that waits for [`ROUND_GAP`] to pass.
    queued: bool,
    /// The switch to make when the window closes: deadline, path, probe time.
    pick: Option<(Instant, SocketAddr, Duration)>,
    fallback: Option<SocketAddr>,
}

impl Agent {
    fn new(
        conn: rawayan::Connection,
        peer: NodeId,
        shared: Arc<PunchShared>,
        client: bool,
    ) -> Self {
        Self {
            conn,
            peer,
            shared,
            client,
            rounds: Rounds::default(),
            local: Vec::new(),
            ips: Vec::new(),
            probing: Vec::new(),
            round_at: None,
            round_list: Vec::new(),
            queued: false,
            pick: None,
            fallback: None,
        }
    }

    async fn run(mut self) {
        if self.conn.confirmed().await.is_err() {
            return;
        }
        let remote = self.conn.remote_address();
        if Overlay::is_virtual(remote) {
            self.fallback = Some(remote);
            self.conn.set_fallback_path(remote);
        }
        let mut local = self.shared.local.clone();
        if !self.refresh(true) {
            return;
        }
        // The peer's list may have come before this task looked.
        self.probe_round(Instant::now());
        let mut tick = interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        tick.reset();
        loop {
            let pick_at = self.pick.map(|p| p.0);
            let queued_at = self.round_at.filter(|_| self.queued).map(|t| t + ROUND_GAP);
            tokio::select! {
                ev = self.conn.path_event() => {
                    let Ok(ev) = ev else { return };
                    self.on_event(ev, Instant::now());
                }
                () = at(pick_at) => self.switch(),
                () = at(queued_at) => self.queued_round(Instant::now()),
                r = local.changed() => {
                    if r.is_err() || !self.refresh(false) {
                        return;
                    }
                }
                _ = tick.tick() => {
                    if !self.refresh(false) {
                        return;
                    }
                }
            }
        }
    }

    fn on_relay(&self) -> bool {
        Overlay::is_virtual(self.conn.remote_address())
    }

    /// Sends a new CANDIDATES round if the local set changed, and while on
    /// the relay starts the 60 s retry or a retry after an address change.
    /// False once the connection cannot carry candidates.
    fn refresh(&mut self, first: bool) -> bool {
        let Local { list, ips } = self.shared.local.borrow().clone();
        self.ips = ips;
        // Round 1 waits for the first reflect, so it carries the reflexive addresses.
        let Some(list) = list else {
            return true;
        };
        let changed = list != self.local;
        self.local = list;
        let now = Instant::now();
        if let Some(round) = self.rounds.next(&self.local, now) {
            if let Err(PathError::NotNegotiated | PathError::Closed) =
                self.conn.set_local_candidates(round, &self.local)
            {
                return false;
            }
        }
        if first {
            return true;
        }
        if changed {
            // A new local address may have cost the relay path its validation.
            if let Some(f) = self.fallback.filter(|&f| f != self.conn.remote_address()) {
                let _ = self.conn.probe_path(f);
            }
        }
        let since = self.round_at.map(|t| now.saturating_duration_since(t));
        let due = since.is_none_or(|s| s >= RETRY || (changed && s >= ROUND_GAP));
        if self.on_relay() && due {
            self.probe_round(now);
        }
        true
    }

    fn on_event(&mut self, ev: PathEvent, now: Instant) {
        match ev {
            PathEvent::Candidates => {
                self.queued = true;
                self.queued_round(now);
            }
            // The peer probed us from there; it goes through the same filter.
            PathEvent::PeerReflexive(a) => {
                self.probe(a, now);
            }
            PathEvent::Validated(a) if !Overlay::is_virtual(a) => {
                self.shared.budget().answered((self.peer, a));
                if !self.client || !self.on_relay() {
                    return;
                }
                let took = (self.probing.iter().find(|p| p.0 == a))
                    .map_or(Duration::MAX, |p| now.saturating_duration_since(p.1));
                if self.pick.is_none_or(|p| took < p.2) {
                    let deadline = self.pick.map_or(now + SWITCH_WINDOW, |p| p.0);
                    self.pick = Some((deadline, a, took));
                }
            }
            PathEvent::Failed(a) if !Overlay::is_virtual(a) => {
                self.shared.budget().failed((self.peer, a), now);
            }
            PathEvent::Validated(_) | PathEvent::Failed(_) => {}
        }
    }

    /// Probes the list the peer sent once [`ROUND_GAP`] has passed since the
    /// last round (SPEC §14.4), unless that round already probed it.
    fn queued_round(&mut self, now: Instant) {
        let open = self
            .round_at
            .is_some_and(|t| now.saturating_duration_since(t) < ROUND_GAP);
        if !self.queued || open {
            return;
        }
        self.queued = false;
        if self.conn.peer_candidates() != self.round_list {
            self.probe_round(now);
        }
    }

    /// Starts a probe round over the peer's newest list.
    fn probe_round(&mut self, now: Instant) {
        let peer = self.conn.peer_candidates();
        if peer.is_empty() {
            return;
        }
        self.queued = false;
        self.probing.clear();
        self.round_at = Some(now);
        self.round_list.clone_from(&peer);
        for a in peer {
            self.probe(a, now);
        }
    }

    /// Probes `addr` if it passes the filter, is new this round, fits in the
    /// round's 8 and the endpoint's budget allows it.
    fn probe(&mut self, addr: SocketAddr, now: Instant) -> bool {
        if self.probing.len() >= MAX_CANDIDATES
            || self.probing.iter().any(|p| p.0 == addr)
            || addr == self.conn.remote_address()
            || !allowed(addr, &self.ips, self.shared.loopback)
        {
            return false;
        }
        let budget = self.shared.budget().allow((self.peer, addr), now);
        if !budget || self.conn.probe_path(addr).is_err() {
            return false;
        }
        self.probing.push((addr, now));
        true
    }

    /// The client takes the path the window picked, if it is still on the relay.
    fn switch(&mut self) {
        if let Some((_, addr, _)) = self.pick.take() {
            if self.client && self.on_relay() {
                let _ = self.conn.switch_path(addr);
            }
        }
    }
}

async fn at(deadline: Option<Instant>) {
    match deadline {
        Some(t) => sleep_until(t.into()).await,
        None => pending().await,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    use std::net::UdpSocket as StdUdpSocket;

    use rawayan::EndpointConfig;
    use tokio::time::{sleep, timeout};

    use crate::id::SecretKey;
    use crate::tls::{self, Allow};
    use crate::{Endpoint, Router};

    const LIMIT: Duration = Duration::from_secs(10);
    const ALPN: &[u8] = b"punch-test";

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn filter_refuses_each_forbidden_class() {
        let locals = [
            IpAddr::from([192, 168, 1, 10]),
            "fd00:1:2:3::5".parse().unwrap(),
        ];
        for bad in [
            "0.0.0.0:5000",
            "[::]:5000",
            "127.0.0.1:5000",
            "[::1]:5000",
            "224.0.0.1:5000",
            "[ff02::1]:5000",
            "255.255.255.255:5000",
            "169.254.1.1:5000",
            "[fe80::1]:5000",
            "[::ffff:203.0.113.7]:5000",
            "[fd72:6177:6179::7]:5000",
            "203.0.113.7:1023",
            "10.0.0.1:5000",
            "172.16.0.1:5000",
            "192.168.2.1:5000",
            "100.64.0.1:5000",
            "[fc00::1]:5000",
            "[fd00:1:2:4::1]:5000",
        ] {
            assert!(!allowed(sa(bad), &locals, false), "{bad}");
        }
        for good in [
            "203.0.113.7:1024",
            "[2001:db8::1]:5000",
            "192.168.1.200:5000",
            "[fd00:1:2:3::9]:5000",
            "100.63.255.255:5000",
            "100.128.0.1:5000",
        ] {
            assert!(allowed(sa(good), &locals, false), "{good}");
        }
        // Without a local address in its prefix, every private address is refused.
        assert!(!allowed(sa("192.168.1.200:5000"), &[], false));
        assert!(allowed(sa("127.0.0.1:5000"), &[], true));
        // A local IP in the virtual /64 lets the private rule pass, so only
        // the virtual-prefix check refuses the first address.
        let virtual_local = ["fd72:6177:6179::1".parse().unwrap()];
        assert!(!allowed(
            sa("[fd72:6177:6179::7]:5000"),
            &virtual_local,
            false
        ));
        assert!(allowed(
            sa("[fd72:6177:6179:0:1::7]:5000"),
            &virtual_local,
            false
        ));
    }

    #[tokio::test]
    async fn relay_addresses_pass_on_443_and_from_1024() {
        let locals = [IpAddr::from([192, 168, 1, 10])];
        for (addr, want) in [
            ("203.0.113.7:22", false),
            ("203.0.113.7:80", false),
            ("203.0.113.7:443", true),
            ("203.0.113.7:1024", true),
            ("203.0.113.7:8443", true),
            ("192.168.1.200:443", true),
            ("192.168.1.200:22", false),
            ("127.0.0.1:443", false),
            ("[::1]:443", false),
            ("192.168.2.1:443", false),
            ("10.0.0.1:443", false),
            ("169.254.169.254:443", false),
            ("[::ffff:127.0.0.1]:443", false),
            ("[fd72:6177:6179::7]:443", false),
        ] {
            assert_eq!(relay_allowed(sa(addr), &locals, false), want, "{addr}");
        }
        // NAT64, 6to4 and site-local, on a host in 192.168.1.0/24 and fec0:1:2:3::/64.
        let locals = [locals[0], "fec0:1:2:3::5".parse().unwrap()];
        for (addr, want) in [
            ("[64:ff9b::10.0.0.5]:443", false),
            ("[64:ff9b:1::10.0.0.5]:443", false),
            ("[64:ff9b::127.0.0.1]:443", false),
            ("[64:ff9b::169.254.169.254]:443", false),
            ("[64:ff9b::203.0.113.7]:443", true),
            ("[64:ff9b::192.168.1.200]:443", true),
            ("[2002:a00:5::1]:443", false),
            ("[2002:7f00:1::1]:443", false),
            ("[2002:a9fe:a9fe::1]:443", false),
            ("[2002:cb00:7107::1]:443", true),
            ("[2002:c0a8:1c8::1]:443", true),
            ("[fec0:1:2:3::9]:443", true),
            ("[fec0:1:2:4::1]:443", false),
        ] {
            assert_eq!(relay_allowed(sa(addr), &locals, false), want, "{addr}");
        }
        assert!(relay_allowed(sa("[2002:7f00:1::1]:443"), &[], true));
        let raw = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let looked_up = ["127.0.0.1:443", "203.0.113.7:22", "203.0.113.7:443"].map(sa);
        let got = shared(&raw, false).relay_addrs(looked_up.into_iter());
        assert_eq!(got, [sa("203.0.113.7:443")]);
    }

    fn node(i: u16) -> NodeId {
        let mut seed = [9; 32];
        seed[..2].copy_from_slice(&i.to_be_bytes());
        SecretKey::from_bytes(&seed).node_id()
    }

    #[test]
    fn two_failures_back_off_doubling_up_to_30_min() {
        let t0 = Instant::now();
        let mut b = Budget::new(t0);
        let a = (node(1), sa("203.0.113.7:5000"));
        let at = |s: u64| t0 + Duration::from_secs(s);
        b.failed(a, t0);
        // One failure is not enough to back off.
        assert!(b.allow(a, t0));
        b.failed(a, at(1));
        assert!(!b.allow(a, at(60)));
        assert!(b.allow(a, at(61)));
        b.failed(a, at(61));
        assert!(!b.allow(a, at(180)));
        assert!(b.allow(a, at(181)));
        for _ in 0..20 {
            b.failed(a, at(181));
        }
        assert!(!b.allow(a, at(181 + 1799)));
        assert!(b.allow(a, at(181 + 1800)));
        // A response clears the entry.
        b.failed(a, at(2000));
        b.answered(a);
        assert!(b.allow(a, at(2000)));
        // The table keeps the newest 1024 entries.
        for port in 0..2000u16 {
            let addr = SocketAddr::new([198, 51, 100, 1].into(), port);
            b.failed((node(1), addr), at(3000));
        }
        assert_eq!(b.backoff.len(), MAX_TRACKED);
        assert_eq!(
            b.backoff.front().map(|e| e.named.1.port()),
            Some(2000 - 1024)
        );
    }

    #[test]
    fn a_peers_failures_and_paths_change_nothing_for_another_peer() {
        let t0 = Instant::now();
        let mut b = Budget::new(t0);
        let addr = sa("203.0.113.7:5000");
        let (p, q) = ((node(1), addr), (node(2), addr));
        b.failed(p, t0);
        b.failed(p, t0);
        assert!(!b.allow(p, t0));
        assert!(b.allow(q, t0));
        // The address answers `q`. `p` stays backed off.
        b.answered(q);
        assert!(!b.allow(p, t0));
        // Only `q` skips the limiter. Everyone else shares the /24 bucket.
        let t1 = t0 + Duration::from_secs(2000);
        let other = |i| (node(i), addr);
        assert_eq!((10..60).filter(|&i| b.allow(other(i), t1)).count(), 4);
        assert!((0..20).all(|_| b.allow(q, t1)));
    }

    #[test]
    fn budget_is_4_per_second_per_prefix_until_it_answers() {
        let t0 = Instant::now();
        let mut b = Budget::new(t0);
        // A new peer each time: the bucket is shared by all of them.
        let host = |i: u8| {
            let addr = SocketAddr::new([203, 0, 113, i].into(), 5000);
            (node(i.into()), addr)
        };
        assert_eq!((1..=50).filter(|&i| b.allow(host(i), t0)).count(), 4);
        // Another /24 has its own bucket; two prefixes may share one, so try eight.
        assert!((100..108).any(|c| {
            let addr = SocketAddr::new([198, 51, c, 1].into(), 5000);
            b.allow((node(1), addr), t0)
        }));
        // The bucket refills one probe per 250 ms.
        let ms = |n| t0 + Duration::from_millis(n);
        assert!(!b.allow(host(60), ms(200)));
        assert!(b.allow(host(61), ms(260)));
        assert!(!b.allow(host(62), ms(260)));
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!((1..=50).filter(|&i| b.allow(host(i), t1)).count(), 4);
        // An address that answered is no longer limited; its neighbours still are.
        b.answered(host(9));
        assert!((0..20).all(|_| b.allow(host(9), t1)));
        assert!(!b.allow(host(10), t1));
    }

    #[test]
    fn rounds_wait_30_s_between_changes() {
        let t0 = Instant::now();
        let mut r = Rounds::default();
        let (a, b) = (vec![sa("203.0.113.7:5000")], vec![sa("203.0.113.8:5000")]);
        assert_eq!(r.next(&[], t0), None);
        assert_eq!(r.next(&a, t0), Some(1));
        assert_eq!(r.next(&a, t0 + Duration::from_secs(100)), None);
        assert_eq!(r.next(&b, t0 + Duration::from_secs(29)), None);
        assert_eq!(r.next(&b, t0 + ROUND_GAP), Some(2));
    }

    /// A P2P server on loopback that keeps each connection open, and a plain
    /// `rawayan` client endpoint that can send any candidates it likes.
    async fn server_and_raw_client() -> (Endpoint, Router, rawayan::Endpoint) {
        let server = Endpoint::builder()
            .secret_key(SecretKey::from_bytes(&[2; 32]))
            .bind_addr(sa("127.0.0.1:0"))
            .allow(Allow::Any)
            .bind()
            .await
            .unwrap();
        let router = Router::builder(server.clone())
            .accept(ALPN, |conn: crate::Connection| async move {
                conn.closed().await;
                Ok::<(), ()>(())
            })
            .spawn()
            .unwrap();
        let mut config = EndpointConfig::new([7; 32]);
        config.transport = Arc::new(tls::transport_config());
        let raw = rawayan::Endpoint::new(StdUdpSocket::bind("127.0.0.1:0").unwrap(), config, None)
            .unwrap();
        (server, router, raw)
    }

    async fn dial(raw: &rawayan::Endpoint, server: &Endpoint) -> rawayan::Connection {
        let key = SecretKey::from_bytes(&[1; 32]);
        let tls = tls::client_config(&key, server.node_id(), vec![ALPN.to_vec()]).unwrap();
        let to = server.local_addr().unwrap();
        let conn = timeout(LIMIT, raw.connect(tls, to, tls::SERVER_NAME).unwrap())
            .await
            .unwrap()
            .unwrap();
        timeout(LIMIT, conn.confirmed()).await.unwrap().unwrap();
        conn
    }

    #[tokio::test]
    async fn peer_reflexive_loopback_is_filtered_and_a_round_holds_8() {
        let (server, _router, raw) = server_and_raw_client().await;
        let conn = dial(&raw, &server).await;
        let now = Instant::now();
        let strict = shared(&raw, false);
        // Direct addresses from a discovery record go through the same filter.
        assert!(!strict.dialable(sa("127.0.0.1:5000")));
        assert!(strict.dialable(sa("203.0.113.7:5000")));
        let mut agent = Agent::new(conn.clone(), node(1), strict, true);
        agent.on_event(PathEvent::PeerReflexive(sa("127.0.0.9:40000")), now);
        agent.on_event(PathEvent::PeerReflexive(sa("[::1]:40000")), now);
        assert!(agent.probing.is_empty());

        // The same events with loopback allowed are probed, 8 at most per round.
        let lax = shared(&raw, true);
        let mut agent = Agent::new(conn, node(1), lax, true);
        for port in 40000..40010 {
            let a = SocketAddr::new([127, 0, 0, 9].into(), port);
            agent.shared.budget().answered((node(1), a));
            agent.on_event(PathEvent::PeerReflexive(a), now);
        }
        assert_eq!(agent.probing.len(), MAX_CANDIDATES);
    }

    /// A STUN server that answers every Binding with `mapped`, or never answers.
    async fn stun_server(mapped: Option<SocketAddr>) -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                let tid = (buf.get(8..20).filter(|_| len >= 20))
                    .and_then(|t| <[u8; 12]>::try_from(t).ok());
                if let (Some(tid), Some(mapped)) = (tid, mapped) {
                    let reply = crate::wire::stun::encode_reply(&tid, mapped);
                    let _ = socket.send_to(&reply, from).await;
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn stun_each_keeps_live_answers_in_order_and_skips_a_dead_server() {
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let relays =
            crate::relay_client::Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let home = format!("{}@127.0.0.1:1", SecretKey::from_bytes(&[2; 32]).node_id());
        let relay = relays.connect(&home.parse().unwrap());
        let a: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let b: SocketAddr = "203.0.113.9:41000".parse().unwrap();
        let servers = [
            stun_server(Some(a)).await,
            stun_server(None).await,
            stun_server(Some(b)).await,
        ];
        let start = Instant::now();
        let got = stun_each(&relay, &servers, Duration::from_millis(500)).await;
        assert_eq!(got, [a, b]);
        // The dead server alone would take three 1 s tries.
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
    }

    fn shared(raw: &rawayan::Endpoint, loopback: bool) -> Arc<PunchShared> {
        Arc::new(PunchShared::new(
            &Handle::current(),
            None,
            raw.overlay(),
            loopback,
            Vec::new(),
        ))
    }

    #[tokio::test]
    async fn fifty_connections_naming_one_prefix_stay_within_its_probe_budget() {
        let (server, _router, raw) = server_and_raw_client().await;
        // Eight victims in one /24, so the backoff of one address does not end the demand.
        let mut targets = Vec::new();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        for _ in 0..8 {
            let victim = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            targets.push(victim.local_addr().unwrap());
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while victim.recv_from(&mut buf).await.is_ok() && tx.send(()).is_ok() {}
            });
        }
        let mut conns = Vec::new();
        for _ in 0..50 {
            conns.push(dial(&raw, &server).await);
        }
        // One CANDIDATES round every 50 ms keeps the demand up for 2.5 s.
        let start = Instant::now();
        for c in &conns {
            c.set_local_candidates(1, &targets).unwrap();
            sleep(Duration::from_millis(50)).await;
        }
        let span = start.elapsed();
        // The last probes send their final try 2 s after they start.
        sleep(Duration::from_secs(3)).await;
        let mut seen = 0u128;
        while rx.try_recv().is_ok() {
            seen += 1;
        }
        // 4 probes of 5 challenges each, plus 4 more per second; 500 ms covers delivery jitter.
        let most = 5 * (4 + 4 * (span.as_millis() + 500) / 1000);
        assert!(seen <= most, "{seen} challenges in {span:?}, budget {most}");
        // More than one burst arrived, so the refill was exercised.
        assert!(seen > 20, "only {seen} challenges");
        drop(conns);
        sleep(Duration::from_millis(10)).await;
    }

    // Not on macOS: its loopback has only 127.0.0.1, so the other /24s cannot be bound.
    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn a_peer_gets_one_probe_round_per_30_s() {
        let (server, _router, raw) = server_and_raw_client().await;
        let conn = dial(&raw, &server).await;
        // 40 sockets in distinct /24s, so only the round gate holds the probes to 8.
        let sockets: Vec<StdUdpSocket> = (1..=40u8)
            .map(|n| {
                let s = StdUdpSocket::bind((Ipv4Addr::new(127, 0, n, 1), 0)).unwrap();
                s.set_nonblocking(true).unwrap();
                s
            })
            .collect();
        let addrs: Vec<SocketAddr> = sockets.iter().map(|s| s.local_addr().unwrap()).collect();
        for (round, list) in (1u64..).zip(addrs.chunks(8)) {
            conn.set_local_candidates(round, list).unwrap();
            sleep(Duration::from_millis(100)).await;
        }
        sleep(Duration::from_secs(1)).await;
        let mut buf = [0u8; 2048];
        let probed = sockets.iter().filter(|s| s.recv(&mut buf).is_ok()).count();
        assert!(
            (1..=MAX_CANDIDATES).contains(&probed),
            "{probed} addresses probed"
        );
    }

    #[tokio::test]
    async fn two_failures_reported_to_agents_stop_that_peers_next_probe() {
        let (server, _router, raw) = server_and_raw_client().await;
        let silent = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        silent.set_nonblocking(true).unwrap();
        let target = silent.local_addr().unwrap();
        let shared = shared(&raw, true);
        let mut agents = Vec::new();
        // Three connections of one peer and one of another.
        for peer in [1, 1, 1, 2] {
            let conn = dial(&raw, &server).await;
            agents.push(Agent::new(conn, node(peer), Arc::clone(&shared), true));
        }
        for agent in &mut agents[..2] {
            agent.on_event(PathEvent::PeerReflexive(target), Instant::now());
            assert_eq!(agent.probing.len(), 1);
        }
        // Each probe fails 3 s after it starts; the agents get the core's events.
        for agent in &mut agents[..2] {
            loop {
                let ev = timeout(LIMIT, agent.conn.path_event())
                    .await
                    .unwrap()
                    .unwrap();
                agent.on_event(ev, Instant::now());
                if ev == PathEvent::Failed(target) {
                    break;
                }
            }
        }
        let mut buf = [0u8; 2048];
        while silent.recv(&mut buf).is_ok() {}
        agents[2].on_event(PathEvent::PeerReflexive(target), Instant::now());
        assert!(
            agents[2].probing.is_empty(),
            "a backed-off address was probed"
        );
        sleep(Duration::from_millis(500)).await;
        assert!(silent.recv(&mut buf).is_err());
        // The other peer's probe of the same address still goes out.
        agents[3].on_event(PathEvent::PeerReflexive(target), Instant::now());
        assert_eq!(agents[3].probing.len(), 1);
    }
}
