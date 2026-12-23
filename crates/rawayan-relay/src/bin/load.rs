//! Relay load generator (SPEC §15). Opens `--nodes` real TLS, WebSocket
//! and Auth sessions at `--rate` per second, holds them with pings while
//! `--senders` nodes send datagrams to a neighbour, reconnects every node
//! over `--storm` seconds, and prints a report. Exits 1 when a pass rule fails.
#![forbid(unsafe_code)]

#[path = "../../tests/client/mod.rs"]
mod client;

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicI64, AtomicU64};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use client::Client;
use rawayan_p2p::id::{NodeId, SecretKey};
use rawayan_p2p::wire::relay::Frame;
use rawayan_p2p::wire::ws;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior, sleep, sleep_until, timeout};

const USAGE: &str = "usage: load --relay <id>@<ip:port> [--metrics <ip:port>] [--nodes 10000]
            [--rate 500] [--senders 100] [--datagram-rate 100] [--datagram-size 1200]
            [--hold 600] [--storm 60] [--settle 30] [--ping 30]   (durations in seconds)";

const RAMP: u8 = 0;
const HOLD: u8 = 1;
const STORM: u8 = 2;
const DONE: u8 = 3;

const ATTEMPTS: u32 = 20;
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
/// The p99 forward delay the hold must stay under.
const P99_LIMIT: Duration = Duration::from_millis(50);

struct Config {
    relay: NodeId,
    addr: SocketAddr,
    metrics: Option<SocketAddr>,
    nodes: usize,
    rate: u64,
    senders: usize,
    datagram_rate: u64,
    datagram_size: usize,
    hold: Duration,
    storm: Duration,
    settle: Duration,
    ping: Duration,
}

impl Config {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut relay = None;
        let mut metrics = None;
        let mut n = [10_000, 500, 100, 100, 1200, 600, 60, 30, 30];
        let names = [
            "--nodes",
            "--rate",
            "--senders",
            "--datagram-rate",
            "--datagram-size",
            "--hold",
            "--storm",
            "--settle",
            "--ping",
        ];
        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
            let bad = || format!("{flag}: bad value {value}");
            match flag.as_str() {
                "--relay" => {
                    let (id, addr) = value.split_once('@').ok_or_else(bad)?;
                    let id: NodeId = id.parse().map_err(|_| bad())?;
                    let addr: SocketAddr = addr.parse().map_err(|_| bad())?;
                    relay = Some((id, addr));
                }
                "--metrics" => metrics = Some(value.parse().map_err(|_| bad())?),
                _ => {
                    let slot = names
                        .iter()
                        .position(|&name| name == flag)
                        .and_then(|i| n.get_mut(i))
                        .ok_or_else(|| format!("unknown flag {flag}"))?;
                    *slot = value.parse().map_err(|_| bad())?;
                }
            }
        }
        let [
            nodes,
            rate,
            senders,
            datagram_rate,
            datagram_size,
            hold,
            storm,
            settle,
            ping,
        ] = n;
        let size = |v: u64| usize::try_from(v).map_err(|_| "value too large".to_string());
        let (nodes, senders, datagram_size) = (size(nodes)?, size(senders)?, size(datagram_size)?);
        if nodes < 2 || senders > nodes / 2 || rate == 0 || datagram_rate == 0 || ping == 0 {
            return Err("want --nodes >= 2, --senders <= nodes/2, non-zero rates".into());
        }
        // Past 1000/s the send period drops under the 1 ms timer step, and to 0 at 1e9.
        if datagram_rate > 1000 {
            return Err("--datagram-rate: want at most 1000".into());
        }
        if !(8..=rawayan_p2p::wire::relay::MAX_DATAGRAM).contains(&datagram_size) {
            return Err("--datagram-size: want 8 to 1472".into());
        }
        let (relay, addr) = relay.ok_or("--relay is required")?;
        Ok(Self {
            relay,
            addr,
            metrics,
            nodes,
            rate,
            senders,
            datagram_rate,
            datagram_size,
            hold: Duration::from_secs(hold),
            storm: Duration::from_secs(storm),
            settle: Duration::from_secs(settle),
            ping: Duration::from_secs(ping),
        })
    }
}

/// Counts in 100 µs buckets up to 10 s; longer samples land in the last one.
struct Hist {
    buckets: Box<[AtomicU64]>,
    max_us: AtomicU64,
}

const BUCKET_US: u64 = 100;
const BUCKETS: usize = 100_000;

impl Hist {
    fn new() -> Self {
        Self {
            buckets: (0..BUCKETS).map(|_| AtomicU64::new(0)).collect(),
            max_us: AtomicU64::new(0),
        }
    }

    fn record(&self, d: Duration) {
        let us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        let i = usize::try_from(us / BUCKET_US).map_or(BUCKETS - 1, |i| i.min(BUCKETS - 1));
        if let Some(b) = self.buckets.get(i) {
            b.fetch_add(1, Relaxed);
        }
        self.max_us.fetch_max(us, Relaxed);
    }

    fn count(&self) -> u64 {
        self.buckets.iter().map(|b| b.load(Relaxed)).sum()
    }

    /// The upper edge of the bucket holding quantile `q`, `None` when empty.
    fn quantile(&self, q: f64) -> Option<Duration> {
        let total = self.count();
        if total == 0 {
            return None;
        }
        let rank = ((total as f64 * q).ceil() as u64).clamp(1, total);
        let mut seen = 0;
        for (i, b) in self.buckets.iter().enumerate() {
            seen += b.load(Relaxed);
            if seen >= rank {
                return Some(Duration::from_micros((i as u64 + 1) * BUCKET_US));
            }
        }
        None
    }

    fn summary(&self) -> String {
        let ms = |q| self.quantile(q).map_or(f64::NAN, |d| d.as_secs_f64() * 1e3);
        let max = self.max_us.load(Relaxed) as f64 / 1e3;
        format!(
            "n={} p50={:.1}ms p99={:.1}ms p999={:.1}ms max={max:.1}ms",
            self.count(),
            ms(0.5),
            ms(0.99),
            ms(0.999)
        )
    }
}

#[derive(Default)]
struct Counters {
    authed: AtomicU64,
    failed: AtomicU64,
    retries: AtomicU64,
    connected: AtomicI64,
    disconnects: AtomicU64,
    reconnected: AtomicU64,
    reconnect_failed: AtomicU64,
    sent: AtomicU64,
    received: AtomicU64,
    peer_gone: AtomicU64,
    /// Microseconds from the start to the last first-time Auth.
    last_auth_us: AtomicU64,
}

struct Ctx {
    config: Config,
    keys: Vec<SecretKey>,
    ids: Vec<[u8; 32]>,
    t0: Instant,
    phase: watch::Sender<u8>,
    storm_start: OnceLock<Instant>,
    c: Counters,
    /// Session setup time, connect to Ready, retries included.
    setup: Hist,
    /// Forward delay per phase: ramp, hold, storm and settle.
    delay: [Hist; 3],
}

impl Ctx {
    fn us_since_start(&self) -> u64 {
        u64::try_from(self.t0.elapsed().as_micros()).unwrap_or(u64::MAX)
    }
}

/// One session for node `i`, retried with a growing pause.
async fn connect(ctx: &Ctx, i: usize) -> Option<Client> {
    let key = ctx.keys.get(i)?;
    let begin = Instant::now();
    for attempt in 0..ATTEMPTS {
        let session = timeout(ATTEMPT_TIMEOUT, async {
            let tcp = TcpStream::connect(ctx.config.addr).await?;
            // As the real relay client does; with Nagle the delay measures delayed ACKs.
            tcp.set_nodelay(true)?;
            Client::connect_over(tcp, ctx.config.relay, key).await
        })
        .await;
        if let Ok(Ok(c)) = session {
            ctx.setup.record(begin.elapsed());
            ctx.c.connected.fetch_add(1, Relaxed);
            return Some(c);
        }
        ctx.c.retries.fetch_add(1, Relaxed);
        // Spread the retries so refused nodes do not come back in one burst.
        let jitter = (i % 97) as u64;
        sleep(Duration::from_millis(100 * u64::from(attempt + 1) + jitter)).await;
    }
    None
}

/// Node 0, stride, 2 * stride and so on, stopping after `--senders` of them.
fn is_sender(cfg: &Config, i: usize) -> bool {
    let stride = cfg.nodes / cfg.senders.max(1);
    i.is_multiple_of(stride) && i / stride < cfg.senders
}

async fn node(ctx: Arc<Ctx>, i: usize) {
    let cfg = &ctx.config;
    let start = ctx.t0 + Duration::from_secs_f64(i as f64 / cfg.rate as f64);
    sleep_until(start).await;
    let Some(mut c) = connect(&ctx, i).await else {
        ctx.c.failed.fetch_add(1, Relaxed);
        return;
    };
    ctx.c.authed.fetch_add(1, Relaxed);
    ctx.c.last_auth_us.fetch_max(ctx.us_since_start(), Relaxed);

    let sender = is_sender(cfg, i);
    let dst = ctx
        .ids
        .get((i + 1) % cfg.nodes)
        .copied()
        .unwrap_or_default();
    let mut datagram = vec![0u8; cfg.datagram_size];
    let mut data = tokio::time::interval(
        Duration::from_secs(1) / u32::try_from(cfg.datagram_rate).unwrap_or(u32::MAX),
    );
    data.set_missed_tick_behavior(MissedTickBehavior::Skip);
    // Each node pings at its own offset so the pings do not arrive together.
    let offset = cfg.ping.mul_f64((i % 1000) as f64 / 1000.0);
    let mut ping = tokio::time::interval_at(Instant::now() + offset, cfg.ping);
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut phase = ctx.phase.subscribe();
    let storm_offset = cfg.storm.mul_f64(i as f64 / cfg.nodes as f64);
    let mut reconnected = false;
    loop {
        let now_phase = *phase.borrow_and_update();
        if now_phase == DONE {
            break;
        }
        let reconnect_at = ctx
            .storm_start
            .get()
            .filter(|_| !reconnected)
            .map(|&t| t + storm_offset);
        let wait_reconnect = async {
            match reconnect_at {
                Some(t) => sleep_until(t).await,
                None => std::future::pending().await,
            }
        };
        let lost = tokio::select! {
            frame = c.frame() => match frame {
                Ok((ws::Opcode::Binary, msg)) => {
                    match Frame::decode(&msg) {
                        Ok(Frame::Recv { datagram, .. }) => {
                            ctx.c.received.fetch_add(1, Relaxed);
                            let stamp = datagram.first_chunk::<8>().map_or(0, |b| u64::from_be_bytes(*b));
                            let delay = ctx.us_since_start().saturating_sub(stamp);
                            let slot = usize::from(now_phase.min(STORM));
                            if let Some(h) = ctx.delay.get(slot) {
                                h.record(Duration::from_micros(delay));
                            }
                        }
                        Ok(Frame::PeerGone { .. }) => {
                            ctx.c.peer_gone.fetch_add(1, Relaxed);
                        }
                        _ => {}
                    }
                    false
                }
                Ok((ws::Opcode::Ping, payload)) => c.send_ws(ws::Opcode::Pong, &payload).await.is_err(),
                Ok((ws::Opcode::Pong, _)) => false,
                Ok((ws::Opcode::Close, _)) | Err(_) => true,
            },
            _ = data.tick(), if sender => {
                if let Some(head) = datagram.first_chunk_mut::<8>() {
                    *head = ctx.us_since_start().to_be_bytes();
                }
                let sent = c.send(&Frame::Send { dst, datagram: &datagram }).await;
                ctx.c.sent.fetch_add(1, Relaxed);
                sent.is_err()
            }
            _ = ping.tick() => c.send_ws(ws::Opcode::Ping, &[]).await.is_err(),
            () = wait_reconnect => {
                reconnected = true;
                drop(c);
                ctx.c.connected.fetch_sub(1, Relaxed);
                let Some(next) = connect(&ctx, i).await else {
                    ctx.c.reconnect_failed.fetch_add(1, Relaxed);
                    return;
                };
                c = next;
                ctx.c.reconnected.fetch_add(1, Relaxed);
                false
            }
            _ = phase.changed() => false,
        };
        if lost {
            ctx.c.disconnects.fetch_add(1, Relaxed);
            ctx.c.connected.fetch_sub(1, Relaxed);
            let Some(next) = connect(&ctx, i).await else {
                ctx.c.failed.fetch_add(1, Relaxed);
                return;
            };
            c = next;
        }
    }
    ctx.c.connected.fetch_sub(1, Relaxed);
}

/// The relay's Prometheus text, if `--metrics` is set and answers.
async fn scrape(addr: Option<SocketAddr>) -> Option<String> {
    let mut s = timeout(Duration::from_secs(5), TcpStream::connect(addr?))
        .await
        .ok()?
        .ok()?;
    s.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").await.ok()?;
    let mut out = String::new();
    timeout(Duration::from_secs(5), s.read_to_string(&mut out))
        .await
        .ok()?
        .ok()?;
    out.split_once("\r\n\r\n").map(|(_, body)| body.to_owned())
}

async fn report_relay(ctx: &Ctx, label: &str) {
    if let Some(body) = scrape(ctx.config.metrics).await {
        for line in body.lines() {
            println!("relay.{label} {line}");
        }
    }
}

fn status(ctx: &Ctx) -> String {
    let c = &ctx.c;
    format!(
        "t={:.0}s authed={} connected={} failed={} retries={} disconnects={} reconnected={} sent={} received={} peer_gone={}",
        ctx.t0.elapsed().as_secs_f64(),
        c.authed.load(Relaxed),
        c.connected.load(Relaxed),
        c.failed.load(Relaxed),
        c.retries.load(Relaxed),
        c.disconnects.load(Relaxed),
        c.reconnected.load(Relaxed),
        c.sent.load(Relaxed),
        c.received.load(Relaxed),
        c.peer_gone.load(Relaxed),
    )
}

/// Sleeps for `d`, printing a status line every 30 s.
async fn wait_logging(ctx: &Ctx, d: Duration) {
    let end = Instant::now() + d;
    while Instant::now() < end {
        sleep_until(end.min(Instant::now() + Duration::from_secs(30))).await;
        eprintln!("load: {}", status(ctx));
    }
}

async fn run(config: Config) -> bool {
    let keys: Vec<SecretKey> = (0..config.nodes).map(|_| SecretKey::generate()).collect();
    let ids = keys.iter().map(|k| *k.node_id().as_bytes()).collect();
    let nodes = config.nodes as u64;
    let ctx = Arc::new(Ctx {
        config,
        keys,
        ids,
        t0: Instant::now(),
        phase: watch::channel(RAMP).0,
        storm_start: OnceLock::new(),
        c: Counters::default(),
        setup: Hist::new(),
        delay: [Hist::new(), Hist::new(), Hist::new()],
    });
    let tasks: Vec<_> = (0..ctx.config.nodes)
        .map(|i| tokio::spawn(node(Arc::clone(&ctx), i)))
        .collect();

    // Ramp: until every node has authenticated or given up.
    while ctx.c.authed.load(Relaxed) + ctx.c.failed.load(Relaxed) < nodes {
        sleep(Duration::from_secs(1)).await;
        if ctx.t0.elapsed().as_secs().is_multiple_of(10) {
            eprintln!("load: {}", status(&ctx));
        }
    }
    let ramp = Duration::from_micros(ctx.c.last_auth_us.load(Relaxed));
    let authed = ctx.c.authed.load(Relaxed);
    println!(
        "ramp: authed={authed}/{nodes} in {:.1}s ({:.0}/s, target {}/s) retries={} setup {}",
        ramp.as_secs_f64(),
        authed as f64 / ramp.as_secs_f64().max(1e-3),
        ctx.config.rate,
        ctx.c.retries.load(Relaxed),
        ctx.setup.summary()
    );
    report_relay(&ctx, "ramp").await;

    ctx.phase.send_replace(HOLD);
    wait_logging(&ctx, ctx.config.hold).await;
    println!("hold: {}", status(&ctx));
    println!(
        "hold: delay {}",
        ctx.delay.get(1).map_or_else(String::new, Hist::summary)
    );
    report_relay(&ctx, "hold").await;

    let storm_start = Instant::now();
    let _ = ctx.storm_start.set(storm_start);
    let retries_before_storm = ctx.c.retries.load(Relaxed);
    ctx.phase.send_replace(STORM);
    let storm_deadline = storm_start + ctx.config.storm + Duration::from_secs(120);
    while ctx.c.reconnected.load(Relaxed)
        + ctx.c.reconnect_failed.load(Relaxed)
        + ctx.c.failed.load(Relaxed)
        < nodes
        && Instant::now() < storm_deadline
    {
        sleep(Duration::from_secs(1)).await;
    }
    let reconnected = ctx.c.reconnected.load(Relaxed);
    println!(
        "storm: reconnected={reconnected}/{nodes} in {:.1}s (window {}s) failed={} retries={}",
        storm_start.elapsed().as_secs_f64(),
        ctx.config.storm.as_secs(),
        ctx.c.reconnect_failed.load(Relaxed),
        ctx.c.retries.load(Relaxed) - retries_before_storm,
    );
    wait_logging(&ctx, ctx.config.settle).await;
    report_relay(&ctx, "end").await;
    ctx.phase.send_replace(DONE);
    for task in tasks {
        let _ = timeout(Duration::from_secs(10), task).await;
    }

    let c = &ctx.c;
    let hold_p99 = ctx.delay.get(1).and_then(|h| h.quantile(0.99));
    println!("end: {}", status(&ctx));
    println!(
        "delay.ramp {}",
        ctx.delay.first().map_or_else(String::new, Hist::summary)
    );
    println!(
        "delay.hold {}",
        ctx.delay.get(1).map_or_else(String::new, Hist::summary)
    );
    println!(
        "delay.storm {}",
        ctx.delay.get(2).map_or_else(String::new, Hist::summary)
    );
    println!("setup {}", ctx.setup.summary());
    let checks = [
        (
            "all authenticated",
            authed == nodes && c.failed.load(Relaxed) == 0,
        ),
        (
            "all reconnected",
            reconnected == nodes && c.reconnect_failed.load(Relaxed) == 0,
        ),
        ("no disconnects", c.disconnects.load(Relaxed) == 0),
        (
            "hold p99 under 50 ms",
            hold_p99.is_some_and(|d| d < P99_LIMIT),
        ),
    ];
    let mut pass = true;
    for (name, ok) in checks {
        println!("check: {name}: {}", if ok { "PASS" } else { "FAIL" });
        pass &= ok;
    }
    pass
}

fn main() -> ExitCode {
    let config = match Config::parse(std::env::args().skip(1)) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("load: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("load: {e}");
            return ExitCode::FAILURE;
        }
    };
    if runtime.block_on(run(config)) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantiles() {
        let h = Hist::new();
        assert_eq!(h.quantile(0.99), None);
        for ms in 1..=100 {
            h.record(Duration::from_millis(ms));
        }
        h.record(Duration::from_secs(60));
        assert_eq!(h.count(), 101);
        assert_eq!(h.quantile(0.5), Some(Duration::from_micros(51_100)));
        assert_eq!(h.quantile(0.99), Some(Duration::from_micros(100_100)));
        // Past 10 s everything shares the last bucket; max keeps the real value.
        assert_eq!(h.quantile(1.0), Some(Duration::from_secs(10)));
        assert_eq!(h.max_us.load(Relaxed), 60_000_000);
    }

    #[test]
    fn config() {
        let parse = |s: &str| Config::parse(s.split_whitespace().map(String::from));
        let id = SecretKey::generate().node_id();
        let c = parse(&format!("--relay {id}@10.0.0.2:4443 --nodes 200 --hold 5"));
        let c = c.map_err(|e| e.to_string());
        assert!(matches!(
            c,
            Ok(Config {
                nodes: 200,
                senders: 100,
                ..
            })
        ));
        assert!(parse("--nodes 10").is_err());
        assert!(parse(&format!("--relay {id}@10.0.0.2:4443 --senders 9000")).is_err());
        assert!(parse(&format!("--relay {id}@10.0.0.2:4443 --datagram-size 4")).is_err());
        assert!(parse(&format!("--relay {id}:4443")).is_err());
        // Over 1000/s the send period rounds toward 0, and tokio's interval panics on 0.
        let rate = |r: &str| parse(&format!("--relay {id}@10.0.0.2:4443 --datagram-rate {r}"));
        assert!(rate("1000").is_ok());
        assert!(rate("1001").is_err());
        assert!(rate("2000000000").is_err());
    }

    #[test]
    fn sender_count() {
        let id = SecretKey::generate().node_id();
        for (nodes, senders) in [(10_000, 100), (1000, 7), (10_000, 3), (10, 5), (10, 0)] {
            let args = format!("--relay {id}@10.0.0.2:4443 --nodes {nodes} --senders {senders}");
            let Ok(c) = Config::parse(args.split_whitespace().map(String::from)) else {
                panic!("--nodes {nodes} --senders {senders} did not parse");
            };
            let n = (0..nodes).filter(|&i| is_sender(&c, i)).count();
            assert_eq!(n, senders, "--nodes {nodes} --senders {senders}");
        }
    }
}
