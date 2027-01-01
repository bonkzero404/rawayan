//! Relay counters: Prometheus text on `--metrics`, else a log line every 60 s (SPEC §12.11).

use std::fmt::Write as _;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::Shared;

/// The relay's counters, atomics that every task writes.
#[derive(Default)]
pub(crate) struct Metrics {
    pub(crate) reflector_replies: AtomicU64,
    /// Wrong length, magic, epoch or tag.
    pub(crate) reflector_dropped_invalid: AtomicU64,
    pub(crate) reflector_dropped_rate: AtomicU64,
    pub(crate) dns_replies: AtomicU64,
    /// Queries `wire::dns::answer_query` drops without a reply.
    pub(crate) dns_dropped_invalid: AtomicU64,
    pub(crate) dns_dropped_rate: AtomicU64,
    /// Authenticated sessions now.
    pub(crate) sessions: AtomicU64,
    pub(crate) refused_conns: AtomicU64,
    pub(crate) refused_pre_auth: AtomicU64,
    pub(crate) refused_handshakes: AtomicU64,
    /// Failed or timed out TLS handshakes.
    pub(crate) tls_failed: AtomicU64,
    pub(crate) auth_failed_timeout: AtomicU64,
    /// A refused upgrade request or WebSocket frame, or a frame other than Auth.
    pub(crate) auth_failed_frame: AtomicU64,
    pub(crate) auth_failed_rate: AtomicU64,
    pub(crate) auth_failed_key: AtomicU64,
    pub(crate) auth_failed_signature: AtomicU64,
    /// A second Auth for a NodeId within 10 s, or the session limit reached.
    pub(crate) auth_failed_busy: AtomicU64,
    pub(crate) frames_forwarded: AtomicU64,
    pub(crate) bytes_forwarded: AtomicU64,
    pub(crate) dropped_rate: AtomicU64,
    pub(crate) dropped_queue: AtomicU64,
    pub(crate) dropped_no_session: AtomicU64,
    /// Bytes waiting in every session's queue; the server caps it.
    pub(crate) queued_bytes: Arc<AtomicU64>,
    pub(crate) records_published: AtomicU64,
}

/// Every counter as `(name, labels, value)`.
fn samples(shared: &Shared) -> Vec<(&'static str, &'static str, u64)> {
    let m = &shared.metrics;
    let (pre_auth, handshakes) = shared.conns.in_progress();
    let records = shared.records.as_ref().map_or(0, |r| r.stored());
    let records = u64::try_from(records).unwrap_or(u64::MAX);
    let load = |a: &AtomicU64| a.load(Relaxed);
    vec![
        ("sessions", "", load(&m.sessions)),
        ("sessions_pre_auth", "", pre_auth),
        ("tls_handshakes", "", handshakes),
        ("conns_refused", "reason=\"conns\"", load(&m.refused_conns)),
        (
            "conns_refused",
            "reason=\"pre_auth\"",
            load(&m.refused_pre_auth),
        ),
        (
            "conns_refused",
            "reason=\"handshakes\"",
            load(&m.refused_handshakes),
        ),
        ("handshakes_evicted", "", shared.conns.evicted()),
        ("tls_failed", "", load(&m.tls_failed)),
        (
            "auth_failed",
            "reason=\"timeout\"",
            load(&m.auth_failed_timeout),
        ),
        (
            "auth_failed",
            "reason=\"frame\"",
            load(&m.auth_failed_frame),
        ),
        ("auth_failed", "reason=\"rate\"", load(&m.auth_failed_rate)),
        ("auth_failed", "reason=\"key\"", load(&m.auth_failed_key)),
        (
            "auth_failed",
            "reason=\"signature\"",
            load(&m.auth_failed_signature),
        ),
        ("auth_failed", "reason=\"busy\"", load(&m.auth_failed_busy)),
        ("frames_forwarded", "", load(&m.frames_forwarded)),
        ("bytes_forwarded", "", load(&m.bytes_forwarded)),
        ("frames_dropped", "reason=\"rate\"", load(&m.dropped_rate)),
        ("frames_dropped", "reason=\"queue\"", load(&m.dropped_queue)),
        (
            "frames_dropped",
            "reason=\"no_session\"",
            load(&m.dropped_no_session),
        ),
        ("queued_bytes", "", load(&m.queued_bytes)),
        ("reflector_replies", "", load(&m.reflector_replies)),
        (
            "reflector_dropped",
            "reason=\"invalid\"",
            load(&m.reflector_dropped_invalid),
        ),
        (
            "reflector_dropped",
            "reason=\"rate\"",
            load(&m.reflector_dropped_rate),
        ),
        ("dns_replies", "", load(&m.dns_replies)),
        (
            "dns_dropped",
            "reason=\"invalid\"",
            load(&m.dns_dropped_invalid),
        ),
        ("dns_dropped", "reason=\"rate\"", load(&m.dns_dropped_rate)),
        ("records_published", "", load(&m.records_published)),
        ("records_stored", "", records),
    ]
}

/// The Prometheus text exposition of every counter.
pub(crate) fn prometheus(shared: &Shared) -> String {
    let mut out = String::new();
    for (name, labels, value) in samples(shared) {
        let _ = match labels {
            "" => writeln!(out, "rawayan_relay_{name} {value}"),
            l => writeln!(out, "rawayan_relay_{name}{{{l}}} {value}"),
        };
    }
    out
}

/// The same counters on one line.
fn log_line(shared: &Shared) -> String {
    let mut out = String::from("rawayan-relay: metrics");
    for (name, labels, value) in samples(shared) {
        let reason = labels
            .strip_prefix("reason=\"")
            .and_then(|l| l.strip_suffix('"'));
        let _ = match reason {
            Some(r) => write!(out, " {name}.{r}={value}"),
            None => write!(out, " {name}={value}"),
        };
    }
    out
}

/// Serves `GET /metrics` on `--metrics`, or logs the counters every 60 s.
pub(crate) async fn serve(shared: &Arc<Shared>) -> io::Result<()> {
    let Some(addr) = shared.config.metrics else {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.tick().await;
        loop {
            tick.tick().await;
            eprintln!("{}", log_line(shared));
        }
    };
    let listener = TcpListener::bind(addr).await?;
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        // One scrape at a time, each within 2 s, so a stalled client holds nothing else.
        // Known limit: with --metrics-public, clients that stall in turn can starve real scrapes; serve scrapes concurrently under a cap if a public endpoint is ever needed.
        let _ = tokio::time::timeout(Duration::from_secs(2), answer(stream, shared)).await;
    }
}

async fn answer(mut stream: TcpStream, shared: &Shared) -> io::Result<()> {
    let mut buf = [0u8; 1024];
    let mut filled = 0;
    while !buf
        .get(..filled)
        .unwrap_or_default()
        .windows(4)
        .any(|w| w == b"\r\n\r\n")
    {
        let Some(free) = buf.get_mut(filled..).filter(|f| !f.is_empty()) else {
            break;
        };
        match stream.read(free).await? {
            0 => break,
            n => filled += n,
        }
    }
    let response = if buf.starts_with(b"GET /metrics ") {
        let body = prometheus(shared);
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    } else {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
    };
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::Config;

    #[tokio::test]
    async fn scrape_and_log_line() {
        let args = "--key k --listen 127.0.0.1:0 --metrics 127.0.0.1:0".split_whitespace();
        let shared = Arc::new(Shared::new(Config::parse(args.map(String::from)).unwrap()));
        shared.metrics.sessions.store(3, Relaxed);
        shared.metrics.dropped_queue.store(5, Relaxed);
        let text = prometheus(&shared);
        assert!(text.contains("rawayan_relay_sessions 3\n"), "{text}");
        assert!(text.contains("rawayan_relay_frames_dropped{reason=\"queue\"} 5\n"));
        assert!(log_line(&shared).contains(" frames_dropped.queue=5 "));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::clone(&shared);
        tokio::spawn(async move {
            loop {
                let (s, _) = listener.accept().await.unwrap();
                answer(s, &server).await.unwrap();
            }
        });
        for (path, want) in [("/metrics", "200 OK"), ("/other", "404")] {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut out = String::new();
            c.read_to_string(&mut out).await.unwrap();
            assert!(out.starts_with(&format!("HTTP/1.1 {want}")), "{out}");
            assert_eq!(out.contains("rawayan_relay_sessions 3"), path == "/metrics");
        }
    }
}
