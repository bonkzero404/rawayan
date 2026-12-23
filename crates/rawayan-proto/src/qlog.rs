//! qlog output for one connection: JSON-SEQ records in the shape of
//! draft-ietf-quic-qlog-main-schema 0.3 and its QUIC event definitions, as
//! qvis and the quic-interop-runner read them. Built with the `qlog` feature.
//!
//! Known limit: packet events carry header, number and length but no frame list, and only the events
//! below exist; add frames when a trace needs them to explain a failure.

use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::conn::ConnectionError;
use crate::frame::PacketKind;

/// Called for each new connection with whether it is the server's side and its
/// original Destination CID; returns where that connection writes its qlog, or
/// `None` for no log. Writes go straight to the writer, so wrap files in a
/// `BufWriter`. Write errors are ignored. A debugging aid: it runs for every
/// connection, before address validation too, and logs every datagram, so a
/// peer decides how much gets written.
pub type QlogFactory = Arc<dyn Fn(bool, &[u8]) -> Option<Box<dyn Write + Send>> + Send + Sync>;

pub(crate) struct Qlog {
    out: Box<dyn Write + Send>,
    start: Instant,
    /// Time of the newest event, for events raised without a clock.
    last: Instant,
}

impl Qlog {
    pub(crate) fn new(
        mut out: Box<dyn Write + Send>,
        server: bool,
        odcid: &[u8],
        now: Instant,
    ) -> Self {
        let side = if server { "server" } else { "client" };
        let _ = write!(
            out,
            "\x1e{{\"qlog_version\":\"0.3\",\"qlog_format\":\"JSON-SEQ\",\"title\":\"rawayan\",\
             \"trace\":{{\"vantage_point\":{{\"type\":\"{side}\"}},\"common_fields\":{{\
             \"time_format\":\"relative\",\"reference_time\":0,\"ODCID\":\""
        );
        for b in odcid {
            let _ = write!(out, "{b:02x}");
        }
        let _ = out.write_all(b"\"}}}\n");
        Self {
            out,
            start: now,
            last: now,
        }
    }

    fn event(&mut self, now: Instant, name: &str, data: std::fmt::Arguments<'_>) {
        self.last = self.last.max(now);
        let ms = self
            .last
            .saturating_duration_since(self.start)
            .as_secs_f64()
            * 1e3;
        let _ = writeln!(
            self.out,
            "\x1e{{\"time\":{ms:.3},\"name\":\"{name}\",\"data\":{{{data}}}}}"
        );
    }

    pub(crate) fn packet(
        &mut self,
        now: Instant,
        sent: bool,
        kind: PacketKind,
        pn: u64,
        len: usize,
    ) {
        let name = if sent {
            "transport:packet_sent"
        } else {
            "transport:packet_received"
        };
        let kind = packet_type(kind);
        self.event(
            now,
            name,
            format_args!(
                "\"header\":{{\"packet_type\":\"{kind}\",\"packet_number\":{pn}}},\"raw\":{{\"length\":{len}}}"
            ),
        );
    }

    pub(crate) fn dropped(&mut self, now: Instant, len: usize, trigger: &str) {
        self.event(
            now,
            "transport:packet_dropped",
            format_args!("\"raw\":{{\"length\":{len}}},\"trigger\":\"{trigger}\""),
        );
    }

    pub(crate) fn lost(&mut self, now: Instant, kind: PacketKind, pn: u64) {
        let kind = packet_type(kind);
        self.event(
            now,
            "recovery:packet_lost",
            format_args!("\"header\":{{\"packet_type\":\"{kind}\",\"packet_number\":{pn}}}"),
        );
    }

    pub(crate) fn metrics(
        &mut self,
        now: Instant,
        cwnd: u64,
        in_flight: u64,
        smoothed: Duration,
        latest: Duration,
    ) {
        let ms = |d: Duration| d.as_secs_f64() * 1e3;
        self.event(
            now,
            "recovery:metrics_updated",
            format_args!(
                "\"congestion_window\":{cwnd},\"bytes_in_flight\":{in_flight},\
                 \"smoothed_rtt\":{:.3},\"latest_rtt\":{:.3}",
                ms(smoothed),
                ms(latest)
            ),
        );
    }

    pub(crate) fn closed(&mut self, e: &ConnectionError) {
        let (owner, field, code, reason) = match e {
            ConnectionError::PeerTransportClose { code, reason, .. } => (
                "remote",
                "connection_code",
                code.0,
                String::from_utf8_lossy(reason),
            ),
            ConnectionError::PeerApplicationClose { code, reason } => (
                "remote",
                "application_code",
                *code,
                String::from_utf8_lossy(reason),
            ),
            ConnectionError::Local(t) => (
                "local",
                "connection_code",
                t.code.0,
                t.reason.as_str().into(),
            ),
            ConnectionError::LocallyClosed => ("local", "application_code", 0, "".into()),
            ConnectionError::TimedOut => ("local", "connection_code", 0, "idle_timeout".into()),
            ConnectionError::Reset => ("remote", "connection_code", 0, "stateless_reset".into()),
            ConnectionError::VersionMismatch => {
                ("local", "connection_code", 0, "version_mismatch".into())
            }
        };
        let last = self.last;
        self.event(
            last,
            "connectivity:connection_closed",
            format_args!(
                "\"owner\":\"{owner}\",\"{field}\":{code},\"reason\":\"{}\"",
                Escaped(&reason)
            ),
        );
        let _ = self.out.flush();
    }
}

fn packet_type(kind: PacketKind) -> &'static str {
    match kind {
        PacketKind::Initial => "initial",
        PacketKind::ZeroRtt => "0RTT",
        PacketKind::Handshake => "handshake",
        PacketKind::OneRtt => "1RTT",
    }
}

/// A string as the inside of a JSON string literal; reason phrases come from the peer.
struct Escaped<'a>(&'a str);

impl std::fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for c in self.0.chars() {
            match c {
                '"' => f.write_str("\\\"")?,
                '\\' => f.write_str("\\\\")?,
                c if c < ' ' => write!(f, "\\u{:04x}", u32::from(c))?,
                c => std::fmt::Write::write_char(f, c)?,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn records_are_json_seq_and_reasons_are_escaped() {
        let out = Shared::default();
        let now = Instant::now();
        let mut q = Qlog::new(Box::new(out.clone()), true, &[0xab, 1], now);
        q.packet(
            now + Duration::from_millis(2),
            true,
            PacketKind::OneRtt,
            7,
            1200,
        );
        q.closed(&ConnectionError::PeerApplicationClose {
            code: 3,
            reason: b"a\"b\\c\n".to_vec(),
        });
        let text = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        let records: Vec<&str> = text.split('\x1e').skip(1).collect();
        assert_eq!(records.len(), 3);
        assert!(records.iter().all(|r| r.ends_with("}\n")));
        assert!(
            records[0].contains("\"type\":\"server\"") && records[0].contains("\"ODCID\":\"ab01\"")
        );
        assert!(records[1].contains("\"time\":2.000,\"name\":\"transport:packet_sent\""));
        assert!(records[1].contains("\"packet_type\":\"1RTT\",\"packet_number\":7"));
        assert!(records[2].contains(r#""reason":"a\"b\\c\u000a""#));
    }
}
