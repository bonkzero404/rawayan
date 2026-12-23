//! Congestion controllers (RFC 9002 §7, RFC 9438, draft-ietf-ccwg-bbr) behind one trait, so the
//! connection never needs to know which one runs.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::recovery::RttEstimator;

mod bbr;

pub use bbr::Bbr;

/// The congestion controller a connection uses.
#[derive(Clone, Default)]
pub enum Algorithm {
    /// NewReno (RFC 9002 §7).
    NewReno,
    /// CUBIC (RFC 9438).
    #[default]
    Cubic,
    /// BBRv3 (draft-ietf-ccwg-bbr-07): paces at a measured bottleneck rate, so random loss costs
    /// it far less throughput than CUBIC.
    Bbr,
    /// An application's own controller, built afresh for the first path and for every migration
    /// that resets path state.
    Custom(Arc<dyn ControllerFactory>),
}

impl Algorithm {
    pub(crate) fn build(&self, max_datagram: u64) -> Box<dyn Controller> {
        match self {
            Self::NewReno => Box::new(NewReno::new(max_datagram)),
            Self::Cubic => Box::new(Cubic::new(max_datagram)),
            Self::Bbr => Box::new(Bbr::new(max_datagram)),
            Self::Custom(f) => f.build(max_datagram),
        }
    }
}

impl fmt::Debug for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NewReno => "NewReno",
            Self::Cubic => "Cubic",
            Self::Bbr => "Bbr",
            Self::Custom(_) => "Custom",
        })
    }
}

/// Custom factories compare equal only to themselves.
impl PartialEq for Algorithm {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::NewReno, Self::NewReno)
            | (Self::Cubic, Self::Cubic)
            | (Self::Bbr, Self::Bbr) => true,
            (Self::Custom(a), Self::Custom(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// Builds the controller for a new path; `max_datagram` is its starting datagram size.
pub trait ControllerFactory: Send + Sync {
    /// A controller for a new path.
    fn build(&self, max_datagram: u64) -> Box<dyn Controller>;
}

/// What the connection reports to its congestion controller. The connection keeps
/// `bytes_in_flight` equal to what it sent and has not yet seen acknowledged, lost or discarded,
/// and sends nothing new while `available()` is below one full datagram, apart from probes. A
/// window that stays below one datagram therefore stalls the connection.
pub trait Controller: Send {
    /// A packet of `bytes` left.
    fn on_sent(&mut self, bytes: u64);

    /// `app_limited`: sending last stopped for want of data, not for the window or the pacer (RFC 9002 §7.8).
    fn on_acked(
        &mut self,
        bytes: u64,
        sent: Instant,
        now: Instant,
        rtt: &RttEstimator,
        app_limited: bool,
    );

    /// `largest_lost_sent` is when the newest lost packet left.
    fn on_lost(&mut self, bytes: u64, largest_lost_sent: Instant, now: Instant, persistent: bool);

    /// ECN CE marks; `sent` is the newest marked packet's send time, so one round trip cuts once.
    fn on_congestion_event(&mut self, sent: Instant, now: Instant);

    /// Bytes that leave flight without an ACK or a loss: discarded keys, lost MTU probes.
    fn on_discarded(&mut self, bytes: u64);

    /// RFC 9002 §7.2: the initial and minimum windows follow the datagram size.
    fn set_max_datagram(&mut self, max_datagram: u64);

    /// Congestion window in bytes.
    fn window(&self) -> u64;

    /// Bytes sent and not yet acknowledged, lost or discarded.
    fn bytes_in_flight(&self) -> u64;

    /// Room left in the window.
    fn available(&self) -> u64 {
        self.window().saturating_sub(self.bytes_in_flight())
    }

    /// The delivery rate measured over one ACK, after that ACK's `on_acked` calls.
    fn on_rate_sample(&mut self, _sample: &RateSample, _now: Instant) {}

    /// One packet declared lost, before the `on_lost` call that sums up the loss event.
    fn on_packet_lost(&mut self, _packet: &LostPacket, _now: Instant) {}

    /// Whether this controller reads `on_rate_sample` and `on_packet_lost`; `false` spares the connection the per-packet delivery-rate bookkeeping.
    fn uses_rate_samples(&self) -> bool {
        true
    }

    /// Bytes per second to pace at; `None` paces at 1.25 x window / smoothed RTT (RFC 9002 §7.7).
    fn pacing_rate(&self) -> Option<u64> {
        None
    }

    /// The state machine's state, for tests that drive a whole connection.
    #[cfg(test)]
    fn state_name(&self) -> Option<String> {
        None
    }

    /// BBR's long-term inflight bound, `None` while unset.
    #[cfg(test)]
    fn inflight_longterm(&self) -> Option<u64> {
        None
    }
}

/// What one ACK says about the path's delivery rate (draft-ietf-ccwg-bbr-07 §4.1), measured
/// from the newest packet it acknowledged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RateSample {
    /// Bytes per second; 0 when the interval was empty or shorter than the minimum RTT.
    pub delivery_rate: u64,
    /// Bytes delivered over the sampling interval.
    pub delivered: u64,
    /// Length of the sampling interval.
    pub interval: Duration,
    /// Bytes this ACK newly acknowledged.
    pub newly_acked: u64,
    /// The path's delivered count when the newest acknowledged packet left.
    pub prior_delivered: u64,
    /// The path's delivered count after this ACK.
    pub total_delivered: u64,
    /// The newest acknowledged packet left during an application-limited phase.
    pub is_app_limited: bool,
    /// Bytes in flight just after the newest acknowledged packet left, itself included.
    pub tx_in_flight: u64,
    /// Bytes declared lost between that packet leaving and this ACK.
    pub lost: u64,
    /// RTT of the newest acknowledged packet.
    pub rtt: Duration,
}

/// One lost packet and the path state it left in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LostPacket {
    /// Packet size in bytes.
    pub size: u64,
    /// Bytes in flight just after it left, itself included.
    pub tx_in_flight: u64,
    /// Bytes declared lost since it left, itself included.
    pub lost: u64,
    /// It left during an application-limited phase.
    pub is_app_limited: bool,
    /// The path's delivered count now.
    pub delivered: u64,
}

/// The path's delivery counters when a packet left (draft-ietf-ccwg-bbr-07 §4.1.2.2).
#[derive(Debug, Clone, Copy)]
pub(crate) struct SentRate {
    delivered: u64,
    delivered_time: Instant,
    first_send_time: Instant,
    lost: u64,
    tx_in_flight: u64,
    app_limited: bool,
}

/// The newest packet an ACK acknowledged so far, with the state it left in.
#[derive(Debug, Clone, Copy)]
struct Newest {
    pn: u64,
    sent: Instant,
    rate: SentRate,
    ack_elapsed: Duration,
}

/// The delivery rate sampler of draft-ietf-ccwg-bbr-07 §4.1, one per path.
#[derive(Debug, Default)]
pub(crate) struct DeliveryRate {
    pub(crate) delivered: u64,
    delivered_time: Option<Instant>,
    first_send_time: Option<Instant>,
    pub(crate) lost: u64,
    /// The delivered count that ends the application-limited phase; 0 outside one.
    app_limited: u64,
    newest: Option<Newest>,
    newly_acked: u64,
}

impl DeliveryRate {
    /// A packet of `size` bytes left at `now`, leaving `in_flight` bytes in flight.
    pub(crate) fn on_sent(&mut self, now: Instant, in_flight: u64, size: u64) -> SentRate {
        if in_flight <= size {
            self.first_send_time = Some(now);
            self.delivered_time = Some(now);
        }
        SentRate {
            delivered: self.delivered,
            delivered_time: self.delivered_time.unwrap_or(now),
            first_send_time: self.first_send_time.unwrap_or(now),
            lost: self.lost,
            tx_in_flight: in_flight,
            app_limited: self.app_limited != 0,
        }
    }

    /// Back on a saved path: its sampler missed the ACKs and losses while away, so its times are stale.
    pub(crate) fn restart(&mut self) {
        self.delivered_time = None;
        self.first_send_time = None;
    }

    pub(crate) fn mark_app_limited(&mut self, in_flight: u64) {
        self.app_limited = self.delivered.saturating_add(in_flight).max(1);
    }

    /// Packet `pn` of `size` bytes, sent at `sent`, was newly acknowledged at `now`.
    pub(crate) fn on_acked(
        &mut self,
        pn: u64,
        sent: Instant,
        rate: &SentRate,
        size: u64,
        now: Instant,
    ) {
        self.delivered = self.delivered.saturating_add(size);
        self.delivered_time = Some(now);
        self.newly_acked = self.newly_acked.saturating_add(size);
        let newest = match (&self.newest, self.first_send_time) {
            (None, _) | (_, None) => true,
            (Some(n), Some(first)) => sent > first || (sent == first && pn > n.pn),
        };
        if newest {
            self.newest = Some(Newest {
                pn,
                sent,
                rate: *rate,
                ack_elapsed: now.saturating_duration_since(rate.delivered_time),
            });
            self.first_send_time = Some(sent);
        }
    }

    pub(crate) fn on_lost(&mut self, rate: &SentRate, size: u64) -> LostPacket {
        self.lost = self.lost.saturating_add(size);
        LostPacket {
            size,
            tx_in_flight: rate.tx_in_flight,
            lost: self.lost.saturating_sub(rate.lost),
            is_app_limited: rate.app_limited,
            delivered: self.delivered,
        }
    }

    /// Ends the ACK: its sample, or `None` if it acknowledged nothing on this path.
    pub(crate) fn sample(&mut self, now: Instant, min_rtt: Duration) -> Option<RateSample> {
        if self.app_limited != 0 && self.delivered > self.app_limited {
            self.app_limited = 0;
        }
        let newly_acked = std::mem::take(&mut self.newly_acked);
        let n = self.newest.take()?;
        let send_elapsed = n.sent.saturating_duration_since(n.rate.first_send_time);
        let interval = send_elapsed.max(n.ack_elapsed);
        let delivered = self.delivered.saturating_sub(n.rate.delivered);
        // A shorter interval means the ACK was compressed: the rate would be too high.
        let delivery_rate = if interval < min_rtt || interval.is_zero() {
            0
        } else {
            per_second(delivered, interval)
        };
        Some(RateSample {
            delivery_rate,
            delivered,
            interval,
            newly_acked,
            prior_delivered: n.rate.delivered,
            total_delivered: self.delivered,
            is_app_limited: n.rate.app_limited,
            tx_in_flight: n.rate.tx_in_flight,
            lost: self.lost.saturating_sub(n.rate.lost),
            rtt: now.saturating_duration_since(n.sent),
        })
    }
}

/// `bytes` over `d`, in bytes per second; `d` must not be zero.
fn per_second(bytes: u64, d: Duration) -> u64 {
    let rate = u128::from(bytes).saturating_mul(1_000_000_000) / d.as_nanos().max(1);
    u64::try_from(rate).unwrap_or(u64::MAX)
}

/// NewReno (RFC 9002 §7, Appendix B).
#[derive(Debug, Clone)]
pub struct NewReno {
    max_datagram: u64,
    window: u64,
    ssthresh: u64,
    recovery_start: Option<Instant>,
    bytes_in_flight: u64,
}

fn initial_window(max_datagram: u64) -> u64 {
    (10 * max_datagram).min(14720.max(2 * max_datagram))
}

impl NewReno {
    /// `max_datagram` sets the initial and minimum windows (RFC 9002 §7.2).
    pub fn new(max_datagram: u64) -> Self {
        Self {
            max_datagram,
            window: initial_window(max_datagram),
            ssthresh: u64::MAX,
            recovery_start: None,
            bytes_in_flight: 0,
        }
    }

    fn min_window(&self) -> u64 {
        2 * self.max_datagram
    }

    /// Packets sent before the current recovery period began neither grow nor cut the window.
    fn in_recovery(&self, sent: Instant) -> bool {
        self.recovery_start.is_some_and(|r| sent <= r)
    }
}

impl Controller for NewReno {
    fn uses_rate_samples(&self) -> bool {
        false
    }

    fn on_sent(&mut self, bytes: u64) {
        self.bytes_in_flight += bytes;
    }

    fn on_acked(
        &mut self,
        bytes: u64,
        sent: Instant,
        _now: Instant,
        _rtt: &RttEstimator,
        app_limited: bool,
    ) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        // RFC 9002 §7.8: a window the sender did not fill is not evidence it can grow.
        if self.in_recovery(sent) || app_limited {
            return;
        }
        if self.window < self.ssthresh {
            self.window += bytes;
        } else {
            self.window += self.max_datagram * bytes / self.window;
        }
    }

    fn on_lost(&mut self, bytes: u64, largest_lost_sent: Instant, now: Instant, persistent: bool) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        self.on_congestion_event(largest_lost_sent, now);
        if persistent {
            self.window = self.min_window();
            self.recovery_start = None;
        }
    }

    fn on_congestion_event(&mut self, sent: Instant, now: Instant) {
        if self.in_recovery(sent) {
            return;
        }
        self.recovery_start = Some(now);
        self.ssthresh = (self.window / 2).max(self.min_window());
        self.window = self.ssthresh;
    }

    fn on_discarded(&mut self, bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
    }

    fn set_max_datagram(&mut self, max_datagram: u64) {
        if self.window == initial_window(self.max_datagram) {
            self.window = initial_window(max_datagram);
        }
        self.max_datagram = max_datagram;
        self.window = self.window.max(self.min_window());
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }
}

/// RFC 9438 §5.1: C, in segments per second cubed.
const CUBIC_C: f64 = 0.4;
/// RFC 9438 §4.6: the share of the window kept after a congestion event.
const BETA: f64 = 0.7;
/// RFC 9438 §4.3: the additive increase that gives Reno's average rate with a 0.7 decrease.
const ALPHA: f64 = 3.0 * (1.0 - BETA) / (1.0 + BETA);

/// One congestion avoidance stage (RFC 9438 §4.2).
#[derive(Debug, Clone, Copy)]
struct Epoch {
    start: Instant,
    /// Seconds after `start` at which the curve is back at W_max.
    k: f64,
    /// W_est in bytes: the window Reno would have reached by now (§4.3).
    reno: f64,
    /// Growth below one byte, kept for the next ACK.
    carry: f64,
}

/// CUBIC (RFC 9438). Slow start, recovery periods and bytes in flight work as in NewReno.
#[derive(Debug, Clone)]
pub struct Cubic {
    base: NewReno,
    /// W_max in bytes; `None` until the next stage starts, which then begins at its plateau (§4.8).
    w_max: Option<u64>,
    /// The window just before the last reduction (cwnd_prior).
    prior: u64,
    epoch: Option<Epoch>,
}

impl Cubic {
    /// `max_datagram` sets the initial and minimum windows (RFC 9002 §7.2).
    pub fn new(max_datagram: u64) -> Self {
        Self {
            base: NewReno::new(max_datagram),
            w_max: None,
            prior: 0,
            epoch: None,
        }
    }

    /// W_cubic(t) in bytes (§4.2), `t` in seconds since the stage began.
    fn w_cubic(&self, k: f64, t: f64) -> f64 {
        let w_max = self.w_max.unwrap_or(self.base.window) as f64;
        CUBIC_C * (t - k).powi(3) * self.base.max_datagram as f64 + w_max
    }
}

impl Controller for Cubic {
    fn uses_rate_samples(&self) -> bool {
        false
    }

    fn on_sent(&mut self, bytes: u64) {
        // RFC 9438 §5.8: idle time must not count toward t, so sending after idle starts a new stage.
        if self.base.bytes_in_flight == 0 {
            self.epoch = None;
        }
        self.base.on_sent(bytes);
    }

    fn on_acked(
        &mut self,
        bytes: u64,
        sent: Instant,
        now: Instant,
        rtt: &RttEstimator,
        app_limited: bool,
    ) {
        let b = &mut self.base;
        b.bytes_in_flight = b.bytes_in_flight.saturating_sub(bytes);
        if b.in_recovery(sent) {
            return;
        }
        if app_limited {
            // RFC 9438 §5.8: an unused window does not grow, and the time spent unused does not count toward t.
            self.epoch = None;
            return;
        }
        if b.window < b.ssthresh {
            b.window = b.window.saturating_add(bytes);
            return;
        }
        let (mds, cwnd, acked) = (b.max_datagram as f64, b.window as f64, bytes as f64);
        let w_max = *self.w_max.get_or_insert(b.window) as f64;
        let e = *self.epoch.get_or_insert_with(|| Epoch {
            start: now,
            k: ((w_max - cwnd) / mds / CUBIC_C).cbrt(),
            reno: cwnd,
            carry: 0.0,
        });
        let t = now.saturating_duration_since(e.start).as_secs_f64();
        let alpha = if e.reno >= self.prior as f64 {
            1.0
        } else {
            ALPHA
        };
        let reno = e.reno + alpha * mds * acked / cwnd;
        let mut carry = e.carry;
        let window = if self.w_cubic(e.k, t) < reno {
            // Reno-friendly region (§4.3): never slower than Reno.
            (reno as u64).max(self.base.window)
        } else {
            // Concave and convex regions (§4.4, §4.5): close part of the gap to the curve one RTT ahead.
            let ahead = self.w_cubic(e.k, t + rtt.smoothed().as_secs_f64());
            let target = ahead.max(cwnd).min(1.5 * cwnd);
            let grow = (target - cwnd) * acked / cwnd + carry;
            carry = grow.fract();
            self.base.window.saturating_add(grow as u64)
        };
        self.base.window = window;
        self.epoch = Some(Epoch { reno, carry, ..e });
    }

    fn on_lost(&mut self, bytes: u64, largest_lost_sent: Instant, now: Instant, persistent: bool) {
        let b = &mut self.base;
        b.bytes_in_flight = b.bytes_in_flight.saturating_sub(bytes);
        self.on_congestion_event(largest_lost_sent, now);
        if persistent {
            // RFC 9438 §4.8: like a TCP timeout; the next stage starts at its plateau (K = 0).
            self.base.window = self.base.min_window();
            self.base.recovery_start = None;
            self.w_max = None;
            self.epoch = None;
        }
    }

    fn on_congestion_event(&mut self, sent: Instant, now: Instant) {
        let b = &mut self.base;
        if b.in_recovery(sent) {
            return;
        }
        b.recovery_start = Some(now);
        let cwnd = b.window;
        // Fast convergence (§4.7): a flow that peaked below its last W_max leaves room for newer flows.
        self.w_max = Some(match self.w_max {
            Some(w) if cwnd < w => (cwnd as f64 * (1.0 + BETA) / 2.0) as u64,
            _ => cwnd,
        });
        self.prior = cwnd;
        b.ssthresh = ((cwnd as f64 * BETA) as u64).max(b.min_window());
        b.window = b.ssthresh;
        self.epoch = None;
    }

    fn on_discarded(&mut self, bytes: u64) {
        self.base.on_discarded(bytes);
    }

    fn set_max_datagram(&mut self, max_datagram: u64) {
        self.base.set_max_datagram(max_datagram);
        // K is in segments of the old size; a new stage recomputes it.
        self.epoch = None;
    }

    fn window(&self) -> u64 {
        self.base.window
    }

    fn bytes_in_flight(&self) -> u64 {
        self.base.bytes_in_flight
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn rtt(d: Duration) -> RttEstimator {
        let mut r = RttEstimator::default();
        r.update(d, Duration::ZERO);
        r
    }

    /// Acknowledges one `mds`-sized packet sent at `now`.
    fn ack(cc: &mut dyn Controller, mds: u64, now: Instant, rtt: &RttEstimator) {
        cc.on_sent(mds);
        cc.on_acked(mds, now, now, rtt, false);
    }

    #[test]
    fn a_restarted_sampler_dates_new_packets_afresh() {
        let t0 = Instant::now();
        let mut dr = DeliveryRate::default();
        dr.on_sent(t0, 1000, 1000);
        dr.on_sent(t0, 2000, 1000);
        dr.restart();
        // Bytes are still in flight, yet the stale times from before are gone.
        let t1 = t0 + ms(500);
        let r = dr.on_sent(t1, 3000, 1000);
        assert_eq!((r.delivered_time, r.first_send_time), (t1, t1));
    }

    #[test]
    fn delivery_rate_from_one_ack_for_a_flight() {
        let t0 = Instant::now();
        let mut dr = DeliveryRate::default();
        let sent: Vec<_> = (1..=10).map(|i| dr.on_sent(t0, 1000 * i, 1000)).collect();
        let t1 = t0 + ms(100);
        for (pn, r) in sent.iter().enumerate() {
            dr.on_acked(pn as u64, t0, r, 1000, t1);
        }
        let rs = dr.sample(t1, ms(50)).unwrap();
        assert_eq!(rs.delivered, 10_000);
        assert_eq!(rs.interval, ms(100));
        assert_eq!(rs.delivery_rate, 100_000);
        assert_eq!(rs.newly_acked, 10_000);
        assert_eq!((rs.prior_delivered, rs.total_delivered), (0, 10_000));
        assert_eq!(rs.tx_in_flight, 10_000, "the newest packet's");
        assert_eq!(rs.rtt, ms(100));
        assert!(!rs.is_app_limited);
        assert!(dr.sample(t1, ms(50)).is_none(), "each ACK starts afresh");
    }

    #[test]
    fn delivery_rate_uses_the_longer_of_send_and_ack_intervals() {
        let t0 = Instant::now();
        let mut dr = DeliveryRate::default();
        let p0 = dr.on_sent(t0, 1000, 1000);
        dr.on_sent(t0, 2000, 1000);
        dr.on_acked(0, t0, &p0, 1000, t0 + ms(20));
        dr.sample(t0 + ms(20), Duration::ZERO).unwrap();
        // With packet 1 still in flight, five more spread over 100 ms; their ACK comes 5 ms after the last.
        let later: Vec<_> = (0..5)
            .map(|i| {
                let at = t0 + ms(20 + 25 * i);
                (at, dr.on_sent(at, 1000 * (i + 2), 1000))
            })
            .collect();
        let t1 = t0 + ms(125);
        for (pn, (sent, r)) in later.iter().enumerate() {
            dr.on_acked(pn as u64 + 2, *sent, r, 1000, t1);
        }
        let rs = dr.sample(t1, Duration::ZERO).unwrap();
        // Send interval: 120 ms since packet 0 left; ACK interval: 105 ms since its ACK.
        assert_eq!(rs.interval, ms(120));
        assert_eq!(rs.delivered, 5000);
        assert_eq!(rs.delivery_rate, 41_666);
        assert_eq!(rs.prior_delivered, 1000);
        assert_eq!(rs.rtt, ms(5));
    }

    #[test]
    fn delivery_rate_needs_an_interval_of_at_least_min_rtt() {
        let t0 = Instant::now();
        let mut dr = DeliveryRate::default();
        let r = dr.on_sent(t0, 1000, 1000);
        dr.on_acked(0, t0, &r, 1000, t0 + ms(10));
        let rs = dr.sample(t0 + ms(10), ms(20)).unwrap();
        assert_eq!((rs.delivery_rate, rs.delivered), (0, 1000));
    }

    #[test]
    fn delivery_rate_marks_app_limited_until_the_bubble_is_delivered() {
        let t0 = Instant::now();
        let mut dr = DeliveryRate::default();
        let a = dr.on_sent(t0, 1000, 1000);
        dr.mark_app_limited(1000);
        let b = dr.on_sent(t0, 2000, 1000);
        assert!(!a.app_limited && b.app_limited);
        dr.on_acked(0, t0, &a, 1000, t0 + ms(20));
        let rs = dr.sample(t0 + ms(20), Duration::ZERO).unwrap();
        assert!(!rs.is_app_limited);
        // Delivered is 1000, the mark is 1000: still in the bubble.
        assert!(dr.on_sent(t0 + ms(20), 2000, 1000).app_limited);
        dr.on_acked(1, t0, &b, 1000, t0 + ms(21));
        let rs = dr.sample(t0 + ms(21), Duration::ZERO).unwrap();
        assert!(rs.is_app_limited);
        assert!(!dr.on_sent(t0 + ms(21), 2000, 1000).app_limited);
    }

    #[test]
    fn delivery_rate_counts_losses_since_the_packet_left() {
        let t0 = Instant::now();
        let mut dr = DeliveryRate::default();
        let a = dr.on_sent(t0, 1000, 1000);
        let lost = dr.on_lost(&a, 1000);
        assert_eq!(
            (lost.lost, lost.tx_in_flight, lost.size),
            (1000, 1000, 1000)
        );
        let b = dr.on_sent(t0 + ms(1), 1000, 1000);
        let c = dr.on_sent(t0 + ms(2), 2000, 1000);
        let lost = dr.on_lost(&b, 1000);
        assert_eq!(lost.lost, 1000, "a was lost before b left");
        dr.on_acked(2, t0 + ms(2), &c, 1000, t0 + ms(30));
        let rs = dr.sample(t0 + ms(30), Duration::ZERO).unwrap();
        assert_eq!((rs.lost, rs.tx_in_flight), (1000, 2000));
    }

    #[test]
    fn delivery_rate_survives_extreme_inputs() {
        let t0 = Instant::now();
        let mut dr = DeliveryRate::default();
        let r = dr.on_sent(t0, u64::MAX, u64::MAX);
        dr.mark_app_limited(u64::MAX);
        dr.on_acked(u64::MAX, t0, &r, u64::MAX, t0);
        dr.on_acked(0, t0, &r, u64::MAX, t0 + Duration::from_secs(1 << 40));
        dr.on_lost(&r, u64::MAX);
        let rs = dr.sample(t0, Duration::ZERO).unwrap();
        assert_eq!(rs.delivered, u64::MAX, "saturated, not wrapped");
        assert_eq!(per_second(u64::MAX, Duration::from_nanos(1)), u64::MAX);
    }

    #[test]
    fn newreno_slow_start_and_loss() {
        let now = Instant::now();
        let r = rtt(ms(10));
        let mut cc = NewReno::new(1200);
        assert_eq!(cc.window(), 12000);
        cc.on_sent(1200);
        cc.on_acked(1200, now, now, &r, false);
        assert_eq!(cc.window(), 13200);
        cc.on_sent(2400);
        cc.on_lost(1200, now, now + ms(1), false);
        assert_eq!(cc.window(), 6600);
        // A second loss from before recovery started does not cut again.
        cc.on_lost(1200, now, now + ms(2), false);
        assert_eq!(cc.window(), 6600);
        assert_eq!(cc.bytes_in_flight(), 0);
        cc.on_lost(0, now + ms(5), now + ms(6), true);
        assert_eq!(cc.window(), 2400);
    }

    #[test]
    fn windows_follow_the_datagram_size() {
        let now = Instant::now();
        for mut cc in [Algorithm::NewReno.build(1200), Algorithm::Cubic.build(1200)] {
            cc.set_max_datagram(1452);
            assert_eq!(
                cc.window(),
                14520,
                "an untouched initial window is recomputed"
            );
            cc.on_lost(0, now, now, true);
            assert_eq!(cc.window(), 2 * 1452);
            cc.set_max_datagram(1200);
            assert_eq!(
                cc.window(),
                2 * 1452,
                "a smaller size never shrinks the window"
            );
            cc.on_lost(0, now + ms(1000), now + ms(1000), true);
            assert_eq!(cc.window(), 2400);
        }
    }

    /// Slow start to 100 000 bytes, then one loss; one packet stays in flight, so `ack` never looks idle.
    fn cubic_after_loss(now: Instant) -> Cubic {
        let r = rtt(ms(100));
        let mut cc = Cubic::new(1000);
        cc.on_sent(1000);
        while cc.window() < 100_000 {
            ack(&mut cc, 1000, now, &r);
        }
        assert_eq!(cc.window(), 100_000);
        cc.on_lost(0, now, now, false);
        cc
    }

    #[test]
    fn cubic_cuts_to_seven_tenths_once_per_round_trip() {
        let now = Instant::now();
        let mut cc = cubic_after_loss(now);
        assert_eq!(cc.window(), 70_000);
        assert_eq!(cc.w_max, Some(100_000));
        // Losses and CE marks from packets sent before recovery began cut nothing more.
        cc.on_lost(0, now, now + ms(50), false);
        cc.on_congestion_event(now, now + ms(60));
        assert_eq!(cc.window(), 70_000);
        // Nor do ACKs of those packets grow the window.
        cc.on_acked(1000, now, now + ms(70), &rtt(ms(100)), false);
        assert_eq!(cc.window(), 70_000);
        // A CE mark on a packet sent after recovery began is a new event.
        cc.on_congestion_event(now + ms(1), now + ms(100));
        assert_eq!(cc.window(), 49_000);
    }

    #[test]
    fn cubic_fast_convergence_lowers_w_max() {
        let now = Instant::now();
        let mut cc = cubic_after_loss(now);
        // A second event below the last W_max: W_max = 70 000 * (1 + 0.7) / 2.
        cc.on_lost(0, now + ms(1), now + ms(100), false);
        assert_eq!(cc.w_max, Some(59_500));
        assert_eq!(cc.window(), 49_000);
        assert_eq!(cc.prior, 70_000);
        // A third, above W_max, sets W_max to the window itself.
        cc.base.window = 60_000;
        cc.on_lost(0, now + ms(101), now + ms(200), false);
        assert_eq!(cc.w_max, Some(60_000));
        assert_eq!(cc.window(), 42_000);
    }

    #[test]
    fn cubic_window_follows_the_rfc_curve() {
        let start = Instant::now() + ms(10);
        let r = rtt(ms(100));
        let mut cc = cubic_after_loss(start - ms(10));
        // The first ACK starts the stage: K = cbrt((100 000 - 70 000) / 1000 / 0.4) = cbrt(75).
        ack(&mut cc, 1000, start, &r);
        let e = cc.epoch.unwrap();
        assert!((e.k - 4.217_163_326_508_746).abs() < 1e-12, "K = {}", e.k);
        // W_cubic(0) = cwnd_epoch, W_cubic(K) = W_max, W_cubic(2K) = 2 W_max - cwnd_epoch.
        assert!((cc.w_cubic(e.k, 0.0) - 70_000.0).abs() < 1e-6);
        assert!((cc.w_cubic(e.k, e.k) - 100_000.0).abs() < 1e-6);
        assert!((cc.w_cubic(e.k, 2.0 * e.k) - 130_000.0).abs() < 1e-6);
        // W_cubic(1 s) = 0.4 * (1 - 4.21716)^3 * 1000 + 100 000 = 86 680.76.
        assert!((cc.w_cubic(e.k, 1.0) - 86_680.76).abs() < 0.01);
        // That ACK was Reno-friendly: W_est = 70 000 + 0.52941 * 1000 * 1000 / 70 000 = 70 007.56 > W_cubic(0).
        assert!((e.reno - 70_007.563).abs() < 1e-3, "W_est = {}", e.reno);
        assert_eq!(cc.window(), 70_007);

        // One second in, the curve leads: target = W_cubic(1.1 s) = 87 884.57, and
        // cwnd grows by (87 884.57 - 70 007) * 1000 / 70 007 = 255.37 bytes.
        ack(&mut cc, 1000, start + ms(1000), &r);
        assert_eq!(cc.window(), 70_262);
        let carry = cc.epoch.unwrap().carry;
        assert!((carry - 0.368).abs() < 0.001, "carry {carry}");

        // Far past K the target is capped at 1.5 cwnd: half of each ACK is added.
        let w = cc.window();
        ack(&mut cc, 1000, start + ms(20_000), &r);
        assert_eq!(cc.window(), w + 500);
    }

    #[test]
    fn cubic_keeps_growth_below_one_byte_per_ack() {
        let now = Instant::now() + ms(10_000);
        let r = rtt(ms(100));
        let mut cc = cubic_after_loss(now - ms(10_000));
        ack(&mut cc, 1000, now - ms(5000), &r);
        // On the plateau one RTT from now the curve sits at W_max: 10 bytes short is 0.1 byte per ACK.
        let mut e = cc.epoch.unwrap();
        e.start = now - Duration::from_secs_f64(e.k - 0.1);
        cc.epoch = Some(e);
        cc.base.window = 99_990;
        for _ in 0..100 {
            ack(&mut cc, 1000, now, &r);
        }
        // Each ACK closes a hundredth of the gap: 99 990 + 10 * (1 - 0.99^100) = 99 996.
        assert_eq!(cc.window(), 99_996);
    }

    #[test]
    fn cubic_reno_friendly_estimate_switches_to_reno_rate() {
        let start = Instant::now() + ms(10);
        let r = rtt(ms(100));
        let mut cc = cubic_after_loss(start - ms(10));
        ack(&mut cc, 1000, start, &r);
        // Once W_est reaches the window before the cut, it grows at Reno's rate: one segment per window.
        let mut e = cc.epoch.unwrap();
        e.reno = cc.prior as f64;
        cc.epoch = Some(e);
        cc.base.window = 100_000;
        ack(&mut cc, 1000, start, &r);
        assert!((cc.epoch.unwrap().reno - 100_010.0).abs() < 1e-6);
        assert_eq!(cc.window(), 100_010);
    }

    #[test]
    fn cubic_does_not_grow_while_app_limited_or_idle() {
        let start = Instant::now() + ms(10);
        let r = rtt(ms(100));
        let mut cc = Cubic::new(1000);
        cc.on_sent(1000);
        cc.on_acked(1000, start, start, &r, true);
        assert_eq!(cc.window(), 10_000, "no slow start growth");

        let mut cc = cubic_after_loss(start - ms(10));
        ack(&mut cc, 1000, start, &r);
        let w = cc.window();
        for i in 1..=100 {
            cc.on_sent(1000);
            cc.on_acked(1000, start, start + ms(100 * i), &r, true);
        }
        assert_eq!(cc.window(), w, "no growth while app-limited");
        // Ten seconds went unused: the stage restarts where it stood, instead of jumping 1.5x per RTT.
        ack(&mut cc, 1000, start + ms(10_001), &r);
        assert!(cc.window() - w < 20, "{} -> {}", w, cc.window());
        assert_eq!(cc.epoch.unwrap().start, start + ms(10_001));

        // Idle with nothing in flight: the first packet sent afterwards starts a new stage too.
        cc.on_discarded(cc.bytes_in_flight());
        cc.on_sent(1000);
        assert!(cc.epoch.is_none());
    }

    #[test]
    fn cubic_window_never_drops_below_two_datagrams() {
        let now = Instant::now();
        let mut cc = Cubic::new(1200);
        for i in 0..20 {
            cc.on_lost(0, now + ms(i), now + ms(i), false);
        }
        assert_eq!(cc.window(), 2400);
        assert_eq!(cc.base.ssthresh, 2400);
        cc.on_lost(0, now + ms(100), now + ms(100), true);
        assert_eq!(cc.window(), 2400);
        assert_eq!(cc.w_max, None);
    }

    #[test]
    fn cubic_persistent_congestion_restarts_at_the_plateau() {
        let now = Instant::now();
        let r = rtt(ms(100));
        let mut cc = cubic_after_loss(now);
        cc.on_lost(0, now + ms(1), now + ms(500), true);
        assert_eq!(cc.window(), 2000);
        assert_eq!(cc.base.ssthresh, 49_000);
        // Slow start back to ssthresh, then the stage begins with K = 0 and W_max = cwnd_epoch.
        let t = now + ms(600);
        while cc.window() < 49_000 {
            ack(&mut cc, 1000, t, &r);
        }
        ack(&mut cc, 1000, t, &r);
        assert_eq!(cc.epoch.unwrap().k, 0.0);
        assert_eq!(cc.w_max, Some(49_000));
    }

    #[test]
    fn cubic_restarts_the_stage_when_the_datagram_size_changes() {
        let start = Instant::now() + ms(10);
        let r = rtt(ms(100));
        let mut cc = cubic_after_loss(start - ms(10));
        ack(&mut cc, 1000, start, &r);
        cc.set_max_datagram(1250);
        assert!(cc.epoch.is_none());
        ack(&mut cc, 1250, start + ms(1), &r);
        // K in 1250-byte segments: cbrt((100 000 - 70 007) / 1250 / 0.4).
        let k = cc.epoch.unwrap().k;
        assert!(
            (k - (29_993.0f64 / 1250.0 / 0.4).cbrt()).abs() < 1e-9,
            "K = {k}"
        );
    }

    #[test]
    fn cubic_survives_extreme_inputs() {
        let now = Instant::now();
        let mut cc = cubic_after_loss(now);
        ack(&mut cc, 1000, now + ms(1), &rtt(Duration::ZERO));
        // Years without loss, a huge RTT and a huge ACK stay finite and keep the window growing.
        let far = now + Duration::from_secs(100_000_000);
        cc.on_sent(u64::MAX / 4);
        cc.on_acked(
            u64::MAX / 4,
            far,
            far,
            &rtt(Duration::from_secs(1 << 40)),
            false,
        );
        assert!(cc.window() > 70_000);
        cc.on_lost(0, far, far, false);
        assert!(cc.window() >= 2000);
    }
}
