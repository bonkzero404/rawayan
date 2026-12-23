//! RTT estimation, persistent congestion and pacing (RFC 9002 §5, §7).
//! Loss detection itself lives in the connection, next to the packet spaces,
//! and the congestion controllers in [`crate::cc`].

use std::time::{Duration, Instant};

/// A packet is lost once a packet this many numbers later is acknowledged (RFC 9002 §6.1.1).
pub const PACKET_THRESHOLD: u64 = 3;
/// Smallest timer the loss detector relies on (RFC 9002 §6.1.2).
pub const GRANULARITY: Duration = Duration::from_millis(1);
/// RTT assumed before the first sample (RFC 9002 §6.2.2).
pub const INITIAL_RTT: Duration = Duration::from_millis(333);
const PERSISTENT_CONGESTION_THRESHOLD: u32 = 3;

/// RTT state of one path (RFC 9002 §5).
#[derive(Debug, Clone)]
pub struct RttEstimator {
    latest: Duration,
    smoothed: Option<Duration>,
    var: Duration,
    min: Duration,
}

impl Default for RttEstimator {
    fn default() -> Self {
        Self {
            latest: INITIAL_RTT,
            smoothed: None,
            var: INITIAL_RTT / 2,
            min: INITIAL_RTT,
        }
    }
}

impl RttEstimator {
    /// `ack_delay` is already zero for Initial/Handshake and clamped to the
    /// peer's max_ack_delay once the handshake is confirmed (§5.3).
    pub fn update(&mut self, latest: Duration, ack_delay: Duration) {
        self.latest = latest;
        let Some(smoothed) = self.smoothed else {
            self.min = latest;
            self.smoothed = Some(latest);
            self.var = latest / 2;
            return;
        };
        self.min = self.min.min(latest);
        let adjusted = if latest >= self.min + ack_delay {
            latest - ack_delay
        } else {
            latest
        };
        let sample_var = smoothed.abs_diff(adjusted);
        self.var = (self.var * 3 + sample_var) / 4;
        self.smoothed = Some((smoothed * 7 + adjusted) / 8);
    }

    /// After persistent congestion the minimum restarts from the newest sample (§5.2).
    pub fn reset_min(&mut self) {
        if self.smoothed.is_some() {
            self.min = self.latest;
        }
    }

    /// Smoothed RTT, or [`INITIAL_RTT`] until the first sample.
    pub fn smoothed(&self) -> Duration {
        self.smoothed.unwrap_or(INITIAL_RTT)
    }

    /// The newest RTT sample.
    pub fn latest(&self) -> Duration {
        self.latest
    }

    /// Smallest RTT sample seen (§5.2); `INITIAL_RTT` before the first sample.
    pub fn min(&self) -> Duration {
        self.min
    }

    /// PTO without max_ack_delay and backoff (§6.2.1).
    pub fn pto_base(&self) -> Duration {
        self.smoothed() + (self.var * 4).max(GRANULARITY)
    }

    /// Time threshold for declaring a packet lost (§6.1.2).
    pub fn loss_delay(&self) -> Duration {
        (self.latest.max(self.smoothed()) * 9 / 8).max(GRANULARITY)
    }
}

/// The bucket holds this much sending time, so a driver whose timer fires
/// late still keeps the rate.
const BURST_INTERVAL: f64 = 0.002;
/// Smallest burst in datagrams: the initial window, and room for a GSO batch.
const MIN_BURST: f64 = 10.0;
const MAX_BURST: f64 = 256.0;
/// Resolution of the timer a pacing driver waits on; tokio's is one millisecond.
const TIMER_TICK: f64 = 0.001;

/// Pacing (§7.7): a token bucket that fills at 1.25 x cwnd / smoothed RTT, or at the
/// controller's own rate. Tokens are bytes as `f64`, so frequent refills lose no fractions.
#[derive(Debug, Clone, Default)]
pub struct Pacer {
    tokens: f64,
    last: Option<Instant>,
}

impl Pacer {
    /// `None` if a datagram of `mtu` bytes may leave now, otherwise when it may. `rate`, in
    /// bytes per second, replaces 1.25 x window / srtt.
    pub fn delay(
        &mut self,
        now: Instant,
        mtu: u64,
        window: u64,
        srtt: Duration,
        rate: Option<u64>,
    ) -> Option<Instant> {
        // An RTT of zero (in-memory tests) gives no rate to pace at.
        if srtt.is_zero() || window == 0 {
            return None;
        }
        let rate = rate.filter(|&r| r > 0);
        let (rtt, window, mtu) = (srtt.as_secs_f64(), window as f64, mtu as f64);
        // The rate is `fill / per`, the bucket `held / per` of it; the window case keeps its old arithmetic.
        let (fill, held, per, min_burst) = match rate {
            // Known limit: the draft's send quantum is 1 ms of sending; this holds 2 ms, so a timer
            // a millisecond late keeps the rate. Upgrade once drivers pace with sub-ms timers.
            Some(r) => (r as f64, r as f64, 1.0, 2.0),
            None => (1.25 * window, window, rtt, MIN_BURST),
        };
        // Without a timer tick of sending in the bucket, MAX_BURST datagrams per tick cap the rate.
        // Known limit: a burst reaches a tick of sending (all of cwnd below 1.25 ms RTT), past RFC 9002 §7.7's initial-window advice; shrink it once drivers pace with sub-ms timers.
        let capacity = (held * BURST_INTERVAL / per)
            .clamp(min_burst * mtu, MAX_BURST * mtu)
            .max(fill * TIMER_TICK / per)
            .min(window.max(mtu));
        let elapsed = self.last.map_or(f64::INFINITY, |l| {
            now.saturating_duration_since(l).as_secs_f64()
        });
        self.tokens = (self.tokens + fill * elapsed / per).min(capacity);
        self.last = Some(now);
        if self.tokens >= mtu {
            return None;
        }
        // Waking for a full bucket sends a whole burst per wakeup.
        let wait = (capacity - self.tokens) * per / fill;
        let wait = Duration::try_from_secs_f64(wait).unwrap_or(srtt);
        now.checked_add(wait.max(Duration::from_nanos(1)))
            .or(Some(now))
    }

    /// Spends tokens for a packet of `bytes` that just left.
    pub fn on_sent(&mut self, bytes: u64) {
        self.tokens = (self.tokens - bytes as f64).max(0.0);
    }
}

/// Persistent congestion (§7.6.2), fed the packets of one loss event in send order.
#[derive(Debug)]
pub struct PersistentCongestion {
    /// `(smoothed + max(4*var, granularity) + max_ack_delay) * 3` (§7.6.1).
    duration: Duration,
    first_rtt_sample: Option<Instant>,
    /// Send time of the earliest lost packet since the last acknowledged one.
    start: Option<Instant>,
    found: bool,
}

impl PersistentCongestion {
    /// `first_rtt_sample` is when the path got its first RTT sample, if it has.
    pub fn new(
        rtt: &RttEstimator,
        max_ack_delay: Duration,
        first_rtt_sample: Option<Instant>,
    ) -> Self {
        Self {
            duration: rtt
                .pto_base()
                .saturating_add(max_ack_delay)
                .saturating_mul(PERSISTENT_CONGESTION_THRESHOLD),
            first_rtt_sample,
            start: None,
            found: false,
        }
    }

    /// A packet sent after the previous one passed to `on_lost` was acknowledged.
    pub fn on_acked_between(&mut self) {
        self.start = None;
    }

    /// An ack-eliciting packet sent at `sent` was declared lost.
    pub fn on_lost(&mut self, sent: Instant) {
        // Before an RTT sample the PTO rests on the 333 ms guess, which could be far too long (§7.6.2).
        if self.first_rtt_sample.is_none_or(|f| sent <= f) {
            return;
        }
        match self.start {
            Some(s) => self.found |= sent.saturating_duration_since(s) > self.duration,
            None => self.start = Some(sent),
        }
    }

    /// Whether the lost packets span a persistent congestion period.
    pub fn found(&self) -> bool {
        self.found
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn first_sample_sets_estimates() {
        let mut r = RttEstimator::default();
        r.update(Duration::from_millis(100), Duration::from_millis(10));
        assert_eq!(r.smoothed(), Duration::from_millis(100));
        assert_eq!(r.pto_base(), Duration::from_millis(300));
    }

    #[test]
    fn ack_delay_subtracted_only_above_min_rtt() {
        let mut r = RttEstimator::default();
        r.update(Duration::from_millis(100), Duration::ZERO);
        r.update(Duration::from_millis(120), Duration::from_millis(30));
        // 120 - 30 < min_rtt 100, so the delay is ignored.
        assert_eq!(
            r.smoothed(),
            (Duration::from_millis(100) * 7 + Duration::from_millis(120)) / 8
        );
    }

    #[test]
    fn pacer_refills_at_five_quarters_of_the_window_per_rtt() {
        let now = Instant::now();
        let (mtu, window, rtt) = (1200, 1_200_000, Duration::from_millis(100));
        let mut p = Pacer::default();
        assert_eq!(p.delay(now, mtu, window, rtt, None), None);
        // The bucket holds 2 ms of a 100 ms round trip: 1/50 of the window.
        let capacity = (window / 50) as f64;
        assert_eq!(p.tokens, capacity);
        p.on_sent(window / 50 - mtu + 1);
        let wake = p
            .delay(now, mtu, window, rtt, None)
            .expect("less than a datagram left");
        // Refilling to full at 1.25 x window / rtt: 0.8 x (capacity - mtu + 1) / window of an RTT.
        let refill = 0.8 * (capacity - mtu as f64 + 1.0) / window as f64 * 0.1;
        assert!(((wake - now).as_secs_f64() - refill).abs() < 1e-9);
        assert_eq!(p.delay(wake, mtu, window, rtt, None), None);
        assert!((p.tokens - capacity).abs() < 1e-3);
    }

    #[test]
    fn pacer_follows_the_controllers_rate() {
        let now = Instant::now();
        let (mtu, window, rtt) = (1200, 1_200_000, Duration::from_millis(100));
        let rate = Some(6_000_000);
        let mut p = Pacer::default();
        assert_eq!(p.delay(now, mtu, window, rtt, rate), None);
        // 2 ms at 6 MB/s, whatever the window says.
        assert_eq!(p.tokens, 12_000.0);
        p.on_sent(12_000);
        let wake = p.delay(now, mtu, window, rtt, rate).unwrap();
        assert!(((wake - now).as_secs_f64() - 0.002).abs() < 1e-9);
        // A slow rate still lets two datagrams leave together.
        let mut p = Pacer::default();
        p.delay(now, mtu, window, rtt, Some(1000));
        assert_eq!(p.tokens, 2400.0);
    }

    #[test]
    fn a_timer_tick_of_sending_fits_in_the_bucket() {
        let now = Instant::now();
        let (mtu, window, rtt) = (1200, 16_000_000, Duration::from_millis(2));
        let mut p = Pacer::default();
        assert_eq!(p.delay(now, mtu, window, rtt, None), None);
        // 1.25 x 16 MB per 2 ms is 10 MB per millisecond, far above MAX_BURST datagrams.
        assert!((p.tokens - 10_000_000.0).abs() < 1.0, "{}", p.tokens);
        // The controller's rate gets the same floor.
        let mut p = Pacer::default();
        p.delay(now, mtu, window, rtt, Some(800_000_000));
        assert_eq!(p.tokens, 800_000.0);
        // Never more than the window.
        let mut p = Pacer::default();
        p.delay(now, mtu, 500_000, Duration::from_micros(100), None);
        assert_eq!(p.tokens, 500_000.0);
    }

    #[test]
    fn a_zero_rate_paces_at_the_window_rate() {
        let now = Instant::now();
        let (mtu, window, rtt) = (1200, 120_000, Duration::from_millis(100));
        let (mut zero, mut none) = (Pacer::default(), Pacer::default());
        for _ in 0..3 {
            let wake = none.delay(now, mtu, window, rtt, None);
            assert_eq!(zero.delay(now, mtu, window, rtt, Some(0)), wake);
            zero.on_sent(window);
            none.on_sent(window);
        }
        assert!(none.delay(now, mtu, window, rtt, None).is_some());
    }

    #[test]
    fn pacer_needs_a_round_trip_time() {
        let now = Instant::now();
        let mut p = Pacer::default();
        for _ in 0..1000 {
            assert_eq!(p.delay(now, 1200, 1 << 30, Duration::ZERO, None), None);
            p.on_sent(1200);
        }
        // A tiny RTT on a frozen clock still wakes strictly later, never in a loop.
        let rtt = Duration::from_nanos(1);
        assert_eq!(p.delay(now, 1200, 1 << 30, rtt, None), None);
        // At this RTT a tick of sending is more than the window, so the bucket is the window.
        p.on_sent(1 << 30);
        let wake = p.delay(now, 1200, 1 << 30, rtt, None).unwrap();
        assert!(wake > now);
        assert_eq!(p.delay(wake, 1200, 1 << 30, rtt, None), None);
    }

    /// Lost packets at these offsets from `t0`, `None` for an acknowledged one in between.
    fn persistent(first_sample: Option<u64>, events: &[Option<u64>]) -> bool {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut rtt = RttEstimator::default();
        rtt.update(ms(100), Duration::ZERO);
        // (100 + 4 * 50 + 25) * 3 = 975 ms.
        let mut pc = PersistentCongestion::new(&rtt, ms(25), first_sample.map(|s| t0 + ms(s)));
        assert_eq!(pc.duration, ms(975));
        for e in events {
            match e {
                Some(t) => pc.on_lost(t0 + ms(*t)),
                None => pc.on_acked_between(),
            }
        }
        pc.found()
    }

    #[test]
    fn persistent_congestion_needs_a_long_enough_span() {
        assert!(persistent(Some(0), &[Some(10), Some(500), Some(986)]));
        assert!(!persistent(Some(0), &[Some(10), Some(500), Some(985)]));
        assert!(!persistent(Some(0), &[Some(10)]), "one packet is no span");
    }

    #[test]
    fn persistent_congestion_ends_at_an_acknowledged_packet() {
        assert!(!persistent(Some(0), &[Some(10), None, Some(990)]));
        assert!(!persistent(
            Some(0),
            &[Some(10), Some(500), None, Some(1200)]
        ));
        // A new span starts after the acknowledged packet.
        assert!(persistent(
            Some(0),
            &[Some(10), None, Some(990), Some(1966)]
        ));
    }

    #[test]
    fn persistent_congestion_needs_an_earlier_rtt_sample() {
        assert!(!persistent(None, &[Some(10), Some(2000)]));
        // The packet at 50 ms left before the first sample; the rest span only 900 ms.
        assert!(!persistent(Some(100), &[Some(50), Some(200), Some(1100)]));
        assert!(persistent(Some(100), &[Some(50), Some(200), Some(1176)]));
    }
}
