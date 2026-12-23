//! BBRv3 as draft-ietf-ccwg-bbr-07 §5 specifies it. Names follow the draft's pseudocode.

use std::time::{Duration, Instant};

use super::{Controller, LostPacket, RateSample, initial_window};
use crate::recovery::RttEstimator;

const STARTUP_PACING_GAIN: f64 = 2.77;
const DRAIN_PACING_GAIN: f64 = 0.5;
const DEFAULT_CWND_GAIN: f64 = 2.0;
const PROBE_DOWN_PACING_GAIN: f64 = 0.9;
const PROBE_UP_PACING_GAIN: f64 = 1.25;
const PROBE_UP_CWND_GAIN: f64 = 2.25;
const PROBE_RTT_CWND_GAIN: f64 = 0.5;
/// Pacing runs 1% below the bandwidth estimate (PacingMarginPercent).
const PACING_MARGIN: f64 = 0.99;
const LOSS_THRESH: f64 = 0.02;
const BETA: f64 = 0.7;
const HEADROOM: f64 = 0.15;
const STARTUP_FULL_LOSS_CNT: u32 = 6;
/// In round trips, once Startup is over; Startup remembers one.
const EXTRA_ACKED_FILTER_LEN: u64 = 10;
const MIN_RTT_FILTER_LEN: Duration = Duration::from_secs(10);
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
const MAX_SEND_QUANTUM: u64 = 64 * 1024;
const INFINITE: u64 = u64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Startup,
    Drain,
    ProbeBwDown,
    ProbeBwCruise,
    ProbeBwRefill,
    ProbeBwUp,
    ProbeRtt,
}

/// BBRv3 (draft-ietf-ccwg-bbr-07). Bandwidth is in bytes per second, volumes in bytes, and
/// `u64::MAX` stands for the draft's Infinity.
#[derive(Debug, Clone)]
pub struct Bbr {
    mds: u64,
    cwnd: u64,
    inflight: u64,
    pacing_rate: u64,
    /// C.delivered as of the latest rate sample or loss.
    delivered: u64,
    /// The connection's RFC 9002 §7.8 flag at the latest ACK.
    app_limited: bool,
    srtt: Duration,
    recovery_start: Option<Instant>,
    cwnd_limited_now: bool,
    cwnd_limited_prev: bool,

    state: State,
    pacing_gain: f64,
    cwnd_gain: f64,
    round_count: u64,
    round_start: bool,
    next_round_delivered: u64,
    idle_restart: bool,
    drain_start_round: u64,

    /// Max bandwidth of the previous and the current ProbeBW cycle.
    max_bw_filter: [u64; 2],
    max_bw: u64,
    bw_shortterm: u64,
    bw: u64,
    min_rtt: Option<Duration>,
    min_rtt_stamp: Option<Instant>,
    min_rtt_expired: bool,
    /// Two slots, each covering half the filter window.
    extra_acked_filter: [u64; 2],
    extra_acked_slot: usize,
    extra_acked_slot_round: u64,
    extra_acked: u64,
    extra_acked_interval_start: Option<Instant>,
    extra_acked_delivered: u64,
    inflight_longterm: u64,
    inflight_shortterm: u64,
    bw_latest: u64,
    inflight_latest: u64,

    full_bw_reached: bool,
    full_bw_now: bool,
    full_bw: u64,
    full_bw_count: u32,
    loss_round_start: bool,
    loss_round_delivered: u64,
    is_loss_in_round: bool,
    loss_events_in_round: u32,
    /// RS.tx_in_flight of the latest sample, for CE marks, which carry no packet.
    last_tx_in_flight: u64,

    is_bw_probe_stopping: bool,
    check_probe_loss: bool,
    bw_probe_up_acked: u64,
    probe_up_acked_per_inc: u64,
    bw_probe_up_rounds: u32,
    rounds_since_probe_up: u64,
    bw_probe_wait: Duration,
    cycle_stamp: Option<Instant>,
    prev_probe_too_high: bool,
    prev_probe_precautionary: bool,

    probe_rtt_done_stamp: Option<Instant>,
    probe_rtt_round_done: bool,
    probe_rtt_cwnd: u64,
    /// ProbeRTT's MarkConnectionAppLimited, kept here since the sampler belongs to the connection.
    probe_rtt_app_limited: u64,
    prior_cwnd: u64,
    random: u64,
    epoch: Option<Instant>,
}

impl Bbr {
    /// `max_datagram` sets the initial window (RFC 9002 §7.2).
    pub fn new(max_datagram: u64) -> Self {
        Self {
            mds: max_datagram,
            cwnd: initial_window(max_datagram),
            inflight: 0,
            pacing_rate: 0,
            delivered: 0,
            app_limited: false,
            srtt: Duration::ZERO,
            recovery_start: None,
            cwnd_limited_now: false,
            cwnd_limited_prev: false,
            state: State::Startup,
            pacing_gain: STARTUP_PACING_GAIN,
            cwnd_gain: DEFAULT_CWND_GAIN,
            round_count: 0,
            round_start: false,
            next_round_delivered: 0,
            idle_restart: false,
            drain_start_round: 0,
            max_bw_filter: [0; 2],
            max_bw: 0,
            bw_shortterm: INFINITE,
            bw: 0,
            min_rtt: None,
            min_rtt_stamp: None,
            min_rtt_expired: false,
            extra_acked_filter: [0; 2],
            extra_acked_slot: 0,
            extra_acked_slot_round: 0,
            extra_acked: 0,
            extra_acked_interval_start: None,
            extra_acked_delivered: 0,
            inflight_longterm: INFINITE,
            inflight_shortterm: INFINITE,
            bw_latest: 0,
            inflight_latest: 0,
            full_bw_reached: false,
            full_bw_now: false,
            full_bw: 0,
            full_bw_count: 0,
            loss_round_start: false,
            loss_round_delivered: 0,
            is_loss_in_round: false,
            loss_events_in_round: 0,
            last_tx_in_flight: 0,
            is_bw_probe_stopping: false,
            check_probe_loss: false,
            bw_probe_up_acked: 0,
            probe_up_acked_per_inc: INFINITE,
            bw_probe_up_rounds: 0,
            rounds_since_probe_up: 0,
            bw_probe_wait: Duration::ZERO,
            cycle_stamp: None,
            prev_probe_too_high: false,
            prev_probe_precautionary: false,
            probe_rtt_done_stamp: None,
            probe_rtt_round_done: false,
            probe_rtt_cwnd: INFINITE,
            probe_rtt_app_limited: 0,
            prior_cwnd: 0,
            random: 0x9e37_79b9_7f4a_7c15,
            epoch: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> State {
        self.state
    }

    fn min_pipe_cwnd(&self) -> u64 {
        self.mds.saturating_mul(4)
    }

    fn in_probe_bw(&self) -> bool {
        matches!(
            self.state,
            State::ProbeBwDown | State::ProbeBwCruise | State::ProbeBwRefill | State::ProbeBwUp
        )
    }

    fn is_probing_bw(&self) -> bool {
        matches!(
            self.state,
            State::Startup | State::ProbeBwRefill | State::ProbeBwUp
        )
    }

    fn is_cwnd_limited(&self) -> bool {
        self.cwnd_limited_now || self.cwnd_limited_prev
    }

    fn bdp(&self) -> u64 {
        self.min_rtt.map_or(0, |r| volume(self.bw, r))
    }

    fn bdp_multiple(&self, gain: f64) -> u64 {
        if self.min_rtt.is_none() {
            return initial_window(self.mds);
        }
        (self.bdp() as f64 * gain) as u64
    }

    fn send_quantum(&self) -> u64 {
        // 2 ms of sending, the burst the pacer releases.
        (self.pacing_rate / 500)
            .min(MAX_SEND_QUANTUM)
            .max(self.mds.saturating_mul(2))
    }

    /// QuantizationBudget(); the QUIC offload budget is the send quantum (§5.5.8.2).
    fn quantization_budget(&self, cap: u64) -> u64 {
        let cap = cap.max(self.send_quantum()).max(self.min_pipe_cwnd());
        if self.state == State::ProbeBwUp {
            cap.saturating_add(self.mds.saturating_mul(2))
        } else {
            cap
        }
    }

    fn inflight_for(&self, gain: f64) -> u64 {
        self.quantization_budget(self.bdp_multiple(gain))
    }

    fn inflight_with_headroom(&self) -> u64 {
        if self.inflight_longterm == INFINITE {
            return INFINITE;
        }
        let headroom = ((HEADROOM * self.inflight_longterm as f64) as u64).max(self.mds);
        self.inflight_longterm
            .saturating_sub(headroom)
            .max(self.min_pipe_cwnd())
    }

    fn target_inflight(&self) -> u64 {
        self.bdp().min(self.cwnd)
    }

    fn probe_rtt_cwnd_target(&self) -> u64 {
        self.bdp_multiple(PROBE_RTT_CWND_GAIN)
            .min(self.probe_rtt_cwnd)
            .max(self.min_pipe_cwnd())
    }

    fn inflight_too_high(lost: u64, tx_in_flight: u64) -> bool {
        lost as f64 > tx_in_flight as f64 * LOSS_THRESH
    }

    /// Uniform in `0..n`. Mixed from timing, so flows on one bottleneck drift apart, while a
    /// simulation on a virtual clock stays repeatable.
    fn random_below(&mut self, now: Instant, n: u64) -> u64 {
        let epoch = *self.epoch.get_or_insert(now);
        let t = now.saturating_duration_since(epoch).as_nanos() as u64;
        let mut z = (self.random ^ t ^ self.delivered).wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        self.random = z ^ (z >> 31);
        self.random % n.max(1)
    }

    fn enter_startup(&mut self) {
        self.state = State::Startup;
        self.pacing_gain = STARTUP_PACING_GAIN;
        self.cwnd_gain = DEFAULT_CWND_GAIN;
    }

    fn enter_drain(&mut self) {
        self.state = State::Drain;
        self.pacing_gain = DRAIN_PACING_GAIN;
        self.cwnd_gain = DEFAULT_CWND_GAIN;
        self.drain_start_round = self.round_count;
    }

    fn enter_probe_bw(&mut self, now: Instant) {
        self.cwnd_gain = DEFAULT_CWND_GAIN;
        self.start_probe_bw_down(now);
    }

    fn start_round(&mut self) {
        self.next_round_delivered = self.delivered;
    }

    fn reset_full_bw(&mut self) {
        self.full_bw = 0;
        self.full_bw_count = 0;
        self.full_bw_now = false;
    }

    fn reset_congestion_signals(&mut self) {
        self.is_loss_in_round = false;
        self.loss_events_in_round = 0;
        self.bw_latest = 0;
        self.inflight_latest = 0;
    }

    fn reset_short_term_model(&mut self) {
        self.bw_shortterm = INFINITE;
        self.inflight_shortterm = INFINITE;
    }

    fn pick_probe_wait(&mut self, now: Instant) {
        self.rounds_since_probe_up = self.random_below(now, 2);
        self.bw_probe_wait =
            Duration::from_secs(2) + Duration::from_micros(self.random_below(now, 1_000_000));
    }

    fn start_probe_bw_down(&mut self, now: Instant) {
        self.reset_congestion_signals();
        self.probe_up_acked_per_inc = INFINITE;
        self.pick_probe_wait(now);
        self.cycle_stamp = Some(now);
        self.is_bw_probe_stopping = true;
        self.start_round();
        self.state = State::ProbeBwDown;
        self.pacing_gain = PROBE_DOWN_PACING_GAIN;
        self.cwnd_gain = DEFAULT_CWND_GAIN;
    }

    fn start_probe_bw_cruise(&mut self) {
        self.state = State::ProbeBwCruise;
        self.pacing_gain = 1.0;
        self.cwnd_gain = DEFAULT_CWND_GAIN;
    }

    fn start_probe_bw_refill(&mut self) {
        self.reset_short_term_model();
        self.bw_probe_up_rounds = 0;
        self.bw_probe_up_acked = 0;
        self.prev_probe_precautionary = false;
        self.is_bw_probe_stopping = false;
        self.start_round();
        self.state = State::ProbeBwRefill;
        self.pacing_gain = 1.0;
        self.cwnd_gain = DEFAULT_CWND_GAIN;
    }

    fn start_probe_bw_up(&mut self, rs: &RateSample) {
        self.start_round();
        self.reset_full_bw();
        self.full_bw = rs.delivery_rate;
        self.state = State::ProbeBwUp;
        self.pacing_gain = PROBE_UP_PACING_GAIN;
        self.cwnd_gain = PROBE_UP_CWND_GAIN;
        self.raise_inflight_longterm_slope();
    }

    fn update_round(&mut self, rs: &RateSample) {
        self.round_start = rs.prior_delivered >= self.next_round_delivered;
        if self.round_start {
            self.start_round();
            self.round_count = self.round_count.saturating_add(1);
            self.rounds_since_probe_up = self.rounds_since_probe_up.saturating_add(1);
            self.cwnd_limited_prev = std::mem::take(&mut self.cwnd_limited_now);
        }
    }

    fn update_max_bw(&mut self, rs: &RateSample) {
        self.update_round(rs);
        if rs.delivery_rate > 0 && (rs.delivery_rate >= self.max_bw || !rs.is_app_limited) {
            let [_, current] = &mut self.max_bw_filter;
            *current = (*current).max(rs.delivery_rate);
            self.max_bw = self.max_bw_filter[0].max(self.max_bw_filter[1]);
        }
    }

    fn advance_max_bw_filter(&mut self) {
        // As Linux does: a cycle without samples keeps the previous one's.
        if self.max_bw_filter[1] == 0 {
            return;
        }
        self.max_bw_filter = [self.max_bw_filter[1], 0];
        self.max_bw = self.max_bw_filter[0];
    }

    fn update_congestion_signals(&mut self, rs: &RateSample) {
        self.update_max_bw(rs);
        if !self.loss_round_start {
            return;
        }
        if !self.is_probing_bw() && self.is_loss_in_round {
            if self.bw_shortterm == INFINITE {
                self.bw_shortterm = self.max_bw;
            }
            if self.inflight_shortterm == INFINITE {
                self.inflight_shortterm = self.cwnd;
            }
            self.bw_shortterm = self.bw_latest.max((BETA * self.bw_shortterm as f64) as u64);
            self.inflight_shortterm = self
                .inflight_latest
                .max((BETA * self.inflight_shortterm as f64) as u64);
        }
        self.is_loss_in_round = false;
    }

    fn update_ack_aggregation(&mut self, rs: &RateSample, now: Instant) {
        let start = *self.extra_acked_interval_start.get_or_insert(now);
        let mut expected = volume(self.bw, now.saturating_duration_since(start));
        if self.extra_acked_delivered <= expected {
            self.extra_acked_delivered = 0;
            self.extra_acked_interval_start = Some(now);
            expected = 0;
        }
        self.extra_acked_delivered = self.extra_acked_delivered.saturating_add(rs.newly_acked);
        let extra = self
            .extra_acked_delivered
            .saturating_sub(expected)
            .min(self.cwnd);
        let len = if self.full_bw_reached {
            EXTRA_ACKED_FILTER_LEN
        } else {
            1
        };
        if self.round_start
            && self.round_count.saturating_sub(self.extra_acked_slot_round) >= (len / 2).max(1)
        {
            self.extra_acked_slot ^= 1;
            self.extra_acked_slot_round = self.round_count;
            if let Some(s) = self.extra_acked_filter.get_mut(self.extra_acked_slot) {
                *s = 0;
            }
        }
        if let Some(s) = self.extra_acked_filter.get_mut(self.extra_acked_slot) {
            *s = (*s).max(extra);
        }
        self.extra_acked = self.extra_acked_filter[0].max(self.extra_acked_filter[1]);
    }

    fn check_full_bw_reached(&mut self, rs: &RateSample) {
        if self.full_bw_now || !self.round_start || rs.is_app_limited {
            return;
        }
        if rs.delivery_rate as f64 >= self.full_bw as f64 * 1.25 {
            self.reset_full_bw();
            self.full_bw = rs.delivery_rate;
            return;
        }
        self.full_bw_count = self.full_bw_count.saturating_add(1);
        self.full_bw_now = self.full_bw_count >= 3;
        self.full_bw_reached |= self.full_bw_now;
    }

    fn check_startup_high_loss(&mut self, rs: &RateSample) {
        if self.full_bw_reached || !self.loss_round_start || self.recovery_start.is_none() {
            return;
        }
        if self.loss_events_in_round < STARTUP_FULL_LOSS_CNT {
            return;
        }
        if !Self::inflight_too_high(rs.lost, rs.tx_in_flight) {
            return;
        }
        self.full_bw_reached = true;
        self.inflight_longterm = self.bdp().max(self.inflight_latest);
    }

    fn check_drain_done(&mut self, now: Instant) {
        if self.state == State::Drain
            && (self.inflight <= self.inflight_for(1.0)
                || self.round_count > self.drain_start_round.saturating_add(3))
        {
            self.enter_probe_bw(now);
        }
    }

    fn update_probe_bw_cycle_phase(&mut self, rs: &RateSample, now: Instant) {
        if !self.full_bw_reached || self.adapt_long_term_model(rs) {
            return;
        }
        match self.state {
            State::ProbeBwDown => {
                if !self.is_time_to_probe_bw(now) && self.is_time_to_cruise() {
                    self.start_probe_bw_cruise();
                }
            }
            State::ProbeBwCruise => {
                self.is_time_to_probe_bw(now);
            }
            State::ProbeBwRefill => {
                if self.round_start {
                    self.check_probe_loss = true;
                    self.start_probe_bw_up(rs);
                }
            }
            State::ProbeBwUp => {
                if self.is_time_to_go_down(rs) {
                    self.prev_probe_too_high = false;
                    self.start_probe_bw_down(now);
                }
            }
            State::Startup | State::Drain | State::ProbeRtt => {}
        }
    }

    fn is_time_to_probe_bw(&mut self, now: Instant) -> bool {
        let elapsed = self
            .cycle_stamp
            .is_some_and(|c| now.saturating_duration_since(c) > self.bw_probe_wait);
        let reno_rounds = (self.target_inflight() / self.mds.max(1)).min(63);
        if elapsed || self.rounds_since_probe_up >= reno_rounds {
            self.start_probe_bw_refill();
            return true;
        }
        false
    }

    fn is_time_to_cruise(&self) -> bool {
        let at_max_bw = self
            .min_rtt
            .map_or(initial_window(self.mds), |r| volume(self.max_bw, r));
        self.inflight <= self.inflight_with_headroom()
            && self.inflight <= self.quantization_budget(at_max_bw)
    }

    fn is_time_to_go_down(&mut self, rs: &RateSample) -> bool {
        if self.prev_probe_too_high && self.inflight >= self.inflight_longterm {
            self.prev_probe_precautionary = true;
            return true;
        }
        if self.is_cwnd_limited() && self.cwnd >= self.inflight_longterm {
            // The bound, not the path, held the rate back: keep looking for a plateau.
            self.reset_full_bw();
            self.full_bw = rs.delivery_rate;
            return false;
        }
        self.full_bw_now
    }

    fn raise_inflight_longterm_slope(&mut self) {
        let growth = 1u64 << self.bw_probe_up_rounds.min(30);
        self.bw_probe_up_rounds = (self.bw_probe_up_rounds + 1).min(30);
        self.probe_up_acked_per_inc = (self.cwnd / growth).max(self.mds).max(1);
    }

    fn probe_inflight_longterm_upward(&mut self, rs: &RateSample) {
        if !self.is_cwnd_limited() || self.cwnd < self.inflight_longterm {
            return;
        }
        self.bw_probe_up_acked = self.bw_probe_up_acked.saturating_add(rs.newly_acked);
        let per_inc = self.probe_up_acked_per_inc.max(1);
        if self.bw_probe_up_acked >= per_inc {
            let delta = self.bw_probe_up_acked / per_inc;
            self.bw_probe_up_acked -= delta * per_inc;
            self.inflight_longterm = self
                .inflight_longterm
                .saturating_add(delta.saturating_mul(self.mds));
        }
        if self.round_start {
            self.raise_inflight_longterm_slope();
        }
    }

    /// True if it decided a state transition.
    fn adapt_long_term_model(&mut self, rs: &RateSample) -> bool {
        if self.is_bw_probe_stopping && self.round_start {
            self.check_probe_loss = false;
            self.is_bw_probe_stopping = false;
            if self.in_probe_bw() && !rs.is_app_limited {
                self.advance_max_bw_filter();
            }
            if self.in_probe_bw() && self.prev_probe_precautionary && !self.prev_probe_too_high {
                self.start_probe_bw_refill();
                return true;
            }
        }
        if Self::inflight_too_high(rs.lost, rs.tx_in_flight) || self.inflight_longterm == INFINITE {
            return false;
        }
        self.inflight_longterm = self.inflight_longterm.max(rs.tx_in_flight);
        if self.state == State::ProbeBwUp {
            self.probe_inflight_longterm_upward(rs);
        }
        false
    }

    fn update_min_rtt(&mut self, rs: &RateSample, now: Instant) {
        self.min_rtt_expired = self
            .min_rtt_stamp
            .is_some_and(|s| now.saturating_duration_since(s) > MIN_RTT_FILTER_LEN);
        if self.min_rtt_expired {
            self.probe_rtt_cwnd = self.bdp_multiple(PROBE_RTT_CWND_GAIN);
        }
        if self.min_rtt_expired || self.min_rtt.is_none_or(|m| rs.rtt < m) {
            self.min_rtt = Some(rs.rtt);
            self.min_rtt_stamp = Some(now);
        }
    }

    fn check_probe_rtt(&mut self, rs: &RateSample, now: Instant) {
        if self.state != State::ProbeRtt && self.min_rtt_expired && !self.idle_restart {
            self.save_cwnd();
            self.state = State::ProbeRtt;
            self.pacing_gain = 1.0;
            self.cwnd_gain = PROBE_RTT_CWND_GAIN;
            self.probe_rtt_done_stamp = None;
            self.is_bw_probe_stopping = true;
            self.start_round();
        }
        if self.state == State::ProbeRtt {
            self.handle_probe_rtt(now);
        }
        if rs.delivered > 0 {
            self.idle_restart = false;
        }
    }

    fn handle_probe_rtt(&mut self, now: Instant) {
        self.probe_rtt_app_limited = self.delivered.saturating_add(self.inflight).max(1);
        match self.probe_rtt_done_stamp {
            None if self.inflight <= self.probe_rtt_cwnd_target() => {
                self.probe_rtt_done_stamp = now.checked_add(PROBE_RTT_DURATION);
                self.probe_rtt_round_done = false;
                self.start_round();
            }
            None => {}
            Some(_) => {
                self.probe_rtt_round_done |= self.round_start;
                if self.probe_rtt_round_done {
                    self.check_probe_rtt_done(now);
                }
            }
        }
    }

    fn check_probe_rtt_done(&mut self, now: Instant) {
        if self.probe_rtt_done_stamp.is_some_and(|d| now > d) {
            self.min_rtt_stamp = Some(now);
            self.restore_cwnd();
            self.reset_short_term_model();
            if self.full_bw_reached {
                self.start_probe_bw_down(now);
                self.start_probe_bw_cruise();
            } else {
                self.enter_startup();
            }
        }
    }

    fn save_cwnd(&mut self) {
        self.prior_cwnd = if self.recovery_start.is_none() && self.state != State::ProbeRtt {
            self.cwnd
        } else {
            self.prior_cwnd.max(self.cwnd)
        };
    }

    fn restore_cwnd(&mut self) {
        self.cwnd = self.cwnd.max(self.prior_cwnd);
    }

    fn note_loss(&mut self) {
        if !self.is_loss_in_round {
            // Known limit: no undo state, and a lost packet ACKed late stays lost (rs.lost runs high
            // under reordering); upgrade with spurious loss detection (§5.5.11).
            self.loss_round_delivered = self.delivered;
        }
        self.is_loss_in_round = true;
        self.loss_events_in_round = self.loss_events_in_round.saturating_add(1);
    }

    fn handle_inflight_too_high(&mut self, tx_in_flight: u64, app_limited: bool, now: Instant) {
        self.prev_probe_too_high = true;
        self.check_probe_loss = false;
        if !app_limited {
            self.inflight_longterm =
                tx_in_flight.max((self.target_inflight() as f64 * BETA) as u64);
        }
        if self.state == State::ProbeBwUp {
            self.start_probe_bw_down(now);
        }
    }

    fn set_pacing_rate_with_gain(&mut self, gain: f64) {
        let rate = (gain * self.bw as f64 * PACING_MARGIN) as u64;
        if self.full_bw_reached || rate > self.pacing_rate {
            self.pacing_rate = rate;
        }
    }

    fn set_cwnd(&mut self, rs: &RateSample) {
        let cap = self
            .bdp_multiple(self.cwnd_gain)
            .saturating_add(self.extra_acked);
        let max_inflight = self.quantization_budget(cap);
        if self.full_bw_reached {
            self.cwnd = self.cwnd.saturating_add(rs.newly_acked).min(max_inflight);
        } else if self.cwnd < max_inflight || self.delivered < initial_window(self.mds) {
            self.cwnd = self.cwnd.saturating_add(rs.newly_acked);
        }
        self.cwnd = self.cwnd.max(self.min_pipe_cwnd());
        if self.state == State::ProbeRtt {
            self.cwnd = self.cwnd.min(self.probe_rtt_cwnd_target());
        }
        let cap = if self.in_probe_bw() && self.state != State::ProbeBwCruise {
            self.inflight_longterm
        } else if matches!(self.state, State::ProbeRtt | State::ProbeBwCruise) {
            self.inflight_with_headroom()
        } else {
            INFINITE
        };
        let cap = cap.min(self.inflight_shortterm).max(self.min_pipe_cwnd());
        self.cwnd = self.cwnd.min(cap);
    }
}

/// What `bw` bytes per second deliver in `d`.
fn volume(bw: u64, d: Duration) -> u64 {
    let v = u128::from(bw).saturating_mul(d.as_nanos()) / 1_000_000_000;
    u64::try_from(v).unwrap_or(u64::MAX)
}

impl Controller for Bbr {
    fn on_sent(&mut self, bytes: u64) {
        if self.inflight == 0 && self.app_limited {
            // Known limit: a ProbeRTT that ended while idle ends at the next ACK, not before this
            // send, as on_sent has no clock; upgrade if idle restarts show up in ProbeRTT.
            self.idle_restart = true;
            self.extra_acked_interval_start = None;
            self.extra_acked_delivered = 0;
            if self.in_probe_bw() {
                self.set_pacing_rate_with_gain(1.0);
            }
        }
        self.inflight = self.inflight.saturating_add(bytes);
        self.cwnd_limited_now |= self.inflight.saturating_add(self.mds) > self.cwnd;
    }

    fn on_acked(
        &mut self,
        bytes: u64,
        sent: Instant,
        _now: Instant,
        rtt: &RttEstimator,
        app_limited: bool,
    ) {
        self.inflight = self.inflight.saturating_sub(bytes);
        self.app_limited = app_limited;
        self.srtt = rtt.smoothed();
        if self.pacing_rate == 0 {
            // InitPacingRate, once the handshake gave an RTT.
            let srtt = self.srtt.max(Duration::from_millis(1));
            let nominal = super::per_second(initial_window(self.mds), srtt);
            self.pacing_rate = (STARTUP_PACING_GAIN * nominal as f64) as u64;
        }
        if self.recovery_start.is_some_and(|r| sent > r) {
            self.recovery_start = None;
            self.restore_cwnd();
        }
    }

    fn on_rate_sample(&mut self, sample: &RateSample, now: Instant) {
        let mut rs = *sample;
        self.delivered = rs.total_delivered;
        // Known limit: ProbeRTT's app-limited mark lives here, so packets already in flight when it
        // was set count as app-limited too; upgrade if the controller can mark the sampler.
        if self.probe_rtt_app_limited != 0 {
            if self.delivered > self.probe_rtt_app_limited {
                self.probe_rtt_app_limited = 0;
            } else {
                rs.is_app_limited |= rs.prior_delivered < self.probe_rtt_app_limited;
            }
        }
        self.last_tx_in_flight = rs.tx_in_flight;

        // UpdateLatestDeliverySignals
        self.loss_round_start = false;
        self.bw_latest = self.bw_latest.max(rs.delivery_rate);
        self.inflight_latest = self.inflight_latest.max(rs.delivered);
        if rs.prior_delivered >= self.loss_round_delivered {
            self.loss_round_delivered = self.delivered;
            self.loss_round_start = true;
        }

        self.update_congestion_signals(&rs);
        self.update_ack_aggregation(&rs, now);
        self.check_full_bw_reached(&rs);
        self.check_startup_high_loss(&rs);
        if self.state == State::Startup && self.full_bw_reached {
            self.enter_drain();
        }
        self.check_drain_done(now);
        self.update_probe_bw_cycle_phase(&rs, now);
        self.update_min_rtt(&rs, now);
        self.check_probe_rtt(&rs, now);

        // AdvanceLatestDeliverySignals
        if self.loss_round_start {
            self.bw_latest = rs.delivery_rate;
            self.inflight_latest = rs.delivered;
            self.loss_events_in_round = 0;
        }
        self.bw = self.max_bw.min(self.bw_shortterm);

        self.set_pacing_rate_with_gain(self.pacing_gain);
        self.set_cwnd(&rs);
    }

    fn on_packet_lost(&mut self, p: &LostPacket, now: Instant) {
        self.delivered = p.delivered;
        self.note_loss();
        if !self.check_probe_loss || !Self::inflight_too_high(p.lost, p.tx_in_flight) {
            return;
        }
        // InflightAtLoss: where in this packet the loss rate crossed LossThresh.
        let inflight_prev = p.tx_in_flight.saturating_sub(p.size) as f64;
        let lost_prev = p.lost.saturating_sub(p.size) as f64;
        let lost_prefix = (LOSS_THRESH * inflight_prev - lost_prev) / (1.0 - LOSS_THRESH);
        let at_loss = (inflight_prev + lost_prefix).max(0.0) as u64;
        self.handle_inflight_too_high(at_loss, p.is_app_limited, now);
    }

    fn on_lost(&mut self, bytes: u64, largest_lost_sent: Instant, now: Instant, persistent: bool) {
        self.inflight = self.inflight.saturating_sub(bytes);
        if self.recovery_start.is_none_or(|r| largest_lost_sent > r) {
            self.save_cwnd();
            self.recovery_start = Some(now);
        }
        if persistent {
            // OnEnterRTO: QUIC's persistent congestion is what TCP's RTO stands for here.
            self.save_cwnd();
            self.cwnd = self.inflight.saturating_add(self.mds);
        }
    }

    fn on_congestion_event(&mut self, _sent: Instant, now: Instant) {
        // Known limit: a CE mark counts as one loss event, with no per-byte CE fraction (L4S) and no
        // Startup exit of its own (the bandwidth plateau ends Startup); upgrade with an L4S response.
        self.note_loss();
        if self.check_probe_loss {
            self.handle_inflight_too_high(self.last_tx_in_flight, false, now);
        }
    }

    fn on_discarded(&mut self, bytes: u64) {
        self.inflight = self.inflight.saturating_sub(bytes);
    }

    fn set_max_datagram(&mut self, max_datagram: u64) {
        if self.cwnd == initial_window(self.mds) {
            self.cwnd = initial_window(max_datagram);
        }
        self.mds = max_datagram;
        self.cwnd = self.cwnd.max(self.min_pipe_cwnd());
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn bytes_in_flight(&self) -> u64 {
        self.inflight
    }

    fn pacing_rate(&self) -> Option<u64> {
        (self.pacing_rate > 0).then_some(self.pacing_rate)
    }

    #[cfg(test)]
    fn state_name(&self) -> Option<String> {
        Some(format!("{:?}", self.state))
    }

    #[cfg(test)]
    fn inflight_longterm(&self) -> Option<u64> {
        (self.inflight_longterm != INFINITE).then_some(self.inflight_longterm)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const MDS: u64 = 1200;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// Drives a controller with synthetic ACKs, one per round trip.
    struct Feed {
        bbr: Bbr,
        now: Instant,
        delivered: u64,
        lost: u64,
    }

    impl Feed {
        fn new() -> Self {
            Self {
                bbr: Bbr::new(MDS),
                now: Instant::now(),
                delivered: 0,
                lost: 0,
            }
        }

        /// One round trip of `rtt` at `rate`: the ACK's newest packet left a round ago.
        fn round(&mut self, rate: u64, rtt: Duration) -> State {
            self.now += rtt;
            let prior = self.delivered;
            let bytes = volume(rate, rtt).max(1);
            self.delivered += bytes;
            let mut est = RttEstimator::default();
            est.update(rtt, Duration::ZERO);
            self.bbr.on_sent(bytes);
            self.bbr
                .on_acked(bytes, self.now - rtt, self.now, &est, false);
            let rs = RateSample {
                delivery_rate: rate,
                delivered: bytes,
                interval: rtt,
                newly_acked: bytes,
                prior_delivered: prior,
                total_delivered: self.delivered,
                is_app_limited: false,
                tx_in_flight: self.bbr.inflight + bytes,
                lost: std::mem::take(&mut self.lost),
                rtt,
            };
            self.bbr.on_rate_sample(&rs, self.now);
            self.bbr.state()
        }

        /// `n` packets lost in this round, each with 3% of `tx_in_flight` lost since it left.
        fn lose(&mut self, n: u64, tx_in_flight: u64) {
            self.bbr.on_lost(0, self.now, self.now, false);
            for _ in 0..n {
                self.lost += MDS;
                let p = LostPacket {
                    size: MDS,
                    tx_in_flight,
                    lost: tx_in_flight * 3 / 100,
                    is_app_limited: false,
                    delivered: self.delivered,
                };
                self.bbr.on_packet_lost(&p, self.now);
            }
        }

        /// Startup to a plateau at `rate`, then Drain and on into ProbeBW.
        fn reach_probe_bw(&mut self, rate: u64) {
            for r in [rate / 4, rate / 2, rate, rate, rate] {
                assert_eq!(self.round(r, ms(20)), State::Startup);
            }
            self.round(rate, ms(20));
            assert!(self.bbr.in_probe_bw(), "{:?}", self.bbr.state());
        }
    }

    #[test]
    fn startup_ends_after_three_rounds_without_growth() {
        let mut f = Feed::new();
        // A queue's worth stays in flight, so Drain does not end at once.
        f.bbr.on_sent(1_000_000);
        for r in [1_000_000, 2_000_000, 4_000_000] {
            assert_eq!(f.round(r, ms(20)), State::Startup);
        }
        assert_eq!(f.bbr.pacing_gain, STARTUP_PACING_GAIN);
        // Under 25% growth twice, then a third time.
        assert_eq!(f.round(4_500_000, ms(20)), State::Startup);
        assert_eq!(f.round(4_000_000, ms(20)), State::Startup);
        assert_eq!(f.round(4_000_000, ms(20)), State::Drain);
        assert!(f.bbr.full_bw_reached);
        assert_eq!(f.bbr.max_bw, 4_500_000);
        assert_eq!(
            f.bbr.pacing_rate(),
            Some((0.5 * 4_500_000.0 * PACING_MARGIN) as u64)
        );
        // Drain gives up after three rounds even with the queue still there.
        for _ in 0..3 {
            assert_eq!(f.round(4_000_000, ms(20)), State::Drain);
        }
        assert_eq!(f.round(4_000_000, ms(20)), State::ProbeBwDown);
    }

    #[test]
    fn drain_ends_once_inflight_is_down_to_the_bdp() {
        let mut f = Feed::new();
        f.bbr.on_sent(1_000_000);
        for r in [1_000_000, 2_000_000, 4_000_000, 4_000_000, 4_000_000] {
            f.round(r, ms(20));
        }
        assert_eq!(f.round(4_000_000, ms(20)), State::Drain);
        f.bbr.on_discarded(1_000_000);
        // At the BDP, DOWN finds room below it and cruises in the same ACK.
        assert_eq!(f.round(4_000_000, ms(20)), State::ProbeBwCruise);
    }

    #[test]
    fn startup_ends_on_high_loss_but_not_on_a_few_losses() {
        let mut f = Feed::new();
        // Small rounds, so 7200 lost bytes are over 2% of the 128 000 in flight.
        let mut rate = 200_000;
        for _ in 0..3 {
            f.round(rate, ms(20));
            rate *= 2;
        }
        f.lose(5, 200_000);
        assert_eq!(f.round(rate, ms(20)), State::Startup, "five loss events");
        rate *= 2;
        f.round(rate, ms(20));
        f.lose(6, 200_000);
        // Nothing is in flight, so Drain ends in the same ACK.
        assert_eq!(f.round(rate * 2, ms(20)), State::ProbeBwCruise);
        assert!(f.bbr.full_bw_reached);
        assert_eq!(
            f.bbr.inflight_longterm,
            f.bbr.bdp().max(f.bbr.inflight_latest)
        );
        assert!(f.bbr.inflight_longterm < INFINITE);
    }

    #[test]
    fn probe_bw_cycles_cruise_refill_up_down() {
        let mut f = Feed::new();
        f.reach_probe_bw(4_000_000);
        assert_eq!(f.bbr.state(), State::ProbeBwCruise);
        // CRUISE lasts min(BDP in packets, 63) rounds, or 2 to 3 s if that comes first.
        let mut rounds = 0;
        while f.round(4_000_000, ms(20)) == State::ProbeBwCruise {
            rounds += 1;
            assert!(rounds < 70, "still cruising");
        }
        assert!(rounds >= 60, "left CRUISE after {rounds} rounds");
        assert_eq!(f.bbr.state(), State::ProbeBwRefill);
        assert_eq!(f.round(4_000_000, ms(20)), State::ProbeBwUp);
        assert_eq!(f.bbr.pacing_gain, PROBE_UP_PACING_GAIN);
        assert_eq!(f.bbr.cwnd_gain, PROBE_UP_CWND_GAIN);
        assert!(f.bbr.check_probe_loss);
        // UP ends on a plateau: three rounds without 25% growth.
        assert_eq!(f.round(4_000_000, ms(20)), State::ProbeBwUp);
        assert_eq!(f.round(4_000_000, ms(20)), State::ProbeBwUp);
        assert_eq!(f.round(4_000_000, ms(20)), State::ProbeBwDown);
        assert_eq!(f.bbr.pacing_gain, PROBE_DOWN_PACING_GAIN);
    }

    #[test]
    fn cruising_is_judged_against_the_max_bw_bdp() {
        let mut f = Feed::new();
        f.reach_probe_bw(4_000_000);
        // Between the 40 000-byte BDP at the short-term bound and the 80 000-byte one at max_bw.
        f.bbr.bw_shortterm = 2_000_000;
        f.bbr.bw = 2_000_000;
        f.bbr.inflight = 60_000;
        assert!(f.bbr.is_time_to_cruise());
        f.bbr.inflight = 90_000;
        assert!(!f.bbr.is_time_to_cruise());
    }

    #[test]
    fn loss_while_probing_up_sets_inflight_longterm_and_goes_down() {
        let mut f = Feed::new();
        f.reach_probe_bw(4_000_000);
        while f.round(4_000_000, ms(20)) != State::ProbeBwRefill {}
        assert_eq!(f.round(4_000_000, ms(20)), State::ProbeBwUp);
        assert_eq!(f.bbr.inflight_longterm, INFINITE);
        f.lose(1, 100_000);
        assert_eq!(f.bbr.state(), State::ProbeBwDown);
        assert!(f.bbr.prev_probe_too_high);
        // max(InflightAtLoss, 0.7 x the 80 000-byte BDP). Losses reach 2% after
        // 98 800 + (0.02 x 98 800 - 1800) / 0.98 = 98 979 bytes.
        assert_eq!(f.bbr.inflight_longterm, 98_979);
        f.round(4_000_000, ms(20));
        assert!(f.bbr.window() <= f.bbr.inflight_longterm.max(f.bbr.min_pipe_cwnd()));
    }

    #[test]
    fn loss_while_cruising_cuts_the_short_term_model_once_per_round() {
        let mut f = Feed::new();
        f.reach_probe_bw(4_000_000);
        assert_eq!(f.bbr.state(), State::ProbeBwCruise);
        f.lose(1, 80_000);
        f.round(1_000_000, ms(20));
        // max(bw_latest, 0.7 x max_bw), and the last round still delivered 4 MB/s.
        assert_eq!(f.bbr.bw_shortterm, 4_000_000);
        f.lose(1, 80_000);
        f.round(1_000_000, ms(20));
        assert_eq!(f.bbr.bw_shortterm, 2_800_000);
        assert_eq!(f.bbr.bw, 2_800_000);
        assert_eq!(
            f.bbr.pacing_rate(),
            Some((2_800_000.0 * PACING_MARGIN) as u64)
        );
        f.round(1_000_000, ms(20));
        assert_eq!(f.bbr.bw_shortterm, 2_800_000, "no loss, no cut");
        // A CE mark cuts the model the same way.
        f.bbr.on_congestion_event(f.now, f.now);
        f.round(1_000_000, ms(20));
        assert_eq!(f.bbr.bw_shortterm, (0.7 * 2_800_000.0) as u64);
    }

    #[test]
    fn probe_rtt_after_ten_seconds_without_a_lower_rtt() {
        let mut f = Feed::new();
        f.reach_probe_bw(4_000_000);
        let entered = f.now;
        while f.round(4_000_000, ms(25)) != State::ProbeRtt {
            assert!(f.now - entered < Duration::from_secs(11));
        }
        assert!(f.now - entered > Duration::from_secs(9));
        // Half the BDP at the old 20 ms min_rtt.
        assert_eq!(f.bbr.window(), 40_000);
        let start = f.now;
        while f.round(4_000_000, ms(25)) == State::ProbeRtt {}
        assert!(f.now - start >= PROBE_RTT_DURATION);
        assert_eq!(f.bbr.state(), State::ProbeBwCruise);
        assert_eq!(f.bbr.min_rtt, Some(ms(25)));
        assert!(f.bbr.window() > 40_000, "the window comes back");
    }

    #[test]
    fn persistent_congestion_cuts_to_what_is_in_flight() {
        let mut f = Feed::new();
        f.reach_probe_bw(4_000_000);
        f.bbr.on_sent(30_000);
        f.bbr.on_lost(20_000, f.now, f.now, true);
        assert_eq!(f.bbr.window(), 10_000 + MDS);
        assert_eq!(f.bbr.bytes_in_flight(), 10_000);
    }

    #[test]
    fn bbr_survives_extreme_inputs() {
        let now = Instant::now();
        // 65 527 is the largest datagram the connection ever reports.
        for mds in [0, 1, 1200, 65_527] {
            let mut b = Bbr::new(mds);
            let est = RttEstimator::default();
            b.on_sent(u64::MAX);
            b.on_acked(u64::MAX, now, now, &est, true);
            for i in 0..4u64 {
                let rs = RateSample {
                    delivery_rate: [0, 1, u64::MAX, 7].get(i as usize).copied().unwrap_or(0),
                    delivered: u64::MAX,
                    interval: Duration::MAX,
                    newly_acked: u64::MAX,
                    prior_delivered: u64::MAX,
                    total_delivered: u64::MAX,
                    is_app_limited: i % 2 == 0,
                    tx_in_flight: u64::MAX,
                    lost: u64::MAX,
                    rtt: Duration::from_secs((i % 2) << 40),
                };
                let p = LostPacket {
                    size: u64::MAX,
                    tx_in_flight: u64::MAX,
                    lost: u64::MAX,
                    is_app_limited: false,
                    delivered: u64::MAX,
                };
                b.on_packet_lost(&p, now);
                b.on_rate_sample(&rs, now + Duration::from_secs(20 * i));
                b.on_congestion_event(now, now);
                b.on_lost(u64::MAX, now, now, i == 3);
                b.on_sent(u64::MAX);
                b.set_max_datagram(mds);
                let _ = (b.window(), b.available(), b.pacing_rate());
            }
        }
    }
}
