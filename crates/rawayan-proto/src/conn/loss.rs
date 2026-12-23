//! ACK processing, loss detection and timers (RFC 9002).

use super::*;

impl Connection {
    pub(super) fn on_ack(
        &mut self,
        now: Instant,
        id: SpaceId,
        ack: &AckFrame,
    ) -> Result<(), TransportError> {
        let largest = ack.largest();
        if largest >= self.spaces[id].next_pn {
            return Err(TransportError::protocol("ACK for a packet never sent"));
        }
        if id == SpaceId::Data {
            if let Some(skipped) = self.skipped_pn {
                if ack.ranges().iter().any(|r| r.contains(&skipped)) {
                    return Err(TransportError::protocol("ACK for a skipped packet number"));
                }
            }
        }
        let peer_exponent = self
            .peer_params
            .as_ref()
            .map_or(3, |p| p.ack_delay_exponent);
        let peer_max_ack_delay = self.peer_max_ack_delay();
        let space = &mut self.spaces[id];
        let new_largest = space.largest_acked.is_none_or(|l| largest > l);
        space.largest_acked = Some(space.largest_acked.map_or(largest, |l| l.max(largest)));

        let mut newly_acked = false;
        let mut any_eliciting = false;
        let mut largest_sent_at = None;
        let (mut newly_marked, mut newest_sent) = (0, None);
        // Only while the handshake runs does another space have packets in flight.
        let cross = SPACES
            .iter()
            .any(|&o| o != id && !self.spaces[o].sent.is_empty());
        if self.app_limited {
            self.rate.mark_app_limited(self.cc.bytes_in_flight());
        }
        let mut acked = std::mem::take(&mut self.acked_scratch);
        for r in ack.ranges() {
            let mut at = self.spaces[id].sent.position(*r.start());
            while let Some((pn, mut p)) = self.spaces[id].sent.take_next(&mut at, *r.end()) {
                newly_acked = true;
                // Packets from before a migration say nothing about the new path's RTT, ECN or window.
                let current = p.path_gen == self.path_gen;
                any_eliciting |= p.ack_eliciting;
                if current {
                    newest_sent = newest_sent.max(Some(p.time));
                    newly_marked += u64::from(p.ecn);
                    if pn == largest {
                        largest_sent_at = Some(p.time);
                    }
                }
                let space = &mut self.spaces[id];
                if p.in_flight {
                    space.in_flight_bytes = space.in_flight_bytes.saturating_sub(p.size);
                    if current {
                        acked.push((p.size, p.time));
                        if let Some(r) = &p.rate {
                            self.rate.on_acked(pn, p.time, r, p.size, now);
                        }
                    } else {
                        Path::release(&mut self.paths, p.path_gen, p.size);
                    }
                }
                if p.ack_eliciting {
                    space.ack_eliciting_in_flight = space.ack_eliciting_in_flight.saturating_sub(1);
                }
                if cross {
                    for o in SPACES.into_iter().filter(|&o| o != id) {
                        self.spaces[o].on_cross_ack(p.time);
                    }
                }
                let size = p.size as usize;
                if current && p.mtu_probe {
                    if self.mtud.on_probe_acked(now, pn, size) {
                        self.cc.set_max_datagram(self.mtud.current as u64);
                    }
                } else if current && size > BASE_MTU {
                    self.mtud.on_large_acked(size);
                }
                if id == SpaceId::Data {
                    if let Some(k) = &mut self.one_rtt {
                        if pn >= k.first_tx_in_phase {
                            k.tx_phase_acked = true;
                        }
                    }
                }
                self.streams.on_acked(&mut p.streams);
                self.recycle_frames(p.streams);
            }
        }
        self.spaces[id].sent.trim_front();
        if id == SpaceId::Data {
            self.streams.trim_idle(now);
        }
        // Nothing left in flight: keep a couple of records for the next request, free the rest.
        if id == SpaceId::Data
            && self.spaces[id].sent.is_empty()
            && self.frame_pool.len() > IDLE_FRAME_POOL
        {
            self.frame_pool.truncate(IDLE_FRAME_POOL);
            self.frame_pool.shrink_to(IDLE_FRAME_POOL);
            acked.shrink_to(IDLE_ACKED);
        }
        if !newly_acked {
            self.acked_scratch = acked;
            return Ok(());
        }
        if let Some(sent) = largest_sent_at.filter(|_| any_eliciting) {
            let latest = now.saturating_duration_since(sent);
            let ack_delay = if id == SpaceId::Data {
                let raw = Duration::from_micros(ack.ack_delay.saturating_mul(1 << peer_exponent));
                if self.handshake_confirmed {
                    raw.min(peer_max_ack_delay)
                } else {
                    raw
                }
            } else {
                Duration::ZERO
            };
            self.rtt.update(latest, ack_delay);
            self.first_rtt_sample.get_or_insert(now);
        }
        if id == SpaceId::Handshake && self.side == Side::Client {
            self.peer_validated_address = true;
        }
        if let Some(t) = newest_sent {
            self.process_ecn(now, id, ack.ecn, new_largest, newly_marked, t);
        }
        self.detect_lost(now, id);
        // After the cuts above, so packets sent before a new recovery period do not grow the window.
        for &(bytes, sent) in &acked {
            self.cc
                .on_acked(bytes, sent, now, &self.rtt, self.app_limited);
        }
        let any_acked = !acked.is_empty();
        acked.clear();
        self.acked_scratch = acked;
        if any_acked {
            let min_rtt = self
                .first_rtt_sample
                .map_or(Duration::ZERO, |_| self.rtt.min());
            if let Some(rs) = self.rate.sample(now, min_rtt) {
                self.cc.on_rate_sample(&rs, now);
            }
        }
        if self.peer_completed_address_validation() {
            self.pto_count = 0;
        }
        self.set_loss_timer(now);
        qlog!(self, q => q.metrics(
            now,
            self.cc.window(),
            SPACES.iter().map(|&s| self.spaces[s].in_flight_bytes).sum(),
            self.rtt.smoothed(),
            self.rtt.latest(),
        ));
        Ok(())
    }

    /// ECN validation (RFC 9000 §13.4.2.1) and the response to CE (RFC 9002 §7.1, B.7) for an
    /// ACK that newly acknowledged packets, the newest of them sent at `newest_sent`.
    pub(super) fn process_ecn(
        &mut self,
        now: Instant,
        id: SpaceId,
        counts: Option<EcnCounts>,
        new_largest: bool,
        newly_marked: u64,
        newest_sent: Instant,
    ) {
        if matches!(self.ecn, EcnState::Failed(_)) {
            return;
        }
        let space = &mut self.spaces[id];
        if !new_largest {
            // RFC 9000 §13.4.2.1: such an ACK never fails validation, but RFC 9002 B.7 still reacts to its CE count.
            if let Some(c) = counts.filter(|c| c.ce > space.ecn_acked.ce) {
                space.ecn_acked.ce = c.ce;
                self.cc.on_congestion_event(newest_sent, now);
            }
            return;
        }
        let checked = match counts {
            Some(c) => {
                ecn::validate(space.ecn_acked, c, newly_marked, space.ecn_sent).map(|ce| (c, ce))
            }
            None if newly_marked > 0 => Err(EcnFailure::MissingCounts),
            None => return,
        };
        match checked {
            Err(e) => self.ecn = EcnState::Failed(e),
            Ok((c, ce)) => {
                space.ecn_acked = c;
                if newly_marked > 0 {
                    self.ecn = EcnState::Capable;
                }
                if ce > 0 {
                    // The controller ignores packets sent before its last cut, so one round trip cuts once.
                    self.cc.on_congestion_event(newest_sent, now);
                }
            }
        }
    }

    pub(super) fn detect_lost(&mut self, now: Instant, id: SpaceId) {
        let loss_delay = self.rtt.loss_delay();
        let peer_max_ack_delay = self.peer_max_ack_delay();
        let space = &mut self.spaces[id];
        space.loss_time = None;
        let Some(largest_acked) = space.largest_acked else {
            return;
        };
        let lost_before = now.checked_sub(loss_delay);
        let mut any_lost = false;
        let mut bytes = 0;
        let mut probe_bytes = 0;
        let mut smallest_lost = None;
        let mut latest: Option<Instant> = None;
        let mut persistent =
            PersistentCongestion::new(&self.rtt, peer_max_ack_delay, self.first_rtt_sample);
        for (pn, slot) in &mut space.sent.0 {
            if *pn > largest_acked {
                break;
            }
            let Some(p) = slot.as_ref() else {
                // Lost packets leave as a prefix and get trimmed, so a hole here was acknowledged.
                persistent.on_acked_between();
                continue;
            };
            if lost_before.is_none_or(|t| p.time > t) && largest_acked < *pn + PACKET_THRESHOLD {
                let t = p.time + loss_delay;
                space.loss_time = Some(space.loss_time.map_or(t, |l| l.min(t)));
                continue;
            }
            let Some(mut p) = slot.take() else { continue };
            qlog!(self, q => q.lost(now, packet_kind(id, p.zero_rtt), *pn));
            // Losses on a path the connection left neither cut the new window nor mean a black hole.
            let current = p.path_gen == self.path_gen;
            if p.cross_acked {
                persistent.on_acked_between();
            }
            if !p.mtu_probe {
                self.stats.packets_lost += 1;
                self.stats.bytes_lost += p.size;
            }
            if p.mtu_probe {
                // RFC 9000 §14.4: a lost probe says nothing about congestion.
                if current {
                    self.mtud.on_probe_lost(now, *pn, p.size as usize);
                    probe_bytes += p.size;
                } else {
                    Path::release(&mut self.paths, p.path_gen, p.size);
                }
                space.in_flight_bytes = space.in_flight_bytes.saturating_sub(p.size);
                space.ack_eliciting_in_flight = space.ack_eliciting_in_flight.saturating_sub(1);
                continue;
            }
            if p.path_challenge && current {
                if let Some(c) = &mut self.challenge {
                    c.pending = true;
                }
            }
            any_lost |= current;
            if p.in_flight {
                if current {
                    bytes += p.size;
                    if let Some(r) = &p.rate {
                        let lost = self.rate.on_lost(r, p.size);
                        self.cc.on_packet_lost(&lost, now);
                    }
                } else {
                    Path::release(&mut self.paths, p.path_gen, p.size);
                }
                space.in_flight_bytes = space.in_flight_bytes.saturating_sub(p.size);
            }
            if p.ack_eliciting {
                space.ack_eliciting_in_flight = space.ack_eliciting_in_flight.saturating_sub(1);
            }
            if p.ack_eliciting && current {
                smallest_lost = Some(smallest_lost.map_or(p.size, |s: u64| s.min(p.size)));
                latest = Some(latest.map_or(p.time, |l| l.max(p.time)));
                persistent.on_lost(p.time);
            }
            for r in p.crypto {
                space.crypto_to_send.insert(r);
            }
            space.pending.handshake_done |= p.handshake_done;
            space.pending.new_token |= p.new_token;
            let issued = &self.local_cids.issued;
            space
                .pending
                .new_cids
                .extend(p.new_cids.into_iter().filter(|s| issued.contains_key(s)));
            for s in p.retire_cids {
                if !space.pending.retire_cids.contains(&s) {
                    space.pending.retire_cids.push(s);
                }
            }
            // An older round lost on the way is stale; the newest one went in a later packet.
            space.pending.candidates |=
                p.candidates != 0 && p.candidates == self.local_candidates.round;
            self.streams.on_lost(&mut p.streams);
            if self.frame_pool.len() < FRAME_POOL && p.streams.poolable() {
                p.streams.clear();
                self.frame_pool.push(p.streams);
            }
        }
        space.sent.trim_front();
        self.cc.on_discarded(probe_bytes);
        if let Some(s) = smallest_lost {
            if self.mtud.on_loss_burst(now, s as usize) {
                self.cc.set_max_datagram(BASE_MTU as u64);
            }
        }
        if !any_lost {
            return;
        }
        if let Some(l) = latest {
            let persistent = persistent.found();
            if persistent {
                self.rtt.reset_min();
            }
            self.cc.on_lost(bytes, l, now, persistent);
        } else {
            self.cc.on_discarded(bytes);
        }
    }

    pub(super) fn recycle_frames(&mut self, mut frames: SentFrames) {
        if self.frame_pool.len() < FRAME_POOL && frames.poolable() {
            frames.clear();
            self.frame_pool.push(frames);
        }
    }

    pub(super) fn peer_completed_address_validation(&self) -> bool {
        self.side == Side::Server || self.handshake_confirmed || self.peer_validated_address
    }

    pub(super) fn ack_eliciting_in_flight(&self) -> bool {
        SPACES
            .iter()
            .any(|&id| self.spaces[id].ack_eliciting_in_flight > 0)
    }

    pub(super) fn peer_max_ack_delay(&self) -> Duration {
        Duration::from_millis(self.peer_params.as_ref().map_or(25, |p| p.max_ack_delay_ms))
    }

    pub(super) fn pto(&self) -> Duration {
        self.rtt.pto_base() + self.peer_max_ack_delay()
    }

    pub(super) fn pto_time_and_space(&self, now: Instant) -> Option<(Instant, SpaceId)> {
        let backoff = 1u32 << self.pto_count.min(MAX_PTO_BACKOFF);
        let mut duration = self.rtt.pto_base() * backoff;
        if !self.ack_eliciting_in_flight() {
            let id = if self.spaces[SpaceId::Handshake].keys.is_some() {
                SpaceId::Handshake
            } else {
                SpaceId::Initial
            };
            return Some((now + duration, id));
        }
        let mut best: Option<(Instant, SpaceId)> = None;
        let window_full = self.cc.available() < self.mtud.current as u64;
        for id in SPACES {
            let space = &self.spaces[id];
            // Lost CRYPTO data behind a window full of unacknowledgeable 1-RTT packets goes out as a probe.
            let stuck = window_full && space.crypto_waits(id);
            if space.ack_eliciting_in_flight == 0 && !stuck {
                continue;
            }
            if id == SpaceId::Data {
                if !self.handshake_confirmed {
                    return best;
                }
                duration += self.peer_max_ack_delay() * backoff;
            }
            let t = space.last_ack_eliciting_sent.unwrap_or(now) + duration;
            if best.is_none_or(|(b, _)| t < b) {
                best = Some((t, id));
            }
        }
        best
    }

    pub(super) fn earliest_loss_time(&self) -> Option<(Instant, SpaceId)> {
        SPACES
            .iter()
            .filter_map(|&id| self.spaces[id].loss_time.map(|t| (t, id)))
            .min_by_key(|(t, _)| *t)
    }

    pub(super) fn at_amplification_limit(&self) -> bool {
        self.side == Side::Server
            && !self.address_validated
            && self.bytes_sent >= self.bytes_received * 3
    }

    pub(super) fn set_loss_timer(&mut self, now: Instant) {
        if self.is_closed() {
            self.loss_timer = None;
            return;
        }
        if let Some((t, _)) = self.earliest_loss_time() {
            self.loss_timer = Some(t);
            return;
        }
        if self.at_amplification_limit()
            || (!self.ack_eliciting_in_flight() && self.peer_completed_address_validation())
        {
            self.loss_timer = None;
            return;
        }
        self.loss_timer = self.pto_time_and_space(now).map(|(t, _)| t);
    }

    pub(super) fn on_loss_timeout(&mut self, now: Instant) {
        if let Some((_, id)) = self.earliest_loss_time() {
            self.detect_lost(now, id);
            self.set_loss_timer(now);
            return;
        }
        let id = if !self.ack_eliciting_in_flight() {
            if self.spaces[SpaceId::Handshake].keys.is_some() {
                SpaceId::Handshake
            } else {
                SpaceId::Initial
            }
        } else {
            match self.pto_time_and_space(now) {
                Some((_, id)) => id,
                None => return,
            }
        };
        // RFC 9000 §13.4.2: the path may drop ECT packets, so testing stops and the probes go unmarked.
        if let EcnState::Testing { .. } = self.ecn {
            self.ecn = EcnState::Unknown;
        }
        let probes = if self.ack_eliciting_in_flight() { 2 } else { 1 };
        // RFC 9002 §6.2.4: probe the other handshake spaces with data in flight too, coalesced.
        for s in SPACES {
            let space = &mut self.spaces[s];
            let pending = space.ack_eliciting_in_flight > 0 || space.crypto_waits(s);
            if s == id || (s != SpaceId::Data && pending) {
                space.requeue_unacked_handshake();
                space.probes = probes;
            }
        }
        self.pto_count += 1;
        self.stats.ptos += 1;
        if self.pto_count >= 2 {
            self.fall_back();
        }
        self.set_loss_timer(now);
    }

    /// RFC 9002 §6.2.4: a probe with nothing new to send resends unacknowledged data, not just a PING.
    pub(super) fn queue_probe_data(&mut self, id: SpaceId) {
        let space = &mut self.spaces[id];
        if space.crypto_to_send.is_empty() {
            space.requeue_unacked_handshake();
        }
        if id != SpaceId::Data || self.streams.wants_send() {
            return;
        }
        // The oldest frames move to the probe, so an ACK of either copy is not counted twice.
        for p in space.sent.0.iter_mut().filter_map(|(_, p)| p.as_mut()) {
            self.streams.on_lost(&mut p.streams);
            if self.streams.wants_send() {
                return;
            }
        }
    }

    pub(super) fn idle_timeout(&self) -> Option<Duration> {
        let local = self.config.transport.max_idle_timeout;
        let peer = Duration::from_millis(
            self.peer_params
                .as_ref()
                .map_or(0, |p| p.max_idle_timeout_ms),
        );
        let t = match (local.is_zero(), peer.is_zero()) {
            (true, true) => return None,
            (true, false) => peer,
            (false, true) => local,
            (false, false) => local.min(peer),
        };
        Some(t.max(self.pto() * 3))
    }

    /// When to call [`Self::handle_timeout`] next; `None` once drained.
    pub fn poll_timeout(&self) -> Option<Instant> {
        match self.state {
            State::Drained => None,
            State::Closing { until } | State::Draining { until } => Some(until),
            State::Handshake | State::Established => {
                // An ACK the amplification limit holds back waits for more bytes, not for a timer.
                let blocked = self.at_amplification_limit();
                let ack = SPACES.iter().filter_map(|&id| {
                    let s = &self.spaces[id];
                    (s.unacked_eliciting > 0 && !blocked)
                        .then_some(s.ack_deadline)
                        .flatten()
                });
                let key_discard = self
                    .one_rtt
                    .as_ref()
                    .and_then(|k| k.prev_remote.as_ref().and_then(|p| p.1));
                [
                    self.loss_timer,
                    self.idle_deadline,
                    key_discard,
                    self.pace_wake,
                    self.challenge.as_ref().map(|c| c.deadline),
                    self.path_timer(),
                    self.keep_alive_at(),
                ]
                .into_iter()
                .flatten()
                .chain(ack)
                .min()
            }
        }
    }

    /// Runs the timers due at `now`.
    pub fn handle_timeout(&mut self, now: Instant) {
        enter_span!(self);
        match self.state {
            State::Drained => return,
            State::Closing { until } | State::Draining { until } => {
                if now >= until {
                    self.drain_now();
                }
                return;
            }
            State::Handshake | State::Established => {}
        }
        if self.idle_deadline.is_some_and(|d| now >= d) {
            self.events
                .push_back(Event::ConnectionLost(ConnectionError::TimedOut));
            self.drain_now();
            return;
        }
        if let Some(k) = &mut self.one_rtt {
            if k.prev_remote
                .as_ref()
                .is_some_and(|p| p.1.is_some_and(|d| now >= d))
            {
                k.prev_remote = None;
            }
        }
        if self.challenge.as_ref().is_some_and(|c| now >= c.deadline) {
            self.abandon_path(now);
            self.set_loss_timer(now);
        }
        self.on_path_timeout(now);
        if self.keep_alive_at().is_some_and(|t| now >= t) {
            self.ping();
        }
        if self.loss_timer.is_some_and(|t| now >= t) {
            self.on_loss_timeout(now);
        }
    }

    /// When the next keep-alive PING is due: that long after the last ack-eliciting 1-RTT packet.
    pub(super) fn keep_alive_at(&self) -> Option<Instant> {
        let interval = self.config.transport.keep_alive_interval?;
        let space = &self.spaces[SpaceId::Data];
        if !self.handshake_confirmed || space.pending.ping {
            return None;
        }
        Some(space.last_ack_eliciting_sent? + interval)
    }

    pub(super) fn drain_now(&mut self) {
        if self.state != State::Drained {
            self.state = State::Drained;
            self.endpoint_events.push_back(EndpointEvent::Drained);
        }
        self.loss_timer = None;
    }

    pub(super) fn close_with_error(&mut self, now: Instant, e: TransportError) {
        if self.is_closed() {
            return;
        }
        self.events
            .push_back(Event::ConnectionLost(ConnectionError::Local(e.clone())));
        self.enter_closing(now, Close::Transport(e));
    }

    pub(super) fn enter_closing(&mut self, now: Instant, close: Close) {
        self.close = Some(close);
        self.close_pending = true;
        self.state = State::Closing {
            until: now + self.pto() * 3,
        };
        self.loss_timer = None;
    }
}
