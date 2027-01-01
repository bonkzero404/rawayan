//! Send path: packet assembly and datagram coalescing.

use super::*;

impl Connection {
    /// Writes the next datagram into `buf`. Call until it returns `None`.
    pub fn poll_transmit(&mut self, now: Instant, buf: &mut Vec<u8>) -> Option<Transmit> {
        self.poll_transmit_batch(now, buf, 1)
    }

    /// Like [`Self::poll_transmit`], but writes up to `max_segments` datagrams
    /// back to back for one GSO send, described by `segment_size`. Only
    /// full-size 1-RTT datagrams are batched. A GSO caller keeps
    /// `max_segments * max_datagram_size()` within its platform limit.
    pub fn poll_transmit_batch(
        &mut self,
        now: Instant,
        buf: &mut Vec<u8>,
        max_segments: usize,
    ) -> Option<Transmit> {
        enter_span!(self);
        buf.clear();
        // Read before writing: write_packet records the same choice, and the state only moves once the batch is done.
        let ecn = self.ecn.marking().then_some(EcnCodepoint::Ect0);
        let (first, batchable, off_path) = self.write_datagram(now, buf, false)?;
        if let Some(destination) = off_path {
            self.stats.datagrams_sent += 1;
            self.stats.bytes_sent += buf.len() as u64;
            // Unmarked: ECN counts only what the active path carried.
            return Some(Transmit {
                destination,
                size: buf.len(),
                segment_size: None,
                ecn: None,
            });
        }
        let mut segments = 1;
        if batchable && first == self.mtud.current {
            while segments < max_segments {
                let Some((len, ..)) = self.write_datagram(now, buf, true) else {
                    break;
                };
                segments += 1;
                if len < first {
                    break;
                }
            }
        }
        if ecn.is_some() {
            self.ecn.on_marked(segments);
        }
        // Once per batch: nothing between the datagrams reads the timer.
        self.set_loss_timer(now);
        self.stats.datagrams_sent += segments as u64;
        self.stats.bytes_sent += buf.len() as u64;
        Some(Transmit {
            destination: self.remote,
            size: buf.len(),
            segment_size: (segments > 1).then_some(first),
            ecn,
        })
    }

    /// Appends one datagram to `buf` and returns its length, whether 1-RTT segments may follow
    /// it, and its destination if that is not the active path. A `batch` segment is only ever a
    /// 1-RTT datagram.
    pub(super) fn write_datagram(
        &mut self,
        now: Instant,
        buf: &mut Vec<u8>,
        batch: bool,
    ) -> Option<(usize, bool, Option<SocketAddr>)> {
        self.pace_wake = None;
        let start = buf.len();
        // One allocation for a fresh buffer instead of a chain of regrowths.
        buf.reserve(self.mtud.max);
        let closing = match self.state {
            State::Drained | State::Draining { .. } => return None,
            State::Closing { .. } => {
                if !self.close_pending || batch {
                    return None;
                }
                true
            }
            State::Handshake | State::Established => false,
        };
        self.try_key_update(false);

        let probing = SPACES.iter().any(|&id| self.spaces[id].probes > 0);
        // PTO probes stay at 1200 bytes, so they get through a black hole and expose it.
        let mtu = if probing { BASE_MTU } else { self.mtud.current };
        let mut size = mtu;
        if self.side == Side::Server && !self.address_validated {
            let allowance = (self.bytes_received * 3).saturating_sub(self.bytes_sent);
            size = size.min(allowance as usize);
        }
        let cwnd_blocked = self.cc.available() < self.mtud.current as u64;
        let pace_at = if cwnd_blocked || closing {
            None
        } else {
            let window = self.cc.window();
            let rate = self.cc.pacing_rate();
            self.pacer.delay(
                now,
                self.mtud.current as u64,
                window,
                self.rtt.smoothed(),
                rate,
            )
        };
        let congestion_blocked = cwnd_blocked || pace_at.is_some();
        if pace_at.is_some()
            && (self.streams.wants_send()
                || (self.handshake_complete && !self.datagrams_out.q.is_empty())
                || SPACES
                    .iter()
                    .any(|&id| self.spaces[id].has_eliciting_data()))
        {
            self.pace_wake = pace_at;
        }
        // RFC 9002 §7.8: the window is in use only while it, or the pacer with data waiting, holds sending back.
        self.app_limited = !cwnd_blocked && self.pace_wake.is_none();

        if !batch && !closing {
            let remote = self.remote;
            let mut off_path = None;
            loop {
                let responses = &mut self.spaces[SpaceId::Data].pending.path_responses;
                let Some(i) = responses.iter().position(|r| r.1 != remote) else {
                    break;
                };
                let Some((data, to, room, reuse_ok)) = responses.remove(i) else {
                    break;
                };
                // The answer goes on that address's own peer CID, or the active one where §9.5
                // allows it; otherwise it is dropped.
                let active = self.remote_cids.active();
                if let Some(dcid) = self.path_cid(to).or(reuse_ok.then_some(active)) {
                    off_path = Some((data, to, room, room, false, dcid));
                    break;
                }
            }
            if off_path.is_none() {
                off_path = self
                    .due_probe(now)
                    .map(|(data, to, limit, pad, dcid)| (data, to, limit, pad, true, dcid));
            }
            if let Some((data, to, limit, pad, challenge, dcid)) = off_path {
                let probe = Probe::OffPath {
                    data,
                    challenge,
                    dcid,
                };
                let (end, pad_to) = (start + limit, start + pad);
                if self.write_packet(now, SpaceId::Data, buf, end, pad_to, false, false, probe) {
                    // One answer per datagram there, even for challenges queued while it was the
                    // active path, keeps that address within three times what it sent (§8).
                    if !challenge {
                        self.spaces[SpaceId::Data]
                            .pending
                            .path_responses
                            .retain(|r| r.1 != to);
                    }
                    let len = buf.len() - start;
                    self.sent_off_path(now, to, len, challenge);
                    return Some((len, false, Some(to)));
                }
            }
        }

        // An unvalidated path gets no MTU probe: probes ignore the amplification allowance.
        if !batch
            && !closing
            && !congestion_blocked
            && self.handshake_confirmed
            && self.address_validated
        {
            if let Some(probe) = self.mtud.probe_size(now) {
                if self.cc.available() >= probe as u64
                    && self.write_packet(
                        now,
                        SpaceId::Data,
                        buf,
                        start + probe,
                        start + probe,
                        false,
                        false,
                        Probe::Mtu,
                    )
                {
                    self.bytes_sent += (buf.len() - start) as u64;
                    self.set_loss_timer(now);
                    return Some((buf.len() - start, false, None));
                }
            }
        }

        let wanted = |id: SpaceId| {
            let s = &self.spaces[id];
            let zero_rtt = self.side == Side::Client
                && id == SpaceId::Data
                && s.keys.is_none()
                && self.zero_rtt.is_some();
            if s.keys.is_none() && !zero_rtt {
                return false;
            }
            if zero_rtt {
                return !closing && self.streams.wants_send() && !congestion_blocked;
            }
            if closing {
                // RFC 9000 §10.2.3: before confirmation, close in every space the peer might read.
                return id == SpaceId::Data || !self.handshake_confirmed;
            }
            let challenge = self.challenge.as_ref().is_some_and(|c| c.pending);
            let datagrams = self.handshake_complete && !self.datagrams_out.q.is_empty();
            let app = (self.streams.wants_send() || datagrams) && !self.validating_preferred();
            let has_data = s.has_eliciting_data() || (id == SpaceId::Data && (app || challenge));
            let eliciting = has_data && (!congestion_blocked || s.probes > 0);
            eliciting || (id == SpaceId::Data && challenge) || s.wants_ack(now)
        };
        let mut chosen = SPACES.map(|id| wanted(id).then_some(id));
        let mut pad_initial = chosen[0].is_some()
            && (self.side == Side::Client || self.spaces[SpaceId::Initial].has_eliciting_data());
        if pad_initial && size < MIN_INITIAL_SIZE {
            // A padded Initial does not fit the amplification allowance yet, but a Handshake probe
            // may, and it is what makes a client resend a lost Finished.
            // Its probe stays pending, so the Initial goes out once the client's next bytes allow it.
            (chosen[0], pad_initial) = (None, false);
        }
        let last = chosen.iter().rposition(Option::is_some)?;
        let one_rtt = chosen == [None, None, Some(SpaceId::Data)]
            && self.spaces[SpaceId::Data].keys.is_some()
            && !closing;
        if batch && !one_rtt {
            return None;
        }
        // RFC 9000 §8.2.1-8.2.2: PATH_CHALLENGE and PATH_RESPONSE datagrams are 1200 bytes, or as
        // much as the amplification limit allows.
        // Only when one goes in this datagram: on the active path, and a response only when
        // congestion does not hold it back.
        let remote = self.remote;
        let data = &self.spaces[SpaceId::Data];
        let pad_challenge = !closing
            && chosen[2].is_some()
            && (self.challenge.as_ref().is_some_and(|c| c.pending)
                || (!congestion_blocked || data.probes > 0)
                    && data.pending.path_responses.iter().any(|r| r.1 == remote));
        let mut sent_handshake = false;
        for (i, id) in chosen.into_iter().enumerate() {
            let Some(id) = id else { continue };
            let pad_to = if i == last && (pad_initial || pad_challenge) {
                start + MIN_INITIAL_SIZE.min(size)
            } else {
                0
            };
            if self.write_packet(
                now,
                id,
                buf,
                start + size,
                pad_to,
                closing,
                congestion_blocked,
                Probe::None,
            ) && id == SpaceId::Handshake
            {
                sent_handshake = true;
            }
        }
        if closing {
            self.close_pending = false;
            self.close_sent_at = Some(now);
        }
        // Nothing written, or a space ran out of packet numbers on the way: nothing leaves.
        if buf.len() == start || self.state == State::Drained {
            buf.truncate(start);
            return None;
        }
        if sent_handshake && self.side == Side::Client {
            // RFC 9001 §4.9.1: a client drops Initial keys once it sends a Handshake packet.
            self.discard_space(SpaceId::Initial);
        }
        let len = buf.len() - start;
        self.bytes_sent += len as u64;
        Some((len, one_rtt, None))
    }

    /// Ends the connection without a CONNECTION_CLOSE or any later packet (RFC 9000 §12.3).
    #[cold]
    fn out_of_packet_numbers(&mut self) {
        if !self.is_closed() {
            let code = TransportErrorCode::INTERNAL_ERROR;
            let e = TransportError::new(code, "packet numbers exhausted");
            self.events
                .push_back(Event::ConnectionLost(ConnectionError::Local(e)));
        }
        self.drain_now();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn write_packet(
        &mut self,
        now: Instant,
        id: SpaceId,
        buf: &mut Vec<u8>,
        limit: usize,
        pad_to: usize,
        closing: bool,
        congestion_blocked: bool,
        probe: Probe,
    ) -> bool {
        let start = buf.len();
        if id == SpaceId::Data && self.skipped_pn == Some(self.spaces[id].next_pn) {
            self.spaces[id].next_pn += 1;
        }
        let pn = self.spaces[id].next_pn;
        // RFC 9000 §12.3: this one compare covers every space and kind of packet.
        if pn >= VARINT_MAX {
            self.out_of_packet_numbers();
            return false;
        }
        let pn_len = packet_number_len(pn, self.spaces[id].largest_acked);
        let dcid = match probe {
            Probe::OffPath { dcid, .. } => dcid,
            _ => self.remote_cids.active(),
        };
        let zero_rtt =
            self.side == Side::Client && id == SpaceId::Data && self.spaces[id].keys.is_none();
        let mut len_pos = None;
        match id {
            SpaceId::Data if !zero_rtt => {
                buf.push(0x40 | (u8::from(self.key_phase()) << 2) | (pn_len as u8 - 1));
                buf.extend_from_slice(dcid.as_slice());
            }
            _ => {
                let ty = match id {
                    SpaceId::Initial => 0,
                    SpaceId::Data => 1,
                    SpaceId::Handshake => 2,
                };
                buf.push(0xc0 | (ty << 4) | (pn_len as u8 - 1));
                buf.extend_from_slice(&VERSION_1.to_be_bytes());
                buf.push(dcid.len() as u8);
                buf.extend_from_slice(dcid.as_slice());
                let scid = self.local_cids.issued.get(&0).copied().unwrap_or_default();
                buf.push(scid.len() as u8);
                buf.extend_from_slice(scid.as_slice());
                if id == SpaceId::Initial {
                    put_varint_prefixed(buf, &self.initial_token);
                }
                len_pos = Some(buf.len());
                buf.extend_from_slice(&[0x40, 0x00]);
            }
        }
        let pn_offset = buf.len() - start;
        buf.extend_from_slice(pn.to_be_bytes().get(8 - pn_len..).unwrap_or_default());
        let payload_start = buf.len();
        let budget_end = limit.saturating_sub(TAG_LEN);
        if budget_end < payload_start + 8 {
            buf.truncate(start);
            return false;
        }

        let mut sent = SentPacket {
            time: now,
            size: 0,
            ack_eliciting: false,
            in_flight: false,
            zero_rtt: false,
            mtu_probe: false,
            path_challenge: false,
            path_gen: self.path_gen,
            ecn: self.ecn.marking() && !matches!(probe, Probe::OffPath { .. }),
            rate: None,
            cross_acked: false,
            crypto: Vec::new(),
            handshake_done: false,
            new_token: false,
            new_cids: Vec::new(),
            retire_cids: Vec::new(),
            candidates: 0,
            streams: SentFrames::default(),
        };
        let fits = |buf: &Vec<u8>, frame: &[u8]| buf.len() + frame.len() <= budget_end;

        if closing {
            let frame = match &self.close {
                Some(Close::Application { code, reason }) if id == SpaceId::Data => {
                    Frame::ConnectionClose {
                        error_code: *code,
                        frame_type: None,
                        reason,
                    }
                }
                // RFC 9000 §10.2.3: application closes travel as APPLICATION_ERROR in long headers.
                Some(Close::Application { .. }) => Frame::ConnectionClose {
                    error_code: TransportErrorCode::APPLICATION_ERROR.0,
                    frame_type: Some(0),
                    reason: &[],
                },
                Some(Close::Transport(e)) => Frame::ConnectionClose {
                    error_code: e.code.0,
                    frame_type: Some(e.frame_type.unwrap_or(0)),
                    reason: e
                        .reason
                        .as_bytes()
                        .get(..e.reason.len().min(128))
                        .unwrap_or_default(),
                },
                None => Frame::ConnectionClose {
                    error_code: 0,
                    frame_type: Some(0),
                    reason: &[],
                },
            };
            frame.encode_within(buf, budget_end);
        } else if probe == Probe::Mtu {
            buf.push(0x01);
            sent.ack_eliciting = true;
            sent.mtu_probe = true;
        } else if let Probe::OffPath {
            data,
            challenge,
            dcid: to_cid,
        } = probe
        {
            if challenge {
                Frame::PathChallenge(data).encode(buf);
            } else {
                Frame::PathResponse(data).encode(buf);
            }
            if !challenge && self.side == Side::Server && to_cid != self.remote_cids.active() {
                // RFC 9000 §9.6.2: a server probes toward a client that reached its preferred address.
                // The move that follows starts its own validation, so the answer to this one goes unused.
                let mut own = [0u8; 8];
                self.rng.fill(&mut own);
                Frame::PathChallenge(own).encode_within(buf, budget_end);
            }
            sent.ack_eliciting = true;
        } else {
            if self.spaces[id].probes > 0 {
                self.queue_probe_data(id);
            }
            let datagram_room = self.max_datagram_payload().unwrap_or(0);
            let ack_exponent = u32::from(self.config.transport.ack_delay_exponent);
            let held = self.validating_preferred();
            let space = &mut self.spaces[id];
            if space.unacked_eliciting > 0 {
                if let Some(ack) = build_ack(space, now, ack_exponent) {
                    let frame = Frame::Ack(ack);
                    if frame.encode_within(buf, budget_end) {
                        space.unacked_eliciting = 0;
                        space.ack_immediately = false;
                        space.ack_deadline = None;
                    }
                    if let Frame::Ack(ack) = frame {
                        space.ack_ranges = ack.into_ranges();
                    }
                }
            }
            let may_elicit = !congestion_blocked || space.probes > 0;
            // A path check does not wait for a window that the old path's flight may be filling.
            let challenge_due =
                id == SpaceId::Data && self.challenge.as_ref().is_some_and(|c| c.pending);
            if may_elicit || challenge_due {
                // Responses for other addresses leave in their own datagrams (`Probe::OffPath`).
                let remote = self.remote;
                let responses = &mut space.pending.path_responses;
                while let Some(i) = responses.iter().position(|r| r.1 == remote) {
                    let Some(&(data, ..)) = responses.get(i) else {
                        break;
                    };
                    if !Frame::PathResponse(data).encode_within(buf, budget_end) {
                        break;
                    }
                    responses.remove(i);
                    sent.ack_eliciting = true;
                }
                if let Some(c) = self.challenge.as_mut().filter(|_| challenge_due) {
                    if Frame::PathChallenge(c.data).encode_within(buf, budget_end) {
                        c.pending = false;
                        sent.path_challenge = true;
                        sent.ack_eliciting = true;
                    }
                }
            }
            if may_elicit {
                if space.pending.handshake_done && fits(buf, &[0x1e]) {
                    buf.push(0x1e);
                    space.pending.handshake_done = false;
                    sent.handshake_done = true;
                    sent.ack_eliciting = true;
                }
                if space.pending.new_token {
                    let frame = Frame::NewToken {
                        token: &self.new_token,
                    };
                    if frame.encode_within(buf, budget_end) {
                        space.pending.new_token = false;
                        sent.new_token = true;
                        sent.ack_eliciting = true;
                    }
                }
                while let Some(&seq) = space.pending.new_cids.first() {
                    let Some(cid) = self.local_cids.issued.get(&seq).copied() else {
                        space.pending.new_cids.remove(0);
                        continue;
                    };
                    let frame = Frame::NewConnectionId {
                        seq,
                        retire_prior_to: 0,
                        cid,
                        reset_token: self.config.reset_token(&cid),
                    };
                    if !frame.encode_within(buf, budget_end) {
                        break;
                    }
                    space.pending.new_cids.remove(0);
                    sent.new_cids.push(seq);
                    sent.ack_eliciting = true;
                }
                while let Some(&seq) = space.pending.retire_cids.first() {
                    if !(Frame::RetireConnectionId { seq }).encode_within(buf, budget_end) {
                        break;
                    }
                    space.pending.retire_cids.remove(0);
                    sent.retire_cids.push(seq);
                    sent.ack_eliciting = true;
                }
                if space.pending.candidates && id == SpaceId::Data && !zero_rtt {
                    let mark = buf.len();
                    self.local_candidates.encode(buf);
                    if buf.len() <= budget_end {
                        space.pending.candidates = false;
                        sent.candidates = self.local_candidates.round;
                        sent.ack_eliciting = true;
                    } else {
                        buf.truncate(mark);
                    }
                }
                while let Some(offset) = space.crypto_to_send.min() {
                    let room = budget_end.saturating_sub(buf.len());
                    // type + offset + length; the length is at most the room
                    let overhead = 1
                        + crate::coding::varint_size(offset)
                        + crate::coding::varint_size(room as u64);
                    if room <= overhead {
                        break;
                    }
                    let Some(r) = space.crypto_to_send.take_front((room - overhead) as u64) else {
                        break;
                    };
                    let data = space
                        .crypto_send
                        .get(r.start as usize..r.end as usize)
                        .unwrap_or_default();
                    Frame::Crypto {
                        offset: r.start,
                        data,
                    }
                    .encode(buf);
                    sent.crypto.push(r);
                    sent.ack_eliciting = true;
                }
                // RFC 9221 §5: 1-RTT only, ahead of stream data; never recorded, so never resent.
                // Only once the handshake is complete: a server's 0.5-RTT packet may reach a client
                // without 1-RTT keys, and a datagram is never resent.
                let one_rtt = id == SpaceId::Data && !zero_rtt && self.handshake_complete && !held;
                while let Some(d) = self.datagrams_out.q.front().filter(|_| one_rtt) {
                    if d.len() > datagram_room {
                        // The path MTU shrank under it.
                        self.datagrams_out.pop();
                        continue;
                    }
                    if !(Frame::Datagram { data: d }).encode_within(buf, budget_end) {
                        break;
                    }
                    self.datagrams_out.pop();
                    sent.ack_eliciting = true;
                }
                if id == SpaceId::Data && !held {
                    let before = buf.len();
                    let rtt = self.rtt.smoothed();
                    // A smoothed RTT over twice the minimum means a standing queue: the path is full.
                    // Known limit: the minimum restarts only after persistent congestion, so an RTT that rose for good keeps stream windows at their initial size; use a windowed minimum once a WAN run shows it.
                    let queued = rtt > self.rtt.min() * 2;
                    sent.streams = self.frame_pool.pop().unwrap_or_default();
                    self.streams
                        .write_frames(buf, budget_end, &mut sent.streams, now, rtt, queued);
                    if buf.len() == before {
                        // Nothing was written, so the record is still empty; keep it for the next packet.
                        self.frame_pool.push(std::mem::take(&mut sent.streams));
                    }
                    sent.ack_eliciting |= buf.len() > before;
                }
                if (space.probes > 0 || space.pending.ping)
                    && !sent.ack_eliciting
                    && fits(buf, &[0x01])
                {
                    buf.push(0x01);
                    sent.ack_eliciting = true;
                }
                if sent.ack_eliciting {
                    space.pending.ping = false;
                    space.probes = space.probes.saturating_sub(1);
                }
            }
        }

        if buf.len() == payload_start {
            buf.truncate(start);
            return false;
        }
        let pad_to = if id == SpaceId::Data
            && sent.ack_eliciting
            && budget_end.saturating_sub(buf.len()) < FILL_SLACK
        {
            limit
        } else {
            pad_to
        };
        // Header protection needs pn + payload of at least 4 bytes (RFC 9001 §5.4.2).
        let min_payload_end = start + pn_offset + 4;
        let pad_end = (pad_to.saturating_sub(TAG_LEN))
            .max(min_payload_end)
            .min(budget_end);
        if buf.len() < pad_end {
            buf.resize(pad_end, 0);
            sent.in_flight = true;
        }
        if let Some(pos) = len_pos {
            let length = buf.len() + TAG_LEN - (start + pn_offset);
            let field = (0x4000 | length as u16).to_be_bytes();
            if let Some(slot) = buf.get_mut(pos..pos + 2) {
                slot.copy_from_slice(&field);
            }
        }
        buf.resize(buf.len() + TAG_LEN, 0);
        let local = match (zero_rtt, &self.zero_rtt, self.spaces[id].keys.as_ref()) {
            (true, Some(z), _) => z,
            (false, _, Some(k)) => &k.local,
            _ => {
                buf.truncate(start);
                return false;
            }
        };
        let Some(packet) = buf.get_mut(start..) else {
            return false;
        };
        if protect(packet, pn_offset, pn, local).is_err() {
            buf.truncate(start);
            return false;
        }
        qlog!(self, q => q.packet(now, true, packet_kind(id, zero_rtt), pn, buf.len() - start));
        self.stats.packets_sent += 1;
        if let Probe::OffPath { .. } = probe {
            // Never resent and outside the active path's congestion control (RFC 9000 §8.2.2).
            self.spaces[id].next_pn += 1;
            if let Some(k) = &mut self.one_rtt {
                k.sent_in_phase += 1;
            }
            return true;
        }

        let size = (buf.len() - start) as u64;
        sent.size = size;
        sent.zero_rtt = zero_rtt;
        sent.in_flight |= sent.ack_eliciting;
        let space = &mut self.spaces[id];
        space.next_pn += 1;
        space.ecn_sent += u64::from(sent.ecn);
        if sent.in_flight {
            space.in_flight_bytes += size;
            self.cc.on_sent(size);
            self.pacer.on_sent(size);
            if self.cc.uses_rate_samples() {
                sent.rate = Some(self.rate.on_sent(now, self.cc.bytes_in_flight(), size));
            }
        }
        if probe == Probe::Mtu {
            self.mtud.probe_pn = Some(pn);
        }
        if sent.ack_eliciting {
            space.ack_eliciting_in_flight += 1;
            space.last_ack_eliciting_sent = Some(now);
            if !self.eliciting_sent_since_rx {
                self.eliciting_sent_since_rx = true;
                if let Some(idle) = self.idle_timeout() {
                    self.idle_deadline = Some(now + idle);
                }
            }
        }
        if sent.in_flight || sent.ack_eliciting {
            let space = &mut self.spaces[id];
            sent.cross_acked = std::mem::take(&mut space.cross_acked_next);
            space.sent.push(pn, sent);
        }
        if id == SpaceId::Data {
            if let Some(k) = &mut self.one_rtt {
                k.sent_in_phase += 1;
            }
        }
        true
    }
}
