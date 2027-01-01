//! Receive path: datagrams in, packet decryption and frame handling.

use super::*;

impl Connection {
    /// [`Self::handle_datagram_ecn`] for a datagram whose ECN codepoint is not known.
    pub fn handle_datagram(&mut self, now: Instant, remote: SocketAddr, data: &mut [u8]) {
        self.handle_datagram_ecn(now, remote, None, data);
    }

    /// Handles a datagram that arrived with `ecn` in its IP header; `None` for Not-ECT or unknown.
    pub fn handle_datagram_ecn(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        ecn: Option<EcnCodepoint>,
        data: &mut [u8],
    ) {
        enter_span!(self);
        if self.state == State::Drained {
            return;
        }
        self.stats.datagrams_received += 1;
        self.stats.bytes_received += data.len() as u64;
        let on_path = remote == self.remote;
        if !on_path && !self.accepts_off_path() {
            return;
        }
        if on_path {
            self.bytes_received += data.len() as u64;
        }
        let rx = Rx {
            from: remote,
            len: data.len(),
        };
        if !self.process_datagram(now, rx, ecn, data) {
            return;
        }
        if self.zero_rtt_checked && !self.early.is_empty() {
            for (mut d, counted, ecn) in std::mem::take(&mut self.early) {
                if !counted {
                    self.bytes_received += d.len() as u64;
                }
                let rx = Rx {
                    from: self.remote,
                    len: d.len(),
                };
                if self.zero_rtt.is_some() && !self.process_datagram(now, rx, ecn, &mut d) {
                    return;
                }
            }
        }
        if self.handshake_complete && !self.early_one_rtt.is_empty() {
            // Their bytes were counted when they arrived.
            for (mut d, ecn) in std::mem::take(&mut self.early_one_rtt) {
                let rx = Rx {
                    from: self.remote,
                    len: d.len(),
                };
                if !self.process_datagram(now, rx, ecn, &mut d) {
                    return;
                }
            }
        }
        if let State::Closing { .. } = self.state {
            // RFC 9000 §10.2.1: answer with CONNECTION_CLOSE at most once per RTT.
            let rtt = self.rtt.smoothed();
            if self
                .close_sent_at
                .is_none_or(|t| now.saturating_duration_since(t) >= rtt)
            {
                self.close_pending = true;
            }
        }
        self.set_loss_timer(now);
    }

    /// RFC 9000 §9: only a client moves, and only once the handshake is confirmed. A client drops
    /// packets from any other server address, unless the P2P extension lets probing ones in (SPEC §12.7).
    pub(super) fn accepts_off_path(&self) -> bool {
        self.handshake_confirmed && !self.is_closed() && (self.side == Side::Server || self.p2p())
    }

    /// Handles every packet in one datagram. `false` means skip the rest of
    /// the datagram work: the connection drained, or Retry or VN took over.
    pub(super) fn process_datagram(
        &mut self,
        now: Instant,
        rx: Rx,
        ecn: Option<EcnCodepoint>,
        data: &mut [u8],
    ) -> bool {
        let datagram_len = data.len();
        let mut offset = 0;
        let mut first_dcid = None;
        while offset < data.len() {
            let Some(rest) = data.get_mut(offset..) else {
                break;
            };
            let Ok((pkt, next)) = decode_partial(rest, self.config.local_cid_len) else {
                // A stateless reset can be shorter than any packet we could decrypt.
                if offset == 0 && datagram_len >= 21 && self.is_stateless_reset(data) {
                    self.events
                        .push_back(Event::ConnectionLost(ConnectionError::Reset));
                    self.drain_now();
                    return false;
                }
                break;
            };
            let len = pkt.bytes.len();
            let consumed = rest.len() - next.len();
            let header = PacketHeader::from(&pkt.header);
            let pn_offset = pkt.pn_offset;
            if let Some(h) = header {
                if let Some(d) = first_dcid {
                    // RFC 9000 §12.2: coalesced packets share one DCID.
                    if h.dcid() != d {
                        break;
                    }
                }
                first_dcid = Some(h.dcid());
            }
            match &pkt.header {
                Header::VersionNegotiation { versions, .. } => {
                    let versions = versions.to_vec();
                    self.handle_version_negotiation(&versions);
                    return false;
                }
                Header::Retry { scid, token, .. } => {
                    let (scid, token) = (*scid, token.to_vec());
                    let whole = pkt.bytes.to_vec();
                    self.handle_retry(now, scid, token, &whole);
                    return false;
                }
                Header::UnsupportedVersion { .. } => return false,
                // RFC 9000 §17.2.2: a client discards a server Initial with a token.
                Header::Long {
                    kind: PacketKind::Initial,
                    token,
                    ..
                } if self.side == Side::Client && !token.is_empty() => {
                    offset += consumed;
                    continue;
                }
                _ => {}
            }
            let Some(header) = header else { return false };
            let Some(packet) = data.get_mut(offset..offset + len) else {
                break;
            };
            match self.handle_packet(now, header, pn_offset, packet, rx, ecn) {
                Received::AuthFailed => {
                    if matches!(header, PacketHeader::Short { .. }) && self.is_stateless_reset(data)
                    {
                        self.events
                            .push_back(Event::ConnectionLost(ConnectionError::Reset));
                        self.drain_now();
                        return false;
                    }
                    qlog!(self, q => q.dropped(now, len, "decryption_failure"));
                    #[cfg(feature = "tracing")]
                    tracing::trace!(len, "packet failed to decrypt");
                }
                Received::Dropped => {
                    qlog!(self, q => q.dropped(now, len, "general"));
                    #[cfg(feature = "tracing")]
                    tracing::trace!(len, "packet dropped");
                }
                Received::Processed => {}
            }
            if self.state == State::Drained {
                return false;
            }
            offset += consumed;
        }
        true
    }

    /// RFC 9000 §10.3.1: a short header datagram ending in a known reset token.
    pub(super) fn is_stateless_reset(&self, datagram: &[u8]) -> bool {
        let short = datagram.first().is_some_and(|b| b & 0x80 == 0);
        let tail = datagram
            .get(datagram.len().saturating_sub(16)..)
            .unwrap_or_default();
        short && datagram.len() >= 21 && self.remote_cids.is_reset_token(tail)
    }

    pub(super) fn handle_version_negotiation(&mut self, versions: &[u8]) {
        // RFC 9000 §6.2: ignore VN after any valid server packet, or one listing our version.
        if self.side == Side::Server || self.peer_initial_scid.is_some() {
            return;
        }
        let offers_v1 = versions
            .as_chunks::<4>()
            .0
            .iter()
            .any(|v| *v == VERSION_1.to_be_bytes());
        if !offers_v1 {
            self.events
                .push_back(Event::ConnectionLost(ConnectionError::VersionMismatch));
            self.drain_now();
        }
    }

    pub(super) fn handle_retry(
        &mut self,
        now: Instant,
        scid: ConnectionId,
        token: Vec<u8>,
        packet: &[u8],
    ) {
        // RFC 9000 §17.2.5.2: one Retry, only before any other server packet.
        if self.side == Side::Server
            || self.retry_scid.is_some()
            || self.peer_initial_scid.is_some()
        {
            return;
        }
        if scid == self.original_dcid || !verify_retry(self.original_dcid.as_slice(), packet) {
            return;
        }
        self.retry_scid = Some(scid);
        self.initial_token = token;
        self.remote_cids.set_active(scid);
        let space = &mut self.spaces[SpaceId::Initial];
        space.keys = Some(initial_keys(&scid, Side::Client));
        for p in std::mem::take(&mut space.sent).iter() {
            if p.in_flight {
                self.cc.on_discarded(p.size);
            }
        }
        space.in_flight_bytes = 0;
        space.ack_eliciting_in_flight = 0;
        space.loss_time = None;
        let all = 0..space.crypto_send.len() as u64;
        space.crypto_to_send.insert(all);
        self.set_loss_timer(now);
    }

    pub(super) fn handle_packet(
        &mut self,
        now: Instant,
        header: PacketHeader,
        pn_offset: usize,
        packet: &mut [u8],
        rx: Rx,
        ecn: Option<EcnCodepoint>,
    ) -> Received {
        let datagram_len = rx.len;
        let (id, kind) = match header {
            PacketHeader::Long {
                kind: PacketKind::Initial,
                ..
            } => (SpaceId::Initial, PacketKind::Initial),
            PacketHeader::Long {
                kind: PacketKind::Handshake,
                ..
            } => (SpaceId::Handshake, PacketKind::Handshake),
            PacketHeader::Long {
                kind: PacketKind::ZeroRtt,
                ..
            } if self.side == Side::Server => (SpaceId::Data, PacketKind::ZeroRtt),
            PacketHeader::Long { .. } => return Received::Dropped,
            PacketHeader::Short { .. } => (SpaceId::Data, PacketKind::OneRtt),
        };
        // RFC 9000 §7.2: the peer's first Initial fixes its Source CID.
        if let PacketHeader::Long { scid, .. } = header {
            if self.peer_initial_scid.is_some_and(|s| s != scid) {
                return Received::Dropped;
            }
        }
        if id == SpaceId::Initial && self.side == Side::Server && datagram_len < MIN_INITIAL_SIZE {
            return Received::Dropped;
        }
        if kind == PacketKind::OneRtt && self.side == Side::Server && !self.handshake_complete {
            // RFC 9001 §5.7: the client is not authenticated until its Finished arrives. These often
            // carry its first request, so a few wait for that instead of waiting for a retransmission.
            // Known limit: capped per connection only, so max_connections handshakes can hold about 12 KiB each; add an endpoint-wide cap like EARLY_DATAGRAMS if handshake floods show up in memory.
            let max = self.config.transport.max_udp_payload_size as usize;
            if self.early_one_rtt.len() < MAX_EARLY_PACKETS && packet.len() <= max {
                self.early_one_rtt.push((packet.to_vec(), ecn));
                // The client has 1-RTT keys, so its Finished was sent and probably lost. A PING
                // carries our ACK of its later Handshake packets, from which it learns that.
                let space = &mut self.spaces[SpaceId::Handshake];
                space.pending.ping |= space.keys.is_some();
            }
            return Received::Dropped;
        }
        if self.is_closed() && !matches!(self.state, State::Closing { .. }) {
            return Received::Dropped;
        }
        let largest = self.spaces[id].largest_received.map(|(pn, _)| pn);
        let zero = kind == PacketKind::ZeroRtt;
        let (header_key, current_key): (&dyn quic::HeaderProtectionKey, &dyn quic::PacketKey) =
            match (zero, &self.zero_rtt, self.spaces[id].keys.as_ref()) {
                (true, Some(z), _) => (z.header.as_ref(), z.packet.as_ref()),
                (false, _, Some(k)) => (k.remote.header.as_ref(), k.remote.packet.as_ref()),
                (true, None, _) if !self.zero_rtt_checked => {
                    // The rest of the ClientHello is still on its way; keep a few.
                    let max = self.config.transport.max_udp_payload_size as usize;
                    if self.early.len() < MAX_EARLY_PACKETS && packet.len() <= max {
                        self.early.push((packet.to_vec(), true, ecn));
                    }
                    return Received::Dropped;
                }
                _ => return Received::Dropped,
            };
        let Ok(unmasked) = unprotect_header(packet, pn_offset, header_key, largest) else {
            return Received::Dropped;
        };
        let pn = unmasked.pn;

        // Pick the packet key: current, next phase, or the previous phase.
        enum Which {
            Current,
            Next,
            Prev,
        }
        let which = match (&self.one_rtt, id) {
            (Some(k), SpaceId::Data) if !zero && unmasked.key_phase != k.phase => {
                if k.prev_remote.is_some() && k.first_rx_in_phase.is_none_or(|f| pn < f) {
                    Which::Prev
                } else {
                    Which::Next
                }
            }
            _ => Which::Current,
        };
        let key: &dyn quic::PacketKey = match (&which, &self.one_rtt) {
            (Which::Next, Some(k)) => k.next.remote.as_ref(),
            (Which::Prev, Some(k)) => match &k.prev_remote {
                Some((key, _)) => key.as_ref(),
                None => return Received::Dropped,
            },
            _ => current_key,
        };
        let integrity_limit = key.integrity_limit();
        let payload = match open_payload(packet, pn_offset, unmasked, key) {
            Ok(r) => r,
            Err(CryptoError::Auth) => {
                self.integrity_failures += 1;
                if self.integrity_failures >= integrity_limit {
                    self.close_with_error(
                        now,
                        TransportError::new(
                            TransportErrorCode::AEAD_LIMIT_REACHED,
                            "too many forged packets",
                        ),
                    );
                }
                return Received::AuthFailed;
            }
            Err(CryptoError::ReservedBits) => {
                self.close_with_error(now, TransportError::protocol("reserved header bits set"));
                return Received::Processed;
            }
            Err(CryptoError::Malformed) => return Received::Dropped,
        };
        // RFC 9000 §12.3. Checked after the AEAD, so a packet that fails authentication cannot close us.
        if pn > VARINT_MAX {
            self.close_with_error(now, TransportError::protocol("packet number above 2^62-1"));
            return Received::Processed;
        }
        if self.is_duplicate(id, pn) {
            return Received::Dropped;
        }
        qlog!(self, q => q.packet(now, false, kind, pn, packet.len()));
        if matches!(which, Which::Next) {
            self.rotate_keys();
        }
        let mut first_in_phase = false;
        if let (Some(k), SpaceId::Data, false) = (&mut self.one_rtt, id, zero) {
            if matches!(which, Which::Prev) {
                k.old_largest = k.old_largest.max(Some(pn));
            } else if k.old_largest.is_some_and(|l| pn < l) {
                // RFC 9001 §6.4. An older-key packet numbered above a newer-key one that came
                // first never gets here: it is tried with newer keys, fails and is dropped.
                let code = TransportErrorCode::KEY_UPDATE_ERROR;
                let e = TransportError::new(code, "newer keys on a lower packet number");
                self.close_with_error(now, e);
                return Received::Processed;
            } else {
                first_in_phase = k.first_rx_in_phase.is_none();
                k.first_rx_in_phase = Some(k.first_rx_in_phase.map_or(pn, |f| f.min(pn)));
            }
        }
        if first_in_phase {
            let discard = now + self.pto() * 3;
            if let Some(p) = self.one_rtt.as_mut().and_then(|k| k.prev_remote.as_mut()) {
                p.1 = Some(discard);
            }
        }

        if let PacketHeader::Long { scid, .. } = header {
            if self.side == Side::Client
                && self.peer_initial_scid.is_none()
                && id == SpaceId::Initial
            {
                self.peer_initial_scid = Some(scid);
                self.remote_cids.set_active(scid);
            }
        }
        if self.side == Side::Server && id == SpaceId::Handshake && !self.address_validated {
            self.address_validated = true;
        }
        if self.side == Side::Server && id == SpaceId::Handshake {
            self.discard_space(SpaceId::Initial);
        }
        if self.side == Side::Server && matches!(header, PacketHeader::Short { .. }) {
            // RFC 9001 §4.9.3: once 1-RTT arrives, late 0-RTT packets are resent as 1-RTT anyway.
            self.zero_rtt = None;
        }

        let Some(plain) = packet.get(payload) else {
            return Received::Dropped;
        };
        let off_path = rx.from != self.remote;
        if off_path
            && self.side == Side::Client
            && !(kind == PacketKind::OneRtt && probing_only(plain))
        {
            return Received::Dropped;
        }
        let newest = self.spaces[id].largest_received.is_none_or(|(l, _)| pn > l);
        if let Some((ack_eliciting, probing)) =
            self.process_payload(now, id, kind, header, rx, plain)
        {
            if off_path {
                self.heard_from(rx.from, packet.len());
            }
            self.on_packet_received(now, id, pn, ack_eliciting, ecn);
            if newest && id == SpaceId::Data {
                self.on_newest_dcid(now, rx, header.dcid(), probing);
            }
        }
        Received::Processed
    }

    pub(super) fn is_duplicate(&self, id: SpaceId, pn: u64) -> bool {
        let space = &self.spaces[id];
        pn < space.received_floor || space.received.contains(pn)
    }

    /// Handles the frames of one decrypted packet and returns whether it was ack-eliciting and
    /// whether it held only probing frames. `None` if the connection closed or started draining on the way.
    pub(super) fn process_payload(
        &mut self,
        now: Instant,
        id: SpaceId,
        kind: PacketKind,
        header: PacketHeader,
        rx: Rx,
        plain: &[u8],
    ) -> Option<(bool, bool)> {
        if plain.is_empty() {
            self.close_with_error(now, TransportError::protocol("packet without frames"));
            return None;
        }
        let (mut ack_eliciting, mut probing) = (false, true);
        let mut frames = FrameIter::new(plain);
        while let Some(frame) = frames.next() {
            let frame = match frame {
                Ok(f) => f,
                Err(e) => {
                    self.close_with_error(now, e.into());
                    return None;
                }
            };
            if matches!(self.state, State::Closing { .. })
                && !matches!(frame, Frame::ConnectionClose { .. })
            {
                continue;
            }
            let ty = frames.last_type();
            if matches!(frame, Frame::Candidates(_)) && !self.p2p() {
                // SPEC §12.7: without `rawayan_p2p` from both sides the type is unknown (RFC 9000 §12.4).
                let mut e = TransportError::new(
                    TransportErrorCode::FRAME_ENCODING_ERROR,
                    "unknown frame type",
                );
                e.frame_type = Some(ty);
                self.close_with_error(now, e);
                return None;
            }
            if !frame.allowed_in(kind) {
                let mut e = TransportError::protocol("frame not allowed in this packet type");
                e.frame_type = Some(ty);
                self.close_with_error(now, e);
                return None;
            }
            if matches!(frame, Frame::Datagram { .. }) {
                // RFC 9221 §3: the limit counts the whole frame, type and length included.
                let limit = self.config.transport.max_datagram_frame_size;
                let reason = if limit == 0 {
                    Some("DATAGRAM frames were not negotiated")
                } else {
                    (frames.last_len() as u64 > limit)
                        .then_some("DATAGRAM frame above max_datagram_frame_size")
                };
                if let Some(reason) = reason {
                    let mut e = TransportError::protocol(reason);
                    e.frame_type = Some(ty);
                    self.close_with_error(now, e);
                    return None;
                }
            }
            ack_eliciting |= frame.is_ack_eliciting();
            probing &= frame.is_probing();
            if let Err(mut e) = self.handle_frame(now, id, header, rx, frame) {
                e.frame_type.get_or_insert(ty);
                self.close_with_error(now, e);
                return None;
            }
            if matches!(self.state, State::Draining { .. } | State::Drained) {
                return None;
            }
            // A CRYPTO frame can confirm the handshake and discard this very space (RFC 9001 §4.9.2);
            // the rest of the packet belongs to state that no longer exists.
            self.spaces[id].keys.as_ref()?;
        }
        Some((ack_eliciting, probing))
    }

    /// Fuzzing hook: runs `payload` as the frames of a 1-RTT packet from `from` that
    /// passed decryption and arrived with `ecn`, bypassing the AEAD that random input never gets past.
    #[cfg(feature = "fuzzing")]
    pub fn fuzz_frames(
        &mut self,
        now: Instant,
        from: SocketAddr,
        ecn: Option<EcnCodepoint>,
        payload: &[u8],
    ) {
        let on_path = from == self.remote;
        if self.state == State::Drained
            || !on_path
                && (!self.accepts_off_path() || self.side == Side::Client && !probing_only(payload))
        {
            return;
        }
        if on_path {
            self.bytes_received += payload.len() as u64;
        }
        let dcid = self.local_cids.issued.get(&0).copied().unwrap_or_default();
        let pn = self.spaces[SpaceId::Data]
            .largest_received
            .map_or(0, |(pn, _)| pn + 1);
        let rx = Rx {
            from,
            len: payload.len(),
        };
        if let Some((e, probing)) = self.process_payload(
            now,
            SpaceId::Data,
            PacketKind::OneRtt,
            PacketHeader::Short { dcid },
            rx,
            payload,
        ) {
            self.on_packet_received(now, SpaceId::Data, pn, e, ecn);
            self.on_newest_dcid(now, rx, dcid, probing);
        }
    }

    /// Fuzzing hook: panics unless each congestion controller counts exactly the in-flight
    /// packets sent on its path.
    #[cfg(feature = "fuzzing")]
    pub fn fuzz_check_flight(&self) {
        let tracked = |generation: u64| -> u64 {
            SPACES
                .iter()
                .flat_map(|&id| self.spaces[id].sent.iter())
                .filter(|p| p.in_flight && p.path_gen == generation)
                .map(|p| p.size)
                .sum()
        };
        assert_eq!(self.cc.bytes_in_flight(), tracked(self.path_gen));
        for s in self.paths.iter().filter_map(|p| p.state.as_ref()) {
            assert_eq!(s.cc.bytes_in_flight(), tracked(s.generation));
        }
    }

    pub(super) fn on_packet_received(
        &mut self,
        now: Instant,
        id: SpaceId,
        pn: u64,
        ack_eliciting: bool,
        ecn: Option<EcnCodepoint>,
    ) {
        let max_ack_delay = self.config.transport.max_ack_delay;
        let space = &mut self.spaces[id];
        if let Some(e) = ecn {
            e.count(&mut space.ecn_received);
        }
        // RFC 9000 §13.2.1: acknowledge CE at once, so the sender hears of congestion sooner.
        let ce = ecn == Some(EcnCodepoint::Ce);
        let out_of_order = space.largest_received.is_some_and(|(l, _)| pn != l + 1);
        space.received.insert_one(pn);
        while space.received.len() > MAX_ACK_RANGES {
            // Forgotten ranges must still count as received (RFC 9000 §12.3).
            if let Some(r) = space.received.pop_min() {
                space.received_floor = space.received_floor.max(r.end);
            }
        }
        if space.largest_received.is_none_or(|(l, _)| pn > l) {
            space.largest_received = Some((pn, now));
        }
        if ack_eliciting {
            space.unacked_eliciting = space.unacked_eliciting.saturating_add(1);
            if id != SpaceId::Data || out_of_order || ce || space.unacked_eliciting >= 2 {
                space.ack_immediately = true;
            } else if space.ack_deadline.is_none() {
                space.ack_deadline = Some(now + max_ack_delay);
            }
        }
        if let Some(idle) = self.idle_timeout() {
            self.idle_deadline = Some(now + idle);
        }
        self.eliciting_sent_since_rx = false;
    }

    pub(super) fn handle_frame(
        &mut self,
        now: Instant,
        id: SpaceId,
        header: PacketHeader,
        rx: Rx,
        frame: Frame<'_>,
    ) -> Result<(), TransportError> {
        match frame {
            Frame::Padding { .. } | Frame::Ping => {}
            Frame::Ack(ack) => self.on_ack(now, id, &ack)?,
            Frame::Crypto { offset, data } => {
                // RFC 9001 §4.1.3: no new CRYPTO data at a level the handshake has left.
                let level_done = match id {
                    SpaceId::Initial => {
                        self.spaces[SpaceId::Handshake].keys.is_some() || self.handshake_complete
                    }
                    SpaceId::Handshake => self.handshake_complete,
                    SpaceId::Data => false,
                };
                let end = offset + data.len() as u64;
                if level_done && end > self.spaces[id].crypto_recv.read_offset() {
                    return Err(TransportError::protocol(
                        "CRYPTO data after its encryption level ended",
                    ));
                }
                let res = self.spaces[id]
                    .crypto_recv
                    .insert(offset, data, CRYPTO_BUFFER_LIMIT);
                match res {
                    Ok(()) if self.spaces[id].crypto_recv.out_of_order() > CRYPTO_MAX_CHUNKS => {
                        return Err(TransportError::new(
                            TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                            "CRYPTO data too fragmented to buffer",
                        ));
                    }
                    Ok(()) => {}
                    Err(AssemblerError::BufferExceeded) => {
                        return Err(TransportError::new(
                            TransportErrorCode::CRYPTO_BUFFER_EXCEEDED,
                            "CRYPTO data too far ahead",
                        ));
                    }
                    Err(AssemblerError::Mismatch) => {
                        return Err(TransportError::protocol(
                            "CRYPTO data changed on retransmission",
                        ));
                    }
                }
                while let Some(chunk) = self.spaces[id].crypto_recv.pop() {
                    if let Err(e) = self.tls.read_hs(&chunk) {
                        return Err(self.tls_error(&e));
                    }
                }
                self.drive_tls(now).map_err(|e| self.tls_error(&e))?;
            }
            Frame::NewToken { token } => {
                if self.side == Side::Server {
                    return Err(TransportError::protocol("NEW_TOKEN sent by client"));
                }
                if self.new_tokens_seen < MAX_NEW_TOKEN_EVENTS {
                    self.new_tokens_seen += 1;
                    self.events.push_back(Event::NewToken(token.to_vec()));
                }
            }
            Frame::Stream {
                stream_id,
                offset,
                data,
                fin,
            } => self
                .streams
                .on_stream(StreamId(stream_id), offset, data, fin)?,
            Frame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => self
                .streams
                .on_reset(StreamId(stream_id), error_code, final_size)?,
            Frame::StopSending {
                stream_id,
                error_code,
            } => self
                .streams
                .on_stop_sending(StreamId(stream_id), error_code)?,
            Frame::MaxStreamData { stream_id, max } => {
                self.streams.on_max_stream_data(StreamId(stream_id), max)?;
            }
            Frame::StreamDataBlocked { stream_id, .. } => {
                self.streams.on_stream_data_blocked(StreamId(stream_id))?;
            }
            Frame::MaxData(max) => self.streams.on_max_data(max),
            Frame::MaxStreams { dir, max } => self.streams.on_max_streams(dir, max),
            Frame::DataBlocked(_) | Frame::StreamsBlocked { .. } => {}
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                reset_token,
            } => {
                self.on_new_connection_id(seq, retire_prior_to, cid, reset_token)?;
            }
            Frame::RetireConnectionId { seq } => {
                let PacketHeader::Short { dcid } = header else {
                    return Err(TransportError::protocol(
                        "RETIRE_CONNECTION_ID outside 1-RTT",
                    ));
                };
                self.on_retire_connection_id(seq, dcid)?;
            }
            Frame::PathChallenge(data) => {
                // RFC 9000 §8.2.2: answer where the challenge came from, within three times what arrived.
                let room = rx.len.saturating_mul(3).min(MIN_INITIAL_SIZE);
                // §9.5: off the active path only a probe on the same CID may get our active CID back;
                // one on a new CID is answered on a peer CID of that address's own.
                let on_path = rx.from == self.remote;
                let reuse_ok = on_path || header.dcid() == self.rx_dcid;
                if !on_path {
                    self.on_off_path_challenge(rx, reuse_ok);
                }
                let responses = &mut self.spaces[SpaceId::Data].pending.path_responses;
                // Off the active path, one answer per address at a time keeps several challenges in one
                // datagram within the three-times limit (§8).
                let answered = !on_path && responses.iter().any(|r| r.1 == rx.from);
                if !answered && responses.len() < MAX_PATH_RESPONSES {
                    responses.push_back((data, rx.from, room, reuse_ok));
                }
            }
            Frame::PathResponse(data) => self.on_path_response(now, rx, data),
            Frame::ConnectionClose {
                error_code,
                frame_type,
                reason,
            } => {
                let reason = reason.to_vec();
                let err = match frame_type {
                    Some(ft) => ConnectionError::PeerTransportClose {
                        code: TransportErrorCode(error_code),
                        frame_type: (ft != 0).then_some(ft),
                        reason,
                    },
                    None => ConnectionError::PeerApplicationClose {
                        code: error_code,
                        reason,
                    },
                };
                if !self.is_closed() {
                    self.events.push_back(Event::ConnectionLost(err));
                }
                let until = now + self.pto() * 3;
                self.state = State::Draining { until };
                self.close_pending = false;
            }
            Frame::HandshakeDone => {
                if self.side == Side::Server {
                    return Err(TransportError::protocol("HANDSHAKE_DONE sent by client"));
                }
                self.confirm_handshake();
            }
            Frame::Datagram { data } => {
                if self.datagrams_in.push(data.to_vec()) {
                    self.events.push_back(Event::DatagramReceived);
                }
            }
            Frame::Candidates(c) => {
                if c.round <= self.peer_candidates.round {
                    return Ok(());
                }
                let changed = c.addrs != self.peer_candidates.addrs;
                self.peer_candidates = c;
                if changed && !self.candidates_event {
                    self.candidates_event = true;
                    self.events.push_back(Event::Candidates);
                }
            }
        }
        Ok(())
    }

    pub(super) fn tls_error(&self, e: &rustls::Error) -> TransportError {
        let alert = self.tls.alert().map_or(80, u8::from);
        TransportError {
            code: TransportErrorCode::crypto(alert),
            frame_type: None,
            reason: e.to_string(),
        }
    }
}

/// Every frame in `plain` parses and is a probing frame (RFC 9000 §9.1).
fn probing_only(plain: &[u8]) -> bool {
    FrameIter::new(plain).all(|f| f.is_ok_and(|f| f.is_probing()))
}
