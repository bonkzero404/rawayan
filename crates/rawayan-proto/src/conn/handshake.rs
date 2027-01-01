//! TLS handshake, 0-RTT, and 1-RTT key updates.

use super::*;

impl Connection {
    pub(super) fn drive_tls(&mut self, now: Instant) -> Result<(), rustls::Error> {
        loop {
            let mut out = Vec::new();
            let change = self.tls.write_hs(&mut out);
            if !out.is_empty() {
                self.spaces[self.tls_write_space].queue_crypto(&out);
            }
            match change {
                None => break,
                Some(KeyChange::Handshake { keys }) => {
                    self.spaces[SpaceId::Handshake].keys = Some(keys);
                    self.tls_write_space = SpaceId::Handshake;
                }
                Some(KeyChange::OneRtt { keys, mut next }) => {
                    let next_keys = next.next_packet_keys();
                    self.spaces[SpaceId::Data].keys = Some(keys);
                    self.one_rtt = Some(OneRtt {
                        secrets: next,
                        next: next_keys,
                        phase: false,
                        prev_remote: None,
                        first_rx_in_phase: None,
                        old_largest: None,
                        first_tx_in_phase: self.spaces[SpaceId::Data].next_pn,
                        tx_phase_acked: false,
                        sent_in_phase: 0,
                    });
                    self.tls_write_space = SpaceId::Data;
                    if self.side == Side::Client {
                        self.zero_rtt = None;
                    }
                    let next_pn = self.spaces[SpaceId::Data].next_pn;
                    self.skipped_pn = Some(next_pn + 1 + self.rng.next_u64() % 128);
                }
            }
        }
        if self.side == Side::Server
            && !self.zero_rtt_checked
            && self.spaces[SpaceId::Handshake].keys.is_some()
        {
            // The ClientHello has been read in full once Handshake keys exist.
            self.zero_rtt_checked = true;
            self.zero_rtt = self.tls.zero_rtt_keys();
        }
        // A resuming client gets remembered parameters from rustls first; the
        // server's real ones are only certain once 1-RTT keys exist.
        let params_final = self.side == Side::Server || self.one_rtt.is_some();
        if self.peer_params.is_none() && params_final {
            if let Some(bytes) = self.tls.quic_transport_parameters() {
                let peer = if self.side == Side::Client {
                    Side::Server
                } else {
                    Side::Client
                };
                match TransportParameters::decode(bytes, peer)
                    .map_err(TransportError::from)
                    .and_then(|p| self.check_peer_params(p))
                {
                    Ok(()) => {}
                    Err(e) => {
                        self.close_with_error(now, e);
                        return Ok(());
                    }
                }
            }
        }
        if !self.tls.is_handshaking() && !self.handshake_complete {
            if self.tls.alpn_protocol().is_none() {
                // RFC 9001 §8.1: QUIC requires ALPN.
                self.close_with_error(
                    now,
                    TransportError::new(TransportErrorCode::crypto(120), "no application protocol"),
                );
                return Ok(());
            }
            self.handshake_complete = true;
            #[cfg(feature = "tracing")]
            tracing::debug!("handshake complete");
            if self.zero_rtt_attempted && !self.early_data_accepted() {
                self.reject_zero_rtt();
            }
            if self.state == State::Handshake {
                self.state = State::Established;
            }
            self.events.push_back(Event::HandshakeComplete);
            self.endpoint_events
                .push_back(EndpointEvent::HandshakeComplete);
            if self.side == Side::Server {
                self.spaces[SpaceId::Data].pending.handshake_done = true;
                self.confirm_handshake();
            }
            self.issue_cids();
        }
        Ok(())
    }

    pub(super) fn early_data_accepted(&self) -> bool {
        match &self.tls {
            quic::Connection::Client(c) => c.is_early_data_accepted(),
            quic::Connection::Server(_) => false,
        }
    }

    /// The server refused 0-RTT: its packets will never be acknowledged and
    /// the streams they carried are reset (RFC 9001 §4.6.2).
    pub(super) fn reject_zero_rtt(&mut self) {
        let space = &mut self.spaces[SpaceId::Data];
        for (_, slot) in &mut space.sent.0 {
            let Some(p) = slot.take_if(|p| p.zero_rtt) else {
                continue;
            };
            if p.in_flight {
                space.in_flight_bytes = space.in_flight_bytes.saturating_sub(p.size);
                self.cc.on_discarded(p.size);
            }
            if p.ack_eliciting {
                space.ack_eliciting_in_flight = space.ack_eliciting_in_flight.saturating_sub(1);
            }
        }
        space.sent.trim_front();
        self.streams.zero_rtt_rejected();
        self.events.push_back(Event::ZeroRttRejected);
    }

    /// RFC 9000 §7.3 connection ID authentication, then apply the values.
    pub(super) fn check_peer_params(
        &mut self,
        p: TransportParameters,
    ) -> Result<(), TransportError> {
        let missing = |what| {
            Err(TransportError::new(
                TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                what,
            ))
        };
        let Some(isc) = p.initial_source_connection_id else {
            return missing("missing initial_source_connection_id");
        };
        if Some(isc) != self.peer_initial_scid {
            return Err(TransportError::protocol(
                "initial_source_connection_id mismatch",
            ));
        }
        if self.side == Side::Client {
            let Some(odcid) = p.original_destination_connection_id else {
                return missing("missing original_destination_connection_id");
            };
            if odcid != self.original_dcid || p.retry_source_connection_id != self.retry_scid {
                return Err(TransportError::protocol(
                    "server connection IDs do not match",
                ));
            }
            if let Some(entry) = self.remote_cids.by_seq.get_mut(&0) {
                entry.1 = p.stateless_reset_token;
            }
            if let Some(token) = p.stateless_reset_token {
                self.endpoint_events
                    .push_back(EndpointEvent::PeerResetToken(token));
            }
            if let Some(offer) = &p.preferred_address {
                // RFC 9000 §18.2. The parameter's own CID is checked when it is decoded.
                if self.remote_cids.active().is_empty() {
                    return Err(TransportError::new(
                        TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                        "preferred_address from a server with a zero-length CID",
                    ));
                }
                // §5.1.1: its CID has sequence number 1.
                let entry = (offer.cid, Some(offer.reset_token));
                self.remote_cids.by_seq.insert(1, entry);
                self.endpoint_events
                    .push_back(EndpointEvent::PeerResetToken(offer.reset_token));
            }
        }
        self.streams.set_peer_params(&p);
        self.peer_params = Some(p);
        Ok(())
    }

    pub(super) fn confirm_handshake(&mut self) {
        if self.handshake_confirmed {
            return;
        }
        self.handshake_confirmed = true;
        self.peer_validated_address = true;
        if self.side == Side::Server && !self.new_token.is_empty() {
            self.spaces[SpaceId::Data].pending.new_token = true;
        }
        self.events.push_back(Event::HandshakeConfirmed);
        self.discard_space(SpaceId::Initial);
        self.discard_space(SpaceId::Handshake);
        let t = &self.config.transport;
        let peer = self
            .peer_params
            .as_ref()
            .map_or(BASE_MTU as u64, |p| p.max_udp_payload_size);
        let max = peer
            .min(t.max_udp_payload_size)
            .min(t.mtu_upper_bound)
            .min(MAX_UDP_PAYLOAD);
        self.mtud.start(max as usize);
    }

    pub(super) fn discard_space(&mut self, id: SpaceId) {
        if id == SpaceId::Data || self.spaces[id].keys.is_none() {
            return;
        }
        let space = &mut self.spaces[id];
        space.keys = None;
        self.cc.on_discarded(space.in_flight_bytes);
        *space = PacketSpace::new();
        self.pto_count = 0;
    }

    pub(super) fn issue_cids(&mut self) {
        if self.config.local_cid_len == 0 {
            return;
        }
        let peer_limit = self
            .peer_params
            .as_ref()
            .map_or(2, |p| p.active_connection_id_limit);
        // At least 4, more when we keep that many of the peer's: P2P sets 10 on both sides (SPEC §12.7).
        let own_limit = self.config.transport.active_connection_id_limit;
        let want = peer_limit.min(own_limit.max(MAX_ISSUED_CIDS));
        while (self.local_cids.issued.len() as u64) < want {
            let mut bytes = [0u8; 20];
            let bytes = bytes
                .get_mut(..self.config.local_cid_len)
                .unwrap_or_default();
            self.rng.fill(bytes);
            let Some(cid) = ConnectionId::new(bytes) else {
                return;
            };
            let seq = self.local_cids.next_seq;
            self.local_cids.next_seq += 1;
            self.local_cids.issued.insert(seq, cid);
            self.spaces[SpaceId::Data].pending.new_cids.push(seq);
            self.endpoint_events.push_back(EndpointEvent::NewCid(cid));
        }
    }

    pub(super) fn on_new_connection_id(
        &mut self,
        seq: u64,
        retire_prior_to: u64,
        cid: ConnectionId,
        token: [u8; 16],
    ) -> Result<(), TransportError> {
        if self.remote_cids.active().is_empty() {
            return Err(TransportError::protocol(
                "NEW_CONNECTION_ID with zero-length peer CIDs",
            ));
        }
        let rc = &mut self.remote_cids;
        if let Some((known, known_token)) = rc.by_seq.get(&seq) {
            if *known != cid || known_token.is_some_and(|t| t != token) {
                return Err(TransportError::protocol(
                    "NEW_CONNECTION_ID reuses a sequence number",
                ));
            }
            return Ok(());
        }
        // Paths take CIDs in rising order, so an unknown one at or below the highest used was retired already.
        if seq < rc.retire_prior_to || seq <= rc.used {
            return self.queue_retire(seq);
        }
        rc.by_seq.insert(seq, (cid, Some(token)));
        self.endpoint_events
            .push_back(EndpointEvent::PeerResetToken(token));
        if retire_prior_to > rc.retire_prior_to {
            rc.retire_prior_to = retire_prior_to;
            let old: Vec<u64> = rc
                .by_seq
                .range(..retire_prior_to)
                .map(|(s, _)| *s)
                .collect();
            for s in old {
                if let Some((_, Some(token))) = rc.by_seq.remove(&s) {
                    self.endpoint_events
                        .push_back(EndpointEvent::ForgetResetToken(token));
                }
                if !self.spaces[SpaceId::Data].pending.retire_cids.contains(&s) {
                    self.spaces[SpaceId::Data].pending.retire_cids.push(s);
                }
            }
            for p in &mut self.paths {
                p.cid = p.cid.filter(|&s| s >= retire_prior_to);
            }
            let rc = &mut self.remote_cids;
            if rc.active_seq < retire_prior_to {
                // `seq` is above every used CID, so a spare exists.
                rc.active_seq = rc.take_spare().unwrap_or(seq);
                self.active_cid_changed();
            }
        }
        let rc = &mut self.remote_cids;
        if rc.by_seq.len() as u64 > self.config.transport.active_connection_id_limit {
            return Err(TransportError::new(
                TransportErrorCode::CONNECTION_ID_LIMIT_ERROR,
                "too many connection IDs",
            ));
        }
        self.check_retire_backlog()
    }

    pub(super) fn queue_retire(&mut self, seq: u64) -> Result<(), TransportError> {
        let pending = &mut self.spaces[SpaceId::Data].pending.retire_cids;
        if !pending.contains(&seq) {
            pending.push(seq);
        }
        self.check_retire_backlog()
    }

    /// RFC 9000 §5.1.2: a peer that retires CIDs faster than we can confirm
    /// it would make the queue grow without bound.
    pub(super) fn check_retire_backlog(&self) -> Result<(), TransportError> {
        let limit = self
            .config
            .transport
            .active_connection_id_limit
            .saturating_mul(2);
        if self.spaces[SpaceId::Data].pending.retire_cids.len() as u64 > limit {
            return Err(TransportError::new(
                TransportErrorCode::CONNECTION_ID_LIMIT_ERROR,
                "too many connection IDs waiting to be retired",
            ));
        }
        Ok(())
    }

    pub(super) fn on_retire_connection_id(
        &mut self,
        seq: u64,
        packet_dcid: ConnectionId,
    ) -> Result<(), TransportError> {
        if seq >= self.local_cids.next_seq {
            return Err(TransportError::protocol(
                "RETIRE_CONNECTION_ID for a CID never issued",
            ));
        }
        let Some(cid) = self.local_cids.issued.get(&seq).copied() else {
            return Ok(());
        };
        if cid == packet_dcid {
            return Err(TransportError::protocol(
                "RETIRE_CONNECTION_ID names the CID it arrived on",
            ));
        }
        self.local_cids.issued.remove(&seq);
        self.spaces[SpaceId::Data]
            .pending
            .new_cids
            .retain(|s| *s != seq);
        self.endpoint_events
            .push_back(EndpointEvent::RetireCid(cid));
        self.issue_cids();
        Ok(())
    }

    pub(super) fn try_key_update(&mut self, force: bool) -> bool {
        let Some(k) = &self.one_rtt else { return false };
        if !self.handshake_confirmed || !k.tx_phase_acked || self.is_closed() {
            return false;
        }
        let limit = self.spaces[SpaceId::Data]
            .keys
            .as_ref()
            .map_or(u64::MAX, |keys| keys.local.packet.confidentiality_limit());
        if !force && k.sent_in_phase < limit / 2 {
            return false;
        }
        self.rotate_keys();
        true
    }

    pub(super) fn rotate_keys(&mut self) {
        #[cfg(feature = "tracing")]
        tracing::debug!("key update");
        let space = &self.spaces[SpaceId::Data];
        let next_pn = space.next_pn;
        // Everything received so far was opened with keys that are about to be old.
        let largest = space.largest_received.map(|(pn, _)| pn);
        let (Some(k), Some(keys)) = (&mut self.one_rtt, &mut self.spaces[SpaceId::Data].keys)
        else {
            return;
        };
        let new = std::mem::replace(&mut k.next, k.secrets.next_packet_keys());
        let old_remote = std::mem::replace(&mut keys.remote.packet, new.remote);
        keys.local.packet = new.local;
        k.prev_remote = Some((old_remote, None));
        k.phase = !k.phase;
        k.first_rx_in_phase = None;
        k.old_largest = largest;
        k.first_tx_in_phase = next_pn;
        k.tx_phase_acked = false;
        k.sent_in_phase = 0;
    }
}
