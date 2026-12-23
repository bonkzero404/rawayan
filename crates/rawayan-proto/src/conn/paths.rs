//! Path migration, path validation and the path table (RFC 9000 §9, SPEC §10 and §12.7).

use super::*;

impl Connection {
    /// Makes `p` the active path and returns the one it replaced, holding the old active CID and
    /// marked validated if the old path was. `p` keeps its own peer CID, or takes a fresh one if it
    /// has none, so no CID goes to two addresses (RFC 9000 §9.5).
    pub(super) fn swap_path(&mut self, mut p: Path) -> Path {
        let old_seq = self.remote_cids.active_seq;
        // Callers check `can_take` or `has_spare` first, so a fresh CID is there.
        let seq = p
            .cid
            .or_else(|| self.remote_cids.take_spare())
            .unwrap_or(old_seq);
        self.remote_cids.active_seq = seq;
        p.cid = Some(old_seq);
        std::mem::swap(&mut self.remote, &mut p.remote);
        if let Some(s) = &mut p.state {
            std::mem::swap(&mut self.rtt, &mut s.rtt);
            std::mem::swap(&mut self.first_rtt_sample, &mut s.first_rtt_sample);
            std::mem::swap(&mut self.cc, &mut s.cc);
            std::mem::swap(&mut self.rate, &mut s.rate);
            self.rate.restart();
            std::mem::swap(&mut self.pacer, &mut s.pacer);
            std::mem::swap(&mut self.mtud, &mut s.mtud);
            std::mem::swap(&mut self.ecn, &mut s.ecn);
            std::mem::swap(&mut self.path_gen, &mut s.generation);
        }
        p.validated = self.address_validated;
        p.saved = false;
        p.probe = None;
        (p.rx_bytes, p.tx_bytes) = (0, 0);
        self.pace_wake = None;
        if seq != old_seq {
            self.active_cid_changed();
        }
        self.endpoint_events
            .push_back(EndpointEvent::PeerAddressChanged(self.remote));
        p
    }

    pub(super) fn fresh_path_state(&mut self) -> PathState {
        self.paths_made += 1;
        let mut mtud = Mtud::new();
        mtud.start(self.mtud.max);
        PathState {
            rtt: RttEstimator::default(),
            first_rtt_sample: None,
            cc: self
                .config
                .transport
                .congestion_controller
                .build(BASE_MTU as u64),
            rate: DeliveryRate::default(),
            pacer: Pacer::default(),
            mtud,
            ecn: EcnState::new(),
            generation: self.paths_made,
        }
    }

    /// Tracks the newest 1-RTT packet: RFC 9000 §9.3 moves the connection only for one with
    /// non-probing frames, and §9.5 forbids sending a CID to more than one peer address.
    pub(super) fn on_newest_dcid(
        &mut self,
        now: Instant,
        rx: Rx,
        dcid: ConnectionId,
        probing: bool,
    ) {
        if rx.from == self.remote {
            self.rx_dcid = dcid;
            return;
        }
        if probing {
            return;
        }
        // With no peer CID for that address the move cannot be answered without reusing one
        // (§9.5); a later packet retries once the peer has sent more.
        let new_cid = dcid != self.rx_dcid;
        let own = self.path(rx.from).is_some_and(|p| p.cid.is_some());
        if new_cid && !own && !self.remote_cids.has_spare() {
            return;
        }
        self.rx_dcid = dcid;
        self.peer_moved(now, rx, new_cid);
    }

    /// Retires the peer CID `seq` unless a path still uses it.
    pub(super) fn retire_peer_cid(&mut self, seq: u64) {
        if seq == self.remote_cids.active_seq || self.paths.iter().any(|p| p.cid == Some(seq)) {
            return;
        }
        let Some((_, token)) = self.remote_cids.by_seq.remove(&seq) else {
            return;
        };
        if let Some(token) = token {
            self.endpoint_events
                .push_back(EndpointEvent::ForgetResetToken(token));
        }
        let pending = &mut self.spaces[SpaceId::Data].pending.retire_cids;
        if !pending.contains(&seq) {
            pending.push(seq);
        }
    }

    /// The peer's newest non-probing packet came from a new address (RFC 9000 §9.3).
    /// `new_cid`: the peer moved with a DCID it had not used, so it gets a fresh peer CID too.
    pub(super) fn peer_moved(&mut self, now: Instant, rx: Rx, new_cid: bool) {
        let known = self
            .paths
            .iter()
            .position(|p| p.remote == rx.from)
            .map(|i| self.paths.remove(i));
        let known = match known {
            Some(mut p) if p.validated => {
                // §9.3.3: back on a validated path, as after an attacker forwarded a copy elsewhere.
                // On the current DCID the current CID may follow the peer back if the path lost its own (§9.5).
                if p.cid.is_none() && !new_cid && !self.remote_cids.has_spare() {
                    p.cid = Some(self.remote_cids.active_seq);
                }
                // §9.4: a path this end probed itself has no state yet; only a port change keeps ours.
                if p.state.is_none() && rx.from.ip() != self.remote.ip() {
                    p.state = Some(self.fresh_path_state());
                }
                let old = self.swap_path(p);
                self.challenge = None;
                self.address_validated = true;
                self.keep_path(old);
                for p in &mut self.paths {
                    p.saved = false;
                }
                return;
            }
            k => k,
        };
        let old_pto = self.pto();
        // §9.4: a port-only change is NAT rebinding on the same path; anything else starts afresh.
        let state = (rx.from.ip() != self.remote.ip()).then(|| self.fresh_path_state());
        let cid = known
            .and_then(|p| p.cid)
            .or_else(|| (!new_cid).then_some(self.remote_cids.active_seq));
        let mut old = self.swap_path(Path::new(rx.from, cid, state));
        if old.validated {
            // §9.3.3: probe the old address on its own CID, so the real peer answers there and an
            // attacker's forwarded copy cannot keep the connection away.
            let mut data = [0u8; 8];
            self.rng.fill(&mut data);
            old.saved = true;
            old.probe = Some(PathProbe {
                data,
                started: None,
                next: Some(now),
                deadline: None,
                answered: false,
            });
            self.insert_path(old);
        } else {
            self.keep_path(old);
        }
        self.address_validated = false;
        self.bytes_sent = 0;
        self.bytes_received = rx.len as u64;
        self.start_challenge(now, old_pto);
    }

    /// Validates the active path with a new PATH_CHALLENGE (RFC 9000 §8.2).
    pub(super) fn start_challenge(&mut self, now: Instant, old_pto: Duration) {
        let mut data = [0u8; 8];
        self.rng.fill(&mut data);
        let fresh_pto = RttEstimator::default().pto_base() + self.peer_max_ack_delay();
        // §8.2.4: give up after three PTOs, by the larger of the old path's, this one's and a new path's.
        let deadline = now + old_pto.max(self.pto()).max(fresh_pto) * 3;
        self.challenge = Some(PathChallenge {
            data,
            pending: true,
            deadline,
        });
    }

    /// The active path answered its challenge: the saved path is no longer needed.
    pub(super) fn active_validated(&mut self) {
        self.challenge = None;
        self.address_validated = true;
        let fallback = self.fallback;
        if let Some(i) = self.paths.iter().position(|p| p.saved) {
            let mut p = self.paths.remove(i);
            if Some(p.remote) == fallback {
                p.saved = false;
                self.insert_path(p);
            } else {
                self.drop_path(p);
            }
        }
    }

    /// Path validation timed out (RFC 9000 §9.3.2): return to the last validated path.
    pub(super) fn abandon_path(&mut self, now: Instant) {
        self.challenge = None;
        let Some(i) = self.paths.iter().position(|p| p.saved) else {
            return;
        };
        if self.paths.get(i).is_some_and(|p| self.can_take(p)) {
            let p = self.paths.remove(i);
            let old = self.swap_path(p);
            self.address_validated = true;
            self.keep_path(old);
        } else {
            // §9.5: going back would reuse a CID, so the current path gets another try instead.
            self.start_challenge(now, self.pto());
        }
    }

    /// Queued answers for other addresses may no longer carry the active CID there (§9.5);
    /// they go only on that address's own CID.
    pub(super) fn active_cid_changed(&mut self) {
        let remote = self.remote;
        for r in &mut self.spaces[SpaceId::Data].pending.path_responses {
            r.3 &= r.1 == remote;
        }
    }

    /// A client has a saved path only while it validates a preferred address (RFC 9000 §9.6.2).
    pub(super) fn validating_preferred(&self) -> bool {
        self.side == Side::Client && self.paths.iter().any(|p| p.saved)
    }

    /// Whether `p` can become the active path without sending a CID it has not seen.
    pub(super) fn can_take(&self, p: &Path) -> bool {
        p.cid.is_some() || self.remote_cids.has_spare()
    }

    pub(super) fn path(&self, addr: SocketAddr) -> Option<&Path> {
        self.paths.iter().find(|p| p.remote == addr)
    }

    /// The peer CID that goes to `addr` off the active path, if it has its own.
    pub(super) fn path_cid(&self, addr: SocketAddr) -> Option<ConnectionId> {
        self.path(addr)
            .and_then(|p| p.cid)
            .and_then(|s| self.remote_cids.get(s))
    }

    /// Adds `p`, evicting an entry when the table is full: one without a probe of ours first,
    /// never the saved or the fallback path while another can go. Returns its index.
    pub(super) fn insert_path(&mut self, p: Path) -> usize {
        if self.paths.len() >= MAX_PATHS {
            let fallback = self.fallback;
            let spare = |p: &&Path| Some(p.remote) != fallback;
            let evict = (self.paths.iter())
                .position(|p| spare(&p) && !p.saved && p.probe.is_none())
                .or_else(|| self.paths.iter().position(|p| spare(&p) && !p.saved))
                .or_else(|| self.paths.iter().position(|p| spare(&p)));
            if let Some(i) = evict {
                let old = self.paths.remove(i);
                self.drop_path(old);
            }
        }
        self.paths.push(p);
        self.paths.len() - 1
    }

    /// Forgets `p`: its CID is retired, and a probe the application started fails.
    pub(super) fn drop_path(&mut self, p: Path) {
        if p.probe.as_ref().is_some_and(|q| q.started.is_some()) {
            self.events.push_back(Event::PathFailed(p.remote));
        }
        if let Some(seq) = p.cid {
            self.retire_peer_cid(seq);
        }
    }

    /// Keeps a path the connection left if it is validated or the fallback; otherwise drops it,
    /// first handing its state to the saved path that shares it.
    pub(super) fn keep_path(&mut self, mut old: Path) {
        if old.validated || Some(old.remote) == self.fallback {
            self.insert_path(old);
            return;
        }
        if let Some(prev) = self.paths.iter_mut().find(|p| p.saved && p.state.is_none()) {
            prev.state = old.state.take();
        }
        self.drop_path(old);
    }

    /// A PATH_CHALLENGE from `rx.from`, off the active path, on our CID `dcid`. A new address gets a
    /// table entry with a fresh peer CID when the probe came on a fresh DCID, so the answer can go
    /// there on it; with the P2P extension on, a new address also raises `Event::PeerReflexive`.
    pub(super) fn on_off_path_challenge(&mut self, rx: Rx, reuse_ok: bool) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.remote == rx.from) {
            if p.cid.is_none() && !reuse_ok {
                p.cid = self.remote_cids.take_spare();
            }
            return;
        }
        let p2p = self.p2p();
        if p2p && self.reflexive_events < MAX_REFLEXIVE_EVENTS {
            self.reflexive_events += 1;
            self.events.push_back(Event::PeerReflexive(rx.from));
        }
        let cid = if reuse_ok {
            None
        } else {
            self.remote_cids.take_spare()
        };
        if cid.is_some() || p2p {
            self.insert_path(Path::new(rx.from, cid, None));
        }
    }

    /// A PATH_RESPONSE from `rx.from`. One for the active path's challenge validates it, from any
    /// address (RFC 9000 §8.2.3). One for a `probe_path` counts only from the probed address: the
    /// first starts a padded 1200-byte round trip, whose answer in a 1200-byte datagram validates.
    pub(super) fn on_path_response(&mut self, now: Instant, rx: Rx, data: [u8; 8]) {
        if self
            .challenge
            .as_ref()
            .is_some_and(|c| ct_eq(&c.data, &data))
        {
            self.active_validated();
            return;
        }
        let extend = now + self.pto() * 3;
        let Some(p) = self
            .paths
            .iter_mut()
            .find(|p| p.probe.as_ref().is_some_and(|q| ct_eq(&q.data, &data)))
        else {
            return;
        };
        if p.remote != rx.from {
            return;
        }
        let Some(q) = p.probe.as_mut() else { return };
        if q.started.is_none() {
            // The saved path's one try: the real peer is there, and its next packet brings us back.
            p.probe = None;
        } else if !q.answered {
            q.answered = true;
            self.rng.fill(&mut q.data);
            q.next = Some(now);
            q.deadline = q.deadline.map(|d| d.max(extend));
        } else if rx.len >= MIN_INITIAL_SIZE {
            p.probe = None;
            p.validated = true;
            self.events.push_back(Event::PathValidated(p.remote));
        }
    }

    /// The next due PATH_CHALLENGE to a path in the table: its data, address, datagram limit,
    /// padding target and peer CID. Before the address answers, the datagram stays within three
    /// times what came from it, so an address that sent nothing gets it unpadded (§8.2.1).
    pub(super) fn due_probe(
        &mut self,
        now: Instant,
    ) -> Option<([u8; 8], SocketAddr, usize, usize, ConnectionId)> {
        for p in &mut self.paths {
            let Some(q) = p
                .probe
                .as_ref()
                .filter(|q| q.next.is_some_and(|t| t <= now))
            else {
                continue;
            };
            if p.cid.is_none() {
                p.cid = self.remote_cids.take_spare();
            }
            // With no peer CID left the probe waits for NEW_CONNECTION_ID.
            let Some(dcid) = p.cid.and_then(|s| self.remote_cids.get(s)) else {
                continue;
            };
            let pad = if q.answered || q.started.is_none() {
                MIN_INITIAL_SIZE
            } else {
                let room = p.rx_bytes.saturating_mul(3).saturating_sub(p.tx_bytes);
                room.min(MIN_INITIAL_SIZE as u64) as usize
            };
            return Some((q.data, p.remote, MIN_INITIAL_SIZE, pad, dcid));
        }
        None
    }

    /// `len` bytes went off the active path to `to`; a PATH_CHALLENGE among them was a probe try.
    pub(super) fn sent_off_path(&mut self, now: Instant, to: SocketAddr, len: usize, probe: bool) {
        let Some(p) = self.paths.iter_mut().find(|p| p.remote == to) else {
            return;
        };
        p.tx_bytes = p.tx_bytes.saturating_add(len as u64);
        if let Some(q) = p.probe.as_mut().filter(|_| probe) {
            q.next = q.started.and_then(|s| {
                PROBE_TRIES_MS
                    .iter()
                    .map(|&ms| s + Duration::from_millis(ms))
                    .find(|&t| t > now)
            });
        }
    }

    /// An authenticated packet of `len` bytes came from `from`, off the active path.
    pub(super) fn heard_from(&mut self, from: SocketAddr, len: usize) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.remote == from) {
            p.rx_bytes = p.rx_bytes.saturating_add(len as u64);
        }
    }

    /// The earliest probe try or deadline in the table. A try that waits for a peer CID is left
    /// out, so a driver does not spin on it.
    pub(super) fn path_timer(&self) -> Option<Instant> {
        let spare = self.remote_cids.has_spare();
        self.paths
            .iter()
            .filter_map(|p| {
                let q = p.probe.as_ref()?;
                let next = q.next.filter(|_| p.cid.is_some() || spare);
                [next, q.deadline].into_iter().flatten().min()
            })
            .min()
    }

    /// Fails the probes whose time is up; an unvalidated path that failed leaves the table.
    pub(super) fn on_path_timeout(&mut self, now: Instant) {
        let mut i = 0;
        while let Some(p) = self.paths.get_mut(i) {
            if p.probe
                .as_ref()
                .and_then(|q| q.deadline)
                .is_some_and(|d| now >= d)
            {
                p.probe = None;
                self.events.push_back(Event::PathFailed(p.remote));
                if !p.validated && !p.saved && Some(p.remote) != self.fallback {
                    let p = self.paths.remove(i);
                    self.drop_path(p);
                    continue;
                }
            }
            i += 1;
        }
    }

    /// Makes the table entry at `i` the active path, which the server follows (§9.3). The path
    /// left behind stays in the table.
    pub(super) fn switch_to(&mut self, i: usize) {
        let mut p = self.paths.remove(i);
        if p.state.is_none() {
            p.state = Some(self.fresh_path_state());
        }
        let old = self.swap_path(p);
        self.address_validated = true;
        self.insert_path(old);
        self.ping();
    }

    /// Two PTOs in a row on a path other than the fallback send a client back to it (SPEC §12.7);
    /// the path it leaves needs a new probe before a switch.
    pub(super) fn fall_back(&mut self) {
        let Some(f) = self.fallback.filter(|&f| f != self.remote) else {
            return;
        };
        if self.side == Side::Server || self.is_closed() {
            return;
        }
        let Some(i) =
            (self.paths.iter()).position(|p| p.remote == f && p.validated && self.can_take(p))
        else {
            return;
        };
        let left = self.remote;
        self.switch_to(i);
        if let Some(p) = self.paths.iter_mut().find(|p| p.remote == left) {
            p.validated = false;
        }
        self.pto_count = 0;
    }

    /// The new local address may not carry the CIDs the old one used (§9.5), and paths validated
    /// from the old one need a new probe.
    pub(super) fn forget_path_cids(&mut self) {
        let seqs: Vec<u64> = self
            .paths
            .iter_mut()
            .filter_map(|p| {
                p.validated = false;
                p.cid.take()
            })
            .collect();
        for seq in seqs {
            self.retire_peer_cid(seq);
        }
    }

    /// Both sides sent `rawayan_p2p` (SPEC §12.7).
    pub(super) fn p2p(&self) -> bool {
        self.config.transport.p2p && self.peer_params.as_ref().is_some_and(|p| p.rawayan_p2p)
    }

    /// Starts validating `addr` as a new path, from either side (SPEC §12.7): PATH_CHALLENGE at 0,
    /// 0.25, 0.5, 1 and 2 s, each in its own datagram on a peer CID of its own. The datagrams stay
    /// unpadded until `addr` has sent something, since it has no amplification allowance yet.
    ///
    /// The path is validated only by a PATH_RESPONSE from `addr` followed by a padded 1200-byte
    /// round trip, and [`Event::PathValidated`] reports it; otherwise [`Event::PathFailed`] does,
    /// 3 s after the call. A probe already running on `addr` is left alone. Without an unused
    /// peer CID the tries wait for NEW_CONNECTION_ID. The table holds 9 paths besides the active
    /// one, so a tenth evicts the oldest path without a probe running.
    pub fn probe_path(&mut self, now: Instant, addr: SocketAddr) -> Result<(), PathError> {
        if self.is_closed() {
            return Err(PathError::Closed);
        }
        if !self.handshake_confirmed {
            return Err(PathError::NotConfirmed);
        }
        if addr == self.remote {
            return Err(PathError::ActivePath);
        }
        let i = match self.paths.iter().position(|p| p.remote == addr) {
            Some(i) => i,
            None => self.insert_path(Path::new(addr, None, None)),
        };
        let mut data = [0u8; 8];
        self.rng.fill(&mut data);
        if let Some(p) = self.paths.get_mut(i) {
            if p.probe.as_ref().is_none_or(|q| q.started.is_none()) {
                p.probe = Some(PathProbe {
                    data,
                    started: Some(now),
                    next: Some(now),
                    deadline: Some(now + PROBE_TIMEOUT),
                    answered: false,
                });
            }
        }
        Ok(())
    }

    /// Client: sends on `addr`, a path [`Event::PathValidated`] reported, from now on, on its own
    /// peer CID. A PING goes out at once, so the server follows (RFC 9000 §9.3). The path left
    /// behind stays in the table, validated.
    pub fn switch_path(&mut self, addr: SocketAddr) -> Result<(), PathError> {
        if self.side == Side::Server {
            return Err(PathError::NotClient);
        }
        if self.is_closed() {
            return Err(PathError::Closed);
        }
        if !self.handshake_confirmed {
            return Err(PathError::NotConfirmed);
        }
        if addr == self.remote {
            return Err(PathError::ActivePath);
        }
        let Some(i) = (self.paths.iter()).position(|p| p.remote == addr && p.validated) else {
            return Err(PathError::NotValidated);
        };
        if self.paths.get(i).is_some_and(|p| !self.can_take(p)) {
            return Err(PathError::NoConnectionId);
        }
        self.switch_to(i);
        Ok(())
    }

    /// Marks `addr`, normally the relay path, as the fallback: it is never evicted from the
    /// table, and a client returns to it after two PTOs in a row on another path (SPEC §12.7).
    /// A fallback that is not the active path needs [`Self::probe_path`] before it is used.
    pub fn set_fallback_path(&mut self, addr: SocketAddr) {
        self.fallback = Some(addr);
        if addr != self.remote && self.path(addr).is_none() {
            self.insert_path(Path::new(addr, None, None));
        }
    }
}
