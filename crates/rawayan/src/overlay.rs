//! The relay path hook (SPEC §12.6).

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::task::{Poll, Waker};

use rawayan_proto::conn::Transmit;

use crate::endpoint::{Shared, register, wake_all};

/// Datagrams waiting in each direction between the driver and the P2P layer.
const QUEUE: usize = 256;
/// Datagrams from diverted addresses waiting for [`Overlay::recv_raw`].
const RAW_QUEUE: usize = 64;
/// Source addresses [`Overlay::divert`] accepts.
const MAX_DIVERTED: usize = 8;
/// The largest UDP payload over IPv6; [`Overlay::inject`] drops anything longer.
const MAX_DATAGRAM: usize = 65_527;
/// The top 96 bits of every virtual address: `fd72:6177:6179::/96`.
const PREFIX: u128 = 0xfd72_6177_6179_0000_0000_0000;

/// Carries datagrams for virtual relay addresses in `fd72:6177:6179::/96`
/// between the driver and the P2P layer, so the core never learns a path is
/// relayed. Get one from [`crate::Endpoint::overlay`]; clones share the queues.
///
/// Every queue is bounded and drops when full. Loss recovery resends what a
/// dropped QUIC datagram carried.
#[derive(Clone)]
pub struct Overlay {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Overlay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Overlay").finish_non_exhaustive()
    }
}

impl Overlay {
    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    /// The virtual address `[fd72:6177:6179::<index>]:1`.
    pub fn virtual_addr(index: u32) -> SocketAddr {
        let ip = Ipv6Addr::from(PREFIX << 32 | u128::from(index));
        SocketAddr::V6(SocketAddrV6::new(ip, 1, 0, 0))
    }

    /// True for an address inside `fd72:6177:6179::/96`, whatever the port.
    pub fn is_virtual(addr: SocketAddr) -> bool {
        matches!(addr, SocketAddr::V6(a) if u128::from(*a.ip()) >> 32 == PREFIX)
    }

    /// The next datagram a connection sent to a virtual address, as
    /// `(destination, bytes)`. `None` once the endpoint is dropped and every
    /// connection has drained.
    pub async fn recv(&self) -> Option<(SocketAddr, Vec<u8>)> {
        poll_fn(|cx| {
            let mut st = self.shared.lock();
            let ended = st.ended();
            let Some(ov) = st.overlay.as_deref_mut() else {
                return Poll::Ready(None);
            };
            if let Some(d) = ov.out.pop_front() {
                return Poll::Ready(Some(d));
            }
            if ended {
                return Poll::Ready(None);
            }
            register(&mut ov.out_wakers, cx);
            Poll::Pending
        })
        .await
    }

    /// Hands `datagram` to the endpoint as if the socket had read it from
    /// `from`, a virtual address, with ECN unknown. At most 256 wait; a full
    /// queue drops its oldest. A datagram longer than 65527 bytes, or one
    /// whose `from` is not virtual, is dropped.
    pub fn inject(&self, from: SocketAddr, datagram: Vec<u8>) {
        if datagram.len() > MAX_DATAGRAM || !Overlay::is_virtual(from) {
            return;
        }
        let mut st = self.shared.lock();
        if let Some(ov) = st.overlay.as_deref_mut() {
            ov.push_inbound(from, datagram);
            st.wake_driver();
        }
    }

    /// Sends one datagram from the endpoint's UDP socket, outside QUIC.
    pub async fn send_raw(&self, addr: SocketAddr, bytes: &[u8]) -> io::Result<()> {
        let io = self.shared.lock().io();
        io.socket.send_to(bytes, addr).await.map(|_| ())
    }

    /// Local address of the endpoint's UDP socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.shared.lock().io().socket.local_addr()
    }

    /// Sends datagrams that arrive on the socket from `addr` to
    /// [`Overlay::recv_raw`] instead of the core. Returns false when 8 other
    /// addresses are already diverted.
    pub fn divert(&self, addr: SocketAddr) -> bool {
        let mut st = self.shared.lock();
        let Some(ov) = st.overlay.as_deref_mut() else {
            return false;
        };
        if ov.diverted.contains(&addr) {
            return true;
        }
        if ov.diverted.len() >= MAX_DIVERTED {
            return false;
        }
        ov.diverted.push(addr);
        true
    }

    /// The next datagram from a diverted address, as `(source, bytes)`. At
    /// most 64 wait; while the queue is full new ones are dropped. `None` once
    /// the endpoint is dropped and every connection has drained.
    pub async fn recv_raw(&self) -> Option<(SocketAddr, Vec<u8>)> {
        poll_fn(|cx| {
            let mut st = self.shared.lock();
            let ended = st.ended();
            let Some(ov) = st.overlay.as_deref_mut() else {
                return Poll::Ready(None);
            };
            if let Some(d) = ov.raw.pop_front() {
                return Poll::Ready(Some(d));
            }
            if ended {
                return Poll::Ready(None);
            }
            register(&mut ov.raw_wakers, cx);
            Poll::Pending
        })
        .await
    }
}

/// The queues behind [`Overlay`], kept in the endpoint state once
/// [`crate::Endpoint::overlay`] has run.
#[derive(Default)]
pub(crate) struct OverlayState {
    /// Segments sent to virtual addresses, for [`Overlay::recv`].
    out: VecDeque<(SocketAddr, Vec<u8>)>,
    /// Datagrams from [`Overlay::inject`] for the driver.
    pub(crate) inbound: VecDeque<(SocketAddr, Vec<u8>)>,
    raw: VecDeque<(SocketAddr, Vec<u8>)>,
    diverted: Vec<SocketAddr>,
    out_wakers: Vec<Waker>,
    raw_wakers: Vec<Waker>,
}

impl OverlayState {
    /// Queues each segment of `t` when it goes to a virtual address; false
    /// leaves it for the socket.
    pub(crate) fn send(&mut self, buf: &[u8], t: &Transmit) -> bool {
        if !Overlay::is_virtual(t.destination) {
            return false;
        }
        let contents = buf.get(..t.size).unwrap_or(buf);
        let stride = t.segment_size.unwrap_or(t.size).max(1);
        // Known limit: one allocation per relayed datagram each way, against the hot-path rule; recycle buffers once a relay-path benchmark shows the cost.
        for seg in contents.chunks(stride) {
            if self.out.len() >= QUEUE {
                break;
            }
            self.out.push_back((t.destination, seg.to_vec()));
        }
        wake_all(&mut self.out_wakers);
        true
    }

    fn push_inbound(&mut self, from: SocketAddr, datagram: Vec<u8>) {
        if self.inbound.len() >= QUEUE {
            self.inbound.pop_front();
        }
        self.inbound.push_back((from, datagram));
    }

    /// Checks a datagram read from the socket; false when it must not reach
    /// the core: a virtual source (a LAN host posing as a relay path) or a
    /// diverted one, which is queued for [`Overlay::recv_raw`].
    pub(crate) fn admit(&mut self, from: SocketAddr, data: &[u8]) -> bool {
        if Overlay::is_virtual(from) {
            return false;
        }
        if !self.diverted.contains(&from) {
            return true;
        }
        if self.raw.len() < RAW_QUEUE {
            self.raw.push_back((from, data.to_vec()));
            wake_all(&mut self.raw_wakers);
        }
        false
    }

    /// Wakes every waiting `recv` and `recv_raw`, so they see the end.
    pub(crate) fn wake(&mut self) {
        wake_all(&mut self.out_wakers);
        wake_all(&mut self.raw_wakers);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn to(destination: SocketAddr, size: usize, segment_size: Option<usize>) -> Transmit {
        Transmit {
            destination,
            size,
            segment_size,
            ecn: None,
        }
    }

    #[test]
    fn virtual_addresses_are_the_prefix_only() {
        let v = Overlay::virtual_addr(0xdead_beef);
        assert_eq!(v, "[fd72:6177:6179::dead:beef]:1".parse().unwrap());
        assert!(Overlay::is_virtual(v));
        assert!(Overlay::is_virtual("[fd72:6177:6179::]:9".parse().unwrap()));
        for a in [
            "[fd72:6177:6178:ffff:ffff:ffff:ffff:ffff]:1",
            "[fd72:6177:6179:0:0:1::]:1",
            "[::ffff:127.0.0.1]:1",
            "127.0.0.1:1",
        ] {
            assert!(!Overlay::is_virtual(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn gso_batches_split_into_segments() {
        let mut ov = OverlayState::default();
        let buf: Vec<u8> = (0..250).collect();
        let v = Overlay::virtual_addr(3);
        assert!(ov.send(&buf, &to(v, 250, Some(100))));
        let lens: Vec<_> = ov.out.iter().map(|(a, d)| (*a, d.len())).collect();
        assert_eq!(lens, [(v, 100), (v, 100), (v, 50)]);
        assert_eq!(ov.out[2].1, buf[200..]);
        let real = "127.0.0.1:5".parse().unwrap();
        assert!(!ov.send(&buf, &to(real, 250, Some(100))));
        assert_eq!(ov.out.len(), 3);
    }

    #[test]
    fn a_full_send_queue_drops_new_segments() {
        let mut ov = OverlayState::default();
        let v = Overlay::virtual_addr(1);
        for i in 0..QUEUE + 10 {
            assert!(ov.send(&[i as u8], &to(v, 1, None)));
        }
        assert_eq!(ov.out.len(), QUEUE);
        assert_eq!(ov.out.back().unwrap().1, [(QUEUE - 1) as u8]);
    }

    #[test]
    fn a_full_inject_queue_drops_the_oldest() {
        let mut ov = OverlayState::default();
        let v = Overlay::virtual_addr(1);
        for i in 0..QUEUE + 10 {
            ov.push_inbound(v, vec![i as u8]);
        }
        assert_eq!(ov.inbound.len(), QUEUE);
        assert_eq!(ov.inbound.front().unwrap().1, [10]);
    }

    #[tokio::test]
    async fn inject_drops_real_sources_and_oversized_datagrams() {
        // The current-thread runtime keeps the driver from draining inbound before each check.
        let ep = crate::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let ov = ep.overlay();
        let queued = || ov.shared.lock().overlay.as_ref().unwrap().inbound.len();
        ov.inject("127.0.0.1:4433".parse().unwrap(), vec![0; 1200]);
        ov.inject("[fd72:6177:6178::1]:1".parse().unwrap(), vec![0; 1200]);
        assert_eq!(queued(), 0, "a real source got in");
        let v = Overlay::virtual_addr(1);
        ov.inject(v, vec![0; MAX_DATAGRAM + 1]);
        assert_eq!(queued(), 0, "an oversized datagram got in");
        ov.inject(v, vec![0; MAX_DATAGRAM]);
        assert_eq!(queued(), 1);
    }

    #[test]
    fn socket_datagrams_from_the_prefix_are_dropped() {
        let mut ov = OverlayState::default();
        assert!(!ov.admit(Overlay::virtual_addr(7), b"spoof"));
        assert!(ov.raw.is_empty());
        assert!(ov.admit("192.0.2.1:443".parse().unwrap(), b"quic"));
    }

    #[test]
    fn diverted_sources_go_to_a_bounded_raw_queue() {
        let mut ov = OverlayState::default();
        let refl: SocketAddr = "192.0.2.9:3478".parse().unwrap();
        ov.diverted.push(refl);
        for i in 0..RAW_QUEUE + 5 {
            assert!(!ov.admit(refl, &[i as u8]));
        }
        assert_eq!(ov.raw.len(), RAW_QUEUE);
        assert_eq!(ov.raw.back().unwrap().1, [(RAW_QUEUE - 1) as u8]);
        assert!(ov.admit("192.0.2.9:3479".parse().unwrap(), b"x"));
    }
}
