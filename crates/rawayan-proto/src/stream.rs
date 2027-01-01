//! Streams and flow control (RFC 9000 §2-§4).
//!
//! [`Streams`] holds every stream of one connection. The connection feeds it
//! stream frames, asks it to fill packets, and reports acks and losses.

use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::ops::{Bound, Index, IndexMut, Range};
use std::time::{Duration, Instant};

use rustls::Side;

use crate::assembler::{Assembler, AssemblerError};
use crate::coding::{VARINT_MAX, varint_size};
use crate::conn::{TransportConfig, TransportError};
use crate::error::TransportErrorCode;
use crate::frame::{Dir, Frame};
use crate::ranges::RangeSet;
use crate::transport_params::TransportParameters;

/// RFC 9000 §2.1: bit 0 is the initiator (0 = client), bit 1 the direction (0 = bidi).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub u64);

impl StreamId {
    fn new(initiator: Side, dir: Dir, index: u64) -> Self {
        Self(index << 2 | u64::from(dir == Dir::Uni) << 1 | u64::from(initiator == Side::Server))
    }

    /// The side that opened the stream.
    pub fn initiator(self) -> Side {
        if self.0 & 1 == 0 {
            Side::Client
        } else {
            Side::Server
        }
    }

    /// Bidirectional or unidirectional.
    pub fn dir(self) -> Dir {
        if self.0 & 2 == 0 { Dir::Bidi } else { Dir::Uni }
    }

    fn index(self) -> u64 {
        self.0 >> 2
    }
}

/// What [`crate::conn::Event::Stream`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    /// The peer opened streams; take them with [`Streams::accept`].
    Opened(Dir),
    /// Data, the end of the stream, or a reset is waiting in [`Streams::read`].
    Readable(StreamId),
    /// Credit arrived for a stream that [`Streams::write`] could not finish.
    Writable(StreamId),
    /// The peer sent STOP_SENDING; the stream was reset with the same code.
    Stopped {
        /// The stream.
        id: StreamId,
        /// Application error code from the STOP_SENDING frame.
        code: u64,
    },
    /// The peer raised its stream limit; [`Streams::open`] may succeed again.
    Available(Dir),
    /// The peer acknowledged everything written to the stream and its end.
    Finished(StreamId),
}

/// Why a write through [`Streams`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteError {
    /// Out of flow-control credit; wait for [`StreamEvent::Writable`].
    Blocked,
    /// The peer sent STOP_SENDING with this code.
    Stopped(u64),
    /// Unknown stream, no send side, or already finished or reset.
    ClosedStream,
}

/// Why [`Streams::read`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    /// Nothing to read yet; wait for [`StreamEvent::Readable`].
    Blocked,
    /// The peer reset the stream with this code.
    Reset(u64),
    /// Unknown stream, no receive side, already read to the end, or stopped.
    ClosedStream,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PerDir<T> {
    bidi: T,
    uni: T,
}

impl<T> Index<Dir> for PerDir<T> {
    type Output = T;
    fn index(&self, d: Dir) -> &T {
        match d {
            Dir::Bidi => &self.bidi,
            Dir::Uni => &self.uni,
        }
    }
}

impl<T> IndexMut<Dir> for PerDir<T> {
    fn index_mut(&mut self, d: Dir) -> &mut T {
        match d {
            Dir::Bidi => &mut self.bidi,
            Dir::Uni => &mut self.uni,
        }
    }
}

const DIRS: [Dir; 2] = [Dir::Bidi, Dir::Uni];

/// A list that keeps its first `N` entries inline, so a record with a few entries
/// never touches the heap; later entries spill to a `Vec`. Order is push order.
#[derive(Debug)]
struct Inline<T, const N: usize> {
    len: usize,
    items: [Option<T>; N],
    spill: Vec<T>,
}

impl<T, const N: usize> Default for Inline<T, N> {
    fn default() -> Self {
        Self {
            len: 0,
            items: std::array::from_fn(|_| None),
            spill: Vec::new(),
        }
    }
}

impl<T, const N: usize> Inline<T, N> {
    fn push(&mut self, item: T) {
        match self.items.get_mut(self.len) {
            Some(slot) => *slot = Some(item),
            None => self.spill.push(item),
        }
        self.len += 1;
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.len
    }

    /// Entries held without a further allocation.
    #[cfg(test)]
    fn capacity(&self) -> usize {
        N + self.spill.capacity()
    }

    #[cfg(test)]
    fn reserve(&mut self, additional: usize) {
        self.spill.reserve(additional);
    }

    fn clear(&mut self) {
        self.items.iter_mut().for_each(|slot| *slot = None);
        self.spill.clear();
        self.len = 0;
    }

    #[cfg(test)]
    fn iter(&self) -> impl Iterator<Item = &T> {
        self.items.iter().flatten().chain(&self.spill)
    }

    /// Entries in the spill's allocation, which is what a pool keeps alive.
    fn spill_capacity(&self) -> usize {
        self.spill.capacity()
    }

    /// Takes every entry in push order and leaves the list empty, capacity kept.
    /// Entries the caller does not take are dropped with the iterator, so a
    /// loop that stops early leaves nothing for the next push to find.
    fn drain(&mut self) -> Drain<'_, T, N> {
        self.len = 0;
        // Popping from the end then yields the spill in push order, with no allocation.
        self.spill.reverse();
        Drain { list: self, at: 0 }
    }
}

struct Drain<'a, T, const N: usize> {
    list: &'a mut Inline<T, N>,
    at: usize,
}

impl<T, const N: usize> Iterator for Drain<'_, T, N> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        while let Some(slot) = self.list.items.get_mut(self.at) {
            self.at += 1;
            if let Some(item) = slot.take() {
                return Some(item);
            }
        }
        self.list.spill.pop()
    }
}

impl<T, const N: usize> Drop for Drain<'_, T, N> {
    fn drop(&mut self) {
        self.list.items.iter_mut().for_each(|slot| *slot = None);
        self.list.spill.clear();
    }
}

#[cfg(test)]
impl<T, const N: usize> FromIterator<T> for Inline<T, N> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut list = Self::default();
        iter.into_iter().for_each(|item| list.push(item));
        list
    }
}

/// Stream frames carried by one packet, replayed on ack or loss.
#[derive(Debug, Default)]
pub(crate) struct SentFrames {
    max_data: bool,
    max_streams: PerDir<bool>,
    max_stream_data: Vec<StreamId>,
    stops: Vec<StreamId>,
    resets: Vec<StreamId>,
    /// Most packets carry one or two stream frames, so two fit inline.
    data: Inline<(StreamId, Range<u64>, bool), 2>,
    data_blocked: Option<u64>,
    streams_blocked: PerDir<Option<u64>>,
    stream_data_blocked: Vec<(StreamId, u64)>,
}

/// Records whose lists (for the stream frames, those past the inline entries)
/// grew past this many entries are not pooled, so one burst of small frames
/// cannot pin memory for the life of the connection.
const POOLED_ENTRIES: usize = 16;

impl SentFrames {
    pub(crate) fn poolable(&self) -> bool {
        self.data.spill_capacity() <= POOLED_ENTRIES
            && self.max_stream_data.capacity() <= POOLED_ENTRIES
            && self.stops.capacity() <= POOLED_ENTRIES
            && self.resets.capacity() <= POOLED_ENTRIES
            && self.stream_data_blocked.capacity() <= POOLED_ENTRIES
    }

    /// Empties the record but keeps its capacity, so the connection can reuse it.
    pub(crate) fn clear(&mut self) {
        self.max_data = false;
        self.max_streams = PerDir::default();
        self.max_stream_data.clear();
        self.stops.clear();
        self.resets.clear();
        self.data.clear();
        self.data_blocked = None;
        self.streams_blocked = PerDir::default();
        self.stream_data_blocked.clear();
    }
}

/// Largest segment [`Streams::write`] allocates: frames split at segment
/// boundaries, and a partly acked segment keeps up to this much acked data.
const SEG_MAX: usize = 64 << 10;

/// Freed full segments kept per connection for the next write. Handing each one back made malloc trim the heap and fault the pages in again.
const SEG_POOL: usize = 32;

/// The pool is dropped once a connection has sent no stream data for this long.
const SEG_POOL_IDLE_AFTER: Duration = Duration::from_secs(1);

/// Unacknowledged send data as owned segments, so acked bytes leave without
/// moving the rest and [`Streams::write_owned`] keeps the caller's buffer as it is.
#[derive(Debug, Default)]
struct SendBuf {
    /// Contiguous segments in offset order, each with the offset of its first byte.
    segs: VecDeque<(u64, Vec<u8>)>,
    /// Offset after the last byte written.
    end: u64,
}

impl SendBuf {
    /// Copies into the last segment's spare capacity, then into new segments
    /// that double in size, so small writes share a segment and nothing is reallocated.
    fn push_copy(&mut self, mut data: &[u8], pool: &mut Vec<Vec<u8>>) {
        if let Some((_, last)) = self.segs.back_mut() {
            let (head, rest) = data.split_at(data.len().min(last.capacity() - last.len()));
            last.extend_from_slice(head);
            self.end += head.len() as u64;
            data = rest;
        }
        while !data.is_empty() {
            let grow = self.segs.back().map_or(0, |(_, s)| s.capacity() * 2);
            let (head, rest) = data.split_at(data.len().min(SEG_MAX));
            let want = grow.min(SEG_MAX).max(head.len());
            let reused = if want == SEG_MAX { pool.pop() } else { None };
            let mut seg = reused.unwrap_or_else(|| Vec::with_capacity(want));
            seg.extend_from_slice(head);
            self.segs.push_back((self.end, seg));
            self.end += head.len() as u64;
            data = rest;
        }
    }

    fn push_owned(&mut self, data: Vec<u8>) {
        if !data.is_empty() {
            let at = self.end;
            self.end += data.len() as u64;
            self.segs.push_back((at, data));
        }
    }

    /// Up to `len` bytes from offset `from` that lie in one segment.
    fn get(&self, from: u64, len: usize) -> &[u8] {
        let i = self
            .segs
            .partition_point(|(at, s)| at + s.len() as u64 <= from);
        let s = self
            .segs
            .get(i)
            .and_then(|(at, s)| s.get(usize::try_from(from.checked_sub(*at)?).ok()?..))
            .unwrap_or_default();
        s.get(..len).unwrap_or(s)
    }

    /// Drops the segments below `offset` and returns their bytes; a partly
    /// acked one stays until all of it is acked.
    fn free_below(&mut self, offset: u64, pool: &mut Vec<Vec<u8>>) -> u64 {
        let mut freed = 0;
        while let Some((at, s)) = self.segs.front() {
            let len = s.len() as u64;
            if at + len > offset {
                break;
            }
            freed += len;
            if let Some((_, mut seg)) = self.segs.pop_front() {
                if seg.capacity() == SEG_MAX && pool.len() < SEG_POOL {
                    seg.clear();
                    pool.push(seg);
                }
            }
        }
        freed
    }
}

#[derive(Debug, Default)]
struct Send {
    /// Unacknowledged bytes from `base`, or from the start of a partly acked segment.
    buf: SendBuf,
    base: u64,
    /// Peer credit from MAX_STREAM_DATA.
    max: u64,
    pending: RangeSet,
    acked: RangeSet,
    fin: bool,
    fin_pending: bool,
    fin_acked: bool,
    reset: Option<u64>,
    reset_pending: bool,
    reset_acked: bool,
    stopped: Option<u64>,
    blocked: bool,
    /// What the last short write still wanted, whether it was all-or-nothing,
    /// whether the stream waits in `Streams::conn_blocked`, and its place there.
    want: u64,
    want_whole: bool,
    conn_waiting: bool,
    /// Woken from that queue and not written since: its turn came, so no hold applies.
    woken: bool,
    wait_seq: u64,
    /// STREAM_DATA_BLOCKED limit still to send, and the last one sent.
    blocked_pending: Option<u64>,
    blocked_sent: Option<u64>,
    /// Higher goes first; equal priorities share packets round-robin.
    priority: i32,
}

impl Send {
    fn offset(&self) -> u64 {
        self.buf.end
    }

    fn done(&self) -> bool {
        self.reset_acked || (self.reset.is_none() && self.fin_acked && self.buf.segs.is_empty())
    }

    /// STREAM data or a FIN is waiting.
    fn has_data(&self) -> bool {
        self.reset.is_none() && (!self.pending.is_empty() || self.fin_pending)
    }

    /// RESET_STREAM or STREAM_DATA_BLOCKED is waiting.
    fn has_control(&self) -> bool {
        self.reset_pending || (self.reset.is_none() && self.blocked_pending.is_some())
    }

    /// Returns the buffered bytes it dropped.
    fn reset(&mut self, code: u64) -> u64 {
        let freed = self.buf.segs.iter().map(|(_, s)| s.len() as u64).sum();
        self.reset = Some(code);
        self.reset_pending = true;
        self.base = self.offset();
        self.buf.segs = VecDeque::new();
        self.pending = RangeSet::new();
        self.fin_pending = false;
        self.blocked = false;
        freed
    }
}

#[derive(Debug)]
struct Recv {
    asm: Assembler,
    /// Credit we gave the peer with MAX_STREAM_DATA.
    max: u64,
    window: u64,
    last_update: Option<Instant>,
    /// The pending MAX_STREAM_DATA came from an application read.
    tune: bool,
    highest: u64,
    final_size: Option<u64>,
    reset: Option<u64>,
    stopped: Option<u64>,
    stop_pending: bool,
    /// Bytes read by the application, or dropped after a stop or reset.
    consumed: u64,
    notified: bool,
    done: bool,
}

impl Recv {
    /// Every chunk but the ready one and one other, the ones `Streams::chunk_budget` caps.
    fn charged(&self) -> usize {
        self.asm.out_of_order().saturating_sub(1)
    }
}

#[derive(Debug)]
struct Stream {
    send: Option<Send>,
    recv: Option<Recv>,
}

/// Hashes stream IDs for a table keyed by them. The peer picks the IDs, so the hash carries two
/// random values the peer cannot see; a multiply with them costs far less than SipHash on every
/// lookup.
#[derive(Debug, Clone)]
pub struct StreamHash {
    key: u64,
    mul: u64,
}

impl StreamHash {
    /// A hash with a new random key.
    #[must_use]
    pub fn new() -> Self {
        let r = RandomState::new();
        Self {
            key: r.hash_one(0_u64),
            mul: r.hash_one(1_u64) | 1,
        }
    }
}

impl Default for StreamHash {
    fn default() -> Self {
        Self::new()
    }
}

impl BuildHasher for StreamHash {
    type Hasher = StreamHasher;

    fn build_hasher(&self) -> StreamHasher {
        StreamHasher {
            key: self.key,
            mul: self.mul,
            hash: 0,
        }
    }
}

/// The hasher [`StreamHash`] builds.
pub struct StreamHasher {
    key: u64,
    mul: u64,
    hash: u64,
}

impl StreamHasher {
    /// Folds the 128-bit product of the keyed input so every input bit reaches the low bits the
    /// table indexes by.
    fn mix(&mut self, n: u64) {
        let m = u128::from(n ^ self.key ^ self.hash) * u128::from(self.mul);
        self.hash = (m as u64) ^ ((m >> 64) as u64);
    }
}

impl Hasher for StreamHasher {
    fn finish(&self) -> u64 {
        self.hash
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.mix(u64::from(b));
        }
    }

    fn write_u64(&mut self, n: u64) {
        self.mix(n);
    }
}

/// Per-connection stream table and flow-control accounting.
#[derive(Debug)]
pub struct Streams {
    side: Side,
    map: HashMap<StreamId, Stream, StreamHash>,
    next_local: PerDir<u64>,
    next_remote: PerDir<u64>,
    /// How many streams the peer lets us open.
    max_local: PerDir<u64>,
    /// How many streams we let the peer open.
    max_remote: PerDir<u64>,
    initial_remote: PerDir<u64>,
    closed_remote: PerDir<u64>,
    /// The `max_remote` last sent in a MAX_STREAMS frame, or advertised in the transport parameters.
    announced_remote: PerDir<u64>,
    max_streams_pending: PerDir<bool>,
    accept: PerDir<VecDeque<StreamId>>,
    stream_window: u64,
    stream_window_limit: u64,
    peer_bidi_local: u64,
    peer_bidi_remote: u64,
    peer_uni: u64,

    send_max: u64,
    send_used: u64,
    send_window: u64,
    /// Bytes held in send buffers: written, not yet acknowledged or reset.
    buffered: u64,
    /// Emptied full segments, at most `SEG_POOL`.
    seg_pool: Vec<Vec<u8>>,
    /// When a packet last carried stream data, for `trim_idle`.
    last_data: Option<Instant>,
    recv_window: u64,
    recv_window_limit: u64,
    last_max_data: Option<Instant>,
    max_data_tune: bool,
    recv_max: u64,
    /// Sum of the highest offset seen on every stream (RFC 9000 §4.1).
    recv_used: u64,
    recv_consumed: u64,
    /// Sum of `Recv::charged` over all streams, capped by `chunk_budget`.
    recv_chunks: usize,
    max_data_pending: bool,
    max_stream_data_pending: BTreeSet<StreamId>,
    data_blocked: Option<u64>,
    data_blocked_sent: Option<u64>,
    streams_blocked: PerDir<Option<u64>>,
    streams_blocked_sent: PerDir<Option<u64>>,

    cursor: Option<SendKey>,
    /// Streams with STREAM data or a FIN to send, highest priority first, so a packet never
    /// scans idle streams.
    sendable: BTreeSet<SendKey>,
    /// Writers a connection-wide limit (MAX_DATA or `send_window`) stopped,
    /// highest priority first, then in the order they blocked. Freed credit
    /// wakes them in turn, as far as it covers what each wanted, so an ack's
    /// cost follows the credit it frees. One entry per waiting stream.
    conn_blocked: BTreeSet<WaitKey>,
    next_wait: u64,
    /// An all-or-nothing writer at the head that does not fit yet. Streams of
    /// its priority or lower, except writers woken ahead of it, get no
    /// connection credit meanwhile, or they would keep it from ever growing enough.
    held: Option<StreamId>,
    /// Streams with STOP_SENDING, RESET_STREAM or STREAM_DATA_BLOCKED to send.
    control: BTreeSet<StreamId>,
    events: VecDeque<StreamEvent>,
    /// An `Available` event is queued; at most one per direction.
    available_event: PerDir<bool>,
}

type SendKey = (Reverse<i32>, StreamId);
type WaitKey = (Reverse<i32>, u64, StreamId);

fn err(code: TransportErrorCode, reason: &str) -> TransportError {
    TransportError::new(code, reason)
}

impl Streams {
    pub(crate) fn new(side: Side, config: &TransportConfig) -> Self {
        let initial_remote = PerDir {
            bidi: config.max_streams_bidi,
            uni: config.max_streams_uni,
        };
        Self {
            side,
            map: HashMap::with_hasher(StreamHash::new()),
            next_local: PerDir::default(),
            next_remote: PerDir::default(),
            max_local: PerDir::default(),
            max_remote: initial_remote,
            initial_remote,
            closed_remote: PerDir::default(),
            announced_remote: initial_remote,
            max_streams_pending: PerDir::default(),
            accept: PerDir::default(),
            stream_window: config.max_stream_data,
            stream_window_limit: config.stream_window_limit.max(config.max_stream_data),
            peer_bidi_local: 0,
            peer_bidi_remote: 0,
            peer_uni: 0,
            send_max: 0,
            send_used: 0,
            // A zero window would block every write with nothing in flight to free it.
            send_window: config.send_window.max(1),
            buffered: 0,
            seg_pool: Vec::new(),
            last_data: None,
            recv_window: config.max_data,
            recv_window_limit: config.connection_window_limit.max(config.max_data),
            last_max_data: None,
            max_data_tune: false,
            recv_max: config.max_data,
            recv_used: 0,
            recv_consumed: 0,
            recv_chunks: 0,
            max_data_pending: false,
            max_stream_data_pending: BTreeSet::new(),
            data_blocked: None,
            data_blocked_sent: None,
            streams_blocked: PerDir::default(),
            streams_blocked_sent: PerDir::default(),
            cursor: None,
            sendable: BTreeSet::new(),
            conn_blocked: BTreeSet::new(),
            next_wait: 0,
            held: None,
            control: BTreeSet::new(),
            events: VecDeque::new(),
            available_event: PerDir::default(),
        }
    }

    /// Applies the peer's limits. Called again with the real values when
    /// 0-RTT ran on remembered ones; streams already open keep their credit
    /// unless the new value is higher.
    pub(crate) fn set_peer_params(&mut self, p: &TransportParameters) {
        self.send_max = p.initial_max_data;
        self.max_local = PerDir {
            bidi: p.initial_max_streams_bidi,
            uni: p.initial_max_streams_uni,
        };
        for dir in DIRS {
            // The real 0-RTT parameters can allow an `open` the remembered ones refused.
            if self.streams_blocked_sent[dir].is_some_and(|refused| self.max_local[dir] > refused) {
                self.report_available(dir);
            }
        }
        self.peer_bidi_local = p.initial_max_stream_data_bidi_local;
        self.peer_bidi_remote = p.initial_max_stream_data_bidi_remote;
        self.peer_uni = p.initial_max_stream_data_uni;
        let side = self.side;
        let mut writable = Vec::new();
        for (id, s) in &mut self.map {
            if let Some(t) = &mut s.send {
                let credit = match (id.initiator() == side, id.dir()) {
                    (true, Dir::Bidi) => p.initial_max_stream_data_bidi_remote,
                    (false, Dir::Bidi) => p.initial_max_stream_data_bidi_local,
                    (_, Dir::Uni) => p.initial_max_stream_data_uni,
                };
                t.max = t.max.max(credit);
                // The real 0-RTT parameters can grant what a write was waiting for.
                if t.blocked && !t.conn_waiting && t.max > t.offset() {
                    t.blocked = false;
                    writable.push(*id);
                }
            }
        }
        // The table's order differs from run to run; the events must not.
        writable.sort_unstable();
        self.events
            .extend(writable.into_iter().map(StreamEvent::Writable));
        self.wake_blocked(true);
    }

    pub(crate) fn poll_event(&mut self) -> Option<StreamEvent> {
        let e = self.events.pop_front();
        if let Some(StreamEvent::Available(dir)) = e {
            self.available_event[dir] = false;
        }
        e
    }

    // ---- application API ----

    /// Opens a stream, or `None` while the peer's stream limit is reached.
    pub fn open(&mut self, dir: Dir) -> Option<StreamId> {
        let index = self.next_local[dir];
        let max = self.max_local[dir];
        if index >= max {
            if self.streams_blocked_sent[dir] != Some(max) {
                self.streams_blocked[dir] = Some(max);
                self.streams_blocked_sent[dir] = Some(max);
            }
            return None;
        }
        self.next_local[dir] += 1;
        let id = StreamId::new(self.side, dir, index);
        let stream = self.new_stream(id);
        self.map.insert(id, stream);
        Some(id)
    }

    /// Next stream the peer opened, in order.
    pub fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        self.accept[dir].pop_front()
    }

    /// Queues as much of `data` as flow control allows and returns how much.
    pub fn write(&mut self, id: StreamId, data: &[u8]) -> Result<usize, WriteError> {
        self.admit(id, data.len(), false, |buf, pool, n| {
            buf.push_copy(data.get(..n).unwrap_or_default(), pool);
        })
    }

    /// Queues all of `data` without copying it, or none of it. A `data` longer
    /// than the stream credit or `TransportConfig::send_window` never fits.
    /// All or nothing, so the core never holds bytes past the peer's credit.
    /// Every error hands `data` back unqueued: [`WriteError::Blocked`] means it did not
    /// fit whole, and [`Streams::write`] still takes the part that fits.
    pub fn write_owned(
        &mut self,
        id: StreamId,
        data: Vec<u8>,
    ) -> Result<(), (WriteError, Vec<u8>)> {
        let len = data.len();
        let mut data = Some(data);
        let stored = self.admit(id, len, true, |buf, _, _| {
            buf.push_owned(data.take().unwrap_or_default());
        });
        stored
            .map(|_| ())
            .map_err(|e| (e, data.unwrap_or_default()))
    }

    /// Takes credit for up to `len` bytes, or none unless all fit when `whole`,
    /// queues their range and has `store` put that many bytes in the buffer.
    fn admit(
        &mut self,
        id: StreamId,
        len: usize,
        whole: bool,
        store: impl FnOnce(&mut SendBuf, &mut Vec<Vec<u8>>, usize),
    ) -> Result<usize, WriteError> {
        let peer_credit = self.send_max.saturating_sub(self.send_used);
        let local_credit = self.send_window.saturating_sub(self.buffered);
        let holder = self.holder();
        let window = self.send_window;
        let seq = self.next_wait;
        // Borrows `map` alone, so `seg_pool` stays usable below.
        let s = self
            .map
            .get_mut(&id)
            .and_then(|s| s.send.as_mut())
            .ok_or(WriteError::ClosedStream)?;
        let woken = std::mem::take(&mut s.woken);
        // A higher priority goes past the holder, so it never waits on a lower one.
        let held = holder.is_some_and(|(h, p)| h != id && p >= s.priority && !woken);
        let conn_credit = if held {
            0
        } else {
            peer_credit.min(local_credit)
        };
        if let Some(code) = s.stopped {
            return Err(WriteError::Stopped(code));
        }
        if s.fin || s.reset.is_some() {
            return Err(WriteError::ClosedStream);
        }
        // Can never fit: refuse without queueing, so it cannot hold the queue.
        if whole && len as u64 > window {
            return Err(WriteError::Blocked);
        }
        let stream_credit = s.max.saturating_sub(s.offset());
        let credit = stream_credit.min(conn_credit);
        let n = match len as u64 {
            l if whole && l > credit => 0,
            l => l.min(credit) as usize,
        };
        let short = n < len;
        let mut queue = false;
        if short {
            s.blocked = true;
            s.want = (len - n) as u64;
            s.want_whole = whole;
            if stream_credit <= conn_credit && s.blocked_sent != Some(s.max) {
                s.blocked_pending = Some(s.max);
                s.blocked_sent = Some(s.max);
            }
            queue = conn_credit <= stream_credit && !s.conn_waiting;
            if queue {
                s.conn_waiting = true;
                s.wait_seq = seq;
            }
        } else {
            // A queue entry left by an earlier short write is skipped when its turn comes.
            s.blocked = false;
        }
        let start = s.offset();
        if n > 0 {
            store(&mut s.buf, &mut self.seg_pool, n);
        }
        s.pending.insert(start..start + n as u64);
        let control = s.has_control();
        let key = (Reverse(s.priority), id);
        if queue {
            self.conn_blocked.insert((key.0, seq, id));
            self.next_wait += 1;
        }
        if n > 0 {
            self.sendable.insert(key);
        }
        if control {
            self.control.insert(id);
        }
        self.send_used += n as u64;
        self.buffered += n as u64;
        // DATA_BLOCKED only when the peer's limit is the one that stopped us.
        if short
            && peer_credit <= stream_credit.min(local_credit)
            && self.data_blocked_sent != Some(self.send_max)
        {
            self.data_blocked = Some(self.send_max);
            self.data_blocked_sent = Some(self.send_max);
        }
        // A woken writer that takes less than its share passes the rest on.
        if !self.conn_blocked.is_empty() {
            self.wake_blocked(false);
        }
        if n == 0 && short {
            return Err(WriteError::Blocked);
        }
        Ok(n)
    }

    /// Sets the send priority of stream `id`: higher priorities send first, and streams of equal
    /// priority share packets round-robin. New streams start at 0. Writers waiting for connection
    /// credit (MAX_DATA, `send_window`) also wake highest priority first, in arrival order within
    /// a priority; a waiting stream moves to its new priority and keeps its arrival order there.
    pub fn set_priority(&mut self, id: StreamId, priority: i32) -> Result<(), WriteError> {
        let s = self.send_mut(id).ok_or(WriteError::ClosedStream)?;
        let old = std::mem::replace(&mut s.priority, priority);
        let wait = s.conn_waiting.then_some(s.wait_seq);
        if self.sendable.remove(&(Reverse(old), id)) {
            self.sendable.insert((Reverse(priority), id));
        }
        if let Some(seq) = wait {
            if self.conn_blocked.remove(&(Reverse(old), seq, id)) {
                self.conn_blocked.insert((Reverse(priority), seq, id));
            }
            // It may now rank above the holder, or take credit the holder kept.
            self.wake_blocked(false);
        }
        Ok(())
    }

    /// Marks the end of the stream after the data already written.
    pub fn finish(&mut self, id: StreamId) -> Result<(), WriteError> {
        let s = self.send_mut(id).ok_or(WriteError::ClosedStream)?;
        if let Some(code) = s.stopped {
            return Err(WriteError::Stopped(code));
        }
        if s.fin || s.reset.is_some() {
            return Err(WriteError::ClosedStream);
        }
        s.fin = true;
        s.fin_pending = true;
        // No more writes come: its queue entry, if any, is skipped and holds nothing.
        s.blocked = false;
        let key = (Reverse(s.priority), id);
        self.sendable.insert(key);
        if !self.conn_blocked.is_empty() {
            self.wake_blocked(false);
        }
        Ok(())
    }

    /// Abandons sending with RESET_STREAM.
    pub fn reset(&mut self, id: StreamId, code: u64) -> Result<(), WriteError> {
        let s = self.send_mut(id).ok_or(WriteError::ClosedStream)?;
        if s.reset.is_some() || s.done() {
            return Err(WriteError::ClosedStream);
        }
        let key = (Reverse(s.priority), id);
        let freed = s.reset(code.min(VARINT_MAX));
        self.sendable.remove(&key);
        self.control.insert(id);
        self.release(freed);
        Ok(())
    }

    /// Asks the peer to stop sending with STOP_SENDING; unread data is dropped.
    pub fn stop(&mut self, id: StreamId, code: u64) -> Result<(), ReadError> {
        let r = self.recv_mut(id).ok_or(ReadError::ClosedStream)?;
        if r.stopped.is_some() || r.done {
            return Err(ReadError::ClosedStream);
        }
        r.stopped = Some(code.min(VARINT_MAX));
        let all_received = r.reset.is_some() || r.final_size.is_some_and(|f| f == r.highest);
        r.stop_pending = !all_received;
        self.discard(id);
        self.finish_recv_if_stopped(id);
        Ok(())
    }

    /// Next contiguous chunk. `Ok(None)` once the whole stream was read.
    pub fn read(&mut self, id: StreamId) -> Result<Option<Vec<u8>>, ReadError> {
        let r = self.recv_mut(id).ok_or(ReadError::ClosedStream)?;
        if r.stopped.is_some() || r.done {
            return Err(ReadError::ClosedStream);
        }
        if let Some(code) = r.reset {
            r.done = true;
            self.maybe_remove(id);
            return Err(ReadError::Reset(code));
        }
        let charged = r.charged();
        if let Some(chunk) = r.asm.pop() {
            let n = chunk.len() as u64;
            r.consumed += n;
            let freed = charged.saturating_sub(r.charged());
            self.recv_consumed += n;
            self.recv_chunks = self.recv_chunks.saturating_sub(freed);
            self.update_credit(id);
            return Ok(Some(chunk));
        }
        if r.final_size == Some(r.asm.read_offset()) {
            r.done = true;
            self.maybe_remove(id);
            return Ok(None);
        }
        r.notified = false;
        Err(ReadError::Blocked)
    }

    // ---- frames from the peer ----

    pub(crate) fn on_stream(
        &mut self,
        id: StreamId,
        offset: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), TransportError> {
        let end = offset + data.len() as u64;
        let room = self.recv_max.saturating_sub(self.recv_used);
        let chunk_budget = self.chunk_budget();
        let mut added_chunks = 0;
        let Some(r) = self.recv_for_frame(id)? else {
            return Ok(());
        };
        match r.final_size {
            Some(f) if end > f || (fin && end != f) => {
                return Err(err(
                    TransportErrorCode::FINAL_SIZE_ERROR,
                    "final size changed",
                ));
            }
            None if fin && end < r.highest => {
                return Err(err(
                    TransportErrorCode::FINAL_SIZE_ERROR,
                    "final size below received data",
                ));
            }
            _ => {}
        }
        if end > r.max {
            return Err(err(
                TransportErrorCode::FLOW_CONTROL_ERROR,
                "stream data above MAX_STREAM_DATA",
            ));
        }
        let grow = end.saturating_sub(r.highest);
        if grow > room {
            return Err(err(
                TransportErrorCode::FLOW_CONTROL_ERROR,
                "stream data above MAX_DATA",
            ));
        }
        r.highest += grow;
        if fin {
            r.final_size = Some(end);
        }
        let mut dropped = 0;
        if r.reset.is_some() || r.stopped.is_some() {
            dropped = grow;
            r.consumed += grow;
        } else {
            let limit = r.max - r.asm.read_offset();
            let before = r.charged();
            match r.asm.insert(offset, data, limit) {
                Ok(()) => {}
                Err(AssemblerError::BufferExceeded) => {
                    return Err(err(
                        TransportErrorCode::FLOW_CONTROL_ERROR,
                        "stream data above MAX_STREAM_DATA",
                    ));
                }
                Err(AssemblerError::Mismatch) => {
                    return Err(TransportError::protocol(
                        "stream data changed on retransmission",
                    ));
                }
            }
            added_chunks = r.charged().saturating_sub(before);
        }
        let readable = r.asm.has_ready() || r.final_size == Some(r.asm.read_offset());
        let notify = readable && !r.notified && r.reset.is_none() && r.stopped.is_none();
        r.notified |= notify;
        self.recv_used += grow;
        self.recv_consumed += dropped;
        self.recv_chunks += added_chunks;
        if self.recv_chunks > chunk_budget {
            return Err(TransportError::protocol(
                "stream data too fragmented to buffer",
            ));
        }
        if notify {
            self.events.push_back(StreamEvent::Readable(id));
        }
        self.finish_recv_if_stopped(id);
        self.update_conn_credit(false);
        Ok(())
    }

    pub(crate) fn on_reset(
        &mut self,
        id: StreamId,
        code: u64,
        final_size: u64,
    ) -> Result<(), TransportError> {
        let room = self.recv_max.saturating_sub(self.recv_used);
        let Some(r) = self.recv_for_frame(id)? else {
            return Ok(());
        };
        if r.final_size.is_some_and(|f| f != final_size) || final_size < r.highest {
            return Err(err(
                TransportErrorCode::FINAL_SIZE_ERROR,
                "RESET_STREAM changes the final size",
            ));
        }
        if final_size > r.max {
            return Err(err(
                TransportErrorCode::FLOW_CONTROL_ERROR,
                "final size above MAX_STREAM_DATA",
            ));
        }
        let grow = final_size - r.highest;
        if grow > room {
            return Err(err(
                TransportErrorCode::FLOW_CONTROL_ERROR,
                "final size above MAX_DATA",
            ));
        }
        if r.reset.is_some() {
            return Ok(());
        }
        r.highest = final_size;
        r.final_size = Some(final_size);
        r.reset = Some(code);
        r.stop_pending = false;
        let notify = r.stopped.is_none() && !r.done;
        self.recv_used += grow;
        self.discard(id);
        if notify {
            self.events.push_back(StreamEvent::Readable(id));
        }
        self.finish_recv_if_stopped(id);
        Ok(())
    }

    pub(crate) fn on_stop_sending(
        &mut self,
        id: StreamId,
        code: u64,
    ) -> Result<(), TransportError> {
        let Some(s) = self
            .stream_for_frame(id, true)?
            .and_then(|s| s.send.as_mut())
        else {
            return Ok(());
        };
        if s.stopped.is_some() {
            return Ok(());
        }
        s.stopped = Some(code);
        if s.reset.is_none() && !s.done() {
            let key = (Reverse(s.priority), id);
            let freed = s.reset(code);
            self.sendable.remove(&key);
            self.control.insert(id);
            self.release(freed);
        }
        self.events.push_back(StreamEvent::Stopped { id, code });
        Ok(())
    }

    pub(crate) fn on_max_data(&mut self, max: u64) {
        if max <= self.send_max {
            return;
        }
        self.send_max = max;
        self.wake_blocked(true);
    }

    /// Bytes left the send buffers; wakes writers the window may have stopped.
    fn release(&mut self, freed: u64) {
        self.buffered = self.buffered.saturating_sub(freed);
        self.wake_blocked(true);
    }

    /// Wakes connection-blocked writers in turn while the credit now free
    /// covers what they wanted. Credit is not reserved, and a woken writer
    /// may never write (an async write that was cancelled), so after an
    /// outside event with nothing left unacknowledged, which means no ack
    /// will come to wake the rest, every waiting writer is woken. That
    /// happens at most once per drain of the send buffers.
    // Known limit: each drain of the send buffers with writers waiting wakes all of them, O(waiters) per round trip at worst (a peer dripping MAX_DATA); reserve woken writers' credit if that shows up in profiles.
    fn wake_blocked(&mut self, outside: bool) {
        let mut credit = self
            .send_max
            .saturating_sub(self.send_used)
            .min(self.send_window.saturating_sub(self.buffered));
        if credit == 0 {
            return;
        }
        if outside && self.buffered == 0 {
            for (_, _, id) in std::mem::take(&mut self.conn_blocked) {
                self.wake_one(id);
            }
            return;
        }
        while credit > 0 {
            let Some(&(_, _, id)) = self.conn_blocked.first() else {
                break;
            };
            let Some(t) = self.send_mut(id).filter(|t| t.conn_waiting) else {
                self.conn_blocked.pop_first();
                continue;
            };
            // Strict order: an all-or-nothing writer that does not fit yet holds
            // its place, so oversized writers can neither be walked past on every
            // pass nor wake each other in a loop.
            if t.blocked && t.want_whole && t.want > credit {
                self.held = Some(id);
                break;
            }
            let want = t.want.max(1);
            self.conn_blocked.pop_first();
            if self.wake_one(id) {
                credit = credit.saturating_sub(want);
            }
        }
    }

    /// The writer holding the queue head and its priority, if it still waits for an
    /// all-or-nothing write. Only while something is unacknowledged, so an ack is always
    /// coming to run the queue on.
    fn holder(&self) -> Option<(StreamId, i32)> {
        let h = self.held.filter(|_| self.buffered > 0)?;
        let t = self.map.get(&h)?.send.as_ref()?;
        (t.blocked && t.want_whole && t.conn_waiting && !t.fin).then_some((h, t.priority))
    }

    /// Takes `id` off the connection queue; true if that woke a blocked writer.
    fn wake_one(&mut self, id: StreamId) -> bool {
        if self.held == Some(id) {
            self.held = None;
        }
        let Some(t) = self.send_mut(id).filter(|t| t.conn_waiting) else {
            return false;
        };
        t.conn_waiting = false;
        // Woken meanwhile by its own MAX_STREAM_DATA: it takes no share.
        if !t.blocked {
            return false;
        }
        t.blocked = false;
        t.woken = true;
        self.events.push_back(StreamEvent::Writable(id));
        true
    }

    pub(crate) fn on_max_stream_data(
        &mut self,
        id: StreamId,
        max: u64,
    ) -> Result<(), TransportError> {
        let Some(s) = self
            .stream_for_frame(id, true)?
            .and_then(|s| s.send.as_mut())
        else {
            return Ok(());
        };
        if max > s.max {
            s.max = max;
            if s.blocked {
                s.blocked = false;
                self.events.push_back(StreamEvent::Writable(id));
            }
        }
        Ok(())
    }

    pub(crate) fn on_max_streams(&mut self, dir: Dir, max: u64) {
        if max > self.max_local[dir] {
            self.max_local[dir] = max;
            self.report_available(dir);
        }
    }

    fn report_available(&mut self, dir: Dir) {
        if !self.available_event[dir] {
            self.available_event[dir] = true;
            self.events.push_back(StreamEvent::Available(dir));
        }
    }

    /// RFC 9001 §4.6.2: after a 0-RTT rejection every stream we opened is
    /// gone, and stream IDs start again from zero.
    pub(crate) fn zero_rtt_rejected(&mut self) {
        let side = self.side;
        let freed: usize = self
            .map
            .iter()
            .filter(|(id, _)| id.initiator() == side)
            .filter_map(|(_, s)| s.recv.as_ref())
            .map(Recv::charged)
            .sum();
        self.recv_chunks = self.recv_chunks.saturating_sub(freed);
        let unsent: u64 = self
            .map
            .iter()
            .filter(|(id, _)| id.initiator() == side)
            .filter_map(|(_, s)| s.send.as_ref())
            .flat_map(|t| t.buf.segs.iter().map(|(_, b)| b.len() as u64))
            .sum();
        self.map.retain(|id, _| id.initiator() != side);
        self.conn_blocked
            .retain(|(_, _, id)| id.initiator() != side);
        self.held = None;
        self.next_local = PerDir::default();
        self.send_used = 0;
        self.release(unsent);
        self.max_stream_data_pending
            .retain(|id| id.initiator() != side);
        self.sendable.retain(|(_, id)| id.initiator() != side);
        self.control.retain(|id| id.initiator() != side);
        self.cursor = None;
        self.data_blocked = None;
        self.data_blocked_sent = None;
        self.streams_blocked = PerDir::default();
        self.streams_blocked_sent = PerDir::default();
        self.events.retain(|e| match e {
            StreamEvent::Readable(id) | StreamEvent::Writable(id) | StreamEvent::Finished(id) => {
                id.initiator() != side
            }
            StreamEvent::Stopped { id, .. } => id.initiator() != side,
            StreamEvent::Opened(_) | StreamEvent::Available(_) => true,
        });
    }

    /// STREAM_DATA_BLOCKED carries no state we act on, but the stream must be valid.
    pub(crate) fn on_stream_data_blocked(&mut self, id: StreamId) -> Result<(), TransportError> {
        self.stream_for_frame(id, false).map(|_| ())
    }

    // ---- packets ----

    pub(crate) fn wants_send(&self) -> bool {
        self.max_data_pending
            || self.data_blocked.is_some()
            || DIRS
                .iter()
                .any(|&d| self.max_streams_pending[d] || self.streams_blocked[d].is_some())
            || !self.max_stream_data_pending.is_empty()
            || !self.sendable.is_empty()
            || !self.control.is_empty()
    }

    /// Writes pending frames into `buf` without passing `end`. A window that
    /// the peer used up within two round trips is doubled, up to its limit.
    /// With `queued` (a standing queue on the path) no window grows, and stream
    /// windows halve back toward their initial size: the path is full, so more
    /// credit would only lengthen the queue.
    pub(crate) fn write_frames(
        &mut self,
        buf: &mut Vec<u8>,
        end: usize,
        sent: &mut SentFrames,
        now: Instant,
        rtt: Duration,
        queued: bool,
    ) {
        let fast = |last: Option<Instant>| {
            last.is_some_and(|t| now.saturating_duration_since(t) < rtt * 2)
        };
        let put = |buf: &mut Vec<u8>, f: Frame<'_>| f.encode_within(buf, end);
        if self.max_data_pending {
            // The connection window never shrinks: `chunk_budget` scales with it, and the peer may
            // still hold credit granted under the larger one.
            if std::mem::take(&mut self.max_data_tune) && !queued && fast(self.last_max_data) {
                self.recv_window = (self.recv_window * 2).min(self.recv_window_limit);
                self.recv_max = self
                    .recv_max
                    .max((self.recv_consumed + self.recv_window).min(VARINT_MAX));
            }
            if put(buf, Frame::MaxData(self.recv_max)) {
                self.max_data_pending = false;
                self.last_max_data = Some(now);
                sent.max_data = true;
            }
        }
        if let Some(limit) = self.data_blocked.filter(|&l| l == self.send_max) {
            if put(buf, Frame::DataBlocked(limit)) {
                self.data_blocked = None;
                sent.data_blocked = Some(limit);
            }
        } else {
            self.data_blocked = None;
        }
        for dir in DIRS {
            let max = self.max_remote[dir];
            if self.max_streams_pending[dir] && put(buf, Frame::MaxStreams { dir, max }) {
                self.max_streams_pending[dir] = false;
                self.announced_remote[dir] = max;
                sent.max_streams[dir] = true;
            }
            let ours = self.max_local[dir];
            match self.streams_blocked[dir] {
                Some(limit) if limit == ours => {
                    if put(buf, Frame::StreamsBlocked { dir, limit }) {
                        self.streams_blocked[dir] = None;
                        sent.streams_blocked[dir] = Some(limit);
                    }
                }
                _ => self.streams_blocked[dir] = None,
            }
        }
        while let Some(&id) = self.max_stream_data_pending.first() {
            let (window_floor, window_limit) = (self.stream_window, self.stream_window_limit);
            let max = self
                .map
                .get_mut(&id)
                .and_then(|s| s.recv.as_mut())
                .map(|r| {
                    if std::mem::take(&mut r.tune) {
                        if queued {
                            r.window = (r.window / 2).max(window_floor);
                        } else if fast(r.last_update) {
                            r.window = (r.window * 2).min(window_limit);
                            r.max = r.max.max((r.consumed + r.window).min(VARINT_MAX));
                        }
                    }
                    r.last_update = Some(now);
                    r.max
                });
            if let Some(max) = max {
                if !put(
                    buf,
                    Frame::MaxStreamData {
                        stream_id: id.0,
                        max,
                    },
                ) {
                    break;
                }
                sent.max_stream_data.push(id);
            }
            self.max_stream_data_pending.remove(&id);
        }
        let mut next = self.control.first().copied();
        // Stop at the first frame that does not fit, so a full packet ends the scan.
        let mut full = false;
        while let Some(id) = next.filter(|_| !full) {
            next = self
                .control
                .range((Bound::Excluded(id), Bound::Unbounded))
                .next()
                .copied();
            let Some(s) = self.map.get_mut(&id) else {
                self.control.remove(&id);
                continue;
            };
            if let Some(r) = s.recv.as_mut().filter(|r| r.stop_pending) {
                let error_code = r.stopped.unwrap_or(0);
                if put(
                    buf,
                    Frame::StopSending {
                        stream_id: id.0,
                        error_code,
                    },
                ) {
                    r.stop_pending = false;
                    sent.stops.push(id);
                } else {
                    full = true;
                }
            }
            if let Some(t) = s.send.as_mut() {
                match t.blocked_pending {
                    Some(limit) if limit == t.max && t.reset.is_none() => {
                        let frame = Frame::StreamDataBlocked {
                            stream_id: id.0,
                            limit,
                        };
                        if put(buf, frame) {
                            t.blocked_pending = None;
                            sent.stream_data_blocked.push((id, limit));
                        } else {
                            full = true;
                        }
                    }
                    _ => t.blocked_pending = None,
                }
            }
            if let Some(t) = s.send.as_mut().filter(|t| t.reset_pending) {
                let frame = Frame::ResetStream {
                    stream_id: id.0,
                    error_code: t.reset.unwrap_or(0),
                    final_size: t.offset(),
                };
                if put(buf, frame) {
                    t.reset_pending = false;
                    sent.resets.push(id);
                } else {
                    full = true;
                }
            }
            let stop = s.recv.as_ref().is_some_and(|r| r.stop_pending);
            if !stop && !s.send.as_ref().is_some_and(Send::has_control) {
                self.control.remove(&id);
            }
        }
        if !self.sendable.is_empty() {
            self.last_data = Some(now);
        }
        self.write_stream_data(buf, end, sent);
    }

    /// Fills the rest of the packet with STREAM frames: highest priority first, and round-robin
    /// within a priority from the stream after the last one served.
    fn write_stream_data(&mut self, buf: &mut Vec<u8>, end: usize, sent: &mut SentFrames) {
        let mut next = self.next_sendable(self.cursor);
        while let Some(key) = next {
            let id = key.1;
            let send = self.map.get_mut(&id).and_then(|s| s.send.as_mut());
            // A visited stream is drained and dequeued unless the packet fills first.
            if let Some(t) = send.filter(|t| t.reset.is_none()) {
                while let Some(offset) = t.pending.min().or(t.fin_pending.then(|| t.offset())) {
                    let room = end.saturating_sub(buf.len());
                    // type + stream ID + offset + length; the length is at most the room
                    let overhead =
                        1 + varint_size(id.0) + varint_size(offset) + varint_size(room as u64);
                    if room <= overhead {
                        return;
                    }
                    let (range, data) = match t.pending.take_front((room - overhead) as u64) {
                        Some(r) => {
                            let data = t.buf.get(r.start, (r.end - r.start) as usize);
                            let cut = r.start + data.len() as u64;
                            // A frame carries one slice, so a segment boundary splits it.
                            if !data.is_empty() && cut < r.end {
                                t.pending.insert(cut..r.end);
                                (r.start..cut, data)
                            } else {
                                (r, data)
                            }
                        }
                        None => (offset..offset, &[][..]),
                    };
                    let fin = t.fin && range.end == t.offset();
                    if fin {
                        t.fin_pending = false;
                    }
                    Frame::Stream {
                        stream_id: id.0,
                        offset: range.start,
                        data,
                        fin,
                    }
                    .encode(buf);
                    sent.data.push((id, range, fin));
                    self.cursor = Some(key);
                }
            }
            self.sendable.remove(&key);
            next = self.next_sendable(Some(key));
        }
    }

    /// The stream after `after` in the highest priority with data, wrapping around within it.
    fn next_sendable(&self, after: Option<SendKey>) -> Option<SendKey> {
        let first = *self.sendable.first()?;
        after
            .filter(|a| a.0 == first.0)
            .and_then(|a| {
                self.sendable
                    .range((Bound::Excluded(a), Bound::Unbounded))
                    .next()
                    .filter(|k| k.0 == first.0)
                    .copied()
            })
            .or(Some(first))
    }

    pub(crate) fn on_acked(&mut self, sent: &mut SentFrames) {
        let mut freed = 0;
        for (id, range, fin) in sent.data.drain() {
            let Some(t) = self.map.get_mut(&id).and_then(|s| s.send.as_mut()) else {
                continue;
            };
            let was_done = t.done();
            t.acked.insert(range.clone());
            t.pending.remove(range);
            t.fin_acked |= fin;
            let prefix = t
                .acked
                .iter()
                .next()
                .filter(|r| r.start == 0)
                .map_or(0, |r| r.end);
            if prefix > t.base {
                freed += t.buf.free_below(prefix, &mut self.seg_pool);
                t.base = prefix;
            }
            let (idle, done) = (!t.has_data(), t.done());
            let finished = done && !was_done && t.reset.is_none();
            let key = (Reverse(t.priority), id);
            // A spurious loss may have requeued what this ack just covered.
            if idle {
                self.sendable.remove(&key);
            }
            if finished {
                self.events.push_back(StreamEvent::Finished(id));
            }
            if done {
                self.maybe_remove(id);
            }
        }
        for id in sent.resets.drain(..) {
            if let Some(t) = self.send_mut(id) {
                t.reset_acked = true;
            }
            self.maybe_remove(id);
        }
        if freed > 0 {
            self.release(freed);
        }
    }

    /// Frees the pooled segments of a connection that has sent no stream data for a while.
    pub(crate) fn trim_idle(&mut self, now: Instant) {
        if self.seg_pool.is_empty() {
            return;
        }
        let idle = self
            .last_data
            .is_none_or(|t| now.saturating_duration_since(t) >= SEG_POOL_IDLE_AFTER);
        if idle {
            self.seg_pool = Vec::new();
        }
    }

    #[cfg(test)]
    pub(crate) fn pooled_segments(&self) -> usize {
        self.seg_pool.len()
    }

    pub(crate) fn on_lost(&mut self, sent: &mut SentFrames) {
        self.max_data_pending |= sent.max_data;
        if sent.data_blocked.is_some_and(|l| l == self.send_max) {
            self.data_blocked = sent.data_blocked;
        }
        for dir in DIRS {
            self.max_streams_pending[dir] |= sent.max_streams[dir];
            if sent.streams_blocked[dir].is_some_and(|l| l == self.max_local[dir]) {
                self.streams_blocked[dir] = sent.streams_blocked[dir];
            }
        }
        for (id, limit) in sent.stream_data_blocked.drain(..) {
            if let Some(t) = self.send_mut(id).filter(|t| t.max == limit) {
                t.blocked_pending = Some(limit);
                self.control.insert(id);
            }
        }
        for id in sent.max_stream_data.drain(..) {
            if self
                .recv_mut(id)
                .is_some_and(|r| r.final_size.is_none() && r.stopped.is_none())
            {
                self.max_stream_data_pending.insert(id);
            }
        }
        for id in sent.stops.drain(..) {
            if let Some(r) = self.recv_mut(id) {
                r.stop_pending = r.stopped.is_some() && r.reset.is_none() && !r.done;
                if r.stop_pending {
                    self.control.insert(id);
                }
            }
        }
        for id in sent.resets.drain(..) {
            if let Some(t) = self.send_mut(id) {
                t.reset_pending = true;
                self.control.insert(id);
            }
        }
        for (id, range, fin) in sent.data.drain() {
            let Some(t) = self.send_mut(id) else { continue };
            if t.reset.is_some() {
                continue;
            }
            t.pending.insert(range.start.max(t.base)..range.end);
            for a in t.acked.overlapping(range.clone()) {
                t.pending.remove(a.clone());
            }
            if fin && !t.fin_acked {
                t.fin_pending = true;
            }
            if t.has_data() {
                let key = (Reverse(t.priority), id);
                self.sendable.insert(key);
            }
        }
    }

    // ---- internals ----

    fn new_stream(&self, id: StreamId) -> Stream {
        let local = id.initiator() == self.side;
        let credit = match (local, id.dir()) {
            (true, Dir::Bidi) => self.peer_bidi_remote,
            (false, Dir::Bidi) => self.peer_bidi_local,
            (_, Dir::Uni) => self.peer_uni,
        };
        let send = (id.dir() == Dir::Bidi || local).then(|| Send {
            max: credit,
            ..Send::default()
        });
        let recv = (id.dir() == Dir::Bidi || !local).then(|| Recv {
            asm: Assembler::new(),
            max: self.stream_window,
            window: self.stream_window,
            last_update: None,
            tune: false,
            highest: 0,
            final_size: None,
            reset: None,
            stopped: None,
            stop_pending: false,
            consumed: 0,
            notified: false,
            done: false,
        });
        Stream { send, recv }
    }

    fn send_mut(&mut self, id: StreamId) -> Option<&mut Send> {
        self.map.get_mut(&id).and_then(|s| s.send.as_mut())
    }

    fn recv_mut(&mut self, id: StreamId) -> Option<&mut Recv> {
        self.map.get_mut(&id).and_then(|s| s.recv.as_mut())
    }

    fn recv_for_frame(&mut self, id: StreamId) -> Result<Option<&mut Recv>, TransportError> {
        Ok(self
            .stream_for_frame(id, false)?
            .and_then(|s| s.recv.as_mut()))
    }

    /// Checks a stream ID from the peer and opens peer streams up to it
    /// (RFC 9000 §3.2). `None` means the stream is already closed.
    fn stream_for_frame(
        &mut self,
        id: StreamId,
        send_side: bool,
    ) -> Result<Option<&mut Stream>, TransportError> {
        let local = id.initiator() == self.side;
        let dir = id.dir();
        let has_side = dir == Dir::Bidi || local == send_side;
        if !has_side {
            return Err(err(
                TransportErrorCode::STREAM_STATE_ERROR,
                "frame for the wrong stream direction",
            ));
        }
        if local {
            if id.index() >= self.next_local[dir] {
                return Err(err(
                    TransportErrorCode::STREAM_STATE_ERROR,
                    "frame for a stream we never opened",
                ));
            }
        } else {
            // The limit we sent, not the one we hold: MAX_STREAMS lags the closed streams.
            if id.index() >= self.announced_remote[dir] {
                return Err(err(
                    TransportErrorCode::STREAM_LIMIT_ERROR,
                    "stream above advertised limit",
                ));
            }
            if id.index() >= self.next_remote[dir] {
                let peer = id.initiator();
                while self.next_remote[dir] <= id.index() {
                    let new = StreamId::new(peer, dir, self.next_remote[dir]);
                    let stream = self.new_stream(new);
                    self.map.insert(new, stream);
                    self.accept[dir].push_back(new);
                    self.next_remote[dir] += 1;
                }
                self.events.push_back(StreamEvent::Opened(dir));
            }
        }
        Ok(self.map.get_mut(&id))
    }

    /// Drops buffered data of a stopped or reset stream and returns its credit.
    fn discard(&mut self, id: StreamId) {
        let Some(r) = self.recv_mut(id) else { return };
        let chunks = r.charged();
        r.asm = Assembler::new();
        let released = r.highest.saturating_sub(r.consumed);
        r.consumed = r.highest;
        self.recv_consumed += released;
        self.recv_chunks = self.recv_chunks.saturating_sub(chunks);
        self.max_stream_data_pending.remove(&id);
        self.update_conn_credit(false);
    }

    /// A stopped stream is finished once its final size is known. Also queues
    /// the STOP_SENDING that [`Self::stop`] asked for.
    fn finish_recv_if_stopped(&mut self, id: StreamId) {
        if let Some(r) = self.recv_mut(id) {
            if r.stopped.is_some() && r.final_size.is_some() {
                r.done = true;
            }
            if r.stop_pending {
                self.control.insert(id);
            }
        }
        self.maybe_remove(id);
    }

    /// Called after the application read from `id`. Only these updates may
    /// grow a window: credit returned by a reset or a stop, or a resend after
    /// loss, says nothing about how fast the application reads.
    fn update_credit(&mut self, id: StreamId) {
        if let Some(r) = self.recv_mut(id) {
            if r.final_size.is_none() && r.max - r.consumed < r.window / 2 {
                r.max = (r.consumed + r.window).min(VARINT_MAX);
                r.tune = true;
                self.max_stream_data_pending.insert(id);
            }
        }
        self.update_conn_credit(true);
    }

    /// One per 64 window bytes: at ~80 B of heap each, overhead stays near the window, and honest
    /// peers use about one per hole in flight plus one per 64 KiB a stream leaves unread.
    fn chunk_budget(&self) -> usize {
        (self.recv_window / 64).max(256) as usize
    }

    fn update_conn_credit(&mut self, read: bool) {
        if self.recv_max.saturating_sub(self.recv_consumed) < self.recv_window / 2 {
            self.recv_max = (self.recv_consumed + self.recv_window).min(VARINT_MAX);
            self.max_data_pending = true;
            self.max_data_tune |= read;
        }
    }

    fn maybe_remove(&mut self, id: StreamId) {
        let Some(s) = self.map.get(&id) else { return };
        let send_done = s.send.as_ref().is_none_or(Send::done);
        let recv_done = s.recv.as_ref().is_none_or(|r| r.done);
        if !(send_done && recv_done) {
            return;
        }
        let priority = s.send.as_ref().map_or(0, |t| t.priority);
        if let Some(t) = s.send.as_ref().filter(|t| t.conn_waiting) {
            self.conn_blocked
                .remove(&(Reverse(t.priority), t.wait_seq, id));
        }
        self.map.remove(&id);
        if self.map.is_empty() {
            self.seg_pool = Vec::new();
        }
        self.max_stream_data_pending.remove(&id);
        self.sendable.remove(&(Reverse(priority), id));
        self.control.remove(&id);
        if id.initiator() != self.side {
            let dir = id.dir();
            self.closed_remote[dir] += 1;
            self.max_remote[dir] = self.initial_remote[dir] + self.closed_remote[dir];
            // A frame per closed stream is a packet per request, and the peer acks each one. Wait
            // until an eighth of the window has closed since the last frame.
            if self.max_remote[dir] - self.announced_remote[dir] > self.initial_remote[dir] / 8 {
                self.max_streams_pending[dir] = true;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn stream_id_bits() {
        let id = StreamId::new(Side::Server, Dir::Uni, 5);
        assert_eq!(id.0, 23);
        assert_eq!(
            (id.initiator(), id.dir(), id.index()),
            (Side::Server, Dir::Uni, 5)
        );
        assert_eq!(StreamId::new(Side::Client, Dir::Bidi, 0).0, 0);
    }

    fn config() -> TransportConfig {
        TransportConfig {
            max_data: 100,
            max_stream_data: 40,
            max_streams_bidi: 2,
            max_streams_uni: 2,
            stream_window_limit: 160,
            connection_window_limit: 400,
            ..TransportConfig::default()
        }
    }

    fn pair() -> (Streams, Streams) {
        let cfg = config();
        let p = cfg.params();
        let mut c = Streams::new(Side::Client, &cfg);
        let mut s = Streams::new(Side::Server, &cfg);
        c.set_peer_params(&p);
        s.set_peer_params(&p);
        (c, s)
    }

    /// Moves every pending frame from `a` to `b`, acks it back, and returns
    /// the frame types. Windows never grow, because the round trip is zero.
    fn deliver(a: &mut Streams, b: &mut Streams) -> Vec<u64> {
        deliver_at(a, b, Instant::now(), Duration::ZERO)
    }

    fn deliver_at(a: &mut Streams, b: &mut Streams, now: Instant, rtt: Duration) -> Vec<u64> {
        deliver_queued(a, b, now, rtt, false)
    }

    fn deliver_queued(
        a: &mut Streams,
        b: &mut Streams,
        now: Instant,
        rtt: Duration,
        queued: bool,
    ) -> Vec<u64> {
        let mut buf = Vec::new();
        let mut sent = SentFrames::default();
        a.write_frames(&mut buf, 1200, &mut sent, now, rtt, queued);
        let seen = receive(b, &buf);
        a.on_acked(&mut sent);
        seen
    }

    /// One packet of at most `end` bytes from `a`, not yet acked or lost.
    fn transmit(a: &mut Streams, end: usize) -> (Vec<u8>, SentFrames) {
        let mut buf = Vec::new();
        let mut sent = SentFrames::default();
        a.write_frames(
            &mut buf,
            end,
            &mut sent,
            Instant::now(),
            Duration::ZERO,
            false,
        );
        (buf, sent)
    }

    /// Feeds the frames in `buf` to `b` and returns their types.
    fn receive(b: &mut Streams, buf: &[u8]) -> Vec<u64> {
        let mut seen = Vec::new();
        let mut frames = crate::frame::FrameIter::new(buf);
        while let Some(f) = frames.next() {
            seen.push(frames.last_type());
            match f.unwrap() {
                Frame::Stream {
                    stream_id,
                    offset,
                    data,
                    fin,
                } => {
                    b.on_stream(StreamId(stream_id), offset, data, fin).unwrap();
                }
                Frame::MaxData(m) => b.on_max_data(m),
                Frame::MaxStreamData { stream_id, max } => {
                    b.on_max_stream_data(StreamId(stream_id), max).unwrap()
                }
                Frame::MaxStreams { dir, max } => b.on_max_streams(dir, max),
                Frame::ResetStream {
                    stream_id,
                    error_code,
                    final_size,
                } => {
                    b.on_reset(StreamId(stream_id), error_code, final_size)
                        .unwrap();
                }
                Frame::StopSending {
                    stream_id,
                    error_code,
                } => {
                    b.on_stop_sending(StreamId(stream_id), error_code).unwrap();
                }
                _ => {}
            }
        }
        seen
    }

    /// Everything readable on `id` so far.
    fn read_all(s: &mut Streams, id: StreamId) -> Vec<u8> {
        std::iter::from_fn(|| s.read(id).ok().flatten())
            .flatten()
            .collect()
    }

    fn wide() -> TransportConfig {
        TransportConfig {
            max_data: 1000,
            max_stream_data: 1000,
            ..config()
        }
    }

    fn wide_pair() -> (Streams, Streams) {
        let cfg = wide();
        let mut c = Streams::new(Side::Client, &cfg);
        let mut s = Streams::new(Side::Server, &cfg);
        c.set_peer_params(&cfg.params());
        s.set_peer_params(&cfg.params());
        (c, s)
    }

    /// Which stream each packet of at most `end` bytes carries, until nothing is left.
    fn send_order(c: &mut Streams, end: usize) -> Vec<StreamId> {
        let mut order = Vec::new();
        loop {
            let (_, sent) = transmit(c, end);
            if sent.data.is_empty() {
                return order;
            }
            order.extend(sent.data.iter().map(|d| d.0));
        }
    }

    #[test]
    fn higher_priority_streams_send_first() {
        let (mut c, _) = wide_pair();
        let (a, b, h) = (
            c.open(Dir::Uni).unwrap(),
            c.open(Dir::Uni).unwrap(),
            c.open(Dir::Bidi).unwrap(),
        );
        for id in [a, b, h] {
            c.write(id, &[1; 90]).unwrap();
        }
        c.set_priority(h, 5).unwrap();
        // Each 40-byte packet carries one frame of at most 36 bytes.
        let order = send_order(&mut c, 40);
        let k = order.iter().take_while(|&&id| id == h).count();
        assert!(k >= 3 && !order[k..].contains(&h), "{order:?}");
        // Equal priorities still alternate.
        assert_eq!(&order[k..k + 6], [a, b, a, b, a, b]);

        // A queued stream moves ahead when its priority rises, and back when it falls.
        for id in [a, b] {
            c.write(id, &[2; 60]).unwrap();
        }
        c.set_priority(b, 1).unwrap();
        let order = send_order(&mut c, 40);
        let k = order.iter().take_while(|&&id| id == b).count();
        assert!(k >= 2 && order[k..].iter().all(|&id| id == a), "{order:?}");
        c.set_priority(b, -1).unwrap();
        c.write(a, &[3; 10]).unwrap();
        c.write(b, &[3; 10]).unwrap();
        assert_eq!(send_order(&mut c, 1200), [a, b]);
        assert_eq!(
            c.set_priority(StreamId(1000), 1),
            Err(WriteError::ClosedStream)
        );
    }

    #[test]
    fn finished_comes_once_when_the_end_is_acked() {
        let (mut c, mut s) = wide_pair();
        let a = c.open(Dir::Uni).unwrap();
        c.write(a, &[1; 300]).unwrap();
        c.finish(a).unwrap();
        let (buf, mut first) = transmit(&mut c, 200);
        receive(&mut s, &buf);
        let (buf, mut rest) = transmit(&mut c, 1200);
        receive(&mut s, &buf);
        let events = |c: &mut Streams| std::iter::from_fn(|| c.poll_event()).collect::<Vec<_>>();
        c.on_acked(&mut rest);
        assert_eq!(events(&mut c), []);
        c.on_acked(&mut first);
        assert_eq!(events(&mut c), [StreamEvent::Finished(a)]);
        // A reset stream never reports Finished.
        let b = c.open(Dir::Uni).unwrap();
        c.write(b, &[2; 10]).unwrap();
        c.finish(b).unwrap();
        let (_, mut sent) = transmit(&mut c, 1200);
        c.reset(b, 7).unwrap();
        let (_, mut reset) = transmit(&mut c, 1200);
        c.on_acked(&mut sent);
        c.on_acked(&mut reset);
        assert_eq!(events(&mut c), []);
    }

    #[test]
    fn a_jumbo_packet_stays_within_its_end() {
        let cfg = TransportConfig {
            max_data: 100_000,
            max_stream_data: 100_000,
            stream_window_limit: 100_000,
            connection_window_limit: 100_000,
            send_window: 100_000,
            ..config()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        c.set_peer_params(&cfg.params());
        let a = c.open(Dir::Uni).unwrap();
        assert_eq!(c.write(a, &[7; 30_000]), Ok(30_000));
        // Above 16383 bytes the length varint takes 4 bytes, not 2.
        let (buf, _) = transmit(&mut c, 20_000);
        assert!(buf.len() <= 20_000 && buf.len() > 19_000, "{}", buf.len());
    }

    #[test]
    fn the_local_send_window_caps_buffered_bytes() {
        let cfg = TransportConfig {
            send_window: 50,
            ..wide()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        let mut s = Streams::new(Side::Server, &cfg);
        c.set_peer_params(&cfg.params());
        s.set_peer_params(&cfg.params());
        let a = c.open(Dir::Uni).unwrap();
        // The peer grants 1000 bytes, the local window only 50.
        assert_eq!(c.write(a, &[1; 80]), Ok(50));
        assert_eq!(c.write(a, &[1; 30]), Err(WriteError::Blocked));
        let types = deliver(&mut c, &mut s);
        assert!(
            !types.contains(&0x14),
            "no DATA_BLOCKED for a local limit: {types:x?}"
        );
        let woken: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert_eq!(woken, [StreamEvent::Writable(a)]);
        assert_eq!(c.write(a, &[2; 80]), Ok(50));
        // A reset frees its buffer too.
        c.reset(a, 0).unwrap();
        let b = c.open(Dir::Uni).unwrap();
        assert_eq!(c.write(b, &[3; 80]), Ok(50));
    }

    #[test]
    fn freed_window_wakes_only_streams_the_window_stopped() {
        let cfg = TransportConfig {
            max_data: 1000,
            max_stream_data: 30,
            send_window: 50,
            ..config()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        let mut s = Streams::new(Side::Server, &cfg);
        c.set_peer_params(&cfg.params());
        s.set_peer_params(&cfg.params());
        let (a, b) = (c.open(Dir::Uni).unwrap(), c.open(Dir::Uni).unwrap());
        // `a` stops on its 30-byte stream credit, `b` on the window's last 20 bytes.
        assert_eq!(c.write(a, &[1; 40]), Ok(30));
        assert_eq!(c.write(b, &[2; 40]), Ok(20));
        c.events.clear();
        deliver(&mut c, &mut s);
        let woken: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert_eq!(woken, [StreamEvent::Writable(b)]);
    }

    #[test]
    fn freed_credit_wakes_as_many_writers_as_it_covers() {
        let cfg = TransportConfig {
            max_data: 10_000,
            max_stream_data: 1000,
            max_streams_uni: 100,
            send_window: 100,
            ..config()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        let mut s = Streams::new(Side::Server, &cfg);
        c.set_peer_params(&cfg.params());
        s.set_peer_params(&cfg.params());
        let ids: Vec<_> = (0..100).map(|_| c.open(Dir::Uni).unwrap()).collect();
        for &id in &ids {
            let _ = c.write(id, &[1; 10]);
        }
        // Ten writes filled the window; ninety wait, ten bytes each. Ack a
        // packet that carries part of the window, with the rest still in flight.
        c.events.clear();
        let (_, mut first) = transmit(&mut c, 60);
        let _rest = transmit(&mut c, 1200);
        c.on_acked(&mut first);
        let freed = 100 - c.buffered;
        assert!(freed > 0 && c.buffered > 0, "freed {freed}");
        let woken: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert_eq!(woken.len() as u64, freed.div_ceil(10), "{woken:?}");
        assert_eq!(woken.first(), Some(&StreamEvent::Writable(ids[10])));
        // Credit is not reserved: a woken writer that finishes instead of writing passes it on.
        c.finish(ids[10]).unwrap();
        let next: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert_eq!(next.len(), woken.len());
    }

    #[test]
    fn the_real_zero_rtt_parameters_wake_writers() {
        let cfg = wide();
        let mut c = Streams::new(Side::Client, &cfg);
        let remembered = TransportConfig {
            max_data: 50,
            max_stream_data: 30,
            ..cfg.clone()
        };
        c.set_peer_params(&remembered.params());
        let (a, b) = (c.open(Dir::Uni).unwrap(), c.open(Dir::Uni).unwrap());
        // `a` stops on its stream credit, `b` on the connection's.
        assert_eq!(c.write(a, &[1; 40]), Ok(30));
        assert_eq!(c.write(b, &[2; 40]), Ok(20));
        c.events.clear();
        c.set_peer_params(&cfg.params());
        let woken: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert_eq!(woken, [StreamEvent::Writable(a), StreamEvent::Writable(b)]);
    }

    /// Random sends, acks, losses, credit and resets. With every Writable acted on at once, no
    /// writer may stay blocked while both its stream and the connection have credit. Half the
    /// seeds ignore some wakes, like cancelled async writes; once everything is sent and acked
    /// the same must hold.
    #[test]
    fn blocked_writers_never_sit_on_free_credit() {
        for seed in 0..300u64 {
            let mut rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut next = |n: u64| {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng % n
            };
            let cfg = TransportConfig {
                max_data: 200,
                max_stream_data: 80,
                max_streams_uni: 8,
                send_window: 150,
                ..config()
            };
            let mut c = Streams::new(Side::Client, &cfg);
            c.set_peer_params(&cfg.params());
            let ids: Vec<_> = (0..8).map(|_| c.open(Dir::Uni).unwrap()).collect();
            let mut flight: Vec<SentFrames> = Vec::new();
            let lazy = seed % 2 == 1;
            for &id in &ids {
                let _ = c.write(id, &[0; 60]);
            }
            for step in 0..300 {
                match next(6) {
                    0 => flight.push(transmit(&mut c, 40 + next(300) as usize).1),
                    5 if next(2) == 0 => {
                        let _ = c.set_priority(ids[next(8) as usize], next(4) as i32);
                    }
                    1 if !flight.is_empty() => {
                        let mut f = flight.swap_remove(next(flight.len() as u64) as usize);
                        c.on_acked(&mut f);
                    }
                    2 if !flight.is_empty() => {
                        let mut f = flight.swap_remove(next(flight.len() as u64) as usize);
                        c.on_lost(&mut f);
                    }
                    3 => c.on_max_data(c.send_max + next(100)),
                    4 => {
                        let id = ids[next(8) as usize];
                        let max = c.send_mut(id).map_or(0, |t| t.max);
                        let _ = c.on_max_stream_data(id, max + next(100));
                    }
                    _ if next(10) == 0 => {
                        let _ = c.reset(ids[next(8) as usize], 0);
                    }
                    _ => {}
                }
                while let Some(e) = c.poll_event() {
                    if let StreamEvent::Writable(id) = e {
                        if !(lazy && next(4) == 0) {
                            let _ = c.write(id, &[0; 60]);
                        }
                    }
                }
                check_queue(&c);
                if lazy {
                    continue;
                }
                let conn = c
                    .send_max
                    .saturating_sub(c.send_used)
                    .min(c.send_window.saturating_sub(c.buffered));
                let held: u64 = c
                    .map
                    .values()
                    .filter_map(|st| st.send.as_ref())
                    .flat_map(|t| t.buf.segs.iter().map(|(_, b)| b.len() as u64))
                    .sum();
                assert_eq!(
                    c.buffered, held,
                    "seed {seed} step {step}: buffered drifted"
                );
                for &id in &ids {
                    let Some(t) = c.send_mut(id) else { continue };
                    let own = t.max.saturating_sub(t.offset());
                    assert!(
                        !(t.blocked && t.reset.is_none() && own > 0 && conn > 0),
                        "seed {seed} step {step}: {id:?} blocked with {own} stream and {conn} connection credit"
                    );
                }
            }
            if lazy {
                // Send and ack everything, acting on every wake from here on.
                for _ in 0..100 {
                    for mut f in flight.drain(..) {
                        c.on_acked(&mut f);
                    }
                    let mut any = false;
                    while let Some(e) = c.poll_event() {
                        if let StreamEvent::Writable(id) = e {
                            any = true;
                            let _ = c.write(id, &[0; 60]);
                        }
                    }
                    if c.buffered == 0 && !any {
                        break;
                    }
                    flight.push(transmit(&mut c, 1200).1);
                }
                let conn = c
                    .send_max
                    .saturating_sub(c.send_used)
                    .min(c.send_window.saturating_sub(c.buffered));
                for &id in &ids {
                    let Some(t) = c.send_mut(id) else { continue };
                    let own = t.max.saturating_sub(t.offset());
                    assert!(
                        !(t.blocked && own > 0 && conn > 0),
                        "lazy seed {seed}: {id:?} stranded with {own} stream and {conn} connection credit"
                    );
                }
            }
        }
    }

    #[test]
    fn a_woken_writer_that_never_writes_does_not_strand_the_rest() {
        let cfg = TransportConfig {
            send_window: 100,
            max_streams_uni: 8,
            ..wide()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        let mut s = Streams::new(Side::Server, &cfg);
        c.set_peer_params(&cfg.params());
        s.set_peer_params(&cfg.params());
        let [a, b, d] = [(); 3].map(|_| c.open(Dir::Uni).unwrap());
        assert_eq!(c.write(a, &[1; 100]), Ok(100));
        assert_eq!(c.write(b, &[2; 100]), Err(WriteError::Blocked));
        assert_eq!(c.write(d, &[3; 100]), Err(WriteError::Blocked));
        // Everything is acked and `b` ignores its wake: no later ack could wake `d`.
        deliver(&mut c, &mut s);
        let woken: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert_eq!(woken, [StreamEvent::Writable(b), StreamEvent::Writable(d)]);
    }

    #[test]
    fn whole_writes_that_do_not_fit_hold_their_place_without_looping() {
        let cfg = TransportConfig {
            send_window: 100,
            max_streams_uni: 16,
            ..wide()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        c.set_peer_params(&cfg.params());
        // Ten streams of ten bytes fill the window; acks free whole segments only.
        for _ in 0..10 {
            let id = c.open(Dir::Uni).unwrap();
            assert_eq!(c.write(id, &[1; 10]), Ok(10));
        }
        let [w, x] = [(); 2].map(|_| c.open(Dir::Uni).unwrap());
        assert_eq!(
            c.write_owned(w, vec![2; 90]).unwrap_err().0,
            WriteError::Blocked
        );
        assert_eq!(c.write(x, &[3; 10]), Err(WriteError::Blocked));
        let (_, mut first) = transmit(&mut c, 60);
        let (_, mut rest) = transmit(&mut c, 1200);
        c.on_acked(&mut first);
        // Too little for `w`'s 90 bytes: it keeps its turn, ahead of `x`.
        assert_eq!(c.poll_event(), None);
        c.on_acked(&mut rest);
        let woken: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert_eq!(woken, [StreamEvent::Writable(w), StreamEvent::Writable(x)]);

        // A whole write larger than the window is refused without queueing.
        let y = c.open(Dir::Uni).unwrap();
        assert!(c.write_owned(y, vec![4; 200]).is_err());
        assert!(c.conn_blocked.iter().all(|&(_, _, id)| id != y));
    }

    #[test]
    fn a_whole_writer_that_gives_up_releases_the_head() {
        let cfg = TransportConfig {
            send_window: 100,
            max_streams_uni: 8,
            ..wide()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        c.set_peer_params(&cfg.params());
        let [y, w, x] = [(); 3].map(|_| c.open(Dir::Uni).unwrap());
        assert_eq!(c.write(y, &[1; 30]), Ok(30));
        // 70 bytes free, not enough for `w`, which now holds the head.
        assert!(c.write_owned(w, vec![2; 95]).is_err());
        assert_eq!(c.held, Some(w));
        assert_eq!(c.write(x, &[3; 10]), Err(WriteError::Blocked));
        // `w` writes a little instead of its 95 bytes: the head is free again.
        assert_eq!(c.write(w, &[2; 10]), Ok(10));
        assert_eq!(c.write(x, &[3; 10]), Ok(10));
    }

    /// Ten streams of ten bytes fill a 100-byte window; resetting one frees ten bytes.
    fn full_window() -> (Streams, Vec<StreamId>) {
        let cfg = TransportConfig {
            send_window: 100,
            max_streams_uni: 32,
            ..wide()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        c.set_peer_params(&cfg.params());
        let fill = (0..10)
            .map(|_| {
                let id = c.open(Dir::Uni).unwrap();
                assert_eq!(c.write(id, &[1; 10]), Ok(10));
                id
            })
            .collect();
        (c, fill)
    }

    /// Every queue entry belongs to a live waiting stream under its current key, and back.
    fn check_queue(c: &Streams) {
        for &(Reverse(p), seq, id) in &c.conn_blocked {
            let t = c.map.get(&id).and_then(|s| s.send.as_ref()).unwrap();
            assert!(
                t.conn_waiting && t.priority == p && t.wait_seq == seq,
                "{id:?}"
            );
        }
        let waiting = c
            .map
            .values()
            .filter_map(|s| s.send.as_ref())
            .filter(|t| t.conn_waiting);
        assert_eq!(waiting.count(), c.conn_blocked.len());
    }

    /// Resets the fillers one at a time and returns who each one woke; woken writers take 10 bytes.
    fn wake_order(c: &mut Streams, fill: &[StreamId]) -> Vec<StreamId> {
        let mut woken = Vec::new();
        for &f in fill {
            c.reset(f, 0).unwrap();
            while let Some(e) = c.poll_event() {
                if let StreamEvent::Writable(id) = e {
                    assert_eq!(c.write(id, &[2; 10]), Ok(10));
                    woken.push(id);
                }
            }
            check_queue(c);
        }
        woken
    }

    #[test]
    fn freed_connection_credit_goes_to_the_highest_priority_first() {
        let (mut c, fill) = full_window();
        let [l1, l2, h1, h2] = [(); 4].map(|_| c.open(Dir::Uni).unwrap());
        for &id in &[l1, l2, h1, h2] {
            if id == h1 || id == h2 {
                c.set_priority(id, 10).unwrap();
            }
            assert_eq!(c.write(id, &[2; 10]), Err(WriteError::Blocked));
        }
        // Each reset frees one writer's worth: priority first, then the order they blocked.
        assert_eq!(wake_order(&mut c, &fill[..4]), [h1, h2, l1, l2]);
    }

    #[test]
    fn a_waiting_writer_moves_with_its_priority() {
        let (mut c, fill) = full_window();
        let [a, b, p] = [(); 3].map(|_| c.open(Dir::Uni).unwrap());
        assert_eq!(c.write(a, &[2; 10]), Err(WriteError::Blocked));
        assert_eq!(c.write(b, &[2; 10]), Err(WriteError::Blocked));
        c.set_priority(p, 5).unwrap();
        assert_eq!(c.write(p, &[2; 10]), Err(WriteError::Blocked));
        // `b` joins `p` at 5 and keeps having blocked before it.
        c.set_priority(b, 5).unwrap();
        assert_eq!(wake_order(&mut c, &fill[..3]), [b, p, a]);
    }

    #[test]
    fn a_removed_stream_leaves_no_queue_entry() {
        let cfg = TransportConfig {
            max_streams_uni: 8,
            ..wide()
        };
        // The peer's MAX_DATA stops `s` and nothing raises it, so no wake ever pops the entry.
        let peer = TransportConfig {
            max_data: 100,
            ..cfg.clone()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        c.set_peer_params(&peer.params());
        let [f, s] = [(); 2].map(|_| c.open(Dir::Uni).unwrap());
        assert_eq!(c.write(f, &[1; 100]), Ok(100));
        assert_eq!(c.write(s, &[2; 10]), Err(WriteError::Blocked));
        c.set_priority(s, 3).unwrap();
        c.reset(s, 0).unwrap();
        for _ in 0..4 {
            let (_, mut sent) = transmit(&mut c, 1200);
            c.on_acked(&mut sent);
        }
        assert!(!c.map.contains_key(&s));
        assert!(c.conn_blocked.is_empty());
        check_queue(&c);
    }

    #[test]
    fn lowering_the_holder_lets_an_earlier_writer_through() {
        let (mut c, fill) = full_window();
        for &f in &fill[..3] {
            c.reset(f, 0).unwrap();
        }
        let [x, w] = [(); 2].map(|_| c.open(Dir::Uni).unwrap());
        // 30 bytes free: `x` takes them and waits for 10 more.
        assert_eq!(c.write(x, &[2; 40]), Ok(30));
        c.set_priority(w, 5).unwrap();
        assert!(c.write_owned(w, vec![3; 95]).is_err());
        c.reset(fill[3], 0).unwrap();
        assert_eq!(c.held, Some(w));
        // Back at 0, `w` blocked after `x`, so `x` gets the 10 bytes.
        c.set_priority(w, 0).unwrap();
        assert_eq!(c.poll_event(), Some(StreamEvent::Writable(x)));
        assert_eq!(c.write(x, &[2; 10]), Ok(10));
        check_queue(&c);
    }

    #[test]
    fn a_writer_woken_ahead_of_a_holder_can_write() {
        let (mut c, fill) = full_window();
        let [x, w] = [(); 2].map(|_| c.open(Dir::Uni).unwrap());
        assert_eq!(c.write(x, &[2; 10]), Err(WriteError::Blocked));
        assert!(c.write_owned(w, vec![3; 95]).is_err());
        // 20 bytes free: enough for `x`, not for `w`, which holds what is left.
        c.reset(fill[0], 0).unwrap();
        c.reset(fill[1], 0).unwrap();
        assert_eq!(c.held, Some(w));
        assert_eq!(c.poll_event(), Some(StreamEvent::Writable(x)));
        assert_eq!(c.write(x, &[2; 10]), Ok(10));
        // The exemption covers that one write: the next waits behind the holder again.
        assert_eq!(c.write(x, &[2; 10]), Err(WriteError::Blocked));
        check_queue(&c);
    }

    #[test]
    fn a_held_writer_holds_back_only_its_priority_and_lower() {
        let (mut c, fill) = full_window();
        for &f in &fill[..7] {
            c.reset(f, 0).unwrap();
        }
        // 70 bytes free, not enough for `w`, which now holds the head.
        let [w, x, h] = [(); 3].map(|_| c.open(Dir::Uni).unwrap());
        assert!(c.write_owned(w, vec![2; 95]).is_err());
        assert_eq!(c.held, Some(w));
        assert_eq!(c.write(x, &[3; 10]), Err(WriteError::Blocked));
        // A higher priority goes past the holder.
        c.set_priority(h, 10).unwrap();
        assert_eq!(c.write(h, &[4; 10]), Ok(10));
        // So does a waiting writer raised above it, at once.
        while c.poll_event().is_some() {}
        c.set_priority(x, 10).unwrap();
        assert_eq!(c.poll_event(), Some(StreamEvent::Writable(x)));
        assert_eq!(c.write(x, &[3; 10]), Ok(10));
        assert_eq!(c.holder(), Some((w, 0)));
    }

    #[test]
    fn a_whole_write_short_on_peer_credit_never_holds_an_idle_connection() {
        let cfg = TransportConfig {
            send_window: 100,
            max_streams_uni: 8,
            ..wide()
        };
        let peer = TransportConfig {
            max_data: 50,
            ..cfg.clone()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        c.set_peer_params(&peer.params());
        let [w, x] = [(); 2].map(|_| c.open(Dir::Uni).unwrap());
        // Nothing is in flight, so no ack would ever release a hold.
        assert!(c.write_owned(w, vec![2; 60]).is_err());
        assert_eq!(c.write(x, &[3; 10]), Ok(10));
    }

    #[test]
    fn finishing_a_waiting_whole_writer_wakes_the_queue_behind_it() {
        let cfg = TransportConfig {
            send_window: 100,
            max_streams_uni: 8,
            ..wide()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        c.set_peer_params(&cfg.params());
        let [y, w, x] = [(); 3].map(|_| c.open(Dir::Uni).unwrap());
        assert_eq!(c.write(y, &[1; 30]), Ok(30));
        assert!(c.write_owned(w, vec![2; 95]).is_err());
        assert_eq!(c.write(x, &[3; 10]), Err(WriteError::Blocked));
        c.events.clear();
        // `w` gives up and ends its stream: `x` must be woken now, not after the buffers drain.
        c.finish(w).unwrap();
        let woken: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert_eq!(woken, [StreamEvent::Writable(x)]);
    }

    #[test]
    fn a_whole_writer_at_the_head_is_not_starved_by_steady_traffic() {
        let cfg = TransportConfig {
            send_window: 100,
            max_streams_uni: 8,
            ..wide()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        c.set_peer_params(&cfg.params());
        let [y, w, x] = [(); 3].map(|_| c.open(Dir::Uni).unwrap());
        // `y` keeps 20 bytes in flight; `w` wants 95 at once; `x` queues behind it.
        assert_eq!(c.write(y, &[1; 20]), Ok(20));
        let mut flight = vec![transmit(&mut c, 1200).1];
        assert!(c.write_owned(w, vec![2; 95]).is_err());
        assert_eq!(c.write(x, &[3; 10]), Err(WriteError::Blocked));
        let (mut w_done, mut x_woken) = (false, false);
        for _ in 0..50 {
            for mut f in flight.drain(..) {
                c.on_acked(&mut f);
            }
            while let Some(e) = c.poll_event() {
                match e {
                    StreamEvent::Writable(id) if id == w && !w_done => {
                        w_done = c.write_owned(w, vec![2; 95]).is_ok();
                    }
                    StreamEvent::Writable(id) if id == x => x_woken = true,
                    _ => {}
                }
            }
            // `y` keeps writing; while `w` holds the head it queues instead of taking the credit.
            let _ = c.write(y, &[1; 10]);
            flight.push(transmit(&mut c, 1200).1);
        }
        assert!(w_done, "the whole write never fit");
        assert!(x_woken, "the writer behind it was never woken");
    }

    #[test]
    fn write_owned_takes_all_or_nothing() {
        let (mut c, mut s) = pair();
        let a = c.open(Dir::Bidi).unwrap();
        let b = c.open(Dir::Bidi).unwrap();
        // 41 bytes exceed the 40-byte stream window, so the Vec comes back and nothing is queued.
        let big: Vec<u8> = (0..41).collect();
        let (e, back) = c.write_owned(a, big.clone()).unwrap_err();
        assert_eq!((e, &back), (WriteError::Blocked, &big));
        assert_eq!((c.send_mut(a).unwrap().offset(), c.send_used), (0, 0));
        assert_eq!(c.write_owned(a, big[..30].to_vec()), Ok(()));
        assert_eq!(c.write_owned(a, vec![]), Ok(()));
        let (e, back) = c.write_owned(a, vec![7; 11]).unwrap_err();
        assert_eq!((e, back.len()), (WriteError::Blocked, 11));
        // `write` still takes the part that fits.
        assert_eq!(c.write(a, &back), Ok(10));
        assert_eq!(c.write_owned(b, vec![2; 40]), Ok(()));
        let types = deliver(&mut c, &mut s);
        assert_eq!(
            types.iter().filter(|&&t| t == 0x15).count(),
            1,
            "{types:x?}"
        );
        s.accept(Dir::Bidi).unwrap();
        assert_eq!(read_all(&mut s, a), [&big[..30], &[7; 10]].concat());
        // 80 of 100 bytes of connection credit used: a uni stream is limited by MAX_DATA.
        let u = c.open(Dir::Uni).unwrap();
        assert_eq!(
            c.write_owned(u, vec![3; 21]).unwrap_err().0,
            WriteError::Blocked
        );
        let types = deliver(&mut c, &mut s);
        assert_eq!(types, [0x14], "DATA_BLOCKED only");
        c.events.clear();
        c.on_max_stream_data(a, 100).unwrap();
        c.on_max_data(1000);
        let woken: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert_eq!(woken, [StreamEvent::Writable(a), StreamEvent::Writable(u)]);
        assert_eq!(c.write_owned(u, vec![3; 21]), Ok(()));
        c.finish(u).unwrap();
        assert_eq!(
            c.write_owned(u, vec![1]),
            Err((WriteError::ClosedStream, vec![1]))
        );
        c.on_stop_sending(b, 9).unwrap();
        assert_eq!(
            c.write_owned(b, vec![1]),
            Err((WriteError::Stopped(9), vec![1]))
        );
    }

    #[test]
    fn mixed_writes_arrive_in_order_one_frame_per_segment() {
        let (mut c, mut s) = wide_pair();
        let id = c.open(Dir::Uni).unwrap();
        let mut owned = Vec::with_capacity(150);
        owned.extend(0..100u8);
        let owned_ptr = owned.as_ptr();
        assert_eq!(c.write(id, b"abc"), Ok(3));
        assert_eq!(c.write_owned(id, owned), Ok(()));
        // Fits the owned Vec's spare capacity, so no segment is added.
        assert_eq!(c.write(id, &[b'x'; 50]), Ok(50));
        assert_eq!(c.write_owned(id, vec![b'y'; 20]), Ok(()));
        assert_eq!(c.write(id, b"zz"), Ok(2));
        c.finish(id).unwrap();
        let segs = &c.send_mut(id).unwrap().buf.segs;
        assert_eq!(segs.len(), 4);
        assert_eq!(segs[1].1.as_ptr(), owned_ptr, "stored without a copy");
        let types = deliver(&mut c, &mut s);
        assert_eq!(
            types,
            [0x0a, 0x0e, 0x0e, 0x0f],
            "one frame per segment, FIN on the last"
        );
        s.accept(Dir::Uni).unwrap();
        let want = [
            &b"abc"[..],
            &(0..100).collect::<Vec<u8>>(),
            &[b'x'; 50],
            &[b'y'; 20],
            b"zz",
        ];
        assert_eq!(read_all(&mut s, id), want.concat());
    }

    #[test]
    fn lost_frames_are_resent_from_their_segments() {
        let (mut c, mut s) = wide_pair();
        let id = c.open(Dir::Uni).unwrap();
        let data: Vec<u8> = (0..=255).collect();
        assert_eq!(c.write_owned(id, data[..100].to_vec()), Ok(()));
        assert_eq!(c.write_owned(id, data[100..].to_vec()), Ok(()));
        // In 60-byte packets the second one carries the end of one segment and the start of the next.
        let packets: Vec<_> = (0..5).map(|_| transmit(&mut c, 60)).collect();
        assert_eq!(packets[1].1.data.len(), 2);
        let mut lost = Vec::new();
        for (i, (buf, mut sent)) in packets.into_iter().enumerate() {
            if i == 1 || i == 3 {
                lost.push(sent);
            } else {
                receive(&mut s, &buf);
                c.on_acked(&mut sent);
            }
        }
        assert_eq!(
            c.send_mut(id).unwrap().buf.segs.len(),
            2,
            "the first segment is not fully acked"
        );
        for mut sent in lost {
            c.on_lost(&mut sent);
        }
        while !deliver(&mut c, &mut s).is_empty() {}
        s.accept(Dir::Uni).unwrap();
        assert_eq!(read_all(&mut s, id), data);
        assert!(c.send_mut(id).unwrap().buf.segs.is_empty());
    }

    #[test]
    fn acks_free_whole_segments_without_moving_the_rest() {
        let (mut c, mut s) = wide_pair();
        let id = c.open(Dir::Uni).unwrap();
        assert_eq!(c.write_owned(id, vec![1; 100]), Ok(()));
        assert_eq!(c.write_owned(id, vec![2; 100]), Ok(()));
        let second = c.send_mut(id).unwrap().buf.segs[1].1.as_ptr();
        let (buf, mut first) = transmit(&mut c, 60);
        let (buf2, mut rest) = transmit(&mut c, 1200);
        receive(&mut s, &buf2);
        c.on_acked(&mut rest);
        // Only the start of the first segment is unacked, so both segments stay.
        let t = c.send_mut(id).unwrap();
        assert_eq!((t.base, t.buf.segs.len()), (0, 2));
        assert_eq!(t.buf.segs[1].1.as_ptr(), second);
        receive(&mut s, &buf);
        c.on_acked(&mut first);
        let t = c.send_mut(id).unwrap();
        assert_eq!((t.base, t.buf.segs.len()), (200, 0));
        // Acking a prefix that ends inside a segment keeps that segment in place.
        assert_eq!(c.write_owned(id, vec![3; 100]), Ok(()));
        assert_eq!(c.write_owned(id, vec![4; 100]), Ok(()));
        let kept = c.send_mut(id).unwrap().buf.segs[1].1.as_ptr();
        let (buf, mut sent) = transmit(&mut c, 160);
        receive(&mut s, &buf);
        c.on_acked(&mut sent);
        let t = c.send_mut(id).unwrap();
        assert!(t.base > 300 && t.base < 400, "base {}", t.base);
        assert_eq!(t.buf.segs.len(), 1);
        assert_eq!(t.buf.segs[0].1.as_ptr(), kept);
    }

    fn big_pair() -> (Streams, Streams) {
        let cfg = TransportConfig {
            max_data: 1 << 22,
            max_stream_data: 1 << 22,
            ..config()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        let mut s = Streams::new(Side::Server, &cfg);
        c.set_peer_params(&cfg.params());
        s.set_peer_params(&cfg.params());
        (c, s)
    }

    /// Sends everything `c` has queued in 1200-byte packets to `s` and acks it.
    fn drain_acked(c: &mut Streams, s: &mut Streams) {
        loop {
            let (buf, mut sent) = transmit(c, 1200);
            if sent.data.is_empty() {
                return;
            }
            receive(s, &buf);
            c.on_acked(&mut sent);
        }
    }

    #[test]
    fn acked_full_segments_are_reused_by_the_next_write() {
        let (mut c, mut s) = big_pair();
        let id = c.open(Dir::Uni).unwrap();
        assert_eq!(c.write(id, &[1; SEG_MAX]), Ok(SEG_MAX));
        let first = c.send_mut(id).unwrap().buf.segs[0].1.as_ptr();
        drain_acked(&mut c, &mut s);
        assert!(c.send_mut(id).unwrap().buf.segs.is_empty());
        assert_eq!(c.seg_pool.len(), 1);
        assert_eq!(c.write(id, &[2; SEG_MAX]), Ok(SEG_MAX));
        let again = c.send_mut(id).unwrap().buf.segs[0].1.as_ptr();
        assert_eq!(again, first, "the freed segment was not reused");
        assert!(c.seg_pool.is_empty());
        drain_acked(&mut c, &mut s);
        s.accept(Dir::Uni).unwrap();
        let got = read_all(&mut s, id);
        assert_eq!(got.len(), 2 * SEG_MAX);
        assert!(got[..SEG_MAX].iter().all(|&b| b == 1));
        assert!(
            got[SEG_MAX..].iter().all(|&b| b == 2),
            "stale bytes in a reused segment"
        );
    }

    #[test]
    fn the_segment_pool_is_capped_and_skips_small_segments() {
        let mut buf = SendBuf::default();
        let mut pool = Vec::new();
        // First, so it is freed while the pool has room and only its capacity keeps it out.
        buf.push_copy(&[6; 100], &mut pool);
        for _ in 0..SEG_POOL + 8 {
            buf.push_copy(&[5; SEG_MAX], &mut pool);
        }
        assert!(pool.is_empty());
        buf.free_below(buf.end, &mut pool);
        assert_eq!(pool.len(), SEG_POOL);
        assert!(pool.iter().all(|v| v.is_empty() && v.capacity() == SEG_MAX));
        assert!(buf.segs.is_empty());
    }

    #[test]
    fn an_idle_connection_drops_its_pool_and_a_closed_one_has_none() {
        let (mut c, mut s) = big_pair();
        let id = c.open(Dir::Uni).unwrap();
        let data = vec![7; 8 * SEG_MAX];
        assert_eq!(c.write(id, &data), Ok(data.len()));
        drain_acked(&mut c, &mut s);
        let now = Instant::now();
        assert_eq!(c.pooled_segments(), 8);
        c.trim_idle(now);
        assert_eq!(c.pooled_segments(), 8, "still sending");
        c.trim_idle(now + SEG_POOL_IDLE_AFTER + Duration::from_millis(50));
        assert_eq!(c.pooled_segments(), 0);
        // Its last stream finishing releases the pool too.
        assert_eq!(c.write(id, &data), Ok(data.len()));
        drain_acked(&mut c, &mut s);
        assert_eq!(c.pooled_segments(), 8);
        c.finish(id).unwrap();
        drain_acked(&mut c, &mut s);
        assert!(c.map.is_empty());
        assert_eq!(c.pooled_segments(), 0);
    }

    #[test]
    fn small_in_order_frames_are_always_taken() {
        let cfg = TransportConfig {
            max_data: 1000,
            max_stream_data: 1000,
            ..config()
        };
        let mut s = Streams::new(Side::Server, &cfg);
        s.set_peer_params(&cfg.params());
        for i in 0..200u64 {
            assert_eq!(s.on_stream(StreamId(2), i, &[i as u8], false), Ok(()));
        }
        let mut got = Vec::new();
        while let Ok(Some(c)) = s.read(StreamId(2)) {
            got.extend(c);
        }
        assert_eq!(got.len(), 200);
    }

    #[test]
    fn scattered_frames_past_the_budget_are_a_protocol_violation() {
        let cfg = TransportConfig {
            max_data: 1000,
            max_stream_data: 1000,
            ..config()
        };
        let mut s = Streams::new(Side::Server, &cfg);
        s.set_peer_params(&cfg.params());
        let id = StreamId(2);
        // The 256-chunk floor plus the stream's free island.
        for i in 0..257u64 {
            s.on_stream(id, 1 + 2 * i, b"x", false).unwrap();
        }
        let e = s.on_stream(id, 1 + 2 * 257, b"x", false).unwrap_err();
        assert_eq!(e.code, TransportErrorCode::PROTOCOL_VIOLATION);
    }

    #[test]
    fn only_extra_out_of_order_chunks_are_charged() {
        let (_, mut s) = pair();
        let (a, b, u) = (StreamId(0), StreamId(4), StreamId(2));
        // Data at the read offset and the first island of each stream are free.
        for off in [0, 5, 10, 15] {
            s.on_stream(a, off, b"x", false).unwrap();
        }
        assert_eq!(s.recv_chunks, 2);
        s.on_stream(b, 5, b"x", false).unwrap();
        s.on_stream(b, 10, b"x", false).unwrap();
        s.on_stream(u, 0, b"x", false).unwrap();
        assert_eq!(s.recv_chunks, 3);
        assert_eq!(s.read(a), Ok(Some(b"x".to_vec())));
        assert_eq!(s.recv_chunks, 3);
        s.on_stream(a, 1, &[b'x'; 19], false).unwrap();
        while let Ok(Some(_)) = s.read(a) {}
        assert_eq!(s.recv_chunks, 1);
        s.on_reset(b, 0, 11).unwrap();
        assert_eq!(s.recv_chunks, 0);
        for off in [5, 10, 15] {
            s.on_stream(u, off, b"x", false).unwrap();
        }
        assert_eq!(s.recv_chunks, 2);
        s.stop(u, 0).unwrap();
        assert_eq!(s.recv_chunks, 0);
        let local = s.open(Dir::Bidi).unwrap();
        for off in [5, 10, 15] {
            s.on_stream(local, off, b"x", false).unwrap();
        }
        assert_eq!(s.recv_chunks, 2);
        s.zero_rtt_rejected();
        assert_eq!(s.recv_chunks, 0);
    }

    fn deliver_lost(a: &mut Streams, now: Instant, rtt: Duration) {
        let mut buf = Vec::new();
        let mut sent = SentFrames::default();
        a.write_frames(&mut buf, 1200, &mut sent, now, rtt, false);
        a.on_lost(&mut sent);
    }

    #[test]
    fn lost_window_updates_do_not_grow_the_window() {
        let (mut c, mut s) = pair();
        // Reading 80 of the 100-byte connection window queues MAX_DATA too.
        let ids = [c.open(Dir::Uni).unwrap(), c.open(Dir::Uni).unwrap()];
        for id in ids {
            c.write(id, &[1; 40]).unwrap();
        }
        deliver(&mut c, &mut s);
        for id in ids {
            s.accept(Dir::Uni).unwrap();
            while let Ok(Some(_)) = s.read(id) {}
        }
        assert!(s.max_data_pending);
        let id = ids[0];
        let start = Instant::now();
        let rtt = Duration::from_millis(100);
        for i in 0..6u32 {
            deliver_lost(&mut s, start + Duration::from_millis(u64::from(i)), rtt);
        }
        assert_eq!(s.recv_window, 100);
        assert_eq!(s.recv_mut(id).unwrap().window, 40);
    }

    #[test]
    fn control_frames_spill_into_later_packets() {
        let cfg = TransportConfig {
            max_data: 1000,
            max_streams_uni: 300,
            ..config()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        let mut s = Streams::new(Side::Server, &cfg);
        c.set_peer_params(&cfg.params());
        s.set_peer_params(&cfg.params());
        let ids: Vec<_> = (0..300).map(|_| c.open(Dir::Uni).unwrap()).collect();
        for &id in &ids {
            c.write(id, b"x").unwrap();
            c.reset(id, 7).unwrap();
        }
        let mut resets = 0;
        for _ in 0..10 {
            let types = deliver(&mut c, &mut s);
            resets += types.iter().filter(|&&t| t == 0x04).count();
        }
        assert_eq!(
            resets, 300,
            "every RESET_STREAM goes out once, across packets"
        );
        assert!(c.control.is_empty());
    }

    #[test]
    fn large_frame_records_are_not_pooled() {
        let mut f = SentFrames::default();
        assert!(f.poolable());
        f.data.reserve(100);
        assert!(!f.poolable());
    }

    #[test]
    fn inline_list_keeps_push_order_across_the_spill() {
        let mut l: Inline<u32, 2> = Inline::default();
        assert!(l.is_empty());
        (0..5).for_each(|i| l.push(i));
        assert_eq!(l.len(), 5);
        assert_eq!(l.iter().copied().collect::<Vec<_>>(), [0, 1, 2, 3, 4]);
        assert_eq!(l.drain().collect::<Vec<_>>(), [0, 1, 2, 3, 4]);
        assert!(l.is_empty());
        l.push(9);
        assert_eq!(l.iter().copied().collect::<Vec<_>>(), [9]);
        l.clear();
        assert!(l.is_empty() && l.iter().next().is_none());
    }

    #[test]
    fn a_partly_drained_list_leaves_nothing_behind() {
        let mut l: Inline<u32, 2> = Inline::default();
        (0..5).for_each(|i| l.push(i));
        assert_eq!(l.drain().next(), Some(0));
        assert!(l.is_empty());
        l.push(7);
        assert_eq!(l.iter().copied().collect::<Vec<_>>(), [7]);
        assert_eq!(l.drain().collect::<Vec<_>>(), [7]);
        // A drain that is never polled empties the list too.
        (0..4).for_each(|i| l.push(i));
        drop(l.drain());
        assert!(l.iter().next().is_none());
    }

    #[test]
    fn a_cleared_record_with_a_spill_carries_nothing_over() {
        let mut l: Inline<u32, 2> = Inline::default();
        (0..6).for_each(|i| l.push(i));
        l.clear();
        l.push(9);
        assert_eq!(l.iter().copied().collect::<Vec<_>>(), [9]);
        assert_eq!(l.drain().collect::<Vec<_>>(), [9]);
    }

    #[test]
    fn a_record_is_pooled_while_its_spill_stays_within_the_limit() {
        let mut f = SentFrames::default();
        // Two entries inline and a spill that grows 4, 8, 16.
        for i in 0..18 {
            f.data.push((StreamId(i), 0..1, false));
        }
        assert!(f.poolable(), "a spill of 16 is pooled, as a Vec of 16 was");
        f.data.push((StreamId(99), 0..1, false));
        assert!(!f.poolable(), "a spill that grew to 32 is not");
    }

    #[test]
    fn a_record_with_two_stream_frames_does_not_allocate() {
        let mut f = SentFrames::default();
        f.data.push((StreamId(0), 0..10, false));
        f.data.push((StreamId(4), 0..10, true));
        assert_eq!(f.data.capacity(), 2, "no spill for two entries");
    }

    #[test]
    fn cleared_frame_records_carry_nothing_over() {
        let mut f = SentFrames {
            max_data: true,
            max_streams: PerDir {
                bidi: true,
                uni: true,
            },
            max_stream_data: vec![StreamId(0)],
            stops: vec![StreamId(4)],
            resets: vec![StreamId(8)],
            data: [(StreamId(0), 0..10, true)].into_iter().collect(),
            data_blocked: Some(5),
            streams_blocked: PerDir {
                bidi: Some(1),
                uni: Some(2),
            },
            stream_data_blocked: vec![(StreamId(0), 3)],
        };
        f.clear();
        assert_eq!(format!("{f:?}"), format!("{:?}", SentFrames::default()));
        assert!(
            f.data.capacity() >= 2,
            "the inline entries stay with the record"
        );
    }

    #[test]
    fn max_data_wakes_only_streams_that_were_blocked() {
        let (mut c, _) = pair();
        let a = c.open(Dir::Uni).unwrap();
        let b = c.open(Dir::Uni).unwrap();
        assert_eq!(c.write(a, &[0; 40]), Ok(40));
        assert_eq!(c.write(b, &[0; 40]), Ok(40));
        // 80 of 100 bytes of connection credit are used; a short write blocks `a`.
        assert_eq!(c.write(a, &[0; 1]), Err(WriteError::Blocked));
        c.on_max_stream_data(a, 200).unwrap();
        c.events.clear();
        assert_eq!(c.write(a, &[0; 30]), Ok(20));
        c.on_max_data(1000);
        let woken: Vec<_> = std::iter::from_fn(|| c.poll_event()).collect();
        assert_eq!(woken, vec![StreamEvent::Writable(a)]);
        assert!(c.conn_blocked.is_empty());
    }

    #[test]
    fn blocked_writers_say_so_once_per_limit() {
        let (mut c, mut s) = pair();
        let a = c.open(Dir::Bidi).unwrap();
        c.open(Dir::Bidi).unwrap();
        assert!(c.open(Dir::Bidi).is_none());
        assert!(c.open(Dir::Bidi).is_none());
        assert_eq!(c.write(a, &[0; 50]), Ok(40));
        assert_eq!(c.write(a, &[0; 50]), Err(WriteError::Blocked));
        let types = deliver(&mut c, &mut s);
        assert_eq!(
            types.iter().filter(|&&t| t == 0x16).count(),
            1,
            "{types:x?}"
        );
        assert_eq!(
            types.iter().filter(|&&t| t == 0x15).count(),
            1,
            "{types:x?}"
        );
        assert!(deliver(&mut c, &mut s).is_empty());
    }

    #[test]
    fn windows_grow_when_the_peer_fills_them_quickly() {
        let (mut c, mut s) = pair();
        let id = c.open(Dir::Uni).unwrap();
        let start = Instant::now();
        let rtt = Duration::from_millis(100);
        let mut sent = 0;
        for i in 0..40u32 {
            let now = start + Duration::from_millis(10) * i;
            sent += c.write(id, &[7; 100]).unwrap_or(0);
            deliver_at(&mut c, &mut s, now, rtt);
            if let Some(got) = s.accept(Dir::Uni) {
                assert_eq!(got, id);
            }
            while let Ok(Some(_)) = s.read(id) {}
            deliver_at(&mut s, &mut c, now, rtt);
        }
        let r = s.recv_mut(id).unwrap();
        assert_eq!(r.window, 160);
        assert_eq!(s.recv_window, 400);
        assert!(sent > 40 * 40, "sent only {sent}");
    }

    #[test]
    fn a_standing_queue_stops_growth_and_shrinks_stream_windows() {
        let (mut c, mut s) = pair();
        let id = c.open(Dir::Uni).unwrap();
        let start = Instant::now();
        let rtt = Duration::from_millis(100);
        let mut sent = 0;
        let mut run = |c: &mut Streams, s: &mut Streams, steps: std::ops::Range<u32>, queued| {
            for i in steps {
                let now = start + Duration::from_millis(10) * i;
                sent += c.write(id, &[7; 100]).unwrap_or(0);
                deliver_queued(c, s, now, rtt, queued);
                let _ = s.accept(Dir::Uni);
                while let Ok(Some(_)) = s.read(id) {}
                deliver_queued(s, c, now, rtt, queued);
            }
        };
        run(&mut c, &mut s, 0..40, true);
        assert_eq!((s.recv_mut(id).unwrap().window, s.recv_window), (40, 100));
        run(&mut c, &mut s, 40..80, false);
        assert_eq!((s.recv_mut(id).unwrap().window, s.recv_window), (160, 400));
        run(&mut c, &mut s, 80..120, true);
        assert_eq!((s.recv_mut(id).unwrap().window, s.recv_window), (40, 400));
        assert!(sent > 120 * 30, "sent only {sent}");
    }

    #[test]
    fn a_standing_queue_halves_a_window_once_per_read() {
        let (mut c, mut s) = pair();
        let id = c.open(Dir::Uni).unwrap();
        assert_eq!(c.write(id, &[7; 40]), Ok(40));
        deliver(&mut c, &mut s);
        s.accept(Dir::Uni).unwrap();
        s.recv_mut(id).unwrap().window = 160;
        while let Ok(Some(_)) = s.read(id) {}
        let (now, rtt) = (Instant::now(), Duration::from_millis(100));
        let (mut buf, mut sent) = (Vec::new(), SentFrames::default());
        // No room: the update stays pending for the next packet.
        s.write_frames(&mut buf, 0, &mut sent, now, rtt, true);
        assert!(buf.is_empty());
        assert_eq!(s.recv_mut(id).unwrap().window, 80);
        s.write_frames(&mut buf, 1200, &mut sent, now, rtt, true);
        assert!(!buf.is_empty());
        assert_eq!(
            s.recv_mut(id).unwrap().window,
            80,
            "halved again on a retry"
        );
    }

    #[test]
    fn frames_split_at_segment_boundaries() {
        let (mut c, mut s) = pair();
        let id = c.open(Dir::Uni).unwrap();
        let (first, second): (Vec<u8>, Vec<u8>) = ((0..30).collect(), (30..40).collect());
        assert_eq!(c.write(id, &first), Ok(30));
        // Room for the first 10 bytes only; acking them leaves the segment partly acked.
        let mut buf = Vec::new();
        let mut sent = SentFrames::default();
        c.write_frames(
            &mut buf,
            15,
            &mut sent,
            Instant::now(),
            Duration::ZERO,
            false,
        );
        let Some(Ok(Frame::Stream { data, .. })) = crate::frame::FrameIter::new(&buf).next() else {
            panic!("no STREAM frame");
        };
        assert_eq!(s.on_stream(id, 0, data, false), Ok(()));
        c.on_acked(&mut sent);
        assert_eq!(c.write(id, &second), Ok(10));
        assert_eq!(c.send_mut(id).unwrap().buf.segs.len(), 2, "full segment");
        let types = deliver(&mut c, &mut s);
        assert_eq!(types, [0x0e, 0x0e], "one frame per segment");
        s.accept(Dir::Uni).unwrap();
        let got: Vec<u8> = std::iter::from_fn(|| s.read(id).ok().flatten())
            .flatten()
            .collect();
        assert_eq!(got, [first, second].concat());
    }

    #[test]
    fn write_respects_stream_and_connection_credit() {
        let (mut c, mut s) = pair();
        let a = c.open(Dir::Bidi).unwrap();
        let b = c.open(Dir::Bidi).unwrap();
        assert!(c.open(Dir::Bidi).is_none());
        assert_eq!(c.write(a, &[1; 60]), Ok(40));
        assert_eq!(c.write(a, &[1; 1]), Err(WriteError::Blocked));
        assert_eq!(c.write(b, &[2; 80]), Ok(40));
        deliver(&mut c, &mut s);
        assert_eq!(s.accept(Dir::Bidi), Some(a));
        let got: usize = std::iter::from_fn(|| s.read(a).ok().flatten())
            .map(|c| c.len())
            .sum();
        assert_eq!(got, 40);
        deliver(&mut s, &mut c);
        assert!(
            c.poll_event()
                .is_some_and(|e| e == StreamEvent::Writable(a))
        );
        // The stream window reopened, so MAX_DATA (80 of 100 used) is the limit now.
        assert_eq!(c.write(a, &[1; 60]), Ok(20));
    }

    #[test]
    fn finished_streams_free_peer_stream_slots() {
        let (mut c, mut s) = pair();
        for _ in 0..5 {
            let id = c.open(Dir::Uni).unwrap();
            c.write(id, b"hi").unwrap();
            c.finish(id).unwrap();
            deliver(&mut c, &mut s);
            let got = s.accept(Dir::Uni).unwrap();
            assert_eq!(s.read(got), Ok(Some(b"hi".to_vec())));
            assert_eq!(s.read(got), Ok(None));
            deliver(&mut s, &mut c);
        }
        assert!(c.map.is_empty() && s.map.is_empty());
        assert!(c.events.contains(&StreamEvent::Available(Dir::Uni)));
    }

    #[test]
    fn higher_zero_rtt_stream_limits_are_reported_after_a_refused_open() {
        let limit = |n| TransportConfig {
            max_streams_bidi: n,
            max_streams_uni: n,
            ..config()
        };
        let mut c = Streams::new(Side::Client, &limit(1));
        c.set_peer_params(&limit(1).params());
        assert!(c.open(Dir::Bidi).is_some());
        assert_eq!(c.open(Dir::Bidi), None);
        // The same limit again changes nothing, and no `open` was refused for Uni.
        c.set_peer_params(&limit(1).params());
        assert_eq!(c.poll_event(), None);
        c.set_peer_params(&limit(2).params());
        assert_eq!(c.poll_event(), Some(StreamEvent::Available(Dir::Bidi)));
        assert_eq!(c.poll_event(), None);
        assert!(c.open(Dir::Bidi).is_some());
    }

    #[test]
    fn rising_stream_limits_queue_one_event_per_direction() {
        let (mut c, _) = pair();
        while c.poll_event().is_some() {}
        for max in 1000..2000 {
            c.on_max_streams(Dir::Uni, max);
            c.on_max_streams(Dir::Bidi, max);
        }
        assert_eq!(c.poll_event(), Some(StreamEvent::Available(Dir::Uni)));
        // Taken, so the next raise is reported again.
        c.on_max_streams(Dir::Uni, 2000);
        assert_eq!(c.poll_event(), Some(StreamEvent::Available(Dir::Bidi)));
        assert_eq!(c.poll_event(), Some(StreamEvent::Available(Dir::Uni)));
        assert_eq!(c.poll_event(), None);
    }

    #[test]
    fn closed_streams_are_announced_once_an_eighth_of_the_window_has_closed() {
        let cfg = TransportConfig {
            max_streams_uni: 16,
            ..config()
        };
        let mut c = Streams::new(Side::Client, &cfg);
        let mut s = Streams::new(Side::Server, &cfg);
        c.set_peer_params(&cfg.params());
        s.set_peer_params(&cfg.params());
        let mut announced = Vec::new();
        for i in 1..=16 {
            let id = c.open(Dir::Uni).unwrap();
            c.write(id, b"hi").unwrap();
            c.finish(id).unwrap();
            deliver(&mut c, &mut s);
            let got = s.accept(Dir::Uni).unwrap();
            assert_eq!(s.read(got), Ok(Some(b"hi".to_vec())));
            assert_eq!(s.read(got), Ok(None));
            // 0x13 is MAX_STREAMS for unidirectional streams.
            if deliver(&mut s, &mut c).contains(&0x13) {
                announced.push(i);
            }
        }
        // Two closed streams are no more than an eighth of 16; the third crosses it.
        assert_eq!(announced, [3, 6, 9, 12, 15]);
        // Every stream the peer closed is open for it again, announced or not yet.
        assert_eq!(c.max_local[Dir::Uni], 16 + 15);
        assert!(c.open(Dir::Uni).is_some());
        // The server holds room for 32 streams but announced 31, and a stream above the announced
        // limit is an error.
        let past = StreamId(31 << 2 | 2);
        assert_eq!(
            s.on_stream(past, 0, b"", false).unwrap_err().code,
            TransportErrorCode::STREAM_LIMIT_ERROR
        );
    }

    #[test]
    fn stop_sending_resets_the_stream() {
        let (mut c, mut s) = pair();
        let id = c.open(Dir::Bidi).unwrap();
        c.write(id, b"abc").unwrap();
        deliver(&mut c, &mut s);
        s.stop(id, 9).unwrap();
        deliver(&mut s, &mut c);
        assert_eq!(c.write(id, b"x"), Err(WriteError::Stopped(9)));
        deliver(&mut c, &mut s);
        assert_eq!(s.read(id), Err(ReadError::ClosedStream));
    }

    #[test]
    fn peer_violations_are_errors() {
        let (_, mut s) = pair();
        let code = |r: Result<(), TransportError>| r.unwrap_err().code;
        let reset_code = |r: Result<(), TransportError>| r.unwrap_err().code;
        assert_eq!(
            code(s.on_stream(StreamId(0), 30, &[0; 20], false)),
            TransportErrorCode::FLOW_CONTROL_ERROR
        );
        assert_eq!(
            code(s.on_stream(StreamId(8), 0, &[], false)),
            TransportErrorCode::STREAM_LIMIT_ERROR
        );
        assert_eq!(
            code(s.on_stream(StreamId(1), 0, &[], false)),
            TransportErrorCode::STREAM_STATE_ERROR
        );
        // Server-initiated uni streams are send-only for the server.
        assert_eq!(
            code(s.on_stream(StreamId(3), 0, &[], false)),
            TransportErrorCode::STREAM_STATE_ERROR
        );
        s.on_stream(StreamId(0), 0, b"abcd", true).unwrap();
        assert_eq!(
            code(s.on_stream(StreamId(0), 4, b"e", false)),
            TransportErrorCode::FINAL_SIZE_ERROR
        );
        assert_eq!(
            reset_code(s.on_reset(StreamId(0), 1, 3)),
            TransportErrorCode::FINAL_SIZE_ERROR
        );
        // Two streams within their windows but above MAX_DATA together.
        s.on_stream(StreamId(4), 0, &[0; 40], false).unwrap();
        s.on_stream(StreamId(2), 0, &[0; 40], false).unwrap();
        assert_eq!(
            code(s.on_stream(StreamId(6), 0, &[0; 30], false)),
            TransportErrorCode::FLOW_CONTROL_ERROR
        );
    }
}
