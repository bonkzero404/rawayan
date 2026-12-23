//! Puts stream and CRYPTO bytes back in order.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::{Mutex, PoisonError};

/// A chunk this long stops growing in place, so a reallocation copies at most this much.
const GROW_IN_PLACE: usize = 4 << 10;
/// Largest capacity reserved for data that has not arrived yet.
const CHUNK_MAX: usize = 64 << 10;
/// Spare buffers kept per size (8, 16, 32 and 64 KiB): under 2 MiB for the whole process.
const SPARE_PER_SIZE: usize = 16;

/// Buffers handed back through [`recycle`]. Without them glibc trims and regrows the
/// heap top for every batch of chunks a reader frees, and a receiver stalls long
/// enough to overflow its socket buffer.
static SPARE: Spare = Spare(Mutex::new([const { Vec::new() }; 4]));

/// Returns a chunk's buffer once its bytes are used, so a later chunk reuses it.
/// Only the power-of-two sizes chunks grow into are kept, a few of each; the rest are freed.
pub fn recycle(buf: Vec<u8>) {
    SPARE.put(buf);
}

/// Which spare list holds buffers of capacity `cap`, if any.
fn size_class(cap: usize) -> Option<usize> {
    let smallest = 2 * GROW_IN_PLACE;
    (cap.is_power_of_two() && (smallest..=CHUNK_MAX).contains(&cap))
        .then(|| (cap.trailing_zeros() - smallest.trailing_zeros()) as usize)
}

struct Spare(Mutex<[Vec<Vec<u8>>; 4]>);

impl Spare {
    fn put(&self, mut buf: Vec<u8>) {
        let Some(class) = size_class(buf.capacity()) else {
            return;
        };
        buf.clear();
        let mut lists = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(list) = lists.get_mut(class) {
            if list.len() < SPARE_PER_SIZE {
                list.push(buf);
            }
        }
    }

    fn take(&self, cap: usize) -> Vec<u8> {
        let reused = size_class(cap).and_then(|class| {
            let mut lists = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            lists.get_mut(class)?.pop()
        });
        reused.unwrap_or_else(|| Vec::with_capacity(cap))
    }
}

/// Reorders byte chunks that arrive at arbitrary offsets and hands them out
/// in order. Stored chunks never overlap, and capacity reserved ahead of data
/// never reaches past the next chunk or the limit, so memory stays within it.
#[derive(Debug, Default)]
pub struct Assembler {
    /// Everything below this offset has been delivered.
    read: u64,
    /// Disjoint chunks, all at or above `read`.
    chunks: BTreeMap<u64, Vec<u8>>,
}

/// The gaps one insert fills. An in-order frame leaves exactly one, so the first
/// lives inline and only a frame that spans several chunks allocates.
#[derive(Default)]
struct Gaps {
    first: Option<Range<u64>>,
    more: Vec<Range<u64>>,
}

impl Gaps {
    fn push(&mut self, gap: Range<u64>) {
        if self.first.is_none() {
            self.first = Some(gap);
        } else {
            self.more.push(gap);
        }
    }
}

impl IntoIterator for Gaps {
    type Item = Range<u64>;
    type IntoIter =
        std::iter::Chain<std::option::IntoIter<Range<u64>>, std::vec::IntoIter<Range<u64>>>;

    fn into_iter(self) -> Self::IntoIter {
        self.first.into_iter().chain(self.more)
    }
}

/// Why [`Assembler::insert`] refused data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssemblerError {
    /// Data would reach further past the read offset than the limit allows.
    BufferExceeded,
    /// Retransmitted bytes differ from bytes already buffered (RFC 9000 §2.2).
    Mismatch,
}

impl Assembler {
    /// An empty assembler reading from offset 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes handed out so far, which is also the next offset to deliver.
    pub fn read_offset(&self) -> u64 {
        self.read
    }

    /// Whether [`Assembler::pop`] has data to return.
    pub fn has_ready(&self) -> bool {
        self.chunks.contains_key(&self.read)
    }

    /// Buffered chunks besides the one at the read offset. Each costs heap
    /// overhead beyond its bytes.
    pub fn out_of_order(&self) -> usize {
        self.chunks
            .len()
            .saturating_sub(usize::from(self.has_ready()))
    }

    /// Stores `data` at `offset`. `limit` bounds how far past the read offset
    /// data may reach. Data that continues a chunk fills its spare capacity;
    /// past `GROW_IN_PLACE` bytes the rest starts a chunk of up to twice the
    /// size, so buffered bytes are not copied again and in-order data adds a
    /// chunk per `CHUNK_MAX` bytes. Bytes already delivered are not compared.
    pub fn insert(&mut self, offset: u64, data: &[u8], limit: u64) -> Result<(), AssemblerError> {
        let end = offset.saturating_add(data.len() as u64);
        if end <= self.read {
            return Ok(());
        }
        if end - self.read > limit {
            return Err(AssemblerError::BufferExceeded);
        }
        let start = offset.max(self.read);
        let slice = |r: Range<u64>| {
            data.get((r.start - offset) as usize..(r.end - offset) as usize)
                .unwrap_or_default()
        };
        let first = self
            .chunks
            .range(..=start)
            .next_back()
            .filter(|(s, c)| *s + c.len() as u64 > start)
            .map_or(start, |(s, _)| *s);
        let mut gaps = Gaps::default();
        let mut cursor = start;
        for (&s, chunk) in self.chunks.range(first..end) {
            if s > cursor {
                gaps.push(cursor..s);
            }
            let chunk_end = s + chunk.len() as u64;
            let (a, b) = (s.max(start), chunk_end.min(end));
            let old = chunk
                .get((a - s) as usize..(b - s) as usize)
                .unwrap_or_default();
            if old != slice(a..b) {
                return Err(AssemblerError::Mismatch);
            }
            cursor = cursor.max(chunk_end);
        }
        if cursor < end {
            gaps.push(cursor..end);
        }
        let window_end = self.read.saturating_add(limit);
        // Known limit: a filled gap does not merge with the chunk after it, which stays apart until popped; merge them if unread streams hit chunk budgets.
        for gap in gaps {
            let mut bytes = slice(gap.clone());
            let mut at = gap.start;
            let next_start = self.chunks.range(gap.start..).next().map(|(s, _)| *s);
            let prev = self
                .chunks
                .range_mut(..gap.start)
                .next_back()
                .filter(|(s, c)| **s + c.len() as u64 == gap.start);
            let mut grow = 0;
            if let Some((&s, chunk)) = prev {
                let fits = if chunk.len() < GROW_IN_PLACE {
                    bytes.len()
                } else {
                    bytes.len().min(chunk.capacity() - chunk.len())
                };
                let (head, rest) = bytes.split_at(fits);
                chunk.extend_from_slice(head);
                // Growing in place doubles the capacity, which may now reach into the next chunk.
                if let Some(n) = next_start {
                    let span = usize::try_from(n - s).unwrap_or(usize::MAX);
                    if chunk.capacity() > span {
                        chunk.shrink_to(span);
                    }
                }
                (at, bytes, grow) = (at + fits as u64, rest, chunk.capacity() * 2);
            }
            if bytes.is_empty() {
                continue;
            }
            let mut cap = bytes.len();
            if grow > cap {
                let next = self
                    .chunks
                    .range(at..)
                    .next()
                    .map_or(window_end, |(s, _)| *s);
                let room = next.min(window_end).saturating_sub(at);
                let room = usize::try_from(room).unwrap_or(usize::MAX);
                cap = grow.min(CHUNK_MAX).min(room).max(cap);
                // Rounding down keeps the reservation within its bounds and gives a spare size.
                let pow = 1 << cap.ilog2();
                if cap >= 2 * GROW_IN_PLACE && pow >= bytes.len() {
                    cap = pow;
                }
            }
            // Spare capacity must end where the next chunk starts, or a peer could make us hold a
            // reservation and the data inside it twice.
            if let Some((&s, before)) = self.chunks.range_mut(..at).next_back() {
                let span = usize::try_from(at - s).unwrap_or(usize::MAX);
                if before.capacity() > span {
                    // A large chunk never grows in place again, so dropping all its spare
                    // capacity means it is shrunk (and maybe copied) at most once.
                    if before.len() >= GROW_IN_PLACE {
                        before.shrink_to_fit();
                    } else {
                        before.shrink_to(span);
                    }
                }
            }
            let mut chunk = SPARE.take(cap);
            chunk.extend_from_slice(bytes);
            self.chunks.insert(at, chunk);
        }
        Ok(())
    }

    /// Next contiguous bytes at the read offset, if any.
    pub fn pop(&mut self) -> Option<Vec<u8>> {
        let chunk = self.chunks.remove(&self.read)?;
        self.read += chunk.len() as u64;
        Some(chunk)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn drain(a: &mut Assembler) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(c) = a.pop() {
            out.extend(c);
        }
        out
    }

    fn capacity(a: &Assembler) -> usize {
        a.chunks.values().map(Vec::capacity).sum()
    }

    #[test]
    fn in_place_growth_does_not_reach_into_the_next_chunk() {
        let mut a = Assembler::new();
        let limit = 8 << 20;
        let frame = [7u8; 1023];
        // Chunks of 4092 bytes built from small frames, each gap then filled by one byte,
        // so every append ends right where the next chunk starts.
        for i in 0..2000u64 {
            let start = 1 + i * 4093;
            for k in 0..4 {
                a.insert(start + k * 1023, &frame, limit).unwrap();
            }
        }
        for i in 0..2000u64 {
            a.insert(i * 4093, &[7], limit).unwrap();
        }
        let span = 2000 * 4093;
        assert!(
            capacity(&a) <= span + span / 8,
            "capacity {} for {} bytes of span",
            capacity(&a),
            span
        );
    }

    #[test]
    fn reservations_never_overlap_later_chunks() {
        let mut a = Assembler::new();
        let limit = 8 << 20;
        let frame = [7u8; 1400];
        // Runs that grow past the in-place limit, each started one byte past the
        // previous run's end, inside the space that run reserved.
        let mut at = 1u64;
        for _ in 0..200 {
            for _ in 0..4 {
                a.insert(at, &frame, limit).unwrap();
                at += frame.len() as u64;
            }
            a.insert(at, &[7], limit).unwrap();
            at += 2;
        }
        let span = usize::try_from(at).unwrap();
        assert!(
            capacity(&a) <= span + span / 8,
            "capacity {} for {} bytes of span",
            capacity(&a),
            span
        );
    }

    #[test]
    fn reorders_and_dedupes() {
        let mut a = Assembler::new();
        a.insert(3, b"def", 100).unwrap();
        assert!(a.pop().is_none());
        a.insert(0, b"abc", 100).unwrap();
        a.insert(1, b"bcd", 100).unwrap();
        a.insert(6, b"g", 100).unwrap();
        assert_eq!(drain(&mut a), b"abcdefg");
        a.insert(0, b"abc", 100).unwrap();
        assert!(a.pop().is_none());
        assert_eq!(a.read_offset(), 7);
    }

    #[test]
    fn limit_enforced() {
        let mut a = Assembler::new();
        assert_eq!(
            a.insert(90, &[0; 20], 100),
            Err(AssemblerError::BufferExceeded)
        );
        a.insert(0, &[1; 100], 100).unwrap();
        assert_eq!(drain(&mut a).len(), 100);
        a.insert(150, &[0; 50], 100).unwrap();
    }

    #[test]
    fn changed_retransmission_is_rejected() {
        let mut a = Assembler::new();
        a.insert(2, b"cdef", 100).unwrap();
        assert_eq!(a.insert(0, b"abcX", 100), Err(AssemblerError::Mismatch));
        a.insert(0, b"abcdefgh", 100).unwrap();
        assert_eq!(a.chunks.values().map(Vec::len).sum::<usize>(), 8);
        assert_eq!(drain(&mut a), b"abcdefgh");
    }

    #[test]
    fn continuing_data_stays_one_chunk() {
        let mut a = Assembler::new();
        for i in 1..100 {
            a.insert(i, &[i as u8], 1000).unwrap();
        }
        assert_eq!(a.out_of_order(), 1);
        a.insert(0, &[0], 1000).unwrap();
        assert_eq!(a.out_of_order(), 1, "the chunk at the read offset is ready");
        assert_eq!(drain(&mut a), (0..100).collect::<Vec<u8>>());
        assert_eq!(a.out_of_order(), 0);
    }

    #[test]
    fn scattered_data_counts_one_chunk_per_island() {
        let mut a = Assembler::new();
        for i in 0..4 {
            a.insert(1 + 2 * i, b"x", 100).unwrap();
        }
        assert_eq!(a.out_of_order(), 4);
        // Filling the gaps only extends existing chunks.
        a.insert(0, &[b'x'; 9], 100).unwrap();
        assert_eq!(a.out_of_order(), 4);
        assert_eq!(drain(&mut a), [b'x'; 9]);
    }

    #[test]
    fn a_few_unread_bytes_hold_a_small_buffer() {
        let mut a = Assembler::new();
        a.insert(0, &[1; 10], 1 << 20).unwrap();
        a.insert(10, &[2; 5], 1 << 20).unwrap();
        let caps: usize = a.chunks.values().map(Vec::capacity).sum();
        assert!(caps <= 32, "{caps} bytes reserved for 15");
    }

    #[test]
    fn in_order_growth_never_copies_and_stays_within_the_limit() {
        let mut a = Assembler::new();
        let limit = 300_000;
        let data: Vec<u8> = (0..limit).map(|i| (i % 251) as u8).collect();
        let mut first = None;
        for (i, frame) in data.chunks(1200).enumerate() {
            a.insert(i as u64 * 1200, frame, limit as u64).unwrap();
            let c = a.chunks.values().next().unwrap();
            if c.len() >= GROW_IN_PLACE {
                assert_eq!(*first.get_or_insert(c.as_ptr()), c.as_ptr(), "reallocated");
            }
        }
        let caps: usize = a.chunks.values().map(Vec::capacity).sum();
        assert!(
            caps <= limit,
            "{caps} bytes reserved past the {limit}-byte limit"
        );
        assert!(a.chunks.values().all(|c| c.capacity() <= CHUNK_MAX));
        assert!(
            a.chunks.len() <= limit / CHUNK_MAX + 6,
            "{} chunks",
            a.chunks.len()
        );
        assert_eq!(drain(&mut a), data);
        // A frame far larger than a chunk lands whole after a full chunk.
        let huge = vec![9; 3 * CHUNK_MAX];
        a.insert(limit as u64, &[8; GROW_IN_PLACE], 1 << 20)
            .unwrap();
        a.insert((limit + GROW_IN_PLACE) as u64, &huge, 1 << 20)
            .unwrap();
        assert_eq!(drain(&mut a), [&[8; GROW_IN_PLACE][..], &huge].concat());
    }

    #[test]
    fn a_reader_that_keeps_up_frees_spare_sized_chunks() {
        let mut a = Assembler::new();
        let frame = [5u8; 1200];
        let mut caps = Vec::new();
        for i in 0..3000u64 {
            a.insert(i * 1200, &frame, 8 << 20).unwrap();
            if i % 40 == 39 {
                while let Some(c) = a.pop() {
                    caps.push(c.capacity());
                }
            }
        }
        assert!(
            caps.iter()
                .all(|&c| c < 2 * GROW_IN_PLACE || size_class(c).is_some()),
            "{caps:?}"
        );
        assert!(caps.iter().filter(|&&c| size_class(c).is_some()).count() > 200);
    }

    #[test]
    fn a_read_does_not_raise_the_next_reservation() {
        let mut a = Assembler::new();
        for i in 0..200u64 {
            a.insert(i * 1200, &[1; 1200], 1 << 20).unwrap();
        }
        while a.pop().is_some() {}
        a.insert(a.read_offset(), &[3], 1 << 20).unwrap();
        assert_eq!(capacity(&a), 1);
    }

    #[test]
    fn spare_buffers_are_reused_cleared_and_bounded() {
        let spare = Spare(Mutex::new([const { Vec::new() }; 4]));
        let mut buf = Vec::with_capacity(CHUNK_MAX);
        buf.extend_from_slice(b"old");
        let ptr = buf.as_ptr();
        spare.put(buf);
        let got = spare.take(CHUNK_MAX);
        assert_eq!((got.as_ptr(), got.len()), (ptr, 0));
        spare.put(Vec::with_capacity(100));
        spare.put(Vec::with_capacity(12 << 10));
        assert!(spare.0.lock().unwrap().iter().all(Vec::is_empty));
        assert_eq!(spare.take(100).capacity(), 100);
        for _ in 0..SPARE_PER_SIZE + 5 {
            spare.put(Vec::with_capacity(8 << 10));
        }
        assert_eq!(spare.0.lock().unwrap()[0].len(), SPARE_PER_SIZE);
        assert_eq!(spare.take(8 << 10).capacity(), 8 << 10);
    }

    #[test]
    fn reserved_capacity_stops_at_the_next_chunk() {
        let mut a = Assembler::new();
        a.insert(20_000, b"z", 100_000).unwrap();
        for i in 0..20_000 / 1000 {
            a.insert(i * 1000, &[i as u8; 1000], 100_000).unwrap();
        }
        let chunks: Vec<_> = a.chunks.iter().map(|(s, c)| (*s, c.capacity())).collect();
        for w in chunks.windows(2) {
            assert!(w[0].0 + w[0].1 as u64 <= w[1].0, "{chunks:?}");
        }
        let got = drain(&mut a);
        assert_eq!(got.len(), 20_001);
        assert_eq!(got[19_999..], [19, b'z']);
    }

    #[test]
    fn overlapping_chunks_deliver_once() {
        let mut a = Assembler::new();
        a.insert(2, b"cdef", 100).unwrap();
        a.insert(0, b"abcd", 100).unwrap();
        assert_eq!(drain(&mut a), b"abcdef");
    }
}
