//! Sets of `u64` values stored as ranges.

use std::ops::Range;

/// Set of `u64` values kept as sorted, disjoint, non-adjacent half-open ranges.
/// Used for received packet numbers and for byte ranges still to send.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangeSet(Vec<Range<u64>>);

impl RangeSet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the set holds no values.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of disjoint ranges.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Smallest value.
    pub fn min(&self) -> Option<u64> {
        self.0.first().map(|r| r.start)
    }

    /// Largest value.
    pub fn max(&self) -> Option<u64> {
        self.0.last().map(|r| r.end - 1)
    }

    /// Ranges that intersect `r`, found by binary search.
    pub fn overlapping(&self, r: Range<u64>) -> impl Iterator<Item = &Range<u64>> {
        let first = self.0.partition_point(|x| x.end <= r.start);
        self.0
            .get(first..)
            .unwrap_or_default()
            .iter()
            .take_while(move |x| x.start < r.end)
    }

    /// Whether `v` is in the set.
    pub fn contains(&self, v: u64) -> bool {
        let i = self.0.partition_point(|r| r.end <= v);
        self.0.get(i).is_some_and(|r| r.start <= v)
    }

    /// Adds `r`. Returns true if any value in it was new.
    pub fn insert(&mut self, r: Range<u64>) -> bool {
        if r.is_empty() {
            return false;
        }
        let first = self.0.partition_point(|x| x.end < r.start);
        let mut last = first;
        let (mut start, mut end) = (r.start, r.end);
        while let Some(x) = self.0.get(last) {
            if x.start > r.end {
                break;
            }
            start = start.min(x.start);
            end = end.max(x.end);
            last += 1;
        }
        let covered = last == first + 1
            && self
                .0
                .get(first)
                .is_some_and(|x| x.start <= r.start && x.end >= r.end);
        self.0.splice(first..last, std::iter::once(start..end));
        !covered
    }

    /// Adds `v`. Returns true if it was new.
    pub fn insert_one(&mut self, v: u64) -> bool {
        self.insert(v..v.saturating_add(1))
    }

    /// Removes every value in `r`.
    pub fn remove(&mut self, r: Range<u64>) {
        if r.is_empty() {
            return;
        }
        // Ranges first..last overlap `r`; at most their outer ends survive.
        let first = self.0.partition_point(|x| x.end <= r.start);
        let last = self.0.partition_point(|x| x.start < r.end);
        if first >= last {
            return;
        }
        let head = self.0.get(first).filter(|x| x.start < r.start);
        let head = head.map(|x| x.start..r.start);
        let tail = self.0.get(last - 1).filter(|x| x.end > r.end);
        let tail = tail.map(|x| r.end..x.end);
        self.0.splice(first..last, head.into_iter().chain(tail));
    }

    /// Drops the lowest range; used to cap memory for ACK tracking.
    pub fn pop_min(&mut self) -> Option<Range<u64>> {
        (!self.0.is_empty()).then(|| self.0.remove(0))
    }

    /// Removes and returns up to `max_len` values from the lowest range.
    pub fn take_front(&mut self, max_len: u64) -> Option<Range<u64>> {
        let first = self.0.first_mut()?;
        let end = first.end.min(first.start.saturating_add(max_len));
        let taken = first.start..end;
        first.start = end;
        if first.is_empty() {
            self.0.remove(0);
        }
        Some(taken)
    }

    /// The ranges, lowest first.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Range<u64>> {
        self.0.iter()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn insert_merges_adjacent_and_overlapping() {
        let mut s = RangeSet::new();
        assert!(s.insert(5..7));
        assert!(s.insert(1..3));
        assert!(s.insert(3..5));
        assert_eq!(s.iter().cloned().collect::<Vec<_>>(), vec![1..7]);
        assert!(!s.insert(2..6));
        assert!(s.insert(10..12));
        assert!(s.insert(0..11));
        assert_eq!(s.iter().cloned().collect::<Vec<_>>(), vec![0..12]);
    }

    #[test]
    fn overlapping_finds_only_intersecting_ranges() {
        let mut s = RangeSet::new();
        for i in 0..10 {
            s.insert(i * 10..i * 10 + 5);
        }
        let hit: Vec<_> = s.overlapping(23..41).cloned().collect();
        assert_eq!(hit, vec![20..25, 30..35, 40..45]);
        assert_eq!(s.overlapping(5..10).count(), 0);
        assert_eq!(s.overlapping(0..1000).count(), 10);
    }

    #[test]
    fn contains_min_max() {
        let mut s = RangeSet::new();
        s.insert(3..5);
        s.insert(8..9);
        assert!(s.contains(3) && s.contains(4) && s.contains(8));
        assert!(!s.contains(5) && !s.contains(7) && !s.contains(9));
        assert_eq!((s.min(), s.max()), (Some(3), Some(8)));
    }

    #[test]
    fn remove_splits() {
        let mut s = RangeSet::new();
        s.insert(0..10);
        s.remove(3..5);
        assert_eq!(s.iter().cloned().collect::<Vec<_>>(), vec![0..3, 5..10]);
        s.remove(0..100);
        assert!(s.is_empty());
    }

    #[test]
    fn remove_across_ranges_keeps_outer_ends() {
        let mut s = RangeSet::new();
        s.insert(0..4);
        s.insert(6..8);
        s.insert(10..14);
        s.remove(2..12);
        assert_eq!(s.iter().cloned().collect::<Vec<_>>(), vec![0..2, 12..14]);
        s.remove(4..10);
        assert_eq!(s.iter().cloned().collect::<Vec<_>>(), vec![0..2, 12..14]);
        s.remove(0..2);
        s.remove(13..20);
        assert_eq!(s.iter().cloned().collect::<Vec<_>>(), vec![12..13]);
    }

    #[test]
    fn take_front_in_chunks() {
        let mut s = RangeSet::new();
        s.insert(0..5);
        s.insert(10..12);
        assert_eq!(s.take_front(3), Some(0..3));
        assert_eq!(s.take_front(3), Some(3..5));
        assert_eq!(s.take_front(3), Some(10..12));
        assert_eq!(s.take_front(3), None);
    }
}
