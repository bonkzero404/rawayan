//! Explicit Congestion Notification (RFC 9000 §13.4 and Appendix A.4, RFC 9002 §7.1).
//!
//! A connection marks ECT(0) on its first datagrams, checks the counts the
//! peer reports in ACK frames, keeps marking once they add up, and stops for
//! good when they do not. A rise in the CE count is a congestion event.

pub use crate::frame::EcnCounts;

/// The ECN field of an IP packet. Where an `Option` holds one, `None` means
/// Not-ECT, or that the platform cannot tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcnCodepoint {
    /// ECT(0).
    Ect0,
    /// ECT(1).
    Ect1,
    /// Congestion Experienced.
    Ce,
}

impl EcnCodepoint {
    pub(crate) fn count(self, counts: &mut EcnCounts) {
        let n = match self {
            Self::Ect0 => &mut counts.ect0,
            Self::Ect1 => &mut counts.ect1,
            Self::Ce => &mut counts.ce,
        };
        *n = n.saturating_add(1);
    }
}

/// Why ECN validation failed (RFC 9000 §13.4.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcnFailure {
    /// An ACK of marked packets had no ECN counts: the path cleared the marks, or the peer does not report them.
    MissingCounts,
    /// A count went down.
    Decreased,
    /// ECT(0) and CE grew by less than the marked packets the ACK newly acknowledged.
    TooFewMarks,
    /// More ECT(0) and CE marks than packets we marked.
    TooManyMarks,
    /// An ECT(1) count, though we only send ECT(0).
    Ect1,
}

/// ECN state of the path (RFC 9000 Appendix A.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcnState {
    /// Marking the first datagrams: `left` more get ECT(0), unless a PTO fires first.
    Testing {
        /// Datagrams still to mark.
        left: u8,
    },
    /// Testing ended before an ACK validated a marked packet; nothing is marked until one does.
    Unknown,
    /// Validated; every datagram gets ECT(0).
    Capable,
    /// Validation failed; nothing is marked for the rest of the connection.
    Failed(EcnFailure),
}

/// Datagrams marked while testing a path, the bound RFC 9000 §13.4.2 suggests.
const TESTING_DATAGRAMS: u8 = 10;

impl EcnState {
    pub(crate) const fn new() -> Self {
        Self::Testing {
            left: TESTING_DATAGRAMS,
        }
    }

    pub(crate) fn marking(self) -> bool {
        matches!(self, Self::Testing { .. } | Self::Capable)
    }

    /// `n` datagrams went out marked.
    pub(crate) fn on_marked(&mut self, n: usize) {
        if let Self::Testing { left } = *self {
            *self = match left.checked_sub(u8::try_from(n).unwrap_or(u8::MAX)) {
                Some(left @ 1..) => Self::Testing { left },
                _ => Self::Unknown,
            };
        }
    }
}

/// Checks the counts in an ACK that raised the largest acknowledged (RFC 9000
/// §13.4.2.1) against `base`, the counts of the last ACK that passed, and
/// returns how much CE grew. `newly_marked` is the ECT(0) packets this ACK
/// newly acknowledges, `sent` all ECT(0) packets sent in the space.
pub(crate) fn validate(
    base: EcnCounts,
    got: EcnCounts,
    newly_marked: u64,
    sent: u64,
) -> Result<u64, EcnFailure> {
    if got.ect1 != 0 {
        return Err(EcnFailure::Ect1);
    }
    let (Some(ect0), Some(ce)) = (got.ect0.checked_sub(base.ect0), got.ce.checked_sub(base.ce))
    else {
        return Err(EcnFailure::Decreased);
    };
    if ect0.saturating_add(ce) < newly_marked {
        return Err(EcnFailure::TooFewMarks);
    }
    // Routers set CE only on ECT packets (RFC 3168 §5), so CE counts against what we marked too.
    if got.ect0.saturating_add(got.ce) > sent {
        return Err(EcnFailure::TooManyMarks);
    }
    Ok(ce)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(ect0: u64, ect1: u64, ce: u64) -> EcnCounts {
        EcnCounts { ect0, ect1, ce }
    }

    #[test]
    fn validation_checks_each_rule() {
        let base = counts(4, 0, 1);
        assert_eq!(validate(base, counts(6, 0, 2), 3, 10), Ok(1));
        // Lost ACKs let counts run ahead of what one ACK acknowledges.
        assert_eq!(validate(base, counts(9, 0, 1), 1, 10), Ok(0));
        assert_eq!(
            validate(base, counts(3, 0, 5), 0, 10),
            Err(EcnFailure::Decreased)
        );
        assert_eq!(
            validate(base, counts(5, 0, 0), 0, 10),
            Err(EcnFailure::Decreased)
        );
        assert_eq!(
            validate(base, counts(5, 0, 1), 2, 10),
            Err(EcnFailure::TooFewMarks)
        );
        assert_eq!(
            validate(base, counts(8, 0, 3), 1, 10),
            Err(EcnFailure::TooManyMarks)
        );
        assert_eq!(
            validate(base, counts(6, 1, 1), 1, 10),
            Err(EcnFailure::Ect1)
        );
    }

    #[test]
    fn extreme_counts_fail_without_overflow() {
        let max = counts(u64::MAX, 0, u64::MAX);
        assert_eq!(
            validate(EcnCounts::default(), max, 1, u64::MAX - 1),
            Err(EcnFailure::TooManyMarks)
        );
        assert_eq!(
            validate(max, EcnCounts::default(), 0, u64::MAX),
            Err(EcnFailure::Decreased)
        );
        assert_eq!(
            validate(EcnCounts::default(), counts(0, u64::MAX, 0), 0, 0),
            Err(EcnFailure::Ect1)
        );
        assert_eq!(
            validate(EcnCounts::default(), counts(0, 0, 0), u64::MAX, u64::MAX),
            Err(EcnFailure::TooFewMarks)
        );
    }

    #[test]
    fn testing_marks_ten_datagrams() {
        let mut s = EcnState::new();
        for _ in 0..9 {
            s.on_marked(1);
            assert!(s.marking());
        }
        s.on_marked(1);
        assert_eq!(s, EcnState::Unknown);
        assert!(!s.marking());
        let mut s = EcnState::new();
        s.on_marked(64);
        assert_eq!(s, EcnState::Unknown, "a large GSO batch ends testing");
        let mut s = EcnState::Capable;
        s.on_marked(usize::MAX);
        assert_eq!(s, EcnState::Capable);
    }

    #[test]
    fn codepoints_count_where_they_belong() {
        let mut c = EcnCounts::default();
        EcnCodepoint::Ect0.count(&mut c);
        EcnCodepoint::Ce.count(&mut c);
        EcnCodepoint::Ce.count(&mut c);
        EcnCodepoint::Ect1.count(&mut c);
        assert_eq!(c, counts(1, 1, 2));
        let mut full = counts(u64::MAX, 0, 0);
        EcnCodepoint::Ect0.count(&mut full);
        assert_eq!(full.ect0, u64::MAX);
    }
}
