//! Connection IDs (RFC 9000 §5.1).

use std::fmt;

/// QUIC v1 connection IDs are at most 20 bytes (RFC 9000 §17.2).
pub const MAX_CID_LEN: usize = 20;

/// Fixed-size, allocation-free connection ID. Bytes past `len` stay zero, so
/// the derived `Eq`/`Hash` are correct.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ConnectionId {
    len: u8,
    bytes: [u8; MAX_CID_LEN],
}

impl ConnectionId {
    /// `None` if `b` is longer than [`MAX_CID_LEN`].
    pub fn new(b: &[u8]) -> Option<Self> {
        let mut bytes = [0u8; MAX_CID_LEN];
        bytes.get_mut(..b.len())?.copy_from_slice(b);
        Some(Self {
            len: b.len() as u8,
            bytes,
        })
    }

    /// The ID's bytes, `len()` of them.
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }

    /// Length in bytes, 0 to [`MAX_CID_LEN`].
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// Whether this is the zero-length ID.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl fmt::Debug for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Cid(")?;
        for b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn bounds() {
        assert!(ConnectionId::new(&[0; 21]).is_none());
        let c = ConnectionId::new(&[1, 2, 3]).unwrap();
        assert_eq!(c.as_slice(), &[1, 2, 3]);
        assert_eq!(ConnectionId::new(&[]).unwrap().len(), 0);
    }
}
