//! Bounds-checked reader and QUIC variable-length integers (RFC 9000 §16).

use crate::error::DecodeError;

/// Largest value a varint can carry: 2^62 - 1.
pub const VARINT_MAX: u64 = (1 << 62) - 1;

/// Cursor over untrusted bytes. Every read is bounds-checked; nothing panics.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Starts at the first byte of `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    /// Bytes not read yet.
    pub fn remaining(&self) -> usize {
        self.buf.len()
    }

    /// Whether every byte has been read.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Unread bytes, without consuming them.
    pub fn rest(&self) -> &'a [u8] {
        self.buf
    }

    /// Takes the next `n` bytes, or fails without consuming any.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (head, tail) = self
            .buf
            .split_at_checked(n)
            .ok_or(DecodeError::UnexpectedEnd)?;
        self.buf = tail;
        Ok(head)
    }

    /// Takes the next `N` bytes as an array, or fails without consuming any.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let (head, tail) = self
            .buf
            .split_first_chunk::<N>()
            .ok_or(DecodeError::UnexpectedEnd)?;
        self.buf = tail;
        Ok(*head)
    }

    /// Takes one byte.
    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        let [b] = self.array()?;
        Ok(b)
    }

    /// Takes a big-endian `u32`.
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Accepts non-minimal encodings, as RFC 9000 §16 allows.
    pub fn varint(&mut self) -> Result<u64, DecodeError> {
        let [first] = self.array()?;
        let len = 1usize << (first >> 6);
        let mut v = u64::from(first & 0x3f);
        for &b in self.bytes(len - 1)? {
            v = (v << 8) | u64::from(b);
        }
        Ok(v)
    }

    /// Varint length prefix followed by that many bytes.
    pub fn varint_prefixed(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = usize::try_from(self.varint()?).map_err(|_| DecodeError::UnexpectedEnd)?;
        self.bytes(len)
    }

    /// One-byte length prefix followed by that many bytes (CID fields).
    pub fn u8_prefixed(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = usize::from(self.u8()?);
        self.bytes(len)
    }
}

/// Bytes needed for the minimal encoding of `v`.
pub const fn varint_size(v: u64) -> usize {
    match v {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

/// Appends the minimal encoding of `v`.
///
/// # Panics
/// If `v > VARINT_MAX`. Values decoded from the wire are always in range, so
/// this only fires on a local logic bug.
pub fn put_varint(out: &mut Vec<u8>, v: u64) {
    assert!(v <= VARINT_MAX, "varint out of range: {v}");
    match varint_size(v) {
        1 => out.push(v as u8),
        2 => out.extend_from_slice(&(v as u16 | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&(v as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Varint length prefix followed by `data`.
pub fn put_varint_prefixed(out: &mut Vec<u8>, data: &[u8]) {
    put_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    // RFC 9000 Appendix A.1 sample encodings.
    #[test]
    fn rfc_varint_vectors() {
        let cases: &[(&[u8], u64)] = &[
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
            (&[0x40, 0x25], 37), // non-minimal, still valid
        ];
        for &(bytes, value) in cases {
            let mut r = Reader::new(bytes);
            assert_eq!(r.varint().unwrap(), value);
            assert!(r.is_empty());
        }
    }

    #[test]
    fn varint_roundtrip_boundaries() {
        for v in [
            0,
            63,
            64,
            16_383,
            16_384,
            0x3fff_ffff,
            0x4000_0000,
            VARINT_MAX,
        ] {
            let mut out = Vec::new();
            put_varint(&mut out, v);
            assert_eq!(out.len(), varint_size(v));
            assert_eq!(Reader::new(&out).varint().unwrap(), v);
        }
    }

    #[test]
    fn truncated_varint_is_error() {
        assert_eq!(
            Reader::new(&[0x80, 0x01]).varint(),
            Err(DecodeError::UnexpectedEnd)
        );
        assert_eq!(Reader::new(&[]).varint(), Err(DecodeError::UnexpectedEnd));
    }

    #[test]
    #[should_panic(expected = "varint out of range")]
    fn put_varint_rejects_overflow() {
        put_varint(&mut Vec::new(), VARINT_MAX + 1);
    }
}
