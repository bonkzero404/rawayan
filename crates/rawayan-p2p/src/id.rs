//! A node is named by its Ed25519 public key, the [`NodeId`](crate::id::NodeId),
//! and holds the matching [`SecretKey`](crate::id::SecretKey). Every P2P signature goes through
//! [`SecretKey::sign_with_context`](crate::id::SecretKey::sign_with_context) and
//! [`NodeId::verify_with_context`](crate::id::NodeId::verify_with_context).

use std::fmt::{self, Write as _};
use std::str::FromStr;

use ed25519_dalek::ed25519::signature::MultipartSigner;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use rawayan::proto::random::{OsRandom, Random};
use zeroize::Zeroizing;

/// z-base-32, most significant bit first.
const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

/// Length of the text form: 256 bits in 5-bit characters, the last one
/// carrying 1 key bit and 4 zero padding bits.
pub const NODE_ID_TEXT_LEN: usize = 52;

/// An Ed25519 public key that names a node.
///
/// Every `NodeId` holds the canonical encoding of a point that is not of small
/// order: [`NodeId::from_bytes`] and the [`FromStr`] impl refuse anything else,
/// so two `NodeId`s are the same key exactly when their bytes are equal.
/// [`Display`](fmt::Display) writes the 52-character z-base-32 form.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId([u8; 32]);

/// Why bytes or text are not a [`NodeId`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NodeIdError {
    /// The text is not exactly 52 bytes long.
    Length,
    /// A character outside the lowercase z-base-32 alphabet.
    Character,
    /// The 4 padding bits of the last character are not zero.
    Padding,
    /// The bytes are not the canonical encoding of an Ed25519 point, or the
    /// point has small order.
    Key,
}

impl fmt::Display for NodeIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "node id is not 52 characters",
            Self::Character => "node id has a character outside lowercase z-base-32",
            Self::Padding => "node id has nonzero padding bits",
            Self::Key => "node id is not a valid Ed25519 key",
        })
    }
}

impl std::error::Error for NodeIdError {}

/// What a signature is for. The signed bytes start with the context string,
/// and since each string ends in a zero byte, no message is valid under two
/// contexts (SPEC §12.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignContext {
    /// Relay Auth: `"rawayan-relay-auth-v1\0"` (SPEC §12.4).
    RelayAuth,
    /// Discovery records: `"rawayan-dns-v1\0"` (SPEC §12.8).
    Dns,
}

impl SignContext {
    /// The context string, ending in a zero byte.
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::RelayAuth => b"rawayan-relay-auth-v1\0",
            Self::Dns => b"rawayan-dns-v1\0",
        }
    }
}

impl NodeId {
    /// Checks that `bytes` encode a valid key: a point in canonical form that
    /// is not of small order (`VerifyingKey::is_weak`).
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, NodeIdError> {
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| NodeIdError::Key)?;
        // from_bytes follows ZIP-215 and takes y >= p, a second encoding of a valid key.
        if key.is_weak() || VerifyingKey::from(key.to_edwards()).to_bytes() != *bytes {
            return Err(NodeIdError::Key);
        }
        Ok(Self(*bytes))
    }

    /// The 32 key bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Checks `signature` with `verify_strict` over `context || msg`. `msg`
    /// must be the bytes as received, not a re-encoding. Allocates
    /// `context.len() + msg.len()` bytes, so the caller bounds `msg`.
    pub fn verify_with_context(
        &self,
        context: SignContext,
        msg: &[u8],
        signature: &[u8; 64],
    ) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.0) else {
            return false;
        };
        let ctx = context.as_bytes();
        let mut signed = Vec::with_capacity(ctx.len() + msg.len());
        signed.extend_from_slice(ctx);
        signed.extend_from_slice(msg);
        key.verify_strict(&signed, &Signature::from_bytes(signature))
            .is_ok()
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut acc: u32 = 0;
        let mut bits = 0;
        for &b in &self.0 {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                f.write_char(symbol(acc >> bits))?;
                acc &= (1 << bits) - 1;
            }
        }
        // 256 = 51 * 5 + 1: one bit left, followed by 4 zero padding bits.
        f.write_char(symbol(acc << (5 - bits)))
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({self})")
    }
}

/// The alphabet character for the low 5 bits of `v`.
fn symbol(v: u32) -> char {
    char::from(ALPHABET.get((v & 31) as usize).copied().unwrap_or(b'y'))
}

impl FromStr for NodeId {
    type Err = NodeIdError;

    /// Accepts only the form [`Display`](fmt::Display) writes: 52 lowercase
    /// z-base-32 characters with zero padding bits, naming a valid key.
    fn from_str(s: &str) -> Result<Self, NodeIdError> {
        if s.len() != NODE_ID_TEXT_LEN {
            return Err(NodeIdError::Length);
        }
        let mut out = [0u8; 32];
        let mut slots = out.iter_mut();
        let mut acc: u32 = 0;
        let mut bits = 0;
        for c in s.bytes() {
            let v = ALPHABET
                .iter()
                .position(|&a| a == c)
                .ok_or(NodeIdError::Character)?;
            acc = (acc << 5) | v as u32;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                if let Some(slot) = slots.next() {
                    *slot = (acc >> bits) as u8;
                }
                acc &= (1 << bits) - 1;
            }
        }
        // 260 bits read, 256 stored: the 4 left over are the padding.
        if acc != 0 {
            return Err(NodeIdError::Padding);
        }
        Self::from_bytes(&out)
    }
}

/// The secret half of a node identity: the 32-byte Ed25519 seed. It is
/// zeroized on drop, and `Debug` prints only the [`NodeId`].
#[derive(Clone)]
pub struct SecretKey(SigningKey);

impl SecretKey {
    /// A fresh key from the operating system CSPRNG.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRandom.fill(&mut *seed);
        Self::from_bytes(&seed)
    }

    /// Loads a key from the 32-byte seed that [`SecretKey::to_bytes`] gave.
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// The 32-byte seed, for the application to store.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// The public key of this node.
    pub fn node_id(&self) -> NodeId {
        // A clamped scalar times the base point is never of small order.
        NodeId(self.0.verifying_key().to_bytes())
    }

    /// Signs `context || msg`.
    pub fn sign_with_context(&self, context: SignContext, msg: &[u8]) -> [u8; 64] {
        self.0.multipart_sign(&[context.as_bytes(), msg]).to_bytes()
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey({})", self.node_id())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SecretKey {
        SecretKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn text_roundtrip() {
        for seed in 0..64 {
            let id = key(seed).node_id();
            let text = id.to_string();
            assert_eq!(text.len(), NODE_ID_TEXT_LEN);
            assert!(text.ends_with(['y', 'o']), "{text}");
            assert_eq!(text.parse::<NodeId>(), Ok(id));
            assert_eq!(NodeId::from_bytes(id.as_bytes()), Ok(id));
        }
    }

    #[test]
    fn known_encoding() {
        // RFC 8032 test 1 public key; the text is Python's RFC 4648 base32 with
        // the alphabet swapped, so the bit order is checked independently.
        let id = NodeId::from_bytes(&[
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ])
        .unwrap();
        let text = "47pjoycnsrfmxikm95jh13y88e8qnhzu5kungjpxyepgt7a8krpy";
        assert_eq!(id.to_string(), text);
        assert_eq!(text.parse::<NodeId>(), Ok(id));
    }

    #[test]
    fn nonzero_padding_refused() {
        let text = key(1).node_id().to_string();
        let last = ALPHABET
            .iter()
            .position(|&a| a == *text.as_bytes().last().unwrap())
            .unwrap();
        for pad in 1..16 {
            let mut bad = text[..NODE_ID_TEXT_LEN - 1].to_string();
            bad.push(char::from(ALPHABET[last | pad]));
            assert_eq!(bad.parse::<NodeId>(), Err(NodeIdError::Padding), "{bad}");
        }
    }

    #[test]
    fn uppercase_refused() {
        let text = key(2).node_id().to_string();
        assert_eq!(
            text.to_uppercase().parse::<NodeId>(),
            Err(NodeIdError::Character)
        );
        let i = text.find(|c: char| c.is_ascii_lowercase()).unwrap();
        let mut one = text.clone();
        one.replace_range(i..=i, &text[i..=i].to_uppercase());
        assert_eq!(one.parse::<NodeId>(), Err(NodeIdError::Character));
    }

    #[test]
    fn wrong_length_and_alphabet_refused() {
        let text = key(3).node_id().to_string();
        assert_eq!(text[1..].parse::<NodeId>(), Err(NodeIdError::Length));
        assert_eq!(
            format!("{text}y").parse::<NodeId>(),
            Err(NodeIdError::Length)
        );
        assert_eq!("".parse::<NodeId>(), Err(NodeIdError::Length));
        // 'l', 'v' and '2' are not in the alphabet.
        for c in ["l", "v", "2", "\u{e9}"] {
            let bad = format!("{c}{}", &text[c.len()..]);
            assert_eq!(bad.parse::<NodeId>(), Err(NodeIdError::Character), "{bad}");
        }
    }

    #[test]
    fn small_order_key_refused() {
        // The identity (y = 1) and the order-2 point (y = -1).
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut minus_one = [0xff; 32];
        minus_one[0] = 0xec;
        minus_one[31] = 0x7f;
        for bytes in [identity, minus_one] {
            assert_eq!(NodeId::from_bytes(&bytes), Err(NodeIdError::Key));
            // The same bytes in text form must be refused at parse time too.
            assert_eq!(text_of(&bytes).parse::<NodeId>(), Err(NodeIdError::Key));
        }
    }

    #[test]
    fn non_canonical_encoding_refused() {
        // y + p for small y is a second encoding of the point with that y.
        let mut found = false;
        for y in 2u8..19 {
            let mut canonical = [0u8; 32];
            canonical[0] = y;
            if NodeId::from_bytes(&canonical).is_err() {
                continue;
            }
            let mut alias = [0xff; 32];
            alias[0] = 0xed + y;
            alias[31] = 0x7f;
            assert!(
                VerifyingKey::from_bytes(&alias).is_ok(),
                "dalek decodes y + p"
            );
            assert_eq!(NodeId::from_bytes(&alias), Err(NodeIdError::Key));
            found = true;
        }
        assert!(found, "no y in 2..19 is a valid key");
    }

    /// The text form of any 32 bytes, bypassing the key check.
    fn text_of(bytes: &[u8; 32]) -> String {
        NodeId(*bytes).to_string()
    }

    #[test]
    fn signature_does_not_cross_contexts() {
        let sk = key(4);
        let id = sk.node_id();
        let msg = b"relay id and nonce";
        let sig = sk.sign_with_context(SignContext::RelayAuth, msg);
        assert!(id.verify_with_context(SignContext::RelayAuth, msg, &sig));
        assert!(!id.verify_with_context(SignContext::Dns, msg, &sig));
        // Moving the context into the message does not help either.
        let mut shifted = SignContext::RelayAuth.as_bytes().to_vec();
        shifted.extend_from_slice(msg);
        assert!(!id.verify_with_context(SignContext::Dns, &shifted, &sig));
        assert!(!id.verify_with_context(SignContext::RelayAuth, b"other", &sig));
        assert!(
            !key(5)
                .node_id()
                .verify_with_context(SignContext::RelayAuth, msg, &sig)
        );
        let mut bad = sig;
        bad[0] ^= 1;
        assert!(!id.verify_with_context(SignContext::RelayAuth, msg, &bad));
    }

    #[test]
    fn small_order_r_refused() {
        use ed25519_dalek::Verifier as _;
        // R is the identity and s = k * a, so plain `verify` accepts it and
        // only `verify_strict` refuses it for having a small-order R.
        let sig: [u8; 64] = [
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xec, 0x00, 0xad, 0x12, 0x2d, 0x7d, 0x87, 0xfc, 0xcf, 0xcb,
            0x55, 0xb7, 0x2a, 0x3b, 0x59, 0xdd, 0xd7, 0x97, 0x04, 0xd8, 0x4e, 0xc3, 0x12, 0xfe,
            0xa7, 0x2b, 0x9c, 0x4a, 0x62, 0xe2, 0x31, 0x09,
        ];
        let id = key(4).node_id();
        let msg = b"relay id and nonce";
        let mut signed = SignContext::RelayAuth.as_bytes().to_vec();
        signed.extend_from_slice(msg);
        let vk = VerifyingKey::from_bytes(id.as_bytes()).unwrap();
        assert!(vk.verify(&signed, &Signature::from_bytes(&sig)).is_ok());
        assert!(!id.verify_with_context(SignContext::RelayAuth, msg, &sig));
    }

    #[test]
    fn contexts_end_in_zero_and_are_distinct() {
        let all = [SignContext::RelayAuth, SignContext::Dns];
        for c in all {
            let b = c.as_bytes();
            assert_eq!(b.last(), Some(&0));
            assert_eq!(b.iter().filter(|&&x| x == 0).count(), 1);
        }
        assert_ne!(all[0].as_bytes(), all[1].as_bytes());
    }

    #[test]
    fn secret_key_roundtrip_and_generate() {
        let sk = SecretKey::generate();
        let again = SecretKey::from_bytes(&sk.to_bytes());
        assert_eq!(sk.node_id(), again.node_id());
        assert_ne!(SecretKey::generate().node_id(), sk.node_id());
        assert!(!format!("{sk:?}").contains(&format!("{:?}", *sk.to_bytes())));
    }
}
