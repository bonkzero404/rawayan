//! QUIC packet protection (RFC 9001 §5): key derivation, AEAD, header
//! protection, key update and the Retry integrity tag.
//!
//! rustls runs the handshake and the key schedule, then calls back into the
//! key types here (through [`crate::tls::provider`]) for every packet.

use std::ops::Range;

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use aes_gcm::aead::{AeadCore, AeadInOut};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20::cipher::{KeyIvInit, StreamCipherCore};
use chacha20::variants::Ietf;
use chacha20::{ChaChaCore, R20};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use rustls::quic::{self, DirectionalKeys};
use sha2::{Sha256, Sha384};
use zeroize::{Zeroize, Zeroizing};

use crate::packet::{HP_SAMPLE_LEN, decode_packet_number};

/// QUIC v1 Initial salt (RFC 9001 §5.2).
pub const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// Retry integrity key and nonce for QUIC v1 (RFC 9001 §5.8).
const RETRY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// Every QUIC v1 AEAD has a 16-byte tag.
pub const TAG_LEN: usize = 16;
const IV_LEN: usize = 12;
const MAX_HASH_LEN: usize = 48;

/// Why packet protection could not be removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Packet too short or otherwise not decryptable. Drop it.
    Malformed,
    /// AEAD tag mismatch. Drop it and count it toward the integrity limit.
    Auth,
    /// Decrypted fine but reserved header bits are set: PROTOCOL_VIOLATION
    /// (RFC 9000 §17.2, §17.3.1).
    ReservedBits,
}

/// TLS 1.3 cipher suites usable with QUIC v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// TLS_AES_128_GCM_SHA256.
    Aes128Gcm,
    /// TLS_AES_256_GCM_SHA384.
    Aes256Gcm,
    /// TLS_CHACHA20_POLY1305_SHA256.
    ChaCha20Poly1305,
}

impl Suite {
    fn hash_len(self) -> usize {
        match self {
            Self::Aes256Gcm => 48,
            Self::Aes128Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// Packets one key may protect before a key update is required
    /// (RFC 9001 §6.6). ChaCha20's limit exceeds 2^62 packets, so it never binds.
    pub const fn confidentiality_limit(self) -> u64 {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => 1 << 23,
            Self::ChaCha20Poly1305 => u64::MAX,
        }
    }

    /// Forged packets tolerated across all keys before AEAD_LIMIT_REACHED.
    pub const fn integrity_limit(self) -> u64 {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => 1 << 52,
            Self::ChaCha20Poly1305 => 1 << 36,
        }
    }
}

/// A TLS traffic secret. Zeroized on drop.
pub struct Secret {
    suite: Suite,
    len: u8,
    bytes: [u8; MAX_HASH_LEN],
}

impl Secret {
    /// `None` unless `bytes` is exactly the suite's hash length.
    pub fn new(suite: Suite, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != suite.hash_len() {
            return None;
        }
        let mut out = [0u8; MAX_HASH_LEN];
        out.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self {
            suite,
            len: bytes.len() as u8,
            bytes: out,
        })
    }

    /// The cipher suite this secret belongs to.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }

    fn expand(&self, label: &[u8], out: &mut [u8]) {
        expand_label(self.suite, self.as_slice(), label, out);
    }

    /// Secret for the next key phase (RFC 9001 §6.1). Header protection keys
    /// do not change on key update, so keep the old [`HeaderKey`].
    pub fn next(&self) -> Self {
        let mut bytes = [0u8; MAX_HASH_LEN];
        let len = self.suite.hash_len();
        self.expand(b"quic ku", bytes.get_mut(..len).unwrap_or_default());
        Self {
            suite: self.suite,
            len: self.len,
            bytes,
        }
    }

    fn derive<const N: usize>(&self, label: &[u8]) -> Zeroizing<[u8; N]> {
        let mut out = Zeroizing::new([0u8; N]);
        self.expand(label, &mut *out);
        out
    }

    /// Derives the AEAD key and IV (labels "quic key" and "quic iv", RFC 9001 §5.1).
    pub fn packet_key(&self) -> PacketKey {
        #[cfg(all(
            feature = "graviola-aead",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if fast_available() {
            let iv = *self.derive::<IV_LEN>(b"quic iv");
            let made = match self.suite {
                Suite::Aes128Gcm => {
                    PacketKey::new_with(self.suite, &*self.derive::<16>(b"quic key"), &iv, true)
                }
                _ => PacketKey::new_with(self.suite, &*self.derive::<32>(b"quic key"), &iv, true),
            };
            if let Some(key) = made {
                return key;
            }
        }
        let aead = match self.suite {
            Suite::Aes128Gcm => {
                Aead::Aes128(Aes128Gcm::new(&(*self.derive::<16>(b"quic key")).into()))
            }
            Suite::Aes256Gcm => {
                Aead::Aes256(Aes256Gcm::new(&(*self.derive::<32>(b"quic key")).into()))
            }
            Suite::ChaCha20Poly1305 => Aead::ChaCha(ChaCha20Poly1305::new(
                &(*self.derive::<32>(b"quic key")).into(),
            )),
        };
        PacketKey {
            suite: self.suite,
            aead,
            iv: *self.derive::<IV_LEN>(b"quic iv"),
        }
    }

    /// Derives the header protection key (label "quic hp", RFC 9001 §5.4).
    pub fn header_key(&self) -> HeaderKey {
        HeaderKey(match self.suite {
            Suite::Aes128Gcm => Hp::Aes128(Aes128::new(&(*self.derive::<16>(b"quic hp")).into())),
            Suite::Aes256Gcm => Hp::Aes256(Aes256::new(&(*self.derive::<32>(b"quic hp")).into())),
            Suite::ChaCha20Poly1305 => Hp::ChaCha(self.derive::<32>(b"quic hp")),
        })
    }

    /// Derives both the packet key and the header key.
    pub fn keys(&self) -> DirectionalKeys {
        DirectionalKeys {
            packet: Box::new(self.packet_key()),
            header: Box::new(self.header_key()),
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// HKDF-Expand-Label from TLS 1.3 (RFC 8446 §7.1) with an empty context.
fn expand_label(suite: Suite, secret: &[u8], label: &[u8], out: &mut [u8]) {
    let mut info = Vec::with_capacity(4 + 6 + label.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let ok = match suite {
        Suite::Aes256Gcm => {
            Hkdf::<Sha384>::from_prk(secret).is_ok_and(|h| h.expand(&info, out).is_ok())
        }
        _ => Hkdf::<Sha256>::from_prk(secret).is_ok_and(|h| h.expand(&info, out).is_ok()),
    };
    // Secret lengths are enforced by `Secret::new`, outputs are <= 48 bytes.
    assert!(ok, "HKDF-Expand-Label with invalid lengths");
}

/// The two Initial secrets. Anyone who sees the client's first packet can derive them.
pub struct InitialSecrets {
    /// Protects packets the client sends.
    pub client: Secret,
    /// Protects packets the server sends.
    pub server: Secret,
}

/// Initial secrets derived from the client's first Destination CID (RFC 9001 §5.2).
pub fn initial_secrets(dcid: &[u8]) -> InitialSecrets {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&INITIAL_SALT_V1), dcid);
    let derive = |label: &[u8]| {
        let mut bytes = [0u8; MAX_HASH_LEN];
        expand_label(
            Suite::Aes128Gcm,
            &prk,
            label,
            bytes.get_mut(..32).unwrap_or_default(),
        );
        Secret {
            suite: Suite::Aes128Gcm,
            len: 32,
            bytes,
        }
    };
    InitialSecrets {
        client: derive(b"client in"),
        server: derive(b"server in"),
    }
}

// A connection holds only a handful of keys, so variant size does not matter.
#[allow(clippy::large_enum_variant)]
enum Aead {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
    /// graviola's AES-GCM, for 16 and 32 byte keys.
    #[cfg(all(
        feature = "graviola-aead",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    FastAes(graviola::aead::AesGcm),
    #[cfg(all(
        feature = "graviola-aead",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    FastChaCha(graviola::aead::ChaCha20Poly1305),
}

/// Whether graviola may run on this CPU. graviola asserts its own feature set on every call,
/// so a CPU it rejects would panic; its answer is the gate, plus BMI2 for the `mulx` its
/// bignum code uses. A CPU that fails keeps the RustCrypto code.
#[cfg(all(feature = "graviola", target_arch = "x86_64"))]
pub(crate) fn fast_available() -> bool {
    graviola::util::is_cpu_supported() && std::arch::is_x86_feature_detected!("bmi2")
}

#[cfg(all(feature = "graviola", target_arch = "aarch64"))]
pub(crate) fn fast_available() -> bool {
    graviola::util::is_cpu_supported()
}

#[cfg(not(all(
    feature = "graviola",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub(crate) fn fast_available() -> bool {
    false
}

/// Opens each differential test: a CPU that fails `fast_available` fails it, so a skipped comparison never reads as a pass.
/// `RAWAYAN_ALLOW_NO_GRAVIOLA` allows the skip.
#[cfg(all(
    test,
    feature = "graviola",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn require_fast() -> bool {
    if fast_available() {
        return true;
    }
    assert!(
        std::env::var_os("RAWAYAN_ALLOW_NO_GRAVIOLA").is_some(),
        "graviola feature is on but this CPU fails fast_available(); set RAWAYAN_ALLOW_NO_GRAVIOLA=1 to skip"
    );
    false
}

/// AEAD key plus IV for one direction and key phase.
pub struct PacketKey {
    suite: Suite,
    aead: Aead,
    iv: [u8; IV_LEN],
}

impl Drop for PacketKey {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl PacketKey {
    /// Key from raw bytes, as rustls hands them over. `None` on a length
    /// that does not fit `suite`.
    pub fn new(suite: Suite, key: &[u8], iv: &[u8]) -> Option<Self> {
        Self::new_with(suite, key, iv, fast_available())
    }

    /// [`Self::new`] with the backend named: `fast` asks for graviola and needs the `graviola`
    /// feature and a CPU that has what it uses.
    fn new_with(suite: Suite, key: &[u8], iv: &[u8], fast: bool) -> Option<Self> {
        #[cfg(all(
            feature = "graviola-aead",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if fast {
            let aead = match (suite, key.len()) {
                (Suite::Aes128Gcm, 16) | (Suite::Aes256Gcm, 32) => {
                    Aead::FastAes(graviola::aead::AesGcm::new(key))
                }
                (Suite::ChaCha20Poly1305, 32) => {
                    Aead::FastChaCha(graviola::aead::ChaCha20Poly1305::new(key.try_into().ok()?))
                }
                _ => return None,
            };
            return Some(Self {
                suite,
                aead,
                iv: iv.try_into().ok()?,
            });
        }
        let _ = fast;
        let aead = match suite {
            Suite::Aes128Gcm => Aead::Aes128(Aes128Gcm::new_from_slice(key).ok()?),
            Suite::Aes256Gcm => Aead::Aes256(Aes256Gcm::new_from_slice(key).ok()?),
            Suite::ChaCha20Poly1305 => Aead::ChaCha(ChaCha20Poly1305::new_from_slice(key).ok()?),
        };
        Some(Self {
            suite,
            aead,
            iv: iv.try_into().ok()?,
        })
    }

    /// IV XOR left-padded packet number (RFC 9001 §5.3).
    fn nonce(&self, pn: u64) -> [u8; IV_LEN] {
        let mut nonce = self.iv;
        for (n, p) in nonce.iter_mut().rev().zip(pn.to_le_bytes()) {
            *n ^= p;
        }
        nonce
    }

    fn seal(
        &self,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        let nonce = self.nonce(pn);
        match &self.aead {
            Aead::Aes128(a) => seal_with(a, &nonce, header, payload),
            Aead::Aes256(a) => seal_with(a, &nonce, header, payload),
            Aead::ChaCha(a) => seal_with(a, &nonce, header, payload),
            #[cfg(all(
                feature = "graviola-aead",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            Aead::FastAes(a) => {
                let mut tag = [0u8; TAG_LEN];
                a.encrypt(&nonce, header, payload, &mut tag);
                Ok(tag)
            }
            #[cfg(all(
                feature = "graviola-aead",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            Aead::FastChaCha(a) => {
                let mut tag = [0u8; TAG_LEN];
                a.encrypt(&nonce, header, payload, &mut tag);
                Ok(tag)
            }
        }
    }

    fn open(
        &self,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
        tag: &[u8],
    ) -> Result<(), CryptoError> {
        let nonce = self.nonce(pn);
        match &self.aead {
            Aead::Aes128(a) => open_with(a, &nonce, header, payload, tag),
            Aead::Aes256(a) => open_with(a, &nonce, header, payload, tag),
            Aead::ChaCha(a) => open_with(a, &nonce, header, payload, tag),
            #[cfg(all(
                feature = "graviola-aead",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            Aead::FastAes(a) => a
                .decrypt(&nonce, header, payload, tag)
                .map_err(|_| CryptoError::Auth),
            #[cfg(all(
                feature = "graviola-aead",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            Aead::FastChaCha(a) => a
                .decrypt(&nonce, header, payload, tag)
                .map_err(|_| CryptoError::Auth),
        }
    }
}

impl quic::PacketKey for PacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, rustls::Error> {
        let tag = self
            .seal(packet_number, header, payload)
            .map_err(|_| rustls::Error::EncryptError)?;
        Ok(quic::Tag::from(&tag[..]))
    }

    /// `payload` ends with the tag; the plaintext is returned without it.
    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        let split = payload
            .len()
            .checked_sub(TAG_LEN)
            .ok_or(rustls::Error::DecryptError)?;
        let (body, tag) = payload.split_at_mut(split);
        self.open(packet_number, header, body, tag)
            .map_err(|_| rustls::Error::DecryptError)?;
        Ok(body)
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        self.suite.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.suite.integrity_limit()
    }
}

fn seal_with<A: AeadInOut>(
    a: &A,
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], CryptoError> {
    let nonce = aes_gcm::aead::Nonce::<A>::try_from(nonce).map_err(|_| CryptoError::Malformed)?;
    let tag = a
        .encrypt_inout_detached(&nonce, aad, buf.into())
        .map_err(|_| CryptoError::Malformed)?;
    tag.as_slice()
        .try_into()
        .map_err(|_| CryptoError::Malformed)
}

fn open_with<A: AeadInOut + AeadCore>(
    a: &A,
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8],
) -> Result<(), CryptoError> {
    let nonce = aes_gcm::aead::Nonce::<A>::try_from(nonce).map_err(|_| CryptoError::Malformed)?;
    let tag = aes_gcm::aead::Tag::<A>::try_from(tag).map_err(|_| CryptoError::Malformed)?;
    a.decrypt_inout_detached(&nonce, aad, buf.into(), &tag)
        .map_err(|_| CryptoError::Auth)
}

/// Header protection key (RFC 9001 §5.4). Unchanged across key updates.
pub struct HeaderKey(Hp);

#[allow(clippy::large_enum_variant)]
enum Hp {
    Aes128(Aes128),
    Aes256(Aes256),
    ChaCha(Zeroizing<[u8; 32]>),
}

impl HeaderKey {
    /// Key from raw bytes, as rustls hands them over.
    pub fn new(suite: Suite, key: &[u8]) -> Option<Self> {
        Some(Self(match suite {
            Suite::Aes128Gcm => Hp::Aes128(Aes128::new_from_slice(key).ok()?),
            Suite::Aes256Gcm => Hp::Aes256(Aes256::new_from_slice(key).ok()?),
            Suite::ChaCha20Poly1305 => Hp::ChaCha(Zeroizing::new(key.try_into().ok()?)),
        }))
    }

    /// Five mask bytes: one for the first header byte, four for the packet number.
    pub fn mask(&self, sample: &[u8; HP_SAMPLE_LEN]) -> [u8; 5] {
        let mut out = [0u8; 5];
        match &self.0 {
            Hp::Aes128(k) => aes_mask(k, sample, &mut out),
            Hp::Aes256(k) => aes_mask(k, sample, &mut out),
            Hp::ChaCha(key) => {
                // RFC 9001 §5.4.4: counter = sample[0..4] little-endian, nonce = sample[4..16].
                let (counter, nonce) = sample.split_first_chunk::<4>().unwrap_or((&[0; 4], &[]));
                // The core skips the stream wrapper's end-of-keystream check, which
                // panics at counter 0xffffffff although that block is valid.
                if let Ok(nonce) = <[u8; 12]>::try_from(nonce) {
                    let mut core = ChaChaCore::<R20, Ietf>::new(&(**key).into(), &nonce.into());
                    core.set_block_pos(u32::from_le_bytes(*counter));
                    let mut block = Default::default();
                    core.write_keystream_block(&mut block);
                    for (o, k) in out.iter_mut().zip(block.iter()) {
                        *o = *k;
                    }
                    block.as_mut_slice().zeroize();
                }
            }
        }
        out
    }

    /// `masked` says whether `first` still carries protection, which decides
    /// where the packet number length is read from.
    fn xor(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
        masked: bool,
    ) -> Result<(), rustls::Error> {
        let sample: &[u8; HP_SAMPLE_LEN] = sample.try_into().map_err(|_| {
            rustls::Error::General("header protection sample must be 16 bytes".into())
        })?;
        if packet_number.len() > 4 {
            return Err(rustls::Error::General(
                "packet number longer than 4 bytes".into(),
            ));
        }
        let [m0, pn_mask @ ..] = self.mask(sample);
        let (bits, _) = first_byte_bits(*first);
        let plain_first = if masked { *first ^ (m0 & bits) } else { *first };
        let pn_len = usize::from(plain_first & 0x03) + 1;
        *first ^= m0 & bits;
        for (b, m) in packet_number.iter_mut().zip(pn_mask).take(pn_len) {
            *b ^= m;
        }
        Ok(())
    }
}

impl quic::HeaderProtectionKey for HeaderKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        self.xor(sample, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        self.xor(sample, first, packet_number, true)
    }

    fn sample_len(&self) -> usize {
        HP_SAMPLE_LEN
    }
}

fn aes_mask<C: BlockCipherEncrypt<BlockSize = aes::cipher::consts::U16>>(
    cipher: &C,
    sample: &[u8; HP_SAMPLE_LEN],
    out: &mut [u8; 5],
) {
    let mut block = aes::Block::from(*sample);
    cipher.encrypt_block(&mut block);
    if let Some(head) = block.first_chunk::<5>() {
        *out = *head;
    }
}

/// First-byte bits covered by header protection, and reserved bits that must
/// be zero after removing it.
fn first_byte_bits(first: u8) -> (u8, u8) {
    if first & 0x80 != 0 {
        (0x0f, 0x0c)
    } else {
        (0x1f, 0x18)
    }
}

fn sample_at(packet: &[u8], pn_offset: usize) -> Result<[u8; HP_SAMPLE_LEN], CryptoError> {
    let start = pn_offset.checked_add(4).ok_or(CryptoError::Malformed)?;
    let end = start
        .checked_add(HP_SAMPLE_LEN)
        .ok_or(CryptoError::Malformed)?;
    packet
        .get(start..end)
        .and_then(|s| s.try_into().ok())
        .ok_or(CryptoError::Malformed)
}

/// Splits off the first byte and the packet number field (`pn_len` bytes).
fn first_and_pn(
    packet: &mut [u8],
    pn_offset: usize,
    pn_len: usize,
) -> Result<(&mut u8, &mut [u8]), CryptoError> {
    let (first, rest) = packet.split_first_mut().ok_or(CryptoError::Malformed)?;
    let start = pn_offset.checked_sub(1).ok_or(CryptoError::Malformed)?;
    let end = start.checked_add(pn_len).ok_or(CryptoError::Malformed)?;
    let pn = rest.get_mut(start..end).ok_or(CryptoError::Malformed)?;
    Ok((first, pn))
}

/// Protects a fully built packet in place.
///
/// Layout of `packet`: header with the truncated packet number at `pn_offset`
/// (its length in the low two bits of byte 0), then the plaintext payload,
/// then [`TAG_LEN`] spare bytes for the tag. Packet number plus payload must be
/// at least 4 bytes so a full sample exists; pad with PADDING frames if not.
pub fn protect(
    packet: &mut [u8],
    pn_offset: usize,
    pn: u64,
    keys: &DirectionalKeys,
) -> Result<(), CryptoError> {
    let first = *packet.first().ok_or(CryptoError::Malformed)?;
    let pn_len = usize::from(first & 0x03) + 1;
    let header_len = pn_offset
        .checked_add(pn_len)
        .ok_or(CryptoError::Malformed)?;
    let (header, rest) = packet
        .split_at_mut_checked(header_len)
        .ok_or(CryptoError::Malformed)?;
    let tag_at = rest
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(CryptoError::Malformed)?;
    let (payload, tag_slot) = rest.split_at_mut(tag_at);
    let tag = keys
        .packet
        .encrypt_in_place(pn, header, payload)
        .map_err(|_| CryptoError::Malformed)?;
    if tag.as_ref().len() != TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    tag_slot.copy_from_slice(tag.as_ref());

    let sample = sample_at(packet, pn_offset)?;
    let (first, pn_field) = first_and_pn(packet, pn_offset, pn_len)?;
    keys.header
        .encrypt_in_place(&sample, first, pn_field)
        .map_err(|_| CryptoError::Malformed)
}

/// Result of removing header protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unmasked {
    /// Full packet number, expanded from the truncated field.
    pub pn: u64,
    /// Length of the packet number field: 1 to 4 bytes.
    pub pn_len: usize,
    /// Key phase bit of a short header; always false for long headers.
    pub key_phase: bool,
}

/// Removes header protection in place and recovers the full packet number.
/// Choose the packet key from `key_phase`, then call [`open_payload`].
pub fn unprotect_header(
    packet: &mut [u8],
    pn_offset: usize,
    header_key: &dyn quic::HeaderProtectionKey,
    largest_pn: Option<u64>,
) -> Result<Unmasked, CryptoError> {
    let sample = sample_at(packet, pn_offset)?;
    // The sample sits 4 bytes past `pn_offset`, so a 4-byte field always exists.
    let (first, pn_field) = first_and_pn(packet, pn_offset, 4)?;
    header_key
        .decrypt_in_place(&sample, first, pn_field)
        .map_err(|_| CryptoError::Malformed)?;
    let first = *first;
    let pn_len = usize::from(first & 0x03) + 1;
    let truncated = pn_field
        .get(..pn_len)
        .ok_or(CryptoError::Malformed)?
        .iter()
        .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    Ok(Unmasked {
        pn: decode_packet_number(largest_pn, truncated, pn_len),
        pn_len,
        key_phase: first & 0x80 == 0 && first & 0x04 != 0,
    })
}

/// Verifies and decrypts the payload in place, after [`unprotect_header`].
/// Returns the plaintext range inside `packet`.
pub fn open_payload(
    packet: &mut [u8],
    pn_offset: usize,
    unmasked: Unmasked,
    key: &dyn quic::PacketKey,
) -> Result<Range<usize>, CryptoError> {
    let header_len = pn_offset
        .checked_add(unmasked.pn_len)
        .ok_or(CryptoError::Malformed)?;
    let (header, payload) = packet
        .split_at_mut_checked(header_len)
        .ok_or(CryptoError::Malformed)?;
    if payload.len() < TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    let plain_len = key
        .decrypt_in_place(unmasked.pn, header, payload)
        .map_err(|_| CryptoError::Auth)?
        .len();
    let first = header.first().copied().unwrap_or_default();
    if first & first_byte_bits(first).1 != 0 {
        return Err(CryptoError::ReservedBits);
    }
    Ok(header_len..header_len + plain_len)
}

/// [`unprotect_header`] plus [`open_payload`] for long header packets, which have no key phase.
pub fn unprotect(
    packet: &mut [u8],
    pn_offset: usize,
    keys: &DirectionalKeys,
    largest_pn: Option<u64>,
) -> Result<(u64, Range<usize>), CryptoError> {
    let unmasked = unprotect_header(packet, pn_offset, keys.header.as_ref(), largest_pn)?;
    let payload = open_payload(packet, pn_offset, unmasked, keys.packet.as_ref())?;
    Ok((unmasked.pn, payload))
}

/// Retry integrity tag over the pseudo-packet (RFC 9001 §5.8).
/// `retry` is the Retry packet without its trailing tag.
pub fn retry_tag(odcid: &[u8], retry: &[u8]) -> [u8; TAG_LEN] {
    let mut pseudo = Vec::with_capacity(1 + odcid.len() + retry.len());
    pseudo.push(odcid.len() as u8);
    pseudo.extend_from_slice(odcid);
    pseudo.extend_from_slice(retry);
    let aead = Aes128Gcm::new(&RETRY_KEY_V1.into());
    seal_with(&aead, &RETRY_NONCE_V1, &pseudo, &mut []).unwrap_or_default()
}

/// Checks the tag at the end of a whole Retry packet. AEAD tag verification
/// is constant time.
pub fn verify_retry(odcid: &[u8], packet: &[u8]) -> bool {
    let Some(split) = packet.len().checked_sub(TAG_LEN) else {
        return false;
    };
    let (retry, tag) = packet.split_at(split);
    let mut pseudo = Vec::with_capacity(1 + odcid.len() + retry.len());
    pseudo.push(odcid.len() as u8);
    pseudo.extend_from_slice(odcid);
    pseudo.extend_from_slice(retry);
    let aead = Aes128Gcm::new(&RETRY_KEY_V1.into());
    open_with(&aead, &RETRY_NONCE_V1, &pseudo, &mut [], tag).is_ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::packet::{Header, decode_partial};

    /// graviola and RustCrypto must produce the same bytes and accept each other's, for every suite.
    /// The sweep crosses graviola's 128 and 256 byte switches for the payload and for the associated data.
    #[cfg(all(
        feature = "graviola-aead",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn graviola_and_rustcrypto_agree() {
        if !require_fast() {
            return;
        }
        let suites = [
            (Suite::Aes128Gcm, 16),
            (Suite::Aes256Gcm, 32),
            (Suite::ChaCha20Poly1305, 32),
        ];
        let lens = (0..=600usize).chain([1199, 1200, 1201, 1452, 4096, 9000]);
        let aad_lens = [
            0usize, 1, 5, 16, 20, 37, 64, 100, 127, 128, 129, 255, 256, 257, 300,
        ];
        let mut round = 0u64;
        for (suite, key_len) in suites {
            for len in lens.clone() {
                for aad_len in aad_lens {
                    round += 1;
                    let tweak = round as u8;
                    let key: Vec<u8> = (0..key_len)
                        .map(|i| (i as u8).wrapping_mul(7) ^ tweak)
                        .collect();
                    let iv = [tweak ^ 5; IV_LEN];
                    let pn = round << 20;
                    let slow = PacketKey::new_with(suite, &key, &iv, false).unwrap();
                    let fast = PacketKey::new_with(suite, &key, &iv, true).unwrap();
                    let aad: Vec<u8> = (0..aad_len).map(|i| (i * 13) as u8 ^ tweak).collect();
                    let plain: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8 ^ tweak).collect();
                    let what = format!("{suite:?} len {len} aad {aad_len}");
                    let (mut a, mut b) = (plain.clone(), plain.clone());
                    let ta = slow.seal(pn, &aad, &mut a).unwrap();
                    let tb = fast.seal(pn, &aad, &mut b).unwrap();
                    assert_eq!((&a, ta), (&b, tb), "{what}");
                    let mut c = a.clone();
                    fast.open(pn, &aad, &mut c, &ta).unwrap();
                    assert_eq!(c, plain, "{what}: graviola opens RustCrypto");
                    let mut d = b.clone();
                    slow.open(pn, &aad, &mut d, &tb).unwrap();
                    assert_eq!(d, plain, "{what}: RustCrypto opens graviola");
                    let mut bad_tag = ta;
                    bad_tag[0] ^= 1;
                    for key in [&slow, &fast] {
                        let mut e = a.clone();
                        assert_eq!(
                            key.open(pn, &aad, &mut e, &bad_tag),
                            Err(CryptoError::Auth),
                            "{what}"
                        );
                        let mut f = a.clone();
                        if let Some(x) = f.first_mut() {
                            *x ^= 1;
                            assert_eq!(
                                key.open(pn, &aad, &mut f, &ta),
                                Err(CryptoError::Auth),
                                "{what}"
                            );
                        }
                        assert_eq!(
                            key.open(pn + 1, &aad, &mut a.clone(), &ta),
                            Err(CryptoError::Auth),
                            "{what}"
                        );
                    }
                }
            }
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const DCID: &str = "8394c8f03e515708";

    fn expand(secret: &Secret, label: &[u8], len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        secret.expand(label, &mut out);
        out
    }

    // RFC 9001 A.1
    #[test]
    fn initial_key_derivation() {
        let s = initial_secrets(&hex(DCID));
        assert_eq!(
            s.client.as_slice(),
            hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
        );
        assert_eq!(
            expand(&s.client, b"quic key", 16),
            hex("1f369613dd76d5467730efcbe3b1a22d")
        );
        assert_eq!(
            expand(&s.client, b"quic iv", 12),
            hex("fa044b2f42a3fd3b46fb255c")
        );
        assert_eq!(
            expand(&s.client, b"quic hp", 16),
            hex("9f50449e04a0e810283a1e9933adedd2")
        );
        assert_eq!(
            s.server.as_slice(),
            hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")
        );
        assert_eq!(
            expand(&s.server, b"quic key", 16),
            hex("cf3a5331653c364c88f0f379b6067e37")
        );
        assert_eq!(
            expand(&s.server, b"quic iv", 12),
            hex("0ac1493ca1905853b0bba03e")
        );
        assert_eq!(
            expand(&s.server, b"quic hp", 16),
            hex("c206b8d9b9f0f37644430b490eeaa314")
        );
    }

    fn build(header: &str, payload: &[u8], padded_to: usize) -> Vec<u8> {
        let mut p = hex(header);
        p.extend_from_slice(payload);
        p.resize(p.len() + padded_to.saturating_sub(payload.len()), 0);
        p.resize(p.len() + TAG_LEN, 0);
        p
    }

    // RFC 9001 A.2: protect, then receive as the server would.
    #[test]
    fn client_initial_roundtrip() {
        let crypto = hex(include_str!("../testdata/a2_client_crypto.hex"));
        let expected = hex(include_str!("../testdata/a2_client_protected.hex"));
        let keys = initial_secrets(&hex(DCID)).client.keys();

        let mut pkt = build(
            "c300000001088394c8f03e5157080000449e00000002",
            &crypto,
            1162,
        );
        assert_eq!(pkt.len(), 1200);
        protect(&mut pkt, 18, 2, &keys).unwrap();
        assert_eq!(pkt, expected);

        let (partial, _) = decode_partial(&pkt, 8).unwrap();
        let Header::Long { dcid, .. } = partial.header else {
            panic!()
        };
        let server_view = initial_secrets(dcid.as_slice()).client.keys();
        let pn_offset = partial.pn_offset;
        let (pn, range) = unprotect(&mut pkt, pn_offset, &server_view, None).unwrap();
        assert_eq!(pn, 2);
        assert_eq!(&pkt[range.clone()][..crypto.len()], &crypto[..]);
        assert_eq!(range.len(), 1162);
    }

    // RFC 9001 A.3
    #[test]
    fn server_initial_roundtrip() {
        let payload = hex(include_str!("../testdata/a3_server_payload.hex"));
        let expected = hex(include_str!("../testdata/a3_server_protected.hex"));
        let keys = initial_secrets(&hex(DCID)).server.keys();

        let mut pkt = build("c1000000010008f067a5502a4262b50040750001", &payload, 0);
        protect(&mut pkt, 18, 1, &keys).unwrap();
        assert_eq!(pkt, expected);

        let (pn, range) = unprotect(&mut pkt, 18, &keys, Some(0)).unwrap();
        assert_eq!(pn, 1);
        assert_eq!(&pkt[range], &payload[..]);
    }

    // RFC 9001 A.4
    #[test]
    fn retry_integrity() {
        let retry = hex(include_str!("../testdata/a4_retry.hex"));
        let odcid = hex(DCID);
        let (body, tag) = retry.split_at(retry.len() - TAG_LEN);
        assert_eq!(retry_tag(&odcid, body), tag);
        assert!(verify_retry(&odcid, &retry));
        assert!(!verify_retry(&hex("0000000000000000"), &retry));
        let mut bad = retry.clone();
        bad[10] ^= 1;
        assert!(!verify_retry(&odcid, &bad));
        assert!(!verify_retry(&odcid, &retry[..10]));
    }

    // RFC 9001 A.5
    #[test]
    fn chacha20_short_header() {
        let secret = Secret::new(
            Suite::ChaCha20Poly1305,
            &hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"),
        )
        .unwrap();
        assert_eq!(
            expand(&secret, b"quic key", 32),
            hex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8")
        );
        assert_eq!(
            expand(&secret, b"quic iv", 12),
            hex("e0459b3474bdd0e44a41c144")
        );
        assert_eq!(
            expand(&secret, b"quic hp", 32),
            hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
        );
        assert_eq!(
            secret.next().as_slice(),
            hex("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")
        );
        assert_eq!(
            secret.packet_key().nonce(654_360_564),
            hex("e0459b3474bdd0e46d417eb0")[..]
        );

        let keys = secret.keys();
        let mut pkt = build("4200bff4", &[0x01], 0);
        protect(&mut pkt, 1, 654_360_564, &keys).unwrap();
        assert_eq!(pkt, hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));

        let (partial, _) = decode_partial(&pkt, 0).unwrap();
        assert_eq!(partial.pn_offset, 1);
        let unmasked =
            unprotect_header(&mut pkt, 1, keys.header.as_ref(), Some(654_360_563)).unwrap();
        assert_eq!(
            unmasked,
            Unmasked {
                pn: 654_360_564,
                pn_len: 3,
                key_phase: false
            }
        );
        let range = open_payload(&mut pkt, 1, unmasked, keys.packet.as_ref()).unwrap();
        assert_eq!(&pkt[range], &[0x01]);
    }

    #[test]
    fn aes256_roundtrip_and_key_update() {
        let s1 = Secret::new(Suite::Aes256Gcm, &[7u8; 48]).unwrap();
        let s2 = s1.next();
        assert_ne!(s1.as_slice(), s2.as_slice());
        for s in [&s1, &s2] {
            let keys = s.keys();
            let plain = b"\x01\x00\x00\x00\x00 hello";
            let mut pkt = build("4000", plain, 0);
            protect(&mut pkt, 1, 0, &keys).unwrap();
            let (pn, r) = unprotect(&mut pkt, 1, &keys, None).unwrap();
            assert_eq!((pn, &pkt[r]), (0, &plain[..]));
        }
        assert!(Secret::new(Suite::Aes256Gcm, &[0; 32]).is_none());
    }

    #[test]
    fn tampering_is_auth_error() {
        let keys = initial_secrets(&hex(DCID)).server.keys();
        let payload = hex(include_str!("../testdata/a3_server_payload.hex"));
        let mut pkt = build("c1000000010008f067a5502a4262b50040750001", &payload, 0);
        protect(&mut pkt, 18, 1, &keys).unwrap();
        let last = pkt.len() - 1;
        pkt[last] ^= 0x80;
        assert_eq!(
            unprotect(&mut pkt, 18, &keys, Some(0)),
            Err(CryptoError::Auth)
        );
        // Wrong keys (client instead of server).
        let mut pkt = hex(include_str!("../testdata/a3_server_protected.hex"));
        let wrong = initial_secrets(&hex(DCID)).client.keys();
        assert_eq!(
            unprotect(&mut pkt, 18, &wrong, Some(0)),
            Err(CryptoError::Auth)
        );
    }

    #[test]
    fn reserved_bits_detected_after_decrypt() {
        let keys = initial_secrets(&hex(DCID)).server.keys();
        let payload = hex(include_str!("../testdata/a3_server_payload.hex"));
        let mut pkt = build("c5000000010008f067a5502a4262b50040750001", &payload, 0); // 0x04 reserved bit set
        protect(&mut pkt, 18, 1, &keys).unwrap();
        assert_eq!(
            unprotect(&mut pkt, 18, &keys, Some(0)),
            Err(CryptoError::ReservedBits)
        );
    }

    #[test]
    fn short_inputs_are_malformed_not_panics() {
        let keys = initial_secrets(&[]).client.keys();
        for len in 0..40 {
            let mut buf = vec![0xc0; len];
            let _ = unprotect(&mut buf, 18, &keys, None);
            let _ = protect(&mut buf, 18, 0, &keys);
            let mut buf = vec![0x40; len];
            let _ = unprotect(&mut buf, usize::MAX - 2, &keys, None);
        }
    }

    #[test]
    fn aead_limits() {
        assert_eq!(Suite::Aes128Gcm.confidentiality_limit(), 1 << 23);
        assert_eq!(Suite::ChaCha20Poly1305.integrity_limit(), 1 << 36);
    }

    /// RFC 8439 §2.3 block function, written out so the mask is checked against
    /// something that does not share code with the `chacha20` crate.
    fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
        fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
            s[a] = s[a].wrapping_add(s[b]);
            s[d] = (s[d] ^ s[a]).rotate_left(16);
            s[c] = s[c].wrapping_add(s[d]);
            s[b] = (s[b] ^ s[c]).rotate_left(12);
            s[a] = s[a].wrapping_add(s[b]);
            s[d] = (s[d] ^ s[a]).rotate_left(8);
            s[c] = s[c].wrapping_add(s[d]);
            s[b] = (s[b] ^ s[c]).rotate_left(7);
        }
        let word = |b: &[u8]| u32::from_le_bytes(b.try_into().unwrap());
        let mut init = [0u32; 16];
        init[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
        for i in 0..8 {
            init[4 + i] = word(&key[4 * i..4 * i + 4]);
        }
        init[12] = counter;
        for i in 0..3 {
            init[13 + i] = word(&nonce[4 * i..4 * i + 4]);
        }
        let mut s = init;
        for _ in 0..10 {
            qr(&mut s, 0, 4, 8, 12);
            qr(&mut s, 1, 5, 9, 13);
            qr(&mut s, 2, 6, 10, 14);
            qr(&mut s, 3, 7, 11, 15);
            qr(&mut s, 0, 5, 10, 15);
            qr(&mut s, 1, 6, 11, 12);
            qr(&mut s, 2, 7, 8, 13);
            qr(&mut s, 3, 4, 9, 14);
        }
        let mut out = [0u8; 64];
        for i in 0..16 {
            out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
        }
        out
    }

    // A peer picks the sample, so counter 0xffffffff must give a mask, not a panic.
    #[test]
    fn chacha20_mask_at_every_counter() {
        let rfc_key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let rfc_nonce: [u8; 12] = hex("000000090000004a00000000").try_into().unwrap();
        assert_eq!(
            chacha20_block(&rfc_key, 1, &rfc_nonce)[..16],
            hex("10f1e7e4d13b5915500fdd1fa32071c4")[..]
        );

        let key: [u8; 32] = hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
            .try_into()
            .unwrap();
        let hp = HeaderKey::new(Suite::ChaCha20Poly1305, &key).unwrap();
        for counter in [0, 1, 0x7fff_ffff, 0xffff_fffe, 0xffff_ffff] {
            let mut sample = [0u8; HP_SAMPLE_LEN];
            sample[..4].copy_from_slice(&u32::to_le_bytes(counter));
            sample[4..].copy_from_slice(&hex("e6a7b0b8c1d2e3f405162738"));
            let nonce: [u8; 12] = sample[4..].try_into().unwrap();
            assert_eq!(
                hp.mask(&sample)[..],
                chacha20_block(&key, counter, &nonce)[..5],
                "counter {counter:#x}"
            );
        }
    }
}
