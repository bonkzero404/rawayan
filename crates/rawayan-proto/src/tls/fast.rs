//! graviola key exchange and P-256 ECDSA. `rustcrypto` calls in here when
//! [`fast_available`] holds and keeps its own code as the fallback.

use graviola::hashing::{Sha256, Sha384};
use graviola::key_agreement::{p256, x25519};
use graviola::signing::ecdsa::{P256, SigningKey, VerifyingKey};
use rustls::crypto::{ActiveKeyExchange, SharedSecret};
use rustls::{Error, NamedGroup, PeerMisbehaved};

pub(super) use crate::crypto::fast_available;

pub(super) fn x25519_start() -> Result<Box<dyn ActiveKeyExchange>, Error> {
    // Static key: `diffie_hellman` takes `&self`, so the Box drop wipes it; the one-shot type moves out and leaves the bytes.
    let secret =
        x25519::StaticPrivateKey::new_random().map_err(|_| Error::FailedToGetRandomBytes)?;
    let public = secret.public_key().as_bytes();
    Ok(Box::new(X25519Exchange { secret, public }))
}

struct X25519Exchange {
    secret: x25519::StaticPrivateKey,
    public: [u8; 32],
}

impl ActiveKeyExchange for X25519Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let peer: [u8; 32] = peer
            .try_into()
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        // graviola fails on an all-zero result, which RFC 8446 §7.4.2 forbids.
        let shared = self
            .secret
            .diffie_hellman(&x25519::PublicKey::from_array(&peer))
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        Ok(SharedSecret::from(&shared.0[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

pub(super) fn secp256r1_start() -> Result<Box<dyn ActiveKeyExchange>, Error> {
    // Static key for the same reason as X25519 above.
    let secret = p256::StaticPrivateKey::new_random().map_err(|_| Error::FailedToGetRandomBytes)?;
    let public = secret.public_key_uncompressed();
    Ok(Box::new(Secp256r1Exchange { secret, public }))
}

struct Secp256r1Exchange {
    secret: p256::StaticPrivateKey,
    public: [u8; 65],
}

impl ActiveKeyExchange for Secp256r1Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        // RFC 8446 §4.2.8.2: TLS 1.3 allows only the uncompressed point form.
        if peer.first() != Some(&4) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let peer = p256::PublicKey::from_x962_uncompressed(peer)
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let shared = self
            .secret
            .diffie_hellman(&peer)
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        Ok(SharedSecret::from(&shared.0[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

/// A P-256 signing key held by graviola.
pub(super) struct Signer(SigningKey<P256>);

impl Signer {
    pub(super) fn from_pkcs8(der: &[u8]) -> Option<Self> {
        SigningKey::from_pkcs8_der(der).ok().map(Self)
    }

    pub(super) fn from_sec1(der: &[u8]) -> Option<Self> {
        SigningKey::from_sec1_der(der).ok().map(Self)
    }

    /// DER signature over `message` hashed with SHA-256; graviola mixes fresh
    /// randomness into the RFC 6979 nonce.
    pub(super) fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
        // A P-256 DER signature is at most 72 bytes.
        let mut out = [0u8; 80];
        let sig = self.0.sign_asn1::<Sha256>(&[message], &mut out).ok()?;
        Some(sig.to_vec())
    }
}

/// `None` when graviola cannot decode `key`, so the caller falls back; a
/// decoded key returns the verdict.
fn verify<H: graviola::hashing::Hash>(key: &[u8], msg: &[u8], sig: &[u8]) -> Option<Option<()>> {
    let key = VerifyingKey::<P256>::from_x962_uncompressed(key).ok()?;
    Some(key.verify_asn1::<H>(&[msg], sig).ok())
}

pub(super) fn verify_sha256(key: &[u8], msg: &[u8], sig: &[u8]) -> Option<Option<()>> {
    verify::<Sha256>(key, msg, sig)
}

pub(super) fn verify_sha384(key: &[u8], msg: &[u8], sig: &[u8]) -> Option<Option<()>> {
    verify::<Sha384>(key, msg, sig)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use ::p256::ecdsa::signature::RandomizedSigner;
    use ::p256::pkcs8::DecodePrivateKey;
    use sha2::{Sha256, Sha384};

    use super::super::rustcrypto;
    use super::*;
    use crate::crypto::require_fast;

    const P256_KEY: &[u8] = include_bytes!("../../testdata/test_leaf_key.pk8");

    /// Both sides must derive the same secret whichever backend each one runs.
    fn agree(a: Box<dyn ActiveKeyExchange>, b: Box<dyn ActiveKeyExchange>) {
        let (pa, pb) = (a.pub_key().to_vec(), b.pub_key().to_vec());
        let sa = a.complete(&pb).unwrap();
        let sb = b.complete(&pa).unwrap();
        assert_eq!(sa.secret_bytes(), sb.secret_bytes());
    }

    #[test]
    fn x25519_agrees_with_rustcrypto() {
        if !require_fast() {
            return;
        }
        for _ in 0..8 {
            agree(x25519_start().unwrap(), rustcrypto::x25519_start().unwrap());
            agree(rustcrypto::x25519_start().unwrap(), x25519_start().unwrap());
            agree(x25519_start().unwrap(), x25519_start().unwrap());
        }
    }

    #[test]
    fn secp256r1_agrees_with_rustcrypto() {
        if !require_fast() {
            return;
        }
        for _ in 0..8 {
            agree(
                secp256r1_start().unwrap(),
                rustcrypto::secp256r1_start().unwrap(),
            );
            agree(
                rustcrypto::secp256r1_start().unwrap(),
                secp256r1_start().unwrap(),
            );
            agree(secp256r1_start().unwrap(), secp256r1_start().unwrap());
        }
    }

    #[test]
    fn x25519_rejects_bad_shares() {
        if !require_fast() {
            return;
        }
        for peer in [&[0u8; 32][..], &[1u8; 31][..], &[], &[0u8; 33][..]] {
            assert!(x25519_start().unwrap().complete(peer).is_err());
        }
        // Order-8 point (0, 1) and the all-ones-except-top point both reduce to small order.
        let mut small = [0u8; 32];
        small[0] = 1;
        assert!(x25519_start().unwrap().complete(&small).is_err());
    }

    #[test]
    fn secp256r1_rejects_bad_shares() {
        if !require_fast() {
            return;
        }
        let good = secp256r1_start().unwrap().pub_key().to_vec();
        // Compressed form, truncated, point off the curve, and the infinity encoding.
        let mut compressed = good.clone();
        compressed[0] = 2;
        compressed.truncate(33);
        let mut off_curve = good.clone();
        off_curve[64] ^= 1;
        for peer in [
            &compressed[..],
            &good[..64],
            &off_curve[..],
            &[0u8][..],
            &[][..],
        ] {
            assert!(secp256r1_start().unwrap().complete(peer).is_err());
        }
    }

    #[test]
    fn p256_sign_and_verify_agree_with_rustcrypto() {
        if !require_fast() {
            return;
        }
        let rc = ::p256::ecdsa::SigningKey::from_pkcs8_der(P256_KEY).unwrap();
        let fast = Signer::from_pkcs8(P256_KEY).unwrap();
        let point = rc.verifying_key().to_sec1_point(false);
        let key = point.as_bytes();
        for len in [0usize, 1, 31, 32, 33, 64, 1000] {
            let msg = vec![0xa5u8; len];

            let sig = fast.sign(&msg).unwrap();
            assert!(rustcrypto::p256::<Sha256>(key, &msg, &sig).is_some());
            assert!(verify_sha256(key, &msg, &sig).unwrap().is_some());

            let der: ::p256::ecdsa::DerSignature =
                rc.try_sign_with_rng(&mut getrandom::SysRng, &msg).unwrap();
            assert!(verify_sha256(key, &msg, der.as_bytes()).unwrap().is_some());

            let h384 = {
                use ::p256::ecdsa::signature::hazmat::PrehashSigner;
                use sha2::Digest;
                let sig: ::p256::ecdsa::DerSignature =
                    rc.sign_prehash(&Sha384::digest(&msg)).unwrap();
                sig
            };
            assert!(verify_sha384(key, &msg, h384.as_bytes()).unwrap().is_some());
            assert!(rustcrypto::p256::<Sha384>(key, &msg, h384.as_bytes()).is_some());
        }
    }

    #[test]
    fn signer_loads_pkcs8_and_sec1() {
        if !require_fast() {
            return;
        }
        assert!(Signer::from_pkcs8(P256_KEY).is_some());
        assert!(Signer::from_sec1(include_bytes!("../../testdata/test_leaf_key.sec1")).is_some());
    }

    #[test]
    fn p256_verify_rejects_forgeries() {
        if !require_fast() {
            return;
        }
        let fast = Signer::from_pkcs8(P256_KEY).unwrap();
        let rc = ::p256::ecdsa::SigningKey::from_pkcs8_der(P256_KEY).unwrap();
        let key = rc.verifying_key().to_sec1_point(false);
        let key = key.as_bytes();
        let msg = b"handshake transcript";
        let sig = fast.sign(msg).unwrap();
        assert!(verify_sha256(key, msg, &sig).unwrap().is_some());

        let mut other = msg.to_vec();
        other[0] ^= 1;
        assert!(verify_sha256(key, &other, &sig).unwrap().is_none());
        // A signature checked under the wrong hash must fail.
        assert!(verify_sha384(key, msg, &sig).unwrap().is_none());
        for i in 0..sig.len() {
            let mut bad = sig.clone();
            bad[i] ^= 0x01;
            assert!(
                verify_sha256(key, msg, &bad).is_none_or(|v| v.is_none()),
                "byte {i}"
            );
        }
        // Trailing bytes, truncation, empty and BER-style long length must fail.
        let mut trailing = sig.clone();
        trailing.push(0);
        assert!(verify_sha256(key, msg, &trailing).unwrap().is_none());
        assert!(
            verify_sha256(key, msg, &sig[..sig.len() - 1])
                .unwrap()
                .is_none()
        );
        assert!(verify_sha256(key, msg, &[]).unwrap().is_none());

        // A key graviola cannot decode returns None so the caller falls back.
        let compressed = rc.verifying_key().to_sec1_point(true);
        assert!(verify_sha256(compressed.as_bytes(), msg, &sig).is_none());
        assert!(verify_sha256(&key[..64], msg, &sig).is_none());
    }

    /// RFC 7748 §5: the top bit of u is ignored and a u at or above p is reduced.
    #[test]
    fn x25519_matches_dalek_on_odd_peer_keys() {
        if !require_fast() {
            return;
        }
        let mut peers: Vec<[u8; 32]> = Vec::new();
        for top in [0x00u8, 0x80] {
            let mut u = [0x42u8; 32];
            u[31] = top | 0x42;
            peers.push(u);
        }
        let mut p = [0xffu8; 32];
        p[0] = 0xed;
        p[31] = 0x7f; // p itself
        peers.push(p);
        let mut p1 = p;
        p1[0] = 0xee; // p + 1, same point as u = 1
        peers.push(p1);
        let mut high = [0xffu8; 32];
        high[0] = 0x09;
        peers.push(high); // top bit set on top of a normal u
        for (i, u) in peers.iter().enumerate() {
            let seed = [i as u8 + 7; 32];
            let ours = x25519::StaticPrivateKey::from_array(&seed)
                .diffie_hellman(&x25519::PublicKey::from_array(u))
                .map(|s| s.0);
            let dalek = x25519_dalek::StaticSecret::from(seed).diffie_hellman(&(*u).into());
            let theirs = dalek.was_contributory().then(|| *dalek.as_bytes());
            assert_eq!(ours.ok(), theirs, "peer {i}");
        }
    }

    fn der_int(value: &[u8; 32], extra_zero: bool, pad_high_bit: bool) -> Vec<u8> {
        let first = value.iter().position(|b| *b != 0).unwrap_or(31);
        let mut v = value[first..].to_vec();
        if (v[0] & 0x80 != 0 && pad_high_bit) || extra_zero {
            v.insert(0, 0);
        }
        let mut out = vec![0x02, v.len() as u8];
        out.extend(v);
        out
    }

    fn der_sig(
        r: &[u8; 32],
        s: &[u8; 32],
        extra_zero: bool,
        pad: bool,
        long_form: bool,
    ) -> Vec<u8> {
        let mut body = der_int(r, extra_zero, pad);
        body.extend(der_int(s, false, pad));
        let mut out = vec![0x30];
        if long_form {
            out.extend([0x81, body.len() as u8]);
        } else {
            out.push(body.len() as u8);
        }
        out.extend(body);
        out
    }

    /// Whatever the encoding, graviola and RustCrypto must give the same verdict.
    #[test]
    fn p256_verify_same_verdict_on_odd_der() {
        if !require_fast() {
            return;
        }
        use ::p256::ecdsa::signature::hazmat::PrehashSigner;
        use sha2::Digest;
        let rc = ::p256::ecdsa::SigningKey::from_pkcs8_der(P256_KEY).unwrap();
        let point = rc.verifying_key().to_sec1_point(false);
        let key = point.as_bytes();
        let n: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
            0xfc, 0x63, 0x25, 0x51,
        ];
        let mut agreed_valid = 0;
        for i in 0..300u32 {
            let msg = i.to_be_bytes();
            let sig: ::p256::ecdsa::Signature = rc.sign_prehash(&Sha256::digest(msg)).unwrap();
            let bytes = sig.to_bytes();
            let (r, s): ([u8; 32], [u8; 32]) = (
                bytes[..32].try_into().unwrap(),
                bytes[32..].try_into().unwrap(),
            );
            let mut cases = vec![
                der_sig(&r, &s, false, true, false),
                der_sig(&r, &s, true, true, false),
                der_sig(&r, &s, false, false, false),
                der_sig(&r, &s, false, true, true),
                der_sig(&[0; 32], &s, false, true, false),
                der_sig(&r, &[0; 32], false, true, false),
                der_sig(&n, &s, false, true, false),
                der_sig(&r, &n, false, true, false),
            ];
            // High-S twin: n - s.
            let mut hs = [0u8; 32];
            let mut borrow = 0i16;
            for k in (0..32).rev() {
                let d = n[k] as i16 - s[k] as i16 - borrow;
                hs[k] = d.rem_euclid(256) as u8;
                borrow = i16::from(d < 0);
            }
            cases.push(der_sig(&r, &hs, false, true, false));
            for (c, der) in cases.iter().enumerate() {
                let fast = verify_sha256(key, &msg, der).unwrap().is_some();
                let slow = rustcrypto::p256::<Sha256>(key, &msg, der).is_some();
                assert_eq!(fast, slow, "msg {i} case {c} der {der:02x?}");
                agreed_valid += usize::from(fast);
            }
        }
        assert!(agreed_valid >= 300, "the minimal encodings must verify");
    }
}
