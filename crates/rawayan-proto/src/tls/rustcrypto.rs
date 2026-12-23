//! rustls crypto primitives glued from RustCrypto crates: hashes, HMAC, key
//! exchange, certificate signatures, our own signing keys and the OS RNG.

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::signature::{RandomizedSigner as _, Signer as _, Verifier};
use p256::elliptic_curve::Generate;
use p256::pkcs8::DecodePrivateKey;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::traits::PublicKeyParts;
use rustls::crypto::{
    ActiveKeyExchange, GetRandomFailed, KeyProvider, SecureRandom, SharedSecret, SupportedKxGroup,
    WebPkiSupportedAlgorithms, hash,
};
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, alg_id,
};
use rustls::sign::SigningKey;
use rustls::{Error, NamedGroup, PeerMisbehaved, SignatureAlgorithm, SignatureScheme};
use sha2::digest::{Digest, FixedOutputReset, Mac, OutputSizeUser, const_oid::AssociatedOid};
use sha2::{Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

pub(super) struct Hash<D>(hash::HashAlgorithm, PhantomData<fn() -> D>);

pub(super) static SHA256: Hash<Sha256> = Hash(hash::HashAlgorithm::SHA256, PhantomData);
pub(super) static SHA384: Hash<Sha384> = Hash(hash::HashAlgorithm::SHA384, PhantomData);

impl<D: Digest + Clone + Send + Sync + 'static> hash::Hash for Hash<D> {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(HashContext(D::new()))
    }

    fn hash(&self, data: &[u8]) -> hash::Output {
        hash::Output::new(&D::digest(data))
    }

    fn output_len(&self) -> usize {
        <D as Digest>::output_size()
    }

    fn algorithm(&self) -> hash::HashAlgorithm {
        self.0
    }
}

struct HashContext<D>(D);

impl<D: Digest + Clone + Send + Sync + 'static> hash::Context for HashContext<D> {
    fn fork_finish(&self) -> hash::Output {
        hash::Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(HashContext(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.0, data);
    }
}

/// HMAC over `M`, for rustls' HKDF and Finished messages.
pub(super) struct Hmac<M>(PhantomData<fn() -> M>);

pub(super) static HMAC_SHA256: Hmac<hmac::Hmac<Sha256>> = Hmac(PhantomData);
pub(super) static HMAC_SHA384: Hmac<hmac::Hmac<Sha384>> = Hmac(PhantomData);

impl<M: Mac + hmac::KeyInit + Clone + Send + Sync + 'static> rustls::crypto::hmac::Hmac
    for Hmac<M>
{
    fn with_key(&self, key: &[u8]) -> Box<dyn rustls::crypto::hmac::Key> {
        let Ok(mac) = <M as hmac::KeyInit>::new_from_slice(key) else {
            panic!("HMAC accepts keys of any length");
        };
        Box::new(HmacKey(mac))
    }

    fn hash_output_len(&self) -> usize {
        <M as OutputSizeUser>::output_size()
    }
}

struct HmacKey<M>(M);

impl<M: Mac + Clone + Send + Sync> rustls::crypto::hmac::Key for HmacKey<M> {
    fn sign_concat(
        &self,
        first: &[u8],
        middle: &[&[u8]],
        last: &[u8],
    ) -> rustls::crypto::hmac::Tag {
        let mut mac = self.0.clone();
        Mac::update(&mut mac, first);
        for m in middle {
            Mac::update(&mut mac, m);
        }
        Mac::update(&mut mac, last);
        rustls::crypto::hmac::Tag::new(&mac.finalize().into_bytes())
    }

    fn tag_len(&self) -> usize {
        <M as OutputSizeUser>::output_size()
    }
}

#[derive(Debug)]
pub(super) struct X25519;

impl SupportedKxGroup for X25519 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        #[cfg(all(
            feature = "graviola",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if super::fast::fast_available() {
            return super::fast::x25519_start();
        }
        x25519_start()
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

/// The RustCrypto key exchange, also the reference the graviola tests compare against.
pub(super) fn x25519_start() -> Result<Box<dyn ActiveKeyExchange>, Error> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|_| Error::FailedToGetRandomBytes)?;
    let secret = x25519_dalek::StaticSecret::from(*seed);
    let public = x25519_dalek::PublicKey::from(&secret);
    Ok(Box::new(X25519Exchange { secret, public }))
}

struct X25519Exchange {
    secret: x25519_dalek::StaticSecret,
    public: x25519_dalek::PublicKey,
}

impl ActiveKeyExchange for X25519Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let peer: [u8; 32] = peer
            .try_into()
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let shared = self.secret.diffie_hellman(&peer.into());
        // RFC 8446 §7.4.2: an all-zero secret means a small-order peer key.
        if !shared.was_contributory() {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        Ok(SharedSecret::from(&shared.as_bytes()[..]))
    }

    fn pub_key(&self) -> &[u8] {
        self.public.as_bytes()
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

#[derive(Debug)]
pub(super) struct Secp256r1;

impl SupportedKxGroup for Secp256r1 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        #[cfg(all(
            feature = "graviola",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if super::fast::fast_available() {
            return super::fast::secp256r1_start();
        }
        secp256r1_start()
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

pub(super) fn secp256r1_start() -> Result<Box<dyn ActiveKeyExchange>, Error> {
    let secret = p256::ecdh::EphemeralSecret::try_generate_from_rng(&mut getrandom::SysRng)
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    let public = secret.public_key().to_sec1_bytes();
    Ok(Box::new(Secp256r1Exchange { secret, public }))
}

struct Secp256r1Exchange {
    secret: p256::ecdh::EphemeralSecret,
    public: Box<[u8]>,
}

impl ActiveKeyExchange for Secp256r1Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        // RFC 8446 §4.2.8.2: TLS 1.3 allows only the uncompressed point form.
        if peer.first() != Some(&4) {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let peer =
            p256::PublicKey::from_sec1_bytes(peer).map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let shared = self.secret.diffie_hellman(&peer);
        Ok(SharedSecret::from(&shared.raw_secret_bytes()[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

/// Takes the subjectPublicKey bytes, the signed message and the signature.
type VerifyFn = fn(&[u8], &[u8], &[u8]) -> Option<()>;

#[derive(Debug)]
struct Verify {
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
    verify: VerifyFn,
}

impl SignatureVerificationAlgorithm for Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        (self.verify)(public_key, message, signature).ok_or(InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }
}

pub(super) fn p256<D: Digest>(key: &[u8], msg: &[u8], sig: &[u8]) -> Option<()> {
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(key).ok()?;
    let sig = p256::ecdsa::DerSignature::from_bytes(sig).ok()?;
    key.verify_prehash(&D::digest(msg), &sig).ok()
}

fn p256_sha256(key: &[u8], msg: &[u8], sig: &[u8]) -> Option<()> {
    #[cfg(all(
        feature = "graviola",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if super::fast::fast_available() {
        if let Some(verdict) = super::fast::verify_sha256(key, msg, sig) {
            return verdict;
        }
    }
    p256::<Sha256>(key, msg, sig)
}

fn p256_sha384(key: &[u8], msg: &[u8], sig: &[u8]) -> Option<()> {
    #[cfg(all(
        feature = "graviola",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if super::fast::fast_available() {
        if let Some(verdict) = super::fast::verify_sha384(key, msg, sig) {
            return verdict;
        }
    }
    p256::<Sha384>(key, msg, sig)
}

fn p384<D: Digest>(key: &[u8], msg: &[u8], sig: &[u8]) -> Option<()> {
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(key).ok()?;
    let sig = p384::ecdsa::DerSignature::from_bytes(sig).ok()?;
    key.verify_prehash(&D::digest(msg), &sig).ok()
}

fn ed25519(key: &[u8], msg: &[u8], sig: &[u8]) -> Option<()> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(key.try_into().ok()?).ok()?;
    let sig = ed25519_dalek::Signature::from_slice(sig).ok()?;
    key.verify_strict(msg, &sig).ok()
}

/// Same 2048-bit floor as webpki's ring and aws-lc-rs backends; `rsa` caps
/// the modulus at 8192 bits.
fn rsa_key(key: &[u8]) -> Option<rsa::PublicKey> {
    let key = rsa::PublicKey::from_pkcs1_der(key).ok()?;
    (key.n().bit_width() >= 2048).then_some(key)
}

fn rsa_pkcs1<D: Digest + AssociatedOid>(key: &[u8], msg: &[u8], sig: &[u8]) -> Option<()> {
    let sig = rsa::pkcs1v15::Signature::try_from(sig).ok()?;
    rsa::pkcs1v15::VerifyingKey::<D>::new(rsa_key(key)?)
        .verify(msg, &sig)
        .ok()
}

fn rsa_pss<D: Digest + FixedOutputReset>(key: &[u8], msg: &[u8], sig: &[u8]) -> Option<()> {
    let sig = rsa::pss::Signature::try_from(sig).ok()?;
    rsa::pss::VerifyingKey::<D>::new(rsa_key(key)?)
        .verify(msg, &sig)
        .ok()
}

const fn verify(
    public_key: AlgorithmIdentifier,
    signature: AlgorithmIdentifier,
    verify: VerifyFn,
) -> Verify {
    Verify {
        public_key,
        signature,
        verify,
    }
}

static ECDSA_P256_SHA256: Verify = verify(alg_id::ECDSA_P256, alg_id::ECDSA_SHA256, p256_sha256);
static ECDSA_P256_SHA384: Verify = verify(alg_id::ECDSA_P256, alg_id::ECDSA_SHA384, p256_sha384);
static ECDSA_P384_SHA256: Verify = verify(alg_id::ECDSA_P384, alg_id::ECDSA_SHA256, p384::<Sha256>);
static ECDSA_P384_SHA384: Verify = verify(alg_id::ECDSA_P384, alg_id::ECDSA_SHA384, p384::<Sha384>);
static ED25519: Verify = verify(alg_id::ED25519, alg_id::ED25519, ed25519);
static RSA_PKCS1_SHA256: Verify = verify(
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA256,
    rsa_pkcs1::<Sha256>,
);
static RSA_PKCS1_SHA384: Verify = verify(
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA384,
    rsa_pkcs1::<Sha384>,
);
static RSA_PKCS1_SHA512: Verify = verify(
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PKCS1_SHA512,
    rsa_pkcs1::<Sha512>,
);
static RSA_PSS_SHA256: Verify = verify(
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PSS_SHA256,
    rsa_pss::<Sha256>,
);
static RSA_PSS_SHA384: Verify = verify(
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PSS_SHA384,
    rsa_pss::<Sha384>,
);
static RSA_PSS_SHA512: Verify = verify(
    alg_id::RSA_ENCRYPTION,
    alg_id::RSA_PSS_SHA512,
    rsa_pss::<Sha512>,
);

/// The set rustls' ring provider offers, in the same order: TLS 1.3 takes
/// the first entry of each mapping, so it pins the curve.
pub(super) static SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &ECDSA_P256_SHA256,
        &ECDSA_P256_SHA384,
        &ECDSA_P384_SHA256,
        &ECDSA_P384_SHA384,
        &ED25519,
        &RSA_PSS_SHA256,
        &RSA_PSS_SHA384,
        &RSA_PSS_SHA512,
        &RSA_PKCS1_SHA256,
        &RSA_PKCS1_SHA384,
        &RSA_PKCS1_SHA512,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[&ECDSA_P384_SHA384, &ECDSA_P256_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[&ECDSA_P256_SHA256, &ECDSA_P384_SHA256],
        ),
        (SignatureScheme::ED25519, &[&ED25519]),
        (SignatureScheme::RSA_PSS_SHA512, &[&RSA_PSS_SHA512]),
        (SignatureScheme::RSA_PSS_SHA384, &[&RSA_PSS_SHA384]),
        (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_SHA256]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[&RSA_PKCS1_SHA512]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[&RSA_PKCS1_SHA384]),
        (SignatureScheme::RSA_PKCS1_SHA256, &[&RSA_PKCS1_SHA256]),
    ],
};

/// Loads our own certificate keys: ECDSA P-256, P-384 and Ed25519.
#[derive(Debug)]
pub(super) struct Keys;

impl Keys {
    fn load_secret(der: &PrivateKeyDer<'_>) -> Option<Secret> {
        match der {
            PrivateKeyDer::Pkcs8(k) => {
                let k = k.secret_pkcs8_der();
                p256::ecdsa::SigningKey::from_pkcs8_der(k)
                    .map(|rc| Secret::P256(P256Key::new(rc, k, false)))
                    .or_else(|_| p384::ecdsa::SigningKey::from_pkcs8_der(k).map(Secret::P384))
                    .or_else(|_| ed25519_dalek::SigningKey::from_pkcs8_der(k).map(Secret::Ed25519))
                    .ok()
            }
            PrivateKeyDer::Sec1(k) => {
                let k = k.secret_sec1_der();
                p256::SecretKey::from_sec1_der(k)
                    .map(|s| Secret::P256(P256Key::new(s.into(), k, true)))
                    .or_else(|_| p384::SecretKey::from_sec1_der(k).map(|s| Secret::P384(s.into())))
                    .ok()
            }
            // RSA private keys stay refused: only RSA verification is needed.
            _ => None,
        }
    }
}

impl KeyProvider for Keys {
    fn load_private_key(&self, der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, Error> {
        match Self::load_secret(&der) {
            Some(k) => Ok(Arc::new(Key(Arc::new(k)))),
            None => Err(Error::General(
                "unsupported private key: use ECDSA P-256, P-384 or Ed25519".into(),
            )),
        }
    }
}

/// RustCrypto key, plus the same key in graviola when it can run here.
struct P256Key {
    rc: p256::ecdsa::SigningKey,
    #[cfg(all(
        feature = "graviola",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fast: Option<super::fast::Signer>,
}

impl P256Key {
    #[cfg_attr(
        not(all(
            feature = "graviola",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )),
        allow(unused_variables)
    )]
    fn new(rc: p256::ecdsa::SigningKey, der: &[u8], sec1: bool) -> Self {
        Self {
            rc,
            #[cfg(all(
                feature = "graviola",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            fast: super::fast::fast_available()
                .then(|| {
                    if sec1 {
                        super::fast::Signer::from_sec1(der)
                    } else {
                        super::fast::Signer::from_pkcs8(der)
                    }
                })
                .flatten(),
        }
    }
}

impl P256Key {
    fn sign(
        &self,
        rng: &mut getrandom::SysRng,
        message: &[u8],
    ) -> Result<Vec<u8>, p256::ecdsa::signature::Error> {
        #[cfg(all(
            feature = "graviola",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Some(sig) = self.fast.as_ref().and_then(|f| f.sign(message)) {
            return Ok(sig);
        }
        self.rc
            .try_sign_with_rng(rng, message)
            .map(|s: p256::ecdsa::DerSignature| s.as_bytes().to_vec())
    }
}

enum Secret {
    P256(P256Key),
    P384(p384::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

impl Secret {
    fn scheme(&self) -> SignatureScheme {
        match self {
            Self::P256(_) => SignatureScheme::ECDSA_NISTP256_SHA256,
            Self::P384(_) => SignatureScheme::ECDSA_NISTP384_SHA384,
            Self::Ed25519(_) => SignatureScheme::ED25519,
        }
    }
}

#[derive(Clone)]
struct Key(Arc<Secret>);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Key").field(&self.0.scheme()).finish()
    }
}

const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

impl SigningKey for Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        offered
            .contains(&self.0.scheme())
            .then(|| Box::new(self.clone()) as Box<dyn rustls::sign::Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match *self.0 {
            Secret::P256(_) | Secret::P384(_) => SignatureAlgorithm::ECDSA,
            Secret::Ed25519(_) => SignatureAlgorithm::ED25519,
        }
    }

    /// Lets rustls refuse a certificate whose key is not this one when the config is built.
    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        use p256::pkcs8::EncodePublicKey;
        let der = match &*self.0 {
            Secret::P256(k) => k.rc.verifying_key().to_public_key_der().ok()?,
            Secret::P384(k) => k.verifying_key().to_public_key_der().ok()?,
            Secret::Ed25519(k) => {
                // RFC 8410 §4: fixed SPKI header for id-Ed25519, then the 32-byte key.
                let mut spki = ED25519_SPKI_PREFIX.to_vec();
                spki.extend_from_slice(k.verifying_key().as_bytes());
                return Some(spki.into());
            }
        };
        Some(der.into_vec().into())
    }
}

impl rustls::sign::Signer for Key {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        // ECDSA mixes fresh randomness into the RFC 6979 nonce against fault attacks.
        let rng = &mut getrandom::SysRng;
        let signed = match &*self.0 {
            Secret::P256(k) => k.sign(rng, message),
            Secret::P384(k) => k
                .try_sign_with_rng(rng, message)
                .map(|s: p384::ecdsa::DerSignature| s.as_bytes().to_vec()),
            Secret::Ed25519(k) => k.try_sign(message).map(|s| s.to_bytes().to_vec()),
        };
        signed.map_err(|_| Error::General("signing failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.0.scheme()
    }
}

#[derive(Debug)]
pub(super) struct OsRng;

impl SecureRandom for OsRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        getrandom::fill(buf).map_err(|_| GetRandomFailed)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use rustls::pki_types::{PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};

    use super::*;

    const P256_KEY: &[u8] = include_bytes!("../../testdata/test_leaf_key.pk8");
    const P384_KEY: &[u8] = include_bytes!("../../testdata/p384_leaf_key.pk8");
    const ED25519_KEY: &[u8] = include_bytes!("../../testdata/ed25519_leaf_key.pk8");

    fn pkcs8(der: &[u8]) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec()))
    }

    fn server_with(cert: &[u8], key: &[u8]) -> Result<rustls::ServerConfig, Error> {
        rustls::ServerConfig::builder_with_provider(Arc::new(crate::tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert.to_vec())],
                pkcs8(key),
            )
    }

    #[test]
    fn certificate_and_key_must_match() {
        let p256 = include_bytes!("../../testdata/test_leaf.der");
        let p384 = include_bytes!("../../testdata/p384_leaf.der");
        let ed25519 = include_bytes!("../../testdata/ed25519_leaf.der");
        assert!(server_with(p256, P256_KEY).is_ok());
        assert!(server_with(p384, P384_KEY).is_ok());
        assert!(server_with(ed25519, ED25519_KEY).is_ok());
        assert!(server_with(p256, ED25519_KEY).is_err());
        assert!(server_with(ed25519, P256_KEY).is_err());
        assert!(server_with(p384, P256_KEY).is_err());
    }

    #[test]
    fn rsa_private_keys_rejected() {
        let pk8 = include_bytes!("../../testdata/rsa_ca_key.pk8");
        let pk1 = include_bytes!("../../testdata/rsa_ca_key.pk1");
        assert!(Keys.load_private_key(pkcs8(pk8)).is_err());
        let pk1 = PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(pk1.to_vec()));
        assert!(Keys.load_private_key(pk1).is_err());
    }

    #[test]
    fn rsa_keys_under_2048_bits_rejected() {
        let short = include_bytes!("../../testdata/rsa1024_pub.der");
        assert!(rsa::PublicKey::from_pkcs1_der(short).is_ok());
        assert!(rsa_key(short).is_none());
    }

    #[test]
    fn x25519_rejects_small_order_key() {
        let kx = X25519.start().unwrap();
        assert!(kx.complete(&[0; 32]).is_err());
    }

    #[test]
    fn secp256r1_rejects_compressed_key() {
        use p256::elliptic_curve::sec1::ToSec1Point;
        let peer = Secp256r1.start().unwrap();
        let peer = p256::PublicKey::from_sec1_bytes(peer.pub_key()).unwrap();
        let kx = Secp256r1.start().unwrap();
        assert!(kx.complete(peer.to_sec1_point(true).as_bytes()).is_err());
    }

    #[test]
    fn own_signatures_verify() {
        let sec1 = include_bytes!("../../testdata/test_leaf_key.sec1");
        let p256 = p256::SecretKey::from_pkcs8_der(P256_KEY).unwrap();
        let p384 = p384::SecretKey::from_pkcs8_der(P384_KEY).unwrap();
        let ed = ed25519_dalek::SigningKey::from_pkcs8_der(ED25519_KEY).unwrap();
        let cases = [
            (pkcs8(P256_KEY), p256.public_key().to_sec1_bytes().to_vec()),
            (
                PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(sec1.to_vec())),
                p256.public_key().to_sec1_bytes().to_vec(),
            ),
            (pkcs8(P384_KEY), p384.public_key().to_sec1_bytes().to_vec()),
            (pkcs8(ED25519_KEY), ed.verifying_key().to_bytes().to_vec()),
        ];
        let offered = [
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
        ];
        for (der, public) in cases {
            let signer = Keys
                .load_private_key(der)
                .unwrap()
                .choose_scheme(&offered)
                .unwrap();
            let sig = signer.sign(b"message").unwrap();
            let (_, algs) = SIGNATURE_ALGORITHMS
                .mapping
                .iter()
                .find(|(s, _)| *s == signer.scheme())
                .unwrap();
            assert!(algs[0].verify_signature(&public, b"message", &sig).is_ok());
            assert!(algs[0].verify_signature(&public, b"massage", &sig).is_err());
        }
    }

    /// The table rustls calls must accept a compressed key and both hashes, and refuse a bad signature.
    /// With graviola on, the compressed key is the fallback path and the rest are graviola's verdicts.
    #[test]
    fn p256_verifier_handles_compressed_keys_and_both_hashes() {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        let alg = |scheme, i: usize| {
            let (_, algs) = SIGNATURE_ALGORITHMS
                .mapping
                .iter()
                .find(|(s, _)| *s == scheme)
                .unwrap();
            algs[i]
        };
        let sha256 = alg(SignatureScheme::ECDSA_NISTP256_SHA256, 0);
        let sha384 = alg(SignatureScheme::ECDSA_NISTP384_SHA384, 1);
        let sk = p256::ecdsa::SigningKey::from_pkcs8_der(P256_KEY).unwrap();
        let msg = b"transcript";
        let sig256: p256::ecdsa::DerSignature = sk.sign_prehash(&Sha256::digest(msg)).unwrap();
        let sig384: p256::ecdsa::DerSignature = sk.sign_prehash(&Sha384::digest(msg)).unwrap();
        for compressed in [false, true] {
            let key = sk.verifying_key().to_sec1_point(compressed);
            let key = key.as_bytes();
            assert!(sha256.verify_signature(key, msg, sig256.as_bytes()).is_ok());
            assert!(sha384.verify_signature(key, msg, sig384.as_bytes()).is_ok());
            assert!(
                sha256
                    .verify_signature(key, b"other", sig256.as_bytes())
                    .is_err()
            );
            assert!(
                sha384
                    .verify_signature(key, msg, sig256.as_bytes())
                    .is_err()
            );
            let mut bad = sig256.as_bytes().to_vec();
            *bad.last_mut().unwrap() ^= 1;
            assert!(sha256.verify_signature(key, msg, &bad).is_err());
        }
    }

    /// A P-256 key that graviola declines would sign through RustCrypto without any test noticing.
    #[cfg(all(
        feature = "graviola",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn p256_keys_load_into_graviola_from_both_encodings() {
        if !crate::crypto::require_fast() {
            return;
        }
        let sec1 = include_bytes!("../../testdata/test_leaf_key.sec1");
        let sec1 = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(sec1.to_vec()));
        for der in [pkcs8(P256_KEY), sec1] {
            let Some(Secret::P256(key)) = Keys::load_secret(&der) else {
                panic!("not a P-256 key");
            };
            assert!(key.fast.is_some());
        }
    }
}
