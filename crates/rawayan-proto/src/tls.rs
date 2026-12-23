//! TLS 1.3 for QUIC (RFC 9001 §4) through rustls.
//!
//! rustls runs the handshake and key schedule. Its TLS 1.3 suites here carry
//! [`quic::Algorithm`] implementations backed by [`crate::crypto`], so every
//! packet key rustls hands out is ours. Hashes, HMAC, key exchange and
//! signatures come from RustCrypto crates through the `rustcrypto` module. With the
//! `graviola` feature, key exchange and P-256 ECDSA use graviola on CPUs that can run it.

#[cfg(all(
    feature = "graviola",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod fast;
mod rustcrypto;

use rustls::crypto::cipher::{
    self, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter,
    MessageEncrypter, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{CipherSuiteCommon, CryptoProvider};
use rustls::quic::{self, PacketKey as _};
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, ProtocolVersion, SupportedCipherSuite,
    Tls13CipherSuite,
};

use crate::crypto::{HeaderKey, PacketKey, Suite, TAG_LEN};

struct QuicAlgorithm(Suite);

impl QuicAlgorithm {
    fn key(&self, key: &AeadKey, iv: &Iv) -> PacketKey {
        // rustls derives exactly `aead_key_len()` key bytes and a 12-byte IV.
        let Some(k) = PacketKey::new(self.0, key.as_ref(), iv.as_ref()) else {
            panic!(
                "rustls produced a {}-byte packet key for {:?}",
                key.as_ref().len(),
                self.0
            );
        };
        k
    }
}

impl quic::Algorithm for QuicAlgorithm {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        Box::new(self.key(&key, &iv))
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        let Some(k) = HeaderKey::new(self.0, key.as_ref()) else {
            panic!(
                "rustls produced a {}-byte header key for {:?}",
                key.as_ref().len(),
                self.0
            );
        };
        Box::new(k)
    }

    fn aead_key_len(&self) -> usize {
        match self.0 {
            Suite::Aes128Gcm => 16,
            Suite::Aes256Gcm | Suite::ChaCha20Poly1305 => 32,
        }
    }
}

/// TLS record protection, which rustls sets up even though QUIC never uses
/// it. The TLS 1.3 record nonce is the QUIC one with the sequence number in
/// place of the packet number (RFC 8446 §5.3), so the packet key serves both.
impl Tls13AeadAlgorithm for QuicAlgorithm {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Record::new(self.0, key.as_ref(), iv.as_ref()))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Record::new(self.0, key.as_ref(), iv.as_ref()))
    }

    fn key_len(&self) -> usize {
        quic::Algorithm::aead_key_len(self)
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(match self.0 {
            Suite::Aes128Gcm => ConnectionTrafficSecrets::Aes128Gcm { key, iv },
            Suite::Aes256Gcm => ConnectionTrafficSecrets::Aes256Gcm { key, iv },
            Suite::ChaCha20Poly1305 => ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv },
        })
    }
}

/// Keeps only the key material and builds the cipher per record: QUIC never
/// protects records, and a ready cipher would sit in every connection.
struct Record {
    suite: Suite,
    key: zeroize::Zeroizing<Vec<u8>>,
    iv: zeroize::Zeroizing<Vec<u8>>,
}

impl Record {
    fn new(suite: Suite, key: &[u8], iv: &[u8]) -> Self {
        Self {
            suite,
            key: zeroize::Zeroizing::new(key.to_vec()),
            iv: zeroize::Zeroizing::new(iv.to_vec()),
        }
    }

    fn cipher(&self) -> Result<PacketKey, rustls::Error> {
        PacketKey::new(self.suite, &self.key, &self.iv).ok_or(rustls::Error::EncryptError)
    }
}

impl MessageEncrypter for Record {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, rustls::Error> {
        let total = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());
        let tag = self.cipher()?.encrypt_in_place(
            seq,
            &cipher::make_tls13_aad(total),
            payload.as_mut(),
        )?;
        payload.extend_from_slice(tag.as_ref());
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len.saturating_add(1 + TAG_LEN)
    }
}

impl MessageDecrypter for Record {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, rustls::Error> {
        let aad = cipher::make_tls13_aad(msg.payload.len());
        let cipher = self.cipher().map_err(|_| rustls::Error::DecryptError)?;
        let len = cipher.decrypt_in_place(seq, &aad, &mut msg.payload)?.len();
        msg.payload.truncate(len);
        msg.into_tls13_unpadded_message()
    }
}

static AES_128_GCM: QuicAlgorithm = QuicAlgorithm(Suite::Aes128Gcm);
static AES_256_GCM: QuicAlgorithm = QuicAlgorithm(Suite::Aes256Gcm);
static CHACHA20_POLY1305: QuicAlgorithm = QuicAlgorithm(Suite::ChaCha20Poly1305);

static HKDF_SHA256: HkdfUsingHmac<'static> = HkdfUsingHmac(&rustcrypto::HMAC_SHA256);
static HKDF_SHA384: HkdfUsingHmac<'static> = HkdfUsingHmac(&rustcrypto::HMAC_SHA384);

static TLS13_AES_128_GCM_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &rustcrypto::SHA256,
        confidentiality_limit: Suite::Aes128Gcm.confidentiality_limit(),
    },
    hkdf_provider: &HKDF_SHA256,
    aead_alg: &AES_128_GCM,
    quic: Some(&AES_128_GCM),
};
static TLS13_AES_256_GCM_SHA384: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &rustcrypto::SHA384,
        confidentiality_limit: Suite::Aes256Gcm.confidentiality_limit(),
    },
    hkdf_provider: &HKDF_SHA384,
    aead_alg: &AES_256_GCM,
    quic: Some(&AES_256_GCM),
};
static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &rustcrypto::SHA256,
        confidentiality_limit: Suite::ChaCha20Poly1305.confidentiality_limit(),
    },
    hkdf_provider: &HKDF_SHA256,
    aead_alg: &CHACHA20_POLY1305,
    quic: Some(&CHACHA20_POLY1305),
};

/// The TLS 1.3 suites QUIC v1 allows, in preference order.
pub static CIPHER_SUITES: [SupportedCipherSuite; 3] = [
    SupportedCipherSuite::Tls13(&TLS13_AES_128_GCM_SHA256),
    SupportedCipherSuite::Tls13(&TLS13_AES_256_GCM_SHA384),
    SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_SHA256),
];

/// Pure-Rust crypto provider for QUIC connections. Pair it with
/// `with_protocol_versions(&[&rustls::version::TLS13])`; QUIC forbids TLS 1.2.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: CIPHER_SUITES.to_vec(),
        kx_groups: vec![&rustcrypto::X25519, &rustcrypto::Secp256r1],
        signature_verification_algorithms: rustcrypto::SIGNATURE_ALGORITHMS,
        secure_random: &rustcrypto::OsRng,
        key_provider: &rustcrypto::Keys,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::Arc;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::quic::{ClientConnection, KeyChange, ServerConnection, Version};
    use rustls::{ClientConfig, HandshakeKind, RootCertStore, ServerConfig, Side};

    use super::*;
    use crate::cid::ConnectionId;
    use crate::crypto::{open_payload, protect, unprotect, unprotect_header};
    use crate::transport_params::TransportParameters;

    const ALPN: &[u8] = b"rawayan-test";
    const CA: &[u8] = include_bytes!("../testdata/test_ca.der");
    const LEAF: &[u8] = include_bytes!("../testdata/test_leaf.der");
    const KEY: &[u8] = include_bytes!("../testdata/test_leaf_key.pk8");
    const RSA_CA: &[u8] = include_bytes!("../testdata/rsa_ca.der");
    /// Leaves under `RSA_CA`: Ed25519 (PKCS#1 v1.5 SHA-256 signature), P-256
    /// with `KEY` (RSA-PSS SHA-256) and P-384 (PKCS#1 v1.5 SHA-384).
    const RSA_ROOTED: [(&[u8], &[u8]); 3] = [
        (
            include_bytes!("../testdata/ed25519_leaf.der"),
            include_bytes!("../testdata/ed25519_leaf_key.pk8"),
        ),
        (include_bytes!("../testdata/p256_pss_leaf.der"), KEY),
        (
            include_bytes!("../testdata/p384_leaf.der"),
            include_bytes!("../testdata/p384_leaf_key.pk8"),
        ),
    ];

    fn client_config(provider: CryptoProvider, ca: &[u8]) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca.to_vec())).unwrap();
        let mut client = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![ALPN.to_vec()];
        Arc::new(client)
    }

    fn server_config(provider: CryptoProvider, cert: &[u8], key: &[u8]) -> Arc<ServerConfig> {
        let cert = CertificateDer::from(cert.to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec()));
        let mut server = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        server.alpn_protocols = vec![ALPN.to_vec()];
        Arc::new(server)
    }

    fn configs(suite: SupportedCipherSuite) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        let only = || CryptoProvider {
            cipher_suites: vec![suite],
            ..provider()
        };
        (client_config(only(), CA), server_config(only(), LEAF, KEY))
    }

    fn params(sender: Side) -> TransportParameters {
        let mut p = TransportParameters {
            initial_source_connection_id: ConnectionId::new(&[0xaa; 8]),
            initial_max_data: 1 << 20,
            initial_max_streams_bidi: 10,
            ..TransportParameters::default()
        };
        if sender == Side::Server {
            p.original_destination_connection_id = ConnectionId::new(&[0xbb; 8]);
            p.stateless_reset_token = Some([0xcc; 16]);
        }
        p
    }

    struct Handshake {
        client: ClientConnection,
        server: ServerConnection,
        client_keys: Vec<KeyChange>,
        server_keys: Vec<KeyChange>,
    }

    /// Passes handshake bytes back and forth until both sides finish.
    fn run_handshake(
        client: ClientConnection,
        server: ServerConnection,
    ) -> Result<Handshake, rustls::Error> {
        let mut h = Handshake {
            client,
            server,
            client_keys: Vec::new(),
            server_keys: Vec::new(),
        };
        for _ in 0..16 {
            let mut buf = Vec::new();
            if let Some(k) = h.client.write_hs(&mut buf) {
                h.client_keys.push(k);
            }
            if !buf.is_empty() {
                h.server.read_hs(&buf)?;
            }
            let mut buf = Vec::new();
            if let Some(k) = h.server.write_hs(&mut buf) {
                h.server_keys.push(k);
            }
            if !buf.is_empty() {
                h.client.read_hs(&buf)?;
            }
            if !h.client.is_handshaking() && !h.server.is_handshaking() {
                return Ok(h);
            }
        }
        panic!("handshake did not finish");
    }

    fn start(
        suite: SupportedCipherSuite,
        server_name: &'static str,
    ) -> (ClientConnection, ServerConnection) {
        let (client_cfg, server_cfg) = configs(suite);
        start_with(client_cfg, server_cfg, server_name)
    }

    fn start_with(
        client_cfg: Arc<ClientConfig>,
        server_cfg: Arc<ServerConfig>,
        server_name: &'static str,
    ) -> (ClientConnection, ServerConnection) {
        let mut cp = Vec::new();
        params(Side::Client).encode(&mut cp, 1);
        let mut sp = Vec::new();
        params(Side::Server).encode(&mut sp, 2);
        let client = ClientConnection::new(
            client_cfg,
            Version::V1,
            ServerName::try_from(server_name).unwrap(),
            cp,
        )
        .unwrap();
        let server = ServerConnection::new(server_cfg, Version::V1, sp).unwrap();
        (client, server)
    }

    /// A short header packet sealed with `local` must open with `remote`.
    fn assert_keys_pair(local: &quic::DirectionalKeys, remote: &quic::DirectionalKeys, pn: u64) {
        let mut pkt = vec![0x40, pn as u8, 0x01, 0, 0, 0];
        pkt.resize(pkt.len() + 16, 0);
        protect(&mut pkt, 1, pn, local).unwrap();
        let (got, range) = unprotect(&mut pkt.clone(), 1, remote, None).unwrap();
        assert_eq!(got, pn);
        assert_eq!(range, 2..6);
    }

    #[test]
    fn handshake_with_every_suite() {
        for suite in CIPHER_SUITES {
            let (client, server) = start(suite, "localhost");
            let h = run_handshake(client, server).unwrap();

            assert_eq!(h.client.negotiated_cipher_suite(), Some(suite));
            assert_eq!(h.client.alpn_protocol(), Some(ALPN));
            assert_eq!(h.server.alpn_protocol(), Some(ALPN));

            let from_client = h.server.quic_transport_parameters().unwrap();
            assert_eq!(
                TransportParameters::decode(from_client, Side::Client).unwrap(),
                params(Side::Client)
            );
            let from_server = h.client.quic_transport_parameters().unwrap();
            assert_eq!(
                TransportParameters::decode(from_server, Side::Server).unwrap(),
                params(Side::Server)
            );

            assert_eq!(h.client_keys.len(), 2, "handshake and 1-RTT keys");
            assert_eq!(h.server_keys.len(), 2, "handshake and 1-RTT keys");
            let mut server_next = None;
            let mut client_next = None;
            for (c, s) in h.client_keys.into_iter().zip(h.server_keys) {
                let (ck, sk) = match (c, s) {
                    (KeyChange::Handshake { keys: ck }, KeyChange::Handshake { keys: sk }) => {
                        (ck, sk)
                    }
                    (
                        KeyChange::OneRtt { keys: ck, next: cn },
                        KeyChange::OneRtt { keys: sk, next: sn },
                    ) => {
                        client_next = Some(cn);
                        server_next = Some(sn);
                        (ck, sk)
                    }
                    _ => panic!("key changes out of step"),
                };
                assert_keys_pair(&ck.local, &sk.remote, 7);
                assert_keys_pair(&sk.local, &ck.remote, 9);
            }

            // Key update: new packet keys, same header keys (RFC 9001 §6).
            let (mut cn, mut sn) = (client_next.unwrap(), server_next.unwrap());
            let c1 = cn.next_packet_keys();
            let s1 = sn.next_packet_keys();
            let mut payload = *b"\x01\x00\x00\x00";
            let tag =
                quic::PacketKey::encrypt_in_place(c1.local.as_ref(), 3, &[0x44, 3], &mut payload)
                    .unwrap();
            let mut sealed = payload.to_vec();
            sealed.extend_from_slice(tag.as_ref());
            let plain = s1
                .remote
                .decrypt_in_place(3, &[0x44, 3], &mut sealed)
                .unwrap();
            assert_eq!(plain, b"\x01\x00\x00\x00");
        }
    }

    #[test]
    fn initial_keys_from_rustls_match_our_derivation() {
        let suite = rustls::quic::Suite {
            suite: &TLS13_AES_128_GCM_SHA256,
            quic: &AES_128_GCM,
        };
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let rustls_client = suite.keys(&dcid, Side::Client, Version::V1);
        let ours = crate::crypto::initial_secrets(&dcid);
        assert_keys_pair(&rustls_client.local, &ours.client.keys(), 2);
        assert_keys_pair(&ours.server.keys(), &rustls_client.remote, 3);
    }

    #[test]
    fn wrong_server_name_fails_with_tls_alert() {
        let (client, server) = start(CIPHER_SUITES[0], "example.com");
        let err = run_handshake(client, server)
            .err()
            .expect("certificate is for localhost");
        assert!(
            matches!(err, rustls::Error::InvalidCertificate(_)),
            "{err:?}"
        );
    }

    #[test]
    fn tampered_short_header_rejected() {
        let (client, server) = start(CIPHER_SUITES[0], "localhost");
        let h = run_handshake(client, server).unwrap();
        let (KeyChange::OneRtt { keys: ck, .. }, KeyChange::OneRtt { keys: sk, .. }) =
            (&h.client_keys[1], &h.server_keys[1])
        else {
            panic!("expected 1-RTT keys");
        };
        let mut pkt = vec![0x40, 5, 0x01, 0, 0, 0];
        pkt.resize(pkt.len() + 16, 0);
        protect(&mut pkt, 1, 5, &ck.local).unwrap();
        pkt[3] ^= 1;
        let unmasked = unprotect_header(&mut pkt, 1, sk.remote.header.as_ref(), Some(4)).unwrap();
        assert!(open_payload(&mut pkt, 1, unmasked, sk.remote.packet.as_ref()).is_err());
    }

    #[test]
    fn resumption_and_zero_rtt() {
        let (client_cfg, server_cfg) = configs(CIPHER_SUITES[0]);
        let mut client_cfg = Arc::unwrap_or_clone(client_cfg);
        client_cfg.enable_early_data = true;
        let mut server_cfg = Arc::unwrap_or_clone(server_cfg);
        // RFC 9001 §4.6.1: a QUIC server that accepts 0-RTT advertises 0xffffffff.
        server_cfg.max_early_data_size = u32::MAX;
        let (client_cfg, server_cfg) = (Arc::new(client_cfg), Arc::new(server_cfg));

        let (client, server) = start_with(client_cfg.clone(), server_cfg.clone(), "localhost");
        let first = run_handshake(client, server).unwrap();
        assert_eq!(first.client.handshake_kind(), Some(HandshakeKind::Full));

        let (mut client, mut server) = start_with(client_cfg, server_cfg, "localhost");
        let mut hello = Vec::new();
        assert!(client.write_hs(&mut hello).is_none());
        let client_0rtt = client.zero_rtt_keys().expect("client has a ticket");
        server.read_hs(&hello).unwrap();
        let server_0rtt = server.zero_rtt_keys().expect("server accepts early data");
        assert_keys_pair(&client_0rtt, &server_0rtt, 0);

        let second = run_handshake(client, server).unwrap();
        assert_eq!(second.client.handshake_kind(), Some(HandshakeKind::Resumed));
    }

    #[test]
    fn handshake_with_each_key_exchange_group() {
        let groups = |g: &[&'static dyn rustls::crypto::SupportedKxGroup]| CryptoProvider {
            kx_groups: g.to_vec(),
            ..provider()
        };
        let (x25519, p256) = (provider().kx_groups[0], provider().kx_groups[1]);
        // The last case forces a HelloRetryRequest: the client's first share is X25519.
        for (client, server, want) in [
            (vec![x25519], vec![x25519], x25519),
            (vec![p256], vec![p256], p256),
            (vec![x25519, p256], vec![p256], p256),
        ] {
            let (c, s) = start_with(
                client_config(groups(&client), CA),
                server_config(groups(&server), LEAF, KEY),
                "localhost",
            );
            let h = run_handshake(c, s).unwrap();
            let got = h.client.negotiated_key_exchange_group().unwrap();
            assert_eq!(got.name(), want.name());
        }
        assert_eq!(x25519.name(), rustls::NamedGroup::X25519, "X25519 first");
    }

    #[test]
    fn handshake_with_rsa_rooted_certs() {
        for (cert, key) in RSA_ROOTED {
            let (c, s) = start_with(
                client_config(provider(), RSA_CA),
                server_config(provider(), cert, key),
                "localhost",
            );
            run_handshake(c, s).unwrap();
        }
    }

    #[test]
    fn tampered_certificate_signature_rejected() {
        let mut cases = RSA_ROOTED.map(|(cert, key)| (RSA_CA, cert, key)).to_vec();
        cases.push((CA, LEAF, KEY));
        for (ca, cert, key) in cases {
            // The certificate ends with its issuer's signature.
            let mut cert = cert.to_vec();
            *cert.last_mut().unwrap() ^= 1;
            let (c, s) = start_with(
                client_config(provider(), ca),
                server_config(provider(), &cert, key),
                "localhost",
            );
            let err = run_handshake(c, s).err().expect("bad signature");
            assert_eq!(
                err,
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
            );
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn record_protection_matches_rfc8448() {
        // RFC 8448 §3: the client Finished record under the client handshake key.
        let key = hex("dbfaa693d1762c5b666af5d950258d01");
        let iv = hex("5bd3c71b836e0b76bb73265f");
        let finished =
            hex("14000020a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61");
        let record = hex(
            "1703030035 75ec4dc238cce60b298044a71e219c56cc77b0517fe9b93c7a4bfc44d87f38f8
             0338ac98fc46deb384bd1caeacab6867d726c40546",
        );
        let record_key = || Record::new(Suite::Aes128Gcm, &key, &iv);

        let msg = OutboundPlainMessage {
            typ: ContentType::Handshake,
            version: ProtocolVersion::TLSv1_2,
            payload: finished[..].into(),
        };
        assert_eq!(record_key().encrypt(msg, 0).unwrap().encode(), record);

        let mut body = record[5..].to_vec();
        let sealed = InboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            &mut body,
        );
        let plain = record_key().decrypt(sealed, 0).unwrap();
        assert_eq!(plain.typ, ContentType::Handshake);
        assert_eq!(plain.payload, &finished[..]);

        body = record[5..].to_vec();
        body[0] ^= 1;
        let forged = InboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            &mut body,
        );
        assert!(record_key().decrypt(forged, 0).is_err());
    }
}
