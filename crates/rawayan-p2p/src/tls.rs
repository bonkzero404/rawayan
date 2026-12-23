//! Both sides prove an Ed25519 key with a raw public key (RFC 7250): the
//! certificate is the 44-byte SubjectPublicKeyInfo of a [`NodeId`](crate::id::NodeId). The same
//! configs serve QUIC dials and the relay's TLS over TCP.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ed25519_dalek::Signer as _;
use rawayan::TransportConfig;
use rawayan::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use rawayan::rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
use rawayan::rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rawayan::rustls::server::AlwaysResolvesServerRawPublicKeys;
use rawayan::rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rawayan::rustls::sign::{CertifiedKey, Signer, SigningKey};
use rawayan::rustls::{
    self, CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error,
    PeerIncompatible, ServerConfig, SignatureAlgorithm, SignatureScheme,
};

use crate::id::{NodeId, SecretKey};

/// The name every dial passes to rustls. SNI is off, so it never leaves the host.
pub const SERVER_NAME: &str = "rawayan.invalid";

/// RFC 8410 §4: the SubjectPublicKeyInfo header for id-Ed25519, followed by the 32 key bytes.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The 44-byte SubjectPublicKeyInfo TLS carries for `id`.
pub fn spki(id: &NodeId) -> Vec<u8> {
    [&SPKI_PREFIX[..], id.as_bytes()].concat()
}

/// The NodeId in a certificate the peer presented: exactly the 12-byte
/// Ed25519 prefix and a valid key. X.509 chains and other key types give `None`.
pub fn node_id_from_spki(cert: &[u8]) -> Option<NodeId> {
    let key = cert.strip_prefix(&SPKI_PREFIX[..])?;
    NodeId::from_bytes(key.try_into().ok()?).ok()
}

/// Which client keys the accepting side lets finish a handshake (SPEC §12.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Allow {
    /// Any valid Ed25519 key.
    Any,
    /// Only these keys.
    Only(HashSet<NodeId>),
}

/// The accepting side's [`Allow`] rule, read by the client verifier on every
/// handshake. It starts unset, and unset refuses everyone; a change applies
/// to the next handshake and leaves accepted connections up.
#[derive(Debug, Default)]
pub struct Allowlist(RwLock<Option<Allow>>);

impl Allowlist {
    /// Replaces the rule.
    pub fn set(&self, allow: Allow) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Some(allow);
    }

    /// Whether a client proving `id` may connect.
    pub fn allows(&self, id: &NodeId) -> bool {
        match &*self.0.read().unwrap_or_else(|e| e.into_inner()) {
            Some(Allow::Any) => true,
            Some(Allow::Only(set)) => set.contains(id),
            None => false,
        }
    }
}

/// A client config for one dial: it accepts only a server that proves `peer`'s
/// key. Build a fresh one per dial; rustls ties stored sessions to the
/// verifier `Arc`, and resumption is off as well (SPEC §12.2). Pass
/// [`SERVER_NAME`] as the server name.
pub fn client_config(
    key: &SecretKey,
    peer: NodeId,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>, Error> {
    let mut c = ClientConfig::builder_with_provider(Arc::new(rawayan::tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServer(peer)))
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(certified(
            key,
        ))));
    c.resumption = Resumption::disabled();
    c.enable_sni = false;
    c.alpn_protocols = alpn_protocols;
    Ok(Arc::new(c))
}

/// A server config offering exactly `alpn_protocols`. Every client must prove
/// a key that `allow` accepts. No tickets and no 0-RTT.
pub fn server_config(
    key: &SecretKey,
    allow: Arc<Allowlist>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>, Error> {
    let mut c = ServerConfig::builder_with_provider(Arc::new(rawayan::tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(AllowedClient(allow)))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(certified(
            key,
        ))));
    c.send_tls13_tickets = 0;
    c.max_early_data_size = 0;
    c.alpn_protocols = alpn_protocols;
    Ok(Arc::new(c))
}

/// Transport settings for P2P connections (SPEC §12.2, §12.7).
pub fn transport_config() -> TransportConfig {
    TransportConfig {
        active_connection_id_limit: 10,
        keep_alive_interval: Some(Duration::from_secs(15)),
        p2p: true,
        ..TransportConfig::default()
    }
}

fn certified(key: &SecretKey) -> Arc<CertifiedKey> {
    let signer = Ed25519(Arc::new(ed25519_dalek::SigningKey::from_bytes(
        &key.to_bytes(),
    )));
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(spki(&key.node_id()))],
        Arc::new(signer),
    ))
}

/// The peer's key from a certificate message, or the alert-carrying error.
fn presented(end_entity: &[u8], intermediates: &[CertificateDer<'_>]) -> Result<NodeId, Error> {
    intermediates
        .is_empty()
        .then(|| node_id_from_spki(end_entity))
        .flatten()
        .ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))
}

/// CertificateVerify: the peer holds the private half of the key it presented.
fn verify_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    let bad = Error::InvalidCertificate(CertificateError::BadSignature);
    let id =
        node_id_from_spki(cert).ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?;
    let sig: &[u8; 64] = dss.signature().try_into().map_err(|_| bad.clone())?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(id.as_bytes()).map_err(|_| bad.clone())?;
    if dss.scheme != SignatureScheme::ED25519
        || key
            .verify_strict(message, &ed25519_dalek::Signature::from_bytes(sig))
            .is_err()
    {
        return Err(bad);
    }
    Ok(HandshakeSignatureValid::assertion())
}

fn tls12_refused() -> Error {
    Error::PeerIncompatible(PeerIncompatible::Tls13RequiredForQuic)
}

/// Accepts only a server proving one NodeId.
#[derive(Debug)]
struct PinnedServer(NodeId);

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if presented(end_entity, intermediates)? != self.0 {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(tls12_refused())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Requires a client key and checks it against the allowlist, so a refused
/// NodeId never completes a handshake.
#[derive(Debug)]
struct AllowedClient(Arc<Allowlist>);

impl ClientCertVerifier for AllowedClient {
    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if !self.0.allows(&presented(end_entity, intermediates)?) {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(tls12_refused())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Our own key for rustls. `ed25519_dalek::SigningKey` zeroizes on drop, which
/// a PKCS#8 copy handed to the provider would not.
#[derive(Clone)]
struct Ed25519(Arc<ed25519_dalek::SigningKey>);

impl std::fmt::Debug for Ed25519 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ed25519")
    }
}

impl SigningKey for Ed25519 {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(
            [&SPKI_PREFIX[..], self.0.verifying_key().as_bytes()]
                .concat()
                .into(),
        )
    }
}

impl Signer for Ed25519 {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn spki_roundtrip_and_refusals() {
        let id = SecretKey::from_bytes(&[3; 32]).node_id();
        let der = spki(&id);
        assert_eq!(der.len(), 44);
        assert_eq!(node_id_from_spki(&der), Some(id));
        assert_eq!(node_id_from_spki(&der[..43]), None);
        assert_eq!(node_id_from_spki(&[&der[..], &[0]].concat()), None);
        let mut other_oid = der.clone();
        other_oid[8] = 0x71; // id-Ed448
        assert_eq!(node_id_from_spki(&other_oid), None);
        // The identity point is a weak key.
        let mut weak = SPKI_PREFIX.to_vec();
        weak.push(1);
        weak.extend_from_slice(&[0; 31]);
        assert_eq!(node_id_from_spki(&weak), None);
    }

    #[test]
    fn allowlist_starts_closed() {
        let list = Allowlist::default();
        let a = SecretKey::from_bytes(&[1; 32]).node_id();
        let b = SecretKey::from_bytes(&[2; 32]).node_id();
        assert!(!list.allows(&a));
        list.set(Allow::Only([a].into()));
        assert!(list.allows(&a) && !list.allows(&b));
        list.set(Allow::Any);
        assert!(list.allows(&b));
    }
}
