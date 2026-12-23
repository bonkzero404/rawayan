//! The signed discovery record of SPEC §12.8: one TXT character-string that
//! names a node's home relay and, if it opted in, its direct addresses.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use super::domain;
use crate::id::{NodeId, SecretKey, SignContext};

/// The longest record in bytes, so it fits one TXT character-string.
pub const MAX_LEN: usize = 253;
/// The only record version.
pub const VERSION: u8 = 1;
/// The most direct addresses a record carries.
pub const MAX_DIRECT: usize = 4;
/// The longest relay host name in bytes.
pub const MAX_HOST_LEN: usize = 63;
/// How far ahead of now `expires` may be, in seconds.
pub const MAX_LIFETIME: u64 = 24 * 3600;

const SIG_LEN: usize = 64;

/// What a verified record says about a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Raised by the publisher on every change; lower ones are refused.
    pub seq: u64,
    /// Unix seconds after which the record is invalid.
    pub expires: u32,
    /// The home relay's NodeId, pinned when dialing it.
    pub relay_id: [u8; 32],
    /// 1 to 63 bytes of lowercase LDH labels.
    pub relay_host: String,
    /// The home relay's TCP port.
    pub relay_port: u16,
    /// At most [`MAX_DIRECT`] addresses. IPv6 flow info and scope are not
    /// carried. Not filtered here; the caller applies the candidate filter.
    pub direct: Vec<SocketAddr>,
}

/// Why a record cannot be signed or was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordError {
    /// The domain is not 1 to 150 bytes of lowercase LDH labels.
    Domain,
    /// Truncated, trailing bytes, longer than [`MAX_LEN`], more than
    /// [`MAX_DIRECT`] addresses or an unknown address family.
    Malformed,
    /// A version other than [`VERSION`].
    Version,
    /// Nonzero flags.
    Flags,
    /// The relay host is not 1 to 63 bytes of lowercase LDH labels.
    Host,
    /// `expires` is not after now, or more than [`MAX_LIFETIME`] ahead.
    Expiry,
    /// `seq` is below the lowest the caller accepts.
    Seq,
    /// The signature does not verify for this domain and NodeId.
    Signature,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Domain => "discovery domain is not valid",
            Self::Malformed => "discovery record is malformed",
            Self::Version => "discovery record has an unknown version",
            Self::Flags => "discovery record has nonzero flags",
            Self::Host => "discovery record relay host is not valid",
            Self::Expiry => "discovery record is expired or expires too far ahead",
            Self::Seq => "discovery record seq is lower than one already seen",
            Self::Signature => "discovery record signature is invalid",
        })
    }
}

impl std::error::Error for RecordError {}

impl Record {
    /// Encodes the record and signs it for `domain` with `key`. Refuses a
    /// domain or host that is not valid LDH and more than [`MAX_DIRECT`]
    /// addresses. `expires` is not checked against the clock.
    pub fn sign(&self, key: &SecretKey, domain: &str) -> Result<Vec<u8>, RecordError> {
        if !domain::is_valid(domain) {
            return Err(RecordError::Domain);
        }
        let host_len = u8::try_from(self.relay_host.len())
            .ok()
            .filter(|_| valid_host(&self.relay_host))
            .ok_or(RecordError::Host)?;
        let count = u8::try_from(self.direct.len())
            .ok()
            .filter(|&n| usize::from(n) <= MAX_DIRECT)
            .ok_or(RecordError::Malformed)?;
        let mut out = Vec::with_capacity(MAX_LEN);
        out.extend_from_slice(&[VERSION, 0]);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.expires.to_be_bytes());
        out.extend_from_slice(&self.relay_id);
        out.push(host_len);
        out.extend_from_slice(self.relay_host.as_bytes());
        out.extend_from_slice(&self.relay_port.to_be_bytes());
        out.push(count);
        for addr in &self.direct {
            match addr.ip() {
                IpAddr::V4(ip) => {
                    out.push(4);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(6);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        let sig = key.sign_with_context(
            SignContext::Dns,
            &signed_message(domain, &key.node_id(), &out),
        );
        out.extend_from_slice(&sig);
        Ok(out)
    }

    /// Parses `bytes` and checks, cheapest first: the format, `expires`
    /// against `now` (Unix seconds), `seq >= min_seq`, then the signature
    /// for `domain` and `node_id`. The relay passes the stored seq plus one,
    /// a resolver the highest seq it has seen.
    pub fn verify(
        bytes: &[u8],
        domain: &str,
        node_id: &NodeId,
        now: u64,
        min_seq: u64,
    ) -> Result<Self, RecordError> {
        if !domain::is_valid(domain) {
            return Err(RecordError::Domain);
        }
        let (record, body, sig) = decode(bytes)?;
        let expires = u64::from(record.expires);
        if expires <= now || expires > now.saturating_add(MAX_LIFETIME) {
            return Err(RecordError::Expiry);
        }
        if record.seq < min_seq {
            return Err(RecordError::Seq);
        }
        if !node_id.verify_with_context(
            SignContext::Dns,
            &signed_message(domain, node_id, body),
            sig,
        ) {
            return Err(RecordError::Signature);
        }
        Ok(record)
    }
}

/// `domain_len || domain || node_id || body`; the context is prepended by
/// [`SecretKey::sign_with_context`] and [`NodeId::verify_with_context`].
fn signed_message(domain: &str, node_id: &NodeId, body: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(1 + domain.len() + 32 + body.len());
    // Callers checked domain::is_valid, so the length fits a u8.
    msg.push(u8::try_from(domain.len()).unwrap_or(u8::MAX));
    msg.extend_from_slice(domain.as_bytes());
    msg.extend_from_slice(node_id.as_bytes());
    msg.extend_from_slice(body);
    msg
}

fn valid_host(host: &str) -> bool {
    host.len() <= MAX_HOST_LEN && domain::is_valid(host)
}

/// Splits a record into its fields, the signed body and the signature.
fn decode(bytes: &[u8]) -> Result<(Record, &[u8], &[u8; 64]), RecordError> {
    if bytes.len() > MAX_LEN {
        return Err(RecordError::Malformed);
    }
    let body_len = bytes
        .len()
        .checked_sub(SIG_LEN)
        .ok_or(RecordError::Malformed)?;
    let (body, sig) = bytes
        .split_at_checked(body_len)
        .ok_or(RecordError::Malformed)?;
    let sig = <&[u8; 64]>::try_from(sig).map_err(|_| RecordError::Malformed)?;
    let mut r = Reader(body);
    if r.u8()? != VERSION {
        return Err(RecordError::Version);
    }
    if r.u8()? != 0 {
        return Err(RecordError::Flags);
    }
    let seq = u64::from_be_bytes(r.array()?);
    let expires = u32::from_be_bytes(r.array()?);
    let relay_id = r.array()?;
    let host_len = usize::from(r.u8()?);
    let relay_host = std::str::from_utf8(r.take(host_len)?)
        .ok()
        .filter(|h| valid_host(h))
        .ok_or(RecordError::Host)?
        .to_owned();
    let relay_port = u16::from_be_bytes(r.array()?);
    let count = usize::from(r.u8()?);
    if count > MAX_DIRECT {
        return Err(RecordError::Malformed);
    }
    let mut direct = Vec::with_capacity(count);
    for _ in 0..count {
        let ip = match r.u8()? {
            4 => IpAddr::from(r.array::<4>()?),
            6 => IpAddr::from(r.array::<16>()?),
            _ => return Err(RecordError::Malformed),
        };
        direct.push(SocketAddr::new(ip, u16::from_be_bytes(r.array()?)));
    }
    if !r.0.is_empty() {
        return Err(RecordError::Malformed);
    }
    let record = Record {
        seq,
        expires,
        relay_id,
        relay_host,
        relay_port,
        direct,
    };
    Ok((record, body, sig))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], RecordError> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(RecordError::Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], RecordError> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| RecordError::Malformed)
    }

    fn u8(&mut self) -> Result<u8, RecordError> {
        Ok(u8::from_be_bytes(self.array()?))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;

    const DOMAIN: &str = "example.org";
    const NOW: u64 = 1_800_000_000;

    fn key() -> SecretKey {
        SecretKey::from_bytes(&[9; 32])
    }

    fn record() -> Record {
        Record {
            seq: 7,
            expires: u32::try_from(NOW + 3600).unwrap(),
            relay_id: [3; 32],
            relay_host: "relay.example.org".into(),
            relay_port: 443,
            direct: vec![
                "192.0.2.1:4433".parse().unwrap(),
                "[2001:db8::1]:4433".parse().unwrap(),
            ],
        }
    }

    /// The longest record: a 63-byte host and four IPv6 addresses.
    pub(crate) fn max_record() -> Record {
        Record {
            relay_host: "a".repeat(MAX_HOST_LEN),
            direct: vec!["[2001:db8::1]:1".parse().unwrap(); MAX_DIRECT],
            ..record()
        }
    }

    fn verify(bytes: &[u8]) -> Result<Record, RecordError> {
        Record::verify(bytes, DOMAIN, &key().node_id(), NOW, 0)
    }

    #[test]
    fn roundtrip() {
        let bytes = record().sign(&key(), DOMAIN).unwrap();
        assert_eq!(verify(&bytes), Ok(record()));
        let max = max_record().sign(&key(), DOMAIN).unwrap();
        assert_eq!(max.len(), MAX_LEN);
        assert_eq!(verify(&max), Ok(max_record()));
        let bare = Record {
            direct: vec![],
            ..record()
        };
        assert_eq!(verify(&bare.sign(&key(), DOMAIN).unwrap()), Ok(bare));
    }

    #[test]
    fn every_tampered_byte_refused() {
        let bytes = record().sign(&key(), DOMAIN).unwrap();
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            assert!(verify(&bad).is_err(), "byte {i}");
        }
    }

    #[test]
    fn wrong_domain_or_node_refused() {
        let bytes = record().sign(&key(), DOMAIN).unwrap();
        let id = key().node_id();
        assert_eq!(
            Record::verify(&bytes, "example.com", &id, NOW, 0),
            Err(RecordError::Signature)
        );
        let other = SecretKey::from_bytes(&[10; 32]).node_id();
        assert_eq!(
            Record::verify(&bytes, DOMAIN, &other, NOW, 0),
            Err(RecordError::Signature)
        );
    }

    #[test]
    fn lower_seq_refused() {
        let bytes = record().sign(&key(), DOMAIN).unwrap();
        let id = key().node_id();
        assert!(Record::verify(&bytes, DOMAIN, &id, NOW, 7).is_ok());
        assert_eq!(
            Record::verify(&bytes, DOMAIN, &id, NOW, 8),
            Err(RecordError::Seq)
        );
    }

    #[test]
    fn expiry_window() {
        let bytes = record().sign(&key(), DOMAIN).unwrap();
        let id = key().node_id();
        let expires = NOW + 3600;
        assert!(Record::verify(&bytes, DOMAIN, &id, expires - 1, 0).is_ok());
        assert_eq!(
            Record::verify(&bytes, DOMAIN, &id, expires, 0),
            Err(RecordError::Expiry)
        );
        assert!(Record::verify(&bytes, DOMAIN, &id, expires - MAX_LIFETIME, 0).is_ok());
        assert_eq!(
            Record::verify(&bytes, DOMAIN, &id, expires - MAX_LIFETIME - 1, 0),
            Err(RecordError::Expiry)
        );
    }

    #[test]
    fn domain_bound() {
        let at_max = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(22));
        let over = format!("{at_max}c");
        let bytes = record().sign(&key(), &at_max).unwrap();
        assert!(Record::verify(&bytes, &at_max, &key().node_id(), NOW, 0).is_ok());
        assert_eq!(record().sign(&key(), &over), Err(RecordError::Domain));
        assert_eq!(
            Record::verify(&bytes, &over, &key().node_id(), NOW, 0),
            Err(RecordError::Domain)
        );
    }

    /// Re-signs `body` so the checks after the signature are reached.
    fn signed(body: &[u8]) -> Vec<u8> {
        let k = key();
        let sig = k.sign_with_context(
            SignContext::Dns,
            &signed_message(DOMAIN, &k.node_id(), body),
        );
        [body, &sig].concat()
    }

    #[test]
    fn format_rules() {
        let bytes = record().sign(&key(), DOMAIN).unwrap();
        let body = &bytes[..bytes.len() - SIG_LEN];
        let with = |i: usize, v: u8| {
            let mut b = body.to_vec();
            b[i] = v;
            signed(&b)
        };
        assert_eq!(verify(&with(0, 2)), Err(RecordError::Version));
        assert_eq!(verify(&with(1, 1)), Err(RecordError::Flags));
        // Host starts at 47, after version, flags, seq, expires, relay_id, host_len.
        assert_eq!(verify(&with(47, b'R')), Err(RecordError::Host));
        assert_eq!(verify(&with(47, b'-')), Err(RecordError::Host));
        assert_eq!(verify(&with(46, 0)), Err(RecordError::Host));
        let count_at = 47 + "relay.example.org".len() + 2;
        assert_eq!(verify(&with(count_at, 5)), Err(RecordError::Malformed));
        assert_eq!(verify(&with(count_at + 1, 5)), Err(RecordError::Malformed));
        // Five complete IPv4 entries fit in MAX_LEN, so only the count cap refuses them.
        let four = Record {
            direct: vec!["192.0.2.1:1".parse().unwrap(); MAX_DIRECT],
            ..record()
        };
        let four = four.sign(&key(), DOMAIN).unwrap();
        let mut five = four[..four.len() - SIG_LEN].to_vec();
        five[count_at] = 5;
        five.extend_from_slice(&[4, 192, 0, 2, 1, 0, 1]);
        assert!(five.len() + SIG_LEN <= MAX_LEN);
        assert_eq!(verify(&signed(&five)), Err(RecordError::Malformed));
        assert_eq!(
            verify(&signed(&[body, &[0]].concat())),
            Err(RecordError::Malformed)
        );
        assert_eq!(
            verify(&signed(&body[..body.len() - 1])),
            Err(RecordError::Malformed)
        );
        assert_eq!(verify(&bytes[..SIG_LEN - 1]), Err(RecordError::Malformed));
        let long = [bytes.as_slice(), &[0; MAX_LEN]].concat();
        assert_eq!(verify(&long[..MAX_LEN + 1]), Err(RecordError::Malformed));
    }

    #[test]
    fn sign_refuses_bad_fields() {
        let five = Record {
            direct: vec!["192.0.2.1:1".parse().unwrap(); MAX_DIRECT + 1],
            ..record()
        };
        assert_eq!(five.sign(&key(), DOMAIN), Err(RecordError::Malformed));
        for host in ["", "Relay.org", "a_b", &"a".repeat(MAX_HOST_LEN + 1)] {
            let bad = Record {
                relay_host: host.into(),
                ..record()
            };
            assert_eq!(bad.sign(&key(), DOMAIN), Err(RecordError::Host), "{host}");
        }
    }
}
