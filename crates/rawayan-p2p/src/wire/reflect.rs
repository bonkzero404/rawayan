//! UDP reflector requests and replies (SPEC §12.5). Both carry a 16-byte
//! HMAC-SHA256 tag under the node's `udp_key`, checked in constant time.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// Request length: `"RWR1" | node_id[32] | epoch u32 | nonce[12] | tag[16]`.
pub const REQUEST_LEN: usize = 68;
/// Reply length: `"RWR2" | nonce[12] | family u8 | ip[16] | port u16 | tag[16]`.
pub const REPLY_LEN: usize = 51;
const _: () = assert!(REPLY_LEN < REQUEST_LEN, "a reply must not amplify");

const REQUEST_MAGIC: [u8; 4] = *b"RWR1";
const REPLY_MAGIC: [u8; 4] = *b"RWR2";
const TAG_LEN: usize = 16;

/// Why a reflector datagram was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not exactly [`REQUEST_LEN`] or [`REPLY_LEN`] bytes.
    Length,
    /// Not `RWR1` or `RWR2`.
    Magic,
    /// A family other than 4 or 6, or one that does not match the address.
    Family,
    /// No key for this NodeId and epoch.
    Epoch,
    /// The tag does not match.
    Tag,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "reflector datagram of the wrong length",
            Self::Magic => "reflector datagram with the wrong magic",
            Self::Family => "reflector reply with a bad address family",
            Self::Epoch => "reflector request for an unknown epoch",
            Self::Tag => "reflector datagram with a bad tag",
        })
    }
}

impl std::error::Error for Error {}

/// `HMAC-SHA256(reflector_root, node_id || epoch)`, the key Ready and
/// KeyUpdate hand to the node.
pub fn udp_key(root: &[u8; 32], node_id: &[u8; 32], epoch: u32) -> [u8; 32] {
    let mut mac = hmac(root);
    mac.update(node_id);
    mac.update(&epoch.to_be_bytes());
    mac.finalize().into_bytes().into()
}

/// A node asking for its reflexive address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// The asking node.
    pub node_id: [u8; 32],
    /// The epoch of the key that tags the request.
    pub epoch: u32,
    /// Echoed in the reply.
    pub nonce: [u8; 12],
}

impl Request {
    /// The request, tagged under `udp_key`.
    pub fn encode(&self, udp_key: &[u8; 32]) -> [u8; REQUEST_LEN] {
        let mut out = [0u8; REQUEST_LEN];
        let (body, tail) = out.split_at_mut(REQUEST_LEN - TAG_LEN);
        for (dst, src) in body.iter_mut().zip(
            REQUEST_MAGIC
                .iter()
                .chain(&self.node_id)
                .chain(&self.epoch.to_be_bytes())
                .chain(&self.nonce),
        ) {
            *dst = *src;
        }
        tail.copy_from_slice(&tag(udp_key, body));
        out
    }

    /// Parses a request and checks its tag under `key(node_id, epoch)`, which
    /// returns `None` for an epoch the relay no longer accepts. The relay keeps
    /// no state, so this is the whole check.
    pub fn open(
        datagram: &[u8],
        key: impl FnOnce(&[u8; 32], u32) -> Option<[u8; 32]>,
    ) -> Result<Self, Error> {
        let (body, tag) = split(datagram, REQUEST_LEN, REQUEST_MAGIC)?;
        let mut r = body.get(4..).unwrap_or_default();
        let req = Self {
            node_id: take(&mut r).ok_or(Error::Length)?,
            epoch: take(&mut r).map(u32::from_be_bytes).ok_or(Error::Length)?,
            nonce: take(&mut r).ok_or(Error::Length)?,
        };
        let udp_key = key(&req.node_id, req.epoch).ok_or(Error::Epoch)?;
        check_tag(&udp_key, body, tag)?;
        Ok(req)
    }
}

/// The relay's answer: the source address the request came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    /// The request's nonce.
    pub nonce: [u8; 12],
    /// The reflexive address. IPv4 travels as IPv4-mapped IPv6.
    pub addr: SocketAddr,
}

impl Reply {
    /// The reply, tagged under the `udp_key` of the request it answers.
    pub fn encode(&self, udp_key: &[u8; 32]) -> [u8; REPLY_LEN] {
        let (family, ip) = match self.addr.ip().to_canonical() {
            IpAddr::V4(v4) => (4, v4.to_ipv6_mapped()),
            IpAddr::V6(v6) => (6, v6),
        };
        let mut out = [0u8; REPLY_LEN];
        let (body, tail) = out.split_at_mut(REPLY_LEN - TAG_LEN);
        for (dst, src) in body.iter_mut().zip(
            REPLY_MAGIC
                .iter()
                .chain(&self.nonce)
                .chain(&[family])
                .chain(&ip.octets())
                .chain(&self.addr.port().to_be_bytes()),
        ) {
            *dst = *src;
        }
        tail.copy_from_slice(&tag(udp_key, body));
        out
    }

    /// Parses a reply and checks its tag under the `udp_key` the request used.
    /// The caller still checks the source address and the nonce.
    pub fn decode(datagram: &[u8], udp_key: &[u8; 32]) -> Result<Self, Error> {
        let (body, tag) = split(datagram, REPLY_LEN, REPLY_MAGIC)?;
        check_tag(udp_key, body, tag)?;
        let mut r = body.get(4..).unwrap_or_default();
        let nonce = take(&mut r).ok_or(Error::Length)?;
        let [family] = take(&mut r).ok_or(Error::Length)?;
        let ip = Ipv6Addr::from(take::<16>(&mut r).ok_or(Error::Length)?);
        let port = take(&mut r).map(u16::from_be_bytes).ok_or(Error::Length)?;
        let ip = match (family, ip.to_ipv4_mapped()) {
            (4, Some(v4)) => IpAddr::V4(v4),
            (6, None) => IpAddr::V6(ip),
            _ => return Err(Error::Family),
        };
        Ok(Self {
            nonce,
            addr: SocketAddr::new(ip, port),
        })
    }
}

/// Splits an exact-length datagram into its tagged body and its tag.
fn split(datagram: &[u8], len: usize, magic: [u8; 4]) -> Result<(&[u8], &[u8]), Error> {
    if datagram.len() != len {
        return Err(Error::Length);
    }
    if !datagram.starts_with(&magic) {
        return Err(Error::Magic);
    }
    Ok(datagram.split_at(len - TAG_LEN))
}

fn take<const N: usize>(r: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = r.split_first_chunk::<N>()?;
    *r = rest;
    Some(*head)
}

fn hmac(key: &[u8; 32]) -> Hmac<Sha256> {
    <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"))
}

/// `HMAC-SHA256(udp_key, body)[..16]`, the tag that ends a request or reply.
pub fn tag(udp_key: &[u8; 32], body: &[u8]) -> [u8; TAG_LEN] {
    let mut mac = hmac(udp_key);
    mac.update(body);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(
        mac.finalize()
            .into_bytes()
            .get(..TAG_LEN)
            .unwrap_or(&[0; TAG_LEN]),
    );
    tag
}

/// Constant-time through `Mac::verify_truncated_left`.
fn check_tag(udp_key: &[u8; 32], body: &[u8], tag: &[u8]) -> Result<(), Error> {
    let mut mac = hmac(udp_key);
    mac.update(body);
    mac.verify_truncated_left(tag).map_err(|_| Error::Tag)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const ROOT: [u8; 32] = [0x42; 32];
    const NODE: [u8; 32] = [7; 32];

    fn req() -> Request {
        Request {
            node_id: NODE,
            epoch: 494_123,
            nonce: [9; 12],
        }
    }

    #[test]
    fn request_roundtrip_and_tag() {
        let key = udp_key(&ROOT, &NODE, 494_123);
        assert_ne!(key, udp_key(&ROOT, &NODE, 494_124));
        let wire = req().encode(&key);
        assert_eq!(&wire[..4], b"RWR1");
        let keys = |id: &[u8; 32], epoch| Some(udp_key(&ROOT, id, epoch));
        assert_eq!(Request::open(&wire, keys), Ok(req()));
        assert_eq!(Request::open(&wire, |_, _| None), Err(Error::Epoch));

        for i in 0..REQUEST_LEN {
            let mut bad = wire;
            bad[i] ^= 1;
            assert!(Request::open(&bad, keys).is_err(), "byte {i}");
        }
        assert_eq!(Request::open(&wire[..67], keys), Err(Error::Length));
        let mut magic = wire;
        magic[3] = b'2';
        assert_eq!(Request::open(&magic, keys), Err(Error::Magic));
    }

    #[test]
    fn reply_roundtrip_both_families() {
        let key = udp_key(&ROOT, &NODE, 1);
        for addr in [
            "203.0.113.7:40000",
            "[2001:db8::1]:443",
            "[::ffff:198.51.100.2]:1",
        ] {
            let addr: SocketAddr = addr.parse().unwrap();
            let wire = Reply {
                nonce: [3; 12],
                addr,
            }
            .encode(&key);
            let back = Reply::decode(&wire, &key).unwrap();
            assert_eq!(back.nonce, [3; 12]);
            assert_eq!(back.addr.ip(), addr.ip().to_canonical());
            assert_eq!(back.addr.port(), addr.port());
            assert_eq!(
                Reply::decode(&wire, &udp_key(&ROOT, &NODE, 2)),
                Err(Error::Tag)
            );
        }
        let wire = Reply {
            nonce: [3; 12],
            addr: "192.0.2.1:9".parse().unwrap(),
        }
        .encode(&key);
        assert_eq!(wire[16], 4);
        assert_eq!(
            wire[17..33],
            Ipv6Addr::from([0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201]).octets()
        );
    }

    #[test]
    fn reply_family_must_match_address() {
        let key = udp_key(&ROOT, &NODE, 1);
        for (addr, family) in [
            ("192.0.2.1:9", 6u8),
            ("[2001:db8::1]:9", 4),
            ("[2001:db8::1]:9", 5),
        ] {
            let mut wire = Reply {
                nonce: [0; 12],
                addr: addr.parse().unwrap(),
            }
            .encode(&key);
            wire[16] = family;
            let tag = tag(&key, &wire[..REPLY_LEN - TAG_LEN]);
            wire[REPLY_LEN - TAG_LEN..].copy_from_slice(&tag);
            assert_eq!(
                Reply::decode(&wire, &key),
                Err(Error::Family),
                "{addr} {family}"
            );
        }
    }
}
