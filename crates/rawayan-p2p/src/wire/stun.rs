//! STUN Binding requests and replies (RFC 5389), the part candidate gathering
//! needs: ask a server which address a datagram came from (SPEC §12.5).
//!
//! A reply is trusted only as far as the transaction ID and the source address
//! the caller checks, as for the relay's own reflector.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Request length: the 20-byte header, no attributes.
pub const REQUEST_LEN: usize = 20;
/// The longest reply read, which bounds the work for one datagram. A Binding
/// reply with a mapped address is 32 or 44 bytes; a server may add a few more.
pub const MAX_REPLY_LEN: usize = 548;

const COOKIE: u32 = 0x2112_A442;
/// The top 16 bits of [`COOKIE`], which mask the port.
const COOKIE_PORT: u16 = 0x2112;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const MAPPED_ADDRESS: u16 = 0x0001;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const FAMILY_V4: u8 = 1;
const FAMILY_V6: u8 = 2;

/// Why a datagram is not a usable Binding reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Shorter than the header or longer than [`MAX_REPLY_LEN`].
    Length,
    /// Not a Binding success: another type, the wrong cookie, or a length field
    /// that does not match the datagram.
    Header,
    /// The transaction ID is not the one the request used.
    Transaction,
    /// An attribute that overruns the message, or a malformed address.
    Attribute,
    /// The reply names no address.
    NoAddress,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "STUN datagram of the wrong length",
            Self::Header => "STUN datagram that is not a Binding success",
            Self::Transaction => "STUN reply for another transaction",
            Self::Attribute => "STUN reply with a malformed attribute",
            Self::NoAddress => "STUN reply without a mapped address",
        })
    }
}

impl std::error::Error for Error {}

/// A Binding request with transaction ID `tid`.
pub fn encode_request(tid: &[u8; 12]) -> [u8; REQUEST_LEN] {
    let mut out = [0u8; REQUEST_LEN];
    for (dst, src) in out.iter_mut().zip(
        BINDING_REQUEST
            .to_be_bytes()
            .iter()
            .chain(&[0, 0])
            .chain(&COOKIE.to_be_bytes())
            .chain(tid),
    ) {
        *dst = *src;
    }
    out
}

/// The address a Binding success reports for the request with transaction ID
/// `tid`. `XOR-MAPPED-ADDRESS` wins over `MAPPED-ADDRESS`. The caller still
/// checks the source address of the datagram.
pub fn parse_reply(datagram: &[u8], tid: &[u8; 12]) -> Result<SocketAddr, Error> {
    if !(REQUEST_LEN..=MAX_REPLY_LEN).contains(&datagram.len()) {
        return Err(Error::Length);
    }
    let kind = be16(datagram, 0).ok_or(Error::Length)?;
    let len = usize::from(be16(datagram, 2).ok_or(Error::Length)?);
    if kind != BINDING_SUCCESS
        || len % 4 != 0
        || len != datagram.len().saturating_sub(REQUEST_LEN)
        || datagram.get(4..8) != Some(&COOKIE.to_be_bytes()[..])
    {
        return Err(Error::Header);
    }
    if datagram.get(8..REQUEST_LEN) != Some(&tid[..]) {
        return Err(Error::Transaction);
    }
    let mut rest = datagram.get(REQUEST_LEN..).unwrap_or_default();
    let (mut xor, mut plain, mut malformed) = (None, None, false);
    while !rest.is_empty() {
        let kind = be16(rest, 0).ok_or(Error::Attribute)?;
        let size = usize::from(be16(rest, 2).ok_or(Error::Attribute)?);
        let end = size.checked_add(4).ok_or(Error::Attribute)?;
        let value = rest.get(4..end).ok_or(Error::Attribute)?;
        // A bad address attribute only counts when no other one is good.
        match kind {
            XOR_MAPPED_ADDRESS => match address(value, Some(tid)) {
                Ok(addr) => xor = Some(addr),
                Err(_) => malformed = true,
            },
            MAPPED_ADDRESS => match address(value, None) {
                Ok(addr) => plain = Some(addr),
                Err(_) => malformed = true,
            },
            _ => {}
        }
        // Attribute values are padded to a multiple of four bytes.
        let next = end.checked_add(3).ok_or(Error::Attribute)? & !3;
        rest = rest.get(next..).ok_or(Error::Attribute)?;
    }
    let none = if malformed {
        Error::Attribute
    } else {
        Error::NoAddress
    };
    xor.or(plain).ok_or(none)
}

/// An address attribute: a reserved byte, the family, the port and the IP.
/// With `tid` the port and IP are XORed with the cookie (and for IPv6 the
/// transaction ID).
fn address(value: &[u8], tid: Option<&[u8; 12]>) -> Result<SocketAddr, Error> {
    let family = *value.get(1).ok_or(Error::Attribute)?;
    let port = be16(value, 2).ok_or(Error::Attribute)?;
    // RFC 5389 fixes the value at 8 bytes for IPv4 and 20 for IPv6.
    let ip = match family {
        FAMILY_V4 if value.len() == 8 => {
            let mut octets: [u8; 4] = value
                .get(4..8)
                .and_then(|b| b.try_into().ok())
                .ok_or(Error::Attribute)?;
            if tid.is_some() {
                xor_in_place(&mut octets, &COOKIE.to_be_bytes());
            }
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        FAMILY_V6 if value.len() == 20 => {
            let mut octets: [u8; 16] = value
                .get(4..20)
                .and_then(|b| b.try_into().ok())
                .ok_or(Error::Attribute)?;
            if let Some(tid) = tid {
                let mut key = [0u8; 16];
                for (dst, src) in key.iter_mut().zip(COOKIE.to_be_bytes().iter().chain(tid)) {
                    *dst = *src;
                }
                xor_in_place(&mut octets, &key);
            }
            IpAddr::V6(Ipv6Addr::from(octets)).to_canonical()
        }
        _ => return Err(Error::Attribute),
    };
    let port = if tid.is_some() {
        port ^ COOKIE_PORT
    } else {
        port
    };
    if port == 0 {
        return Err(Error::Attribute);
    }
    Ok(SocketAddr::new(ip, port))
}

/// A Binding success for `tid` that names `addr` in an XOR-MAPPED-ADDRESS, for
/// tests of the code that sends requests.
#[cfg(test)]
pub(crate) fn encode_reply(tid: &[u8; 12], addr: SocketAddr) -> Vec<u8> {
    let mut value = vec![0];
    value.extend((addr.port() ^ COOKIE_PORT).to_be_bytes());
    let mut key = [0u8; 16];
    for (dst, src) in key.iter_mut().zip(COOKIE.to_be_bytes().iter().chain(tid)) {
        *dst = *src;
    }
    match addr.ip() {
        IpAddr::V4(ip) => {
            let mut octets = ip.octets();
            xor_in_place(&mut octets, &key);
            value.splice(1..1, [FAMILY_V4]);
            value.extend(octets);
        }
        IpAddr::V6(ip) => {
            let mut octets = ip.octets();
            xor_in_place(&mut octets, &key);
            value.splice(1..1, [FAMILY_V6]);
            value.extend(octets);
        }
    }
    let mut out = Vec::new();
    out.extend(BINDING_SUCCESS.to_be_bytes());
    out.extend(u16::try_from(value.len() + 4).unwrap_or(0).to_be_bytes());
    out.extend(COOKIE.to_be_bytes());
    out.extend(tid);
    out.extend(XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend(u16::try_from(value.len()).unwrap_or(0).to_be_bytes());
    out.extend(value);
    out
}

fn xor_in_place(bytes: &mut [u8], key: &[u8]) {
    for (b, k) in bytes.iter_mut().zip(key) {
        *b ^= k;
    }
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    Some(u16::from_be_bytes(bytes.get(at..end)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    const TID: [u8; 12] = [7, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12];

    /// A Binding success for `TID` with the given attributes, each padded.
    fn reply(attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (kind, value) in attrs {
            body.extend(kind.to_be_bytes());
            body.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
            body.extend(value);
            while body.len() % 4 != 0 {
                body.push(0);
            }
        }
        let mut out = Vec::new();
        out.extend(BINDING_SUCCESS.to_be_bytes());
        out.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
        out.extend(COOKIE.to_be_bytes());
        out.extend(TID);
        out.extend(body);
        out
    }

    fn xor_v4(addr: ([u8; 4], u16)) -> (u16, Vec<u8>) {
        let mut ip = addr.0;
        xor_in_place(&mut ip, &COOKIE.to_be_bytes());
        let mut v = vec![0, FAMILY_V4];
        v.extend((addr.1 ^ COOKIE_PORT).to_be_bytes());
        v.extend(ip);
        (XOR_MAPPED_ADDRESS, v)
    }

    fn plain_v4(addr: ([u8; 4], u16)) -> (u16, Vec<u8>) {
        let mut v = vec![0, FAMILY_V4];
        v.extend(addr.1.to_be_bytes());
        v.extend(addr.0);
        (MAPPED_ADDRESS, v)
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn request_is_the_20_byte_header() {
        let r = encode_request(&TID);
        assert_eq!(&r[..8], &[0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(&r[8..], &TID);
    }

    #[test]
    fn xor_mapped_ipv4() {
        let r = reply(&[xor_v4(([192, 0, 2, 1], 32853))]);
        assert_eq!(parse_reply(&r, &TID), Ok(sa("192.0.2.1:32853")));
    }

    #[test]
    fn xor_mapped_ipv6_uses_the_transaction_id() {
        let ip: Ipv6Addr = "2001:db8::1234".parse().unwrap();
        let mut key = [0u8; 16];
        key[..4].copy_from_slice(&COOKIE.to_be_bytes());
        key[4..].copy_from_slice(&TID);
        let mut octets = ip.octets();
        xor_in_place(&mut octets, &key);
        let mut value = vec![0, FAMILY_V6];
        value.extend((40000 ^ COOKIE_PORT).to_be_bytes());
        value.extend(octets);
        let r = reply(&[(XOR_MAPPED_ADDRESS, value)]);
        assert_eq!(
            parse_reply(&r, &TID),
            Ok(SocketAddr::new(IpAddr::V6(ip), 40000))
        );
    }

    #[test]
    fn plain_mapped_address_is_the_fallback() {
        let r = reply(&[plain_v4(([203, 0, 113, 9], 4000))]);
        assert_eq!(parse_reply(&r, &TID), Ok(sa("203.0.113.9:4000")));
        let both = reply(&[
            plain_v4(([10, 0, 0, 1], 1111)),
            (0x8022, b"software".to_vec()),
            xor_v4(([203, 0, 113, 9], 4000)),
        ]);
        assert_eq!(parse_reply(&both, &TID), Ok(sa("203.0.113.9:4000")));
    }

    #[test]
    fn unknown_attributes_are_skipped() {
        let r = reply(&[(0x8022, b"odd".to_vec()), xor_v4(([198, 51, 100, 7], 5000))]);
        assert_eq!(parse_reply(&r, &TID), Ok(sa("198.51.100.7:5000")));
    }

    #[test]
    fn replies_for_another_transaction_or_of_another_kind_are_refused() {
        let r = reply(&[xor_v4(([192, 0, 2, 1], 32853))]);
        let mut other = TID;
        other[0] ^= 1;
        assert_eq!(parse_reply(&r, &other), Err(Error::Transaction));
        let mut error = r.clone();
        error[..2].copy_from_slice(&0x0111u16.to_be_bytes());
        assert_eq!(parse_reply(&error, &TID), Err(Error::Header));
        let mut cookie = r.clone();
        cookie[4] ^= 1;
        assert_eq!(parse_reply(&cookie, &TID), Err(Error::Header));
        let mut length = r;
        length[3] ^= 4;
        assert_eq!(parse_reply(&length, &TID), Err(Error::Header));
    }

    #[test]
    fn malformed_addresses_are_refused() {
        let zero_port = reply(&[xor_v4(([192, 0, 2, 1], 0))]);
        assert_eq!(parse_reply(&zero_port, &TID), Err(Error::Attribute));
        let family = reply(&[(XOR_MAPPED_ADDRESS, vec![0, 3, 0, 80, 1, 2, 3, 4])]);
        assert_eq!(parse_reply(&family, &TID), Err(Error::Attribute));
        let short = reply(&[(XOR_MAPPED_ADDRESS, vec![0, FAMILY_V4, 0, 80, 1, 2])]);
        assert_eq!(parse_reply(&short, &TID), Err(Error::Attribute));
        let none = reply(&[(0x8022, b"only software".to_vec())]);
        assert_eq!(parse_reply(&none, &TID), Err(Error::NoAddress));
        assert_eq!(parse_reply(&reply(&[]), &TID), Err(Error::NoAddress));
    }

    #[test]
    fn a_bad_address_attribute_does_not_hide_a_good_one() {
        let bad_plain = (MAPPED_ADDRESS, vec![0, 3, 0, 80, 1, 2, 3, 4]);
        let r = reply(&[bad_plain.clone(), xor_v4(([203, 0, 113, 9], 4000))]);
        assert_eq!(parse_reply(&r, &TID), Ok(sa("203.0.113.9:4000")));
        let bad_xor = xor_v4(([192, 0, 2, 1], 0));
        let r = reply(&[bad_xor, plain_v4(([203, 0, 113, 9], 4000))]);
        assert_eq!(parse_reply(&r, &TID), Ok(sa("203.0.113.9:4000")));
        // With no good address left the reply is malformed, not merely empty.
        assert_eq!(
            parse_reply(&reply(&[bad_plain]), &TID),
            Err(Error::Attribute)
        );
    }

    #[test]
    fn address_attributes_have_their_exact_length() {
        let (_, mut v4) = xor_v4(([192, 0, 2, 1], 32853));
        v4.extend([0, 0, 0, 0]);
        let r = reply(&[(XOR_MAPPED_ADDRESS, v4)]);
        assert_eq!(parse_reply(&r, &TID), Err(Error::Attribute));
        let mut v6 = vec![0, FAMILY_V6, 0, 80];
        v6.extend([0u8; 20]);
        let r = reply(&[(XOR_MAPPED_ADDRESS, v6)]);
        assert_eq!(parse_reply(&r, &TID), Err(Error::Attribute));
    }

    #[test]
    fn an_attribute_that_overruns_the_message_is_refused() {
        let mut r = reply(&[xor_v4(([192, 0, 2, 1], 32853))]);
        // The attribute now claims 200 bytes.
        r[REQUEST_LEN + 3] = 200;
        assert_eq!(parse_reply(&r, &TID), Err(Error::Attribute));
    }

    #[test]
    fn length_bounds() {
        let r = reply(&[xor_v4(([192, 0, 2, 1], 32853))]);
        assert_eq!(parse_reply(&r[..19], &TID), Err(Error::Length));
        assert_eq!(parse_reply(&[], &TID), Err(Error::Length));
        let big = reply(&[(0x8022, vec![0; 600])]);
        assert_eq!(parse_reply(&big, &TID), Err(Error::Length));
    }

    #[test]
    fn no_prefix_of_a_reply_panics() {
        let r = reply(&[
            plain_v4(([10, 0, 0, 1], 1111)),
            xor_v4(([192, 0, 2, 1], 32853)),
        ]);
        for end in 0..=r.len() {
            let _ = parse_reply(&r[..end], &TID);
        }
    }
}
