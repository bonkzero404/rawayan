//! Packet header parsing (RFC 9000 §17) and packet number coding (Appendix A).
//!
//! Parsing stops at the packet number: its length and value are hidden by
//! header protection, which the crypto layer removes.

use crate::cid::ConnectionId;
use crate::coding::Reader;
use crate::error::DecodeError;
use crate::frame::PacketKind;

/// The version field of QUIC v1 packets.
pub const VERSION_1: u32 = 0x0000_0001;

/// Header protection samples 16 bytes starting 4 bytes after the packet
/// number offset (RFC 9001 §5.4.2).
pub const HP_SAMPLE_LEN: usize = 16;
const MIN_PROTECTED_LEN: usize = 4 + HP_SAMPLE_LEN;

const LONG_HEADER: u8 = 0x80;
const FIXED_BIT: u8 = 0x40;

/// A packet header as parsed, with its packet number still protected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Header<'a> {
    /// Initial, 0-RTT or Handshake. `token` is empty except for Initial.
    Long {
        /// Packet type.
        kind: PacketKind,
        /// Destination connection ID.
        dcid: ConnectionId,
        /// Source connection ID.
        scid: ConnectionId,
        /// Address validation token.
        token: &'a [u8],
    },
    /// A 1-RTT packet.
    Short {
        /// Destination connection ID.
        dcid: ConnectionId,
    },
    /// Not followed by other packets in the datagram.
    Retry {
        /// Destination connection ID.
        dcid: ConnectionId,
        /// Source connection ID.
        scid: ConnectionId,
        /// Token for the client's next Initial.
        token: &'a [u8],
        /// Retry integrity tag (RFC 9001 §5.8).
        integrity_tag: [u8; 16],
    },
    /// `versions` is a list of big-endian u32, length already checked % 4.
    VersionNegotiation {
        /// Destination connection ID, up to 255 bytes.
        dcid: &'a [u8],
        /// Source connection ID, up to 255 bytes.
        scid: &'a [u8],
        /// The versions the server supports.
        versions: &'a [u8],
    },
    /// Long header of a version we do not speak. CIDs follow the version
    /// invariants (RFC 8999): up to 255 bytes. Answer with Version Negotiation.
    UnsupportedVersion {
        /// The version field.
        version: u32,
        /// Destination connection ID, up to 255 bytes.
        dcid: &'a [u8],
        /// Source connection ID, up to 255 bytes.
        scid: &'a [u8],
    },
}

/// A packet with header parsed up to the (still protected) packet number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialPacket<'a> {
    /// The parsed header.
    pub header: Header<'a>,
    /// Header plus protected payload: the AEAD associated data comes from here.
    pub bytes: &'a [u8],
    /// Offset of the protected packet number in `bytes`. Zero for Retry,
    /// Version Negotiation and unsupported versions.
    pub pn_offset: usize,
}

/// Parses the first packet in `datagram` and returns it together with any
/// coalesced packets that follow. `short_dcid_len` is the length of CIDs this
/// endpoint issued. Any error means: drop the datagram remainder.
pub fn decode_partial(
    datagram: &[u8],
    short_dcid_len: usize,
) -> Result<(PartialPacket<'_>, &[u8]), DecodeError> {
    let mut r = Reader::new(datagram);
    let first = r.u8()?;

    if first & LONG_HEADER == 0 {
        require_fixed_bit(first)?;
        let dcid = ConnectionId::new(r.bytes(short_dcid_len)?)
            .ok_or(DecodeError::Invalid("cid too long"))?;
        let pn_offset = datagram.len() - r.remaining();
        if r.remaining() < MIN_PROTECTED_LEN {
            return Err(DecodeError::Invalid(
                "too short for header protection sample",
            ));
        }
        // A short header packet extends to the end of the datagram.
        let packet = PartialPacket {
            header: Header::Short { dcid },
            bytes: datagram,
            pn_offset,
        };
        return Ok((packet, &[]));
    }

    let version = r.u32()?;
    let dcid = r.u8_prefixed()?;
    let scid = r.u8_prefixed()?;
    let whole = |header| {
        Ok((
            PartialPacket {
                header,
                bytes: datagram,
                pn_offset: 0,
            },
            &[][..],
        ))
    };

    if version == 0 {
        let versions = r.rest();
        if versions.is_empty() || !versions.len().is_multiple_of(4) {
            return Err(DecodeError::Invalid("bad version list"));
        }
        return whole(Header::VersionNegotiation {
            dcid,
            scid,
            versions,
        });
    }
    if version != VERSION_1 {
        return whole(Header::UnsupportedVersion {
            version,
            dcid,
            scid,
        });
    }

    require_fixed_bit(first)?;
    let dcid = v1_cid(dcid)?;
    let scid = v1_cid(scid)?;
    let kind = match (first >> 4) & 0x03 {
        0 => PacketKind::Initial,
        1 => PacketKind::ZeroRtt,
        2 => PacketKind::Handshake,
        _ => {
            let rest = r.rest();
            let split = rest
                .len()
                .checked_sub(16)
                .ok_or(DecodeError::UnexpectedEnd)?;
            let (token, tag) = rest.split_at(split);
            // RFC 9000 §17.2.5.2: a Retry with an empty token is discarded.
            if token.is_empty() {
                return Err(DecodeError::Invalid("empty Retry token"));
            }
            let integrity_tag = tag.try_into().map_err(|_| DecodeError::UnexpectedEnd)?;
            return whole(Header::Retry {
                dcid,
                scid,
                token,
                integrity_tag,
            });
        }
    };

    let token = if kind == PacketKind::Initial {
        r.varint_prefixed()?
    } else {
        &[]
    };
    let length = usize::try_from(r.varint()?).map_err(|_| DecodeError::UnexpectedEnd)?;
    let pn_offset = datagram.len() - r.remaining();
    if length < MIN_PROTECTED_LEN {
        return Err(DecodeError::Invalid(
            "too short for header protection sample",
        ));
    }
    let end = pn_offset
        .checked_add(length)
        .ok_or(DecodeError::UnexpectedEnd)?;
    let (bytes, rest) = datagram
        .split_at_checked(end)
        .ok_or(DecodeError::UnexpectedEnd)?;
    Ok((
        PartialPacket {
            header: Header::Long {
                kind,
                dcid,
                scid,
                token,
            },
            bytes,
            pn_offset,
        },
        rest,
    ))
}

fn require_fixed_bit(first: u8) -> Result<(), DecodeError> {
    // Known limit: rejects grease_quic_bit (RFC 9287); accept it once that transport parameter is negotiated.
    if first & FIXED_BIT == 0 {
        return Err(DecodeError::Invalid("fixed bit is zero"));
    }
    Ok(())
}

fn v1_cid(b: &[u8]) -> Result<ConnectionId, DecodeError> {
    ConnectionId::new(b).ok_or(DecodeError::Invalid("cid longer than 20 bytes"))
}

/// Recovers a full packet number from its truncated form (RFC 9000 A.3).
/// `largest_pn` is the largest successfully processed in this space.
pub fn decode_packet_number(largest_pn: Option<u64>, truncated: u64, pn_len: usize) -> u64 {
    let expected = largest_pn.map_or(0, |l| l.saturating_add(1));
    let win = 1u64 << (8 * pn_len.clamp(1, 4));
    let hwin = win / 2;
    let candidate = (expected & !(win - 1)) | truncated;
    if candidate.saturating_add(hwin) <= expected && candidate < (1 << 62) - win {
        candidate + win
    } else if candidate > expected.saturating_add(hwin) && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

/// Bytes needed to encode `full_pn` so the peer can recover it (RFC 9000 A.2):
/// the smallest `n` with `2^(8n-1) >= full_pn - largest_acked`.
pub fn packet_number_len(full_pn: u64, largest_acked: Option<u64>) -> usize {
    let unacked = match largest_acked {
        None => full_pn.saturating_add(1),
        Some(a) => full_pn.saturating_sub(a),
    };
    (1..=4)
        .find(|n| unacked <= 1u64 << (8 * n - 1))
        .unwrap_or(4)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    // RFC 9001 Appendix A.2: protected client Initial header, payload zeroed.
    fn rfc_client_initial() -> Vec<u8> {
        let mut p = vec![
            0xc0, 0, 0, 0, 1, 8, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0, 0, 0x44, 0x9e,
        ];
        p.resize(p.len() + 0x049e, 0);
        p
    }

    #[test]
    fn parses_rfc_initial() {
        let dgram = rfc_client_initial();
        let (pkt, rest) = decode_partial(&dgram, 8).unwrap();
        assert!(rest.is_empty());
        assert_eq!(pkt.pn_offset, 18);
        assert_eq!(pkt.bytes.len(), 1200);
        let Header::Long {
            kind,
            dcid,
            scid,
            token,
        } = pkt.header
        else {
            panic!()
        };
        assert_eq!(kind, PacketKind::Initial);
        assert_eq!(
            dcid.as_slice(),
            &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]
        );
        assert!(scid.is_empty() && token.is_empty());
    }

    #[test]
    fn coalesced_packets_split() {
        let mut dgram = rfc_client_initial();
        dgram.extend_from_slice(&[0x40, 1, 2]);
        let (pkt, rest) = decode_partial(&dgram, 2).unwrap();
        assert_eq!(pkt.bytes.len(), 1200);
        assert_eq!(rest, &[0x40, 1, 2]);
        // Trailing short packet too small for a sample: rejected.
        assert!(decode_partial(rest, 2).is_err());
    }

    #[test]
    fn truncated_length_rejected() {
        let mut dgram = rfc_client_initial();
        dgram.truncate(1199);
        assert_eq!(
            decode_partial(&dgram, 8).unwrap_err(),
            DecodeError::UnexpectedEnd
        );
    }

    #[test]
    fn short_header() {
        let mut dgram = vec![0x41, 0xaa, 0xbb];
        dgram.resize(3 + MIN_PROTECTED_LEN, 0);
        let (pkt, rest) = decode_partial(&dgram, 2).unwrap();
        assert_eq!(
            pkt.header,
            Header::Short {
                dcid: ConnectionId::new(&[0xaa, 0xbb]).unwrap()
            }
        );
        assert_eq!(pkt.pn_offset, 3);
        assert!(rest.is_empty());
        dgram[0] = 0x01; // fixed bit cleared
        assert!(decode_partial(&dgram, 2).is_err());
    }

    #[test]
    fn version_negotiation_and_unknown_version() {
        let vn = [0x80, 0, 0, 0, 0, 1, 7, 1, 8, 0, 0, 0, 1];
        let (pkt, _) = decode_partial(&vn, 0).unwrap();
        assert!(matches!(
            pkt.header,
            Header::VersionNegotiation {
                versions: &[0, 0, 0, 1],
                ..
            }
        ));

        let unknown = [0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 1, 7, 0];
        let (pkt, _) = decode_partial(&unknown, 0).unwrap();
        assert!(matches!(
            pkt.header,
            Header::UnsupportedVersion {
                version: 0x1a2a3a4a,
                ..
            }
        ));
    }

    #[test]
    fn retry() {
        let mut p = vec![
            0xf0, 0, 0, 0, 1, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, b't', b'o', b'k',
        ];
        p.extend_from_slice(&[0xee; 16]);
        let (pkt, _) = decode_partial(&p, 0).unwrap();
        let Header::Retry {
            token,
            integrity_tag,
            ..
        } = pkt.header
        else {
            panic!()
        };
        assert_eq!(token, b"tok");
        assert_eq!(integrity_tag, [0xee; 16]);
    }

    #[test]
    fn long_cid_over_20_rejected_for_v1() {
        let mut p = vec![0xc0, 0, 0, 0, 1, 21];
        p.extend_from_slice(&[0; 21]);
        p.extend_from_slice(&[0, 0, 0x40, 20]);
        p.resize(p.len() + 20, 0);
        assert!(decode_partial(&p, 0).is_err());
    }

    // RFC 9000 Appendix A.3 example.
    #[test]
    fn pn_decode_rfc_example() {
        assert_eq!(
            decode_packet_number(Some(0xa82f30ea), 0x9b32, 2),
            0xa82f9b32
        );
    }

    #[test]
    fn pn_decode_wraps_both_ways() {
        assert_eq!(decode_packet_number(Some(0xff), 0x00, 1), 0x100);
        assert_eq!(decode_packet_number(Some(0x100), 0xff, 1), 0xff);
        assert_eq!(decode_packet_number(None, 0, 1), 0);
    }

    // The function is `pub`, so a caller may pass numbers no packet can carry.
    #[test]
    fn pn_decode_never_overflows() {
        for len in 1..=4 {
            for truncated in [0, u64::from(u32::MAX), u64::MAX] {
                let _ = decode_packet_number(Some(u64::MAX), truncated, len);
            }
        }
    }

    // RFC 9000 Appendix A.2 examples.
    #[test]
    fn pn_len_rfc_examples() {
        assert_eq!(packet_number_len(0xac5c02, Some(0xabe8b3)), 2);
        assert_eq!(packet_number_len(0xace8fe, Some(0xabe8b3)), 3);
        assert_eq!(packet_number_len(0, None), 1);
    }

    #[test]
    fn pn_encode_decode_agree() {
        for (largest, pn) in [
            (Some(0u64), 1u64),
            (Some(1000), 1300),
            (Some(0xabe8b3), 0xace8fe),
            (None, 200),
        ] {
            let len = packet_number_len(pn, largest);
            let truncated = pn & ((1u64 << (8 * len)) - 1);
            assert_eq!(
                decode_packet_number(largest, truncated, len),
                pn,
                "pn {pn} len {len}"
            );
        }
    }
}
