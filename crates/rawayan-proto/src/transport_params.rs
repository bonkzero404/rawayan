//! Transport parameters (RFC 9000 §18), carried inside the TLS handshake.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use rustls::Side;

use crate::cid::ConnectionId;
use crate::coding::{Reader, VARINT_MAX, put_varint, put_varint_prefixed, varint_size};
use crate::error::TransportErrorCode;
use crate::frame::MAX_STREAM_COUNT;

const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
const MAX_IDLE_TIMEOUT: u64 = 0x01;
const STATELESS_RESET_TOKEN: u64 = 0x02;
const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
const INITIAL_MAX_DATA: u64 = 0x04;
const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
const ACK_DELAY_EXPONENT: u64 = 0x0a;
const MAX_ACK_DELAY: u64 = 0x0b;
const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
const PREFERRED_ADDRESS: u64 = 0x0d;
const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
const MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
const GREASE_QUIC_BIT: u64 = 0x2ab2;
const RAWAYAN_P2P: u64 = 0x3f5250;

/// Rejected parameters close the connection with TRANSPORT_PARAMETER_ERROR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportParamsError(pub &'static str);

impl TransportParamsError {
    /// The code to close the connection with.
    pub fn code(&self) -> TransportErrorCode {
        TransportErrorCode::TRANSPORT_PARAMETER_ERROR
    }
}

impl std::fmt::Display for TransportParamsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "transport parameter error: {}", self.0)
    }
}

impl std::error::Error for TransportParamsError {}

/// Server address the client may migrate to after the handshake (§18.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreferredAddress {
    /// IPv4 address, if the server offers one.
    pub ipv4: Option<SocketAddrV4>,
    /// IPv6 address, if the server offers one.
    pub ipv6: Option<SocketAddrV6>,
    /// Connection ID to use on the new address.
    pub cid: ConnectionId,
    /// Stateless reset token for that ID.
    pub reset_token: [u8; 16],
}

/// Field values default to what RFC 9000 assumes when a parameter is absent.
/// Durations are in milliseconds, as on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportParameters {
    /// Server: the Destination CID of the client's first Initial.
    pub original_destination_connection_id: Option<ConnectionId>,
    /// 0 disables the idle timeout.
    pub max_idle_timeout_ms: u64,
    /// Server: reset token for the connection ID of the handshake.
    pub stateless_reset_token: Option<[u8; 16]>,
    /// Largest UDP payload the sender accepts.
    pub max_udp_payload_size: u64,
    /// Initial connection-level flow-control limit.
    pub initial_max_data: u64,
    /// Initial limit for bidirectional streams the sender opens.
    pub initial_max_stream_data_bidi_local: u64,
    /// Initial limit for bidirectional streams the receiver opens.
    pub initial_max_stream_data_bidi_remote: u64,
    /// Initial limit for unidirectional streams the receiver opens.
    pub initial_max_stream_data_uni: u64,
    /// Bidirectional streams the receiver may open.
    pub initial_max_streams_bidi: u64,
    /// Unidirectional streams the receiver may open.
    pub initial_max_streams_uni: u64,
    /// Scale of the ACK Delay field in the sender's ACK frames.
    pub ack_delay_exponent: u64,
    /// Longest the sender holds back an ACK.
    pub max_ack_delay_ms: u64,
    /// The sender does not support migration during the connection's life.
    pub disable_active_migration: bool,
    /// Server: a second address to migrate to.
    pub preferred_address: Option<PreferredAddress>,
    /// Peer connection IDs the sender keeps at once.
    pub active_connection_id_limit: u64,
    /// The Source CID of the sender's first Initial.
    pub initial_source_connection_id: Option<ConnectionId>,
    /// Server: the Source CID of its Retry, if it sent one.
    pub retry_source_connection_id: Option<ConnectionId>,
    /// RFC 9221. `None` means the peer does not accept DATAGRAM frames.
    pub max_datagram_frame_size: Option<u64>,
    /// RFC 9287: the peer accepts packets with the fixed bit cleared.
    pub grease_quic_bit: bool,
    /// SPEC §12.7: the sender accepts CANDIDATES frames.
    pub rawayan_p2p: bool,
}

impl Default for TransportParameters {
    fn default() -> Self {
        Self {
            original_destination_connection_id: None,
            max_idle_timeout_ms: 0,
            stateless_reset_token: None,
            max_udp_payload_size: 65527,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: 3,
            max_ack_delay_ms: 25,
            disable_active_migration: false,
            preferred_address: None,
            active_connection_id_limit: 2,
            initial_source_connection_id: None,
            retry_source_connection_id: None,
            max_datagram_frame_size: None,
            grease_quic_bit: false,
            rawayan_p2p: false,
        }
    }
}

impl TransportParameters {
    /// Appends the encoding. Parameters equal to their default are left out.
    /// `grease_seed` picks the reserved `31 * N + 27` parameter that every
    /// encoding carries, so peers keep ignoring unknown IDs (§18.1).
    ///
    /// # Panics
    /// If a numeric field exceeds 2^62 - 1, which only local config can cause.
    pub fn encode(&self, out: &mut Vec<u8>, grease_seed: u64) {
        let d = Self::default();
        let int = |out: &mut Vec<u8>, id: u64, v: u64, default: u64| {
            if v != default {
                put_varint(out, id);
                put_varint(out, varint_size(v) as u64);
                put_varint(out, v);
            }
        };
        let bytes = |out: &mut Vec<u8>, id: u64, v: &[u8]| {
            put_varint(out, id);
            put_varint_prefixed(out, v);
        };

        if let Some(cid) = &self.original_destination_connection_id {
            bytes(out, ORIGINAL_DESTINATION_CONNECTION_ID, cid.as_slice());
        }
        int(
            out,
            MAX_IDLE_TIMEOUT,
            self.max_idle_timeout_ms,
            d.max_idle_timeout_ms,
        );
        if let Some(token) = &self.stateless_reset_token {
            bytes(out, STATELESS_RESET_TOKEN, token);
        }
        int(
            out,
            MAX_UDP_PAYLOAD_SIZE,
            self.max_udp_payload_size,
            d.max_udp_payload_size,
        );
        int(out, INITIAL_MAX_DATA, self.initial_max_data, 0);
        int(
            out,
            INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
            self.initial_max_stream_data_bidi_local,
            0,
        );
        int(
            out,
            INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
            self.initial_max_stream_data_bidi_remote,
            0,
        );
        int(
            out,
            INITIAL_MAX_STREAM_DATA_UNI,
            self.initial_max_stream_data_uni,
            0,
        );
        int(
            out,
            INITIAL_MAX_STREAMS_BIDI,
            self.initial_max_streams_bidi,
            0,
        );
        int(
            out,
            INITIAL_MAX_STREAMS_UNI,
            self.initial_max_streams_uni,
            0,
        );
        int(
            out,
            ACK_DELAY_EXPONENT,
            self.ack_delay_exponent,
            d.ack_delay_exponent,
        );
        int(
            out,
            MAX_ACK_DELAY,
            self.max_ack_delay_ms,
            d.max_ack_delay_ms,
        );
        if self.disable_active_migration {
            bytes(out, DISABLE_ACTIVE_MIGRATION, &[]);
        }
        if let Some(pa) = &self.preferred_address {
            bytes(out, PREFERRED_ADDRESS, &encode_preferred_address(pa));
        }
        int(
            out,
            ACTIVE_CONNECTION_ID_LIMIT,
            self.active_connection_id_limit,
            d.active_connection_id_limit,
        );
        if let Some(cid) = &self.initial_source_connection_id {
            bytes(out, INITIAL_SOURCE_CONNECTION_ID, cid.as_slice());
        }
        if let Some(cid) = &self.retry_source_connection_id {
            bytes(out, RETRY_SOURCE_CONNECTION_ID, cid.as_slice());
        }
        if let Some(size) = self.max_datagram_frame_size {
            put_varint(out, MAX_DATAGRAM_FRAME_SIZE);
            put_varint(out, varint_size(size) as u64);
            put_varint(out, size);
        }
        if self.grease_quic_bit {
            bytes(out, GREASE_QUIC_BIT, &[]);
        }
        if self.rawayan_p2p {
            bytes(out, RAWAYAN_P2P, &[]);
        }
        bytes(out, grease_id(grease_seed), &[]);
    }

    /// Parses and validates parameters sent by `sender`. Checks that need
    /// connection IDs (§7.3 authentication) belong to the connection.
    pub fn decode(bytes: &[u8], sender: Side) -> Result<Self, TransportParamsError> {
        let err = TransportParamsError;
        let mut p = Self::default();
        let mut seen = 0u32;
        let mut r = Reader::new(bytes);
        while !r.is_empty() {
            let id = r.varint().map_err(|_| err("truncated parameter id"))?;
            let value = r
                .varint_prefixed()
                .map_err(|_| err("truncated parameter value"))?;
            let bit = match id {
                0x00..=0x10 => id,
                MAX_DATAGRAM_FRAME_SIZE => 17,
                GREASE_QUIC_BIT => 18,
                RAWAYAN_P2P => 19,
                _ => continue,
            };
            if seen & (1 << bit) != 0 {
                return Err(err("duplicate parameter"));
            }
            seen |= 1 << bit;

            let server_only = || match sender {
                Side::Server => Ok(()),
                Side::Client => Err(err("server-only parameter sent by client")),
            };
            match id {
                ORIGINAL_DESTINATION_CONNECTION_ID => {
                    server_only()?;
                    p.original_destination_connection_id = Some(cid(value)?);
                }
                MAX_IDLE_TIMEOUT => p.max_idle_timeout_ms = int(value)?,
                STATELESS_RESET_TOKEN => {
                    server_only()?;
                    p.stateless_reset_token = Some(
                        value
                            .try_into()
                            .map_err(|_| err("reset token must be 16 bytes"))?,
                    );
                }
                MAX_UDP_PAYLOAD_SIZE => {
                    p.max_udp_payload_size = int(value)?;
                    if p.max_udp_payload_size < 1200 {
                        return Err(err("max_udp_payload_size below 1200"));
                    }
                }
                INITIAL_MAX_DATA => p.initial_max_data = int(value)?,
                INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                    p.initial_max_stream_data_bidi_local = int(value)?
                }
                INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                    p.initial_max_stream_data_bidi_remote = int(value)?
                }
                INITIAL_MAX_STREAM_DATA_UNI => p.initial_max_stream_data_uni = int(value)?,
                INITIAL_MAX_STREAMS_BIDI => p.initial_max_streams_bidi = stream_count(value)?,
                INITIAL_MAX_STREAMS_UNI => p.initial_max_streams_uni = stream_count(value)?,
                ACK_DELAY_EXPONENT => {
                    p.ack_delay_exponent = int(value)?;
                    if p.ack_delay_exponent > 20 {
                        return Err(err("ack_delay_exponent above 20"));
                    }
                }
                MAX_ACK_DELAY => {
                    p.max_ack_delay_ms = int(value)?;
                    if p.max_ack_delay_ms >= 1 << 14 {
                        return Err(err("max_ack_delay of 2^14 ms or more"));
                    }
                }
                DISABLE_ACTIVE_MIGRATION => p.disable_active_migration = flag(value)?,
                PREFERRED_ADDRESS => {
                    server_only()?;
                    p.preferred_address = Some(decode_preferred_address(value)?);
                }
                ACTIVE_CONNECTION_ID_LIMIT => {
                    p.active_connection_id_limit = int(value)?;
                    if p.active_connection_id_limit < 2 {
                        return Err(err("active_connection_id_limit below 2"));
                    }
                }
                INITIAL_SOURCE_CONNECTION_ID => p.initial_source_connection_id = Some(cid(value)?),
                RETRY_SOURCE_CONNECTION_ID => {
                    server_only()?;
                    p.retry_source_connection_id = Some(cid(value)?);
                }
                MAX_DATAGRAM_FRAME_SIZE => p.max_datagram_frame_size = Some(int(value)?),
                GREASE_QUIC_BIT => p.grease_quic_bit = flag(value)?,
                RAWAYAN_P2P => p.rawayan_p2p = flag(value)?,
                _ => {}
            }
        }
        Ok(p)
    }
}

/// Reserved parameter ID `31 * N + 27`, with N chosen so the ID stays a varint.
fn grease_id(seed: u64) -> u64 {
    31 * (seed % ((VARINT_MAX - 27) / 31)) + 27
}

/// The value must be exactly one varint.
fn int(value: &[u8]) -> Result<u64, TransportParamsError> {
    let mut r = Reader::new(value);
    let v = r
        .varint()
        .map_err(|_| TransportParamsError("truncated integer"))?;
    if !r.is_empty() {
        return Err(TransportParamsError("trailing bytes after integer"));
    }
    Ok(v)
}

fn stream_count(value: &[u8]) -> Result<u64, TransportParamsError> {
    let v = int(value)?;
    if v > MAX_STREAM_COUNT {
        return Err(TransportParamsError("stream limit above 2^60"));
    }
    Ok(v)
}

fn flag(value: &[u8]) -> Result<bool, TransportParamsError> {
    if !value.is_empty() {
        return Err(TransportParamsError("flag parameter with a value"));
    }
    Ok(true)
}

fn cid(value: &[u8]) -> Result<ConnectionId, TransportParamsError> {
    ConnectionId::new(value).ok_or(TransportParamsError("connection ID longer than 20 bytes"))
}

fn encode_preferred_address(pa: &PreferredAddress) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + 2 + 16 + 2 + 1 + pa.cid.len() + 16);
    let v4 = pa
        .ipv4
        .unwrap_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    v.extend_from_slice(&v4.ip().octets());
    v.extend_from_slice(&v4.port().to_be_bytes());
    let v6 = pa
        .ipv6
        .unwrap_or(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0));
    v.extend_from_slice(&v6.ip().octets());
    v.extend_from_slice(&v6.port().to_be_bytes());
    v.push(pa.cid.len() as u8);
    v.extend_from_slice(pa.cid.as_slice());
    v.extend_from_slice(&pa.reset_token);
    v
}

fn decode_preferred_address(value: &[u8]) -> Result<PreferredAddress, TransportParamsError> {
    let short = |_| TransportParamsError("truncated preferred_address");
    let mut r = Reader::new(value);
    let ip4 = Ipv4Addr::from(r.array::<4>().map_err(short)?);
    let port4 = u16::from_be_bytes(r.array().map_err(short)?);
    let ip6 = Ipv6Addr::from(r.array::<16>().map_err(short)?);
    let port6 = u16::from_be_bytes(r.array().map_err(short)?);
    let cid_bytes = r.u8_prefixed().map_err(short)?;
    // A server using zero-length CIDs must not offer a preferred address (§18.2).
    if cid_bytes.is_empty() {
        return Err(TransportParamsError(
            "preferred_address with empty connection ID",
        ));
    }
    let cid = cid(cid_bytes)?;
    let reset_token = r.array().map_err(short)?;
    if !r.is_empty() {
        return Err(TransportParamsError("trailing bytes in preferred_address"));
    }
    let unspecified4 = ip4.is_unspecified() && port4 == 0;
    let unspecified6 = ip6.is_unspecified() && port6 == 0;
    Ok(PreferredAddress {
        ipv4: (!unspecified4).then(|| SocketAddrV4::new(ip4, port4)),
        ipv6: (!unspecified6).then(|| SocketAddrV6::new(ip6, port6, 0, 0)),
        cid,
        reset_token,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn full_server_params() -> TransportParameters {
        TransportParameters {
            original_destination_connection_id: ConnectionId::new(&[1; 8]),
            max_idle_timeout_ms: 30_000,
            stateless_reset_token: Some([9; 16]),
            max_udp_payload_size: 1472,
            initial_max_data: 8 << 20,
            initial_max_stream_data_bidi_local: 1 << 20,
            initial_max_stream_data_bidi_remote: 1 << 20,
            initial_max_stream_data_uni: 1 << 20,
            initial_max_streams_bidi: 100,
            initial_max_streams_uni: 100,
            ack_delay_exponent: 5,
            max_ack_delay_ms: 40,
            disable_active_migration: true,
            preferred_address: Some(PreferredAddress {
                ipv4: Some("192.0.2.1:4433".parse().unwrap()),
                ipv6: None,
                cid: ConnectionId::new(&[7; 4]).unwrap(),
                reset_token: [3; 16],
            }),
            active_connection_id_limit: 4,
            initial_source_connection_id: ConnectionId::new(&[2; 8]),
            retry_source_connection_id: ConnectionId::new(&[3; 8]),
            max_datagram_frame_size: Some(65535),
            grease_quic_bit: true,
            rawayan_p2p: true,
        }
    }

    fn encoded(p: &TransportParameters) -> Vec<u8> {
        let mut out = Vec::new();
        p.encode(&mut out, 12345);
        out
    }

    /// Hand-built parameter list: (id, raw value) pairs.
    fn raw(params: &[(u64, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, v) in params {
            put_varint(&mut out, *id);
            put_varint_prefixed(&mut out, v);
        }
        out
    }

    #[test]
    fn roundtrip_every_field() {
        let p = full_server_params();
        assert_eq!(
            TransportParameters::decode(&encoded(&p), Side::Server).unwrap(),
            p
        );
    }

    #[test]
    fn defaults_encode_to_grease_only() {
        let bytes = encoded(&TransportParameters::default());
        let mut r = Reader::new(&bytes);
        assert_eq!(r.varint().unwrap() % 31, 27);
        assert!(r.varint_prefixed().unwrap().is_empty());
        assert!(r.is_empty());
        assert_eq!(
            TransportParameters::decode(&bytes, Side::Client).unwrap(),
            TransportParameters::default()
        );
    }

    #[test]
    fn grease_ids_stay_in_varint_range() {
        for seed in [0, 1, u64::MAX, VARINT_MAX] {
            let id = grease_id(seed);
            assert_eq!(id % 31, 27);
            assert!(id <= VARINT_MAX);
        }
    }

    #[test]
    fn client_may_not_send_server_only_params() {
        for id in [
            ORIGINAL_DESTINATION_CONNECTION_ID,
            STATELESS_RESET_TOKEN,
            PREFERRED_ADDRESS,
            RETRY_SOURCE_CONNECTION_ID,
        ] {
            let mut p = TransportParameters::default();
            match id {
                ORIGINAL_DESTINATION_CONNECTION_ID => {
                    p.original_destination_connection_id = ConnectionId::new(&[1])
                }
                STATELESS_RESET_TOKEN => p.stateless_reset_token = Some([0; 16]),
                PREFERRED_ADDRESS => p.preferred_address = full_server_params().preferred_address,
                _ => p.retry_source_connection_id = ConnectionId::new(&[1]),
            }
            let bytes = encoded(&p);
            assert!(
                TransportParameters::decode(&bytes, Side::Client).is_err(),
                "id {id:#x}"
            );
            assert!(
                TransportParameters::decode(&bytes, Side::Server).is_ok(),
                "id {id:#x}"
            );
        }
    }

    #[test]
    fn out_of_range_values_rejected() {
        let mut big = Vec::new();
        put_varint(&mut big, MAX_STREAM_COUNT + 1);
        let cases: &[(u64, &[u8])] = &[
            (MAX_UDP_PAYLOAD_SIZE, &[0x44, 0xaf]), // 1199
            (ACK_DELAY_EXPONENT, &[21]),
            (MAX_ACK_DELAY, &[0x80, 0x00, 0x40, 0x00]), // 2^14
            (ACTIVE_CONNECTION_ID_LIMIT, &[1]),
            (INITIAL_MAX_STREAMS_BIDI, &big),
            (INITIAL_MAX_DATA, &[0x01, 0x02]), // trailing byte
            (INITIAL_MAX_DATA, &[]),
            (DISABLE_ACTIVE_MIGRATION, &[0]),
            (RAWAYAN_P2P, &[0]),
            (INITIAL_SOURCE_CONNECTION_ID, &[0; 21]),
        ];
        for (id, v) in cases {
            let bytes = raw(&[(*id, v)]);
            assert!(
                TransportParameters::decode(&bytes, Side::Server).is_err(),
                "id {id:#x} value {v:?}"
            );
        }
        assert!(
            TransportParameters::decode(
                &raw(&[(MAX_UDP_PAYLOAD_SIZE, &[0x44, 0xb0])]),
                Side::Server
            )
            .is_ok()
        );
    }

    #[test]
    fn rawayan_p2p_is_an_empty_flag() {
        let p = TransportParameters::decode(&raw(&[(RAWAYAN_P2P, &[])]), Side::Client).unwrap();
        assert!(p.rawayan_p2p);
        let dup = raw(&[(RAWAYAN_P2P, &[]), (RAWAYAN_P2P, &[])]);
        assert!(TransportParameters::decode(&dup, Side::Server).is_err());
        assert_ne!((RAWAYAN_P2P - 27) % 31, 0, "must not be a grease ID");
    }

    #[test]
    fn duplicates_rejected_unknown_ignored() {
        let dup = raw(&[(INITIAL_MAX_DATA, &[1]), (INITIAL_MAX_DATA, &[2])]);
        assert_eq!(
            TransportParameters::decode(&dup, Side::Client)
                .unwrap_err()
                .code(),
            TransportErrorCode::TRANSPORT_PARAMETER_ERROR
        );
        let unknown = raw(&[
            (0x1234, b"whatever"),
            (0x1234, b""),
            (INITIAL_MAX_DATA, &[5]),
        ]);
        assert_eq!(
            TransportParameters::decode(&unknown, Side::Client)
                .unwrap()
                .initial_max_data,
            5
        );
    }

    #[test]
    fn preferred_address_rules() {
        let mut v = vec![0u8; 4 + 2 + 16 + 2];
        v.push(0); // empty CID
        v.extend_from_slice(&[0; 16]);
        assert!(
            TransportParameters::decode(&raw(&[(PREFERRED_ADDRESS, &v)]), Side::Server).is_err()
        );

        let pa = PreferredAddress {
            ipv4: None,
            ipv6: Some("[2001:db8::1]:443".parse().unwrap()),
            cid: ConnectionId::new(&[5; 20]).unwrap(),
            reset_token: [1; 16],
        };
        let mut enc = encode_preferred_address(&pa);
        assert_eq!(decode_preferred_address(&enc).unwrap(), pa);
        enc.push(0);
        assert!(decode_preferred_address(&enc).is_err());
    }

    #[test]
    fn truncated_input_never_panics() {
        let bytes = encoded(&full_server_params());
        for len in 0..bytes.len() {
            let _ = TransportParameters::decode(&bytes[..len], Side::Server);
        }
    }
}
