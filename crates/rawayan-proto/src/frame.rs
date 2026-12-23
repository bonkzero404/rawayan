//! Frame encoding and decoding (RFC 9000 §19, RFC 9221 DATAGRAM).
//!
//! Decoding is zero-copy: payload fields borrow from the decrypted packet.

use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;

use crate::cid::{ConnectionId, MAX_CID_LEN};
use crate::coding::{Reader, VARINT_MAX, put_varint, put_varint_prefixed, varint_size};
use crate::error::{DecodeError, FrameError, TransportErrorCode};

/// MAX_STREAMS / STREAMS_BLOCKED cap (RFC 9000 §19.11).
pub const MAX_STREAM_COUNT: u64 = 1 << 60;

/// Stream direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    /// Bidirectional.
    Bidi,
    /// Unidirectional.
    Uni,
}

/// Packet types that carry frames, for the permission table (RFC 9000 §12.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketKind {
    /// Initial packet.
    Initial,
    /// 0-RTT packet.
    ZeroRtt,
    /// Handshake packet.
    Handshake,
    /// 1-RTT packet.
    OneRtt,
}

/// ECN counts in an ACK frame, cumulative for one packet number space (RFC 9000 §19.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EcnCounts {
    /// Packets received with ECT(0).
    pub ect0: u64,
    /// Packets received with ECT(1).
    pub ect1: u64,
    /// Packets received with CE.
    pub ce: u64,
}

/// ACK frame with ranges kept validated: non-empty, descending, each range
/// `smallest..=largest`, separated by at least one unacknowledged number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckFrame {
    /// The ACK Delay field as sent, before scaling by the sender's exponent.
    pub ack_delay: u64,
    /// Present in type 0x03 frames.
    pub ecn: Option<EcnCounts>,
    ranges: Vec<RangeInclusive<u64>>,
}

impl AckFrame {
    /// `None` if `ranges` break the invariant above or exceed varint range.
    pub fn new(
        ranges: Vec<RangeInclusive<u64>>,
        ack_delay: u64,
        ecn: Option<EcnCounts>,
    ) -> Option<Self> {
        let first = ranges.first()?;
        if *first.end() > VARINT_MAX || ack_delay > VARINT_MAX {
            return None;
        }
        let ordered = ranges.iter().all(|r| r.start() <= r.end())
            && ranges
                .windows(2)
                .all(|w| matches!(w, [hi, lo] if lo.end().checked_add(2).is_some_and(|e| e <= *hi.start())));
        ordered.then_some(Self {
            ack_delay,
            ecn,
            ranges,
        })
    }

    /// Acknowledged packet numbers, highest range first.
    pub fn ranges(&self) -> &[RangeInclusive<u64>] {
        &self.ranges
    }

    /// Hands the range buffer back for reuse.
    pub fn into_ranges(self) -> Vec<RangeInclusive<u64>> {
        self.ranges
    }

    /// Largest acknowledged packet number.
    pub fn largest(&self) -> u64 {
        self.ranges.first().map_or(0, |r| *r.end())
    }
}

/// A decoded frame (RFC 9000 §19). Byte slices borrow from the packet payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    /// Run of consecutive PADDING bytes, merged into one item.
    Padding {
        /// Number of PADDING bytes.
        len: usize,
    },
    /// Asks for an acknowledgement and nothing else.
    Ping,
    /// Acknowledges received packets.
    Ack(AckFrame),
    /// The sender abandoned its side of a stream.
    ResetStream {
        /// Stream being reset.
        stream_id: u64,
        /// Application error code.
        error_code: u64,
        /// Bytes the sender had written, which settles flow control.
        final_size: u64,
    },
    /// Asks the peer to stop sending on a stream.
    StopSending {
        /// Stream to stop.
        stream_id: u64,
        /// Application error code.
        error_code: u64,
    },
    /// TLS handshake bytes.
    Crypto {
        /// Offset in the handshake byte stream of this packet number space.
        offset: u64,
        /// The bytes.
        data: &'a [u8],
    },
    /// A token the client can present on a later connection.
    NewToken {
        /// The token.
        token: &'a [u8],
    },
    /// Stream data.
    Stream {
        /// Stream carrying the data.
        stream_id: u64,
        /// Offset of `data` in the stream.
        offset: u64,
        /// The bytes.
        data: &'a [u8],
        /// `data` ends the stream.
        fin: bool,
    },
    /// New connection-level limit on received data.
    MaxData(u64),
    /// New limit on data received on one stream.
    MaxStreamData {
        /// Stream the limit applies to.
        stream_id: u64,
        /// Highest offset the sender may reach.
        max: u64,
    },
    /// New limit on streams the peer may open.
    MaxStreams {
        /// Direction the limit applies to.
        dir: Dir,
        /// Total streams of that direction allowed so far.
        max: u64,
    },
    /// The sender is stuck at this connection-level limit.
    DataBlocked(u64),
    /// The sender is stuck at a stream's limit.
    StreamDataBlocked {
        /// The stuck stream.
        stream_id: u64,
        /// The limit it reached.
        limit: u64,
    },
    /// The sender wants more streams than the limit allows.
    StreamsBlocked {
        /// Direction that ran out.
        dir: Dir,
        /// The limit it reached.
        limit: u64,
    },
    /// Gives the peer a connection ID to use.
    NewConnectionId {
        /// Sequence number of this ID.
        seq: u64,
        /// The peer must retire every ID numbered below this.
        retire_prior_to: u64,
        /// The connection ID.
        cid: ConnectionId,
        /// Stateless reset token that goes with it.
        reset_token: [u8; 16],
    },
    /// The sender stopped using a connection ID.
    RetireConnectionId {
        /// Sequence number of the retired ID.
        seq: u64,
    },
    /// Checks a path; the peer echoes the bytes in [`Frame::PathResponse`].
    PathChallenge([u8; 8]),
    /// Answers a [`Frame::PathChallenge`] with its bytes.
    PathResponse([u8; 8]),
    /// `frame_type: Some(_)` is the transport variant (0x1c), `None` the
    /// application variant (0x1d).
    ConnectionClose {
        /// Transport or application error code.
        error_code: u64,
        /// Frame type that caused a transport error, or 0 if none did.
        frame_type: Option<u64>,
        /// Reason phrase, not validated as UTF-8.
        reason: &'a [u8],
    },
    /// Server: the handshake is confirmed.
    HandshakeDone,
    /// An unreliable datagram (RFC 9221).
    Datagram {
        /// The payload.
        data: &'a [u8],
    },
    /// The peer's direct addresses (SPEC §12.7), valid only with `rawayan_p2p` from both sides.
    Candidates(Candidates),
}

impl Frame<'_> {
    /// Whether this frame may appear in `kind` (RFC 9000 §12.4-12.5, RFC 9221 §4).
    /// Violations are PROTOCOL_VIOLATION.
    pub fn allowed_in(&self, kind: PacketKind) -> bool {
        use PacketKind::*;
        match self {
            Self::Padding { .. } | Self::Ping => true,
            Self::ConnectionClose { frame_type, .. } => {
                frame_type.is_some() || matches!(kind, ZeroRtt | OneRtt)
            }
            Self::Ack(_) | Self::Crypto { .. } => kind != ZeroRtt,
            Self::NewToken { .. }
            | Self::HandshakeDone
            | Self::PathResponse(_)
            | Self::RetireConnectionId { .. }
            | Self::Candidates(_) => kind == OneRtt,
            _ => matches!(kind, ZeroRtt | OneRtt),
        }
    }

    /// Ack-eliciting: everything except PADDING, ACK and CONNECTION_CLOSE (RFC 9002 §2).
    pub fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Self::Padding { .. } | Self::Ack(_) | Self::ConnectionClose { .. }
        )
    }

    /// Probing frames (RFC 9000 §9.1): a packet of only these never moves the connection to a new path.
    pub fn is_probing(&self) -> bool {
        matches!(
            self,
            Self::Padding { .. }
                | Self::PathChallenge(_)
                | Self::PathResponse(_)
                | Self::NewConnectionId { .. }
        )
    }

    /// Appends the wire encoding. STREAM and DATAGRAM always carry an explicit
    /// length so frames can be packed in any order.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Padding { len } => out.resize(out.len() + len, 0),
            Self::Ping => out.push(0x01),
            Self::Ack(ack) => encode_ack(ack, out),
            Self::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                put_all(out, &[0x04, *stream_id, *error_code, *final_size]);
            }
            Self::StopSending {
                stream_id,
                error_code,
            } => put_all(out, &[0x05, *stream_id, *error_code]),
            Self::Crypto { offset, data } => {
                put_all(out, &[0x06, *offset]);
                put_varint_prefixed(out, data);
            }
            Self::NewToken { token } => {
                out.push(0x07);
                put_varint_prefixed(out, token);
            }
            Self::Stream {
                stream_id,
                offset,
                data,
                fin,
            } => {
                let off_bit = if *offset != 0 { 0x04 } else { 0 };
                let ty = 0x08 | 0x02 | off_bit | u64::from(*fin);
                put_all(out, &[ty, *stream_id]);
                if *offset != 0 {
                    put_varint(out, *offset);
                }
                put_varint_prefixed(out, data);
            }
            Self::MaxData(v) => put_all(out, &[0x10, *v]),
            Self::MaxStreamData { stream_id, max } => put_all(out, &[0x11, *stream_id, *max]),
            Self::MaxStreams { dir, max } => put_all(out, &[0x12 | dir_bit(*dir), *max]),
            Self::DataBlocked(v) => put_all(out, &[0x14, *v]),
            Self::StreamDataBlocked { stream_id, limit } => {
                put_all(out, &[0x15, *stream_id, *limit])
            }
            Self::StreamsBlocked { dir, limit } => put_all(out, &[0x16 | dir_bit(*dir), *limit]),
            Self::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                reset_token,
            } => {
                put_all(out, &[0x18, *seq, *retire_prior_to]);
                out.push(cid.len() as u8);
                out.extend_from_slice(cid.as_slice());
                out.extend_from_slice(reset_token);
            }
            Self::RetireConnectionId { seq } => put_all(out, &[0x19, *seq]),
            Self::PathChallenge(d) => {
                out.push(0x1a);
                out.extend_from_slice(d);
            }
            Self::PathResponse(d) => {
                out.push(0x1b);
                out.extend_from_slice(d);
            }
            Self::ConnectionClose {
                error_code,
                frame_type,
                reason,
            } => {
                match frame_type {
                    Some(ft) => put_all(out, &[0x1c, *error_code, *ft]),
                    None => put_all(out, &[0x1d, *error_code]),
                }
                put_varint_prefixed(out, reason);
            }
            Self::HandshakeDone => out.push(0x1e),
            Self::Datagram { data } => {
                out.push(0x31);
                put_varint_prefixed(out, data);
            }
            Self::Candidates(c) => c.encode(out),
        }
    }

    /// Appends the frame if `out` stays within `end` bytes; otherwise leaves it unchanged.
    pub(crate) fn encode_within(&self, out: &mut Vec<u8>, end: usize) -> bool {
        let mark = out.len();
        self.encode(out);
        let fits = out.len() <= end;
        if !fits {
            out.truncate(mark);
        }
        fits
    }
}

fn put_all(out: &mut Vec<u8>, values: &[u64]) {
    for &v in values {
        put_varint(out, v);
    }
}

fn dir_bit(dir: Dir) -> u64 {
    match dir {
        Dir::Bidi => 0,
        Dir::Uni => 1,
    }
}

fn encode_ack(ack: &AckFrame, out: &mut Vec<u8>) {
    // Invariants from AckFrame::new / decode make every subtraction below safe.
    let Some((first, rest)) = ack.ranges.split_first() else {
        return;
    };
    put_all(
        out,
        &[
            if ack.ecn.is_some() { 0x03 } else { 0x02 },
            *first.end(),
            ack.ack_delay,
            rest.len() as u64,
            first.end() - first.start(),
        ],
    );
    let mut prev_smallest = *first.start();
    for r in rest {
        put_all(out, &[prev_smallest - r.end() - 2, r.end() - r.start()]);
        prev_smallest = *r.start();
    }
    if let Some(e) = ack.ecn {
        put_all(out, &[e.ect0, e.ect1, e.ce]);
    }
}

/// Frame type of CANDIDATES (SPEC §12.7), sent only when both sides sent `rawayan_p2p`.
pub const CANDIDATES_TYPE: u64 = 0x3f5250;

/// Most addresses one CANDIDATES frame may carry.
pub const MAX_CANDIDATES: usize = 8;

/// Body of a CANDIDATES frame: the sender's direct addresses for hole punching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidates {
    /// Grows with each new list; a receiver ignores a round it has already passed.
    pub round: u64,
    /// IPv6 flow info and scope ID are not carried on the wire.
    pub addrs: Vec<SocketAddr>,
}

impl Candidates {
    /// Appends the frame, type included. Only the first [`MAX_CANDIDATES`]
    /// addresses are written, so the output always decodes.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let addrs = self.addrs.get(..MAX_CANDIDATES).unwrap_or(&self.addrs);
        put_all(out, &[CANDIDATES_TYPE, self.round]);
        out.push(addrs.len() as u8);
        for a in addrs {
            match a.ip() {
                IpAddr::V4(ip) => {
                    out.push(4);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(6);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.extend_from_slice(&a.port().to_be_bytes());
        }
    }

    /// Reads the body that follows the frame type. Every error here is
    /// FRAME_ENCODING_ERROR once the frame decoder wraps it.
    pub fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let round = r.varint()?;
        let count = usize::from(r.u8()?);
        if count > MAX_CANDIDATES {
            return Err(DecodeError::Invalid("more than 8 candidates"));
        }
        let mut addrs = Vec::with_capacity(count);
        for _ in 0..count {
            let ip = match r.u8()? {
                4 => IpAddr::from(r.array::<4>()?),
                6 => IpAddr::from(r.array::<16>()?),
                _ => return Err(DecodeError::Invalid("bad candidate family")),
            };
            addrs.push(SocketAddr::new(ip, u16::from_be_bytes(r.array()?)));
        }
        Ok(Self { round, addrs })
    }
}

/// Iterates frames in a decrypted packet payload. Stops after the first error.
pub struct FrameIter<'a> {
    r: Reader<'a>,
    last_type: u64,
    last_len: usize,
}

impl<'a> FrameIter<'a> {
    /// Starts at the first frame of `payload`.
    pub fn new(payload: &'a [u8]) -> Self {
        Self {
            r: Reader::new(payload),
            last_type: 0,
            last_len: 0,
        }
    }

    /// Type of the frame returned last, for CONNECTION_CLOSE.
    pub fn last_type(&self) -> u64 {
        self.last_type
    }

    /// Encoded size of the frame returned last, for the DATAGRAM size limit (RFC 9221 §3).
    pub fn last_len(&self) -> usize {
        self.last_len
    }
}

impl<'a> Iterator for FrameIter<'a> {
    type Item = Result<Frame<'a>, FrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.r.is_empty() {
            return None;
        }
        self.last_type = Reader::new(self.r.rest()).varint().unwrap_or(0);
        let before = self.r.remaining();
        let res = decode_frame(&mut self.r);
        self.last_len = before - self.r.remaining();
        if res.is_err() {
            self.r = Reader::new(&[]);
        }
        Some(res)
    }
}

fn decode_frame<'a>(r: &mut Reader<'a>) -> Result<Frame<'a>, FrameError> {
    let before = r.remaining();
    let ty = r.varint().map_err(|e| frame_err(0, e))?;
    // RFC 9000 §12.4: frame types use the shortest encoding.
    if before - r.remaining() != varint_size(ty) {
        return Err(FrameError {
            code: TransportErrorCode::PROTOCOL_VIOLATION,
            frame_type: ty,
            reason: "non-minimal frame type",
        });
    }
    decode_body(ty, r).map_err(|e| frame_err(ty, e))
}

fn frame_err(frame_type: u64, e: DecodeError) -> FrameError {
    FrameError {
        code: TransportErrorCode::FRAME_ENCODING_ERROR,
        frame_type,
        reason: match e {
            DecodeError::UnexpectedEnd => "truncated frame",
            DecodeError::Invalid(why) => why,
        },
    }
}

fn decode_body<'a>(ty: u64, r: &mut Reader<'a>) -> Result<Frame<'a>, DecodeError> {
    let invalid = DecodeError::Invalid;
    Ok(match ty {
        0x00 => {
            let extra = r.rest().iter().take_while(|&&b| b == 0).count();
            r.bytes(extra)?;
            Frame::Padding { len: extra + 1 }
        }
        0x01 => Frame::Ping,
        0x02 | 0x03 => Frame::Ack(decode_ack(r, ty == 0x03)?),
        0x04 => Frame::ResetStream {
            stream_id: r.varint()?,
            error_code: r.varint()?,
            final_size: r.varint()?,
        },
        0x05 => Frame::StopSending {
            stream_id: r.varint()?,
            error_code: r.varint()?,
        },
        0x06 => {
            let offset = r.varint()?;
            let data = r.varint_prefixed()?;
            check_end_offset(offset, data.len())?;
            Frame::Crypto { offset, data }
        }
        0x07 => {
            let token = r.varint_prefixed()?;
            if token.is_empty() {
                return Err(invalid("empty NEW_TOKEN"));
            }
            Frame::NewToken { token }
        }
        0x08..=0x0f => {
            let stream_id = r.varint()?;
            let offset = if ty & 0x04 != 0 { r.varint()? } else { 0 };
            let data = if ty & 0x02 != 0 {
                r.varint_prefixed()?
            } else {
                r.bytes(r.remaining())?
            };
            check_end_offset(offset, data.len())?;
            Frame::Stream {
                stream_id,
                offset,
                data,
                fin: ty & 0x01 != 0,
            }
        }
        0x10 => Frame::MaxData(r.varint()?),
        0x11 => Frame::MaxStreamData {
            stream_id: r.varint()?,
            max: r.varint()?,
        },
        0x12 | 0x13 => Frame::MaxStreams {
            dir: dir_of(ty),
            max: stream_count(r)?,
        },
        0x14 => Frame::DataBlocked(r.varint()?),
        0x15 => Frame::StreamDataBlocked {
            stream_id: r.varint()?,
            limit: r.varint()?,
        },
        0x16 | 0x17 => Frame::StreamsBlocked {
            dir: dir_of(ty),
            limit: stream_count(r)?,
        },
        0x18 => {
            let seq = r.varint()?;
            let retire_prior_to = r.varint()?;
            if retire_prior_to > seq {
                return Err(invalid("retire_prior_to > sequence"));
            }
            let len = usize::from(r.u8()?);
            if !(1..=MAX_CID_LEN).contains(&len) {
                return Err(invalid("bad NEW_CONNECTION_ID length"));
            }
            let cid = ConnectionId::new(r.bytes(len)?).ok_or(invalid("cid too long"))?;
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                reset_token: r.array()?,
            }
        }
        0x19 => Frame::RetireConnectionId { seq: r.varint()? },
        0x1a => Frame::PathChallenge(r.array()?),
        0x1b => Frame::PathResponse(r.array()?),
        0x1c | 0x1d => {
            let error_code = r.varint()?;
            let frame_type = if ty == 0x1c { Some(r.varint()?) } else { None };
            Frame::ConnectionClose {
                error_code,
                frame_type,
                reason: r.varint_prefixed()?,
            }
        }
        0x1e => Frame::HandshakeDone,
        0x30 => Frame::Datagram {
            data: r.bytes(r.remaining())?,
        },
        0x31 => Frame::Datagram {
            data: r.varint_prefixed()?,
        },
        CANDIDATES_TYPE => Frame::Candidates(Candidates::decode(r)?),
        _ => return Err(invalid("unknown frame type")),
    })
}

fn dir_of(ty: u64) -> Dir {
    if ty & 1 == 0 { Dir::Bidi } else { Dir::Uni }
}

fn stream_count(r: &mut Reader<'_>) -> Result<u64, DecodeError> {
    let v = r.varint()?;
    if v > MAX_STREAM_COUNT {
        return Err(DecodeError::Invalid("stream count above 2^60"));
    }
    Ok(v)
}

/// Stream and crypto data may not extend past 2^62 - 1 (RFC 9000 §19.6, §19.8).
fn check_end_offset(offset: u64, len: usize) -> Result<(), DecodeError> {
    match offset.checked_add(len as u64) {
        Some(end) if end <= VARINT_MAX => Ok(()),
        _ => Err(DecodeError::Invalid("data past 2^62-1")),
    }
}

fn decode_ack(r: &mut Reader<'_>, with_ecn: bool) -> Result<AckFrame, DecodeError> {
    let underflow = DecodeError::Invalid("ACK range underflow");
    let largest = r.varint()?;
    let ack_delay = r.varint()?;
    let count = r.varint()?;
    let first = r.varint()?;
    let mut smallest = largest.checked_sub(first).ok_or(underflow)?;
    // Each extra range costs at least 2 bytes, so this bounds the allocation
    // by the packet size, not by the peer-chosen count.
    let cap = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(r.remaining() / 2);
    let mut ranges = Vec::with_capacity(cap + 1);
    ranges.push(smallest..=largest);
    for _ in 0..count {
        let gap = r.varint()?;
        let len = r.varint()?;
        let hi = smallest
            .checked_sub(gap)
            .and_then(|v| v.checked_sub(2))
            .ok_or(underflow)?;
        let lo = hi.checked_sub(len).ok_or(underflow)?;
        ranges.push(lo..=hi);
        smallest = lo;
    }
    let ecn = if with_ecn {
        Some(EcnCounts {
            ect0: r.varint()?,
            ect1: r.varint()?,
            ce: r.varint()?,
        })
    } else {
        None
    };
    Ok(AckFrame {
        ack_delay,
        ecn,
        ranges,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn roundtrip(f: Frame<'_>) {
        let mut buf = Vec::new();
        f.encode(&mut buf);
        let got: Vec<_> = FrameIter::new(&buf).collect::<Result<_, _>>().unwrap();
        assert_eq!(got, vec![f]);
    }

    #[test]
    fn every_frame_roundtrips() {
        let cid = ConnectionId::new(&[9; 8]).unwrap();
        let ack = AckFrame::new(
            vec![10..=20, 5..=7, 0..=0],
            3,
            Some(EcnCounts {
                ect0: 1,
                ect1: 2,
                ce: 3,
            }),
        )
        .unwrap();
        for f in [
            Frame::Padding { len: 5 },
            Frame::Ping,
            Frame::Ack(ack),
            Frame::Ack(AckFrame::new(vec![0..=0], 0, None).unwrap()),
            Frame::ResetStream {
                stream_id: 4,
                error_code: 7,
                final_size: 1000,
            },
            Frame::StopSending {
                stream_id: 4,
                error_code: 7,
            },
            Frame::Crypto {
                offset: 99,
                data: b"hello",
            },
            Frame::NewToken { token: b"tok" },
            Frame::Stream {
                stream_id: 0,
                offset: 0,
                data: b"abc",
                fin: false,
            },
            Frame::Stream {
                stream_id: 3,
                offset: 70_000,
                data: b"",
                fin: true,
            },
            Frame::MaxData(1 << 40),
            Frame::MaxStreamData {
                stream_id: 1,
                max: 2,
            },
            Frame::MaxStreams {
                dir: Dir::Uni,
                max: MAX_STREAM_COUNT,
            },
            Frame::DataBlocked(5),
            Frame::StreamDataBlocked {
                stream_id: 8,
                limit: 9,
            },
            Frame::StreamsBlocked {
                dir: Dir::Bidi,
                limit: 100,
            },
            Frame::NewConnectionId {
                seq: 2,
                retire_prior_to: 1,
                cid,
                reset_token: [7; 16],
            },
            Frame::RetireConnectionId { seq: 1 },
            Frame::PathChallenge([1; 8]),
            Frame::PathResponse([2; 8]),
            Frame::ConnectionClose {
                error_code: 0x0a,
                frame_type: Some(0x08),
                reason: b"bad",
            },
            Frame::ConnectionClose {
                error_code: 42,
                frame_type: None,
                reason: b"",
            },
            Frame::HandshakeDone,
            Frame::Datagram { data: b"dgram" },
            Frame::Candidates(Candidates {
                round: 1,
                addrs: vec![SocketAddr::from(([192, 0, 2, 1], 4433))],
            }),
        ] {
            roundtrip(f);
        }
    }

    #[test]
    fn stream_without_length_takes_rest() {
        let got: Vec<_> = FrameIter::new(&[0x08, 0x04, b'h', b'i']).collect();
        assert_eq!(
            got,
            vec![Ok(Frame::Stream {
                stream_id: 4,
                offset: 0,
                data: b"hi",
                fin: false
            })]
        );
    }

    #[test]
    fn ack_underflow_rejected() {
        // largest=5, first_range=6 -> below zero.
        let err = FrameIter::new(&[0x02, 5, 0, 0, 6])
            .next()
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, TransportErrorCode::FRAME_ENCODING_ERROR);
        // largest=5, first=0, gap=4 -> 5-4-2 < 0.
        assert!(
            FrameIter::new(&[0x02, 5, 0, 1, 0, 4, 0])
                .next()
                .unwrap()
                .is_err()
        );
    }

    #[test]
    fn ack_constructor_validates() {
        assert!(AckFrame::new(vec![], 0, None).is_none());
        assert!(AckFrame::new(vec![5..=7, 8..=9], 0, None).is_none()); // ascending
        assert!(AckFrame::new(vec![5..=7, 3..=4], 0, None).is_none()); // adjacent, no gap
        assert!(AckFrame::new(vec![5..=7, 0..=3], 0, None).is_some());
    }

    #[test]
    fn huge_ack_count_does_not_allocate() {
        // count = 2^62-1 but no range bytes follow: must fail cheaply.
        let mut buf = vec![0x02, 0, 0];
        put_varint(&mut buf, VARINT_MAX);
        buf.push(0);
        assert!(FrameIter::new(&buf).next().unwrap().is_err());
    }

    #[test]
    fn spec_limits() {
        let mut buf = vec![0x12];
        put_varint(&mut buf, MAX_STREAM_COUNT + 1);
        assert!(FrameIter::new(&buf).next().unwrap().is_err());

        // offset near 2^62 plus data crosses the limit.
        let mut buf = vec![0x0e, 0];
        put_varint(&mut buf, VARINT_MAX);
        buf.extend_from_slice(&[1, b'x']);
        assert!(FrameIter::new(&buf).next().unwrap().is_err());

        // NEW_CONNECTION_ID with retire_prior_to > seq.
        let bad = [0x18, 1, 2, 1, 0xaa]
            .iter()
            .copied()
            .chain([0; 16])
            .collect::<Vec<_>>();
        assert!(FrameIter::new(&bad).next().unwrap().is_err());

        assert!(FrameIter::new(&[0x07, 0]).next().unwrap().is_err()); // empty token
        assert!(FrameIter::new(&[0x21]).next().unwrap().is_err()); // unknown type
    }

    /// Decodes one encoded CANDIDATES frame the way the frame decoder would.
    fn decode_candidates(buf: &[u8]) -> Result<Candidates, FrameError> {
        let mut r = Reader::new(buf);
        assert_eq!(r.varint().unwrap(), CANDIDATES_TYPE);
        let c = Candidates::decode(&mut r).map_err(|e| frame_err(CANDIDATES_TYPE, e))?;
        assert!(r.is_empty());
        Ok(c)
    }

    #[test]
    fn candidates_roundtrip() {
        let mut addrs: Vec<SocketAddr> = vec![
            "192.0.2.1:4433".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
        ];
        for round in [0, 1, VARINT_MAX] {
            for n in 0..=2 {
                let c = Candidates {
                    round,
                    addrs: addrs[..n].to_vec(),
                };
                let mut buf = Vec::new();
                c.encode(&mut buf);
                assert_eq!(decode_candidates(&buf).unwrap(), c);
            }
        }
        // Encoding stops at the cap, so a long local list still decodes.
        addrs.extend((0..10).map(|i| SocketAddr::from(([10, 0, 0, i], 5000))));
        let mut buf = Vec::new();
        Candidates { round: 3, addrs }.encode(&mut buf);
        assert_eq!(decode_candidates(&buf).unwrap().addrs.len(), MAX_CANDIDATES);
    }

    #[test]
    fn candidates_errors_are_frame_encoding() {
        let mut v4 = vec![];
        put_varint(&mut v4, CANDIDATES_TYPE);
        v4.extend_from_slice(&[1, 1, 4, 192, 0, 2, 1, 0x11, 0x51]);
        assert!(decode_candidates(&v4).is_ok());

        let mut nine = v4.clone();
        nine[5] = 9;
        nine.extend(std::iter::repeat_n(&v4[6..], 8).flatten());
        let mut eight = nine.clone();
        eight[5] = 8;
        eight.truncate(eight.len() - 7);
        assert_eq!(decode_candidates(&eight).unwrap().addrs.len(), 8);

        let mut bad_family = v4.clone();
        bad_family[6] = 5;
        let mut v6_short = v4.clone();
        v6_short[6] = 6;
        for (bad, why) in [
            (&nine, "more than 8 candidates"),
            (&bad_family, "bad candidate family"),
            (&v6_short, "truncated frame"),
        ] {
            let e = decode_candidates(bad).unwrap_err();
            assert_eq!(e.code, TransportErrorCode::FRAME_ENCODING_ERROR);
            assert_eq!((e.frame_type, e.reason), (CANDIDATES_TYPE, why));
        }
        for len in 4..v4.len() {
            let e = decode_candidates(&v4[..len]).unwrap_err();
            assert_eq!(e.code, TransportErrorCode::FRAME_ENCODING_ERROR);
        }
    }

    #[test]
    fn non_minimal_frame_type_is_protocol_violation() {
        let err = FrameIter::new(&[0x40, 0x01]).next().unwrap().unwrap_err();
        assert_eq!(err.code, TransportErrorCode::PROTOCOL_VIOLATION);
    }

    #[test]
    fn iterator_stops_after_error() {
        let mut it = FrameIter::new(&[0x01, 0x21, 0x01]);
        assert_eq!(it.next(), Some(Ok(Frame::Ping)));
        assert!(it.next().unwrap().is_err());
        assert_eq!(it.next(), None);
    }

    #[test]
    fn permission_table() {
        use PacketKind::*;
        let close_app = Frame::ConnectionClose {
            error_code: 0,
            frame_type: None,
            reason: b"",
        };
        assert!(!close_app.allowed_in(Initial));
        assert!(close_app.allowed_in(OneRtt));
        assert!(
            !Frame::Crypto {
                offset: 0,
                data: b""
            }
            .allowed_in(ZeroRtt)
        );
        assert!(
            Frame::Crypto {
                offset: 0,
                data: b""
            }
            .allowed_in(Handshake)
        );
        assert!(!Frame::HandshakeDone.allowed_in(ZeroRtt));
        assert!(
            !Frame::Stream {
                stream_id: 0,
                offset: 0,
                data: b"",
                fin: false
            }
            .allowed_in(Initial)
        );
        assert!(Frame::Ping.allowed_in(Initial));
        let candidates = Frame::Candidates(Candidates {
            round: 1,
            addrs: Vec::new(),
        });
        assert!(candidates.allowed_in(OneRtt) && candidates.is_ack_eliciting());
        assert!(!candidates.allowed_in(ZeroRtt) && !candidates.allowed_in(Handshake));
        assert!(!candidates.is_probing());
    }
}
