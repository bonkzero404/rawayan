//! Relay frames, `type u8 | body`, one per WebSocket binary message (SPEC §12.4).
//! Every body has an exact length or a bounded range, and any refusal closes
//! the session with 1008.

use std::fmt;

use super::ws::POLICY_VIOLATION;

/// The `version` byte a Challenge carries.
pub const CHALLENGE_VERSION: u8 = 1;
/// The largest QUIC datagram a Send or Recv carries.
pub const MAX_DATAGRAM: usize = 1472;
/// The largest Publish body: one DNS character-string (SPEC §12.8).
pub const MAX_PUBLISH: usize = 253;

const CHALLENGE: u8 = 0x01;
const AUTH: u8 = 0x02;
const READY: u8 = 0x03;
const KEY_UPDATE: u8 = 0x04;
const SEND: u8 = 0x10;
const RECV: u8 = 0x11;
const PEER_GONE: u8 = 0x12;
const PUBLISH: u8 = 0x20;

/// One relay frame. NodeIds are raw key bytes; the session checks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame<'a> {
    /// R→C: the nonce Auth signs.
    Challenge {
        /// A fresh nonce for this connection.
        nonce: [u8; 32],
    },
    /// C→R: the client's NodeId and its signature over the challenge.
    Auth {
        /// The client's NodeId.
        node_id: [u8; 32],
        /// Ed25519 over `rawayan-relay-auth-v1\0 || relay_id || nonce`.
        sig: [u8; 64],
    },
    /// R→C: the session is authenticated; carries the reflector key and ports.
    Ready {
        /// Hours since the Unix epoch.
        epoch: u32,
        /// The reflector key for `epoch` (SPEC §12.5).
        udp_key: [u8; 32],
        /// The first reflector port.
        port_a: u16,
        /// The second reflector port.
        port_b: u16,
    },
    /// R→C, after Ready: the reflector key for a new epoch.
    KeyUpdate {
        /// Hours since the Unix epoch.
        epoch: u32,
        /// The reflector key for `epoch`.
        udp_key: [u8; 32],
    },
    /// C→R: a datagram for another node.
    Send {
        /// The destination NodeId.
        dst: [u8; 32],
        /// 1 to [`MAX_DATAGRAM`] bytes.
        datagram: &'a [u8],
    },
    /// R→C: a datagram from another node.
    Recv {
        /// The sender's NodeId, stamped by the relay.
        src: [u8; 32],
        /// 1 to [`MAX_DATAGRAM`] bytes.
        datagram: &'a [u8],
    },
    /// R→C: a Send went to a NodeId with no session.
    PeerGone {
        /// The absent NodeId.
        node_id: [u8; 32],
    },
    /// C→R: a discovery record to serve, at most [`MAX_PUBLISH`] bytes.
    Publish {
        /// The record bytes, checked by the record codec.
        record: &'a [u8],
    },
}

/// Why a relay frame was refused. Every refusal closes with 1008.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// An empty message.
    Empty,
    /// An unknown frame type.
    Type(u8),
    /// A body of the wrong length for its type.
    Length {
        /// The frame type.
        ty: u8,
        /// The body length received.
        len: usize,
    },
    /// A Challenge with a version other than [`CHALLENGE_VERSION`].
    Version(u8),
}

impl Error {
    /// The WebSocket close status: always 1008.
    pub fn close_code(self) -> u16 {
        POLICY_VIOLATION
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty relay frame"),
            Self::Type(ty) => write!(f, "unknown relay frame type {ty:#04x}"),
            Self::Length { ty, len } => {
                write!(f, "relay frame {ty:#04x} with a {len}-byte body")
            }
            Self::Version(v) => write!(f, "relay challenge version {v}"),
        }
    }
}

impl std::error::Error for Error {}

impl<'a> Frame<'a> {
    /// Decodes one WebSocket binary payload.
    pub fn decode(msg: &'a [u8]) -> Result<Self, Error> {
        let (&ty, body) = msg.split_first().ok_or(Error::Empty)?;
        let bad = Error::Length {
            ty,
            len: body.len(),
        };
        let fixed = |n: usize| if body.len() == n { Ok(()) } else { Err(bad) };
        let datagram = |rest: &'a [u8]| {
            if (1..=MAX_DATAGRAM).contains(&rest.len()) {
                Ok(rest)
            } else {
                Err(bad)
            }
        };
        let mut r = Reader(body);
        let frame = match ty {
            CHALLENGE => {
                fixed(33)?;
                let version = r.u8().ok_or(bad)?;
                if version != CHALLENGE_VERSION {
                    return Err(Error::Version(version));
                }
                Self::Challenge {
                    nonce: r.array().ok_or(bad)?,
                }
            }
            AUTH => {
                fixed(96)?;
                Self::Auth {
                    node_id: r.array().ok_or(bad)?,
                    sig: r.array().ok_or(bad)?,
                }
            }
            READY => {
                fixed(40)?;
                Self::Ready {
                    epoch: r.u32().ok_or(bad)?,
                    udp_key: r.array().ok_or(bad)?,
                    port_a: r.u16().ok_or(bad)?,
                    port_b: r.u16().ok_or(bad)?,
                }
            }
            KEY_UPDATE => {
                fixed(36)?;
                Self::KeyUpdate {
                    epoch: r.u32().ok_or(bad)?,
                    udp_key: r.array().ok_or(bad)?,
                }
            }
            SEND => Self::Send {
                dst: r.array().ok_or(bad)?,
                datagram: datagram(r.0)?,
            },
            RECV => Self::Recv {
                src: r.array().ok_or(bad)?,
                datagram: datagram(r.0)?,
            },
            PEER_GONE => {
                fixed(32)?;
                Self::PeerGone {
                    node_id: r.array().ok_or(bad)?,
                }
            }
            PUBLISH if body.len() <= MAX_PUBLISH => Self::Publish { record: body },
            PUBLISH => return Err(bad),
            ty => return Err(Error::Type(ty)),
        };
        Ok(frame)
    }

    /// Appends the frame to `out`. Refuses what [`Frame::decode`] would refuse,
    /// so nothing this encodes closes the peer's session.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let start = out.len();
        match *self {
            Self::Challenge { nonce } => {
                out.extend_from_slice(&[CHALLENGE, CHALLENGE_VERSION]);
                out.extend_from_slice(&nonce);
            }
            Self::Auth { node_id, sig } => {
                out.push(AUTH);
                out.extend_from_slice(&node_id);
                out.extend_from_slice(&sig);
            }
            Self::Ready {
                epoch,
                udp_key,
                port_a,
                port_b,
            } => {
                out.push(READY);
                out.extend_from_slice(&epoch.to_be_bytes());
                out.extend_from_slice(&udp_key);
                out.extend_from_slice(&port_a.to_be_bytes());
                out.extend_from_slice(&port_b.to_be_bytes());
            }
            Self::KeyUpdate { epoch, udp_key } => {
                out.push(KEY_UPDATE);
                out.extend_from_slice(&epoch.to_be_bytes());
                out.extend_from_slice(&udp_key);
            }
            Self::Send { dst: id, datagram } | Self::Recv { src: id, datagram } => {
                let ty = if matches!(self, Self::Send { .. }) {
                    SEND
                } else {
                    RECV
                };
                if !(1..=MAX_DATAGRAM).contains(&datagram.len()) {
                    return Err(Error::Length {
                        ty,
                        len: 32 + datagram.len(),
                    });
                }
                out.push(ty);
                out.extend_from_slice(&id);
                out.extend_from_slice(datagram);
            }
            Self::PeerGone { node_id } => {
                out.push(PEER_GONE);
                out.extend_from_slice(&node_id);
            }
            Self::Publish { record } => {
                if record.len() > MAX_PUBLISH {
                    return Err(Error::Length {
                        ty: PUBLISH,
                        len: record.len(),
                    });
                }
                out.push(PUBLISH);
                out.extend_from_slice(record);
            }
        }
        debug_assert!(out.len() - start <= super::ws::MAX_BINARY);
        Ok(())
    }
}

/// Reads big-endian fields off the front of a body whose length was checked.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn all_frames(data: &[u8]) -> Vec<Frame<'_>> {
        vec![
            Frame::Challenge { nonce: [1; 32] },
            Frame::Auth {
                node_id: [2; 32],
                sig: [3; 64],
            },
            Frame::Ready {
                epoch: 494_000,
                udp_key: [4; 32],
                port_a: 3478,
                port_b: 3479,
            },
            Frame::KeyUpdate {
                epoch: u32::MAX,
                udp_key: [5; 32],
            },
            Frame::Send {
                dst: [6; 32],
                datagram: &data[..1],
            },
            Frame::Recv {
                src: [7; 32],
                datagram: data,
            },
            Frame::PeerGone { node_id: [8; 32] },
            Frame::Publish {
                record: &data[..MAX_PUBLISH],
            },
            Frame::Publish { record: b"" },
        ]
    }

    #[test]
    fn roundtrip_every_type() {
        let data = [0xab; MAX_DATAGRAM];
        for frame in all_frames(&data) {
            let mut out = Vec::new();
            frame.encode(&mut out).unwrap();
            assert_eq!(Frame::decode(&out), Ok(frame));
        }
        let mut out = Vec::new();
        Frame::KeyUpdate {
            epoch: 0x0102_0304,
            udp_key: [9; 32],
        }
        .encode(&mut out)
        .unwrap();
        assert_eq!(out[..5], [0x04, 1, 2, 3, 4]);
        assert_eq!(out.len(), 37);
    }

    #[test]
    fn wrong_lengths_close_with_1008() {
        let data = [0xab; MAX_DATAGRAM];
        for frame in all_frames(&data) {
            let mut out = Vec::new();
            frame.encode(&mut out).unwrap();
            if !matches!(frame, Frame::Publish { .. } | Frame::Send { .. }) {
                out.push(0);
                let err = Frame::decode(&out).unwrap_err();
                assert!(matches!(err, Error::Length { .. }), "{frame:?}");
                assert_eq!(err.close_code(), 1008);
            }
            out.truncate(out.len().min(33));
            out.pop();
            if !matches!(frame, Frame::Publish { .. }) {
                assert!(Frame::decode(&out).is_err(), "{frame:?}");
            }
        }
    }

    #[test]
    fn bounds() {
        let big = [0u8; MAX_DATAGRAM + 1];
        let mut msg = vec![SEND];
        msg.extend_from_slice(&[0; 32]);
        assert_eq!(
            Frame::decode(&msg),
            Err(Error::Length { ty: SEND, len: 32 })
        );
        msg.extend_from_slice(&big);
        assert_eq!(
            Frame::decode(&msg),
            Err(Error::Length {
                ty: SEND,
                len: 32 + 1473
            })
        );
        let mut out = Vec::new();
        assert!(
            Frame::Send {
                dst: [0; 32],
                datagram: &big
            }
            .encode(&mut out)
            .is_err()
        );
        assert!(
            Frame::Recv {
                src: [0; 32],
                datagram: b""
            }
            .encode(&mut out)
            .is_err()
        );

        let mut publish = vec![PUBLISH];
        publish.extend_from_slice(&[0; MAX_PUBLISH + 1]);
        let err = Frame::decode(&publish).unwrap_err();
        assert_eq!(
            err,
            Error::Length {
                ty: PUBLISH,
                len: 254
            }
        );
        assert_eq!(err.close_code(), 1008);
        assert!(
            Frame::Publish {
                record: &publish[1..]
            }
            .encode(&mut out)
            .is_err()
        );
        assert!(out.is_empty());

        assert_eq!(Frame::decode(b""), Err(Error::Empty));
        assert_eq!(Frame::decode(&[0x05]), Err(Error::Type(0x05)));
        let mut challenge = [2u8; 34];
        challenge[0] = CHALLENGE;
        assert_eq!(Frame::decode(&challenge), Err(Error::Version(2)));
    }
}
