//! WebSocket frames for the relay link: binary, close, ping and pong only,
//! never fragmented, with the 7-bit or 16-bit length (SPEC §12.4).

use std::fmt;

/// Close status for a frame that breaks RFC 6455 or the limits here.
pub const PROTOCOL_ERROR: u16 = 1002;
/// Close status for a relay frame that breaks SPEC §12.4.
pub const POLICY_VIOLATION: u16 = 1008;
/// Close status for a frame longer than its limit.
pub const MESSAGE_TOO_BIG: u16 = 1009;

/// The largest binary payload: one relay frame.
pub const MAX_BINARY: usize = 1536;
/// The largest control payload (RFC 6455 §5.5).
pub const MAX_CONTROL: usize = 125;
/// The largest whole frame: 2 header bytes, a 16-bit length, a mask key and
/// [`MAX_BINARY`] bytes. A reader never needs a bigger buffer.
pub const MAX_FRAME: usize = 2 + 2 + 4 + MAX_BINARY;

/// The accepted opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    /// One relay frame.
    Binary = 0x2,
    /// Close, with an optional status code and reason.
    Close = 0x8,
    /// Ping.
    Ping = 0x9,
    /// Pong.
    Pong = 0xA,
}

/// Which side wrote the frame: client frames are masked, relay frames are not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    /// The relay client.
    Client,
    /// The relay.
    Relay,
}

/// One decoded frame. The payload is already unmasked.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The opcode.
    pub opcode: Opcode,
    /// The payload, at most [`MAX_BINARY`] or [`MAX_CONTROL`] bytes.
    pub payload: &'a [u8],
}

/// Why a frame was refused. [`Error::close_code`] is the status to close with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// `FIN = 0` or a continuation frame.
    Fragmented,
    /// An `RSV` bit is set, so an extension was assumed.
    Reserved,
    /// Text or a reserved opcode.
    Opcode(u8),
    /// A client frame without a mask or a relay frame with one.
    Masking,
    /// The 64-bit length form.
    Length64,
    /// A 16-bit length below 126.
    NonMinimalLength,
    /// A binary payload above [`MAX_BINARY`].
    TooBig,
    /// A control payload above [`MAX_CONTROL`].
    ControlTooBig,
    /// A close payload of one byte, which cannot hold a status code.
    BadClose,
}

impl Error {
    /// The WebSocket close status for this refusal.
    pub fn close_code(self) -> u16 {
        match self {
            Self::Length64 | Self::TooBig => MESSAGE_TOO_BIG,
            _ => PROTOCOL_ERROR,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fragmented => f.write_str("fragmented WebSocket frame"),
            Self::Reserved => f.write_str("WebSocket RSV bit set"),
            Self::Opcode(op) => write!(f, "WebSocket opcode {op:#x} not accepted"),
            Self::Masking => f.write_str("wrong WebSocket masking for the sender"),
            Self::Length64 => f.write_str("64-bit WebSocket length"),
            Self::NonMinimalLength => f.write_str("16-bit WebSocket length below 126"),
            Self::TooBig => f.write_str("WebSocket binary payload above 1536 bytes"),
            Self::ControlTooBig => f.write_str("WebSocket control payload above 125 bytes"),
            Self::BadClose => f.write_str("one-byte WebSocket close payload"),
        }
    }
}

impl std::error::Error for Error {}

/// Decodes the frame at the start of `buf`, unmasking its payload in place.
/// Returns the frame and the bytes it used, or `None` until `buf` holds the
/// whole frame. Header errors are reported as soon as the header bytes arrive.
pub fn decode(buf: &mut [u8], from: Sender) -> Result<Option<(Frame<'_>, usize)>, Error> {
    let [b0, b1, ..] = *buf else {
        return Ok(None);
    };
    if b0 & 0x70 != 0 {
        return Err(Error::Reserved);
    }
    let opcode = match b0 & 0x0f {
        0x0 => return Err(Error::Fragmented),
        0x2 => Opcode::Binary,
        0x8 => Opcode::Close,
        0x9 => Opcode::Ping,
        0xA => Opcode::Pong,
        op => return Err(Error::Opcode(op)),
    };
    if b0 & 0x80 == 0 {
        return Err(Error::Fragmented);
    }
    let masked = b1 & 0x80 != 0;
    if masked != (from == Sender::Client) {
        return Err(Error::Masking);
    }
    let len7 = usize::from(b1 & 0x7f);
    if opcode != Opcode::Binary && len7 > MAX_CONTROL {
        return Err(Error::ControlTooBig);
    }
    let (len, mut at) = match len7 {
        127 => return Err(Error::Length64),
        126 => {
            let Some(&[hi, lo]) = buf.get(2..4) else {
                return Ok(None);
            };
            let len = usize::from(u16::from_be_bytes([hi, lo]));
            if len < 126 {
                return Err(Error::NonMinimalLength);
            }
            if len > MAX_BINARY {
                return Err(Error::TooBig);
            }
            (len, 4)
        }
        len => (len, 2),
    };
    if opcode == Opcode::Close && len == 1 {
        return Err(Error::BadClose);
    }
    let mut key = [0u8; 4];
    if masked {
        let Some(k) = buf.get(at..at + 4) else {
            return Ok(None);
        };
        key.copy_from_slice(k);
        at += 4;
    }
    let end = at + len;
    let Some(payload) = buf.get_mut(at..end) else {
        return Ok(None);
    };
    for (b, k) in payload.iter_mut().zip(key.iter().cycle()) {
        *b ^= k;
    }
    Ok(Some((Frame { opcode, payload }, end)))
}

/// Appends one frame to `out`, masked with `mask` when the client sends it.
pub fn encode(
    opcode: Opcode,
    payload: &[u8],
    mask: Option<[u8; 4]>,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let len = payload.len();
    if opcode == Opcode::Binary {
        if len > MAX_BINARY {
            return Err(Error::TooBig);
        }
    } else if len > MAX_CONTROL {
        return Err(Error::ControlTooBig);
    }
    if opcode == Opcode::Close && len == 1 {
        return Err(Error::BadClose);
    }
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    out.push(0x80 | opcode as u8);
    match u16::try_from(len) {
        Ok(short) if short < 126 => out.push(mask_bit | short as u8),
        Ok(long) => {
            out.push(mask_bit | 126);
            out.extend_from_slice(&long.to_be_bytes());
        }
        Err(_) => return Err(Error::TooBig),
    }
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            out.extend(payload.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
        }
        None => out.extend_from_slice(payload),
    }
    Ok(())
}

/// Appends a close frame carrying `code` and no reason.
pub fn encode_close(code: u16, mask: Option<[u8; 4]>, out: &mut Vec<u8>) {
    // Two bytes are always within the control limit.
    let _ = encode(Opcode::Close, &code.to_be_bytes(), mask, out);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

    fn roundtrip(opcode: Opcode, payload: &[u8], from: Sender) {
        let mask = (from == Sender::Client).then_some(MASK);
        let mut out = Vec::new();
        encode(opcode, payload, mask, &mut out).unwrap();
        out.extend_from_slice(b"next");
        let total = out.len();
        let (frame, used) = decode(&mut out, from).unwrap().unwrap();
        assert_eq!(frame, Frame { opcode, payload });
        assert_eq!(used, total - 4);
    }

    #[test]
    fn roundtrips_both_senders() {
        for from in [Sender::Client, Sender::Relay] {
            for len in [0, 1, 125, 126, 1000, MAX_BINARY] {
                let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
                roundtrip(Opcode::Binary, &payload, from);
            }
            roundtrip(Opcode::Ping, &[7; MAX_CONTROL], from);
            roundtrip(Opcode::Pong, b"", from);
            roundtrip(Opcode::Close, &1000u16.to_be_bytes(), from);
        }
    }

    /// RFC 6455 §5.7: a masked "Hello" from the client.
    #[test]
    fn rfc_masked_hello() {
        let mut buf = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        // 0x81 is a text frame, which is refused; the binary form decodes.
        assert_eq!(
            decode(&mut buf.clone(), Sender::Client),
            Err(Error::Opcode(1))
        );
        buf[0] = 0x82;
        let (frame, used) = decode(&mut buf, Sender::Client).unwrap().unwrap();
        assert_eq!(frame.payload, b"Hello");
        assert_eq!(used, 11);
    }

    #[test]
    fn partial_input_waits() {
        let mut out = Vec::new();
        encode(Opcode::Binary, &[9; 300], Some(MASK), &mut out).unwrap();
        for cut in 0..out.len() {
            assert_eq!(
                decode(&mut out[..cut].to_vec(), Sender::Client),
                Ok(None),
                "{cut}"
            );
        }
    }

    #[test]
    fn refusals_carry_close_codes() {
        let cases: &[(&[u8], Sender, Error, u16)] = &[
            (&[0x02, 0x00], Sender::Relay, Error::Fragmented, 1002),
            (&[0x80, 0x00], Sender::Relay, Error::Fragmented, 1002),
            (&[0xc2, 0x00], Sender::Relay, Error::Reserved, 1002),
            (&[0x92, 0x00], Sender::Relay, Error::Reserved, 1002),
            (&[0x81, 0x00], Sender::Relay, Error::Opcode(1), 1002),
            (&[0x83, 0x00], Sender::Relay, Error::Opcode(3), 1002),
            (&[0x8b, 0x00], Sender::Relay, Error::Opcode(0xb), 1002),
            (&[0x82, 0x00], Sender::Client, Error::Masking, 1002),
            (&[0x82, 0x80], Sender::Relay, Error::Masking, 1002),
            (&[0x82, 0x7f], Sender::Relay, Error::Length64, 1009),
            (
                &[0x82, 0x7e, 0x00, 0x7d],
                Sender::Relay,
                Error::NonMinimalLength,
                1002,
            ),
            (
                &[0x82, 0x7e, 0x06, 0x01],
                Sender::Relay,
                Error::TooBig,
                1009,
            ),
            (&[0x89, 0x7e], Sender::Relay, Error::ControlTooBig, 1002),
            (&[0x88, 0x01, 0x03], Sender::Relay, Error::BadClose, 1002),
        ];
        for (bytes, from, err, code) in cases {
            assert_eq!(decode(&mut bytes.to_vec(), *from), Err(*err), "{bytes:x?}");
            assert_eq!(err.close_code(), *code);
        }
    }

    #[test]
    fn encode_refuses_oversize() {
        let mut out = Vec::new();
        assert_eq!(
            encode(Opcode::Binary, &[0; MAX_BINARY + 1], None, &mut out),
            Err(Error::TooBig)
        );
        assert_eq!(
            encode(Opcode::Ping, &[0; MAX_CONTROL + 1], None, &mut out),
            Err(Error::ControlTooBig)
        );
        assert!(out.is_empty());
        encode_close(POLICY_VIOLATION, None, &mut out);
        assert_eq!(out, [0x88, 0x02, 0x03, 0xf0]);
    }
}
