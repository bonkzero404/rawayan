//! Decode, frame and transport error types.

use std::fmt;

/// Malformed bytes. For packets this means "discard"; frames map it to
/// [`TransportErrorCode::FRAME_ENCODING_ERROR`] via [`FrameError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The input stopped before the value did.
    UnexpectedEnd,
    /// The bytes break the encoding; the string says how.
    Invalid(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEnd => f.write_str("unexpected end of input"),
            Self::Invalid(why) => write!(f, "invalid encoding: {why}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// A frame-level error that must close the connection (RFC 9000 §12.4).
/// Carries what a CONNECTION_CLOSE (0x1c) needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameError {
    /// Code for the CONNECTION_CLOSE frame.
    pub code: TransportErrorCode,
    /// Type of the frame that failed to parse or is not allowed here.
    pub frame_type: u64,
    /// Reason phrase for the CONNECTION_CLOSE frame.
    pub reason: &'static str,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "frame 0x{:x}: {} (code 0x{:x})",
            self.frame_type, self.reason, self.code.0
        )
    }
}

impl std::error::Error for FrameError {}

/// Transport error codes (RFC 9000 §20.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransportErrorCode(pub u64);

impl TransportErrorCode {
    /// An orderly close with no error.
    pub const NO_ERROR: Self = Self(0x00);
    /// The endpoint hit an internal error and cannot continue.
    pub const INTERNAL_ERROR: Self = Self(0x01);
    /// The server refused the connection.
    pub const CONNECTION_REFUSED: Self = Self(0x02);
    /// The peer sent more data than its credit allows.
    pub const FLOW_CONTROL_ERROR: Self = Self(0x03);
    /// The peer opened more streams than its limit allows.
    pub const STREAM_LIMIT_ERROR: Self = Self(0x04);
    /// A frame arrived for a stream in a state that does not allow it.
    pub const STREAM_STATE_ERROR: Self = Self(0x05);
    /// The peer changed a stream's final size or sent past it.
    pub const FINAL_SIZE_ERROR: Self = Self(0x06);
    /// A frame was malformed.
    pub const FRAME_ENCODING_ERROR: Self = Self(0x07);
    /// Transport parameters were malformed, invalid or missing.
    pub const TRANSPORT_PARAMETER_ERROR: Self = Self(0x08);
    /// The peer sent more connection IDs than `active_connection_id_limit` allows.
    pub const CONNECTION_ID_LIMIT_ERROR: Self = Self(0x09);
    /// The peer broke the protocol in a way no more specific code covers.
    pub const PROTOCOL_VIOLATION: Self = Self(0x0a);
    /// A server got a Retry token it cannot validate.
    pub const INVALID_TOKEN: Self = Self(0x0b);
    /// The application closed or reset the connection during the handshake.
    pub const APPLICATION_ERROR: Self = Self(0x0c);
    /// The peer sent more CRYPTO data than the receiver buffers.
    pub const CRYPTO_BUFFER_EXCEEDED: Self = Self(0x0d);
    /// A key update failed.
    pub const KEY_UPDATE_ERROR: Self = Self(0x0e);
    /// Too many packets failed authentication under one key (RFC 9001 §6.6).
    pub const AEAD_LIMIT_REACHED: Self = Self(0x0f);
    /// No network path can carry the connection.
    pub const NO_VIABLE_PATH: Self = Self(0x10);

    /// TLS alert mapped into the CRYPTO_ERROR range 0x0100-0x01ff.
    pub const fn crypto(alert: u8) -> Self {
        Self(0x0100 | alert as u64)
    }
}
