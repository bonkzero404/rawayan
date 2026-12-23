//! Sans-IO codecs for every P2P wire format. Each parser takes peer bytes,
//! allocates at most what its format bounds, and returns an error instead of
//! panicking.

/// Discovery TXT queries and answers through `simple-dns` (SPEC §12.8).
pub mod dns;
/// The discovery domain rule (SPEC §12.8).
pub mod domain;
/// Signed discovery records (SPEC §12.8).
pub mod record;
/// UDP reflector requests and replies (SPEC §12.5).
pub mod reflect;
/// Relay frames carried in WebSocket binary messages (SPEC §12.4).
pub mod relay;
/// STUN Binding requests and replies for extra reflexive candidates (SPEC §12.5).
pub mod stun;
/// The HTTP/1.1 WebSocket upgrade (SPEC §12.4).
pub mod upgrade;
/// WebSocket frames, RFC 6455 with the limits of SPEC §12.4.
pub mod ws;
