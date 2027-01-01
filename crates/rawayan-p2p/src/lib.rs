//! Peer-to-peer QUIC on [`rawayan`] (SPEC §12).
//!
//! Peers are named by Ed25519 public keys, the same keys TLS proves with raw
//! public keys. A connection starts over a relay and moves to a direct path
//! when hole punching succeeds. The wire codecs live in [`wire`] as sans-IO
//! code, so `rawayan-relay` and the fuzz targets share them.
#![forbid(unsafe_code)]
#![warn(missing_docs)]
// Rust 1.101 reports the crate:: link targets in module docs as redundant, and 1.99 cannot resolve the links without them.
#![allow(rustdoc::redundant_explicit_links)]

mod discovery;
mod endpoint;
/// Node identities: `NodeId`, `SecretKey` and their z-base-32 text form (SPEC §12.1).
pub mod id;
/// Fixed-size token-bucket tables keyed by address prefix or NodeId (SPEC §12.11).
pub mod limit;
mod punch;
/// Relay sessions and the relay path through the overlay (SPEC §12.4 to §12.6).
pub mod relay_client;
mod router;
/// Raw-public-key TLS configs for dialing, accepting and the relay (SPEC §12.2).
pub mod tls;
mod vaddr;
pub mod wire;

pub use discovery::Discovery;
pub use endpoint::{Builder, ConnectError, Connection, Endpoint, MAX_STUN_SERVERS, NodeAddr};
pub use router::{HANDLER_ERROR, MAX_ALPNS, Router, RouterBuilder, RouterError};
