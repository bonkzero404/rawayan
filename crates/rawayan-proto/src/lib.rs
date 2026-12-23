//! Sans-IO QUIC v1 protocol core (RFC 9000, 9001, 9002).
//!
//! No sockets, no async, no clocks: every function takes bytes in and gives
//! bytes or state out, so the whole protocol can be unit-tested and fuzzed.
#![forbid(unsafe_code)]

pub mod assembler;
pub mod cc;
pub mod cid;
pub mod coding;
pub mod conn;
pub mod crypto;
pub mod ecn;
pub mod endpoint;
pub mod error;
pub mod frame;
pub mod packet;
#[cfg(feature = "qlog")]
pub mod qlog;
pub mod random;
pub mod ranges;
pub mod recovery;
pub mod stream;
pub mod tls;
pub mod transport_params;

#[cfg(test)]
mod fuzz_smoke;
