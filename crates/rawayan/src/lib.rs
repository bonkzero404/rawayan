//! QUIC v1 over tokio, built on the sans-IO core in [`rawayan_proto`].
//!
//! An [`Endpoint`] owns one UDP socket and one driver task. The task reads
//! datagrams, runs timers and sends for every connection on that socket, so
//! one endpoint can be a client and a server at once. [`Connection`] and its
//! streams are handles: they lock the endpoint state, act on the protocol core
//! and wake the driver.
//!
//! TLS configs must use [`tls::provider`] and TLS 1.3 only:
//! `rustls::ClientConfig::builder_with_provider(Arc::new(rawayan::tls::provider()))
//! .with_protocol_versions(&[&rustls::version::TLS13])`.
#![forbid(unsafe_code)]

mod connection;
mod endpoint;
#[warn(missing_docs)]
mod overlay;
mod stream;

pub use connection::{Connecting, Connection, PathEvent};
pub use endpoint::{ConnectError, Endpoint};
pub use overlay::Overlay;
pub use rawayan_proto as proto;
pub use rawayan_proto::conn::{
    ConnectionError, ConnectionStats, PathError, SendDatagramError, TransportConfig,
};
pub use rawayan_proto::endpoint::EndpointConfig;
pub use rawayan_proto::stream::StreamId;
pub use rawayan_proto::tls;
pub use rustls;
pub use stream::{Chunk, ReadError, RecvStream, SendStream, WriteError};
