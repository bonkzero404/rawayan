//! Echo server on 127.0.0.1:4433: every bidirectional stream gets its bytes back.

use std::collections::HashMap;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rawayan_proto::conn::{Connection, Event};
use rawayan_proto::endpoint::{ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig};
use rawayan_proto::frame::Dir;
use rawayan_proto::random::{OsRandom, Random};
use rawayan_proto::stream::StreamEvent;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket = UdpSocket::bind("127.0.0.1:4433")?;
    // The test chain from testdata/; its private key is public, so never use it outside tests.
    let cert = CertificateDer::from(include_bytes!("../testdata/test_leaf.der").to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("../testdata/test_leaf_key.pk8").to_vec(),
    ));
    let mut tls =
        rustls::ServerConfig::builder_with_provider(Arc::new(rawayan_proto::tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)?;
    tls.alpn_protocols = vec![b"echo".to_vec()];

    let mut reset_key = [0u8; 32];
    OsRandom.fill(&mut reset_key);
    let config = Arc::new(EndpointConfig::new(reset_key));
    let mut endpoint = Endpoint::new(
        config,
        Some(Arc::new(tls)),
        Box::new(OsRandom),
        Instant::now(),
    );
    let mut conns: HashMap<ConnectionHandle, Connection> = HashMap::new();

    let (mut out, mut buf) = (Vec::new(), vec![0u8; 65536]);
    loop {
        let now = Instant::now();
        for conn in conns.values_mut() {
            while let Some(t) = conn.poll_transmit(now, &mut out) {
                socket.send_to(&out, t.destination)?;
            }
        }
        let wait = conns.values().filter_map(|c| c.poll_timeout()).min();
        socket.set_read_timeout(wait.map(|t| {
            t.saturating_duration_since(now)
                .max(Duration::from_millis(1))
        }))?;
        if let Some((data, from)) = socket
            .recv_from(&mut buf)
            .ok()
            .and_then(|(n, from)| Some((buf.get_mut(..n)?, from)))
        {
            let now = Instant::now();
            match endpoint.handle(now, from, data) {
                Some(DatagramEvent::Known(h)) => {
                    if let Some(conn) = conns.get_mut(&h) {
                        conn.handle_datagram(now, from, data);
                    }
                }
                // A new client: hand the same datagram to its connection.
                Some(DatagramEvent::New(h, conn)) => {
                    let mut conn = *conn;
                    conn.handle_datagram(now, from, data);
                    conns.insert(h, conn);
                }
                Some(DatagramEvent::Respond(reply)) => drop(socket.send_to(&reply, from)),
                None => {}
            }
        }
        let now = Instant::now();
        for (&h, conn) in conns.iter_mut() {
            if conn.poll_timeout().is_some_and(|t| t <= now) {
                conn.handle_timeout(now);
            }
            while let Some(e) = conn.poll_endpoint_event() {
                endpoint.handle_event(h, e);
            }
            while let Some(event) = conn.poll_event() {
                // Echo each chunk back; finish when the client finishes.
                if let Event::Stream(StreamEvent::Readable(id)) = event {
                    while let Ok(chunk) = conn.streams().read(id) {
                        let s = conn.streams();
                        match chunk {
                            Some(data) => drop(s.write(id, &data)),
                            None => drop(s.finish(id)),
                        }
                    }
                }
            }
            while conn.streams().accept(Dir::Bidi).is_some() {}
        }
        conns.retain(|_, c| !c.is_drained());
    }
}
