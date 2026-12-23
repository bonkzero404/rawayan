//! Connects to `echo_server`, sends "hello" on a stream and prints the reply.
//! Run `cargo run --example echo_server` first, then `cargo run --example echo_client`.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rawayan_proto::conn::Event;
use rawayan_proto::endpoint::{DatagramEvent, Endpoint, EndpointConfig};
use rawayan_proto::frame::Dir;
use rawayan_proto::random::{OsRandom, Random};
use rawayan_proto::stream::StreamEvent;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server: SocketAddr = "127.0.0.1:4433".parse()?;
    let socket = UdpSocket::bind("0.0.0.0:0")?;

    // TLS 1.3 through rustls, with the crate's pure-Rust crypto provider.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(include_bytes!("../testdata/test_ca.der").to_vec().into())?;
    let mut tls =
        rustls::ClientConfig::builder_with_provider(Arc::new(rawayan_proto::tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls.alpn_protocols = vec![b"echo".to_vec()];

    let mut reset_key = [0u8; 32];
    OsRandom.fill(&mut reset_key);
    let config = Arc::new(EndpointConfig::new(reset_key));
    let mut endpoint = Endpoint::new(config, None, Box::new(OsRandom), Instant::now());
    let (handle, mut conn) =
        endpoint.connect(Instant::now(), Arc::new(tls), server, "localhost")?;

    let (mut out, mut buf) = (Vec::new(), vec![0u8; 65536]);
    while !conn.is_drained() {
        // Send everything the connection has queued.
        let now = Instant::now();
        while let Some(t) = conn.poll_transmit(now, &mut out) {
            socket.send_to(&out, t.destination)?;
        }

        // Wait for a datagram or the next timer, whichever comes first.
        let wait = conn.poll_timeout().map(|t| {
            t.saturating_duration_since(now)
                .max(Duration::from_millis(1))
        });
        socket.set_read_timeout(wait)?;
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                let data = buf.get_mut(..n).ok_or("datagram larger than the buffer")?;
                match endpoint.handle(Instant::now(), from, data) {
                    Some(DatagramEvent::Known(_)) => {
                        conn.handle_datagram(Instant::now(), from, data)
                    }
                    Some(DatagramEvent::Respond(reply)) => drop(socket.send_to(&reply, from)),
                    _ => {}
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(e.into()),
        }
        if conn.poll_timeout().is_some_and(|t| t <= Instant::now()) {
            conn.handle_timeout(Instant::now());
        }

        // Handle what the datagram or timer produced.
        while let Some(e) = conn.poll_endpoint_event() {
            endpoint.handle_event(handle, e);
        }
        while let Some(event) = conn.poll_event() {
            match event {
                Event::HandshakeComplete => {
                    let s = conn.streams();
                    let id = s.open(Dir::Bidi).ok_or("no stream credit")?;
                    s.write(id, b"hello").map_err(|e| format!("{e:?}"))?;
                    s.finish(id).map_err(|e| format!("{e:?}"))?;
                }
                Event::Stream(StreamEvent::Readable(id)) => {
                    while let Ok(chunk) = conn.streams().read(id) {
                        match chunk {
                            Some(data) => println!("{}", String::from_utf8_lossy(&data)),
                            None => conn.close(Instant::now(), 0, b"done"),
                        }
                    }
                }
                Event::ConnectionLost(reason) => println!("closed: {reason:?}"),
                _ => {}
            }
        }
    }
    Ok(())
}
