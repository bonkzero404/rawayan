#![no_main]
//! Parameters from the peer's TLS extension; whatever decodes must re-encode
//! to something that decodes to the same value.

use libfuzzer_sys::fuzz_target;
use rawayan_proto::transport_params::TransportParameters;
use rustls::Side;

fuzz_target!(|data: &[u8]| {
    for sender in [Side::Client, Side::Server] {
        let Ok(p) = TransportParameters::decode(data, sender) else {
            continue;
        };
        let mut again = Vec::new();
        p.encode(&mut again, data.len() as u64);
        assert_eq!(TransportParameters::decode(&again, sender), Ok(p));
    }
});
