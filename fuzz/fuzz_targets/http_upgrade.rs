#![no_main]
//! The relay's view of an upgrade request and the client's view of the answer.

use libfuzzer_sys::fuzz_target;
use rawayan_p2p::wire::upgrade;

fuzz_target!(|data: &[u8]| {
    match upgrade::parse_request(data) {
        Ok(Some((accept, len))) => {
            assert!(len <= upgrade::MAX_LEN);
            let resp = upgrade::response(&accept);
            assert!(upgrade::parse_response(&resp, &[b'A'; 24]).is_err());
        }
        Ok(None) => assert!(data.len() < upgrade::MAX_LEN),
        Err(_) => {}
    }
    if let Ok(Some(len)) = upgrade::parse_response(data, b"dGhlIHNhbXBsZSBub25jZQ==") {
        assert!(len <= upgrade::MAX_LEN);
    }
});
