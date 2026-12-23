#![no_main]
//! Relay frames inside WebSocket binary messages. A decoded frame re-encodes to
//! the same bytes, so each frame has one encoding.

use libfuzzer_sys::fuzz_target;
use rawayan_p2p::wire::relay::Frame;

fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = Frame::decode(data) {
        let mut out = Vec::new();
        frame.encode(&mut out).unwrap();
        assert_eq!(out, data);
    }
});
