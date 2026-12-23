#![no_main]
//! STUN replies on the client. The raw input reaches the header checks; the same
//! bytes behind a valid header reach the attribute parser. Whatever parses names
//! a non-zero port.

use libfuzzer_sys::fuzz_target;
use rawayan_p2p::wire::stun::{MAX_REPLY_LEN, REQUEST_LEN, parse_reply};

const TID: [u8; 12] = [0x42; 12];

fuzz_target!(|data: &[u8]| {
    let mut tid = [0u8; 12];
    if let Some(t) = data.get(8..REQUEST_LEN) {
        tid.copy_from_slice(t);
    }
    if let Ok(addr) = parse_reply(data, &tid) {
        assert_ne!(addr.port(), 0);
    }
    let body = &data[..data.len().min(MAX_REPLY_LEN - REQUEST_LEN) & !3];
    let mut sealed = Vec::with_capacity(REQUEST_LEN + body.len());
    sealed.extend([0x01, 0x01]);
    sealed.extend((body.len() as u16).to_be_bytes());
    sealed.extend([0x21, 0x12, 0xA4, 0x42]);
    sealed.extend(TID);
    sealed.extend(body);
    if let Ok(addr) = parse_reply(&sealed, &TID) {
        assert_ne!(addr.port(), 0);
    }
});
