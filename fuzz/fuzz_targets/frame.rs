#![no_main]
//! Frame decoding, plus re-encode of every decoded frame must decode to itself.
//! The input runs twice: as is, and behind the 4-byte CANDIDATES type, so that body gets reached.

use libfuzzer_sys::fuzz_target;
use rawayan_proto::coding::put_varint;
use rawayan_proto::frame::{CANDIDATES_TYPE, Frame, FrameIter};

fn check(data: &[u8]) {
    for frame in FrameIter::new(data) {
        let Ok(frame) = frame else { break };
        let mut buf = Vec::new();
        frame.encode(&mut buf);
        let again: Vec<Frame<'_>> = FrameIter::new(&buf).map(|f| f.unwrap()).collect();
        assert_eq!(again, vec![frame]);
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    let mut prefixed = Vec::with_capacity(data.len() + 4);
    put_varint(&mut prefixed, CANDIDATES_TYPE);
    prefixed.extend_from_slice(data);
    check(&prefixed);
});
