#![no_main]
//! WebSocket frames from either side of a relay connection: decode a stream of
//! frames, and check each one re-encodes to the same frame.

use libfuzzer_sys::fuzz_target;
use rawayan_p2p::wire::ws::{self, Sender};

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let from = if first & 1 == 0 {
        Sender::Client
    } else {
        Sender::Relay
    };
    let mask = (from == Sender::Client).then_some([first, 1, 2, 3]);
    let mut buf = rest.to_vec();
    let mut at = 0;
    while let Some(tail) = buf.get_mut(at..) {
        let Ok(Some((frame, used))) = ws::decode(tail, from) else {
            break;
        };
        assert!(used <= ws::MAX_FRAME);
        let mut out = Vec::new();
        ws::encode(frame.opcode, frame.payload, mask, &mut out).unwrap();
        let mut copy = out.clone();
        let (again, len) = ws::decode(&mut copy, from).unwrap().unwrap();
        assert_eq!(again.opcode, frame.opcode);
        assert_eq!(again.payload, frame.payload);
        assert_eq!(len, out.len());
        at += used;
    }
});
