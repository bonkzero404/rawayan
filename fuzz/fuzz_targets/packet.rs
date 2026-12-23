#![no_main]
//! Header parsing over a whole datagram, including coalesced packets.

use libfuzzer_sys::fuzz_target;
use rawayan_proto::packet::decode_partial;

fuzz_target!(|data: &[u8]| {
    let Some((&cid_len, mut rest)) = data.split_first() else {
        return;
    };
    let cid_len = usize::from(cid_len % 21);
    while let Ok((pkt, next)) = decode_partial(rest, cid_len) {
        assert!(pkt.pn_offset <= pkt.bytes.len());
        assert!(next.len() < rest.len());
        rest = next;
    }
});
