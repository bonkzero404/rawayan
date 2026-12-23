#![no_main]
//! Reflector requests on the relay and replies on the client. A request that
//! opens re-encodes to the same bytes, and so does a reply that decodes.

use libfuzzer_sys::fuzz_target;
use rawayan_p2p::wire::reflect::{self, REPLY_LEN, Reply, Request};

const ROOT: [u8; 32] = [0x5a; 32];
const KEY: [u8; 32] = [0x11; 32];

fuzz_target!(|data: &[u8]| {
    let keys = |id: &[u8; 32], epoch| Some(reflect::udp_key(&ROOT, id, epoch));
    if let Ok(req) = Request::open(data, keys) {
        let k = reflect::udp_key(&ROOT, &req.node_id, req.epoch);
        assert_eq!(req.encode(&k).as_slice(), data);
    }
    if let Ok(reply) = Reply::decode(data, &KEY) {
        assert_eq!(reply.encode(&KEY).as_slice(), data);
    }
    // Random bytes almost never carry a valid tag, so also tag the input as a
    // reply body, which reaches the address checks.
    let mut sealed = [0u8; REPLY_LEN];
    let (body, tag) = sealed.split_at_mut(REPLY_LEN - 16);
    for (dst, src) in body.iter_mut().zip(data) {
        *dst = *src;
    }
    body[..4].copy_from_slice(b"RWR2");
    tag.copy_from_slice(&reflect::tag(&KEY, body));
    if let Ok(reply) = Reply::decode(&sealed, &KEY) {
        assert_eq!(reply.encode(&KEY), sealed);
    }
});
