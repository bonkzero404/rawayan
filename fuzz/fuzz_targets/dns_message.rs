#![no_main]
//! Discovery DNS messages. The input is a raw message, or with an odd first
//! byte a valid query with byte flips applied, so the server path gets past
//! the name check. Every reply stays under 512 bytes, a refusal is never
//! longer than its query, and an answer parses back on the client side.

use libfuzzer_sys::fuzz_target;
use rawayan_p2p::id::SecretKey;
use rawayan_p2p::wire::dns::{self, Answer, MAX_MESSAGE, TTL};

const DOMAIN: &str = "example.org";

fuzz_target!(|data: &[u8]| {
    let node = SecretKey::from_bytes(&[7; 32]).node_id();
    let (first, rest) = data.split_first().unwrap_or((&0, &[]));
    let message = if first & 1 == 1 {
        let Ok(mut q) = dns::query(u16::from(*first), &node, DOMAIN) else {
            return;
        };
        for flip in rest.chunks_exact(2) {
            if let [pos, bits] = flip {
                let len = q.len();
                if let Some(b) = q.get_mut(usize::from(*pos) % len) {
                    *b ^= bits;
                }
            }
        }
        q
    } else {
        rest.to_vec()
    };

    let record = vec![1u8; 253];
    let mut asked = None;
    let reply = dns::answer_query(&message, DOMAIN, |n| {
        asked = Some(*n);
        Some(record.clone())
    });
    if let Some(reply) = &reply {
        assert!(reply.len() < MAX_MESSAGE);
        if asked.is_none() {
            assert!(reply.len() <= message.len());
        }
    }
    let id = message
        .get(..2)
        .and_then(|b| <[u8; 2]>::try_from(b).ok())
        .map_or(0, u16::from_be_bytes);
    if let (Some(reply), Some(n)) = (&reply, asked) {
        assert_eq!(
            dns::parse_answer(reply, id, &n, DOMAIN),
            Ok(Answer { record, ttl: TTL })
        );
    }
    let _ = dns::parse_answer(&message, id, &node, DOMAIN);
});
