//! Cheap always-on fuzzing: random and mutated inputs must never panic.
//! Real coverage-guided fuzzing belongs in cargo-fuzz targets.

use crate::frame::FrameIter;
use crate::packet::decode_partial;

/// xorshift64: deterministic, dependency-free.
fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

#[test]
fn parsers_never_panic_on_random_input() {
    let mut seed = 0x9e37_79b9_7f4a_7c15;
    let mut buf = Vec::new();
    for _ in 0..200_000 {
        let len = (rng(&mut seed) % 64) as usize;
        buf.clear();
        buf.extend((0..len).map(|_| rng(&mut seed) as u8));
        for frame in FrameIter::new(&buf) {
            let _ = frame;
        }
        let mut rest: &[u8] = &buf;
        while let Ok((_, next)) = decode_partial(rest, (seed % 21) as usize) {
            if next.len() == rest.len() {
                break;
            }
            rest = next;
        }
    }
}
