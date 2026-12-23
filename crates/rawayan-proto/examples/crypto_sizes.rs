//! Time to protect and to unprotect one packet, by packet size, for comparing crypto backends:
//! `cargo run --release -p rawayan-proto --example crypto_sizes` and again with `--features graviola-aead`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::time::Instant;

use rawayan_proto::crypto::{self, Secret, Suite};

const PN_OFFSET: usize = 9;
const ROUNDS: u64 = 300_000;

fn fresh(pkt: &mut [u8], pn: u64) {
    pkt.fill(0);
    // A long header byte with a 4-byte packet number and zero reserved bits.
    pkt[0] = 0xc3;
    pkt[PN_OFFSET..PN_OFFSET + 4].copy_from_slice(&(pn as u32).to_be_bytes());
}

fn main() {
    let keys = Secret::new(Suite::Aes128Gcm, &[7; 32]).unwrap().keys();
    println!("{:>6} {:>12} {:>14}", "bytes", "protect ns", "unprotect ns");
    for size in [48usize, 64, 100, 200, 400, 800, 1200] {
        let mut pkt = vec![0u8; size];

        let start = Instant::now();
        for pn in 0..ROUNDS {
            fresh(&mut pkt, pn);
        }
        let fill = start.elapsed().as_secs_f64() * 1e9 / ROUNDS as f64;

        let start = Instant::now();
        for pn in 0..ROUNDS {
            fresh(&mut pkt, pn);
            crypto::protect(&mut pkt, PN_OFFSET, pn, &keys).unwrap();
        }
        let protect = start.elapsed().as_secs_f64() * 1e9 / ROUNDS as f64 - fill;

        let start = Instant::now();
        for pn in 0..ROUNDS {
            fresh(&mut pkt, pn);
            crypto::protect(&mut pkt, PN_OFFSET, pn, &keys).unwrap();
            let largest = pn.checked_sub(1);
            crypto::unprotect(&mut pkt, PN_OFFSET, &keys, largest).unwrap();
        }
        let both = start.elapsed().as_secs_f64() * 1e9 / ROUNDS as f64 - fill;

        println!("{size:>6} {protect:>12.0} {:>14.0}", both - protect);
    }
}
