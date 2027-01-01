#![no_main]
//! Long header packet decryption: with Initial keys derived from the packet's
//! own DCID, as a server does on first contact, and with fixed ChaCha20 keys so
//! the ChaCha20 header protection mask sees attacker-chosen samples.

use libfuzzer_sys::fuzz_target;
use rawayan_proto::crypto::{Secret, Suite, initial_secrets, unprotect};
use rawayan_proto::packet::{Header, decode_partial};

fuzz_target!(|data: &[u8]| {
    let Ok((pkt, _)) = decode_partial(data, 8) else {
        return;
    };
    let Header::Long { dcid, .. } = pkt.header else {
        return;
    };
    let (len, pn_offset) = (pkt.bytes.len(), pkt.pn_offset);
    let chacha = Secret::new(Suite::ChaCha20Poly1305, &[0x42; 32]).expect("32-byte secret");
    // Any u64, so packet number recovery runs far from zero too.
    let largest = data.last_chunk().map(|&b| u64::from_be_bytes(b));
    for keys in [
        initial_secrets(dcid.as_slice()).client.keys(),
        chacha.keys(),
    ] {
        let mut buf = data[..len].to_vec();
        if let Ok((_, range)) = unprotect(&mut buf, pn_offset, &keys, largest) {
            assert!(range.end <= buf.len());
        }
    }
});
