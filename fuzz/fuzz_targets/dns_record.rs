#![no_main]
//! Discovery records: arbitrary bytes never panic `verify`, and the input is
//! also signed as a record body so the checks after the signature run. A
//! body that verifies must sign back to the same bytes, so each record has
//! one encoding.

use libfuzzer_sys::fuzz_target;
use rawayan_p2p::id::{SecretKey, SignContext};
use rawayan_p2p::wire::record::Record;

const DOMAIN: &str = "example.org";

fuzz_target!(|data: &[u8]| {
    let key = SecretKey::from_bytes(&[7; 32]);
    let id = key.node_id();
    let _ = Record::verify(data, DOMAIN, &id, 0, 0);

    let mut msg = vec![DOMAIN.len() as u8];
    msg.extend_from_slice(DOMAIN.as_bytes());
    msg.extend_from_slice(id.as_bytes());
    msg.extend_from_slice(data);
    let signed = [data, &key.sign_with_context(SignContext::Dns, &msg)].concat();
    // One second before `expires`, so the expiry check passes when the body is long enough.
    let now = data
        .get(10..14)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map_or(0, |b| u64::from(u32::from_be_bytes(b)).saturating_sub(1));
    if let Ok(record) = Record::verify(&signed, DOMAIN, &id, now, 0) {
        assert_eq!(record.sign(&key, DOMAIN).ok(), Some(signed));
    }
});
