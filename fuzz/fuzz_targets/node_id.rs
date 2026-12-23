#![no_main]
//! NodeId text: whatever decodes must encode back to the same text, so each
//! key has one spelling. 32-byte inputs also go through `from_bytes`, and every
//! input goes through `node_id_from_spki`, whose accepted form must be unique.

use libfuzzer_sys::fuzz_target;
use rawayan_p2p::id::NodeId;
use rawayan_p2p::tls::{node_id_from_spki, spki};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(id) = text.parse::<NodeId>()
    {
        assert_eq!(id.to_string(), text);
        assert_eq!(NodeId::from_bytes(id.as_bytes()), Ok(id));
    }
    if let Ok(bytes) = <[u8; 32]>::try_from(data)
        && let Ok(id) = NodeId::from_bytes(&bytes)
    {
        assert_eq!(id.to_string().parse::<NodeId>(), Ok(id));
    }
    if let Some(id) = node_id_from_spki(data) {
        assert_eq!(spki(&id), data);
    }
});
