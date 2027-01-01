#![no_main]
//! The file-send example's name filter: any name it accepts must join to a
//! path directly inside the directory and must not be a dotfile.

use std::path::{Component, Path};

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/rawayan-p2p/examples/common/name.rs"]
mod name;

fuzz_target!(|data: &[u8]| {
    if let Some(name) = name::safe_name(data) {
        assert!(!name.starts_with('.'), "{name:?}");
        let dir = Path::new("dir");
        let path = dir.join(name);
        assert_eq!(path.parent(), Some(dir), "{name:?}");
        assert!(
            matches!(path.components().next_back(), Some(Component::Normal(n)) if n == name),
            "{name:?}"
        );
    }
});
