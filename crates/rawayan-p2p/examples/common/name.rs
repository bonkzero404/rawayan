//! The file-send name filter, in its own file so the `file_name` fuzz target can include it.

/// A name that stays inside the target directory: 1 to 255 bytes of UTF-8, not
/// starting with a dot, with no separator, drive colon or control character.
/// The dot rule keeps hidden files out of the directory.
pub fn safe_name(name: &[u8]) -> Option<&str> {
    let name = std::str::from_utf8(name).ok()?;
    let bad = |c: char| matches!(c, '/' | '\\' | ':') || c.is_control();
    (!name.is_empty() && name.len() <= 255 && !name.starts_with('.') && !name.contains(bad))
        .then_some(name)
}
