//! The HTTP/1.1 upgrade that opens a relay WebSocket (SPEC §12.4), parsed with
//! `httparse` in at most [`MAX_LEN`](crate::wire::upgrade::MAX_LEN) bytes and
//! [`MAX_HEADERS`](crate::wire::upgrade::MAX_HEADERS) headers.

use std::fmt;

use sha1::{Digest, Sha1};

/// The request path; the version lives here and in [`PROTOCOL`] (SPEC §16).
pub const PATH: &str = "/rawayan/v1";
/// The only WebSocket subprotocol a relay speaks.
pub const PROTOCOL: &str = "rawayan-relay-1";
/// The longest request or response head in bytes.
pub const MAX_LEN: usize = 4096;
/// The most headers a request or response may carry.
pub const MAX_HEADERS: usize = 32;
/// The answer to a request refused with status 400.
pub const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Why an upgrade was refused. [`Error::status`] says whether the relay answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The head is longer than [`MAX_LEN`].
    TooLarge,
    /// More than [`MAX_HEADERS`] headers.
    TooManyHeaders,
    /// Not HTTP/1.1, or bytes `httparse` refuses.
    Malformed,
    /// Not `GET`.
    Method,
    /// Not [`PATH`].
    Path,
    /// `Sec-WebSocket-Version` is not 13.
    Version,
    /// [`PROTOCOL`] is not offered, or not the one chosen.
    Protocol,
    /// `Host` is missing, or a host to send holds a space or control byte.
    Host,
    /// `Upgrade` does not name `websocket`.
    Upgrade,
    /// `Connection` does not name `Upgrade`.
    Connection,
    /// `Sec-WebSocket-Key` is not base64 of 16 bytes.
    Key,
    /// A header this module reads appears twice.
    Duplicate,
    /// The response status is not 101.
    Status(u16),
    /// `Sec-WebSocket-Accept` does not match the key sent.
    Accept,
}

impl Error {
    /// `Some(400)` when the relay answers with [`BAD_REQUEST`] before closing;
    /// `None` when it closes the TCP connection without an answer.
    pub fn status(self) -> Option<u16> {
        match self {
            Self::Host | Self::Upgrade | Self::Connection | Self::Key | Self::Duplicate => {
                Some(400)
            }
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("upgrade head above 4 KiB"),
            Self::TooManyHeaders => f.write_str("upgrade head with more than 32 headers"),
            Self::Malformed => f.write_str("malformed HTTP/1.1 upgrade"),
            Self::Method => f.write_str("upgrade method is not GET"),
            Self::Path => f.write_str("wrong upgrade path"),
            Self::Version => f.write_str("Sec-WebSocket-Version is not 13"),
            Self::Protocol => f.write_str("rawayan-relay-1 subprotocol missing"),
            Self::Host => f.write_str("bad or missing Host"),
            Self::Upgrade => f.write_str("Upgrade is not websocket"),
            Self::Connection => f.write_str("Connection does not name Upgrade"),
            Self::Key => f.write_str("bad Sec-WebSocket-Key"),
            Self::Duplicate => f.write_str("duplicate upgrade header"),
            Self::Status(code) => write!(f, "upgrade answered with status {code}"),
            Self::Accept => f.write_str("Sec-WebSocket-Accept does not match the key"),
        }
    }
}

impl std::error::Error for Error {}

/// `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key` (RFC 6455 §4.2.2).
pub fn accept(key: &[u8]) -> [u8; 28] {
    let mut sha = Sha1::new();
    sha.update(key);
    sha.update(GUID);
    let mut out = [0u8; 28];
    base64(&sha.finalize(), &mut out);
    out
}

/// Parses a client's upgrade request at the start of `buf`. Returns the
/// `Sec-WebSocket-Accept` value to answer with and the length of the head, or
/// `None` until the head is complete. Bytes after the head are not read.
pub fn parse_request(buf: &[u8]) -> Result<Option<([u8; 28], usize)>, Error> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    let Some(len) = parse_head(buf, |b| req.parse(b))? else {
        return Ok(None);
    };
    if req.version != Some(1) {
        return Err(Error::Malformed);
    }
    if req.method != Some("GET") {
        return Err(Error::Method);
    }
    if req.path != Some(PATH) {
        return Err(Error::Path);
    }
    let h = req.headers;
    if one(h, "sec-websocket-version")? != Some(b"13") {
        return Err(Error::Version);
    }
    if !has_token(one(h, "sec-websocket-protocol")?, PROTOCOL, false) {
        return Err(Error::Protocol);
    }
    if one(h, "host")?.is_none_or(<[u8]>::is_empty) {
        return Err(Error::Host);
    }
    check_upgrade(h)?;
    let key = one(h, "sec-websocket-key")?.ok_or(Error::Key)?;
    if !is_key(key) {
        return Err(Error::Key);
    }
    Ok(Some((accept(key), len)))
}

/// The relay's `101` answer.
pub fn response(accept: &[u8; 28]) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ",
    );
    out.extend_from_slice(accept);
    out.extend_from_slice(b"\r\nSec-WebSocket-Protocol: ");
    out.extend_from_slice(PROTOCOL.as_bytes());
    out.extend_from_slice(b"\r\n\r\n");
    out
}

/// The client's request to `host`, with `Sec-WebSocket-Key` the base64 of
/// `nonce`. Returns the request and the key, which [`parse_response`] checks.
pub fn request(host: &str, nonce: &[u8; 16]) -> Result<(Vec<u8>, [u8; 24]), Error> {
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_graphic()) || host.len() > 255 {
        return Err(Error::Host);
    }
    let mut key = [0u8; 24];
    base64(nonce, &mut key);
    let mut out = Vec::with_capacity(200 + host.len());
    out.extend_from_slice(b"GET ");
    out.extend_from_slice(PATH.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
    out.extend_from_slice(&key);
    out.extend_from_slice(b"\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: ");
    out.extend_from_slice(PROTOCOL.as_bytes());
    out.extend_from_slice(b"\r\n\r\n");
    Ok((out, key))
}

/// Parses the relay's answer to a request sent with `key`. Returns the length
/// of the head, or `None` until it is complete.
pub fn parse_response(buf: &[u8], key: &[u8; 24]) -> Result<Option<usize>, Error> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut resp = httparse::Response::new(&mut headers);
    let Some(len) = parse_head(buf, |b| resp.parse(b))? else {
        return Ok(None);
    };
    match resp.code {
        Some(101) => {}
        code => return Err(Error::Status(code.unwrap_or(0))),
    }
    let h = resp.headers;
    check_upgrade(h)?;
    if one(h, "sec-websocket-accept")? != Some(&accept(key)[..]) {
        return Err(Error::Accept);
    }
    if one(h, "sec-websocket-protocol")? != Some(PROTOCOL.as_bytes()) {
        return Err(Error::Protocol);
    }
    Ok(Some(len))
}

/// Runs `parse` on at most [`MAX_LEN`] bytes of `buf`.
fn parse_head<'a>(
    buf: &'a [u8],
    parse: impl FnOnce(&'a [u8]) -> httparse::Result<usize>,
) -> Result<Option<usize>, Error> {
    let head = buf.get(..MAX_LEN).unwrap_or(buf);
    match parse(head) {
        Ok(httparse::Status::Complete(len)) => Ok(Some(len)),
        Ok(httparse::Status::Partial) if head.len() < MAX_LEN => Ok(None),
        Ok(httparse::Status::Partial) => Err(Error::TooLarge),
        Err(httparse::Error::TooManyHeaders) => Err(Error::TooManyHeaders),
        Err(_) => Err(Error::Malformed),
    }
}

fn check_upgrade(h: &[httparse::Header<'_>]) -> Result<(), Error> {
    if !has_token(one(h, "upgrade")?, "websocket", true) {
        return Err(Error::Upgrade);
    }
    if !has_token(one(h, "connection")?, "upgrade", true) {
        return Err(Error::Connection);
    }
    Ok(())
}

/// The value of header `name`, refusing a second copy so two parsers of the
/// same bytes cannot disagree on it.
fn one<'a>(headers: &[httparse::Header<'a>], name: &str) -> Result<Option<&'a [u8]>, Error> {
    let mut found = None;
    for h in headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name)) {
        if found.replace(h.value).is_some() {
            return Err(Error::Duplicate);
        }
    }
    Ok(found)
}

/// Whether a comma-separated header value lists `token`.
fn has_token(value: Option<&[u8]>, token: &str, any_case: bool) -> bool {
    value.is_some_and(|v| {
        v.split(|&b| b == b',').any(|t| {
            let t = t.trim_ascii();
            if any_case {
                t.eq_ignore_ascii_case(token.as_bytes())
            } else {
                t == token.as_bytes()
            }
        })
    })
}

/// Whether `key` is base64 of 16 bytes: 22 alphabet characters and `==`.
fn is_key(key: &[u8]) -> bool {
    key.len() == 24 && key.ends_with(b"==") && key.iter().take(22).all(|b| B64.contains(b))
}

/// Standard base64 with padding; `out` holds 4 bytes per 3 input bytes.
fn base64(input: &[u8], out: &mut [u8]) {
    for (chunk, quad) in input.chunks(3).zip(out.chunks_mut(4)) {
        let n = chunk
            .iter()
            .zip([16, 8, 0])
            .fold(0u32, |n, (&b, shift)| n | u32::from(b) << shift);
        for (i, c) in quad.iter_mut().enumerate() {
            let sextet = (n >> (18 - 6 * i)) & 63;
            *c = match B64.get(sextet as usize) {
                Some(&b) if i <= chunk.len() => b,
                _ => b'=',
            };
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const NONCE: [u8; 16] = *b"the sample nonce";

    #[test]
    fn rfc6455_accept_vectors() {
        // RFC 6455 §1.3, and the example on Wikipedia's WebSocket page.
        assert_eq!(
            &accept(b"dGhlIHNhbXBsZSBub25jZQ=="),
            b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert_eq!(
            &accept(b"x3JJHMbDL1EzLkh9GBhXDw=="),
            b"HSmrc0sMlYUkAGmm5OPpG2HaGWk="
        );
        let mut key = [0u8; 24];
        base64(&NONCE, &mut key);
        assert_eq!(&key, b"dGhlIHNhbXBsZSBub25jZQ==");
    }

    #[test]
    fn request_response_roundtrip() {
        let (mut req, key) = request("relay.example:443", &NONCE).unwrap();
        let head = req.len();
        req.extend_from_slice(b"\x82\x80");
        let (acc, len) = parse_request(&req).unwrap().unwrap();
        assert_eq!(len, head);
        assert_eq!(&acc, b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let resp = response(&acc);
        assert_eq!(parse_response(&resp, &key), Ok(Some(resp.len())));
        for cut in 0..head {
            assert_eq!(parse_request(&req[..cut]), Ok(None), "{cut}");
        }
        let mut other = key;
        other[0] = b'A';
        assert_eq!(parse_response(&resp, &other), Err(Error::Accept));
    }

    fn req(lines: &[&str]) -> Vec<u8> {
        let mut s = String::new();
        for l in lines {
            s.push_str(l);
            s.push_str("\r\n");
        }
        s.push_str("\r\n");
        s.into_bytes()
    }

    const GOOD: [&str; 7] = [
        "GET /rawayan/v1 HTTP/1.1",
        "Host: r",
        "Upgrade: websocket",
        "Connection: keep-alive, Upgrade",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Protocol: chat, rawayan-relay-1",
    ];

    #[test]
    fn refusals() {
        assert!(parse_request(&req(&GOOD)).unwrap().is_some());
        let cases: [(usize, &str, Error); 12] = [
            (0, "POST /rawayan/v1 HTTP/1.1", Error::Method),
            (0, "GET /rawayan/v2 HTTP/1.1", Error::Path),
            (0, "GET /rawayan/v1 HTTP/1.0", Error::Malformed),
            (5, "Sec-WebSocket-Version: 12", Error::Version),
            (
                6,
                "Sec-WebSocket-Protocol: Rawayan-Relay-1",
                Error::Protocol,
            ),
            (1, "Host:", Error::Host),
            (2, "Upgrade: h2c", Error::Upgrade),
            (3, "Connection: close", Error::Connection),
            (4, "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=", Error::Key),
            (4, "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25j*Q==", Error::Key),
            (
                4,
                "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                Error::Key,
            ),
            (1, "Bad Header: x", Error::Malformed),
        ];
        for (i, line, err) in cases {
            let mut lines = GOOD;
            lines[i] = line;
            assert_eq!(parse_request(&req(&lines)), Err(err), "{line}");
        }
        assert_eq!(Error::Path.status(), None);
        assert_eq!(Error::Key.status(), Some(400));

        let mut dup = GOOD.to_vec();
        dup.push("sec-websocket-key: x3JJHMbDL1EzLkh9GBhXDw==");
        assert_eq!(parse_request(&req(&dup)), Err(Error::Duplicate));
        let missing: Vec<&str> = GOOD
            .iter()
            .copied()
            .filter(|l| !l.starts_with("Host"))
            .collect();
        assert_eq!(parse_request(&req(&missing)), Err(Error::Host));
    }

    #[test]
    fn size_bounds() {
        let mut many = GOOD.to_vec();
        many.extend(std::iter::repeat_n(
            "X-Pad: 1",
            MAX_HEADERS - (GOOD.len() - 1) + 1,
        ));
        assert_eq!(parse_request(&req(&many)), Err(Error::TooManyHeaders));
        many.pop();
        assert!(parse_request(&req(&many)).unwrap().is_some());

        let pad = format!("X-Pad: {}", "a".repeat(MAX_LEN));
        let mut long = GOOD.to_vec();
        long.insert(1, &pad);
        assert_eq!(parse_request(&req(&long)), Err(Error::TooLarge));
        // A head that never ends is refused once 4 KiB have arrived.
        let endless = [
            b"GET /rawayan/v1 HTTP/1.1\r\nX: ".as_slice(),
            &[b'a'; MAX_LEN],
        ]
        .concat();
        assert_eq!(parse_request(&endless[..MAX_LEN - 1]), Ok(None));
        assert_eq!(parse_request(&endless), Err(Error::TooLarge));
    }

    #[test]
    fn response_refusals() {
        let (_, key) = request("r", &NONCE).unwrap();
        assert_eq!(parse_response(BAD_REQUEST, &key), Err(Error::Status(400)));
        let good = String::from_utf8(response(&accept(&key))).unwrap();
        let other = good.replace("rawayan-relay-1", "rawayan-relay-2");
        assert_eq!(parse_response(other.as_bytes(), &key), Err(Error::Protocol));
        let h2c = good.replace("Upgrade: websocket", "Upgrade: h2c");
        assert_eq!(parse_response(h2c.as_bytes(), &key), Err(Error::Upgrade));
        let no_conn = good.replace("Connection: Upgrade\r\n", "");
        assert_eq!(
            parse_response(no_conn.as_bytes(), &key),
            Err(Error::Connection)
        );
        assert_eq!(request("bad host", &NONCE), Err(Error::Host));
        assert_eq!(request("a\r\nX: y", &NONCE), Err(Error::Host));
    }
}
