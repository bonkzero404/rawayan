//! Randomness, behind a trait so tests and simulations repeat.

/// Source of randomness, injected so the core stays deterministic under test.
pub trait Random: Send {
    /// Fills `buf` with random bytes.
    fn fill(&mut self, buf: &mut [u8]);

    /// A random `u64`, taken from [`Random::fill`] unless overridden.
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill(&mut b);
        u64::from_le_bytes(b)
    }
}

/// Operating system CSPRNG.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRandom;

impl Random for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) {
        // An OS RNG failure leaves no safe way to pick CIDs or tokens.
        assert!(
            getrandom::fill(buf).is_ok(),
            "OS random number generator failed"
        );
    }
}

/// Deterministic xorshift generator for tests and simulations. Not secure.
#[derive(Debug, Clone)]
pub struct TestRandom(u64);

impl TestRandom {
    /// Seeds the generator. The low bit is forced on, since xorshift sticks at zero.
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
}

impl Random for TestRandom {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = self.0 as u8;
        }
    }
}

/// ChaCha20 keystream as a CSPRNG. Each connection gets one seeded from the
/// endpoint's generator, so a connection never touches the OS RNG directly.
pub struct ChaChaRandom(chacha20::ChaCha20);

impl ChaChaRandom {
    /// Keys the keystream with `seed`. The nonce is fixed, so a reused seed repeats the output.
    pub fn new(seed: [u8; 32]) -> Self {
        use chacha20::cipher::KeyIvInit;
        Self(chacha20::ChaCha20::new(&seed.into(), &[0u8; 12].into()))
    }
}

impl Random for ChaChaRandom {
    fn fill(&mut self, buf: &mut [u8]) {
        use chacha20::cipher::StreamCipher;
        buf.fill(0);
        self.0.apply_keystream(buf);
    }
}
