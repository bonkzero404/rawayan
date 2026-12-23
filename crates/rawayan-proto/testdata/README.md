# Test fixtures

RFC 9001 Appendix A vectors (`a*.hex`) and certificate chains for the TLS handshake tests.

- `test_ca.der` (ECDSA P-256) issues `test_leaf.der` for `localhost`. Its key is `test_leaf_key.pk8`, also stored as SEC1 in `test_leaf_key.sec1`.
- `rsa_ca.der` (RSA 2048) issues three `localhost` leaves: `ed25519_leaf.der` (PKCS#1 v1.5 SHA-256 signature), `p256_pss_leaf.der` (RSA-PSS SHA-256, same key as `test_leaf.der`) and `p384_leaf.der` (PKCS#1 v1.5 SHA-384). The leaf keys sit next to them as `*_leaf_key.pk8`.
- `rsa_ca_key.pk8` and `rsa_ca_key.pk1` hold the RSA CA key, used to check that RSA private keys are refused. `rsa1024_pub.der` is a PKCS#1 public key below the 2048-bit floor.

The certificates were made with the `openssl` 3 CLI (`req -x509`, `x509 -req` with `-sigopt rsa_padding_mode:pss` for the PSS leaf), valid for 100 years. The P-256 CA key was not kept, so a new `test_leaf.der` needs a new `test_ca.der` too.

Every private key here is committed on purpose for tests. Never trust `test_ca.der` or `rsa_ca.der` outside this repository.
