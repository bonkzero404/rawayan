#!/usr/bin/env bash
# The checks to pass before a change lands (docs/SPEC.md §15). The CI workflow
# calls the same script; run it locally before committing protocol code.
#
#   scripts/ci.sh            everything below, fuzz targets 60 s each
#   FUZZ_SECONDS=0 ...       skip fuzzing (no nightly toolchain)
#   FUZZ_SECONDS=600 ...     longer fuzzing
set -euo pipefail

cd "$(dirname "$0")/.."
FUZZ_SECONDS="${FUZZ_SECONDS:-60}"

step() { printf '\n== %s\n' "$*"; }

step "format"
cargo fmt --all --check
(cd interop && cargo fmt --check)
(cd fuzz && cargo fmt --check)

step "clippy (warnings are errors)"
cargo clippy --all-targets -- -D warnings
# graviola is on by default; this is the RustCrypto-only build, which is also the fallback on a CPU graviola rejects.
cargo clippy --all-targets --no-default-features -- -D warnings
cargo clippy --all-targets --features rawayan/qlog,rawayan/tracing -- -D warnings
cargo clippy --all-targets --features rawayan-proto/graviola-aead -- -D warnings
(cd interop && cargo clippy --all-targets -- -D warnings)

step "tests"
# The graviola tests fail on a CPU that graviola cannot run, so a green run here means they compared the backends.
cargo test
cargo test --no-default-features
cargo test --features rawayan/qlog,rawayan/tracing
cargo test --features rawayan-proto/graviola-aead
(cd interop && cargo test)
(cd interop && cargo test --test kx_key_wipe --features rawayan-proto/graviola-aead)

step "graviola differential tests are built in"
# A default build must carry the graviola tests, or graviola was dropped from the default features.
listed=$(cargo test -p rawayan-proto --lib -- --list 2>/dev/null)
grep -qF tls::fast::tests:: <<<"$listed" || { echo "missing from the default test list: tls::fast::tests::" >&2; exit 1; }
listed=$(cargo test -p rawayan-proto --features graviola-aead --lib -- --list 2>/dev/null)
for name in tls::fast::tests:: crypto::tests::graviola_and_rustcrypto_agree; do
    grep -qF "$name" <<<"$listed" || { echo "missing from the graviola-aead test list: $name" >&2; exit 1; }
done

step "rustdoc (warnings are errors)"
cargo test --doc --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

step "coverage (rawayan-proto, at least 80% of lines)"
cargo llvm-cov -p rawayan-proto --summary-only --fail-under-lines 80

step "benchmarks build"
cargo bench --no-run
(cd interop && cargo bench --no-run)

step "supply chain"
cargo deny check
cargo audit

if [ "$FUZZ_SECONDS" -gt 0 ]; then
    step "fuzz smoke, ${FUZZ_SECONDS}s per target"
    for target in $(cd fuzz && cargo +nightly fuzz list); do
        (cd fuzz && cargo +nightly fuzz run "$target" -- -max_total_time="$FUZZ_SECONDS")
    done
fi

step "all checks passed"
