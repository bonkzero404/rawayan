#!/usr/bin/env bash
# The workspace rust-version holds for the default build (graviola included) and for the RustCrypto-only build.
# 1.89 is graviola's own floor, so SPEC §16 names it and this script checks it.
set -euo pipefail

cd "$(dirname "$0")/.."
msrv=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)
rustup toolchain install "$msrv" --profile minimal

cargo "+$msrv" check --workspace --locked
cargo "+$msrv" check --workspace --locked --no-default-features
cargo "+$msrv" check -p rawayan-proto --features graviola-aead --locked
