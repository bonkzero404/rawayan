# Sourced by the bench scripts. Everything they write goes under BENCH_HOME.
# ~/rawayan-bench is reserved for a repository checkout, so peers live beside it.
BENCH_HOME="${BENCH_HOME:-$HOME/rawayan-perf}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

die() { printf 'bench: %s\n' "$*" >&2; exit 1; }
say() { printf '== %s\n' "$*" >&2; }

case "$BENCH_HOME" in
    *..*) die "BENCH_HOME must not contain '..': $BENCH_HOME" ;;
    "$HOME"/rawayan-bench | "$HOME"/rawayan-bench/*) die "BENCH_HOME must not be the repo checkout ~/rawayan-bench" ;;
    "$HOME"/rawayan-*) ;;
    *) die "BENCH_HOME must be under $HOME/rawayan-*: $BENCH_HOME" ;;
esac

# shellcheck source=bench/peers.env
. "$REPO/bench/peers.env"
RAWAYAN_COMMIT="$(git -C "$REPO" rev-parse --short=12 HEAD)"
if [ -n "$(git -C "$REPO" status --porcelain)" ]; then
    RAWAYAN_COMMIT="$RAWAYAN_COMMIT-dirty"
fi
# RAWAYAN_FEATURES builds the rawayan image with those cargo features (graviola is on by default; "graviola-aead" adds
# packet protection; "rustcrypto" builds with --no-default-features).
RAWAYAN_FEATURES="${RAWAYAN_FEATURES:-}"
[ -z "$RAWAYAN_FEATURES" ] || RAWAYAN_COMMIT="$RAWAYAN_COMMIT-${RAWAYAN_FEATURES//[^A-Za-z0-9]/_}"
RAWAYAN_IMAGE="rawayan-bench-rawayan:$RAWAYAN_COMMIT"
QUINN_IMAGE="rawayan-bench-quinn:${QUINN_COMMIT:0:12}"
MSQUIC_IMAGE="rawayan-bench-msquic:${MSQUIC_COMMIT:0:12}"
QUICGO_IMAGE="rawayan-bench-quicgo:${QUICGO_PERF_COMMIT:0:12}"
NETEM_IMAGE="rawayan-bench-netem:1"
