#!/usr/bin/env bash
# Builds the perf tool images, pulls the interop images and writes a test certificate.
# Safe to run again: an image that exists is kept, except a rawayan image from a dirty tree.
#
#   bench/setup.sh            every peer
#   bench/setup.sh quinn ...  only these
set -euo pipefail
. "$(dirname "$0")/common.sh"

build() { # target image build-arg...
    local target=$1 image=$2
    shift 2
    if docker image inspect "$image" >/dev/null 2>&1 && [[ "$image" != *-dirty ]]; then
        say "$image exists"
        return
    fi
    say "building $image"
    docker build -q -f "$REPO/bench/peers.Dockerfile" --target "$target" -t "$image" "$@" "$REPO" >/dev/null
}

pull() { # image@digest
    docker image inspect "$1" >/dev/null 2>&1 || docker pull -q "$1" >/dev/null
    say "$1 present"
}

mkdir -p "$BENCH_HOME/certs" "$BENCH_HOME/www" "$BENCH_HOME/results"
# A SEC1 ("EC PRIVATE KEY") key, as quic-interop-runner makes: ngtcp2's wolfSSL build fails the
# handshake with a PKCS#8 one.
if ! grep -q "BEGIN EC PRIVATE KEY" "$BENCH_HOME/certs/priv.key" 2>/dev/null; then
    openssl ecparam -name prime256v1 -genkey -noout -out "$BENCH_HOME/certs/priv.key"
    openssl req -x509 -sha256 -key "$BENCH_HOME/certs/priv.key" -days 3650 -subj /CN=localhost \
        -addext subjectAltName=DNS:localhost -out "$BENCH_HOME/certs/cert.pem" 2>/dev/null
fi

peers=("$@")
[ ${#peers[@]} -gt 0 ] || peers=(rawayan quinn msquic quicgo quiche ngtcp2 netem)
for p in "${peers[@]}"; do
    case $p in
        rawayan) build rawayan "$RAWAYAN_IMAGE" --build-arg "RAWAYAN_FEATURES=$RAWAYAN_FEATURES" ;;
        quinn) build quinn "$QUINN_IMAGE" --build-arg "QUINN_COMMIT=$QUINN_COMMIT" ;;
        msquic) build msquic "$MSQUIC_IMAGE" --build-arg "MSQUIC_COMMIT=$MSQUIC_COMMIT" ;;
        quicgo) build quicgo "$QUICGO_IMAGE" --build-arg "QUICGO_PERF_COMMIT=$QUICGO_PERF_COMMIT" ;;
        quiche) pull "$QUICHE_IMAGE" ;;
        ngtcp2) pull "$NGTCP2_IMAGE" ;;
        netem) build netem "$NETEM_IMAGE" ;;
        *) die "unknown peer $p" ;;
    esac
done
say "ready; run bench/run.sh"
