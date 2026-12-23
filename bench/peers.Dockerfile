# One target per perf tool, each at the commit bench/peers.env pins. bench/setup.sh builds them
# with the repository root as context. Runtime stages are Ubuntu 24.04, like the benchmark host.

FROM ubuntu:24.04 AS rust
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl git gcc g++ make cmake perl pkg-config \
    && curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
ENV PATH=/root/.cargo/bin:$PATH

FROM rust AS rawayan-build
ARG RAWAYAN_FEATURES=
WORKDIR /src
COPY . .
# "rustcrypto" builds without the default graviola feature; any other value is a feature list.
RUN flags=; \
    if [ "$RAWAYAN_FEATURES" = rustcrypto ]; then flags=--no-default-features; \
    elif [ -n "$RAWAYAN_FEATURES" ]; then flags="--features $RAWAYAN_FEATURES"; fi; \
    cargo build --release -p rawayan --example perf $flags

FROM ubuntu:24.04 AS rawayan
COPY --from=rawayan-build /src/target/release/examples/perf /usr/local/bin/rawayan-perf
ENTRYPOINT ["/usr/local/bin/rawayan-perf"]

FROM rust AS quinn-build
ARG QUINN_COMMIT
WORKDIR /src
RUN git init -q && git fetch -q --depth 1 https://github.com/quinn-rs/quinn "$QUINN_COMMIT" \
    && git checkout -q FETCH_HEAD && cargo build --release -p perf

FROM ubuntu:24.04 AS quinn
COPY --from=quinn-build /src/target/release/quinn-perf /usr/local/bin/quinn-perf
ENTRYPOINT ["/usr/local/bin/quinn-perf"]

FROM ubuntu:24.04 AS msquic-build
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates git gcc g++ make cmake perl libnuma-dev
ARG MSQUIC_COMMIT
WORKDIR /src
RUN git init -q && git fetch -q --depth 1 https://github.com/microsoft/msquic "$MSQUIC_COMMIT" \
    && git checkout -q FETCH_HEAD && git submodule update -q --init --recursive --depth 1 \
    && cmake -B build -DCMAKE_BUILD_TYPE=Release -DQUIC_BUILD_PERF=ON -DQUIC_BUILD_TOOLS=OFF \
        -DQUIC_BUILD_TEST=OFF -DQUIC_ENABLE_LOGGING=OFF \
    && cmake --build build -j"$(nproc)"

FROM ubuntu:24.04 AS msquic
RUN apt-get update && apt-get install -y --no-install-recommends libnuma1 libatomic1 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=msquic-build /src/build/bin/Release/ /opt/msquic/
ENV LD_LIBRARY_PATH=/opt/msquic
ENTRYPOINT ["/opt/msquic/secnetperf"]

FROM golang:1.27 AS quicgo-build
ARG QUICGO_PERF_COMMIT
WORKDIR /src
RUN git init -q && git fetch -q --depth 1 https://github.com/quic-go/perf "$QUICGO_PERF_COMMIT" \
    && git checkout -q FETCH_HEAD && CGO_ENABLED=0 go build -o /quicgo-perf ./cmd

FROM ubuntu:24.04 AS quicgo
COPY --from=quicgo-build /quicgo-perf /usr/local/bin/quicgo-perf
ENTRYPOINT ["/usr/local/bin/quicgo-perf"]

# tc and ethtool for bench/netem.sh, which shapes a container's network from a sidecar in its namespace.
FROM ubuntu:24.04 AS netem
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 ethtool \
    && rm -rf /var/lib/apt/lists/*
