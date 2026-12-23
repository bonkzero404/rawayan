# rawayan endpoint for the quic-interop-runner. Build from the repository root:
#   docker build -f interop/runner/Dockerfile -t rawayan-interop .
# The build stage uses the endpoint image itself, so the binary links against its glibc.
FROM martenseemann/quic-network-simulator-endpoint:latest AS build
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates gcc libc6-dev \
    && curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
WORKDIR /src
COPY . .
RUN /root/.cargo/bin/cargo build --release -p rawayan --example hq-interop --features qlog

FROM martenseemann/quic-network-simulator-endpoint:latest
RUN apt-get update && apt-get install -y --no-install-recommends iptables
COPY --from=build /src/target/release/examples/hq-interop /hq-interop
COPY interop/runner/run_endpoint.sh /run_endpoint.sh
RUN chmod +x /run_endpoint.sh
ENTRYPOINT ["/run_endpoint.sh"]
