# syntax=docker/dockerfile:1.7
# Ultra-lean pure-Rust multi-stage distroless image for QuantVibe Trade Gateway.
# Zero shell, zero apt, zero Python/Node — strictly the compiled Rust binary + TLS CA certs.

FROM --platform=$BUILDPLATFORM rust:1-bookworm AS builder
ARG BUILDARCH
ARG TARGETARCH

RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config ca-certificates gcc libc6-dev \
       $( [ "${TARGETARCH}" = "arm64" ] && [ "${BUILDARCH}" != "arm64" ] && echo "gcc-aarch64-linux-gnu libc6-dev-arm64-cross" || true ) \
       $( [ "${TARGETARCH}" = "amd64" ] && [ "${BUILDARCH}" != "amd64" ] && echo "gcc-x86-64-linux-gnu libc6-dev-amd64-cross" || true ) \
    && rm -rf /var/lib/apt/lists/* \
    && if [ "${TARGETARCH}" = "arm64" ] && [ "${BUILDARCH}" != "arm64" ]; then rustup target add aarch64-unknown-linux-gnu; fi \
    && if [ "${TARGETARCH}" = "amd64" ] && [ "${BUILDARCH}" != "amd64" ]; then rustup target add x86_64-unknown-linux-gnu; fi

WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY proto ./proto
COPY crates ./crates
COPY deploy ./deploy

ENV CARGO_BUILD_JOBS=12
RUN --mount=type=cache,id=cargo-reg-qgw-${TARGETARCH},target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-target-qgw-${TARGETARCH},target=/src/target \
    set -eu; \
    if [ "${TARGETARCH}" = "arm64" ] && [ "${BUILDARCH}" != "arm64" ]; then \
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc; \
      export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc; \
      cargo build --release --locked --target aarch64-unknown-linux-gnu -p gateway-server --bin quantvibe-trade-gateway; \
      BIN="/src/target/aarch64-unknown-linux-gnu/release/quantvibe-trade-gateway"; \
    elif [ "${TARGETARCH}" = "amd64" ] && [ "${BUILDARCH}" != "amd64" ]; then \
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc; \
      export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc; \
      cargo build --release --locked --target x86_64-unknown-linux-gnu -p gateway-server --bin quantvibe-trade-gateway; \
      BIN="/src/target/x86_64-unknown-linux-gnu/release/quantvibe-trade-gateway"; \
    else \
      cargo build --release --locked -p gateway-server --bin quantvibe-trade-gateway; \
      BIN="/src/target/release/quantvibe-trade-gateway"; \
    fi; \
    install -Dm0755 "${BIN}" /out/usr/local/bin/quantvibe-trade-gateway \
    && mkdir -p /out/var/lib/quantvibe-gateway/vault /out/etc \
    && chmod 0700 /out/var/lib/quantvibe-gateway/vault \
    && printf 'root:x:0:0:root:/root:/sbin/nologin\ngateway:x:1000:1000:gateway:/var/lib/quantvibe-gateway:/sbin/nologin\nnonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin\n' > /out/etc/passwd \
    && printf 'root:x:0:\ngateway:x:1000:\nnonroot:x:65532:\n' > /out/etc/group \
    && chown -R 1000:1000 /out/var/lib/quantvibe-gateway

FROM gcr.io/distroless/cc-debian12:nonroot

ENV MALLOC_ARENA_MAX=2 \
    HOME=/var/lib/quantvibe-gateway \
    QUANT_GATEWAY_BIND=127.0.0.1:8787 \
    QUANT_GATEWAY_ENVIRONMENT=paper \
    QUANT_GATEWAY_DEFAULT_PLUGIN=papersim \
    QUANT_GATEWAY_VAULT_DIR=/var/lib/quantvibe-gateway/vault \
    QUANT_ALLOW_LIVE_EXECUTION=0 \
    QUANT_CONFIRM_LIVE_EXECUTION=false

WORKDIR /var/lib/quantvibe-gateway

COPY --from=builder /out/etc/passwd /etc/passwd
COPY --from=builder /out/etc/group /etc/group
COPY --from=builder /out/usr/local/bin/quantvibe-trade-gateway /usr/local/bin/quantvibe-trade-gateway
COPY --from=builder --chown=1000:1000 /out/var/lib/quantvibe-gateway /var/lib/quantvibe-gateway

USER 1000:1000
EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/quantvibe-trade-gateway"]
CMD ["serve"]
