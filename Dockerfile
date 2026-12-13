# syntax=docker/dockerfile:1

# Multi-stage Rust v2 build: single binary (gotatun + smoltcp + arti-client)
# into a minimal distroless image. No /dev/net/tun, NET_ADMIN, tor sidecar, or root.

ARG RUST_VERSION=1

FROM rust:${RUST_VERSION}-bookworm AS build
WORKDIR /src

# Build dependencies first for layer caching (omit rust-toolchain.toml so Docker
# uses the preinstalled toolchain without downloading a second one).
COPY Cargo.toml Cargo.lock ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    mkdir -p src && echo "fn main() {}" > src/main.rs && touch src/lib.rs && \
    cargo build --release --locked && rm -rf src

COPY src ./src

ARG VERSION=dev
ENV GLOBAL_EGRESS_VERSION=${VERSION}

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    touch src/main.rs src/lib.rs && \
    cargo build --release --locked && \
    install -D -m 0755 target/release/global-egress /out/global-egress

# Empty state tree owned by distroless nonroot (uid 65532) so a named volume
# seeded from the image is writable on first start (inventory, relay cache, arti Tor state).
RUN mkdir -p /out/state && chown -R 65532:65532 /out/state

FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="global-egress" \
	org.opencontainers.image.description="Single-binary Rust rotating egress proxy (gotatun + smoltcp + arti-client)" \
	org.opencontainers.image.source="https://github.com/minpeter/global-egress" \
	org.opencontainers.image.licenses="MIT"

# Seed before USER so ownership sticks for anonymous/named volume first mounts.
COPY --from=build --chown=nonroot:nonroot /out/state /var/lib/global-egress
COPY --from=build --chown=nonroot:nonroot /out/global-egress /usr/local/bin/global-egress

USER nonroot:nonroot

EXPOSE 1080 3128 8080

# The image has no shell, curl, or wget, so the binary probes itself. Exec form
# only: there is no /bin/sh to parse a string. Override the command in compose
# when the control API requires a bearer token (-token-file).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
	CMD ["/usr/local/bin/global-egress", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/global-egress"]
CMD ["serve", "-config", "/etc/global-egress/config.toml"]
