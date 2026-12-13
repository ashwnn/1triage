# syntax=docker/dockerfile:1

# Build a statically linked Rust binary. The build context must be the
# repository root:
#   docker build -f deploy/Dockerfile -t 1triage:local .
FROM rust:1.85-bookworm AS builder

ARG TARGET_TRIPLE=x86_64-unknown-linux-musl
WORKDIR /build

RUN apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add "${TARGET_TRIPLE}"

# rusqlite's bundled SQLite and ring both compile small amounts of C. Debian's
# musl-tools package names the compiler musl-gcc rather than using the Rust
# target triple prefix.
ENV CC_x86_64_unknown_linux_musl=musl-gcc

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY packs ./packs

# Keep the image's pinned Rust toolchain; do not copy rust-toolchain.toml.
RUN cargo build --locked --release -p triage-cli --target "${TARGET_TRIPLE}" \
    && mkdir -p /out/data \
    && cp "target/${TARGET_TRIPLE}/release/1triage" /out/1triage \
    && strip /out/1triage

# BusyBox is included only as a tiny static health-check utility; the service
# entrypoint remains the 1triage binary.
FROM busybox:1.36-musl AS busybox

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="1triage" \
      org.opencontainers.image.description="First-pass triage of SIEM alerts with decision models" \
      org.opencontainers.image.licenses="PolyForm-Noncommercial-1.0.0"

COPY --from=busybox /bin/busybox /bin/busybox
COPY --from=builder /out/1triage /usr/local/bin/1triage
COPY --from=builder --chown=65532:65532 /out/data /var/lib/1triage
COPY LICENSE NOTICE /usr/share/licenses/1triage/

USER 65532:65532
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["/bin/busybox", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]

ENTRYPOINT ["/usr/local/bin/1triage"]
CMD ["serve", "--listen", "0.0.0.0:8080", "--database", "/var/lib/1triage/1triage.db", "--public-base-url", "http://127.0.0.1:8080"]
