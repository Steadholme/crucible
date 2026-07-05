# syntax=docker/dockerfile:1
#
# Multi-stage build for Crucible (static upload threat analysis).
#   - builder: rust:1.96-slim (Debian trixie).
#   - runtime: debian:trixie-slim (matching glibc), non-root, ca-certificates.
#
# Like the rest of the estate, Crucible links NO OpenSSL: sqlx uses `rustls` (ring) and the audit
# emitter talks PLAINTEXT HTTP to the in-network Watchtower over a raw TCP socket, so the binary
# depends only on glibc — no libssl in either stage. Crucible performs STATIC analysis ONLY; it never
# executes a sample, so the runtime image ships NO interpreters, unpackers, or sandbox tooling. The
# container HEALTHCHECK uses the built-in `crucible healthcheck` subcommand, so no curl is needed.

FROM rust:1.96-slim AS builder
WORKDIR /build

# Cache the dependency graph first: build a throwaway lib/bin against the real manifest so
# `cargo build` only recompiles our crate when src/ changes, not the whole tree.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN mkdir -p src \
    && echo 'fn main() {}' > src/main.rs \
    && echo '' > src/lib.rs \
    && cargo build --release --bin crucible \
    && rm -rf src

# Now build the real binary. static/ + templates/ are include_str!'d into the binary, so they must
# be present at compile time.
COPY src ./src
COPY static ./static
COPY templates ./templates
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --bin crucible \
    && strip target/release/crucible

FROM debian:trixie-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Non-root runtime user (no shell, no home writes needed). The content-addressed quarantine volume
# (`crucible_data`) is mounted at /data and must be writable by this uid, so we create + chown it
# BEFORE dropping privileges.
RUN useradd --system --uid 10001 --user-group --no-create-home crucible \
    && mkdir -p /data && chown 10001:10001 /data
COPY --from=builder /build/target/release/crucible /usr/local/bin/crucible

USER crucible
# Default in-container bind + quarantine root; overridable at runtime.
ENV BIND_ADDR=0.0.0.0:9320 \
    CRUCIBLE_DATA_DIR=/data
EXPOSE 9320
VOLUME ["/data"]

# Dependency-free liveness probe -> GET /healthz on the loopback, exit 0/1.
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
    CMD ["crucible", "healthcheck"]

ENTRYPOINT ["crucible"]
