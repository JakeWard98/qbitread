# ── Stage 1: build a static binary ────────────────────────────────────────
# Built natively for the platform it runs on: rustc under QEMU emulation takes
# far too long, and the release workflow has a runner for each platform. The
# image already has the C compiler that SQLite and aws-lc need, so nothing
# is installed here.
FROM rust:1-alpine AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY .cargo/ .cargo/
COPY src/ src/
COPY templates/ templates/
COPY static/ static/
# musl and SQLite are linked in, so nothing is loaded from the image at run
# time. ldd fails on a static binary; if it does not, stop the build.
RUN cargo build --release --locked \
    && ! ldd target/release/qbitread 2>/dev/null | grep "=>" \
    && install -D target/release/qbitread /out/qbitread \
    && install -d -m 0700 /out/data

# ── Stage 2: runtime ──────────────────────────────────────────────────────
# Nothing but the binary, the CA certificates (for an https:// QBIT_HOST) and
# an empty data directory. No shell, package manager or system libraries, so
# there are no OS packages to patch and no setuid programs.
FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/qbitread /qbitread
# 999 is the uid and gid the Python image used, so existing volumes keep
# working. 0700: the volume holds bcrypt hashes and the JWT signing key.
COPY --from=builder --chown=999:999 /out/data /app/data
USER 999:999
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=10s CMD ["/qbitread", "healthcheck"]
ENTRYPOINT ["/qbitread"]
