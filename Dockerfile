# syntax=docker/dockerfile:1
# Multi-stage build for sentinel-server.
#
# Base images are pinned by tag; pin to a digest
# (`debian:bookworm-slim@sha256:...`) for reproducible releases.
FROM rust:1.88-slim-bookworm AS builder
WORKDIR /build
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        perl \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*
COPY mcp-server ./mcp-server
RUN cargo build --release --locked --manifest-path mcp-server/Cargo.toml -p sentinel-server

FROM debian:bookworm-slim AS runtime
RUN mkdir -p /data /app/rules \
    && chown -R 10001:10001 /data
COPY --from=builder /build/mcp-server/target/release/sentinel-server /usr/local/bin/sentinel-server
COPY --from=builder /build/mcp-server/rules /app/rules
WORKDIR /app
ENV HOME=/data \
    SENTINEL_DATA_DIR=/data
EXPOSE 8787
# Non-root, fixed numeric UID/GID (no passwd entry needed).
USER 10001:10001
ENTRYPOINT ["sentinel-server"]
# MCP over stdio by default; for HTTP override with:
#   --transport http --bind 0.0.0.0:8787 --allow-remote-listen
# and set SENTINEL_HTTP_TOKEN.
CMD ["--transport", "stdio"]
