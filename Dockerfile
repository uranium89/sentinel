# syntax=docker/dockerfile:1
# Multi-stage build for sentinel-server.
#
# Base images are pinned by tag; pin to a digest
# (`debian:bookworm-slim@sha256:...`) for reproducible releases.
FROM rust:1.89-slim-bookworm AS builder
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
# Scanner runtimes for the `run_scanner` wrapper (binary allowlist: nuclei,
# zap-baseline.py). Versions are pinned; bump deliberately.
ARG NUCLEI_VERSION=v3.11.1
ARG ZAP_VERSION=2.17.1
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        unzip \
        default-jre-headless \
        xvfb \
        python3 \
        python3-pip \
        python-is-python3 \
    && rm -rf /var/lib/apt/lists/*
# Nuclei: pinned release binary.
RUN curl -fsSL -o /tmp/nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION#v}_linux_amd64.zip" \
    && unzip -o /tmp/nuclei.zip -d /usr/local/bin nuclei \
    && chmod +x /usr/local/bin/nuclei \
    && rm /tmp/nuclei.zip
# OWASP ZAP: pinned release plus the baseline-scan scripts it needs.
RUN mkdir -p /zap \
    && curl -fsSL \
      "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz" \
      | tar xz -C /zap --strip-components=1 \
    && for f in zap-x.sh zap-baseline.py zap_common.py; do \
         curl -fsSL -o "/zap/$f" \
           "https://raw.githubusercontent.com/zaproxy/zaproxy/v${ZAP_VERSION}/docker/$f"; \
       done \
    && chmod +x /zap/zap.sh /zap/zap-x.sh /zap/zap-baseline.py \
    && ln -s /zap/zap-baseline.py /usr/local/bin/zap-baseline.py \
    && pip3 install --break-system-packages --no-cache-dir zaproxy pyyaml
# Refresh ZAP add-ons so the baseline passive rules are current.
RUN /zap/zap.sh -cmd -silent -addonupdate \
    && cp /root/.ZAP/plugin/*.zap /zap/plugin/ 2>/dev/null || true
RUN mkdir -p /data /app/rules /zap/wrk \
    && groupadd -g 10001 sentinel \
    && useradd -u 10001 -g 10001 -d /data -s /usr/sbin/nologin sentinel \
    && chown -R 10001:10001 /data /zap/wrk
# A passwd entry is required: without one, Java resolves user.home to "?"
# and ZAP fails to create its home directory.
COPY --from=builder /build/mcp-server/target/release/sentinel-server /usr/local/bin/sentinel-server
COPY --from=builder /build/mcp-server/rules /app/rules
WORKDIR /data
ENV HOME=/data \
    SENTINEL_DATA_DIR=/data
EXPOSE 8787
# Non-root, fixed numeric UID/GID (no passwd entry needed).
USER 10001:10001
# Pre-install the Nuclei template set so runs are deterministic (baked for the
# runtime user; runs with a mounted /data volume re-download on first use).
RUN nuclei -update-templates -silent
ENTRYPOINT ["sentinel-server"]
# MCP over stdio by default; for HTTP override with:
#   --transport http --bind 0.0.0.0:8787 --allow-remote-listen
# and set SENTINEL_HTTP_TOKEN.
CMD ["--transport", "stdio"]
