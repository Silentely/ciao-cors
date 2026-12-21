# syntax=docker/dockerfile:1.7
ARG RUST_VERSION=1.99.0

FROM rust:${RUST_VERSION}-slim-bookworm AS builder
WORKDIR /build

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake \
    && rm -rf /var/lib/apt/lists/*

# 先缓存仅依赖层：使用空壳源码编译全部依赖。
COPY Cargo.toml Cargo.lock build.rs ./
RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && printf '\n' > src/lib.rs \
    && cargo build --release --locked --bin ciao-cors \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked --bin ciao-cors

FROM debian:bookworm-slim AS runtime

ARG VERSION=3.0.0
ARG GIT_SHA=unknown
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="ciao-cors" \
      org.opencontainers.image.description="High performance native Rust CORS proxy server with advanced security, streaming and bounded LRU cache" \
      org.opencontainers.image.source="https://github.com/Silentely/ciao-cors" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="LicenseRef-Anti-Capitalist-Software-License"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 ciao-cors \
    && useradd --system --uid 10001 --gid ciao-cors --home-dir /nonexistent --shell /usr/sbin/nologin ciao-cors

WORKDIR /app

COPY --from=builder --chown=10001:10001 /build/target/release/ciao-cors /usr/local/bin/ciao-cors
COPY --chown=10001:10001 LICENSE /licenses/LICENSE

ENV PORT=3000 \
    HOST=0.0.0.0

USER 10001:10001

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/ciao-cors", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/ciao-cors"]
