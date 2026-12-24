# syntax=docker/dockerfile:1

ARG CARGO_CHEF_VERSION=0.1.79
ARG RUST_VERSION=1.100.1

FROM lukemathwalker/cargo-chef:${CARGO_CHEF_VERSION}-rust-${RUST_VERSION}-bookworm AS chef

WORKDIR /app

FROM chef AS planner

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder

# Build dependencies required by vendored protobuf/crypto crates.
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY --from=planner /app/recipe.json recipe.json

# Pre-compile and cache workspace dependencies independently from application source.
RUN cargo chef cook --release --locked --recipe-path recipe.json --bin api --bin worker

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin api --bin worker

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --uid 10001 appuser \
    && mkdir -p /var/lib/refund-agent/attachments \
    && chown -R appuser:appuser /var/lib/refund-agent

COPY --from=builder /app/target/release/api /usr/local/bin/refund-api
COPY --from=builder /app/target/release/worker /usr/local/bin/refund-worker

WORKDIR /var/lib/refund-agent
USER appuser
EXPOSE 3000

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:3000/healthz"]

CMD ["/usr/local/bin/refund-api"]
