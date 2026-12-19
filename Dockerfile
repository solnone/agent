# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS chef

WORKDIR /app

# Build dependencies required by vendored protobuf/crypto crates and cargo-chef.
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/* \
    && cargo install cargo-chef --locked

FROM chef AS planner

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder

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

CMD ["/usr/local/bin/refund-api"]
