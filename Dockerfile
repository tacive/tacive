# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# Optional Cargo feature overrides, e.g.:
#   --build-arg CARGO_FLAGS="--no-default-features --features postgres"
ARG CARGO_FLAGS=""

RUN cargo build --release --locked -p tacive --bin tacive ${CARGO_FLAGS}

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libssl3 \
    curl \
  && rm -rf /var/lib/apt/lists/* \
  && useradd --system --uid 10001 --create-home --home-dir /var/lib/tacive tacive \
  && mkdir -p /etc/tacive /var/lib/tacive \
  && chown -R tacive:tacive /etc/tacive /var/lib/tacive

COPY --from=builder /app/target/release/tacive /usr/local/bin/tacive
COPY --from=builder /app/crates/tacive-core/connectors /etc/tacive/connectors
COPY tacive.example.toml /etc/tacive/tacive.example.toml

USER tacive
WORKDIR /var/lib/tacive
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["tacive"]
CMD ["serve", "--config", "/etc/tacive/tacive.toml", "--listen", "0.0.0.0:8080"]
