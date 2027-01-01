ARG RUST_VERSION=1.101.0
FROM rust:${RUST_VERSION}-trixie AS builder

WORKDIR /usr/src/app

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# Contract tests read this file during `cargo test`.
COPY docs ./docs

RUN cargo test --workspace --all-features --locked \
    && cargo build --release --locked --bin age-inbox-server

FROM debian:trixie-slim

WORKDIR /app

RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/src/app/target/release/age-inbox-server /usr/local/bin/age-inbox-server

RUN mkdir -p /app/vaults

EXPOSE 3000

CMD ["age-inbox-server", "--vaults-dir", "/app/vaults"]
