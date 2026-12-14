FROM rust:1.88-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web
RUN cargo build --release --locked --bins

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates coreutils snmp && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/server /app/target/release/agent /usr/local/bin/
USER 10001:10001
EXPOSE 8080
CMD ["server"]
