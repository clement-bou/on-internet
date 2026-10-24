# --- build stage ---
FROM rust:1-slim AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

# --- runtime stage ---
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/deployman /usr/local/bin/deployman
COPY config.yaml /etc/deployman/config.yaml
ENV DEPLOYMAN_CONFIG=/etc/deployman/config.yaml
EXPOSE 8080
ENTRYPOINT ["deployman"]
