# --- build stage ---
FROM rust:1-slim AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

# --- runtime stage ---
# LOW-14 : pas de config.yaml embarquée (elle contient les secrets) —
# la config est montée au runtime via ON_INTERNET_CONFIG.
# openssh-client : le provider VPS shell out vers `ssh`.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates openssh-client \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/on-internet /usr/local/bin/on-internet
ENV ON_INTERNET_CONFIG=/etc/on-internet/config.yaml
EXPOSE 8080
ENTRYPOINT ["on-internet"]
