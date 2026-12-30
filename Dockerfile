# --- build stage ---
FROM rust:1-slim AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

# --- runtime stage ---
# LOW-14: no embedded config.yaml (it holds the secrets) —
# the config is mounted at runtime via ON_INTERNET_CONFIG.
# openssh-client: the VPS provider shells out to `ssh`.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates openssh-client \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/on-internet /usr/local/bin/on-internet
ENV ON_INTERNET_CONFIG=/etc/on-internet/config.yaml
EXPOSE 8080
ENTRYPOINT ["on-internet"]
