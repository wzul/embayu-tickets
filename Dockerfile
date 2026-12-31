FROM rust:1.90-slim-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src && echo 'fn main(){}' > src/main.rs && cargo build --release
COPY src ./src
COPY templates ./templates
COPY static ./static
RUN touch src/main.rs && cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /nonexistent --shell /usr/sbin/nologin ticket
COPY --from=builder /app/target/release/embayu-ticket /usr/local/bin/embayu-ticket
ENV BIND_ADDR=0.0.0.0:8080 SMTP_BIND=0.0.0.0:2525
EXPOSE 8080 2525
USER ticket
CMD ["/usr/local/bin/embayu-ticket"]
