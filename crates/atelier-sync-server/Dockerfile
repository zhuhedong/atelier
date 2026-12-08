FROM rust:1.89-slim-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p atelier-sync-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 10001 atelier
COPY --from=builder /src/target/release/atelier-sync-server /usr/local/bin/atelier-sync-server
USER atelier
ENV ATELIER_BIND_ADDR=0.0.0.0:8787
ENV ATELIER_DATA_DIR=/var/lib/atelier-sync
VOLUME ["/var/lib/atelier-sync"]
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/atelier-sync-server"]
