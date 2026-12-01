FROM rust:1.98-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY migrations migrations
COPY sql sql
COPY web web
RUN cargo build --locked --release

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/target/release/maggot-iam /usr/local/bin/maggot-iam
USER 65532:65532
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/maggot-iam"]
