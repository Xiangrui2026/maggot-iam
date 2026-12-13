FROM rust:1.98-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY migrations migrations
RUN cargo build --release --locked && strip target/release/maggot-idp

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/maggot-idp /usr/local/bin/maggot-idp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/maggot-idp"]
CMD ["serve"]
