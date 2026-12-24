# syntax=docker/dockerfile:1

# --- CSS stage: build static/styles.css with the Tailwind v4 standalone CLI.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS css
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
WORKDIR /src
ARG TAILWIND_VERSION=v4.1.16
# Release assets are mutable; pin the binary by digest (bump together with the
# version, from the release's sha256sums.txt).
ARG TAILWIND_SHA256=09e6876a63ceb09ccd7e5867e3dbb2b2dc65c3a2f2e2fe210d68ea3bc0432050
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL -o /usr/local/bin/tailwindcss \
        "https://github.com/tailwindlabs/tailwindcss/releases/download/${TAILWIND_VERSION}/tailwindcss-linux-x64" \
    && echo "${TAILWIND_SHA256}  /usr/local/bin/tailwindcss" | sha256sum -c - \
    && chmod +x /usr/local/bin/tailwindcss
COPY assets ./assets
COPY templates ./templates
RUN tailwindcss -i assets/input.css -o /styles.css --minify

# --- Rust build stage.
# Debian (glibc), not alpine/musl: pq-sys links dynamically against libpq and
# libsqlite3-sys compiles bundled C, both of which are painful to static-link
# under musl. reqwest/lettre use rustls, so no OpenSSL is needed.
FROM rust:1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpq-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY forseti-common ./forseti-common
COPY forseti-config ./forseti-config
COPY templates ./templates
COPY migrations ./migrations
# i18n-embed loads locales/ at compile time.
COPY locales ./locales
# src/legal.rs include_str!s assets/legal/*.md at compile time.
COPY assets ./assets
# `include_dir!` captures static/ at compile time, so the freshly built CSS
# must be in place before `cargo build`.
COPY static ./static
COPY --from=css /styles.css ./static/styles.css
# `forseti-unix/proto` is a path dependency (the Linux client's wire types).
COPY forseti-unix/proto ./forseti-unix/proto
# The manifest names an example, so cargo needs the file to parse it.
COPY examples ./examples
# One identity and one OAuth backend; `identity-native,oauth-native` is the standalone image.
ARG FEATURES=identity-ory,oauth-ory
RUN cargo build --release --locked -p forseti -p forseti-config \
    --no-default-features --features "${FEATURES}"

# --- Runtime image.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpq5 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 forseti \
    && install -d -o forseti -g forseti /app/data
WORKDIR /app
COPY --from=build /src/target/release/forseti /usr/local/bin/forseti
COPY --from=build /src/target/release/forseti-config /usr/local/bin/forseti-config
USER forseti
# Forseti reads ./config.toml (override with FORSETI_CONFIG_PATH); static
# assets are compiled into the binary.
EXPOSE 3000
ENTRYPOINT ["forseti"]
