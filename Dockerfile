FROM lukemathwalker/cargo-chef:latest-rust-1.95 AS chef
WORKDIR /app

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools postgresql && rm -rf /var/lib/apt/lists/*
RUN case "${TARGETARCH:-amd64}" in \
      arm64) echo "aarch64-unknown-linux-musl" > /tmp/rust-target ;; \
      *)     echo "x86_64-unknown-linux-musl"  > /tmp/rust-target ;; \
    esac \
    && rustup target add "$(cat /tmp/rust-target)"
RUN cargo install sqlx-cli --version 0.9.1 --no-default-features --features postgres,rustls --locked
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static"
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static"

# Cache dependency builds via cargo-chef. This layer only invalidates when
# Cargo.toml / Cargo.lock change, so application code edits stay fast.
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --package homebody-server --bin homebody-server --target "$(cat /tmp/rust-target)" --recipe-path recipe.json

COPY . .
# Baked in by `option_env!("GIT_HASH")` and shown on /admin/monitoring.
# `.git` isn't in the build context, so pass it in:
#   docker build --build-arg GIT_HASH=$(git rev-parse --short HEAD) .
ARG GIT_HASH=""
ENV GIT_HASH=${GIT_HASH}
ARG APP_VERSION=""
ENV APP_VERSION=${APP_VERSION}
# Spin up an ephemeral Postgres instance for SQLx compile-time query checks,
# then tear it down so nothing stays in the builder layer.
RUN set -eu; \
    PG_BIN="$(dirname "$(find /usr/lib/postgresql -name initdb -print -quit)")"; \
    PGDATA="$(mktemp -d /tmp/pgdata.XXXXXX)"; \
    chown postgres:postgres "$PGDATA"; \
    su - postgres -c "$PG_BIN/initdb -D '$PGDATA' --auth=trust --username=postgres >/dev/null"; \
    su - postgres -c "$PG_BIN/pg_ctl -D '$PGDATA' -o '-k /tmp -c listen_addresses=127.0.0.1 -p 5432 -c fsync=off -c synchronous_commit=off -c full_page_writes=off' -w start >/dev/null"; \
    trap 'su - postgres -c "'"$PG_BIN"'/pg_ctl -D '"'$PGDATA'"' -m immediate stop >/dev/null 2>&1 || true"; rm -rf "'"$PGDATA"'"' EXIT; \
    export DATABASE_URL="postgres://postgres@127.0.0.1:5432/postgres"; \
    sqlx migrate run; \
    RUST_TARGET="$(cat /tmp/rust-target)"; \
    cargo build --release --package homebody-server --bin homebody-server --target "$RUST_TARGET"; \
    cp "/app/target/$RUST_TARGET/release/homebody-server" /app/homebody

FROM node:22-alpine AS assets-processor
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
RUN npm i -g terser@5.51.2 lightningcss-cli@1.33.0 --no-audit --no-fund
COPY public ./public
# Tailwind scans these for class names (see the @source lines in tailwind.css).
COPY templates ./templates
COPY src ./src
RUN npx tailwindcss -i ./public/styles/tailwind.css -o ./public/styles.css --minify
# Vendored `*.min.js` files are already minified; running terser over them
# again only risks breaking them.
RUN find public -name "*.js" ! -name "*.min.js" -exec sh -c 'terser "$1" --compress --mangle -o "$1"' _ {} \; && \
    find public -name "*.css" -exec sh -c 'lightningcss --minify --targets ">= 0.25%" -o "$1" "$1"' _ {} \;

FROM docker:27-cli AS docker-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    gh \
    git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
RUN useradd --system --uid 10001 --create-home --home-dir /home/app --shell /usr/sbin/nologin app \
    && mkdir -p /home/app/.docker /home/app/.config/gh \
    && chown -R app:app /home/app
ENV HOME=/home/app
ENV DOCKER_CONFIG=/home/app/.docker
ENV DOCKER_BUILDKIT=1
WORKDIR /app

# Templates are compiled into the binary by askama, so only the binary and
# the static files served under /assets ship.
COPY --from=builder /app/homebody ./app
COPY --from=assets-processor /app/public ./public

USER app
EXPOSE 8080
CMD ["./app"]
