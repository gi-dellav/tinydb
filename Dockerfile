# syntax=docker/dockerfile:1

# ---- build ----------------------------------------------------------------
FROM rust:1-slim-trixie AS build

# rusqlite vendors SQLite and compiles it with `cc`, so a C toolchain is needed.
# `libdbus-sys` (pulled in by keyring's Secret Service backend) is found through
# pkg-config and needs the dbus-1 development headers.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential pkg-config libdbus-1-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .

# The workspace root is a virtual manifest, so there is no `cargo install
# --path .`; install each binary from its own package directory instead.
# tinydb-mcp needs the `http` feature for `--http`.
RUN cargo install --path tinydb --locked --root /out \
 && cargo install --path tinydb-mcp --locked --features http --root /out

# ---- runtime --------------------------------------------------------------
FROM debian:trixie-slim

# The binaries link libdbus dynamically for keyring (saved servers/tokens).
RUN apt-get update \
 && apt-get install -y --no-install-recommends libdbus-1-3 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 tinydb \
 && useradd --uid 10001 --gid tinydb --create-home --shell /usr/sbin/nologin tinydb \
 && install -d -o tinydb -g tinydb /data

COPY --from=build /out/bin/tinydb /out/bin/tinydb-mcp /usr/local/bin/
COPY --chmod=0755 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

ENV TINYDB_ROOT=/data \
    TINYDB_HOST=0.0.0.0 \
    TINYDB_PORT=4777 \
    TINYDB_MCP_ADDR=0.0.0.0:8765

USER tinydb
VOLUME ["/data"]

# 4777 is tinydb behind its own TLS (pin the fingerprint it prints at startup);
# 8765 is the MCP streamable-HTTP endpoint at /mcp, plain HTTP on purpose —
# terminate TLS in front of it and set TINYDB_MCP_PUBLIC_URL=https://HOST (the
# name clients type). The Authorization header is a credential, so no insecure
# default is baked in: without an https public URL tinydb-mcp refuses to start
# on a network address rather than answering on 0.0.0.0 under a localhost name.
EXPOSE 4777 8765

HEALTHCHECK --interval=30s --timeout=3s --start-period=20s \
    CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/"$TINYDB_PORT"' || exit 1

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
