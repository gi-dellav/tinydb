# tinydb

A simple, reliable, agent-native database you can deploy anywhere.

## What it does

One data root (`$TINYDB_ROOT`, else `~/.tinydb`) holds SQLite databases, served
over a TLS wire protocol with pinned certificates and a SCRAM-style login
([WIRE.md](WIRE.md), [AUTH.md](AUTH.md)). Three binaries:

- `tinydb` — the server;
- `tinydb-cli` — SQL, users, databases, backups;
- `tinydb-mcp` — the same server as [MCP](https://modelcontextprotocol.io)
  tools, for assistants.

## Installing

Prebuilt `tinydb`, `tinydb-cli` and `tinydb-mcp` for Linux (x86_64), macOS
(arm64 and x86_64) and Windows (x86_64) are attached to each
[release](https://github.com/gi-dellav/tinydb/releases), next to a
`SHA256SUMS` file:

```sh
tar -xzf tinydb-cli-v1.0.1-x86_64-unknown-linux-gnu.tar.gz -C /usr/local/bin
sha256sum -c SHA256SUMS     # where the release is unpacked
```

From a checkout, `cargo build --release -p tinydb -p tinydb-cli` (add
`--features http` for `tinydb-mcp --http`), or `docker build -t tinydb .` —
the image runs both the server and the MCP server (`scripts/docker-entrypoint.sh`).

## Setting up the database

```sh
tinydb --bootstrap-admin admin:PASS      # first run: creates the certs, prints the fingerprint
tinydb-cli db create shop                # prompts once, then saves the password
tinydb-cli write --db shop --sql 'create table items (id integer primary key, name text)'
```

Accounts and backups:

```sh
tinydb-cli users list                        # Admin only
tinydb-cli users add bob --role Standard
tinydb-cli users passwd bob                  # Admin reset
tinydb-cli backup create --db shop
tinydb-cli backup restore --db shop --id ID
```

Locked out of the only Admin account? Start the server once with
`--reset-password admin:NEWPASS`.

The server reads an optional `<root>/config.toml`; CLI flags win over the file.
`tinydb --help` lists every key.

## Setting up the MCP server

`tinydb-mcp` logs in as a normal client and exposes schemas, SQL and the
Admin-only database and backup ops as tools.

stdio, one user — what Claude Desktop, Cursor and `mcp-inspector` launch:

```json
{
  "mcpServers": {
    "tinydb": {
      "command": "/usr/local/bin/tinydb-mcp",
      "env": { "TINYDB_USER": "alice", "TINYDB_PASS": "…" },
      "args": ["--server", "prod"]
    }
  }
}
```

`--server NAME` is a profile saved by `tinydb-cli server add`. Pinning a
certificate needs a fingerprint to compare against — `server add --fingerprint
sha256:…` or `--fetch-cert --fingerprint sha256:…`, taken from the `tls sha256`
line the server prints — because the first connection is exactly the one a
relay in the middle can answer. To keep the password out of the client config,
use a token instead:

```sh
umask 077
printf '{"tokens": {"%s": "prod"}}\n' "$(openssl rand -hex 32)" > ~/.tinydb/tokens.json
```

Tokens must be at least 32 characters; a shorter one is refused rather than
stored.

```json
{
  "mcpServers": {
    "tinydb": {
      "command": "/usr/local/bin/tinydb-mcp",
      "args": ["--auth", "token", "--token-file", "/home/me/.tinydb/tokens.json", "--token", "<same random string>"]
    }
  }
}
```

Several users — build with `cargo build -p tinydb-mcp --features http`, one
process serving every user at `POST /mcp`:

```sh
tinydb-mcp --http 127.0.0.1:8765 --public-url https://mcp.example.com \
           --auth token --token-file /etc/tinydb-mcp/tokens.json \
           --host db.internal:4777 --trust-cert /etc/tinydb-mcp/db.pem
```

The header is a credential, so terminate TLS in front and name the public host
with `--public-url`. Safety flags: `--read-only`, `--allow-admin`,
`--no-destructive`, `--no-backup`. Give the MCP server a dedicated Standard
account for real isolation. Flags and the full gate matrix:
[tinydb-mcp/README.md](tinydb-mcp/README.md).
