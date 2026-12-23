# tinydb-mcp

A [Model Context Protocol](https://modelcontextprotocol.io) server for
[tinydb](../README.md), built on [`rmcp`](https://crates.io/crates/rmcp).

It speaks the normal tinydb wire protocol (TLS + pinned certificate) and exposes
the database as MCP tools, so an assistant can inspect schemas and run SQL.

## Tools

| Tool | Gate | What it does |
|---|---|---|
| `server_status` | — | target, account role, active gates, limits, session cache, connection health |
| `server_stats` | — | reads/writes/batches counters, averages, slow counts, read-pool hits |
| `list_databases` | — | databases your account can open (`#...` hidden for non-admins) |
| `list_tables` | — | tables and views in one database |
| `describe_table` | — | columns, indexes and foreign keys |
| `read_query` | — | `SELECT`/`WITH`/`EXPLAIN` with bound `params` |
| `write_query` | `--read-only` | one write statement in its own transaction |
| `write_batch` | `--read-only` | several statements, atomic |
| `create_database` | `--allow-admin` | create an empty database |
| `drop_database` | `--allow-admin` | delete a database (also needs `confirm: true`) |
| `list_backups` | `--allow-admin`, `--no-backup` | snapshots, newest first; omit `db` for all |
| `backup_database` | `--allow-admin`, `--no-backup` | snapshot a database now |
| `restore_database` | `--allow-admin`, `--no-backup`, `--no-destructive` | replace a database with a snapshot (`confirm: true`) |
| `delete_backup` | `--allow-admin`, `--no-backup`, `--no-destructive` | delete one snapshot (`confirm: true`) |

Every result carries a text table *and* `structuredContent`, so both chat clients
and structured agents can consume it.

A failed call is the same shape: `isError: true`, the message as text, and
`structuredContent: {"error": {"kind": …, "message": …}}`. `kind` lets an agent
decide what to do instead of matching the message:

| `kind` | Meaning | What fixes it |
|---|---|---|
| `gated` | a safety flag refused (`--read-only`, `--allow-admin`, `--no-backup`, `--no-destructive`) or a batch over `--max-batch` | the operator restarting the server, or a smaller batch |
| `confirm` | a destructive call without `confirm: true` | calling again with `confirm: true` |
| `credentials` | no usable credentials, or tinydb rejected them | a different account/token |
| `server` | tinydb answered with an error of its own (SQL error, `forbidden`, unknown database) | fixing the SQL or the account's role |
| `transport` | the call never reached tinydb (connect failed, timed out, bad frame) | retrying — the next call reconnects |
| `not_found` | an unknown table or view | `list_tables` |

Messages are passed through verbatim; the kind is extra information, never a
replacement for the wording.

## One user: stdio

This is what Claude Desktop, Cursor and `mcp-inspector` launch.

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

Resolve the target in the same order as `tinydb-cli`:

1. `--server NAME` — a server saved with `tinydb-cli server add NAME --host HOST:PORT`.
   The certificate pin and password live in the OS keyring (or a `0600`
   `~/.tinydb/client.toml`). **This server never writes the store**, so
   `tinydb-cli` stays its only writer.
2. `TINYDB_USER` / `TINYDB_PASS`, or `--user` / `--password` (both visible to
   `ps`) / `--password-file PATH`.
3. Certificate: saved pin → `--trust-cert PATH` → `--fetch-cert` **with**
   `--fingerprint sha256:…` (a fetch without one is refused: the first
   connection is the one a relay can win) → `$TINYDB_ROOT/certs/cert.pem` →
   `--insecure`.

Nothing is ever prompted for: stdin is the protocol and there is no TTY.

### Tokens instead of a password

A client config file holding `TINYDB_PASS` is the one weak spot of the setup
above, so `--auth token` replaces it: the client holds an opaque token, and the
password stays in the OS keyring (or the `0600` `client.toml`).

```sh
umask 077
printf '{"tokens": {"%s": "prod"}}\n' "$(openssl rand -hex 32)" > ~/.tinydb/tokens.json
```

```json
{
  "mcpServers": {
    "tinydb": {
      "command": "/usr/local/bin/tinydb-mcp",
      "args": [
        "--auth", "token",
        "--token-file", "/home/me/.tinydb/tokens.json",
        "--token", "<the same random string>"
      ]
    }
  }
}
```

A token names a whole saved server — host, port, pinned certificate, user and
password — so `--server`, `--user`, `--password`, `--host`, `--port`,
`--trust-cert` and `--insecure` are not needed and are refused rather than
layered on top: overriding part of the target would send that saved password
somewhere the token never named. `TINYDB_TOKEN` and `TINYDB_AUTH=token` work
too. The file must be `0600` (anything else is refused).

Revoke a client by deleting its line: the file is re-read whenever it changes
on disk, so a revoke takes effect on the next request rather than at the next
restart. A file that has been removed, stopped parsing or lost its `0600` mode
revokes *every* token until it is fixed — a token file that cannot be trusted
grants nothing.

## Several users: `--http`

A stdio server *is* one client, so per-user authentication needs the streamable
HTTP transport. One process then serves every user, and `--auth` picks what the
`Authorization` header carries:

| `--auth` | Header | Where the password lives |
|---|---|---|
| `password` (default) | `Bearer USER:PASSWORD` | on the wire, in the header |
| `token` | `Bearer <token>` | in the OS keyring, named by the token file |

Either way each request gets its own tinydb session, role and limits. Sessions
are cached per identity and reopened after a connection failure; the failed
operation is never retried (a write whose reply was lost may have committed).

```sh
cargo build -p tinydb-mcp --features http

# passwords per request, stateless
tinydb-mcp --http 127.0.0.1:8765 --host 127.0.0.1:4777 --trust-cert ~/.tinydb/certs/cert.pem

# tokens per request: unknown or missing ones are a 401 with WWW-Authenticate,
# not a tool result that merely says "no credentials"
tinydb-mcp --auth token --token-file ~/.tinydb/tokens.json \
           --http 127.0.0.1:8765 --host 127.0.0.1:4777 --trust-cert ~/.tinydb/certs/cert.pem
```

`POST http://127.0.0.1:8765/mcp`. The transport is stateless (no
`Mcp-Session-Id`), so it sits behind any load balancer or reverse proxy.

In token mode over HTTP the *target* is still per process: tokens pick the
identity, not the tinydb address, so `--host`/`--port`/`--trust-cert` (or
`--server`) still name the one server this process talks to.

The `http` feature pulls in `axum` + `http`; the default build has no HTTP
dependencies.

## Reaching it from the Internet

The `Authorization` header is a credential, so over the Internet **TLS goes in
front**: bind loopback and let nginx/caddy/your ingress terminate TLS. Then say
which name clients use:

```sh
tinydb-mcp --http 127.0.0.1:8765 --public-url https://mcp.example.com \
           --auth token --token-file /etc/tinydb-mcp/tokens.json \
           --host db.internal:4777 --trust-cert /etc/tinydb-mcp/db.pem
```

`--public-url` adds that one `Host` to the accepted ones (loopback stays
accepted, so a local health check still works) and makes its origin the only
accepted browser `Origin`, which is what stops DNS-rebinding against the
endpoint; the 401 challenge names it too. Without `--public-url` only loopback
`Host` headers are accepted, and binding a non-loopback address is refused
outright — exposure is opt-in, never accidental.

Request bodies are capped at 4 MiB. Credentials are never logged: `Identity`'s
`Debug`, the startup banner and `server_status` all redact them.

## Safety

`--read-only` and `--allow-admin` are guardrails. The security boundary is the
**tinydb account's role**:

- `#...` databases are Admin-only.
- `~...` databases are read-only for Standard accounts.
- everything else is read/write for everyone.

So for real isolation give the MCP server a dedicated Standard account. Then
`--read-only` protects even an admin account, and `--allow-admin` with a
Standard account still fails — the server's `forbidden` message is passed through
verbatim, so the assistant learns why instead of retrying.

Backups get their own two gates, because "let the assistant write" and "let it
undo a write by restoring a snapshot" are different amounts of trust:

| Flags | Writes | Backup tools |
|---|---|---|
| (none) | yes | no: they need `--allow-admin`, like `db_*` |
| `--allow-admin` | yes | all four |
| `--allow-admin --no-destructive` | yes | list + create; `restore_database` and `delete_backup` refuse |
| `--allow-admin --no-backup` | yes | none: every backup tool refuses |
| `--read-only` | no | none (it contradicts `--allow-admin`) |

`restore_database` overwrites a database and `delete_backup` destroys a
snapshot; both also need `confirm: true`. `backup_database` is the cheap
insurance against a `write_query` the assistant regrets — with
`--no-destructive` set, an operator keeps that insurance without handing over
the two calls that cannot be undone. Backup op codes are Admin-only server-side
and only exist in a tinydb built with its `backup` feature; without it the
server's own "backups are not supported by this build" is passed through.

Limits: `--max-rows` (default 200) caps rows per query, `--max-batch`
(default 100) caps statements per batch, and `--max-sessions` (default 32) caps
how many callers' tinydb sessions are kept alive at once (the least recently
used one is dropped when a new caller arrives). `--timeout-read-ms` /
`--timeout-write-ms` bound each request, and must be at least 1: they also
cover connecting and logging in, so a server that accepts a connection and
says nothing cannot hold a session forever.

`--no-destructive` and `--no-backup` only narrow the admin tools, so passing
either without `--allow-admin` does nothing and says so on stderr.

## Notes

- stdout belongs to the protocol: all diagnostics go to stderr.
- Credentials are never logged, never echoed in errors, and never appear in
  `server_status`.
- `drop_database` needs both `--allow-admin` and `confirm: true`.
