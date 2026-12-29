# tinydb wire protocol (v1)

What travels over the connection between a tinydb client and the server, and
what each op means. The authentication exchange inside `login`, `passwd` and
`user_add` is specified separately in [AUTH.md](AUTH.md).

The types here are the ones in `tinydb-proto-lib`; a change to a message shape
is a change to this document.

## Transport

TCP, then TLS. The server presents a self-signed certificate generated on first
boot (`<root>/certs/cert.pem`, key `key.pem`, both readable only by the server
account); its SANs are `tinydb`, `localhost`, `127.0.0.1` and `::1`. There is no client
certificate: TLS protects the channel, and the account is established by the
login exchange inside it.

A client does not rely on a public CA. It **pins** the server's certificate —
`sha256:<hex>` over the DER bytes, the value the server prints as
`tls sha256` at startup — and refuses any other. `rustls` is used on both sides
with `prefer-post-quantum`.

## Framing

One JSON object per line, in both directions: `\n`-terminated, UTF-8, no
leading or trailing whitespace needed. A `\r` before the `\n` is stripped, so
CRLF clients work. A line's JSON strings escape newlines, so a frame never
spans two lines.

- An **empty line** is ignored, with no response (a keepalive).
- A line longer than `max_line_bytes` (default 8 MiB, minimum 1024) closes the
  connection: the peer is not speaking the protocol in any useful way, and
  buffering it would cost memory.
- A line that is not UTF-8 closes the connection.
- A line that is not a valid `Request` (bad JSON, a required field missing, or
  a field the message has no place for) answers
  `{"id":0,"ok":false,"error":"invalid request: ..."}` and the connection stays
  open. Unknown fields are refused rather than dropped: a misspelled
  `client_proof` would otherwise read as a silent step 1 instead of a bug.

Requests on one connection are handled **in order**, one at a time, and each
gets exactly one response with the same `id`. A client may pipeline requests
(two frames without waiting); the replies arrive in the order sent. `id` is
assigned by the client (`u64`, any value, typically 1, 2, 3…) and echoed
unchanged; the server never interprets it.

## Messages

### Request

| Field | Type | Used by | Meaning |
|---|---|---|---|
| `id` | u64 | all | Correlation id, echoed in the response. |
| `op` | string | all | Operation name, see the table below. |
| `username` | string | `login`, `passwd`, `user_add` | Account logging in / being changed / being created. |
| `client_nonce` | string | `login`, `passwd` | Step 1: fresh 32-byte client nonce, base64url. |
| `client_proof` | string | `login`, `passwd` | Step 2: proof, base64url (see AUTH.md). |
| `server_nonce` | string | `login`, `passwd` | Step 2: the nonce from the challenge, echoed. |
| `new_verifier` | string | `passwd`, `user_add` | New password's verifier (see AUTH.md). |
| `role` | string | `user_add` | `"Standard"` or `"Admin"`. |
| `db` | string | `read`, `write`, `write_batch`, `db_*`, `db_backup*` | Logical database name. Optional only for `db_backups` (all databases). |
| `sql` | string | `read`, `write` | One SQL statement. |
| `params` | array | `read`, `write`, `write_batch` | Values bound to `?1, ?2, …`. |
| `sqls` | array of string | `write_batch` | Statements of one atomic batch. |
| `backup` | string | `db_backup_delete`, `db_restore` | Snapshot id. |

Every field except `id` and `op` is optional on the wire and omitted when
unset, so a message is as small as its op allows:

```json
{"id":4,"op":"read","db":"shop","sql":"SELECT * FROM orders WHERE id = ?1","params":[7]}
```

### Response

| Field | Type | Meaning |
|---|---|---|
| `id` | u64 | Echo of the request's `id`. |
| `ok` | bool | `true` on success, `false` with `error` set. |
| `error` | string | Human-readable reason. Not a code: match on nothing else than the fact that it is present, and pass the text through to the user. |
| `role` | string | `login`: the account's role (`"Standard"` / `"Admin"`). |
| `auth` | object | Step 1 challenge: `{scheme, salt, m_kib, t, p, server_nonce}`. |
| `server_proof` | string | Step 2: the server's proof of the account's verifier. |
| `columns` | array of string | `read`: column names, in result order. |
| `rows` | array of array | `read`: one array of values per row, aligned with `columns`. |
| `row_count` | integer | `read`: number of rows in `rows`. |
| `rows_affected` | integer | `write`, `write_batch`. |
| `last_insert_rowid` | integer | `write`, `write_batch`. |
| `statements` | integer | `write_batch`: statements that succeeded. |
| `stats` | object | `stats`, see below. |
| `databases` | array of string | `db_list`: sorted names the caller may open. |
| `backup` | object | `db_backup` / `db_restore`: a `BackupInfo`. |
| `backups` | array of object | `db_backups`: `BackupInfo`s, newest first. |

`BackupInfo` is `{ "id": string, "db": string, "bytes": u64, "created_ms": u64
}`: `id` is opaque to clients and stable across restarts, `created_ms` is unix
milliseconds so a client can render an age without a date library.

A failed op is still a well-formed response:

```json
{"id":5,"ok":false,"error":"forbidden: ~dbs are readonly for Standard"}
```

## Ops

`login`, `passwd` and `user_add` are the authentication ops — their fields are
specified in [AUTH.md](AUTH.md). The rest:

| Op | Requires | Payload back |
|---|---|---|
| `read` | `db`, `sql` (readonly statement), optional `params` | `columns`, `rows`, `row_count` |
| `write` | `db`, `sql`, optional `params` | `rows_affected`, `last_insert_rowid` |
| `write_batch` | `db`, `sqls`, optional `params` | `statements`, `rows_affected`, `last_insert_rowid` |
| `stats` | login | `stats` |
| `db_list` | login | `databases` |
| `db_create` | Admin, `db` | — |
| `db_drop` | Admin, `db` | — |
| `db_backup` | Admin, `db` | `backup` |
| `db_backups` | Admin, optional `db` | `backups` |
| `db_backup_delete` | Admin, `db`, `backup` | — |
| `db_restore` | Admin, `db`, `backup` | `backup` (the safety snapshot, if one was taken) |

Everything except `login` answers `"not authenticated: call login first"` when
the connection has not logged in yet. Login applies to the rest of the
connection: a frame is authenticated by the connection it arrived on, not by
anything it carries.

A session lasts as long as the account behind it does. `passwd` ends every
other session of the account it changed (`"session ended (the account changed):
log in again"`), and a raw `write` on `#users` — an account edit the server did
not make itself, so it cannot say which accounts it touched — ends every
session in the process, the writer's own excepted. The role an op is checked
against is read from the account row on each request rather than remembered
from login, so a demotion or a removal takes effect at once.

The four backup ops also need a server built with the `backup` cargo feature;
without it they answer `"backups are not supported by this build (no `backup`
feature)"` instead of silently doing nothing. An unknown `op` is
`"unknown op 'x' (want …)"`, listing exactly the ops that build serves.

### Access

A connection is either `Standard` or `Admin`. Access follows the database name:

| Name | Admin | Standard |
|---|---|---|
| `#…` (including `#users`) | read / write | denied (`forbidden: #users is admin-only`) |
| `~…` | read / write | read only (`forbidden: ~dbs are readonly for Standard`) |
| anything else | read / write | read / write |

`#users` is an alias for the users database file itself. `db_list` never lists
a name the caller would be denied on: a Standard account does not see `#…`
names at all.

Two more rules keep a Standard account from minting storage by accident:

- a **write** (or batch) to a name that has no file yet is refused with
  `"database 'x' does not exist (an Admin creates databases)"` — creating a
  database is the Admin-only `db_create`;
- a write to such a name is not retried, and the read path already refused
  missing names, so the two halves stay symmetrical.

`db_create` and `db_drop` refuse `#users`; only Admin reaches them at all.

Database names: at most 64 characters, first character alphanumeric, `#`, `~`
or `_`, then alphanumeric or `_`, `-`, `.`, `#`, `~`; no `/`, `\`, NUL and no
`..`. Backup ids: non-empty, at most 64 characters, `[0-9A-Za-z_-]` only.

### SQL rules

Each call carries exactly one statement: an unquoted `;` anywhere inside is
rejected (`"only a single SQL statement is allowed per call"`), while one or
more trailing `;` are tolerated. Raw transaction control — a statement whose
first keyword is `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT` or
`RELEASE` — is refused with `"raw transaction control is not allowed; use
write_batch for atomic multi-statement changes"`.

`ATTACH`, `DETACH` and `VACUUM` are refused for every role with `"<KW> is not
allowed: each connection serves one database"`: access is decided on the
logical `db` name, which is what picks the file the connection is opened on,
and these reach a file outside it (or write one). SQLite's own authorizer backs
that up on the connection, so no spelling of the statement gets through, and it
also refuses virtual tables, `load_extension`, and every pragma that would
change the connection (`cache_size=`, `journal_mode=`, `writable_schema=`,
`temp_store=`…) — a read-pool connection is handed to the next client, so one
client's pragma must not outlive its request. Introspection is unaffected:
`SELECT * FROM pragma_table_info('t')`, `PRAGMA table_info(t)` on a write
connection, the read-only pragmas (`cache_size` with no value, `page_count`,
`schema_version`…) all answer as before.

`read` additionally demands a readonly statement (`SELECT`, `WITH`, `EXPLAIN`);
anything else is `"read endpoint only accepts readonly statements (SELECT/
WITH/EXPLAIN)"`. The count of `?` parameters must match the `params` sent
(`"param count mismatch: statement wants N, got M"`).

`write` runs its statement in a transaction of its own. `write_batch` runs all
its statements in **one** transaction: either every one applies or none does.
`params`, when present, bind to every statement in the batch (usually `[]`).
Concurrent writers are grouped into one transaction each (group commit): every
job keeps its own `SAVEPOINT`, so one failing statement does not roll back the
others, but no client is told `ok` before the `COMMIT` is durable.

### Value mapping

Parameters (JSON → SQLite):

| JSON | SQLite |
|---|---|
| `null` | NULL |
| `true` / `false` | INTEGER `1` / `0` |
| a number that fits in `i64` | INTEGER |
| any other number (float, or u64 above `i64::MAX`) | REAL |
| a string starting with `base64:` that decodes | BLOB of the decoded bytes |
| any other string (including a `base64:` that does not decode) | TEXT |
| an array or object | TEXT of its compact JSON |

Results (SQLite → JSON): INTEGER and REAL become JSON numbers — a REAL that
cannot be represented (NaN, infinity) becomes `null`; TEXT becomes a string;
NULL becomes `null`; a BLOB becomes a **base64 string in the standard alphabet
with `=` padding and no `base64:` prefix**. Sending that string back as a
parameter therefore needs the `base64:` prefix added by hand.

### Limits

A single read is bounded by all of these, each configurable in `config.toml`
(`[sqlite]`, `[limits]`) and readable in the `stats` op:

- `max_rows` (default 262144, `0` = no limit): exceeding it is an error, not a
  truncated result — `"row limit N exceeded, use LIMIT/OFFSET to paginate"`
  (`--max-rows` / `[limits] max_rows`);
- `max_result_bytes` (default 64 MiB, `0` = no limit): the sum of cell sizes
  buffered for one result; exceeding it is `"result exceeds N bytes, narrow
  columns or paginate"`;
- `read_timeout_ms` (default 60000, `0` = no limit): a deadline on the whole
  statement, enforced by SQLite's progress handler, so a runaway query is
  interrupted rather than holding a connection forever;
- `write_timeout_ms` (default 15000, `0` = no limit): the same deadline for
  `write` / `write_batch`;
- `slow_ms` (default 100): only logging, to the server's stderr.

`stats` returns the server's counters, all since start:

```json
{"reads":{"total":0,"ok":0,"errors":0,"slow":0,"avg_ms":null},
 "writes":{"total":0,"ok":0,"errors":0,"slow":0,"avg_ms":null},
 "batches":{"total":0,"ok":0,"errors":0,"slow":0,"statements":0,"avg_ms":null},
 "read_pool":{"hits":0,"misses":0}}
```

`avg_ms` is `null` until there is a sample (`total == 0`).

## Connection lifecycle

1. TCP accept. Over `max_conns` (default 512) concurrent connections the socket
   is closed immediately rather than queued: a queued socket still costs a task
   and buffers.
2. TLS handshake, which must finish within `handshake_timeout_ms` (default
   10000, `0` = no limit).
3. The first `login` must arrive within `auth_timeout_ms` (default 30000,
   `0` = no limit) of connecting; a connection that only sends empty lines
   still has to log in in time. Unauthenticated connections are closed at the
   deadline.
4. Once logged in a connection is **never** timed out: an idle client is fine.
5. Client EOF, a protocol violation (over-long line, non-UTF-8) or server
   shutdown ends the connection. On shutdown the server stops accepting, gives
   in-flight connections up to five seconds to finish, then stops the writer
   threads.

The certificate and the users database are read before the port opens, so a
connection never sees a half-started server.

## Versioning

The protocol carries no version field. Within v1 the rule is **additive only**:

- a new field is optional and omitted when unset (`skip_serializing_if`), so an
  absent optional field never needs a default spelled out on the wire;
- a decoder **refuses** fields it does not know (`deny_unknown_fields`), so a
  peer and a message have to match. Adding a field is therefore a breaking
  change like any other: with no version field there is no way to tell a peer
  that predates it from one that misspelled it;
- op names, required fields, the meaning of an existing field and the access
  rules above never change inside a major version.

A breaking change to any of those—removing or renaming a field, retyping one,
changing what an op does—is a new major version. A v1 server answering a new
op says `unknown op`, which is the honest answer: the client sees a peer that
does not implement it instead of a silent no-op. The authentication scheme is
tagged (`scram-argon2-v1`, see [AUTH.md](AUTH.md)), so an authentication change
is visible in the challenge and in every stored verifier.
