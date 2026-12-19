# tinydb
Simple and reliable database, deployable anywhere

## Server configuration

The server reads an optional `<root>/config.toml` file at startup (`<root>` is `~/.tinydb`, or
`$TINYDB_ROOT`).

Precedence, lowest to highest: built-in defaults, the file, then CLI flags.
```toml
[server]
host = "127.0.0.1"             # loopback by default; "0.0.0.0" = all interfaces
port = 4777
# cert = "/path/cert.pem"      # --cert still wins
# key  = "/path/key.pem"       # --key  still wins

[sqlite]
sync = "full"                  # "full" (durable) | "normal" (fast)
temp_store = "memory"          # "memory" | "file"
cache_mb = 64                  # page cache per connection, 1..4096
mmap_mb = 256                  # mmap window per connection, 0..8192
read_pool_size = 8             # read connections per DB, 1..64

[backup]
enabled = true                 # false disables the backup/restore ops
keep = 10                      # snapshots kept per DB, 0 = keep all
timeout_ms = 300000            # abort a snapshot after this long, 0 = no limit
verify = true                  # PRAGMA quick_check before publishing
every_s = 3600                 # snapshot every DB this often, 0 = manual only
# upload_cmd = "rclone sync {dir} b2:acme-tinydb"   # {dir} = <root>/backups

[limits]
max_rows = 262144              # max rows per response, 0 = no limit
slow_ms = 100                  # log queries slower than this
max_conns = 512                # concurrent clients, 1..4096
max_line_bytes = 8388608       # max bytes per request line, >= 1024
read_timeout_ms = 60000        # 0 = no limit
write_timeout_ms = 15000       # 0 = no limit
max_result_bytes = 67108864    # 0 = no limit, max 64 MiB
handshake_timeout_ms = 10000   # drop a peer that never finishes TLS, 0 = no limit
auth_timeout_ms = 30000        # require the first login this soon, 0 = no limit
```

`--host` and `--port` override the file. Only a literal IP is accepted, so the
interface bound is always the one you wrote.

Startup tightens permissions on the data root: `<root>`, `dbs/`, `certs/`,
`backups/` are chmod 0700, `users.db`, `key.pem` and `auth.key` 0600. Nothing
under the root is readable by another account.

Failed logins are throttled per username, checked before the challenge is
handed out: the first three failures are free, then the wait doubles from 1 s
up to 15 min. A successful login clears it; the table holds at most 4096 names.

A connection must complete the TLS handshake within `handshake_timeout_ms` and
log in within `auth_timeout_ms`, or it is closed and its `max_conns` permit
goes back. Without those two limits a socket that connects and says nothing
would hold a permit forever, and `max_conns` such sockets would take the server
down. Once logged in a connection is never timed out: an idle client is fine.

Passwords are at least 8 characters, everywhere they are set: `users add`,
`users passwd`, `--bootstrap-admin` and `--reset-password`. There is one rule,
not one per entry point. It is a client-side rule for `passwd`: the server only
ever receives a verifier, so it checks that verifier's Argon2id cost instead.

Creating a database is Admin-only (`db_create`). A Standard account cannot get
one for free by writing to a name that does not exist: its writes are refused
with "database 'x' does not exist", the same as its reads, which never created
files. Writing to a name no one has touched for about a minute also releases
the per-database writer thread; the next write opens a fresh one.

One server per root: an exclusive lock on `<root>/.lock` is held for the life
of the process (released by the kernel on exit, so a crash leaves no stale
lock). A second instance on the same root refuses to start — it would fight
the first over drop/restore file swaps.

## Backups

Snapshots are server-side files (`<root>/backups/<db>/<id>.db`), taken with
SQLite's online backup API: the database keeps serving reads and writes while
the copy runs. Each snapshot is written to a `.partial` file, checked with
`PRAGMA quick_check`, then renamed into place, so a crash mid-copy never leaves
a truncated snapshot behind. Built with the `backup` cargo feature (on by
default); `--no-default-features` removes the ops entirely.

```sh
tinydb-cli backup create  --db shop          # take a snapshot
tinydb-cli backup list                       # all databases, newest first
tinydb-cli backup list    --db shop
tinydb-cli backup delete  --db shop --id ID
tinydb-cli backup restore --db shop --id ID  # asks for confirmation
```

All four are Admin-only. Restore first snapshots the current data, so a wrong
restore is undoable (the CLI prints the undo id).

### Automatic snapshots

`[backup] every_s = N` makes the server snapshot *every* database on its own —
durability must not depend on someone remembering `backup create`. The loop
wakes once a minute and snapshots the databases whose newest snapshot is older
than `every_s`, so a restart, a skipped window or a hand-taken snapshot all land
in the same "is it due?" test instead of a fixed grid. `every_s = 0` keeps it
manual. It runs in-process: the `<root>/.lock` already guarantees one server per
data root, so no external scheduler can double-run it.

### Off-site copies

A snapshot on the same disk is not a backup, so `upload_cmd` ships the directory
elsewhere after every round that took one. `{dir}` expands to `<root>/backups`,
quoted when the path needs it (a space or a shell metacharacter), and the
command runs as the server account:

```toml
[backup]
every_s = 3600
upload_cmd = "rclone sync {dir} b2:acme-tinydb"
```

The exit status is reported to the server log; a failed upload never fails a
snapshot. This is deliberately a command, not an object-store client: the
credentials stay in the operator's tooling, outside the server.

Snapshots are plain SQLite files (`#users` ones contain password hashes); they
sit under the 0700 root, so keep the copy you carry off the machine private too.

## Users and passwords

```sh
tinydb-cli users list                        # Admin only
tinydb-cli users add bob --role Standard
tinydb-cli users passwd                      # your own password
tinydb-cli users passwd bob                  # Admin reset, no old password
tinydb-cli users remove bob
```

`users passwd` speaks the `passwd` op — the one write a Standard account may make
to `#users`, which is otherwise Admin-only. Changing your own password proves
the current one with the same challenge a login uses, and a wrong one is
throttled exactly like a failed login; the new password must be at least 8
characters. An Admin needs no old password (it can already rewrite `#users`), so
resetting someone else's password needs no raw SQL. A session keeps the role it
logged in with: a new password applies at the next login.

How a password is checked:

- the server stores a *verifier* — a salt, an Argon2id cost, a `StoredKey` and a
  `ServerKey` — never the password and never a plain hash of it;
- a login is two frames: the client asks for a challenge (salt, cost, server
  nonce) and answers with `ClientKey XOR HMAC(StoredKey, transcript)`, so the
  password itself is not on the wire even inside TLS, and a recorded proof is
  useless against another exchange;
- the server answers with `HMAC(ServerKey, transcript)`, which the client
  checks, so a peer without the account's record cannot pass itself off as the
  server;
- the transcript also carries the connection's **channel binding**: keying
  material exported from the TLS session (`EXPORTER-tinydb-channel-binding`).
  A machine that can present a certificate the client accepts — a stolen
  `key.pem`, an `insecure_config` client — still cannot relay the exchange:
  its two TLS connections export different values, so neither proof verifies;
- Argon2id (64 MiB, 3 passes) runs on the client, so a login costs the server
  nothing but a HMAC — an unknown name gets a stand-in salt, so the challenge
  does not reveal which accounts exist.

The exchange is specified in [AUTH.md](AUTH.md); the connection, framing and
every op are in [WIRE.md](WIRE.md).

Nothing is logged in plaintext, and no message in the protocol has a field a
password could travel in: `login`, `passwd` and `user_add` all take a proof or
a verifier. `users add` speaks `user_add`, so even an Admin's ``--new-password``
stays in the CLI process — there is no `hash_password()` SQL function to call
by accident, and no other way to create an account over the protocol.

Locked out of the only Admin account? Start the server once with
`--reset-password admin:NEWPASS`. It runs as the server account, which already
owns `users.db` — `--bootstrap-admin` cannot help there, since it only fires on
an empty users table.

## Releases

One version for the whole workspace lives in `Cargo.toml` (`[workspace.package]`):
every crate inherits it, and `tinydb --version`, `tinydb-cli --version` and
`tinydb-mcp --version` print it. Pushing a `v*` tag whose name is that version
builds the binaries, packs them with a `SHA256SUMS` file and publishes the
GitHub release; a tag that disagrees with `Cargo.toml` fails the build.
