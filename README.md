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
max_rows = 0                   # max rows per response, 0 = no limit
slow_ms = 100                  # log queries slower than this
max_conns = 64                 # concurrent clients, 1..4096
max_line_bytes = 1048576       # max bytes per request line, >= 1024
read_timeout_ms = 30000        # 0 = no limit
write_timeout_ms = 7500        # 0 = no limit
max_result_bytes = 16777216    # 0 = no limit, max 16 MiB
```

`--host` and `--port` override the file. Only a literal IP is accepted, so the
interface bound is always the one you wrote.

Startup tightens permissions on the data root: `<root>`, `dbs/`, `certs/`,
`backups/` are chmod 0700, `users.db` and `key.pem` 0600. Nothing under the
root is readable by another account.

Failed logins are throttled per username, checked before the argon2 verify: the
first three failures are free, then the wait doubles from 1 s up to 15 min. A
successful login clears it; the table holds at most 4096 names.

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
elsewhere after every round that took one. `{dir}` expands to `<root>/backups`
and the command runs as the server account:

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
to `#users`, which is otherwise Admin-only. Changing your own password re-sends
the current one, and a wrong one is throttled exactly like a failed login; the
new password must be at least 8 characters. An Admin needs no old password (it
can already rewrite `#users`), so resetting someone else's password needs no raw
SQL. A session keeps the role it logged in with: a new password applies at the
next login. Passwords are hashed with argon2 server-side and never stored or
logged in plaintext.

Locked out of the only Admin account? Start the server once with
`--reset-password admin:NEWPASS`. It runs as the server account, which already
owns `users.db` — `--bootstrap-admin` cannot help there, since it only fires on
an empty users table.
