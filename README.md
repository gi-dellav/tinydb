# tinydb
Simple and reliable database, deployable anywhere

## Server configuration

The server reads an optional `<root>/config.toml` file at startup (`<root>` is `~/.tinydb`, or
`$TINYDB_ROOT`).

Precedence, lowest to highest: built-in defaults, the file, then CLI flags.
```toml
[server]
port = 4777
# cert = "/path/cert.pem"      # --cert still wins
# key  = "/path/key.pem"       # --key  still wins

[sqlite]
sync = "full"                  # "full" (durable) | "normal" (fast)
temp_store = "memory"          # "memory" | "file"
cache_mb = 64                  # page cache per connection, 1..4096
mmap_mb = 256                  # mmap window per connection, 0..8192
read_pool_size = 8             # read connections per DB, 1..64

[limits]
max_rows = 0                   # max rows per response, 0 = no limit
slow_ms = 100                  # log queries slower than this
max_conns = 64                 # concurrent clients, 1..4096
max_line_bytes = 1048576       # max bytes per request line, >= 1024
read_timeout_ms = 30000        # 0 = no limit
write_timeout_ms = 7500        # 0 = no limit
max_result_bytes = 16777216    # 0 = no limit, max 16 MiB
```
