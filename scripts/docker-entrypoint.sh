#!/usr/bin/env bash
# Runs the tinydb server and the tinydb-mcp HTTP server in one container.
set -euo pipefail

root="${TINYDB_ROOT:-/data}"
cert="$root/certs/cert.pem"
port="${TINYDB_PORT:-4777}"
mcp_addr="${TINYDB_MCP_ADDR:-0.0.0.0:8765}"

tinydb_args=(--host "${TINYDB_HOST:-0.0.0.0}" --port "$port")
# Only fires on an empty users table: later starts keep the stored password.
if [[ -n "${TINYDB_BOOTSTRAP_ADMIN:-}" ]]; then
    tinydb_args+=(--bootstrap-admin "$TINYDB_BOOTSTRAP_ADMIN")
fi

tinydb "${tinydb_args[@]}" &
server_pid=$!
mcp_pid=""

stop() {
    trap - TERM INT
    [[ -n "$mcp_pid" ]] && kill -TERM "$mcp_pid" 2>/dev/null
    kill -TERM "$server_pid" 2>/dev/null
    wait
}
trap stop TERM INT

# The MCP server pins the certificate tinydb generates on first start, so it
# must not run before that file exists.
for ((i = 0; i < ${TINYDB_MCP_WAIT_S:-30}; i++)); do
    [[ -s "$cert" ]] && break
    if ! kill -0 "$server_pid" 2>/dev/null; then
        echo "tinydb exited before writing $cert" >&2
        wait "$server_pid"
        exit 1
    fi
    sleep 1
done
if [[ ! -s "$cert" ]]; then
    echo "timed out waiting for $cert" >&2
    exit 1
fi

mcp_args=(--http "$mcp_addr" --host 127.0.0.1 --port "$port" --trust-cert "$cert")
# No default: an http://localhost fallback would hand the operator a Host
# allow-list no real client matches, over cleartext. Left unset, tinydb-mcp
# refuses to start on a network address and prints the --public-url to pass.
if [[ -n "${TINYDB_MCP_PUBLIC_URL:-}" ]]; then
    mcp_args+=(--public-url "$TINYDB_MCP_PUBLIC_URL")
fi

tinydb-mcp "${mcp_args[@]}" "$@" &
mcp_pid=$!

set +e
wait -n
status=$?
stop
exit "$status"
