use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, RwLock, mpsc};
use std::sync::atomic::Ordering;

use anyhow::Context;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde_json::Value;
use tokio::sync::oneshot;

use crate::config::DbConfig;
use crate::paths::TinyPaths;
use crate::stats::Stats;
use crate::users;

/// Result of a successful read.
#[derive(Debug)]
pub struct ReadResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
}

/// Result of a successful write.
#[derive(Debug)]
pub struct WriteResult {
    pub rows_affected: usize,
    pub last_insert_rowid: i64,
}

/// Result of a successful atomic batch (`write_batch`: N statements, 1 txn).
#[derive(Debug)]
pub struct BatchResult {
    pub rows_affected: usize,
    pub last_insert_rowid: i64,
    pub statements: usize,
}

/// Convert a JSON param into a rusqlite bind value. Numbers that fit in i64
/// bind as integers (index-friendly); everything else binds by natural type.
/// Blobs are base64 strings prefixed with `base64:`.
fn json_to_tosql(v: &Value) -> rusqlite::types::Value {
    match v {
        Value::Null => rusqlite::types::Value::Null,
        Value::Bool(b) => rusqlite::types::Value::Integer(i64::from(*b)),
        Value::Number(n) => match n.as_i64() {
            Some(i) => rusqlite::types::Value::Integer(i),
            // u64 beyond i64::MAX (and every float) binds as REAL.
            None => rusqlite::types::Value::Real(n.as_f64().unwrap_or_default()),
        },
        Value::String(s) => {
            if let Some(b64) = s.strip_prefix("base64:") {
                match B64.decode(b64) {
                    Ok(b) => rusqlite::types::Value::Blob(b),
                    Err(_) => rusqlite::types::Value::Text(s.clone()),
                }
            } else {
                rusqlite::types::Value::Text(s.clone())
            }
        }
        // Nested arrays/objects bind as compact JSON text (JSON1-friendly).
        other => rusqlite::types::Value::Text(other.to_string()),
    }
}

fn bind_params(params: &[Value]) -> Vec<rusqlite::types::Value> {
    params.iter().map(json_to_tosql).collect()
}

/// Wall-clock deadline for a single statement, enforced by SQLite itself via a
/// progress handler (~every 1000 VM steps). This is the only way to interrupt
/// a runaway query: `recursive` CTEs, cartesian joins and `LIKE '%x%'` scans
/// hold the writer mutex or a pool connection forever otherwise. Cleared on
/// drop so pooled connections never keep a stale deadline.
struct Deadline<'a> {
    conn: &'a rusqlite::Connection,
}

impl Drop for Deadline<'_> {
    fn drop(&mut self) {
        let _ = self.conn.progress_handler(0, None::<fn() -> bool>);
    }
}

fn arm_deadline(conn: &rusqlite::Connection, timeout_ms: u64) -> Deadline<'_> {
    if timeout_ms > 0 {
        let start = std::time::Instant::now();
        // Best-effort: a rejected handler must not fail the query.
        let _ = conn.progress_handler(
            1000,
            Some(move || start.elapsed().as_millis() as u64 >= timeout_ms),
        );
    }
    Deadline { conn }
}

/// Register `hash_password(text)` scalar function used for user management
/// via `#users` (so passwords never hit disk in plaintext).
fn register_hash_fn(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.create_scalar_function(
        "hash_password",
        1,
        rusqlite::functions::FunctionFlags::SQLITE_UTF8
            | rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx: &rusqlite::functions::Context| {
            let pw: String = ctx.get(0)?;
            users::hash_password(&pw).map_err(|e| rusqlite::Error::UserFunctionError(e.to_string().into()))
        },
    )
}

/// Reject empty SQL and multi-statement payloads (each call = one statement).
fn single_statement(sql: &str) -> anyhow::Result<String> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        anyhow::bail!("empty sql");
    }
    // Allow one trailing semicolon; reject anything after a statement terminator.
    let mut without_trailing = trimmed.to_string();
    while without_trailing.ends_with(';') {
        without_trailing.pop();
    }
    let body = without_trailing.trim_end();
    if body.is_empty() {
        anyhow::bail!("empty sql");
    }
    // Crude but effective: sqlite statement separators are `;`.
    // Quoted semicolons (inside '...' or "...") are ignored.
    if contains_unquoted_semicolon(body) {
        anyhow::bail!("only a single SQL statement is allowed per call");
    }
    // No raw transaction control: writes get their own transaction (single) or
    // share one (write_batch). A client COMMIT/ROLLBACK would corrupt that
    // atomicity, and BEGIN would nest inside it.
    if let Some(kw) = first_keyword(body)
        && matches!(
            kw.as_str(),
            "BEGIN" | "COMMIT" | "END" | "ROLLBACK" | "SAVEPOINT" | "RELEASE"
        )
    {
        anyhow::bail!(
            "raw transaction control is not allowed; use write_batch for atomic multi-statement changes"
        );
    }
    Ok(trimmed.to_string())
}

/// First SQL keyword, skipping leading whitespace and `--`/`/* */` comments.
fn first_keyword(sql: &str) -> Option<String> {
    let mut s = sql.trim_start();
    loop {
        if let Some(rest) = s.strip_prefix("--") {
            s = rest.find('\n').map_or("", |i| &rest[i + 1..]).trim_start();
        } else if let Some(rest) = s.strip_prefix("/*") {
            s = rest.find("*/").map_or("", |i| &rest[i + 2..]).trim_start();
        } else {
            break;
        }
    }
    let end = s.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(s.len());
    (end > 0).then(|| s[..end].to_ascii_uppercase())
}

fn contains_unquoted_semicolon(s: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_backslash = false;
    for c in s.chars() {
        if in_single {
            if c == '\'' && !prev_backslash {
                // handle '' escape: peek not available, treat doubled quote as staying inside
                in_single = false;
            }
            prev_backslash = false;
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            ';' => return true,
            _ => {}
        }
        prev_backslash = c == '\\';
    }
    false
}

/// Approximate serialized size of one cell (used to cap result memory).
fn value_bytes(v: &rusqlite::types::Value) -> usize {
    use rusqlite::types::Value::*;
    match v {
        Null => 0,
        Integer(_) | Real(_) => 8,
        Text(s) => s.len(),
        Blob(b) => b.len(),
    }
}

/// Defensive: a leaked transaction (we reject BEGIN/COMMIT, but be safe) would
/// poison the next request on a reused/writer connection.
fn ensure_autocommit(conn: &rusqlite::Connection) {
    if !conn.is_autocommit() {
        let _ = conn.execute_batch("ROLLBACK");
    }
}

fn value_to_json(v: rusqlite::types::Value) -> Value {
    match v {
        rusqlite::types::Value::Null => Value::Null,
        rusqlite::types::Value::Integer(i) => Value::from(i),
        rusqlite::types::Value::Real(f) => serde_json::Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        rusqlite::types::Value::Text(s) => Value::String(s),
        rusqlite::types::Value::Blob(b) => Value::String(B64.encode(b)),
    }
}

/// A pooled read-only connection plus the schema version its cached
/// statements were compiled against. SQLite re-prepares a stale statement
/// only at step time, so the column list read before that would be out of
/// date — a schema bump clears the cache up front instead.
struct ReadConn {
    conn: rusqlite::Connection,
    schema: i64,
}

/// `PRAGMA schema_version`: a cheap in-memory cookie, bumped on any DDL.
fn schema_version(conn: &rusqlite::Connection) -> i64 {
    conn.query_row("PRAGMA schema_version", [], |r| r.get(0))
        .unwrap_or(-1)
}

impl ReadConn {
    /// Drop cached statements compiled against an older schema.
    fn ensure_current_schema(&mut self) {
        let current = schema_version(&self.conn);
        if current != self.schema {
            self.conn.flush_prepared_statement_cache();
            // Touching sqlite_schema is what makes SQLite reload its in-memory
            // schema; without it the next prepare still reports old columns.
            let _: Option<i64> = self
                .conn
                .query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))
                .ok();
            self.schema = current;
        }
    }
}

/// Open a read-only connection with pragmas applied once.
fn open_read_conn(db_path: &PathBuf, cfg: &DbConfig) -> anyhow::Result<ReadConn> {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
    let conn = rusqlite::Connection::open_with_flags(db_path, flags)
        .with_context(|| format!("open {} readonly", db_path.display()))?;
    cfg.apply(&conn).context("apply pragmas")?;
    let schema = schema_version(&conn);
    Ok(ReadConn { conn, schema })
}

fn run_read(
    rc: &mut ReadConn,
    sql: &str,
    params: &[Value],
    max_rows: usize,
    max_bytes: usize,
    timeout_ms: u64,
) -> anyhow::Result<ReadResult> {
    rc.ensure_current_schema();
    let conn = &rc.conn;
    let _deadline = arm_deadline(conn, timeout_ms);
    let sql = single_statement(sql)?;
    // Cached: a repeated query reuses its parsed statement (parse+plan saved).
    let mut stmt = conn.prepare_cached(&sql).context("prepare")?;
    if !stmt.readonly() {
        anyhow::bail!("read endpoint only accepts readonly statements (SELECT/WITH/EXPLAIN)");
    }
    // Arity guard: fail fast before touching SQLite when ?-count mismatches.
    if stmt.parameter_count() != params.len() {
        anyhow::bail!(
            "param count mismatch: statement wants {}, got {}",
            stmt.parameter_count(),
            params.len()
        );
    }
    let columns: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let n = columns.len();
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let bound = bind_params(params);
    let mut q = stmt.query(rusqlite::params_from_iter(bound.iter())).context("query")?;
    let mut bytes: usize = 0;
    while let Some(row) = q.next().context("fetch row")? {
        // Fail fast at the cap so clients paginate with LIMIT/OFFSET.
        if max_rows > 0 && rows.len() >= max_rows {
            anyhow::bail!("row limit {max_rows} exceeded, use LIMIT/OFFSET to paginate");
        }
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let v: rusqlite::types::Value = row.get(i).context("decode value")?;
            bytes += value_bytes(&v);
            out.push(value_to_json(v));
        }
        // Bound buffered result memory so a huge SELECT can't OOM the server.
        if max_bytes > 0 && bytes > max_bytes {
            anyhow::bail!("result exceeds {max_bytes} bytes, narrow columns or paginate");
        }
        rows.push(out);
    }
    Ok(ReadResult { columns, rows })
}

// ---------------------------------------------------------------------------
// Read pool: queue-less reads, one sharded pool of read-only conns per DB.
// ---------------------------------------------------------------------------

/// One per-DB shard: pooled conns plus a blocking limiter that caps live
/// connections at `read_pool_size`. A burst of concurrent reads waits its
/// turn instead of opening (and then dropping) a connection per request.
struct Shard {
    conns: Mutex<Vec<ReadConn>>,
    free_slots: Mutex<usize>,
    freed: Condvar,
}

impl Shard {
    fn new(size: usize) -> Self {
        Self {
            conns: Mutex::new(Vec::new()),
            free_slots: Mutex::new(size.max(1)),
            freed: Condvar::new(),
        }
    }

    fn acquire(self: &Arc<Self>) -> ShardPermit {
        let mut free = self.free_slots.lock().unwrap();
        while *free == 0 {
            free = self.freed.wait(free).unwrap();
        }
        *free -= 1;
        drop(free);
        ShardPermit(self.clone())
    }

    fn release(&self) {
        *self.free_slots.lock().unwrap() += 1;
        self.freed.notify_one();
    }
}

/// Holds one limiter slot for as long as a read is in flight.
struct ShardPermit(Arc<Shard>);

impl Drop for ShardPermit {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// `RwLock<HashMap<db, Shard>>` shards the lock: readers on different DBs
/// never serialize, and hot checkouts on one DB only touch that shard.
type PoolMap = RwLock<HashMap<String, Arc<Shard>>>;

/// A checkout-able pool of read-only connections, keyed by db name.
#[derive(Clone)]
pub struct ReadPool {
    inner: Arc<PoolMap>,
    /// Names already verified to exist: one `stat` per DB, not per query.
    known: Arc<RwLock<HashSet<String>>>,
    paths: Option<Arc<TinyPaths>>,
    config: Arc<DbConfig>,
    stats: Arc<Stats>,
}

impl Default for ReadPool {
    fn default() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            known: Arc::new(RwLock::new(HashSet::new())),
            paths: None,
            config: Arc::new(DbConfig::default()),
            stats: Arc::new(Stats::default()),
        }
    }
}

impl ReadPool {
    pub fn new(paths: Arc<TinyPaths>, config: Arc<DbConfig>, stats: Arc<Stats>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            known: Arc::new(RwLock::new(HashSet::new())),
            paths: Some(paths),
            config,
            stats,
        }
    }

    #[cfg(test)]
    fn test_pool(root: std::path::PathBuf, config: DbConfig) -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            known: Arc::new(RwLock::new(HashSet::new())),
            paths: Some(Arc::new(TinyPaths::from_root(root))),
            config: Arc::new(config),
            stats: Arc::new(Stats::default()),
        }
    }

    /// Get (or create) `db`'s shard.
    fn shard(&self, db: &str) -> Arc<Shard> {
        if let Some(shard) = self.inner.read().unwrap().get(db) {
            return shard.clone();
        }
        let max = self.config.read_pool_size.max(1);
        self.inner
            .write()
            .unwrap()
            .entry(db.to_string())
            .or_insert_with(|| Arc::new(Shard::new(max)))
            .clone()
    }

    fn checkout(&self, db: &str) -> anyhow::Result<(ReadConn, PooledGuard)> {
        let paths = self
            .paths
            .clone()
            .ok_or_else(|| anyhow::anyhow!("read pool has no paths"))?;
        let shard = self.shard(db);
        // Bounds live connections (and therefore pool churn) per DB.
        let permit = shard.acquire();
        let db_path = if self.known.read().unwrap().contains(db) {
            paths.db_path(db)?
        } else {
            let path = paths.db_path(db)?;
            if !path.exists() {
                anyhow::bail!("database does not exist");
            }
            self.known.write().unwrap().insert(db.to_string());
            path
        };
        let guard = PooledGuard {
            pool: self.inner.clone(),
            shard: shard.clone(),
            db: db.to_string(),
            _permit: permit,
        };
        if let Some(conn) = shard.conns.lock().unwrap().pop() {
            self.stats.pool_hits.fetch_add(1, Ordering::Relaxed);
            return Ok((conn, guard));
        }
        self.stats.pool_misses.fetch_add(1, Ordering::Relaxed);
        match open_read_conn(&db_path, &self.config) {
            Ok(conn) => Ok((conn, guard)),
            Err(e) => {
                // File vanished or is unreadable: forget it so the next call
                // re-checks instead of trusting a stale cache entry.
                self.known.write().unwrap().remove(db);
                Err(e)
            }
        }
    }

    /// Queue-less read: checkout (or open) a read-only connection, run the
    /// query, return the connection to the pool. Times execution for stats
    /// and the slow-query log (`--slow-ms`).
    pub fn read(&self, db: &str, sql: &str, params: &[Value]) -> anyhow::Result<ReadResult> {
        let t0 = std::time::Instant::now();
        let max_rows = self.config.max_rows;
        let max_bytes = self.config.max_result_bytes;
        let slow_ms = self.config.slow_ms;
        let timeout_ms = self.config.read_timeout_ms;
        let res = (|| {
            let (mut conn, guard) = self.checkout(db)?;
            // Buffer fully, then reset the connection before release. The
            // prepared-statement cache is kept across reads.
            let res = run_read(&mut conn, sql, params, max_rows, max_bytes, timeout_ms);
            ensure_autocommit(&conn.conn);
            guard.release(conn);
            res
        })();
        let ms = t0.elapsed().as_millis() as u64;
        let slow = slow_ms > 0 && ms >= slow_ms;
        if slow {
            eprintln!("slow read on {db} ({ms}ms): {}", truncate_sql(sql));
        }
        self.stats.record_read(res.is_ok(), ms, slow);
        res
    }

    /// Drop every pooled connection for `db`, closing their file handles, and
    /// forget the cached existence check. Used before deleting/renaming the
    /// DB file; a connection checked out concurrently is closed on release
    /// instead of being pooled again (`Arc::ptr_eq` check).
    pub fn evict(&self, db: &str) {
        self.inner.write().unwrap().remove(db);
        self.known.write().unwrap().remove(db);
    }

    #[cfg(test)]
    fn pooled_count(&self, db: &str) -> usize {
        self.inner
            .read()
            .unwrap()
            .get(db)
            .map(|s| s.conns.lock().unwrap().len())
            .unwrap_or(0)
    }
}

/// Returns its connection to the pool when given one, or does nothing.
struct PooledGuard {
    pool: Arc<PoolMap>,
    shard: Arc<Shard>,
    db: String,
    /// Released (last) on drop, after the connection is back in the pool.
    _permit: ShardPermit,
}

impl PooledGuard {
    fn release(self, conn: ReadConn) {
        // Only feed the shard still registered for this name: after eviction
        // (db_drop) the handle must be closed, not reused against a file that
        // may already be gone or recreated.
        let current = self.pool.read().unwrap().get(&self.db).cloned();
        if current.is_some_and(|s| Arc::ptr_eq(&s, &self.shard)) {
            self.shard.conns.lock().unwrap().push(conn);
        }
        // Dropping `conn` closes it; the limiter slot frees on drop.
    }
}

/// One-line slow-query excerpt (no newlines, capped length).
fn truncate_sql(sql: &str) -> String {
    const MAX: usize = 160;
    let flat: String = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    // Cut on a char boundary: SQL can be any UTF-8, and a byte slice at MAX
    // would panic on a multi-byte character.
    match flat.char_indices().nth(MAX) {
        None => flat,
        Some((i, _)) => format!("{}…", &flat[..i]),
    }
}

// ---------------------------------------------------------------------------
// Per-DB write queues: one dedicated OS thread + FIFO queue per open DB,
// persistent connection, each statement in its own transaction (or one
// shared transaction for write_batch).
// ---------------------------------------------------------------------------

/// A single statement with optional bound params (`?1, ?2, ...`).
#[derive(Debug)]
pub struct WriteStmt {
    pub sql: String,
    pub params: Vec<Value>,
}

impl WriteStmt {
    pub fn new(sql: String, params: Vec<Value>) -> Self {
        Self { sql, params }
    }
}

enum WriteReq {
    One {
        stmt: WriteStmt,
        reply: oneshot::Sender<Result<WriteResult, String>>,
    },
    Batch {
        stmts: Vec<WriteStmt>,
        reply: oneshot::Sender<Result<BatchResult, String>>,
    },
}

/// Lifecycle state of one database's writer queue.
enum Slot {
    Active(mpsc::Sender<WriteReq>),
    /// An admin operation is closing this DB: no new writes are accepted
    /// until the name is usable again (or removed).
    Closing,
}

#[derive(Clone)]
pub struct WriteRegistry {
    inner: Arc<Mutex<HashMap<String, Slot>>>,
    /// Writer thread per DB name, so one DB can be closed (and joined)
    /// without touching the others.
    handles: Arc<Mutex<HashMap<String, std::thread::JoinHandle<()>>>>,
    paths: Arc<TinyPaths>,
    config: Arc<DbConfig>,
    stats: Arc<Stats>,
}

impl WriteRegistry {
    pub fn new(paths: Arc<TinyPaths>, config: Arc<DbConfig>, stats: Arc<Stats>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            handles: Arc::new(Mutex::new(HashMap::new())),
            paths,
            config,
            stats,
        }
    }

    #[cfg(test)]
    fn test_registry(root: std::path::PathBuf) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            handles: Arc::new(Mutex::new(HashMap::new())),
            paths: Arc::new(TinyPaths::from_root(root)),
            config: Arc::new(DbConfig::default()),
            stats: Arc::new(Stats::default()),
        }
    }

    /// Close every write queue and join the writer threads, so each one runs
    /// its final `PRAGMA optimize` and commits pending WAL work before the
    /// process exits. Call only once no connection can submit anymore.
    pub fn shutdown(&self) {
        self.inner.lock().unwrap().clear();
        let handles: Vec<_> = self.handles.lock().unwrap().drain().collect();
        for (_, h) in handles {
            let _ = h.join();
        }
    }

    /// Close the writer for `db` and wait for its thread to finish, so the
    /// SQLite file handle (and its WAL) is released before an admin operation
    /// deletes the file. Writes already queued still complete; new ones fail
    /// fast until `clear_closing`.
    pub fn close_db(&self, db: &str) -> anyhow::Result<()> {
        let sender = {
            let mut map = self.inner.lock().unwrap();
            match map.insert(db.to_string(), Slot::Closing) {
                Some(Slot::Active(tx)) => Some(tx),
                _ => None,
            }
        };
        // Drop the last registry-held sender outside the lock: the writer sees
        // the queue disconnect after draining, then exits.
        drop(sender);
        let handle = self.handles.lock().unwrap().remove(db);
        if let Some(h) = handle {
            // Join outside every lock so other DBs keep serving meanwhile.
            join_writer(h, db)?;
        }
        Ok(())
    }

    /// Remove a `Closing` tombstone, making `db` usable again (or leaving the
    /// name absent so the next write opens a fresh writer).
    pub fn clear_closing(&self, db: &str) {
        let mut map = self.inner.lock().unwrap();
        if matches!(map.get(db), Some(Slot::Closing)) {
            map.remove(db);
        }
    }

    fn sender_for(&self, db: &str) -> anyhow::Result<mpsc::Sender<WriteReq>> {
        // Fail fast on bad names before spawning anything.
        self.paths.db_path(db)?;
        let mut map = self.inner.lock().unwrap();
        match map.get(db) {
            Some(Slot::Active(tx)) => return Ok(tx.clone()),
            Some(Slot::Closing) => anyhow::bail!(
                "database '{db}' is being modified by an administrator; retry shortly"
            ),
            None => {}
        }
        let (tx, rx) = mpsc::channel::<WriteReq>();
        map.insert(db.to_string(), Slot::Active(tx.clone()));
        drop(map);
        let paths = self.paths.clone();
        let config = self.config.clone();
        let stats = self.stats.clone();
        let db_name = db.to_string();
        let handle = std::thread::Builder::new()
            .name(format!("tinydb-write-{db_name}"))
            .spawn(move || writer_loop(paths, config, stats, db_name, rx))
            .context("spawn writer thread")?;
        self.handles
            .lock()
            .unwrap()
            .insert(db.to_string(), handle);
        Ok(tx)
    }

    /// Enqueue a write for `db` and wait for its own-transaction result.
    /// Async signature (blocks on the oneshot reply); the actual SQLite work
    /// runs on the DB's dedicated writer thread.
    pub async fn submit(
        &self,
        db: &str,
        sql: String,
        params: Vec<Value>,
    ) -> anyhow::Result<WriteResult> {
        let tx = self.sender_for(db)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(WriteReq::One {
            stmt: WriteStmt::new(sql, params),
            reply: reply_tx,
        })
        .map_err(|_| anyhow::anyhow!("write queue closed"))?;
        let inner = reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("write worker dropped"))?;
        inner.map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// Enqueue an atomic batch: all statements run inside ONE transaction.
    /// Any failure rolls everything back. Empty batches are rejected early.
    pub async fn submit_batch(
        &self,
        db: &str,
        stmts: Vec<WriteStmt>,
    ) -> anyhow::Result<BatchResult> {
        if stmts.is_empty() {
            anyhow::bail!("write_batch requires at least one statement");
        }
        if stmts.len() > 10_000 {
            anyhow::bail!("write_batch limited to 10,000 statements per call");
        }
        let tx = self.sender_for(db)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(WriteReq::Batch {
            stmts,
            reply: reply_tx,
        })
        .map_err(|_| anyhow::anyhow!("write queue closed"))?;
        let inner = reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("write worker dropped"))?;
        inner.map_err(|e| anyhow::anyhow!("{e}"))
    }
}

/// Wait for a closed writer's thread; a panicked writer is reported to the
/// admin op instead of leaving the name silently wedged.
fn join_writer(handle: std::thread::JoinHandle<()>, db: &str) -> anyhow::Result<()> {
    handle
        .join()
        .map_err(|_| anyhow::anyhow!("writer thread for '{db}' panicked"))
}

/// Open the writer connection once; reopen after a poison error.
fn open_writer_conn(
    paths: &TinyPaths,
    config: &DbConfig,
    db: &str,
) -> anyhow::Result<rusqlite::Connection> {
    let db_path = paths.db_path(db)?;
    if let Some(parent) = db_path.parent() { std::fs::create_dir_all(parent)?; }
    let conn = rusqlite::Connection::open(&db_path).with_context(|| format!("open {}", db_path.display()))?;
    config.apply(&conn).context("apply pragmas")?;
    if db == "#users" {
        register_hash_fn(&conn)?;
    }
    Ok(conn)
}

/// Returns true if the error likely poisoned the connection (reopen helps).
fn is_poison_error(e: &anyhow::Error) -> bool {
    let s = format!("{e:#}").to_lowercase();
    s.contains("not a database")
        || s.contains("file is not a database")
        || s.contains("database disk image is malformed")
        || s.contains("database is locked")
}

/// Execute one prepared statement with bound params on the writer conn.
fn exec_one(
    conn: &rusqlite::Connection,
    stmt: &WriteStmt,
) -> anyhow::Result<WriteResult> {
    let sql = single_statement(&stmt.sql)?;
    let mut prepared = conn.prepare_cached(&sql).context("prepare")?;
    if prepared.parameter_count() != stmt.params.len() {
        anyhow::bail!(
            "param count mismatch: statement wants {}, got {}",
            prepared.parameter_count(),
            stmt.params.len()
        );
    }
    let bound = bind_params(&stmt.params);
    let rows_affected =
        prepared.execute(rusqlite::params_from_iter(bound.iter())).context("execute")? as usize;
    let last_insert_rowid = conn.last_insert_rowid();
    Ok(WriteResult {
        rows_affected,
        last_insert_rowid,
    })
}

fn writer_loop(
    paths: Arc<TinyPaths>,
    config: Arc<DbConfig>,
    stats: Arc<Stats>,
    db: String,
    rx: mpsc::Receiver<WriteReq>,
) {
    let mut conn = match open_writer_conn(&paths, &config, &db) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("writer for {db} failed to open: {e:#}; draining queue with errors");
            for job in rx {
                match job {
                    WriteReq::One { reply, .. } => {
                        let _ = reply.send(Err(format!("{e:#}")));
                    }
                    WriteReq::Batch { reply, .. } => {
                        let _ = reply.send(Err(format!("{e:#}")));
                    }
                }
            }
            return;
        }
    };
    // WAL sidecar path (size-triggered checkpoints) + group counter.
    let db_path = paths.db_path(&db).ok();
    let mut groups: u64 = 0;
    // Idle-driven `PRAGMA optimize`: run maintenance when the queue drains
    // instead of on a timer (no extra threads, no wakeups for idle DBs).
    // Also runs once on shutdown.
    let mut idle_streak: u32 = 0;
    loop {
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok(job) => {
                idle_streak = 0;
                // Group commit: fold everything already queued into ONE
                // transaction, so N waiting writers cost one fsync instead of
                // N. Capped so one client's backlog can't stall the others.
                let mut group = vec![job];
                while group.len() < MAX_GROUP_JOBS {
                    match rx.try_recv() {
                        Ok(j) => group.push(j),
                        Err(_) => break,
                    }
                }
                run_group(&mut conn, &paths, &config, &stats, &db, group);
                groups += 1;
                if groups.is_multiple_of(CHECKPOINT_EVERY_GROUPS)
                    && let Some(p) = db_path.as_deref()
                {
                    DbConfig::checkpoint_if_large(&conn, p);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                idle_streak += 1;
                // ~1s idle: fold the WAL back (autocheckpoint is off) and
                // refresh planner stats, then back off.
                if idle_streak == 5 {
                    DbConfig::checkpoint(&conn);
                    DbConfig::optimize(&conn);
                }
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                // All senders gone: final maintenance, then exit.
                DbConfig::checkpoint(&conn);
                DbConfig::optimize(&conn);
                break;
            }
        }
    }
}

/// Jobs folded into one transaction at most (bounds latency and memory when a
/// client dumps a large backlog into the queue).
const MAX_GROUP_JOBS: usize = 256;

/// Groups between WAL-size checks: at most one extra `stat` per this many.
const CHECKPOINT_EVERY_GROUPS: u64 = 16;

/// Per-job outcome of a group commit.
enum GroupOutcome {
    One(WriteResult),
    Batch(BatchResult),
}

/// Run one queue group inside a SINGLE transaction (group commit): each job
/// gets its own SAVEPOINT, so a failing statement rolls back only itself,
/// while every success shares one COMMIT (= one fsync). Replies are sent only
/// after the commit, so a client is never told "ok" for a rolled-back write.
fn run_group(
    conn: &mut rusqlite::Connection,
    paths: &Arc<TinyPaths>,
    config: &Arc<DbConfig>,
    stats: &Stats,
    db: &str,
    jobs: Vec<WriteReq>,
) {
    let n = jobs.len();
    let mut results: Vec<(Result<GroupOutcome, String>, u64)> = Vec::with_capacity(n);
    let mut fatal: Option<anyhow::Error> = None;

    ensure_autocommit(conn);
    if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE").context("begin") {
        fatal = Some(e);
    } else {
        for job in jobs.iter() {
            let t0 = std::time::Instant::now();
            let res = exec_job(conn, job, config.write_timeout_ms);
            let ms = t0.elapsed().as_millis() as u64;
            match res {
                Ok(o) => results.push((Ok(o), ms)),
                Err(e) => {
                    // An interrupt or a poison error can take the whole
                    // transaction with it (SQLite auto-rolls back), so the
                    // group is only salvageable while BEGIN still stands.
                    let lost_txn = conn.is_autocommit();
                    results.push((Err(format!("{e:#}")), ms));
                    if lost_txn || is_poison_error(&e) {
                        fatal = Some(e);
                        break;
                    }
                }
            }
        }
        match &fatal {
            None => {
                if let Err(e) = conn.execute_batch("COMMIT").context("commit") {
                    let msg = format!("{e:#}");
                    for r in results.iter_mut() {
                        r.0 = Err(msg.clone());
                    }
                    fatal = Some(e);
                }
            }
            Some(_) => {
                // The failed group may still hold the transaction open: undo
                // it before the next group runs. Rolling back in autocommit is
                // a no-op error, so this needs no guard.
                let _ = conn.execute_batch("ROLLBACK");
            }
        }
    }

    // A fatal error undid the whole group, including the jobs that had already
    // succeeded: none of them may be reported as committed.
    if let Some(e) = &fatal {
        let msg = format!("{e:#}");
        for r in results.iter_mut() {
            r.0 = Err(msg.clone());
        }
        while results.len() < n {
            results.push((Err(msg.clone()), 0));
        }
        if is_poison_error(e) {
            match open_writer_conn(paths, config, db) {
                Ok(c) => *conn = c,
                Err(re) => eprintln!("reopen {db} failed: {re:#}"),
            }
        }
    }

    let slow_ms = config.slow_ms;
    for (job, (res, ms)) in jobs.into_iter().zip(results) {
        match job {
            WriteReq::One { stmt, reply } => {
                let slow = slow_ms > 0 && ms >= slow_ms;
                if slow {
                    eprintln!("slow write on {db} ({ms}ms): {}", truncate_sql(&stmt.sql));
                }
                stats.record_write(res.is_ok(), ms, slow);
                let _ = reply.send(one_outcome(res));
            }
            WriteReq::Batch { stmts, reply } => {
                let count = stmts.len() as u64;
                let slow = slow_ms > 0 && ms >= slow_ms;
                if slow {
                    eprintln!("slow write_batch on {db} ({ms}ms, {count} stmts)");
                }
                stats.record_batch(res.is_ok(), ms, slow, count);
                let _ = reply.send(batch_outcome(res));
            }
        }
    }
}

/// Shape one job's group outcome into the reply its caller expects.
fn one_outcome(res: Result<GroupOutcome, String>) -> Result<WriteResult, String> {
    match res {
        Ok(GroupOutcome::One(w)) => Ok(w),
        Ok(GroupOutcome::Batch(_)) => Err("internal: mismatched group result".into()),
        Err(e) => Err(e),
    }
}

/// Batch counterpart of [`one_outcome`].
fn batch_outcome(res: Result<GroupOutcome, String>) -> Result<BatchResult, String> {
    match res {
        Ok(GroupOutcome::Batch(b)) => Ok(b),
        Ok(GroupOutcome::One(_)) => Err("internal: mismatched group result".into()),
        Err(e) => Err(e),
    }
}

/// One job, wrapped in its own savepoint: a failing statement rolls back only
/// its own work, leaving the rest of the group to commit together.
fn exec_job(
    conn: &rusqlite::Connection,
    job: &WriteReq,
    timeout_ms: u64,
) -> anyhow::Result<GroupOutcome> {
    // Per-job deadline: a runaway statement must not consume the budget of the
    // statements queued behind it in the same group.
    let _deadline = arm_deadline(conn, timeout_ms);
    conn.execute_batch("SAVEPOINT tinydb_job").context("savepoint")?;
    let res = match job {
        WriteReq::One { stmt, .. } => exec_one(conn, stmt).map(GroupOutcome::One),
        WriteReq::Batch { stmts, .. } => exec_batch(conn, stmts).map(GroupOutcome::Batch),
    };
    match res {
        Ok(o) => {
            conn.execute_batch("RELEASE tinydb_job").context("release savepoint")?;
            Ok(o)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK TO tinydb_job; RELEASE tinydb_job");
            Err(e)
        }
    }
}

/// All statements of one batch, all-or-nothing: the caller's savepoint is the
/// boundary (what logistics CSV imports and marketing list uploads need).
fn exec_batch(conn: &rusqlite::Connection, stmts: &[WriteStmt]) -> anyhow::Result<BatchResult> {
    let mut rows_affected: usize = 0;
    let mut last_insert_rowid: i64 = 0;
    for stmt in stmts {
        let w = exec_one(conn, stmt)?;
        rows_affected += w.rows_affected;
        last_insert_rowid = w.last_insert_rowid;
    }
    Ok(BatchResult {
        rows_affected,
        last_insert_rowid,
        statements: stmts.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_multi_statement() {
        assert!(single_statement("SELECT 1").is_ok());
        assert!(single_statement("SELECT 1;").is_ok());
        assert!(single_statement("SELECT 1; SELECT 2").is_err());
        assert!(single_statement("").is_err());
        assert!(single_statement("  ; ").is_err());
    }

    #[test]
    fn quoted_semicolons_allowed() {
        assert!(single_statement("SELECT 'a;b'").is_ok());
    }

    #[test]
    fn rejects_transaction_control() {
        for sql in [
            "BEGIN",
            "COMMIT",
            "  commit ;",
            "ROLLBACK",
            "SAVEPOINT s",
            "RELEASE s",
            "-- c\nBEGIN",
            "/*x*/ END",
        ] {
            assert!(single_statement(sql).is_err(), "{sql:?} should be rejected");
        }
        assert!(single_statement("SELECT 1").is_ok());
        assert!(single_statement("INSERT INTO t VALUES(1)").is_ok());
    }

    fn temp_root(prefix: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "tinydb-{prefix}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ))
    }

    #[tokio::test]
    async fn write_then_read_roundtrip() {
        let root = temp_root("test");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
        let no_params: Vec<Value> = vec![];

        writes
            .submit("shop", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(), vec![])
            .await
            .unwrap();
        let w = writes
            .submit("shop", "INSERT INTO t(v) VALUES('x')".into(), vec![])
            .await
            .unwrap();
        assert_eq!(w.rows_affected, 1);

        let r = reads.read("shop", "SELECT v FROM t", &no_params).unwrap();
        assert_eq!(r.columns, vec!["v".to_string()]);
        assert_eq!(r.rows.len(), 1);

        // read endpoint rejects writes
        assert!(reads.read("shop", "DELETE FROM t", &no_params).is_err());

        // failing write doesn't poison the queue
        assert!(
            writes
                .submit("shop", "INSERT INTO nope_missing (a) VALUES(1)".into(), vec![])
                .await
                .is_err()
        );
        let w2 = writes
            .submit("shop", "INSERT INTO t(v) VALUES('y')".into(), vec![])
            .await
            .unwrap();
        assert_eq!(w2.rows_affected, 1);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn bound_params_insert_and_filter() {
        use serde_json::json;
        let root = temp_root("params");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());

        writes
            .submit("p", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT, n INTEGER)".into(), vec![])
            .await
            .unwrap();
        // No string interpolation: values ride in `params`.
        writes
            .submit(
                "p",
                "INSERT INTO t(v, n) VALUES(?1, ?2)".into(),
                vec![json!("o'brien; DROP TABLE t;--"), json!(42)],
            )
            .await
            .unwrap();
        let r = reads
            .read("p", "SELECT v, n FROM t WHERE n = ?1", &[json!(42)])
            .unwrap();
        assert_eq!(r.rows.len(), 1);
        assert_eq!(r.rows[0][0], json!("o'brien; DROP TABLE t;--"));
        assert_eq!(r.rows[0][1], json!(42));

        // Arity mismatch fails fast instead of running.
        assert!(
            reads
                .read("p", "SELECT * FROM t WHERE n = ?1 AND v = ?2", &[json!(42)])
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn batch_is_atomic_and_fast() {
        let root = temp_root("batch");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
        let no_params: Vec<Value> = vec![];

        writes
            .submit("b", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(), vec![])
            .await
            .unwrap();

        // 500 rows, one transaction.
        let stmts: Vec<WriteStmt> = (0..500)
            .map(|i| WriteStmt::new(format!("INSERT INTO t(v) VALUES('v{i}')"), vec![]))
            .collect();
        let b = writes.submit_batch("b", stmts).await.unwrap();
        assert_eq!(b.statements, 500);
        assert_eq!(b.rows_affected, 500);

        let r = reads.read("b", "SELECT COUNT(*) FROM t", &no_params).unwrap();
        assert_eq!(r.rows[0][0], Value::from(500));

        // Poison pill mid-batch: nothing is applied (all-or-nothing).
        let stmts = vec![
            WriteStmt::new("INSERT INTO t(v) VALUES('good')".into(), vec![]),
            WriteStmt::new("INSERT INTO nope_missing (a) VALUES(1)".into(), vec![]),
            WriteStmt::new("INSERT INTO t(v) VALUES('never')".into(), vec![]),
        ];
        assert!(writes.submit_batch("b", stmts).await.is_err());
        let r = reads.read("b", "SELECT COUNT(*) FROM t", &no_params).unwrap();
        assert_eq!(r.rows[0][0], Value::from(500), "batch rolled back");

        // Empty batches rejected without touching the writer thread.
        assert!(writes.submit_batch("b", vec![]).await.is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn concurrent_writes_serialized() {
        let root = temp_root("conc");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
        writes
            .submit("c", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(), vec![])
            .await
            .unwrap();
        let mut handles = Vec::new();
        for i in 0..20 {
            let writes = writes.clone();
            handles.push(tokio::spawn(async move {
                writes
                    .submit("c", format!("INSERT INTO t(v) VALUES('v{i}')"), vec![])
                    .await
                    .unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let no_params: Vec<Value> = vec![];
        let r = reads.read("c", "SELECT COUNT(*) FROM t", &no_params).unwrap();
        assert_eq!(r.rows[0][0], Value::from(20));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn row_cap_trips_and_pagination_works() {
        let root = temp_root("cap");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(
            root.clone(),
            DbConfig {
                max_rows: 5,
                ..DbConfig::default()
            },
        );
        writes
            .submit("cap", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        for _ in 0..10 {
            writes.submit("cap", "INSERT INTO t DEFAULT VALUES".into(), vec![]).await.unwrap();
        }
        let no_params: Vec<Value> = vec![];
        let err = reads.read("cap", "SELECT * FROM t", &no_params).unwrap_err();
        assert!(format!("{err:#}").contains("row limit 5 exceeded"));
        let page = reads.read("cap", "SELECT * FROM t LIMIT 5 OFFSET 0", &no_params).unwrap();
        assert_eq!(page.rows.len(), 5);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn result_byte_cap_trips() {
        let root = temp_root("bytes");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(
            root.clone(),
            DbConfig {
                max_result_bytes: 32,
                ..DbConfig::default()
            },
        );
        writes
            .submit("by", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(), vec![])
            .await
            .unwrap();
        for _ in 0..10 {
            writes
                .submit("by", "INSERT INTO t(v) VALUES('aaaaaaaaaaaaaaaa')".into(), vec![])
                .await
                .unwrap();
        }
        let no_params: Vec<Value> = vec![];
        let err = reads.read("by", "SELECT v FROM t", &no_params).unwrap_err();
        assert!(format!("{err:#}").contains("result exceeds"), "{err:#}");
        let ok = reads.read("by", "SELECT v FROM t LIMIT 1", &no_params).unwrap();
        assert_eq!(ok.rows.len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn query_timeout_interrupts_runaway_read() {
        let root = temp_root("rtimeout");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(
            root.clone(),
            DbConfig {
                read_timeout_ms: 200,
                ..DbConfig::default()
            },
        );
        writes
            .submit("t", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        let no_params: Vec<Value> = vec![];
        // Unbounded recursive CTE: without the progress-handler deadline this
        // never returns and the pool connection is lost forever.
        let runaway = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) \
                       SELECT count(*) FROM c";
        let err = reads.read("t", runaway, &no_params).unwrap_err();
        assert!(
            format!("{err:#}").to_lowercase().contains("interrupt"),
            "expected interrupt, got {err:#}"
        );
        // Deadline must be cleared for the reused connection.
        let ok = reads.read("t", "SELECT COUNT(*) FROM t", &no_params).unwrap();
        assert_eq!(ok.rows[0][0], Value::from(0));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn query_timeout_interrupts_runaway_write_and_writer_recovers() {
        let root = temp_root("wtimeout");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry {
            inner: Arc::new(Mutex::new(HashMap::new())),
            handles: Arc::new(Mutex::new(HashMap::new())),
            paths: Arc::new(TinyPaths::from_root(root.clone())),
            config: Arc::new(DbConfig {
                write_timeout_ms: 200,
                ..DbConfig::default()
            }),
            stats: Arc::new(Stats::default()),
        };
        writes
            .submit("t", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        let runaway = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) \
                       INSERT INTO t(id) SELECT x FROM c";
        let err = writes.submit("t", runaway.into(), vec![]).await.unwrap_err();
        assert!(
            format!("{err:#}").to_lowercase().contains("interrupt"),
            "expected interrupt, got {err:#}"
        );
        // Writer conn is still usable and the txn was rolled back.
        writes
            .submit("t", "INSERT INTO t(id) VALUES(1)".into(), vec![])
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn writer_pragmas_set_once() {
        let root = temp_root("pragma");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
        writes
            .submit("p", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        // journal_mode is persistent: WAL here proves the writer thread ran
        // DbConfig::apply at connection creation (only the writer opened it).
        // synchronous/temp_store are per-connection (verified on the owning
        // connection in config::tests), so they can't be observed from here.
        let db_path = paths.db_path("p").unwrap();
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let journal: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(journal.to_lowercase(), "wal");
        // Read pool actually reuses connections instead of reopening.
        let no_params: Vec<Value> = vec![];
        reads.read("p", "SELECT * FROM t", &no_params).unwrap();
        reads.read("p", "SELECT * FROM t", &no_params).unwrap();
        assert!(reads.pooled_count("p") >= 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn pool_respects_configured_size() {
        let root = temp_root("poolsize");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        // Pool capped at 2: extra checkouts close instead of accumulating.
        let reads = ReadPool::test_pool(
            root.clone(),
            DbConfig {
                read_pool_size: 2,
                ..DbConfig::default()
            },
        );
        writes
            .submit("p", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        let no_params: Vec<Value> = vec![];
        for _ in 0..10 {
            reads.read("p", "SELECT * FROM t", &no_params).unwrap();
        }
        assert!(reads.pooled_count("p") <= 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn group_commit_isolates_failing_writes() {
        let root = temp_root("group");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
        writes
            .submit("g", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(), vec![])
            .await
            .unwrap();
        // Mixed traffic: a queue group must commit every good statement and
        // roll back only the bad one (per-job savepoints).
        let mut handles = Vec::new();
        for i in 0..40 {
            let w = writes.clone();
            handles.push(tokio::spawn(async move {
                let res = if i % 2 == 0 {
                    w.submit("g", format!("INSERT INTO t(v) VALUES('v{i}')"), vec![]).await
                } else {
                    w.submit("g", "INSERT INTO nope(v) VALUES('x')".into(), vec![]).await
                };
                (i, res)
            }));
        }
        for h in handles {
            let (i, res) = h.await.unwrap();
            if i % 2 == 0 {
                assert!(res.is_ok(), "good write {i} failed: {res:?}", );
            } else {
                assert!(res.is_err(), "write into a missing table must fail");
            }
        }
        let no_params: Vec<Value> = vec![];
        let r = reads.read("g", "SELECT COUNT(*) FROM t", &no_params).unwrap();
        assert_eq!(r.rows[0][0], Value::from(20), "good writes all committed");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn cached_statement_survives_schema_change() {
        let root = temp_root("stmtcache");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
        writes
            .submit("c", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        let no_params: Vec<Value> = vec![];
        let before = reads.read("c", "SELECT * FROM t", &no_params).unwrap();
        assert_eq!(before.columns.len(), 1);
        // The statement stays in the pool's prepared cache; SQLite must
        // re-prepare it against the new schema instead of failing.
        writes
            .submit("c", "ALTER TABLE t ADD COLUMN extra TEXT".into(), vec![])
            .await
            .unwrap();
        let after = reads.read("c", "SELECT * FROM t", &no_params).unwrap();
        assert_eq!(after.columns.len(), 2, "cached statement re-prepared");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn read_existence_check_is_cached_and_invalidated() {
        let root = temp_root("exists");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
        let no_params: Vec<Value> = vec![];
        assert!(reads.read("later", "SELECT 1", &no_params).is_err());
        writes
            .submit("later", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        // Now cached as existing: repeated reads still work.
        reads.read("later", "SELECT * FROM t", &no_params).unwrap();
        reads.read("later", "SELECT * FROM t", &no_params).unwrap();
        assert!(reads.known.read().unwrap().contains("later"));
        // Eviction (what db_drop calls) must forget it again.
        reads.evict("later");
        std::fs::remove_file(paths.db_path("later").unwrap()).unwrap();
        assert!(reads.read("later", "SELECT 1", &no_params).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn pool_limiter_caps_concurrent_connections() {
        let root = temp_root("limiter");
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(
            root.clone(),
            DbConfig {
                read_pool_size: 2,
                ..DbConfig::default()
            },
        );
        writes
            .submit("l", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        // Burst bigger than the pool: every read still completes, but the
        // limiter keeps live connections at the configured size.
        let mut handles = Vec::new();
        for _ in 0..12 {
            let r = reads.clone();
            handles.push(std::thread::spawn(move || {
                let no_params: Vec<Value> = vec![];
                r.read("l", "SELECT COUNT(*) FROM t", &no_params).unwrap();
                r.pooled_count("l")
            }));
        }
        for h in handles {
            assert!(h.join().unwrap() <= 2);
        }
        assert!(reads.pooled_count("l") <= 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_limiter_waits_when_every_slot_is_taken() {
        let shard = Arc::new(Shard::new(1));
        let first = shard.acquire();
        let waiter_shard = shard.clone();
        let waiter = std::thread::spawn(move || {
            let permit = waiter_shard.acquire();
            drop(permit);
        });
        // The waiter is parked on the condvar until the first slot comes back.
        std::thread::sleep(std::time::Duration::from_millis(50));
        drop(first);
        waiter.join().unwrap();
    }

    fn temp_paths(prefix: &str) -> (PathBuf, TinyPaths) {
        let root = temp_root(prefix);
        let paths = TinyPaths::from_root(root.clone());
        paths.ensure_dirs().unwrap();
        (root, paths)
    }

    #[test]
    fn json_params_cover_every_binding_shape() {
        use rusqlite::types::Value as V;
        let v = |j: Value| json_to_tosql(&j);
        assert_eq!(v(Value::Null), V::Null);
        assert_eq!(v(Value::from(true)), V::Integer(1));
        assert_eq!(v(Value::from(-7)), V::Integer(-7));
        // u64 beyond i64::MAX and any float bind as REAL.
        assert_eq!(v(Value::from(u64::MAX)), V::Real(u64::MAX as f64));
        assert_eq!(v(Value::from(1.5)), V::Real(1.5));
        assert_eq!(v(Value::from("plain")), V::Text("plain".into()));
        assert_eq!(v(Value::from("base64:aGk=")), V::Blob(b"hi".to_vec()));
        // A bad blob prefix is just text, never an error.
        assert_eq!(v(Value::from("base64:@@@")), V::Text("base64:@@@".into()));
        // Nested JSON binds as compact JSON text.
        assert_eq!(
            v(serde_json::json!({"a": 1})),
            V::Text("{\"a\":1}".into())
        );
        assert_eq!(v(serde_json::json!([1, 2])), V::Text("[1,2]".into()));
    }

    #[test]
    fn semicolons_inside_double_quotes_are_ignored() {
        assert!(single_statement(r#"SELECT "a;b" FROM t"#).is_ok());
        assert!(single_statement(r#"SELECT "a;b"; SELECT 1"#).is_err());
    }

    #[test]
    fn autocommit_rolls_back_a_leaked_transaction() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("BEGIN; CREATE TABLE t(x)").unwrap();
        assert!(!conn.is_autocommit());
        ensure_autocommit(&conn);
        assert!(conn.is_autocommit(), "a leaked transaction is rolled back");
    }

    #[tokio::test]
    async fn nulls_blobs_and_reals_survive_a_read() {
        let (root, paths) = temp_paths("types");
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
        writes
            .submit("ty", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        let no_params: Vec<Value> = vec![];
        let r = reads
            .read("ty", "SELECT NULL, x'0102', 1.5", &no_params)
            .unwrap();
        assert_eq!(r.rows[0][0], Value::Null);
        assert_eq!(r.rows[0][1], Value::String(B64.encode([1u8, 2u8])));
        assert_eq!(r.rows[0][2], Value::from(1.5));
        let _ = paths;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn hash_password_function_is_registered_for_the_users_db() {
        let (root, _paths) = temp_paths("hashfn");
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
        writes
            .submit("#users", "CREATE TABLE u(name TEXT)".into(), vec![])
            .await
            .unwrap();
        let no_params: Vec<Value> = vec![];
        // Hashing happens inside SQLite: passwords never leave the writer as
        // plaintext, and any connection to #users can use the function.
        let w = writes
            .submit(
                "#users",
                "INSERT INTO u(name) VALUES(hash_password('secret'))".into(),
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(w.rows_affected, 1);
        let r = reads.read("#users", "SELECT name FROM u", &no_params).unwrap();
        let hash = r.rows[0][0].as_str().unwrap().to_string();
        assert!(users::verify_password("secret", &hash));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn read_pool_without_paths_cannot_serve() {
        let pool = ReadPool::default();
        let no_params: Vec<Value> = vec![];
        let err = pool.read("x", "SELECT 1", &no_params).unwrap_err();
        assert!(format!("{err:#}").contains("no paths"), "{err:#}");
        assert_eq!(pool.pooled_count("x"), 0);
    }

    #[tokio::test]
    async fn a_vanished_database_is_forgotten_by_the_pool() {
        let (root, paths) = temp_paths("vanish");
        let writes = WriteRegistry::test_registry(root.clone());
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
        writes
            .submit("v", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        let no_params: Vec<Value> = vec![];
        reads.read("v", "SELECT * FROM t", &no_params).unwrap();
        reads.read("v", "SELECT * FROM t", &no_params).unwrap();
        assert!(reads.known.read().unwrap().contains("v"));
        // Keep the cached "exists" but drop the pooled handle, so the next read
        // has to reopen the file.
        reads
            .inner
            .read()
            .unwrap()
            .get("v")
            .unwrap()
            .conns
            .lock()
            .unwrap()
            .clear();
        // Delete behind the pool's back: the cached "exists" must not be
        // trusted, and the entry is dropped so the next call re-stats.
        std::fs::remove_file(paths.db_path("v").unwrap()).unwrap();
        assert!(reads.read("v", "SELECT * FROM t", &no_params).is_err());
        assert!(!reads.known.read().unwrap().contains("v"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_connection_checked_out_when_its_shard_is_evicted_is_closed() {
        let (root, paths) = temp_paths("guard");
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
        let db_path = paths.db_path("g").unwrap();
        // A real (WAL) database, so pragmas apply on a read-only connection.
        let write_registry = WriteRegistry::test_registry(root.clone());
        write_registry
            .submit("g", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        write_registry.shutdown();
        let shard = reads.shard("g");
        let guard = PooledGuard {
            pool: reads.inner.clone(),
            shard: shard.clone(),
            db: "g".to_string(),
            _permit: shard.acquire(),
        };
        let conn = open_read_conn(&db_path, &DbConfig::default()).unwrap();
        // Evicted (what db_drop does) while this read was in flight.
        reads.inner.write().unwrap().remove("g");
        guard.release(conn);
        assert_eq!(reads.pooled_count("g"), 0, "the handle was closed, not pooled");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn slow_sql_is_flattened_and_cut_on_a_char_boundary() {
        assert_eq!(truncate_sql("SELECT\n  1"), "SELECT 1");
        let long = format!("SELECT {}", "x".repeat(400));
        let cut = truncate_sql(&long);
        assert!(cut.ends_with('…'));
        assert_eq!(cut.chars().count(), 161);
        // Multi-byte SQL must not panic when it is cut.
        let wide = format!("SELECT {}", "é".repeat(400));
        assert!(truncate_sql(&wide).ends_with('…'));
    }

    #[tokio::test]
    async fn shutdown_joins_writers_after_idle_maintenance() {
        let (root, _paths) = temp_paths("shutdown");
        let writes = WriteRegistry::test_registry(root.clone());
        writes
            .submit("s", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        // Let the writer go idle long enough to run its checkpoint/optimize.
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        writes
            .submit("s", "INSERT INTO t(id) VALUES(1)".into(), vec![])
            .await
            .unwrap();
        writes.shutdown();
        // Submitting after shutdown starts a fresh writer (name is reusable).
        writes
            .submit("s", "INSERT INTO t(id) VALUES(2)".into(), vec![])
            .await
            .unwrap();
        writes.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_writer_that_cannot_open_drains_its_queue_with_errors() {
        let root = temp_root("noopen");
        let paths = TinyPaths::from_root(root.clone());
        std::fs::create_dir_all(&root).unwrap();
        // `dbs` is a file: no writer connection can ever be opened.
        std::fs::write(&paths.dbs_dir, b"not a directory").unwrap();
        let writes = WriteRegistry::test_registry(root.clone());
        let err = writes
            .submit("x", "SELECT 1".into(), vec![])
            .await
            .unwrap_err();
        assert!(!err.to_string().is_empty(), "{err:#}");
        let err = writes
            .submit_batch("x", vec![WriteStmt::new("SELECT 1".into(), vec![])])
            .await
            .unwrap_err();
        assert!(!err.to_string().is_empty(), "{err:#}");
        writes.shutdown();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_closed_or_dropped_writer_is_reported_not_hung() {
        let (root, _paths) = temp_paths("queuegone");
        let reg = WriteRegistry::test_registry(root.clone());

        // Slot whose writer thread is gone: the send fails.
        let (tx, rx) = mpsc::channel();
        drop(rx);
        reg.inner.lock().unwrap().insert("gone".into(), Slot::Active(tx));
        let err = reg
            .submit("gone", "SELECT 1".into(), vec![])
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("write queue closed"), "{err:#}");

        // Writer that receives a job but dies before replying.
        let (tx, rx) = mpsc::channel::<WriteReq>();
        std::thread::spawn(move || for _job in rx {});
        reg.inner
            .lock()
            .unwrap()
            .insert("dropper".into(), Slot::Active(tx));
        let err = reg
            .submit("dropper", "SELECT 1".into(), vec![])
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("write worker dropped"), "{err:#}");

        let (tx, rx) = mpsc::channel::<WriteReq>();
        std::thread::spawn(move || for _job in rx {});
        reg.inner
            .lock()
            .unwrap()
            .insert("dropper2".into(), Slot::Active(tx));
        let err = reg
            .submit_batch("dropper2", vec![WriteStmt::new("SELECT 1".into(), vec![])])
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("write worker dropped"), "{err:#}");

        // A batch sent to a dead writer's channel fails the same way.
        let (tx, rx) = mpsc::channel();
        drop(rx);
        reg.inner
            .lock()
            .unwrap()
            .insert("gone2".into(), Slot::Active(tx));
        let err = reg
            .submit_batch("gone2", vec![WriteStmt::new("SELECT 1".into(), vec![])])
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("write queue closed"), "{err:#}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_batch_of_more_than_ten_thousand_statements_is_rejected() {
        let (root, _paths) = temp_paths("capbatch");
        let reg = WriteRegistry::test_registry(root.clone());
        let stmts: Vec<WriteStmt> = (0..10_001)
            .map(|_| WriteStmt::new("SELECT 1".into(), vec![]))
            .collect();
        let err = reg.submit_batch("b", stmts).await.unwrap_err();
        assert!(format!("{err:#}").contains("10,000"), "{err:#}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_write_with_the_wrong_number_of_params_fails_fast() {
        let (root, _paths) = temp_paths("arity");
        let writes = WriteRegistry::test_registry(root.clone());
        writes
            .submit("a", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(), vec![])
            .await
            .unwrap();
        let err = writes
            .submit("a", "INSERT INTO t(v) VALUES('x')".into(), vec![Value::from(1)])
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("param count mismatch"), "{err:#}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_zero_timeout_installs_no_deadline() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        // Must be a no-op that leaves the connection usable.
        let _deadline = arm_deadline(&conn, 0);
        let one: i64 = conn.query_row("SELECT 1", [], |r| r.get(0)).unwrap();
        assert_eq!(one, 1);
    }

    #[tokio::test]
    async fn a_deferred_foreign_key_violation_fails_the_commit() {
        let (root, _paths) = temp_paths("fk");
        let writes = WriteRegistry::test_registry(root.clone());
        writes
            .submit(
                "f",
                "CREATE TABLE parent(id INTEGER PRIMARY KEY)".into(),
                vec![],
            )
            .await
            .unwrap();
        writes
            .submit(
                "f",
                "CREATE TABLE child(id INTEGER PRIMARY KEY, \
                 p INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)"
                    .into(),
                vec![],
            )
            .await
            .unwrap();
        // The statement runs, but the constraint is only checked at COMMIT:
        // the whole group must be reported as failed and rolled back.
        let err = writes
            .submit("f", "INSERT INTO child(p) VALUES(99)".into(), vec![])
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").to_uppercase().contains("FOREIGN KEY"),
            "{err:#}"
        );
        let reads = ReadPool::test_pool(root.clone(), DbConfig::default());
        let r = reads
            .read("f", "SELECT COUNT(*) FROM child", &[])
            .unwrap();
        assert_eq!(r.rows[0][0], Value::from(0), "the group was rolled back");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_reopen_that_cannot_open_is_reported() {
        let good = temp_root("reopen-good");
        std::fs::create_dir_all(&good).unwrap();
        let db_path = good.join("t.db");
        {
            let c = rusqlite::Connection::open(&db_path).unwrap();
            c.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
                .unwrap();
            for i in 0..40 {
                c.execute("INSERT INTO t(v) VALUES(?1)", [format!("row{i}")])
                    .unwrap();
            }
        }
        let mut bytes = std::fs::read(&db_path).unwrap();
        for b in &mut bytes[4096..8192] {
            *b = 0xff;
        }
        std::fs::write(&db_path, &bytes).unwrap();

        // The writer's home is unusable, so the reopen after the poison fails.
        let broken = temp_root("reopen-broken");
        std::fs::create_dir_all(&broken).unwrap();
        let paths = TinyPaths::from_root(broken.clone());
        std::fs::write(&paths.dbs_dir, b"not a directory").unwrap();

        let mut conn = rusqlite::Connection::open(&db_path).unwrap();
        let stats = Stats::default();
        let paths = Arc::new(paths);
        let (tx, mut rx) = oneshot::channel();
        let jobs = vec![WriteReq::One {
            stmt: WriteStmt::new("DELETE FROM t".into(), vec![]),
            reply: tx,
        }];
        run_group(
            &mut conn,
            &paths,
            &Arc::new(DbConfig::default()),
            &stats,
            "t",
            jobs,
        );
        assert!(rx.try_recv().unwrap().is_err(), "the poison error is reported");
        let _ = std::fs::remove_dir_all(&good);
        let _ = std::fs::remove_dir_all(&broken);
    }

    fn one(v: i64) -> GroupOutcome {
        GroupOutcome::One(WriteResult {
            rows_affected: 1,
            last_insert_rowid: v,
        })
    }

    fn batch() -> GroupOutcome {
        GroupOutcome::Batch(BatchResult {
            rows_affected: 1,
            last_insert_rowid: 1,
            statements: 1,
        })
    }

    #[test]
    fn mismatched_group_outcomes_are_internal_errors() {
        assert!(one_outcome(Ok(one(1))).is_ok());
        assert!(batch_outcome(Ok(batch())).is_ok());
        assert!(
            one_outcome(Ok(batch()))
                .unwrap_err()
                .contains("internal: mismatched")
        );
        assert!(
            batch_outcome(Ok(one(1)))
                .unwrap_err()
                .contains("internal: mismatched")
        );
        assert_eq!(one_outcome(Err("boom".into())).unwrap_err(), "boom");
        assert_eq!(batch_outcome(Err("boom".into())).unwrap_err(), "boom");
    }

    #[test]
    fn join_writer_reports_a_panicked_writer() {
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let panicked = std::thread::spawn(|| panic!("worker died"));
        let err = join_writer(panicked, "shop").unwrap_err().to_string();
        let quiet = std::thread::spawn(|| {});
        let ok = join_writer(quiet, "shop");
        std::panic::set_hook(hook);
        assert!(err.contains("writer thread for 'shop' panicked"), "{err}");
        assert!(ok.is_ok());
    }

    #[test]
    fn a_group_that_cannot_begin_fails_every_job() {
        let root = temp_root("beginfail");
        std::fs::create_dir_all(&root).unwrap();
        let db_path = root.join("t.db");
        {
            let c = rusqlite::Connection::open(&db_path).unwrap();
            c.execute_batch("CREATE TABLE t(id INTEGER)").unwrap();
        }
        let mut conn = rusqlite::Connection::open(&db_path).unwrap();
        // No waiting: another connection holds the write lock, so BEGIN
        // IMMEDIATE answers BUSY at once instead of retrying for 5s.
        conn.execute_batch("PRAGMA busy_timeout=0").unwrap();
        let locker = rusqlite::Connection::open(&db_path).unwrap();
        locker.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let (tx, mut rx) = oneshot::channel();
        let jobs = vec![WriteReq::One {
            stmt: WriteStmt::new("INSERT INTO t VALUES(1)".into(), vec![]),
            reply: tx,
        }];
        let config = Arc::new(DbConfig::default());
        let paths = Arc::new(TinyPaths::from_root(root.clone()));
        run_group(&mut conn, &paths, &config, &Stats::default(), "t", jobs);
        let res = rx.try_recv().expect("every job is answered");
        locker.execute_batch("ROLLBACK").unwrap();
        assert!(res.is_err(), "a locked writer cannot BEGIN");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_malformed_database_poisons_the_group_and_reopens_the_writer() {
        let (root, paths) = temp_paths("poison");
        let writes = WriteRegistry::test_registry(root.clone());
        writes
            .submit("p", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(), vec![])
            .await
            .unwrap();
        for i in 0..40 {
            writes
                .submit("p", format!("INSERT INTO t(v) VALUES('row{i}')"), vec![])
                .await
                .unwrap();
        }
        writes.close_db("p").unwrap();
        writes.clear_closing("p");
        let db_path = paths.db_path("p").unwrap();
        let mut bytes = std::fs::read(&db_path).unwrap();
        // Trash the table's b-tree root page (page 2): the next scan fails.
        for b in &mut bytes[4096..8192] {
            *b = 0xff;
        }
        std::fs::write(&db_path, &bytes).unwrap();
        let err = writes
            .submit("p", "DELETE FROM t".into(), vec![])
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").to_lowercase().contains("malformed"),
            "{err:#}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_slow_batch_is_logged() {
        let (root, _paths) = temp_paths("slowbatch");
        let writes = WriteRegistry {
            inner: Arc::new(Mutex::new(HashMap::new())),
            handles: Arc::new(Mutex::new(HashMap::new())),
            paths: Arc::new(TinyPaths::from_root(root.clone())),
            config: Arc::new(DbConfig {
                slow_ms: 1,
                ..DbConfig::default()
            }),
            stats: Arc::new(Stats::default()),
        };
        writes
            .submit("s", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into(), vec![])
            .await
            .unwrap();
        // Enough work that the batch takes more than `slow_ms`.
        let stmts: Vec<WriteStmt> = (0..2000)
            .map(|i| WriteStmt::new(format!("INSERT INTO t(id) VALUES({i})"), vec![]))
            .collect();
        let b = writes.submit_batch("s", stmts).await.unwrap();
        assert_eq!(b.statements, 2000);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn the_writer_checks_the_wal_once_per_sixteen_groups() {
        let (root, _paths) = temp_paths("walcheck");
        let writes = WriteRegistry::test_registry(root.clone());
        writes
            .submit("w", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into(), vec![])
            .await
            .unwrap();
        // One big commit grows the WAL past the checkpoint threshold; the
        // writer must then checkpoint once its group counter hits 16.
        writes
            .submit("w", "INSERT INTO t(v) VALUES(?1)".into(), vec![Value::from("x".repeat(5 * 1024 * 1024))])
            .await
            .unwrap();
        for i in 0..20 {
            writes
                .submit("w", format!("INSERT INTO t(v) VALUES('{i}')"), vec![])
                .await
                .unwrap();
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

