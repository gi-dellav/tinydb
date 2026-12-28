use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, RwLock, mpsc};

use anyhow::Context;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde_json::Value;
use tokio::sync::oneshot;

use crate::config::DbConfig;
use crate::paths::TinyPaths;
use crate::stats::Stats;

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
pub fn json_to_tosql(v: &Value) -> rusqlite::types::Value {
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

pub fn bind_params(params: &[Value]) -> Vec<rusqlite::types::Value> {
    params.iter().map(json_to_tosql).collect()
}

/// Wall-clock deadline for a single statement, enforced by SQLite itself via a
/// progress handler (~every 1000 VM steps). This is the only way to interrupt
/// a runaway query: `recursive` CTEs, cartesian joins and `LIKE '%x%'` scans
/// hold the writer mutex or a pool connection forever otherwise. Cleared on
/// drop so pooled connections never keep a stale deadline.
pub struct Deadline<'a> {
    conn: &'a rusqlite::Connection,
}

impl Drop for Deadline<'_> {
    fn drop(&mut self) {
        let _ = self.conn.progress_handler(0, None::<fn() -> bool>);
    }
}

pub fn arm_deadline(conn: &rusqlite::Connection, timeout_ms: u64) -> Deadline<'_> {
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

/// Reject empty SQL and multi-statement payloads (each call = one statement).
pub fn single_statement(sql: &str) -> anyhow::Result<String> {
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
    // Refused for every role: a connection serves exactly one database, and
    // these reach a file outside it (`ATTACH`) or write one (`VACUUM INTO`).
    // `db::guard` refuses them too — this is the message, that is the gate.
    if let Some(kw) = first_keyword(body)
        && matches!(kw.as_str(), "ATTACH" | "DETACH" | "VACUUM")
    {
        anyhow::bail!("{kw} is not allowed: each connection serves one database");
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
    let end = s
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(s.len());
    (end > 0).then(|| s[..end].to_ascii_uppercase())
}

/// True when a `;` sits outside every quoted region.
///
/// SQLite has no backslash escapes: a quoted region ends at the next quote of
/// the same kind, and two in a row are an escaped quote that stays inside.
/// `[...]` and `` `...` `` are quoted too, so a semicolon in an identifier does
/// not count.
fn contains_unquoted_semicolon(s: &str) -> bool {
    let mut chars = s.chars().peekable();
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => {
                if chars.peek() == Some(&q) {
                    chars.next();
                } else {
                    quote = None;
                }
            }
            Some(_) => {}
            None => match c {
                '\'' | '"' | '`' => quote = Some(c),
                '[' => quote = Some(']'),
                ';' => return true,
                _ => {}
            },
        }
    }
    false
}

/// Pragmas that only read. Their value is an argument naming what to inspect
/// (`PRAGMA table_info(users)`), never a setting, so it cannot reconfigure the
/// connection.
const READ_ONLY_PRAGMAS: &[&str] = &[
    "collation_list",
    "compile_options",
    "database_list",
    "foreign_key_check",
    "foreign_key_list",
    "function_list",
    "index_info",
    "index_list",
    "index_xinfo",
    "integrity_check",
    "module_list",
    "pragma_list",
    "quick_check",
    "table_info",
    "table_list",
    "table_xinfo",
];

/// Pragmas that read when they carry no value and *set* when they do:
/// `PRAGMA cache_size` reports 64 MiB, `PRAGMA cache_size = 1` shrinks it for
/// every later request that reuses the pooled connection. Only the reporting
/// form is allowed, so the list may name settings freely.
const TOGGLEABLE_PRAGMAS: &[&str] = &[
    "analysis_limit",
    "application_id",
    "automatic_index",
    "busy_timeout",
    "cache_size",
    "cell_size_check",
    "checkpoint_fullfsync",
    "count_changes",
    "data_version",
    "defer_foreign_keys",
    "encoding",
    "foreign_keys",
    "freelist_count",
    "fullfsync",
    "hard_heap_limit",
    "ignore_check_constraints",
    "journal_mode",
    "journal_size_limit",
    "legacy_alter_table",
    "max_page_count",
    "mmap_size",
    "page_count",
    "page_size",
    "query_only",
    "read_uncommitted",
    "recursive_triggers",
    "reverse_unordered_selects",
    "schema_version",
    "soft_heap_limit",
    "synchronous",
    "temp_store",
    "trusted_schema",
    "user_version",
    "wal_autocheckpoint",
    "writable_schema",
];

/// Pragmas the server itself runs on a connection it also serves clients on.
const SERVER_PRAGMAS: &[&str] = &["wal_checkpoint", "optimize"];

/// May a client statement run `PRAGMA <name>` with this value?
fn pragma_allowed(name: &str, value: Option<&str>) -> bool {
    let name = name.to_ascii_lowercase();
    SERVER_PRAGMAS.contains(&name.as_str())
        || READ_ONLY_PRAGMAS.contains(&name.as_str())
        || (value.is_none() && TOGGLEABLE_PRAGMAS.contains(&name.as_str()))
}

/// Refuse the statements that would reach outside the database the caller was
/// granted.
///
/// Access is decided in `server::check_access` on the logical `db` name, which
/// picks *which* file the connection is opened on: nothing in the SQL itself
/// says which file it touches. So a Standard account with write access to
/// `sales` could `ATTACH DATABASE '<root>/dbs/#users.db'` and edit the users
/// table, or `VACUUM INTO` a file of its choosing as the server account. The
/// authorizer is what closes that: it runs at prepare time on every statement,
/// so the gate is SQLite's own parser rather than a text scan of ours.
///
/// Also refused: the state-changing pragmas, because the read pool hands the
/// same connection to the next client (a `PRAGMA cache_size = 1` would outlive
/// the request that set it), virtual tables, and `load_extension`.
pub fn guard(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Attach { .. } | AuthAction::Detach { .. } => Authorization::Deny,
        AuthAction::CreateVtable { .. } | AuthAction::DropVtable { .. } => Authorization::Deny,
        AuthAction::Function { function_name }
            if function_name.eq_ignore_ascii_case("load_extension") =>
        {
            Authorization::Deny
        }
        AuthAction::Pragma {
            pragma_name,
            pragma_value,
        } => {
            if pragma_allowed(pragma_name, pragma_value) {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        _ => Authorization::Allow,
    }))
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
pub fn ensure_autocommit(conn: &rusqlite::Connection) {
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
pub struct ReadConn {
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
pub fn open_read_conn(db_path: &PathBuf, cfg: &DbConfig) -> anyhow::Result<ReadConn> {
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
    let conn = rusqlite::Connection::open_with_flags(db_path, flags)
        .with_context(|| format!("open {} readonly", db_path.display()))?;
    cfg.apply(&conn).context("apply pragmas")?;
    let schema = schema_version(&conn);
    Ok(ReadConn { conn, schema })
}

pub fn run_read(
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
    let mut q = stmt
        .query(rusqlite::params_from_iter(bound.iter()))
        .context("query")?;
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
pub struct Shard {
    pub conns: Mutex<Vec<ReadConn>>,
    free_slots: Mutex<usize>,
    freed: Condvar,
}

impl Shard {
    pub fn new(size: usize) -> Self {
        Self {
            conns: Mutex::new(Vec::new()),
            free_slots: Mutex::new(size.max(1)),
            freed: Condvar::new(),
        }
    }

    pub fn acquire(self: &Arc<Self>) -> ShardPermit {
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
pub struct ShardPermit(Arc<Shard>);

impl Drop for ShardPermit {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// `RwLock<HashMap<db, Shard>>` shards the lock: readers on different DBs
/// never serialize, and hot checkouts on one DB only touch that shard.
pub type PoolMap = RwLock<HashMap<String, Arc<Shard>>>;

/// A checkout-able pool of read-only connections, keyed by db name.
#[derive(Clone)]
pub struct ReadPool {
    pub inner: Arc<PoolMap>,
    /// Names already verified to exist: one `stat` per DB, not per query.
    pub known: Arc<RwLock<HashSet<String>>>,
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

    /// A pool over `root` with the default stats, for tests.
    pub fn test_pool(root: std::path::PathBuf, config: DbConfig) -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
            known: Arc::new(RwLock::new(HashSet::new())),
            paths: Some(Arc::new(TinyPaths::from_root(root))),
            config: Arc::new(config),
            stats: Arc::new(Stats::default()),
        }
    }

    /// Get (or create) `db`'s shard.
    pub fn shard(&self, db: &str) -> Arc<Shard> {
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

    /// Connections currently pooled for `db`.
    pub fn pooled_count(&self, db: &str) -> usize {
        self.inner
            .read()
            .unwrap()
            .get(db)
            .map(|s| s.conns.lock().unwrap().len())
            .unwrap_or(0)
    }
}

/// Returns its connection to the pool when given one, or does nothing.
pub struct PooledGuard {
    pub pool: Arc<PoolMap>,
    pub shard: Arc<Shard>,
    pub db: String,
    /// Released (last) on drop, after the connection is back in the pool.
    pub _permit: ShardPermit,
}

impl PooledGuard {
    pub fn release(self, conn: ReadConn) {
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
pub fn truncate_sql(sql: &str) -> String {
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

pub enum WriteReq {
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
pub enum Slot {
    /// A live writer. `generation` names the thread that owns the slot, so an
    /// exiting writer releases exactly its own entry and never a successor's.
    Active {
        tx: mpsc::Sender<WriteReq>,
        generation: u64,
    },
    /// An admin operation is closing this DB: no new writes are accepted
    /// until the name is usable again (or removed).
    Closing,
}

/// Source of [`Slot`] generations; only uniqueness matters.
static NEXT_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[derive(Clone)]
pub struct WriteRegistry {
    pub inner: Arc<Mutex<HashMap<String, Slot>>>,
    /// Writer thread per DB name, so one DB can be closed (and joined)
    /// without touching the others.
    pub handles: Arc<Mutex<HashMap<String, std::thread::JoinHandle<()>>>>,
    pub paths: Arc<TinyPaths>,
    pub config: Arc<DbConfig>,
    pub stats: Arc<Stats>,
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

    /// A registry over `root` with the default config and stats, for tests.
    pub fn test_registry(root: std::path::PathBuf) -> Self {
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
                Some(Slot::Active { tx, .. }) => Some(tx),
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

    /// The queue to send to, plus the generation of the writer behind it (so a
    /// failed send can retire exactly that slot).
    fn sender_for(&self, db: &str) -> anyhow::Result<(mpsc::Sender<WriteReq>, u64)> {
        // Fail fast on bad names before spawning anything.
        self.paths.db_path(db)?;
        // Spawning and registering the handle both happen under `inner`, on
        // purpose: `close_db` takes that same lock to mark the name `Closing`
        // and then joins whatever `handles` holds. A writer whose handle is not
        // visible yet is a writer `close_db` cannot join — it would return
        // while the thread still holds the SQLite file, and the admin op would
        // delete or rename the file out from under it. Lock order is `inner`
        // then `handles`, here exactly as in `close_db`/`shutdown`.
        let mut map = self.inner.lock().unwrap();
        match map.get(db) {
            Some(Slot::Active { tx, generation }) => return Ok((tx.clone(), *generation)),
            Some(Slot::Closing) => anyhow::bail!(
                "database '{db}' is being modified by an administrator; retry shortly"
            ),
            None => {}
        }
        let (tx, rx) = mpsc::channel::<WriteReq>();
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        let paths = self.paths.clone();
        let config = self.config.clone();
        let stats = self.stats.clone();
        let owner = self.inner.clone();
        let db_name = db.to_string();
        let handle = std::thread::Builder::new()
            .name(format!("tinydb-write-{db_name}"))
            .spawn(move || writer_loop(paths, config, stats, db_name, rx, owner, generation))
            .context("spawn writer thread")?;
        map.insert(
            db.to_string(),
            Slot::Active {
                tx: tx.clone(),
                generation,
            },
        );
        self.handles.lock().unwrap().insert(db.to_string(), handle);
        Ok((tx, generation))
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
        let (tx, generation) = self.sender_for(db)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .send(WriteReq::One {
                stmt: WriteStmt::new(sql, params),
                reply: reply_tx,
            })
            .is_err()
        {
            release_writer_slot(&self.inner, db, generation);
            anyhow::bail!("write queue closed");
        }
        let inner = reply_rx.await.map_err(|_| {
            // The writer is gone (panicked or exited): retire its slot so the
            // next write opens a fresh one instead of failing forever.
            release_writer_slot(&self.inner, db, generation);
            anyhow::anyhow!("write worker dropped")
        })?;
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
        let (tx, generation) = self.sender_for(db)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .send(WriteReq::Batch {
                stmts,
                reply: reply_tx,
            })
            .is_err()
        {
            release_writer_slot(&self.inner, db, generation);
            anyhow::bail!("write queue closed");
        }
        let inner = reply_rx.await.map_err(|_| {
            release_writer_slot(&self.inner, db, generation);
            anyhow::anyhow!("write worker dropped")
        })?;
        inner.map_err(|e| anyhow::anyhow!("{e}"))
    }
}

/// How long an idle writer waits for a job before re-checking whether it is
/// still needed.
const IDLE_TICK: std::time::Duration = std::time::Duration::from_millis(200);

/// Idle ticks (≈60 s) before a writer hands its thread, connection and slot
/// back: names no one writes to must not hold a thread and a file forever.
const IDLE_EXIT_TICKS: u32 = 300;

/// Retire the slot a writer owns, and only that one: a successor's slot has a
/// different generation and is left alone.
fn release_writer_slot(owner: &Mutex<HashMap<String, Slot>>, db: &str, generation: u64) {
    let mut map = owner.lock().unwrap();
    let mine = matches!(
        map.get(db),
        Some(Slot::Active { generation: g, .. }) if *g == generation
    );
    if mine {
        map.remove(db);
    }
}

/// Wait for a closed writer's thread; a panicked writer is reported to the
/// admin op instead of leaving the name silently wedged.
pub fn join_writer(handle: std::thread::JoinHandle<()>, db: &str) -> anyhow::Result<()> {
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
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let conn = rusqlite::Connection::open(&db_path)
        .with_context(|| format!("open {}", db_path.display()))?;
    config.apply(&conn).context("apply pragmas")?;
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
fn exec_one(conn: &rusqlite::Connection, stmt: &WriteStmt) -> anyhow::Result<WriteResult> {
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
    let rows_affected = prepared
        .execute(rusqlite::params_from_iter(bound.iter()))
        .context("execute")? as usize;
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
    owner: Arc<Mutex<HashMap<String, Slot>>>,
    generation: u64,
) {
    let mut conn = match open_writer_conn(&paths, &config, &db) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("writer for {db} failed to open: {e:#}; draining queue with errors");
            // Keep answering until the caller stops asking, but do not hold a
            // thread forever for a database that cannot be opened at all.
            let msg = format!("{e:#}");
            let mut idle: u32 = 0;
            loop {
                match rx.recv_timeout(IDLE_TICK) {
                    Ok(job) => {
                        idle = 0;
                        match job {
                            WriteReq::One { reply, .. } => {
                                let _ = reply.send(Err(msg.clone()));
                            }
                            WriteReq::Batch { reply, .. } => {
                                let _ = reply.send(Err(msg.clone()));
                            }
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        idle += 1;
                        if idle >= IDLE_EXIT_TICKS {
                            break;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            release_writer_slot(&owner, &db, generation);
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
        match rx.recv_timeout(IDLE_TICK) {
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
                if idle_streak >= IDLE_EXIT_TICKS {
                    // Idle long enough: hand the thread, the connection and the
                    // slot back. The next write opens a fresh writer.
                    DbConfig::checkpoint(&conn);
                    release_writer_slot(&owner, &db, generation);
                    return;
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
pub enum GroupOutcome {
    One(WriteResult),
    Batch(BatchResult),
}

/// Run one queue group inside a SINGLE transaction (group commit): each job
/// gets its own SAVEPOINT, so a failing statement rolls back only itself,
/// while every success shares one COMMIT (= one fsync). Replies are sent only
/// after the commit, so a client is never told "ok" for a rolled-back write.
pub fn run_group(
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
pub fn one_outcome(res: Result<GroupOutcome, String>) -> Result<WriteResult, String> {
    match res {
        Ok(GroupOutcome::One(w)) => Ok(w),
        Ok(GroupOutcome::Batch(_)) => Err("internal: mismatched group result".into()),
        Err(e) => Err(e),
    }
}

/// Batch counterpart of [`one_outcome`].
pub fn batch_outcome(res: Result<GroupOutcome, String>) -> Result<BatchResult, String> {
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
    conn.execute_batch("SAVEPOINT tinydb_job")
        .context("savepoint")?;
    let res = match job {
        WriteReq::One { stmt, .. } => exec_one(conn, stmt).map(GroupOutcome::One),
        WriteReq::Batch { stmts, .. } => exec_batch(conn, stmts).map(GroupOutcome::Batch),
    };
    match res {
        Ok(o) => {
            conn.execute_batch("RELEASE tinydb_job")
                .context("release savepoint")?;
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
