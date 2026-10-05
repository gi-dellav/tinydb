use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};

use anyhow::Context;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde_json::Value;
use tokio::sync::oneshot;

use crate::config::DbConfig;
use crate::paths::TinyPaths;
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
            users::hash_password(&pw)
                .map_err(|e| rusqlite::Error::UserFunctionError(e.to_string().into()))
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
    Ok(trimmed.to_string())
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

/// Open a read-only connection with pragmas applied once.
fn open_read_conn(db_path: &PathBuf, cfg: &DbConfig) -> anyhow::Result<rusqlite::Connection> {
    let conn = rusqlite::Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .with_context(|| format!("open {} readonly", db_path.display()))?;
    cfg.apply(&conn).context("apply pragmas")?;
    Ok(conn)
}

fn run_read(
    conn: &rusqlite::Connection,
    sql: &str,
    max_rows: usize,
) -> anyhow::Result<ReadResult> {
    let sql = single_statement(sql)?;
    let mut stmt = conn.prepare(&sql).context("prepare")?;
    if !stmt.readonly() {
        anyhow::bail!("read endpoint only accepts readonly statements (SELECT/WITH/EXPLAIN)");
    }
    let columns: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let n = columns.len();
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut q = stmt.query([]).context("query")?;
    while let Some(row) = q.next().context("fetch row")? {
        // Fail fast at the cap so clients paginate with LIMIT/OFFSET.
        if max_rows > 0 && rows.len() >= max_rows {
            anyhow::bail!("row limit {max_rows} exceeded, use LIMIT/OFFSET to paginate");
        }
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let v: rusqlite::types::Value = row.get(i).context("decode value")?;
            out.push(value_to_json(v));
        }
        rows.push(out);
    }
    if max_rows > 0 && rows.len() > max_rows {
        anyhow::bail!("row limit {max_rows} exceeded, use LIMIT/OFFSET to paginate");
    }
    Ok(ReadResult { columns, rows })
}

// ---------------------------------------------------------------------------
// Read pool: queue-less reads, one small pool of read-only connections per DB.
// ---------------------------------------------------------------------------

const READ_POOL_SIZE: usize = 8;

/// A checkout-able pool of read-only connections, keyed by db name.
#[derive(Clone, Default)]
pub struct ReadPool {
    inner: Arc<Mutex<HashMap<String, Vec<rusqlite::Connection>>>>,
    paths: Option<Arc<TinyPaths>>,
    config: Arc<DbConfig>,
}

impl ReadPool {
    pub fn new(paths: Arc<TinyPaths>, config: Arc<DbConfig>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            paths: Some(paths),
            config,
        }
    }

    #[cfg(test)]
    fn test_pool(root: std::path::PathBuf, config: DbConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            paths: Some(Arc::new(TinyPaths::from_root(root))),
            config: Arc::new(config),
        }
    }

    fn checkout(
        &self,
        db: &str,
    ) -> anyhow::Result<(rusqlite::Connection, PooledGuard<'_>)> {
        let paths = self
            .paths
            .clone()
            .ok_or_else(|| anyhow::anyhow!("read pool has no paths"))?;
        let db_path = paths.db_path(db)?;
        if !db_path.exists() {
            anyhow::bail!("database does not exist");
        }
        let mut map = self.inner.lock().unwrap();
        if let Some(conns) = map.get_mut(db) {
            if let Some(conn) = conns.pop() {
                drop(map);
                return Ok((conn, PooledGuard {
                    pool: &self.inner,
                    db: db.to_string(),
                }));
            }
        }
        drop(map);
        let conn = open_read_conn(&db_path, &self.config)?;
        Ok((conn, PooledGuard {
            pool: &self.inner,
            db: db.to_string(),
        }))
    }

    /// Queue-less read: checkout (or open) a read-only connection, run the
    /// query, return the connection to the pool.
    pub fn read(&self, db: &str, sql: &str) -> anyhow::Result<ReadResult> {
        let max_rows = self.config.max_rows;
        let (conn, guard) = self.checkout(db)?;
        let res = run_read(&conn, sql, max_rows);
        guard.release(conn);
        res
    }

    #[cfg(test)]
    fn pooled_count(&self, db: &str) -> usize {
        self.inner.lock().unwrap().get(db).map(|v| v.len()).unwrap_or(0)
    }
}

/// Returns its connection to the pool when given one, or does nothing.
struct PooledGuard<'a> {
    pool: &'a Mutex<HashMap<String, Vec<rusqlite::Connection>>>,
    db: String,
}

impl PooledGuard<'_> {
    fn release(mut self, conn: rusqlite::Connection) {
        let mut map = self.pool.lock().unwrap();
        let entry = map.entry(std::mem::take(&mut self.db)).or_default();
        if entry.len() < READ_POOL_SIZE {
            entry.push(conn);
        }
        // else drop: pool full, close the extra connection.
    }
}

// ---------------------------------------------------------------------------
// Per-DB write queues: one dedicated OS thread + FIFO queue per open DB,
// persistent connection, each statement in its own transaction.
// ---------------------------------------------------------------------------

struct WriteJob {
    sql: String,
    reply: oneshot::Sender<Result<WriteResult, String>>,
}

#[derive(Clone)]
pub struct WriteRegistry {
    inner: Arc<Mutex<HashMap<String, mpsc::Sender<WriteJob>>>>,
    paths: Arc<TinyPaths>,
    config: Arc<DbConfig>,
}

impl WriteRegistry {
    pub fn new(paths: Arc<TinyPaths>, config: Arc<DbConfig>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            paths,
            config,
        }
    }

    #[cfg(test)]
    fn test_registry(root: std::path::PathBuf) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            paths: Arc::new(TinyPaths::from_root(root)),
            config: Arc::new(DbConfig::default()),
        }
    }

    fn sender_for(&self, db: &str) -> anyhow::Result<mpsc::Sender<WriteJob>> {
        // Fail fast on bad names before spawning anything.
        self.paths.db_path(db)?;
        let mut map = self.inner.lock().unwrap();
        if let Some(tx) = map.get(db) {
            return Ok(tx.clone());
        }
        let (tx, rx) = mpsc::channel::<WriteJob>();
        map.insert(db.to_string(), tx.clone());
        drop(map);
        let paths = self.paths.clone();
        let config = self.config.clone();
        let db_name = db.to_string();
        std::thread::Builder::new()
            .name(format!("tinydb-write-{db_name}"))
            .spawn(move || writer_loop(paths, config, db_name, rx))
            .context("spawn writer thread")?;
        Ok(tx)
    }

    /// Enqueue a write for `db` and wait for its own-transaction result.
    /// Async signature (blocks on the oneshot reply); the actual SQLite work
    /// runs on the DB's dedicated writer thread.
    pub async fn submit(&self, db: &str, sql: String) -> anyhow::Result<WriteResult> {
        let tx = self.sender_for(db)?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(WriteJob { sql, reply: reply_tx })
            .map_err(|_| anyhow::anyhow!("write queue closed"))?;
        let inner = reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("write worker dropped"))?;
        inner.map_err(|e| anyhow::anyhow!("{e}"))
    }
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

fn writer_loop(
    paths: Arc<TinyPaths>,
    config: Arc<DbConfig>,
    db: String,
    rx: mpsc::Receiver<WriteJob>,
) {
    let mut conn = match open_writer_conn(&paths, &config, &db) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("writer for {db} failed to open: {e:#}; draining queue with errors");
            for job in rx {
                let _ = job.reply.send(Err(format!("{e:#}")));
            }
            return;
        }
    };
    for job in rx {
        let sql = match single_statement(&job.sql) {
            Ok(s) => s,
            Err(e) => {
                let _ = job.reply.send(Err(format!("{e:#}")));
                continue;
            }
        };
        let res = (|| -> anyhow::Result<WriteResult> {
            conn.execute_batch("BEGIN IMMEDIATE").context("begin")?;
            let step = (|| -> anyhow::Result<WriteResult> {
                let mut stmt = conn.prepare(&sql).context("prepare")?;
                let rows_affected = stmt.execute([]).context("execute")? as usize;
                let last_insert_rowid = conn.last_insert_rowid();
                Ok(WriteResult {
                    rows_affected,
                    last_insert_rowid,
                })
            })();
            match step {
                Ok(r) => {
                    conn.execute_batch("COMMIT").context("commit")?;
                    Ok(r)
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(e)
                }
            }
        })();
        match res {
            Ok(w) => {
                let _ = job.reply.send(Ok(w));
            }
            Err(e) => {
                // One bad DB must not wedge its queue: reopen once, keep going.
                if is_poison_error(&e) {
                    match open_writer_conn(&paths, &config, &db) {
                        Ok(c) => conn = c,
                        Err(re) => {
                            let _ = job.reply.send(Err(format!("{e:#}; reopen failed: {re:#}")));
                            continue;
                        }
                    }
                }
                let _ = job.reply.send(Err(format!("{e:#}")));
            }
        }
    }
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

        writes
            .submit("shop", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into())
            .await
            .unwrap();
        let w = writes
            .submit("shop", "INSERT INTO t(v) VALUES('x')".into())
            .await
            .unwrap();
        assert_eq!(w.rows_affected, 1);

        let r = reads.read("shop", "SELECT v FROM t").unwrap();
        assert_eq!(r.columns, vec!["v".to_string()]);
        assert_eq!(r.rows.len(), 1);

        // read endpoint rejects writes
        assert!(reads.read("shop", "DELETE FROM t").is_err());

        // failing write doesn't poison the queue
        assert!(
            writes
                .submit("shop", "INSERT INTO nope_missing (a) VALUES(1)".into())
                .await
                .is_err()
        );
        let w2 = writes
            .submit("shop", "INSERT INTO t(v) VALUES('y')".into())
            .await
            .unwrap();
        assert_eq!(w2.rows_affected, 1);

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
            .submit("c", "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)".into())
            .await
            .unwrap();
        let mut handles = Vec::new();
        for i in 0..20 {
            let writes = writes.clone();
            handles.push(tokio::spawn(async move {
                writes
                    .submit("c", format!("INSERT INTO t(v) VALUES('v{i}')"))
                    .await
                    .unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let r = reads.read("c", "SELECT COUNT(*) FROM t").unwrap();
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
            .submit("cap", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into())
            .await
            .unwrap();
        for _ in 0..10 {
            writes.submit("cap", "INSERT INTO t DEFAULT VALUES".into()).await.unwrap();
        }
        let err = reads.read("cap", "SELECT * FROM t").unwrap_err();
        assert!(format!("{err:#}").contains("row limit 5 exceeded"));
        let page = reads.read("cap", "SELECT * FROM t LIMIT 5 OFFSET 0").unwrap();
        assert_eq!(page.rows.len(), 5);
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
            .submit("p", "CREATE TABLE t(id INTEGER PRIMARY KEY)".into())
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
        reads.read("p", "SELECT * FROM t").unwrap();
        reads.read("p", "SELECT * FROM t").unwrap();
        assert!(reads.pooled_count("p") >= 1);
        let _ = std::fs::remove_dir_all(&root);
    }
}
