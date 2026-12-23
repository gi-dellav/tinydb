/// Shared SQLite tuning applied once per connection (writer thread start,
/// read-pool connection creation, users.db init) — never per statement.
///
/// - `journal_mode=WAL`: non-blocking readers alongside a writer. Persistent
///   in the DB file, so readers inherit it automatically.
/// - `synchronous=FULL|NORMAL`: FULL fsyncs every commit (survives power
///   loss); NORMAL skips it (fast, tiny power-loss window). Write volume here
///   is low, so FULL is the default.
/// - `busy_timeout=5000`: wait instead of failing instantly on lock contention.
/// - `temp_store=DEFAULT|MEMORY`: DEFAULT/FILE spills sort/temp tables to disk;
///   MEMORY keeps them in RAM (default MEMORY: sorts/GROUP BY skip disk).
/// - `cache_size`: negative = KiB (e.g. -65536 = 64 MiB page cache per conn).
/// - `mmap_size`: memory-mapped I/O window (default 256 MiB: cache misses are
///   faulted straight from the mapping instead of copied into the page cache).
/// - `wal_autocheckpoint=0`: disable the per-write auto-checkpoint; the writer
///   thread runs a passive checkpoint when its queue goes idle instead.
/// - `journal_size_limit`: cap WAL file size (64 MiB).
/// - `trusted_schema=OFF`, `SQLITE_DBCONFIG_DEFENSIVE`: untrusted SQL can't
///   escalate via schema/PRAGMA tricks.
/// - `foreign_keys=ON`: enforce FK constraints (needed for sales/logistics).
#[derive(Debug, Clone)]
pub struct DbConfig {
    pub sync_full: bool,
    /// Max rows returned by one query (0 = no limit).
    pub max_rows: usize,
    pub temp_store_memory: bool,
    /// Page-cache size in MiB per connection (converted to negative KiB).
    pub cache_mb: u64,
    /// mmap window in MiB per connection.
    pub mmap_mb: u64,
    /// Max read-only connections to keep per DB.
    pub read_pool_size: usize,
    /// Log queries slower than this (ms) to stderr.
    pub slow_ms: u64,
    /// Max concurrent client connections (0 = unlimited).
    pub max_conns: usize,
    /// Max bytes in one request line (bounds memory per connection).
    pub max_line_bytes: usize,
    /// Abort a read statement after this many ms (0 = no limit).
    pub read_timeout_ms: u64,
    /// Abort a write statement after this many ms (0 = no limit). Short so a
    /// runaway write can't stall every client behind the single writer.
    pub write_timeout_ms: u64,
    /// Give up on a TLS handshake that has not finished within this many ms
    /// (0 = no limit). Without it a peer that connects and says nothing holds a
    /// `max_conns` permit forever.
    pub handshake_timeout_ms: u64,
    /// Require the first `login` within this many ms of connecting (0 = no
    /// limit). Authenticated sessions are never timed out: a logged-in client
    /// may idle as long as it likes.
    pub auth_timeout_ms: u64,
    /// Cap on bytes buffered for one read result (0 = no limit).
    pub max_result_bytes: usize,
}

/// Hard cap on bytes buffered for one read result. Sized so the default
/// 256k `max_rows` cap still fits for ordinary (sub-256 B) rows: the row cap
/// is the one an operator reasons about, so the byte cap must not bind first.
pub const MAX_RESULT_BYTES: usize = 64 * 1024 * 1024;

/// Cap the on-disk WAL, in bytes.
pub const JOURNAL_SIZE_LIMIT: i64 = 64 * 1024 * 1024;

/// Parsed statements a connection keeps ready (hot SQL skips parse+plan).
pub const STATEMENT_CACHE_CAPACITY: usize = 256;

/// Checkpoint the WAL once it grows past this size.
pub const WAL_CHECKPOINT_BYTES: u64 = 4 * 1024 * 1024;

/// `min(8, cpu_count)` — more readers than this just multiply cache cost.
fn default_read_pool() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .min(8)
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            sync_full: true,
            max_rows: 256 * 1024,
            temp_store_memory: true,
            cache_mb: 64,
            mmap_mb: 256,
            read_pool_size: default_read_pool(),
            slow_ms: 100,
            max_conns: 512,
            max_line_bytes: 8 * 1024 * 1024,
            read_timeout_ms: 60_000,
            write_timeout_ms: 15_000,
            handshake_timeout_ms: 10_000,
            auth_timeout_ms: 30_000,
            max_result_bytes: MAX_RESULT_BYTES,
        }
    }
}

/// Snapshot policy for the `backup` feature, parsed from `[backup]` in
/// `config.toml` regardless of whether this build has the feature compiled
/// in (one config file works for both builds).
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "backup"), allow(dead_code))]
pub struct BackupConfig {
    /// Refuse to take, list and restore snapshots when false.
    pub enabled: bool,
    /// Snapshots kept per database after a new one is taken (0 = keep all).
    pub keep: usize,
    /// Abort a snapshot that cannot finish within this many ms (0 = no limit).
    pub timeout_ms: u64,
    /// Run `PRAGMA quick_check` on a snapshot before publishing it.
    pub verify: bool,
    /// Snapshot every database this often, in seconds (0 = manual only).
    pub every_s: u64,
    /// Shell command run after snapshots are taken; `{dir}` is the backups dir.
    pub upload_cmd: Option<String>,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            keep: 10,
            timeout_ms: 300_000,
            verify: true,
            every_s: 3_600,
            upload_cmd: None,
        }
    }
}

impl DbConfig {
    /// Range checks shared by `config.toml` and the command-line flags. The
    /// caller prefixes the source (file path or "command line") on error.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.cache_mb == 0 || self.cache_mb > 4096 {
            anyhow::bail!("cache_mb must be 1..4096");
        }
        if self.mmap_mb > 8192 {
            anyhow::bail!("mmap_mb must be 0..8192");
        }
        if self.read_pool_size == 0 || self.read_pool_size > 64 {
            anyhow::bail!("read_pool_size must be 1..64");
        }
        if self.max_conns == 0 || self.max_conns > 4096 {
            anyhow::bail!("max_conns must be 1..4096");
        }
        if self.max_line_bytes < 1024 {
            anyhow::bail!("max_line_bytes must be >= 1024");
        }
        if self.max_result_bytes > MAX_RESULT_BYTES {
            anyhow::bail!("max_result_bytes must be <= {MAX_RESULT_BYTES}");
        }
        Ok(())
    }

    pub fn synchronous(&self) -> &'static str {
        if self.sync_full { "FULL" } else { "NORMAL" }
    }

    pub fn temp_store(&self) -> &'static str {
        if self.temp_store_memory {
            "MEMORY"
        } else {
            "FILE"
        }
    }

    /// Apply all pragmas to a freshly opened connection. Must run before any
    /// statement on that connection (temp_store in particular).
    pub fn apply(&self, conn: &rusqlite::Connection) -> rusqlite::Result<()> {
        // cache_size is negative KiB: cache_mb MiB -> -(cache_mb * 1024) KiB.
        let cache_kib = -((self.cache_mb.max(1) * 1024) as i64);
        // mmap window in bytes.
        let mmap_bytes = (self.mmap_mb * 1024 * 1024) as i64;
        // Defensive mode: untrusted SQL can't corrupt the schema or misuse
        // PRAGMAs (defense in depth alongside trusted_schema=OFF below).
        let _ = conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true);
        // Journal mode is persistent in the file, so a reader inherits it
        // anyway — and a read-only connection cannot change it: on a
        // rollback-journal file (e.g. one just restored) the write attempt
        // fails outright. Only writers switch it.
        let journal = if conn.is_readonly("main")? {
            ""
        } else {
            "PRAGMA journal_mode=WAL; "
        };
        conn.execute_batch(&format!(
            "{journal}PRAGMA synchronous={}; \
             PRAGMA busy_timeout=5000; \
             PRAGMA temp_store={}; \
             PRAGMA cache_size={cache_kib}; \
             PRAGMA mmap_size={mmap_bytes}; \
             PRAGMA wal_autocheckpoint=0; \
             PRAGMA journal_size_limit={JOURNAL_SIZE_LIMIT}; \
             PRAGMA trusted_schema=OFF; \
             PRAGMA foreign_keys=ON;",
            self.synchronous(),
            self.temp_store()
        ))?;
        // Keep parsed statements on the connection: a query the client repeats
        // (every dashboard poll) then costs one `sqlite3_prepare` less.
        conn.set_prepared_statement_cache_capacity(STATEMENT_CACHE_CAPACITY);
        // Last, so the setup above (journal_mode, cache_size, ...) is not
        // itself refused: from here on no statement may reach outside this
        // database or reconfigure the connection (see `db::guard`).
        crate::db::guard(conn)?;
        Ok(())
    }

    /// Passive checkpoint once the `-wal` sidecar passes
    /// `WAL_CHECKPOINT_BYTES`, so a sustained write stream never leaves reads
    /// scanning an ever-growing WAL index (`wal_autocheckpoint` is off).
    pub fn checkpoint_if_large(conn: &rusqlite::Connection, db_path: &std::path::Path) {
        let wal = std::path::PathBuf::from(format!("{}-wal", db_path.to_string_lossy()));
        let large = std::fs::metadata(&wal)
            .map(|m| m.len() >= WAL_CHECKPOINT_BYTES)
            .unwrap_or(false);
        if large {
            // PASSIVE never waits on readers: the writer must not stall.
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        }
    }

    /// Run planner maintenance. Called when a writer thread goes idle and
    /// right before it shuts down, so SME dashboards keep good plans without
    /// any manual VACUUM/ANALYZE.
    pub fn optimize(conn: &rusqlite::Connection) {
        // Best-effort: never fail a worker for maintenance.
        let _ = conn.execute_batch("PRAGMA optimize;");
    }

    /// Passive checkpoint: shrinks the WAL after a write burst without
    /// blocking readers (used because wal_autocheckpoint is disabled).
    pub fn checkpoint(conn: &rusqlite::Connection) {
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    }
}
