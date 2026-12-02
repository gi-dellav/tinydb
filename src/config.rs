/// Shared SQLite tuning applied once per connection (writer thread start,
/// read-pool connection creation, users.db init) — never per statement.
///
/// - `journal_mode=WAL`: non-blocking readers alongside a writer. Persistent
///   in the DB file, so readers inherit it automatically.
/// - `synchronous=NORMAL|FULL`: NORMAL skips the per-commit fsync (fast,
///   tiny power-loss window). FULL restores fsync-every-commit durability.
/// - `busy_timeout=5000`: wait instead of failing instantly on lock contention.
/// - `temp_store=MEMORY|FILE`: MEMORY keeps sort/temp tables in RAM (no temp
///   file churn); FILE spills to disk (bounded RAM for huge sorts).
/// - `cache_size`: negative = KiB (e.g. -64000 ≈ 62.5 MiB page cache per conn).
/// - `mmap_size`: memory-mapped I/O window (default 256 MiB).
/// - `wal_autocheckpoint=1000`: checkpoint WAL every 1000 pages (bounds WAL).
/// - `journal_size_limit`: cap WAL file size (default 64 MiB).
/// - `foreign_keys=ON`: enforce FK constraints (needed for sales/logistics).
#[derive(Debug, Clone)]
pub struct DbConfig {
    pub sync_full: bool,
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
    /// Abort any single statement after this many ms (0 = no limit).
    pub query_timeout_ms: u64,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            sync_full: false,
            max_rows: 10_000,
            temp_store_memory: true,
            cache_mb: 64,
            mmap_mb: 256,
            read_pool_size: 8,
            slow_ms: 100,
            max_conns: 64,
            max_line_bytes: 1024 * 1024,
            query_timeout_ms: 30_000,
        }
    }
}

impl DbConfig {
    pub fn synchronous(&self) -> &'static str {
        if self.sync_full {
            "FULL"
        } else {
            "NORMAL"
        }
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
        conn.execute_batch(&format!(
            "PRAGMA journal_mode=WAL; \
             PRAGMA synchronous={}; \
             PRAGMA busy_timeout=5000; \
             PRAGMA temp_store={}; \
             PRAGMA cache_size={cache_kib}; \
             PRAGMA mmap_size={mmap_bytes}; \
             PRAGMA wal_autocheckpoint=1000; \
             PRAGMA journal_size_limit=67108864; \
             PRAGMA foreign_keys=ON;",
            self.synchronous(),
            self.temp_store()
        ))?;
        Ok(())
    }

    /// Run planner maintenance. Called when a writer thread goes idle and
    /// right before it shuts down, so SME dashboards keep good plans without
    /// any manual VACUUM/ANALYZE.
    pub fn optimize(conn: &rusqlite::Connection) {
        // Best-effort: never fail a worker for maintenance.
        let _ = conn.execute_batch("PRAGMA optimize;");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pragmas_take_effect() {
        let cfg = DbConfig::default();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        cfg.apply(&conn).unwrap();
        let sync: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sync, 1, "NORMAL == 1");
        let ts: i64 = conn
            .query_row("PRAGMA temp_store", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ts, 2, "MEMORY == 2");
    }

    #[test]
    fn sync_full_and_file_opt_outs() {
        let cfg = DbConfig {
            sync_full: true,
            temp_store_memory: false,
            ..DbConfig::default()
        };
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        cfg.apply(&conn).unwrap();
        let sync: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sync, 2, "FULL == 2");
        let ts: i64 = conn
            .query_row("PRAGMA temp_store", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ts, 1, "FILE == 1");
    }

    #[test]
    fn sme_defaults_take_effect() {
        let cfg = DbConfig::default();
        assert_eq!(cfg.cache_mb, 64);
        assert_eq!(cfg.mmap_mb, 256);
        assert_eq!(cfg.read_pool_size, 8);
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        cfg.apply(&conn).unwrap();
        let cache: i64 = conn.query_row("PRAGMA cache_size", [], |r| r.get(0)).unwrap();
        assert_eq!(cache, -65536, "64 MiB page cache in KiB");
        let mmap: i64 = conn.query_row("PRAGMA mmap_size", [], |r| r.get(0)).unwrap();
        assert_eq!(mmap, 256 * 1024 * 1024);
        let fk: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0)).unwrap();
        assert_eq!(fk, 1, "FK enforcement on");
        // wal_autocheckpoint only answers on file-backed DBs (:memory: has no WAL).
        let dir = std::env::temp_dir().join(format!(
            "tinydb-cfg-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let fconn = rusqlite::Connection::open(dir.join("t.db")).unwrap();
        cfg.apply(&fconn).unwrap();
        let ckpt: i64 = fconn
            .query_row("PRAGMA wal_autocheckpoint", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ckpt, 1000);
        drop(fconn);
        let _ = std::fs::remove_dir_all(&dir);
        // optimize() is best-effort and must never fail.
        DbConfig::optimize(&conn);
    }
}
