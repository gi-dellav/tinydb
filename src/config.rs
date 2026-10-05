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
#[derive(Debug, Clone)]
pub struct DbConfig {
    pub sync_full: bool,
    pub max_rows: usize,
    pub temp_store_memory: bool,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            sync_full: false,
            max_rows: 10_000,
            temp_store_memory: true,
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
        conn.execute_batch(&format!(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous={}; PRAGMA busy_timeout=5000; PRAGMA temp_store={};",
            self.synchronous(),
            self.temp_store()
        ))?;
        Ok(())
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
}
